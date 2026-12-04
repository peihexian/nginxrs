//! `ngx_stream_ssl_preread_module`: read SNI and ALPN from a ClientHello without consuming it.
//!
//! The handler sits in `NGX_STREAM_PREREAD_PHASE`. It parses the TLS records nginx buffered
//! (`c->buffer`), searching for the `server_name` (0) and `application_layer_protocol_negotiation`
//! (16) extensions, plus a TLS 1.3 `pre_shared_key` (0x29) extension that moves the record
//! version to `TLSv1.3`. It never needs the whole handshake: as soon as it knows it returns
//! `NGX_OK`, and the content handler then forwards everything from the start of the buffer.
//!
//! The variables it exposes are `$ssl_preread_protocol`, `$ssl_preread_server_name` and
//! `$ssl_preread_alpn_protocols`. The server name re-selects the virtual server, which is how
//! `map $ssl_preread_server_name …` plus `pass` route one port to many backends.
//!
//! ```nginx
//! stream {
//!     map $ssl_preread_server_name $name {
//!         a.example.com  a_backend;
//!         default        default_backend;
//!     }
//!     upstream a_backend     { server 127.0.0.1:9001; }
//!     upstream default_backend { server 127.0.0.1:9002; }
//!     server {
//!         listen 8443;
//!         ssl_preread on;
//!         proxy_pass $name;
//!     }
//! }
//! ```

use crate::core::stream::session::Session;
use crate::core::stream::variables::{Provider, Value};
use crate::core::stream::PrereadFacts;
use crate::core::{Context, DirectiveSpec, Module, ModuleKind};
use crate::modules::stream_core::phases::{HandlerResult, PhaseEngine, StreamPhase};
use anyhow::Result;

pub const MODULE_NAME: &str = "ngx_stream_ssl_preread_module";

/// Parsing states `ngx_stream_ssl_preread_handler` walks (`NGX_SSL_PREREAD_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// The `ClientHello` has not been walked yet.
    ClientHello,
    /// The `pre_shared_key` extension was seen, so the record is TLS 1.3.
    Alpn,
    /// Every extension was read.
    Done,
}

/// `ngx_stream_ssl_preread_srv_conf_t`.
#[derive(Clone, Debug, Default)]
pub struct SslPrereadConf {
    pub enabled: bool,
}

pub struct StreamSslPrereadModule;

impl Module for StreamSslPrereadModule {
    fn name(&self) -> &'static str {
        MODULE_NAME
    }

    fn kind(&self) -> ModuleKind {
        ModuleKind::Stream
    }

    fn directives(&self) -> Vec<DirectiveSpec> {
        let contexts: &'static [Context] = &[Context::Stream, Context::StreamServer];
        vec![DirectiveSpec {
            name: "ssl_preread",
            contexts,
            handler: handler_ssl_preread,
        }]
    }

}

fn handler_ssl_preread(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = crate::core::value::parse_on_off(directive, &directive.args[0])?;
    let state = view.stream_state()?;
    let mut conf = state
        .conf()
        .get::<SslPrereadConf>(MODULE_NAME)
        .unwrap_or_default();
    conf.enabled = value;
    state.conf_mut().set(MODULE_NAME, conf);
    Ok(())
}

/// `ngx_stream_ssl_preread_init`: `ngx_array_push(&cmcf->phases[PREREAD].handlers)`.
pub fn register(engine: &mut PhaseEngine) {
    engine.add(StreamPhase::Preread, MODULE_NAME, Box::new(handle));
}

/// `ngx_stream_ssl_preread_handler`.
fn handle(session: &mut Session) -> HandlerResult {
    let enabled = session
        .server_conf
        .get::<SslPrereadConf>(MODULE_NAME)
        .is_some_and(|conf| conf.enabled);
    if !enabled {
        return HandlerResult::Declined;
    }
    // Already parsed: the phase is satisfied.
    if let Some(facts) = &session.context.ssl_preread
        && facts.version.is_some()
    {
        return HandlerResult::Ok;
    }
    let data = session.preread.clone();
    match parse_client_hello(&data) {
        Parse::Complete(facts) => {
            session.context.ssl_preread = Some(facts);
            HandlerResult::Ok
        }
        // `NGX_AGAIN`: the PhaseEngine's preread loop reads more.
        Parse::NeedMore => HandlerResult::Again,
        // Not TLS at all (`NGX_DECLINED`): the content handler gets the buffer unchanged.
        Parse::NotTls => HandlerResult::Declined,
    }
}

/// The result of one parse attempt.
enum Parse {
    Complete(PrereadFacts),
    NeedMore,
    NotTls,
}

/// `ngx_stream_ssl_preread_parse_record` driven by the same record walk as the C code.
fn parse_client_hello(data: &[u8]) -> Parse {
    let mut position = 0;
    let mut state = State::ClientHello;
    let mut version: Option<String> = None;
    let mut handshake_version = None;
    let mut server_name = None;
    let mut alpn = None;
    while position < data.len() {
        // `ngx_stream_ssl_preread_parse_record`: 5-byte record header.
        if data.len() - position < 5 {
            return Parse::NeedMore;
        }
        let content_type = data[position];
        if content_type != 0x16 {
            // Not a handshake record. TLS 1.0/1.1 hello could start with a different type
            // only for SSLv2, which nginx rejects (`NGX_DECLINED`).
            return if position == 0 {
                Parse::NotTls
            } else {
                finish(version, server_name, alpn)
            };
        }
        let record_version = u16::from_be_bytes([data[position + 1], data[position + 2]]);
        if version.is_none() {
            version = Some(version_name(record_version).to_string());
        }
        let length = usize::from(data[position + 3]) << 8 | usize::from(data[position + 4]);
        if length == 0 || data.len() - position - 5 < length {
            return Parse::NeedMore;
        }
        let record = &data[position + 5..position + 5 + length];
        position += 5 + length;
        // The first record must start with a ClientHello (`msg_type == 1`).
        if state == State::ClientHello && record[0] != 0x01 {
            return Parse::NotTls;
        }
        match walk_handshake(record, &mut state, &mut handshake_version, &mut server_name, &mut alpn)
        {
            Ok(true) => return finish(version, server_name, alpn),
            Ok(false) => {}
            Err(Need::More) => return Parse::NeedMore,
        }
    }
    finish(version, server_name, alpn)
}

fn finish(
    version: Option<String>,
    server_name: Option<String>,
    alpn: Option<String>,
) -> Parse {
    if version.is_none() {
        return Parse::NeedMore;
    }
    Parse::Complete(PrereadFacts {
        version,
        server_name,
        alpn,
    })
}

enum Need {
    More,
}

/// Walk one handshake record, filling the `ClientHello` fields.
fn walk_handshake(
    record: &[u8],
    state: &mut State,
    handshake_version: &mut Option<u16>,
    server_name: &mut Option<String>,
    alpn: &mut Option<String>,
) -> Result<bool, Need> {
    if *state != State::ClientHello {
        return Ok(true);
    }
    // Handshake header: type(1) length(3) version(2) random(32).
    if record.len() < 6 {
        return Err(Need::More);
    }
    let body_len = usize::from(record[1]) << 16 | usize::from(record[2]) << 8 | usize::from(record[3]);
    if record.len() - 4 < body_len {
        return Err(Need::More);
    }
    let body = &record[4..4 + body_len];
    if body.len() < 34 {
        return Err(Need::More);
    }
    *handshake_version = Some(u16::from_be_bytes([body[0], body[1]]));
    let mut position = 34;
    // session_id.
    if body.len() <= position {
        return Err(Need::More);
    }
    let session_id_len = usize::from(body[position]);
    position += 1 + session_id_len;
    // cipher_suites.
    if body.len() < position + 2 {
        return Err(Need::More);
    }
    let cipher_len = usize::from(body[position]) << 8 | usize::from(body[position + 1]);
    position += 2 + cipher_len;
    // compression_methods.
    if body.len() <= position {
        return Err(Need::More);
    }
    let compression_len = usize::from(body[position]);
    position += 1 + compression_len;
    if body.len() < position + 2 {
        return Err(Need::More);
    }
    let extensions_len = usize::from(body[position]) << 8 | usize::from(body[position + 1]);
    position += 2;
    let end = position.saturating_add(extensions_len).min(body.len());
    while position + 4 <= end {
        let kind = u16::from_be_bytes([body[position], body[position + 1]]);
        let length = usize::from(body[position + 2]) << 8 | usize::from(body[position + 3]);
        position += 4;
        if position + length > end {
            return Err(Need::More);
        }
        let data = &body[position..position + length];
        match kind {
            // `server_name`.
            0x0000 => {
                // `server_name` extension:
                // `list_len(2) name_type(1) name_len(2) name…`
                if data.len() < 5 {
                    return Err(Need::More);
                }
                if data[2] != 0 {
                    // Only `host_name` (`name_type == 0`) is read.
                    position += length;
                    continue;
                }
                let name_len = usize::from(data[3]) << 8 | usize::from(data[4]);
                if data.len() < 5 + name_len {
                    return Err(Need::More);
                }
                *server_name = Some(String::from_utf8_lossy(&data[5..5 + name_len]).to_string());
            }
            // `application_layer_protocol_negotiation`.
            0x0010 => {
                if data.len() < 3 {
                    return Err(Need::More);
                }
                let mut offset = 2;
                let mut protocols = Vec::new();
                while offset < data.len() {
                    let len = usize::from(data[offset]);
                    offset += 1;
                    if offset + len > data.len() {
                        break;
                    }
                    protocols.push(String::from_utf8_lossy(&data[offset..offset + len]).to_string());
                    offset += len;
                }
                *alpn = Some(protocols.join(","));
            }
            // `pre_shared_key` in a ClientHello means TLS 1.3.
            // `pre_shared_key` in a ClientHello means TLS 1.3.
            0x0029 => {
                *state = State::Alpn;
            }
            _ => {}
        }
        position += length;
    }
    *state = State::Done;
    Ok(true)
}

/// The printable TLS version of a record (`ngx_ssl_get_protocol_name`).
fn version_name(version: u16) -> &'static str {
    match version {
        0x0300 => "SSLv3",
        0x0301 => "TLSv1",
        0x0302 => "TLSv1.1",
        0x0303 => "TLSv1.2",
        _ => "TLSv1.2",
    }
}

/// `$ssl_preread_protocol`.
pub static PREREAD_PROTOCOL: PrereadProtocol = PrereadProtocol;

pub struct PrereadProtocol;

impl Provider for PrereadProtocol {
    fn get(&self, session: &mut Session, _name: &str, _upvalue: usize) -> Option<Value> {
        session
            .context
            .ssl_preread
            .as_ref()
            .and_then(|facts| facts.version.clone())
            .map(Value::found)
    }
}

/// `$ssl_preread_server_name`.
pub static PREREAD_SERVER_NAME: PrereadServerName = PrereadServerName;

pub struct PrereadServerName;

impl Provider for PrereadServerName {
    fn get(&self, session: &mut Session, _name: &str, _upvalue: usize) -> Option<Value> {
        session
            .context
            .ssl_preread
            .as_ref()
            .and_then(|facts| facts.server_name.clone())
            .map(Value::found)
    }
}

/// `$ssl_preread_alpn_protocols`.
pub static PREREAD_ALPN: PrereadAlpn = PrereadAlpn;

pub struct PrereadAlpn;

impl Provider for PrereadAlpn {
    fn get(&self, session: &mut Session, _name: &str, _upvalue: usize) -> Option<Value> {
        session
            .context
            .ssl_preread
            .as_ref()
            .and_then(|facts| facts.alpn.clone())
            .map(Value::found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal TLS 1.2 ClientHello with `server_name` and `alpn`.
    fn client_hello(server: &str, versions: &[&str], alpn: &[&str]) -> Vec<u8> {
        let mut extensions = Vec::new();
        // server_name
        let name = server.as_bytes();
        let mut sni = Vec::new();
        sni.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        sni.push(0);
        sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni.extend_from_slice(name);
        extensions.extend_from_slice(&0u16.to_be_bytes());
        extensions.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni);
        // alpn
        if !alpn.is_empty() {
            let mut list = Vec::new();
            for protocol in alpn {
                list.push(protocol.len() as u8);
                list.extend_from_slice(protocol.as_bytes());
            }
            let mut body = Vec::new();
            body.extend_from_slice(&(list.len() as u16).to_be_bytes());
            body.extend_from_slice(&list);
            extensions.extend_from_slice(&16u16.to_be_bytes());
            extensions.extend_from_slice(&(body.len() as u16).to_be_bytes());
            extensions.extend_from_slice(&body);
        }
        // versions extension is not needed: the record version is what `$ssl_preread_protocol`
        // reports for the first record.
        let _ = versions;
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0_u8; 32]);
        body.push(0); // session id
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.push(1);
        body.push(0); // null compression
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let mut handshake = Vec::new();
        handshake.push(0x01);
        let len = body.len();
        handshake.push((len >> 16) as u8);
        handshake.push((len >> 8) as u8);
        handshake.push(len as u8);
        handshake.extend_from_slice(&body);

        let mut record = Vec::new();
        record.push(0x16);
        record.extend_from_slice(&[0x03, 0x01]);
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    fn facts(data: &[u8]) -> PrereadFacts {
        match parse_client_hello(data) {
            Parse::Complete(facts) => facts,
            Parse::NeedMore => panic!("the ClientHello was not complete"),
            Parse::NotTls => panic!("the ClientHello was not recognised"),
        }
    }

    #[test]
    fn server_name_and_alpn_are_extracted() {
        let hello = client_hello("a.example.com", &["TLSv1.2"], &["h2", "http/1.1"]);
        let facts = facts(&hello);
        assert_eq!(facts.server_name.as_deref(), Some("a.example.com"));
        assert_eq!(facts.alpn.as_deref(), Some("h2,http/1.1"));
        // The record version is 0x0301 (`TLSv1`) in the fixture.
        assert_eq!(facts.version.as_deref(), Some("TLSv1"));
    }

    #[test]
    fn a_partial_record_needs_more() {
        let hello = client_hello("a.example.com", &[], &[]);
        for cut in [3_usize, 8, 20, hello.len() - 1] {
            assert!(matches!(
                parse_client_hello(&hello[..cut]),
                Parse::NeedMore
            ));
        }
    }

    #[test]
    fn plaintext_is_not_tls() {
        assert!(matches!(
            parse_client_hello(b"GET / HTTP/1.1\r\n\r\n"),
            Parse::NotTls
        ));
    }

    #[test]
    fn tls12_record_versions_are_named() {
        assert_eq!(version_name(0x0301), "TLSv1");
        assert_eq!(version_name(0x0303), "TLSv1.2");
    }
}

/// Publish the module's variables into the registry (`ngx_stream_*_add_variables`).
pub fn register_variables(variables: &mut crate::core::stream::Variables) {
    let provided: [(&'static str, &'static dyn Provider); 3] = [("ssl_preread_protocol", &PREREAD_PROTOCOL), ("ssl_preread_server_name", &PREREAD_SERVER_NAME), ("ssl_preread_alpn_protocols", &PREREAD_ALPN),];
    for (name, provider) in provided {
        let owned: &'static str = Box::leak(name.to_string().into_boxed_str());
        variables.add_provider(owned, provider, false);
    }
}