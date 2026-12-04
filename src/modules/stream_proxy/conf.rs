//! `ngx_stream_proxy_srv_conf_t`: every `proxy_*` statement of `ngx_stream_proxy_module`.
//!
//! The table mirrors `ngx_stream_proxy_commands` in order, including the `ssl_*` directives
//! that only exist with `NGX_STREAM_SSL`. Defaults come from
//! `ngx_stream_proxy_merge_srv_conf`; because both `stream {}` and `server {}` directives
//! write into the same slot, a statement may appear in either context.

use crate::core::stream::script::ComplexValue;
use crate::core::syntax::Directive;
use crate::core::value::{parse_on_off, parse_size, parse_time, parse_usize};
use crate::core::{Context, DirectiveSpec};
use crate::modules::stream_core::StreamState;
use anyhow::Result;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

/// `proxy_protocol` argument (`ngx_stream_proxy_protocol_versions`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProxyProtocolVersion {
    #[default]
    Off,
    /// `on`: version 1.
    V1,
    /// `v2`: version 2.
    V2,
}

/// `proxy_pass` target.
#[derive(Clone, Debug)]
pub enum ProxyPass {
    /// A `$`-free target: an `upstream` name or a `host:port` address.
    Fixed {
        /// The text as written.
        target: String,
        /// `ngx_parse_url` found a port, so the target is an address rather than a name.
        has_port: bool,
    },
    /// A target built from variables (`ngx_stream_proxy_eval`).
    Value(ComplexValue),
}

impl ProxyPass {
    /// The `upstream` name this target refers to (or the literal address).
    pub fn upstream(&self) -> String {
        match self {
            ProxyPass::Fixed { target, .. } => target.clone(),
            ProxyPass::Value(value) => value.source().to_string(),
        }
    }

    /// True when the target is an address rather than an `upstream {}` name.
    pub fn is_direct(&self) -> bool {
        match self {
            ProxyPass::Fixed { has_port, .. } => *has_port,
            ProxyPass::Value(_) => false,
        }
    }
}

/// `ngx_stream_proxy_srv_conf_t`.
#[derive(Clone, Debug)]
pub struct ProxySrvConf {
    pub pass: Option<ProxyPass>,
    pub connect_timeout: Duration,
    pub timeout: Duration,
    pub next_upstream_timeout: Duration,
    pub buffer_size: usize,
    pub upload_rate: Option<ComplexValue>,
    pub download_rate: Option<ComplexValue>,
    pub requests: usize,
    pub responses: usize,
    pub next_upstream_tries: usize,
    pub next_upstream: bool,
    pub proxy_protocol: ProxyProtocolVersion,
    pub half_close: bool,
    /// `proxy_bind` address, when it is a constant.
    pub local: Option<SocketAddr>,
    /// `proxy_bind` value, when it contains variables.
    pub local_value: Option<ComplexValue>,
    pub socket_keepalive: Option<bool>,
    pub socket_rcvbuf: Option<u64>,
    pub socket_sndbuf: Option<u64>,
    // `NGX_STREAM_SSL`.
    pub ssl_enable: bool,
    pub ssl_session_reuse: bool,
    pub ssl_protocols: Vec<&'static str>,
    pub ssl_ciphers: Option<String>,
    pub ssl_name: Option<ComplexValue>,
    pub ssl_server_name: bool,
    pub ssl_alpn: Option<Vec<ComplexValue>>,
    pub ssl_verify: bool,
    pub ssl_verify_depth: usize,
    pub ssl_trusted_certificate: Option<PathBuf>,
    pub ssl_crl: Option<PathBuf>,
    pub ssl_certificate: Option<ComplexValue>,
    pub ssl_certificate_key: Option<ComplexValue>,
    pub ssl_certificate_cache: Option<(usize, Duration, Duration)>,
    pub ssl_password_file: Option<PathBuf>,
    pub ssl_conf_commands: Vec<(String, String)>,
    /// `proxy_ssl_alpn` was set; a second statement is `is duplicate`.
    pub ssl_alpn_set: bool,
    /// Which settings were written in this scope, so `merge_defaults` knows what to keep.
    pub configured: Settings,
}

/// The settings a set of directives explicitly wrote (nginx tracks this with the
/// `NGX_CONF_UNSET*` sentinels).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Settings {
    pub connect_timeout: bool,
    pub timeout: bool,
    pub next_upstream_timeout: bool,
    pub buffer_size: bool,
    pub requests: bool,
    pub responses: bool,
    pub next_upstream_tries: bool,
    pub next_upstream: bool,
    pub proxy_protocol: bool,
    pub half_close: bool,
    pub socket_keepalive: bool,
    pub socket_rcvbuf: bool,
    pub socket_sndbuf: bool,
    pub ssl_enable: bool,
    pub ssl_session_reuse: bool,
    pub ssl_verify: bool,
    pub ssl_verify_depth: bool,
}

impl Default for ProxySrvConf {
    /// `ngx_stream_proxy_create_srv_conf` + `ngx_stream_proxy_merge_srv_conf` defaults.
    fn default() -> Self {
        Self {
            pass: None,
            // `ngx_conf_merge_msec_value(conf->connect_timeout, prev, 60000)`.
            connect_timeout: Duration::from_secs(60),
            // `ngx_conf_merge_msec_value(conf->timeout, prev, 10 * 60000)`.
            timeout: Duration::from_secs(600),
            next_upstream_timeout: Duration::ZERO,
            // `ngx_conf_merge_size_value(conf->buffer_size, prev, 16384)`.
            buffer_size: 16 * 1024,
            upload_rate: None,
            download_rate: None,
            requests: 0,
            // `NGX_MAX_INT32_VALUE`.
            responses: i32::MAX as usize,
            next_upstream_tries: 0,
            next_upstream: true,
            proxy_protocol: ProxyProtocolVersion::Off,
            half_close: false,
            local: None,
            local_value: None,
            socket_keepalive: None,
            socket_rcvbuf: None,
            socket_sndbuf: None,
            ssl_enable: false,
            ssl_session_reuse: true,
            ssl_protocols: vec!["TLSv1.2", "TLSv1.3"],
            ssl_ciphers: None,
            ssl_name: None,
            ssl_server_name: false,
            ssl_alpn: None,
            ssl_verify: false,
            ssl_verify_depth: 1,
            ssl_trusted_certificate: None,
            ssl_crl: None,
            ssl_certificate: None,
            ssl_certificate_key: None,
            ssl_certificate_cache: None,
            ssl_password_file: None,
            ssl_conf_commands: Vec::new(),
            ssl_alpn_set: false,
            configured: Settings::default(),
        }
    }
}

impl ProxySrvConf {
    /// `ngx_stream_proxy_pass`: record the target. The text is compiled against the stream
    /// variable registry when it contains `$`.
    pub fn set_pass(&mut self, value: &str, state: &mut StreamState) -> Result<()> {
        self.pass = Some(if value.contains('$') {
            ProxyPass::Value(state.compile_value(value)?)
        } else {
            let has_port = has_port(value);
            ProxyPass::Fixed {
                target: value.to_string(),
                has_port,
            }
        });
        Ok(())
    }

    /// `ngx_stream_proxy_merge_srv_conf`: inherit everything the child did not set from
    /// `parent` (the `stream {}` scope).
    pub fn merge_from(&mut self, parent: &ProxySrvConf) {
        let settings = self.configured;
        if !settings.connect_timeout {
            self.connect_timeout = parent.connect_timeout;
        }
        if !settings.timeout {
            self.timeout = parent.timeout;
        }
        if !settings.next_upstream_timeout {
            self.next_upstream_timeout = parent.next_upstream_timeout;
        }
        if !settings.buffer_size {
            self.buffer_size = parent.buffer_size;
        }
        if self.upload_rate.is_none() {
            self.upload_rate = parent.upload_rate.clone();
        }
        if self.download_rate.is_none() {
            self.download_rate = parent.download_rate.clone();
        }
        if !settings.requests {
            self.requests = parent.requests;
        }
        if !settings.responses {
            self.responses = parent.responses;
        }
        if !settings.next_upstream_tries {
            self.next_upstream_tries = parent.next_upstream_tries;
        }
        if !settings.next_upstream {
            self.next_upstream = parent.next_upstream;
        }
        if !settings.proxy_protocol {
            self.proxy_protocol = parent.proxy_protocol;
        }
        if !settings.half_close {
            self.half_close = parent.half_close;
        }
        if self.local.is_none() && self.local_value.is_none() {
            self.local = parent.local;
            self.local_value = parent.local_value.clone();
        }
        if !settings.socket_keepalive {
            self.socket_keepalive = parent.socket_keepalive;
        }
        if !settings.socket_rcvbuf {
            self.socket_rcvbuf = parent.socket_rcvbuf;
        }
        if !settings.socket_sndbuf {
            self.socket_sndbuf = parent.socket_sndbuf;
        }
        if !settings.ssl_enable {
            self.ssl_enable = parent.ssl_enable;
        }
        if !settings.ssl_session_reuse {
            self.ssl_session_reuse = parent.ssl_session_reuse;
        }
        if !settings.ssl_verify {
            self.ssl_verify = parent.ssl_verify;
        }
        if !settings.ssl_verify_depth {
            self.ssl_verify_depth = parent.ssl_verify_depth;
        }
        if self.ssl_ciphers.is_none() {
            self.ssl_ciphers = parent.ssl_ciphers.clone();
        }
        if self.ssl_name.is_none() {
            self.ssl_name = parent.ssl_name.clone();
        }
        if !self.ssl_server_name {
            self.ssl_server_name = parent.ssl_server_name;
        }
        if self.ssl_alpn.is_none() {
            self.ssl_alpn = parent.ssl_alpn.clone();
        }
        if self.ssl_trusted_certificate.is_none() {
            self.ssl_trusted_certificate = parent.ssl_trusted_certificate.clone();
        }
        if self.ssl_crl.is_none() {
            self.ssl_crl = parent.ssl_crl.clone();
        }
        if self.ssl_certificate.is_none() {
            self.ssl_certificate = parent.ssl_certificate.clone();
        }
        if self.ssl_certificate_key.is_none() {
            self.ssl_certificate_key = parent.ssl_certificate_key.clone();
        }
        if self.ssl_certificate_cache.is_none() {
            self.ssl_certificate_cache = parent.ssl_certificate_cache;
        }
        if self.ssl_password_file.is_none() {
            self.ssl_password_file = parent.ssl_password_file.clone();
        }
    }

    /// Validate the merged configuration the way `ngx_stream_proxy_set_ssl` does.
    pub fn validate(&self) -> Result<()> {
        if self.ssl_enable && self.ssl_verify
            && self.ssl_trusted_certificate.is_none() {
                anyhow::bail!("no proxy_ssl_trusted_certificate for proxy_ssl_verify");
            }
        if self.ssl_certificate.is_some() && self.ssl_certificate_key.is_none() {
            anyhow::bail!("no \"proxy_ssl_certificate_key\" is defined for certificate");
        }
        Ok(())
    }
}

/// `ngx_parse_url` `no_port`: does the target carry a port?
///
/// A bare IPv6 literal (`::1`) has colons but no port, exactly like `ngx_parse_url` which
/// only treats the text after the *last* colon as a port when it is all digits after an
/// address the parser recognises.
pub fn has_port(value: &str) -> bool {
    if value.starts_with("unix:") {
        return true;
    }
    if value.starts_with('[') {
        return value.contains("]:");
    }
    match value.rsplit_once(':') {
        Some((host, port))
            if !port.is_empty() && port.chars().all(|ch| ch.is_ascii_digit()) =>
        {
            // `::1` is an address, not a host with port 1: the host part must not end with
            // a colon, which would mean the text is an IPv6 literal.
            !host.ends_with(':') && !host.contains("::")
        }
        _ => false,
    }
}

/// The `proxy_*` directive table, in `ngx_stream_proxy_commands` order.
pub fn directives() -> Vec<DirectiveSpec> {
    let server = &[Context::StreamServer][..];
    let both = &[Context::Stream, Context::StreamServer][..];
    vec![
        DirectiveSpec {
            name: "proxy_pass",
            contexts: server,
            handler: super::handler_proxy_pass,
        },
        spec("proxy_bind", both, handler_bind),
        spec("proxy_socket_keepalive", both, handler_socket_keepalive),
        spec("proxy_socket_rcvbuf", both, handler_socket_rcvbuf),
        spec("proxy_socket_sndbuf", both, handler_socket_sndbuf),
        spec("proxy_connect_timeout", both, handler_connect_timeout),
        spec("proxy_timeout", both, handler_timeout),
        spec("proxy_buffer_size", both, handler_buffer_size),
        // Deprecated aliases of `proxy_buffer_size` (`ngx_conf_deprecated`).
        spec("proxy_downstream_buffer", both, handler_buffer_size),
        spec("proxy_upstream_buffer", both, handler_buffer_size),
        spec("proxy_upload_rate", both, handler_upload_rate),
        spec("proxy_download_rate", both, handler_download_rate),
        spec("proxy_requests", both, handler_requests),
        spec("proxy_responses", both, handler_responses),
        spec("proxy_next_upstream", both, handler_next_upstream),
        spec("proxy_next_upstream_tries", both, handler_next_upstream_tries),
        spec("proxy_next_upstream_timeout", both, handler_next_upstream_timeout),
        spec("proxy_protocol", both, handler_proxy_protocol),
        spec("proxy_half_close", both, handler_half_close),
        spec("proxy_ssl", both, handler_ssl),
        spec("proxy_ssl_session_reuse", both, handler_ssl_session_reuse),
        spec("proxy_ssl_protocols", both, handler_ssl_protocols),
        spec("proxy_ssl_ciphers", both, handler_ssl_ciphers),
        spec("proxy_ssl_name", both, handler_ssl_name),
        spec("proxy_ssl_server_name", both, handler_ssl_server_name),
        spec("proxy_ssl_alpn", both, handler_ssl_alpn),
        spec("proxy_ssl_verify", both, handler_ssl_verify),
        spec("proxy_ssl_verify_depth", both, handler_ssl_verify_depth),
        spec("proxy_ssl_trusted_certificate", both, handler_ssl_trusted_certificate),
        spec("proxy_ssl_crl", both, handler_ssl_crl),
        spec("proxy_ssl_certificate", both, handler_ssl_certificate),
        spec("proxy_ssl_certificate_key", both, handler_ssl_certificate_key),
        spec("proxy_ssl_certificate_cache", both, handler_ssl_certificate_cache),
        spec("proxy_ssl_password_file", both, handler_ssl_password_file),
        spec("proxy_ssl_conf_command", both, handler_ssl_conf_command),
    ]
}

fn spec(
    name: &'static str,
    contexts: &'static [Context],
    handler: fn(&mut crate::modules::DirectiveView<'_>) -> Result<()>,
) -> DirectiveSpec {
    DirectiveSpec {
        name,
        contexts,
        handler,
    }
}

/// Read-modify-write the proxy configuration of the current scope.
fn update(
    view: &mut crate::modules::DirectiveView<'_>,
    f: impl FnOnce(&mut ProxySrvConf, &mut StreamState) -> Result<()>,
) -> Result<()> {
    let state = view.stream_state()?;
    let mut conf = state
        .conf()
        .get::<ProxySrvConf>(crate::modules::stream_proxy::MODULE_NAME)
        .unwrap_or_default();
    f(&mut conf, state)?;
    state
        .conf_mut()
        .set(crate::modules::stream_proxy::MODULE_NAME, conf);
    Ok(())
}

fn handler_connect_timeout(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = parse_time(directive, &directive.args[0])?;
    update(view, |conf, _| {
        conf.connect_timeout = value;
        conf.configured.connect_timeout = true;
        Ok(())
    })
}

fn handler_timeout(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = parse_time(directive, &directive.args[0])?;
    update(view, |conf, _| {
        conf.timeout = value;
        conf.configured.timeout = true;
        Ok(())
    })
}

fn handler_buffer_size(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = parse_size(directive, &directive.args[0])?;
    if value == 0 {
        return Err(directive.error("invalid value"));
    }
    update(view, |conf, _| {
        conf.buffer_size = value as usize;
        conf.configured.buffer_size = true;
        Ok(())
    })
}

fn handler_upload_rate(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = directive.args[0].clone();
    update(view, |conf, state| {
        conf.upload_rate = Some(size_value(state, directive, &value)?);
        Ok(())
    })
}

fn handler_download_rate(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = directive.args[0].clone();
    update(view, |conf, state| {
        conf.download_rate = Some(size_value(state, directive, &value)?);
        Ok(())
    })
}

/// `ngx_stream_set_complex_value_size_slot`: a constant is parsed now, a script later.
fn size_value(
    state: &mut StreamState,
    directive: &Directive,
    value: &str,
) -> Result<ComplexValue> {
    let compiled = state.compile_value(value)?;
    if compiled.is_literal() {
        let size = parse_size(directive, value)?;
        return Ok(compiled.with_size(size));
    }
    Ok(compiled)
}

fn handler_requests(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = parse_usize(directive, &directive.args[0])?;
    update(view, |conf, _| {
        conf.requests = value;
        conf.configured.requests = true;
        Ok(())
    })
}

fn handler_responses(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = parse_usize(directive, &directive.args[0])?;
    update(view, |conf, _| {
        conf.responses = value;
        conf.configured.responses = true;
        Ok(())
    })
}

fn handler_next_upstream(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = parse_on_off(directive, &directive.args[0])?;
    update(view, |conf, _| {
        conf.next_upstream = value;
        conf.configured.next_upstream = true;
        Ok(())
    })
}

fn handler_next_upstream_tries(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = parse_usize(directive, &directive.args[0])?;
    update(view, |conf, _| {
        conf.next_upstream_tries = value;
        conf.configured.next_upstream_tries = true;
        Ok(())
    })
}

fn handler_next_upstream_timeout(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = parse_time(directive, &directive.args[0])?;
    update(view, |conf, _| {
        conf.next_upstream_timeout = value;
        conf.configured.next_upstream_timeout = true;
        Ok(())
    })
}

fn handler_proxy_protocol(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = match directive.args[0].as_str() {
        "off" => ProxyProtocolVersion::Off,
        "on" => ProxyProtocolVersion::V1,
        "v2" => ProxyProtocolVersion::V2,
        _ => return Err(directive.error("invalid value")),
    };
    update(view, |conf, _| {
        conf.proxy_protocol = value;
        conf.configured.proxy_protocol = true;
        Ok(())
    })
}

fn handler_half_close(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = parse_on_off(directive, &directive.args[0])?;
    update(view, |conf, _| {
        conf.half_close = value;
        conf.configured.half_close = true;
        Ok(())
    })
}

fn handler_socket_keepalive(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = parse_on_off(directive, &directive.args[0])?;
    update(view, |conf, _| {
        conf.socket_keepalive = Some(value);
        conf.configured.socket_keepalive = true;
        Ok(())
    })
}

fn handler_socket_rcvbuf(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = parse_size(directive, &directive.args[0])?;
    update(view, |conf, _| {
        conf.socket_rcvbuf = Some(value);
        conf.configured.socket_rcvbuf = true;
        Ok(())
    })
}

fn handler_socket_sndbuf(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = parse_size(directive, &directive.args[0])?;
    update(view, |conf, _| {
        conf.socket_sndbuf = Some(value);
        conf.configured.socket_sndbuf = true;
        Ok(())
    })
}

fn handler_bind(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args_range(1..=2)?;
    if directive.args.len() == 2 {
        if directive.args[1] != "transparent" {
            return Err(directive.error(format!(
                "invalid parameter \"{}\"",
                directive.args[1]
            )));
        }
        return Err(directive.error(
            "transparent proxying is not supported on this platform, ignored",
        ));
    }
    let value = directive.args[0].clone();
    if value == "off" {
        return update(view, |conf, _| {
            conf.local = None;
            conf.local_value = None;
            Ok(())
        });
    }
    update(view, |conf, state| {
        if conf.local.is_some() || conf.local_value.is_some() {
            return Err(directive.error("directive is duplicate"));
        }
        let compiled = state.compile_value(&value)?;
        if compiled.is_literal() {
            let address = value
                .parse::<SocketAddr>()
                .map_err(|_| directive.error(format!("invalid address \"{value}\"")))?;
            conf.local = Some(address);
        } else {
            conf.local_value = Some(compiled);
        }
        Ok(())
    })
}

fn handler_ssl(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = parse_on_off(directive, &directive.args[0])?;
    update(view, |conf, _| {
        conf.ssl_enable = value;
        conf.configured.ssl_enable = true;
        Ok(())
    })
}

fn handler_ssl_session_reuse(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = parse_on_off(directive, &directive.args[0])?;
    update(view, |conf, _| {
        conf.ssl_session_reuse = value;
        conf.configured.ssl_session_reuse = true;
        Ok(())
    })
}

fn handler_ssl_protocols(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args_range(1..=usize::MAX)?;
    let mut protocols = Vec::new();
    for value in &directive.args {
        match value.as_str() {
            // rustls cannot speak these versions; nginx's OpenSSL build can. Refuse them
            // rather than silently negotiating something else.
            "SSLv2" | "SSLv3" | "TLSv1" | "TLSv1.1" => {
                return Err(directive.error(format!(
                    "{value} is not supported by the TLS library"
                )));
            }
            "TLSv1.2" => protocols.push("TLSv1.2"),
            "TLSv1.3" => protocols.push("TLSv1.3"),
            _ => return Err(directive.error("invalid value")),
        }
    }
    update(view, |conf, _| {
        conf.ssl_protocols = protocols;
        Ok(())
    })
}

fn handler_ssl_ciphers(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = directive.args[0].clone();
    update(view, |conf, _| {
        conf.ssl_ciphers = Some(value);
        Ok(())
    })
}

fn handler_ssl_name(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = directive.args[0].clone();
    update(view, |conf, state| {
        conf.ssl_name = Some(state.compile_value(&value)?);
        Ok(())
    })
}

fn handler_ssl_server_name(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = parse_on_off(directive, &directive.args[0])?;
    update(view, |conf, _| {
        conf.ssl_server_name = value;
        Ok(())
    })
}

fn handler_ssl_alpn(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args_range(1..=usize::MAX)?;
    let values = directive.args.clone();
    update(view, |conf, state| {
        if conf.ssl_alpn_set {
            return Err(directive.error("directive is duplicate"));
        }
        let mut protocols = Vec::new();
        for value in &values {
            let compiled = state.compile_value(value)?;
            if compiled.is_literal() && value.len() > 255 {
                return Err(directive.error("protocol too long"));
            }
            protocols.push(compiled);
        }
        conf.ssl_alpn = Some(protocols);
        conf.ssl_alpn_set = true;
        Ok(())
    })
}

fn handler_ssl_verify(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = parse_on_off(directive, &directive.args[0])?;
    update(view, |conf, _| {
        conf.ssl_verify = value;
        conf.configured.ssl_verify = true;
        Ok(())
    })
}

fn handler_ssl_verify_depth(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = parse_usize(directive, &directive.args[0])?;
    update(view, |conf, _| {
        conf.ssl_verify_depth = value;
        conf.configured.ssl_verify_depth = true;
        Ok(())
    })
}

fn handler_ssl_trusted_certificate(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let path = view.path(&directive.args[0]);
    if !path.is_file() {
        return Err(directive.error(format!(
            "cannot load upstream trusted certificate \"{}\"",
            directive.args[0]
        )));
    }
    update(view, |conf, _| {
        conf.ssl_trusted_certificate = Some(path.clone());
        Ok(())
    })
}

fn handler_ssl_crl(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let path = view.path(&directive.args[0]);
    if !path.is_file() {
        return Err(directive.error(format!(
            "cannot load upstream SSL CRL \"{}\"",
            directive.args[0]
        )));
    }
    update(view, |conf, _| {
        conf.ssl_crl = Some(path.clone());
        Ok(())
    })
}

fn handler_ssl_certificate(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = directive.args[0].clone();
    let base = view.base_dir.to_path_buf();
    update(view, |conf, state| {
        let compiled = state.compile_value(&value)?;
        if let Some(path) = compiled.literal()
            && !crate::core::value::resolve_path(&base, path).is_file()
        {
            return Err(directive.error(format!(
                "cannot load upstream certificate \"{path}\""
            )));
        }
        conf.ssl_certificate = Some(compiled);
        Ok(())
    })
}

fn handler_ssl_certificate_key(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = directive.args[0].clone();
    let base = view.base_dir.to_path_buf();
    update(view, |conf, state| {
        let compiled = state.compile_value(&value)?;
        if let Some(path) = compiled.literal()
            && !crate::core::value::resolve_path(&base, path).is_file()
        {
            return Err(directive.error(format!(
                "cannot load upstream certificate key \"{path}\""
            )));
        }
        conf.ssl_certificate_key = Some(compiled);
        Ok(())
    })
}

fn handler_ssl_certificate_cache(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args_range(1..=3)?;
    let mut max = 0_usize;
    let mut inactive = Duration::from_secs(10);
    let mut valid = Duration::from_secs(60);
    let mut off = false;
    for value in &directive.args {
        if let Some(rest) = value.strip_prefix("max=") {
            max = parse_usize(directive, rest)?;
            if max == 0 {
                return Err(directive.error(format!("invalid parameter \"{value}\"")));
            }
            continue;
        }
        if let Some(rest) = value.strip_prefix("inactive=") {
            inactive = parse_time(directive, rest)?;
            continue;
        }
        if let Some(rest) = value.strip_prefix("valid=") {
            valid = parse_time(directive, rest)?;
            continue;
        }
        if value == "off" {
            off = true;
            continue;
        }
        return Err(directive.error(format!("invalid parameter \"{value}\"")));
    }
    if !off && max == 0 {
        return Err(directive.error(
            "\"proxy_ssl_certificate_cache\" must have the \"max\" parameter",
        ));
    }
    update(view, |conf, _| {
        conf.ssl_certificate_cache = if off {
            None
        } else {
            Some((max, inactive, valid))
        };
        Ok(())
    })
}

fn handler_ssl_password_file(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let path = view.path(&directive.args[0]);
    if !path.is_file() {
        return Err(directive.error(format!(
            "cannot open password file \"{}\"",
            directive.args[0]
        )));
    }
    update(view, |conf, _| {
        conf.ssl_password_file = Some(path.clone());
        Ok(())
    })
}

fn handler_ssl_conf_command(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(2)?;
    Err(directive.error("is not supported on this platform"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_the_merge_function() {
        let conf = ProxySrvConf::default();
        assert_eq!(conf.connect_timeout, Duration::from_secs(60));
        assert_eq!(conf.timeout, Duration::from_secs(600));
        assert_eq!(conf.buffer_size, 16 * 1024);
        assert_eq!(conf.responses, i32::MAX as usize);
        assert!(conf.next_upstream);
        assert!(!conf.half_close);
        assert!(!conf.ssl_enable);
        assert!(conf.ssl_session_reuse);
        assert_eq!(conf.ssl_verify_depth, 1);
    }

    #[test]
    fn child_settings_win_over_the_stream_defaults() {
        let mut parent = ProxySrvConf::default();
        parent.timeout = Duration::from_secs(5);
        parent.buffer_size = 4096;
        let mut child = ProxySrvConf::default();
        child.timeout = Duration::from_secs(30);
        child.configured.timeout = true;
        child.merge_from(&parent);
        assert_eq!(child.timeout, Duration::from_secs(30));
        assert_eq!(child.buffer_size, 4096);
    }

    #[test]
    fn ports_are_detected() {
        assert!(has_port("127.0.0.1:9000"));
        assert!(has_port("[::1]:9000"));
        assert!(!has_port("backend"));
        assert!(has_port("unix:/tmp/a.sock"));
        assert!(!has_port("::1"));
    }

    #[test]
    fn directive_names_are_unique() {
        let specs = directives();
        let mut names: Vec<&str> = specs.iter().map(|spec| spec.name).collect();
        let count = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), count);
    }

    #[test]
    fn verify_requires_a_trusted_certificate() {
        let mut conf = ProxySrvConf::default();
        conf.ssl_enable = true;
        conf.ssl_verify = true;
        assert!(conf.validate().is_err());
        conf.ssl_trusted_certificate = Some(PathBuf::from("/tmp/ca.pem"));
        assert!(conf.validate().is_ok());
    }
}
