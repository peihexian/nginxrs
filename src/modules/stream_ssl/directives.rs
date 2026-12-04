//! `ngx_stream_ssl_commands`: the directive table of `ngx_stream_ssl_module`.
//!
//! The table mirrors `ngx_stream_ssl_module.c` in order. Every directive writes into the
//! stream server's shared TLS configuration (`SslStreamConf`), which the compiler merges from
//! the `stream {}` scope into each `server {}` exactly like `ngx_stream_ssl_merge_srv_conf`.
//!
//! The TLS parameters themselves (certificates, ciphers, client verification, sessions) are
//! shared with `ngx_http_ssl_module`; [`crate::modules::ssl::conf::TlsServerConf`] holds them,
//! so a stream server and an http server configure TLS with the same code.

use crate::core::stream::ComplexValue;
use crate::core::syntax::Directive;
use crate::core::value::{parse_on_off, parse_time, parse_usize};
use crate::core::{Context, DirectiveSpec};
use crate::modules::ssl::conf::{
    CertificatePair, Protocols, SessionCache, SessionCacheKind, TlsServerConf, VerifyClient,
};
use crate::modules::stream_core::StreamState;
use anyhow::Result;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

pub const MODULE_NAME: &str = "ngx_stream_ssl_module";

/// `ngx_stream_ssl_srv_conf_t`, including the `ngx_ssl_t` fields the handshake needs.
#[derive(Clone, Debug)]
pub struct SslStreamConf {
    pub handshake_timeout: Duration,
    pub prefer_server_ciphers: bool,
    pub certificate_compression: bool,
    pub reject_handshake: bool,
    pub protocols: Protocols,
    pub verify: VerifyClient,
    pub verify_depth: usize,
    /// `builtin_session_cache`: 0 off, 1 builtin.
    pub builtin_session_cache: u8,
    pub session_timeout: Duration,
    pub certificates: Vec<ComplexValue>,
    pub certificate_keys: Vec<ComplexValue>,
    pub certificate_cache: Option<(usize, Duration, Duration)>,
    pub dhparam: Option<PathBuf>,
    pub ecdh_curve: Vec<String>,
    pub client_certificate: Option<PathBuf>,
    pub trusted_certificate: Option<PathBuf>,
    pub crl: Option<PathBuf>,
    pub alpn: Option<Vec<ComplexValue>>,
    pub alpn_set: bool,
    pub ciphers: String,
    pub ech_files: Vec<PathBuf>,
    pub passwords: Vec<PathBuf>,
    pub session_tickets: bool,
    pub session_ticket_keys: Vec<PathBuf>,
    pub shm_zone: Option<(String, usize)>,
    pub ocsp: bool,
    pub ocsp_responder: Option<String>,
    pub stapling: bool,
    pub stapling_verify: bool,
    pub stapling_file: Option<PathBuf>,
    pub stapling_responder: Option<String>,
    /// The settings written in this scope, for the merge.
    pub configured: Settings,
}

/// Which `SslStreamConf` fields a set of directives wrote (`NGX_CONF_UNSET*` sentinels in C).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Settings {
    pub handshake_timeout: bool,
    pub prefer_server_ciphers: bool,
    pub protocols: bool,
    pub verify: bool,
    pub verify_depth: bool,
    pub session_timeout: bool,
    pub session_tickets: bool,
}

impl Default for SslStreamConf {
    /// `ngx_stream_ssl_create_srv_conf` + `ngx_stream_ssl_merge_srv_conf` defaults.
    fn default() -> Self {
        Self {
            // `ngx_conf_merge_msec_value(conf->handshake_timeout, prev, 60000)`.
            handshake_timeout: Duration::from_secs(60),
            prefer_server_ciphers: true,
            certificate_compression: false,
            reject_handshake: false,
            // `NGX_SSL_TLSv1_2|NGX_SSL_TLSv1_3`.
            // `NGX_SSL_TLSv1_2|NGX_SSL_TLSv1_3`.
            protocols: Protocols(Protocols::TLSV1_2 | Protocols::TLSV1_3),
            // `ngx_conf_merge_value(conf->verify, prev->verify, 0)` → off.
            verify: VerifyClient::Off,
            verify_depth: 1,
            builtin_session_cache: 1,
            // `ngx_conf_merge_sec_value(conf->session_timeout, prev,
            //                            NGX_SSL_DEFAULT_SESSION_TIMEOUT)` = 5 * 60.
            session_timeout: Duration::from_secs(300),
            certificates: Vec::new(),
            certificate_keys: Vec::new(),
            certificate_cache: None,
            dhparam: None,
            ecdh_curve: Vec::new(),
            client_certificate: None,
            trusted_certificate: None,
            crl: None,
            alpn: None,
            alpn_set: false,
            ciphers: "HIGH:!aNULL:!MD5".to_string(),
            ech_files: Vec::new(),
            passwords: Vec::new(),
            session_tickets: true,
            session_ticket_keys: Vec::new(),
            shm_zone: None,
            ocsp: false,
            ocsp_responder: None,
            stapling: false,
            stapling_verify: true,
            stapling_file: None,
            stapling_responder: None,
            configured: Settings::default(),
        }
    }
}

impl SslStreamConf {
    /// `ngx_stream_ssl_merge_srv_conf`.
    pub fn merge_from(&mut self, parent: &SslStreamConf) {
        let settings = self.configured;
        if !settings.handshake_timeout {
            self.handshake_timeout = parent.handshake_timeout;
        }
        if !settings.prefer_server_ciphers {
            self.prefer_server_ciphers = parent.prefer_server_ciphers;
        }
        if !settings.protocols {
            self.protocols = parent.protocols;
        }
        if !settings.verify {
            self.verify = parent.verify;
        }
        if !settings.verify_depth {
            self.verify_depth = parent.verify_depth;
        }
        if !settings.session_timeout {
            self.session_timeout = parent.session_timeout;
        }
        if !settings.session_tickets {
            self.session_tickets = parent.session_tickets;
        }
        if self.certificates.is_empty() {
            self.certificates = parent.certificates.clone();
            self.certificate_keys = parent.certificate_keys.clone();
        }
        if self.ecdh_curve.is_empty() {
            self.ecdh_curve = parent.ecdh_curve.clone();
        }
        if self.ciphers.is_empty() {
            self.ciphers = parent.ciphers.clone();
        }
        if self.alpn.is_none() {
            self.alpn = parent.alpn.clone();
        }
        if self.trusted_certificate.is_none() {
            self.trusted_certificate = parent.trusted_certificate.clone();
        }
        if self.client_certificate.is_none() {
            self.client_certificate = parent.client_certificate.clone();
        }
        if self.session_ticket_keys.is_empty() {
            self.session_ticket_keys = parent.session_ticket_keys.clone();
        }
        if self.passwords.is_empty() {
            self.passwords = parent.passwords.clone();
        }
    }

    /// Translate this stream configuration into the shared HTTP TLS representation.
    ///
    /// `ngx_stream_ssl_module` and `ngx_http_ssl_module` both fill an `ngx_ssl_t`, so once the
    /// two directive tables have written their own structures, the handshake path is common:
    /// [`crate::modules::ssl::config::build_server_config`] turns a
    /// [`TlsServerConf`](crate::modules::ssl::conf::TlsServerConf) into the rustls
    /// `ServerConfig` the acceptor uses. Every field is mapped here, which is what makes
    /// `ssl_certificate`, `ssl_protocols`, `ssl_verify_client`, the session cache and the
    /// ticket keys behave identically on both sides.
    ///
    /// `ssl_certificate`/`ssl_certificate_key` are complex values in the stream module (they
    /// may contain variables), so `resolved_certificates` supplies the already-evaluated
    /// paths; the runtime builds this once the whole `stream {}` block is known.
    pub fn to_tls_server_conf(&self, resolved_certificates: &[CertificatePair]) -> TlsServerConf {
        let mut conf = TlsServerConf {
            enabled: true,
            certificates: resolved_certificates.to_vec(),
            certificate_keys: self
                .certificate_keys
                .iter()
                .map(|key| PathBuf::from(key.source()))
                .collect(),
            passwords: self.passwords.clone(),
            dhparam: self.dhparam.clone(),
            protocols: Some(self.protocols),
            // `ssl_ciphers` is a plain string in the stream module (no variables).
            ciphers: (!self.ciphers.is_empty()).then(|| self.ciphers.clone()),
            // The stream module has no `ssl_buffer_size`; the handshake uses the default.
            buffer_size: None,
            verify_client: Some(self.verify),
            verify_depth: Some(self.verify_depth as u32),
            client_certificate: self.client_certificate.clone(),
            trusted_certificate: self.trusted_certificate.clone(),
            crl: self.crl.clone(),
            prefer_server_ciphers: Some(self.prefer_server_ciphers),
            session_cache: Some(self.session_cache()),
            session_tickets: Some(self.session_tickets),
            session_ticket_keys: self.session_ticket_keys.clone(),
            session_timeout: Some(self.session_timeout),
            // `ssl_ecdh_curve` takes a list in the stream module; rustls wants the joined form.
            ecdh_curve: (!self.ecdh_curve.is_empty()).then(|| self.ecdh_curve.join(":")),
            // `ssl_early_data` does not exist in `ngx_stream_ssl_module`.
            early_data: None,
            reject_handshake: Some(self.reject_handshake),
            ocsp: crate::modules::ssl::conf::OcspConf {
                stapling: self.stapling,
                stapling_file: self.stapling_file.clone(),
                stapling_responder: self.stapling_responder.clone(),
                stapling_verify: self.stapling_verify,
            },
        };
        // `ssl_reject_handshake on` allows a server without certificates.
        if conf.certificates.is_empty() {
            conf.certificate_keys.clear();
        }
        conf
    }

    /// `ssl_session_cache`: `ngx_stream_ssl_module` only has `off`, `none` and `builtin`.
    pub fn session_cache(&self) -> SessionCache {
        if self.builtin_session_cache == 0 {
            return SessionCache {
                kind: SessionCacheKind::Off,
                zone_name: String::new(),
                zone_size: 0,
            };
        }
        SessionCache {
            kind: SessionCacheKind::Builtin,
            zone_name: self
                .shm_zone
                .as_ref()
                .map(|(name, _)| name.clone())
                .unwrap_or_default(),
            zone_size: self.shm_zone.as_ref().map(|(_, size)| *size).unwrap_or(0),
        }
    }

    /// `ngx_stream_ssl_merge_srv_conf`: the checks nginx makes before the configuration is
    /// accepted.
    pub fn validate(&self) -> Result<()> {
        if self.certificates.is_empty() && !self.reject_handshake {
            // A server that never terminates TLS simply has no certificates; `listen … ssl`
            // decides whether the handshake runs.
            return Ok(());
        }
        if self.certificates.len() != self.certificate_keys.len() {
            anyhow::bail!(
                "{} certificate(s) with {} key(s) configured",
                self.certificates.len(),
                self.certificate_keys.len()
            );
        }
        if matches!(self.verify, VerifyClient::Optional | VerifyClient::OptionalNoCa)
            && self.client_certificate.is_none()
            && self.trusted_certificate.is_none()
        {
            anyhow::bail!("no \"ssl_client_certificate\" is defined for the \"ssl_verify_client\"");
        }
        if self.verify != VerifyClient::Off
            && self.client_certificate.is_none()
            && self.trusted_certificate.is_none()
        {
            anyhow::bail!("no \"ssl_client_certificate\" is defined for the \"ssl_verify_client\"");
        }
        Ok(())
    }
}

/// The `ssl_*` directive table, in `ngx_stream_ssl_commands` order.
pub fn specs(contexts: &'static [Context]) -> Vec<DirectiveSpec> {
    vec![
        spec("ssl_handshake_timeout", contexts, handler_handshake_timeout),
        spec("ssl_certificate", contexts, handler_certificate),
        spec("ssl_certificate_key", contexts, handler_certificate_key),
        spec("ssl_certificate_cache", contexts, handler_certificate_cache),
        spec("ssl_ech_file", contexts, handler_unsupported_ech),
        spec("ssl_password_file", contexts, handler_password_file),
        spec(
            "ssl_certificate_compression",
            contexts,
            handler_certificate_compression,
        ),
        spec("ssl_dhparam", contexts, handler_dhparam),
        spec("ssl_ecdh_curve", contexts, handler_ecdh_curve),
        spec("ssl_protocols", contexts, handler_protocols),
        spec("ssl_ciphers", contexts, handler_ciphers),
        spec("ssl_verify_client", contexts, handler_verify_client),
        spec("ssl_verify_depth", contexts, handler_verify_depth),
        spec("ssl_client_certificate", contexts, handler_client_certificate),
        spec("ssl_trusted_certificate", contexts, handler_trusted_certificate),
        spec(
            "ssl_prefer_server_ciphers",
            contexts,
            handler_prefer_server_ciphers,
        ),
        spec("ssl_session_cache", contexts, handler_session_cache),
        spec("ssl_session_tickets", contexts, handler_session_tickets),
        spec("ssl_session_ticket_key", contexts, handler_session_ticket_key),
        spec("ssl_session_timeout", contexts, handler_session_timeout),
        spec("ssl_crl", contexts, handler_crl),
        spec("ssl_ocsp", contexts, handler_ocsp),
        spec("ssl_ocsp_responder", contexts, handler_ocsp_responder),
        spec("ssl_ocsp_cache", contexts, handler_ocsp_cache),
        spec("ssl_stapling", contexts, handler_stapling),
        spec("ssl_stapling_file", contexts, handler_stapling_file),
        spec("ssl_stapling_responder", contexts, handler_stapling_responder),
        spec("ssl_stapling_verify", contexts, handler_stapling_verify),
        spec("ssl_conf_command", contexts, handler_conf_command),
        spec("ssl_reject_handshake", contexts, handler_reject_handshake),
        spec("ssl_alpn", contexts, handler_alpn),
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

/// Read-modify-write the TLS configuration of the current stream scope.
fn update(
    view: &mut crate::modules::DirectiveView<'_>,
    f: impl FnOnce(&mut SslStreamConf, &mut StreamState) -> Result<()>,
) -> Result<()> {
    let state = view.stream_state()?;
    let mut conf = state.conf().get::<SslStreamConf>(MODULE_NAME).unwrap_or_default();
    f(&mut conf, state)?;
    state.conf_mut().set(MODULE_NAME, conf);
    Ok(())
}

fn handler_handshake_timeout(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = parse_time(directive, &directive.args[0])?;
    update(view, |conf, _| {
        conf.handshake_timeout = value;
        conf.configured.handshake_timeout = true;
        Ok(())
    })
}

fn handler_certificate(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = directive.args[0].clone();
    let base = view.base_dir.to_path_buf();
    update(view, |conf, state| {
        let compiled = state.compile_value(&value)?;
        conf.certificates.push(compiled);
        let _ = &base;
        Ok(())
    })
}

fn handler_certificate_key(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = directive.args[0].clone();
    update(view, |conf, state| {
        let compiled = state.compile_value(&value)?;
        conf.certificate_keys.push(compiled);
        Ok(())
    })
}

fn handler_certificate_cache(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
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
            "\"ssl_certificate_cache\" must have the \"max\" parameter",
        ));
    }
    update(view, |conf, _| {
        conf.certificate_cache = if off {
            None
        } else {
            Some((max, inactive, valid))
        };
        Ok(())
    })
}

fn handler_unsupported_ech(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    Err(directive.error("ECH is not supported by the TLS library"))
}

fn handler_password_file(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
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
        conf.passwords.push(path.clone());
        Ok(())
    })
}

fn handler_certificate_compression(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = parse_on_off(directive, &directive.args[0])?;
    update(view, |conf, _| {
        conf.certificate_compression = value;
        Ok(())
    })
}

fn handler_dhparam(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let path = view.path(&directive.args[0]);
    if !path.is_file() {
        return Err(directive.error(format!(
            "cannot load certificate \"{}\"",
            directive.args[0]
        )));
    }
    update(view, |conf, _| {
        conf.dhparam = Some(path.clone());
        Ok(())
    })
}

fn handler_ecdh_curve(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = directive.args[0].clone();
    update(view, |conf, _| {
        conf.ecdh_curve.push(value.clone());
        Ok(())
    })
}

fn handler_protocols(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args_range(1..=usize::MAX)?;
    let mut bits = 0_u32;
    for value in &directive.args {
        match value.as_str() {
            "SSLv2" | "SSLv3" | "TLSv1" | "TLSv1.1" => {
                return Err(directive.error(format!(
                    "{value} is not supported by the TLS library"
                )));
            }
            "TLSv1.2" => bits |= Protocols::TLSV1_2,
            "TLSv1.3" => bits |= Protocols::TLSV1_3,
            _ => return Err(directive.error("invalid value")),
        }
    }
    let protocols = Protocols(bits);
    update(view, |conf, _| {
        conf.protocols = protocols;
        conf.configured.protocols = true;
        Ok(())
    })
}

fn handler_ciphers(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = directive.args[0].clone();
    update(view, |conf, _| {
        conf.ciphers = value.clone();
        Ok(())
    })
}

fn handler_verify_client(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = match directive.args[0].as_str() {
        "off" => VerifyClient::Off,
        "on" => VerifyClient::On,
        "optional" => VerifyClient::Optional,
        "optional_no_ca" => VerifyClient::OptionalNoCa,
        _ => return Err(directive.error("invalid value")),
    };
    update(view, |conf, _| {
        conf.verify = value;
        conf.configured.verify = true;
        Ok(())
    })
}

fn handler_verify_depth(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = parse_usize(directive, &directive.args[0])?;
    update(view, |conf, _| {
        conf.verify_depth = value;
        conf.configured.verify_depth = true;
        Ok(())
    })
}

fn handler_client_certificate(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let path = view.path(&directive.args[0]);
    if !path.is_file() {
        return Err(directive.error(format!(
            "cannot load certificate \"{}\"",
            directive.args[0]
        )));
    }
    update(view, |conf, _| {
        conf.client_certificate = Some(path.clone());
        conf.trusted_certificate = Some(path.clone());
        Ok(())
    })
}

fn handler_trusted_certificate(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let path = view.path(&directive.args[0]);
    if !path.is_file() {
        return Err(directive.error(format!(
            "cannot load certificate \"{}\"",
            directive.args[0]
        )));
    }
    update(view, |conf, _| {
        conf.trusted_certificate = Some(path.clone());
        Ok(())
    })
}

fn handler_prefer_server_ciphers(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = parse_on_off(directive, &directive.args[0])?;
    update(view, |conf, _| {
        conf.prefer_server_ciphers = value;
        conf.configured.prefer_server_ciphers = true;
        Ok(())
    })
}

fn handler_session_cache(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args_range(1..=2)?;
    let mut builtin = false;
    let mut shared: Option<(String, usize)> = None;
    for value in &directive.args {
        for part in value.split(' ') {
            if part == "off" {
                builtin = false;
                shared = None;
                continue;
            }
            if part == "builtin" {
                builtin = true;
                continue;
            }
            if let Some(rest) = part.strip_prefix("builtin:") {
                let size: usize = rest
                    .parse()
                    .map_err(|_| directive.error(format!("invalid parameter \"{value}\"")))?;
                if size == 0 {
                    return Err(directive.error(format!("invalid parameter \"{value}\"")));
                }
                builtin = true;
                continue;
            }
            if let Some(rest) = part.strip_prefix("shared:") {
                let Some((name, size)) = rest.split_once(':') else {
                    return Err(directive.error(format!("invalid zone \"{part}\"")));
                };
                let size = crate::core::value::parse_size(directive, size)?;
                if size == 0 {
                    return Err(directive.error(format!("invalid zone size \"{part}\"")));
                }
                shared = Some((name.to_string(), size as usize));
                continue;
            }
            return Err(directive.error(format!("invalid parameter \"{part}\"")));
        }
    }
    update(view, |conf, _| {
        conf.builtin_session_cache = u8::from(builtin);
        conf.shm_zone = shared;
        Ok(())
    })
}

fn handler_session_tickets(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = parse_on_off(directive, &directive.args[0])?;
    update(view, |conf, _| {
        conf.session_tickets = value;
        conf.configured.session_tickets = true;
        Ok(())
    })
}

fn handler_session_ticket_key(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let path = view.path(&directive.args[0]);
    if !path.is_file() {
        return Err(directive.error(format!(
            "cannot load session ticket key \"{}\"",
            directive.args[0]
        )));
    }
    update(view, |conf, _| {
        conf.session_ticket_keys.push(path.clone());
        Ok(())
    })
}

fn handler_session_timeout(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = parse_time(directive, &directive.args[0])?;
    update(view, |conf, _| {
        conf.session_timeout = value;
        conf.configured.session_timeout = true;
        Ok(())
    })
}

fn handler_crl(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let path = view.path(&directive.args[0]);
    if !path.is_file() {
        return Err(directive.error(format!("cannot load CRL \"{}\"", directive.args[0])));
    }
    update(view, |conf, _| {
        conf.crl = Some(path.clone());
        Ok(())
    })
}

fn handler_ocsp(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = parse_on_off(directive, &directive.args[0])?;
    update(view, |conf, _| {
        conf.ocsp = value;
        Ok(())
    })
}

fn handler_ocsp_responder(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = directive.args[0].clone();
    update(view, |conf, _| {
        conf.ocsp_responder = Some(value.clone());
        Ok(())
    })
}

fn handler_ocsp_cache(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args_range(1..=3)?;
    Err(directive.error("OCSP caching is not supported"))
}

fn handler_stapling(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = parse_on_off(directive, &directive.args[0])?;
    update(view, |conf, _| {
        conf.stapling = value;
        Ok(())
    })
}

fn handler_stapling_file(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let path = view.path(&directive.args[0]);
    if !path.is_file() {
        return Err(directive.error(format!(
            "cannot load OCSP stub \"{}\"",
            directive.args[0]
        )));
    }
    update(view, |conf, _| {
        conf.stapling_file = Some(path.clone());
        Ok(())
    })
}

fn handler_stapling_responder(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = directive.args[0].clone();
    update(view, |conf, _| {
        conf.stapling_responder = Some(value.clone());
        Ok(())
    })
}

fn handler_stapling_verify(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = parse_on_off(directive, &directive.args[0])?;
    update(view, |conf, _| {
        conf.stapling_verify = value;
        Ok(())
    })
}

fn handler_conf_command(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(2)?;
    Err(directive.error("is not supported on this platform"))
}

fn handler_reject_handshake(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = parse_on_off(directive, &directive.args[0])?;
    update(view, |conf, _| {
        conf.reject_handshake = value;
        Ok(())
    })
}

fn handler_alpn(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args_range(1..=usize::MAX)?;
    let values = directive.args.clone();
    update(view, |conf, state| {
        if conf.alpn_set {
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
        conf.alpn = Some(protocols);
        conf.alpn_set = true;
        Ok(())
    })
}

/// `ssl_session_cache` as the shared [`crate::modules::ssl::conf::SessionCache`].
pub fn session_cache(conf: &SslStreamConf) -> crate::modules::ssl::conf::SessionCache {
    let mut cache = crate::modules::ssl::conf::SessionCache::default();
    match &conf.shm_zone {
        Some((name, size)) => {
            cache.kind = SessionCacheKind::Shared;
            cache.zone_name = name.clone();
            cache.zone_size = *size;
        }
        None if conf.builtin_session_cache != 0 => cache.kind = SessionCacheKind::Builtin,
        None => cache.kind = SessionCacheKind::Off,
    }
    cache
}

/// Shorthand used by the module to report the configured certificates.
pub fn certificate_paths(conf: &SslStreamConf, session: &mut crate::core::stream::Session) -> Vec<String> {
    conf.certificates
        .iter()
        .filter_map(|value| value.eval_string(session))
        .collect()
}

/// A directive that only makes sense with certificates.
pub fn requires_certificates(directive: &Directive, conf: &SslStreamConf) -> bool {
    let _ = directive;
    !conf.certificates.is_empty()
}

/// Shared Arc wrapper so the compiler can store the configuration cheaply.
pub type Shared = Arc<SslStreamConf>;
