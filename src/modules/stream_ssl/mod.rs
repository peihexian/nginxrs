//! `ngx_stream_ssl_module`: terminate TLS for a `listen … ssl` stream server.
//!
//! The public directives and the rustls configuration are shared with
//! `ngx_http_ssl_module` (see [`crate::modules::ssl`]); this module wires them into the
//! stream runtime:
//!
//! * `ssl_certificate` and friends create a per-server [`rustls::ServerConfig`], built once
//!   the whole `stream {}` block has been parsed (`ngx_stream_ssl_merge_srv_conf`);
//! * the listener performs the handshake before the phases run, exactly where
//!   `ngx_stream_ssl_handshake` sits in `NGX_STREAM_SSL_PHASE`;
//! * the SNI name then selects the virtual server (`ngx_stream_ssl_servername`) and feeds
//!   `$ssl_server_name`, `$ssl_protocol`, `$ssl_cipher`, `$ssl_alpn_protocol`.
//!
//! `ssl_reject_handshake on` answers with `unrecognized_name` instead of a certificate, the
//! same behaviour as `ngx_stream_ssl_servername`.

use crate::core::stream::session::TlsFacts;
use crate::core::stream::{SessionOutcome, TlsFacts as Facts};
use crate::core::tls::DownstreamTls;
use crate::modules::ssl::conf::{CertificatePair, TlsServerConf};
use crate::modules::stream_core::compiler::StreamConfig;
use crate::modules::stream_core::runtime::Transport;
pub mod directives;

use anyhow::{Context as _, Result};
use std::sync::Arc;

pub const MODULE_NAME: &str = "ngx_stream_ssl_module";

/// `ngx_stream_ssl_module`.
pub struct StreamSslModule;

impl crate::core::Module for StreamSslModule {
    fn name(&self) -> &'static str {
        MODULE_NAME
    }

    fn kind(&self) -> crate::core::ModuleKind {
        crate::core::ModuleKind::Stream
    }

    fn directives(&self) -> Vec<crate::core::DirectiveSpec> {
        // `listen ... ssl` plus the shared `ssl_*` directives of `ngx_stream_ssl_module`.
        let contexts: &'static [crate::core::Context] = &[
            crate::core::Context::Stream,
            crate::core::Context::StreamServer,
        ];
        crate::modules::stream_ssl::directives::specs(contexts)
    }


}

/// Downstream TLS for the stream listeners (`ngx_stream_ssl_srv_conf_t` after merge).
pub struct StreamTls {
    /// One rustls configuration per `server {}` that has certificates.
    servers: std::collections::HashMap<usize, Arc<rustls::ServerConfig>>,
    /// The session caches shared with every listener.
    caches: crate::modules::ssl::sessions::SharedCaches,
    provider: Arc<rustls::crypto::CryptoProvider>,
    /// How long the handshake may take (`ssl_handshake_timeout`).
    handshake_timeout: std::time::Duration,
    /// The `server {}` index of every compiled server, for SNI selection.
    server_indices: Vec<usize>,
    /// SNI routing table per server index.
    names: std::collections::HashMap<usize, Vec<String>>,
    /// `ssl_reject_handshake on` per server index.
    reject: std::collections::HashMap<usize, bool>,
    /// `ssl_alpn` per server index, in configuration order.
    alpn: std::collections::HashMap<usize, Vec<Vec<u8>>>,
    /// The `default_server` of each listener address, by `host:port` (`stport->addrs`).
    defaults: std::collections::HashMap<String, usize>,
    /// TLS handshake counters (`$ssl_*` reporting).
    pub stats: Arc<TlsStats>,
}

/// Counters kept for TLS reporting (`stub_status`-style).
#[derive(Debug, Default)]
pub struct TlsStats {
    pub handshakes: std::sync::atomic::AtomicU64,
    pub handshake_failures: std::sync::atomic::AtomicU64,
    pub reused_sessions: std::sync::atomic::AtomicU64,
}

impl TlsStats {
    fn note(&self, facts: &Facts) {
        use std::sync::atomic::Ordering;
        self.handshakes.fetch_add(1, Ordering::Relaxed);
        if facts.session_reused {
            self.reused_sessions.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn note_failure(&self) {
        use std::sync::atomic::Ordering;
        self.handshake_failures.fetch_add(1, Ordering::Relaxed);
    }
}

impl StreamTls {
    /// `ngx_stream_ssl_init_connection`: perform the handshake for an accepted connection.
    ///
    /// Mirrors `ngx_stream_ssl_handshake`: the ClientHello is read once, the SNI name selects
    /// the virtual server (`ngx_stream_ssl_servername`), and the rest of the handshake runs
    /// with that server's configuration. Returns the TLS transport plus the facts the
    /// `$ssl_*` variables read.
    pub async fn accept(
        &self,
        transport: Transport,
        address: &str,
        default_server: usize,
    ) -> Result<(Transport, TlsFacts), SessionOutcome> {
        let Transport::Tcp(stream) = transport else {
            // Already TLS: nothing to do (`ngx_stream_ssl_handler` runs once).
            return Err(SessionOutcome::InternalServerError);
        };
        let deadline = self.handshake_timeout;
        // The handshake needs `pingora_core::protocols::Stream`, which `DownstreamTls`
        // wraps; `From<tokio::net::TcpStream>` is the bridge the HTTP side uses too.
        let addresses = (stream.peer_addr().ok(), stream.local_addr().ok());
        let stream: pingora_core::protocols::Stream =
            Box::new(pingora_core::protocols::l4::stream::Stream::from(stream));
        let acceptor = tokio_rustls::LazyConfigAcceptor::new(
            rustls::server::Acceptor::default(),
            stream,
        );
        let start = match tokio::time::timeout(deadline, acceptor).await {
            Ok(Ok(start)) => start,
            Ok(Err(error)) => {
                self.stats.note_failure();
                log::info!("stream ssl handshake failed: {error}");
                return Err(SessionOutcome::Ok);
            }
            Err(_) => {
                self.stats.note_failure();
                log::info!("stream ssl handshake timed out");
                return Err(SessionOutcome::Ok);
            }
        };
        let sni = start.client_hello().server_name().map(str::to_string);
        // `ngx_stream_ssl_servername`: the SNI name re-selects the server, which is what lets
        // one port serve many certificates.
        let index = self.select(sni.as_deref(), address, default_server);
        if self.reject.get(&index).copied().unwrap_or(false) {
            self.stats.note_failure();
            log::info!("stream ssl: reject handshake for server {index}");
            return Err(SessionOutcome::Ok);
        }
        let Some(config) = self.servers.get(&index).cloned() else {
            self.stats.note_failure();
            log::error!("stream ssl: server {index} has no TLS configuration");
            return Err(SessionOutcome::InternalServerError);
        };
        let stream = match tokio::time::timeout(deadline, start.into_stream(config)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => {
                self.stats.note_failure();
                log::info!("stream ssl handshake failed: {error}");
                return Err(SessionOutcome::Ok);
            }
            Err(_) => {
                self.stats.note_failure();
                log::info!("stream ssl handshake timed out");
                return Err(SessionOutcome::Ok);
            }
        };
        let facts = facts(&stream, sni);
        self.stats.note(&facts);
        let tls = DownstreamTls::from_parts(stream, &facts, index, addresses);
        Ok((Transport::Tls(Box::new(tls)), facts))
    }

    /// `ngx_stream_ssl_servername`: pick the server for this SNI name.
    fn select(&self, sni: Option<&str>, address: &str, default_server: usize) -> usize {
        let Some(sni) = sni.filter(|sni| !sni.is_empty()) else {
            // No SNI: the `default_server` of the address answers (`ngx_stream_ssl_servername`).
            return self
                .defaults
                .get(address)
                .copied()
                .unwrap_or(default_server);
        };
        let host = crate::modules::http_core::normalize_host(sni);
        let mut best: Option<(usize, usize)> = None;
        for index in &self.server_indices {
            let Some(names) = self.names.get(index) else {
                continue;
            };
            if !crate::modules::http_core::server_matches_names(names, &host) {
                continue;
            }
            let specificity = names
                .iter()
                .map(|name| crate::modules::http_core::server_name_specificity(name, &host))
                .max()
                .unwrap_or(0);
            if best.is_none_or(|(current, _)| specificity > current) {
                best = Some((specificity, *index));
            }
        }
        match best {
            Some((_, index)) if self.servers.contains_key(&index) => index,
            _ => {
                // Fall back to the `default_server` of the address, then to the first server
                // that actually has a certificate (`ngx_stream_ssl_servername` does the same).
                if self.servers.contains_key(&default_server) {
                    return default_server;
                }
                let _ = address;
                self.servers
                    .keys()
                    .copied()
                    .min()
                    .unwrap_or(default_server)
            }
        }
    }

    /// `ssl_handshake_timeout` of the server that will answer.
    pub fn handshake_timeout(&self) -> std::time::Duration {
        self.handshake_timeout
    }

    /// `$ssl_alpn_protocol` candidates of one server.
    pub fn alpn(&self, index: usize) -> &[Vec<u8>] {
        self.alpn.get(&index).map(Vec::as_slice).unwrap_or(&[])
    }

    /// The provider every configuration shares.
    pub fn provider(&self) -> &Arc<rustls::crypto::CryptoProvider> {
        &self.provider
    }

    /// The session caches, for `ssl_session_cache` reporting.
    pub fn caches(&self) -> &crate::modules::ssl::sessions::SharedCaches {
        &self.caches
    }
}

impl std::fmt::Debug for StreamTls {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StreamTls")
            .field("servers", &self.servers.len())
            .field("handshake_timeout", &self.handshake_timeout)
            .finish()
    }
}

/// `ngx_ssl_get_protocol_name`: rustls' `ProtocolVersion` in nginx's spelling.
fn protocol_name(version: rustls::ProtocolVersion) -> &'static str {
    match version {
        rustls::ProtocolVersion::SSLv2 => "SSLv2",
        rustls::ProtocolVersion::SSLv3 => "SSLv3",
        rustls::ProtocolVersion::TLSv1_0 => "TLSv1",
        rustls::ProtocolVersion::TLSv1_1 => "TLSv1.1",
        rustls::ProtocolVersion::TLSv1_2 => "TLSv1.2",
        rustls::ProtocolVersion::TLSv1_3 => "TLSv1.3",
        _ => "unknown",
    }
}

/// `ngx_ssl_get_cipher_name`: the OpenSSL spelling of a negotiated suite.
///
/// `SSL_CIPHER_get_name` returns names like `ECDHE-RSA-AES128-GCM-SHA256`, while rustls
/// exposes the IANA `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` form; the table below is the
/// subset rustls can negotiate, which is also what `ssl_ciphers` selects from.
fn cipher_name(suite: rustls::CipherSuite) -> &'static str {
    match suite {
        rustls::CipherSuite::TLS13_AES_128_GCM_SHA256 => "TLS_AES_128_GCM_SHA256",
        rustls::CipherSuite::TLS13_AES_256_GCM_SHA384 => "TLS_AES_256_GCM_SHA384",
        rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => "TLS_CHACHA20_POLY1305_SHA256",
        rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 => {
            "ECDHE-ECDSA-AES128-GCM-SHA256"
        }
        rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 => {
            "ECDHE-ECDSA-AES256-GCM-SHA384"
        }
        rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 => {
            "ECDHE-ECDSA-CHACHA20-POLY1305"
        }
        rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 => {
            "ECDHE-RSA-AES128-GCM-SHA256"
        }
        rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 => {
            "ECDHE-RSA-AES256-GCM-SHA384"
        }
        rustls::CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 => {
            "ECDHE-RSA-CHACHA20-POLY1305"
        }
        other => other.as_str().unwrap_or("unknown"),
    }
}

/// Capture the `$ssl_*` facts from a completed handshake (`ngx_stream_ssl_variable`).
fn facts(
    stream: &tokio_rustls::server::TlsStream<pingora_core::protocols::Stream>,
    sni: Option<String>,
) -> TlsFacts {
    let (_io, session) = stream.get_ref();
    // `ngx_ssl_get_protocol_name`: nginx spells the versions `TLSv1.2`/`TLSv1.3`, while
    // rustls' `ProtocolVersion::as_str` returns `TLSv1_2`/`TLSv1_3`.
    let protocol = session
        .protocol_version()
        .map(protocol_name)
        .map(str::to_string);
    // `ngx_ssl_get_cipher_name`: OpenSSL names (`ECDHE-RSA-AES128-GCM-SHA256`), while rustls
    // reports the IANA names (`TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`).
    let cipher = session
        .negotiated_cipher_suite()
        .map(|suite| cipher_name(suite.suite()))        .map(str::to_string);
    let alpn = session
        .alpn_protocol()
        .map(|protocol| String::from_utf8_lossy(protocol).to_string());
    let client_chain: Vec<Vec<u8>> = session
        .peer_certificates()
        .map(|certs| certs.iter().map(|cert| cert.as_ref().to_vec()).collect())
        .unwrap_or_default();
    TlsFacts {
        protocol,
        cipher,
        server_name: sni,
        alpn,
        session_reused: matches!(
            session.handshake_kind(),
            Some(rustls::HandshakeKind::Resumed)
        ),
        client_presented: !client_chain.is_empty(),
        client_chain,
        server_index: 0,
    }
}

/// Build the TLS runtime from the compiled `stream {}` (`ngx_stream_ssl_init`).
///
/// Returns `None` when no `server {}` both listens with `ssl` and has certificates, so a
/// configuration without TLS costs nothing.
pub fn build(config: &StreamConfig) -> Result<Option<StreamTls>> {
    let provider = crate::modules::ssl::config::provider();
    let caches = crate::modules::ssl::sessions::SharedCaches::default();
    let mut servers = std::collections::HashMap::new();
    let mut server_indices = Vec::new();
    let mut names = std::collections::HashMap::new();
    let mut reject = std::collections::HashMap::new();
    let mut alpn = std::collections::HashMap::new();
    let mut defaults = std::collections::HashMap::new();
    let mut handshake_timeout = std::time::Duration::from_secs(60);
    for (position, server) in config.servers.iter().enumerate() {
        // Only a `listen … ssl` address terminates TLS (`ngx_stream_ssl_handler`).
        let ssl_listens: Vec<_> = server
            .listens
            .iter()
            .filter(|listen| listen.ssl)
            .collect();
        if ssl_listens.is_empty() {
            continue;
        }
        let Some(conf) = server
            .conf
            .get::<directives::SslStreamConf>(MODULE_NAME)
        else {
            continue;
        };
        handshake_timeout = conf.handshake_timeout;
        // `ngx_stream_ssl_merge_srv_conf` accepts a server without certificates only when it
        // rejects the handshake, so there is nothing to build for the others.
        let resolved = resolve_certificates(&conf)?;
        if resolved.is_empty() && !conf.reject_handshake {
            continue;
        }
        server_indices.push(position);
        // `server_name` of this server, as plain strings for the SNI match.
        names.insert(
            position,
            server
                .core
                .server_names
                .iter()
                .map(|name| name.name.clone())
                .collect(),
        );
        reject.insert(position, conf.reject_handshake);
        alpn.insert(position, resolved_alpn(&conf));
        for listen in &ssl_listens {
            if listen.default_server {
                defaults.insert(listen.address.to_string(), position);
            }
        }
        if resolved.is_empty() {
            continue;
        }
        let tls_conf: TlsServerConf = conf.to_tls_server_conf(&resolved);
        let resolver = Arc::new(
            crate::modules::ssl::certificates::load_resolver(&tls_conf, &provider)
                .with_context(|| {
                    format!("cannot load the certificates of stream server {position}")
                })?,
        );
        let server_config = crate::modules::ssl::config::build_server_config(
            &tls_conf,
            resolver,
            &caches,
            &provider,
            // `ngx_stream_ssl_module` has no HTTP/2: ALPN is whatever `ssl_alpn` lists.
            false,
        )
        .with_context(|| {
            format!("cannot build the TLS configuration of stream server {position}")
        })?;
        servers.insert(position, server_config);
    }
    if server_indices.is_empty() {
        return Ok(None);
    }
    Ok(Some(StreamTls {
        servers,
        caches,
        provider,
        handshake_timeout,
        server_indices,
        names,
        reject,
        alpn,
        defaults,
        stats: Arc::new(TlsStats::default()),
    }))
}

/// Evaluate `ssl_certificate`/`ssl_certificate_key` pairs.
///
/// The stream module allows variables in these directives
/// (`ngx_stream_ssl_certificate`), so the paths are resolved when the configuration is
/// compiled; a variable that does not resolve at that point is an error, as in nginx.
fn resolve_certificates(conf: &directives::SslStreamConf) -> Result<Vec<CertificatePair>> {
    let mut pairs = Vec::new();
    for (position, certificate) in conf.certificates.iter().enumerate() {
        let Some(path) = certificate.literal() else {
            anyhow::bail!(
                "ssl_certificate with variables cannot be resolved at configuration time: {}",
                certificate.source()
            );
        };
        let key = conf
            .certificate_keys
            .get(position)
            .and_then(|key| key.literal())
            .map(std::path::PathBuf::from);
        pairs.push(CertificatePair {
            certificate: std::path::PathBuf::from(path),
            key,
            selectors: Vec::new(),
        });
    }
    Ok(pairs)
}

/// `ssl_alpn` as the byte strings rustls expects.
fn resolved_alpn(conf: &directives::SslStreamConf) -> Vec<Vec<u8>> {
    conf.alpn
        .as_ref()
        .map(|values| {
            values
                .iter()
                .filter_map(|value| value.literal().map(|text| text.as_bytes().to_vec()))
                .collect()
        })
        .unwrap_or_default()
}

/// Publish the `$ssl_*` variables the stream module adds (`ngx_stream_ssl_variables`).
pub fn register_variables(variables: &mut crate::core::stream::Variables) {
    use crate::modules::stream_ssl::variables as vars;
    for (name, provider) in vars::providers() {
        variables.add_provider(name, provider, true);
    }
}

/// `ngx_stream_ssl_variables`.
pub mod variables {
    use crate::core::stream::session::Session;
    use crate::core::stream::variables::{Provider, Value};

    /// `ngx_stream_ssl_variable` reads `s->connection->ssl->session`.
    fn facts(session: &Session) -> Option<&crate::core::stream::session::TlsFacts> {
        session.context.tls.as_ref()
    }

    /// `$ssl_protocol`.
    pub struct SslProtocol;
    pub static SSL_PROTOCOL: SslProtocol = SslProtocol;
    impl Provider for SslProtocol {
        fn get(&self, session: &mut Session, _: &str, _: usize) -> Option<Value> {
            facts(session).and_then(|facts| facts.protocol.clone()).map(Value::found)
        }
    }

    /// `$ssl_cipher`.
    pub struct SslCipher;
    pub static SSL_CIPHER: SslCipher = SslCipher;
    impl Provider for SslCipher {
        fn get(&self, session: &mut Session, _: &str, _: usize) -> Option<Value> {
            facts(session).and_then(|facts| facts.cipher.clone()).map(Value::found)
        }
    }

    /// `$ssl_server_name`.
    pub struct SslServerName;
    pub static SSL_SERVER_NAME: SslServerName = SslServerName;
    impl Provider for SslServerName {
        fn get(&self, session: &mut Session, _: &str, _: usize) -> Option<Value> {
            facts(session)
                .and_then(|facts| facts.server_name.clone())
                .map(Value::found)
        }
    }

    /// `$ssl_alpn_protocol`.
    pub struct SslAlpnProtocol;
    pub static SSL_ALPN_PROTOCOL: SslAlpnProtocol = SslAlpnProtocol;
    impl Provider for SslAlpnProtocol {
        fn get(&self, session: &mut Session, _: &str, _: usize) -> Option<Value> {
            facts(session).and_then(|facts| facts.alpn.clone()).map(Value::found)
        }
    }

    /// `$ssl_session_reused`.
    pub struct SslSessionReused;
    pub static SSL_SESSION_REUSED: SslSessionReused = SslSessionReused;
    impl Provider for SslSessionReused {
        fn get(&self, session: &mut Session, _: &str, _: usize) -> Option<Value> {
            let facts = facts(session)?;
            Some(Value::found(if facts.session_reused { "r" } else { "." }))
        }
    }

    /// `$ssl_early_data`: the stream module never accepts early data, so it is always empty.
    pub struct SslEarlyData;
    pub static SSL_EARLY_DATA: SslEarlyData = SslEarlyData;
    impl Provider for SslEarlyData {
        fn get(&self, _session: &mut Session, _: &str, _: usize) -> Option<Value> {
            None
        }
    }

    /// `$ssl_client_cert`, `$ssl_client_verify` and friends need a verified chain.
    pub struct SslClientVerify;
    pub static SSL_CLIENT_VERIFY: SslClientVerify = SslClientVerify;
    impl Provider for SslClientVerify {
        fn get(&self, session: &mut Session, _: &str, _: usize) -> Option<Value> {
            let facts = facts(session)?;
            // A completed handshake means the configured verifier accepted the chain
            // (`ngx_stream_ssl_client_certificate_variable` reports SUCCESS in that case).
            Some(Value::found(if facts.client_presented {
                "SUCCESS"
            } else {
                "NONE"
            }))
        }
    }

    /// The table `ngx_stream_ssl_variables` declares.
    pub fn providers() -> [(&'static str, &'static dyn Provider); 7] {
        [
            ("ssl_protocol", &SSL_PROTOCOL),
            ("ssl_cipher", &SSL_CIPHER),
            ("ssl_server_name", &SSL_SERVER_NAME),
            ("ssl_alpn_protocol", &SSL_ALPN_PROTOCOL),
            ("ssl_session_reused", &SSL_SESSION_REUSED),
            ("ssl_early_data", &SSL_EARLY_DATA),
            ("ssl_client_verify", &SSL_CLIENT_VERIFY),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_configuration_without_ssl_listeners_builds_nothing() {
        let config = crate::config::Config::parse_at(
            "stream { server { listen 127.0.0.1:19990; return \"x\"; } }",
            std::path::Path::new("."),
        )
        .expect("config compiles");
        let stream = config.stream.expect("stream section");
        assert!(build(&stream).expect("build").is_none());
    }

    #[test]
    fn an_ssl_listener_without_certificates_builds_nothing() {
        let config = crate::config::Config::parse_at(
            "stream { server { listen 127.0.0.1:19991 ssl; return \"x\"; } }",
            std::path::Path::new("."),
        )
        .expect("config compiles");
        let stream = config.stream.expect("stream section");
        assert!(build(&stream).expect("build").is_none());
    }

    #[test]
    fn the_session_cache_maps_to_the_shared_representation() {
        let mut conf = directives::SslStreamConf::default();
        conf.builtin_session_cache = 1;
        let cache = conf.session_cache();
        assert_eq!(cache.kind, crate::modules::ssl::conf::SessionCacheKind::Builtin);
        conf.builtin_session_cache = 0;
        assert_eq!(
            conf.session_cache().kind,
            crate::modules::ssl::conf::SessionCacheKind::Off
        );
    }

    #[test]
    fn a_stream_conf_converts_to_the_shared_tls_conf() {
        let mut conf = directives::SslStreamConf::default();
        conf.ciphers = "HIGH:!aNULL".to_string();
        conf.verify_depth = 3;
        conf.session_tickets = false;
        let tls = conf.to_tls_server_conf(&[]);
        assert_eq!(tls.ciphers.as_deref(), Some("HIGH:!aNULL"));
        assert_eq!(tls.verify_depth, Some(3));
        assert_eq!(tls.session_tickets, Some(false));
        assert!(tls.enabled);
        assert!(tls.certificates.is_empty());
        assert!(tls.certificate_keys.is_empty());
    }
}
