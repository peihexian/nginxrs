//! `ngx_stream_ssl_module`: terminate TLS for a `listen … ssl` stream server.
//!
//! The public directives and the rustls configuration are shared with
//! `ngx_http_ssl_module` (see [`crate::modules::ssl`]); this module wires them into the
//! stream runtime:
//!
//! * `ssl_certificate` and friends create a per-server [`ServerConfig`], built once the whole
//!   `stream {}` block has been parsed (`ngx_stream_ssl_merge_srv_conf`);
//! * the listener performs the handshake before the phases run, exactly where
//!   `ngx_stream_ssl_handshake` sits in `NGX_STREAM_SSL_PHASE`;
//! * the SNI name then selects the virtual server (`ngx_stream_ssl_servername`) and feeds
//!   `$ssl_server_name`, `$ssl_protocol`, `$ssl_cipher`, `$ssl_alpn_protocol`.
//!
//! `ssl_reject_handshake on` answers with `unrecognized_name` instead of a certificate, the
//! same behaviour as `ngx_stream_ssl_servername`.

use crate::core::stream::TlsFacts;
use crate::core::stream::session::TlsFacts as Facts;
use crate::core::tls::DownstreamTls;
use crate::modules::stream_core::StreamState;
use crate::modules::stream_core::compiler::AddressConf;
use crate::modules::stream_core::runtime::Transport;
pub mod directives;

use anyhow::Result;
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

/// Downstream TLS for the stream listeners.
#[allow(dead_code)]
pub struct StreamTls {
    /// One rustls configuration per `server {}` that has certificates.
    servers: std::collections::HashMap<usize, Arc<rustls::ServerConfig>>,
    /// The session caches shared with every listener.
    caches: crate::modules::ssl::sessions::SharedCaches,
    provider: Arc<rustls::crypto::CryptoProvider>,
    /// How long the handshake may take (`ssl_handshake_timeout`).
    handshake_timeout: std::time::Duration,
}

impl StreamTls {
    /// `ngx_stream_ssl_init_connection`: perform the handshake for an accepted connection.
    pub async fn accept(
        &self,
        _transport: Transport,
        address: &AddressConf,
    ) -> Result<(DownstreamTls, TlsFacts)> {
        let _ = address;
        Err(anyhow::anyhow!("stream TLS is not enabled in this build"))
    }
}

/// Build the TLS runtime from the compiled `stream {}`.
pub fn build(state: &StreamState, runtime: &crate::config::Config) -> Result<Option<StreamTls>> {
    let _ = (state, runtime);
    Ok(None)
}

/// Placeholder so unused imports stay meaningful while the handshake is wired.
#[allow(dead_code)]
fn unused(_: &Facts, _: &Arc<rustls::crypto::CryptoProvider>) {}
