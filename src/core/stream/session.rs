//! One stream session: the connection, the optional upstream peer and the variables.
//!
//! ```text
//! ngx_stream_init_connection          StreamListener::address_conf + Session::new
//!   └─ ngx_stream_core_run_phases     runtime::drive
//!        POST_ACCEPT                   realip
//!        PREACCESS                     limit_conn, set
//!        ACCESS                        access
//!        SSL                           (TLS is terminated before the phases start)
//!        PREREAD                       ssl_preread: peek, route by SNI
//!        CONTENT                       proxy_pass / return / pass
//!        LOG                           access_log
//! ```
//!
//! The session keeps its own copy of everything a phase needs, so a configuration reload
//! never invalidates a session already in flight.

use super::msec::Msec;
use super::variables::{Value, Variables};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// `sockaddr`/`socklen`: the printable address nginx caches in `c->addr_text`.
#[derive(Clone, Debug)]
pub struct Endpoint {
    pub address: SocketAddr,
    /// `c->addr_text`: the printable form without the port.
    pub text: String,
}

impl Endpoint {
    pub fn new(address: SocketAddr) -> Self {
        Self {
            address,
            text: address.ip().to_string(),
        }
    }

    /// `ngx_inet_set_port` on a parsed address (PROXY protocol source).
    pub fn from_ip(ip: IpAddr, port: u16) -> Self {
        Self::new(SocketAddr::new(ip, port))
    }
}

/// `ngx_proxy_protocol_t`: what a PROXY protocol header carried.
#[derive(Clone, Debug, Default)]
pub struct ProxyProtocol {
    pub src_addr: Option<Endpoint>,
    pub dst_addr: Option<Endpoint>,
    /// `TLV` values (`proxy_protocol_tlv_`).
    pub tlvs: Vec<(u8, Vec<u8>)>,
    /// The `SSL` TLV's verification bit (`ngx_proxy_protocol_get_tlv`).
    pub ssl_verified: Option<bool>,
}

/// Transport type of the accepted socket (`c->type`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListenerProtocol {
    /// `SOCK_STREAM`, or TLS over it (`listen … ssl`).
    Tcp,
    /// `SOCK_DGRAM` (`listen … udp`).
    Udp,
}

/// `c->ssl`: the facts a terminated downstream TLS session exposes.
#[derive(Clone, Debug, Default)]
pub struct TlsFacts {
    pub protocol: Option<String>,
    pub cipher: Option<String>,
    pub server_name: Option<String>,
    pub alpn: Option<String>,
    pub session_reused: bool,
    pub client_presented: bool,
    pub client_chain: Vec<Vec<u8>>,
    /// Index of the TLS virtual server whose certificate answered.
    pub server_index: usize,
}

/// `ngx_stream_upstream_state_t`.
#[derive(Clone, Debug, Default)]
pub struct UpstreamState {
    pub peer: Option<String>,
    /// `(ngx_msec_t) -1` until the attempt finishes.
    pub response_time: Msec,
    pub connect_time: Msec,
    pub first_byte_time: Msec,
    pub bytes_sent: u64,
    pub bytes_received: u64,
}

/// Why a session ended, mapped onto the `$status` values nginx reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionOutcome {
    /// `NGX_STREAM_OK` (200): the connection closed normally.
    Ok,
    /// `NGX_STREAM_BAD_REQUEST` (400).
    BadRequest,
    /// `NGX_STREAM_FORBIDDEN` (403).
    Forbidden,
    /// `NGX_STREAM_INTERNAL_SERVER_ERROR` (500).
    InternalServerError,
    /// `NGX_STREAM_BAD_GATEWAY` (502).
    BadGateway,
    /// `NGX_STREAM_SERVICE_UNAVAILABLE` (503).
    ServiceUnavailable,
}

impl SessionOutcome {
    /// `s->status`: the numeric value `$status` prints (`%03ui`).
    pub fn status(self) -> u16 {
        match self {
            SessionOutcome::Ok => 200,
            SessionOutcome::BadRequest => 400,
            SessionOutcome::Forbidden => 403,
            SessionOutcome::InternalServerError => 500,
            SessionOutcome::BadGateway => 502,
            SessionOutcome::ServiceUnavailable => 503,
        }
    }

    pub fn from_status(status: u16) -> Self {
        match status {
            400 => SessionOutcome::BadRequest,
            403 => SessionOutcome::Forbidden,
            500 => SessionOutcome::InternalServerError,
            502 => SessionOutcome::BadGateway,
            503 => SessionOutcome::ServiceUnavailable,
            _ => SessionOutcome::Ok,
        }
    }
}

/// Error raised by phase handlers; the payload is the final session status.
#[derive(Clone, Copy, Debug)]
pub struct StreamError(pub SessionOutcome);

impl StreamError {
    pub fn new(outcome: SessionOutcome) -> Self {
        Self(outcome)
    }

    pub fn status(&self) -> SessionOutcome {
        self.0
    }
}

impl std::fmt::Display for StreamError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "stream session ended with status {}",
            self.0.status()
        )
    }
}

impl std::error::Error for StreamError {}

/// A connected upstream socket (`u->peer.connection`): TCP or TLS over TCP.
pub trait UpstreamStream: AsyncRead + AsyncWrite + Send + Sync + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Sync + Unpin> UpstreamStream for T {}

/// The upstream side of a session (`u->peer.connection` and the byte counters).
pub struct PeerState {
    pub stream: Box<dyn UpstreamStream + Send>,
    /// `pc->local_sockaddr`.
    pub local: Option<Endpoint>,
    /// `u->peer.name`.
    pub name: String,
    /// `u->received`: bytes read from the upstream.
    pub received: u64,
    /// `pc->sent`: bytes written to the upstream.
    pub sent: u64,
}

impl std::fmt::Debug for PeerState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PeerState")
            .field("name", &self.name)
            .field("received", &self.received)
            .field("sent", &self.sent)
            .finish()
    }
}

/// The facts `ssl_preread` extracts from a ClientHello.
#[derive(Clone, Debug, Default)]
pub struct PrereadFacts {
    /// `ssl_preread_protocol`: `SSLv2`, `SSLv3`, `TLSv1` … `TLSv1.3`.
    pub version: Option<String>,
    /// `ssl_preread_server_name`.
    pub server_name: Option<String>,
    /// `ssl_preread_alpn_protocols`, comma separated.
    pub alpn: Option<String>,
}

/// `c->pool` cleanups that run in `ngx_stream_finalize_session`, in reverse registration
/// order: `ngx_stream_limit_conn_cleanup` releases the counters a session holds.
#[derive(Default)]
pub struct Cleanups {
    /// `(zone, key)` pairs the `limit_conn` handler acquired.
    pub limit_conn_keys: Vec<(
        Arc<crate::modules::stream_limit_conn::ConnZone>,
        Vec<u8>,
    )>,
}

impl Cleanups {
    /// Run every cleanup and forget them, like `ngx_destroy_pool`.
    pub fn run(&mut self) {
        for (zone, key) in self.limit_conn_keys.drain(..) {
            zone.release_key(&key);
        }
    }
}

/// `s->ctx`: per-module session state (`ngx_stream_set_ctx`).
#[derive(Default)]
pub struct SessionContext {
    pub ssl_preread: Option<PrereadFacts>,
    /// `realip_remote_addr` / `realip_remote_port`: the address before rewriting.
    pub realip: Option<(Endpoint, Option<u16>)>,
    /// `c->proxy_protocol`.
    pub proxy_protocol: Option<ProxyProtocol>,
    /// The TCP peer before a PROXY protocol header replaced it. `realip` checks it against
    /// `set_real_ip_from`, but nginx checks `c->sockaddr`, which is still the socket peer at
    /// that point.
    pub proxy_peer: Option<Endpoint>,
    /// `$limit_conn_status`: 0 unset, 1 PASSED, 2 REJECTED, 3 REJECTED_DRY_RUN.
    pub limit_conn_status: u8,
    /// `c->ssl` facts when `listen … ssl` completed the handshake.
    pub tls: Option<TlsFacts>,
    /// How many `pass` redirects the connection already took (`ngx_stream_pass`'s cleanup
    /// counter).
    pub pass_count: usize,
}

/// `ngx_stream_session_t`.
pub struct Session {
    /// `c->sockaddr`: the client address, rewritten by `realip`.
    pub remote: Endpoint,
    /// `c->local_sockaddr`.
    pub local: Endpoint,
    /// `c->listening->addr_text`.
    pub listen: String,
    /// 1-based connection number (`$connection`).
    pub number: u64,
    /// `s->received`: bytes read from the client.
    pub received: u64,
    /// `c->sent`: bytes written to the client.
    pub sent: u64,
    /// `s->start_sec`/`s->start_msec`: session start, in milliseconds since the epoch.
    pub start_msec: u64,
    /// `$protocol`.
    pub protocol: ListenerProtocol,
    /// The `server {}` selected for this connection.
    pub server: usize,
    /// `$server_name` of the selected server.
    pub server_name: String,
    /// `$status`, set by `ngx_stream_finalize_session`.
    pub status: SessionOutcome,
    /// `s->variables`: one slot per registered variable.
    pub variables: Vec<Value>,
    /// The shared registry used to resolve names.
    pub registry: Arc<Variables>,
    /// `cscf`: the core configuration of the selected server.
    pub server_core: Arc<crate::modules::stream_core::conf::CoreSrvConf>,
    /// `s->srv_conf`: every stream module's configuration for the selected server.
    pub server_conf: crate::modules::stream_core::conf::SrvConf,
    /// `s->virtual_names`: the name table of the address the connection arrived on.
    pub virtual_names: Option<Arc<crate::modules::stream_core::routing::VirtualNames>>,
    /// `s->ctx`.
    pub context: SessionContext,
    /// `s->upstream_states`: one entry per connection attempt.
    pub upstream_states: Vec<UpstreamState>,
    /// `u->peer.connection` once connected.
    pub peer: Option<PeerState>,
    /// `c->buffer`: preread bytes mirrored from the socket (TCP only).
    pub preread: Vec<u8>,
    /// The preread bytes were already consumed from the socket (TLS transports read rather
    /// than peek), so the content handler must not forward them.
    pub preread_consumed: bool,
    /// `c->read->eof`.
    pub client_eof: bool,
    /// `u->half_closed`.
    pub half_closed: bool,
    /// `c->pool` cleanups (`ngx_pool_cleanup_t`).
    pub cleanups: Cleanups,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Session")
            .field("number", &self.number)
            .field("remote", &self.remote.text)
            .field("listen", &self.listen)
            .field("server", &self.server)
            .field("status", &self.status)
            .field("received", &self.received)
            .field("sent", &self.sent)
            .finish()
    }
}

impl Session {
    /// `ngx_stream_init_connection`: open a session for an accepted connection.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        remote: Endpoint,
        local: Endpoint,
        listen: String,
        number: u64,
        protocol: ListenerProtocol,
        registry: Arc<Variables>,
        server: usize,
    ) -> Self {
        let slots = registry.slot_count();
        Self {
            remote,
            local,
            listen,
            number,
            received: 0,
            sent: 0,
            start_msec: now_epoch_msec(),
            protocol,
            server,
            server_name: String::new(),
            status: SessionOutcome::Ok,
            // `ngx_pcalloc`: every slot starts as "not evaluated" (`valid = 0`,
            // `not_found = 0`), which is different from a computed `not_found`.
            variables: vec![Value::unset(); slots],
            registry,
            server_core: Arc::new(crate::modules::stream_core::conf::CoreSrvConf::with_defaults()),
            server_conf: crate::modules::stream_core::conf::SrvConf::new(),
            virtual_names: None,
            context: SessionContext::default(),
            upstream_states: Vec::new(),
            peer: None,
            preread: Vec::new(),
            preread_consumed: false,
            client_eof: false,
            half_closed: false,
            cleanups: Cleanups::default(),
        }
    }

    /// Bind the session to a server (`s->srv_conf = cscf->ctx->srv_conf`).
    pub fn bind_server(
        &mut self,
        core: Arc<crate::modules::stream_core::conf::CoreSrvConf>,
        conf: crate::modules::stream_core::conf::SrvConf,
        names: Option<Arc<crate::modules::stream_core::routing::VirtualNames>>,
    ) {
        self.server_name = core.server_name();
        self.server_core = core;
        self.server_conf = conf;
        self.virtual_names = names;
    }

    /// `s->virtual_names` of the address the connection arrived on.
    pub fn address_names(
        &self,
    ) -> Option<&Arc<crate::modules::stream_core::routing::VirtualNames>> {
        self.virtual_names.as_ref()
    }

    /// `c->proxy_protocol`.
    pub fn proxy_protocol(&self) -> Option<&ProxyProtocol> {
        self.context.proxy_protocol.as_ref()
    }

    /// `ngx_stream_proxy_protocol_handler`: apply a validated header before the phases.
    pub fn apply_proxy_protocol(&mut self, header: ProxyProtocol) {
        self.context.proxy_peer = Some(self.remote.clone());
        if let Some(source) = &header.src_addr {
            self.remote = source.clone();
        }
        if let Some(destination) = &header.dst_addr {
            self.local = destination.clone();
        }
        self.context.proxy_protocol = Some(header);
    }

    /// `ngx_stream_get_indexed_variable`: evaluate, caching the value in its slot.
    pub fn variable_index(&mut self, index: usize) -> Value {
        if let Some(cached) = self.variables.get(index)
            && (cached.valid == Some(true) || cached.not_found)
        {
            return cached.clone();
        }
        let Some(name) = self.registry.slot_name(index).map(str::to_string) else {
            return Value::not_found();
        };
        let value = self.evaluate(&name, 0);
        if let Some(slot) = self.variables.get_mut(index) {
            *slot = value.clone();
        }
        value
    }

    /// `ngx_stream_get_variable`: exact name first, then the longest prefix.
    pub fn variable(&mut self, name: &str) -> Value {
        if let Some(index) = self.registry.index_of(name) {
            return self.variable_index(index);
        }
        self.evaluate(name, 0)
    }

    /// `ngx_stream_get_flushed_variable`: drop a non-cacheable value before reading it again.
    pub fn variable_flushed(&mut self, index: usize) -> Value {
        if let Some(slot) = self.variables.get_mut(index)
            && slot.valid.is_some()
            && slot.no_cacheable
        {
            slot.valid = None;
            slot.not_found = false;
        }
        self.variable_index(index)
    }

    fn evaluate(&mut self, name: &str, upvalue: usize) -> Value {
        if upvalue > 100 {
            log::error!("cycle while evaluating stream variable \"{name}\"");
            return Value::not_found();
        }
        let lower = name.to_ascii_lowercase();
        let registry = Arc::clone(&self.registry);
        if let Some(entry) = registry.provider(&lower) {
            let provider = entry.provider;
            let nocacheable = entry.nocacheable;
            return match provider.get(self, &lower, upvalue) {
                Some(mut value) => {
                    if nocacheable {
                        value.no_cacheable = true;
                    }
                    value
                }
                None => Value::not_found(),
            };
        }
        if registry.prefix(&lower).is_some() {
            let provider = registry.prefix(&lower).map(|(_, provider)| provider).unwrap();
            return match provider.get(self, &lower, upvalue) {
                Some(value) => value,
                None => Value::not_found(),
            };
        }
        Value::not_found()
    }

    /// `s->variables[index] = value` (`set`, regex captures).
    pub fn set_variable_index(&mut self, index: usize, value: Value) {
        if let Some(slot) = self.variables.get_mut(index) {
            *slot = value;
        }
    }

    /// `$session_time`, in milliseconds.
    pub fn session_time_msec(&self) -> u64 {
        now_epoch_msec().saturating_sub(self.start_msec)
    }

    /// `c->buffer->pos != c->buffer->last`.
    pub fn has_buffered_input(&self) -> bool {
        !self.preread.is_empty()
    }

    /// Take the buffered input.
    pub fn take_buffered_input(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.preread)
    }

    /// `ngx_stream_finalize_session`: record the final status.
    pub fn set_status(&mut self, outcome: SessionOutcome) {
        self.status = outcome;
    }
}

/// Wall clock in milliseconds since the Unix epoch (`ngx_timeofday`).
pub fn now_epoch_msec() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// `ngx_time()`: seconds since the Unix epoch.
pub fn now_sec() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// `ngx_add_timer` around one await point.
///
/// Nginx arms a timer and later notices `ev->timedout`; the future reports
/// [`io::ErrorKind::TimedOut`] instead, which callers map to the same branch.
pub async fn timeout_after<F, T>(duration: Option<Duration>, future: F) -> io::Result<T>
where
    F: std::future::Future<Output = io::Result<T>>,
{
    match duration {
        Some(duration) => match tokio::time::timeout(duration, future).await {
            Ok(result) => result,
            Err(_) => Err(io::Error::from(io::ErrorKind::TimedOut)),
        },
        None => future.await,
    }
}

/// Read exactly `size` bytes (`ngx_stream_proxy_send_proxy_protocol`).
pub async fn read_exact<S: AsyncRead + Unpin>(stream: &mut S, size: usize) -> io::Result<Vec<u8>> {
    let mut buffer = vec![0_u8; size];
    stream.read_exact(&mut buffer).await?;
    Ok(buffer)
}

/// Read until the peer closes.
pub async fn read_until_eof<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Vec<u8>> {
    let mut collected = Vec::new();
    stream.read_to_end(&mut collected).await?;
    Ok(collected)
}

/// `ngx_shutdown_socket(dst->fd, NGX_WRITE_SHUTDOWN)`: send FIN, keep reading.
pub async fn shutdown_write<S: AsyncWrite + Unpin>(stream: &mut S) -> io::Result<()> {
    stream.shutdown().await
}
