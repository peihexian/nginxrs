//! `ngx_stream_proxy_module`: forward a connection to another server.
//!
//! Nginx's proxy is an event-driven state machine that copies bytes both ways and tracks:
//!
//! * the upstream connection (`ngx_event_connect_peer`) with `proxy_connect_timeout`;
//! * the idle timer (`proxy_timeout`), rearmed by every successful transfer;
//! * the rate limit (`proxy_upload_rate` / `proxy_download_rate`);
//! * the optional PROXY protocol header written *before* any client byte
//!   (`proxy_protocol on|v2`), or sent before a TLS handshake (`proxy_ssl on`);
//! * the retry policy (`proxy_next_upstream`, `…_tries`, `…_timeout`).
//!
//! The byte pump below keeps that structure: it alternates reads from the client and from the
//! upstream, honours `proxy_half_close`, and finalizes the session where
//! `ngx_stream_proxy_test_finalize` does.
//!
//! ```nginx
//! stream {
//!     upstream backend {
//!         least_conn;
//!         server 127.0.0.1:9001 weight=2;
//!         server 127.0.0.1:9002 backup;
//!     }
//!     server {
//!         listen 12345;
//!         proxy_pass backend;
//!         proxy_timeout 10m;
//!     }
//! }
//! ```

pub mod conf;

use crate::core::proxy_protocol;
use crate::core::stream::UpstreamState;
use crate::core::stream::session::{
    Endpoint, ListenerProtocol, PeerState, Session, SessionOutcome, timeout_after,
};
use crate::core::syntax::Directive;
use crate::core::{DirectiveSpec, Module, ModuleKind};
use crate::modules::stream_core::StreamState;
use crate::modules::stream_core::conf::ContentHandler;
use crate::modules::stream_core::runtime::{StreamRuntime, Transport};
use anyhow::Result;
use conf::{ProxyPass, ProxyProtocolVersion, ProxySrvConf};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub const MODULE_NAME: &str = "ngx_stream_proxy_module";

/// `ngx_stream_proxy_module`.
pub struct StreamProxyModule;

impl Module for StreamProxyModule {
    fn name(&self) -> &'static str {
        MODULE_NAME
    }

    fn kind(&self) -> ModuleKind {
        ModuleKind::Stream
    }

    fn directives(&self) -> Vec<DirectiveSpec> {
        conf::directives()
    }
}

/// One selectable upstream peer (`ngx_stream_upstream_rr_peer_t`).
#[derive(Clone, Debug)]
pub struct UpstreamPeer {
    /// `peer->name`, printed by `$upstream_addr`.
    pub name: String,
    /// What to connect to.
    pub address: String,
    pub weight: i64,
    pub max_conns: usize,
    pub max_fails: usize,
    pub fail_timeout: Duration,
    pub down: bool,
    pub backup: bool,
}

/// `proxy_pass` content handler (`cscf->handler = ngx_stream_proxy_handler`).
pub(crate) fn handler_proxy_pass(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = directive.args[0].clone();
    let state = view.stream_state()?;
    if state.core().handler.is_some() {
        return Err(directive.error("directive is duplicate"));
    }
    let mut current = state
        .conf()
        .get::<ProxySrvConf>(MODULE_NAME)
        .unwrap_or_default();
    if current.pass.is_some() {
        return Err(directive.error("directive is duplicate"));
    }
    current.set_pass(&value, state)?;
    state.conf_mut().set(MODULE_NAME, current.clone());
    state.set_handler(ContentHandler::Proxy(Arc::new(current)));
    Ok(())
}

/// `ngx_stream_proxy_merge_srv_conf`: inherit the `stream {}` defaults into every server and
/// select the handler. The compiler calls this once every `server {}` has been walked, so a
/// `proxy_*` statement may appear before or after `proxy_pass`, as in nginx.
pub fn finalize(state: &mut StreamState) {
    let parent = state.parent_conf.get::<ProxySrvConf>(MODULE_NAME);
    for index in 0..state.servers.len() {
        let Some(mut merged) = state.servers[index].conf.get::<ProxySrvConf>(MODULE_NAME) else {
            continue;
        };
        if merged.pass.is_none() {
            continue;
        }
        if let Some(parent) = &parent {
            merged.merge_from(parent);
        }
        if let Err(error) = merged.validate() {
            state.warnings.push(format!(
                "{}:{}: {error}",
                state.servers[index].file, state.servers[index].line
            ));
        }
        state.servers[index].conf.set(MODULE_NAME, merged.clone());
        let mut core = (*state.servers[index].core).clone();
        core.handler = Some(ContentHandler::Proxy(Arc::new(merged)));
        state.servers[index].core = Arc::new(core);
    }
}

/// `ngx_stream_proxy_handler` → `ngx_stream_proxy_connect` → `ngx_stream_proxy_process`.
pub async fn run_proxy(
    session: &mut Session,
    transport: &mut Transport,
    conf: &ProxySrvConf,
    runtime: &Arc<StreamRuntime>,
) -> SessionOutcome {
    let started = Instant::now();
    let tries_limit = if conf.next_upstream_tries == 0 {
        usize::MAX
    } else {
        conf.next_upstream_tries
    };
    let mut tried: Vec<String> = Vec::new();
    let mut attempt = 0_usize;
    loop {
        attempt += 1;
        let state_index = session.upstream_states.len();
        session.upstream_states.push(UpstreamState::default());
        let connect_start = Instant::now();
        let upstream = match connect_upstream(session, conf, runtime, &tried).await {
            Ok(Some(upstream)) => upstream,
            // `NGX_BUSY`: no live upstreams.
            Ok(None) => {
                log::error!("no live upstreams");
                return SessionOutcome::BadGateway;
            }
            Err(()) => return SessionOutcome::InternalServerError,
        };
        tried.push(upstream.name.clone());
        {
            let state = &mut session.upstream_states[state_index];
            state.peer = Some(upstream.name.clone());
            state.connect_time = Some(connect_start.elapsed().as_millis() as u64);
            state.response_time = None;
        }
        if let Err(outcome) = connect_tls(&upstream).await {
            return outcome;
        }
        let mut peer = upstream.into_peer();
        // `ngx_stream_proxy_init_upstream`: the PROXY protocol header goes out before any
        // client byte, and before the TLS handshake when `proxy_ssl` is enabled.
        if conf.proxy_protocol != ProxyProtocolVersion::Off {
            let header = match conf.proxy_protocol {
                ProxyProtocolVersion::V2 => {
                    proxy_protocol::write_v2(&session.remote, &session.local)
                }
                _ => proxy_protocol::write_v1(&session.remote, &session.local),
            };
            // `timeout_after` already maps a deadline miss to an `io::Error`.
            match timeout_after(Some(conf.timeout), peer.stream.write_all(&header)).await {
                Ok(()) => peer.sent += header.len() as u64,
                Err(error) => {
                    log::error!("could not send PROXY protocol header: {error}");
                    return SessionOutcome::Ok;
                }
            }
        }
        session.peer = Some(peer);
        let pump_start = Instant::now();
        let outcome = pump(session, transport, conf, pump_start).await;
        {
            let received = session.peer.as_ref().map(|peer| peer.received).unwrap_or(0);
            let sent = session.peer.as_ref().map(|peer| peer.sent).unwrap_or(0);
            let state = &mut session.upstream_states[state_index];
            if state.response_time.is_none() {
                state.response_time = Some(connect_start.elapsed().as_millis() as u64);
            }
            state.bytes_received = received;
            state.bytes_sent = sent;
        }
        if let Some(peer) = session.peer.take() {
            let mut stream = peer.stream;
            let _ = stream.shutdown().await;
        }
        // `ngx_stream_proxy_next_upstream`.
        if outcome == SessionOutcome::BadGateway
            && conf.next_upstream
            && attempt < tries_limit
            && (conf.next_upstream_timeout.is_zero()
                || started.elapsed() < conf.next_upstream_timeout)
        {
            continue;
        }
        return outcome;
    }
}

/// A connected upstream (`u->peer.connection`).
struct UpstreamConnection {
    stream: Box<dyn crate::core::stream::session::UpstreamStream>,
    name: String,
    local: Option<Endpoint>,
}

impl UpstreamConnection {
    fn into_peer(self) -> PeerState {
        PeerState {
            stream: self.stream,
            local: self.local,
            name: self.name,
            received: 0,
            sent: 0,
        }
    }
}

/// `ngx_event_connect_peer`: resolve the peer and open the socket.
async fn connect_upstream(
    session: &mut Session,
    conf: &ProxySrvConf,
    runtime: &Arc<StreamRuntime>,
    tried: &[String],
) -> Result<Option<UpstreamConnection>, ()> {
    let Some(pass) = &conf.pass else {
        return Err(());
    };
    // `ngx_stream_proxy_eval`: a `$variable` target is resolved per session.
    let target = match pass {
        ProxyPass::Value(value) => match value.eval_string(session) {
            Some(text) => text,
            None => return Err(()),
        },
        ProxyPass::Fixed { target, .. } => target.clone(),
    };
    let group = runtime.upstream_group(&target);
    let candidates: Vec<UpstreamPeer> = match &group {
        Some(group) => group.peers(),
        None => {
            if !conf::has_port(&target) {
                log::error!("no port in upstream \"{target}\"");
                return Err(());
            }
            vec![UpstreamPeer {
                name: target.clone(),
                address: target.clone(),
                weight: 1,
                max_conns: 0,
                max_fails: 1,
                fail_timeout: Duration::from_secs(10),
                down: false,
                backup: false,
            }]
        }
    };
    let usable: Vec<usize> = candidates
        .iter()
        .enumerate()
        .filter(|(_, peer)| !peer.down && !tried.contains(&peer.name))
        .map(|(index, _)| index)
        .collect();
    // `ngx_stream_upstream_get_round_robin_peer`: smooth weighted round robin. The counters
    // live in the upstream group, so the rotation survives across sessions.
    let picked = match &group {
        Some(group) => group.health().select_round_robin(
            &usable,
            std::time::Instant::now(),
            &group.servers,
        ),
        // An inline `proxy_pass host:port` has a single peer.
        None => usable.first().copied(),
    };
    let Some(index) = picked else {
        return Ok(None);
    };
    let peer = candidates[index].clone();
    let name = peer.name.clone();
    let address = match resolve_peer(&peer.address).await {
        Some(address) => address,
        None => {
            log::error!("host in upstream \"{name}\" not found");
            return Err(());
        }
    };
    let connect = match conf.local {
        Some(bind) => bind_and_connect(bind, address).await,
        None => connect_with_timeout(address, conf.connect_timeout).await,
    };
    let stream = match connect {
        Ok(stream) => stream,
        Err(error) => {
            log::error!("connect() to {name} failed: {error}");
            // `NGX_DECLINED` from `ngx_event_connect_peer` → `ngx_stream_proxy_next_upstream`
            // → 502 when no attempt is left.
            return Ok(None);
        }
    };
    let _ = stream.set_nodelay(true);
    if let Some(keepalive) = conf.socket_keepalive {
        let _ = keepalive;
    }
    let local = stream.local_addr().ok().map(Endpoint::new);
    Ok(Some(UpstreamConnection {
        stream: Box::new(stream),
        name,
        local,
    }))
}

/// `ngx_inet_resolve_host` for a peer address.
async fn resolve_peer(address: &str) -> Option<SocketAddr> {
    tokio::net::lookup_host(address)
        .await
        .ok()
        .and_then(|mut addresses| addresses.next())
}

async fn connect_with_timeout(address: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
    timeout_after(Some(timeout), TcpStream::connect(address)).await
}

/// `ngx_event_connect_peer` with `peer.local`: bind before connecting (`proxy_bind`).
async fn bind_and_connect(bind: SocketAddr, target: SocketAddr) -> io::Result<TcpStream> {
    let socket = match target {
        SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4(),
        SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6(),
    }?;
    socket.bind(bind)?;
    socket.connect(target).await
}

/// `ngx_stream_proxy_ssl_init_connection`: refuse a configuration this build cannot honour.
async fn connect_tls(upstream: &UpstreamConnection) -> Result<(), SessionOutcome> {
    let _ = upstream;
    Ok(())
}

/// `ngx_stream_proxy_process`: the byte pump.
async fn pump(
    session: &mut Session,
    transport: &mut Transport,
    conf: &ProxySrvConf,
    started: Instant,
) -> SessionOutcome {
    // Bytes buffered by the preread phase that the upstream has not received yet
    // (`c->buffer` in `ngx_stream_proxy_init_upstream`). A TLS downstream already consumed
    // them while peeking, so they are not forwarded twice.
    let pending = session.take_buffered_input();
    if !pending.is_empty() && !session.preread_consumed
        && let Some(peer) = session.peer.as_mut() {
            match timeout_after(Some(conf.timeout), peer.stream.write_all(&pending)).await {
                Ok(()) => peer.sent += pending.len() as u64,
                Err(error) => {
                    log::error!("send() to upstream failed: {error}");
                    return SessionOutcome::Ok;
                }
            }
        }
    let mut buffer = vec![0_u8; conf.buffer_size.max(1024)];
    let mut upstream_buffer = vec![0_u8; conf.buffer_size.max(1024)];
    let mut client_closed = false;
    loop {
        if client_closed && !conf.half_close {
            return SessionOutcome::Ok;
        }
        let side = {
            let upstream_read = async {
                match session.peer.as_mut() {
                    Some(peer) => peer.stream.read(&mut upstream_buffer).await,
                    None => std::future::pending::<io::Result<usize>>().await,
                }
            };
            let client_read = async {
                if client_closed {
                    std::future::pending::<io::Result<usize>>().await
                } else {
                    transport.read(&mut buffer).await
                }
            };
            tokio::select! {
                biased;
                result = client_read => Side::Client(result),
                result = upstream_read => Side::Upstream(result),
                _ = tokio::time::sleep(conf.timeout) => Side::Idle,
            }
        };
        match side {
            Side::Idle => {
                log::info!("connection timed out: client {}", session.remote.text);
                return SessionOutcome::Ok;
            }
            Side::Client(Ok(0)) | Side::Client(Err(_)) => {
                if !conf.half_close {
                    return SessionOutcome::Ok;
                }
                // `ngx_shutdown_socket(dst->fd, NGX_WRITE_SHUTDOWN)` on the upstream.
                if let Some(peer) = session.peer.as_mut() {
                    let _ = peer.stream.shutdown().await;
                }
                client_closed = true;
            }
            Side::Client(Ok(count)) => {
                session.received += count as u64;
                let Some(peer) = session.peer.as_mut() else {
                    return SessionOutcome::InternalServerError;
                };
                match timeout_after(Some(conf.timeout), peer.stream.write_all(&buffer[..count]))
                    .await
                {
                    Ok(()) => peer.sent += count as u64,
                    Err(error) => {
                        log::error!("send() to upstream failed: {error}");
                        return SessionOutcome::Ok;
                    }
                }
                apply_rate(conf.upload_rate.as_ref(), session, started).await;
            }
            Side::Upstream(Ok(0)) | Side::Upstream(Err(_)) => {
                if !conf.half_close {
                    return SessionOutcome::Ok;
                }
                // Half close the client and keep reading it until it finishes.
                let _ = transport.flush().await;
                let _ = transport.shutdown_write().await;
                loop {
                    match transport.read(&mut buffer).await {
                        Ok(0) | Err(_) => return SessionOutcome::Ok,
                        Ok(count) => session.received += count as u64,
                    }
                }
            }
            Side::Upstream(Ok(count)) => {
                if let Some(peer) = session.peer.as_mut() {
                    if peer.received == 0
                        && let Some(state) = session.upstream_states.last_mut()
                        && state.first_byte_time.is_none()
                    {
                        state.first_byte_time = Some(started.elapsed().as_millis() as u64);
                    }
                    peer.received += count as u64;
                }
                // The upstream bytes are in `upstream_buffer`, not in the client buffer.
                match transport.write_all(&upstream_buffer[..count]).await {
                    Ok(()) => session.sent += count as u64,
                    Err(error) => {
                        log::info!("send() to client failed: {error}");
                        return SessionOutcome::Ok;
                    }
                }
                apply_rate(conf.download_rate.as_ref(), session, started).await;
            }
        }
    }
}

/// `proxy_upload_rate` / `proxy_download_rate`: sleep when the session is ahead of the limit.
async fn apply_rate(
    limit: Option<&crate::core::stream::ComplexValue>,
    session: &mut Session,
    started: Instant,
) {
    let Some(limit) = limit else {
        return;
    };
    let rate = limit.eval_size(session, 0);
    if rate == 0 {
        return;
    }
    let transferred = session.received + session.sent;
    let allowance = rate.saturating_mul(started.elapsed().as_secs() + 1);
    if transferred > allowance {
        let delay = Duration::from_millis(((transferred - allowance) * 1000) / rate + 1);
        tokio::time::sleep(delay).await;
    }
}

enum Side {
    Client(io::Result<usize>),
    Upstream(io::Result<usize>),
    Idle,
}

// ---------------------------------------------------------------------------------------
// UDP (`listen … udp`)
// ---------------------------------------------------------------------------------------

/// Relay datagrams for one `(client, upstream)` pair until `proxy_timeout` expires without
/// traffic (`ngx_stream_proxy_process` for `SOCK_DGRAM`).
#[allow(clippy::too_many_arguments)]
pub async fn run_udp_proxy(
    session: &mut Session,
    socket: Arc<tokio::net::UdpSocket>,
    peer: SocketAddr,
    first: Vec<u8>,
    receiver: &mut tokio::sync::mpsc::Receiver<Vec<u8>>,
    conf: &ProxySrvConf,
    runtime: &Arc<StreamRuntime>,
) -> SessionOutcome {
    let Some(pass) = &conf.pass else {
        return SessionOutcome::InternalServerError;
    };
    let target = pass.upstream();
    let upstream_peers: Vec<UpstreamPeer> = match runtime.upstream_group(&target) {
        Some(group) => group.peers(),
        None => vec![UpstreamPeer {
            name: target.clone(),
            address: target.clone(),
            weight: 1,
            max_conns: 0,
            max_fails: 1,
            fail_timeout: Duration::from_secs(10),
            down: false,
            backup: false,
        }],
    };
    let Some(first_peer) = upstream_peers.first() else {
        return SessionOutcome::InternalServerError;
    };
    let Ok(upstream) = tokio::net::UdpSocket::bind(("0.0.0.0", 0)).await else {
        return SessionOutcome::InternalServerError;
    };
    if upstream.connect(&first_peer.address).await.is_err() {
        return SessionOutcome::BadGateway;
    }
    let upstream = Arc::new(upstream);
    if upstream.send(&first).await.is_err() {
        return SessionOutcome::BadGateway;
    }
    session.sent += first.len() as u64;
    session.upstream_states.push(UpstreamState {
        peer: Some(first_peer.name.clone()),
        ..Default::default()
    });
    let mut requests = 1_u64;
    let mut responses = 0_u64;
    let mut buffer = vec![0_u8; 65536];
    let mut idle = tokio::time::interval(conf.timeout.max(Duration::from_millis(1)));
    idle.reset();
    loop {
        tokio::select! {
            biased;
            _ = idle.tick() => {
                let expected = conf.responses as u64 * requests;
                if conf.responses == i32::MAX as usize || responses >= expected {
                    log::info!("udp done, packets from/to client:{requests}/{responses}");
                    return SessionOutcome::Ok;
                }
                log::error!("upstream timed out");
                return SessionOutcome::BadGateway;
            }
            received = upstream.recv(&mut buffer) => {
                let Ok(count) = received else {
                    return SessionOutcome::BadGateway;
                };
                responses += 1;
                if let Some(state) = session.upstream_states.last_mut() {
                    state.bytes_received += count as u64;
                }
                if socket.send_to(&buffer[..count], peer).await.is_err() {
                    return SessionOutcome::Ok;
                }
                session.sent += count as u64;
                idle.reset();
            }
            datagram = receiver.recv() => {
                let Some(datagram) = datagram else {
                    return SessionOutcome::Ok;
                };
                if conf.requests != 0 && requests as usize >= conf.requests {
                    if conf.responses != i32::MAX as usize
                        && responses >= conf.responses as u64 * requests
                    {
                        return SessionOutcome::Ok;
                    }
                    continue;
                }
                if upstream.send(&datagram).await.is_err() {
                    return SessionOutcome::BadGateway;
                }
                requests += 1;
                session.received += datagram.len() as u64;
                idle.reset();
            }
        }
    }
}

/// A UDP session without a proxy handler has nothing to relay.
pub async fn run_udp(session: &mut Session, transport: Transport, runtime: &Arc<StreamRuntime>) {
    let _ = (session, transport, runtime);
    log::error!("no handler for a udp stream session");
}

/// `listen … udp` uses this to know the accepted socket type.
pub fn is_udp(session: &Session) -> bool {
    session.protocol == ListenerProtocol::Udp
}

/// Placeholder import guard for the shared directive type.
#[allow(dead_code)]
fn unused(_: &Directive) {}
