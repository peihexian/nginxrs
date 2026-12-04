//! The stream runtime: listeners, routing and the session loop.
//!
//! `main.rs` builds the listeners the `stream {}` block defines and serves each one with
//! [`serve_tcp`] or [`serve_udp`]. One accepted connection runs [`run_session`], which mirrors
//! `ngx_stream_init_connection` → `ngx_stream_core_run_phases`.

use super::compiler::{AddressConf, PortConf};
use super::conf::ContentHandler;
use super::phases::{HandlerResult, PhaseEngine, StreamPhase, run_generic_phase};
use super::routing::VirtualNames;
use super::StreamState;
use crate::core::proxy_protocol;
use crate::core::stream::session::{
    Endpoint, ListenerProtocol, PrereadFacts, Session, SessionOutcome, TlsFacts, timeout_after,
};
use crate::core::stream::variables::Variables;
use crate::core::tls::DownstreamTls;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

/// One bound listener (`ngx_listening_t` + `ngx_stream_port_t`).
#[derive(Clone, Debug)]
pub struct StreamListener {
    /// `ls->addr_text`: the text the `listen` statement produced.
    pub listen: String,
    /// The address the socket is bound to.
    pub address: SocketAddr,
    pub protocol: ListenerProtocol,
    /// `ngx_stream_addr_conf_t` per address of the port (`stport->addrs`).
    pub addresses: Vec<AddressConf>,
    pub reuseport: bool,
    pub backlog: i32,
}

impl StreamListener {
    /// `ngx_stream_init_connection`: the address configuration of a connection.
    pub fn address_conf(&self, local: std::net::IpAddr) -> &AddressConf {
        let local = normalize_ip(local);
        for entry in &self.addresses {
            if normalize_ip(entry.opt.address.ip()) == local {
                return entry;
            }
        }
        // The last address of a port is the `*:port` wildcard.
        self.addresses
            .last()
            .unwrap_or_else(|| &self.addresses[0])
    }
}

fn normalize_ip(address: std::net::IpAddr) -> std::net::IpAddr {
    match address {
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => std::net::IpAddr::V4(v4),
            None => address,
        },
        address => address,
    }
}

/// The compiled `stream {}` driven at runtime (the session keeps an `Arc` of it).
pub struct StreamRuntime {
    /// One entry per `server {}`, in declaration order.
    pub servers: Vec<RuntimeServer>,
    pub engine: Arc<PhaseEngine>,
    pub variables: Arc<Variables>,
    /// `ngx_stream_upstream_main_conf_t`: every `upstream {}` block.
    pub upstreams: Vec<crate::modules::stream_upstream::UpstreamGroup>,
    /// Downstream TLS (`ngx_stream_ssl_module`), when any `listen … ssl` exists.
    pub tls: Option<Arc<crate::modules::stream_ssl::StreamTls>>,
    /// The bound listeners (`ngx_cycle->listening`), so `pass` can find its target.
    pub listeners: Vec<Arc<StreamListener>>,
}

impl StreamRuntime {
    pub fn server(&self, index: usize) -> Option<&RuntimeServer> {
        self.servers.get(index)
    }

    /// `ngx_stream_find_virtual_server`: the server a host selects.
    pub fn select_server(&self, names: &VirtualNames, host: &str) -> Option<usize> {
        let host = super::routing::validate_host(host)?;
        names.find(&host)
    }

    /// `ngx_stream_upstream_add`'s lookup of an `upstream {}` block by name.
    pub fn upstream_group(&self, name: &str) -> Option<&crate::modules::stream_upstream::UpstreamGroup> {
        self.upstreams.iter().find(|group| group.name == name)
    }

    /// Every bound listener (`ngx_cycle->listening`); `pass` searches it for its target.
    pub fn listener_entries(&self) -> &[Arc<StreamListener>] {
        &self.listeners
    }
}

/// One `server {}` as the session sees it.
pub struct RuntimeServer {
    pub core: Arc<super::conf::CoreSrvConf>,
    pub conf: super::conf::SrvConf,
}

/// Assemble the runtime from a compiled `stream {}` section (`ngx_stream_init_module`).
pub fn build_runtime(
    config: &crate::modules::stream_core::compiler::StreamConfig,
) -> anyhow::Result<Arc<StreamRuntime>> {
    Ok(Arc::new(StreamRuntime {
        servers: config
            .servers
            .iter()
            .map(|server| RuntimeServer {
                core: Arc::clone(&server.core),
                conf: server.conf.clone(),
            })
            .collect(),
        engine: Arc::new(config.engine.clone()),
        variables: Arc::new(config.variables.clone()),
        upstreams: config.upstreams.clone(),
        // `ngx_stream_ssl_init`: build the handshake state once the whole block is known.
        tls: crate::modules::stream_ssl::build(config)?.map(Arc::new),
        listeners: config
            .listeners
            .iter()
            .cloned()
            .map(Arc::new)
            .collect(),
    }))
}
/// Build the listeners of a compiled `stream {}` block (`ngx_stream_init_listening`).
///
/// For a port whose last address is a wildcard only that wildcard is bound, and it answers
/// for every address of the port; otherwise each address up to the explicit `bind` is bound
/// and answers for itself.
pub fn build_listeners(state: &StreamState) -> Vec<StreamListener> {
    let mut listeners = Vec::new();
    for port in &state.ports {
        build_port_listeners(port, &mut listeners);
    }
    listeners
}

fn build_port_listeners(port: &PortConf, listeners: &mut Vec<StreamListener>) {
    let bind_wildcard = port
        .addresses
        .last()
        .map(|address| address.opt.wildcard)
        .unwrap_or(false);
    for (position, address) in port.addresses.iter().enumerate() {
        let bound = !bind_wildcard || address.opt.bind;
        if !bound {
            continue;
        }
        let answers: Vec<AddressConf> = if bind_wildcard {
            port.addresses.clone()
        } else {
            port.addresses[..=position].to_vec()
        };
        listeners.push(StreamListener {
            listen: address.opt.addr_text.clone(),
            address: address.opt.address,
            protocol: port.protocol,
            reuseport: address.opt.reuseport,
            backlog: address.opt.backlog,
            addresses: answers,
        });
    }
}

/// The transport a session loop reads and writes.
pub enum Transport {
    Tcp(TcpStream),
    Tls(Box<DownstreamTls>),
}

impl Transport {
    pub fn peer_addr(&self) -> Option<SocketAddr> {
        match self {
            Transport::Tcp(stream) => stream.peer_addr().ok(),
            Transport::Tls(stream) => stream.peer_socket_addr(),
        }
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        match self {
            Transport::Tcp(stream) => stream.local_addr().ok(),
            Transport::Tls(stream) => stream.local_socket_addr(),
        }
    }

    pub fn is_tls(&self) -> bool {
        matches!(self, Transport::Tls(_))
    }

    /// `recv(MSG_PEEK)`: read the bytes but leave them in the socket.
    pub async fn peek(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Transport::Tcp(stream) => stream.peek(buffer).await,
            // A TLS stream cannot be peeked at the socket level, so read instead; the bytes
            // stay in the session buffer for the content handler.
            Transport::Tls(stream) => stream.read(buffer).await,
        }
    }

    pub async fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Transport::Tcp(stream) => stream.read(buffer).await,
            Transport::Tls(stream) => stream.read(buffer).await,
        }
    }

    pub async fn read_exact(&mut self, buffer: &mut [u8]) -> io::Result<()> {
        match self {
            Transport::Tcp(stream) => stream.read_exact(buffer).await.map(|_| ()),
            Transport::Tls(stream) => stream.read_exact(buffer).await.map(|_| ()),
        }
    }

    pub async fn write_all(&mut self, buffer: &[u8]) -> io::Result<()> {
        match self {
            Transport::Tcp(stream) => stream.write_all(buffer).await,
            Transport::Tls(stream) => stream.write_all(buffer).await,
        }
    }

    pub async fn flush(&mut self) -> io::Result<()> {
        match self {
            Transport::Tcp(stream) => stream.flush().await,
            Transport::Tls(stream) => stream.flush().await,
        }
    }

    /// `ngx_shutdown_socket(c->fd, NGX_WRITE_SHUTDOWN)`.
    pub async fn shutdown_write(&mut self) -> io::Result<()> {
        match self {
            Transport::Tcp(stream) => stream.shutdown().await,
            Transport::Tls(stream) => stream.shutdown().await,
        }
    }

    /// `ngx_tcp_nodelay(c)`.
    pub fn set_nodelay(&self, enabled: bool) {
        if let Transport::Tcp(stream) = self {
            let _ = stream.set_nodelay(enabled);
        }
    }
}

/// Serve one bound stream listener until the server shuts down.
/// Serve one listener, reading the configuration through a swap cell on every connection.
///
/// Nginx keeps its listening sockets across `nginx -s reload` and picks up the new
/// `srv_conf` for the next connection; `runtime` is that indirection. The listener entry is
/// swapped the same way, so a reload can change `proxy_protocol`, `ssl` or the default server
/// of an address without rebinding the socket.
pub async fn serve_tcp_swappable(
    listener: TcpListener,
    runtime: Arc<arc_swap::ArcSwap<StreamRuntime>>,
    stream_listener: Arc<arc_swap::ArcSwap<StreamListener>>,
    mut shutdown: oneshot::Receiver<()>,
) {
    let mut counter: u64 = 0;
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            accepted = listener.accept() => {
                let (socket, _peer) = match accepted {
                    Ok(pair) => pair,
                    Err(error) => {
                        log::error!(
                            "accept() on {} failed: {error}",
                            stream_listener.load().listen
                        );
                        continue;
                    }
                };
                counter += 1;
                // One snapshot per connection: the session uses a consistent configuration.
                let runtime = runtime.load_full();
                let stream_listener = stream_listener.load_full();
                tokio::spawn(async move {
                    run_accepted(socket, runtime, stream_listener, counter).await;
                });
            }
        }
    }
}

pub async fn serve_tcp(
    listener: TcpListener,
    runtime: Arc<StreamRuntime>,
    stream_listener: Arc<StreamListener>,
    mut shutdown: oneshot::Receiver<()>,
) {
    let mut counter: u64 = 0;
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            accepted = listener.accept() => {
                let (socket, _peer) = match accepted {
                    Ok(pair) => pair,
                    Err(error) => {
                        log::error!("accept() on {} failed: {error}", stream_listener.listen);
                        continue;
                    }
                };
                counter += 1;
                let runtime = Arc::clone(&runtime);
                let stream_listener = Arc::clone(&stream_listener);
                tokio::spawn(async move {
                    run_accepted(socket, runtime, stream_listener, counter).await;
                });
            }
        }
    }
}

/// One accepted TCP connection: TLS, then the phases (PROXY protocol runs inside them).
async fn run_accepted(
    socket: TcpStream,
    runtime: Arc<StreamRuntime>,
    listener: Arc<StreamListener>,
    number: u64,
) {
    let mut transport = Transport::Tcp(socket);
    let Some(local) = transport.local_addr() else {
        return;
    };
    let address_conf = listener.address_conf(local.ip()).clone();
    let mut tls_facts = None;
    if address_conf.opt.ssl {
        let Some(tls) = runtime.tls.as_ref() else {
            log::error!(
                "listen {} has \"ssl\", but no ssl_certificate is configured",
                listener.listen
            );
            return;
        };
        // `ngx_stream_ssl_init_connection`: the handshake runs before any phase, and the SNI
        // name it discovers may re-select the server (`ngx_stream_ssl_servername`).
        match tls
            .accept(transport, &listener.listen, address_conf.default_server)
            .await
        {
            Ok((secure, mut facts)) => {
                facts.server_index = facts.server_index.max(address_conf.default_server);
                transport = secure;
                tls_facts = Some(facts);
            }
            Err(outcome) => {
                log::info!("stream TLS handshake failed: {outcome:?}");
                return;
            }
        }
    }
    run_session(transport, runtime, listener, tls_facts, number).await;
}

/// `ngx_stream_init_connection` + `ngx_stream_core_run_phases` + finalization.
pub async fn run_session(
    mut transport: Transport,
    runtime: Arc<StreamRuntime>,
    listener: Arc<StreamListener>,
    tls_facts: Option<TlsFacts>,
    number: u64,
) {
    let Some(peer_addr) = transport.peer_addr() else {
        return;
    };
    let Some(local_addr) = transport.local_addr() else {
        return;
    };
    let address_conf = listener.address_conf(local_addr.ip()).clone();
    let Some(server) = runtime.server(address_conf.default_server) else {
        return;
    };
    let mut session = Session::new(
        Endpoint::from_ip(peer_addr.ip(), peer_addr.port()),
        Endpoint::from_ip(local_addr.ip(), local_addr.port()),
        listener.listen.clone(),
        number,
        listener.protocol,
        Arc::clone(&runtime.variables),
        address_conf.default_server,
    );
    session.bind_server(
        Arc::clone(&server.core),
        server.conf.clone(),
        address_conf.names.clone(),
    );
    session.context.tls = tls_facts;
    log::info!(
        "*{number} client {} connected to {}",
        peer_addr.ip(),
        listener.listen
    );
    let runtime_for_drive = Arc::clone(&runtime);
    let outcome = drive(&mut session, &mut transport, &listener, &runtime_for_drive).await;
    log::info!("stream session {number} finished with {:?}", outcome);
    session.set_status(outcome);
    // `ngx_stream_finalize_session`: the upstream connection closes first
    // (`ngx_stream_proxy_finalize`), then the client connection.
    if let Some(peer) = session.peer.take() {
        let mut stream = peer.stream;
        let _ = stream.shutdown().await;
    }
    transport.shutdown_write().await.ok();
    // `ngx_stream_finalize_session` → `ngx_destroy_pool` runs the pool cleanups.
    session.cleanups.run();
    log_session(&mut session, &runtime);
}

fn log_session(session: &mut Session, runtime: &StreamRuntime) {
    for handler in runtime.engine.handlers(StreamPhase::Log) {
        let _ = (handler.run)(session);
    }
}

/// The phase pipeline. Returns the status the session ends with.
async fn drive(
    session: &mut Session,
    transport: &mut Transport,
    listener: &StreamListener,
    runtime: &Arc<StreamRuntime>,
) -> SessionOutcome {
    // `ngx_stream_proxy_protocol_handler`.
    if listener
        .address_conf(session.local.address.ip())
        .opt
        .proxy_protocol
    {
        match read_proxy_protocol(session, transport).await {
            Ok(true) => {}
            Ok(false) => return SessionOutcome::BadRequest,
            Err(()) => return SessionOutcome::Ok,
        }
    }
    // `ngx_stream_ssl_servername`: the SNI name selects the virtual server.
    if let Some(host) = session
        .context
        .tls
        .as_ref()
        .and_then(|tls| tls.server_name.clone())
    {
        let names = session.address_names().cloned();
        if let Some(names) = names
            && let Some(index) = runtime.select_server(&names, &host)
        {
            apply_server(session, runtime, index);
        }
    }
    for phase in [
        StreamPhase::PostAccept,
        StreamPhase::PreAccess,
        StreamPhase::Access,
    ] {
        if let Err(outcome) = run_generic_phase(session, &runtime.engine, phase) {
            return outcome;
        }
    }
    // `ngx_stream_core_preread_phase`.
    if runtime.engine.has_handlers(StreamPhase::Preread)
        && let Err(outcome) = preread_loop(session, transport, runtime).await {
            return outcome;
        }
    // `ngx_stream_core_content_phase`.
    let core = Arc::clone(&session.server_core);
    if core.tcp_nodelay {
        transport.set_nodelay(true);
    }
    if core.handler.is_none() {
        log::error!(
            "no handler for server {} listening on {}",
            session.server,
            session.listen
        );
    }
    match core.handler.clone() {
        Some(ContentHandler::Proxy(conf)) => {
            crate::modules::stream_proxy::run_proxy(session, transport, &conf, runtime).await
        }
        Some(ContentHandler::Return(conf)) => {
            crate::modules::stream_return::run_return(session, transport, &conf, runtime).await
        }
        Some(ContentHandler::Pass(conf)) => {
            crate::modules::stream_pass::run_pass(session, transport, &conf, runtime).await
        }
        None => {
            log::error!(
                "no handler for server {} listening on {}",
                session.server,
                session.listen
            );
            SessionOutcome::InternalServerError
        }
    }
}

/// Switch the session to another server (`s->srv_conf = cscf->ctx->srv_conf`).
pub fn apply_server(session: &mut Session, runtime: &StreamRuntime, index: usize) {
    let Some(server) = runtime.server(index) else {
        return;
    };
    let names = session.address_names().cloned();
    session.bind_server(Arc::clone(&server.core), server.conf.clone(), names);
}

/// `ngx_stream_proxy_protocol_handler`: read the header, then continue with the session.
async fn read_proxy_protocol(
    session: &mut Session,
    transport: &mut Transport,
) -> Result<bool, ()> {
    let timeout = session.server_core.proxy_protocol_timeout;
    let mut collected: Vec<u8> = Vec::with_capacity(proxy_protocol::MAX_HEADER);
    loop {
        let mut chunk = vec![0_u8; proxy_protocol::MAX_HEADER];
        let read = timeout_after(Some(timeout), transport.peek(&mut chunk)).await;
        let count = match read {
            Ok(0) => {
                session.client_eof = true;
                return Err(());
            }
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {
                log::info!("client timed out while reading PROXY protocol");
                return Err(());
            }
            Err(error) => {
                log::info!("recv() failed while reading PROXY protocol: {error}");
                return Err(());
            }
        };
        collected.extend_from_slice(&chunk[..count]);
        match proxy_protocol::read(&collected) {
            Ok(result) => {
                let mut header = vec![0_u8; result.consumed];
                if transport.read_exact(&mut header).await.is_err() {
                    return Err(());
                }
                session.received += result.consumed as u64;
                session.apply_proxy_protocol(result.header);
                return Ok(true);
            }
            Err(proxy_protocol::ReadError::Incomplete) => {
                if collected.len() > proxy_protocol::MAX_HEADER {
                    return Ok(false);
                }
                continue;
            }
            Err(error) => {
                log::info!("client {}: {error}", session.remote.text);
                return Ok(false);
            }
        }
    }
}

/// The PREREAD peek loop (`ngx_stream_core_preread_phase`).
async fn preread_loop(
    session: &mut Session,
    transport: &mut Transport,
    runtime: &Arc<StreamRuntime>,
) -> Result<(), SessionOutcome> {
    let buffer_size = session.server_core.preread_buffer_size;
    let timeout = session.server_core.preread_timeout;
    loop {
        let mut again = false;
        for handler in runtime.engine.handlers(StreamPhase::Preread) {
            match (handler.run)(session) {
                HandlerResult::Again => {
                    again = true;
                    break;
                }
                HandlerResult::Status(outcome) => return Err(outcome),
                _ => {}
            }
        }
        if !again {
            return Ok(());
        }
        let free = buffer_size.saturating_sub(session.preread.len());
        if free == 0 {
            log::error!("preread buffer full: client {}", session.remote.text);
            return Err(SessionOutcome::BadRequest);
        }
        let mut chunk = vec![0_u8; free];
        let read = timeout_after(Some(timeout), transport.peek(&mut chunk)).await;
        match read {
            Ok(0) => {
                session.client_eof = true;
                return Ok(());
            }
            Ok(count) => {
                chunk.truncate(count);
                session.received += count as u64;
                session.preread.extend_from_slice(&chunk);
                if transport.is_tls() {
                    // A TLS read already consumed the bytes: the proxy must not resend them.
                    session.preread_consumed = true;
                }
            }
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {
                log::error!("preread timed out: client {}", session.remote.text);
                return Ok(());
            }
            Err(error) => {
                log::error!("recv() failed: client {}: {error}", session.remote.text);
                return Ok(());
            }
        }
    }
}

/// Serve one UDP listener: every datagram opens a session (`listen … udp`).
pub async fn serve_udp(
    socket: tokio::net::UdpSocket,
    runtime: Arc<StreamRuntime>,
    listener: Arc<StreamListener>,
    mut shutdown: oneshot::Receiver<()>,
) {
    let socket = Arc::new(socket);
    let mut counter: u64 = 0;
    // `ngx_stream_proxy` keeps one "connection" per client address until `proxy_timeout`.
    let mut sessions: std::collections::HashMap<SocketAddr, tokio::sync::mpsc::Sender<Vec<u8>>> =
        std::collections::HashMap::new();
    let mut buffer = vec![0_u8; 65536];
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => break,
            received = socket.recv_from(&mut buffer) => {
                let (count, peer) = match received {
                    Ok(pair) => pair,
                    Err(error) => {
                        log::error!("recvfrom() on {} failed: {error}", listener.listen);
                        continue;
                    }
                };
                let payload = buffer[..count].to_vec();
                if let Some(sender) = sessions.get(&peer) {
                    if sender.try_send(payload.clone()).is_ok() {
                        continue;
                    }
                    sessions.remove(&peer);
                }
                counter += 1;
                let (sender, receiver) = tokio::sync::mpsc::channel(64);
                sessions.insert(peer, sender);
                let runtime = Arc::clone(&runtime);
                let listener = Arc::clone(&listener);
                let socket = Arc::clone(&socket);
                tokio::spawn(async move {
                    run_udp_session(socket, peer, payload, receiver, runtime, listener, counter)
                        .await;
                });
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_udp_session(
    socket: Arc<tokio::net::UdpSocket>,
    peer: SocketAddr,
    first: Vec<u8>,
    mut receiver: tokio::sync::mpsc::Receiver<Vec<u8>>,
    runtime: Arc<StreamRuntime>,
    listener: Arc<StreamListener>,
    number: u64,
) {
    let Ok(local) = socket.local_addr() else {
        return;
    };
    let address_conf = listener.address_conf(local.ip()).clone();
    let Some(server) = runtime.server(address_conf.default_server) else {
        return;
    };
    let mut session = Session::new(
        Endpoint::from_ip(peer.ip(), peer.port()),
        Endpoint::from_ip(local.ip(), local.port()),
        listener.listen.clone(),
        number,
        ListenerProtocol::Udp,
        Arc::clone(&runtime.variables),
        address_conf.default_server,
    );
    session.bind_server(
        Arc::clone(&server.core),
        server.conf.clone(),
        address_conf.names.clone(),
    );
    let outcome = match server.core.handler.clone() {
        Some(ContentHandler::Proxy(conf)) => {
            crate::modules::stream_proxy::run_udp_proxy(
                &mut session,
                socket,
                peer,
                first,
                &mut receiver,
                &conf,
                &runtime,
            )
            .await
        }
        _ => {
            log::error!(
                "no udp handler for server {} listening on {}",
                session.server,
                session.listen
            );
            SessionOutcome::InternalServerError
        }
    };
    session.set_status(outcome);
    log_session(&mut session, &runtime);
}

/// The facts `ssl_preread` records; re-exported so the module does not depend on the core.
pub type Preread = PrereadFacts;
