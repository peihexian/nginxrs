//! The `stream {}` service: bind, serve and reload the stream listeners.
//!
//! Nginx's `ngx_stream_init_listening` binds every `listen` once and keeps the listening
//! sockets across `nginx -s reload`: only the per-connection configuration changes. This
//! module mirrors that shape:
//!
//! * [`StreamService::start`] builds the [`StreamRuntime`] and binds every listener;
//! * [`StreamService::reload`] rebuilds the runtime from a new `stream {}` block, keeps the
//!   sockets whose address is unchanged, binds the new addresses and drops the removed ones;
//! * every accept task reads the current runtime through an [`ArcSwap`], so a session that
//!   starts after the swap uses the new configuration without restarting the listener.
//!
//! The service owns a dedicated multi-thread Tokio runtime because Pingora occupies the main
//! thread's event loop.

use crate::core::stream::ListenerProtocol;
use crate::modules::stream_core::compiler::StreamConfig;
use crate::modules::stream_core::runtime::{StreamListener, StreamRuntime, build_runtime};
use anyhow::{Context as _, Result};
use arc_swap::ArcSwap;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

/// One bound listener, kept across reloads while its address stays configured.
struct Bound {
    /// Swapped in place on reload, so the accept task sees the new `srv_conf`.
    listener: Arc<ArcSwap<StreamListener>>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
}

/// The running `stream {}` service.
pub struct StreamService {
    /// The runtime every accept task reads; swapped on reload.
    runtime: Arc<ArcSwap<StreamRuntime>>,
    /// The live listeners, keyed by `(address, protocol)`.
    bound: HashMap<(SocketAddr, u8), Bound>,
    /// The Tokio runtime the listeners run on.
    io: tokio::runtime::Runtime,
    /// The shutdown flag of the process.
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    /// Whether the access-log flush timer is already running.
    log_flusher_started: std::sync::atomic::AtomicBool,
}

impl StreamService {
    /// Start the service for a compiled `stream {}` block (`ngx_stream_init_module`).
    pub fn start(
        config: &StreamConfig,
        shutdown: Arc<std::sync::atomic::AtomicBool>,
    ) -> Result<Self> {
        let runtime = build_runtime(config)?;
        let io = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("nginxrs-stream-io")
            .build()
            .context("cannot start the stream runtime")?;
        Ok(Self {
            runtime: Arc::new(ArcSwap::from(runtime)),
            bound: HashMap::new(),
            io,
            shutdown,
            log_flusher_started: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Bind every listener of the current runtime (`ngx_stream_init_listening`).
    pub fn bind_all(&mut self) -> Result<()> {
        self.start_log_flusher();
        let runtime = self.runtime.load_full();
        let listeners = runtime.listener_entries().to_vec();
        let mut wanted: HashMap<(SocketAddr, u8), Arc<StreamListener>> = HashMap::new();
        for listener in listeners {
            wanted.insert((listener.address, protocol_key(listener.protocol)), listener);
        }
        // Drop the listeners that disappeared from the configuration.
        let removed: Vec<_> = self
            .bound
            .keys()
            .filter(|key| !wanted.contains_key(key))
            .copied()
            .collect();
        for key in removed {
            if let Some(mut bound) = self.bound.remove(&key) {
                if let Some(stop) = bound.stop.take() {
                    let _ = stop.send(());
                }
                log::info!("stream listener {} closed", bound.listener.load().listen);
            }
        }
        // Bind the new addresses and refresh the configuration of the kept ones.
        for (key, listener) in wanted {
            if let Some(bound) = self.bound.get_mut(&key) {
                // Same socket, new configuration: the accept task reads the swapped value.
                bound.listener.store(listener);
                continue;
            }
            let stop = self.spawn_listener(Arc::clone(&listener))?;
            self.bound.insert(
                key,
                Bound {
                    listener: Arc::new(ArcSwap::from(listener)),
                    stop: Some(stop),
                },
            );
        }
        Ok(())
    }

    /// Rebuild the runtime from a new `stream {}` block (`ngx_stream_init_module` again).
    pub fn reload(&mut self, config: &StreamConfig) -> Result<()> {
        let runtime = build_runtime(config)?;
        // Swap first so a session that starts now already uses the new configuration, then
        // adjust the sockets: the listeners whose address is unchanged keep their socket.
        self.runtime.store(runtime);
        self.bind_all()
    }

    /// Stop every listener.
    pub fn stop(&mut self) {
        for (_, mut bound) in self.bound.drain() {
            if let Some(stop) = bound.stop.take() {
                let _ = stop.send(());
            }
        }
        // `ngx_stream_log_close`: flush the buffers and finish the gzip streams so the files
        // are complete when the process exits.
        crate::modules::stream_log::close_all();
    }

    /// The current runtime.
    pub fn runtime(&self) -> Arc<StreamRuntime> {
        self.runtime.load_full()
    }

    /// Number of live listeners.
    pub fn listener_count(&self) -> usize {
        self.bound.len()
    }

    /// `ngx_stream_log_flush`: start the timer that empties `flush=TIME` buffers.
    ///
    /// Nginx arms a timer per `access_log` target with `flush`; one task polling every 200ms
    /// is equivalent for the interval granularity the directive accepts, and it costs nothing
    /// when no target has `flush=`.
    fn start_log_flusher(&self) {
        if self.log_flusher_started.swap(true, std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        self.io.spawn(async {
            let mut ticker = tokio::time::interval(std::time::Duration::from_millis(200));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                crate::modules::stream_log::flush_due();
            }
        });
    }

    /// Bind and serve one listener, returning its stop signal.
    fn spawn_listener(&self, listener: Arc<StreamListener>) -> Result<tokio::sync::oneshot::Sender<()>> {
        let (stop, stop_rx) = tokio::sync::oneshot::channel();
        let runtime = Arc::clone(&self.runtime);
        let address = listener.address;
        let listen_text = listener.listen.clone();
        let protocol = listener.protocol;
        let cell = Arc::new(ArcSwap::from(listener));
        let task_cell = Arc::clone(&cell);
        match protocol {
            ListenerProtocol::Udp => {
                let socket = std::net::UdpSocket::bind(address)
                    .with_context(|| format!("cannot bind udp listener {listen_text}"))?;
                socket.set_nonblocking(true)?;
                let socket = self
                    .io
                    .block_on(async move { tokio::net::UdpSocket::from_std(socket) })?;
                self.io.spawn(async move {
                    crate::modules::stream_core::runtime::serve_udp(
                        socket,
                        runtime.load_full(),
                        task_cell.load_full(),
                        stop_rx,
                    )
                    .await;
                });
                log::info!("nginxrs stream listening on udp {listen_text}");
            }
            ListenerProtocol::Tcp => {
                let socket = std::net::TcpListener::bind(address)
                    .with_context(|| format!("cannot bind listener {listen_text}"))?;
                socket.set_nonblocking(true)?;
                let socket = self
                    .io
                    .block_on(async move { tokio::net::TcpListener::from_std(socket) })?;
                self.io.spawn(async move {
                    crate::modules::stream_core::runtime::serve_tcp_swappable(
                        socket, runtime, task_cell, stop_rx,
                    )
                    .await;
                });
                log::info!("nginxrs stream listening on {listen_text}");
            }
        }
        Ok(stop)
    }

    /// True when the process shutdown flag is set.
    pub fn shutting_down(&self) -> bool {
        self.shutdown.load(std::sync::atomic::Ordering::Relaxed)
    }
}

impl Drop for StreamService {
    fn drop(&mut self) {
        // `ngx_stream_log_close` runs when the cycle is destroyed, so the access logs are
        // complete even when the process exits without an explicit `stop`.
        self.stop();
    }
}

impl std::fmt::Debug for StreamService {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StreamService")
            .field("listeners", &self.bound.len())
            .finish()
    }
}

/// A stable key for a protocol, so the listener map can hold `(addr, protocol)`.
fn protocol_key(protocol: ListenerProtocol) -> u8 {
    match protocol {
        ListenerProtocol::Tcp => 0,
        ListenerProtocol::Udp => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocols_have_distinct_keys() {
        assert_ne!(
            protocol_key(ListenerProtocol::Tcp),
            protocol_key(ListenerProtocol::Udp)
        );
    }

    fn config(source: &str) -> StreamConfig {
        let config = crate::config::Config::parse_at(source, std::path::Path::new("."))
            .expect("config compiles");
        config.stream.expect("stream section")
    }

    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    #[test]
    fn a_service_binds_and_reloads_its_listeners() {
        let port = free_port();
        let first = config(&format!(
            "stream {{ server {{ listen 127.0.0.1:{port}; return \"one\"; }} }}"
        ));
        let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut service = StreamService::start(&first, shutdown).expect("start");
        service.bind_all().expect("bind");
        assert_eq!(service.listener_count(), 1);
        // The same address with a different body keeps the socket but swaps the runtime.
        let second = config(&format!(
            "stream {{ server {{ listen 127.0.0.1:{port}; return \"two\"; }} }}"
        ));
        service.reload(&second).expect("reload");
        assert_eq!(service.listener_count(), 1);
        service.stop();
        assert_eq!(service.listener_count(), 0);
    }

    #[test]
    fn a_reload_can_move_the_listener() {
        let first_port = free_port();
        let second_port = free_port();
        let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let first = config(&format!(
            "stream {{ server {{ listen 127.0.0.1:{first_port}; return \"one\"; }} }}"
        ));
        let mut service = StreamService::start(&first, shutdown).expect("start");
        service.bind_all().expect("bind");
        assert_eq!(service.listener_count(), 1);
        let second = config(&format!(
            "stream {{ server {{ listen 127.0.0.1:{second_port}; return \"two\"; }} }}"
        ));
        service.reload(&second).expect("reload");
        assert_eq!(service.listener_count(), 1);
        let ports: Vec<_> = service
            .bound
            .keys()
            .map(|(address, _)| address.port())
            .collect();
        assert_eq!(ports, vec![second_port]);
        service.stop();
    }

    #[test]
    fn a_reload_keeps_the_runtime_pointer_moving() {
        let port = free_port();
        let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let first = config(&format!(
            "stream {{ server {{ listen 127.0.0.1:{port}; return \"one\"; }} }}"
        ));
        let mut service = StreamService::start(&first, shutdown).expect("start");
        service.bind_all().expect("bind");
        let before = service.runtime();
        let second = config(&format!(
            "stream {{ server {{ listen 127.0.0.1:{port}; return \"two\"; }} }}"
        ));
        service.reload(&second).expect("reload");
        let after = service.runtime();
        // A new `Arc` means the swap really produced a fresh runtime.
        assert!(!Arc::ptr_eq(&before, &after));
        service.stop();
    }
}
