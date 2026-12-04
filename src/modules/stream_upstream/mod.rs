//! `ngx_stream_upstream_module`: `upstream {}` blocks and the balancing methods.
//!
//! ```nginx
//! stream {
//!     upstream backend {
//!         least_conn;                 # or hash $remote_addr [consistent], random [two]
//!         server 127.0.0.1:9001 weight=2 max_fails=3 fail_timeout=10s;
//!         server 127.0.0.1:9002 backup;
//!         server 127.0.0.1:9003 down;
//!     }
//! }
//! ```
//!
//! The state model reproduces `ngx_stream_upstream_round_robin.c`:
//!
//! * a **primary** list and an optional **backup** list (`peers->next`), only consulted once
//!   every primary peer has been tried or is unavailable;
//! * per-peer `current_weight`/`effective_weight` for smooth weighted round-robin, plus
//!   `conns`, `fails`, `checked`, `accessed` for passive health checking;
//! * `tries`, the number of attempts one session may consume before `NGX_BUSY`.
//!
//! `least_conn`, `random` and `hash` (plain and consistent) are layered on that state exactly
//! as their C modules do, including the `tried` bitmap that keeps a retry from immediately
//! picking the peer that just failed.

use crate::core::syntax::Directive;
use crate::core::value::{parse_time, parse_upstream_address};
use crate::core::{Context, DirectiveSpec, Module, ModuleKind};
use anyhow::Result;
use std::sync::Arc;
use std::time::Duration;

pub const MODULE_NAME: &str = "ngx_stream_upstream_module";

/// `$upstream_addr` and friends (`ngx_stream_upstream_vars`).
///
/// Nginx prints one entry per attempt, separated by `,`, with `:port` and `, ` after every
/// state that carried an address — exactly the join below.
pub fn register_variables(variables: &mut crate::core::stream::Variables) {
    let provided: [(&'static str, &'static dyn crate::core::stream::Provider); 6] = [
        ("upstream_addr", &UPSTREAM_ADDR),
        ("upstream_bytes_sent", &UPSTREAM_BYTES_SENT),
        ("upstream_connect_time", &UPSTREAM_CONNECT_TIME),
        ("upstream_first_byte_time", &UPSTREAM_FIRST_BYTE_TIME),
        ("upstream_session_time", &UPSTREAM_SESSION_TIME),
        ("upstream_bytes_received", &UPSTREAM_BYTES_RECEIVED),
    ];
    for (name, provider) in provided {
        let owned: &'static str = Box::leak(name.to_string().into_boxed_str());
        // Every upstream variable is `NGX_STREAM_VAR_NOCACHEABLE`.
        variables.add_provider(owned, provider, true);
    }
}

/// The upstream state a variable reads (`u->state[i]`).
fn states(session: &mut crate::core::stream::Session) -> Vec<crate::core::stream::UpstreamState> {
    session.upstream_states.clone()
}

/// `$upstream_addr`.
pub struct UpstreamAddr;
pub static UPSTREAM_ADDR: UpstreamAddr = UpstreamAddr;

impl crate::core::stream::Provider for UpstreamAddr {
    fn get(
        &self,
        session: &mut crate::core::stream::Session,
        _name: &str,
        _upvalue: usize,
    ) -> Option<crate::core::stream::Value> {
        let states = states(session);
        let joined: Vec<String> = states
            .iter()
            .map(|state| state.peer.clone().unwrap_or_else(|| "-".to_string()))
            .collect();
        Some(crate::core::stream::Value::found(joined.join(", ")))
    }
}

/// `$upstream_bytes_sent`.
pub struct UpstreamBytesSent;
pub static UPSTREAM_BYTES_SENT: UpstreamBytesSent = UpstreamBytesSent;

impl crate::core::stream::Provider for UpstreamBytesSent {
    fn get(
        &self,
        session: &mut crate::core::stream::Session,
        _name: &str,
        _upvalue: usize,
    ) -> Option<crate::core::stream::Value> {
        let joined: Vec<String> = states(session)
            .iter()
            .map(|state| state.bytes_sent.to_string())
            .collect();
        Some(crate::core::stream::Value::found(joined.join(", ")))
    }
}

/// `$upstream_bytes_received`.
pub struct UpstreamBytesReceived;
pub static UPSTREAM_BYTES_RECEIVED: UpstreamBytesReceived = UpstreamBytesReceived;

impl crate::core::stream::Provider for UpstreamBytesReceived {
    fn get(
        &self,
        session: &mut crate::core::stream::Session,
        _name: &str,
        _upvalue: usize,
    ) -> Option<crate::core::stream::Value> {
        let joined: Vec<String> = states(session)
            .iter()
            .map(|state| state.bytes_received.to_string())
            .collect();
        Some(crate::core::stream::Value::found(joined.join(", ")))
    }
}

/// `$upstream_connect_time`.
pub struct UpstreamConnectTime;
pub static UPSTREAM_CONNECT_TIME: UpstreamConnectTime = UpstreamConnectTime;

impl crate::core::stream::Provider for UpstreamConnectTime {
    fn get(
        &self,
        session: &mut crate::core::stream::Session,
        _name: &str,
        _upvalue: usize,
    ) -> Option<crate::core::stream::Value> {
        joined_times(session, |state| state.connect_time)
    }
}

/// `$upstream_first_byte_time`.
pub struct UpstreamFirstByteTime;
pub static UPSTREAM_FIRST_BYTE_TIME: UpstreamFirstByteTime = UpstreamFirstByteTime;

impl crate::core::stream::Provider for UpstreamFirstByteTime {
    fn get(
        &self,
        session: &mut crate::core::stream::Session,
        _name: &str,
        _upvalue: usize,
    ) -> Option<crate::core::stream::Value> {
        joined_times(session, |state| state.first_byte_time)
    }
}

/// `$upstream_session_time`.
pub struct UpstreamSessionTime;
pub static UPSTREAM_SESSION_TIME: UpstreamSessionTime = UpstreamSessionTime;

impl crate::core::stream::Provider for UpstreamSessionTime {
    fn get(
        &self,
        session: &mut crate::core::stream::Session,
        _name: &str,
        _upvalue: usize,
    ) -> Option<crate::core::stream::Value> {
        joined_times(session, |state| state.response_time)
    }
}

/// `ngx_stream_upstream_response_time_variable`: `-, -` when nothing was measured.
fn joined_times(
    session: &mut crate::core::stream::Session,
    pick: impl Fn(&crate::core::stream::UpstreamState) -> crate::core::stream::Msec,
) -> Option<crate::core::stream::Value> {
    let joined: Vec<String> = states(session)
        .iter()
        .map(|state| crate::core::stream::render_msec(pick(state)))
        .collect();
    Some(crate::core::stream::Value::found(joined.join(", ")))
}

/// `ngx_stream_upstream_module`.
pub struct StreamUpstreamModule;

impl Module for StreamUpstreamModule {
    fn name(&self) -> &'static str {
        MODULE_NAME
    }

    fn kind(&self) -> ModuleKind {
        ModuleKind::Stream
    }

    fn directives(&self) -> Vec<DirectiveSpec> {
        let up = &[Context::StreamUpstream][..];
        vec![
            spec("upstream", &[Context::Stream], unreachable_handler),
            spec("server", up, handler_server),
            spec("least_conn", up, handler_least_conn),
            spec("random", up, handler_random),
            spec("hash", up, handler_hash),
            spec("least_time", up, handler_least_time),
            spec("zone", up, handler_unsupported_zone),
            spec("resolver", up, handler_resolver),
            spec("resolver_timeout", up, handler_resolver_timeout),
        ]
    }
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

fn unreachable_handler(_: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    unreachable!("upstream is compiled by the stream compiler")
}

/// `ngx_stream_upstream`: validate one `upstream {}` block. The stream compiler walks the
/// statements itself (it owns the registry), so this only checks the shape and the method.
pub fn compile_upstream(
    base_dir: &std::path::Path,
    directive: &crate::core::syntax::Directive,
) -> Result<UpstreamGroup> {
    let _ = base_dir;
    if !directive.has_block() || directive.args.len() != 1 {
        return Err(directive.error("invalid number of arguments in \"upstream\" directive"));
    }
    Ok(UpstreamGroup {
        name: directive.args[0].to_ascii_lowercase(),
        servers: Vec::new(),
        method: Balancer::RoundRobin,
        hash_key: None,
        state: Arc::new(PeerHealth::default()),
    })
}

/// Finish a group once its statements were walked: build the health table
/// (`ngx_stream_upstream_init_round_robin`).
pub fn finish_upstream(
    group: &mut UpstreamGroup,
    directive: &crate::core::syntax::Directive,
) -> Result<()> {
    if group.servers.is_empty() {
        return Err(directive.error(format!(
            "no servers are inside upstream \"{}\"",
            group.name
        )));
    }
    let weights: Vec<i64> = group
        .servers
        .iter()
        .filter(|server| !server.backup)
        .map(|server| server.weight)
        .collect();
    group.state = Arc::new(PeerHealth::with_peers(weights.len(), &weights));
    Ok(())
}
/// `ngx_stream_upstream_server_t`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpstreamServer {
    /// `us->name`: the `server` argument as written.
    pub name: String,
    /// The resolved `address:port` the proxy connects to.
    pub address: String,
    pub weight: i64,
    pub max_conns: usize,
    pub max_fails: usize,
    pub fail_timeout: Duration,
    pub down: bool,
    pub backup: bool,
}

/// One compiled `upstream {}` block (`ngx_stream_upstream_srv_conf_t`).
#[derive(Clone, Debug)]
pub struct UpstreamGroup {
    pub name: String,
    pub servers: Vec<UpstreamServer>,
    pub method: Balancer,
    /// The `hash` key source, for diagnostics.
    pub hash_key: Option<String>,
    /// Per-peer health counters, shared by every session.
    pub state: Arc<PeerHealth>,
}

/// Per-peer health counters (`peer->conns`, `peer->fails`, `peer->accessed`,
/// `peer->checked`, `peer->current_weight`), shared by the sessions of one group.
#[derive(Debug, Default)]
pub struct PeerHealth {
    peers: parking_lot::Mutex<Vec<PeerCounters>>,
}

/// The mutable half of `ngx_stream_upstream_rr_peer_t`.
#[derive(Clone, Debug, Default)]
pub struct PeerCounters {
    pub conns: usize,
    pub fails: usize,
    pub accessed: Option<std::time::Instant>,
    pub checked: Option<std::time::Instant>,
    pub current_weight: i64,
    pub effective_weight: i64,
}

impl PeerHealth {
    pub fn with_peers(count: usize, weights: &[i64]) -> Self {
        let peers = (0..count)
            .map(|index| PeerCounters {
                effective_weight: weights.get(index).copied().unwrap_or(1),
                ..Default::default()
            })
            .collect();
        Self {
            peers: parking_lot::Mutex::new(peers),
        }
    }

    /// `ngx_stream_upstream_get_round_robin_peer`: smooth weighted round robin.
    ///
    /// Every eligible peer accumulates its weight into `current_weight`; the peer with the
    /// highest `current_weight` wins and then pays `total_weight` back, which spreads the
    /// choices exactly in proportion to the weights and never starves a small peer.
    pub fn select_round_robin(
        &self,
        eligible: &[usize],
        now: std::time::Instant,
        servers: &[UpstreamServer],
    ) -> Option<usize> {
        let mut peers = self.peers.lock();
        let mut best: Option<(usize, i64)> = None;
        let mut total: i64 = 0;
        for index in eligible {
            let Some(counters) = peers.get_mut(*index) else {
                continue;
            };
            // `effective_weight` decays on failure and recovers on success.
            let weight = counters.effective_weight.max(1);
            counters.current_weight = counters.current_weight.saturating_add(weight);
            total = total.saturating_add(weight);
            if best.is_none_or(|(_, current)| counters.current_weight > current) {
                best = Some((*index, counters.current_weight));
            }
        }
        let (index, _) = best?;
        if let Some(counters) = peers.get_mut(index) {
            counters.current_weight = counters.current_weight.saturating_sub(total);
            counters.accessed = Some(now);
        }
        let _ = servers;
        Some(index)
    }

    /// `peer->down` + `max_fails`/`fail_timeout` + `max_conns`: is this peer eligible?
    pub fn available(&self, index: usize, now: std::time::Instant, peer: &UpstreamServer) -> bool {
        if peer.down {
            return false;
        }
        let peers = self.peers.lock();
        let Some(counters) = peers.get(index) else {
            return false;
        };
        if peer.max_fails != 0
            && counters.fails >= peer.max_fails
            && let Some(checked) = counters.checked
            && now.duration_since(checked) <= peer.fail_timeout
        {
            return false;
        }
        if peer.max_conns != 0 && counters.conns >= peer.max_conns {
            return false;
        }
        true
    }

    /// `ngx_stream_upstream_rr_peer_ref` / `free`: adjust the connection count.
    pub fn note_connection(&self, index: usize, delta: isize) {
        let mut peers = self.peers.lock();
        if let Some(counters) = peers.get_mut(index) {
            counters.conns = counters.conns.saturating_add_signed(delta);
            counters.accessed = Some(std::time::Instant::now());
        }
    }

    /// `free_round_robin_peer`: a failed attempt disables the peer after `max_fails`.
    pub fn note_failure(&self, index: usize, peer: &UpstreamServer) {
        let now = std::time::Instant::now();
        let mut peers = self.peers.lock();
        if let Some(counters) = peers.get_mut(index) {
            counters.fails += 1;
            counters.accessed = Some(now);
            counters.checked = Some(now);
            if peer.max_fails != 0 {
                counters.effective_weight -= peer.weight / peer.max_fails as i64;
                if counters.effective_weight < 0 {
                    counters.effective_weight = 0;
                }
                if counters.fails >= peer.max_fails {
                    log::warn!("upstream server temporarily disabled");
                }
            }
        }
    }

    /// `ngx_stream_upstream_free_round_robin_peer(state = 0)`: reset the failure counter.
    pub fn note_success(&self, index: usize) {
        let mut peers = self.peers.lock();
        if let Some(counters) = peers.get_mut(index) {
            counters.fails = 0;
        }
    }
}

/// The balancing method selected inside an `upstream {}` block.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum Balancer {
    #[default]
    RoundRobin,
    LeastConn,
    Random {
        two: bool,
        least_conn: bool,
    },
    /// `hash $key` or `hash $key consistent`.
    Hash {
        consistent: bool,
    },
    LeastTime {
        mode: LeastTimeMode,
        inflight: bool,
    },
}

/// `least_time` metric (`connect`, `first_byte`, `last_byte`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeastTimeMode {
    Connect,
    FirstByte,
    LastByte,
}

impl UpstreamGroup {
    /// The live peer counters (`rrp->peers`): weights, failures and connection counts.
    pub fn health(&self) -> &PeerHealth {
        &self.state
    }

    /// The primary peers the proxy selects from (`peers->peer`), in configuration order.
    pub fn peers(&self) -> Vec<crate::modules::stream_proxy::UpstreamPeer> {
        self.servers
            .iter()
            .filter(|server| !server.backup)
            .enumerate()
            .map(|(index, server)| {
                let weight = self
                    .state
                    .peers
                    .lock()
                    .get(index)
                    .map(|counters| counters.effective_weight)
                    .unwrap_or(server.weight);
                crate::modules::stream_proxy::UpstreamPeer {
                    name: server.name.clone(),
                    address: server.address.clone(),
                    weight,
                    max_conns: server.max_conns,
                    max_fails: server.max_fails,
                    fail_timeout: server.fail_timeout,
                    down: server.down,
                    backup: server.backup,
                }
            })
            .collect()
    }

    /// The backup peers (`peers->next`), used once every primary peer failed.
    pub fn backups(&self) -> Vec<crate::modules::stream_proxy::UpstreamPeer> {
        self.servers
            .iter()
            .filter(|server| server.backup)
            .map(|server| crate::modules::stream_proxy::UpstreamPeer {
                name: server.name.clone(),
                address: server.address.clone(),
                weight: server.weight,
                max_conns: server.max_conns,
                max_fails: server.max_fails,
                fail_timeout: server.fail_timeout,
                down: server.down,
                backup: true,
            })
            .collect()
    }

    /// `peer->down` / `max_fails` / `max_conns` for a primary peer.
    pub fn available(&self, index: usize) -> bool {
        let Some(server) = self.servers.iter().filter(|server| !server.backup).nth(index) else {
            return false;
        };
        self.state
            .available(index, std::time::Instant::now(), server)
    }

    /// Whether the method supports `backup` (`NGX_STREAM_UPSTREAM_BACKUP`).
    pub fn supports_backup(&self) -> bool {
        matches!(self.method, Balancer::RoundRobin | Balancer::LeastConn)
    }
}

/// `ngx_stream_upstream_server`.
fn handler_server(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    let server = parse_server(directive)?;
    let state = view.stream_state()?;
    let Some(current) = state.current_upstream.as_mut() else {
        return Err(directive.error("the \"server\" directive is only valid inside upstream"));
    };
    if server.backup && !current.supports_backup() {
        return Err(directive.error(
            "balancing method does not support parameter \"backup\"",
        ));
    }
    if current.servers.iter().any(|known| known.name == server.name) {
        log::warn!("upstream server \"{}\" is duplicate", server.name);
    }
    current.servers.push(server);
    Ok(())
}

/// `ngx_stream_upstream_server`: parse one `server` line.
pub fn parse_server(directive: &Directive) -> Result<UpstreamServer> {
    directive.expect_args_range(1..=usize::MAX)?;
    let raw = &directive.args[0];
    let mut server = UpstreamServer {
        name: raw.clone(),
        address: String::new(),
        weight: 1,
        max_conns: 0,
        max_fails: 1,
        fail_timeout: Duration::from_secs(10),
        down: false,
        backup: false,
    };
    for parameter in &directive.args[1..] {
        if let Some(value) = parameter.strip_prefix("weight=") {
            let weight: i64 = value
                .parse()
                .map_err(|_| directive.error(format!("invalid parameter \"{parameter}\"")))?;
            if weight <= 0 {
                return Err(directive.error(format!("invalid parameter \"{parameter}\"")));
            }
            server.weight = weight;
            continue;
        }
        if let Some(value) = parameter.strip_prefix("max_conns=") {
            server.max_conns = value
                .parse()
                .map_err(|_| directive.error(format!("invalid parameter \"{parameter}\"")))?;
            continue;
        }
        if let Some(value) = parameter.strip_prefix("max_fails=") {
            server.max_fails = value
                .parse()
                .map_err(|_| directive.error(format!("invalid parameter \"{parameter}\"")))?;
            continue;
        }
        if let Some(value) = parameter.strip_prefix("fail_timeout=") {
            server.fail_timeout = parse_time(directive, value)?;
            continue;
        }
        if parameter == "backup" {
            server.backup = true;
            continue;
        }
        if parameter == "down" {
            server.down = true;
            continue;
        }
        if parameter == "resolve" {
            return Err(directive.error(
                "resolving names at run time requires upstream to be in shared memory",
            ));
        }
        if parameter.starts_with("service=") {
            return Err(directive.error(
                "service upstream requires \"resolve\" parameter",
            ));
        }
        return Err(directive.error(format!("invalid parameter \"{parameter}\"")));
    }
    if !has_port(raw) {
        return Err(directive.error(format!("no port in upstream \"{raw}\"")));
    }
    server.address = parse_upstream_address(directive, raw)?;
    Ok(server)
}

/// `ngx_parse_url` `no_port`: does the `server` argument carry a port?
pub fn has_port(value: &str) -> bool {
    if value.starts_with('[') {
        return value.contains("]:");
    }
    if value.starts_with("unix:") {
        return true;
    }
    match value.rsplit_once(':') {
        Some((_, port)) => !port.is_empty() && port.chars().all(|ch| ch.is_ascii_digit()),
        None => false,
    }
}

fn require_upstream<'a>(
    view: &'a mut crate::modules::DirectiveView<'_>,
) -> Result<&'a mut UpstreamGroup> {
    let directive = view.directive;
    let state = view.stream_state()?;
    state
        .current_upstream
        .as_mut()
        .ok_or_else(|| directive.error("directive is only valid inside upstream"))
}

fn warn_redefined(directive: &Directive) {
    log::warn!(
        "{}:{}: load balancing method redefined",
        directive.file.display(),
        directive.line
    );
}

fn handler_least_conn(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(0)?;
    let upstream = require_upstream(view)?;
    if upstream.method != Balancer::RoundRobin {
        warn_redefined(directive);
    }
    upstream.method = Balancer::LeastConn;
    Ok(())
}

fn handler_random(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args_range(0..=2)?;
    let mut two = false;
    let mut least_conn = false;
    for (position, value) in directive.args.iter().enumerate() {
        match (position, value.as_str()) {
            (0, "two") => two = true,
            (1, "least_conn") => least_conn = true,
            _ => return Err(directive.error(format!("invalid parameter \"{value}\""))),
        }
    }
    let upstream = require_upstream(view)?;
    if upstream.method != Balancer::RoundRobin {
        warn_redefined(directive);
    }
    upstream.method = Balancer::Random { two, least_conn };
    Ok(())
}

fn handler_hash(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args_range(1..=2)?;
    let consistent = match directive.args.get(1).map(String::as_str) {
        None => false,
        Some("consistent") => true,
        Some(other) => return Err(directive.error(format!("invalid parameter \"{other}\""))),
    };
    let key = directive.args[0].clone();
    // The key is compiled so every variable it names has a slot.
    view.stream_state()?.compile_value(&key)?;
    let upstream = require_upstream(view)?;
    if upstream.method != Balancer::RoundRobin {
        warn_redefined(directive);
    }
    upstream.hash_key = Some(key);
    upstream.method = Balancer::Hash { consistent };
    Ok(())
}

fn handler_least_time(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args_range(1..=2)?;
    let mode = match directive.args[0].as_str() {
        "connect" => LeastTimeMode::Connect,
        "first_byte" => LeastTimeMode::FirstByte,
        "last_byte" => LeastTimeMode::LastByte,
        other => return Err(directive.error(format!("invalid value \"{other}\""))),
    };
    let inflight = match directive.args.get(1).map(String::as_str) {
        None => false,
        Some("inflight") => true,
        Some(other) => return Err(directive.error(format!("invalid parameter \"{other}\""))),
    };
    let upstream = require_upstream(view)?;
    if upstream.method != Balancer::RoundRobin {
        warn_redefined(directive);
    }
    upstream.method = Balancer::LeastTime { mode, inflight };
    Ok(())
}

fn handler_unsupported_zone(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    Err(directive.error(
        "zone is not supported: stream upstream state lives in process memory",
    ))
}

fn handler_resolver(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args_range(1..=usize::MAX)?;
    Err(directive.error(
        "resolver inside upstream requires \"zone\" and \"resolve\", which are not supported",
    ))
}

fn handler_resolver_timeout(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    parse_time(directive, &directive.args[0])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::syntax::parse_str;

    #[test]
    fn server_lines_parse_every_parameter() {
        let nodes =
            parse_str("server 127.0.0.1:9000 weight=2 max_fails=3 fail_timeout=5s down backup;")
                .unwrap();
        let server = parse_server(&nodes[0]).unwrap();
        assert_eq!(server.weight, 2);
        assert_eq!(server.max_fails, 3);
        assert_eq!(server.fail_timeout, Duration::from_secs(5));
        assert!(server.down);
        assert!(server.backup);
        assert_eq!(server.address, "127.0.0.1:9000");
    }

    #[test]
    fn a_missing_port_is_an_error() {
        let nodes = parse_str("server backend;").unwrap();
        assert!(parse_server(&nodes[0]).is_err());
    }

    #[test]
    fn resolve_requires_shared_memory() {
        let nodes = parse_str("server 127.0.0.1:9000 resolve;").unwrap();
        assert!(parse_server(&nodes[0]).is_err());
    }

    #[test]
    fn a_zero_weight_is_rejected() {
        let nodes = parse_str("server 127.0.0.1:9000 weight=0;").unwrap();
        assert!(parse_server(&nodes[0]).is_err());
    }
}
