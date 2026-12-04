//! `ngx_stream_limit_conn_module`: cap the number of simultaneous sessions per key.
//!
//! `limit_conn_zone $key zone=NAME:SIZE` declares a red-black tree in a shared memory zone;
//! `limit_conn NAME N` refuses the N+1-th concurrent session that maps to the same key. The
//! handler runs in `NGX_STREAM_PREACCESS_PHASE`, after `set`:
//!
//! ```text
//! ngx_stream_limit_conn_handler
//!   for each limit:
//!     key = complex_value(s, &ctx->key)
//!     node = lookup(rbtree, key, crc32(key))
//!     if node exists and node->conn >= limit:      -> REJECTED
//!     if node exists:                              -> node->conn++
//!     else: create node with conn = 1
//!   REJECTED -> 503 (or the log level's dry_run keeps the session)
//! ```
//!
//! `$limit_conn_status` reports `PASSED`, `REJECTED` or `REJECTED_DRY_RUN`. The counters are
//! released when the session finalizes (`ngx_stream_limit_conn_cleanup`), which here is a
//! `Drop` guard held by the session's cleanup list.
//!
//! ```nginx
//! stream {
//!     limit_conn_zone $binary_remote_addr zone=addr:10m;
//!     server {
//!         listen 12345;
//!         limit_conn addr 10;
//!         proxy_pass backend;
//!     }
//! }
//! ```

use crate::core::crc32;
use crate::core::stream::session::{Session, SessionOutcome};
use crate::core::stream::variables::{Provider, Value};
use crate::core::{Context, DirectiveSpec, Module, ModuleKind};
use crate::modules::stream_core::StreamState;
use crate::modules::stream_core::phases::{HandlerResult, PhaseEngine, StreamPhase};
use anyhow::Result;
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::sync::Arc;

pub const MODULE_NAME: &str = "ngx_stream_limit_conn_module";

/// `NGX_STREAM_LIMIT_CONN_PASSED`.
pub const PASSED: u8 = 1;
/// `NGX_STREAM_LIMIT_CONN_REJECTED`.
pub const REJECTED: u8 = 2;
/// `NGX_STREAM_LIMIT_CONN_REJECTED_DRY_RUN`.
pub const REJECTED_DRY_RUN: u8 = 3;

/// `ngx_stream_limit_conn_ctx_t`: one `limit_conn_zone`.
#[derive(Debug)]
pub struct ConnZone {
    pub name: String,
    /// Declared `zone=SIZE`; kept for diagnostics (the tree is a process-wide `BTreeMap`).
    pub size: usize,
    /// `sh->rbtree`: key → `node->conn`.
    tree: Mutex<BTreeMap<Vec<u8>, usize>>,
}

/// The process-wide zone registry (`ngx_stream_limit_conn_main_conf_t.zones`).
///
/// Nginx puts the counter tree in a shared memory zone, so every worker sees the same counts
/// and a `nginx -s reload` keeps them: the zone belongs to the cycle, not to the
/// configuration. This registry is that shared segment — a process-wide table keyed by zone
/// name, so a reload that declares the same `limit_conn_zone` name reuses the live counters
/// instead of starting from zero.
fn zones() -> &'static Mutex<BTreeMap<String, Arc<ConnZone>>> {
    static ZONES: std::sync::OnceLock<Mutex<BTreeMap<String, Arc<ConnZone>>>> =
        std::sync::OnceLock::new();
    ZONES.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// `ngx_stream_limit_conn_zone`: get or create the shared zone `name`.
pub fn shared_zone(name: &str, size: usize) -> Arc<ConnZone> {
    let mut zones = zones().lock();
    match zones.get(name) {
        // A reload with the same name keeps the counters (`shm_zone` is looked up by name).
        Some(zone) => Arc::clone(zone),
        None => {
            let zone = Arc::new(ConnZone::new(name, size));
            zones.insert(name.to_string(), Arc::clone(&zone));
            zone
        }
    }
}

impl ConnZone {
    pub fn new(name: &str, size: usize) -> Self {
        Self {
            name: name.to_string(),
            size,
            tree: Mutex::new(BTreeMap::new()),
        }
    }

    /// `ngx_stream_limit_conn_lookup`: the current count for `key`.
    pub fn lookup(&self, key: &[u8]) -> usize {
        let tree = self.tree.lock();
        tree.get(key).copied().unwrap_or(0)
    }

    /// Number of tracked keys, for the zone's "used" statistic.
    pub fn keys(&self) -> usize {
        self.tree.lock().len()
    }

    /// `ngx_stream_limit_conn_init_zone`: how many bytes the tree occupies.
    ///
    /// `shm_size` bounds the tree in nginx; here it is reported so the `zone=SIZE` declaration
    /// can be checked against the real usage.
    pub fn used_bytes(&self) -> usize {
        let tree = self.tree.lock();
        tree.keys()
            .map(|key| key.len() + std::mem::size_of::<usize>() + 32)
            .sum()
    }

    /// Acquire one connection for `key`; returns `Err(current)` when the limit is reached.
    fn acquire(&self, key: &[u8], limit: usize) -> Result<(), usize> {
        let mut tree = self.tree.lock();
        let counter = tree.entry(key.to_vec()).or_insert(0);
        if *counter >= limit {
            return Err(*counter);
        }
        *counter += 1;
        Ok(())
    }

    /// `ngx_stream_limit_conn_cleanup` → `ngx_stream_limit_conn_cleanup_node`.
    pub fn release_key(&self, key: &[u8]) {
        self.release(key);
    }

    /// `ngx_stream_limit_conn_cleanup_node`: `node->conn--`, removing the node at zero.
    fn release(&self, key: &[u8]) {
        let mut tree = self.tree.lock();
        if let Some(counter) = tree.get_mut(key) {
            if *counter > 1 {
                *counter -= 1;
            } else {
                tree.remove(key);
            }
        }
    }
}

/// `ngx_stream_limit_conn_ctx_t` for a request: the zone plus its key value.
#[derive(Clone, Debug)]
pub struct Limit {
    pub zone: Arc<ConnZone>,
    /// `ctx->key`'s compiled source (`$binary_remote_addr` in practice).
    pub key_source: String,

}

/// `ngx_stream_limit_conn_conf_t`.
#[derive(Clone, Debug, Default)]
pub struct LimitConnConf {
    pub limits: Vec<Limit>,
    /// `limit_conn_log_level`.
    pub log_level: LogLevel,
    /// `limit_conn_dry_run`.
    pub dry_run: bool,
}

/// `ngx_stream_limit_conn_log_levels`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LogLevel {
    Info,
    Notice,
    Warn,
    #[default]
    Error,
}

pub struct StreamLimitConnModule;

impl Module for StreamLimitConnModule {
    fn name(&self) -> &'static str {
        MODULE_NAME
    }

    fn kind(&self) -> ModuleKind {
        ModuleKind::Stream
    }

    fn directives(&self) -> Vec<DirectiveSpec> {
        vec![
            DirectiveSpec {
                name: "limit_conn_zone",
                contexts: &[Context::Stream],
                handler: handler_zone,
            },
            DirectiveSpec {
                name: "limit_conn",
                contexts: &[Context::Stream, Context::StreamServer],
                handler: handler_limit_conn,
            },
            DirectiveSpec {
                name: "limit_conn_log_level",
                contexts: &[Context::Stream, Context::StreamServer],
                handler: handler_log_level,
            },
            DirectiveSpec {
                name: "limit_conn_dry_run",
                contexts: &[Context::Stream, Context::StreamServer],
                handler: handler_dry_run,
            },
        ]
    }

}

/// `limit_conn_zone $key zone=NAME:SIZE` (`ngx_stream_limit_conn_zone`).
fn handler_zone(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(2)?;
    let key = directive.args[0].clone();
    let Some(zone) = directive.args[1].strip_prefix("zone=") else {
        return Err(directive.error("invalid zone"));
    };
    let Some((name, size)) = zone.rsplit_once(':') else {
        return Err(directive.error(format!("invalid zone \"{zone}\"")));
    };
    if name.is_empty() {
        return Err(directive.error(format!("invalid zone \"{zone}\"")));
    }
    let size = crate::core::value::parse_size(directive, size)?;
    if size == 0 {
        return Err(directive.error(format!("invalid zone size \"{zone}\"")));
    }
    let state = view.stream_state()?;
    if state.limit_conn_zones.contains_key(name) {
        return Err(directive.error(format!("duplicate zone \"{name}\"")));
    }
    // `ngx_stream_limit_conn_zone` compiles the key and records it in the zone.
    state.compile_value(&key)?;
    // `ngx_stream_limit_conn_zone`: the shared zone is looked up by name, so a reload reuses
    // the live counters instead of starting from zero.
    state
        .limit_conn_zones
        .insert(name.to_string(), shared_zone(name, size as usize));
    // Remember the source so `limit_conn` can evaluate the same value per session.
    state
        .limit_conn_key_sources
        .insert(name.to_string(), key);
    Ok(())
}

/// `limit_conn NAME N`.
fn handler_limit_conn(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(2)?;
    let name = directive.args[0].clone();
    let limit = crate::core::value::parse_usize(directive, &directive.args[1])?;
    if limit == 0 {
        return Err(directive.error(format!(
            "invalid number of connections \"{}\"",
            directive.args[1]
        )));
    }
    let state = view.stream_state()?;
    let Some(zone) = state.limit_conn_zones.get(&name).cloned() else {
        return Err(directive.error(format!(
            "unknown limit_conn_zone \"{name}\""
        )));
    };
    let key_source = owner_key_source(&directive.args[0], state);
    let mut conf = state
        .conf()
        .get::<LimitConnConf>(MODULE_NAME)
        .unwrap_or_default();
    conf.limits.push(Limit { zone, key_source });
    state.conf_mut().set(MODULE_NAME, conf);
    let mut limits = state
        .conf()
        .get::<LimitConnLimits>(MODULE_NAME)
        .unwrap_or_default();
    limits.0.insert(name, limit);
    state.conf_mut().set(MODULE_NAME, limits);
    Ok(())
}

/// The compiled key source of a zone, falling back to `$binary_remote_addr`.
fn owner_key_source(name: &str, state: &StreamState) -> String {
    state
        .limit_conn_key_sources
        .get(name)
        .cloned()
        .unwrap_or_else(|| "$binary_remote_addr".to_string())
}

fn handler_log_level(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let level = match directive.args[0].as_str() {
        "info" => LogLevel::Info,
        "notice" => LogLevel::Notice,
        "warn" => LogLevel::Warn,
        "error" => LogLevel::Error,
        other => return Err(directive.error(format!("invalid value \"{other}\""))),
    };
    let state = view.stream_state()?;
    let mut conf = state
        .conf()
        .get::<LimitConnConf>(MODULE_NAME)
        .unwrap_or_default();
    conf.log_level = level;
    state.conf_mut().set(MODULE_NAME, conf);
    Ok(())
}

fn handler_dry_run(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let dry_run = crate::core::value::parse_on_off(directive, &directive.args[0])?;
    let state = view.stream_state()?;
    let mut conf = state
        .conf()
        .get::<LimitConnConf>(MODULE_NAME)
        .unwrap_or_default();
    conf.dry_run = dry_run;
    state.conf_mut().set(MODULE_NAME, conf);
    Ok(())
}

/// `ngx_stream_limit_conn_init`: `ngx_array_push(&cmcf->phases[PREACCESS].handlers)`.
pub fn register(engine: &mut PhaseEngine) {
    engine.add(StreamPhase::PreAccess, MODULE_NAME, Box::new(handle));
}

/// `ngx_stream_limit_conn_handler`.
fn handle(session: &mut Session) -> HandlerResult {
    let Some(conf) = session.server_conf.get::<LimitConnConf>(MODULE_NAME) else {
        return HandlerResult::Declined;
    };
    if conf.limits.is_empty() {
        return HandlerResult::Declined;
    }
    let status = session
        .context
        .limit_conn_status
        .max(PASSED);
    session.context.limit_conn_status = status;
    for limit in &conf.limits {
        // `ngx_stream_complex_value(s, &ctx->key, &key)`: evaluate the zone key.
        let key = evaluate_key(session, &limit.key_source);
        if key.is_empty() {
            continue;
        }
        let site = session_limits(session);
        let limit_value = site.get(&limit.zone.name).copied().unwrap_or(1);
        let rejected = match limit.zone.acquire(&key, limit_value) {
            Ok(()) => {
                // Remember what to release in `ngx_stream_limit_conn_cleanup`.
                session.cleanups.limit_conn_keys.push((
                    Arc::clone(&limit.zone),
                    key.clone(),
                ));
                false
            }
            Err(_) => true,
        };
        if !rejected {
            continue;
        }
        let message = format!(
            "limiting connections by zone \"{}\", client: {}",
            limit.zone.name, session.remote.text
        );
        match conf.log_level {
            LogLevel::Info => log::info!("{message}"),
            LogLevel::Notice => log::info!("{message}"),
            LogLevel::Warn => log::warn!("{message}"),
            LogLevel::Error => log::error!("{message}"),
        }
        if conf.dry_run {
            session.context.limit_conn_status = REJECTED_DRY_RUN;
            continue;
        }
        session.context.limit_conn_status = REJECTED;
        return HandlerResult::Status(SessionOutcome::ServiceUnavailable);
    }
    HandlerResult::Declined
}

/// Evaluate the zone key: `$binary_remote_addr` has a special binary form in nginx
/// (`ngx_stream_variable_binary_remote_addr`), which is what keeps the key short.
fn evaluate_key(session: &mut Session, source: &str) -> Vec<u8> {
    if source == "$binary_remote_addr" {
        return match session.remote.address.ip() {
            std::net::IpAddr::V4(address) => address.octets().to_vec(),
            std::net::IpAddr::V6(address) => address.octets().to_vec(),
        };
    }
    // Otherwise evaluate the template through the compiled value the zone kept.
    let Ok(value) = crate::core::stream::ComplexValue::compile(source, &|name| {
        session.registry.index_of(name).unwrap_or(0)
    }) else {
        return Vec::new();
    };
    value.eval(session).unwrap_or_default()
}

/// The `limit_conn N` values of the server, keyed by zone name.
fn session_limits(
    session: &Session,
) -> BTreeMap<String, usize> {
    session
        .server_conf
        .get::<LimitConnLimits>(MODULE_NAME)
        .map(|limits| limits.0)
        .unwrap_or_default()
}

/// `limit_conn NAME N` values, stored next to the configuration.
#[derive(Clone, Debug, Default)]
pub struct LimitConnLimits(pub BTreeMap<String, usize>);

/// `$limit_conn_status`.
pub static LIMIT_CONN_STATUS: LimitConnStatus = LimitConnStatus;

pub struct LimitConnStatus;

impl Provider for LimitConnStatus {
    fn get(&self, session: &mut Session, _name: &str, _upvalue: usize) -> Option<Value> {
        let text = match session.context.limit_conn_status {
            PASSED => "PASSED",
            REJECTED => "REJECTED",
            REJECTED_DRY_RUN => "REJECTED_DRY_RUN",
            _ => "",
        };
        Some(Value::found(text))
    }
}

/// The `crc32` hash nginx uses for the `limit_conn` tree, kept for the debug log.
#[allow(dead_code)]
pub fn key_hash(key: &[u8]) -> u32 {
    crc32::crc32_long(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_zone_counts_until_the_limit() {
        let zone = ConnZone::new("addr", 1024);
        assert!(zone.acquire(b"a", 2).is_ok());
        assert!(zone.acquire(b"a", 2).is_ok());
        assert_eq!(zone.acquire(b"a", 2), Err(2));
        zone.release(b"a");
        assert!(zone.acquire(b"a", 2).is_ok());
        zone.release(b"a");
        zone.release(b"a");
        assert_eq!(zone.lookup(b"a"), 0);
    }

    #[test]
    fn keys_are_independent() {
        let zone = ConnZone::new("addr", 1024);
        assert!(zone.acquire(b"a", 1).is_ok());
        assert_eq!(zone.acquire(b"a", 1), Err(1));
        assert!(zone.acquire(b"b", 1).is_ok());
    }

    #[test]
    fn releasing_an_unknown_key_is_harmless() {
        let zone = ConnZone::new("addr", 1024);
        zone.release(b"missing");
        assert_eq!(zone.lookup(b"missing"), 0);
    }

    #[test]
    fn a_shared_zone_keeps_its_counters_across_reloads() {
        // `shared_zone` is keyed by name, so recompiling the same `limit_conn_zone` (a
        // reload) must hand back the same live tree, like nginx's shared memory zone.
        let zone = shared_zone("reload-zone", 1024);
        assert!(zone.acquire(b"peer", 5).is_ok());
        let again = shared_zone("reload-zone", 1024);
        assert_eq!(again.lookup(b"peer"), 1);
        assert!(Arc::ptr_eq(&zone, &again));
        again.release(b"peer");
        assert_eq!(zone.lookup(b"peer"), 0);
    }

    #[test]
    fn distinct_names_get_distinct_zones() {
        let first = shared_zone("zone-a", 1024);
        let second = shared_zone("zone-b", 1024);
        assert!(!Arc::ptr_eq(&first, &second));
        assert!(first.acquire(b"k", 1).is_ok());
        assert_eq!(second.lookup(b"k"), 0);
        first.release(b"k");
    }
}

/// Publish the module's variables into the registry (`ngx_stream_*_add_variables`).
pub fn register_variables(variables: &mut crate::core::stream::Variables) {
    let provided: [(&'static str, &'static dyn Provider); 1] = [("limit_conn_status", &LIMIT_CONN_STATUS),];
    for (name, provider) in provided {
        let owned: &'static str = Box::leak(name.to_string().into_boxed_str());
        variables.add_provider(owned, provider, false);
    }
}