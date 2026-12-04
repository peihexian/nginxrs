//! `ngx_http_degradation_module`: drop requests when the process runs out of memory.
//!
//! ```nginx
//! server {
//!     degradation sbrk=16m;            # nginx only
//!     if ($degraded) {
//!         return 204;                  # answer cheaply while degraded
//!     }
//! }
//! ```
//!
//! nginx publishes a single `$degraded` variable that is `1` once the worker's `sbrk(0)` grew
//! past the configured limit, and resets it back to `0` when the process shrinks again. The
//! check runs at most once per second (`ngx_http_degraded_variable`), so a busy server does
//! not pay for a `sbrk` call per request.
//!
//! This port keeps the same contract and evaluates the limit against the resident set size of
//! the process (Windows has no `sbrk`), which is the memory figure an operator can observe.

use crate::core::variables::VariableProvider;
use crate::core::{Context, DirectiveSpec, Module, ModuleKind};
use crate::modules::registry::DirectiveView;
use anyhow::Result;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const MODULE_NAME: &str = "ngx_http_degradation_module";

/// `degradation sbrk=16m;`: `NGX_HTTP_DEGRADATION_SHM` pairs the switch with an `sbrk=`
/// parameter.
fn parse_degradation(view: &mut DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    if directive.has_block() {
        return Err(directive.error("unexpected block"));
    }
    let mut limit: Option<u64> = None;
    for argument in &directive.args {
        match argument.split_once('=') {
            Some(("sbrk", value)) => limit = Some(crate::core::value::parse_size(directive, value)?),
            Some(("shm", _)) => {
                return Err(directive.error("degradation shm is not supported"));
            }
            _ => return Err(directive.error(format!("invalid parameter \"{argument}\""))),
        }
    }
    SBRK_LIMIT.store(limit.unwrap_or(0), Ordering::Relaxed);
    // A fresh configuration invalidates the cached reading.
    if let Ok(mut cache) = degraded_cache().lock() {
        *cache = None;
    }
    Ok(())
}

/// The configured `sbrk=` limit in bytes; `0` disables the check (`$degraded` is always `0`).
static SBRK_LIMIT: AtomicU64 = AtomicU64::new(0);

/// Last sample, so the reading is refreshed at most once a second (`ngx_http_degraded_variable`).
fn degraded_cache() -> &'static Mutex<Option<(Instant, bool)>> {
    static CACHE: OnceLock<Mutex<Option<(Instant, bool)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

/// `$degraded`: `1` when the process exceeds the configured memory limit.
pub struct DegradedVariable;

impl std::fmt::Debug for DegradedVariable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("DegradedVariable")
    }
}

impl VariableProvider for DegradedVariable {
    fn module(&self) -> &'static str {
        MODULE_NAME
    }

    fn get(&self, _state: &crate::core::http::RequestState) -> Option<String> {
        let limit = SBRK_LIMIT.load(Ordering::Relaxed);
        if limit == 0 {
            return Some("0".to_string());
        }
        // `ngx_http_degraded_variable` only re-checks once per second.
        if let Ok(mut cache) = degraded_cache().lock() {
            if let Some((sampled, degraded)) = *cache
                && sampled.elapsed() < Duration::from_secs(1)
            {
                return Some(if degraded { "1" } else { "0" }.to_string());
            }
            let degraded = process_resident_bytes().is_some_and(|used| used > limit);
            *cache = Some((Instant::now(), degraded));
            return Some(if degraded { "1" } else { "0" }.to_string());
        }
        Some("0".to_string())
    }
}

pub const DEGRADED: DegradedVariable = DegradedVariable;

/// Resident set size of this process, in bytes.
///
/// Linux exposes it through `/proc/self/statm`; platforms without `/proc` have no equivalent
/// and the sample is unavailable, which leaves `$degraded` at `0` — the same result nginx
/// reports when the `sbrk` check is not available.
fn process_resident_bytes() -> Option<u64> {
    let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
    let pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
    // `sysconf(_SC_PAGESIZE)`; every platform exposing `/proc` uses 4 KiB pages.
    Some(pages.saturating_mul(4096))
}

pub struct DegradationModule;

impl Module for DegradationModule {
    fn name(&self) -> &'static str {
        MODULE_NAME
    }

    fn kind(&self) -> ModuleKind {
        ModuleKind::Http
    }

    fn directives(&self) -> Vec<DirectiveSpec> {
        vec![DirectiveSpec {
            // `NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_1MORE`.
            name: "degradation",
            contexts: &[Context::Http, Context::Server, Context::Location],
            handler: parse_degradation,
        }]
    }

    fn variables(&self) -> Vec<(&'static str, &'static dyn VariableProvider)> {
        vec![("degraded", &DEGRADED)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> crate::core::http::RequestState {
        crate::core::http::RequestState::new(
            crate::core::http::ConnectionState::default(),
            crate::core::http::RequestLine::from_header(
                &pingora_http::RequestHeader::build("GET", b"/", None).unwrap(),
            ),
            Default::default(),
            &[],
        )
    }

    #[test]
    fn without_a_limit_the_variable_is_zero() {
        SBRK_LIMIT.store(0, Ordering::Relaxed);
        assert_eq!(DEGRADED.get(&state()).as_deref(), Some("0"));
    }

    #[test]
    fn a_huge_limit_leaves_the_process_healthy() {
        // Any real process is smaller than 1 TiB, so this exercises the sampled path.
        SBRK_LIMIT.store(1 << 40, Ordering::Relaxed);
        if let Ok(mut cache) = degraded_cache().lock() {
            *cache = None;
        }
        assert_eq!(DEGRADED.get(&state()).as_deref(), Some("0"));
        SBRK_LIMIT.store(0, Ordering::Relaxed);
    }

    #[test]
    fn parses_the_sbrk_parameter() {
        let registry = crate::modules::Registry::default_modules();
        let directives = crate::core::syntax::parse_str("degradation sbrk=16m;").unwrap();
        let mut states: Vec<crate::core::state::StateSlot> = vec![(
            "main",
            crate::core::StateInstance::new(crate::config::MainState::default()),
        )];
        let mut access = crate::core::state::StateAccess::new(&mut states);
        registry
            .dispatch(
                &directives[0],
                Context::Server,
                std::path::Path::new("."),
                &mut access,
                None,
            )
            .unwrap();
        assert_eq!(SBRK_LIMIT.load(Ordering::Relaxed), 16 * 1024 * 1024);
        SBRK_LIMIT.store(0, Ordering::Relaxed);
    }
}
