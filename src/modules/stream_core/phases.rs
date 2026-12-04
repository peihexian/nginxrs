//! The stream phase engine (`ngx_stream_init_phase_handlers` / `ngx_stream_core_run_phases`).
//!
//! Each handler returns one of nginx's codes. The checkers turn them into control flow:
//!
//! | code | generic phase | preread phase |
//! |---|---|---|
//! | `NGX_OK` | next phase | next phase |
//! | `NGX_DECLINED` | next handler | next handler |
//! | `NGX_AGAIN` | suspend | read more, run again |
//! | `NGX_DONE` | suspend | suspend |
//! | other | finalize with that status | finalize with that status |
//!
//! The CONTENT phase is special: it has exactly one checker that calls the selected server's
//! handler and never continues (`ngx_stream_core_content_phase`).

use crate::core::stream::SessionOutcome;
use std::sync::Arc;

/// The phases, in execution order (`ngx_stream_phases`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum StreamPhase {
    /// `NGX_STREAM_POST_ACCEPT_PHASE`: `realip`.
    PostAccept,
    /// `NGX_STREAM_PREACCESS_PHASE`: `limit_conn`, `set`.
    PreAccess,
    /// `NGX_STREAM_ACCESS_PHASE`: `access`.
    Access,
    /// `NGX_STREAM_SSL_PHASE`: `ssl` (the handshake runs before the phases).
    Ssl,
    /// `NGX_STREAM_PREREAD_PHASE`: `ssl_preread`.
    Preread,
    /// `NGX_STREAM_CONTENT_PHASE`: `proxy_pass`, `return`, `pass`.
    Content,
    /// `NGX_STREAM_LOG_PHASE`: `access_log`.
    Log,
}

impl StreamPhase {
    /// Every phase before the log phase; the log handlers run after finalization.
    pub const PIPELINE: [StreamPhase; 5] = [
        StreamPhase::PostAccept,
        StreamPhase::PreAccess,
        StreamPhase::Access,
        StreamPhase::Ssl,
        StreamPhase::Preread,
    ];

    pub fn index(self) -> usize {
        match self {
            StreamPhase::PostAccept => 0,
            StreamPhase::PreAccess => 1,
            StreamPhase::Access => 2,
            StreamPhase::Ssl => 3,
            StreamPhase::Preread => 4,
            StreamPhase::Content => 5,
            StreamPhase::Log => 6,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            StreamPhase::PostAccept => "post_accept",
            StreamPhase::PreAccess => "preaccess",
            StreamPhase::Access => "access",
            StreamPhase::Ssl => "ssl",
            StreamPhase::Preread => "preread",
            StreamPhase::Content => "content",
            StreamPhase::Log => "log",
        }
    }
}

/// `ngx_int_t` as returned by a phase handler.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandlerResult {
    /// `NGX_OK`
    Ok,
    /// `NGX_DECLINED`
    Declined,
    /// `NGX_AGAIN`
    Again,
    /// `NGX_DONE`
    Done,
    /// Any other status: finalize the session with it.
    Status(SessionOutcome),
}

impl HandlerResult {
    /// `NGX_ERROR` from a handler becomes a 500 (`ngx_stream_core_generic_phase`).
    pub fn error() -> Self {
        HandlerResult::Status(SessionOutcome::InternalServerError)
    }
}

/// One registered handler (`ph->handler`).
pub struct PhaseHandler {
    pub module: &'static str,
    pub run: Box<dyn Fn(&mut crate::core::stream::Session) -> HandlerResult + Send + Sync>,
}

/// The handlers of every phase, in registration order (`cmcf->phases`).
#[derive(Clone, Default)]
pub struct PhaseEngine {
    phases: Vec<Vec<Arc<PhaseHandler>>>,
}

impl PhaseEngine {
    pub fn new() -> Self {
        Self {
            phases: (0..7).map(|_| Vec::new()).collect(),
        }
    }

    /// `ngx_array_push(&cmcf->phases[phase].handlers)`.
    pub fn add(
        &mut self,
        phase: StreamPhase,
        module: &'static str,
        run: Box<dyn Fn(&mut crate::core::stream::Session) -> HandlerResult + Send + Sync>,
    ) {
        if let Some(list) = self.phases.get_mut(phase.index()) {
            list.push(Arc::new(PhaseHandler { module, run }));
        }
    }

    pub fn handlers(&self, phase: StreamPhase) -> &[Arc<PhaseHandler>] {
        self.phases
            .get(phase.index())
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    pub fn has_handlers(&self, phase: StreamPhase) -> bool {
        !self.handlers(phase).is_empty()
    }
}

impl std::fmt::Debug for PhaseEngine {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut map = formatter.debug_map();
        for (index, list) in self.phases.iter().enumerate() {
            if list.is_empty() {
                continue;
            }
            let names: Vec<&str> = list.iter().map(|handler| handler.module).collect();
            map.entry(&index, &names);
        }
        map.finish()
    }
}

/// `ngx_stream_core_generic_phase` (also the preread checker, whose `NGX_AGAIN` the caller
/// resolves by reading more data).
///
/// Returns `Ok(())` when the phase is satisfied and the pipeline continues.
pub fn run_generic_phase(
    session: &mut crate::core::stream::Session,
    engine: &PhaseEngine,
    phase: StreamPhase,
) -> Result<PhaseFlow, SessionOutcome> {
    for handler in engine.handlers(phase) {
        match (handler.run)(session) {
            HandlerResult::Ok => return Ok(PhaseFlow::NextPhase),
            HandlerResult::Declined => continue,
            HandlerResult::Again | HandlerResult::Done => return Ok(PhaseFlow::Suspend),
            HandlerResult::Status(outcome) => return Err(outcome),
        }
    }
    Ok(PhaseFlow::NextPhase)
}

/// What the caller must do after a phase checker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PhaseFlow {
    /// Continue with the next phase (`s->phase_handler = ph->next`).
    NextPhase,
    /// Stop the loop and wait for an event.
    Suspend,
}

/// `ngx_stream_*_init` (the `postconfiguration` of every stream module): push each module's
/// handler onto its phase, in Nginx's module order.
///
/// | phase | modules |
/// |---|---|
/// | POST_ACCEPT | `realip` |
/// | PREACCESS | `limit_conn`, `set` |
/// | ACCESS | `access` |
/// | PREREAD | `ssl_preread` |
/// | LOG | `log` |
pub fn register_handlers(engine: &mut PhaseEngine, state: &crate::modules::stream_core::StreamState) {
    use crate::modules::stream_core::StreamState;
    let _ = state;
    // The handlers read their configuration from the session's `srv_conf`, so they do not
    // capture compile-time state and can be registered once for the whole process.
    crate::modules::stream_realip::register(engine);
    crate::modules::stream_access::register(engine);
    crate::modules::stream_limit_conn::register(engine);
    crate::modules::stream_set::register(engine);
    crate::modules::stream_log::register(engine);
    crate::modules::stream_ssl_preread::register(engine);
    let _: &StreamState = state;
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::stream::{
        Endpoint, ListenerProtocol, Session, SessionOutcome, Variables,
    };
    use std::sync::Arc;
    use std::sync::Mutex;

    pub(crate) fn test_session() -> Session {
        let ip = "127.0.0.1".parse().unwrap();
        Session::new(
            Endpoint::from_ip(ip, 1000),
            Endpoint::from_ip(ip, 2000),
            "127.0.0.1:2000".to_string(),
            1,
            ListenerProtocol::Tcp,
            Arc::new(Variables::new()),
            0,
        )
    }

    #[test]
    fn generic_phase_skips_declined_and_continues_on_ok() {
        let mut engine = PhaseEngine::new();
        let calls = Arc::new(Mutex::new(Vec::new()));
        for (name, result) in [
            ("a", HandlerResult::Declined),
            ("b", HandlerResult::Ok),
            ("c", HandlerResult::Ok),
        ] {
            let calls = Arc::clone(&calls);
            let label = name.to_string();
            engine.add(
                StreamPhase::Access,
                name,
                Box::new(move |_: &mut Session| {
                    calls.lock().unwrap().push(label.clone());
                    result
                }),
            );
        }
        let mut session = test_session();
        let flow = run_generic_phase(&mut session, &engine, StreamPhase::Access).unwrap();
        assert_eq!(flow, PhaseFlow::NextPhase);
        assert_eq!(&*calls.lock().unwrap(), &["a", "b"]);
    }

    #[test]
    fn a_status_ends_the_session() {
        let mut engine = PhaseEngine::new();
        engine.add(
            StreamPhase::Access,
            "deny",
            Box::new(|_: &mut Session| HandlerResult::Status(SessionOutcome::Forbidden)),
        );
        let mut session = test_session();
        let error = run_generic_phase(&mut session, &engine, StreamPhase::Access).unwrap_err();
        assert_eq!(error, SessionOutcome::Forbidden);
    }

    #[test]
    fn again_suspends() {
        let mut engine = PhaseEngine::new();
        engine.add(
            StreamPhase::Preread,
            "preread",
            Box::new(|_: &mut Session| HandlerResult::Again),
        );
        let mut session = test_session();
        let flow = run_generic_phase(&mut session, &engine, StreamPhase::Preread).unwrap();
        assert_eq!(flow, PhaseFlow::Suspend);
    }

    #[test]
    fn empty_phases_continue() {
        let engine = PhaseEngine::new();
        let mut session = test_session();
        for phase in StreamPhase::PIPELINE {
            assert_eq!(
                run_generic_phase(&mut session, &engine, phase).unwrap(),
                PhaseFlow::NextPhase
            );
        }
    }
}
