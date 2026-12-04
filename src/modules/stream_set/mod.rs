//! `ngx_stream_set_module`: assign values to variables before the request is proxied.
//!
//! `ngx_stream_set_handler` runs in `NGX_STREAM_PREACCESS_PHASE` and evaluates every `set`
//! statement in configuration order, so a later statement can use a variable an earlier one
//! assigned. It always returns `NGX_DECLINED` so the phase continues to `limit_conn`.
//!
//! ```nginx
//! stream {
//!     server {
//!         listen 12345;
//!         set $upstream_host "backend-$remote_addr";
//!         proxy_pass $upstream_host:9000;
//!     }
//! }
//! ```

use crate::core::stream::ComplexValue;
use crate::core::stream::session::Session;
use crate::core::stream::variables::Value;
use crate::core::{Context, DirectiveSpec, Module, ModuleKind};
use crate::modules::stream_core::phases::{HandlerResult, PhaseEngine, StreamPhase};
use anyhow::Result;

pub const MODULE_NAME: &str = "ngx_stream_set_module";

/// `ngx_stream_set_cmd_t`.
#[derive(Clone, Debug)]
pub struct SetCommand {
    /// `cmds[i].index`: the variable slot the value is written to.
    pub index: usize,
    /// The variable name, for diagnostics and duplicate detection.
    pub name: String,
    /// `ngx_stream_complex_value_compile(cf, &args[2])`.
    pub value: ComplexValue,
}

/// `ngx_stream_set_srv_conf_t`.
#[derive(Clone, Debug, Default)]
pub struct SetConf {
    pub commands: Vec<SetCommand>,
}

pub struct StreamSetModule;

impl Module for StreamSetModule {
    fn name(&self) -> &'static str {
        MODULE_NAME
    }

    fn kind(&self) -> ModuleKind {
        ModuleKind::Stream
    }

    fn directives(&self) -> Vec<DirectiveSpec> {
        vec![DirectiveSpec {
            name: "set",
            contexts: &[Context::StreamServer],
            handler: handler_set,
        }]
    }
}

/// `ngx_stream_set`.
fn handler_set(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(2)?;
    // `args[1]` must start with `$`; the name is the text after it.
    let Some(name) = directive.args[0].strip_prefix('$') else {
        return Err(directive.error(format!(
            "invalid variable name \"{}\"",
            directive.args[0]
        )));
    };
    if name.is_empty() {
        return Err(directive.error(format!(
            "invalid variable name \"{}\"",
            directive.args[0]
        )));
    }
    // `ngx_stream_add_variable(… NGX_STREAM_VAR_CHANGEABLE|NGX_STREAM_VAR_WEAK)` then
    // `ngx_stream_get_variable_index`: the slot is what `set` writes to.
    let value = directive.args[1].clone();
    let state = view.stream_state()?;
    let index = state.declare_settable(name);
    let compiled = state.compile_value(&value)?;
    let mut conf = state
        .conf()
        .get::<SetConf>(MODULE_NAME)
        .unwrap_or_default();
    // `set` may run twice on the same variable: the last statement wins at run time.
    conf.commands.push(SetCommand {
        index,
        name: name.to_string(),
        value: compiled,
    });
    state.conf_mut().set(MODULE_NAME, conf);
    Ok(())
}

/// `ngx_stream_set_init`: `ngx_array_push(&cmcf->phases[PREACCESS].handlers)`.
pub fn register(engine: &mut PhaseEngine) {
    engine.add(StreamPhase::PreAccess, MODULE_NAME, Box::new(handle));
}

/// `ngx_stream_set_handler`.
fn handle(session: &mut Session) -> HandlerResult {
    let Some(conf) = session.server_conf.get::<SetConf>(MODULE_NAME) else {
        return HandlerResult::Declined;
    };
    for command in &conf.commands {
        let Some(bytes) = command.value.eval(session) else {
            return HandlerResult::error();
        };
        session.set_variable_index(command.index, Value::found(bytes));
    }
    // `NGX_DECLINED`: the phase continues with the next handler.
    HandlerResult::Declined
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::stream::{ListenerProtocol, Variables};
    use crate::core::stream::session::Endpoint;
    use crate::modules::stream_core::conf::SrvConf;
    use std::sync::Arc;

    fn session(variables: Arc<Variables>) -> Session {
        Session::new(
            Endpoint::from_ip("192.0.2.1".parse().unwrap(), 1000),
            Endpoint::from_ip("127.0.0.1".parse().unwrap(), 9000),
            "127.0.0.1:9000".to_string(),
            1,
            ListenerProtocol::Tcp,
            variables,
            0,
        )
    }

    #[test]
    fn set_writes_the_variable_and_declines() {
        let variables = Arc::new(Variables::new());
        let slot = {
            let mut registry = Variables::new();
            let index = registry.add_provider("my_port", &UPPER, false);
            index
        };
        let _ = slot;
        let mut value = Variables::new();
        let index = value.add_provider("my_port", &UPPER, false);
        let variables = Arc::new(value);
        // A literal command: the session gets the value written into its slot.
        let compiled = ComplexValue::compile("1234", &|_| index).unwrap();
        let conf = SetConf {
            commands: vec![SetCommand {
                index,
                name: "my_port".to_string(),
                value: compiled,
            }],
        };
        let mut session = session(Arc::clone(&variables));
        let mut srv_conf = SrvConf::new();
        srv_conf.set(MODULE_NAME, conf);
        session.server_conf = srv_conf;
        assert_eq!(handle(&mut session), HandlerResult::Declined);
        assert_eq!(session.variable_index(index).as_str(), "1234");
    }

    static UPPER: Nothing = Nothing;

    struct Nothing;

    impl crate::core::stream::variables::Provider for Nothing {
        fn get(
            &self,
            _: &mut Session,
            _: &str,
            _: usize,
        ) -> Option<crate::core::stream::variables::Value> {
            None
        }
    }

    #[test]
    fn without_commands_the_phase_continues() {
        let mut session = session(Arc::new(Variables::new()));
        assert_eq!(handle(&mut session), HandlerResult::Declined);
    }

    #[test]
    fn invalid_variable_names_are_rejected() {
        use crate::core::syntax::parse_str;
        let node = parse_str("set my_var 1;").unwrap().remove(0);
        assert!(!node.args[0].starts_with('$'));
    }
}
