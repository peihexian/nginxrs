//! `ngx_stream_return_module`: `return <text>` answers the session with a literal or a
//! template and closes the connection.
//!
//! `ngx_stream_return_handler` evaluates the text, writes it through the stream write filter
//! (`ngx_stream_top_filter`), and finalizes the session with `NGX_STREAM_OK`. The text is a
//! compiled complex value, so `return "hello $remote_addr\n"` works exactly like in nginx.
//!
//! ```nginx
//! stream {
//!     server {
//!         listen 12345;
//!         return "hello $remote_addr\n";
//!     }
//! }
//! ```

use crate::core::stream::ComplexValue;
use crate::core::stream::session::{Session, SessionOutcome};
use crate::core::{Context, DirectiveSpec, Module, ModuleKind};
use crate::modules::stream_core::conf::ContentHandler;
use crate::modules::stream_core::runtime::{StreamRuntime, Transport};
use anyhow::Result;
use std::sync::Arc;

pub const MODULE_NAME: &str = "ngx_stream_return_module";

/// `ngx_stream_return_srv_conf_t`.
#[derive(Clone, Debug)]
pub struct ReturnSrvConf {
    pub text: ComplexValue,
}

pub struct StreamReturnModule;

impl Module for StreamReturnModule {
    fn name(&self) -> &'static str {
        MODULE_NAME
    }

    fn kind(&self) -> ModuleKind {
        ModuleKind::Stream
    }

    fn directives(&self) -> Vec<DirectiveSpec> {
        vec![DirectiveSpec {
            name: "return",
            contexts: &[Context::StreamServer],
            handler: handler_return,
        }]
    }
}

fn handler_return(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let state = view.stream_state()?;
    if state.core().handler.is_some() {
        return Err(directive.error("directive is duplicate"));
    }
    let text = state.compile_value(&directive.args[0])?;
    state.set_handler(ContentHandler::Return(Arc::new(ReturnSrvConf { text })));
    Ok(())
}

/// `ngx_stream_return_handler`.
pub async fn run_return(
    session: &mut Session,
    transport: &mut Transport,
    conf: &ReturnSrvConf,
    runtime: &Arc<StreamRuntime>,
) -> SessionOutcome {
    let _ = runtime;
    let Some(text) = conf.text.eval(session) else {
        return SessionOutcome::InternalServerError;
    };
    if text.is_empty() {
        // `text.len == 0`: nothing to send, the session just ends.
        return SessionOutcome::Ok;
    }
    match transport.write_all(&text).await {
        Ok(()) => {
            session.sent += text.len() as u64;
            let _ = transport.flush().await;
            SessionOutcome::Ok
        }
        Err(error) => {
            log::info!("send() to client failed: {error}");
            SessionOutcome::InternalServerError
        }
    }
}
