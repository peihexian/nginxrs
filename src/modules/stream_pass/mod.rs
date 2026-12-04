//! `ngx_stream_pass_module`: hand a connection back to another `listen` in the same process.
//!
//! `pass address:port` is the stream equivalent of an internal redirect: the connection is
//! given to the listener that matches the address, which then routes it again through the
//! phases. Typical use is `ssl_preread` plus `map`:
//!
//! ```nginx
//! stream {
//!     map $ssl_preread_server_name $name {
//!         default        backend.example.com;
//!         other.example.com  other;
//!     }
//!     server {
//!         listen 8443;
//!         ssl_preread on;
//!         pass $name;
//!     }
//!     server { listen 8444; proxy_pass 127.0.0.1:9000; }
//! }
//! ```
//!
//! `ngx_stream_pass_handler` refuses a session that already buffered preread data and a pass
//! chain longer than `NGX_STREAM_PASS_MAX_PASSES` (10).

use crate::core::stream::ComplexValue;
use crate::core::stream::session::{Session, SessionOutcome};
use crate::core::{Context, DirectiveSpec, Module, ModuleKind};
use crate::modules::stream_core::conf::ContentHandler;
use crate::modules::stream_core::runtime::{StreamRuntime, Transport};
use anyhow::Result;
use std::net::SocketAddr;
use std::sync::Arc;

pub const MODULE_NAME: &str = "ngx_stream_pass_module";

/// `NGX_STREAM_PASS_MAX_PASSES`.
pub const MAX_PASSES: usize = 10;

/// `ngx_stream_pass_srv_conf_t`.
#[derive(Clone, Debug)]
pub struct PassSrvConf {
    /// The literal target, parsed at configuration time.
    pub addr: Option<SocketAddr>,
    /// The compiled target when it contains variables.
    pub addr_value: Option<ComplexValue>,
}

impl PassSrvConf {
    pub fn target_text(&self) -> String {
        match (&self.addr, &self.addr_value) {
            (Some(address), _) => address.to_string(),
            (None, Some(value)) => value.source().to_string(),
            _ => String::new(),
        }
    }
}

pub struct StreamPassModule;

impl Module for StreamPassModule {
    fn name(&self) -> &'static str {
        MODULE_NAME
    }

    fn kind(&self) -> ModuleKind {
        ModuleKind::Stream
    }

    fn directives(&self) -> Vec<DirectiveSpec> {
        vec![DirectiveSpec {
            name: "pass",
            contexts: &[Context::StreamServer],
            handler: handler_pass,
        }]
    }
}

fn handler_pass(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let state = view.stream_state()?;
    if state.core().handler.is_some() {
        return Err(directive.error("directive is duplicate"));
    }
    let value = &directive.args[0];
    let conf = if value.contains('$') {
        PassSrvConf {
            addr: None,
            addr_value: Some(state.compile_value(value)?),
        }
    } else {
        let addresses = crate::modules::stream_core::resolve_listen_addresses(value)
            .map_err(|error| directive.error(format!("{error} in \"{value}\" of the \"pass\" directive")))?;
        let Some(address) = addresses.first() else {
            return Err(directive.error("has no addresses"));
        };
        if value.ends_with(':') || (!value.contains(':') && !value.starts_with('[')) {
            return Err(directive.error("has no port"));
        }
        PassSrvConf {
            addr: Some(*address),
            addr_value: None,
        }
    };
    state.set_handler(ContentHandler::Pass(Arc::new(conf)));
    Ok(())
}

/// `ngx_stream_pass_handler`.
///
/// Returns the outcome for the *current* server; when the target listener is found the
/// connection continues there and this handler reports `Ok` without sending anything.
pub async fn run_pass(
    session: &mut Session,
    transport: &mut Transport,
    conf: &PassSrvConf,
    runtime: &Arc<StreamRuntime>,
) -> SessionOutcome {
    if session.protocol == crate::core::stream::session::ListenerProtocol::Udp {
        log::error!("cannot pass udp connection");
        return SessionOutcome::InternalServerError;
    }
    if session.has_buffered_input() {
        log::error!("cannot pass connection with preread data");
        return SessionOutcome::InternalServerError;
    }
    let target = match (&conf.addr, &conf.addr_value) {
        (Some(address), _) => Some(*address),
        (None, Some(value)) => {
            let Some(text) = value.eval_string(session) else {
                return SessionOutcome::InternalServerError;
            };
            match crate::modules::stream_core::resolve_listen_addresses(&text) {
                Ok( addresses) => addresses.first().copied(),
                Err(error) => {
                    log::error!("{error} in pass \"{text}\"");
                    return SessionOutcome::InternalServerError;
                }
            }
        }
        _ => None,
    };
    let Some(target) = target else {
        log::error!("no port in pass \"{}\"", conf.target_text());
        return SessionOutcome::InternalServerError;
    };
    // `ngx_stream_pass_check_cycle`.
    if sessions_taken(session) > MAX_PASSES {
        log::error!("stream pass cycle");
        return SessionOutcome::InternalServerError;
    }
    // `ngx_stream_pass_match` over `ngx_cycle->listening`.
    let matched = runtime.listener_entries().iter().find(|listener| {
        listener.protocol == crate::core::stream::session::ListenerProtocol::Tcp
            && listener.address.port() == target.port()
            && (listener.address.ip().is_unspecified()
                || listener.address.ip() == target.ip())
    });
    let Some(listener) = matched else {
        log::error!("port not found for \"{}\"", target);
        return SessionOutcome::Ok;
    };
    let Some(index) = runtime
        .listener_entries()
        .iter()
        .position(|candidate| std::ptr::eq(candidate.as_ref() as *const _, listener.as_ref() as *const _))
    else {
        return SessionOutcome::Ok;
    };
    let listener = Arc::clone(&runtime.listener_entries()[index]);
    // `c->listening = &ls[i]; c->local_sockaddr = addr->sockaddr; ls->handler(c)`.
    let address_conf = listener.address_conf(target.ip()).clone();
    if let Some(server) = runtime.server(address_conf.default_server) {
        session.bind_server(
            Arc::clone(&server.core),
            server.conf.clone(),
            address_conf.names.clone(),
        );
        session.local = crate::core::stream::session::Endpoint::from_ip(
            target.ip(),
            target.port(),
        );
        session.listen = listener.listen.clone();
        session.context.pass_count += 1;
        if let Some(handler) = server.core.handler.clone() {
            return match handler {
                ContentHandler::Proxy(conf) => {
                    crate::modules::stream_proxy::run_proxy(session, transport, &conf, runtime)
                        .await
                }
                ContentHandler::Return(conf) => {
                    crate::modules::stream_return::run_return(session, transport, &conf, runtime)
                        .await
                }
                ContentHandler::Pass(conf) => {
                    Box::pin(run_pass(session, transport, &conf, runtime)).await
                }
            };
        }
    }
    SessionOutcome::InternalServerError
}

fn sessions_taken(session: &Session) -> usize {
    session.context.pass_count
}
