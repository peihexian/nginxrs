//! `ngx_stream_realip_module`: rewrite the client address from the PROXY protocol header.
//!
//! `ngx_stream_realip_handler` runs in `NGX_STREAM_POST_ACCEPT_PHASE`. It only acts when the
//! connection carries `c->proxy_protocol` (set by `listen … proxy_protocol`) *and* the
//! address the header came from is trusted by `set_real_ip_from`. The original peer is kept
//! in the module context so `$realip_remote_addr` and `$realip_remote_port` still report it.
//!
//! ```nginx
//! stream {
//!     server {
//!         listen 12345 proxy_protocol;
//!         set_real_ip_from 127.0.0.1;
//!         proxy_pass backend;
//!     }
//! }
//! ```

use crate::core::geo::{self, Cidr};
use crate::core::stream::session::{Endpoint, Session};
use crate::core::stream::variables::{Provider, Value};
use crate::core::{Context, DirectiveSpec, Module, ModuleKind};
use crate::modules::stream_core::phases::{HandlerResult, PhaseEngine, StreamPhase};
use anyhow::Result;

pub const MODULE_NAME: &str = "ngx_stream_realip_module";

/// `ngx_stream_realip_srv_conf_t`.
#[derive(Clone, Debug, Default)]
pub struct RealipConf {
    /// `from`: the networks whose `PROXY` header is trusted (`ngx_cidr_t` array).
    pub from: Vec<Cidr>,
}

pub struct StreamRealipModule;

impl Module for StreamRealipModule {
    fn name(&self) -> &'static str {
        MODULE_NAME
    }

    fn kind(&self) -> ModuleKind {
        ModuleKind::Stream
    }

    fn directives(&self) -> Vec<DirectiveSpec> {
        let contexts: &'static [Context] = &[Context::Stream, Context::StreamServer];
        vec![DirectiveSpec {
            name: "set_real_ip_from",
            contexts,
            handler: handler_set_real_ip_from,
        }]
    }

}

fn handler_set_real_ip_from(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let cidr = match geo::parse_cidr(&directive.args[0]) {
        Ok(geo::CidrParse::Ok(cidr)) => cidr,
        Ok(geo::CidrParse::MeaninglessBits(cidr)) => {
            log::warn!(
                "{}:{}: low address bits of {} are meaningless",
                directive.file.display(),
                directive.line,
                directive.args[0]
            );
            cidr
        }
        Err(error) => return Err(directive.error(error)),
    };
    let state = view.stream_state()?;
    let mut conf = state
        .conf()
        .get::<RealipConf>(MODULE_NAME)
        .unwrap_or_default();
    if conf.from.contains(&cidr) {
        log::warn!(
            "{}:{}: {} is duplicate",
            directive.file.display(),
            directive.line,
            directive.args[0]
        );
        return Ok(());
    }
    conf.from.push(cidr);
    state.conf_mut().set(MODULE_NAME, conf);
    Ok(())
}

/// `ngx_stream_realip_init`: `ngx_array_push(&cmcf->phases[POST_ACCEPT].handlers)`.
pub fn register(engine: &mut PhaseEngine) {
    engine.add(StreamPhase::PostAccept, MODULE_NAME, Box::new(handle));
}

/// `ngx_stream_realip_handler`.
fn handle(session: &mut Session) -> HandlerResult {
    let Some(conf) = session.server_conf.get::<RealipConf>(MODULE_NAME) else {
        return HandlerResult::Declined;
    };
    if conf.from.is_empty() {
        return HandlerResult::Declined;
    }
    // `c->proxy_protocol == NULL`.
    if session.proxy_protocol().is_none() {
        return HandlerResult::Declined;
    }
    // `ngx_cidr_match(c->sockaddr, rscf->from)`: the header must come from a trusted peer.
    // `c->sockaddr` is the real peer, which `apply_proxy_protocol` already replaced, so the
    // header records the original peer separately (see `SessionContext::proxy_peer`).
    let peer = session
        .context
        .proxy_peer
        .clone()
        .unwrap_or_else(|| session.remote.clone());
    if !geo::trusted(&conf.from, peer.address.ip()) {
        return HandlerResult::Declined;
    }
    // `ngx_stream_realip_set_addr`: save the peer, then adopt the header source.
    session.context.realip = Some((peer, None));
    HandlerResult::Declined
}

/// `$realip_remote_addr`.
pub static REALIP_REMOTE_ADDR: RealipRemoteAddr = RealipRemoteAddr;

pub struct RealipRemoteAddr;

impl Provider for RealipRemoteAddr {
    fn get(&self, session: &mut Session, _name: &str, _upvalue: usize) -> Option<Value> {
        // `ngx_stream_realip_ctx_t.sockaddr`, else `c->sockaddr`.
        let address = match &session.context.realip {
            Some((endpoint, _)) => endpoint.text.clone(),
            None => session.remote.text.clone(),
        };
        Some(Value::found(address))
    }
}

/// `$realip_remote_port`.
pub static REALIP_REMOTE_PORT: RealipRemotePort = RealipRemotePort;

pub struct RealipRemotePort;

impl Provider for RealipRemotePort {
    fn get(&self, session: &mut Session, _name: &str, _upvalue: usize) -> Option<Value> {
        // `ngx_stream_realip_remote_port_variable`: only `0 < port < 65536` is printed.
        let port = match &session.context.realip {
            Some((endpoint, _)) => endpoint.address.port(),
            None => session.remote.address.port(),
        };
        Some(Value::found(if port > 0 {
            port.to_string()
        } else {
            String::new()
        }))
    }
}

/// The address a session reports as its peer.
pub fn client_address(session: &Session) -> Endpoint {
    session.remote.clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::stream::{ListenerProtocol, ProxyProtocol, Variables};
    use std::sync::Arc;

    fn session() -> Session {
        Session::new(
            Endpoint::from_ip("10.1.2.3".parse().unwrap(), 5555),
            Endpoint::from_ip("127.0.0.1".parse().unwrap(), 9000),
            "127.0.0.1:9000".to_string(),
            1,
            ListenerProtocol::Tcp,
            Arc::new(Variables::new()),
            0,
        )
    }

    fn conf(trusted: &str) -> RealipConf {
        let geo::CidrParse::Ok(cidr) = geo::parse_cidr(trusted).unwrap() else {
            panic!("network did not parse");
        };
        RealipConf { from: vec![cidr] }
    }

    fn proxy(src: &str, port: u16) -> ProxyProtocol {
        ProxyProtocol {
            src_addr: Some(Endpoint::from_ip(src.parse().unwrap(), port)),
            ..Default::default()
        }
    }

    #[test]
    fn a_trusted_header_rewrites_the_address_and_keeps_the_peer() {
        let mut session = session();
        session.server_conf.set(MODULE_NAME, conf("10.0.0.0/8"));
        session.apply_proxy_protocol(proxy("198.51.100.1", 4321));
        handle(&mut session);
        assert_eq!(session.remote.text, "198.51.100.1");
        assert_eq!(
            REALIP_REMOTE_ADDR
                .get(&mut session, "realip_remote_addr", 0)
                .unwrap()
                .as_str(),
            "10.1.2.3"
        );
        assert_eq!(
            REALIP_REMOTE_PORT
                .get(&mut session, "realip_remote_port", 0)
                .unwrap()
                .as_str(),
            "5555"
        );
    }

    #[test]
    fn an_untrusted_peer_is_ignored() {
        let mut session = session();
        session.server_conf.set(MODULE_NAME, conf("192.0.2.0/24"));
        session.apply_proxy_protocol(proxy("198.51.100.1", 4321));
        // The header came from 10.1.2.3, which the trust list does not cover, so the module
        // declines and `$realip_remote_addr` keeps reporting the header source: `realip`
        // never saved a peer in this case.
        assert_eq!(handle(&mut session), HandlerResult::Declined);
        assert!(session.context.realip.is_none());
    }

    #[test]
    fn without_a_header_nothing_changes() {
        let mut session = session();
        session.server_conf.set(MODULE_NAME, conf("127.0.0.1"));
        assert_eq!(handle(&mut session), HandlerResult::Declined);
        assert!(session.context.realip.is_none());
        assert_eq!(
            REALIP_REMOTE_ADDR
                .get(&mut session, "realip_remote_addr", 0)
                .unwrap()
                .as_str(),
            "10.1.2.3"
        );
    }

    #[test]
    fn an_empty_trust_list_declines() {
        let mut session = session();
        session.server_conf.set(MODULE_NAME, RealipConf::default());
        session.apply_proxy_protocol(proxy("198.51.100.1", 4321));
        assert_eq!(handle(&mut session), HandlerResult::Declined);
        assert!(session.context.realip.is_none());
    }
}

/// Publish the module's variables into the registry (`ngx_stream_*_add_variables`).
pub fn register_variables(variables: &mut crate::core::stream::Variables) {
    let provided: [(&'static str, &'static dyn Provider); 2] = [("realip_remote_addr", &REALIP_REMOTE_ADDR), ("realip_remote_port", &REALIP_REMOTE_PORT),];
    for (name, provider) in provided {
        let owned: &'static str = Box::leak(name.to_string().into_boxed_str());
        variables.add_provider(owned, provider, false);
    }
}