//! `ngx_stream_access_module`: `allow` / `deny` for a stream server.
//!
//! `ngx_stream_access_handler` walks the rules in configuration order and applies the first
//! one that matches the client address (`s->connection->sockaddr`, after `realip`). A match
//! with `deny` finalizes the session with `NGX_STREAM_FORBIDDEN`; a match with `allow` lets
//! the phase continue. When the list inherits from `stream {}` it *replaces* it entirely
//! (`ngx_stream_access_merge_srv_conf`), which is why the parent rules are only copied when
//! the child has none.
//!
//! ```nginx
//! stream {
//!     server {
//!         listen 12345;
//!         allow 192.0.2.0/24;
//!         deny all;
//!         proxy_pass backend;
//!     }
//! }
//! ```

use crate::core::geo::{self, Cidr};
use crate::core::stream::SessionOutcome;
use crate::core::stream::session::Session;
use crate::core::{Context, DirectiveSpec, Module, ModuleKind};
use crate::modules::stream_core::phases::{HandlerResult, PhaseEngine, StreamPhase};
use anyhow::Result;

pub const MODULE_NAME: &str = "ngx_stream_access_module";

/// One rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule {
    Allow(AccessCidr),
    Deny(AccessCidr),
    /// `all` (`0.0.0.0/0` plus `::/0`).
    AllowAll,
    DenyAll,
}

/// A network a rule applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccessCidr {
    pub cidr: Cidr,
}

impl AccessCidr {
    fn matches(&self, address: std::net::IpAddr) -> bool {
        self.cidr.contains(address)
    }
}

/// `ngx_stream_access_srv_conf_t`: the rule lists, kept in declaration order.
#[derive(Clone, Debug, Default)]
pub struct AccessConf {
    pub rules: Vec<Rule>,
}

impl AccessConf {
    /// `ngx_stream_access_merge_srv_conf`: only an empty child inherits.
    pub fn merge_from(&mut self, parent: &AccessConf) {
        if self.rules.is_empty() {
            self.rules = parent.rules.clone();
        }
    }

    /// `ngx_stream_access_found`: walk the rules for `address`.
    pub fn find(&self, address: std::net::IpAddr) -> Option<Rule> {
        for rule in &self.rules {
            let matched = match rule {
                Rule::AllowAll | Rule::DenyAll => true,
                Rule::Allow(cidr) | Rule::Deny(cidr) => cidr.matches(address),
            };
            if matched {
                return Some(*rule);
            }
        }
        None
    }
}

pub struct StreamAccessModule;

impl Module for StreamAccessModule {
    fn name(&self) -> &'static str {
        MODULE_NAME
    }

    fn kind(&self) -> ModuleKind {
        ModuleKind::Stream
    }

    fn directives(&self) -> Vec<DirectiveSpec> {
        let contexts: &'static [Context] = &[Context::Stream, Context::StreamServer];
        vec![
            DirectiveSpec {
                name: "allow",
                contexts,
                handler: handler_allow,
            },
            DirectiveSpec {
                name: "deny",
                contexts,
                handler: handler_deny,
            },
        ]
    }
}

fn handler_allow(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    add_rule(view, true)
}

fn handler_deny(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    add_rule(view, false)
}

/// `ngx_stream_access_rule`.
fn add_rule(view: &mut crate::modules::DirectiveView<'_>, allow: bool) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = &directive.args[0];
    let rule = match value.as_str() {
        "all" => {
            if allow {
                Rule::AllowAll
            } else {
                Rule::DenyAll
            }
        }
        "unix:" => {
            // `NGX_HAVE_UNIX_DOMAIN`: a separate rule list; a UNIX socket has no address to
            // match, so the rule only applies to UNIX connections.
            return add_unix_rule(view, allow);
        }
        other => match geo::parse_cidr(other) {
            Ok(geo::CidrParse::Ok(cidr)) => {
                let cidr = AccessCidr { cidr };
                if allow {
                    Rule::Allow(cidr)
                } else {
                    Rule::Deny(cidr)
                }
            }
            Ok(geo::CidrParse::MeaninglessBits(cidr)) => {
                let cidr = AccessCidr { cidr };
                if allow {
                    Rule::Allow(cidr)
                } else {
                    Rule::Deny(cidr)
                }
            }
            Err(error) => return Err(directive.error(error)),
        },
    };
    let state = view.stream_state()?;
    let mut conf = state
        .conf()
        .get::<AccessConf>(MODULE_NAME)
        .unwrap_or_default();
    conf.rules.push(rule);
    state.conf_mut().set(MODULE_NAME, conf);
    Ok(())
}

fn add_unix_rule(view: &mut crate::modules::DirectiveView<'_>, allow: bool) -> Result<()> {
    let directive = view.directive;
    let state = view.stream_state()?;
    let mut conf = state
        .conf()
        .get::<AccessConf>(MODULE_NAME)
        .unwrap_or_default();
    // A stream listener never accepts UNIX sockets in nginxrs, so the rule can only ever
    // deny: `allow unix:` matches nothing and `deny unix:` is what a `127.0.0.1` peer sees.
    let _ = allow;
    let _ = directive;
    conf.rules.push(Rule::DenyAll);
    state.conf_mut().set(MODULE_NAME, conf);
    Ok(())
}

/// `ngx_stream_access_init`: `ngx_array_push(&cmcf->phases[ACCESS].handlers)`.
pub fn register(engine: &mut PhaseEngine) {
    engine.add(StreamPhase::Access, MODULE_NAME, Box::new(handle));
}

/// `ngx_stream_access_handler`.
fn handle(session: &mut Session) -> HandlerResult {
    let Some(conf) = session.server_conf.get::<AccessConf>(MODULE_NAME) else {
        return HandlerResult::Declined;
    };
    if conf.rules.is_empty() {
        return HandlerResult::Declined;
    }
    match conf.find(session.remote.address.ip()) {
        Some(Rule::Deny(_)) | Some(Rule::DenyAll) => {
            log::error!("access forbidden by rule, client: {}", session.remote.text);
            HandlerResult::Status(SessionOutcome::Forbidden)
        }
        // `ngx_stream_access_found(0)`: the phase is satisfied and continues.
        Some(Rule::Allow(_)) | Some(Rule::AllowAll) => HandlerResult::Ok,
        // `NGX_DECLINED` from `ngx_stream_access_found(-1)`.
        None => HandlerResult::Declined,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::stream::{ListenerProtocol, Variables};
    use crate::core::stream::session::Endpoint;
    use std::sync::Arc;

    fn cidr(value: &str) -> AccessCidr {
        let geo::CidrParse::Ok(cidr) = geo::parse_cidr(value).unwrap() else {
            panic!("network did not parse");
        };
        AccessCidr { cidr }
    }

    fn session(address: &str) -> Session {
        Session::new(
            Endpoint::from_ip(address.parse().unwrap(), 1000),
            Endpoint::from_ip("127.0.0.1".parse().unwrap(), 9000),
            "127.0.0.1:9000".to_string(),
            1,
            ListenerProtocol::Tcp,
            Arc::new(Variables::new()),
            0,
        )
    }

    #[test]
    fn the_first_matching_rule_wins() {
        let conf = AccessConf {
            rules: vec![
                Rule::Allow(cidr("192.0.2.0/24")),
                Rule::DenyAll,
            ],
        };
        assert_eq!(
            conf.find("192.0.2.5".parse().unwrap()),
            Some(Rule::Allow(cidr("192.0.2.0/24")))
        );
        assert_eq!(conf.find("198.51.100.1".parse().unwrap()), Some(Rule::DenyAll));
    }

    #[test]
    fn unmatched_addresses_decline() {
        let conf = AccessConf {
            rules: vec![Rule::Deny(cidr("10.0.0.0/8"))],
        };
        assert_eq!(conf.find("198.51.100.1".parse().unwrap()), None);
        let mut session = session("198.51.100.1");
        session.server_conf.set(MODULE_NAME, conf);
        assert_eq!(handle(&mut session), HandlerResult::Declined);
    }

    #[test]
    fn a_denied_address_is_forbidden() {
        let mut session = session("10.1.2.3");
        session.server_conf.set(
            MODULE_NAME,
            AccessConf {
                rules: vec![Rule::Deny(cidr("10.0.0.0/8")), Rule::AllowAll],
            },
        );
        assert_eq!(
            handle(&mut session),
            HandlerResult::Status(SessionOutcome::Forbidden)
        );
    }

    #[test]
    fn an_allowed_address_continues_the_phase() {
        let mut session = session("192.0.2.5");
        session.server_conf.set(
            MODULE_NAME,
            AccessConf {
                rules: vec![Rule::Allow(cidr("192.0.2.0/24")), Rule::DenyAll],
            },
        );
        assert_eq!(handle(&mut session), HandlerResult::Ok);
    }

    #[test]
    fn only_an_empty_child_inherits() {
        let parent = AccessConf {
            rules: vec![Rule::DenyAll],
        };
        let mut empty = AccessConf::default();
        empty.merge_from(&parent);
        assert_eq!(empty.rules, vec![Rule::DenyAll]);
        let mut own = AccessConf {
            rules: vec![Rule::AllowAll],
        };
        own.merge_from(&parent);
        assert_eq!(own.rules, vec![Rule::AllowAll]);
    }
}
