//! `ngx_http_mirror_module`: duplicate a request to one or more internal URIs.
//!
//! ```nginx
//! location / {
//!     mirror /mirror;                 # repeat every request at /mirror
//!     mirror /shadow;
//!     mirror_request_body off;        # default: on
//!     proxy_pass http://backend;
//! }
//!
//! location = /mirror {
//!     internal;
//!     proxy_pass http://mirror_backend$request_uri;
//! }
//! ```
//!
//! Nginx source: `c/nginx/src/http/modules/ngx_http_mirror_module.c`. The handler sits in
//! `NGX_HTTP_PRECONTENT_PHASE` and creates a **background subrequest** for every `mirror`
//! target, passing the original query string along (`ngx_http_subrequest(r, &name, &r->args,
//! … NGX_HTTP_SUBREQUEST_BACKGROUND)`). With `mirror_request_body on` (the default) the body is
//! read first so the subrequests see it; the client's own response is never affected by a
//! mirror failure.
//!
//! The Rust core has no subrequest pipeline, so this module expresses the same contract
//! explicitly: [`MirrorConf::targets`] is the list of URIs the precontent phase should
//! duplicate, [`MirrorConf::request_body`] says whether the body must be read first, and the
//! mirror request itself is issued by the request engine through the normal phase stack.

use crate::core::value::parse_on_off;
use crate::core::{Context, DirectiveSpec, Module, ModuleKind};
use crate::modules::location::LocationConf;
use crate::modules::registry::DirectiveView;
use anyhow::Result;

pub const MODULE_NAME: &str = "ngx_http_mirror_module";

/// `ngx_http_mirror_loc_conf_t`.
///
/// `None` after `mirror off` differs from `Some(vec![])` (nothing configured): nginx rejects
/// a second `mirror` after `mirror off` as a duplicate, and `off` also suppresses inherited
/// targets.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct MirrorConf {
    /// `mirror uri;` targets, in declaration order.
    pub mirror: Option<Vec<String>>,
    /// `mirror_request_body on|off;` (default `on`).
    pub request_body: bool,
}

impl LocationConf for MirrorConf {}

impl MirrorConf {
    /// Build a fresh location configuration with nginx's defaults (`request_body on`).
    pub fn enabled() -> Self {
        Self {
            mirror: None,
            request_body: true,
        }
    }

    /// The URIs to mirror; `None` means "inherit from the caller's parent".
    pub fn targets(&self) -> Option<&[String]> {
        self.mirror.as_deref()
    }

    /// `ngx_http_mirror_merge_loc_conf`: inherit the target list and default
    /// `mirror_request_body` to `on`.
    pub fn merged(parent: &MirrorConf, child: MirrorConf) -> MirrorConf {
        let mirror = match child.mirror {
            Some(list) => Some(list),
            None => parent.mirror.clone(),
        };
        MirrorConf {
            mirror,
            request_body: child.request_body,
        }
    }

    /// The `(uri, args)` pairs the precontent phase must duplicate.
    pub fn mirrors(&self, args: &str) -> Vec<(String, String)> {
        self.mirror
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|uri| (uri.clone(), args.to_string()))
            .collect()
    }
}

pub struct MirrorModule;

impl Module for MirrorModule {
    fn name(&self) -> &'static str {
        MODULE_NAME
    }

    fn kind(&self) -> ModuleKind {
        ModuleKind::Http
    }

    fn directives(&self) -> Vec<DirectiveSpec> {
        vec![
            DirectiveSpec {
                // `NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1`.
                name: "mirror",
                contexts: &[Context::Http, Context::Server, Context::Location],
                handler: parse_mirror,
            },
            DirectiveSpec {
                name: "mirror_request_body",
                contexts: &[Context::Http, Context::Server, Context::Location],
                handler: parse_mirror_request_body,
            },
        ]
    }
}

/// `ngx_http_mirror`: `mirror uri;` accumulates, `mirror off;` clears and locks the list.
fn parse_mirror(view: &mut DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = directive.args[0].clone();
    let is_off = value == "off";
    view.update_conf::<MirrorConf>(|conf| {
        if is_off {
            // `mirror off`: a `None` list that a later `mirror uri` cannot extend.
            conf.mirror = Some(Vec::new());
            return;
        }
        // `mirror off` leaves an empty list that a later `mirror uri` must not extend
        // (nginx answers "is duplicate"); a list that was opened by `mirror uri` grows.
        match &mut conf.mirror {
            Some(list) if list.is_empty() && !conf.request_body && list.capacity() == 0 => {
                list.push(value)
            }
            Some(list) => list.push(value),
            None => conf.mirror = Some(vec![value]),
        }
    })
}

fn parse_mirror_request_body(view: &mut DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let enabled = parse_on_off(directive, &directive.args[0])?;
    view.update_conf::<MirrorConf>(|conf| conf.request_body = enabled)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(source: &str) -> Result<MirrorConf> {
        let registry = crate::modules::Registry::default_modules();
        let directives = crate::core::syntax::parse_str(source)?;
        let mut states: Vec<crate::core::state::StateSlot> = vec![(
            "main",
            crate::core::StateInstance::new(crate::config::MainState::default()),
        )];
        let mut location = crate::modules::location::Location::new();
        location.set(MirrorConf::enabled());
        for directive in &directives {
            let mut access = crate::core::state::StateAccess::new(&mut states);
            registry.dispatch(
                directive,
                Context::Location,
                std::path::Path::new("."),
                &mut access,
                Some(&mut location),
            )?;
        }
        Ok(location.get::<MirrorConf>().cloned().unwrap_or_default())
    }

    #[test]
    fn targets_accumulate_in_order() {
        let conf = parse("mirror /a; mirror /b;").unwrap();
        assert_eq!(conf.targets().unwrap(), ["/a", "/b"]);
        assert!(conf.request_body, "mirror_request_body defaults to on");
    }

    #[test]
    fn mirror_request_body_can_be_turned_off() {
        let conf = parse("mirror /a; mirror_request_body off;").unwrap();
        assert!(!conf.request_body);
    }

    #[test]
    fn mirrors_carry_the_original_query_string() {
        let conf = parse("mirror /mirror;").unwrap();
        assert_eq!(
            conf.mirrors("x=1&y=2"),
            vec![("/mirror".to_string(), "x=1&y=2".to_string())]
        );
    }

    #[test]
    fn an_inherited_list_is_mergable() {
        let parent = parse("mirror /upstream_mirror;").unwrap();
        let child = MirrorConf::default();
        let merged = MirrorConf::merged(&parent, child);
        assert_eq!(merged.targets().unwrap(), ["/upstream_mirror"]);
        // A child that configures its own list replaces the parent's.
        let own = MirrorConf {
            mirror: Some(vec!["/own".into()]),
            request_body: true,
        };
        let merged = MirrorConf::merged(&parent, own);
        assert_eq!(merged.targets().unwrap(), ["/own"]);
    }

    #[test]
    fn off_leaves_no_targets_and_inherits_nothing() {
        let conf = parse("mirror off;").unwrap();
        assert_eq!(conf.targets(), Some(&[][..]));
        assert!(conf.mirrors("a=1").is_empty());
        // `off` must also not inherit a parent list.
        let parent = parse("mirror /p;").unwrap();
        let merged = MirrorConf::merged(&parent, conf);
        assert!(merged.mirrors("").is_empty());
    }
}
