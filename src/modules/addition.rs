//! `ngx_http_addition_filter_module`: prepend and/or append a body to a response.
//!
//! ```nginx
//! location / {
//!     add_before_body /header.html;
//!     add_after_body  /footer.html;
//!     addition_types  text/html;          # the default
//! }
//! ```
//!
//! The helper URIs are internal subrequests whose bodies are written around the main response.
//! Nginx source: `c/nginx/src/http/modules/ngx_http_addition_filter_module.c`, header filter:
//!
//! * only `200` responses are touched (`r->headers_out.status != NGX_HTTP_OK`);
//! * `Content-Length` and `Accept-Ranges` are cleared, because the body no longer matches the
//!   file;
//! * the `ETag` is weakened (`ngx_http_weak_etag`) so a cache can still validate it;
//! * `addition_types` gates on the response content type, and a `HEAD` request only gets the
//!   header decisions (`r->header_only` skips the body filter).
//!
//! The Rust core renders the helper URIs through the normal content handlers, which is what
//! the C subrequest does; this module owns the configuration and the header decisions.

use crate::core::{Context, DirectiveSpec, Module, ModuleKind};
use crate::modules::location::LocationConf;
use crate::modules::registry::DirectiveView;
use anyhow::Result;
use pingora_http::ResponseHeader;

pub const MODULE_NAME: &str = "ngx_http_addition_filter_module";

/// `ngx_http_addition_conf_t`.
///
/// `addition_types` starts at `ngx_http_html_default_types` (`text/html`) in
/// `ngx_http_addition_create_conf`, so `Default` carries that value: a location that only
/// writes `add_before_body` still filters HTML.
#[derive(Clone, Debug)]
pub struct AdditionConf {
    /// `add_before_body uri;`
    pub before_body: Option<String>,
    /// `add_after_body uri;`
    pub after_body: Option<String>,
    /// `addition_types` (`ngx_http_html_default_types`, i.e. `text/html`).
    pub types: Vec<String>,
}

impl Default for AdditionConf {
    fn default() -> Self {
        Self::enabled()
    }
}

impl LocationConf for AdditionConf {}

impl AdditionConf {
    /// A fresh location configuration with nginx's default types.
    pub fn enabled() -> Self {
        Self {
            before_body: None,
            after_body: None,
            types: vec!["text/html".to_string()],
        }
    }

    /// Whether the filter has anything to do (`conf->before_body.len == 0 && …`).
    pub fn active(&self) -> bool {
        self.before_body.is_some() || self.after_body.is_some()
    }

    /// `ngx_http_test_content_type(r, &conf->types)`.
    pub fn handles_type(&self, content_type: &str) -> bool {
        let content_type = content_type.split(';').next().unwrap_or("").trim();
        self.types.iter().any(|listed| {
            listed == "*" || listed.eq_ignore_ascii_case(content_type)
        })
    }

    /// `ngx_http_addition_merge_conf`: the child keeps its own values, otherwise inherits.
    pub fn merged(parent: &AdditionConf, child: AdditionConf) -> AdditionConf {
        let before_body = child
            .before_body
            .clone()
            .or_else(|| parent.before_body.clone());
        let after_body = child
            .after_body
            .clone()
            .or_else(|| parent.after_body.clone());
        let types = if child.types.is_empty() {
            parent.types.clone()
        } else {
            child.types
        };
        AdditionConf {
            before_body,
            after_body,
            types,
        }
    }
}

/// The body of one addition helper (`ngx_http_subrequest` for `add_before_body` /
/// `add_after_body`).
///
///
/// nginx runs the helper as a subrequest to the given URI; the helper normally points at a
/// `location =` block serving a static file or a `return`. The Rust core reads the mapped file
/// directly, which covers the static case that every `add_before_body /header.html` idiom
/// uses. A helper whose URI maps to no file contributes nothing, and a missing helper never
/// fails the main response (`NGX_HTTP_SUBREQUEST_IN_MEMORY` semantics for a failed helper).
pub async fn helper_body(
    location: &crate::modules::location::Location,
    uri: Option<&str>,
) -> Vec<u8> {
    let Some(uri) = uri else {
        return Vec::new();
    };
    // The helper is optional: an unreadable file simply adds nothing.
    let (root, mode) = crate::modules::static_files::reference_path(location);
    let (Some(root), Some(mode)) = (root, mode) else {
        return Vec::new();
    };
    let Some(path) = mode.map(&root, uri) else {
        return Vec::new();
    };
    // `MapMode::map` joins `root` with a relative path, so a failed read is the only
    // remaining outcome; the helper simply contributes nothing then.
    tokio::fs::read(path).await.unwrap_or_default()
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdditionDecision {
    /// The response passes through untouched.
    Skip,
    /// The body is wrapped with the configured additions.
    Apply,
}

/// `ngx_http_addition_header_filter`, including the header rewrites it performs.
pub fn prepare(
    conf: &AdditionConf,
    response: &mut ResponseHeader,
    header_only: bool,
) -> AdditionDecision {
    if !conf.active() {
        return AdditionDecision::Skip;
    }
    if response.status != http::StatusCode::OK {
        return AdditionDecision::Skip;
    }
    let content_type = response
        .headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_string();
    if !conf.handles_type(&content_type) {
        return AdditionDecision::Skip;
    }
    // `ngx_http_clear_content_length`, `ngx_http_clear_accept_ranges`, `ngx_http_weak_etag`.
    response.remove_header("content-length");
    response.remove_header("accept-ranges");
    if let Some(etag) = response
        .headers
        .get(http::header::ETAG)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
        && !etag.starts_with("W/")
    {
        response.remove_header("etag");
        response
            .insert_header(http::header::ETAG, format!("W/{etag}"))
            .ok();
    }
    if header_only {
        // `r->header_only`: the header decisions stay, the body filter does not run.
        return AdditionDecision::Skip;
    }
    AdditionDecision::Apply
}

pub struct AdditionModule;

impl Module for AdditionModule {
    fn name(&self) -> &'static str {
        MODULE_NAME
    }

    fn kind(&self) -> ModuleKind {
        ModuleKind::Http
    }

    fn directives(&self) -> Vec<DirectiveSpec> {
        vec![
            DirectiveSpec {
                name: "add_before_body",
                contexts: &[Context::Http, Context::Server, Context::Location],
                handler: parse_add_before_body,
            },
            DirectiveSpec {
                name: "add_after_body",
                contexts: &[Context::Http, Context::Server, Context::Location],
                handler: parse_add_after_body,
            },
            DirectiveSpec {
                name: "addition_types",
                contexts: &[Context::Http, Context::Server, Context::Location],
                handler: parse_addition_types,
            },
        ]
    }
}

fn parse_add_before_body(view: &mut DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let uri = directive.args[0].clone();
    if !uri.starts_with('/') {
        return Err(directive.error(format!("\"{uri}\" is not an internal URI")));
    }
    view.update_conf::<AdditionConf>(|conf| conf.before_body = Some(uri))
}

fn parse_add_after_body(view: &mut DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let uri = directive.args[0].clone();
    if !uri.starts_with('/') {
        return Err(directive.error(format!("\"{uri}\" is not an internal URI")));
    }
    view.update_conf::<AdditionConf>(|conf| conf.after_body = Some(uri))
}

/// `ngx_http_types_slot`: a later `addition_types` replaces the list (`""` clears it).
fn parse_addition_types(view: &mut DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    if directive.args.is_empty() {
        return Err(directive.error("invalid number of arguments"));
    }
    let types: Vec<String> = directive
        .args
        .iter()
        .map(|value| value.to_ascii_lowercase())
        .collect();
    view.update_conf::<AdditionConf>(|conf| conf.types = types)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_response(status: u16, content_type: &str, etag: Option<&str>) -> ResponseHeader {
        let mut response =
            ResponseHeader::build(http::StatusCode::from_u16(status).unwrap(), None).unwrap();
        response.insert_header("content-type", content_type).unwrap();
        response.insert_header("content-length", "10").unwrap();
        response.insert_header("accept-ranges", "bytes").unwrap();
        if let Some(etag) = etag {
            response.insert_header("etag", etag).unwrap();
        }
        response
    }

    #[test]
    fn only_html_200_responses_are_wrapped() {
        let conf = AdditionConf {
            before_body: Some("/header.html".into()),
            after_body: None,
            ..AdditionConf::enabled()
        };
        let mut ok = make_response(200, "text/html; charset=utf-8", None);
        assert_eq!(prepare(&conf, &mut ok, false), AdditionDecision::Apply);
        // Length and ranges are cleared, the ETag is weakened.
        assert!(ok.headers.get("content-length").is_none());
        assert!(ok.headers.get("accept-ranges").is_none());

        let mut css = make_response(200, "text/css", None);
        assert_eq!(prepare(&conf, &mut css, false), AdditionDecision::Skip);
        let mut missing = make_response(404, "text/html", None);
        assert_eq!(prepare(&conf, &mut missing, false), AdditionDecision::Skip);
    }

    #[test]
    fn a_head_request_only_gets_the_header_decisions() {
        let conf = AdditionConf {
            after_body: Some("/footer.html".into()),
            ..AdditionConf::enabled()
        };
        let mut response = make_response(200, "text/html", None);
        assert_eq!(prepare(&conf, &mut response, true), AdditionDecision::Skip);
        assert!(response.headers.get("content-length").is_none());
    }

    #[test]
    fn the_etag_becomes_weak() {
        let conf = AdditionConf {
            before_body: Some("/h.html".into()),
            ..AdditionConf::enabled()
        };
        let mut response = make_response(200, "text/html", Some("\"abc\""));
        prepare(&conf, &mut response, false);
        assert_eq!(response.headers.get("etag").unwrap(), "W/\"abc\"");
        // An already weak tag is left alone.
        let mut weak = make_response(200, "text/html", Some("W/\"abc\""));
        prepare(&conf, &mut weak, false);
        assert_eq!(weak.headers.get("etag").unwrap(), "W/\"abc\"");
    }

    #[test]
    fn an_inactive_filter_does_nothing() {
        let conf = AdditionConf::enabled();
        assert!(!conf.active());
        let mut response = make_response(200, "text/html", Some("\"abc\""));
        assert_eq!(prepare(&conf, &mut response, false), AdditionDecision::Skip);
        assert!(response.headers.get("content-length").is_some());
    }

    #[test]
    fn merging_inherits_the_parent_uris() {
        let parent = AdditionConf {
            before_body: Some("/b.html".into()),
            after_body: Some("/a.html".into()),
            ..AdditionConf::enabled()
        };
        let merged = AdditionConf::merged(&parent, AdditionConf::default());
        assert_eq!(merged.before_body.as_deref(), Some("/b.html"));
        assert_eq!(merged.after_body.as_deref(), Some("/a.html"));
        assert_eq!(merged.types, ["text/html"]);
    }

    #[test]
    fn relative_uris_are_rejected() {
        let registry = crate::modules::Registry::default_modules();
        let directives = crate::core::syntax::parse_str("add_before_body header.html;").unwrap();
        let mut states: Vec<crate::core::state::StateSlot> = vec![(
            "main",
            crate::core::StateInstance::new(crate::config::MainState::default()),
        )];
        let mut location = crate::modules::location::Location::new();
        let mut access = crate::core::state::StateAccess::new(&mut states);
        assert!(
            registry
                .dispatch(
                    &directives[0],
                    Context::Location,
                    std::path::Path::new("."),
                    &mut access,
                    Some(&mut location),
                )
                .is_err()
        );
    }

    #[test]
    fn a_helper_is_read_through_the_location_root() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("header.html"), b"<header/>").unwrap();
        let mut location = crate::modules::location::Location::new();
        location.set(crate::modules::static_files::StaticConf {
            root: Some(directory.path().to_path_buf()),
            ..Default::default()
        });
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let body = runtime.block_on(helper_body(&location, Some("/header.html")));
        assert_eq!(body, b"<header/>");
        // A helper that does not exist contributes nothing and never fails the response.
        assert!(
            runtime
                .block_on(helper_body(&location, Some("/missing.html")))
                .is_empty()
        );
        assert!(runtime.block_on(helper_body(&location, None)).is_empty());
    }
}
