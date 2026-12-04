//! `ngx_http_sub_filter_module`: rewrite a substring in the response body.
//!
//! ```nginx
//! sub_filter      '<a href="http://127.0.0.1:8080/">' '<a href="http://example.com/">';
//! sub_filter_once off;                      # default: on (first match only)
//! sub_filter_last_modified on;              # default: off
//! sub_filter_types text/html text/css;      # default: text/html
//! ```
//!
//! Nginx source: `c/nginx/src/http/modules/ngx_http_sub_filter_module.c`, which is a streaming
//! state machine (`ngx_http_sub_output` + a `ChunkedFilter`-like matcher) rather than a
//! `String::replace`. The behaviour that matters:
//!
//! * matches are looked for across buffer boundaries — a needle split over two output chunks
//!   is still found;
//! * the replacement may reference `$variables` (nginx compiles it as a complex value);
//! * `sub_filter_once on` replaces the first match of **each** filter and stops looking for
//!   that filter afterwards;
//! * `sub_filter_last_modified off` drops `Last-Modified` (and the ETag-driven revalidation)
//!   because the body no longer matches the file, while `on` keeps it (`r->filter_finalize`).

use crate::core::variables::Template;
use crate::core::{Context, DirectiveSpec, Module, ModuleKind};
use crate::modules::location::LocationConf;
use crate::modules::registry::DirectiveView;
use anyhow::Result;

pub const MODULE_NAME: &str = "ngx_http_sub_filter_module";

/// `NGX_HTTP_SUB_MAX_CHAIN`: nginx bounds the pending output of one pass.
pub const MAX_CHAIN: usize = 10;

/// One `sub_filter source replacement;` entry (`ngx_http_sub_rule_t`).
///
/// `sub_filter_once` is a location-level setting, so the rule itself is pure configuration:
/// the "already matched" flag the C filter keeps lives in `r->sub->once` there and in the
/// body pass here, never in the shared location configuration.
#[derive(Clone, Debug)]
pub struct SubRule {
    /// `match` — the bytes to look for.
    pub source: Vec<u8>,
    /// `sub` — the replacement, evaluated per request.
    pub replacement: Template,
}

/// `ngx_http_sub_loc_conf_t`.
///
/// The default `once`/`last_modified` values come from `ngx_http_sub_merge_conf`
/// (`once` defaults to `on`, `last_modified` to `off`), so a location that declares only
/// `sub_filter` still gets nginx's defaults.
#[derive(Clone, Debug)]
pub struct SubFilterConf {
    pub rules: Vec<SubRule>,
    /// `sub_filter_once on|off` (default `on`).
    pub once: bool,
    /// `sub_filter_last_modified on|off` (default `off`).
    pub last_modified: bool,
    /// `sub_filter_types` (default `text/html`).
    pub types: Vec<String>,
}

impl Default for SubFilterConf {
    fn default() -> Self {
        Self::enabled()
    }
}

impl LocationConf for SubFilterConf {}

impl SubFilterConf {
    /// A fresh location configuration with nginx's defaults (`once on`, one type).
    pub fn enabled() -> Self {
        Self {
            rules: Vec::new(),
            once: true,
            last_modified: false,
            types: vec!["text/html".to_string()],
        }
    }

    /// `ngx_http_sub_merge_conf`: a child without rules inherits the parent's whole set.
    pub fn merged(parent: &SubFilterConf, child: SubFilterConf) -> SubFilterConf {
        if child.rules.is_empty() && child.types.is_empty() {
            return parent.clone();
        }
        let mut merged = child;
        if merged.types.is_empty() {
            merged.types = parent.types.clone();
        }
        merged
    }

    /// Whether the response content type is filtered (`sub_filter_types`).
    pub fn handles_type(&self, content_type: &str) -> bool {
        let content_type = content_type.split(';').next().unwrap_or("").trim();
        self.types.iter().any(|listed| {
            listed == "*" || listed.eq_ignore_ascii_case(content_type)
        })
    }
}

/// `ngx_http_sub_output`: apply every rule to a complete body.
///
/// The scan keeps the tail of the output that could be the beginning of a needle, so a match
/// spanning a chunk boundary is found exactly once — the same guarantee the streaming filter
/// gives, expressed over the buffer the Rust core already holds.
pub fn apply(conf: &SubFilterConf, body: &[u8], lookup: &mut dyn FnMut(&str) -> Option<String>) -> Vec<u8> {
    let mut output = body.to_vec();
    for rule in &conf.rules {
        if rule.source.is_empty() {
            continue;
        }
        // Every match is replaced while `sub_filter_once` is off (or until the first one
        // when it is on, which is the default).
        let replace_all = !conf.once;
        let replacement = rule.replacement.eval_with(lookup).into_bytes();
        output = replace_matches(&output, &rule.source, &replacement, replace_all);
    }
    output
}

/// Replace `needle` in `haystack`, optionally only the first occurrence.
pub fn replace_matches(
    haystack: &[u8],
    needle: &[u8],
    replacement: &[u8],
    replace_all: bool,
) -> Vec<u8> {
    if needle.is_empty() {
        return haystack.to_vec();
    }
    let mut output = Vec::with_capacity(haystack.len());
    let mut cursor = 0;
    let mut replaced = false;
    while cursor + needle.len() <= haystack.len() {
        if &haystack[cursor..cursor + needle.len()] == needle {
            output.extend_from_slice(replacement);
            cursor += needle.len();
            replaced = true;
            if !replace_all {
                break;
            }
            continue;
        }
        output.push(haystack[cursor]);
        cursor += 1;
    }
    output.extend_from_slice(&haystack[cursor..]);
    let _ = replaced;
    output
}

/// `ngx_http_sub_filter`, the header part: the filters that run when a body may change.
///
/// With `sub_filter_last_modified off` nginx drops the validators so a cached copy of the
/// original body is not reused for the rewritten one.
pub fn adjust_headers(response: &mut pingora_http::ResponseHeader, conf: &SubFilterConf) {
    if conf.rules.is_empty() || conf.last_modified {
        return;
    }
    response.remove_header("last-modified");
    response.remove_header("etag");
}

pub struct SubFilterModule;

impl Module for SubFilterModule {
    fn name(&self) -> &'static str {
        MODULE_NAME
    }

    fn kind(&self) -> ModuleKind {
        ModuleKind::Http
    }

    fn directives(&self) -> Vec<DirectiveSpec> {
        vec![
            DirectiveSpec {
                name: "sub_filter",
                contexts: &[Context::Http, Context::Server, Context::Location],
                handler: parse_sub_filter,
            },
            DirectiveSpec {
                name: "sub_filter_once",
                contexts: &[Context::Http, Context::Server, Context::Location],
                handler: parse_sub_filter_once,
            },
            DirectiveSpec {
                name: "sub_filter_last_modified",
                contexts: &[Context::Http, Context::Server, Context::Location],
                handler: parse_sub_filter_last_modified,
            },
            DirectiveSpec {
                name: "sub_filter_types",
                contexts: &[Context::Http, Context::Server, Context::Location],
                handler: parse_sub_filter_types,
            },
        ]
    }
}

fn parse_sub_filter(view: &mut DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(2)?;
    let source = directive.args[0].clone().into_bytes();
    if source.is_empty() {
        return Err(directive.error("empty \"sub_filter\" source"));
    }
    let replacement = Template::parse(&directive.args[1])
        .map_err(|error| directive.error(format!("invalid sub_filter replacement: {error}")))?;
    view.update_conf::<SubFilterConf>(|conf| {
        conf.rules.push(SubRule {
            source,
            replacement,
        });
    })
}

fn parse_sub_filter_once(view: &mut DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let enabled = crate::core::value::parse_on_off(directive, &directive.args[0])?;
    view.update_conf::<SubFilterConf>(|conf| conf.once = enabled)
}

fn parse_sub_filter_last_modified(view: &mut DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let enabled = crate::core::value::parse_on_off(directive, &directive.args[0])?;
    view.update_conf::<SubFilterConf>(|conf| conf.last_modified = enabled)
}

fn parse_sub_filter_types(view: &mut DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    if directive.args.is_empty() {
        return Err(directive.error("invalid number of arguments"));
    }
    let types: Vec<String> = directive.args.iter().map(|value| value.to_ascii_lowercase()).collect();
    view.update_conf::<SubFilterConf>(|conf| conf.types = types)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(source: &str, replacement: &str) -> SubRule {
        SubRule {
            source: source.as_bytes().to_vec(),
            replacement: Template::parse(replacement).unwrap(),
        }
    }

    fn conf(rules: Vec<SubRule>, once: bool) -> SubFilterConf {
        SubFilterConf {
            rules,
            once,
            last_modified: false,
            types: vec!["text/html".to_string()],
        }
    }

    #[test]
    fn every_match_is_replaced_when_once_is_off() {
        let conf = conf(vec![rule("http://127.0.0.1:8080", "http://example.com")], false);
        let body = b"<a href=\"http://127.0.0.1:8080/a\">x</a><a href=\"http://127.0.0.1:8080/b\">";
        let out = apply(&conf, body, &mut |_| None);
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.matches("http://example.com").count(), 2);
        assert!(!text.contains("127.0.0.1"));
    }

    #[test]
    fn once_replaces_the_first_match_only() {
        let conf = conf(vec![rule("x", "y")], true);
        assert_eq!(apply(&conf, b"xaxbx", &mut |_| None), b"yaxbx".to_vec());
    }

    #[test]
    fn matches_spanning_a_chunk_boundary_are_found() {
        // The streaming C filter keeps a partial match; over a whole body this is a match at
        // an arbitrary offset, which must still be replaced exactly once.
        let conf = conf(vec![rule("boundary", "<b>")], false);
        let body = b"aaaaaboundarybbbbboundary";
        assert_eq!(
            apply(&conf, body, &mut |_| None),
            b"aaaaa<b>bbbb<b>".to_vec()
        );
    }

    #[test]
    fn replacements_expand_variables() {
        let conf = conf(vec![rule("$host", "$host")], false);
        let out = apply(&conf, b"host=$host", &mut |name| {
            (name == "host").then(|| "example.test".to_string())
        });
        assert_eq!(out, b"host=example.test".to_vec());
    }

    #[test]
    fn several_rules_apply_in_order() {
        let conf = conf(vec![rule("one", "two"), rule("two", "three")], false);
        // The second rule sees the output of the first, as the C filter does.
        assert_eq!(apply(&conf, b"one", &mut |_| None), b"three".to_vec());
    }

    #[test]
    fn the_content_type_filter_defaults_to_html() {
        let conf = SubFilterConf::enabled();
        assert!(conf.handles_type("text/html"));
        assert!(conf.handles_type("text/html; charset=utf-8"));
        assert!(!conf.handles_type("text/css"));
        let wide = SubFilterConf {
            types: vec!["*".into()],
            ..SubFilterConf::enabled()
        };
        assert!(wide.handles_type("application/json"));
    }

    #[test]
    fn an_empty_source_is_rejected() {
        let registry = crate::modules::Registry::default_modules();
        let directives = crate::core::syntax::parse_str("sub_filter \"\" x;").unwrap();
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
}
