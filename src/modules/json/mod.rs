//! `ngx_http_json_module`: expose fields of a JSON document as variables.
//!
//! ```nginx
//! json_set $user_id $response_body "user.id";
//! json_set $first_tag $response_body "tags[0]";
//! json_max_depth 32;
//! ```
//!
//! Every `json_set` adds one variable whose value is a **path** into a JSON document held by
//! another variable (usually `$response_body`). The parse happens once per source value and
//! request: the first access parses the document, stores every requested path, and the other
//! variables of the same source read the cached result (`ngx_http_json_reset` +
//! `ngx_http_json_state_t.values`).
//!
//! The path grammar is `ngx_http_json_insert_path`'s:
//!
//! | syntax | meaning |
//! |---|---|
//! | `a.b.c` | nested object keys |
//! | `a[0]`, `a[0].b` | array index |
//! | `a["odd key"]` | a quoted key, `\` escapes allowed |
//! | `[0]` | an index on the document root |
//!
//! A member that is not found leaves the variable "not found" (renders empty); an invalid
//! document leaves every variable of that source empty, as the C module does after
//! `ngx_json_parse_ctx` declines.

pub mod conf;
pub mod filter_json;
pub mod path;

use crate::core::variables::VariableProvider;
use crate::core::{Context, DirectiveSpec, Module, ModuleKind};
use crate::modules::registry::DirectiveView;
use anyhow::Result;
use std::sync::Arc;

pub const MODULE_NAME: &str = "ngx_http_json_module";

pub struct JsonModule;

impl Module for JsonModule {
    fn name(&self) -> &'static str {
        MODULE_NAME
    }

    fn kind(&self) -> ModuleKind {
        ModuleKind::Http
    }

    fn http_state(&self) -> Option<crate::core::state::StateInstance> {
        Some(crate::core::state::StateInstance::new(conf::JsonConfig::default()))
    }

    fn directives(&self) -> Vec<DirectiveSpec> {
        vec![
            DirectiveSpec {
                name: "json_set",
                // `NGX_HTTP_MAIN_CONF|NGX_CONF_TAKE3`
                contexts: &[Context::Http],
                handler: parse_json_set,
            },
            DirectiveSpec {
                name: "json_max_depth",
                contexts: &[Context::Http],
                handler: parse_max_depth,
            },
        ]
    }

    fn variables(&self) -> Vec<(&'static str, &'static dyn VariableProvider)> {
        // nginx adds one variable per `json_set`, so the names only exist after parsing.
        Vec::new()
    }
}

/// `json_set $variable $source "path";`
fn parse_json_set(view: &mut DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args_range(3..=3)?;
    let name = directive.args[0]
        .strip_prefix('$')
        .filter(|name| !name.is_empty())
        .ok_or_else(|| directive.error(format!("invalid variable name \"{}\"", directive.args[0])))?
        .to_string();
    let source = directive.args[1]
        .strip_prefix('$')
        .filter(|name| !name.is_empty())
        .ok_or_else(|| directive.error(format!("invalid variable name \"{}\"", directive.args[1])))?
        .to_string();
    let segments = path::Segments::parse(&directive.args[2])
        .map_err(|error| directive.error(error))?;
    let config = view.state::<conf::JsonConfig>()?;
    config.insert(name, source, segments).map_err(|error| directive.error(error))?;
    Ok(())
}

/// `json_max_depth 1..256;` (`ngx_http_json_max_depth_bounds`).
fn parse_max_depth(view: &mut DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args_range(1..=1)?;
    let depth: usize = directive.args[0]
        .parse()
        .map_err(|_| directive.error(format!("invalid number \"{}\"", directive.args[0])))?;
    if !(1..=256).contains(&depth) {
        return Err(directive.error(format!("\"{depth}\" must be between 1 and 256")));
    }
    view.state::<conf::JsonConfig>()?.max_depth = depth;
    Ok(())
}

/// Variables registered by every `json_set` of one configuration.
pub fn providers(config: &conf::JsonConfig) -> Vec<(&'static str, &'static dyn VariableProvider)> {
    config
        .variables
        .iter()
        .map(|variable| {
            let provider: &'static dyn VariableProvider =
                Box::leak(Box::new(JsonVariable {
                    name: Box::leak(variable.name.clone().into_boxed_str()),
                    source: variable.source.clone(),
                    segments: variable.segments.clone(),
                    max_depth: config.max_depth,
                }));
            let name: &'static str = Box::leak(variable.name.clone().into_boxed_str());
            (name, provider)
        })
        .collect()
}

/// One `json_set` variable.
#[derive(Debug)]
pub struct JsonVariable {
    pub name: &'static str,
    pub source: String,
    pub segments: path::Segments,
    pub max_depth: usize,
}

impl VariableProvider for JsonVariable {
    fn module(&self) -> &'static str {
        MODULE_NAME
    }

    fn get(&self, state: &crate::core::http::RequestState) -> Option<String> {
        let source = state.variable(&self.source)?;
        if source.is_empty() {
            return None;
        }
        // One parse per source and request, cached on the request state.
        let parsed = state
            .get::<conf::ParsedSources>()
            .and_then(|cache| {
                if let Some(entry) = cache.sources.iter().find(|entry| entry.source == self.source) {
                    return Some(entry.result.clone());
                }
                None
            })
            .unwrap_or_else(|| Arc::new(filter_json::parse(&source, self.max_depth)));
        match parsed.as_ref() {
            filter_json::Parsed::Value(value) => {
                path::lookup(value, &self.segments).map(filter_json::render_value)
            }
            filter_json::Parsed::Invalid => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directives_are_parsed() {
        let registry = crate::modules::Registry::default_modules();
        let directives = crate::core::syntax::parse_str(
            "json_set $user_id $body \"user.id\"; json_set $tag $body \"tags[1]\"; json_max_depth 8;",
        )
        .unwrap();
        let mut states: Vec<crate::core::state::StateSlot> = vec![(
            "main",
            crate::core::state::StateInstance::new(crate::config::MainState::default()),
        ), (
            MODULE_NAME,
            crate::core::state::StateInstance::new(conf::JsonConfig::default()),
        )];
        let mut location = crate::modules::location::Location::new();
        for directive in &directives {
            let mut access = crate::core::state::StateAccess::new(&mut states);
            registry
                .dispatch(
                    directive,
                    Context::Http,
                    std::path::Path::new("."),
                    &mut access,
                    Some(&mut location),
                )
                .unwrap();
        }
        let config = states
            .iter()
            .find(|(name, _)| *name == MODULE_NAME)
            .and_then(|(_, state)| state.get_ref::<conf::JsonConfig>())
            .unwrap();
        assert_eq!(config.variables.len(), 2);
        assert_eq!(config.max_depth, 8);
        assert_eq!(config.variables[0].name, "user_id");
    }

    #[test]
    fn invalid_directives_are_rejected() {
        let registry = crate::modules::Registry::default_modules();
        for source in [
            "json_set user $body a;",
            "json_set $user body a;",
            "json_set $user $body \"a..b\";",
            "json_max_depth 0;",
            "json_max_depth 300;",
        ] {
            let directives = crate::core::syntax::parse_str(source).unwrap();
            let mut states: Vec<crate::core::state::StateSlot> = vec![(
                "main",
                crate::core::state::StateInstance::new(crate::config::MainState::default()),
            ), (
                MODULE_NAME,
                crate::core::state::StateInstance::new(conf::JsonConfig::default()),
            )];
            let mut location = crate::modules::location::Location::new();
            let mut access = crate::core::state::StateAccess::new(&mut states);
            assert!(
                registry
                    .dispatch(
                        &directives[0],
                        Context::Http,
                        std::path::Path::new("."),
                        &mut access,
                        Some(&mut location),
                    )
                    .is_err(),
                "{source} must be rejected"
            );
        }
    }
}
