//! `ngx_http_charset_filter_module`: re-encode the response and declare its charset.
//!
//! | nginx | here |
//! |---|---|
//! | `ngx_http_charset_loc_conf_t` | [`conf::CharsetConf`] |
//! | `ngx_http_charset_header_filter` + `ngx_http_destination_charset` | [`filter::decide`] |
//! | `ngx_http_charset_recode_from_utf8`/`_to_utf8` | [`recode`] |
//! | `charset_map` (`ngx_http_charset_map_block`) | [`map::CharsetMap`] |
//!
//! ```nginx
//! charset utf-8;                       # default: off, pass the body through
//! charset gbk;
//! source_charset utf-8;
//! override_charset on;
//! charset_types text/html text/plain;
//! charset_map gbk utf-8 { C4E3 E4BDA0; }
//! ```
//!
//! The body is only rewritten when the source and destination charsets differ **and** a map
//! exists for the pair; otherwise only the `Content-Type` charset parameter changes, exactly
//! like the C filter (`no "charset_map" between the charsets`). `Content-Encoding` blocks the
//! rewrite because the body is compressed.

pub mod conf;
pub mod filter;
pub mod map;
pub mod recode;

use crate::core::{Context, DirectiveSpec, Module, ModuleKind};
use crate::modules::registry::DirectiveView;
use anyhow::Result;

pub const MODULE_NAME: &str = "ngx_http_charset_filter_module";

pub struct CharsetModule;

impl Module for CharsetModule {
    fn name(&self) -> &'static str {
        MODULE_NAME
    }

    fn kind(&self) -> ModuleKind {
        ModuleKind::Http
    }

    fn http_state(&self) -> Option<crate::core::state::StateInstance> {
        Some(crate::core::state::StateInstance::new(conf::Charsets::default()))
    }

    fn directives(&self) -> Vec<DirectiveSpec> {
        vec![
            DirectiveSpec {
                name: "charset",
                contexts: &[Context::Http, Context::Server, Context::Location],
                handler: parse_charset,
            },
            DirectiveSpec {
                name: "source_charset",
                contexts: &[Context::Http, Context::Server, Context::Location],
                handler: parse_source_charset,
            },
            DirectiveSpec {
                name: "override_charset",
                contexts: &[Context::Http, Context::Server, Context::Location],
                handler: parse_override,
            },
            DirectiveSpec {
                name: "charset_types",
                contexts: &[Context::Http, Context::Server, Context::Location],
                handler: parse_types,
            },
            DirectiveSpec {
                name: "charset_map",
                contexts: &[Context::Http],
                handler: parse_map,
            },
        ]
    }
}

/// A `charset` value: `off`, or a charset name (possibly `$variable`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CharsetValue {
    Off,
    /// A literal name, lowercased.
    Name(String),
    /// `charset $variable;` — `NGX_HTTP_CHARSET_VAR`.
    Variable(crate::core::variables::Template),
}

impl CharsetValue {
    /// `ngx_http_set_charset_slot`: `off`, `$var`, or a registered charset name.
    pub fn parse(value: &str) -> Result<Self, String> {
        if value.eq_ignore_ascii_case("off") {
            return Ok(Self::Off);
        }
        if value.starts_with('$') {
            let template = crate::core::variables::Template::parse(value)
                .map_err(|error| format!("invalid charset variable \"{value}\": {error}"))?;
            return Ok(Self::Variable(template));
        }
        if value.is_empty() {
            return Err("invalid charset \"\"".to_string());
        }
        Ok(Self::Name(value.to_ascii_lowercase()))
    }

    /// The charset name for this request, or `None` for `off`.
    pub fn resolve(&self, state: &crate::core::http::RequestState) -> Option<String> {
        match self {
            CharsetValue::Off => None,
            CharsetValue::Name(name) => Some(name.clone()),
            CharsetValue::Variable(template) => {
                let value = template.eval(state);
                if value.is_empty() {
                    None
                } else {
                    Some(value.to_ascii_lowercase())
                }
            }
        }
    }
}

fn parse_charset(view: &mut DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args_range(1..=1)?;
    let value = CharsetValue::parse(&directive.args[0]).map_err(|error| directive.error(error))?;
    // `ngx_http_set_charset_slot` only registers a name the `charset_map` blocks created;
    // `utf-8`, `utf8` and the single-byte charsets nginx knows are always available.
    if let CharsetValue::Name(name) = &value
        && !conf::is_known_charset(name)
    {
        return Err(directive.error(format!(
            "unknown charset \"{name}\""
        )));
    }
    view.update_conf::<conf::CharsetConf>(|conf| conf.charset = value)?;
    Ok(())
}

fn parse_source_charset(view: &mut DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args_range(1..=1)?;
    let value = CharsetValue::parse(&directive.args[0]).map_err(|error| directive.error(error))?;
    if let CharsetValue::Name(name) = &value
        && !conf::is_known_charset(name)
    {
        return Err(directive.error(format!(
            "unknown charset \"{name}\""
        )));
    }
    view.update_conf::<conf::CharsetConf>(|conf| conf.source_charset = value)?;
    Ok(())
}

fn parse_override(view: &mut DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args_range(1..=1)?;
    let value = match directive.args[0].as_str() {
        "on" => true,
        "off" => false,
        other => {
            return Err(directive.error(format!(
                "invalid value \"{other}\", it must be \"on\" or \"off\""
            )));
        }
    };
    view.update_conf::<conf::CharsetConf>(|conf| conf.override_charset = value)?;
    Ok(())
}

fn parse_types(view: &mut DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    if directive.args.is_empty() {
        return Err(directive.error("expected charset_types mime-type ..."));
    }
    let types: Vec<String> = directive
        .args
        .iter()
        .map(|value| value.to_ascii_lowercase())
        .collect();
    view.update_conf::<conf::CharsetConf>(|conf| {
        conf.types = types.clone();
        conf.types_given = true;
    })?;
    Ok(())
}

/// `charset_map src dst { ... }` — the block handler parses its own statements.
fn parse_map(view: &mut DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    // `expect_args_range` rejects a block, and `charset_map` is always one.
    if directive.args.len() != 2 || !directive.has_block() {
        return Err(directive.error("expected charset_map src dst { ... }"));
    }
    let src = directive.args[0].to_ascii_lowercase();
    let dst = directive.args[1].to_ascii_lowercase();
    if src.eq_ignore_ascii_case("utf-8") {
        return Err(directive.error(
            "\"charset_map\" with \"utf-8\" charset should be given in the second column",
        ));
    }
    if src == dst {
        return Err(directive.error(format!(
            "\"charset_map\" between the same charsets \"{}\" and \"{}\"",
            directive.args[0], directive.args[1]
        )));
    }
    let table = map::parse_block(directive, &src, &dst)
        .map_err(|error| directive.error(error.to_string()))?;
    let charsets = view.state::<conf::Charsets>()?;
    charsets.insert(table).map_err(|error| directive.error(error))?;
    Ok(())
}

/// The charset name a `Content-Type` declares (`text/html; charset=gbk`).
pub fn content_type_charset(content_type: &str) -> Option<String> {
    for part in content_type.split(';').skip(1) {
        let part = part.trim();
        if let Some(value) = part
            .strip_prefix("charset=")
            .or_else(|| part.strip_prefix("CHARSET="))
        {
            let value = value.trim().trim_matches('"');
            if !value.is_empty() {
                return Some(value.to_ascii_lowercase());
            }
        }
    }
    None
}

/// Set (or replace) the `charset` parameter of a `Content-Type`.
pub fn with_charset(content_type: &str, charset: &str) -> String {
    let base = content_type.split(';').next().unwrap_or(content_type).trim();
    format!("{base}; charset={charset}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn charset_values() {
        assert_eq!(CharsetValue::parse("off").unwrap(), CharsetValue::Off);
        assert_eq!(
            CharsetValue::parse("GBK").unwrap(),
            CharsetValue::Name("gbk".to_string())
        );
        assert!(matches!(
            CharsetValue::parse("$lang").unwrap(),
            CharsetValue::Variable(_)
        ));
        assert!(CharsetValue::parse("").is_err());
    }

    #[test]
    fn content_type_parameters() {
        assert_eq!(
            content_type_charset("text/html; charset=GBK"),
            Some("gbk".to_string())
        );
        assert_eq!(
            content_type_charset("text/html;charset=\"utf-8\""),
            Some("utf-8".to_string())
        );
        assert_eq!(content_type_charset("text/html"), None);
        assert_eq!(
            with_charset("text/html; charset=gbk", "utf-8"),
            "text/html; charset=utf-8"
        );
        assert_eq!(with_charset("text/plain", "gbk"), "text/plain; charset=gbk");
    }

    #[test]
    fn known_charsets() {
        for name in ["utf-8", "utf8", "gbk", "koi8-r", "iso-8859-1", "latin1"] {
            assert!(conf::is_known_charset(name), "{name}");
        }
        assert!(!conf::is_known_charset("no-such-charset"));
    }

    #[test]
    fn unknown_charsets_are_rejected() {
        let registry = crate::modules::Registry::default_modules();
        for source in [
            "charset no-such-charset;",
            "source_charset no-such-charset;",
            "charset_map utf-8 gbk { C4E3 E4BDA0; }",
        ] {
            let directives = crate::core::syntax::parse_str(source).unwrap();
            let mut states: Vec<crate::core::state::StateSlot> = vec![(
                "main",
                crate::core::state::StateInstance::new(crate::config::MainState::default()),
            ), (
                MODULE_NAME,
                crate::core::state::StateInstance::new(conf::Charsets::default()),
            )];
            let mut location = crate::modules::location::Location::new();
            let mut access = crate::core::state::StateAccess::new(&mut states);
            let context = if source.starts_with("charset_map") {
                Context::Http
            } else {
                Context::Location
            };
            let result = registry.dispatch(
                &directives[0],
                context,
                std::path::Path::new("."),
                &mut access,
                Some(&mut location),
            );
            if source.starts_with("charset_map") {
                // A `charset_map` block with `utf-8` on the left is rejected.
                assert!(result.is_err(), "{source} must be rejected");
            } else {
                assert!(result.is_err(), "{source} must be rejected");
            }
        }
    }
}
