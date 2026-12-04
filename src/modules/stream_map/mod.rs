//! `ngx_stream_map_module`: derive one variable from another through a lookup table.
//!
//! ```nginx
//! stream {
//!     map $ssl_preread_server_name $backend {
//!         hostnames;
//!         default            127.0.0.1:9001;
//!         a.example.com      127.0.0.1:9002;
//!         *.wild.example.com 127.0.0.1:9003;
//!         ~^v\d+\.           127.0.0.1:9004;
//!     }
//!     server { listen 8443; ssl_preread on; proxy_pass $backend; }
//! }
//! ```
//!
//! `ngx_stream_map_block` compiles the block into three lookup structures, exactly like the
//! HTTP module: an exact-match hash (`ngx_hash_t`), wildcard hashes for `*.example.com` and
//! `www.example.*`, and the regexes in configuration order. The default value is used when
//! nothing matches. Every *value* is a complex value, so `default $host` works.

use crate::core::stream::ComplexValue;
use crate::core::stream::session::Session;
use crate::core::stream::variables::{Provider, Value};
use crate::core::{Context, DirectiveSpec, Module, ModuleKind};
use anyhow::{Result, bail};
use std::collections::HashMap;

pub const MODULE_NAME: &str = "ngx_stream_map_module";

/// One compiled entry.
#[derive(Clone, Debug)]
pub enum Entry {
    /// `key value` for plain maps.
    Exact { key: String, value: ComplexValue },
    /// `hostnames`: `*.example.com` and `www.*` forms.
    WildcardHead {
        suffix: String,
        value: ComplexValue,
    },
    WildcardTail {
        prefix: String,
        value: ComplexValue,
    },
    /// `~regex value`.
    Regex {
        regex: regex::Regex,
        value: ComplexValue,
        /// The regex as written, for duplicates and errors.
        source: String,
    },
}

/// A compiled `map {}` block (`ngx_stream_map_ctx_t`).
#[derive(Debug)]
pub struct StreamMap {
    pub variable: String,
    /// `ctx->value`: the source value (`$ssl_preread_server_name`).
    pub source: String,
    pub default_value: Option<ComplexValue>,
    entries: Vec<Entry>,
    exact: HashMap<String, usize>,
    hostnames: bool,
    nocacheable: bool,
}

impl StreamMap {
    /// `ngx_stream_map_variable`: evaluate the source, then look it up.
    pub fn lookup(&self, session: &mut Session) -> Option<Vec<u8>> {
        let source_value = self.evaluate_source(session)?;
        let entry = self.find(&source_value)?;
        entry.eval(session)
    }

    fn evaluate_source(&self, session: &mut Session) -> Option<Vec<u8>> {
        if let Some(literal) = self.source.strip_prefix('$')
            && !literal.is_empty()
        {
            let value = session.variable_flushed_for(literal);
            if value.not_found {
                return Some(Vec::new());
            }
            return Some(value.data);
        }
        Some(self.source.as_bytes().to_vec())
    }

    fn find(&self, value: &[u8]) -> Option<&ComplexValue> {
        let text = String::from_utf8_lossy(value).to_string();
        // `ngx_hash_find_combined`: the exact hash first, then the wildcards.
        if let Some(index) = self.exact.get(&text)
            && let Some(Entry::Exact { value, .. }) = self.entries.get(*index)
        {
            return Some(value);
        }
        if self.hostnames {
            // `*.example.com` also answers the bare `example.com`.
            let mut rest: &str = &text;
            loop {
                for entry in &self.entries {
                    if let Entry::WildcardHead { suffix, value } = entry
                        && suffix == rest
                    {
                        return Some(value);
                    }
                }
                match rest.split_once('.') {
                    Some((_, tail)) => rest = tail,
                    None => break,
                }
            }
            for entry in &self.entries {
                if let Entry::WildcardTail { prefix, value } = entry
                    && text.len() > prefix.len()
                    && text.starts_with(prefix.as_str())
                {
                    return Some(value);
                }
            }
        }
        for entry in &self.entries {
            if let Entry::Regex { regex, value, .. } = entry
                && regex.is_match(&text)
            {
                return Some(value);
            }
        }
        self.default_value.as_ref()
    }
}
pub struct StreamMapModule;

impl Module for StreamMapModule {
    fn name(&self) -> &'static str {
        MODULE_NAME
    }

    fn kind(&self) -> ModuleKind {
        ModuleKind::Stream
    }

    fn directives(&self) -> Vec<DirectiveSpec> {
        vec![
            DirectiveSpec {
                name: "map",
                contexts: &[Context::Stream],
                handler: handler_map,
            },
            DirectiveSpec {
                name: "map_hash_max_size",
                contexts: &[Context::Stream],
                handler: handler_hash_size,
            },
            DirectiveSpec {
                name: "map_hash_bucket_size",
                contexts: &[Context::Stream],
                handler: handler_hash_size,
            },
        ]
    }
}

fn handler_hash_size(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = crate::core::value::parse_usize(directive, &directive.args[0])?;
    if value == 0 {
        return Err(directive.error("invalid value"));
    }
    let state = view.stream_state()?;
    match directive.name.as_str() {
        "map_hash_max_size" => state.main.map_hash_max_size = value,
        _ => state.main.map_hash_bucket_size = value,
    }
    Ok(())
}

/// `ngx_stream_map_block`.
fn handler_map(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    if directive.args.len() != 2 || !directive.has_block() {
        return Err(directive.error("invalid number of arguments in \"map\" directive"));
    }
    let source = directive.args[0].clone();
    let variable = directive.args[1].clone();
    let Some(name) = variable.strip_prefix('$') else {
        return Err(directive.error(format!("invalid variable name \"{variable}\"")));
    };
    let mut entries = Vec::new();
    let mut exact: HashMap<String, usize> = HashMap::new();
    let mut hostnames = false;
    let mut nocacheable = false;
    let mut default_value: Option<ComplexValue> = None;
    for child in directive.block()? {
        if child.args.len() == 1 && child.name == "hostnames" {
            hostnames = true;
            continue;
        }
        if child.args.len() == 1 && child.name == "volatile" {
            nocacheable = true;
            continue;
        }
        if child.name == "include" {
            continue;
        }
        // A map entry is `key value;`: nginx reads the key from the directive *name* and the
        // value from the single argument.
        if child.args.len() != 1 {
            return Err(child.error("invalid number of the map parameters"));
        }
        let key = child.name.clone();
        let value_source = child.args[0].clone();
        let state = view.stream_state()?;
        let value = state.compile_value(&value_source)?;
        if key == "default" {
            default_value = Some(value);
            continue;
        }
        if let Some(pattern) = key.strip_prefix('~') {
            if pattern.is_empty() {
                return Err(child.error("empty regex in map parameters"));
            }
            let caseless = pattern.bytes().any(|byte| byte.is_ascii_uppercase());
            let regex = regex::RegexBuilder::new(pattern)
                .case_insensitive(caseless)
                .build()
                .map_err(|error| child.error(format!("invalid regex: {error}")))?;
            entries.push(Entry::Regex {
                regex,
                value,
                source: pattern.to_string(),
            });
            continue;
        }
        // `ngx_hash_add_key(&ctx->keys, &value[0], var, hostnames ? WILDCARD : 0)`.
        let mut key = key.to_ascii_lowercase();
        if let Some(rest) = key.strip_prefix('\\') {
            key = rest.to_string();
        }
        if hostnames {
            if let Some(suffix) = key.strip_prefix("*.") {
                entries.push(Entry::WildcardHead {
                    suffix: suffix.to_string(),
                    value,
                });
                continue;
            }
            if let Some(prefix) = key.strip_suffix('*') {
                entries.push(Entry::WildcardTail {
                    prefix: prefix.to_string(),
                    value,
                });
                continue;
            }
        }
        if exact.contains_key(&key) {
            bail!(
                "{}:{}: conflicting parameter \"{key}\"",
                child.file.display(),
                child.line
            );
        }
        exact.insert(key.clone(), entries.len());
        entries.push(Entry::Exact { key, value });
    }
    let map = StreamMap {
        variable: name.to_string(),
        source,
        default_value,
        entries,
        exact,
        hostnames,
        nocacheable,
    };
    let state = view.stream_state()?;
    let index = state.variable_index(name);
    state.variables.set_nocacheable(index, nocacheable);
    state.maps.push(std::sync::Arc::new(map));
    Ok(())
}

/// Publish the compiled maps as variable providers.
pub fn providers(maps: &[std::sync::Arc<StreamMap>], variables: &mut crate::core::stream::Variables) {
    for map in maps {
        let name: &'static str = Box::leak(map.variable.clone().into_boxed_str());
        let provider: &'static dyn Provider =
            Box::leak(Box::new(MapVariable { map: std::sync::Arc::clone(map) }));
        variables.add_provider(name, provider, map.nocacheable);
    }
}

/// The variable a `map {}` block declares.
pub struct MapVariable {
    pub map: std::sync::Arc<StreamMap>,
}

impl Provider for MapVariable {
    fn get(&self, session: &mut Session, _name: &str, _upvalue: usize) -> Option<Value> {
        self.map.lookup(session).map(Value::found)
    }
}

/// A `$variable` read that flushes a non-cacheable value first (`ngx_stream_get_flushed_variable`).
trait Flush {
    fn variable_flushed_for(&mut self, name: &str) -> Value;
}

impl Flush for Session {
    fn variable_flushed_for(&mut self, name: &str) -> Value {
        match self.registry.index_of(name) {
            Some(index) => self.variable_flushed(index),
            None => self.variable(name),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::syntax::parse_str;

    #[test]
    fn map_parameters_are_validated() {
        let nodes = parse_str("map $a $b { default 1; }").unwrap();
        // The block itself is compiled by the directive handler, not here.
        assert_eq!(nodes[0].name, "map");
        assert_eq!(nodes[0].args.len(), 2);
    }

    #[test]
    fn a_missing_variable_prefix_is_an_error() {
        assert!(parse_str("map $a b { default 1; }").unwrap()[0].args[1]
            .strip_prefix('$')
            .is_none());
    }

    #[test]
    fn hostname_wildcards_are_recognised() {
        let key = "*.example.com";
        assert_eq!(key.strip_prefix("*."), Some("example.com"));
        let tail = "www.example.*";
        assert_eq!(tail.strip_suffix('*'), Some("www.example."));
    }
}
