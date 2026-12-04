//! The main configuration of `ngx_http_json_module` and its per-source parse cache.

use super::path::Segments;
use std::sync::Arc;

/// One `json_set` (`ngx_http_json_variable_t`).
#[derive(Clone, Debug)]
pub struct JsonVariable {
    pub name: String,
    /// The variable holding the document (`source.index` in the C module).
    pub source: String,
    pub segments: Segments,
}

/// `ngx_http_json_main_conf_t`.
#[derive(Clone, Debug)]
pub struct JsonConfig {
    pub variables: Vec<JsonVariable>,
    /// `json_max_depth`, `NGX_CONF_UNSET` → 128 when unset (the parser's own default).
    pub max_depth: usize,
}

impl Default for JsonConfig {
    fn default() -> Self {
        Self {
            variables: Vec::new(),
            max_depth: 128,
        }
    }
}

impl JsonConfig {
    /// Register one `json_set`; a variable name may only be defined once.
    pub fn insert(&mut self, name: String, source: String, segments: Segments) -> Result<(), String> {
        if self.variables.iter().any(|variable| variable.name == name) {
            return Err(format!("json_set variable \"{name}\" is already defined"));
        }
        self.variables.push(JsonVariable {
            name,
            source,
            segments,
        });
        Ok(())
    }

    pub fn find(&self, name: &str) -> Option<&JsonVariable> {
        self.variables.iter().find(|variable| variable.name == name)
    }
}

/// Documents parsed for one request (`ngx_http_json_state_t`), keyed by source variable.
///
/// nginx parses once per source and request and stores every destination variable at once;
/// caching the parsed tree per source gives the same observable behaviour with a simpler
/// lifetime.
#[derive(Clone, Debug, Default)]
pub struct ParsedSources {
    pub sources: Vec<ParsedSource>,
}

#[derive(Clone, Debug)]
pub struct ParsedSource {
    pub source: String,
    pub result: Arc<super::filter_json::Parsed>,
}

impl ParsedSources {
    pub fn get(&self, source: &str) -> Option<Arc<super::filter_json::Parsed>> {
        self.sources
            .iter()
            .find(|entry| entry.source == source)
            .map(|entry| entry.result.clone())
    }

    pub fn insert(&mut self, source: &str, result: Arc<super::filter_json::Parsed>) {
        self.sources.push(ParsedSource {
            source: source.to_string(),
            result,
        });
    }
}
