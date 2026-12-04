//! The stream variable table (`ngx_stream_variables`).
//!
//! Nginx gives every variable an *index* at configuration time
//! (`ngx_stream_get_variable_index`) and keeps one `ngx_stream_variable_value_t` per index in
//! the session. Two different kinds of lookup exist:
//!
//! * by index — used by compiled `$name` scripts, `set`, `geo` and access logs; the value is
//!   cached in the slot unless the variable is declared `NGX_STREAM_VAR_NOCACHEABLE`;
//! * by name — used by anything that only has a string (the `map` block, for example).
//!
//! Both arrive here. [`Variables`] stores the providers keyed by their lower-case name and
//! hands out indices in registration order, which is what the slots in
//! [`Session::variables`](super::Session::variables) are sized from.

use super::session::Session;
use std::collections::HashMap;
use std::sync::Arc;

/// `ngx_stream_variable_value_t`: a value plus the flags nginx tracks for caching.
///
/// `valid`/`not_found` mirror the two bits nginx keeps (`valid:1`, `not_found:1`); a slot
/// which is neither is "not evaluated yet".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Value {
    pub valid: Option<bool>,
    pub no_cacheable: bool,
    pub not_found: bool,
    pub data: Vec<u8>,
}

impl Value {
    /// A found, valid, cacheable value.
    pub fn found(data: impl Into<Vec<u8>>) -> Self {
        Self {
            valid: Some(true),
            no_cacheable: false,
            not_found: false,
            data: data.into(),
        }
    }

    /// `ngx_stream_variable_null_value`: an empty, valid value.
    pub fn empty() -> Self {
        Self::found(Vec::new())
    }

    /// The `ngx_pcalloc` state of a slot: not evaluated yet.
    pub fn unset() -> Self {
        Self {
            valid: None,
            no_cacheable: false,
            not_found: false,
            data: Vec::new(),
        }
    }

    /// A variable that has no value for this session (`v->not_found = 1`).
    pub fn not_found() -> Self {
        Self {
            valid: None,
            no_cacheable: false,
            not_found: true,
            data: Vec::new(),
        }
    }

    pub fn as_str(&self) -> String {
        String::from_utf8_lossy(&self.data).to_string()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }
}

impl Default for Value {
    fn default() -> Self {
        Self::unset()
    }
}

/// A provider evaluates one variable for a session (`ngx_stream_variable_get_pt`).
///
/// `name` is the lower-case variable name, which matters for prefixes such as
/// `$proxy_protocol_tlv_`; `upvalue` is the evaluation depth used to stop cycles.
pub trait Provider: Send + Sync {
    fn get(&self, session: &mut Session, name: &str, upvalue: usize) -> Option<Value>;
}

impl<F> Provider for F
where
    F: Fn(&mut Session, &str, usize) -> Option<Value> + Send + Sync,
{
    fn get(&self, session: &mut Session, name: &str, upvalue: usize) -> Option<Value> {
        self(session, name, upvalue)
    }
}

/// One registered variable.
#[derive(Clone)]
pub struct VariableEntry {
    pub name: &'static str,
    pub provider: &'static dyn Provider,
    /// `NGX_STREAM_VAR_NOCACHEABLE`: the value may change during the session.
    pub nocacheable: bool,
}

/// The variable registry: names, indices and providers.
#[derive(Default, Clone)]
pub struct Variables {
    entries: Vec<VariableEntry>,
    by_name: HashMap<&'static str, usize>,
    prefixes: Vec<(String, &'static dyn Provider)>,
}

impl Variables {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a variable, returning its index. A later registration of the same name
    /// replaces the earlier provider (nginx's `NGX_STREAM_VAR_CHANGEABLE` path).
    pub fn add_provider(
        &mut self,
        name: &'static str,
        provider: &'static dyn Provider,
        nocacheable: bool,
    ) -> usize {
        let lower = name.to_ascii_lowercase();
        if let Some(index) = self.by_name.get(lower.as_str()).copied() {
            self.entries[index] = VariableEntry {
                name,
                provider,
                nocacheable,
            };
            return index;
        }
        let owned: &'static str = Box::leak(lower.into_boxed_str());
        let index = self.entries.len();
        self.entries.push(VariableEntry {
            name: owned,
            provider,
            nocacheable,
        });
        self.by_name.insert(owned, index);
        index
    }

    /// Register a prefix variable such as `proxy_protocol_tlv_` or `geo_`.
    pub fn add_prefix(&mut self, prefix: &str, provider: &'static dyn Provider) {
        let lower = prefix.to_ascii_lowercase();
        self.prefixes.retain(|(existing, _)| *existing != lower);
        self.prefixes.push((lower, provider));
    }

    /// Resolve an exact name to its index (`ngx_stream_get_variable_index`).
    pub fn index_of(&self, name: &str) -> Option<usize> {
        let lower = name.to_ascii_lowercase();
        self.by_name.get(lower.as_str()).copied()
    }

    pub fn slot_name(&self, index: usize) -> Option<&'static str> {
        self.entries.get(index).map(|entry| entry.name)
    }

    /// Number of indices handed out so far; sessions allocate one slot per index.
    pub fn slot_count(&self) -> usize {
        self.entries.len()
    }

    /// Exact provider lookup, then the longest matching prefix
    /// (`ngx_stream_get_variable`'s prefix walk).
    pub fn provider(&self, name: &str) -> Option<&VariableEntry> {
        if let Some(index) = self.index_of(name) {
            return self.entries.get(index);
        }
        None
    }

    /// The longest registered prefix covering `name`.
    pub fn prefix(&self, name: &str) -> Option<(&str, &'static dyn Provider)> {
        self.prefixes
            .iter()
            .filter(|(prefix, _)| name.starts_with(prefix.as_str()) && name.len() > prefix.len())
            .max_by_key(|(prefix, _)| prefix.len())
            .map(|(prefix, provider)| (prefix.as_str(), *provider))
    }

    /// `var->flags |= NGX_STREAM_VAR_NOCACHEABLE` / `&= ~…`.
    pub fn set_nocacheable(&mut self, index: usize, nocacheable: bool) {
        if let Some(entry) = self.entries.get_mut(index) {
            entry.nocacheable = nocacheable;
        }
    }

    pub fn entries(&self) -> &[VariableEntry] {
        &self.entries
    }
}

impl std::fmt::Debug for Variables {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("stream::Variables")
            .field("count", &self.entries.len())
            .field("prefixes", &self.prefixes.len())
            .finish()
    }
}

/// Convenience wrapper: a registry shared by every listener of the process.
pub type SharedVariables = Arc<Variables>;

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed(&'static str);

    impl Provider for Fixed {
        fn get(&self, _: &mut Session, _: &str, _: usize) -> Option<Value> {
            Some(Value::found(self.0))
        }
    }

    static FIXED: Fixed = Fixed("hello");
    static OTHER: Fixed = Fixed("world");

    #[test]
    fn providers_get_stable_indices() {
        let mut variables = Variables::new();
        let first = variables.add_provider("remote_addr", &FIXED, false);
        let second = variables.add_provider("server_port", &OTHER, false);
        assert_eq!(first, 0);
        assert_eq!(second, 1);
        assert_eq!(variables.index_of("REMOTE_ADDR"), Some(0));
        assert_eq!(variables.slot_name(1), Some("server_port"));
        assert_eq!(variables.slot_count(), 2);
    }

    #[test]
    fn re_registration_replaces_in_place() {
        let mut variables = Variables::new();
        let index = variables.add_provider("status", &FIXED, false);
        let again = variables.add_provider("status", &OTHER, true);
        assert_eq!(index, again);
        assert_eq!(variables.slot_count(), 1);
        assert!(variables.provider("status").unwrap().nocacheable);
    }

    #[test]
    fn prefixes_are_matched_longest_first() {
        let mut variables = Variables::new();
        variables.add_prefix("geo_", &FIXED);
        variables.add_prefix("geo_country_", &OTHER);
        assert_eq!(variables.prefix("geo_country_code").unwrap().0, "geo_country_");
        assert_eq!(variables.prefix("geo_city").unwrap().0, "geo_");
        // The bare prefix itself is not a variable with a suffix.
        assert!(variables.prefix("geo_").is_none());
    }
}
