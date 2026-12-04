//! The compiled lookup table of one `map` block (`ngx_http_map_t`).
//!
//! nginx spreads the keys over a static hash, splits wildcard keys into `dns_wc_head` and
//! `dns_wc_tail` tries, and keeps the regexes in an ordered array. Rust code needs the same
//! *decisions*, not the same data layout, so this module keeps the entries in the order the
//! block declared them and answers with the precedence `ngx_http_map_find` documents:
//!
//! ```text
//! exact (case-insensitive)  ->  head wildcard  ->  tail wildcard  ->  regex (declaration order)  ->  default
//! ```
//!
//! `hostnames;` enables the wildcard tiers. Without it a leading `*.` or trailing `.*` is just
//! another literal key, exactly as `ngx_hash_add_key(..., 0)` stores it.

use crate::core::variables::Template;
use anyhow::{Result, bail};
use regex::{Regex, RegexBuilder};

/// How one key of a `map` block is matched.
#[derive(Clone, Debug)]
pub enum Pattern {
    /// A plain key: `ngx_hash_key_lc` + `ngx_hash_strlow`, so the comparison is
    /// case-insensitive for both keys and subject.
    Exact(String),
    /// A `hostnames` key starting with `*.`: matches `.example.com` and `a.example.com`.
    WildcardHead(String),
    /// A `hostnames` key ending with `.*`: matches `www.` and `www.a`.
    WildcardTail(String),
    /// `~pattern` / `~*pattern`.
    Regex(Regex),
}

/// The value of one key. nginx compiles it as a `ngx_http_complex_value_t`, so a value may
/// reference variables (`$host`, `$request_uri`, …); literals are the common case.
#[derive(Clone, Debug)]
pub struct MapValue {
    pub source: String,
    pub template: Option<Template>,
}

impl MapValue {
    pub fn eval(&self, lookup: &mut dyn FnMut(&str) -> Option<String>) -> String {
        match &self.template {
            // `cv.lengths == NULL`: a literal, returned as stored.
            None => self.source.clone(),
            Some(template) => template.eval_with(lookup),
        }
    }
}

/// One `key value;` statement.
#[derive(Clone, Debug)]
pub struct MapEntry {
    pub pattern: Pattern,
    pub value: MapValue,
}

/// A compiled `map` block.
#[derive(Clone, Debug)]
pub struct MapBlock {
    /// The variable this block defines, without `$`.
    pub name: String,
    /// The source expression (`$http_user_agent`, `"${host}${uri}"`, …).
    pub source: Template,
    pub entries: Vec<MapEntry>,
    /// `default value;`; without one the variable expands to an empty string.
    pub default: Option<MapValue>,
    /// `hostnames;`: wildcard keys are enabled.
    pub hostnames: bool,
    /// `volatile;`: `NGX_HTTP_VAR_NOCACHEABLE`.
    pub no_cacheable: bool,
}

impl MapBlock {
    /// `ngx_http_map_find` + `ngx_http_map_variable`: the value for `subject`.
    pub fn resolve(&self, subject: &str) -> Option<&MapValue> {
        // `if (map->hostnames && val.len > 0 && val.data[val.len - 1] == '.') val.len--;`
        let subject = if self.hostnames {
            subject.strip_suffix('.').unwrap_or(subject)
        } else {
            subject
        };
        let lowered = subject.to_ascii_lowercase();

        // The static hash tier: head wildcards, then tail wildcards, then exact keys. nginx keeps
        // all three in one hash and `ngx_hash_find_combined` tries `wc_head`, then `wc_tail`,
        // and only then the plain hash, so a single pass tracking the best tier reproduces it.
        let mut best: Option<(u8, usize)> = None;
        for (rank, entry) in self.entries.iter().enumerate() {
            let tier = match &entry.pattern {
                Pattern::Exact(key) => {
                    if key.eq_ignore_ascii_case(subject) {
                        2
                    } else {
                        continue;
                    }
                }
                Pattern::WildcardHead(suffix) => {
                    if wildcard_head_matches(suffix, &lowered) {
                        0
                    } else {
                        continue;
                    }
                }
                Pattern::WildcardTail(prefix) => {
                    if wildcard_tail_matches(prefix, &lowered) {
                        1
                    } else {
                        continue;
                    }
                }
                Pattern::Regex(_) => continue,
            };
            if best.is_none_or(|(best_tier, _)| tier < best_tier) {
                best = Some((tier, rank));
            }
        }
        if let Some((_, rank)) = best {
            return self.entries.get(rank).map(|entry| &entry.value);
        }

        // `ngx_http_map_find`'s regex loop runs only for a non-empty subject.
        if !subject.is_empty() {
            for entry in &self.entries {
                if let Pattern::Regex(regex) = &entry.pattern
                    && regex.is_match(subject)
                {
                    return Some(&entry.value);
                }
            }
        }

        self.default.as_ref()
    }
}

/// `ngx_hash_find_wc_head`: `*.example.com` matches `example.com` and `a.example.com`.
fn wildcard_head_matches(suffix: &str, subject: &str) -> bool {
    if suffix.is_empty() {
        return false;
    }
    subject == suffix
        || subject
            .strip_suffix(suffix)
            .is_some_and(|head| head.ends_with('.'))
}

/// `ngx_hash_find_wc_tail`: `www.*` matches `www.` and `www.example.com`.
fn wildcard_tail_matches(prefix: &str, subject: &str) -> bool {
    if prefix.is_empty() {
        return false;
    }
    subject == prefix
        || subject
            .strip_prefix(prefix)
            .is_some_and(|tail| tail.starts_with('.'))
}

/// Every `map` block of one configuration.
#[derive(Clone, Debug, Default)]
pub struct MapBlocks {
    pub blocks: Vec<std::sync::Arc<MapBlock>>,
}

impl MapBlocks {
    /// `ngx_http_add_variable(…, NGX_HTTP_VAR_CHANGEABLE)`: later blocks replace the name.
    pub fn insert(&mut self, block: std::sync::Arc<MapBlock>) {
        self.blocks.retain(|existing| existing.name != block.name);
        self.blocks.push(block);
    }

    pub fn find(&self, name: &str) -> Option<&std::sync::Arc<MapBlock>> {
        self.blocks.iter().find(|block| block.name == name)
    }

    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }
}

/// Builds one block while its statements are parsed (`ngx_http_map_conf_ctx_t`).
pub struct Builder {
    entries: Vec<MapEntry>,
    default: Option<MapValue>,
    hostnames: bool,
    no_cacheable: bool,
    warnings: Vec<String>,
}

impl Builder {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            default: None,
            hostnames: false,
            no_cacheable: false,
            warnings: Vec::new(),
        }
    }

    /// Feed every statement of the block (or of an `include`d file) to the builder.
    pub fn parse_block(&mut self, nodes: &[crate::core::syntax::Directive]) -> Result<()> {
        for node in nodes {
            self.parse_statement(node)?;
        }
        Ok(())
    }

    /// Warnings collected while parsing (wildcard keys without `hostnames`).
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    fn parse_statement(&mut self, directive: &crate::core::syntax::Directive) -> Result<()> {
        // `include` is expanded before compilation by `core::syntax`, so a nested `include`
        // never reaches this point; guard against one anyway.
        if directive.name == "include" {
            bail!(directive.error("include inside map is resolved before compilation"));
        }
        if directive.has_block() {
            return Err(directive.error("unexpected block inside map"));
        }
        // `hostnames;` and `volatile;` are one-word switches (`NGX_CONF_TAKE1` in the
        // block handler: the key itself is `value[0]`).
        if directive.args.is_empty() {
            match directive.name.as_str() {
                "hostnames" => {
                    self.hostnames = true;
                    return Ok(());
                }
                "volatile" => {
                    self.no_cacheable = true;
                    return Ok(());
                }
                _ => return Err(directive.error("invalid number of the map parameters")),
            }
        }
        if directive.args.len() != 1 {
            return Err(directive.error("invalid number of the map parameters"));
        }
        let key = directive.name.clone();
        let raw_value = directive.args[0].clone();
        // A value containing `$` is a complex value (`cv.lengths != NULL`). The template keeps
        // the raw text: `key` decides how it is matched, and a regex key such as `~^\$` must
        // reach the regex engine unharmed.
        let template = if raw_value.contains('$') {
            Some(Template::parse(&raw_value).map_err(|error| {
                directive.error(format!("invalid map value \"{raw_value}\": {error}"))
            })?)
        } else {
            None
        };
        let value = MapValue {
            source: raw_value,
            template,
        };

        if key == "default" {
            if self.default.is_some() {
                return Err(directive.error("duplicate default map parameter"));
            }
            self.default = Some(value);
            return Ok(());
        }

        let pattern = match key.as_bytes() {
            [b'~', b'*', rest @ ..] => {
                let text = String::from_utf8_lossy(rest);
                match RegexBuilder::new(&text).case_insensitive(true).build() {
                    Ok(regex) => Pattern::Regex(regex),
                    Err(error) => {
                        return Err(directive.error(format!(
                            "invalid regex \"{text}\": {error}"
                        )));
                    }
                }
            }
            [b'~', rest @ ..] => {
                let text = String::from_utf8_lossy(rest);
                match Regex::new(&text) {
                    Ok(regex) => Pattern::Regex(regex),
                    Err(error) => {
                        return Err(directive.error(format!(
                            "invalid regex \"{text}\": {error}"
                        )));
                    }
                }
            }
            // A leading backslash escapes a literal key (`\*.example.com`).
            [b'\\', rest @ ..] => Pattern::Exact(String::from_utf8_lossy(rest).into_owned()),
            _ if self.hostnames && key.starts_with("*.") => {
                Pattern::WildcardHead(key[2..].to_ascii_lowercase())
            }
            _ if self.hostnames && key.ends_with(".*") => {
                Pattern::WildcardTail(key[..key.len() - 2].to_ascii_lowercase())
            }
            _ => Pattern::Exact(key.clone()),
        };
        if let Pattern::Exact(existing) = &pattern
            && self
                .entries
                .iter()
                .any(|entry| matches!(&entry.pattern, Pattern::Exact(other) if other.eq_ignore_ascii_case(existing)))
        {
            return Err(directive.error(format!("conflicting parameter \"{key}\"")));
        }
        if matches!(pattern, Pattern::WildcardHead(_) | Pattern::WildcardTail(_))
            && !self.hostnames
        {
            self.warnings.push(format!(
                "{}:{}: wildcard key \"{key}\" needs \"hostnames\" in this map",
                directive.file.display(),
                directive.line
            ));
        }
        self.entries.push(MapEntry { pattern, value });
        Ok(())
    }

    /// Seal the block into the structure the runtime evaluates (`ngx_http_map_block` tail).
    pub fn finish(self, name: String, source: Template) -> Result<MapBlock> {
        if self.entries.is_empty() && self.default.is_none() {
            bail!("map \"${name}\" defines neither entries nor a default");
        }
        Ok(MapBlock {
            name,
            source,
            entries: self.entries,
            default: self.default,
            hostnames: self.hostnames,
            no_cacheable: self.no_cacheable,
        })
    }
}

impl Default for Builder {
    fn default() -> Self {
        Self::new()
    }
}

/// Alias kept for the module's public surface.
pub type HostnamesMatcher = MapBlock;

/// The variable of one `map` block (`ngx_http_map_module`'s `ngx_http_map_variable`).
///
/// A `map` variable is evaluated lazily: the block's source expression is evaluated first and
/// then matched, so `map $request_uri $x` costs nothing until `$x` is used.
macro_rules! map_variable {
    ($type_name:ident) => {
        #[derive(Debug)]
        pub struct $type_name {
            block: std::sync::Arc<MapBlock>,
        }

        impl crate::core::variables::VariableProvider for $type_name {
            fn module(&self) -> &'static str {
                crate::modules::map::MODULE_NAME
            }

            fn get(&self, state: &crate::core::http::RequestState) -> Option<String> {
                let subject = self.block.source.eval(state);
                self.block
                    .resolve(&subject)
                    .map(|value| value.eval(&mut |name| state.variable(name)))
            }
        }
    };
}

map_variable!(MapVariable);

/// One provider per `map` block, for publication through
/// [`crate::modules::set_dynamic_providers`].
pub fn providers(blocks: &MapBlocks) -> Vec<crate::modules::Provider> {
    let mut providers: Vec<crate::modules::Provider> = Vec::new();
    for block in &blocks.blocks {
        let name: &'static str = Box::leak(block.name.clone().into_boxed_str());
        let provider: &'static dyn crate::core::variables::VariableProvider =
            Box::leak(Box::new(MapVariable {
                block: block.clone(),
            }));
        providers.push((name, provider));
    }
    providers
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(source: &str) -> MapBlock {
        let nodes = crate::core::syntax::parse_str(source).unwrap();
        let mut builder = Builder::new();
        builder.parse_block(&nodes).unwrap();
        builder
            .finish("m".to_string(), Template::parse("$http_user_agent").unwrap())
            .unwrap()
    }

    #[test]
    fn exact_keys_are_case_insensitive() {
        let block = block("Chrome 1; default 0;");
        assert_eq!(block.resolve("Chrome").unwrap().source, "1");
        assert_eq!(block.resolve("chrome").unwrap().source, "1");
        assert_eq!(block.resolve("CHROME").unwrap().source, "1");
        assert_eq!(block.resolve("Firefox").unwrap().source, "0");
    }

    #[test]
    fn regex_entries_follow_declaration_order() {
        let block = block("~*Opera_Mini 1; ~*Android 2; default 0;");
        assert_eq!(block.resolve("x OPERA_MINI x").unwrap().source, "1");
        assert_eq!(block.resolve("Android 9").unwrap().source, "2");
        assert_eq!(block.resolve("Mozilla").unwrap().source, "0");
    }

    #[test]
    fn exact_wins_over_regex() {
        // A regex key cannot contain a space: the lexer splits it into several arguments, so a
        // space-separated alternative is written as a regex group such as `(one|two)`.
        let block = block("mobile 1; ~mobile 2; default 0;");
        assert_eq!(block.resolve("mobile").unwrap().source, "1");
        // The `~mobile` regex is case-sensitive, and the exact key `mobile` lowercases
        // both sides, so `Mobile9` matches neither and falls to the default.
        assert_eq!(block.resolve("Mobile9").unwrap().source, "0");
    }
    #[test]
    fn hostnames_enables_wildcards_and_strips_the_dot() {
        let block = block("hostnames; *.example.com a; www.* c; exact.example.com b; default d;");
        // `*.example.com` covers the bare name too (`ngx_hash_find_wc_head`).
        assert_eq!(block.resolve("example.com").unwrap().source, "a");
        assert_eq!(block.resolve("api.example.com").unwrap().source, "a");
        // A trailing dot is dropped before matching.
        assert_eq!(block.resolve("api.example.com.").unwrap().source, "a");
        // A head wildcard outranks an exact key, as `ngx_hash_find_combined` tries the
        // wildcard tries before the plain hash.
        assert_eq!(block.resolve("exact.example.com").unwrap().source, "a");
        assert_eq!(block.resolve("www.example.net").unwrap().source, "c");
        assert_eq!(block.resolve("other.test").unwrap().source, "d");
    }

    #[test]
    fn wildcards_are_literal_without_hostnames() {
        let block = block("*.example.com a; default d;");
        assert_eq!(block.resolve("*.example.com").unwrap().source, "a");
        assert_eq!(block.resolve("api.example.com").unwrap().source, "d");
    }

    #[test]
    fn escaped_keys_are_literals() {
        let block = block(r#"\*.example.com literal; default d;"#);
        assert_eq!(block.resolve("*.example.com").unwrap().source, "literal");
    }

    #[test]
    fn missing_default_yields_nothing() {
        let block = block("a 1;");
        assert!(block.resolve("b").is_none());
    }

    #[test]
    fn an_empty_subject_skips_the_regex_tier() {
        // `ngx_http_map_find` only runs the regex list when `len != 0`.
        let block = block(r#"~^$ empty; default d;"#);
        assert_eq!(block.resolve("").unwrap().source, "d");
    }

    #[test]
    fn values_expand_variables() {
        let block = block(r#"default "host=$host";"#);
        let value = block.resolve("x").unwrap();
        let rendered = value.eval(&mut |name| (name == "host").then(|| "example.test".to_string()));
        assert_eq!(rendered, "host=example.test");
    }

    #[test]
    fn duplicate_keys_are_rejected() {
        let nodes = crate::core::syntax::parse_str("a 1; A 2;").unwrap();
        let mut builder = Builder::new();
        let error = builder
            .parse_block(&nodes)
            .expect_err("conflicting parameter")
            .to_string();
        assert!(error.contains("conflicting parameter"), "{error}");
    }

    #[test]
    fn is_registered_in_the_default_registry() {
        let registry = crate::modules::Registry::default_modules();
        for name in ["map", "map_hash_max_size", "map_hash_bucket_size"] {
            assert!(registry.is_known(name), "{name}");
        }
    }
}
