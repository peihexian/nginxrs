//! `ngx_http_referer_module`: the `$invalid_referer` variable and `valid_referers`.
//!
//! The module has no phase handler: it registers one variable that a configuration tests, the
//! idiom being
//!
//! ```nginx
//! valid_referers none blocked server_names *.example.com ~\.google\.;
//! if ($invalid_referer) { return 403; }
//! ```
//!
//! `ngx_http_referer_variable` works on the `Referer` header:
//!
//! | header | outcome |
//! |---|---|
//! | absent | valid with `none`, invalid otherwise |
//! | not `http://`/`https://` | valid with `blocked`, invalid otherwise |
//! | `scheme://host…` | the host (lowercased, up to `/` or `:`) is matched against the list |
//!
//! A `host/path` entry additionally requires the request path part to start with `/path`
//! (`ngx_http_referer_module` compares `uri` with the reminder of the header). Hosts may be
//! exact, wildcards (`*.example.com`, `www.example.*`) or regexes (`~pattern`, case-insensitive),
//! and `server_names` adds every `server_name` of the virtual server.

use crate::core::variables::VariableProvider;
use crate::core::{Context, DirectiveSpec, Module, ModuleKind};
use crate::modules::location::LocationConf;
use crate::modules::registry::DirectiveView;
use anyhow::Result;

pub const MODULE_NAME: &str = "ngx_http_referer_module";

/// The matched form of one `valid_referers` entry.
#[derive(Clone, Debug)]
pub enum Entry {
    /// An exact host (`www.example.com`), compared case-insensitively.
    Exact(String),
    /// A prefix wildcard (`*.example.com` matches any subdomain but not `example.com`).
    WildcardHead(String),
    /// A suffix wildcard (`www.example.*` matches any TLD).
    WildcardTail(String),
    /// A both-ends wildcard (`*example*`).
    WildcardBoth(String),
    /// `~pattern` — `NGX_REGEX_CASELESS`.
    Regex(regex::Regex),
}

/// One `valid_referers` argument: a host plus an optional `/path` suffix.
#[derive(Clone, Debug)]
pub struct RefererEntry {
    pub host: Entry,
    /// `host/path`: the request must start with this part (`NGX_HTTP_REFERER_NO_URI_PART`
    /// when absent).
    pub path: Option<String>,
}

impl RefererEntry {
    /// Parse one argument (`ngx_http_add_referer` + `ngx_hash_add_key` wildcard rules).
    pub fn parse(value: &str) -> Result<Self> {
        if value.is_empty() {
            anyhow::bail!("invalid referer \"{value}\"");
        }
        if let Some(pattern) = value.strip_prefix('~') {
            if pattern.is_empty() {
                anyhow::bail!("empty regex in \"{value}\"");
            }
            let regex = regex::RegexBuilder::new(pattern)
                .case_insensitive(true)
                .build()
                .map_err(|error| anyhow::anyhow!("invalid regex \"{value}\": {error}"))?;
            return Ok(Self {
                host: Entry::Regex(regex),
                path: None,
            });
        }
        let (host, path) = match value.split_once('/') {
            Some((host, _)) => (
                host,
                Some(value[host.len()..].to_string()),
            ),
            None => (value, None),
        };
        let host = host.to_ascii_lowercase();
        if host.is_empty() {
            anyhow::bail!("invalid hostname or wildcard \"{value}\"");
        }
        let entry = if let Some(rest) = host.strip_prefix("*.") {
            Entry::WildcardHead(rest.to_string())
        } else if let Some(rest) = host.strip_suffix(".*") {
            Entry::WildcardTail(rest.trim_end_matches('.').to_string())
        } else if let Some(rest) = host
            .strip_prefix('*')
            .and_then(|rest| rest.strip_suffix('*'))
        {
            Entry::WildcardBoth(rest.to_string())
        } else if host.contains('*') {
            // A `*` in the middle is not a wildcard form nginx accepts.
            anyhow::bail!("invalid hostname or wildcard \"{value}\"");
        } else {
            Entry::Exact(host)
        };
        Ok(Self {
            host: entry,
            path,
        })
    }

}

impl Entry {
    /// Whether the host matches (`ngx_hash_find_combined` after lowercasing the header host).
    pub fn host_matches(&self, host: &str) -> bool {
        match self {
            Entry::Exact(name) => name == host,
            // `*.example.com` requires a label before the dot and does not match the bare
            // domain (`ngx_hash_find_dn_wc`).
            Entry::WildcardHead(rest) => host
                .strip_suffix(rest.as_str())
                .is_some_and(|prefix| prefix.ends_with('.') && prefix.len() > 1),
            Entry::WildcardTail(prefix) => {
                host.starts_with(prefix.as_str()) && host.len() > prefix.len()
            }
            Entry::WildcardBoth(part) => host.contains(part.as_str()),
            Entry::Regex(regex) => regex.is_match(host),
        }
    }
}

/// `ngx_http_referer_conf_t`.
#[derive(Clone, Debug, Default)]
pub struct RefererConf {
    pub entries: Vec<RefererEntry>,
    /// `valid_referers` appeared at all (`rlcf->keys != NULL`); without it the variable is
    /// always "not invalid".
    pub configured: bool,
    pub none: bool,
    pub blocked: bool,
    pub server_names: bool,
    /// Hosts added from `server_name` (the merge step copies them in).
    pub server_hosts: Vec<Entry>,
    pub hash_max_size: Option<usize>,
    pub hash_bucket_size: Option<usize>,
}

impl LocationConf for RefererConf {
    fn inherit(&self) -> bool {
        true
    }
}

impl RefererConf {
    /// Whether the `Referer` value is acceptable (`ngx_http_referer_variable` returning the
    /// empty value).
    pub fn is_valid(&self, referer: Option<&str>) -> bool {
        // No `valid_referers` at all: nginx jumps straight to "valid".
        if is_default_list(self) {
            return true;
        }
        let Some(referer) = referer else {
            return self.none;
        };
        let Some((host, rest)) = split_referer(referer) else {
            return self.blocked;
        };
        // The header host is lowercased (`ngx_tolower` in the C loop).
        let host = host.to_ascii_lowercase();
        if host.len() > 256 {
            return false;
        }
        // `ngx_hash_find_combined`: exact names first, then the wildcards.
        for entry in &self.entries {
            if entry.host.host_matches(&host) {
                return match &entry.path {
                    None => true,
                    Some(path) => rest.starts_with(path.as_str()),
                };
            }
        }
        self.server_hosts
            .iter()
            .any(|entry| entry.host_matches(&host))
    }
}

/// `if (rlcf->hash.hash.buckets == NULL && wc_head == NULL && wc_tail == NULL && regex == NULL
/// && server_name_regex == NULL) goto valid;`
fn is_default_list(conf: &RefererConf) -> bool {
    if !conf.configured {
        return true;
    }
    conf.entries.is_empty() && conf.server_hosts.is_empty()
}

/// `http://host[:port][/path]` → `(host, "/path")`; `None` for another scheme.
fn split_referer(referer: &str) -> Option<(&str, &str)> {
    let rest = if referer.len() >= 7 && referer[..7].eq_ignore_ascii_case("http://") {
        &referer[7..]
    } else if referer.len() >= 8 && referer[..8].eq_ignore_ascii_case("https://") {
        &referer[8..]
    } else {
        return None;
    };
    // `for (p = ref; p < last; p++) if (*p == '/' || *p == ':') break;`
    let end = rest.find(['/', ':']).unwrap_or(rest.len());
    let host = &rest[..end];
    let tail = &rest[end..];
    // The path part starts at the first `/`.
    let path = match tail.find('/') {
        Some(index) => &tail[index..],
        None => "",
    };
    Some((host, path))
}

pub struct RefererModule;

impl Module for RefererModule {
    fn name(&self) -> &'static str {
        MODULE_NAME
    }

    fn kind(&self) -> ModuleKind {
        ModuleKind::Http
    }

    fn directives(&self) -> Vec<DirectiveSpec> {
        vec![
            DirectiveSpec {
                name: "valid_referers",
                contexts: &[Context::Server, Context::Location],
                handler: parse_valid_referers,
            },
            DirectiveSpec {
                name: "referer_hash_max_size",
                contexts: &[Context::Server, Context::Location],
                handler: parse_hash_max_size,
            },
            DirectiveSpec {
                name: "referer_hash_bucket_size",
                contexts: &[Context::Server, Context::Location],
                handler: parse_hash_bucket_size,
            },
        ]
    }

    fn variables(&self) -> Vec<(&'static str, &'static dyn VariableProvider)> {
        vec![("invalid_referer", &INVALID_REFERER)]
    }
}

pub static INVALID_REFERER: InvalidReferer = InvalidReferer;
/// `$invalid_referer`: `"1"` when the referer is not acceptable, empty otherwise.
#[derive(Debug)]
pub struct InvalidReferer;

impl VariableProvider for InvalidReferer {
    fn module(&self) -> &'static str {
        MODULE_NAME
    }

    fn get(&self, state: &crate::core::http::RequestState) -> Option<String> {
        // nginx reads `rlcf` from the location when the variable is resolved; the selected
        // location's configuration is published on the request by `publish`.
        let conf = state.get::<RefererConf>()?;
        let referer = state
            .headers
            .get(http::header::REFERER)
            .and_then(|value| value.to_str().ok());
        // `*v = ngx_http_variable_null_value` / `ngx_http_variable_true_value`.
        Some(if conf.is_valid(referer) {
            String::new()
        } else {
            "1".to_string()
        })
    }
}

fn parse_valid_referers(view: &mut DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    if directive.has_block() || directive.args.is_empty() {
        return Err(directive.error("expected valid_referers none | blocked | server_names | ..."));
    }
    let mut entries = Vec::new();
    let mut none = false;
    let mut blocked = false;
    let mut server_names = false;
    for value in &directive.args {
        if value.is_empty() {
            return Err(directive.error(format!("invalid referer \"{value}\"")));
        }
        match value.as_str() {
            "none" => {
                none = true;
                continue;
            }
            "blocked" => {
                blocked = true;
                continue;
            }
            "server_names" => {
                server_names = true;
                continue;
            }
            _ => {}
        }
        let entry = RefererEntry::parse(value).map_err(|error| directive.error(error.to_string()))?;
        entries.push(entry);
    }
    // `the "none" or "blocked" referers are specified in the "valid_referers" directive
    // without any valid referer`
    if (none || blocked) && entries.is_empty() && !server_names {
        return Err(directive.error(
            "the \"none\" or \"blocked\" referers are specified in the \"valid_referers\" directive without any valid referer",
        ));
    }
    view.update_conf::<RefererConf>(|conf| {
        conf.entries = entries.clone();
        conf.configured = true;
        conf.none = none;
        conf.blocked = blocked;
        conf.server_names = server_names;
    })?;
    Ok(())
}

fn parse_hash_max_size(view: &mut DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args_range(1..=1)?;
    let size: usize = directive.args[0]
        .parse()
        .map_err(|_| directive.error(format!("invalid number \"{}\"", directive.args[0])))?;
    view.update_conf::<RefererConf>(|conf| conf.hash_max_size = Some(size))?;
    Ok(())
}

fn parse_hash_bucket_size(view: &mut DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args_range(1..=1)?;
    let size: usize = directive.args[0]
        .parse()
        .map_err(|_| directive.error(format!("invalid number \"{}\"", directive.args[0])))?;
    view.update_conf::<RefererConf>(|conf| conf.hash_bucket_size = Some(size))?;
    Ok(())
}

/// Publish a location's configuration on the request (`ngx_http_get_module_loc_conf`).
pub fn publish(state: &mut crate::core::http::RequestState, conf: &RefererConf) {
    state.insert(conf.clone());
}

/// Add the `server_name` list of the enclosing virtual server (`conf->server_names == 1`).
pub fn merge_server_names(conf: &mut RefererConf, server_names: &[String]) {
    if !conf.server_names {
        return;
    }
    for name in server_names {
        // A regex `server_name` goes into the regex list; a plain name is a host key.
        if let Some(pattern) = name.strip_prefix('~') {
            if let Ok(regex) = regex::RegexBuilder::new(pattern)
                .case_insensitive(true)
                .build()
            {
                conf.server_hosts.push(Entry::Regex(regex));
            }
            continue;
        }
        if let Ok(entry) = RefererEntry::parse(name) {
            conf.server_hosts.push(entry.host);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build(values: &[&str]) -> RefererConf {
        let mut conf = RefererConf {
            configured: true,
            ..RefererConf::default()
        };
        for value in values {
            match *value {
                "none" => conf.none = true,
                "blocked" => conf.blocked = true,
                "server_names" => conf.server_names = true,
                _ => conf.entries.push(RefererEntry::parse(value).unwrap()),
            }
        }
        conf
    }

    #[test]
    fn referer_splitting() {
        assert_eq!(
            split_referer("http://example.com/page"),
            Some(("example.com", "/page"))
        );
        assert_eq!(
            split_referer("https://example.com:8443/x"),
            Some(("example.com", "/x"))
        );
        assert_eq!(split_referer("http://example.com"), Some(("example.com", "")));
        assert_eq!(split_referer("ftp://example.com"), None);
        // The scheme is matched case-insensitively (`ngx_strncasecmp`).
        assert_eq!(
            split_referer("HTTPS://Example.com/a"),
            Some(("Example.com", "/a"))
        );
    }

    #[test]
    fn exact_hosts_and_paths() {
        let conf = build(&["www.example.com", "static.example.org/assets"]);
        assert!(conf.is_valid(Some("http://www.example.com/page")));
        assert!(conf.is_valid(Some("http://WWW.example.com/page")));
        assert!(!conf.is_valid(Some("http://evil.example.com/page")));
        assert!(conf.is_valid(Some("http://static.example.org/assets/app.js")));
        assert!(!conf.is_valid(Some("http://static.example.org/other")));
    }

    #[test]
    fn wildcards() {
        let conf = build(&["*.example.com", "www.example.*", "*cdn*"]);
        assert!(conf.is_valid(Some("http://api.example.com/x")));
        // `*.example.com` requires a label before the dot.
        assert!(!conf.is_valid(Some("http://example.com/x")));
        assert!(conf.is_valid(Some("http://www.example.org/x")));
        assert!(conf.is_valid(Some("http://mycdnhost.example/x")));
        assert!(!conf.is_valid(Some("http://other.org/x")));
    }

    #[test]
    fn regexes_are_case_insensitive() {
        let conf = build(&[r"~\.google\."]);
        assert!(conf.is_valid(Some("http://www.google.com/x")));
        assert!(conf.is_valid(Some("http://WWW.GOOGLE.COM/x")));
        assert!(!conf.is_valid(Some("http://www.bing.com/x")));
    }

    #[test]
    fn none_and_blocked() {
        let conf = build(&["none", "blocked", "example.com"]);
        // No `Referer` at all.
        assert!(conf.is_valid(None));
        // A relative or unknown-scheme referer.
        assert!(conf.is_valid(Some("/page")));
        // An unknown host is invalid.
        assert!(!conf.is_valid(Some("http://other.com/x")));

        let strict = build(&["example.com"]);
        assert!(!strict.is_valid(None));
        assert!(!strict.is_valid(Some("/page")));
    }

    #[test]
    fn an_unconfigured_location_never_reports_invalid() {
        let conf = RefererConf::default();
        assert!(conf.is_valid(None));
        assert!(conf.is_valid(Some("http://anywhere.example")));
    }

    #[test]
    fn server_names_add_hosts() {
        let mut conf = build(&["server_names"]);
        conf.server_hosts.clear();
        merge_server_names(&mut conf, &["example.com".to_string(), "www.test".to_string()]);
        assert!(conf.is_valid(Some("http://example.com/x")));
        assert!(conf.is_valid(Some("http://www.test/x")));
        assert!(!conf.is_valid(Some("http://other/x")));
    }

    #[test]
    fn invalid_entries_are_rejected() {
        let registry = crate::modules::Registry::default_modules();
        for source in [
            "valid_referers none;",
            "valid_referers blocked;",
            "valid_referers ~;",
            "valid_referers a*b;",
            "valid_referers not-a-regex ~[;",
        ] {
            let directives = crate::core::syntax::parse_str(source).unwrap();
            let mut states: Vec<crate::core::state::StateSlot> = vec![(
                "main",
                crate::core::state::StateInstance::new(crate::config::MainState::default()),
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
                    .is_err(),
                "{source} must be rejected"
            );
        }
    }
}
