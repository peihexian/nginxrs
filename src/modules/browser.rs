//! `ngx_http_browser_module`: classify the `User-Agent` as a modern or ancient browser.
//!
//! ```nginx
//! modern_browser_value       "modern";
//! ancient_browser_value      "ancient";
//! modern_browser             msie 8.0;
//! modern_browser             opera 11.0;
//! modern_browser             unlisted;          # browsers not named above count as modern
//! ancient_browser            "Mozilla/0";
//! ancient_browser            "Mozilla/1";
//! ancient_browser            "Mozilla/2";
//! ancient_browser            netscape4;
//!
//! if ($modern_browser) { … }
//! if ($ancient_browser) { … }
//! ```
//!
//! Nginx source: `c/nginx/src/http/modules/ngx_http_browser_module.c`. The three details that
//! make the C behaviour surprising but reproducible:
//!
//! * **Opera first.** `Opera` may contain `MSIE`, so the module checks Opera first; when a
//!   location lists other browsers but not `opera`, an *unreachable* version is injected so
//!   Opera can never match and the location's list still decides.
//! * **Version encoding.** `X.X.X` is packed as `major*10^6 + minor*10^4 + patch*10^2`, and
//!   the check is a lexicographic prefix comparison: as soon as a component is larger than the
//!   configured one the browser is modern, the first component that is *smaller returns
//!   "ancient" immediately* — a `Firefox/1.5` cut-off rejects `3.0`/`4.0` only because their
//!   first component already exceeds `1`.
//! * **The value is `"1"` by default.** `modern_browser_value`/`ancient_browser_value` change
//!   what the variables expand to; without them both are the true value.

use crate::core::variables::{Template, VariableProvider};
use crate::core::{Context, DirectiveSpec, Module, ModuleKind};
use crate::modules::location::LocationConf;
use crate::modules::registry::DirectiveView;
use anyhow::Result;

pub const MODULE_NAME: &str = "ngx_http_browser_module";

/// `ngx_http_modern_browser_mask_t`: how a named browser is located in the `User-Agent`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BrowserMask {
    /// The configured name (`opera`, `msie`, `gecko`, `safari`, `konqueror`).
    pub browser: &'static str,
    /// Bytes skipped before the search starts.
    pub skip: usize,
    /// Bytes skipped after the match to reach the version digits.
    pub add: usize,
    /// The token searched for.
    pub token: &'static str,
    /// The slot used while sorting (`skip` before the merge overwrites it).
    pub slot: usize,
}

/// `ngx_http_modern_browser_masks`, in check order — Opera must be first.
pub const MASKS: &[BrowserMask] = &[
    BrowserMask {
        browser: "opera",
        skip: 0,
        add: 6, // sizeof("Opera ") - 1
        token: "Opera",
        slot: 0,
    },
    BrowserMask {
        browser: "msie",
        skip: 21, // sizeof("Mozilla/4.0 (compatible; ") - 1
        add: 5,  // sizeof("MSIE ") - 1
        token: "MSIE ",
        slot: 1,
    },
    BrowserMask {
        browser: "gecko",
        skip: 13, // sizeof("Mozilla/5.0 (") - 1
        add: 3,   // sizeof("rv:") - 1
        token: "rv:",
        slot: 2,
    },
    BrowserMask {
        browser: "safari",
        skip: 13,
        add: 7, // sizeof("Safari/") - 1
        token: "Safari/",
        slot: 3,
    },
    BrowserMask {
        browser: "konqueror",
        skip: 21,
        add: 10, // sizeof("Konqueror/") - 1
        token: "Konqueror/",
        slot: 4,
    },
];

/// The version a `modern_browser` entry compares against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModernBrowser {
    /// The index into [`MASKS`].
    pub slot: usize,
    /// `4001000000` for the injected unreachable Opera entry.
    pub version: u64,
}

/// `ngx_http_browser_conf_t`.
#[derive(Clone, Debug, PartialEq)]
pub struct BrowserConf {
    /// `modern_browser browser version;` entries, sorted by slot at merge time.
    pub modern_browsers: Vec<ModernBrowser>,
    /// `ancient_browser list …`.
    pub ancient_browsers: Vec<String>,
    /// `modern_browser_value value;` (default `"1"`).
    pub modern_browser_value: Template,
    /// `ancient_browser_value value;` (default `"1"`).
    pub ancient_browser_value: Template,
    /// `modern_browser unlisted;`.
    pub modern_unlisted_browsers: bool,
    /// `ancient_browser … netscape4`.
    pub netscape4: bool,
}

impl Default for BrowserConf {
    fn default() -> Self {
        Self {
            modern_browsers: Vec::new(),
            ancient_browsers: Vec::new(),
            modern_browser_value: Template::parse("1").expect("\"1\" is a literal"),
            ancient_browser_value: Template::parse("1").expect("\"1\" is a literal"),
            modern_unlisted_browsers: false,
            netscape4: false,
        }
    }
}

impl LocationConf for BrowserConf {}

/// `ngx_http_modern_browser_merge_conf`: inject unreachable Opera and order by slot.
pub fn merge(parent: &BrowserConf, mut child: BrowserConf) -> BrowserConf {
    if child.modern_browsers.is_empty() && !child.modern_unlisted_browsers {
        child.modern_browsers = parent.modern_browsers.clone();
        child.modern_unlisted_browsers = parent.modern_unlisted_browsers;
    } else if !child.modern_browsers.is_empty() {
        // Opera may contain MSIE: when Opera is not listed as modern, make it never match.
        if !child.modern_browsers.iter().any(|browser| browser.slot == 0) {
            child.modern_browsers.push(ModernBrowser {
                slot: 0,
                version: 4_001_000_000,
            });
        }
        child.modern_browsers.sort_by_key(|browser| browser.slot);
    }
    if child.ancient_browsers.is_empty() && !child.netscape4 {
        child.ancient_browsers = parent.ancient_browsers.clone();
        child.netscape4 = parent.netscape4;
    }
    // The values inherit from the parent when the child did not set one.
    if child.modern_browser_value.source() == "1" && parent.modern_browser_value.source() != "1" {
        child.modern_browser_value = parent.modern_browser_value.clone();
    }
    if child.ancient_browser_value.source() == "1" && parent.ancient_browser_value.source() != "1" {
        child.ancient_browser_value = parent.ancient_browser_value.clone();
    }
    child
}

/// What `ngx_http_browser` decides for one request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrowserClass {
    Modern,
    Ancient,
}

/// `ngx_http_browser`: classify `user_agent` (`None` means the header is absent).
pub fn classify(conf: &BrowserConf, user_agent: Option<&str>) -> BrowserClass {
    let Some(ua) = user_agent else {
        return if conf.modern_unlisted_browsers {
            BrowserClass::Modern
        } else {
            BrowserClass::Ancient
        };
    };
    let last = ua.len();

    if !conf.modern_browsers.is_empty() {
        for modern in &conf.modern_browsers {
            let mask = &MASKS[modern.slot];
            // `name = ua + modern[i].skip; if (name >= last) continue;`
            if mask.skip >= last {
                continue;
            }
            let Some(found) = ua[mask.skip..].find(mask.token) else {
                continue;
            };
            let version_start = mask.skip + found + mask.add;
            if version_start >= last {
                continue;
            }
            // `compare_version`: any larger component means modern, the first smaller
            // component means ancient; an exact prefix match means `>=` => modern.
            return match compare_version(&ua[version_start..], modern.version) {
                std::cmp::Ordering::Less => BrowserClass::Ancient,
                std::cmp::Ordering::Equal | std::cmp::Ordering::Greater => BrowserClass::Modern,
            };
        }
        if !conf.modern_unlisted_browsers {
            return BrowserClass::Ancient;
        }
    }

    // `netscape4`: `Mozilla/4.72 …` style agents.
    if conf.netscape4 && last > 12 {
        let bytes = ua.as_bytes();
        if ua.starts_with("Mozilla/") && bytes[8] > b'0' && bytes[8] < b'5' {
            return BrowserClass::Ancient;
        }
    }

    if conf
        .ancient_browsers
        .iter()
        .any(|token| last >= token.len() && ua.contains(token.as_str()))
    {
        return BrowserClass::Ancient;
    }

    if conf.modern_unlisted_browsers {
        return BrowserClass::Modern;
    }
    BrowserClass::Ancient
}

/// `ngx_http_modern_browser`'s version encoding for a *configured* version.
///
/// nginx keeps one `scale` for the whole value (`1000000`, then `10000`, then `100`):
/// `1.5.0.5` becomes `1*10^6 + 5*10^4 + 0*10^2 + 5` and a fourth component is added with the
/// still-current scale, exactly as `ngx_http_modern_browser_sort` and the scan agree.
pub fn encode_version(version: &str) -> Option<u64> {
    let mut total: u64 = 0;
    let mut current: u64 = 0;
    let mut scale: u64 = 1_000_000;
    for ch in version.chars() {
        if let Some(digit) = ch.to_digit(10) {
            current = current.checked_mul(10)?.checked_add(u64::from(digit))?;
            continue;
        }
        if ch == '.' {
            total = total.checked_add(current.checked_mul(scale)?)?;
            current = 0;
            scale /= 100;
            continue;
        }
        return None;
    }
    total.checked_add(current.checked_mul(scale)?)
}

/// Parse the version digits that follow a browser token, packed the same way.
///
/// Kept as the reference implementation documented by the version tests.
#[allow(dead_code)]
fn parse_version(rest: &str) -> u64 {
    let mut version: u64 = 0;
    let mut current: u64 = 0;
    let mut scale: u64 = 1_000_000;
    for ch in rest.chars() {
        match ch {
            '0'..='9' => current = current * 10 + ch.to_digit(10).unwrap_or(0) as u64,
            '.' => {
                version += current * scale;
                current = 0;
                scale /= 100;
            }
            _ => break,
        }
    }
    version + current * scale
}

/// The comparison `ngx_http_browser` performs while scanning the version in place.
fn compare_version(rest: &str, configured: u64) -> std::cmp::Ordering {
    let mut version: u64 = 0;
    let mut current: u64 = 0;
    let mut scale: u64 = 1_000_000;
    for ch in rest.chars() {
        match ch {
            '0'..='9' => current = current * 10 + ch.to_digit(10).unwrap_or(0) as u64,
            '.' => {
                version += current * scale;
                // `if (version > modern[i].version) return MODERN;`
                if version > configured {
                    return std::cmp::Ordering::Greater;
                }
                current = 0;
                scale /= 100;
            }
            _ => break,
        }
    }
    version += current * scale;
    version.cmp(&configured)
}

/// The parsed value of a `modern_browser`/`ancient_browser` variable.
#[derive(Debug)]
pub struct BrowserVariable {
    modern: bool,
}

impl VariableProvider for BrowserVariable {
    fn module(&self) -> &'static str {
        MODULE_NAME
    }

    fn get(&self, state: &crate::core::http::RequestState) -> Option<String> {
        let conf = state.get::<PublishedBrowserConf>()?;
        let user_agent = state
            .headers
            .get("user-agent")
            .and_then(|value| value.to_str().ok());
        let class = classify(&conf.0, user_agent);
        let matches = match class {
            BrowserClass::Modern => self.modern,
            BrowserClass::Ancient => !self.modern,
        };
        if !matches {
            return None;
        }
        let value = if self.modern {
            &conf.0.modern_browser_value
        } else {
            &conf.0.ancient_browser_value
        };
        Some(value.eval(state))
    }
}

/// The location configuration the browser variables read at request time.
#[derive(Clone, Debug)]
pub struct PublishedBrowserConf(pub BrowserConf);

/// `$modern_browser`.
pub static MODERN_BROWSER: BrowserVariable = BrowserVariable { modern: true };

/// `$ancient_browser`.
pub static ANCIENT_BROWSER: BrowserVariable = BrowserVariable { modern: false };

/// `$msie`: `1` when the `User-Agent` carries an `MSIE x.y` token (`ngx_http_parse_user_agent`).
pub struct MsieVariable;

impl std::fmt::Debug for MsieVariable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("MsieVariable")
    }
}

impl VariableProvider for MsieVariable {
    fn module(&self) -> &'static str {
        MODULE_NAME
    }

    fn get(&self, state: &crate::core::http::RequestState) -> Option<String> {
        let user_agent = state
            .headers
            .get("user-agent")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        // `msie && msie + 7 < user_agent + h->value.len`: a digit and a dot must follow.

        let detected = user_agent.find("MSIE ").is_some_and(|position| {
            let after = &user_agent[position + 5..];
            after.len() > 1 && after.as_bytes()[0].is_ascii_digit() && after.as_bytes()[1] == b'.'
        });

        detected.then(|| "1".to_string())
    }
}

pub const MSIE: MsieVariable = MsieVariable;

/// Publish the selected location's browser configuration for the variables
/// (`ngx_http_get_module_loc_conf(r, ngx_http_browser_module)`).
pub fn publish(state: &mut crate::core::http::RequestState, conf: &BrowserConf) {
    state.insert(PublishedBrowserConf(conf.clone()));
}

pub struct BrowserModule;

impl Module for BrowserModule {
    fn name(&self) -> &'static str {
        MODULE_NAME
    }

    fn kind(&self) -> ModuleKind {
        ModuleKind::Http
    }

    fn directives(&self) -> Vec<DirectiveSpec> {
        vec![
            DirectiveSpec {
                name: "modern_browser",
                contexts: &[Context::Http, Context::Server, Context::Location],
                handler: parse_modern_browser,
            },
            DirectiveSpec {
                name: "ancient_browser",
                contexts: &[Context::Http, Context::Server, Context::Location],
                handler: parse_ancient_browser,
            },
            DirectiveSpec {
                name: "modern_browser_value",
                contexts: &[Context::Http, Context::Server, Context::Location],
                handler: parse_modern_browser_value,
            },
            DirectiveSpec {
                name: "ancient_browser_value",
                contexts: &[Context::Http, Context::Server, Context::Location],
                handler: parse_ancient_browser_value,
            },
        ]
    }

    fn variables(&self) -> Vec<(&'static str, &'static dyn VariableProvider)> {
        vec![
            ("msie", &MSIE),
            ("modern_browser", &MODERN_BROWSER),
            ("ancient_browser", &ANCIENT_BROWSER),
        ]
    }
}

/// `ngx_http_modern_browser`: `modern_browser browser version;` or `modern_browser unlisted;`.
fn parse_modern_browser(view: &mut DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args_range(1..=2)?;
    let mut entry: Option<ModernBrowser> = None;
    let mut unlisted = false;
    match directive.args.as_slice() {
        [value] if value == "unlisted" => unlisted = true,
        [value] => {
            return Err(directive.error(format!("invalid value \"{value}\"")));
        }
        [name, version] => {
            let Some(mask) = MASKS.iter().find(|mask| mask.browser.eq_ignore_ascii_case(name))
            else {
                return Err(directive.error(format!("unknown browser name \"{name}\"")));
            };
            let Some(version) = encode_version(version) else {
                return Err(directive.error(format!("invalid browser version \"{version}\"")));
            };
            entry = Some(ModernBrowser {
                slot: mask.slot,
                version,
            });
        }
        _ => return Err(directive.error("invalid number of arguments")),
    }
    view.update_conf::<BrowserConf>(|conf| {
        if unlisted {
            conf.modern_unlisted_browsers = true;
        }
        if let Some(entry) = entry {
            conf.modern_browsers.push(entry);
        }
    })
}

/// `ngx_http_ancient_browser`: `ancient_browser browser|netscape4 …;`.
fn parse_ancient_browser(view: &mut DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    if directive.args.is_empty() {
        return Err(directive.error("invalid number of arguments"));
    }
    view.update_conf::<BrowserConf>(|conf| {
        for argument in &directive.args {
            if argument == "netscape4" {
                conf.netscape4 = true;
            } else {
                conf.ancient_browsers.push(argument.clone());
            }
        }
    })
}

fn parse_modern_browser_value(view: &mut DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let template = Template::parse(&directive.args[0])
        .map_err(|error| directive.error(format!("invalid value: {error}")))?;
    view.update_conf::<BrowserConf>(|conf| conf.modern_browser_value = template)
}

fn parse_ancient_browser_value(view: &mut DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let template = Template::parse(&directive.args[0])
        .map_err(|error| directive.error(format!("invalid value: {error}")))?;
    view.update_conf::<BrowserConf>(|conf| conf.ancient_browser_value = template)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn modern(list: &[(&str, &str)]) -> BrowserConf {
        let mut conf = BrowserConf::default();
        for (name, version) in list {
            let mask = MASKS
                .iter()
                .find(|mask| mask.browser == *name)
                .expect("known browser");
            conf.modern_browsers.push(ModernBrowser {
                slot: mask.slot,
                version: encode_version(version).unwrap(),
            });
        }
        conf.modern_browsers.sort_by_key(|browser| browser.slot);
        conf
    }

    #[test]
    fn version_encoding_matches_the_c_module() {
        assert_eq!(encode_version("8.0"), Some(8_000_000));
        assert_eq!(encode_version("1.5.0.5"), Some(1_050_005));
        assert_eq!(encode_version("11"), Some(11_000_000));
        assert_eq!(encode_version("x"), None);
    }

    #[test]
    fn msie_versions_compare_lexicographically() {
        let conf = modern(&[("msie", "8.0")]);
        let ua = "Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.0)";
        assert_eq!(classify(&conf, Some(ua)), BrowserClass::Modern);
        let ua = "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)";
        assert_eq!(classify(&conf, Some(ua)), BrowserClass::Ancient);
        // A larger major component is already modern.
        let ua = "Mozilla/4.0 (compatible; MSIE 11.0; Windows NT 6.3)";
        assert_eq!(classify(&conf, Some(ua)), BrowserClass::Modern);
    }

    #[test]
    fn opera_is_checked_before_msie() {
        // Opera spoofs `MSIE`; the module's Opera entry (slot 0) decides first.
        let conf = modern(&[("opera", "12.0")]);
        let ua = "Opera/12.16 (Windows NT 6.1) Presto/2.12";
        assert_eq!(classify(&conf, Some(ua)), BrowserClass::Modern);
        let ua = "Opera/7.50 (X11; FreeBSD i386; U)";
        assert_eq!(classify(&conf, Some(ua)), BrowserClass::Ancient);
    }

    #[test]
    fn unlisted_browsers_follow_the_flag() {
        let mut conf = modern(&[("msie", "8.0")]);
        let firefox = "Mozilla/5.0 (Windows; rv:1.9) Gecko/20090624 Firefox/3.5";
        assert_eq!(classify(&conf, Some(firefox)), BrowserClass::Ancient);
        conf.modern_unlisted_browsers = true;
        assert_eq!(classify(&conf, Some(firefox)), BrowserClass::Modern);
        // Without a `User-Agent` at all nginx follows the same flag.
        assert_eq!(classify(&conf, None), BrowserClass::Modern);
    }

    #[test]
    fn netscape4_and_ancient_tokens() {
        let conf = BrowserConf {
            netscape4: true,
            ..BrowserConf::default()
        };
        assert_eq!(
            classify(&conf, Some("Mozilla/4.72 [en] (X11; U)")),
            BrowserClass::Ancient
        );
        // `Mozilla/5.x` is not Netscape 4 even though it starts with `Mozilla/`.
        assert_eq!(
            classify(&conf, Some("Mozilla/5.0 (X11; Linux) Gecko/20071008")),
            BrowserClass::Ancient
        );
        let mut conf = BrowserConf::default();
        conf.ancient_browsers.push("Mozilla/0".to_string());
        assert_eq!(
            classify(&conf, Some("Mozilla/0.9 (Windows 95)")),
            BrowserClass::Ancient
        );
    }

    #[test]
    fn merge_injects_unreachable_opera() {
        let mut child = modern(&[("msie", "9.0")]);
        child = merge(&BrowserConf::default(), child);
        assert_eq!(child.modern_browsers[0].slot, 0, "Opera is inserted first");
        assert_eq!(child.modern_browsers[0].version, 4_001_000_000);
        // The injected entry can never match a real Opera version.
        let ua = "Opera/99.0 (Windows NT 6.1)";
        assert_eq!(classify(&child, Some(ua)), BrowserClass::Ancient);
    }

    #[test]
    fn msie_variable_requires_a_version() {
        let state = |ua: &str| {
            let request = pingora_http::RequestHeader::build("GET", b"/", None).unwrap();
            let mut headers = http::HeaderMap::new();
            headers.insert("user-agent", ua.parse().unwrap());
            crate::core::http::RequestState::new(
                crate::core::http::ConnectionState::default(),
                crate::core::http::RequestLine::from_header(&request),
                headers,
                &[],
            )
        };
        assert_eq!(
            MSIE.get(&state("Mozilla/4.0 (compatible; MSIE 6.0)")),
            Some("1".to_string())
        );
        assert_eq!(MSIE.get(&state("Mozilla/5.0 Firefox/3.5")), None);
        assert_eq!(MSIE.get(&state("MSIE x.y")), None);
    }
}
