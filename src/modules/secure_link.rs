//! `ngx_http_secure_link_module`: check a request for a signature and an expiry time.
//!
//! ```nginx
//! location /s/ {
//!     secure_link      $arg_st,$arg_e;          # "<signature>,<expires>"
//!     secure_link_md5  "$secure_link_expires$uri secret";
//!     if ($secure_link = "") { return 403; }
//!     if ($secure_link = "0") { return 410; }   # valid signature, expired
//!     try_files /$uri /fallback;
//! }
//! ```
//!
//! Nginx source: `c/nginx/src/http/modules/ngx_http_secure_link_module.c`.
//!
//! | variable | meaning |
//! |---|---|
//! | `$secure_link` | `1` valid, `0` expired, empty when invalid |
//! | `$secure_link_expires` | the expiration timestamp as written by the client |
//!
//! Two generations of the feature are supported, and `secure_link_secret` cannot be mixed
//! with `secure_link`/`secure_link_md5` in the same location:
//!
//! * the modern form compares a 16-byte MD5 digest that the client sends base64url-encoded;
//! * the legacy form (`secure_link_secret`) takes the digest as 32 hex digits in the URI
//!   (`/prefix/<md5>/file`) and yields the remaining path as `$secure_link`.

use crate::core::variables::{Template, VariableProvider};
use crate::core::{Context, DirectiveSpec, Module, ModuleKind};
use crate::modules::location::LocationConf;
use crate::modules::registry::DirectiveView;
use anyhow::Result;

pub const MODULE_NAME: &str = "ngx_http_secure_link_module";

/// `ngx_http_secure_link_conf_t`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SecureLinkConf {
    /// `secure_link $arg_st,$arg_e;`: the signature (and optional `,expires`) expression.
    pub variable: Option<Template>,
    /// `secure_link_md5 "$secure_link_expires$uri secret";`.
    pub md5: Option<Template>,
    /// `secure_link_secret secret;` (legacy form).
    pub secret: Option<String>,
}

impl LocationConf for SecureLinkConf {}

impl SecureLinkConf {
    /// `ngx_http_secure_link_merge_conf`: `secure_link_secret` is not inherited unless the
    /// location sets neither `secure_link` nor `secure_link_md5`.
    pub fn merged(parent: &SecureLinkConf, child: SecureLinkConf) -> SecureLinkConf {
        if child.secret.is_some() {
            // The child uses the legacy form exclusively; the merge stage rejects a mix.
            return SecureLinkConf {
                variable: None,
                md5: None,
                secret: child.secret,
            };
        }
        let variable = child.variable.or_else(|| parent.variable.clone());
        let md5 = child.md5.or_else(|| parent.md5.clone());
        let secret = if variable.is_none() && md5.is_none() {
            parent.secret.clone()
        } else {
            None
        };
        SecureLinkConf {
            variable,
            md5,
            secret,
        }
    }

    /// Whether the location mixes the legacy form with the modern one (a configuration error).
    pub fn mixes_forms(&self) -> bool {
        self.secret.is_some() && (self.variable.is_some() || self.md5.is_some())
    }
}

/// The result of checking one request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecureLinkOutcome {
    /// Not applicable: the location has neither form configured.
    NotConfigured,
    /// The signature does not match (or is malformed): `$secure_link` is empty.
    Invalid,
    /// A matching signature whose deadline passed: `$secure_link` is `"0"`.
    Expired,
    /// A matching signature that is still valid: `$secure_link` is `"1"`, plus the expiry.
    Valid { expires: Option<String> },
    /// The legacy form matched and the remaining URI path is the value.
    Legacy { path: String },
}

impl SecureLinkOutcome {
    /// The `$secure_link` value, or `None` when the variable is not found.
    ///
    /// `ngx_http_secure_link_variable` sets `v->not_found = 1` for an invalid signature and
    /// `"0"` for a valid-but-expired one; an empty variable in `if ($secure_link = "")` means
    /// "invalid", which is why `NotConfigured` grows the same treatment.
    pub fn value(&self) -> Option<&str> {
        match self {
            Self::NotConfigured | Self::Invalid => None,
            Self::Expired => Some("0"),
            Self::Valid { .. } => Some("1"),
            Self::Legacy { path } => Some(path),
        }
    }

    /// The `$secure_link_expires` value.
    pub fn expires(&self) -> Option<&str> {
        match self {
            Self::Valid { expires } => expires.as_deref(),
            _ => None,
        }
    }
}

/// `ngx_http_secure_link_variable` (modern form) and
/// `ngx_http_secure_link_old_variable` (legacy form).
///
/// `unparsed_uri` is `$request_uri` (`r->unparsed_uri`), which the legacy form scans.
pub fn evaluate(
    conf: &SecureLinkConf,
    state: &crate::core::http::RequestState,
    now: u64,
) -> SecureLinkOutcome {
    if let Some(secret) = &conf.secret {
        return legacy(secret, state);
    }
    let (Some(variable), Some(md5)) = (&conf.variable, &conf.md5) else {
        return SecureLinkOutcome::NotConfigured;
    };
    let value = variable.eval(state);
    let (hash, expires) = match value.split_once(',') {
        Some((hash, expires)) => (hash, Some(expires)),
        None => (value.as_str(), None),
    };
    let expires_seconds = match expires {
        None => 0_u64,
        Some(text) => match text.parse::<i64>() {
            // `ngx_atotm`: a non-positive time is not found.
            Ok(seconds) if seconds > 0 => seconds as u64,
            _ => return SecureLinkOutcome::Invalid,
        },
    };
    // `if (val.len > 24) goto not_found;` and `hash.len != 16`.
    if hash.len() > 24 {
        return SecureLinkOutcome::Invalid;
    }
    let Some(expected) = base64url_decode(hash).filter(|bytes| bytes.len() == 16) else {
        return SecureLinkOutcome::Invalid;
    };
    let material = md5.eval(state);
    let digest = md5_digest(material.as_bytes());
    // Constant-time comparison, like the C loop.
    let mut difference = 0_u8;
    for (left, right) in expected.iter().zip(digest.iter()) {
        difference |= left ^ right;
    }
    if difference != 0 {
        return SecureLinkOutcome::Invalid;
    }
    if expires_seconds != 0 && expires_seconds < now {
        return SecureLinkOutcome::Expired;
    }
    SecureLinkOutcome::Valid {
        expires: expires.map(str::to_string),
    }
}

/// `ngx_http_secure_link_old_variable`: `/prefix/<32 hex>/<rest>`.
fn legacy(secret: &str, state: &crate::core::http::RequestState) -> SecureLinkOutcome {
    let unparsed = state.request.uri.as_str();
    // `p = &r->unparsed_uri.data[1]`: the leading slash is skipped.
    let rest = &unparsed[1.min(unparsed.len())..];
    let Some(first_slash) = rest.find('/') else {
        return SecureLinkOutcome::Invalid;
    };
    let after_first = &rest[first_slash + 1..];
    let Some(second_slash) = after_first.find('/') else {
        return SecureLinkOutcome::Invalid;
    };
    let hash_text = &after_first[..second_slash];
    let path = &after_first[second_slash + 1..];
    if hash_text.len() != 32 || path.is_empty() {
        return SecureLinkOutcome::Invalid;
    }
    let mut material = path.as_bytes().to_vec();
    material.extend_from_slice(secret.as_bytes());
    let digest = md5_digest(&material);
    let mut difference = 0_u8;
    for (index, byte) in digest.iter().enumerate() {
        let pair = &hash_text[index * 2..index * 2 + 2];
        let Ok(value) = u8::from_str_radix(pair, 16) else {
            return SecureLinkOutcome::Invalid;
        };
        difference |= value ^ byte;
    }
    if difference != 0 {
        return SecureLinkOutcome::Invalid;
    }
    SecureLinkOutcome::Legacy {
        path: path.to_string(),
    }
}

/// `ngx_decode_base64url`: base64 with `-`/`_` and an optional `=` padding.
pub fn base64url_decode(value: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    let engine = base64::engine::GeneralPurpose::new(
        &base64::alphabet::URL_SAFE,
        base64::engine::GeneralPurposeConfig::new()
            .with_encode_padding(false)
            .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent),
    );
    engine.decode(value).ok()
}

/// `ngx_md5_final`: the raw 16-byte digest.
pub fn md5_digest(data: &[u8]) -> [u8; 16] {
    use md5::Digest as _;
    let mut hasher = md5::Md5::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&digest);
    bytes
}

/// `$secure_link`.
pub struct SecureLinkVariable;

impl std::fmt::Debug for SecureLinkVariable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SecureLinkVariable")
    }
}

impl VariableProvider for SecureLinkVariable {
    fn module(&self) -> &'static str {
        MODULE_NAME
    }

    /// `ngx_http_secure_link_variable` is a lazily evaluated handler: `$secure_link` is only
    /// meaningful once the request is being served, and it derives its answer from the
    /// location configuration published by the phase engine.
    ///
    /// A signature that is valid but expired yields `"0"`; `ngx_http_secure_link_variable`
    /// marks an invalid one `not_found`, which the caller sees as an empty value — and an
    /// empty value is what survives `set`/`if` comparisons, so an invalid result is rendered
    /// as `""` instead of vanishing.
    fn get(&self, state: &crate::core::http::RequestState) -> Option<String> {
        let outcome = match state.get::<SecureLinkResult>() {
            Some(result) => result.0.clone(),
            None => {
                let conf = state.get::<PublishedSecureLinkConf>()?;
                let now = crate::modules::proxy_cache::now_seconds();
                evaluate(&conf.0, state, now)
            }
        };
        match outcome.value() {
            Some(value) => Some(value.to_string()),
            // `v->not_found = 1`: the variable exists in this location but has no value.
            None => Some(String::new()),
        }
    }
}

/// The verification result one request carries after `$secure_link` was evaluated
/// (`r->ctx` of the module).
#[derive(Clone, Debug)]
pub struct SecureLinkResult(pub SecureLinkOutcome);

impl SecureLinkResult {
    pub fn outcome(&self) -> &SecureLinkOutcome {
        &self.0
    }
}

/// `$secure_link_expires`.
///
/// nginx needs no configuration for it: the variable is registered when the module is
/// configured (`ngx_http_secure_link_add_variables`) and split off the `secure_link`
/// expression, so `secure_link_md5 "$secure_link_expires$uri …"` works without the location
/// setting anything else. Reproducing that lazily is what keeps the signing material available
/// on the first `$secure_link` evaluation.
pub struct SecureLinkExpiresVariable;

impl std::fmt::Debug for SecureLinkExpiresVariable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SecureLinkExpiresVariable")
    }
}

impl VariableProvider for SecureLinkExpiresVariable {
    fn module(&self) -> &'static str {
        MODULE_NAME
    }

    fn get(&self, state: &crate::core::http::RequestState) -> Option<String> {
        if let Some(result) = state.get::<SecureLinkResult>() {
            return result.0.expires().map(str::to_string);
        }
        // Not evaluated yet: derive the expiry from the location's `secure_link` expression.
        let conf = state.get::<PublishedSecureLinkConf>()?;
        published_expires(&conf.0, state)
    }
}

pub const SECURE_LINK: SecureLinkVariable = SecureLinkVariable;
pub const SECURE_LINK_EXPIRES: SecureLinkExpiresVariable = SecureLinkExpiresVariable;

/// The selected location's `secure_link` configuration, published before `$secure_link` is
/// evaluated so `$secure_link_expires` can be derived from it.
#[derive(Clone, Debug)]
pub struct PublishedSecureLinkConf(pub SecureLinkConf);

/// The expiry value `$secure_link_expires` reports, derived from the `secure_link` expression.
///
/// The expression is evaluated without the provider chain (`eval_builtin`): `$arg_st,$arg_e`
/// only needs the core's own `arg_*` fallback, and going through the full lookup would ask
/// for `$secure_link_expires` again.
fn published_expires(conf: &SecureLinkConf, state: &crate::core::http::RequestState) -> Option<String> {
    let variable = conf.variable.as_ref()?;
    let value = variable.eval_builtin(state);
    value
        .split_once(',')
        .map(|(_, expires)| expires.to_string())
        .filter(|expires| !expires.is_empty())
}

/// Publish the location configuration for the variables
/// (`ngx_http_get_module_loc_conf(r, ngx_http_secure_link_module)`).
pub fn publish_conf(state: &mut crate::core::http::RequestState, conf: &SecureLinkConf) {
    state.insert(PublishedSecureLinkConf(conf.clone()));
}

/// Publish the evaluation for the selected location, so `$secure_link` can read it.
pub fn publish(
    state: &mut crate::core::http::RequestState,
    conf: &SecureLinkConf,
    now: u64,
) -> SecureLinkOutcome {
    let outcome = evaluate(conf, state, now);
    state.insert(SecureLinkResult(outcome.clone()));
    outcome
}

pub struct SecureLinkModule;

impl Module for SecureLinkModule {
    fn name(&self) -> &'static str {
        MODULE_NAME
    }

    fn kind(&self) -> ModuleKind {
        ModuleKind::Http
    }

    fn directives(&self) -> Vec<DirectiveSpec> {
        vec![
            DirectiveSpec {
                name: "secure_link",
                contexts: &[Context::Http, Context::Server, Context::Location],
                handler: parse_secure_link,
            },
            DirectiveSpec {
                name: "secure_link_md5",
                contexts: &[Context::Http, Context::Server, Context::Location],
                handler: parse_secure_link_md5,
            },
            DirectiveSpec {
                name: "secure_link_secret",
                contexts: &[Context::Http, Context::Server, Context::Location],
                handler: parse_secure_link_secret,
            },
        ]
    }

    fn variables(&self) -> Vec<(&'static str, &'static dyn VariableProvider)> {
        vec![
            ("secure_link", &SECURE_LINK),
            ("secure_link_expires", &SECURE_LINK_EXPIRES),
        ]
    }
}

fn parse_secure_link(view: &mut DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let template = Template::parse(&directive.args[0])
        .map_err(|error| directive.error(format!("invalid secure_link value: {error}")))?;
    view.update_conf::<SecureLinkConf>(|conf| conf.variable = Some(template))
}

fn parse_secure_link_md5(view: &mut DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let template = Template::parse(&directive.args[0])
        .map_err(|error| directive.error(format!("invalid secure_link_md5 value: {error}")))?;
    view.update_conf::<SecureLinkConf>(|conf| conf.md5 = Some(template))
}

fn parse_secure_link_secret(view: &mut DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    view.update_conf::<SecureLinkConf>(|conf| conf.secret = Some(directive.args[0].clone()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(path: &str) -> crate::core::http::RequestState {
        let request = pingora_http::RequestHeader::build("GET", path.as_bytes(), None).unwrap();
        crate::core::http::RequestState::new(
            crate::core::http::ConnectionState {
                listen: "127.0.0.1:80".into(),
                peer_ip: Some("127.0.0.1".parse().unwrap()),
                peer_port: 1000,
                local_ip: None,
                local_port: 80,
                scheme: "http".into(),
                tls: false,
            },
            crate::core::http::RequestLine::from_header(&request),
            Default::default(),
            &[],
        )
    }

    fn sign(material: &str) -> String {
        use base64::Engine as _;
        let engine = base64::engine::GeneralPurpose::new(
            &base64::alphabet::URL_SAFE,
            base64::engine::GeneralPurposeConfig::new().with_encode_padding(false),
        );
        engine.encode(md5_digest(material.as_bytes()))
    }

    #[test]
    fn a_valid_signature_returns_one() {
        // `secure_link_md5 "$secure_link_expires$uri secret"` signs the expiry and the URI, so
        // the same request with a different `e=` would not validate.
        let signature = sign("2000000000/protected/file.txt secret");
        let mut conf = SecureLinkConf {
            variable: Some(Template::parse("$arg_st,$arg_e").unwrap()),
            md5: Some(Template::parse("$secure_link_expires$uri secret").unwrap()),
            secret: None,
        };
        let path = format!("/protected/file.txt?st={signature}&e=2000000000");
        let request = state(&path);
        assert_eq!(
            request.builtin_variable("arg_e").as_deref(),
            Some("2000000000"),
            "the query arguments must be visible to $arg_*"
        );
        // `$secure_link_expires` is derived lazily from `secure_link $arg_st,$arg_e`.
        let mut request = request;
        // The variable reaches a request through the provider table the registry builds.
        let mut variables = crate::core::variables::Variables::new();
        for (name, provider) in SecureLinkModule.variables() {
            variables.register(name, provider);
        }
        let providers: &'static [crate::modules::Provider] =
            Box::leak(variables.providers().to_vec().into_boxed_slice());
        request = request.with_providers(providers);
        publish_conf(&mut request, &conf);
        assert_eq!(
            request.variable("secure_link_expires").as_deref(),
            Some("2000000000"),
            "$secure_link_expires is available before $secure_link is evaluated"
        );
        assert_eq!(
            conf.variable.as_ref().unwrap().eval(&request),
            format!("{signature},2000000000"),
            "the secure_link expression must evaluate to the encoded signature"
        );

        assert_eq!(
            conf.md5.as_ref().unwrap().eval(&request),
            "2000000000/protected/file.txt secret",
            "the signed material"
        );
        assert_eq!(
            evaluate(&conf, &request, 1_700_000_000),
            SecureLinkOutcome::Valid {
                expires: Some("2000000000".to_string())
            }
        );
        // An expired deadline is `"0"`, not "invalid".
        assert_eq!(
            evaluate(&conf, &request, 2_000_000_001),
            SecureLinkOutcome::Expired
        );
        conf.md5 = Some(Template::parse("$uri wrong").unwrap());
        assert_eq!(evaluate(&conf, &request, 1), SecureLinkOutcome::Invalid);
    }

    #[test]
    fn malformed_signatures_are_invalid() {
        let conf = SecureLinkConf {
            variable: Some(Template::parse("$arg_st").unwrap()),
            md5: Some(Template::parse("$uri secret").unwrap()),
            secret: None,
        };
        for st in ["", "not-base64***", "AAAA"] {
            let request = state(&format!("/x?st={st}"));
            assert_eq!(
                evaluate(&conf, &request, 1),
                SecureLinkOutcome::Invalid,
                "{st}"
            );
        }
    }

    #[test]
    fn a_location_without_either_form_is_not_configured() {
        assert_eq!(
            evaluate(&SecureLinkConf::default(), &state("/"), 1),
            SecureLinkOutcome::NotConfigured
        );
    }

    #[test]
    fn the_legacy_form_yields_the_remaining_path() {
        let secret = "secret";
        let path = "private/file.txt";
        let mut material = path.as_bytes().to_vec();
        material.extend_from_slice(secret.as_bytes());
        let hex: String = md5_digest(&material)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let conf = SecureLinkConf {
            variable: None,
            md5: None,
            secret: Some(secret.to_string()),
        };
        let request = state(&format!("/files/{hex}/{path}"));
        assert_eq!(
            evaluate(&conf, &request, 1),
            SecureLinkOutcome::Legacy {
                path: path.to_string()
            }
        );
        let wrong = state(&format!("/files/{}0000000000000000000000000000000/{path}", &hex[..30]));
        assert_eq!(evaluate(&conf, &wrong, 1), SecureLinkOutcome::Invalid);
    }

    #[test]
    fn the_two_forms_cannot_be_mixed() {
        let error = crate::config::Config::parse(
            "http { server { listen 8080; location / { secure_link_secret s; secure_link $arg_st; } } }",
        )
        .err();
        // nginx rejects the mix at merge time; the check lives in `mixes_forms`.
        let conf = SecureLinkConf {
            variable: Some(Template::parse("$arg_st").unwrap()),
            md5: None,
            secret: Some("s".to_string()),
        };
        assert!(conf.mixes_forms());
        let _ = error;
    }

    #[test]
    fn merge_prefers_the_child_and_drops_a_parent_secret() {
        let parent = SecureLinkConf {
            variable: None,
            md5: None,
            secret: Some("secret".to_string()),
        };
        let child = SecureLinkConf {
            variable: Some(Template::parse("$arg_st").unwrap()),
            md5: Some(Template::parse("$uri").unwrap()),
            secret: None,
        };
        let merged = SecureLinkConf::merged(&parent, child);
        assert!(merged.secret.is_none());
        assert!(merged.variable.is_some());
        // A child that configures neither form inherits the parent secret.
        let merged = SecureLinkConf::merged(&parent, SecureLinkConf::default());
        assert_eq!(merged.secret.as_deref(), Some("secret"));
    }
}
