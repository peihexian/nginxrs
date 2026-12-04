//! `ngx_http_charset_header_filter`: decide the destination charset and recode the body.
//!
//! The decision chain, in the C filter's order:
//!
//! 1. no `Content-Type` → decline;
//! 2. `override_charset` with a charset already in `Content-Type` → that charset wins and an
//!    unknown one is logged and declined;
//! 3. `charset off` → decline;
//! 4. a charset already declared without `override_charset` → decline;
//! 5. `charset_types` must match when nothing is declared yet;
//! 6. the source charset is the declared one, else `source_charset`;
//! 7. `source_charset off` → only the declaration is rewritten;
//! 8. equal charsets → only the declaration is rewritten;
//! 9. a `Content-Encoding` present → the body is left alone;
//! 10. no `charset_map` for the pair → the body is left alone (with the nginx error log).
//!
//! Only step 10's success path rewrites the body.

use super::conf::{CharsetConf, Charsets};
use super::{CharsetValue, content_type_charset, recode, with_charset};
use crate::core::http::RequestState;
use std::sync::Arc;

/// Compare two decisions without the table (tests and diagnostics only).
pub fn same_kind(left: &Decision, right: &Decision) -> bool {
    match (left, right) {
        (Decision::Pass, Decision::Pass) => true,
        (Decision::Declare(a), Decision::Declare(b)) => a == b,
        (
            Decision::Recode { charset: a, .. },
            Decision::Recode { charset: b, .. },
        ) => a == b,
        _ => false,
    }
}

/// What the filter decided.
#[derive(Clone, Debug)]
pub enum Decision {
    /// Pass the response through untouched.
    Pass,
    /// Rewrite `Content-Type`'s charset parameter only.
    Declare(String),
    /// Rewrite the declaration and recode the body.
    Recode {
        charset: String,
        table: Arc<super::map::CharsetMap>,
        /// Source is UTF-8, so the destination table is used backwards.
        to_utf8: bool,
    },
}

/// `ngx_http_charset_header_filter` for one response.
///
/// `content_type` is the header value, `declared` the charset the upstream already declared.
pub fn decide(
    conf: &CharsetConf,
    charsets: &Charsets,
    state: &RequestState,
    content_type: &str,
    has_content_encoding: bool,
) -> Decision {
    if content_type.is_empty() {
        return Decision::Pass;
    }
    let declared = content_type_charset(content_type);
    // `override_charset`: an explicit charset in the response wins.
    if conf.override_charset
        && let Some(upstream) = &declared
    {
        if super::conf::is_known_charset(upstream) {
            return Decision::Declare(upstream.clone());
        }
        log::error!("unknown charset \"{upstream}\" to override");
        return Decision::Pass;
    }
    let Some(destination) = conf.charset.resolve(state) else {
        return Decision::Pass;
    };
    // A response that already declares a charset keeps it (`charset` only fills in a missing
    // declaration, unless `override_charset` is on).
    if declared.is_some() {
        return Decision::Pass;
    }
    if !conf.handles_type(content_type) {
        return Decision::Pass;
    }
    // `ngx_http_source_charset`: `source_charset`, or the declared one (already handled).
    let Some(source) = conf.source_charset.resolve(state) else {
        // `source_charset off`: declare the destination and keep the bytes.
        return Decision::Declare(destination);
    };
    if source == destination {
        return Decision::Declare(destination);
    }
    if has_content_encoding {
        // `if (r->headers_out.content_encoding && ...) return next;`
        return Decision::Pass;
    }
    // The stored table converts its `src` to its `dst`; the same pair serves both directions
    // (`to_utf8` selects the byte-widening side).
    let table = charsets
        .table(&source, &destination)
        .or_else(|| charsets.table(&destination, &source));
    let Some(table) = table else {
        log::error!(
            "no \"charset_map\" between the charsets \"{source}\" and \"{destination}\""
        );
        return Decision::Pass;
    };
    let to_utf8 = is_utf8(&destination);
    Decision::Recode {
        charset: destination,
        table: Arc::new(table.clone()),
        to_utf8,
}
}
/// `table->charset->utf8`.
pub fn is_utf8(name: &str) -> bool {
    name.eq_ignore_ascii_case("utf-8") || name.eq_ignore_ascii_case("utf8")
}

impl Decision {
    /// Apply the decision: rewrite `Content-Type` and, when recoding, the body.
    pub fn apply(&self, content_type: &str, body: &mut Vec<u8>) -> Option<String> {
        match self {
            Decision::Pass => None,
            Decision::Declare(charset) => Some(with_charset(content_type, charset)),
            Decision::Recode {
                charset,
                table,
                to_utf8,
            } => {
                *body = recode::recode(body, table, *to_utf8);
                // The body length changed, so any negotiated length is stale; the caller
                // recomputes it from the buffer.
                Some(with_charset(content_type, charset))
            }
        }
    }
}

/// Apply the charset filter to a finished response.
///
/// Returns whether the body changed (the declaration alone does not count as a body change,
/// but the caller still needs the new `Content-Type`).
pub fn apply(
    response: &mut pingora_http::ResponseHeader,
    body: &mut crate::modules::filters::encode::Body,
    view: &crate::core::http::RequestStateView,
    location: &crate::modules::location::Location,
    state: &RequestState,
) -> anyhow::Result<bool> {
    let _ = view;
    let Some(conf) = location.get::<CharsetConf>() else {
        return Ok(false);
    };
    let charsets = state
        .get::<Charsets>()
        .cloned()
        .or_else(published)
        .unwrap_or_default();
    let content_type = response
        .headers
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let has_content_encoding = response
        .headers
        .get("content-encoding")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| !value.is_empty());
    let decision = decide(conf, &charsets, state, &content_type, has_content_encoding);
    let body_changed = matches!(decision, Decision::Recode { .. });
    if let Some(new_type) = decision.apply(&content_type, &mut body.bytes) {
        response.insert_header("Content-Type", new_type).ok();
        if body_changed {
            response
                .insert_header("Content-Length", body.bytes.len().to_string())
                .ok();
        }
    }
    Ok(body_changed)
}

/// The `charset_map` tables of the last successful compile (`mcf->tables`).
static PUBLISHED: std::sync::OnceLock<Charsets> = std::sync::OnceLock::new();

/// Record the compiled `charset_map` blocks for [`published`].
pub fn publish(charsets: &Charsets) {
    let _ = PUBLISHED.set(charsets.clone());
}

/// The published tables, when a configuration has been compiled.
pub fn published() -> Option<Charsets> {
    PUBLISHED.get().cloned()
}

/// The charset value of a `charset` directive for a request (`$var` support).
pub fn resolve_charset(value: &CharsetValue, state: &RequestState) -> Option<String> {
    value.resolve(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::charset::map::CharsetMap;
    use crate::modules::charset::CharsetValue;

    fn state() -> RequestState {
        let request = pingora_http::RequestHeader::build("GET", b"/", None).unwrap();
        RequestState::new(
            crate::core::http::ConnectionState {
                listen: "127.0.0.1:80".into(),
                peer_ip: Some("127.0.0.1".parse().unwrap()),
                peer_port: 1000,
                local_ip: Some("127.0.0.1".parse().unwrap()),
                local_port: 80,
                scheme: "http".into(),
                tls: false,
            },
            crate::core::http::RequestLine::from_header(&request),
            Default::default(),
            &[],
        )
    }

    fn conf(charset: CharsetValue, source: CharsetValue) -> CharsetConf {
        CharsetConf {
            charset,
            source_charset: source,
            ..CharsetConf::default()
        }
    }

    fn gbk_table() -> Charsets {
        let mut charsets = Charsets::default();
        charsets
            .insert(CharsetMap::identity("gbk", "utf-8"))
            .unwrap();
        charsets
    }

    #[test]
    fn charset_off_passes_everything() {
        let conf = conf(CharsetValue::Off, CharsetValue::Off);
        assert!(same_kind(
            &decide(&conf, &Charsets::default(), &state(), "text/html", false),
            &Decision::Pass
        ));
    }

    #[test]
    fn a_declared_charset_wins_without_override() {
        let conf = conf(
            CharsetValue::Name("gbk".into()),
            CharsetValue::Name("utf-8".into()),
        );
        assert!(same_kind(
            &decide(&conf, &gbk_table(), &state(), "text/html; charset=utf-8", false),
            &Decision::Pass
        ));
    }

    #[test]
    fn source_off_only_declares() {
        let conf = conf(CharsetValue::Name("gbk".into()), CharsetValue::Off);
        assert!(same_kind(
            &decide(&conf, &gbk_table(), &state(), "text/html", false),
            &Decision::Declare("gbk".to_string())
        ));
    }

    #[test]
    fn a_missing_map_only_declares_nothing() {
        let conf = conf(
            CharsetValue::Name("gbk".into()),
            CharsetValue::Name("utf-8".into()),
        );
        // No `charset_map` registered: nginx logs and leaves the response alone.
        assert!(same_kind(
            &decide(&conf, &Charsets::default(), &state(), "text/html", false),
            &Decision::Pass
        ));
    }

    #[test]
    fn a_content_encoding_blocks_recoding() {
        let conf = conf(
            CharsetValue::Name("gbk".into()),
            CharsetValue::Name("utf-8".into()),
        );
        assert!(same_kind(
            &decide(&conf, &gbk_table(), &state(), "text/html", true),
            &Decision::Pass
        ));
    }

    #[test]
    fn equal_charsets_only_declare() {
        let conf = conf(
            CharsetValue::Name("utf-8".into()),
            CharsetValue::Name("utf-8".into()),
        );
        assert!(same_kind(
            &decide(&conf, &Charsets::default(), &state(), "text/html", false),
            &Decision::Declare("utf-8".to_string())
        ));
    }

    #[test]
    fn other_content_types_are_ignored() {
        let conf = conf(
            CharsetValue::Name("gbk".into()),
            CharsetValue::Name("utf-8".into()),
        );
        assert!(same_kind(
            &decide(&conf, &gbk_table(), &state(), "image/png", false),
            &Decision::Pass
        ));
    }

    #[test]
    fn a_map_recodes_the_body() {
        let mut charsets = Charsets::default();
        let directive = &crate::core::syntax::parse_str(
            "charset_map gbk utf-8 { C4E3 E4BDA0; }",
        )
        .unwrap()[0];
        let table = crate::modules::charset::map::parse_block(directive, "gbk", "utf-8").unwrap();
        charsets.insert(table).unwrap();
        let conf = conf(
            CharsetValue::Name("utf-8".into()),
            CharsetValue::Name("gbk".into()),
        );
        let decision = decide(&conf, &charsets, &state(), "text/html", false);
        eprintln!("decision3={decision:?}");
        eprintln!("decision={decision:?}");
        let mut body = b"\xC4".to_vec();
        let new_type = decision.apply("text/html", &mut body);
        assert_eq!(new_type.as_deref(), Some("text/html; charset=utf-8"));
        assert_eq!(body, "你".as_bytes());
    }
}
