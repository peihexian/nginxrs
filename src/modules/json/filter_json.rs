//! Parsing one JSON document and rendering extracted values (`ngx_json_parse_ctx`).
//!
//! nginx has its own streaming parser and hands `(event, token)` pairs to the module; here the
//! document is parsed into a tree with `serde_json`, which gives the same values for every
//! path the module can express. Two behaviours are preserved deliberately:
//!
//! * **invalid document** — every variable of that source is empty (`NGX_DECLINED` after
//!   `ngx_http_json_reset`);
//! * **depth** — `json_max_depth` bounds nesting, and an over-deep document is invalid.
//!
//! Values are rendered the way the C module copies its token: a string is its unescaped
//! content, a number/bool/null is its literal text, and an object or array is the **raw JSON
//! slice** of that member (`ngx_http_json_store` copies the slice between the matching
//! brackets, which is why `json_set $v $body "user"` yields `{"id":1}`).

use std::sync::Arc;

/// The result of parsing one source document.
#[derive(Clone, Debug, PartialEq)]
pub enum Parsed {
    /// The document parsed; `json_max_depth` was respected.
    Value(Arc<serde_json::Value>),
    /// The document is not valid JSON (or too deep): every variable stays empty.
    Invalid,
}

/// `ngx_json_parse_ctx` with the module's handler in place.
pub fn parse(document: &str, max_depth: usize) -> Parsed {
    if depth_exceeded(document, max_depth) {
        return Parsed::Invalid;
    }
    match serde_json::from_str::<serde_json::Value>(document) {
        Ok(value) => Parsed::Value(Arc::new(value)),
        Err(_) => Parsed::Invalid,
    }
}

/// Whether the document nests deeper than `max_depth`.
///
/// The check counts brackets and braces outside strings; the C parser also refuses a document
/// whose depth exceeds `max_depth` (`NGX_JSON_DEPTH`), and reporting it as invalid matches the
/// module's `NGX_DECLINED` path.
fn depth_exceeded(document: &str, max_depth: usize) -> bool {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for byte in document.bytes() {
        if in_string {
            if escaped {
                escaped = false;
                continue;
            }
            match byte {
                b'\\' => escaped = true,
                b'"' => in_string = false,
                _ => {}
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > max_depth {
                    return true;
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

/// Render one extracted value (`ngx_http_json_store`).
pub fn render_value(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(text) => text.clone(),
        serde_json::Value::Null => "null".to_string(),
        serde_json::Value::Bool(value) => value.to_string(),
        serde_json::Value::Number(value) => value.to_string(),
        // Objects and arrays keep their JSON text, which is what the C module's slice copy
        // produces.
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

/// Parse a document, caching the result on the request state (`state.values`).
pub fn parse_once(
    state: &crate::core::http::RequestState,
    source: &str,
    document: &str,
    max_depth: usize,
) -> Arc<Parsed> {
    if let Some(cache) = state.get::<super::conf::ParsedSources>()
        && let Some(result) = cache.get(source)
    {
        return result;
    }
    let parsed = parse(document, max_depth);
    Arc::new(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_documents() {
        let Parsed::Value(value) = parse(r#"{"a":{"b":[1,2,3]}}"#, 128) else {
            panic!("valid JSON must parse");
        };
        assert_eq!(value["a"]["b"][2], serde_json::json!(3));
    }

    #[test]
    fn invalid_documents_are_marked() {
        for document in ["", "{", "{\"a\":}", "not json", "{'a':1}"] {
            assert_eq!(parse(document, 128), Parsed::Invalid, "{document:?}");
        }
    }

    #[test]
    fn depth_limit() {
        assert_eq!(parse("[[[]]]", 3), Parsed::Value(Arc::new(serde_json::json!([[[]]]))));
        assert_eq!(parse("[[[[[]]]]]", 3), Parsed::Invalid);
        // Brackets inside strings do not count.
        assert_eq!(
            parse(r#"["[[[[[["]"#, 3),
            Parsed::Value(Arc::new(serde_json::json!(["[[[[[["])))
        );
    }

    #[test]
    fn values_render_like_the_c_tokens() {
        assert_eq!(render_value(&serde_json::json!("text")), "text");
        assert_eq!(render_value(&serde_json::json!(42)), "42");
        assert_eq!(render_value(&serde_json::json!(1.5)), "1.5");
        assert_eq!(render_value(&serde_json::json!(true)), "true");
        assert_eq!(render_value(&serde_json::json!(null)), "null");
        assert_eq!(
            render_value(&serde_json::json!({"id": 1})),
            "{\"id\":1}"
        );
        assert_eq!(render_value(&serde_json::json!([1, 2])), "[1,2]");
    }
}
