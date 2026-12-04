//! The `json_set` path grammar (`ngx_http_json_insert_path`).
//!
//! ```text
//! path   := segment ( '.' segment | bracket )*
//! segment:= key | bracket
//! bracket:= '[' digits ']' | '[' '"' quoted '"' ']'
//! ```
//!
//! A leading `[` indexes the document root (`[0].name`). The C scanner rejects a leading `.`
//! or `$`, an empty segment, and anything after a closing bracket except `.` or `[`.

/// One path component.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Segment {
    /// An object key (`a`, or a quoted `["odd key"]`).
    Key(String),
    /// An array index (`[0]`).
    Index(usize),
}

/// A parsed path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Segments(pub Vec<Segment>);

impl Segments {
    /// `ngx_http_json_insert_path`'s state machine.
    pub fn parse(path: &str) -> Result<Self, String> {
        if path.is_empty() {
            return Err("empty json_set path".to_string());
        }
        let bytes = path.as_bytes();
        let mut segments = Vec::new();
        let mut index;
        // The scanner starts in `sw_start`: a leading `[` goes to the bracket state, a `.` or
        // `$` is invalid, anything else starts a key.
        if bytes[0] == b'[' {
            index = 0;
            parse_bracket(bytes, &mut index, &mut segments, path)?;
        } else {
            if bytes[0] == b'.' || bytes[0] == b'$' {
                return Err(format!("invalid json_set path \"{path}\""));
            }
            let start = 0;
            let mut position = 0;
            while position < bytes.len() && bytes[position] != b'.' && bytes[position] != b'[' {
                position += 1;
            }
            if position == start {
                return Err(format!("invalid json_set path \"{path}\""));
            }
            segments.push(Segment::Key(path[start..position].to_string()));
            index = position;
            if index < bytes.len() && bytes[index] == b'[' {
                parse_bracket(bytes, &mut index, &mut segments, path)?;
            }
        }
        // Every further component starts with `.` or `[` (`sw_after_bracket`/`sw_dot`).
        while index < bytes.len() {
            match bytes[index] {
                b'.' => {
                    index += 1;
                    let start = index;
                    if start >= bytes.len() || bytes[start] == b'.' || bytes[start] == b'[' || bytes[start] == b'$' {
                        return Err(format!("invalid json_set path \"{path}\""));
                    }
                    while index < bytes.len() && bytes[index] != b'.' && bytes[index] != b'[' {
                        index += 1;
                    }
                    segments.push(Segment::Key(path[start..index].to_string()));
                }
                b'[' => parse_bracket(bytes, &mut index, &mut segments, path)?,
                _ => return Err(format!("invalid json_set path \"{path}\"")),
            }
        }
        Ok(Self(segments))
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// One `[ ... ]` component starting at `bytes[*index]`.
fn parse_bracket(
    bytes: &[u8],
    index: &mut usize,
    segments: &mut Vec<Segment>,
    path: &str,
) -> Result<(), String> {
    // `*index` points at `[`.
    *index += 1;
    if *index >= bytes.len() {
        return Err(format!("invalid json_set path \"{path}\""));
    }
    if bytes[*index] == b'"' {
        *index += 1;
        let start = *index;
        let mut escaped = false;
        while *index < bytes.len() {
            match bytes[*index] {
                b'\\' if !escaped => {
                    escaped = true;
                    *index += 1;
                }
                b'"' if !escaped => {
                    let raw = &path[start..*index];
                    *index += 1;
                    if *index >= bytes.len() || bytes[*index] != b']' {
                        return Err(format!("invalid json_set path \"{path}\""));
                    }
                    *index += 1;
                    segments.push(Segment::Key(unescape(raw).map_err(|_| {
                        format!("invalid json_set path \"{path}\"")
                    })?));
                    return Ok(());
                }
                _ => {
                    escaped = false;
                    *index += 1;
                }
            }
        }
        return Err(format!("invalid json_set path \"{path}\""));
    }
    if !bytes[*index].is_ascii_digit() {
        return Err(format!("invalid json_set path \"{path}\""));
    }
    let start = *index;
    while *index < bytes.len() && bytes[*index].is_ascii_digit() {
        *index += 1;
    }
    let number = &path[start..*index];
    if *index >= bytes.len() || bytes[*index] != b']' {
        return Err(format!("invalid json_set path \"{path}\""));
    }
    *index += 1;
    let value: usize = number
        .parse()
        .map_err(|_| format!("invalid json_set path \"{path}\""))?;
    segments.push(Segment::Index(value));
    Ok(())
}

/// `ngx_json_unescape_string` for a path key.
fn unescape(raw: &str) -> Result<String, ()> {
    let mut output = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            output.push(ch);
            continue;
        }
        match chars.next() {
            Some('"') => output.push('"'),
            Some('\\') => output.push('\\'),
            Some('/') => output.push('/'),
            Some('b') => output.push('\u{8}'),
            Some('f') => output.push('\u{c}'),
            Some('n') => output.push('\n'),
            Some('r') => output.push('\r'),
            Some('t') => output.push('\t'),
            Some('u') => {
                let mut code = 0_u32;
                for _ in 0..4 {
                    let digit = chars.next().ok_or(())?;
                    code = code * 16 + digit.to_digit(16).ok_or(())?;
                }
                // Surrogate halves are combined when the next escape is the low half.
                let mut scalar = code;
                if (0xD800..0xDC00).contains(&code) {
                    let mut peek = chars.clone();
                    if peek.next() == Some('\\') && peek.next() == Some('u') {
                        let mut low = 0_u32;
                        let mut ok = true;
                        for _ in 0..4 {
                            match peek.next().and_then(|c| c.to_digit(16)) {
                                Some(value) => low = low * 16 + value,
                                None => {
                                    ok = false;
                                    break;
                                }
                            }
                        }
                        if ok && (0xDC00..0xE000).contains(&low) {
                            for _ in 0..6 {
                                chars.next();
                            }
                            scalar = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                        }
                    }
                }
                output.push(char::from_u32(scalar).ok_or(())?);
            }
            _ => return Err(()),
        }
    }
    Ok(output)
}

/// Follow a path inside a parsed document (`ngx_http_json_lookup_key`/`lookup_index`).
pub fn lookup<'a>(
    value: &'a serde_json::Value,
    segments: &Segments,
) -> Option<&'a serde_json::Value> {
    let mut current = value;
    for segment in &segments.0 {
        current = match segment {
            Segment::Key(key) => current.get(key)?,
            Segment::Index(index) => current.get(*index)?,
        };
    }
    Some(current)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(path: &str) -> Option<Vec<Segment>> {
        Segments::parse(path).ok().map(|segments| segments.0)
    }

    #[test]
    fn plain_and_nested_keys() {
        assert_eq!(
            keys("a"),
            Some(vec![Segment::Key("a".into())])
        );
        assert_eq!(
            keys("a.b.c"),
            Some(vec![
                Segment::Key("a".into()),
                Segment::Key("b".into()),
                Segment::Key("c".into())
            ])
        );
    }

    #[test]
    fn array_indices() {
        assert_eq!(
            keys("tags[1]"),
            Some(vec![Segment::Key("tags".into()), Segment::Index(1)])
        );
        assert_eq!(
            keys("[0].name"),
            Some(vec![Segment::Index(0), Segment::Key("name".into())])
        );
        assert_eq!(
            keys("a[0][1]"),
            Some(vec![
                Segment::Key("a".into()),
                Segment::Index(0),
                Segment::Index(1)
            ])
        );
    }

    #[test]
    fn quoted_keys() {
        assert_eq!(
            keys(r#"a["odd key"]"#),
            Some(vec![
                Segment::Key("a".into()),
                Segment::Key("odd key".into())
            ])
        );
        assert_eq!(
            keys(r#"a["say \"hi\""]"#),
            Some(vec![
                Segment::Key("a".into()),
                Segment::Key("say \"hi\"".into())
            ])
        );
        // A space outside brackets is an ordinary key character.
        assert_eq!(keys("a b"), Some(vec![Segment::Key("a b".into())]));
        assert_eq!(
            keys(r#"a["\u00e9"]"#),
            Some(vec![Segment::Key("a".into()), Segment::Key("é".into())])
        );
    }

    #[test]
    fn invalid_paths_are_rejected() {
        for path in [
            "",
            ".a",
            "$a",
            "a.",
            "a..b",
            "a[",
            "a[]",
            "a[x]",
            "a[0",
            "a[0]b",
            r#"a["x"#,
            r#"a["x"]b"#,
            // A space is a legal key character for the C scanner.
        ] {
            assert!(Segments::parse(path).is_err(), "{path:?} must be rejected");
        }
    }

    #[test]
    fn lookup_walks_objects_and_arrays() {
        let document: serde_json::Value = serde_json::from_str(
            r#"{"user":{"id":42,"tags":["a","b"]},"list":[{"x":1}]}"#,
        )
        .unwrap();
        let find = |path: &str| lookup(&document, &Segments::parse(path).unwrap());
        assert_eq!(find("user.id"), Some(&serde_json::json!(42)));
        assert_eq!(find("user.tags[1]"), Some(&serde_json::json!("b")));
        assert_eq!(find("list[0].x"), Some(&serde_json::json!(1)));
        assert_eq!(find("user.missing"), None);
        assert_eq!(find("user.tags[9]"), None);
        assert_eq!(find("user.id.x"), None);
    }
}
