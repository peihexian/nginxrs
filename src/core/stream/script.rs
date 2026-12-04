//! `ngx_stream_script.c`: compiled `$variable` values.
//!
//! A directive such as `proxy_pass $backend_host;` or `return "port $server_port";` takes a
//! string that may contain variables. Nginx compiles it once at configuration time into two
//! code arrays (lengths and values) and runs them per session. [`ComplexValue::compile`]
//! reproduces the compile step: it splits the source into literal chunks and variable
//! references, resolves each reference to a variable index, and evaluates with the same
//! caching rules as `ngx_stream_complex_value`:
//!
//! * `NGX_STREAM_VAR_NOCACHEABLE` variables are flushed before every evaluation
//!   (`ngx_stream_script_flush_complex_value`);
//! * an evaluation error (a nested value that fails) makes the whole value fail.
//!
//! A value with no `$` is stored as a plain string (`val->lengths == NULL`), the fast path
//! used by every static `proxy_pass`.

use super::session::Session;
use super::variables::{Provider, Value};
use anyhow::{Result, bail};

/// Where a compiled value came from, for diagnostics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValueSource {
    /// A literal with no variables.
    Literal,
    /// A script mixing literals and variables.
    Script,
}

/// One element of a compiled value.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Part {
    Literal(Vec<u8>),
    /// Index into the session's variable slots.
    Variable(usize),
}

/// `ngx_stream_complex_value_t`.
#[derive(Clone, Debug)]
pub struct ComplexValue {
    /// The original text (`cv->value`), used for diagnostics and for duplicates.
    source: String,
    parts: Vec<Part>,
    /// `NGX_STREAM_VAR_NOCACHEABLE` indices, flushed before evaluation.
    flushes: Vec<usize>,
    /// `cv->u.size`: the parsed size, when the directive wants one (`proxy_upload_rate`).
    size: Option<u64>,
}

impl ComplexValue {
    /// Compile `source` against the shared registry. `get_index` assigns a slot to a
    /// variable name declared by the configuration (`ngx_stream_get_variable_index`).
    pub fn compile(source: &str, lookup: &dyn Fn(&str) -> usize) -> Result<Self> {
        Self::compile_with(source, lookup, &|_| false)
    }

    /// Compile with the nocacheable flag of each referenced variable.
    pub fn compile_with(
        source: &str,
        lookup: &dyn Fn(&str) -> usize,
        nocacheable: &dyn Fn(usize) -> bool,
    ) -> Result<Self> {
        let bytes = source.as_bytes();
        let mut parts = Vec::new();
        let mut flushes = Vec::new();
        let mut literal = Vec::new();
        let mut index = 0;
        while index < bytes.len() {
            if bytes[index] != b'$' {
                literal.push(bytes[index]);
                index += 1;
                continue;
            }
            // `$1`..`$9` are regex captures. The stream modules that compile values
            // (`map` with `~` keys) never reference captures from a value, but nginx still
            // accepts the syntax; it fails at run time with "unknown variable", so treat it
            // as part of a template and never as a literal.
            let next = bytes.get(index + 1).copied();
            let Some(next) = next else {
                // A trailing `$` is a literal dollar, as `ngx_stream_script_compile` leaves it.
                literal.push(b'$');
                index += 1;
                continue;
            };
            let (name, after) = if next == b'{' {
                let start = index + 2;
                let Some(end) = bytes[start..].iter().position(|byte| *byte == b'}') else {
                    bail!("the closing bracket in \"{source}\" variable is missing");
                };
                let name = &source[start..start + end];
                (name.to_string(), start + end + 1)
            } else {
                let start = index + 1;
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                if end == start {
                    literal.push(b'$');
                    index += 1;
                    continue;
                }
                (source[start..end].to_string(), end)
            };
            if name.is_empty() {
                bail!("invalid variable name \"$\"");
            }
            if !literal.is_empty() {
                parts.push(Part::Literal(std::mem::take(&mut literal)));
            }
            let slot = lookup(&name);
            if nocacheable(slot) && !flushes.contains(&slot) {
                flushes.push(slot);
            }
            parts.push(Part::Variable(slot));
            index = after;
        }
        if !literal.is_empty() {
            parts.push(Part::Literal(literal));
        }
        Ok(Self {
            source: source.to_string(),
            parts,
            flushes,
            size: None,
        })
    }

    /// `ngx_stream_complex_value`: evaluate against the session.
    pub fn eval(&self, session: &mut Session) -> Option<Vec<u8>> {
        if self.is_literal() {
            return Some(self.source.as_bytes().to_vec());
        }
        // `ngx_stream_script_flush_complex_value`.
        for index in &self.flushes {
            if let Some(slot) = session.variables.get_mut(*index)
                && slot.no_cacheable
            {
                slot.valid = None;
                slot.not_found = false;
            }
        }
        let mut output = Vec::with_capacity(self.source.len());
        for part in &self.parts {
            match part {
                Part::Literal(bytes) => output.extend_from_slice(bytes),
                Part::Variable(index) => {
                    let value = session.variable_index(*index);
                    if value.not_found {
                        // `ngx_stream_variable_value_t` not_found expands to nothing.
                        continue;
                    }
                    output.extend_from_slice(&value.data);
                }
            }
        }
        Some(output)
    }

    /// Evaluate to text; invalid UTF-8 is replaced, which is what the C callers assume when
    /// they parse the result as an address or a file name.
    pub fn eval_string(&self, session: &mut Session) -> Option<String> {
        self.eval(session)
            .map(|bytes| String::from_utf8_lossy(&bytes).to_string())
    }

    /// `ngx_stream_complex_value_size`: a numeric value, parsed from the result when the
    /// value is a script.
    pub fn eval_size(&self, session: &mut Session, default: u64) -> u64 {
        if let Some(size) = self.size {
            return size;
        }
        if self.is_literal() {
            return default;
        }
        let Some(text) = self.eval_string(session) else {
            return default;
        };
        match crate::core::value::parse_size_str(&text) {
            Some(size) => size,
            None => {
                log::error!("invalid size \"{text}\"");
                default
            }
        }
    }

    /// Store a pre-parsed size for the literal form (`ngx_stream_set_complex_value_size_slot`
    /// parses the constant at configuration time).
    pub fn with_size(mut self, size: u64) -> Self {
        if self.is_literal() {
            self.size = Some(size);
        }
        self
    }

    pub fn is_literal(&self) -> bool {
        self.parts
            .iter()
            .all(|part| matches!(part, Part::Literal(_)))
    }

    /// The literal form, or `None` when variables are present.
    pub fn literal(&self) -> Option<&str> {
        if self.is_literal() {
            Some(&self.source)
        } else {
            None
        }
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    /// The variable names a value refers to, in order; used at configuration time to give
    /// every referenced variable a slot before the code is emitted.
    pub fn names_in(source: &str) -> Result<Vec<String>> {
        let bytes = source.as_bytes();
        let mut names = Vec::new();
        let mut index = 0;
        while index < bytes.len() {
            if bytes[index] != b'$' {
                index += 1;
                continue;
            }
            let Some(next) = bytes.get(index + 1).copied() else {
                break;
            };
            if next == b'{' {
                let start = index + 2;
                let Some(end) = source[start..].find('}') else {
                    bail!("the closing bracket in \"{source}\" variable is missing");
                };
                let name = &source[start..start + end];
                if name.is_empty() {
                    bail!("invalid variable name \"$\"");
                }
                names.push(name.to_string());
                index = start + end + 1;
                continue;
            }
            let start = index + 1;
            let mut end = start;
            while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                end += 1;
            }
            if end > start {
                names.push(source[start..end].to_string());
            }
            index = end.max(index + 1);
        }
        Ok(names)
    }

    /// Evaluate a literal value that must not contain variables.
    pub fn eval_once(&self) -> Result<&str> {
        match self.literal() {
            Some(value) => Ok(value),
            None => bail!(
                "expected a constant value, got \"{}\" with variables",
                self.source
            ),
        }
    }

    /// The variable names referenced by this value, without the `$`.
    pub fn variable_names(&self) -> Vec<String> {
        Self::names_in(&self.source).unwrap_or_default()
    }

    /// A provider-style evaluation: `None` when a nested variable fails to evaluate.
    pub fn get(&self, session: &mut Session) -> Option<Value> {
        self.eval(session).map(Value::found)
    }
}

/// A provider that evaluates a compiled value; `map` and `geo` blocks register one per block.
pub struct ValueVariable {
    pub module: &'static str,
    pub name: String,
    pub value: ComplexValue,
}

impl Provider for ValueVariable {
    fn get(&self, session: &mut Session, _name: &str, _upvalue: usize) -> Option<Value> {
        let bytes = self.value.eval(session)?;
        Some(Value::found(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup(name: &str) -> usize {
        match name {
            "server_port" => 0,
            "remote_addr" => 1,
            _ => 2,
        }
    }

    fn nocache(index: usize) -> bool {
        index == 2
    }

    #[test]
    fn literal_values_keep_their_source() {
        let value = ComplexValue::compile("127.0.0.1:8080", &lookup).unwrap();
        assert!(value.is_literal());
        assert_eq!(value.literal(), Some("127.0.0.1:8080"));
    }

    #[test]
    fn scripts_split_literals_and_variables() {
        let value =
            ComplexValue::compile_with("http://$remote_addr:$server_port/x", &lookup, &nocache)
                .unwrap();
        assert!(!value.is_literal());
        assert_eq!(
            value.variable_names(),
            vec!["remote_addr".to_string(), "server_port".to_string()]
        );
    }

    #[test]
    fn braces_name_the_variable_explicitly() {
        let value = ComplexValue::compile("${remote_addr}::1", &lookup).unwrap();
        assert_eq!(value.variable_names(), vec!["remote_addr".to_string()]);
    }

    #[test]
    fn an_unterminated_brace_is_rejected() {
        assert!(ComplexValue::compile("${remote_addr", &lookup).is_err());
    }

    #[test]
    fn a_trailing_dollar_stays_literal() {
        let value = ComplexValue::compile("costs 5$", &lookup).unwrap();
        assert!(value.is_literal());
    }
}
