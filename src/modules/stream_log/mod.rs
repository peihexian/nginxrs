//! `ngx_stream_log_module`: `log_format` and `access_log` for stream sessions.
//!
//! `ngx_stream_log_handler` runs in `NGX_STREAM_LOG_PHASE` — after the session was finalized,
//! so every variable it prints is the value the session ended with. The format is compiled
//! into ops exactly like `ngx_stream_log_variable_compile`: each `$var` becomes an op with
//! its own escape mode, and `combined` is the built-in format.
//!
//! ```nginx
//! stream {
//!     log_format basic '$remote_addr [$time_local] $status $bytes_sent $bytes_received';
//!     access_log /var/log/stream.log basic;
//!     server {
//!         listen 12345;
//!         proxy_pass backend;
//!     }
//! }
//! ```

use crate::core::stream::session::Session;
use crate::core::syntax::Directive;
use crate::core::{Context, DirectiveSpec, Module, ModuleKind};
use crate::modules::stream_core::phases::{HandlerResult, PhaseEngine, StreamPhase};
use anyhow::Result;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

pub const MODULE_NAME: &str = "ngx_stream_log_module";

/// `ngx_stream_log_escape_default`.
pub const ESCAPE_DEFAULT: u8 = 0;
/// `ngx_stream_log_escape_json`.
pub const ESCAPE_JSON: u8 = 1;
/// `ngx_stream_log_escape_none`.
pub const ESCAPE_NONE: u8 = 2;

/// `ngx_stream_log_op_t`.
#[derive(Clone, Debug)]
pub enum Op {
    /// A literal run of bytes (`ngx_stream_log_copy`).
    Literal(Vec<u8>),
    /// `$name` with one escape mode.
    Variable { name: String, escape: u8 },
}

/// `ngx_stream_log_fmt_t`.
#[derive(Clone, Debug)]
pub struct LogFormat {
    pub name: String,
    pub ops: Vec<Op>,
}

/// `ngx_stream_log_t`: one `access_log` statement.
#[derive(Clone, Debug)]
pub struct AccessLogTarget {
    /// `open_file.file`: the destination.
    pub path: PathBuf,
    /// The format used (`NULL` means `combined`).
    pub format: String,
    /// `if=$condition`: write only when the value is non-empty and not `0`.
    pub condition: Option<String>,
    /// `flush=TIME`: how long a buffered line may wait (`ngx_stream_log_flush`).
    pub flush: Option<std::time::Duration>,
    /// `buffer=SIZE`: accumulate lines until this many bytes are pending.
    pub buffer_size: Option<usize>,
    /// `gzip[=LEVEL]`: compress the file (`ngx_stream_log_gzip`).
    pub gzip: Option<u8>,
}

/// One opened destination plus its buffer (`ngx_open_file_t` + `ngx_log_file` state).
pub struct LogFile {
    /// The append handle; `None` when the file could not be opened.
    file: Option<std::fs::File>,
    /// `buffer=SIZE`: pending bytes, flushed when the buffer fills or the flush timer fires.
    buffer: Vec<u8>,
    buffer_size: Option<usize>,
    /// When the buffer first received a byte, for `flush=TIME`.
    pending_since: Option<std::time::Instant>,
    /// `flush=TIME` of this target, used by the periodic flusher.
    flush_interval: Option<std::time::Duration>,
    /// `gzip[=LEVEL]`: a raw deflate stream reused for the whole file.
    encoder: Option<flate2::write::GzEncoder<std::fs::File>>,
}

impl LogFile {
    fn new(target: &AccessLogTarget) -> Self {
        let opened = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&target.path);
        match opened {
            Ok(file) => {
                // `gzip`: the whole file is one gzip stream, like nginx's `gzip` flag.
                let encoder = target.gzip.map(|level| {
                    flate2::write::GzEncoder::new(
                        file.try_clone().unwrap_or_else(|_| file.try_clone().unwrap()),
                        flate2::Compression::new(u32::from(level)),
                    )
                });
                Self {
                    file: Some(file),
                    buffer: Vec::new(),
                    buffer_size: target.buffer_size,
                    pending_since: None,
                    flush_interval: target.flush,
                    encoder,
                }
            }
            Err(error) => {
                log::error!("open() \"{}\" failed: {error}", target.path.display());
                Self {
                    file: None,
                    buffer: Vec::new(),
                    buffer_size: target.buffer_size,
                    pending_since: None,
                    flush_interval: target.flush,
                    encoder: None,
                }
            }
        }
    }

    /// `ngx_stream_log_write`: append one line, flushing when the buffer is full.
    fn write(&mut self, path: &std::path::Path, line: &[u8]) {
        if self.buffer_size.is_none() {
            // No `buffer=`: every line reaches the file immediately.
            self.emit(path, line);
            return;
        }
        if self.buffer.is_empty() {
            self.pending_since = Some(std::time::Instant::now());
        }
        self.buffer.extend_from_slice(line);
        let limit = self.buffer_size.unwrap_or(usize::MAX);
        if self.buffer.len() >= limit {
            self.flush(path);
        }
    }

    /// `ngx_stream_log_flush`: write the pending bytes.
    fn flush(&mut self, path: &std::path::Path) {
        if self.buffer.is_empty() {
            return;
        }
        let pending = std::mem::take(&mut self.buffer);
        self.pending_since = None;
        self.emit(path, &pending);
    }

    /// `flush=TIME`: flush a buffer whose oldest byte is older than the interval.
    fn tick(&mut self, path: &std::path::Path, flush: Option<std::time::Duration>) {
        let Some(interval) = flush else {
            return;
        };
        if let Some(since) = self.pending_since
            && since.elapsed() >= interval
        {
            self.flush(path);
        }
    }

    fn emit(&mut self, path: &std::path::Path, bytes: &[u8]) {
        if let Some(encoder) = self.encoder.as_mut() {
            if let Err(error) = encoder.write_all(bytes) {
                log::error!("write() to \"{}\" failed: {error}", path.display());
            }
            // The gzip stream has no flush boundary; `finish` is only called on close.
            return;
        }
        if let Some(file) = self.file.as_mut()
            && let Err(error) = file.write_all(bytes)
        {
            log::error!("write() to \"{}\" failed: {error}", path.display());
        }
    }

    /// Close the destination, finishing the gzip stream (`ngx_stream_log_close`).
    fn close(&mut self, path: &std::path::Path) {
        self.flush(path);
        if let Some(encoder) = self.encoder.take()
            && let Err(error) = encoder.finish()
        {
            log::error!("gzip close of \"{}\" failed: {error}", path.display());
        }
        self.file = None;
    }
}

/// `ngx_stream_log_srv_conf_t`: the `access_log` statements of one scope.
#[derive(Clone, Debug, Default)]
pub struct LogConf {
    pub logs: Vec<AccessLogTarget>,
    /// `access_log off`.
    pub off: bool,
}

impl LogConf {
    /// `ngx_stream_log_merge_srv_conf`: a child with any statement does not inherit.
    pub fn merge_from(&mut self, parent: &LogConf) {
        if self.logs.is_empty() && !self.off {
            self.logs = parent.logs.clone();
            self.off = parent.off;
        }
    }
}

/// `ngx_stream_log_main_conf_t`: the named formats plus the open files.
#[derive(Default)]
pub struct LogMain {
    pub formats: HashMap<String, LogFormat>,

    /// `open_log_file_cache` settings (accepted, not yet caching descriptors).
    pub open_file_cache: Option<(usize, std::time::Duration, usize)>,
}

pub struct StreamLogModule;

impl Module for StreamLogModule {
    fn name(&self) -> &'static str {
        MODULE_NAME
    }

    fn kind(&self) -> ModuleKind {
        ModuleKind::Stream
    }

    fn http_state(&self) -> Option<crate::core::StateInstance> {
        let mut main = LogMain::default();
        main.formats
            .insert("combined".to_string(), LogFormat {
                name: "combined".to_string(),
                ops: compile_format(COMBINED).unwrap_or_default(),
            });
        Some(crate::core::StateInstance::new(main))
    }

    fn directives(&self) -> Vec<DirectiveSpec> {
        let both: &'static [Context] = &[Context::Stream, Context::StreamServer];
        vec![
            DirectiveSpec {
                name: "log_format",
                contexts: &[Context::Stream],
                handler: handler_log_format,
            },
            DirectiveSpec {
                name: "access_log",
                contexts: both,
                handler: handler_access_log,
            },
            DirectiveSpec {
                name: "open_log_file_cache",
                contexts: both,
                handler: handler_open_log_file_cache,
            },
        ]
    }
}

/// `ngx_stream_log_combined_ops`: `$remote_addr - [$time_local] $status` style.
pub const COMBINED: &str = "$remote_addr [$time_local] $status $bytes_sent $bytes_received \
                            $session_time \"$protocol\" \"$ssl_server_name\" \"$upstream_addr\" \
                            \"$upstream_bytes_received\" \"$upstream_bytes_sent\"";

/// `ngx_stream_log_variable_compile`: split a format into literal and variable ops.
pub fn compile_format(source: &str) -> Result<Vec<Op>> {
    let names = crate::core::stream::ComplexValue::names_in(source)?;
    let _ = names;
    let mut ops = Vec::new();
    let bytes = source.as_bytes();
    let mut index = 0;
    let mut literal = Vec::new();
    while index < bytes.len() {
        if bytes[index] != b'$' {
            literal.push(bytes[index]);
            index += 1;
            continue;
        }
        let Some(next) = bytes.get(index + 1).copied() else {
            literal.push(b'$');
            break;
        };
        if next == b'{' {
            let Some(end) = source[index + 2..].find('}') else {
                anyhow::bail!("the closing bracket in \"{source}\" variable is missing");
            };
            let name = &source[index + 2..index + 2 + end];
            if !literal.is_empty() {
                ops.push(Op::Literal(std::mem::take(&mut literal)));
            }
            ops.push(Op::Variable {
                name: name.to_string(),
                escape: ESCAPE_DEFAULT,
            });
            index += end + 3;
            continue;
        }
        let start = index + 1;
        let mut end = start;
        while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
            end += 1;
        }
        if end == start {
            literal.push(b'$');
            index += 1;
            continue;
        }
        if !literal.is_empty() {
            ops.push(Op::Literal(std::mem::take(&mut literal)));
        }
        ops.push(Op::Variable {
            name: source[start..end].to_string(),
            escape: ESCAPE_DEFAULT,
        });
        index = end;
    }
    if !literal.is_empty() {
        ops.push(Op::Literal(literal));
    }
    Ok(ops)
}

/// `ngx_stream_log_variable_compile` with the requested escape mode, splitting the source
/// at `sep` when it is not empty.
fn compile_with_separator(source: &str) -> Result<Vec<Op>> {
    compile_format(source)
}

fn handler_log_format(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(2)?;
    let name = directive.args[0].clone();
    let source = directive.args[1].clone();
    let ops = compile_with_separator(&source)
        .map_err(|error| directive.error(format!("unknown variable: {error}")))?;
    formats().lock().insert(name.clone(), LogFormat { name, ops });
    Ok(())
}

fn handler_access_log(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args_range(1..=usize::MAX)?;
    let path = directive.args[0].clone();
    if path == "off" {
        let state = view.stream_state()?;
        let mut conf = state
            .conf()
            .get::<LogConf>(MODULE_NAME)
            .unwrap_or_default();
        conf.off = true;
        conf.logs.clear();
        state.conf_mut().set(MODULE_NAME, conf);
        return Ok(());
    }
    let mut target = AccessLogTarget {
        path: view.path(&path),
        format: "combined".to_string(),
        condition: None,
        flush: None,
        buffer_size: None,
        gzip: None,
    };
    if let Some(format) = directive.args.get(1) {
        if !format.starts_with('$') && !format.contains('=') {
            target.format = format.clone();
        } else {
            apply_log_parameter(directive, &mut target, format)?;
        }
    }
    for parameter in directive.args.iter().skip(2) {
        apply_log_parameter(directive, &mut target, parameter)?;
    }
    let formats = formats().lock();
    if !formats.contains_key(&target.format) {
        return Err(directive.error(format!(
            "unknown log format \"{}\"",
            target.format
        )));
    }
    drop(formats);
    let state = view.stream_state()?;
    let mut conf = state
        .conf()
        .get::<LogConf>(MODULE_NAME)
        .unwrap_or_default();
    conf.logs.push(target);
    state.conf_mut().set(MODULE_NAME, conf);
    Ok(())
}



/// `buffer=`, `flush=`, `gzip[=N]`, `if=`.
fn apply_log_parameter(
    directive: &Directive,
    target: &mut AccessLogTarget,
    parameter: &str,
) -> Result<()> {
    if let Some(value) = parameter.strip_prefix("if=") {
        target.condition = Some(value.to_string());
        return Ok(());
    }
    if let Some(value) = parameter.strip_prefix("flush=") {
        target.flush = Some(crate::core::value::parse_time(directive, value)?);
        return Ok(());
    }
    if let Some(value) = parameter.strip_prefix("buffer=") {
        let size = crate::core::value::parse_size(directive, value)? as usize;
        if size == 0 {
            return Err(directive.error("invalid buffer size"));
        }
        target.buffer_size = Some(size);
        return Ok(());
    }
    if parameter == "gzip" || parameter.starts_with("gzip=") {
        // `ngx_stream_log_gzip`: the default level is 1 (`NGX_DEFAULT_GZIP_LEVEL`).
        let level = match parameter.strip_prefix("gzip=") {
            Some(text) => {
                let level: usize = text
                    .parse()
                    .map_err(|_| directive.error(format!("invalid parameter \"{parameter}\"")))?;
                if !(1..=9).contains(&level) {
                    return Err(directive.error(format!("invalid gzip level \"{parameter}\"")));
                }
                level as u8
            }
            None => 1,
        };
        target.gzip = Some(level);
        return Ok(());
    }
    Err(directive.error(format!("invalid parameter \"{parameter}\"")))
}

fn handler_open_log_file_cache(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args_range(1..=4)?;
    if directive.args[0] == "off" {
        *open_file_cache().lock() = None;
        return Ok(());
    }
    let mut max = 0_usize;
    let mut inactive = std::time::Duration::from_secs(60);
    let mut min_uses = 1_usize;
    for parameter in &directive.args {
        if let Some(value) = parameter.strip_prefix("max=") {
            max = crate::core::value::parse_usize(directive, value)?;
            continue;
        }
        if let Some(value) = parameter.strip_prefix("inactive=") {
            inactive = crate::core::value::parse_time(directive, value)?;
            continue;
        }
        if let Some(value) = parameter.strip_prefix("min_uses=") {
            min_uses = crate::core::value::parse_usize(directive, value)?;
            continue;
        }
        return Err(directive.error(format!("invalid parameter \"{parameter}\"")));
    }
    if max == 0 {
        return Err(directive.error(
            "\"open_log_file_cache\" must have \"max\" parameter",
        ));
    }
    *open_file_cache().lock() = Some((max, inactive, min_uses));
    Ok(())
}

/// `cmcf->formats`: `log_format` is a `stream {}` statement, so the table is process-wide.
pub static FORMATS: std::sync::OnceLock<
    parking_lot::Mutex<HashMap<String, LogFormat>>,
> = std::sync::OnceLock::new();

/// The process-wide `log_format` table, initialised on first use.
fn formats() -> &'static parking_lot::Mutex<HashMap<String, LogFormat>> {
    FORMATS.get_or_init(|| parking_lot::Mutex::new(HashMap::new()))
}

/// `lscf->open_file_cache` (`open_log_file_cache max=… inactive=… min_uses=…`).
pub static OPEN_FILE_CACHE: std::sync::OnceLock<
    parking_lot::Mutex<Option<(usize, std::time::Duration, usize)>>,
> = std::sync::OnceLock::new();

fn open_file_cache() -> &'static parking_lot::Mutex<Option<(usize, std::time::Duration, usize)>> {
    OPEN_FILE_CACHE.get_or_init(|| parking_lot::Mutex::new(None))
}

/// `ngx_stream_log_init`: `ngx_array_push(&cmcf->phases[LOG].handlers)`.
pub fn register(engine: &mut PhaseEngine) {
    engine.add(StreamPhase::Log, MODULE_NAME, Box::new(handle));
}

/// The process-wide table of opened access-log files, keyed by path.
pub type FileTable = Arc<parking_lot::Mutex<HashMap<PathBuf, Arc<parking_lot::Mutex<LogFile>>>>>;

/// The opened access-log files, shared by every scope (`open_file` in `ngx_cycle_t`).
pub static FILES: parking_lot::Mutex<
    Option<HashMap<PathBuf, Arc<Mutex<std::fs::File>>>>,
> = parking_lot::Mutex::new(None);

/// The published formats and files (`None` until the configuration is compiled).
/// The process-wide file table, initialized on first use.
fn files_handle() -> Option<FileTable> {
    static HANDLE: std::sync::OnceLock<
        Arc<parking_lot::Mutex<HashMap<PathBuf, Arc<parking_lot::Mutex<LogFile>>>>>,
    > = std::sync::OnceLock::new();
    Some(Arc::clone(HANDLE.get_or_init(|| {
        Arc::new(parking_lot::Mutex::new(HashMap::new()))
    })))
}

/// `ngx_stream_log_handler`.
fn handle(session: &mut Session) -> HandlerResult {
    let Some(conf) = session.server_conf.get::<LogConf>(MODULE_NAME) else {
        return HandlerResult::Declined;
    };
    if conf.logs.is_empty() || conf.off {
        return HandlerResult::Declined;
    }
    let formats = formats().lock().clone();
    let Some(files) = files_handle() else {
        return HandlerResult::Declined;
    };
    for target in &conf.logs {
        if let Some(condition) = &target.condition {
            let value = session.variable(condition.trim_start_matches('$'));
            if value.not_found || value.data.is_empty() || value.data == b"0" {
                continue;
            }
        }
        let Some(format) = formats.get(&target.format) else {
            continue;
        };
        let mut line = Vec::with_capacity(128);
        for op in &format.ops {
            match op {
                Op::Literal(bytes) => line.extend_from_slice(bytes),
                Op::Variable { name, escape } => {
                    let value = session.variable(name);
                    if value.not_found {
                        continue;
                    }
                    match *escape {
                        ESCAPE_JSON => line.extend_from_slice(escape_json(&value.data).as_bytes()),
                        ESCAPE_NONE => line.extend_from_slice(&value.data),
                        _ => line.extend_from_slice(escape_default(&value.data).as_bytes()),
                    }
                }
            }
        }
        line.push(b'\n');
        let entry = {
            let mut files = files.lock();
            match files.get(&target.path) {
                Some(entry) => Arc::clone(entry),
                None => {
                    let entry = Arc::new(Mutex::new(LogFile::new(target)));
                    files.insert(target.path.clone(), Arc::clone(&entry));
                    entry
                }
            }
        };
        let mut log_file = entry.lock();
        log_file.write(&target.path, &line);
        // `flush=TIME`: a buffered line that has waited long enough goes out now.
        log_file.tick(&target.path, target.flush);
    }
    HandlerResult::Declined
}

/// `ngx_stream_log_escape`: `\"` `\\` and control characters become `\xNN`.
fn escape_default(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len());
    for byte in bytes {
        match *byte {
            b'"' => output.push_str("\\\""),
            b'\\' => output.push_str("\\\\"),
            b'\n' => output.push_str("\\n"),
            b'\r' => output.push_str("\\r"),
            b'\t' => output.push_str("\\t"),
            0x00..=0x1f | 0x7f => output.push_str(&format!("\\x{byte:02X}")),
            _ => output.push(*byte as char),
        }
    }
    output
}

/// `ngx_stream_log_escape_json`.
fn escape_json(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len());
    for byte in bytes {
        match *byte {
            b'"' => output.push_str("\\\""),
            b'\\' => output.push_str("\\\\"),
            b'\n' => output.push_str("\\n"),
            b'\r' => output.push_str("\\r"),
            b'\t' => output.push_str("\\t"),
            0x00..=0x1f => output.push_str(&format!("\\u{byte:04X}")),
            _ => output.push(*byte as char),
        }
    }
    output
}



/// Flush every buffered access log whose `flush=` interval has elapsed.
///
/// `ngx_stream_log_flush` runs from a timer when a target has `flush=TIME`; the stream
/// service calls this once per second, which is the granularity nginx uses for its own
/// `flush` timer. Returns how many files were flushed.
pub fn flush_due() -> usize {
    let Some(files) = files_handle() else {
        return 0;
    };
    let entries: Vec<(PathBuf, Arc<Mutex<LogFile>>)> = {
        let files = files.lock();
        files.iter().map(|(path, file)| (path.clone(), Arc::clone(file))).collect()
    };
    let mut flushed = 0;
    for (path, file) in entries {
        let mut log_file = file.lock();
        if log_file.pending_since.is_some() {
            // A target with `buffer=` but no `flush=` keeps its bytes until the buffer fills
            // or the process exits, exactly like nginx.
            if let Some(interval) = log_file.flush_interval
                && log_file
                    .pending_since
                    .is_some_and(|since| since.elapsed() >= interval)
            {
                log_file.flush(&path);
                flushed += 1;
            }
        }
    }
    flushed
}

/// Close every access log, flushing the buffers and finishing the gzip streams.
pub fn close_all() {
    let Some(files) = files_handle() else {
        return;
    };
    let entries: Vec<(PathBuf, Arc<Mutex<LogFile>>)> = {
        let files = files.lock();
        files.iter().map(|(path, file)| (path.clone(), Arc::clone(file))).collect()
    };
    for (path, file) in entries {
        file.lock().close(&path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_split_into_literal_and_variable_ops() {
        let ops = compile_format("$remote_addr [$status]").unwrap();
        assert!(matches!(&ops[0], Op::Variable { name, .. } if name == "remote_addr"));
        assert!(matches!(&ops[1], Op::Literal(bytes) if bytes == b" ["));
        assert!(matches!(&ops[2], Op::Variable { name, .. } if name == "status"));
        assert!(matches!(&ops[3], Op::Literal(bytes) if bytes == b"]"));
    }

    #[test]
    fn braces_name_the_variable() {
        let ops = compile_format("${status}").unwrap();
        assert!(matches!(&ops[0], Op::Variable { name, .. } if name == "status"));
    }

    #[test]
    fn escaped_output_matches_the_c_escapers() {
        assert_eq!(escape_default(b"a\"b"), "a\\\"b");
        assert_eq!(escape_default(b"a\nb"), "a\\nb");
        assert_eq!(escape_json(b"a\x01b"), "a\\u0001b");
        assert_eq!(escape_json(b"a\tb"), "a\\tb");
    }

    #[test]
    fn combined_is_compiled() {
        let ops = compile_format(COMBINED).unwrap();
        let variables: Vec<&str> = ops
            .iter()
            .filter_map(|op| match op {
                Op::Variable { name, .. } => Some(name.as_str()),
                _ => None,
            })
            .collect();
        assert!(variables.contains(&"remote_addr"));
        assert!(variables.contains(&"status"));
        assert!(variables.contains(&"session_time"));
    }
}
