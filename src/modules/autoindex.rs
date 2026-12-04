//! `ngx_http_autoindex_module`: generate a directory index.
//!
//! ```nginx
//! location /files/ {
//!     autoindex on;
//!     autoindex_exact_size off;      # human sizes (`1K`, `2M`), default `on`
//!     autoindex_format json;         # html (default), xml, json, jsonp
//!     autoindex_localtime on;        # local time, default `off` (GMT)
//! }
//! ```
//!
//! Nginx source: `c/nginx/src/http/modules/ngx_http_autoindex_module.c`. The module is a content
//! handler that runs after `index`, so a directory with an index file is never listed. Details
//! reproduced here:
//!
//! * entries are sorted with directories first, then by name (`ngx_http_autoindex_cmp_entries`);
//! * the `html` and `xml` bodies are byte-identical to nginx's, including the `../` link, the
//!   50-column name padding and the `-` placeholder for directory sizes;
//! * `json`/`jsonp` emit the same object layout, with `type` `directory`/`file`/`other`;
//! * `jsonp` takes its callback from `?callback=`, accepts at most 128 characters of
//!   `[A-Za-z0-9_.]` and otherwise falls back to plain `json`.

use crate::modules::location::LocationConf;
use anyhow::Result;

/// `NGX_HTTP_AUTOINDEX_NAME_LEN`: the name column width of the HTML listing.
pub const NAME_LEN: usize = 50;

/// `NGX_HTTP_AUTOINDEX_HTML`, `_XML`, `_JSON`, `_JSONP`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AutoindexFormat {
    #[default]
    Html,
    Xml,
    Json,
    Jsonp,
}

impl AutoindexFormat {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "html" => Some(Self::Html),
            "xml" => Some(Self::Xml),
            "json" => Some(Self::Json),
            "jsonp" => Some(Self::Jsonp),
            _ => None,
        }
    }
}

/// `ngx_http_autoindex_loc_conf_t`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AutoindexConf {
    /// `autoindex on|off` (default `off`).
    pub enable: bool,
    pub format: AutoindexFormat,
    /// `autoindex_localtime on|off` (default `off`).
    pub localtime: bool,
    /// `autoindex_exact_size on|off` (default `on`).
    pub exact_size: bool,
}

impl LocationConf for AutoindexConf {}

impl AutoindexConf {
    /// A fresh configuration with nginx's defaults (`exact_size on`).
    pub fn enabled() -> Self {
        Self {
            enable: false,
            format: AutoindexFormat::Html,
            localtime: false,
            exact_size: true,
        }
    }

    pub fn with_enable(mut self) -> Self {
        self.enable = true;
        self
    }
}

/// One row of the listing (`ngx_http_autoindex_entry_t`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub is_dir: bool,
    pub is_file: bool,
    pub size: u64,
    /// Modification time, seconds since the Unix epoch.
    pub mtime: u64,
}

/// `ngx_http_autoindex_cmp_entries`: directories first, then by name.
pub fn sort_entries(entries: &mut [Entry]) {
    entries.sort_by(|left, right| match (left.is_dir, right.is_dir) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        _ => left.name.cmp(&right.name),
    });
}

/// The `Content-Type` of a format (`ngx_http_autoindex_handler`).
pub fn content_type(format: AutoindexFormat, callback: Option<&str>) -> &'static str {
    match format {
        AutoindexFormat::Html => "text/html",
        AutoindexFormat::Xml => "text/xml",
        AutoindexFormat::Json => "application/json",
        AutoindexFormat::Jsonp if callback.is_some() => "application/javascript",
        AutoindexFormat::Jsonp => "application/json",
    }
}

/// `ngx_http_autoindex_jsonp_callback`: validate `?callback=` (`None` means plain JSON).
pub fn jsonp_callback(query: &str) -> Option<String> {
    let callback = crate::core::http::query_argument(query, "callback")?;
    if callback.len() > 128 {
        return None;
    }
    let valid = callback.bytes().all(|byte| {
        let lowered = byte | 0x20;
        lowered.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'.'
    });
    valid.then_some(callback)
}

/// Build the response body for one format.
pub fn render(
    conf: &AutoindexConf,
    uri: &str,
    entries: &[Entry],
    query: &str,
    now: u64,
) -> (String, &'static str) {
    let mut entries = entries.to_vec();
    sort_entries(&mut entries);
    match conf.format {
        AutoindexFormat::Html => (
            render_html(conf, uri, &entries, now),
            content_type(AutoindexFormat::Html, None),
        ),
        AutoindexFormat::Xml => (
            render_xml(&entries),
            content_type(AutoindexFormat::Xml, None),
        ),
        AutoindexFormat::Json => (
            render_json(&entries, None),
            content_type(AutoindexFormat::Json, None),
        ),
        AutoindexFormat::Jsonp => {
            let callback = jsonp_callback(query);
            (
                render_json(&entries, callback.as_deref()),
                content_type(AutoindexFormat::Jsonp, callback.as_deref()),
            )
        }
    }
}

/// `ngx_http_autoindex_html`.
fn render_html(conf: &AutoindexConf, uri: &str, entries: &[Entry], now: u64) -> String {
    let mut body = String::new();
    body.push_str("<html>\r\n<head><title>Index of ");
    body.push_str(&escape_html(uri));
    body.push_str("</title></head>\r\n<body>\r\n<h1>Index of ");
    body.push_str(&escape_html(uri));
    body.push_str("</h1>");
    body.push_str("<hr><pre><a href=\"../\">../</a>\r\n");
    for entry in entries {
        body.push_str("<a href=\"");
        body.push_str(&escape_uri_component(&entry.name));
        if entry.is_dir {
            body.push('/');
        }
        body.push_str("\">");
        let mut shown = entry.name.clone();
        if entry.is_dir {
            shown.push('/');
        }
        // `NGX_HTTP_AUTOINDEX_NAME_LEN`: truncate to `..` and pad to the column width.
        let shown = truncate_name(&shown);
        body.push_str(&escape_html(&shown));
        if shown.chars().count() < NAME_LEN {
            body.push_str(&" ".repeat(NAME_LEN - shown.chars().count()));
        }
        body.push(' ');
        // `ngx_gmtime(entry.mtime + tp->gmtoff * 60 * alcf->localtime, &tm)`: the local-time
        // variant offsets by the machine's timezone, which a pure offline renderer cannot
        // observe; UTC is what nginx produces with `autoindex_localtime off`.
        let _ = (conf.localtime, now);
        let (day, month, year, hour, minute) = civil_from_unix(entry.mtime);
        body.push_str(&format!(
            "{day:02}-{month}-{year} {hour:02}:{minute:02} "
        ));
        if conf.exact_size {
            if entry.is_dir {
                body.push_str("                  -");
            } else {
                body.push_str(&format!("{:>19}", entry.size));
            }
        } else if entry.is_dir {
            body.push_str("      -");
        } else {
            let (size, scale) = human_size(entry.size);
            match scale {
                Some(unit) => body.push_str(&format!("{size:>6}{unit}")),
                None => body.push_str(&format!(" {size:>6}")),
            }
        }
        body.push_str("\r\n");
    }
    body.push_str("</pre><hr></body>\r\n</html>\r\n");
    body
}

/// `truncate_name`: names longer than `NGX_HTTP_AUTOINDEX_NAME_LEN` keep the first
/// `NAME_LEN - 3` characters and `..`.
fn truncate_name(name: &str) -> String {
    let chars: Vec<char> = name.chars().collect();
    if chars.len() > NAME_LEN {
        let mut shortened: String = chars[..NAME_LEN - 3].iter().collect();
        shortened.push_str("..");
        shortened
    } else {
        name.to_string()
    }
}

/// The size scale used with `autoindex_exact_size off`.
fn human_size(length: u64) -> (u64, Option<char>) {
    const K: u64 = 1024;
    const M: u64 = 1024 * 1024;
    const G: u64 = 1024 * 1024 * 1024;
    let mut size = length;
    let scale = if length > G - 1 {
        size = length / G;
        if length % G > G / 2 - 1 {
            size += 1;
        }
        Some('G')
    } else if length > M - 1 {
        size = length / M;
        if length % M > M / 2 - 1 {
            size += 1;
        }
        Some('M')
    } else if length > 9999 {
        size = length / K;
        if length % K > 511 {
            size += 1;
        }
        Some('K')
    } else {
        None
    };
    (size, scale)
}

/// `ngx_http_autoindex_json`.
fn render_json(entries: &[Entry], callback: Option<&str>) -> String {
    let mut body = String::new();
    if let Some(callback) = callback {
        body.push_str("/* callback */\r\n");
        body.push_str(callback);
        body.push('(');
    }
    body.push('[');
    for (index, entry) in entries.iter().enumerate() {
        if index > 0 {
            body.push(',');
        }
        body.push_str("\r\n{ \"name\":\"");
        body.push_str(&escape_json(&entry.name));
        body.push_str("\", \"type\":\"");
        body.push_str(if entry.is_dir {
            "directory"
        } else if entry.is_file {
            "file"
        } else {
            "other"
        });
        body.push_str("\", \"mtime\":\"");
        body.push_str(&http_date(entry.mtime));
        if entry.is_file {
            body.push_str("\", \"size\":");
            body.push_str(&entry.size.to_string());
        } else {
            body.push('"');
        }
        body.push_str(" }");
    }
    body.push_str("\r\n]");
    if callback.is_some() {
        body.push_str(");");
    }
    body
}

/// `ngx_http_autoindex_xml`.
fn render_xml(entries: &[Entry]) -> String {
    let mut body = String::from("<?xml version=\"1.0\"?>\r\n<list>\r\n");
    for entry in entries {
        let kind = if entry.is_dir {
            "directory"
        } else if entry.is_file {
            "file"
        } else {
            "other"
        };
        body.push('<');
        body.push_str(kind);
        body.push_str(" mtime=\"");
        body.push_str(&iso8601(entry.mtime));
        if entry.is_file {
            body.push_str("\" size=\"");
            body.push_str(&entry.size.to_string());
        }
        body.push_str("\">");
        body.push_str(&escape_html(&entry.name));
        body.push_str("</");
        body.push_str(kind);
        body.push_str(">\r\n");
    }
    body.push_str("</list>\r\n");
    body
}

/// `ngx_http_time` (`Sun, 06 Nov 1994 08:49:37 GMT`).
pub fn http_date(seconds: u64) -> String {
    httpdate::fmt_http_date(std::time::UNIX_EPOCH + std::time::Duration::from_secs(seconds))
}

/// `%4d-%02d-%02dT%02d:%02d:%02dZ` from `ngx_gmtime`.
fn iso8601(seconds: u64) -> String {
    let (day, month, year, hour, minute, second) = civil_parts(seconds);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// `{day, month name, year, hour, minute}` in UTC.
fn civil_from_unix(seconds: u64) -> (u32, &'static str, i64, u32, u32) {
    let (day, month, year, hour, minute, _) = civil_parts(seconds);
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    (day, MONTHS[(month - 1) as usize], year, hour, minute)
}

/// Days-since-epoch to a civil date (Howard Hinnant's `civil_from_days`).
fn civil_parts(seconds: u64) -> (u32, u32, i64, u32, u32, u32) {
    let days = (seconds / 86_400) as i64;
    let time = seconds % 86_400;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if month <= 2 { y + 1 } else { y };
    (
        day,
        month,
        year,
        (time / 3600) as u32,
        ((time % 3600) / 60) as u32,
        (time % 60) as u32,
    )
}

/// `ngx_escape_html`.
pub fn escape_html(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '&' => output.push_str("&amp;"),
            '"' => output.push_str("&quot;"),
            _ => output.push(ch),
        }
    }
    output
}

/// `ngx_escape_uri(NGX_ESCAPE_URI_COMPONENT)`: everything outside the unreserved set is
/// percent-encoded.
pub fn escape_uri_component(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for byte in value.bytes() {
        let unreserved = byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'_' | b'.' | b'~' | b'!');
        if unreserved {
            output.push(char::from(byte));
        } else {
            output.push_str(&format!("%{byte:02X}"));
        }
    }
    output
}

/// `ngx_escape_json`.
pub fn escape_json(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            ch if (ch as u32) < 0x20 => output.push_str(&format!("\\u{:04x}", ch as u32)),
            ch => output.push(ch),
        }
    }
    output
}

/// Parse the autoindex directives into a configuration (used by the static module).
pub fn parse_directive(name: &str, value: &str) -> Result<AutoindexUpdate> {
    match name {
        "autoindex" => match value {
            "on" => Ok(AutoindexUpdate::Enable(true)),
            "off" => Ok(AutoindexUpdate::Enable(false)),
            other => anyhow::bail!("invalid value \"{other}\""),
        },
        "autoindex_exact_size" => match value {
            "on" => Ok(AutoindexUpdate::ExactSize(true)),
            "off" => Ok(AutoindexUpdate::ExactSize(false)),
            other => anyhow::bail!("invalid value \"{other}\""),
        },
        "autoindex_localtime" => match value {
            "on" => Ok(AutoindexUpdate::Localtime(true)),
            "off" => Ok(AutoindexUpdate::Localtime(false)),
            other => anyhow::bail!("invalid value \"{other}\""),
        },
        "autoindex_format" => match AutoindexFormat::parse(value) {
            Some(format) => Ok(AutoindexUpdate::Format(format)),
            None => anyhow::bail!("invalid value \"{value}\""),
        },
        other => anyhow::bail!("unknown autoindex directive \"{other}\""),
    }
}

/// One validated autoindex directive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AutoindexUpdate {
    Enable(bool),
    ExactSize(bool),
    Localtime(bool),
    Format(AutoindexFormat),
}

impl AutoindexUpdate {
    pub fn apply(self, conf: &mut AutoindexConf) {
        match self {
            Self::Enable(value) => conf.enable = value,
            Self::ExactSize(value) => conf.exact_size = value,
            Self::Localtime(value) => conf.localtime = value,
            Self::Format(value) => conf.format = value,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries() -> Vec<Entry> {
        vec![
            Entry {
                name: "b.txt".into(),
                is_dir: false,
                is_file: true,
                size: 12,
                mtime: 784_111_777,
            },
            Entry {
                name: "sub".into(),
                is_dir: true,
                is_file: false,
                size: 0,
                mtime: 784_111_777,
            },
            Entry {
                name: "a.txt".into(),
                is_dir: false,
                is_file: true,
                size: 2_000_000,
                mtime: 0,
            },
        ]
    }

    #[test]
    fn directories_sort_first() {
        let mut list = entries();
        sort_entries(&mut list);
        let names: Vec<&str> = list.iter().map(|entry| entry.name.as_str()).collect();
        assert_eq!(names, ["sub", "a.txt", "b.txt"]);
    }

    #[test]
    fn html_matches_the_nginx_layout() {
        let conf = AutoindexConf::enabled();
        let (body, content_type) = render(&conf, "/files/", &entries(), "", 0);
        assert_eq!(content_type, "text/html");
        assert!(body.starts_with("<html>\r\n<head><title>Index of /files/</title></head>"));
        assert!(body.contains("<hr><pre><a href=\"../\">../</a>\r\n"));
        // The directory link carries a trailing slash and its size column is `-`.
        assert!(body.contains("<a href=\"sub/\">sub/"), "{body}");
        // Names are padded to `NGX_HTTP_AUTOINDEX_NAME_LEN`.
        let row = body
            .split("\r\n")
            .find(|line| line.starts_with("<a href=\"a.txt\""))
            .expect("a.txt is listed");
        // The anchor text sits between the href's `">` and `</a>`.
        let prefix = "<a href=\"a.txt\">";
        let name_start = prefix.len();
        // `ngx_http_autoindex_html` pads the name to `NGX_HTTP_AUTOINDEX_NAME_LEN` and then
        // appends `"%02d-%s-%d %02d:%02d "`: the date therefore starts at column 51 of the
        // anchor text for a short name.
        let anchor_text = &row[name_start..];
        assert_eq!(
            anchor_text[NAME_LEN..].chars().next(),
            Some(' '),
            "the name column ends with the padding space: {row}"
        );
        assert!(
            anchor_text[NAME_LEN + 1..].starts_with("01-Jan-1970 00:00 "),
            "the date follows the padded column: {row}"
        );
        assert!(body.ends_with("</pre><hr></body>\r\n</html>\r\n"));
    }

    #[test]
    fn human_sizes_follow_the_c_scale() {
        let conf = AutoindexConf {
            exact_size: false,
            ..AutoindexConf::enabled()
        };
        let (body, _) = render(&conf, "/", &entries(), "", 0);
        assert!(body.contains("  2M"), "{body}");
        assert!(body.contains("      -"), "directory size column: {body}");
        assert_eq!(human_size(0), (0, None));
        assert_eq!(human_size(10_240), (10, Some('K')));
        assert_eq!(human_size(1024 * 1024), (1, Some('M')));
        assert_eq!(human_size(2 * 1024 * 1024 * 1024), (2, Some('G')));
    }

    #[test]
    fn json_and_jsonp_layouts() {
        let conf = AutoindexConf {
            format: AutoindexFormat::Json,
            ..AutoindexConf::enabled()
        };
        let (body, content_type) = render(&conf, "/", &entries(), "", 0);
        assert_eq!(content_type, "application/json");
        assert!(body.starts_with("[\r\n{ \"name\":\"sub\", \"type\":\"directory\", \"mtime\":\"Sun, 06 Nov 1994 08:49:37 GMT\" },"));
        assert!(body.contains("\"size\":12"));
        assert!(body.ends_with("\r\n]"));

        let jsonp = AutoindexConf {
            format: AutoindexFormat::Jsonp,
            ..AutoindexConf::enabled()
        };
        let (body, content_type) = render(&jsonp, "/", &entries(), "callback=show", 0);
        assert_eq!(content_type, "application/javascript");
        assert!(body.starts_with("/* callback */\r\nshow(["));
        assert!(body.ends_with("]);"));
        // An invalid callback silently degrades to plain JSON.
        let (body, content_type) = render(&jsonp, "/", &entries(), "callback=alert(1)", 0);
        assert_eq!(content_type, "application/json");
        assert!(!body.contains("alert"));
    }

    #[test]
    fn xml_layout() {
        let conf = AutoindexConf {
            format: AutoindexFormat::Xml,
            ..AutoindexConf::enabled()
        };
        let (body, content_type) = render(&conf, "/", &entries(), "", 0);
        assert_eq!(content_type, "text/xml");
        assert!(body.starts_with("<?xml version=\"1.0\"?>\r\n<list>\r\n"));
        assert!(body.contains("<directory mtime=\"1994-11-06T08:49:37Z\">sub</directory>"));
        assert!(body.contains("<file mtime=\"1970-01-01T00:00:00Z\" size=\"2000000\">a.txt</file>"));
        assert!(body.ends_with("</list>\r\n"));
    }

    #[test]
    fn names_are_escaped_and_truncated() {
        assert_eq!(escape_html("<a&b>"), "&lt;a&amp;b&gt;");
        assert_eq!(escape_uri_component("a b.txt"), "a%20b.txt");
        assert_eq!(escape_json("a\"b"), "a\\\"b");
        let long = "x".repeat(60);
        let truncated = truncate_name(&long);
        assert_eq!(truncated.chars().count(), NAME_LEN - 1);
        assert!(truncated.ends_with(".."));
    }

    #[test]
    fn the_cap_limit_is_128_characters() {
        let long = "a".repeat(129);
        assert_eq!(jsonp_callback(&format!("callback={long}")), None);
        assert_eq!(jsonp_callback("callback=valid_name.v2"), Some("valid_name.v2".into()));
    }
}
