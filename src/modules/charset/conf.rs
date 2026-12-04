//! `ngx_http_charset_loc_conf_t` and the `charset_map` registry.

use super::CharsetValue;
use super::map::CharsetMap;
use crate::modules::location::LocationConf;

/// `ngx_http_charset_default_types` — the MIME types the filter touches.
pub const DEFAULT_TYPES: &[&str] = &[
    "text/html",
    "text/xml",
    "text/plain",
    "text/vnd.wap.wml",
    "application/javascript",
    "application/rss+xml",
];

/// `ngx_http_charset_loc_conf_t`.
#[derive(Clone, Debug)]
pub struct CharsetConf {
    pub charset: CharsetValue,
    pub source_charset: CharsetValue,
    pub override_charset: bool,
    /// `charset_types`; the default list always applies, an explicit one adds to it.
    pub types: Vec<String>,
    pub types_given: bool,
}

impl Default for CharsetConf {
    fn default() -> Self {
        Self {
            charset: CharsetValue::Off,
            source_charset: CharsetValue::Off,
            override_charset: false,
            types: DEFAULT_TYPES.iter().map(|value| value.to_string()).collect(),
            types_given: false,
        }
    }
}

impl LocationConf for CharsetConf {
    fn inherit(&self) -> bool {
        true
    }
}

impl CharsetConf {
    /// `ngx_http_test_content_type(r, &mlcf->types)`: `text/html` always matches.
    pub fn handles_type(&self, content_type: &str) -> bool {
        let base = content_type
            .split(';')
            .next()
            .unwrap_or(content_type)
            .trim()
            .to_ascii_lowercase();
        if base == "text/html" {
            return true;
        }
        self.types.iter().any(|candidate| *candidate == base)
    }
}

/// `ngx_http_charset_main_conf_t`: every charset name and every `charset_map` table.
#[derive(Clone, Debug, Default)]
pub struct Charsets {
    pub tables: Vec<CharsetMap>,
}

impl Charsets {
    /// Register one `charset_map`; a pair may only be mapped once (`duplicate "charset_map"`
    /// is reported for both directions).
    pub fn insert(&mut self, table: CharsetMap) -> Result<(), String> {
        for existing in &self.tables {
            if (existing.src == table.src && existing.dst == table.dst)
                || (existing.src == table.dst && existing.dst == table.src)
            {
                return Err(format!(
                    "duplicate \"charset_map\" between \"{}\" and \"{}\"",
                    table.src, table.dst
                ));
            }
        }
        self.tables.push(table);
        Ok(())
    }

    /// The table converting `src` to `dst` (`charsets[source].tables[dest]`).
    pub fn table(&self, src: &str, dst: &str) -> Option<&CharsetMap> {
        self.tables
            .iter()
            .find(|table| table.src == src && table.dst == dst)
    }

    /// The table converting `dst` back to `src` (a reversed map is used for `to_utf8`).
    pub fn reverse(&self, src: &str, dst: &str) -> Option<&CharsetMap> {
        self.tables
            .iter()
            .find(|table| table.src == dst && table.dst == src)
    }
}

/// `ngx_http_get_charset`: is this a charset name the module knows?
///
/// nginx only knows the charsets `charset_map` registered plus `utf-8`/`utf8`; the common
/// single-byte and CJK names are accepted here so a configuration written for a stock build
/// loads. A name without a map only changes the declared charset.
pub fn is_known_charset(name: &str) -> bool {
    const KNOWN: &[&str] = &[
        "utf-8", "utf8", "koi8-r", "koi8-u", "koi8-ru", "windows-1250", "windows-1251",
        "windows-1252", "windows-1253", "windows-1254", "windows-1255", "windows-1256",
        "windows-1257", "windows-1258", "windows-874", "iso-8859-1", "iso-8859-2",
        "iso-8859-3", "iso-8859-4", "iso-8859-5", "iso-8859-6", "iso-8859-7", "iso-8859-8",
        "iso-8859-9", "iso-8859-10", "iso-8859-13", "iso-8859-14", "iso-8859-15",
        "iso-8859-16", "cp1251", "cp866", "iso-8859-5", "macintosh", "gbk", "gb2312",
        "gb18030", "big5", "shift_jis", "euc-jp", "euc-kr", "latin1", "us-ascii", "ascii",
    ];
    KNOWN.iter().any(|known| known.eq_ignore_ascii_case(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_types_include_text_html() {
        let conf = CharsetConf::default();
        assert!(conf.handles_type("text/html; charset=gbk"));
        assert!(conf.handles_type("application/javascript"));
        assert!(!conf.handles_type("image/png"));
    }

    #[test]
    fn charset_pairs_are_unique() {
        let mut charsets = Charsets::default();
        let table = CharsetMap::identity("gbk", "utf-8");
        charsets.insert(table).unwrap();
        assert!(charsets.table("gbk", "utf-8").is_some());
        // The reverse direction counts as a duplicate.
        assert!(charsets.insert(CharsetMap::identity("utf-8", "gbk")).is_err());
        // `reverse` looks up the same stored pair from the other side (`to_utf8`).
        assert!(charsets.reverse("utf-8", "gbk").is_some());
    }
}
