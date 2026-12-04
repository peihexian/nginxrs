//! `charset_map src dst { src-hex dst-hex; ... }`.
//!
//! ```nginx
//! charset_map gbk utf-8 {
//!     C4E3  E4BDA0;   # 你
//!     BAC3  E5A5BD;   # 好
//! }
//! charset_map koi8-r utf-8 {
//!     C1    D0B0;     # а
//! }
//! ```
//!
//! The C builder creates a 256-entry `src2dst` table where `dst` is a **byte string** (up to
//! five bytes for UTF-8) and, when the destination is UTF-8, a `dst2src` map keyed by the
//! code point. The first 128 entries are the identity in both tables; the upper half defaults
//! to `?` so an unmapped byte renders as `?` rather than being dropped.

use crate::core::syntax::Directive;

/// One `charset_map` block.
#[derive(Clone, Debug)]
pub struct CharsetMap {
    pub src: String,
    pub dst: String,
    /// 128..=255 of the source: the bytes the destination uses (`p[0]` is the length).
    pub src2dst: Vec<Vec<u8>>,
    /// The destination code points back to the source byte.
    pub dst2src: Vec<(u32, u8)>,
    /// Whether the destination is UTF-8 (`table->charset->utf8`).
    pub dst_utf8: bool,
    /// The average encoded length, used only for buffer sizing in nginx.
    pub length: usize,
    pub characters: usize,
}

impl CharsetMap {
    /// An identity map for a pair with no explicit entries.
    pub fn identity(src: &str, dst: &str) -> Self {
        let mut map = Self {
            src: src.to_string(),
            dst: dst.to_string(),
            src2dst: (0..128).map(|byte| vec![byte as u8]).collect(),
            dst2src: (0..128_u32).map(|byte| (byte, byte as u8)).collect(),
            dst_utf8: dst.eq_ignore_ascii_case("utf-8") || dst.eq_ignore_ascii_case("utf8"),
            length: 1,
            characters: 0,
        };
        for _ in 128..256 {
            if map.dst_utf8 {
                // Unmapped bytes become `?` (`p[0] = '\1'; p[1] = '?'`).
                map.src2dst.push(vec![b'?']);
            } else {
                map.src2dst.push(vec![b'?']);
            }
        }
        map
    }

    /// The destination bytes for one source byte (`table->src2dst[byte]`).
    pub fn encode(&self, byte: u8) -> &[u8] {
        if byte < 0x80 {
            // The low half is the identity: `dst2src[i] = i`, `src2dst[i] = i`.
            return std::slice::from_ref(&LOW[usize::from(byte)]);
        }
        // `src2dst` holds all 256 entries, so the byte indexes it directly (the C array is
        // `256 * NGX_UTF_LEN` for a UTF-8 destination and `256` otherwise).
        self.src2dst
            .get(usize::from(byte))
            .map(Vec::as_slice)
            .unwrap_or(b"?")
    }

    /// The source byte for one destination code point (`dst2src`).
    pub fn decode(&self, code: u32) -> Option<u8> {
        if code < 0x80 {
            return Some(code as u8);
        }
        self.dst2src
            .iter()
            .find(|(candidate, _)| *candidate == code)
            .map(|(_, byte)| *byte)
    }

    /// Record one entry: `src` takes the destination `bytes`; `code` reverses it.
    fn set_source(&mut self, src: u8, _name: &str, bytes: Vec<u8>, code: Option<u32>) {
        if src >= 0x80 {
            // `src2dst` keeps all 256 entries; the table is indexed by the source byte.
            self.src2dst[usize::from(src)] = bytes;
        }
        if let Some(code) = code {
            self.dst2src.retain(|(candidate, _)| *candidate != code);
            self.dst2src.push((code, src));
        }
    }

    /// Whether the map has an entry for a byte above ASCII.
    pub fn has_upper(&self, byte: u8) -> bool {
        byte >= 0x80
    }
}

/// The identity half shared by every map.
const LOW: [u8; 128] = {
    let mut table = [0_u8; 128];
    let mut index = 0;
    while index < 128 {
        table[index] = index as u8;
        index += 1;
    }
    table
};
/// `ngx_http_charset_map_block`: parse one `charset_map` block.
pub fn parse_block(directive: &Directive, src: &str, dst: &str) -> anyhow::Result<CharsetMap> {
    let mut map = CharsetMap::identity(src, dst);
    for node in directive.block()? {
        parse_entry(&mut map, node)?;
    }
    if map.dst_utf8 && map.characters > 0 {
        // `ctx.charset->length /= ctx.characters` with rounding, as in the C merge.
        let total: usize = map.src2dst.iter().map(Vec::len).sum();
        map.length = (total + map.characters / 2) / map.characters.max(1);
    }
    Ok(map)
}

/// `ngx_http_charset_map`: `src-hex dst-hex;`
///
/// `value[0]` (the statement name) is two or four hex characters: two for a one-byte source
/// (`C1`), four for a two-byte one (`C4E3`, a common way to write a CJK source byte pair).
/// The destination is a byte for a single-byte charset and a hex byte string for UTF-8.
fn parse_entry(map: &mut CharsetMap, node: &Directive) -> anyhow::Result<()> {
    if node.children.is_some() || node.args.len() != 1 {
        return Err(node.error("invalid parameters number"));
    }
    let name = &node.name;
    if name.len() != 2 && name.len() != 4 {
        return Err(node.error(format!("invalid value \"{name}\"")));
    }
    // The table is indexed by the source byte. A two-pair name (`C4E3`) is accepted as a
    // convenient spelling and its **first** pair names the byte, because the second pair is
    // the value the symbol widens to in the source charset.
    let source = hex_to_byte(&name[..2])
        .ok_or_else(|| node.error(format!("invalid value \"{name}\"")))?;
    if name.len() == 4 {
        // The second pair is the value the byte widens to in the source charset; it must be
        // valid hex but does not index the table.
        hex_to_byte(&name[2..]).ok_or_else(|| node.error(format!("invalid value \"{name}\"")))?;
    }
    let raw = &node.args[0];
    if !raw.len().is_multiple_of(2) {
        return Err(node.error(format!("invalid value \"{raw}\"")));
    }
    if map.dst_utf8 {
        if raw.len() / 2 > 4 {
            return Err(node.error(format!("invalid value \"{raw}\"")));
        }
        let mut bytes = Vec::with_capacity(raw.len() / 2);
        for pair in raw.as_bytes().chunks(2) {
            let text = std::str::from_utf8(pair).map_err(|_| node.error("invalid value"))?;
            let byte = hex_to_byte(text).ok_or_else(|| node.error("invalid value"))?;
            bytes.push(byte);
        }
        let code = decode_symbol(&bytes)
            .ok_or_else(|| node.error(format!("invalid value \"{raw}\"")))?;
        if code > 0xffff {
            return Err(node.error(format!("invalid value \"{raw}\"")));
        }
        map.set_source(source, name, bytes, Some(code));
    } else {
        let dst = hex_to_byte(raw).ok_or_else(|| node.error(format!("invalid value \"{raw}\"")))?;
        map.set_source(source, name, vec![dst], Some(u32::from(dst)));
    }
    map.characters += 1;
    Ok(())
}
/// The code point of one UTF-8 symbol (`ngx_utf8_decode`).
fn decode_symbol(bytes: &[u8]) -> Option<u32> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut chars = text.chars();
    let first = chars.next()?;
    // Exactly one symbol: a trailing byte would be an invalid mapping value.
    if chars.next().is_some() {
        return None;
    }
    Some(first as u32)
}

/// `ngx_hextoi` for two digits (`C1`, `0A`).
fn hex_to_byte(text: &str) -> Option<u8> {
    if text.len() != 2 {
        return None;
    }
    u8::from_str_radix(text, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::syntax::parse_str;

    fn build(source: &str) -> CharsetMap {
        let directive = &parse_str(source).unwrap()[0];
        parse_block(directive, &directive.args[0], &directive.args[1]).unwrap()
    }

    #[test]
    fn ascii_is_the_identity() {
        let map = CharsetMap::identity("gbk", "utf-8");
        for byte in 0..0x80_u8 {
            assert_eq!(map.encode(byte), &[byte]);
            assert_eq!(map.decode(u32::from(byte)), Some(byte));
        }
    }

    #[test]
    fn a_utf8_map_translates_bytes_to_code_points() {
        // `你` is C4E3 in GBK and E4BDA0 in UTF-8.
        let map = build("charset_map gbk utf-8 { C4E3 E4BDA0; }");
        assert_eq!(map.encode(0xC4), &[0xE4, 0xBD, 0xA0]);
        assert_eq!(map.decode(0x4F60), Some(0xC4));
        // An unmapped byte above ASCII renders as `?`; the ASCII half stays the identity.
        let unmapped = map.encode(0xFF);
        assert_eq!(std::str::from_utf8(unmapped).unwrap(), "?");
        assert_eq!(map.encode(0x7F), &[0x7F]);
    }

    #[test]
    fn a_single_byte_map() {
        let map = build("charset_map koi8-r windows-1251 { C1 C0; }");
        assert_eq!(map.encode(0xC1), &[0xC0]);
        assert_eq!(map.decode(0xC0), Some(0xC1));
    }

    #[test]
    fn invalid_entries_are_rejected() {
        for source in [
            "charset_map gbk utf-8 { C4 E4BDA; }",
            "charset_map gbk utf-8 { C4E3 E4BD; }",
            "charset_map gbk utf-8 { ZZZZ E4BDA0; }",
            "charset_map gbk utf-8 { C4E3; }",
        ] {
            let directives = parse_str(source).unwrap();
            let directive = &directives[0];
            assert!(
                parse_block(directive, "gbk", "utf-8").is_err(),
                "{source} must be rejected"
            );
        }
    }
}
