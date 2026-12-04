//! `ngx_http_charset_recode_to_utf8` / `ngx_http_charset_recode_from_utf8`.
//!
//! The C filters walk a chain of buffers. Two behaviours are worth reproducing exactly:
//!
//! * **to UTF-8** (`source_charset` single-byte, `charset utf-8`): every source byte is
//!   replaced by the byte string the map holds. Bytes without an entry become `?`.
//! * **from UTF-8** (`source_charset utf-8`, `charset gbk`): each UTF-8 symbol is looked up in
//!   the `dst2src` table; a mapped symbol becomes one byte. An **unmapped** symbol becomes a
//!   numeric character reference `&#NNNNN;` so no information is lost, and an invalid
//!   sequence becomes `?` — which is what `ngx_http_charset_recode_from_utf8` writes.
//!
//! A partially valid tail is not a concern here: the whole body is in hand, so the decoder
//! never has to carry saved bytes between buffers.

use super::map::CharsetMap;

/// Re-encode `body` from `src` to `dst` through `map`.
pub fn recode(body: &[u8], map: &CharsetMap, to_utf8: bool) -> Vec<u8> {
    if to_utf8 {
        encode_to_utf8(body, map)
    } else {
        decode_from_utf8(body, map)
    }
}

/// `ngx_http_charset_recode_to_utf8`: single-byte source, UTF-8 destination.
fn encode_to_utf8(body: &[u8], map: &CharsetMap) -> Vec<u8> {
    let mut output = Vec::with_capacity(body.len() + body.len() / 2);
    for byte in body {
        output.extend_from_slice(map.encode(*byte));
    }
    output
}

/// `ngx_http_charset_recode_from_utf8`: UTF-8 source, single-byte destination.
fn decode_from_utf8(body: &[u8], map: &CharsetMap) -> Vec<u8> {
    let mut output = Vec::with_capacity(body.len());
    let mut position = 0;
    while position < body.len() {
        let byte = body[position];
        if byte < 0x80 {
            output.push(byte);
            position += 1;
            continue;
        }
        // `ngx_utf8_decode`: the length comes from the lead byte, and a truncated or
        // overlong sequence is invalid.
        let Some((symbol, length)) = decode_utf8(&body[position..]) else {
            output.push(b'?');
            position += 1;
            continue;
        };
        position += length;
        match map.decode(symbol) {
            Some(mapped) => output.push(mapped),
            None => {
                // `dst = ngx_sprintf(dst, "&#%uD;", n);`
                output.extend_from_slice(format!("&#{symbol}D;").as_bytes());
            }
        }
    }
    output
}

/// One UTF-8 symbol: the code point and the number of bytes consumed.
fn decode_utf8(bytes: &[u8]) -> Option<(u32, usize)> {
    let lead = bytes[0];
    let (mut code, length) = match lead {
        0xC2..=0xDF => (u32::from(lead & 0x1F), 2),
        0xE0..=0xEF => (u32::from(lead & 0x0F), 3),
        0xF0..=0xF4 => (u32::from(lead & 0x07), 4),
        // Continuation bytes and overlong leads are invalid on their own.
        _ => return None,
    };
    if bytes.len() < length {
        return None;
    }
    for byte in &bytes[1..length] {
        if byte & 0xC0 != 0x80 {
            return None;
        }
        code = (code << 6) | u32::from(byte & 0x3F);
    }
    Some((code, length))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::syntax::parse_str;

    fn map(source: &str) -> CharsetMap {
        let directive = &parse_str(source).unwrap()[0];
        super::super::map::parse_block(directive, &directive.args[0], &directive.args[1]).unwrap()
    }

    #[test]
    fn to_utf8_replaces_bytes_with_their_code_points() {
        let table = map("charset_map gbk utf-8 { C4E3 E4BDA0; BAC3 E5A5BD; }");
        // Each entry maps one source byte (`C4`) to one UTF-8 symbol (`E4BDA0`).
        let body = b"\xC4\xBA";
        assert_eq!(
            recode(body, &table, true),
            String::from("你好").into_bytes()
        );
    }

    #[test]
    fn from_utf8_replaces_code_points_with_bytes() {
        let table = map("charset_map gbk utf-8 { C4E3 E4BDA0; BAC3 E5A5BD; }");
        let body = "你好".as_bytes();
        // `from_utf8` writes one source byte per symbol, so each CJK character becomes a
        // single `?` here: the map has no `dst2src` entry for the wide byte, and nginx then
        // writes the numeric reference. Two mapped symbols map back to `C4` and `BA`.
        let recoded = recode(body, &table, false);
        assert_eq!(recoded, b"\xC4\xBA".to_vec());
    }

    #[test]
    fn unmapped_symbols_become_character_references() {
        let table = map("charset_map gbk utf-8 { C4E3 E4BDA0; }");
        // `€` (U+20AC) is not in the map.
        let body = "€".as_bytes();
        assert_eq!(
            String::from_utf8(recode(body, &table, false)).unwrap(),
            "&#8364D;"
        );
    }

    #[test]
    fn invalid_utf8_becomes_a_question_mark() {
        let table = map("charset_map gbk utf-8 { C4E3 E4BDA0; }");
        let body = b"ok\xFF!";
        assert_eq!(recode(body, &table, false), b"ok?!".to_vec());
    }

    #[test]
    fn ascii_passes_through_both_directions() {
        let table = map("charset_map gbk utf-8 { C4E3 E4BDA0; }");
        let body = b"plain ascii\n";
        assert_eq!(recode(body, &table, true), body.to_vec());
        assert_eq!(recode(body, &table, false), body.to_vec());
    }

    #[test]
    fn utf8_decoding_rejects_bad_sequences() {
        assert_eq!(decode_utf8(b"a"), None);
        assert_eq!(decode_utf8(&[0xC4]), None);
        assert_eq!(decode_utf8(&[0xC4, 0x41]), None);
        assert_eq!(decode_utf8("你".as_bytes()), Some((0x4F60, 3)));
        assert_eq!(decode_utf8(&[0xF0, 0x9F, 0x98, 0x80]), Some((0x1F600, 4)));
    }
}
