//! The two nginx hashes the stream modules need.
//!
//! * `ngx_crc32_long` / `ngx_crc32_short` (`ngx_crc32.c`) — `hash` consistent hashing and the
//!   `limit_conn` node hash;
//! * `ngx_hash_key` / `ngx_hash_key_lc` (`ngx_hash.c`) — the `map` lookup key.
//!
//! Both are plain table-folding routines; reproducing them exactly matters because a
//! `hash ... consistent` upstream must keep assigning a key to the same peer as nginx, and
//! because the log output of `$upstream_addr` after a rehash must match.

/// `ngx_crc32_table256`, generated from the reflected polynomial `0xedb88320`.
fn table() -> &'static [u32; 256] {
    static TABLE: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = [0_u32; 256];
        for (index, slot) in table.iter_mut().enumerate() {
            let mut crc = index as u32;
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
            }
            *slot = crc;
        }
        table
    })
}

/// `ngx_crc32_update`: fold `data` into a running crc.
pub fn crc32_update(crc: u32, data: &[u8]) -> u32 {
    let lookup = table();
    let mut crc = crc;
    for byte in data {
        crc = lookup[((crc ^ u32::from(*byte)) & 0xff) as usize] ^ (crc >> 8);
    }
    crc
}

/// `ngx_crc32_final`: the complemented result.
pub fn crc32_final(crc: u32) -> u32 {
    crc ^ 0xffff_ffff
}

/// `ngx_crc32_short`: crc of a short string (init `0xffffffff`, then finalize).
pub fn crc32_short(data: &[u8]) -> u32 {
    crc32_final(crc32_update(0xffff_ffff, data))
}

/// `ngx_crc32_long`, identical to [`crc32_short`] in nginx for inputs of any length
/// (the C code only differs in which table is preloaded).
pub fn crc32_long(data: &[u8]) -> u32 {
    crc32_short(data)
}

/// `ngx_hash_key` (case sensitive): `key*33 + ch`.
pub fn hash_key(data: &[u8]) -> u32 {
    let mut key: u32 = 0;
    for byte in data {
        key = key.wrapping_mul(33).wrapping_add(u32::from(*byte));
    }
    key
}

/// `ngx_hash_strlow` + `ngx_hash_key_lc`: case-insensitive key, and the lowered bytes.
pub fn hash_key_lc(data: &[u8]) -> (u32, Vec<u8>) {
    let lowered: Vec<u8> = data.iter().map(u8::to_ascii_lowercase).collect();
    (hash_key(&lowered), lowered)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_the_reference_vector() {
        // The standard "123456789" check value.
        assert_eq!(crc32_long(b"123456789"), 0xcbf4_3926);
    }

    #[test]
    fn keys_fold_by_33() {
        assert_eq!(hash_key(b""), 0);
        assert_eq!(hash_key(b"a"), 97);
        assert_eq!(hash_key(b"ab"), 97 * 33 + 98);
        let (key, lowered) = hash_key_lc(b"AB");
        assert_eq!(lowered, b"ab");
        assert_eq!(key, hash_key(b"ab"));
    }
}
