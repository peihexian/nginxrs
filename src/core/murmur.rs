//! `ngx_murmur_hash2`: the small non-cryptographic hash nginx uses for consistent hashing
//! (`split_clients`, `hash … consistent`).
//!
//! Nginx source: `c/nginx/src/core/ngx_murmurhash.c`. The byte stream, the magic constant and
//! the final avalanche are reproduced exactly, so a key lands in the same bucket as it does in
//! the C server and a configuration can be moved between the two without reshuffling traffic.

/// `ngx_murmur_hash2(data, len)`.
pub fn murmur2(data: &[u8]) -> u32 {
    const SEED: u32 = 0x5bd1_e995;

    let mut h: u32 = data.len() as u32;
    // The four-byte word is assembled byte by byte below, exactly like the C loop, so
    // `chunks_exact` is the reader that mirrors `ngx_murmurhash.c`.
    #[allow(clippy::chunks_exact_to_as_chunks)]
    let mut chunks = data.chunks_exact(4);
    for chunk in &mut chunks {
        let mut k = u32::from(chunk[0]);
        k |= u32::from(chunk[1]) << 8;
        k |= u32::from(chunk[2]) << 16;
        k |= u32::from(chunk[3]) << 24;

        k = k.wrapping_mul(SEED);
        k ^= k >> 24;
        k = k.wrapping_mul(SEED);

        h = h.wrapping_mul(SEED);
        h ^= k;
    }

    // The trailing 1..3 bytes, folded in the order nginx's `switch` uses.
    let tail = chunks.remainder();
    match tail.len() {
        3 => {
            h ^= u32::from(tail[2]) << 16;
            h ^= u32::from(tail[1]) << 8;
            h ^= u32::from(tail[0]);
            h = h.wrapping_mul(SEED);
        }
        2 => {
            h ^= u32::from(tail[1]) << 8;
            h ^= u32::from(tail[0]);
            h = h.wrapping_mul(SEED);
        }
        1 => {
            h ^= u32::from(tail[0]);
            h = h.wrapping_mul(SEED);
        }
        _ => {}
    }

    h ^= h >> 13;
    h = h.wrapping_mul(SEED);
    h ^= h >> 15;

    h
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reference values produced by compiling `ngx_murmurhash.c` verbatim and running it over
    /// these inputs, so the Rust port is pinned to the C result rather than to itself.
    #[test]
    fn matches_the_c_implementation() {
        // Empty input: `h = 0 ^ 0`, no rounds, only the final avalanche.
        assert_eq!(murmur2(b""), 0x0000_0000);
        // One, two and three trailing bytes exercise each `switch` arm.
        assert_eq!(murmur2(b"a"), 0x9268_5f5e);
        assert_eq!(murmur2(b"ab"), 0x1aa1_4063);
        assert_eq!(murmur2(b"abc"), 0x1357_7c9b);
        // Full words plus a remainder.
        assert_eq!(murmur2(b"abcd"), 0x2687_3021);
        assert_eq!(murmur2(b"abcdefg"), 0xf9a1_cef3);
    }

    #[test]
    fn is_stable_for_awkward_inputs() {
        // Binary-ish keys (the `$binary_remote_addr` case) must not panic and must be stable.
        let key = [0_u8, 255, 0, 128, 7];
        assert_eq!(murmur2(&key), murmur2(&key));
        assert_ne!(murmur2(&key), murmur2(&[7_u8, 128, 0, 255, 0]));
    }
}
