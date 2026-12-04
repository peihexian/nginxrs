//! `ngx_atofp`: fixed-point decimal parsing, the routine nginx uses for percentages
//! (`split_clients` parts, `limit_req … rate=10r/s`-style ratios).
//!
//! Nginx source: `c/nginx/src/core/ngx_string.c`. The C version keeps at most `precision`
//! fractional digits, rounds the last kept digit half-up on the following digit, and returns
//! `NGX_ERROR` when the value would overflow `ngx_int_t`. [`atofp`] reproduces that contract
//! with `u64` arithmetic, which covers every percentage nginx accepts.

/// Parse `value` as a decimal with `precision` fractional digits.
///
/// Returns `None` for a malformed value (empty, non-digit characters, more than `precision`
/// fractional digits where nginx would truncate differently, or overflow).
pub fn atofp(value: &str, precision: u32) -> Option<u64> {
    if value.is_empty() {
        return None;
    }
    let mut parts = value.splitn(2, '.');
    let integer_text = parts.next().unwrap_or_default();
    let fraction_text = parts.next();

    let integer: u64 = if integer_text.is_empty() {
        // `.5` is valid for nginx (`ngx_atofp` accepts an empty integer part).
        0
    } else {
        integer_text.parse().ok()?
    };
    let mut scaled = integer
        .checked_mul(10_u64.checked_pow(precision)?)?
        .min(u64::MAX / 2);

    if let Some(fraction) = fraction_text {
        let mut digits = fraction.chars();
        // Take `precision` digits, stopping early on a non-digit.
        let mut index = 0;
        let mut next_digit: Option<u32> = None;
        let mut value = 0_u64;
        while index < precision as usize {
            match digits.next() {
                Some(ch) if ch.is_ascii_digit() => {
                    value = value * 10 + u64::from(ch.to_digit(10)?);
                    index += 1;
                }
                Some(_) => return None,
                None => break,
            }
        }
        // `ngx_atofp` looks at the first digit that does not fit.
        if let Some(ch) = digits.next() {
            if !ch.is_ascii_digit() {
                return None;
            }
            next_digit = ch.to_digit(10);
        }
        // Pad the missing fractional digits so `12.5` with precision 2 becomes `1250`.
        for _ in index..precision as usize {
            value *= 10;
        }
        if let Some(digit) = next_digit
            && digit >= 5
        {
            value = value.checked_add(1)?;
        }
        scaled = scaled.checked_add(value)?;
    }
    Some(scaled)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_percentages() {
        assert_eq!(atofp("50%".trim_end_matches('%'), 2), Some(5000));
        assert_eq!(atofp("50", 2), Some(5000));
        assert_eq!(atofp("12.5", 2), Some(1250));
        assert_eq!(atofp("12.34", 2), Some(1234));
        assert_eq!(atofp("0.01", 2), Some(1));
        assert_eq!(atofp("100", 2), Some(10_000));
    }

    #[test]
    fn rounds_the_first_dropped_digit() {
        // nginx rounds half up on the digit following `precision`.
        assert_eq!(atofp("12.345", 2), Some(1235));
        assert_eq!(atofp("12.344", 2), Some(1234));
    }

    #[test]
    fn rejects_malformed_values() {
        assert_eq!(atofp("", 2), None);
        assert_eq!(atofp("abc", 2), None);
        assert_eq!(atofp("1x", 2), None);
        assert_eq!(atofp("1.2.3", 2), None);
    }
}
