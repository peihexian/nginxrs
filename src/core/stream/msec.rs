//! Millisecond clock with the same representation Nginx uses.
//!
//! Nginx keeps `ngx_current_msec` and fills `-1` into a timing field that was never set
//! (`ngx_stream_upstream_state_t.connect_time = (ngx_msec_t) -1`). The log variables then
//! print `-` for that value. [`Msec`] keeps the distinction explicit instead of overloading
//! an unsigned integer: `None` is `(ngx_msec_t) -1`.

use std::sync::OnceLock;
use std::time::Instant;

/// Nginx's `ngx_msec_t` where `-1` means "not measured".
pub type Msec = Option<u64>;

/// Process start, used to turn [`Instant`] values into the number Nginx's `ngx_current_msec`
/// would hold.
fn origin() -> &'static Instant {
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    ORIGIN.get_or_init(Instant::now)
}

/// `ngx_current_msec`: milliseconds since the process started.
pub fn now_msec() -> u64 {
    origin().elapsed().as_millis() as u64
}

/// Milliseconds elapsed between two `ngx_current_msec` values, never negative.
pub fn elapsed_msec(start: u64, end: u64) -> u64 {
    end.saturating_sub(start)
}

/// `ngx_stream_upstream_response_time_avg`: exponential moving average (95% old, 5% new)
/// with rounding, used by `least_time`.
pub fn response_time_avg(current: &mut Msec, value: Msec) -> Msec {
    let value = value?;
    *current = match *current {
        Some(previous) => Some((0.5 + (value as f64) * 0.05 + (previous as f64) * 0.95) as u64),
        None => Some(value),
    };
    *current
}

/// Render a duration the way `ngx_stream_upstream_response_time_variable` does:
/// `seconds.milliseconds` with exactly three fractional digits, or `-` when unmeasured.
pub fn render_msec(value: Msec) -> String {
    match value {
        None => "-".to_string(),
        Some(ms) => format!("{}.{:03}", ms / 1000, ms % 1000),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_time_is_seconds_with_three_decimals() {
        assert_eq!(render_msec(None), "-");
        assert_eq!(render_msec(Some(0)), "0.000");
        assert_eq!(render_msec(Some(1_234)), "1.234");
        assert_eq!(render_msec(Some(60_000)), "60.000");
    }

    #[test]
    fn clock_is_monotonic() {
        let first = now_msec();
        let second = now_msec();
        assert!(second >= first);
    }
}
