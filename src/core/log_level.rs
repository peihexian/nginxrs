//! `limit_req_log_level` / `limit_conn_log_level`: the severity a limit reports its rejections
//! with.
//!
//! Both modules carry an `ngx_uint_t log_level` in their location configuration
//! (`ngx_http_limit_req_merge_loc_conf` / `ngx_http_limit_conn_merge_loc_conf`) that defaults
//! to `NGX_LOG_ERR` and is only used when the limit actually rejects a request.

/// One nginx log level (`ngx_log.h`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Info,
    Notice,
    Warn,
    /// The `limit_*_log_level` default (`NGX_LOG_ERR`).
    #[default]
    Error,
}

impl LogLevel {
    /// Parse the value of `limit_*_log_level` (`info`, `notice`, `warn`, `error`).
    ///
    /// `error` is the default (`NGX_LOG_ERR`), matching `ngx_conf_merge_uint_value(conf->log_level,
    /// prev->log_level, NGX_LOG_ERR)` when the directive is absent, and the merge follows the
    /// parent when the child did not set one.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "info" => Some(Self::Info),
            "notice" => Some(Self::Notice),
            "warn" => Some(Self::Warn),
            "error" => Some(Self::Error),
            _ => None,
        }
    }

    /// The `log` crate level a rejection is reported with.
    pub fn as_log_filter(self) -> log::LevelFilter {
        match self {
            Self::Info => log::LevelFilter::Info,
            Self::Notice | Self::Warn => log::LevelFilter::Warn,
            Self::Error => log::LevelFilter::Error,
        }
    }

    /// Emit one rejection message at this level.
    pub fn log(self, message: &str) {
        match self {
            Self::Info => log::info!("{message}"),
            Self::Notice => log::info!("{message}"),
            Self::Warn => log::warn!("{message}"),
            Self::Error => log::error!("{message}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_documented_level_parses() {
        for (value, expected) in [
            ("info", LogLevel::Info),
            ("notice", LogLevel::Notice),
            ("warn", LogLevel::Warn),
            ("error", LogLevel::Error),
        ] {
            assert_eq!(LogLevel::parse(value), Some(expected), "{value}");
        }
        assert_eq!(LogLevel::parse("debug"), None);
        assert_eq!(LogLevel::parse("warn"), Some(LogLevel::Warn));
    }

    #[test]
    fn the_default_is_error() {
        assert_eq!(LogLevel::default(), LogLevel::Error);
    }
}
