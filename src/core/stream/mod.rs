//! Building blocks shared by the `ngx_stream_*` modules.
//!
//! A stream session is much smaller than an HTTP request: there is no request line and no
//! headers, only a connection, an optional peer (the upstream) and a mutable table of
//! variables. Nginx keeps that table in `s->variables` and indexes it by variable index; the
//! structures here reproduce the same model:
//!
//! | nginx | here |
//! |---|---|
//! | `ngx_stream_session_t` | [`Session`] |
//! | `ngx_stream_variable_value_t` | [`Value`] |
//! | `ngx_stream_get_indexed_variable` / `ngx_stream_get_variable` | [`Session::variable_index`] / [`Session::variable`] |
//! | `ngx_stream_complex_value` (`$name` scripts) | [`ComplexValue`] |
//! | `ngx_stream_upstream_state_t` | [`UpstreamState`] |
//!
//! The variable table hands out indices while the configuration is compiled
//! (`ngx_stream_get_variable_index`), so a compiled [`ComplexValue`] refers to a slot rather
//! than to a name. Modules register providers with [`Variables::add_provider`]; the providers
//! are borrowed for the life of the process, which keeps evaluation free of locking.

pub mod msec;
pub mod script;
pub mod session;
pub mod variables;

pub use msec::{Msec, now_msec, render_msec};
pub use script::{ComplexValue, ValueVariable};
pub use session::{
    Endpoint, ListenerProtocol, PeerState, PrereadFacts, ProxyProtocol, Session, SessionContext,
    SessionOutcome, StreamError, TlsFacts, UpstreamState, now_epoch_msec, now_sec, read_exact,
    read_until_eof, shutdown_write, timeout_after,
};
pub use variables::{Provider, Value, VariableEntry, Variables};
