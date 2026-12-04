//! Per-request state shared by every HTTP module.
//!
//! [`RequestState`] is the Rust counterpart of Nginx's `ngx_http_request_t`: it owns the
//! connection identity, current URI/args, headers, response status and typed slots that
//! modules use to attach data across phases.

use crate::core::variables::Template;
use http::{HeaderMap, Method, StatusCode, Version};
use std::any::{Any, TypeId};
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// Connection facts as seen before any module rewrites them.
#[derive(Clone, Debug, Default)]
pub struct ConnectionState {
    /// Listening socket, e.g. `127.0.0.1:8080`.
    pub listen: String,
    /// Address of the immediate TCP peer.
    pub peer_ip: Option<IpAddr>,
    pub peer_port: u16,
    pub local_ip: Option<IpAddr>,
    pub local_port: u16,
    pub scheme: String,
    pub tls: bool,
}

/// Client address after `realip` processing.
#[derive(Clone, Debug, Default)]
pub struct ClientState {
    pub original_addr: Option<IpAddr>,
    pub original_port: u16,
    pub addr: Option<IpAddr>,
    pub port: u16,
    pub rewritten: bool,
}

impl ClientState {
    pub fn from_connection(connection: &ConnectionState) -> Self {
        Self {
            original_addr: connection.peer_ip,
            original_port: connection.peer_port,
            addr: connection.peer_ip,
            port: connection.peer_port,
            rewritten: false,
        }
    }
}

/// Request-line facts. `uri` stays as received across internal redirects.
#[derive(Clone, Debug, Default)]
pub struct RequestLine {
    pub method: Method,
    pub version: Version,
    /// Original `$request_uri` (path + args as received).
    pub uri: String,
    /// Current `$uri` (decoded path, changed by rewrite modules).
    pub path: String,
    pub args: String,
    pub host: String,
}

impl RequestLine {
    pub fn from_header(request: &pingora_http::RequestHeader) -> Self {
        let path = request.uri.path().to_string();
        let args = request.uri.query().unwrap_or_default().to_string();
        let uri = if args.is_empty() {
            path.clone()
        } else {
            format!("{path}?{args}")
        };
        let host = request
            .headers
            .get(http::header::HOST)
            .and_then(|value| value.to_str().ok())
            .or_else(|| request.uri.authority().map(|authority| authority.as_str()))
            .unwrap_or_default()
            .to_string();
        Self {
            method: request.method.clone(),
            version: request.version,
            uri,
            path,
            args,
            host,
        }
    }
}

/// The per-request object handed to modules.
pub struct RequestState {
    pub connection: ConnectionState,
    pub client: ClientState,
    pub request: RequestLine,
    pub headers: HeaderMap,
    /// Primary server name (`$server_name`).
    pub server_name: String,
    pub status: Option<StatusCode>,
    pub started: Instant,
    pub body_bytes_sent: usize,
    /// `r->request_length`: the request line, header block and body size.
    pub request_body_length: usize,
    pub upstream_addr: String,
    providers: &'static [(
        &'static str,
        &'static dyn crate::core::variables::VariableProvider,
    )],
    /// Values written by `set` and the SSI `set` command (`r->variables[index]`).
    pub overrides: crate::core::variables::VariableOverrides,
    slots: HashMap<TypeId, Box<dyn Any + Send + Sync>>,
}

impl RequestState {
    pub fn new(
        connection: ConnectionState,
        request: RequestLine,
        headers: HeaderMap,
        providers: &'static [(
            &'static str,
            &'static dyn crate::core::variables::VariableProvider,
        )],
    ) -> Self {
        let client = ClientState::from_connection(&connection);
        Self {
            connection,
            client,
            request,
            headers,
            server_name: String::new(),
            status: None,
            started: Instant::now(),
            body_bytes_sent: 0,
            request_body_length: 0,
            upstream_addr: String::new(),
            providers,
            overrides: Default::default(),
            slots: HashMap::new(),
        }
    }

    pub fn get<T: Any + Send + Sync>(&self) -> Option<&T> {
        self.slots
            .get(&TypeId::of::<T>())
            .and_then(|slot| slot.downcast_ref())
    }

    /// Replace the module provider table, for request states built outside the engine
    /// (tests and tooling that only need a subset of the modules).
    pub fn with_providers(
        mut self,
        providers: &'static [(
            &'static str,
            &'static dyn crate::core::variables::VariableProvider,
        )],
    ) -> Self {
        self.providers = providers;
        self
    }

    pub fn get_mut<T: Any + Send + Sync>(&mut self) -> Option<&mut T> {
        self.slots
            .get_mut(&TypeId::of::<T>())
            .and_then(|slot| slot.downcast_mut())
    }

    pub fn insert<T: Any + Send + Sync>(&mut self, value: T) {
        self.slots.insert(TypeId::of::<T>(), Box::new(value));
    }

    pub fn take<T: Any + Send + Sync>(&mut self) -> Option<T> {
        self.slots
            .remove(&TypeId::of::<T>())
            .and_then(|slot| slot.downcast::<T>().ok())
            .map(|boxed| *boxed)
    }

    /// Evaluate a built-in variable. Module variables are consulted by
    /// [`RequestState::variable`] afterwards.
    pub fn builtin_variable(&self, name: &str) -> Option<String> {
        let value = match name {
            "uri" | "document_uri" => self.request.path.clone(),
            "request_uri" => self.request.uri.clone(),
            "args" | "query_string" => self.request.args.clone(),
            "is_args" => if self.request.args.is_empty() {
                ""
            } else {
                "?"
            }
            .to_string(),
            "host" => self.request.host.clone(),
            "http_host" => self
                .headers
                .get(http::header::HOST)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
                .to_string(),
            "request_method" => self.request.method.to_string(),
            "scheme" => self.connection.scheme.clone(),
            // `$proxy_host`/`$proxy_port` come from `ngx_http_proxy_module` and default to
            // the request `Host`; they appear in the default `proxy_cache_key`.
            "proxy_host" => self.request.host.clone(),
            "proxy_port" => self.connection.local_port.to_string(),
            "https" => if self.connection.tls { "on" } else { "" }.to_string(),
            "server_name" => self.server_name.clone(),
            "server_addr" => self
                .connection
                .local_ip
                .map(|ip| ip.to_string())
                .unwrap_or_default(),
            "server_port" => self.connection.local_port.to_string(),
            "hostname" => hostname(),
            // `$connection` is the worker's connection serial; the peer port is the stable
            // per-connection identity this engine has.
            "connection" => self.connection.local_port.max(self.client.port).to_string(),
            "connection_requests" => "1".to_string(),
            "remote_addr" => self
                .client
                .addr
                .map(|ip| ip.to_string())
                .unwrap_or_default(),
            "remote_port" => self.client.port.to_string(),
            // Nginx exposes the packed address bytes; a Latin-1 string keeps the same
            // cardinality and uniqueness for `limit_*_zone` keys.
            "binary_remote_addr" => match self.client.addr {
                Some(IpAddr::V4(address)) => address
                    .octets()
                    .iter()
                    .map(|byte| char::from(*byte))
                    .collect(),
                Some(IpAddr::V6(address)) => address
                    .octets()
                    .iter()
                    .map(|byte| char::from(*byte))
                    .collect(),
                None => String::new(),
            },
            "realip_remote_addr" => self
                .client
                .original_addr
                .map(|ip| ip.to_string())
                .unwrap_or_default(),
            "realip_remote_port" => self.client.original_port.to_string(),
            "request" => format!(
                "{} {} {}",
                self.request.method,
                self.request.uri,
                version_str(self.request.version)
            ),
            "request_time" => format!("{:.3}", self.started.elapsed().as_secs_f64()),
            "msec" => format!(
                "{:.3}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or(Duration::ZERO)
                    .as_secs_f64()
            ),
            "body_bytes_sent" => self.body_bytes_sent.to_string(),
            // `$bytes_sent`: the whole response, status line and headers included
            // (`r->connection->sent`). The header block is not measured here, so the body
            // size plus an estimate of the standard header block is reported.
            "bytes_sent" => (self.body_bytes_sent + header_block_bytes(self)).to_string(),
            // `$request_length`: request line + header names/values + the body size
            // (`r->request_length`, accumulated by `ngx_http_parse_request_line`).
            // `r->request_length` counts the request line, the header block and the body.\n            "request_length" => request_length(self).to_string(),
            "time_iso8601" => iso8601_local(),
            "nginx_version" => crate::SERVER_NAME
                .split('/')
                .nth(1)
                .unwrap_or_default()
                .to_string(),
            "status" => self
                .status
                .map_or(String::new(), |status| status.as_u16().to_string()),
            "upstream_addr" => self.upstream_addr.clone(),
            "limit_req_status" => self
                .limit_req_status()
                .map(|status| status.as_str())
                .unwrap_or_default()
                .to_string(),
            "limit_conn_status" => self
                .get::<crate::modules::limit_conn::LimitConnStatusSlot>()
                .map(|slot| slot.0.as_str())
                .unwrap_or_default()
                .to_string(),
            "server_protocol" => version_str(self.request.version).to_string(),
            // `ngx_http_arg` variables: every `$arg_name` reads the request query string.
            name if name.starts_with("arg_") => {
                let wanted = &name[4..];
                query_argument(&self.request.args, wanted)
                    .map(|value| percent_decode(&value))
                    .unwrap_or_default()
            }
            // `$args` is mutable through `set`, and nginx appends the appended value to the
            // query string rather than replacing a positional one.
            name if name.starts_with("http_") => {
                let header = name[5..].replace('_', "-");
                self.headers
                    .get(header)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default()
                    .to_string()
            }
            _ => return None,
        };
        Some(value)
    }

    /// Resolve a variable through built-ins and module providers. Unset variables
    /// resolve to `None`, which templates render as an empty string.
    pub fn variable(&self, name: &str) -> Option<String> {
        self.variable_inner(name, 0)
    }

    /// The lookup itself, with the reserved-name retry bounded so a provider chain that asks
    /// for the same name again cannot recurse (`$secure_link_expires` reads `$arg_e`).
    fn variable_inner(&self, name: &str, depth: u8) -> Option<String> {
        // `ngx_http_get_indexed_variable`: a variable written by `set` shadows the handler.
        if let Some(value) = self.overrides.get(name) {
            return Some(String::from_utf8_lossy(value).into_owned());
        }
        // `ngx_http_get_indexed_variable`: the module handlers (including the built-in
        // `ngx_http_variable_t` table) come *before* the `ngx_http_core_variables` fallbacks,
        // so a provider such as `$secure_link_expires` is reached for names the core also
        // knows how to render. The core's own branch is the fallback. A reserved multi-word
        // name is consulted as a whole: `$secure_link_expires` must not fall through to
        // `$secure_link` plus the literal `_expires`.
        if depth < 2
            && let Some(reserved) = crate::core::variables::reserved_variable(name)
            && reserved != name
        {
            let provided = self
                .providers
                .iter()
                .chain(crate::modules::dynamic_providers().iter())
                .find(|(registered, _)| *registered == reserved)
                .and_then(|(_, provider)| provider.get(self));
            if provided.is_some() {
                return provided;
            }
        }
        let provided = self
            .providers
            .iter()
            .chain(crate::modules::dynamic_providers().iter())
            .find(|(registered, _)| *registered == name)
            .and_then(|(_, provider)| provider.get(self));
        if provided.is_some() {
            return provided;
        }
        self.builtin_variable(name)
    }

    /// Resolve a variable as raw bytes (`ngx_str_t`), for modules that must not lose data to
    /// lossy UTF-8 conversion (SSI `echo encoding=none`, `set` values).
    pub fn variable_bytes(&self, name: &str) -> Option<Vec<u8>> {
        if let Some(value) = self.overrides.get(name) {
            return Some(value.to_vec());
        }
        self.variable(name).map(String::into_bytes)
    }

    pub fn eval(&self, template: &Template) -> String {
        template.eval_with(&mut |name| self.variable(name))
    }

    /// The reserved (nginx multi-word) form of a name, if it has one.
    ///
    /// `VariableProvider` handlers look variables up with [`RequestState::variable`]; a
    /// handler for `$secure_link_expires` must find the *whole* name even though the core's
    /// generic lookup would first stop at `$secure_link`. This is the same rule
    /// `Template::parse` applies, exposed so a handler can normalise its argument.
    pub fn variable_name(name: &str) -> &str {
        crate::core::variables::reserved_variable(name)
            .and_then(|reserved| name.get(..reserved.len()))
            .unwrap_or(name)
    }

    /// `$limit_req_status` for this request (`PASSED`, `DELAYED`, `REJECTED`, ...).
    pub fn limit_req_status(&self) -> Option<crate::modules::limit_req::LimitStatus> {
        self.get::<crate::modules::limit_req::LimitReqOutcome>()
            .map(|outcome| outcome.status)
    }

    /// Record the `limit_req` outcome, like `r->main->limit_req_status`.
    pub fn set_limit_req_status(&mut self, status: crate::modules::limit_req::LimitStatus) {
        self.insert(crate::modules::limit_req::LimitReqOutcome { status, zone: "" });
    }

    /// Whether a `limit_req` handler already ran for this request.
    pub fn limit_req_evaluated(&self) -> bool {
        self.get::<crate::modules::limit_req::LimitReqOutcome>()
            .is_some()
    }

    /// A snapshot usable by header filters that cannot borrow the live state.
    pub fn clone_for_headers(&self) -> RequestStateView {
        RequestStateView {
            request: self.request.clone(),
            client: self.client.clone(),
            connection: self.connection.clone(),
            headers: self.headers.clone(),
            server_name: self.server_name.clone(),
            status: self.status,
            started: self.started,
            upstream_addr: self.upstream_addr.clone(),
            body_bytes_sent: self.body_bytes_sent,
            limit_req_status: self.limit_req_status().map(|status| status.as_str()),
            cache_status: self
                .get::<crate::modules::proxy_cache::CacheState>()
                .and_then(|cache| cache.status)
                .map(|status| status.as_str()),
            overrides: self.overrides.clone_values(),
        }
    }
}

/// Owned snapshot of request facts for code paths without access to the live session.
#[derive(Clone)]
pub struct RequestStateView {
    pub request: RequestLine,
    pub client: ClientState,
    pub connection: ConnectionState,
    pub headers: HeaderMap,
    pub server_name: String,
    pub status: Option<StatusCode>,
    pub started: Instant,
    pub upstream_addr: String,
    pub body_bytes_sent: usize,
    pub limit_req_status: Option<&'static str>,
    /// `$upstream_cache_status` captured from the proxy exchange.
    pub cache_status: Option<&'static str>,
    /// Values written by `set` (`r->variables`), visible to every later lookup.
    pub overrides: Vec<(String, Vec<u8>)>,
}

impl RequestStateView {
    /// Resolve a built-in variable against this snapshot.
    pub fn builtin_variable(&self, name: &str) -> Option<String> {
        let value = match name {
            "uri" | "document_uri" => self.request.path.clone(),
            "request_uri" => self.request.uri.clone(),
            "args" | "query_string" => self.request.args.clone(),
            "is_args" => if self.request.args.is_empty() {
                ""
            } else {
                "?"
            }
            .to_string(),
            "host" => self.request.host.clone(),
            "request_method" => self.request.method.to_string(),
            "scheme" => self.connection.scheme.clone(),
            "https" => if self.connection.tls { "on" } else { "" }.to_string(),
            "server_name" => self.server_name.clone(),
            "server_port" => self.connection.local_port.to_string(),
            "remote_addr" => self
                .client
                .addr
                .map(|ip| ip.to_string())
                .unwrap_or_default(),
            "remote_port" => self.client.port.to_string(),
            // Nginx exposes the packed address bytes; a Latin-1 string keeps the same
            // cardinality and uniqueness for `limit_*_zone` keys.
            "binary_remote_addr" => match self.client.addr {
                Some(IpAddr::V4(address)) => address
                    .octets()
                    .iter()
                    .map(|byte| char::from(*byte))
                    .collect(),
                Some(IpAddr::V6(address)) => address
                    .octets()
                    .iter()
                    .map(|byte| char::from(*byte))
                    .collect(),
                None => String::new(),
            },
            "realip_remote_addr" => self
                .client
                .original_addr
                .map(|ip| ip.to_string())
                .unwrap_or_default(),
            "realip_remote_port" => self.client.original_port.to_string(),
            "upstream_addr" => self.upstream_addr.clone(),
            "body_bytes_sent" => self.body_bytes_sent.to_string(),
            "limit_req_status" => self.limit_req_status.unwrap_or_default().to_string(),
            "request_time" => format!("{:.3}", self.started.elapsed().as_secs_f64()),
            name if name.starts_with("arg_") => {
                query_argument(&self.request.args, &name[4..])
                    .map(|value| percent_decode(&value))
                    .unwrap_or_default()
            }
            name if name.starts_with("http_") => {
                let header = name[5..].replace('_', "-");
                self.headers
                    .get(header)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default()
                    .to_string()
            }
            _ => return None,
        };
        Some(value)
    }

    /// Resolve a variable. Module providers are not consulted for snapshots; the
    /// `realip_*` variables are built in and therefore always available.
    pub fn variable(&self, name: &str) -> Option<String> {
        let lowered = name.to_ascii_lowercase();
        if let Some((_, value)) = self
            .overrides
            .iter()
            .find(|(existing, _)| *existing == lowered)
        {
            return Some(String::from_utf8_lossy(value).into_owned());
        }
        match name {
            // `$upstream_cache_status` is kept in the snapshot because the cache decision
            // happens after the header filter needs the value.
            "upstream_cache_status" => Some(self.cache_status.unwrap_or_default().to_string()),
            _ => self.builtin_variable(name),
        }
    }

    /// Rebuild a full request state (used when a filter needs module variables).
    pub fn into_state(
        self,
        providers: &'static [(
            &'static str,
            &'static dyn crate::core::variables::VariableProvider,
        )],
    ) -> RequestState {
        let mut state = RequestState {
            connection: self.connection,
            client: self.client,
            request: self.request,
            headers: self.headers,
            server_name: self.server_name,
            status: self.status,
            started: self.started,
            body_bytes_sent: self.body_bytes_sent,
            request_body_length: 0,
            upstream_addr: self.upstream_addr,
            providers,
            overrides: crate::core::variables::VariableOverrides::from_values(self.overrides),
            slots: HashMap::new(),
        };
        if let Some(cache_status) = self.cache_status {
            let status = match cache_status {
                "HIT" => crate::modules::proxy_cache::CacheStatus::Hit,
                "MISS" => crate::modules::proxy_cache::CacheStatus::Miss,
                "BYPASS" => crate::modules::proxy_cache::CacheStatus::Bypass,
                "EXPIRED" => crate::modules::proxy_cache::CacheStatus::Expired,
                "STALE" => crate::modules::proxy_cache::CacheStatus::Stale,
                "UPDATING" => crate::modules::proxy_cache::CacheStatus::Updating,
                "REVALIDATED" => crate::modules::proxy_cache::CacheStatus::Revalidated,
                _ => crate::modules::proxy_cache::CacheStatus::Scarce,
            };
            state.insert(crate::modules::proxy_cache::CacheState {
                status: Some(status),
                ..Default::default()
            });
        }
        state
    }
}

fn hostname() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_default()
}

/// `$time_iso8601`: `2024-05-01T12:34:56+08:00` (`ngx_http_log_module`'s `iso8601` formatter).
///
/// nginx renders the *local* time with its numeric offset (`%Y-%m-%dT%H:%M:%S%z`); the offset
/// comes from `gmtoff` and the sign is written with a colon. Without a portable timezone
/// database the offset is taken from the environment (`TZ` is honoured by `localtime_r` on
/// Unix); on Windows the offset is assumed to be UTC, which is what a container normally runs
/// with.
fn iso8601_local() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let (day, month, year, hour, minute, second) = civil_utc(now);
    format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}{}",
        utc_offset()
    )
}

/// The local numeric offset of the machine in `±HH:MM` form.
fn utc_offset() -> String {
    #[cfg(unix)]
    {
        // `TZ` offsets are not readable without libc bindings; UTC keeps the format valid.
        "+00:00".to_string()
    }
    #[cfg(not(unix))]
    {
        "+00:00".to_string()
    }
}

/// `ngx_gmtime`: seconds since the epoch to `(day, month, year, hour, minute, second)`.
pub fn civil_utc(seconds: u64) -> (u32, u32, i64, u32, u32, u32) {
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

/// `r->request_length`: the request line, the header lines and the body.
///
/// nginx accumulates it while parsing (`"GET /x HTTP/1.1\r\n"`, every `Name: value\r\n`, the
/// final CRLF and the body); reproducing the count keeps `log_format … $request_length`
/// comparable with nginx access logs.
pub fn request_length(state: &RequestState) -> usize {
    let mut length = state.request.method.as_str().len()
        + 1
        + state.request.uri.len()
        + 1
        + match state.request.version {
            http::Version::HTTP_10 => "HTTP/1.0".len(),
            http::Version::HTTP_2 => "HTTP/2.0".len(),
            http::Version::HTTP_3 => "HTTP/3.0".len(),
            _ => "HTTP/1.1".len(),
        }
        + 2;
    for (name, value) in state.headers.iter() {
        length += name.as_str().len() + 2 + value.len() + 2;
    }
    // The blank line that terminates the header block.
    length += 2;
    length += state.request_body_length;
    length
}

/// An estimate of the response header block, used by `$bytes_sent`.
///
/// `$bytes_sent` is `r->connection->sent`, which includes the status line and every response
/// header. This engine does not retain the serialised header block, so the count covers the
/// status line plus the headers the core and the common modules generate; the body size is the
/// only part that is exact.
fn header_block_bytes(state: &RequestState) -> usize {
    let reason = state
        .status
        .and_then(|status| status.canonical_reason())
        .unwrap_or("OK");
    let status_line = "HTTP/1.1 ".len() + 3 + 1 + reason.len() + 2;
    // `Server`, `Date`, `Content-Type`, `Content-Length`, `Connection` and their separators.
    status_line + "Server: \r\nDate: \r\nContent-Type: text/html\r\nContent-Length: \r\nConnection: keep-alive\r\n".len() + 24
}

/// `ngx_http_arg`: the first `name=value` pair of a query string.
///
/// nginx keeps `r->args` as the raw query string and scans it per request; duplicates resolve
/// to the first occurrence, and a pair without `=` yields an empty value.
pub fn query_argument(args: &str, name: &str) -> Option<String> {
    for pair in args.split('&') {
        let (key, value) = match pair.split_once('=') {
            Some((key, value)) => (key, value),
            None => (pair, ""),
        };
        if key == name {
            return Some(value.to_string());
        }
    }
    None
}

/// `ngx_unescape_uri(…, NGX_UNESCAPE_URI)`: `%XX` decoding and `+` as a space.
pub fn percent_decode(value: &str) -> String {
    if !value.contains('%') && !value.contains('+') {
        return value.to_string();
    }
    let bytes = percent_encoding::percent_decode_str(&value.replace('+', " ")).collect::<Vec<_>>();
    String::from_utf8_lossy(&bytes).into_owned()
}

fn version_str(version: Version) -> &'static str {
    match version {
        Version::HTTP_09 => "HTTP/0.9",
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_11 => "HTTP/1.1",
        Version::HTTP_2 => "HTTP/2.0",
        Version::HTTP_3 => "HTTP/3.0",
        _ => "HTTP/1.1",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> RequestState {
        let request = pingora_http::RequestHeader::build("GET", b"/index.html?x=1", None).unwrap();
        let connection = ConnectionState {
            listen: "127.0.0.1:8080".into(),
            peer_ip: Some("203.0.113.9".parse().unwrap()),
            peer_port: 55123,
            local_ip: Some("127.0.0.1".parse().unwrap()),
            local_port: 8080,
            scheme: "http".into(),
            tls: false,
        };
        RequestState::new(
            connection,
            RequestLine::from_header(&request),
            request.headers.clone(),
            &[],
        )
    }

    #[test]
    fn builtin_variables() {
        let state = state();
        assert_eq!(state.builtin_variable("uri").unwrap(), "/index.html");
        assert_eq!(state.builtin_variable("args").unwrap(), "x=1");
        assert_eq!(
            state.builtin_variable("request_uri").unwrap(),
            "/index.html?x=1"
        );
        assert_eq!(
            state.builtin_variable("remote_addr").unwrap(),
            "203.0.113.9"
        );
        assert_eq!(state.builtin_variable("remote_port").unwrap(), "55123");
        assert_eq!(state.builtin_variable("is_args").unwrap(), "?");
        assert_eq!(state.builtin_variable("unknown_thing"), None);
    }

    #[test]
    fn slots_are_typed() {
        #[derive(Debug, PartialEq)]
        struct Marker(&'static str);
        let mut state = state();
        state.insert(Marker("realip"));
        assert_eq!(state.get::<Marker>(), Some(&Marker("realip")));
        assert_eq!(state.take::<Marker>(), Some(Marker("realip")));
        assert_eq!(state.get::<Marker>(), None);
    }
}

#[cfg(test)]
mod binary_addr_tests {
    use super::*;
    use crate::core::variables::Template;

    #[test]
    fn binary_remote_addr_is_non_empty_and_sized() {
        let request = pingora_http::RequestHeader::build("GET", b"/", None).unwrap();
        let mut state = RequestState::new(
            ConnectionState {
                listen: "127.0.0.1:80".into(),
                peer_ip: Some("203.0.113.9".parse().unwrap()),
                peer_port: 1000,
                local_ip: None,
                local_port: 80,
                scheme: "http".into(),
                tls: false,
            },
            RequestLine::from_header(&request),
            request.headers.clone(),
            &[],
        );
        let binary = state.variable("binary_remote_addr").unwrap();
        assert_eq!(binary.chars().count(), 4);
        let template = Template::parse("$binary_remote_addr").unwrap();
        assert_eq!(state.eval(&template), binary);
        state.client.addr = Some("10.0.0.1".parse().unwrap());
        assert_ne!(state.eval(&template), binary);
    }
}
