//! `ngx_stream_core_module`: the `stream {}` block, servers, listeners and the phase engine.
//!
//! Nginx compiles a `stream {}` block into a list of servers, each with its own `srv_conf`
//! array, plus one *phase handler list* shared by every server. The list is built from the
//! handlers each module pushes in its `postconfiguration` (`ngx_stream_core_init_phase_handlers`)
//! and walked by `ngx_stream_core_run_phases`:
//!
//! ```text
//! POST_ACCEPT → PREACCESS → ACCESS → SSL → PREREAD → CONTENT → LOG
//! ```
//!
//! This module owns the order, the return codes (`NGX_OK` continues with the next phase,
//! `NGX_DECLINED` with the next handler, `NGX_AGAIN`/`NGX_DONE` suspend, anything else
//! finalizes the session) and the content dispatch that runs the selected server's
//! `cscf->handler`. The handlers themselves belong to the modules that register them, which
//! is why the phase engine holds closures rather than a list of module names.

pub mod compiler;
pub mod conf;
pub mod phases;
pub mod routing;
pub mod runtime;
pub mod service;
pub mod variables;

use crate::core::stream::session::ListenerProtocol;
use crate::core::syntax::Directive;
use crate::core::{Context, DirectiveSpec, Module, ModuleKind};
use anyhow::Result;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};

pub const MODULE_NAME: &str = "ngx_stream_core_module";

/// `ngx_stream_core_module`.
pub struct StreamCoreModule;

impl Module for StreamCoreModule {
    fn name(&self) -> &'static str {
        MODULE_NAME
    }

    fn kind(&self) -> ModuleKind {
        ModuleKind::StreamCore
    }

    fn http_state(&self) -> Option<crate::core::StateInstance> {
        Some(crate::core::StateInstance::new(StreamState::default()))
    }

    fn directives(&self) -> Vec<DirectiveSpec> {
        vec![
            // `stream`, `server` and `listen` carry a block the compiler parses.
            spec("stream", &[Context::Main], unreachable_handler),
            spec("server", &[Context::Stream], unreachable_handler),
            spec("listen", &[Context::StreamServer], unreachable_handler),
            spec("server_name", &[Context::StreamServer], handler_server_name),
            spec("error_log", &[Context::Stream], handler_error_log),
            spec("error_log", &[Context::StreamServer], handler_error_log),
            spec("resolver", &[Context::Stream], handler_resolver),
            spec("resolver", &[Context::StreamServer], handler_resolver),
            spec(
                "resolver_timeout",
                &[Context::Stream],
                handler_resolver_timeout,
            ),
            spec(
                "resolver_timeout",
                &[Context::StreamServer],
                handler_resolver_timeout,
            ),
            spec(
                "proxy_protocol_timeout",
                &[Context::Stream],
                handler_proxy_protocol_timeout,
            ),
            spec(
                "proxy_protocol_timeout",
                &[Context::StreamServer],
                handler_proxy_protocol_timeout,
            ),
            spec("tcp_nodelay", &[Context::Stream], handler_tcp_nodelay),
            spec("tcp_nodelay", &[Context::StreamServer], handler_tcp_nodelay),
            spec(
                "preread_buffer_size",
                &[Context::Stream],
                handler_preread_buffer_size,
            ),
            spec(
                "preread_buffer_size",
                &[Context::StreamServer],
                handler_preread_buffer_size,
            ),
            spec("preread_timeout", &[Context::Stream], handler_preread_timeout),
            spec(
                "preread_timeout",
                &[Context::StreamServer],
                handler_preread_timeout,
            ),
            spec(
                "variables_hash_max_size",
                &[Context::Stream],
                handler_hash_tuning,
            ),
            spec(
                "variables_hash_bucket_size",
                &[Context::Stream],
                handler_hash_tuning,
            ),
            spec(
                "server_names_hash_max_size",
                &[Context::Stream],
                handler_hash_tuning,
            ),
            spec(
                "server_names_hash_bucket_size",
                &[Context::Stream],
                handler_hash_tuning,
            ),
        ]
    }
}

fn spec(
    name: &'static str,
    contexts: &'static [Context],
    handler: fn(&mut crate::modules::DirectiveView<'_>) -> Result<()>,
) -> DirectiveSpec {
    DirectiveSpec {
        name,
        contexts,
        handler,
    }
}

fn unreachable_handler(_: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    unreachable!("structural stream directives are compiled by the stream compiler")
}

/// Compile-time state of the `stream {}` block (`ngx_stream_conf_ctx_t`).
pub struct StreamState {
    /// `cmcf->servers`.
    pub servers: Vec<compiler::Server>,
    /// The `stream {}` scope's own `srv_conf` (the parent of every server's merge).
    pub parent_conf: conf::SrvConf,
    /// The `stream {}` scope's own `cscf`.
    pub parent_core: conf::CoreSrvConf,
    /// `cmcf->ports`.
    pub ports: Vec<compiler::PortConf>,
    /// `cmcf` hash tuning.
    pub main: compiler::CoreMainConf,
    /// The variable registry built while the block was compiled.
    pub variables: crate::core::stream::Variables,
    /// `ngx_stream_upstream_main_conf_t`: every `upstream {}` block, in declaration order.
    pub upstreams: Vec<crate::modules::stream_upstream::UpstreamGroup>,
    /// The `upstream {}` block being parsed (its directives target this one).
    pub current_upstream: Option<crate::modules::stream_upstream::UpstreamGroup>,
    /// `ngx_stream_limit_conn_module` zones (`shm_zone` table).
    pub limit_conn_zones:
        std::collections::BTreeMap<String, std::sync::Arc<crate::modules::stream_limit_conn::ConnZone>>,
    /// `limit_conn_zone $key` sources, keyed by zone name.
    pub limit_conn_key_sources: std::collections::BTreeMap<String, String>,
    /// `limit_conn NAME N` values, keyed by zone name.
    pub limit_conn_limits: std::collections::BTreeMap<String, usize>,
    /// Compiled `map {}` blocks (`ngx_stream_map_module`).
    pub maps: Vec<std::sync::Arc<crate::modules::stream_map::StreamMap>>,
    /// Compiled `geo {}` blocks (`ngx_stream_geo_module`).
    pub geo: Vec<std::sync::Arc<crate::modules::stream_geo::StreamGeo>>,
    /// Compiled `split_clients {}` blocks.
    pub split_clients: Vec<std::sync::Arc<crate::modules::stream_split_clients::SplitClients>>,
    /// Index of the server whose directives are being parsed.
    pub current_server: Option<usize>,
    /// Whether `stream {}` was seen (it may appear once).
    pub seen: bool,
    pub warnings: Vec<String>,
}

impl Default for StreamState {
    fn default() -> Self {
        Self {
            servers: Vec::new(),
            parent_conf: conf::SrvConf::new(),
            parent_core: conf::CoreSrvConf::with_defaults(),
            ports: Vec::new(),
            main: compiler::CoreMainConf::default(),
            variables: crate::core::stream::Variables::new(),
            upstreams: Vec::new(),
            current_upstream: None,
            limit_conn_zones: Default::default(),
            limit_conn_key_sources: Default::default(),
            limit_conn_limits: Default::default(),
            maps: Vec::new(),
            geo: Vec::new(),
            split_clients: Vec::new(),
            current_server: None,
            seen: false,
            warnings: Vec::new(),
        }
    }
}

impl StreamState {
    /// The `srv_conf` bucket the current directives belong to.
    pub fn conf_mut(&mut self) -> &mut conf::SrvConf {
        match self.current_server {
            Some(index) => &mut self.servers[index].conf,
            None => &mut self.parent_conf,
        }
    }

    /// Read back the current `srv_conf` bucket.
    pub fn conf(&self) -> &conf::SrvConf {
        match self.current_server {
            Some(index) => &self.servers[index].conf,
            None => &self.parent_conf,
        }
    }

    /// `cscf` of the current scope.
    pub fn core(&self) -> &conf::CoreSrvConf {
        match self.current_server {
            Some(index) => &self.servers[index].core,
            None => &self.parent_core,
        }
    }

    /// Update `cscf` of the current scope.
    pub fn update_core(&mut self, update: impl FnOnce(&mut conf::CoreSrvConf)) {
        match self.current_server {
            Some(index) => {
                let mut core = (*self.servers[index].core).clone();
                update(&mut core);
                self.servers[index].core = std::sync::Arc::new(core);
            }
            None => update(&mut self.parent_core),
        }
    }

    /// Declare (or find) a variable by name (`ngx_stream_get_variable_index`).
    pub fn variable_index(&mut self, name: &str) -> usize {
        if let Some(index) = self.variables.index_of(name) {
            return index;
        }
        conf::declare_variable(&mut self.variables, name)
    }

    /// `set $name …`: declare the variable as changeable (`NGX_STREAM_VAR_CHANGEABLE`) and
    /// return its slot.
    pub fn declare_settable(&mut self, name: &str) -> usize {
        let index = self.variable_index(name);
        // `ngx_stream_set` makes the variable cacheable again for every session.
        self.variables.set_nocacheable(index, false);
        index
    }

    /// Compile a configuration value (`ngx_stream_compile_complex_value`).
    pub fn compile_value(&mut self, source: &str) -> Result<crate::core::stream::ComplexValue> {
        let names = crate::core::stream::ComplexValue::names_in(source)?;
        let mut indices: Vec<(String, usize)> = Vec::with_capacity(names.len());
        for name in names {
            let index = self.variable_index(&name);
            indices.push((name, index));
        }
        let nocacheable: Vec<usize> = self
            .variables
            .entries()
            .iter()
            .enumerate()
            .filter(|(_, entry)| entry.nocacheable)
            .map(|(index, _)| index)
            .collect();
        crate::core::stream::ComplexValue::compile_with(
            source,
            &|name: &str| {
                indices
                    .iter()
                    .find(|(known, _)| known == name)
                    .map(|(_, index)| *index)
                    .unwrap_or(0)
            },
            &move |index: usize| nocacheable.contains(&index),
        )
    }

    /// `cscf->handler = …` for the server being parsed.
    pub fn set_handler(&mut self, handler: conf::ContentHandler) {
        self.update_core(|core| core.handler = Some(handler));
    }

    /// Listeners that must be bound (`ngx_stream_init_listening`).
    pub fn listeners(&self) -> Vec<runtime::StreamListener> {
        runtime::build_listeners(self)
    }
}

// ---------------------------------------------------------------------------------------
// Directives
// ---------------------------------------------------------------------------------------

fn handler_server_name(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    let names = parse_server_names(directive)?;
    let state = view.stream_state()?;
    if state.current_server.is_none() {
        return Err(directive.error("directive is only valid in a stream server context"));
    }
    state.update_core(|core| core.server_names.extend(names.clone()));
    Ok(())
}

/// `ngx_stream_core_server_name`: validate each name and compile the `~` regexes.
pub fn parse_server_names(directive: &Directive) -> Result<Vec<conf::ServerName>> {
    if directive.args.is_empty() || directive.has_block() {
        return Err(directive.error("invalid number of arguments in this directive"));
    }
    let mut names = Vec::new();
    for value in &directive.args {
        let bytes = value.as_bytes();
        let first = bytes.first().copied().unwrap_or(0);
        if (first == b'*' && (bytes.len() < 3 || bytes[1] != b'.'))
            || (first == b'.' && bytes.len() < 2)
        {
            return Err(directive.error(format!("server name \"{value}\" is invalid")));
        }
        if value.contains('/') {
            log::warn!(
                "{}:{}: server name \"{value}\" has suspicious symbols",
                directive.file.display(),
                directive.line
            );
        }
        if let Some(pattern) = value.strip_prefix('~') {
            if pattern.is_empty() {
                return Err(directive.error(format!("empty regex in server name \"{value}\"")));
            }
            // An upper-case letter anywhere makes the expression case-insensitive
            // (`ngx_stream_core_server_name` sets `NGX_REGEX_CASELESS`).
            let caseless = pattern.bytes().any(|byte| byte.is_ascii_uppercase());
            let regex = regex::RegexBuilder::new(pattern)
                .case_insensitive(caseless)
                .build()
                .map_err(|error| directive.error(format!("invalid regex: {error}")))?;
            names.push(conf::ServerName {
                name: pattern.to_string(),
                regex: Some(regex),
            });
            continue;
        }
        let name = if value.eq_ignore_ascii_case("$hostname") {
            hostname()
        } else {
            value.to_ascii_lowercase()
        };
        names.push(conf::ServerName { name, regex: None });
    }
    Ok(names)
}

fn hostname() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_default()
        .to_ascii_lowercase()
}

/// `ngx_log_set_log` in the stream contexts: the level is validated and the statement kept on
/// the server; output still goes through the process log.
fn handler_error_log(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args_range(1..=2)?;
    if let Some(level) = directive.args.get(1)
        && !matches!(
            level.as_str(),
            "debug" | "info" | "notice" | "warn" | "error" | "crit" | "alert" | "emerg" | "off"
        )
    {
        return Err(directive.error("invalid log level"));
    }
    let statement = directive.args.join(" ");
    view.stream_state()?
        .update_core(|core| core.error_log = Some(statement));
    Ok(())
}

fn handler_resolver(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args_range(1..=usize::MAX)?;
    let servers = directive.args.clone();
    for server in &servers {
        if let Some(rest) = server.strip_prefix("ipv6=") {
            let address = rest.trim_start_matches('[').trim_end_matches(']');
            if address.parse::<IpAddr>().is_err() && address.parse::<SocketAddr>().is_err() {
                return Err(directive.error(format!("invalid resolver address \"{server}\"")));
            }
        }
    }
    let state = view.stream_state()?;
    if state.core().resolver.is_some() {
        return Err(directive.error("resolver is duplicate"));
    }
    state.update_core(|core| core.resolver = Some(servers));
    Ok(())
}

fn handler_resolver_timeout(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let timeout = crate::core::value::parse_time(directive, &directive.args[0])?;
    view.stream_state()?
        .update_core(|core| core.resolver_timeout = timeout);
    Ok(())
}

fn handler_proxy_protocol_timeout(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let timeout = crate::core::value::parse_time(directive, &directive.args[0])?;
    view.stream_state()?
        .update_core(|core| core.proxy_protocol_timeout = timeout);
    Ok(())
}

fn handler_tcp_nodelay(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let enabled = crate::core::value::parse_on_off(directive, &directive.args[0])?;
    view.stream_state()?
        .update_core(|core| core.tcp_nodelay = enabled);
    Ok(())
}

fn handler_preread_buffer_size(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let size = crate::core::value::parse_size(directive, &directive.args[0])?;
    if size == 0 {
        return Err(directive.error("invalid value"));
    }
    view.stream_state()?
        .update_core(|core| core.preread_buffer_size = size as usize);
    Ok(())
}

fn handler_preread_timeout(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let timeout = crate::core::value::parse_time(directive, &directive.args[0])?;
    view.stream_state()?
        .update_core(|core| core.preread_timeout = timeout);
    Ok(())
}

fn handler_hash_tuning(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = crate::core::value::parse_usize(directive, &directive.args[0])?;
    if value == 0 {
        return Err(directive.error("invalid value"));
    }
    let name = directive.name.clone();
    let state = view.stream_state()?;
    match name.as_str() {
        "variables_hash_max_size" => state.main.variables_hash_max_size = value,
        "variables_hash_bucket_size" => state.main.variables_hash_bucket_size = value,
        "server_names_hash_max_size" => state.main.server_names_hash_max_size = value,
        "server_names_hash_bucket_size" => state.main.server_names_hash_bucket_size = value,
        _ => {}
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------
// listen
// ---------------------------------------------------------------------------------------

/// `ngx_stream_core_listen`: parse the `listen` statement into one option per address.
pub fn parse_listen(directive: &Directive) -> Result<Vec<compiler::ListenOpt>> {
    use crate::core::value::parse_size;
    let args = &directive.args;
    if args.is_empty() {
        return Err(directive.error("invalid number of arguments in this directive"));
    }
    let template = compiler::ListenOpt::defaults(&args[0]).map_err(|error| {
        directive.error(format!(
            "{error} in \"{}\" of the \"listen\" directive",
            args[0]
        ))
    })?;
    let mut options = template.clone();
    let mut udp = false;
    let mut backlog_written = false;
    for parameter in &args[1..] {
        let apply = |options: &mut Vec<compiler::ListenOpt>, f: &dyn Fn(&mut compiler::ListenOpt)| {
            for option in options.iter_mut() {
                f(option);
            }
        };
        match parameter.as_str() {
            "default_server" | "default" => {
                apply(&mut options, &|opt| opt.default_server = true)
            }
            "udp" => {
                udp = true;
                apply(&mut options, &|opt| opt.protocol = ListenerProtocol::Udp);
            }
            "bind" => apply(&mut options, &|opt| {
                opt.set = true;
                opt.bind = true;
            }),
            "deferred" => apply(&mut options, &|opt| {
                opt.deferred_accept = true;
                opt.set = true;
                opt.bind = true;
            }),
            "reuseport" => apply(&mut options, &|opt| {
                opt.reuseport = true;
                opt.set = true;
                opt.bind = true;
            }),
            "ssl" => apply(&mut options, &|opt| opt.ssl = true),
            "proxy_protocol" => apply(&mut options, &|opt| opt.proxy_protocol = true),
            "multipath" => {
                return Err(directive.error(
                    "multipath is not supported on this platform, ignored",
                ));
            }
            other => {
                if let Some(value) = other.strip_prefix("backlog=") {
                    let backlog: i32 = value
                        .parse()
                        .map_err(|_| directive.error(format!("invalid backlog \"{other}\"")))?;
                    if backlog == 0 {
                        return Err(directive.error(format!("invalid backlog \"{other}\"")));
                    }
                    backlog_written = true;
                    apply(&mut options, &|opt| {
                        opt.backlog = backlog;
                        opt.set = true;
                        opt.bind = true;
                    });
                    continue;
                }
                if let Some(value) = other.strip_prefix("rcvbuf=") {
                    let size = parse_size(directive, value)?;
                    apply(&mut options, &|opt| {
                        opt.rcvbuf = Some(size);
                        opt.set = true;
                        opt.bind = true;
                    });
                    continue;
                }
                if let Some(value) = other.strip_prefix("sndbuf=") {
                    let size = parse_size(directive, value)?;
                    apply(&mut options, &|opt| {
                        opt.sndbuf = Some(size);
                        opt.set = true;
                        opt.bind = true;
                    });
                    continue;
                }
                if let Some(value) = other.strip_prefix("ipv6only=") {
                    let ipv6only = match value {
                        "on" => true,
                        "off" => false,
                        _ => {
                            return Err(directive.error(format!(
                                "invalid ipv6only flags \"{other}\""
                            )));
                        }
                    };
                    apply(&mut options, &|opt| {
                        opt.ipv6only = ipv6only;
                        opt.set = true;
                        opt.bind = true;
                    });
                    continue;
                }
                if let Some(value) = other.strip_prefix("so_keepalive=") {
                    apply_so_keepalive(directive, &mut options, value)?;
                    continue;
                }
                return Err(directive.error(format!("invalid parameter \"{other}\"")));
            }
        }
    }
    if udp {
        for (enabled, message) in [
            (
                options.iter().any(|opt| opt.ssl),
                "\"ssl\" parameter is incompatible with \"udp\"",
            ),
            (
                options.iter().any(|opt| opt.proxy_protocol),
                "\"proxy_protocol\" parameter is incompatible with \"udp\"",
            ),
            (
                options.iter().any(|opt| opt.so_keepalive != 0),
                "\"so_keepalive\" parameter is incompatible with \"udp\"",
            ),
            (
                backlog_written,
                "\"backlog\" parameter is incompatible with \"udp\"",
            ),
            (
                options.iter().any(|opt| opt.deferred_accept),
                "\"deferred\" parameter is incompatible with \"udp\"",
            ),
        ] {
            if enabled {
                return Err(directive.error(message));
            }
        }
    }
    Ok(options)
}

fn apply_so_keepalive(
    directive: &Directive,
    options: &mut [compiler::ListenOpt],
    value: &str,
) -> Result<()> {
    use crate::core::value::parse_time;
    let (mut keepidle, mut keepintvl, mut keepcnt) = (None, None, None);
    if value == "this" || value.is_empty() {
        return Err(directive.error(format!("invalid so_keepalive value: \"{value}\"")));
    }
    if value != "on" && value != "off" {
        let parts: Vec<&str> = value.split(':').collect();
        if parts.len() > 3 {
            return Err(directive.error(format!("invalid so_keepalive value: \"{value}\"")));
        }
        if let Some(idle) = parts.first().copied().filter(|part| !part.is_empty()) {
            keepidle = Some(parse_time(directive, idle)?);
        }
        if let Some(interval) = parts.get(1).copied().filter(|part| !part.is_empty()) {
            keepintvl = Some(parse_time(directive, interval)?);
        }
        if let Some(count) = parts.get(2).copied().filter(|part| !part.is_empty()) {
            keepcnt = Some(count.parse::<u32>().map_err(|_| {
                directive.error(format!("invalid so_keepalive value: \"{value}\""))
            })?);
        }
        if keepidle.is_none() && keepintvl.is_none() && keepcnt.is_none() {
            return Err(directive.error(format!("invalid so_keepalive value: \"{value}\"")));
        }
    }
    let state = match value {
        "on" => 1,
        "off" => 2,
        _ => 1,
    };
    for option in options.iter_mut() {
        option.so_keepalive = state;
        option.tcp_keepidle = keepidle;
        option.tcp_keepintvl = keepintvl;
        option.tcp_keepcnt = keepcnt;
        option.set = true;
        option.bind = true;
    }
    Ok(())
}

/// `ngx_parse_url(… listen = 1)`: every address a `listen` value resolves to.
pub fn resolve_listen_addresses(value: &str) -> Result<Vec<SocketAddr>, String> {
    if value.starts_with("unix:") {
        return Err("unix domain sockets are not supported by a stream listener".to_string());
    }
    let (host, port) = split_host_port(value)?;
    if host == "*" {
        let wildcard: IpAddr = if value.starts_with('[') {
            "::".parse().unwrap()
        } else {
            "0.0.0.0".parse().unwrap()
        };
        return Ok(vec![SocketAddr::new(wildcard, port)]);
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let mut resolved: Vec<SocketAddr> = Vec::new();
    for address in (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|_| format!("host \"{host}\" not found"))?
    {
        if !resolved.contains(&address) {
            resolved.push(address);
        }
    }
    if resolved.is_empty() {
        return Err(format!("host \"{host}\" not found"));
    }
    Ok(resolved)
}

/// Split `listen` address syntax into host and port.
fn split_host_port(value: &str) -> Result<(String, u16), String> {
    if value.is_empty() {
        return Err("no port in \"listen\" directive".to_string());
    }
    if let Some(rest) = value.strip_prefix('[') {
        let Some((host, tail)) = rest.split_once(']') else {
            return Err(format!("invalid host \"{value}\""));
        };
        let port = match tail {
            "" => 0,
            tail => tail
                .strip_prefix(':')
                .ok_or_else(|| format!("invalid port in \"{value}\""))?
                .parse()
                .map_err(|_| format!("invalid port in \"{value}\""))?,
        };
        return Ok((host.to_string(), port));
    }
    if value.chars().all(|ch| ch.is_ascii_digit()) {
        let port: u16 = value
            .parse()
            .map_err(|_| format!("invalid port in \"{value}\""))?;
        return Ok(("*".to_string(), port));
    }
    if value == "*" {
        return Ok(("*".to_string(), 0));
    }
    match value.rsplit_once(':') {
        Some((host, port))
            if !host.is_empty() && !port.is_empty() && port.chars().all(|ch| ch.is_ascii_digit()) =>
        {
            let port: u16 = port
                .parse()
                .map_err(|_| format!("invalid port in \"{value}\""))?;
            Ok((host.to_string(), port))
        }
        Some(_) => Err(format!("invalid host \"{value}\"")),
        None => Ok((value.to_string(), 0)),
    }
}

/// Access to the `stream {}` state from a directive handler.
pub fn state_mut<'a>(
    access: &'a mut crate::core::state::StateAccess<'_>,
) -> Option<&'a mut StreamState> {
    access.get_mut::<StreamState>(MODULE_NAME)
}

pub fn state_ref<'a>(access: &'a crate::core::state::StateRead<'_>) -> Option<&'a StreamState> {
    access.get::<StreamState>(MODULE_NAME)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::syntax::parse_str;

    fn listen(value: &str) -> Result<Vec<compiler::ListenOpt>> {
        let nodes = parse_str(&format!("listen {value};"))?;
        parse_listen(&nodes[0])
    }

    #[test]
    fn listen_parses_each_parameter() {
        let options =
            listen("127.0.0.1:9000 default_server proxy_protocol backlog=1024 rcvbuf=8k sndbuf=8k reuseport")
                .unwrap();
        let option = &options[0];
        assert!(option.default_server);
        assert!(option.proxy_protocol);
        assert!(option.reuseport);
        assert_eq!(option.backlog, 1024);
        assert_eq!(option.rcvbuf, Some(8192));
        assert_eq!(option.sndbuf, Some(8192));
    }

    #[test]
    fn listen_reads_so_keepalive() {
        let options = listen("127.0.0.1:9000 so_keepalive=30m:10m:5").unwrap();
        assert_eq!(options[0].so_keepalive, 1);
        assert_eq!(
            options[0].tcp_keepidle,
            Some(std::time::Duration::from_secs(1800))
        );
        assert_eq!(options[0].tcp_keepcnt, Some(5));
    }

    #[test]
    fn udp_rejects_stream_only_parameters() {
        assert!(listen("127.0.0.1:9000 udp ssl").is_err());
    }

    #[test]
    fn invalid_parameters_are_rejected() {
        assert!(listen("127.0.0.1:9000 nope").is_err());
    }

    #[test]
    fn addresses_are_normalized() {
        assert_eq!(
            resolve_listen_addresses("9000").unwrap(),
            vec!["0.0.0.0:9000".parse().unwrap()]
        );
        assert_eq!(
            resolve_listen_addresses("[::]:9000").unwrap(),
            vec!["[::]:9000".parse().unwrap()]
        );
        assert_eq!(
            resolve_listen_addresses("127.0.0.1:9000").unwrap(),
            vec!["127.0.0.1:9000".parse().unwrap()]
        );
    }
}
