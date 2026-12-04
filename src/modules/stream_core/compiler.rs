//! `ngx_stream_block` / `ngx_stream_core_server`: compile `stream {}` into servers and ports.
//!
//! The work follows the C functions one for one:
//!
//! 1. `ngx_stream_block` creates the `main_conf`/`srv_conf` arrays and parses the block;
//! 2. `ngx_stream_core_server` creates one `srv_conf` per `server {}` and appends it to
//!    `cmcf->servers`;
//! 3. each module's `merge_srv_conf` inherits the `stream {}` defaults into every server;
//! 4. `ngx_stream_add_listen` collects `(port, address, server)` into `cmcf->ports`;
//! 5. `ngx_stream_optimize_servers` sorts a port's addresses, builds the name tables of the
//!    addresses that carry more than one server, and `ngx_stream_init_listening` decides
//!    which addresses are bound (a wildcard address swallows the implicit bindings).
//!
//! Steps 1–4 run while the directive tree is walked; step 5 runs once at the end.

use super::conf::{CoreSrvConf, ServerName, SrvConf};
use super::routing::VirtualNames;
use super::{StreamState, parse_listen, resolve_listen_addresses};
use crate::core::state::{StateAccess, StateSlot};
use crate::core::stream::session::ListenerProtocol;
use crate::core::syntax::Directive;
use crate::core::Context;
use anyhow::{Result, bail};
use std::net::SocketAddr;
use std::sync::Arc;

/// `ngx_stream_core_main_conf_t` (the fields the compiler needs).
#[derive(Clone, Debug)]
pub struct CoreMainConf {
    pub server_names_hash_max_size: usize,
    pub server_names_hash_bucket_size: usize,
    pub variables_hash_max_size: usize,
    pub variables_hash_bucket_size: usize,
    pub map_hash_max_size: usize,
    pub map_hash_bucket_size: usize,
}

impl Default for CoreMainConf {
    /// `ngx_stream_core_init_main_conf`.
    fn default() -> Self {
        Self {
            server_names_hash_max_size: 512,
            server_names_hash_bucket_size: 64,
            variables_hash_max_size: 1024,
            variables_hash_bucket_size: 64,
            // `ngx_stream_map_module` defaults: `map_hash_max_size 2048`,
            // `map_hash_bucket_size 128`.
            map_hash_max_size: 2048,
            map_hash_bucket_size: 128,
        }
    }
}

/// `ngx_stream_listen_opt_t`.
#[derive(Clone, Debug)]
pub struct ListenOpt {
    pub address: SocketAddr,
    /// Printable form (`opt.addr_text`), as the resolution produced it.
    pub addr_text: String,
    pub protocol: ListenerProtocol,
    pub default_server: bool,
    pub bind: bool,
    pub wildcard: bool,
    pub ssl: bool,
    pub proxy_protocol: bool,
    pub ipv6only: bool,
    pub deferred_accept: bool,
    pub reuseport: bool,
    /// 0 unset, 1 `on`, 2 `off`.
    pub so_keepalive: u8,
    pub tcp_keepidle: Option<std::time::Duration>,
    pub tcp_keepintvl: Option<std::time::Duration>,
    pub tcp_keepcnt: Option<u32>,
    pub backlog: i32,
    pub rcvbuf: Option<u64>,
    pub sndbuf: Option<u64>,
    /// `opt.set`: `bind` or another tuning parameter was written.
    pub set: bool,
}

impl ListenOpt {
    /// Defaults of `ngx_stream_core_listen`, with the addresses of the first argument.
    pub fn defaults(value: &str) -> Result<Vec<Self>, String> {
        let addresses = resolve_listen_addresses(value)?;
        Ok(addresses
            .into_iter()
            .map(|address| Self {
                addr_text: address.to_string(),
                address,
                protocol: ListenerProtocol::Tcp,
                default_server: false,
                bind: false,
                wildcard: address.ip().is_unspecified(),
                ssl: false,
                proxy_protocol: false,
                ipv6only: true,
                deferred_accept: false,
                reuseport: false,
                so_keepalive: 0,
                tcp_keepidle: None,
                tcp_keepintvl: None,
                tcp_keepcnt: None,
                backlog: 511,
                rcvbuf: None,
                sndbuf: None,
                set: false,
            })
            .collect())
    }
}

/// `ngx_stream_conf_port_t`.
#[derive(Clone, Debug)]
pub struct PortConf {
    pub port: u16,
    pub protocol: ListenerProtocol,
    pub addresses: Vec<AddressConf>,
}

/// `ngx_stream_conf_addr_t`.
#[derive(Clone, Debug)]
pub struct AddressConf {
    pub opt: ListenOpt,
    /// Bit 0 `proxy_protocol`, bit 1 `ssl`.
    pub protocols: u8,
    pub protocols_set: bool,
    pub protocols_changed: bool,
    pub default_server: usize,
    pub servers: Vec<usize>,
    /// `addr->hash` / `wc_head` / `wc_tail` / `nregex`.
    pub names: Option<Arc<VirtualNames>>,
}

/// One compiled `server {}`.
pub struct Server {
    pub index: usize,
    pub file: String,
    pub line: usize,
    pub listens: Vec<ListenOpt>,
    pub core: Arc<CoreSrvConf>,
    pub conf: SrvConf,
}

impl std::fmt::Debug for Server {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Server")
            .field("index", &self.index)
            .field("listens", &self.listens)
            .field("names", &self.core.server_names.len())
            .field("handler", &self.core.handler.is_some())
            .finish()
    }
}

/// Walk the `stream {}` block.
pub fn compile(
    registry: &crate::modules::Registry,
    base_dir: &std::path::Path,
    directive: &Directive,
    states: &mut [StateSlot],
) -> Result<()> {
    directive.expect_block_only()?;
    {
        let mut access = StateAccess::new(states);
        let state = access
            .get_mut::<StreamState>(super::MODULE_NAME)
            .ok_or_else(|| anyhow::anyhow!("the stream module state is missing"))?;
        if state.seen {
            bail!(
                "{}:{}: \"stream\" directive is duplicate",
                directive.file.display(),
                directive.line
            );
        }
        state.seen = true;
        // `ngx_stream_variables_init_vars` adds the core variables before any block is
        // parsed, so their slots exist when a directive compiles a `$value`.
        crate::modules::stream_core::variables::register(&mut state.variables);
        crate::modules::stream_upstream::register_variables(&mut state.variables);
        crate::modules::stream_realip::register_variables(&mut state.variables);
        crate::modules::stream_limit_conn::register_variables(&mut state.variables);
        crate::modules::stream_ssl_preread::register_variables(&mut state.variables);
        crate::modules::stream_ssl::register_variables(&mut state.variables);
    }
    let children = directive.block()?.to_vec();
    // Pass 1: `stream {}` statements become the parent of every server's merge.
    for child in &children {
        match child.name.as_str() {
            "server" => {}
            "upstream" => compile_upstream(registry, base_dir, child, states)?,
            _ => {
                let base = base_dir.to_path_buf();
                let mut access = StateAccess::new(states);
                crate::modules::Registry::dispatch(
                    registry,
                    child,
                    Context::Stream,
                    &base,
                    &mut access,
                    None,
                )?;
            }
        }
    }    // Pass 2: the servers, each with its own `srv_conf`.
    for child in &children {
        if child.name == "server" {
            compile_server(registry, base_dir, child, states)?;
        }
    }
    // Pass 3: merge and optimize.
    let mut access = StateAccess::new(states);
    let state = access
        .get_mut::<StreamState>(super::MODULE_NAME)
        .ok_or_else(|| anyhow::anyhow!("the stream module state is missing"))?;
    if state.servers.is_empty() {
        bail!(
            "{}:{}: no server is defined inside stream",
            directive.file.display(),
            directive.line
        );
    }
    finalize(state)
}

/// `ngx_stream_upstream`: walk one `upstream {}` block (`ngx_stream_upstream_server` and the
/// balancing-method directives) and append the group to `umcf->upstreams`.
fn compile_upstream(
    registry: &crate::modules::Registry,
    base_dir: &std::path::Path,
    directive: &Directive,
    states: &mut [StateSlot],
) -> Result<()> {
    let mut group = crate::modules::stream_upstream::compile_upstream(base_dir, directive)?;
    {
        let mut access = StateAccess::new(states);
        let state = access
            .get_mut::<StreamState>(super::MODULE_NAME)
            .ok_or_else(|| anyhow::anyhow!("the stream module state is missing"))?;
        if state.upstreams.iter().any(|known| known.name == group.name) {
            return Err(directive.error(format!("duplicate upstream \"{}\"", group.name)));
        }
    }
    for child in directive.block()? {
        // The upstream being parsed lives in the global state so the handlers can reach it;
        // the group is parked there between statements.
        {
            let mut access = StateAccess::new(states);
            let state = access
                .get_mut::<StreamState>(super::MODULE_NAME)
                .ok_or_else(|| anyhow::anyhow!("the stream module state is missing"))?;
            state.current_upstream = Some(group);
        }
        let base = base_dir.to_path_buf();
        let dispatched = {
            let mut access = StateAccess::new(states);
            crate::modules::Registry::dispatch(
                registry,
                child,
                Context::StreamUpstream,
                &base,
                &mut access,
                None,
            )
        };
        let mut access = StateAccess::new(states);
        let state = access
            .get_mut::<StreamState>(super::MODULE_NAME)
            .ok_or_else(|| anyhow::anyhow!("the stream module state is missing"))?;
        group = match state.current_upstream.take() {
            Some(group) => group,
            None => crate::modules::stream_upstream::compile_upstream(base_dir, directive)?,
        };
        dispatched?;
    }
    crate::modules::stream_upstream::finish_upstream(&mut group, directive)?;
    let mut access = StateAccess::new(states);
    let state = access
        .get_mut::<StreamState>(super::MODULE_NAME)
        .ok_or_else(|| anyhow::anyhow!("the stream module state is missing"))?;
    state.upstreams.push(group);
    Ok(())
}
fn compile_server(
    registry: &crate::modules::Registry,
    base_dir: &std::path::Path,
    directive: &Directive,
    states: &mut [StateSlot],
) -> Result<()> {
    // `ngx_stream_core_server`: `NGX_CONF_BLOCK|NGX_CONF_NOARGS`.
    if !directive.has_block() || !directive.args.is_empty() {
        return Err(directive.error("invalid number of arguments in \"server\" directive"));
    }
    let index = {
        let mut access = StateAccess::new(states);
        let state = access
            .get_mut::<StreamState>(super::MODULE_NAME)
            .ok_or_else(|| anyhow::anyhow!("the stream module state is missing"))?;
        let index = state.servers.len();
        let mut conf = SrvConf::new();
        conf.inherit_missing_from(&state.parent_conf);
        state.servers.push(Server {
            index,
            file: directive.file.display().to_string(),
            line: directive.line,
            listens: Vec::new(),
            core: Arc::new(state.parent_core.clone()),
            conf,
        });
        state.current_server = Some(index);
        index
    };
    let mut result = Ok(());
    for child in directive.block()? {
        match child.name.as_str() {
            "listen" => {
                if let Err(error) = add_listen_addresses(states, index, child) {
                    result = Err(error);
                    break;
                }
            }
            _ => {
                let base = base_dir.to_path_buf();
                let mut access = StateAccess::new(states);
                if let Err(error) = crate::modules::Registry::dispatch(
                    registry,
                    child,
                    Context::StreamServer,
                    &base,
                    &mut access,
                    None,
                ) {
                    result = Err(error);
                    break;
                }
            }
        }
    }
    let mut access = StateAccess::new(states);
    let state = access
        .get_mut::<StreamState>(super::MODULE_NAME)
        .ok_or_else(|| anyhow::anyhow!("the stream module state is missing"))?;
    state.current_server = None;
    if result.is_ok() && state.servers[index].listens.is_empty() {
        let server = &state.servers[index];
        return Err(anyhow::anyhow!(
            "no \"listen\" is defined for server in {}:{}",
            server.file,
            server.line
        ));
    }
    result
}

fn add_listen_addresses(
    states: &mut [StateSlot],
    server: usize,
    directive: &Directive,
) -> Result<()> {
    let options = parse_listen(directive)?;
    let mut access = StateAccess::new(states);
    let state = access
        .get_mut::<StreamState>(super::MODULE_NAME)
        .ok_or_else(|| anyhow::anyhow!("the stream module state is missing"))?;
    for option in options {
        add_listen(state, server, option, directive)?;
    }
    Ok(())
}

/// `ngx_stream_add_listen` + `ngx_stream_add_addresses` + `ngx_stream_add_server`.
fn add_listen(
    state: &mut StreamState,
    server: usize,
    options: ListenOpt,
    directive: &Directive,
) -> Result<()> {
    let protocol_bits = u8::from(options.proxy_protocol) | (u8::from(options.ssl) << 1);
    let port_index = state.ports.iter().position(|port| {
        port.port == options.address.port()
            && port.protocol == options.protocol
            && port
                .addresses
                .first()
                .is_some_and(|entry| entry.opt.address.is_ipv4() == options.address.is_ipv4())
    });
    let port_index = match port_index {
        Some(index) => index,
        None => {
            state.ports.push(PortConf {
                port: options.address.port(),
                protocol: options.protocol,
                addresses: Vec::new(),
            });
            state.ports.len() - 1
        }
    };
    let port = &mut state.ports[port_index];
    if let Some(address) = port
        .addresses
        .iter_mut()
        .find(|entry| entry.opt.address == options.address)
    {
        if address.servers.contains(&server) {
            bail!(
                "{}:{}: a duplicate listen {}",
                directive.file.display(),
                directive.line,
                options.address
            );
        }
        let previous_default = address.opt.default_server;
        let previous_bind = address.opt.bind;
        let previous_proxy_protocol = address.opt.proxy_protocol;
        let previous_ssl = address.opt.ssl;
        address.servers.push(server);
        if options.set {
            if previous_bind {
                bail!(
                    "{}:{}: duplicate listen options for {}",
                    directive.file.display(),
                    directive.line,
                    options.address
                );
            }
            let was_default = previous_default;
            address.opt = options.clone();
            address.opt.default_server = was_default || options.default_server;
        }
        if options.default_server {
            if previous_default && address.default_server != server {
                bail!(
                    "{}:{}: a duplicate default server for {}",
                    directive.file.display(),
                    directive.line,
                    options.address
                );
            }
            address.default_server = server;
        }
        let proxy_protocol = options.proxy_protocol || previous_proxy_protocol;
        let ssl = options.ssl || previous_ssl;
        address.opt.proxy_protocol = proxy_protocol;
        address.opt.ssl = ssl;
        // `ngx_stream_add_addresses`: protocol option bookkeeping.
        let protocols_prev = address.protocols;
        if (protocol_bits | protocols_prev) != protocols_prev {
            address.protocols = protocols_prev;
            address.protocols_set = true;
            address.protocols_changed = true;
        } else if (protocols_prev | protocol_bits) != protocol_bits {
            address.protocols = protocol_bits;
            address.protocols_set = true;
            address.protocols_changed = true;
        } else {
            address.protocols = protocol_bits;
            address.protocols_set = true;
        }
        state.servers[server].listens.push(options);
        return Ok(());
    }
    port.addresses.push(AddressConf {
        opt: options.clone(),
        protocols: 0,
        protocols_set: false,
        protocols_changed: false,
        default_server: server,
        servers: vec![server],
        names: None,
    });
    state.servers[server].listens.push(options);
    Ok(())
}

/// `ngx_stream_optimize_servers` + `ngx_stream_init_listening`.
fn finalize(state: &mut StreamState) -> Result<()> {
    // `ngx_stream_core_merge_srv_conf`: a server without `server_name` gets an empty name.
    for server in &mut state.servers {
        let mut core = (*server.core).clone();
        if core.server_names.is_empty() {
            core.server_names.push(ServerName {
                name: String::new(),
                regex: None,
            });
        }
        server.core = Arc::new(core);
    }
    // `ngx_stream_cmp_conf_addrs`: wildcards last, explicit binds first.
    for port in &mut state.ports {
        port.addresses.sort_by(|left, right| {
            if left.opt.wildcard != right.opt.wildcard {
                return if left.opt.wildcard {
                    std::cmp::Ordering::Greater
                } else {
                    std::cmp::Ordering::Less
                };
            }
            right.opt.bind.cmp(&left.opt.bind)
        });
        // `ngx_stream_server_names`: only addresses with more than one server, or a regex,
        // need a name table.
        for address in &mut port.addresses {
            let needs_names = address.servers.len() > 1
                || state.servers[address.default_server]
                    .core
                    .server_names
                    .iter()
                    .any(|name| name.regex.is_some());
            if !needs_names {
                continue;
            }
            let entries: Vec<(usize, Vec<ServerName>)> = address
                .servers
                .iter()
                .map(|index| (*index, state.servers[*index].core.server_names.clone()))
                .collect();
            address.names = Some(Arc::new(VirtualNames::build(
                &entries,
                address.default_server,
            )));
        }
    }
    Ok(())
}

/// The compiled `stream {}` section as `config::Config` keeps it: servers, ports and the
/// listeners to bind.
#[derive(Debug)]
pub struct StreamConfig {
    /// One entry per `server {}`.
    pub servers: Vec<CompiledServer>,
    /// `cmcf->ports`.
    pub ports: Vec<PortConf>,
    /// `ngx_stream_init_listening`: the listeners the process binds.
    pub listeners: Vec<crate::modules::stream_core::runtime::StreamListener>,
    /// `ngx_stream_upstream_main_conf_t`.
    pub upstreams: Vec<crate::modules::stream_upstream::UpstreamGroup>,
    /// The variable registry the sessions evaluate against.
    pub variables: crate::core::stream::Variables,
    /// The phase handlers, in registration order.
    pub engine: crate::modules::stream_core::phases::PhaseEngine,
}

/// One `server {}` as the runtime needs it.
#[derive(Clone)]
pub struct CompiledServer {
    pub core: Arc<CoreSrvConf>,
    pub conf: SrvConf,
    pub listens: Vec<ListenOpt>,
}

impl std::fmt::Debug for CompiledServer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CompiledServer")
            .field("listens", &self.listens)
            .field("names", &self.core.server_names.len())
            .field("handler", &self.core.handler.is_some())
            .finish()
    }
}

impl StreamConfig {
    /// Freeze the compile-time state into the runtime structure.
    pub fn from_state(state: &StreamState) -> Self {
        let mut engine = crate::modules::stream_core::phases::PhaseEngine::new();
        crate::modules::stream_core::phases::register_handlers(&mut engine, state);
        // `map`, `geo` and `split_clients` declare their variables per block; the providers
        // replace the placeholders the compiler installed for their indices.
        let mut variables = state.variables.clone();
        // The core variables were registered before the block was parsed; re-adding them
        // here would only reorder slots, so the blocks are published on top.
        crate::modules::stream_map::providers(&state.maps, &mut variables);
        crate::modules::stream_geo::providers(&state.geo, &mut variables);
        crate::modules::stream_split_clients::providers(&state.split_clients, &mut variables);

        Self {
            servers: state
                .servers
                .iter()
                .map(|server| CompiledServer {
                    core: Arc::clone(&server.core),
                    conf: server.conf.clone(),
                    listens: server.listens.clone(),
                })
                .collect(),
            ports: state.ports.clone(),
            listeners: state.listeners(),
            upstreams: state
                .upstreams.to_vec(),
            variables,
            engine,
        }
    }
}
#[cfg(test)]
mod stream_variable_tests {
    use crate::config::Config;

    #[test]
    fn return_compiles_core_variables_to_their_slots() {
        let config = Config::parse_at(
            "stream { server { listen 127.0.0.1:19999; return \"x=$remote_addr\"; } }",
            std::path::Path::new("."),
        )
        .expect("config compiles");
        let stream = config.stream.expect("stream section");
        let handler = stream.servers[0]
            .core
            .handler
            .as_ref()
            .expect("handler selected")
            .clone();
        let text = match handler {
            crate::modules::stream_core::conf::ContentHandler::Return(conf) => conf.text.source().to_string(),
            _ => panic!("expected a return handler"),
        };
        assert_eq!(text, "x=$remote_addr");
        // The variable must resolve through the published registry to a core provider.
        let index = stream.variables.index_of("remote_addr").expect("core variable");
        assert_eq!(stream.variables.slot_name(index), Some("remote_addr"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listen_defaults_follow_nginx() {
        let options = ListenOpt::defaults("127.0.0.1:9000").unwrap();
        assert_eq!(options.len(), 1);
        assert_eq!(options[0].address.port(), 9000);
        assert_eq!(options[0].backlog, 511);
        assert!(options[0].ipv6only);
        assert!(!options[0].wildcard);
        let wildcard = ListenOpt::defaults("9000").unwrap();
        assert!(wildcard[0].wildcard);
        assert_eq!(wildcard[0].address, "0.0.0.0:9000".parse().unwrap());
    }

    #[test]
    fn ipv6_wildcard_parses() {
        let options = ListenOpt::defaults("[::]:9000").unwrap();
        assert!(options[0].wildcard);
        assert!(options[0].address.is_ipv6());
    }
}
