//! Module registry and the built-in module set.

pub mod access;
pub mod addition;
pub mod auth_basic;
pub mod autoindex;
pub mod balancer;
pub mod body;
pub mod browser;
pub mod ctx;
pub mod charset;
pub mod core_conf;
pub mod degradation;
pub mod empty_gif;
pub mod error_page;
pub mod expires;
pub mod filters;
pub mod flv;
pub mod geo;
pub mod geoip;
pub mod gunzip;
pub mod grpc;
pub mod gzip;
pub mod gzip_static;
pub mod headers;
pub mod http_core;
pub mod index;
pub mod json;
pub mod limit_conn;
pub mod limit_req;
pub mod location;
pub mod log;
pub mod lua;
pub mod map;
pub mod mirror;
pub mod proxy;
pub mod proxy_buffer;
pub mod proxy_cache;
pub mod proxy_rewrite;
pub mod proxy_tls;
pub mod random_index;
pub mod realip;
pub mod referer;
pub mod registry;
pub mod respond;
pub mod secure_link;
pub mod server_state;
pub mod rewrite;
pub mod split_clients;
pub mod ssl;
pub mod static_files;
pub mod stream_access;
pub mod stream_core;
pub mod stream_geo;
pub mod stream_limit_conn;
pub mod stream_log;
pub mod stream_map;
pub mod stream_pass;
pub mod stream_proxy;
pub mod stream_realip;
pub mod stream_return;
pub mod stream_set;
pub mod stream_split_clients;
pub mod stream_ssl;
pub mod stream_ssl_preread;
pub mod stream_upstream;
pub mod stub_status;
pub mod sub_filter;
pub mod upstream;
pub mod upstream_protocols;
pub mod uri;
pub mod writer;

pub use registry::{DirectiveView, Registry};

/// A `(name, provider)` pair describing one variable.
pub type Provider = (
    &'static str,
    &'static dyn crate::core::variables::VariableProvider,
);

use std::sync::OnceLock;

/// Variables registered while the configuration is compiled.
///
/// `geo`, `map`, `split_clients` and `json_set` declare their variables while the block is
/// parsed (`ngx_http_add_variable`), so the names only exist after parsing; this table is
/// published once by [`set_dynamic_providers`] immediately after a successful compile, and
/// lets [`crate::core::http::RequestState::variable`] reach them without giving the HTTP core a
/// dependency on any of those modules.
///
/// The provider objects themselves are leaked, so the table (and every request that borrows
/// it) stays valid for the life of the process even across a reload.
static DYNAMIC_PROVIDERS: OnceLock<Vec<Provider>> = OnceLock::new();

/// Publish the dynamic provider table (called once after a successful compile).
///
/// A reload publishes a *superseding* table: providers of the new configuration are appended
/// after any already-registered pointer, and request lookup takes the last match, so the new
/// names win without invalidating borrowed snapshots of the old table.
pub fn set_dynamic_providers(providers: Vec<Provider>) {
    let names: Vec<&'static str> = providers
        .iter()
        .map(|(name, _)| Box::leak(name.to_string().into_boxed_str()) as &'static str)
        .collect();
    let owned: Vec<Provider> = providers;
    let combined = match DYNAMIC_PROVIDERS.get() {
        Some(existing) => {
            let mut merged = existing.clone();
            for ((_, provider), owned_name) in owned.into_iter().zip(names) {
                let entry: Provider = (owned_name, provider);
                if let Some(slot) = merged.iter_mut().find(|(name, _)| *name == entry.0) {
                    *slot = entry;
                } else {
                    merged.push(entry);
                }
            }
            merged
        }
        None => owned
            .into_iter()
            .zip(names)
            .map(|((_, provider), name)| (name, provider) as Provider)
            .collect(),
    };
    let _ = DYNAMIC_PROVIDERS.set(combined);
}

/// Every variable that was registered while parsing (`geo`, `map`, `split_clients`).
pub fn dynamic_providers() -> &'static [Provider] {
    DYNAMIC_PROVIDERS.get().map(Vec::as_slice).unwrap_or(&[])
}

/// Variable providers contributed by the built-in modules, in Nginx module order.
///
/// The registry declares the same providers through [`crate::core::Module::variables`];
/// this table lets request-scoped helpers rebuild a [`crate::core::http::RequestState`]
/// without reaching into the registry.
pub const PROVIDERS: &[Provider] = &[
    ("realip_remote_addr", &realip::REALIP_REMOTE_ADDR),
    ("realip_remote_port", &realip::REALIP_REMOTE_PORT),
    ("upstream_cache_status", &proxy::CACHE_STATUS),
];
