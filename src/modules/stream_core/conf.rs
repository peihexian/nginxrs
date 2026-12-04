//! Stream server configuration (`ngx_stream_core_srv_conf_t` and the `srv_conf` array).
//!
//! An HTTP module inherits its configuration through `location` blocks; a stream module has
//! exactly one configuration per `server {}`, merged once against the `stream {}` defaults by
//! the module's `merge_srv_conf` callback. [`SrvConf`] reproduces that array: one entry per
//! stream module, `Arc`-shared with the `stream {}` parent until a directive writes to it.

use crate::core::stream::variables::{Provider, Value, Variables};
use std::any::Any;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

/// `ngx_stream_core_srv_conf_t`, minus the fields owned by other modules.
#[derive(Clone, Debug)]
pub struct CoreSrvConf {
    /// `ngx_stream_server_name_t` names, lower-cased, plus `~` regex entries.
    pub server_names: Vec<ServerName>,
    pub tcp_nodelay: bool,
    pub preread_buffer_size: usize,
    pub preread_timeout: Duration,
    pub resolver_timeout: Duration,
    pub proxy_protocol_timeout: Duration,
    /// The `resolver` statement, kept for validation and diagnostics.
    pub resolver: Option<Vec<String>>,
    pub error_log: Option<String>,
    /// `cscf->handler`: set by `proxy_pass`, `return` or `pass`.
    pub handler: Option<ContentHandler>,
}

impl CoreSrvConf {
    /// `ngx_stream_core_create_srv_conf` + `ngx_stream_core_merge_srv_conf` defaults.
    pub fn with_defaults() -> Self {
        Self {
            server_names: Vec::new(),
            tcp_nodelay: true,
            preread_buffer_size: 16 * 1024,
            preread_timeout: Duration::from_secs(30),
            resolver_timeout: Duration::from_secs(30),
            proxy_protocol_timeout: Duration::from_secs(30),
            resolver: None,
            error_log: None,
            handler: None,
        }
    }

    /// `$server_name`: the first name, without a leading dot
    /// (`ngx_stream_core_merge_srv_conf`).
    pub fn server_name(&self) -> String {
        match self.server_names.first() {
            Some(name) => name.name.strip_prefix('.').unwrap_or(&name.name).to_string(),
            None => String::new(),
        }
    }
}

impl Default for CoreSrvConf {
    fn default() -> Self {
        Self::with_defaults()
    }
}

/// `ngx_stream_server_name_t`.
#[derive(Clone, Debug)]
pub struct ServerName {
    pub name: String,
    /// Compiled `~` regex name.
    pub regex: Option<regex::Regex>,
}

/// The content handler a server uses (`cscf->handler`).
#[derive(Clone)]
pub enum ContentHandler {
    /// `ngx_stream_proxy_handler`.
    Proxy(Arc<crate::modules::stream_proxy::conf::ProxySrvConf>),
    /// `ngx_stream_return_handler`.
    Return(Arc<crate::modules::stream_return::ReturnSrvConf>),
    /// `ngx_stream_pass_handler`.
    Pass(Arc<crate::modules::stream_pass::PassSrvConf>),
}

impl std::fmt::Debug for ContentHandler {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ContentHandler::Proxy(_) => formatter.write_str("ContentHandler::Proxy"),
            ContentHandler::Return(conf) => formatter
                .debug_tuple("ContentHandler::Return")
                .field(&conf.text.source())
                .finish(),
            ContentHandler::Pass(conf) => formatter
                .debug_tuple("ContentHandler::Pass")
                .field(&conf.target_text())
                .finish(),
        }
    }
}

/// A server's `srv_conf` array: module name → configuration, copy-on-write.
#[derive(Clone, Default)]
pub struct SrvConf {
    entries: HashMap<&'static str, Arc<dyn Any + Send + Sync>>,
}

impl SrvConf {
    pub fn new() -> Self {
        Self::default()
    }

    /// Borrow the configuration of `module` with its concrete type.
    pub fn view<T: 'static>(&self, module: &str) -> Option<&T> {
        self.entries
            .get(module)
            .and_then(|entry| entry.downcast_ref::<T>())
    }

    /// Clone the configuration of `module`.
    pub fn get<T: Clone + 'static>(&self, module: &str) -> Option<T> {
        self.entries
            .get(module)
            .and_then(|entry| entry.downcast_ref::<T>())
            .cloned()
    }

    /// Store the configuration of `module`.
    pub fn set<T: Any + Send + Sync>(&mut self, module: &'static str, value: T) {
        self.entries.insert(module, Arc::new(value));
    }

    pub fn has(&self, module: &str) -> bool {
        self.entries.contains_key(module)
    }

    /// Create-or-update the configuration of `module`: the inherited value is cloned first
    /// and then updated, like `ngx_conf_merge_*` followed by a slot assignment.
    pub fn update<T, F>(&mut self, module: &'static str, default: impl FnOnce() -> T, update: F)
    where
        T: Clone + Any + Send + Sync,
        F: FnOnce(&mut T),
    {
        let existing = self
            .entries
            .get(module)
            .and_then(|entry| entry.downcast_ref::<T>())
            .cloned();
        let mut value = match existing {
            Some(value) => value,
            None => default(),
        };
        update(&mut value);
        self.entries.insert(module, Arc::new(value));
    }

    /// Copy every entry of `parent` this array does not define yet
    /// (`ngx_stream_*_merge_srv_conf` inheriting from `stream {}`).
    pub fn inherit_missing_from(&mut self, parent: &SrvConf) {
        for (name, value) in &parent.entries {
            self.entries.entry(*name).or_insert_with(|| Arc::clone(value));
        }
    }

    /// Module names present in this array, sorted (diagnostics).
    pub fn module_names(&self) -> Vec<&'static str> {
        let mut names: Vec<&'static str> = self.entries.keys().copied().collect();
        names.sort_unstable();
        names
    }
}

impl std::fmt::Debug for SrvConf {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SrvConf")
            .field("modules", &self.module_names())
            .finish()
    }
}

/// Placeholder provider for a variable declared by a block before the block publishes its
/// own provider (`ngx_stream_add_variable` followed by `var->get_handler = …`).
pub struct Placeholder;
static PLACEHOLDER: Placeholder = Placeholder;

impl Provider for Placeholder {
    fn get(&self, _: &mut crate::core::stream::Session, _: &str, _: usize) -> Option<Value> {
        None
    }
}

/// Declare a variable (`ngx_stream_get_variable_index`); returns its slot index.
pub fn declare_variable(variables: &mut Variables, name: &str) -> usize {
    let owned: &'static str = Box::leak(name.to_ascii_lowercase().into_boxed_str());
    variables.add_provider(owned, &PLACEHOLDER, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Debug, Default, PartialEq)]
    struct Demo {
        value: u32,
    }

    #[test]
    fn update_creates_then_merges() {
        let mut conf = SrvConf::new();
        conf.update::<Demo, _>("demo", Demo::default, |demo| demo.value = 1);
        assert_eq!(conf.view::<Demo>("demo"), Some(&Demo { value: 1 }));
        conf.update::<Demo, _>("demo", Demo::default, |demo| demo.value += 1);
        assert_eq!(conf.view::<Demo>("demo"), Some(&Demo { value: 2 }));
    }

    #[test]
    fn inheritance_keeps_local_values() {
        let mut parent = SrvConf::new();
        parent.set("a", Demo { value: 10 });
        parent.set("b", Demo { value: 20 });
        let mut child = SrvConf::new();
        child.set("a", Demo { value: 1 });
        child.inherit_missing_from(&parent);
        assert_eq!(child.view::<Demo>("a"), Some(&Demo { value: 1 }));
        assert_eq!(child.view::<Demo>("b"), Some(&Demo { value: 20 }));
    }

    #[test]
    fn server_name_strips_leading_dot() {
        let conf = CoreSrvConf {
            server_names: vec![
                ServerName {
                    name: ".example.com".to_string(),
                    regex: None,
                },
                ServerName {
                    name: "other".to_string(),
                    regex: None,
                },
            ],
            ..CoreSrvConf::with_defaults()
        };
        assert_eq!(conf.server_name(), "example.com");
    }
}
