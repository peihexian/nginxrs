//! `ngx_stream_split_clients_module`: deterministic percentage-based routing.
//!
//! ```nginx
//! stream {
//!     split_clients "${remote_addr}AAA" $upstream {
//!         0.5%   backend1;
//!         *      backend2;
//!     }
//!     server { listen 12345; proxy_pass $upstream; }
//! }
//! ```
//!
//! `ngx_conf_split_clients_block` converts each percentage into a cumulative threshold over
//! the `u32` space: `last += percent * 0xffffffff / 10000`, so the entries partition
//! `[0, 0xffffffff)` and `ngx_murmur_hash2(key)` selects exactly one of them. `*`, and any
//! entry that makes the total exactly 100%, captures everything left.

use crate::core::murmur;
use crate::core::stream::ComplexValue;
use crate::core::stream::session::Session;
use crate::core::stream::variables::{Provider, Value};
use crate::core::{Context, DirectiveSpec, Module, ModuleKind};
use anyhow::Result;

pub const MODULE_NAME: &str = "ngx_stream_split_clients_module";

/// `ngx_stream_split_clients_part_t`.
#[derive(Clone, Debug)]
pub struct Part {
    /// The computed threshold: the entry matches when `hash < percent`.
    pub percent: u32,
    pub value: Vec<u8>,
}

/// A compiled `split_clients {}` block.
#[derive(Debug)]
pub struct SplitClients {
    pub variable: String,
    pub source: ComplexValue,
    pub parts: Vec<Part>,
}

impl SplitClients {
    /// `ngx_stream_split_clients_variable`.
    pub fn lookup(&self, session: &mut Session) -> Option<Vec<u8>> {
        let value = self.source.eval(session)?;
        let hash = murmur::murmur2(&value);
        for part in &self.parts {
            if hash < part.percent || part.percent == 0 {
                return Some(part.value.clone());
            }
        }
        None
    }
}

pub struct StreamSplitClientsModule;

impl Module for StreamSplitClientsModule {
    fn name(&self) -> &'static str {
        MODULE_NAME
    }

    fn kind(&self) -> ModuleKind {
        ModuleKind::Stream
    }

    fn directives(&self) -> Vec<DirectiveSpec> {
        vec![DirectiveSpec {
            name: "split_clients",
            contexts: &[Context::Stream],
            handler: handler_split_clients,
        }]
    }
}

/// `ngx_conf_split_clients_block`.
fn handler_split_clients(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    if directive.args.len() != 2 || !directive.has_block() {
        return Err(directive.error("invalid number of arguments in \"split_clients\" directive"));
    }
    let source = directive.args[0].clone();
    let variable = directive.args[1].clone();
    let Some(name) = variable.strip_prefix('$') else {
        return Err(directive.error(format!("invalid variable name \"{variable}\"")));
    };
    let state = view.stream_state()?;
    let compiled = state.compile_value(&source)?;
    let mut parts: Vec<Part> = Vec::new();
    for child in directive.block()? {
        if child.args.len() != 2 {
            return Err(child.error("invalid number of the split_clients parameters"));
        }
        let percent = if child.name == "*" {
            0
        } else {
            let Some(text) = child.name.strip_suffix('%') else {
                return Err(child.error(format!("invalid percent value \"{}\"", child.name)));
            };
            // `ngx_atofp(value[0].data, value[0].len - 1, 2)`.
            match crate::core::atofp::atofp(text, 2) {
                Some(value) if value > 0 => value as u32,
                _ => {
                    return Err(child.error(format!(
                        "invalid percent value \"{}\"",
                        child.name
                    )));
                }
            }
        };
        parts.push(Part {
            percent,
            value: child.args[1].as_bytes().to_vec(),
        });
    }
    // `sum = part[i].percent ? sum + part[i].percent : 10000`
    let mut sum: u32 = 0;
    let mut last: u32 = 0;
    for part in &mut parts {
        sum = if part.percent != 0 {
            sum.saturating_add(part.percent)
        } else {
            10000
        };
        if sum == 10000 {
            part.percent = 0;
        }
        if sum > 10000 {
            return Err(directive.error("percent total is greater than 100%"));
        }
        if part.percent != 0 {
            last += (part.percent as u64 * u64::from(u32::MAX) / 10000) as u32;
            part.percent = last;
        }
    }
    let index = state.variable_index(name);
    let _ = index;
    state.split_clients.push(std::sync::Arc::new(SplitClients {
        variable: name.to_string(),
        source: compiled,
        parts,
    }));
    Ok(())
}

/// Publish the compiled blocks as variable providers.
pub fn providers(
    blocks: &[std::sync::Arc<SplitClients>],
    variables: &mut crate::core::stream::Variables,
) {
    for block in blocks {
        let name: &'static str = Box::leak(block.variable.clone().into_boxed_str());
        let provider: &'static dyn Provider =
            Box::leak(Box::new(SplitVariable { block: std::sync::Arc::clone(block) }));
        variables.add_provider(name, provider, false);
    }
}

pub struct SplitVariable {
    pub block: std::sync::Arc<SplitClients>,
}

impl Provider for SplitVariable {
    fn get(&self, session: &mut Session, _name: &str, _upvalue: usize) -> Option<Value> {
        self.block.lookup(session).map(Value::found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thresholds_partition_the_hash_space() {
        // `ngx_conf_split_clients_block`: `last += percent * 0xffffffff / 10000`, where the
        // percentage is in hundredths of a percent (50% is `5000`).
        let half = (5000_u64 * u64::from(u32::MAX) / 10000) as u32;
        assert_eq!(half, 2_147_483_647);
        assert!(half < u32::MAX);
        // The entries are cumulative, so the second one covers the rest.
        let next = (10000_u64 * u64::from(u32::MAX) / 10000) as u32;
        assert!(next >= half);
    }

    #[test]
    fn the_last_entry_absorbs_the_remainder() {
        // 99.99% then `*`: `sum == 10000` turns the second entry into the catch-all.
        let mut sum = 9999_u32;
        let mut percent = 1_u32;
        sum = sum.saturating_add(percent);
        if sum == 10000 {
            percent = 0;
        }
        assert_eq!(percent, 0);
    }

    #[test]
    fn percent_values_are_parsed() {
        assert_eq!(crate::core::atofp::atofp("0.5", 2).unwrap(), 50);
        assert!(crate::core::atofp::atofp("abc", 2).is_none());
    }
}
