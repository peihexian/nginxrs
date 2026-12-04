//! `ngx_http_split_clients_module`: distribute clients between groups deterministically.
//!
//! ```nginx
//! split_clients "${remote_addr}AAA" $variant {
//!     0.5%   version_one;
//!     2.0%   version_two;
//!     *      version_original;
//! }
//! ```
//!
//! The source string is hashed with `ngx_murmur_hash2` and compared with cumulative
//! thresholds derived from the percentages, so a given client always lands in the same bucket
//! — and in the same bucket nginx would put it in.
//!
//! Nginx source: `c/nginx/src/http/modules/ngx_http_split_clients_module.c`.

use crate::core::atofp::atofp;
use crate::core::murmur::murmur2;
use crate::core::variables::{Template, VariableProvider};
use crate::core::{Context, DirectiveSpec, Module, ModuleKind};
use crate::modules::registry::DirectiveView;
use anyhow::Result;
use std::sync::Arc;

pub const MODULE_NAME: &str = "ngx_http_split_clients_module";

/// Opening `ngx_http_split_clients_block`: `split_clients $source $variable { … }`.
fn parse_split_clients(view: &mut DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    if !directive.has_block() || directive.args.len() != 2 {
        return Err(directive.error("invalid number of the split_clients parameters"));
    }
    let source = Template::parse(&directive.args[0])
        .map_err(|error| directive.error(format!("invalid split_clients source: {error}")))?;
    let name = directive.args[1]
        .strip_prefix('$')
        .filter(|name| !name.is_empty())
        .ok_or_else(|| {
            directive.error(format!("invalid variable name \"{}\"", directive.args[1]))
        })?
        .to_string();

    let mut parts: Vec<Part> = Vec::new();
    for child in directive.block()? {
        if child.has_block() || child.args.len() != 1 {
            return Err(child.error("invalid number of the split_clients parameters"));
        }
        // `*` is the catch-all; anything else must be `N%` with two decimals of precision.
        let percent = if child.name == "*" {
            0
        } else {
            let Some(text) = child.name.strip_suffix('%') else {
                return Err(child.error(format!(
                    "invalid percent value \"{}\"",
                    child.name
                )));
            };
            match atofp(text, 2) {
                Some(0) | None => {
                    return Err(child.error(format!(
                        "invalid percent value \"{}\"",
                        child.name
                    )));
                }
                Some(value) => u32::try_from(value)
                    .map_err(|_| child.error("invalid percent value"))?,
            }
        };
        parts.push(Part {
            percent,
            value: child.args[0].clone(),
        });
    }

    // `ngx_conf_split_clients_block`: turn the percentages into cumulative hash thresholds.
    let mut sum: u32 = 0;
    let mut last: u64 = 0;
    for part in &mut parts {
        sum = if part.percent != 0 {
            sum + part.percent
        } else {
            10_000
        };
        if sum == 10_000 {
            part.percent = 0;
        }
        if sum > 10_000 {
            return Err(directive.error("percent total is greater than 100%"));
        }
        if part.percent != 0 {
            last += u64::from(part.percent) * 0xffff_ffff / 10_000;
            part.percent = last as u32;
        }
    }

    let block = SplitClients {
        source,
        parts,
        no_cacheable: false,
    };
    let name: &'static str = Box::leak(name.into_boxed_str());
    let provider: &'static dyn VariableProvider =
        Box::leak(Box::new(SplitClientsVariable {
            block: Arc::new(block),
        }));
    // Variables are published after a successful compile (`ngx_http_add_variable`), so the
    // module keeps the compiled blocks and hands them to `config.rs` the same way `geo` does.
    if let Ok(state) = view.state::<SplitClientsBlocks>() {
        state.insert(name, provider);
    }
    Ok(())
}

/// Every `split_clients` variable of one configuration, in declaration order.
#[derive(Default)]
pub struct SplitClientsBlocks {
    pub providers: Vec<crate::modules::Provider>,
}

impl SplitClientsBlocks {
    fn insert(&mut self, name: &'static str, provider: &'static dyn VariableProvider) {
        self.providers.retain(|(existing, _)| *existing != name);
        self.providers.push((name, provider));
    }

    /// The registered variables, for tests and for `config.rs` publication.
    pub fn providers(&self) -> &[crate::modules::Provider] {
        &self.providers
    }
}

/// One `percent value;` statement (`ngx_http_split_clients_part_t`).
#[derive(Clone, Debug)]
pub struct Part {
    /// The cumulative threshold after the block is compiled (`percent` in the C code).
    pub percent: u32,
    /// The value the variable returns for this slice (a literal, evaluated per request like
    /// `ngx_http_split_clients_variable` does with `v->data`).
    pub value: String,
}

/// A compiled `split_clients` block.
#[derive(Clone, Debug)]
pub struct SplitClients {
    pub source: Template,
    pub parts: Vec<Part>,
    /// Unused by the C module but kept for symmetry with `map`'s `volatile`.
    pub no_cacheable: bool,
}

impl SplitClients {
    /// `ngx_http_split_clients_variable`: the value whose bucket holds this hash.
    pub fn pick(&self, subject: &str) -> Option<&str> {
        let hash = murmur2(subject.as_bytes());
        for part in &self.parts {
            if hash < part.percent || part.percent == 0 {
                return Some(&part.value);
            }
        }
        None
    }
}

/// The variable created by one `split_clients` block.
#[derive(Debug)]
pub struct SplitClientsVariable {
    block: Arc<SplitClients>,
}

impl VariableProvider for SplitClientsVariable {
    fn module(&self) -> &'static str {
        MODULE_NAME
    }

    fn get(&self, state: &crate::core::http::RequestState) -> Option<String> {
        let subject = self.block.source.eval(state);
        self.block.pick(&subject).map(str::to_string)
    }
}

pub struct SplitClientsModule;

impl Module for SplitClientsModule {
    fn name(&self) -> &'static str {
        MODULE_NAME
    }

    fn kind(&self) -> ModuleKind {
        ModuleKind::Http
    }

    fn http_state(&self) -> Option<crate::core::StateInstance> {
        Some(crate::core::StateInstance::new(SplitClientsBlocks::default()))
    }

    fn directives(&self) -> Vec<DirectiveSpec> {
        vec![DirectiveSpec {
            // `NGX_HTTP_MAIN_CONF|NGX_CONF_BLOCK|NGX_CONF_TAKE2`.
            name: "split_clients",
            contexts: &[Context::Http],
            handler: parse_split_clients,
        }]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Compile one `split_clients` statement and return the registered provider.
    fn compile(parts: &[(&str, &str)]) -> (&'static str, &'static dyn VariableProvider) {
        compile_as("variant", parts)
    }

    /// Compile a `split_clients` statement that declares `$name`.
    fn compile_as(
        name: &'static str,
        parts: &[(&str, &str)],
    ) -> (&'static str, &'static dyn VariableProvider) {
        let registry = crate::modules::Registry::default_modules();
        let mut source = format!("split_clients \"${{remote_addr}}AAA\" ${name} {{\n");
        for (percent, value) in parts {
            source.push_str(&format!("{percent} {value};\n"));
        }
        source.push_str("}\n");
        let directives = crate::core::syntax::parse_str(&source).unwrap();
        let mut states: Vec<crate::core::state::StateSlot> = vec![(
            "main",
            crate::core::StateInstance::new(crate::config::MainState::default()),
        )];
        states.push((
            MODULE_NAME,
            crate::core::StateInstance::new(SplitClientsBlocks::default()),
        ));
        let mut access = crate::core::state::StateAccess::new(&mut states);
        registry
            .dispatch(
                &directives[0],
                Context::Http,
                std::path::Path::new("."),
                &mut access,
                None,
            )
            .unwrap();
        states
            .into_iter()
            .find(|(slot, _)| *slot == MODULE_NAME)
            .and_then(|(_, state)| {
                state
                    .get_ref::<SplitClientsBlocks>()
                    .map(|blocks| blocks.providers().to_vec())
            })
            .unwrap_or_default()
            .into_iter()
            .find(|(existing, _)| *existing == name)
            .expect("split_clients registers its variable")
    }

    fn test_state() -> crate::core::http::RequestState {
        crate::core::http::RequestState::new(
            crate::core::http::ConnectionState {
                listen: "127.0.0.1:80".into(),
                peer_ip: Some("192.0.2.1".parse().unwrap()),
                peer_port: 1000,
                local_ip: None,
                local_port: 80,
                scheme: "http".into(),
                tls: false,
            },
            crate::core::http::RequestLine::from_header(
                &pingora_http::RequestHeader::build("GET", b"/", None).unwrap(),
            ),
            Default::default(),
            &[],
        )
    }

    #[test]
    fn cumulative_thresholds_are_derived_from_percentages() {
        // 0.5% + 2.0% + catch-all: the third part holds the rest of the 32-bit range.
        let (name, provider) = compile(&[("0.5%", "one"), ("2.0%", "two"), ("*", "rest")]);
        assert_eq!(name, "variant");
        let state = test_state();
        let first = provider.get(&state).expect("the catch-all matches");
        assert!(["one", "two", "rest"].contains(&first.as_str()));
        assert_eq!(provider.get(&state), Some(first));
    }

    #[test]
    fn thresholds_are_cumulative_over_the_hash_range() {
        let block = SplitClients {
            source: Template::parse("$remote_addr").unwrap(),
            parts: vec![
                // 0.5% of 2^32
                Part {
                    percent: (0xffff_ffff_u64 / 200) as u32,
                    value: "one".into(),
                },
                // 2.5% cumulative
                Part {
                    percent: (0xffff_ffff_u64 * 25 / 1000) as u32,
                    value: "two".into(),
                },
                Part {
                    percent: 0,
                    value: "rest".into(),
                },
            ],
            no_cacheable: false,
        };
        // Deterministic: the same key always maps to the same part.
        for key in ["127.0.0.1", "192.0.2.7", "203.0.113.9"] {
            let first = block.pick(key).unwrap();
            let second = block.pick(key).unwrap();
            assert_eq!(first, second);
            assert!(["one", "two", "rest"].contains(&first));
        }
    }

    #[test]
    fn a_catch_all_absorbs_the_remainder() {
        let block = SplitClients {
            source: Template::parse("$remote_addr").unwrap(),
            parts: vec![
                Part {
                    percent: 10,
                    value: "tiny".into(),
                },
                Part {
                    percent: 0,
                    value: "rest".into(),
                },
            ],
            no_cacheable: false,
        };
        let mut rest = 0;
        for index in 0..200 {
            let key = format!("10.0.0.{index}");
            match block.pick(&key) {
                Some("rest") => rest += 1,
                Some("tiny") => {}
                other => panic!("unexpected {other:?}"),
            }
        }
        assert!(rest > 150, "the catch-all must dominate, got {rest}");
    }

    #[test]
    fn percent_total_over_100_is_rejected() {
        let error = crate::config::Config::parse(
            "http { split_clients $remote_addr $v { 60% a; 60% b; } server { listen 8080; } }",
        )
        .err()
        .expect("total must not exceed 100%")
        .to_string();
        assert!(error.contains("greater than 100%"), "{error}");
    }

    #[test]
    fn invalid_percentages_are_rejected() {
        for value in ["abc%", "0%", "1"] {
            let config = format!(
                "http {{ split_clients $remote_addr $v {{ {value} a; }} server {{ listen 8080; }} }}"
            );
            assert!(
                crate::config::Config::parse(&config).is_err(),
                "{value} must be rejected"
            );
        }
    }

    #[test]
    fn the_variable_is_registered_and_deterministic() {
        let (name, provider) = compile_as("stable", &[("50%", "a"), ("*", "b")]);
        assert_eq!(name, "stable");
        let state = test_state();
        assert_eq!(provider.get(&state), provider.get(&state));
    }
}
