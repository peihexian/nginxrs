//! `ngx_http_map_module`: build a variable out of a table of source/value pairs.
//!
//! ```nginx
//! map $http_user_agent $mobile {
//!     default       0;
//!     "~*Opera Mini" 1;
//!     "~*Android"    1;
//!     "~*Mobile"     1;
//!     ~Android.*Safari 1;
//! }
//!
//! map $host $backend {
//!     hostnames;
//!     *.example.com  pool_a;
//!     example.com    pool_b;
//!     default        fallback;
//! }
//! ```
//!
//! nginx compiles the block into three structures and looks them up in this order
//! (`ngx_http_map_find`, `c/nginx/src/http/ngx_http_variables.c`):
//!
//! 1. the **hash**, which holds the plain (case-insensitive) keys plus the head/tail wildcard
//!    keys of a `hostnames` map, matched in that order;
//! 2. the **regex list**, in declaration order;
//! 3. the **default**, whose absence yields an empty value (`NGX_HTTP_VARIABLE_NULL_VALUE`).
//!
//! Two details of the C implementation shape this port:
//!
//! * Hash keys are lowered before they are inserted, and the lookup lowercases the subject, so
//!   `hostnames` keys and plain keys are both case-insensitive.
//! * A source starting with `~` is a regex, `~*` makes it case-insensitive, and a leading `\`
//!   escapes a literal key which would otherwise look like a wildcard.
//!
//! | File | Responsibility |
//! |---|---|
//! | [`mod`] | directives, block parser, variable registration |
//! | [`table`] | the compiled lookup table and its matching rules |

pub mod table;

use crate::core::variables::VariableProvider;
use crate::core::{Context, DirectiveSpec, Module, ModuleKind};
use crate::modules::registry::DirectiveView;
use anyhow::Result;

pub use table::{HostnamesMatcher, MapBlock, MapBlocks, MapEntry, MapVariable, providers};

pub const MODULE_NAME: &str = "ngx_http_map_module";

pub struct MapModule;

impl Module for MapModule {
    fn name(&self) -> &'static str {
        MODULE_NAME
    }

    fn kind(&self) -> ModuleKind {
        ModuleKind::Http
    }

    fn http_state(&self) -> Option<crate::core::StateInstance> {
        Some(crate::core::StateInstance::new(MapBlocks::default()))
    }

    fn directives(&self) -> Vec<DirectiveSpec> {
        vec![
            DirectiveSpec {
                name: "map",
                // `NGX_HTTP_MAIN_CONF|NGX_CONF_BLOCK|NGX_CONF_TAKE2`.
                contexts: &[Context::Http],
                handler: parse_map_block,
            },
            DirectiveSpec {
                name: "map_hash_max_size",
                contexts: &[Context::Http],
                handler: parse_hash_max_size,
            },
            DirectiveSpec {
                name: "map_hash_bucket_size",
                contexts: &[Context::Http],
                handler: parse_hash_bucket_size,
            },
        ]
    }

    fn variables(&self) -> Vec<(&'static str, &'static dyn VariableProvider)> {
        // One variable per `map` block, registered while the block is parsed.
        Vec::new()
    }
}

/// `ngx_http_map_conf_t.hash_max_size` / `hash_bucket_size` defaults.
pub const DEFAULT_HASH_MAX_SIZE: usize = 2048;
/// `ngx_cacheline_size`: the bucket size is aligned to it.
pub const CACHE_LINE: usize = 64;

/// Hash tuning lives in the module's main configuration; nginxrs uses exact maps, so the
/// values are validated and recorded but never change behaviour.
#[derive(Clone, Debug, Default)]
pub struct MapTuning {
    pub hash_max_size: Option<usize>,
    pub hash_bucket_size: Option<usize>,
}

fn parse_hash_max_size(view: &mut DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = directive.args[0]
        .parse::<usize>()
        .map_err(|_| directive.error("invalid number"))?;
    let state = view.state::<MapTuning>()?;
    state.hash_max_size = Some(value);
    Ok(())
}

fn parse_hash_bucket_size(view: &mut DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let value = directive.args[0]
        .parse::<usize>()
        .map_err(|_| directive.error("invalid number"))?;
    let state = view.state::<MapTuning>()?;
    state.hash_bucket_size = Some(value);
    Ok(())
}

/// `ngx_http_map_block`: `map $source $variable { … }`.
fn parse_map_block(view: &mut DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    if !directive.has_block() || directive.args.len() != 2 {
        return Err(directive.error("invalid number of the map parameters"));
    }
    let source = crate::core::variables::Template::parse(&directive.args[0])
        .map_err(|error| directive.error(format!("invalid map source: {error}")))?;
    let name = directive.args[1]
        .strip_prefix('$')
        .filter(|name| !name.is_empty())
        .ok_or_else(|| {
            directive.error(format!("invalid variable name \"{}\"", directive.args[1]))
        })?
        .to_string();

    let mut builder = table::Builder::new();
    builder.parse_block(directive.block()?)?;
    let warnings: Vec<String> = builder.warnings().to_vec();
    let block = builder.finish(name, source)?;
    for warning in warnings {
        log::warn!("{warning}");
    }

    let state = view.state::<MapBlocks>()?;
    // `ngx_http_add_variable(…, NGX_HTTP_VAR_CHANGEABLE)`: a later `map` replaces the variable.
    state.insert(block.into());
    Ok(())
}
