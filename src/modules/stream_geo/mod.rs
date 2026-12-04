//! `ngx_stream_geo_module`: map the client address to a value by network.
//!
//! ```nginx
//! stream {
//!     geo $remote_addr $geo {
//!         default          0;
//!         127.0.0.1        1;
//!         192.168.0.0/24   2;
//!         ranges;
//!     }
//!     server { listen 12345; set $limited $geo; proxy_pass backend; }
//! }
//! ```
//!
//! `ngx_stream_geo_block` builds a radix tree over the networks (or, with `ranges`, a
//! `0x10000`-slot table of ranges). The lookup walks the tree one bit at a time, so the most
//! specific network wins and `default` is stored at the root. The address is
//! `s->connection->sockaddr` (after `realip`), or the variable named as the optional second
//! argument.
//!
//! The stream module supports IPv4 networks and IPv4-mapped IPv6 peers, as the C code does
//! for `ranges`; the tree form also holds IPv6 networks.

use crate::core::geo;
use crate::core::stream::session::Session;
use crate::core::stream::variables::{Provider, Value};
use crate::core::syntax::Directive;
use crate::core::{Context, DirectiveSpec, Module, ModuleKind};
use anyhow::Result;
use std::collections::HashMap;

pub const MODULE_NAME: &str = "ngx_stream_geo_module";

/// One radix-tree node (`ngx_radix_node_t`): the value stored at this prefix.
#[derive(Clone, Debug, Default)]
struct RadixNode {
    value: Option<usize>,
    children: [Option<Box<RadixNode>>; 2],
}

/// A compiled `geo {}` block.
#[derive(Debug)]
pub struct StreamGeo {
    pub variable: String,
    /// `ctx->index != -1`: the source variable (`geo $addr $value`), else the peer address.
    pub source: Option<String>,
    /// Default value (`default …`), or the value at `INADDR_NONE`.
    default_value: Option<Vec<u8>>,
    tree4: RadixNode,
    tree6: RadixNode,
    /// `ranges`: the `0x10000` table of low-16 ranges per high-16 bucket.
    ranges: Option<Vec<Vec<(u16, u16, usize)>>>,
    /// The deduplicated values, referenced by index.
    values: Vec<Vec<u8>>,
    /// `ctx->no_cacheable` (`volatile`).
    pub nocacheable: bool,
}

impl StreamGeo {
    /// `ngx_stream_geo_cidr_variable` / `ngx_stream_geo_range_variable`.
    pub fn lookup(&self, session: &mut Session) -> Option<Vec<u8>> {
        let address = self.address(session)?;
        match address {
            Address::V4(value) => self.lookup4(value),
            Address::V6(value) => match value.to_ipv4_mapped() {
                Some(mapped) => self.lookup4(u32::from(mapped)),
                None => self.lookup6(value),
            },
            Address::None => self.default_value.clone(),
        }
    }

    /// `ngx_stream_geo_addr`: the peer address or the configured variable.
    fn address(&self, session: &mut Session) -> Option<Address> {
        if let Some(source) = &self.source {
            let value = session.variable(source.trim_start_matches('$'));
            if value.not_found {
                return Some(Address::None);
            }
            let text = value.as_str();
            return match text.parse::<std::net::IpAddr>() {
                Ok(std::net::IpAddr::V4(address)) => Some(Address::V4(u32::from(address))),
                Ok(std::net::IpAddr::V6(address)) => match address.to_ipv4_mapped() {
                    Some(mapped) => Some(Address::V4(u32::from(mapped))),
                    None => Some(Address::V6(address)),
                },
                Err(_) => Some(Address::None),
            };
        }
        match session.remote.address.ip() {
            std::net::IpAddr::V4(address) => Some(Address::V4(u32::from(address))),
            std::net::IpAddr::V6(address) => match address.to_ipv4_mapped() {
                Some(mapped) => Some(Address::V4(u32::from(mapped))),
                None => Some(Address::V6(address)),
            },
        }
    }

    /// The `ranges` table lookup (`ngx_stream_geo_range_variable`).
    fn lookup4(&self, address: u32) -> Option<Vec<u8>> {
        if let Some(ranges) = &self.ranges {
            let high = (address >> 16) as usize;
            let low = (address & 0xffff) as u16;
            if let Some(bucket) = ranges.get(high) {
                for (start, end, value) in bucket {
                    if low >= *start && low <= *end {
                        return self.values.get(*value).cloned();
                    }
                }
            }
            return self.default_value.clone();
        }
        self.walk(&self.tree4, address.to_be_bytes().as_slice(), 32)
    }

    fn lookup6(&self, address: std::net::Ipv6Addr) -> Option<Vec<u8>> {
        self.walk(&self.tree6, &address.octets(), 128)
    }

    /// `ngx_radix32tree_find` / `ngx_radix128tree_find`: follow the bits, remembering the
    /// deepest value seen.
    fn walk(&self, root: &RadixNode, bytes: &[u8], bits: usize) -> Option<Vec<u8>> {
        let mut node = root;
        let mut found = node.value;
        for index in 0..bits {
            let byte = bytes[index / 8];
            let bit = (byte >> (7 - (index % 8))) & 1;
            match &node.children[bit as usize] {
                Some(child) => {
                    node = child;
                    if child.value.is_some() {
                        found = child.value;
                    }
                }
                None => break,
            }
        }
        found.and_then(|index| self.values.get(index).cloned())
    }
}

enum Address {
    V4(u32),
    V6(std::net::Ipv6Addr),
    None,
}

pub struct StreamGeoModule;

impl Module for StreamGeoModule {
    fn name(&self) -> &'static str {
        MODULE_NAME
    }

    fn kind(&self) -> ModuleKind {
        ModuleKind::Stream
    }

    fn directives(&self) -> Vec<DirectiveSpec> {
        vec![DirectiveSpec {
            name: "geo",
            contexts: &[Context::Stream],
            handler: handler_geo,
        }]
    }
}

/// `ngx_stream_geo_block`.
fn handler_geo(view: &mut crate::modules::DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    if directive.args.is_empty() || directive.args.len() > 2 || !directive.has_block() {
        return Err(directive.error("invalid number of arguments in \"geo\" directive"));
    }
    let first = directive.args[0].clone();
    let Some(mut name) = first.strip_prefix('$') else {
        return Err(directive.error(format!("invalid variable name \"{first}\"")));
    };
    let mut source = None;
    if directive.args.len() == 2 {
        // `geo $addr $value`: the first argument is the source address variable.
        source = Some(first.clone());
        let second = directive.args[1].clone();
        let Some(rest) = second.strip_prefix('$') else {
            return Err(directive.error(format!("invalid variable name \"{second}\"")));
        };
        name = Box::leak(rest.to_string().into_boxed_str());
    }
    let variable = name.to_string();
    let mut builder = GeoBuilder::default();
    for child in directive.block()? {
        if child.args.len() == 1 && child.name == "ranges" {
            if builder.entries != 0 {
                return Err(child.error(
                    "the \"ranges\" directive must be the first directive inside \"geo\" block",
                ));
            }
            builder.ranges_mode = true;
            builder.ranges.get_or_insert_with(|| vec![Vec::new(); 0x10000]);
            continue;
        }
        if child.args.len() == 1 && child.name == "volatile" {
            builder.nocacheable = true;
            continue;
        }
        if child.name == "include" {
            let path = view.path(&child.args[0]);
            let text = std::fs::read_to_string(&path).map_err(|error| {
                child.error(format!("open() \"{}\" failed: {error}", path.display()))
            })?;
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let mut fields = line.split_whitespace();
                let (Some(key), Some(value)) = (fields.next(), fields.next()) else {
                    continue;
                };
                builder.apply(child, key, value)?;
                builder.entries += 1;
            }
            continue;
        }
        if child.args.len() != 2 {
            return Err(child.error("invalid number of the geo parameters"));
        }
        builder.apply(child, &child.name, &child.args[1])?;
        builder.entries += 1;
    }
    let nocacheable = builder.nocacheable;
    let geo = builder.finish(variable.clone(), source);
    let state = view.stream_state()?;
    let index = state.variable_index(&variable);
    state.variables.set_nocacheable(index, nocacheable);
    state.geo.push(std::sync::Arc::new(geo));
    Ok(())
}
/// `ngx_stream_geo_ctx_t` plus its radix trees: the state one `geo {}` block builds.
///
/// Nginx keeps these in the directive's `conf` and passes pointers around; grouping them
/// keeps the entry parser readable and mirrors the C context object.
#[derive(Default)]
struct GeoBuilder {
    ranges_mode: bool,
    nocacheable: bool,
    default_value: Option<Vec<u8>>,
    tree4: RadixNode,
    tree6: RadixNode,
    values: Vec<Vec<u8>>,
    value_index: HashMap<Vec<u8>, usize>,
    ranges: Option<Vec<Vec<(u16, u16, usize)>>>,
    /// How many entries were read, so `ranges` can be required to come first.
    entries: usize,
}

impl GeoBuilder {
    /// Intern a value, returning its slot (`ngx_stream_geo_ctx_t.values`).
    fn intern(&mut self, value: &[u8]) -> usize {
        if let Some(existing) = self.value_index.get(value) {
            return *existing;
        }
        let slot = self.values.len();
        self.values.push(value.to_vec());
        self.value_index.insert(value.to_vec(), slot);
        slot
    }

    /// `ngx_stream_geo_range` / `ngx_stream_geo_cidr` for one entry.
    fn apply(&mut self, directive: &Directive, key: &str, value: &str) -> Result<()> {
        let slot = self.intern(value.as_bytes());
        if key == "default" {
            self.default_value = Some(value.as_bytes().to_vec());
            // `default 0.0.0.0/0` and `::/0` are inserted at the root of both trees.
            self.tree4.value = Some(slot);
            self.tree6.value = Some(slot);
            return Ok(());
        }
        if self.ranges_mode {
            return self.apply_range(directive, key, slot);
        }
        let cidr = match geo::parse_cidr(key) {
            Ok(geo::CidrParse::Ok(cidr)) => cidr,
            Ok(geo::CidrParse::MeaninglessBits(cidr)) => {
                log::warn!(
                    "{}:{}: low address bits of {key} are meaningless",
                    directive.file.display(),
                    directive.line
                );
                cidr
            }
            Err(error) => return Err(directive.error(error)),
        };
        let (root, bytes) = match cidr.network {
            std::net::IpAddr::V4(address) => (&mut self.tree4, address.octets().to_vec()),
            std::net::IpAddr::V6(address) => (&mut self.tree6, address.octets().to_vec()),
        };
        let mut node = root;
        for index in 0..usize::from(cidr.prefix) {
            let bit = (bytes[index / 8] >> (7 - (index % 8))) & 1;
            node = node.children[bit as usize].get_or_insert_with(Default::default);
        }
        node.value = Some(slot);
        Ok(())
    }

    /// `ranges`: one `start-end` pair, split over the `high` buckets.
    fn apply_range(&mut self, directive: &Directive, key: &str, slot: usize) -> Result<()> {
        let Some((start, end)) = key.split_once('-') else {
            return Err(directive.error(format!("invalid range \"{key}\"")));
        };
        let start: u32 = start
            .parse::<std::net::Ipv4Addr>()
            .map_err(|_| directive.error(format!("invalid range \"{key}\"")))
            .map(u32::from)?;
        let end: u32 = end
            .parse::<std::net::Ipv4Addr>()
            .map_err(|_| directive.error(format!("invalid range \"{key}\"")))
            .map(u32::from)?;
        if start > end {
            return Err(directive.error(format!("invalid range \"{key}\"")));
        }
        let Some(table) = self.ranges.as_mut() else {
            return Err(directive.error("internal range table missing"));
        };
        let mut cursor = start;
        loop {
            let high = (cursor >> 16) as usize;
            let bucket_end = (((high as u64) << 16) | 0xffff) as u32;
            let segment_end = bucket_end.min(end);
            table[high].push((
                (cursor & 0xffff) as u16,
                (segment_end & 0xffff) as u16,
                slot,
            ));
            if segment_end == end {
                break;
            }
            cursor = segment_end + 1;
        }
        Ok(())
    }

    fn finish(self, variable: String, source: Option<String>) -> StreamGeo {
        StreamGeo {
            variable,
            source,
            default_value: self.default_value,
            tree4: self.tree4,
            tree6: self.tree6,
            ranges: self.ranges,
            values: self.values,
            nocacheable: self.nocacheable,
        }
    }
}


/// Publish the compiled blocks as variable providers.
pub fn providers(
    blocks: &[std::sync::Arc<StreamGeo>],
    variables: &mut crate::core::stream::Variables,
) {
    for block in blocks {
        let name: &'static str = Box::leak(block.variable.clone().into_boxed_str());
        let provider: &'static dyn Provider =
            Box::leak(Box::new(GeoVariable { block: std::sync::Arc::clone(block) }));
        variables.add_provider(name, provider, block.nocacheable);
    }
}

pub struct GeoVariable {
    pub block: std::sync::Arc<StreamGeo>,
}

impl Provider for GeoVariable {
    fn get(&self, session: &mut Session, _name: &str, _upvalue: usize) -> Option<Value> {
        self.block.lookup(session).map(Value::found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a tree from `(network, prefix length, value)` triples; the value vector is
    /// indexed by the slot the node stores.
    fn tree(values: &[(u32, u8, u8)]) -> (RadixNode, Vec<Vec<u8>>) {
        let mut root = RadixNode::default();
        let mut values_out: Vec<Vec<u8>> = Vec::new();
        for (prefix, len, value) in values {
            let mut node = &mut root;
            let bytes = prefix.to_be_bytes();
            for index in 0..usize::from(*len) {
                let bit = (bytes[index / 8] >> (7 - (index % 8))) & 1;
                node = node.children[bit as usize].get_or_insert_with(Default::default);
            }
            let slot = usize::from(*value);
            if values_out.len() <= slot {
                values_out.resize(slot + 1, Vec::new());
            }
            node.value = Some(slot);
            values_out[slot] = vec![*value];
        }
        (root, values_out)
    }

    fn find(root: &RadixNode, values: &[Vec<u8>], address: u32) -> Option<Vec<u8>> {
        let mut node = root;
        let mut found = node.value;
        let bytes = address.to_be_bytes();
        for index in 0..32 {
            let bit = (bytes[index / 8] >> (7 - (index % 8))) & 1;
            match &node.children[bit as usize] {
                Some(child) => {
                    node = child;
                    if child.value.is_some() {
                        found = child.value;
                    }
                }
                None => break,
            }
        }
        found.and_then(|index| values.get(index).cloned())
    }

    #[test]
    fn the_most_specific_network_wins() {
        let (root, values) = tree(&[(0, 0, 9), (0x0a00_0000, 8, 0), (0x0a01_0000, 16, 1)]);
        // Both `10.0.0.0/8` and `10.1.0.0/16` match; the deeper node wins.
        assert_eq!(find(&root, &values, 0x0a00_1234), Some(vec![0]));
        assert_eq!(find(&root, &values, 0x0a01_1234), Some(vec![1]));
        // Anything else falls back to the value stored at the root (`default`).
        assert_eq!(find(&root, &values, 0xc000_0201), Some(vec![9]));
    }

    #[test]
    fn ranges_split_across_buckets() {
        // 0.0.255.250 - 0.1.0.5 spans the 0 and 1 high buckets.
        let start = 0x0000_fffa_u32;
        let end = 0x0001_0005_u32;
        let mut table = vec![Vec::new(); 0x10000];
        let mut cursor = start;
        loop {
            let high = (cursor >> 16) as usize;
            let bucket_end = (((high as u64) << 16) | 0xffff) as u32;
            let segment_end = bucket_end.min(end);
            table[high].push(((cursor & 0xffff) as u16, (segment_end & 0xffff) as u16, 0));
            if segment_end == end {
                break;
            }
            cursor = segment_end + 1;
        }
        assert_eq!(table[0].len(), 1);
        assert_eq!(table[1].len(), 1);
        assert_eq!(table[0][0], (0xfffa, 0xffff, 0));
        assert_eq!(table[1][0], (0, 5, 0));
    }
}
