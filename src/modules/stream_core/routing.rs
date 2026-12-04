//! Virtual server selection by name (`ngx_stream_core_module.c`).
//!
//! * [`validate_host`] is `ngx_stream_validate_host`: the hand-written scanner that accepts a
//!   host taken from a ClientHello, lower-cases it and strips the port and a trailing dot.
//! * [`VirtualNames`] is `ngx_stream_server_names` plus `ngx_stream_find_virtual_server`: a
//!   perfect-ish hash of exact names, wildcard hashes for `*.example.com` and `www.example.*`,
//!   and the regexes in configuration order. Lookup follows `ngx_hash_find_combined`: exact
//!   name, then the `wc_head` walk towards shorter suffixes, then `wc_tail`, then regexes.
//!
//! The table exists only for an address that carries more than one server or a regex
//! (`ngx_stream_optimize_servers`), which is why [`VirtualNames`] is optional per address.

use super::conf::ServerName;
use std::collections::HashMap;

/// `ngx_stream_virtual_names_t`.
#[derive(Debug, Default, Clone)]
pub struct VirtualNames {
    exact: HashMap<String, usize>,
    wildcard_head: HashMap<String, usize>,
    wildcard_tail: HashMap<String, usize>,
    regex: Vec<(regex::Regex, usize)>,
    /// The address's `default_server`.
    pub default_server: usize,
}

impl VirtualNames {
    /// Build the table from `(server_index, names)` pairs of one address.
    pub fn build(entries: &[(usize, Vec<ServerName>)], default_server: usize) -> Self {
        let mut table = Self {
            default_server,
            ..Default::default()
        };
        for (index, names) in entries {
            for name in names {
                if let Some(regex) = &name.regex {
                    table.regex.push((regex.clone(), *index));
                    continue;
                }
                let lowered = name.name.to_ascii_lowercase();
                if let Some(suffix) = lowered.strip_prefix("*.") {
                    table.wildcard_head.entry(suffix.to_string()).or_insert(*index);
                    continue;
                }
                if let Some(prefix) = lowered.strip_suffix('*') {
                    table.wildcard_tail.entry(prefix.to_string()).or_insert(*index);
                    continue;
                }
                table.exact.entry(lowered).or_insert(*index);
            }
        }
        table
    }

    pub fn is_empty(&self) -> bool {
        self.exact.is_empty()
            && self.wildcard_head.is_empty()
            && self.wildcard_tail.is_empty()
            && self.regex.is_empty()
    }

    /// `ngx_stream_find_virtual_server`: the server index for `host`.
    pub fn find(&self, host: &str) -> Option<usize> {
        let host = host.to_ascii_lowercase();
        if let Some(index) = self.exact.get(&host) {
            return Some(*index);
        }
        // `ngx_hash_find_wc_head`: `a.b.example.com`, then `b.example.com`, then
        // `example.com`; a `*.example.com` entry also answers the bare domain.
        let mut rest: &str = &host;
        loop {
            if let Some(index) = self.wildcard_head.get(rest) {
                return Some(*index);
            }
            match rest.split_once('.') {
                Some((_, tail)) => rest = tail,
                None => break,
            }
        }
        if let Some(index) = self.wildcard_head.get("") {
            return Some(*index);
        }
        // `ngx_hash_find_wc_tail`: a prefix match with at least one character after it.
        let mut best: Option<(usize, usize)> = None;
        for (prefix, index) in &self.wildcard_tail {
            if host.len() > prefix.len() && host.starts_with(prefix.as_str()) {
                let specificity = prefix.len();
                if best.is_none_or(|(known, _)| specificity > known) {
                    best = Some((specificity, *index));
                }
            }
        }
        if let Some((_, index)) = best {
            return Some(index);
        }
        for (regex, index) in &self.regex {
            if regex.is_match(&host) {
                return Some(*index);
            }
        }
        None
    }
}

/// `ngx_stream_validate_host`: canonicalise a host name taken from a datagram.
///
/// `None` is `NGX_DECLINED`: the caller keeps the server it already had.
pub fn validate_host(host: &str) -> Option<String> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum State {
        Start,
        Host,
        IpLiteral,
        End,
        Port,
    }
    let bytes = host.as_bytes();
    let mut state = State::Start;
    let mut dot_position = bytes.len();
    let mut host_len = bytes.len();
    let mut port: u32 = 0;
    let mut index = 0;
    // `ngx_stream_validate_host` accepts the same character classes in `sw_host` and
    // `sw_host_ip_literal`, minus `%` for the literal form. The IP-literal branch is a
    // separate `switch` in C and must not touch `dot_position`.
    let plain_host_char = |ch: u8| -> bool {
        matches!(
            ch,
            b'a'..=b'z'
                | b'A'..=b'Z'
                | b'0'..=b'9'
                | b'-'
                | b'_'
                | b'~'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
        )
    };
    while index < bytes.len() {
        let ch = bytes[index];
        match state {
            State::Start => {
                if ch == b'[' {
                    state = State::IpLiteral;
                    index += 1;
                    continue;
                }
                state = State::Host;
                if !host_char_indexed(ch, index, &mut dot_position) {
                    return None;
                }
            }
            State::Host => {
                if ch == b':' {
                    host_len = index;
                    state = State::Port;
                    index += 1;
                    continue;
                }
                if !host_char_indexed(ch, index, &mut dot_position) {
                    return None;
                }
            }
            State::IpLiteral => {
                if ch == b']' {
                    host_len = index + 1;
                    state = State::End;
                    index += 1;
                    continue;
                }
                if ch == b'%' || !(plain_host_char(ch) || ch == b'.' || ch == b':') {
                    return None;
                }
            }
            State::End => {
                if ch == b':' {
                    state = State::Port;
                    index += 1;
                    continue;
                }
                return None;
            }
            State::Port => {
                if !ch.is_ascii_digit() {
                    return None;
                }
                if port >= 6553 && (port > 6553 || (ch - b'0') > 5) {
                    return None;
                }
                port = port * 10 + u32::from(ch - b'0');
            }
        }
        index += 1;
    }
    if state == State::IpLiteral {
        return None;
    }
    // `ngx_stream_validate_host`: a single trailing dot is stripped (`example.com.` equals
    // `example.com`); a lone dot is rejected.
    if dot_position + 1 == host_len {
        host_len -= 1;
    }
    if host_len == 0 {
        return None;
    }
    Some(host[..host_len].to_ascii_lowercase())
}

/// The host-character check of `sw_host`, updating the last-dot position.
fn host_char_indexed(ch: u8, index: usize, dot_position: &mut usize) -> bool {
    match ch {
        b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'~' => true,
        b'.' => {
            if *dot_position == index.wrapping_sub(1) {
                return false;
            }
            *dot_position = index;
            true
        }
        b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b'%' => {
            true
        }
        _ => false,
    }
}



#[cfg(test)]
mod tests {
    use super::*;

    fn name(value: &str) -> ServerName {
        ServerName {
            name: value.to_string(),
            regex: None,
        }
    }

    fn regex_name(pattern: &str) -> ServerName {
        ServerName {
            name: pattern.to_string(),
            regex: Some(regex::Regex::new(pattern).unwrap()),
        }
    }

    #[test]
    fn exact_names_win() {
        let table = VirtualNames::build(
            &[
                (0, vec![name("a.example.com")]),
                (1, vec![name("b.example.com")]),
            ],
            0,
        );
        assert_eq!(table.find("a.example.com"), Some(0));
        assert_eq!(table.find("B.EXAMPLE.com"), Some(1));
        assert_eq!(table.find("c.example.com"), None);
    }

    #[test]
    fn head_wildcards_cover_the_bare_domain() {
        let table = VirtualNames::build(
            &[
                (0, vec![name("default")]),
                (1, vec![name("*.example.com")]),
            ],
            0,
        );
        assert_eq!(table.find("example.com"), Some(1));
        assert_eq!(table.find("www.example.com"), Some(1));
        assert_eq!(table.find("a.b.example.com"), Some(1));
        assert_eq!(table.find("example.org"), None);
    }

    #[test]
    fn tail_wildcards_match_a_prefix() {
        let table = VirtualNames::build(
            &[
                (0, vec![name("default")]),
                (1, vec![name("www.example.*")]),
            ],
            0,
        );
        assert_eq!(table.find("www.example.com"), Some(1));
        assert_eq!(table.find("www.example."), None);
    }

    #[test]
    fn regexes_are_tried_in_order() {
        let table = VirtualNames::build(
            &[
                (0, vec![name("plain")]),
                (1, vec![regex_name(r"^v\d+\.")]),
                (2, vec![regex_name(r"\.test$")]),
            ],
            0,
        );
        assert_eq!(table.find("v1.example.com"), Some(1));
        assert_eq!(table.find("x.test"), Some(2));
        assert_eq!(table.find("plain"), Some(0));
    }

    #[test]
    fn hosts_are_lowercased_and_stripped() {
        assert_eq!(
            validate_host("WWW.Example.COM").as_deref(),
            Some("www.example.com")
        );
        assert_eq!(validate_host("example.com.").as_deref(), Some("example.com"));
        assert_eq!(
            validate_host("example.com:443").as_deref(),
            Some("example.com")
        );
        assert_eq!(validate_host("[::1]:443").as_deref(), Some("[::1]"));
        assert_eq!(validate_host("[::1]").as_deref(), Some("[::1]"));
    }

    #[test]
    fn invalid_hosts_are_rejected() {
        assert_eq!(validate_host(""), None);
        assert_eq!(validate_host("exa mple.com"), None);
        assert_eq!(validate_host("a..b"), None);
        assert_eq!(validate_host("[::1"), None);
        assert_eq!(validate_host("host:99999"), None);
    }
}
