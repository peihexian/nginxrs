//! `ngx_proxy_protocol.c`: the PROXY protocol, both directions.
//!
//! * reading: `ngx_proxy_protocol_read` (v1 line and v2 binary header), used by
//!   `listen … proxy_protocol` in `ngx_stream_proxy_protocol_handler`;
//! * writing: `ngx_proxy_protocol_write` / `ngx_proxy_protocol_v2_write`, used by
//!   `proxy_protocol on|v2` in `ngx_stream_proxy_init_upstream`.
//!
//! The reader returns the number of bytes the header occupied so the caller can consume
//! exactly those bytes from the socket, matching `p - buf` in the C handler. A malformed
//! header is `NGX_ERROR`, which the caller turns into a 400 for the session.

use crate::core::stream::session::{Endpoint, ProxyProtocol};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// `NGX_PROXY_PROTOCOL_MAX_HEADER`: the largest header nginx buffers.
pub const MAX_HEADER: usize = 107;

/// The six-byte v2 signature `\r\n\r\n\0\r\nQUIT\n`.
pub const V2_SIGNATURE: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];

#[derive(Debug, PartialEq, Eq)]
pub enum ReadError {
    /// `NGX_ERROR`: the header is malformed or truncated for the available bytes.
    Invalid(&'static str),
    /// `NGX_AGAIN`: more bytes are needed to decide.
    Incomplete,
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReadError::Invalid(reason) => write!(formatter, "invalid PROXY protocol header: {reason}"),
            ReadError::Incomplete => write!(formatter, "incomplete PROXY protocol header"),
        }
    }
}

impl std::error::Error for ReadError {}

/// The result of a successful read: the header and how many bytes it used.
#[derive(Debug)]
pub struct ReadResult {
    pub header: ProxyProtocol,
    pub consumed: usize,
}

/// `ngx_proxy_protocol_read(connection, buf, last)`.
///
/// `buf` must hold at least the bytes received from the client; the function only inspects
/// them. It never reads past `last`.
pub fn read(buf: &[u8]) -> Result<ReadResult, ReadError> {
    if buf.len() >= 12 && buf[..12] == V2_SIGNATURE {
        return read_v2(buf);
    }
    read_v1(buf)
}

fn read_v1(buf: &[u8]) -> Result<ReadResult, ReadError> {
    const LINE: &[u8] = b"PROXY ";
    let Some(end) = buf.windows(2).position(|window| window == b"\r\n") else {
        if buf.len() > MAX_HEADER {
            return Err(ReadError::Invalid("line too long"));
        }
        return Err(ReadError::Incomplete);
    };
    let line = &buf[..end + 2];
    if line.len() > MAX_HEADER {
        return Err(ReadError::Invalid("line too long"));
    }
    if line.len() < LINE.len() || &line[..LINE.len()] != LINE {
        return Err(ReadError::Invalid("no \"PROXY\" header"));
    }
    let text = std::str::from_utf8(&line[LINE.len()..end])
        .map_err(|_| ReadError::Invalid("invalid character"))?;
    let mut fields = text.split(' ');
    let family = fields
        .next()
        .ok_or(ReadError::Invalid("no address family"))?;
    let mut header = ProxyProtocol::default();
    match family {
        "UNKNOWN" => {}
        "TCP4" | "TCP6" | "UDP4" | "UDP6" => {
            let source = fields
                .next()
                .ok_or(ReadError::Invalid("invalid source address"))?;
            let destination = fields
                .next()
                .ok_or(ReadError::Invalid("invalid destination address"))?;
            let source_port = fields
                .next()
                .ok_or(ReadError::Invalid("invalid source port"))?;
            let destination_port = fields
                .next()
                .ok_or(ReadError::Invalid("invalid destination port"))?;
            if fields.next().is_some() {
                return Err(ReadError::Invalid("invalid header"));
            }
            header.src_addr = Some(parse_endpoint(source, source_port, family)?);
            header.dst_addr = Some(parse_endpoint(destination, destination_port, family)?);
        }
        _ => return Err(ReadError::Invalid("invalid address family")),
    }
    Ok(ReadResult {
        header,
        consumed: end + 2,
    })
}

fn parse_endpoint(address: &str, port: &str, family: &str) -> Result<Endpoint, ReadError> {
    let ip: IpAddr = address
        .parse()
        .map_err(|_| ReadError::Invalid("invalid address"))?;
    if family.ends_with('4') && !ip.is_ipv4() {
        return Err(ReadError::Invalid("address family mismatch"));
    }
    if family.ends_with('6') && !ip.is_ipv6() {
        return Err(ReadError::Invalid("address family mismatch"));
    }
    let port: u16 = port
        .parse()
        .map_err(|_| ReadError::Invalid("invalid port"))?;
    if port == 0 {
        return Err(ReadError::Invalid("invalid port"));
    }
    Ok(Endpoint::from_ip(ip, port))
}

fn read_v2(buf: &[u8]) -> Result<ReadResult, ReadError> {
    if buf.len() < 16 {
        return Err(ReadError::Incomplete);
    }
    let version_command = buf[12];
    if version_command >> 4 != 2 {
        return Err(ReadError::Invalid("invalid version"));
    }
    let command = version_command & 0x0F;
    if command > 1 {
        return Err(ReadError::Invalid("invalid command"));
    }
    let family = buf[13];
    let length = usize::from(buf[14]) << 8 | usize::from(buf[15]);
    let total = 16 + length;
    if buf.len() < total {
        return Err(ReadError::Incomplete);
    }
    if length > 65535 {
        return Err(ReadError::Invalid("invalid length"));
    }
    let mut header = ProxyProtocol::default();
    let payload = &buf[16..total];
    if command == 1 {
        // PROXY command: `family` is `AF_INET` << 4 | SOCK_STREAM, and so on.
        let address_length = match family {
            0x11 | 0x12 => 12,
            0x21 | 0x22 => 36,
            0x00 => 0,
            _ => return Err(ReadError::Invalid("unsupported address family")),
        };
        if payload.len() < address_length {
            return Err(ReadError::Invalid("invalid length"));
        }
        match family {
            0x11 | 0x12 => {
                let source = SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(payload[0], payload[1], payload[2], payload[3])),
                    u16::from_be_bytes([payload[8], payload[9]]),
                );
                let destination = SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(payload[4], payload[5], payload[6], payload[7])),
                    u16::from_be_bytes([payload[10], payload[11]]),
                );
                header.src_addr = Some(Endpoint::new(source));
                header.dst_addr = Some(Endpoint::new(destination));
            }
            0x21 | 0x22 => {
                let mut source = [0_u8; 16];
                let mut destination = [0_u8; 16];
                source.copy_from_slice(&payload[0..16]);
                destination.copy_from_slice(&payload[16..32]);
                header.src_addr = Some(Endpoint::new(SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(source)),
                    u16::from_be_bytes([payload[32], payload[33]]),
                )));
                header.dst_addr = Some(Endpoint::new(SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(destination)),
                    u16::from_be_bytes([payload[34], payload[35]]),
                )));
            }
            _ => {}
        }
        read_tlvs(&payload[address_length..], &mut header)?;
    }
    Ok(ReadResult {
        header,
        consumed: total,
    })
}

fn read_tlvs(mut data: &[u8], header: &mut ProxyProtocol) -> Result<(), ReadError> {
    while !data.is_empty() {
        if data.len() < 3 {
            return Err(ReadError::Invalid("invalid TLV"));
        }
        let kind = data[0];
        let length = usize::from(data[1]) << 8 | usize::from(data[2]);
        if data.len() < 3 + length {
            return Err(ReadError::Invalid("invalid TLV length"));
        }
        let value = &data[3..3 + length];
        if kind == 0x01 && !value.is_empty() {
            // `NGX_PROXY_PROTOCOL_TLV_SSL`: bit 0 is the success flag of the client
            // certificate verification (`ngx_proxy_protocol_get_tlv`).
            header.ssl_verified = Some(value[0] & 0x01 != 0);
        }
        header.tlvs.push((kind, value.to_vec()));
        data = &data[3 + length..];
    }
    Ok(())
}

/// `ngx_proxy_protocol_write`: the v1 `PROXY TCP4 …\r\n` line for a session.
pub fn write_v1(remote: &Endpoint, local: &Endpoint) -> Vec<u8> {
    let family = match (remote.address.ip(), local.address.ip()) {
        (IpAddr::V4(_), IpAddr::V4(_)) => "TCP4",
        (IpAddr::V6(_), IpAddr::V6(_)) => "TCP6",
        _ => return write_v1_unknown(),
    };
    format!(
        "PROXY {family} {} {} {} {}\r\n",
        remote.address.ip(),
        local.address.ip(),
        remote.address.port(),
        local.address.port()
    )
    .into_bytes()
}

/// `PROXY UNKNOWN\r\n`, written when the addresses do not agree on a family.
pub fn write_v1_unknown() -> Vec<u8> {
    b"PROXY UNKNOWN\r\n".to_vec()
}

/// `ngx_proxy_protocol_v2_write` with a NULL SSL TLV.
pub fn write_v2(remote: &Endpoint, local: &Endpoint) -> Vec<u8> {
    let mut output = Vec::with_capacity(64);
    output.extend_from_slice(&V2_SIGNATURE);
    // version 2, PROXY command.
    output.push(0x21);
    match (remote.address.ip(), local.address.ip()) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            output.push(0x11); // AF_INET, STREAM
            output.extend_from_slice(&12_u16.to_be_bytes());
            output.extend_from_slice(&source.octets());
            output.extend_from_slice(&destination.octets());
            output.extend_from_slice(&remote.address.port().to_be_bytes());
            output.extend_from_slice(&local.address.port().to_be_bytes());
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            output.push(0x21); // AF_INET6, STREAM
            output.extend_from_slice(&36_u16.to_be_bytes());
            output.extend_from_slice(&source.octets());
            output.extend_from_slice(&destination.octets());
            output.extend_from_slice(&remote.address.port().to_be_bytes());
            output.extend_from_slice(&local.address.port().to_be_bytes());
        }
        _ => {
            // `PROXY` with the UNSPEC family carries no address.
            output.push(0x00);
            output.extend_from_slice(&0_u16.to_be_bytes());
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint(ip: &str, port: u16) -> Endpoint {
        Endpoint::from_ip(ip.parse().unwrap(), port)
    }

    #[test]
    fn v1_header_is_parsed() {
        let input = b"PROXY TCP4 192.0.2.1 192.0.2.11 56324 443\r\n";
        let result = read(input).unwrap();
        let source = result.header.src_addr.unwrap();
        assert_eq!(source.address.ip().to_string(), "192.0.2.1");
        assert_eq!(source.address.port(), 56324);
        assert_eq!(result.consumed, input.len());
    }

    #[test]
    fn v1_unknown_is_accepted() {
        let input = b"PROXY UNKNOWN\r\nGET / HTTP/1.1\r\n";
        let result = read(input).unwrap();
        assert!(result.header.src_addr.is_none());
        assert_eq!(result.consumed, 15);
    }

    #[test]
    fn v1_garbage_is_rejected() {
        assert!(read(b"GET / HTTP/1.1\r\n").is_err());
        assert!(matches!(read(b"PROXY TCP4 1.2.3.4"), Err(ReadError::Incomplete)));
        assert!(read(b"PROXY TCP4 1.2.3.4 1.2.3.5 80 443 extra\r\n").is_err());
    }

    #[test]
    fn v2_round_trips() {
        let source = endpoint("192.0.2.1", 56324);
        let destination = endpoint("192.0.2.11", 443);
        let encoded = write_v2(&source, &destination);
        let decoded = read(&encoded).unwrap();
        assert_eq!(
            decoded.header.src_addr.as_ref().unwrap().address,
            source.address
        );
        assert_eq!(
            decoded.header.dst_addr.as_ref().unwrap().address,
            destination.address
        );
        assert_eq!(decoded.consumed, encoded.len());
    }

    #[test]
    fn v1_round_trips() {
        let source = endpoint("2001:db8::1", 4242);
        let destination = endpoint("2001:db8::2", 443);
        let encoded = write_v1(&source, &destination);
        let decoded = read(&encoded).unwrap();
        assert_eq!(decoded.header.src_addr.unwrap().address.port(), 4242);
    }

    #[test]
    fn v2_tlvs_are_collected() {
        let mut packet = Vec::new();
        packet.extend_from_slice(&V2_SIGNATURE);
        packet.push(0x21);
        packet.push(0x11);
        let payload: Vec<u8> = vec![
            192, 0, 2, 1, 192, 0, 2, 11, 0xDC, 0x04, 0x01, 0xBB, // addresses
        ];
        let mut tlvs = vec![0x01, 0x00, 0x05, 0x21, 0, 0, 0, 0];
        let mut body = payload.clone();
        body.append(&mut tlvs);
        packet.extend_from_slice(&(body.len() as u16).to_be_bytes());
        packet.extend_from_slice(&body);
        let result = read(&packet).unwrap();
        assert_eq!(result.header.ssl_verified, Some(true));
        assert_eq!(result.header.tlvs.len(), 1);
    }
}
