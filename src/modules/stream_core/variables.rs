//! `ngx_stream_variables.c`: the variables every stream session provides.
//!
//! These are the names `ngx_stream_core_variables` declares, evaluated against the session
//! exactly as their C handlers do. They are registered into the stream registry once the
//! `stream {}` block has been compiled, so the providers that a block declared keep their
//! own slots.

use crate::core::stream::msec::render_msec;
use crate::core::stream::session::{ListenerProtocol, Session};
use crate::core::stream::variables::{Provider, Value, Variables};

/// Register every core variable (`ngx_stream_variables_init_vars`).
pub fn register(variables: &mut Variables) {
    for (name, provider, nocacheable) in CORE_VARIABLES {
        variables.add_provider(name, *provider, *nocacheable);
    }
    // `proxy_protocol_tlv_` is a prefix variable (`NGX_STREAM_VAR_PREFIX`).
    variables.add_prefix("proxy_protocol_tlv_", &PROXY_PROTOCOL_TLV);
}

/// The table, in `ngx_stream_core_variables` order.
static BINARY_REMOTE_ADDR: BinaryRemoteAddr = BinaryRemoteAddr;
static REMOTE_ADDR: RemoteAddr = RemoteAddr;
static REMOTE_PORT: RemotePort = RemotePort;
static PROXY_PROTOCOL_ADDR: ProxyProtocolAddr = ProxyProtocolAddr;
static PROXY_PROTOCOL_PORT: ProxyProtocolPort = ProxyProtocolPort;
static PROXY_PROTOCOL_SERVER_ADDR: ProxyProtocolServerAddr = ProxyProtocolServerAddr;
static PROXY_PROTOCOL_SERVER_PORT: ProxyProtocolServerPort = ProxyProtocolServerPort;
static SERVER_ADDR: ServerAddr = ServerAddr;
static SERVER_PORT: ServerPort = ServerPort;
static SERVER_NAME: ServerName = ServerName;
static BYTES_SENT: BytesSent = BytesSent;
static BYTES_RECEIVED: BytesReceived = BytesReceived;
static SESSION_TIME: SessionTime = SessionTime;
static STATUS: Status = Status;
static CONNECTION: Connection = Connection;
static NGINX_VERSION: NginxVersion = NginxVersion;
static HOSTNAME: HostnameVar = HostnameVar;
static PID: PidVar = PidVar;
static MSEC: MsecVar = MsecVar;
static TIME_ISO8601: TimeIso8601 = TimeIso8601;
static TIME_LOCAL: TimeLocal = TimeLocal;
static PROTOCOL: ProtocolVar = ProtocolVar;

/// The table, in `ngx_stream_core_variables` order.
pub static CORE_VARIABLES: &[(&str, &dyn Provider, bool)] = &[
    ("binary_remote_addr", &BINARY_REMOTE_ADDR, false),
    ("remote_addr", &REMOTE_ADDR, false),
    ("remote_port", &REMOTE_PORT, false),
    ("proxy_protocol_addr", &PROXY_PROTOCOL_ADDR, false),
    ("proxy_protocol_port", &PROXY_PROTOCOL_PORT, false),
    ("proxy_protocol_server_addr", &PROXY_PROTOCOL_SERVER_ADDR, false),
    ("proxy_protocol_server_port", &PROXY_PROTOCOL_SERVER_PORT, false),
    ("server_addr", &SERVER_ADDR, false),
    ("server_port", &SERVER_PORT, false),
    ("server_name", &SERVER_NAME, false),
    ("bytes_sent", &BYTES_SENT, false),
    ("bytes_received", &BYTES_RECEIVED, false),
    ("session_time", &SESSION_TIME, true),
    ("status", &STATUS, true),
    ("connection", &CONNECTION, false),
    ("nginx_version", &NGINX_VERSION, false),
    ("hostname", &HOSTNAME, false),
    ("pid", &PID, false),
    ("msec", &MSEC, true),
    ("time_iso8601", &TIME_ISO8601, true),
    ("time_local", &TIME_LOCAL, true),
    ("protocol", &PROTOCOL, false),
];

macro_rules! provider {
    ($name:ident, $body:expr) => {
        #[allow(non_camel_case_types)]
        struct $name;
        impl Provider for $name {
            fn get(&self, session: &mut Session, name: &str, _upvalue: usize) -> Option<Value> {
                let _ = name;
                let f: fn(&mut Session) -> Option<Value> = $body;
                f(session)
            }
        }
    };
}

// `$binary_remote_addr`: the packed address bytes.
provider!(BinaryRemoteAddr, |session| {
    let bytes: Vec<u8> = match session.remote.address.ip() {
        std::net::IpAddr::V4(address) => address.octets().to_vec(),
        std::net::IpAddr::V6(address) => address.octets().to_vec(),
    };
    // `ngx_stream_variable_binary_remote_addr` emits exactly the address bytes.
    Some(Value::found(bytes))
});

// `$remote_addr`.
provider!(RemoteAddr, |session| {
    Some(Value::found(session.remote.text.clone()))
});

// `$remote_port`.
provider!(RemotePort, |session| {
    let port = session.remote.address.port();
    Some(Value::found(if port > 0 {
        port.to_string()
    } else {
        String::new()
    }))
});

// `$proxy_protocol_addr`.
provider!(ProxyProtocolAddr, |session| {
    session
        .proxy_protocol()
        .and_then(|header| header.src_addr.as_ref())
        .map(|address| Value::found(address.text.clone()))
});

// `$proxy_protocol_port`.
provider!(ProxyProtocolPort, |session| {
    session
        .proxy_protocol()
        .and_then(|header| header.src_addr.as_ref())
        .map(|address| {
            let port = address.address.port();
            Value::found(if port > 0 {
                port.to_string()
            } else {
                String::new()
            })
        })
});

// `$proxy_protocol_server_addr`.
provider!(ProxyProtocolServerAddr, |session| {
    session
        .proxy_protocol()
        .and_then(|header| header.dst_addr.as_ref())
        .map(|address| Value::found(address.text.clone()))
});

// `$proxy_protocol_server_port`.
provider!(ProxyProtocolServerPort, |session| {
    session
        .proxy_protocol()
        .and_then(|header| header.dst_addr.as_ref())
        .map(|address| {
            let port = address.address.port();
            Value::found(if port > 0 {
                port.to_string()
            } else {
                String::new()
            })
        })
});

/// `$proxy_protocol_tlv_<name>` (`ngx_stream_variable_proxy_protocol_tlv`).
pub struct ProxyProtocolTlv;
pub static PROXY_PROTOCOL_TLV: ProxyProtocolTlv = ProxyProtocolTlv;

impl Provider for ProxyProtocolTlv {
    fn get(&self, session: &mut Session, name: &str, _upvalue: usize) -> Option<Value> {
        let suffix = name.strip_prefix("proxy_protocol_tlv_")?;
        let header = session.proxy_protocol()?;
        let kind = tlv_kind(suffix)?;
        for (known, data) in &header.tlvs {
            if *known == kind {
                if kind == 0x05 || kind == 0x06 {
                    // `SSL` TLVs are binary; the C code prints them raw.
                    return Some(Value::found(data.clone()));
                }
                return Some(Value::found(data.clone()));
            }
        }
        None
    }
}

/// The TLV names `ngx_proxy_protocol_get_tlv` knows.
fn tlv_kind(name: &str) -> Option<u8> {
    let kind = match name {
        "alpn" => 0x01,
        "authority" => 0x02,
        "unique_id" => 0x05,
        "ssl" => 0x20,
        "netns" => 0x30,
        _ => return None,
    };
    Some(kind)
}

// `$server_addr`.
provider!(ServerAddr, |session| {
    Some(Value::found(session.local.text.clone()))
});

// `$server_port`.
provider!(ServerPort, |session| {
    let port = session.local.address.port();
    Some(Value::found(if port > 0 {
        port.to_string()
    } else {
        String::new()
    }))
});

// `$server_name`.
provider!(ServerName, |session| {
    Some(Value::found(session.server_name.clone()))
});

// `$bytes_sent`.
provider!(BytesSent, |session| {
    Some(Value::found(session.sent.to_string()))
});

// `$bytes_received`.
provider!(BytesReceived, |session| {
    Some(Value::found(session.received.to_string()))
});

// `$session_time`: `seconds.milliseconds`.
provider!(SessionTime, |session| {
    Some(Value::found(render_msec(Some(session.session_time_msec()))))
});

// `$status`: `%03ui`, and the upstream statuses once an attempt happened.
provider!(Status, |session| {
    let status = session.status.status();
    Some(Value::found(format!("{status:03}")))
});

// `$connection`.
provider!(Connection, |session| {
    Some(Value::found(session.number.to_string()))
});

// `$nginx_version`.
provider!(NginxVersion, |_session| {
    Some(Value::found(crate::SERVER_NAME.to_string()))
});

// `$hostname`.
provider!(HostnameVar, |_session| {
    Some(Value::found(hostname()))
});

// `$pid`.
provider!(PidVar, |_session| {
    Some(Value::found(std::process::id().to_string()))
});

// `$msec`: seconds with milliseconds since the epoch.
provider!(MsecVar, |_session| {
    let now = crate::core::stream::session::now_epoch_msec();
    Some(Value::found(format!("{}.{:03}", now / 1000, now % 1000)))
});

// `$time_iso8601`: `2024-05-01T12:34:56+08:00` (`ngx_stream_variable_time_iso8601`).
provider!(TimeIso8601, |_session| {
    let now = crate::core::stream::session::now_sec();
    let (day, month, year, hour, minute, second) = crate::core::http::civil_utc(now);
    Some(Value::found(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}+00:00"
    )))
});

// `$time_local`: `01/May/2024:12:34:56 +0000` (`ngx_stream_variable_time_local`).
provider!(TimeLocal, |_session| {
    let now = crate::core::stream::session::now_sec();
    let (day, month, year, hour, minute, second) = crate::core::http::civil_utc(now);
    const NAMES: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let month = NAMES[(month as usize).clamp(1, 12) - 1];
    Some(Value::found(format!(
        "{day:02}/{month}/{year:04}:{hour:02}:{minute:02}:{second:02} +0000"
    )))
});

// `$protocol`: `TCP` or `UDP`.
provider!(ProtocolVar, |session| {
    Some(Value::found(match session.protocol {
        ListenerProtocol::Tcp => {
            if session.context.tls.is_some() {
                "TCP"
            } else {
                "TCP"
            }
        }
        ListenerProtocol::Udp => "UDP",
    }))
});

fn hostname() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::stream::session::Endpoint;
    use std::sync::Arc;

    fn session() -> Session {
        Session::new(
            Endpoint::from_ip("192.0.2.7".parse().unwrap(), 12345),
            Endpoint::from_ip("127.0.0.1".parse().unwrap(), 9000),
            "127.0.0.1:9000".to_string(),
            42,
            ListenerProtocol::Tcp,
            Arc::new(Variables::new()),
            0,
        )
    }

    #[test]
    fn addresses_and_ports_are_reported() {
        let mut session = session();
        assert_eq!(
            REMOTE_ADDR.get(&mut session, "remote_addr", 0).unwrap().as_str(),
            "192.0.2.7"
        );
        assert_eq!(
            REMOTE_PORT.get(&mut session, "remote_port", 0).unwrap().as_str(),
            "12345"
        );
        assert_eq!(
            SERVER_ADDR.get(&mut session, "server_addr", 0).unwrap().as_str(),
            "127.0.0.1"
        );
        assert_eq!(
            SERVER_PORT.get(&mut session, "server_port", 0).unwrap().as_str(),
            "9000"
        );
    }

    #[test]
    fn binary_address_is_packed() {
        let mut session = session();
        let value = BINARY_REMOTE_ADDR
            .get(&mut session, "binary_remote_addr", 0)
            .unwrap();
        assert_eq!(value.data, vec![192, 0, 2, 7]);
    }

    #[test]
    fn status_is_zero_padded() {
        let mut session = session();
        assert_eq!(
            STATUS.get(&mut session, "status", 0).unwrap().as_str(),
            "200"
        );
        session.set_status(crate::core::stream::SessionOutcome::Forbidden);
        assert_eq!(
            STATUS.get(&mut session, "status", 0).unwrap().as_str(),
            "403"
        );
    }

    #[test]
    fn protocol_reports_the_socket_type() {
        let mut session = session();
        assert_eq!(
            PROTOCOL.get(&mut session, "protocol", 0).unwrap().as_str(),
            "TCP"
        );
    }

    #[test]
    fn proxy_protocol_variables_need_a_header() {
        let mut session = session();
        assert!(PROXY_PROTOCOL_ADDR
            .get(&mut session, "proxy_protocol_addr", 0)
            .is_none());
        session.apply_proxy_protocol(crate::core::stream::ProxyProtocol {
            src_addr: Some(Endpoint::from_ip("198.51.100.9".parse().unwrap(), 777)),
            ..Default::default()
        });
        assert_eq!(
            PROXY_PROTOCOL_ADDR
                .get(&mut session, "proxy_protocol_addr", 0)
                .unwrap()
                .as_str(),
            "198.51.100.9"
        );
        assert_eq!(
            PROXY_PROTOCOL_PORT
                .get(&mut session, "proxy_protocol_port", 0)
                .unwrap()
                .as_str(),
            "777"
        );
    }

    #[test]
    fn time_variables_have_the_nginx_shape() {
        let mut session = session();
        let local = TIME_LOCAL
            .get(&mut session, "time_local", 0)
            .unwrap()
            .as_str();
        // `01/May/2024:12:34:56 +0000`.
        assert_eq!(local.len(), 26);
        let iso = TIME_ISO8601
            .get(&mut session, "time_iso8601", 0)
            .unwrap()
            .as_str();
        assert_eq!(iso.len(), 25);
        assert!(iso.contains('T'));
    }
}
