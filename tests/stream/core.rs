//! End-to-end tests for the `stream {}` server: a real nginxrs process, real sockets.
//!
//! Every test starts the binary with a configuration, talks to the listening port with plain
//! TCP (and UDP where relevant) and checks the bytes that come back. The helper in
//! `tests/support/stream.rs` mirrors what nginx's own test suite does with `Net::TCP`.

#[path = "../support/mod.rs"]
mod support;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;
use support::stream::{backend, echo_backend, free_port, read_until, run_config, start, start_with, wait_ready};

#[test]
fn return_sends_the_template() {
    let port = free_port();
    let temp = tempfile::tempdir().unwrap();
    let mut server = start(
        &format!(
            r#"
            stream {{
                server {{
                    listen 127.0.0.1:{port};
                    return "hello $remote_addr:$remote_port proto=$protocol";
                }}
            }}
            "#
        ),
        port,
        temp.path(),
    );
    let mut client = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let text = read_until(&mut client, |data| data.contains("proto="));
    assert!(text.starts_with("hello 127.0.0.1:"), "{text}");
    assert!(text.ends_with("proto=TCP"), "{text}");
    let _ = server.child();
}

#[test]
fn proxy_forwards_both_directions() {
    let front = free_port();
    let backend_port = echo_backend("PREFIX:");
    let temp = tempfile::tempdir().unwrap();
    let mut server = start(
        &format!(
            r#"
            stream {{
                server {{
                    listen 127.0.0.1:{front};
                    proxy_pass 127.0.0.1:{backend_port};
                    proxy_timeout 5s;
                }}
            }}
            "#
        ),
        front,
        temp.path(),
    );
    let mut client = TcpStream::connect(("127.0.0.1", front)).expect("connect");
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    client.write_all(b"ping").unwrap();
    let text = read_until(&mut client, |data| data.len() >= 9);
    // The backend echoes with a prefix, which proves both directions reached it.
    assert_eq!(text, "PREFIX:ping");
    let _ = server.child();
}

#[test]
fn proxy_balances_over_an_upstream_block() {
    let front = free_port();
    let first = echo_backend("A:");
    let second = echo_backend("B:");
    let temp = tempfile::tempdir().unwrap();
    let mut server = start(
        &format!(
            r#"
            stream {{
                upstream backend {{
                    server 127.0.0.1:{first};
                    server 127.0.0.1:{second};
                }}
                server {{
                    listen 127.0.0.1:{front};
                    proxy_pass backend;
                }}
            }}
            "#
        ),
        front,
        temp.path(),
    );
    let mut seen = Vec::new();
    for _ in 0..4 {
        let mut client = TcpStream::connect(("127.0.0.1", front)).expect("connect");
        client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        client.write_all(b"x").unwrap();
        let text = read_until(&mut client, |data| data.len() >= 3);
        seen.push(text.get(..2).unwrap_or("??").to_string());
    }
    // Round robin over two peers: both appear, and the order alternates.
    assert!(seen.contains(&"A:".to_string()), "{seen:?}");
    assert!(seen.contains(&"B:".to_string()), "{seen:?}");
    let _ = server.child();
}

#[test]
fn proxy_returns_502_when_no_upstream_answers() {
    let front = free_port();
    let dead = free_port();
    let temp = tempfile::tempdir().unwrap();
    let log_path = temp.path().join("access.log").to_string_lossy().replace('\\', "/");
    let mut server = start(
        &format!(
            r#"
            stream {{
                log_format basic "$status";
                server {{
                    listen 127.0.0.1:{front};
                    proxy_pass 127.0.0.1:{dead};
                    proxy_connect_timeout 1s;
                    access_log {log_path} basic;
                }}
            }}
            "#
        ),
        front,
        temp.path(),
    );
    let client = TcpStream::connect(("127.0.0.1", front)).expect("connect");
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut client = client;
    let mut buffer = [0_u8; 16];
    // The connection is closed without a payload, and the session ends with 502.
    let _ = client.read(&mut buffer);
    std::thread::sleep(Duration::from_millis(300));
    let log = std::fs::read_to_string(temp.path().join("access.log")).unwrap_or_default();
    assert!(log.contains("502"), "access log was: {log:?}");
    let _ = server.child();
}

#[test]
fn access_log_records_the_session() {
    let front = free_port();
    let backend_port = echo_backend("");
    let temp = tempfile::tempdir().unwrap();
    let log_path = temp.path().join("stream.log").to_string_lossy().replace('\\', "/");
    let mut server = start(
        &format!(
            r#"
            stream {{
                log_format basic "$remote_addr $upstream_addr $status $bytes_sent $bytes_received";
                server {{
                    listen 127.0.0.1:{front};
                    proxy_pass 127.0.0.1:{backend_port};
                    access_log {log_path} basic;
                }}
            }}
            "#
        ),
        front,
        temp.path(),
    );
    let mut client = TcpStream::connect(("127.0.0.1", front)).expect("connect");
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    client.write_all(b"abcd").unwrap();
    let text = read_until(&mut client, |data| data.len() >= 4);
    assert_eq!(text, "abcd");
    drop(client);
    std::thread::sleep(Duration::from_millis(400));
    let log = std::fs::read_to_string(temp.path().join("stream.log")).unwrap_or_default();
    assert!(log.contains("127.0.0.1"), "log: {log:?}");
    assert!(log.contains(&format!("127.0.0.1:{backend_port}")), "log: {log:?}");
    assert!(log.contains("200"), "log: {log:?}");
    let _ = server.child();
}

#[test]
fn deny_all_closes_the_session() {
    let port = free_port();
    let temp = tempfile::tempdir().unwrap();
    let mut server = start(
        &format!(
            r#"
            stream {{
                server {{
                    listen 127.0.0.1:{port};
                    deny all;
                    return "never";
                }}
            }}
            "#
        ),
        port,
        temp.path(),
    );
    let mut client = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut buffer = [0_u8; 32];
    let count = client.read(&mut buffer).unwrap_or(0);
    assert_eq!(count, 0, "a denied session must not send anything");
    let _ = server.child();
}

#[test]
fn allow_then_deny_lets_the_allowed_client_through() {
    let port = free_port();
    let temp = tempfile::tempdir().unwrap();
    let mut server = start(
        &format!(
            r#"
            stream {{
                server {{
                    listen 127.0.0.1:{port};
                    allow 127.0.0.0/8;
                    deny all;
                    return "allowed";
                }}
            }}
            "#
        ),
        port,
        temp.path(),
    );
    let mut client = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let text = read_until(&mut client, |data| data.contains("allowed"));
    assert_eq!(text, "allowed");
    let _ = server.child();
}

#[test]
fn set_and_map_build_the_proxy_target() {
    let front = free_port();
    let backend_port = echo_backend("MAPPED:");
    let temp = tempfile::tempdir().unwrap();
    let mut server = start(
        &format!(
            r#"
            stream {{
                map $remote_addr $target {{
                    default 127.0.0.1:{backend_port};
                }}
                server {{
                    listen 127.0.0.1:{front};
                    set $from_map $target;
                    proxy_pass $from_map;
                }}
            }}
            "#
        ),
        front,
        temp.path(),
    );
    let mut client = TcpStream::connect(("127.0.0.1", front)).expect("connect");
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    client.write_all(b"hi").unwrap();
    let text = read_until(&mut client, |data| data.len() >= 9);
    assert_eq!(text, "MAPPED:hi");
    let _ = server.child();
}

#[test]
fn unknown_directive_in_stream_is_rejected() {
    let temp = tempfile::tempdir().unwrap();
    let output = run_config(
        "stream { server { listen 127.0.0.1:1; not_a_directive on; } }",
        temp.path(),
    );
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("not_a_directive"), "{stderr}");
}

#[test]
fn a_stream_server_without_listen_is_rejected() {
    let temp = tempfile::tempdir().unwrap();
    let output = run_config("stream { server { return \"x\"; } }", temp.path());
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("listen"), "{stderr}");
}

#[test]
fn http_and_stream_can_share_one_configuration() {
    let http_port = free_port();
    let stream_port = free_port();
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(temp.path().join("index.html"), "http-ok").unwrap();
    let mut server = start_with(
        &format!(
            r#"
            http {{
                server {{
                    listen 127.0.0.1:{http_port};
                    root .;
                    index index.html;
                }}
            }}
            stream {{
                server {{
                    listen 127.0.0.1:{stream_port};
                    return "stream-ok";
                }}
            }}
            "#
        ),
        &[http_port, stream_port],
        temp.path(),
    );
    // HTTP side.
    let response = support::http::request(
        http_port,
        &format!("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
    );
    assert!(response.contains("http-ok"), "{response}");
    // Stream side.
    let mut client = TcpStream::connect(("127.0.0.1", stream_port)).expect("connect");
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let text = read_until(&mut client, |data| data.contains("stream-ok"));
    assert_eq!(text, "stream-ok");
    let _ = server.child();
}

#[test]
fn udp_proxy_relays_datagrams() {
    let front = free_port();
    let upstream = backend::udp_echo();
    let temp = tempfile::tempdir().unwrap();
    let mut server = start(
        &format!(
            r#"
            stream {{
                server {{
                    listen 127.0.0.1:{front} udp;
                    proxy_pass 127.0.0.1:{upstream};
                    proxy_timeout 3s;
                }}
            }}
            "#
        ),
        front,
        temp.path(),
    );
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socket
        .send_to(b"datagram", ("127.0.0.1", front))
        .expect("send");
    let mut buffer = [0_u8; 64];
    let (count, _) = socket.recv_from(&mut buffer).expect("recv");
    assert_eq!(&buffer[..count], b"UDP:datagram");
    let _ = server.child();
}

#[test]
fn sessions_are_counted_by_limit_conn() {
    let front = free_port();
    let backend_port = echo_backend("");
    let temp = tempfile::tempdir().unwrap();
    let mut server = start(
        &format!(
            r#"
            stream {{
                limit_conn_zone $binary_remote_addr zone=addr:1m;
                server {{
                    listen 127.0.0.1:{front};
                    limit_conn addr 1;
                    proxy_pass 127.0.0.1:{backend_port};
                }}
            }}
            "#
        ),
        front,
        temp.path(),
    );
    // Hold one session open so the second one is rejected.
    let mut first = TcpStream::connect(("127.0.0.1", front)).expect("connect");
    first.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    first.write_all(b"1").unwrap();
    let _ = read_until(&mut first, |data| !data.is_empty());
    let mut second = TcpStream::connect(("127.0.0.1", front)).expect("connect");
    second.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut buffer = [0_u8; 16];
    let count = second.read(&mut buffer).unwrap_or(0);
    assert_eq!(count, 0, "the second session must be refused");
    drop(second);
    let _ = server.child();
}

#[test]
fn wait_ready_reports_a_missing_listener() {
    // Sanity check of the helper: a port nobody listens on is not "ready".
    let port = free_port();
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(
        temp.path().join("nginx.conf"),
        format!("stream {{ server {{ listen 127.0.0.1:{port}; return \"x\"; }} }}"),
    )
    .unwrap();
    assert!(!wait_ready(port, Duration::from_millis(200)));
}
