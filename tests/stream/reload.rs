//! End-to-end tests for stream configuration reload and the buffered/gzipped access log.

#[path = "../support/mod.rs"]
mod support;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;
use support::stream::{echo_backend, free_port, read_until, start};

/// Ask a running nginxrs to reload its configuration (`nginxrs -s reload`).
fn reload(config: &std::path::Path, dir: &std::path::Path) {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_nginxrs"))
        .arg("-c")
        .arg(config)
        .arg("-s")
        .arg("reload")
        .current_dir(dir)
        .output()
        .expect("run reload");
    assert!(
        output.status.success(),
        "reload failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn probe(port: u16) -> String {
    let mut client = match TcpStream::connect(("127.0.0.1", port)) {
        Ok(client) => client,
        Err(error) => return format!("connect-error: {error}"),
    };
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    read_until(&mut client, |data| !data.is_empty())
}

#[test]
fn reload_replaces_the_stream_configuration() {
    let port = free_port();
    let temp = tempfile::tempdir().unwrap();
    let config_path = temp.path().join("nginx.conf");
    std::fs::write(
        &config_path,
        format!("stream {{ server {{ listen 127.0.0.1:{port}; return \"first\"; }} }}"),
    )
    .unwrap();
    let mut server = start(
        &format!("stream {{ server {{ listen 127.0.0.1:{port}; return \"first\"; }} }}"),
        port,
        temp.path(),
    );
    assert_eq!(probe(port), "first");
    // Rewrite the configuration and reload: the same socket now serves the new body.
    std::fs::write(
        &config_path,
        format!("stream {{ server {{ listen 127.0.0.1:{port}; return \"second\"; }} }}"),
    )
    .unwrap();
    reload(&config_path, temp.path());
    // Give the reload a moment to publish the new runtime.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let mut seen = String::new();
    while std::time::Instant::now() < deadline {
        seen = probe(port);
        if seen == "second" {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(seen, "second");
    let _ = server.child();
}

#[test]
fn reload_moves_the_listener_to_a_new_port() {
    let first = free_port();
    let second = free_port();
    let temp = tempfile::tempdir().unwrap();
    let config_path = temp.path().join("nginx.conf");
    std::fs::write(
        &config_path,
        format!("stream {{ server {{ listen 127.0.0.1:{first}; return \"old\"; }} }}"),
    )
    .unwrap();
    let mut server = start(
        &format!("stream {{ server {{ listen 127.0.0.1:{first}; return \"old\"; }} }}"),
        first,
        temp.path(),
    );
    assert_eq!(probe(first), "old");
    std::fs::write(
        &config_path,
        format!("stream {{ server {{ listen 127.0.0.1:{second}; return \"new\"; }} }}"),
    )
    .unwrap();
    reload(&config_path, temp.path());
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let mut seen = String::new();
    while std::time::Instant::now() < deadline {
        seen = probe(second);
        if seen == "new" {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(seen, "new");
    // The old address no longer accepts.
    let closed = TcpStream::connect(("127.0.0.1", first));
    assert!(closed.is_err(), "the old listener is still bound");
    let _ = server.child();
}

#[test]
fn a_broken_reload_keeps_the_old_configuration() {
    let port = free_port();
    let temp = tempfile::tempdir().unwrap();
    let config_path = temp.path().join("nginx.conf");
    let good = format!("stream {{ server {{ listen 127.0.0.1:{port}; return \"good\"; }} }}");
    std::fs::write(&config_path, &good).unwrap();
    let mut server = start(&good, port, temp.path());
    assert_eq!(probe(port), "good");
    // An unknown directive must be rejected and the running configuration kept.
    std::fs::write(
        &config_path,
        format!(
            "stream {{ server {{ listen 127.0.0.1:{port}; not_a_directive on; return \"bad\"; }} }}"
        ),
    )
    .unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_nginxrs"))
        .arg("-c")
        .arg(&config_path)
        .arg("-s")
        .arg("reload")
        .current_dir(temp.path())
        .output()
        .expect("run reload");
    // The reload is refused, and the old configuration keeps serving.
    let _ = output;
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(probe(port), "good");
    let _ = server.child();
}

#[test]
fn a_buffered_log_is_flushed_by_its_interval() {
    let port = free_port();
    let backend_port = echo_backend("");
    let temp = tempfile::tempdir().unwrap();
    let log_path = temp.path().join("buffered.log").to_string_lossy().replace('\\', "/");
    let mut server = start(
        &format!(
            r#"
            stream {{
                log_format basic "$remote_addr $status";
                server {{
                    listen 127.0.0.1:{port};
                    proxy_pass 127.0.0.1:{backend_port};
                    access_log {log_path} basic buffer=8k flush=1s;
                }}
            }}
            "#
        ),
        port,
        temp.path(),
    );
    let mut client = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    client.write_all(b"x").unwrap();
    let _ = read_until(&mut client, |data| !data.is_empty());
    drop(client);
    // `buffer=8k` holds the line: nothing on disk yet.
    std::thread::sleep(Duration::from_millis(300));
    let early = std::fs::metadata(temp.path().join("buffered.log"))
        .map(|meta| meta.len())
        .unwrap_or(0);
    assert_eq!(early, 0, "a buffered line must not reach the file immediately");
    // `flush=1s` empties it without another request.
    std::thread::sleep(Duration::from_millis(1800));
    let text = std::fs::read_to_string(temp.path().join("buffered.log")).unwrap_or_default();
    assert!(text.contains("127.0.0.1"), "log was: {text:?}");
    let _ = server.child();
}

#[test]
fn a_gzipped_log_is_readable() {
    let port = free_port();
    let temp = tempfile::tempdir().unwrap();
    let log_path = temp.path().join("gzipped.log").to_string_lossy().replace('\\', "/");
    let mut server = start(
        &format!(
            r#"
            stream {{
                log_format basic "$remote_addr $status";
                server {{
                    listen 127.0.0.1:{port};
                    return "ok";
                    access_log {log_path} basic gzip=6;
                }}
            }}
            "#
        ),
        port,
        temp.path(),
    );
    assert_eq!(probe(port), "ok");
    // Stop the process so the gzip stream is finished.
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_nginxrs"))
        .arg("-c")
        .arg(temp.path().join("nginx.conf"))
        .arg("-s")
        .arg("stop")
        .current_dir(temp.path())
        .output()
        .expect("run stop");
    let _ = output;
    std::thread::sleep(Duration::from_millis(800));
    let bytes = std::fs::read(temp.path().join("gzipped.log")).unwrap_or_default();
    assert!(bytes.len() > 2, "the gzip file is empty");
    assert_eq!(&bytes[..2], &[0x1f, 0x8b], "not a gzip stream");
    let mut decoder = flate2::read::GzDecoder::new(&bytes[..]);
    let mut text = String::new();
    decoder.read_to_string(&mut text).expect("decompress");
    assert!(text.contains("127.0.0.1"), "log was: {text:?}");
    let _ = server.child();
}
