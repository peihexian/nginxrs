//! Starting nginxrs for a `stream {}` test and talking to it over raw sockets.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub use super::server::ChildGuard;

/// The binary Cargo built for this test run.
pub const BINARY: &str = env!("CARGO_BIN_EXE_nginxrs");

/// An unused loopback port.
pub fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A running nginxrs process.
pub struct StreamServer {
    pub guard: ChildGuard,
    pub port: u16,
}

impl StreamServer {
    pub fn child(&mut self) -> &mut std::process::Child {
        &mut self.guard.0
    }
}

/// Write the configuration and start nginxrs, waiting for every port to accept.
pub fn start(config: &str, port: u16, temp: &Path) -> StreamServer {
    start_with(config, &[port], temp)
}

/// Start nginxrs and wait for all `ports`.
pub fn start_with(config: &str, ports: &[u16], temp: &Path) -> StreamServer {
    let config_path = temp.join("nginx.conf");
    std::fs::write(&config_path, config).unwrap();
    let child = Command::new(BINARY)
        .arg("-c")
        .arg(&config_path)
        .current_dir(temp)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let guard = ChildGuard(child);
    let deadline = Instant::now() + Duration::from_secs(15);
    for port in ports {
        while Instant::now() < deadline {
            if TcpStream::connect(("127.0.0.1", *port)).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    StreamServer {
        guard,
        port: ports.first().copied().unwrap_or(0),
    }
}

/// Is `port` accepting connections?
pub fn wait_ready(port: u16, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    false
}

/// Check a configuration with `-t` and return the process output.
pub fn run_config(config: &str, temp: &Path) -> std::process::Output {
    let config_path = temp.join("nginx.conf");
    std::fs::write(&config_path, config).unwrap();
    Command::new(BINARY)
        .arg("-c")
        .arg(&config_path)
        .current_dir(temp)
        .output()
        .expect("run nginxrs -t")
}

/// Read from the socket until `done` is satisfied or the peer closes.
pub fn read_until(stream: &mut TcpStream, done: impl Fn(&str) -> bool) -> String {
    let mut collected = String::new();
    let mut buffer = [0_u8; 1024];
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => {
                collected.push_str(&String::from_utf8_lossy(&buffer[..count]));
                if done(&collected) {
                    break;
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                break;
            }
            Err(_) => break,
        }
    }
    collected
}

/// A TCP echo server for the lifetime of a test: replies with `<prefix><bytes>`.
pub fn echo_backend(prefix: &str) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let prefix = prefix.to_string();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let prefix = prefix.clone();
            std::thread::spawn(move || {
                let mut buffer = [0_u8; 4096];
                loop {
                    match stream.read(&mut buffer) {
                        Ok(0) | Err(_) => break,
                        Ok(count) => {
                            let mut reply = prefix.clone().into_bytes();
                            reply.extend_from_slice(&buffer[..count]);
                            if stream.write_all(&reply).is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    port
}

/// The backend helpers used by the UDP test.
pub mod backend {
    use std::net::UdpSocket;
    /// A UDP echo server replying with `UDP:` and the datagram.
    pub fn udp_echo() -> u16 {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut buffer = [0_u8; 65536];
            loop {
                let Ok((count, peer)) = socket.recv_from(&mut buffer) else {
                    break;
                };
                let mut reply = b"UDP:".to_vec();
                reply.extend_from_slice(&buffer[..count]);
                let _ = socket.send_to(&reply, peer);
            }
        });
        port
    }
}
