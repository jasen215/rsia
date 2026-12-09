//! A small HTTP CONNECT proxy used by the SSH acceptance tests.
//!
//! It listens on loopback TCP for Seatbelt and on a Unix socket for the
//! bubblewrap bridge, records every request line, and either tunnels to the
//! allowed target or answers 403.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use rsia_core::sandbox::ProxySession;
use rsia_extension::ProxyEndpoint;

/// One fake proxy, alive until dropped.
pub struct ConnectProxy {
    /// The loopback TCP endpoint Seatbelt reaches.
    pub endpoint: ProxyEndpoint,
    /// The Unix socket the bubblewrap bridge reaches.
    pub bridge_socket: PathBuf,
    seen: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    _tcp: std::thread::JoinHandle<()>,
    _unix: std::thread::JoinHandle<()>,
    _dir: tempfile::TempDir,
}

impl ConnectProxy {
    /// Start a proxy that allows `allowed` when `deny` is false.
    #[must_use]
    pub fn new(allowed: Option<SocketAddr>, deny: bool) -> Self {
        let tcp = TcpListener::bind("127.0.0.1:0").expect("bind the proxy");
        let port = tcp.local_addr().expect("proxy address").port();
        tcp.set_nonblocking(true).expect("nonblocking tcp");
        let dir = tempfile::tempdir().expect("proxy dir");
        let bridge_socket = dir.path().join("proxy.sock");
        let unix = UnixListener::bind(&bridge_socket).expect("bind the bridge socket");
        unix.set_nonblocking(true).expect("nonblocking unix");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let tcp_thread = spawn_tcp(tcp, allowed, deny, Arc::clone(&seen), Arc::clone(&stop));
        let unix_thread = spawn_unix(unix, allowed, deny, Arc::clone(&seen), Arc::clone(&stop));
        Self {
            endpoint: ProxyEndpoint::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), port),
            bridge_socket,
            seen,
            stop,
            _tcp: tcp_thread,
            _unix: unix_thread,
            _dir: dir,
        }
    }

    /// The execution's proxy facts.
    #[must_use]
    pub fn session(&self) -> ProxySession {
        ProxySession {
            endpoint: self.endpoint,
            bridge_socket: Some(self.bridge_socket.clone()),
        }
    }

    /// The request lines observed so far.
    #[must_use]
    pub fn seen(&self) -> Vec<String> {
        self.seen.lock().expect("proxy seen").clone()
    }
}

impl Drop for ConnectProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn spawn_tcp(
    listener: TcpListener,
    allowed: Option<SocketAddr>,
    deny: bool,
    seen: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let seen = Arc::clone(&seen);
                    std::thread::spawn(move || handle(Box::new(stream), allowed, deny, seen));
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    })
}

fn spawn_unix(
    listener: UnixListener,
    allowed: Option<SocketAddr>,
    deny: bool,
    seen: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let seen = Arc::clone(&seen);
                    std::thread::spawn(move || handle(Box::new(stream), allowed, deny, seen));
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    })
}

trait Conn: Read + Write + Send {
    fn duplicate(&self) -> std::io::Result<Box<dyn Conn>>;
    fn shutdown_write(&self) -> std::io::Result<()>;
    fn shutdown_both(&self) -> std::io::Result<()>;
}

impl Conn for TcpStream {
    fn duplicate(&self) -> std::io::Result<Box<dyn Conn>> {
        self.try_clone()
            .map(|stream| Box::new(stream) as Box<dyn Conn>)
    }

    fn shutdown_write(&self) -> std::io::Result<()> {
        self.shutdown(std::net::Shutdown::Write)
    }

    fn shutdown_both(&self) -> std::io::Result<()> {
        self.shutdown(std::net::Shutdown::Both)
    }
}

impl Conn for UnixStream {
    fn duplicate(&self) -> std::io::Result<Box<dyn Conn>> {
        self.try_clone()
            .map(|stream| Box::new(stream) as Box<dyn Conn>)
    }

    fn shutdown_write(&self) -> std::io::Result<()> {
        self.shutdown(std::net::Shutdown::Write)
    }

    fn shutdown_both(&self) -> std::io::Result<()> {
        self.shutdown(std::net::Shutdown::Both)
    }
}

fn handle(
    mut client: Box<dyn Conn>,
    allowed: Option<SocketAddr>,
    deny: bool,
    seen: Arc<Mutex<Vec<String>>>,
) {
    let Some(head) = read_head(&mut client) else {
        return;
    };
    let text = String::from_utf8_lossy(&head);
    let line = text.lines().next().unwrap_or_default();
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let authority = parts.next().unwrap_or_default();
    seen.lock()
        .expect("proxy seen")
        .push(format!("{method} {authority}"));
    let Some(target) = allowed.filter(|_| !deny && method == "CONNECT") else {
        let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
        return;
    };
    if authority != target.to_string() {
        let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
        return;
    }
    let Ok(upstream) = TcpStream::connect(target) else {
        let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
        return;
    };
    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .is_err()
    {
        return;
    }
    tunnel(client, upstream);
}

fn read_head(stream: &mut Box<dyn Conn>) -> Option<Vec<u8>> {
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while head.len() < 8 * 1024 {
        if stream.read(&mut byte).ok()? == 0 {
            return None;
        }
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            return Some(head);
        }
    }
    None
}

fn tunnel(client: Box<dyn Conn>, upstream: TcpStream) {
    let Ok(mut client_reader) = client.duplicate() else {
        return;
    };
    let Ok(mut upstream_writer) = upstream.try_clone() else {
        return;
    };
    let forward = std::thread::spawn(move || {
        let _ = std::io::copy(&mut client_reader, &mut upstream_writer);
        let _ = upstream_writer.shutdown(std::net::Shutdown::Write);
    });
    let mut client_writer = client;
    let mut upstream_reader = upstream;
    let _ = std::io::copy(&mut upstream_reader, &mut client_writer);
    let _ = client_writer.shutdown_both();
    let _ = forward.join();
}
