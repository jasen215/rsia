#![allow(dead_code, unused_imports)]
#![cfg(unix)]

use crate::support;

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};

use support::proxy::ConnectProxy;

fn echo_target() -> (SocketAddr, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buffer = [0_u8; 4];
        stream.read_exact(&mut buffer).unwrap();
        stream.write_all(&buffer).unwrap();
    });
    (address, handle)
}

#[test]
fn the_proxy_relays_a_connect_tunnel_and_denies_unknown_targets() {
    let (target, target_thread) = echo_target();
    let proxy = ConnectProxy::new(Some(target), false);
    let mut client = TcpStream::connect(SocketAddr::new(proxy.endpoint.host, proxy.endpoint.port))
        .expect("connect the proxy");
    write!(
        client,
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n"
    )
    .unwrap();
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        client.read_exact(&mut byte).unwrap();
        head.push(byte[0]);
    }
    assert!(String::from_utf8_lossy(&head).contains("200"));
    client.write_all(b"ping").unwrap();
    let mut reply = [0_u8; 4];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"ping");
    target_thread.join().unwrap();

    let denied = ConnectProxy::new(None, true);
    let mut client =
        TcpStream::connect(SocketAddr::new(denied.endpoint.host, denied.endpoint.port))
            .expect("connect the denying proxy");
    write!(
        client,
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n"
    )
    .unwrap();
    let mut status = String::new();
    client.read_to_string(&mut status).unwrap();
    assert!(status.contains("403"), "{status}");
    assert!(
        denied
            .seen()
            .iter()
            .any(|line| line == &format!("CONNECT {target}"))
    );
}
