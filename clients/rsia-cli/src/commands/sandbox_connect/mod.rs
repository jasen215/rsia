//! The hidden sandbox CONNECT helper (spec 242).
//!
//! `rsia __sandbox-connect <host> <port>` reads the loopback proxy endpoint
//! from `HTTPS_PROXY`, sends an HTTP CONNECT request, and copies bytes between
//! stdin/stdout and the tunnel. It never connects to the target directly.

use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpStream};
use std::time::Duration;

/// The subcommand the git SSH command invokes.
pub const SUBCOMMAND: &str = "__sandbox-connect";

/// The fixed exit code for every helper failure.
const FAILURE_EXIT: u8 = 125;

/// The fixed stderr prefix for every helper failure.
const STDERR_PREFIX: &str = "rsia-connect:";

/// The deadline for the proxy connection and the CONNECT handshake.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// The most response-header bytes the helper accepts.
const HEAD_MAX_BYTES: usize = 8 * 1024;

/// Run the helper; `args` starts at the target host.
#[must_use]
pub fn run_blocking(args: &[String]) -> u8 {
    match run(args) {
        Ok(()) => 0,
        Err(reason) => {
            eprintln!("{STDERR_PREFIX} {reason}");
            FAILURE_EXIT
        }
    }
}

fn run(args: &[String]) -> Result<(), &'static str> {
    let [host, port] = args else {
        return Err("usage");
    };
    let authority = authority(host, port).ok_or("target")?;
    let raw = std::env::var("HTTPS_PROXY")
        .or_else(|_| std::env::var("https_proxy"))
        .map_err(|_| "proxy")?;
    let proxy = proxy_address(&raw).ok_or("proxy")?;
    let mut stream = TcpStream::connect_timeout(&proxy, CONNECT_TIMEOUT).map_err(|_| "connect")?;
    stream
        .set_read_timeout(Some(CONNECT_TIMEOUT))
        .map_err(|_| "connect")?;
    stream
        .set_write_timeout(Some(CONNECT_TIMEOUT))
        .map_err(|_| "connect")?;
    let request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .map_err(|_| "connect")?;
    if read_status(&mut stream) != Some(200) {
        return Err("handshake");
    }
    stream.set_read_timeout(None).map_err(|_| "connect")?;
    stream.set_write_timeout(None).map_err(|_| "connect")?;
    relay(stream)
}

/// The `CONNECT` authority for one target, when the target is valid.
fn authority(host: &str, port: &str) -> Option<String> {
    if host.is_empty() || host.len() > 253 || !host.is_ascii() {
        return None;
    }
    if host
        .bytes()
        .any(|byte| !(byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b':')))
    {
        return None;
    }
    let port = parse_port(port)?;
    if host.contains(':') {
        host.parse::<Ipv6Addr>().ok()?;
        Some(format!("[{host}]:{port}"))
    } else {
        Some(format!("{host}:{port}"))
    }
}

/// Parse one decimal port, rejecting zero and non-digits.
fn parse_port(port: &str) -> Option<u16> {
    if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    match port.parse::<u16>().ok()? {
        0 => None,
        value => Some(value),
    }
}

/// The only proxy endpoints the helper accepts: loopback HTTP.
fn proxy_address(raw: &str) -> Option<SocketAddr> {
    let rest = raw.strip_prefix("http://")?;
    if rest
        .bytes()
        .any(|byte| matches!(byte, b'/' | b'?' | b'#' | b'@'))
    {
        return None;
    }
    let (address, port) = if let Some(rest) = rest.strip_prefix('[') {
        let (host, port) = rest.split_once("]:")?;
        let address: Ipv6Addr = host.parse().ok()?;
        if !address.is_loopback() {
            return None;
        }
        (IpAddr::V6(address), port)
    } else {
        let (host, port) = rest.split_once(':')?;
        if host != "127.0.0.1" {
            return None;
        }
        (IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    };
    Some(SocketAddr::new(address, parse_port(port)?))
}

/// Read the CONNECT response status line, stopping exactly after the headers.
fn read_status(stream: &mut TcpStream) -> Option<u16> {
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    let mut terminated = false;
    while head.len() < HEAD_MAX_BYTES {
        if stream.read(&mut byte).ok()? == 0 {
            return None;
        }
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") || head.ends_with(b"\n\n") {
            terminated = true;
            break;
        }
    }
    if !terminated {
        return None;
    }
    let text = std::str::from_utf8(&head).ok()?;
    let mut parts = text.lines().next()?.split_whitespace();
    let version = parts.next()?;
    if !version.starts_with("HTTP/1.") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}

/// Copy bytes in both directions; process exit closes the detached reader.
fn relay(mut stream: TcpStream) -> Result<(), &'static str> {
    let mut writer = stream.try_clone().map_err(|_| "relay")?;
    let _ = std::thread::spawn(move || {
        let mut stdin = std::io::stdin().lock();
        let mut buffer = [0_u8; 16 * 1024];
        loop {
            let read = match stdin.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => read,
                Err(_) => break,
            };
            if writer.write_all(&buffer[..read]).is_err() {
                break;
            }
        }
        let _ = writer.shutdown(Shutdown::Write);
    });
    let mut stdout = std::io::stdout().lock();
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        let read = stream.read(&mut buffer).map_err(|_| "relay")?;
        if read == 0 {
            break;
        }
        stdout.write_all(&buffer[..read]).map_err(|_| "relay")?;
        stdout.flush().map_err(|_| "relay")?;
    }
    let _ = stream.shutdown(Shutdown::Both);
    let _ = stdout.flush();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{authority, proxy_address};

    #[test]
    fn the_proxy_endpoint_accepts_only_loopback_http() {
        assert!(proxy_address("http://127.0.0.1:3128").is_some());
        assert!(proxy_address("http://[::1]:3128").is_some());
        for bad in [
            "https://127.0.0.1:3128",
            "http://localhost:3128",
            "http://127.0.0.1",
            "http://127.0.0.1:0",
            "http://user@127.0.0.1:3128",
            "http://192.0.2.1:3128",
            "http://[2001:db8::1]:3128",
        ] {
            assert!(proxy_address(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn the_target_rejects_shell_and_url_metacharacters() {
        assert_eq!(
            authority("github.com", "22").as_deref(),
            Some("github.com:22")
        );
        assert_eq!(authority("::1", "22").as_deref(), Some("[::1]:22"));
        for bad in [
            "git hub.com",
            "git\nhub.com",
            "a/b",
            "a?b",
            "a#b",
            "a*b",
            "a@b",
            "a;b",
            "a&b",
            "a|b",
            "a$b",
            "a`b",
            "a'b",
            "a\"b",
            "a\\b",
            "a(b",
            "a)b",
            "a<b",
            "a>b",
            "a%b",
            "a,b",
            "a=b",
        ] {
            assert!(authority(bad, "22").is_none(), "{bad}");
        }
        for bad_port in ["0", "65536", "+22", " 22", "22x"] {
            assert!(authority("github.com", bad_port).is_none(), "{bad_port}");
        }
    }
}
