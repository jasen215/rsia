//! Network-denial probe.

#![expect(
    clippy::panic,
    reason = "the probe reports reachability by panicking; the caller asserts on the panic"
)]

use std::io;
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

const CANARY: &str = "1.1.1.1:443";
const TIMEOUT: Duration = Duration::from_millis(50);

/// Asserts that outbound TCP is denied in this process.
///
/// This proves the environment, not the process: it cannot intercept sockets.
/// Run it under `scripts/with-net-denied` (feature 12).
///
/// # Panics
///
/// Panics when the canary connection succeeds.
pub fn assert_denied() {
    assert_denied_with(|| {
        let address: SocketAddr = CANARY.parse().expect("canary address");
        TcpStream::connect_timeout(&address, TIMEOUT).map(|_| ())
    });
}

fn assert_denied_with(probe: impl FnOnce() -> io::Result<()>) {
    if probe().is_ok() {
        panic!("network reachable: the test environment is not network-isolated");
    }
}

#[cfg(test)]
mod tests {
    use super::assert_denied_with;

    #[test]
    fn reachable_canary_panics() {
        let panic = std::panic::catch_unwind(|| assert_denied_with(|| Ok(())));
        assert!(panic.is_err(), "a reachable canary must fail the probe");
    }

    #[test]
    fn unreachable_canary_passes() {
        assert_denied_with(|| {
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "denied",
            ))
        });
    }
}
