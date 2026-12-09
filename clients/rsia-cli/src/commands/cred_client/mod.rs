//! The hidden git credential client (spec 241).
//!
//! `rsia __cred-client get` copies the request from stdin to the per-execution
//! socket at `$HOME/.c` and copies the response back. `store` and `erase` exit
//! without connecting, so a sandbox can never write back to the host.

/// The subcommand the git helper invokes.
///
/// `rsia_core::sandbox::credential` repeats this literal because the two crates
/// meet only at the process boundary; `the_core_visible_identifiers_are_frozen`
/// fails if either side drifts.
pub const SUBCOMMAND: &str = "__cred-client";

/// The socket name inside the execution's private home.
///
/// See [`SUBCOMMAND`] for the cross-crate pin.
pub const SOCKET_NAME: &str = ".c";

/// The read and write timeout for one socket exchange.
const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Run the client; `args` starts at the operation.
#[must_use]
pub fn run_blocking(args: &[String]) -> u8 {
    if let Some(operation) = args.first()
        && operation == "get"
    {
        get(operation);
    }
    0
}

#[cfg(unix)]
fn get(operation: &str) {
    use std::io::Write as _;
    use std::net::Shutdown;

    let Ok(home) = std::env::var("HOME") else {
        return;
    };
    let Ok(mut stream) =
        std::os::unix::net::UnixStream::connect(std::path::Path::new(&home).join(SOCKET_NAME))
    else {
        return;
    };
    let _ = stream.set_read_timeout(Some(TIMEOUT));
    let _ = stream.set_write_timeout(Some(TIMEOUT));
    // Git passes the operation as argv and only the key=value attributes on
    // stdin, so the client rebuilds the helper protocol's first line.
    if stream.write_all(operation.as_bytes()).is_err() || stream.write_all(b"\n").is_err() {
        return;
    }
    let mut stdin = std::io::stdin().lock();
    if std::io::copy(&mut stdin, &mut stream).is_err() {
        return;
    }
    let _ = stream.shutdown(Shutdown::Write);
    let mut stdout = std::io::stdout().lock();
    let _ = std::io::copy(&mut stream, &mut stdout);
    let _ = stdout.flush();
}

#[cfg(not(unix))]
fn get(_operation: &str) {}

/// The literals `rsia_core::sandbox::credential` also pins.
#[cfg(test)]
mod tests {
    use super::{SOCKET_NAME, SUBCOMMAND};

    #[test]
    fn the_core_visible_identifiers_are_frozen() {
        assert_eq!(SUBCOMMAND, "__cred-client");
        assert_eq!(SOCKET_NAME, ".c");
    }
}
