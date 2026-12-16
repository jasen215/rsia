//! Host git credential forwarding over a per-execution Unix socket (spec 241).
//!
//! One listener runs per execution inside the daemon process. It accepts git's
//! credential-helper protocol on a private socket, keeps only `protocol` and
//! `host`, and asks the host's `gh auth token --hostname` for the token. The
//! sandbox never sees a credential file, a token environment variable, or the
//! host's gh configuration.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The subcommand the sandbox-side client answers to.
///
/// `clients/rsia-cli` repeats this literal because the two crates meet only at
/// the process boundary; `the_core_visible_identifiers_are_frozen` there and
/// [`the_wire_identifiers_are_frozen`] here fail if either side drifts.
pub const SUBCOMMAND: &str = "__cred-client";

/// The socket name inside the execution's private home.
///
/// See [`SUBCOMMAND`] for the cross-crate pin.
pub const SOCKET_NAME: &str = ".c";

pub use super::socket::SUN_PATH_MAX;

/// The most request bytes one connection may send.
const MAX_REQUEST_BYTES: usize = 8 * 1024;

/// The deadline for one client exchange.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// The default deadline for one `gh` lookup.
pub(crate) const TOKEN_TIMEOUT: Duration = Duration::from_secs(10);

/// The retained bytes of one `gh` lookup stream.
pub(crate) const TOKEN_MAX_BYTES: usize = 8 * 1024;

/// The SIGTERM grace for one `gh` lookup.
pub(crate) const TOKEN_GRACE_MS: u64 = 500;

/// The most cached hosts per execution.
const CACHE_CAPACITY: usize = 32;

/// Escape a value for a single-quoted shell word.
#[must_use]
pub fn quote_single(value: &str) -> String {
    value.replace('\'', "'\\''")
}

/// The `credential.helper` value that runs the sandbox-side client.
///
/// Git appends its own operation argument, so the value is a shell snippet
/// rather than a bare path. The cli word is single-quoted through
/// [`quote_single`], which is why this lives next to the wire identifiers.
#[must_use]
pub fn helper_value(cli: &Path) -> String {
    format!(
        "!f() {{ exec '{}' {SUBCOMMAND} \"$@\"; }}; f",
        quote_single(&cli.to_string_lossy())
    )
}

/// One execution's credential listener.
#[cfg(unix)]
pub type CredentialForwarder = super::socket::ExecSocket;

/// The non-Unix placeholder; no sandbox backend uses forwarding there.
#[cfg(not(unix))]
pub struct CredentialForwarder;

/// Bind the listener for one execution.
///
/// # Errors
///
/// Returns the bind or permission error when the socket cannot be created.
pub async fn spawn(socket: &Path, gh: PathBuf) -> std::io::Result<CredentialForwarder> {
    spawn_with_timeout(socket, gh, TOKEN_TIMEOUT).await
}

/// [`spawn`] with an explicit `gh` deadline, for tests.
///
/// # Errors
///
/// Returns the bind or permission error when the socket cannot be created.
#[cfg(unix)]
pub async fn spawn_with_timeout(
    socket: &Path,
    gh: PathBuf,
    timeout: Duration,
) -> std::io::Result<CredentialForwarder> {
    super::socket::ExecSocket::spawn(socket, move |listener| serve(listener, gh, timeout)).await
}

/// [`spawn`] on a platform with no sandbox socket transport.
///
/// # Errors
///
/// Always returns `Unsupported`.
#[cfg(not(unix))]
pub async fn spawn_with_timeout(
    _socket: &Path,
    _gh: PathBuf,
    _timeout: Duration,
) -> std::io::Result<CredentialForwarder> {
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
}

#[cfg(unix)]
fn parse_request(bytes: &[u8]) -> Option<(String, String)> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut lines = text.split('\n');
    if lines.next()?.trim_end_matches('\r') != "get" {
        return None;
    }
    let mut protocol = None;
    let mut host = None;
    for line in lines {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            break;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match key {
            "protocol" if protocol.is_none() => protocol = Some(value.to_owned()),
            "host" if host.is_none() => host = Some(value.to_owned()),
            _ => {}
        }
    }
    let protocol = protocol?;
    let host = host?;
    if protocol != "https" || !is_valid_host(&host) {
        return None;
    }
    Some((protocol, host))
}

fn is_valid_host(host: &str) -> bool {
    (1..=253).contains(&host.len())
        && host.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b':' | b'-' | b'[' | b']')
        })
}

#[cfg(unix)]
type Cache = HashMap<(String, String), Option<(String, String)>>;

#[cfg(unix)]
async fn serve(listener: tokio::net::UnixListener, gh: PathBuf, timeout: Duration) {
    let mut cache = Cache::new();
    loop {
        // A transient accept error (ECONNABORTED, EMFILE) must not disable
        // forwarding for the rest of the execution; the listener is dropped
        // when the execution ends, so this loop stays bounded.
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        let _ =
            tokio::time::timeout(REQUEST_TIMEOUT, handle(stream, &gh, &mut cache, timeout)).await;
    }
}

#[cfg(unix)]
async fn handle(
    mut stream: tokio::net::UnixStream,
    gh: &Path,
    cache: &mut Cache,
    timeout: Duration,
) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let mut buffer = Vec::new();
    let mut limited = (&mut stream).take(MAX_REQUEST_BYTES as u64);
    if limited.read_to_end(&mut buffer).await.is_err() {
        return;
    }
    let Some((protocol, host)) = parse_request(&buffer) else {
        return;
    };
    let (credential, result) = query(gh, cache, &protocol, &host, timeout).await;
    tracing::info!(host = %host, result = result, "git.credential.get");
    if let Some((username, password)) = credential {
        let body = format!("username={username}\npassword={password}\n\n");
        let _ = stream.write_all(body.as_bytes()).await;
    }
}

/// Ask the host `gh` for one token; no cache, no logging, no fallback.
///
/// `found` means exit 0 with a non-empty token after trimming `\r` / `\n`;
/// `timeout` means the deadline fired; everything else is `missing`. This is
/// the single host-query implementation (spec 256); the 241 per-exec cache
/// wraps it and the backend injection calls it directly.
pub(crate) async fn query_token(
    gh: &Path,
    host: &str,
    timeout: Duration,
) -> (Option<String>, &'static str) {
    let mut command = tokio::process::Command::new(gh);
    command
        .args(["auth", "token", "--hostname", host])
        .current_dir("/")
        .env_remove("GH_TOKEN")
        .env_remove("GITHUB_TOKEN")
        .env("GH_PROMPT_DISABLED", "1")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    match crate::process::exec::run(
        &mut command,
        u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
        rsia_extension::CancelToken::new(),
        TOKEN_MAX_BYTES,
        TOKEN_GRACE_MS,
    )
    .await
    {
        Ok(capture) if capture.timed_out => (None, "timeout"),
        Ok(capture) if capture.status == 0 => {
            let text = String::from_utf8_lossy(&capture.stdout.tail).into_owned();
            let token = text.trim_end_matches(['\r', '\n']);
            if token.is_empty() {
                (None, "missing")
            } else {
                (Some(token.to_owned()), "found")
            }
        }
        _ => (None, "missing"),
    }
}

#[cfg(unix)]
async fn query(
    gh: &Path,
    cache: &mut Cache,
    protocol: &str,
    host: &str,
    timeout: Duration,
) -> (Option<(String, String)>, &'static str) {
    let key = (protocol.to_owned(), host.to_owned());
    if let Some(hit) = cache.get(&key) {
        return (hit.clone(), if hit.is_some() { "found" } else { "missing" });
    }
    let (token, result) = query_token(gh, host, timeout).await;
    let outcome = (
        token.map(|token| ("x-access-token".to_owned(), token)),
        result,
    );
    if cache.len() < CACHE_CAPACITY {
        cache.insert(key, outcome.0.clone());
    }
    outcome
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    fn fake_gh(dir: &Path, body: &str) -> PathBuf {
        let path = dir.join("gh");
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    async fn ask(socket: &Path, request: &str) -> Vec<u8> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let mut stream = tokio::net::UnixStream::connect(socket).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        response
    }

    fn get(host: &str) -> String {
        format!("get\nprotocol=https\nhost={host}\n\n")
    }

    #[test]
    fn single_quotes_are_escaped_for_the_shell() {
        assert_eq!(quote_single("a'b"), "a'\\''b");
        assert_eq!(quote_single("/opt/rsia"), "/opt/rsia");
    }

    #[test]
    fn the_wire_identifiers_are_frozen() {
        assert_eq!(SUBCOMMAND, "__cred-client");
        assert_eq!(SOCKET_NAME, ".c");
        assert_eq!(SUN_PATH_MAX, 103);
    }

    #[test]
    fn the_helper_value_carries_the_quoted_cli_and_subcommand() {
        assert_eq!(
            helper_value(Path::new("/opt/rsia")),
            "!f() { exec '/opt/rsia' __cred-client \"$@\"; }; f"
        );
    }

    #[tokio::test]
    async fn a_valid_get_returns_the_gh_token() {
        let dir = tempfile::tempdir().unwrap();
        let args = dir.path().join("args.txt");
        let env = dir.path().join("env.txt");
        let gh = fake_gh(
            dir.path(),
            &format!(
                "printf '%s\\n' \"$@\" > '{}'\nprintf '%s:%s' \"${{GH_PROMPT_DISABLED-unset}}\" \"${{GH_TOKEN-unset}}\" > '{}'\necho tok",
                args.display(),
                env.display()
            ),
        );
        let socket = dir.path().join("c.sock");
        let _guard = spawn(&socket, gh).await.unwrap();
        let response = ask(&socket, &get("github.com")).await;
        assert_eq!(response, b"username=x-access-token\npassword=tok\n\n");
        assert_eq!(
            std::fs::read_to_string(&args).unwrap(),
            "auth\ntoken\n--hostname\ngithub.com\n"
        );
        assert_eq!(std::fs::read_to_string(env).unwrap(), "1:unset");
    }

    #[tokio::test]
    async fn a_non_get_operation_is_ignored_without_asking_gh() {
        let dir = tempfile::tempdir().unwrap();
        let called = dir.path().join("called.txt");
        let gh = fake_gh(
            dir.path(),
            &format!("echo x >> '{}'\necho tok", called.display()),
        );
        let socket = dir.path().join("c.sock");
        let _guard = spawn(&socket, gh).await.unwrap();
        assert!(
            ask(&socket, &get("github.com").replace("get", "store"))
                .await
                .is_empty()
        );
        assert!(!called.exists());
    }

    #[tokio::test]
    async fn an_invalid_protocol_is_refused_without_asking_gh() {
        let dir = tempfile::tempdir().unwrap();
        let called = dir.path().join("called.txt");
        let gh = fake_gh(
            dir.path(),
            &format!("echo x >> '{}'\necho tok", called.display()),
        );
        let socket = dir.path().join("c.sock");
        let _guard = spawn(&socket, gh).await.unwrap();
        let request = "get\nprotocol=http\nhost=github.com\n\n";
        assert!(ask(&socket, request).await.is_empty());
        assert!(!called.exists());
    }

    #[tokio::test]
    async fn an_invalid_host_is_refused_without_asking_gh() {
        let dir = tempfile::tempdir().unwrap();
        let called = dir.path().join("called.txt");
        let gh = fake_gh(
            dir.path(),
            &format!("echo x >> '{}'\necho tok", called.display()),
        );
        let socket = dir.path().join("c.sock");
        let _guard = spawn(&socket, gh).await.unwrap();
        assert!(ask(&socket, &get("git hub.com")).await.is_empty());
        let long = "a".repeat(254);
        assert!(ask(&socket, &get(&long)).await.is_empty());
        assert!(!called.exists());
    }

    #[tokio::test]
    async fn a_url_field_cannot_redirect_the_query() {
        let dir = tempfile::tempdir().unwrap();
        let host = dir.path().join("host.txt");
        let gh = fake_gh(
            dir.path(),
            &format!("printf '%s' \"$4\" > '{}'\necho tok", host.display()),
        );
        let socket = dir.path().join("c.sock");
        let _guard = spawn(&socket, gh).await.unwrap();
        let request = "get\nprotocol=https\nhost=github.com\nurl=https://evil.example/x\n\n";
        assert!(!ask(&socket, request).await.is_empty());
        assert_eq!(std::fs::read_to_string(host).unwrap(), "github.com");
    }

    #[tokio::test]
    async fn a_missing_token_returns_an_empty_response() {
        let dir = tempfile::tempdir().unwrap();
        let gh = fake_gh(dir.path(), "exit 1");
        let socket = dir.path().join("c.sock");
        let _guard = spawn(&socket, gh).await.unwrap();
        assert!(ask(&socket, &get("github.com")).await.is_empty());
    }

    #[tokio::test]
    async fn the_same_host_is_queried_once_per_execution() {
        let dir = tempfile::tempdir().unwrap();
        let count = dir.path().join("count.txt");
        let gh = fake_gh(
            dir.path(),
            &format!("echo x >> '{}'\necho tok", count.display()),
        );
        let socket = dir.path().join("c.sock");
        let _guard = spawn(&socket, gh).await.unwrap();
        assert!(!ask(&socket, &get("github.com")).await.is_empty());
        assert!(!ask(&socket, &get("github.com")).await.is_empty());
        assert_eq!(std::fs::read_to_string(count).unwrap(), "x\n");
    }

    #[tokio::test]
    async fn a_slow_gh_times_out_and_returns_empty() {
        let dir = tempfile::tempdir().unwrap();
        let gh = fake_gh(dir.path(), "sleep 1\necho tok");
        let socket = dir.path().join("c.sock");
        let _guard = spawn_with_timeout(&socket, gh, Duration::from_millis(50))
            .await
            .unwrap();
        assert!(ask(&socket, &get("github.com")).await.is_empty());
    }

    #[tokio::test]
    async fn the_socket_is_owner_only() {
        let dir = tempfile::tempdir().unwrap();
        let gh = fake_gh(dir.path(), "echo tok");
        let socket = dir.path().join("c.sock");
        let _guard = spawn(&socket, gh).await.unwrap();
        let mode = std::fs::metadata(&socket).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[tokio::test]
    async fn query_token_returns_found_and_the_trimmed_token() {
        let dir = tempfile::tempdir().unwrap();
        let gh = fake_gh(dir.path(), "printf 'tok\\r\\n'");
        let (token, result) = query_token(&gh, "github.com", TOKEN_TIMEOUT).await;
        assert_eq!(token.as_deref(), Some("tok"));
        assert_eq!(result, "found");
    }

    #[tokio::test]
    async fn query_token_returns_missing_on_nonzero_or_empty_output() {
        let dir = tempfile::tempdir().unwrap();
        let failing = fake_gh(dir.path(), "exit 1");
        let (token, result) = query_token(&failing, "github.com", TOKEN_TIMEOUT).await;
        assert!(token.is_none());
        assert_eq!(result, "missing");
        let empty_dir = tempfile::tempdir().unwrap();
        let empty = fake_gh(empty_dir.path(), "true");
        let (token, result) = query_token(&empty, "github.com", TOKEN_TIMEOUT).await;
        assert!(token.is_none());
        assert_eq!(result, "missing");
    }

    #[tokio::test]
    async fn query_token_times_out_and_reports_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let gh = fake_gh(dir.path(), "sleep 1; echo tok");
        let (token, result) = query_token(&gh, "github.com", Duration::from_millis(50)).await;
        assert!(token.is_none());
        assert_eq!(result, "timeout");
    }

    #[tokio::test]
    async fn query_token_strips_the_host_tokens_and_disables_prompts() {
        let dir = tempfile::tempdir().unwrap();
        let env = dir.path().join("env.txt");
        let cwd = dir.path().join("cwd.txt");
        let gh = fake_gh(
            dir.path(),
            &format!(
                "printf '%s:%s:%s' \"${{GH_TOKEN-unset}}\" \"${{GITHUB_TOKEN-unset}}\" \"${{GH_PROMPT_DISABLED-unset}}\" > '{}'\npwd > '{}'\necho tok",
                env.display(),
                cwd.display()
            ),
        );
        let (token, result) = query_token(&gh, "github.com", TOKEN_TIMEOUT).await;
        assert_eq!(result, "found");
        assert_eq!(token.as_deref(), Some("tok"));
        assert_eq!(std::fs::read_to_string(&env).unwrap(), "unset:unset:1");
        assert_eq!(std::fs::read_to_string(&cwd).unwrap().trim(), "/");
    }
}
