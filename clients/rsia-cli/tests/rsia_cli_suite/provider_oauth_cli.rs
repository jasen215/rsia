#![allow(dead_code, unused_imports)]
//! `rsia provider login` / `provider logout` over OAuth (specs 137 and 33.6).
//!
//! Every test drives the real binary against a loopback OAuth server and a
//! scripted daemon. Credential reads and writes are daemon methods only: no
//! test touches a local store. No token value may reach stdout, stderr, JSON,
//! or an error message.

#![cfg(unix)]

use crate::support;

use std::path::{Path, PathBuf};
use std::process::Output;

use rsia_provider::oauth::OAuthTokens;
use serde_json::{Value, json};
use support::fake_daemon::{FakeDaemon, Reply as FakeReply, Script};
use support::http_server::{HttpServer, RecordedRequest, Reply};

const BIN: &str = env!("CARGO_BIN_EXE_rsia");

/// A device authorization that is accepted immediately.
fn device_authorization() -> Reply {
    Reply::json(
        r#"{"device_code":"device-1","user_code":"ABCD-EFGH","verification_uri":"https://example.test/device","expires_in":900,"interval":1}"#,
    )
}

/// A device authorization that stays pending until its short lifetime ends.
fn pending_device_authorization() -> Reply {
    Reply::json(
        r#"{"device_code":"device-pending","user_code":"WAIT-CODE","verification_uri":"https://example.test/device","expires_in":1,"interval":1}"#,
    )
}

/// A token response carrying the two values the tests look for.
fn token_response() -> Reply {
    Reply::json(
        r#"{"access_token":"access-1","refresh_token":"refresh-1","expires_in":3600,"token_type":"Bearer"}"#,
    )
}

/// One accepted chat completion as an event stream.
fn chat_stream() -> Reply {
    Reply::sse(
        "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":null}]}\n\n\
         data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":1,\"total_tokens\":2}}\n\n\
         data: [DONE]\n\n",
    )
}

/// The happy-path routes: device, token, revoke, and one chat completion.
fn routes() -> impl Fn(&RecordedRequest) -> Reply + Send + Sync + 'static {
    |request| match request.path.as_str() {
        "/device" => device_authorization(),
        "/token" => token_response(),
        "/revoke" => Reply::status(200),
        "/v1/chat/completions" => chat_stream(),
        _ => Reply::status(404),
    }
}

/// Routes where the verification call is rejected with `status`.
fn routes_with_verification_status(
    status: u16,
) -> impl Fn(&RecordedRequest) -> Reply + Send + Sync + 'static {
    move |request| match request.path.as_str() {
        "/device" => device_authorization(),
        "/token" => token_response(),
        "/v1/chat/completions" => Reply::json_status(status, r#"{"error":{"message":"denied"}}"#),
        _ => Reply::status(404),
    }
}

/// A device login whose token poll stays pending until the code expires.
fn routes_with_pending_device() -> impl Fn(&RecordedRequest) -> Reply + Send + Sync + 'static {
    |request| match request.path.as_str() {
        "/device" => pending_device_authorization(),
        "/token" => Reply::json_status(400, r#"{"error":"authorization_pending"}"#),
        _ => Reply::status(404),
    }
}

/// A provider definition with an OAuth table pointing at `base`.
fn oauth_config(base: &str, secret_ref: &str, revocation: bool) -> String {
    let secret_line = if secret_ref.is_empty() {
        String::new()
    } else {
        format!("secret_ref = \"{secret_ref}\"\n")
    };
    let revocation_line = if revocation {
        format!("revocation_url = \"{base}/revoke\"\n")
    } else {
        String::new()
    };
    format!(
        "[[providers]]\n\
         provider_id = \"alpha\"\n\
         kind = \"openai_compatible\"\n\
         base_url = \"{base}/v1\"\n\
         {secret_line}\n\
         [[providers.models]]\n\
         model = \"alpha-1\"\n\
         context_window = 8192\n\
         max_output_tokens = 1024\n\n\
         [providers.oauth]\n\
         authorization_url = \"{base}/authorize\"\n\
         token_url = \"{base}/token\"\n\
         client_id = \"test-client\"\n\
         scopes = [\"chat\"]\n\
         device_authorization_url = \"{base}/device\"\n\
         {revocation_line}"
    )
}

/// A provider definition with no OAuth table.
fn write_plain_config(root: &Path, secret_ref: &str) {
    std::fs::write(
        root.join("config.toml"),
        format!(
            "[[providers]]\n\
             provider_id = \"alpha\"\n\
             kind = \"openai_compatible\"\n\
             base_url = \"https://alpha.test/v1\"\n\
             secret_ref = \"{secret_ref}\"\n\n\
             [[providers.models]]\n\
             model = \"alpha-1\"\n\
             context_window = 8192\n\
             max_output_tokens = 1024\n"
        ),
    )
    .unwrap();
}

/// The daemon script the login/logout tests share.
fn credential_script(present: bool, removed: bool) -> Script {
    let mut script = Script::new();
    script.on("credential.status", move |_, _| {
        let entries = if present {
            vec![json!({
                "secret_ref": "store:providers/alpha",
                "consumer": "provider:alpha",
                "state": "present",
            })]
        } else {
            Vec::new()
        };
        FakeReply::Value(json!({ "entries": entries }))
    });
    script.on("credential.put", |_, _| {
        FakeReply::Value(json!({"secret_ref": "store:providers/alpha", "state": "present"}))
    });
    script.on("credential.delete", move |_, _| {
        FakeReply::Value(json!({"secret_ref": "store:providers/alpha", "removed": removed}))
    });
    script
}

/// A running OAuth server plus a daemon and root serving `config`.
struct Running {
    daemon: FakeDaemon,
    server: HttpServer,
    root: PathBuf,
    _dir: tempfile::TempDir,
}

impl Running {
    fn start(server: HttpServer, config: String, script: Script) -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("config.toml"), config).unwrap();
        let daemon = script.start(dir.path());
        Self {
            daemon,
            server,
            root: dir.path().to_path_buf(),
            _dir: dir,
        }
    }
}

/// Run the `rsia` binary with `args` against `root`.
async fn run_at(root: &Path, args: &[&str]) -> Output {
    let bin = BIN.to_string();
    let root = root.to_str().unwrap().to_string();
    let mut argv: Vec<String> = args.iter().map(|arg| (*arg).to_string()).collect();
    argv.push("--root".into());
    argv.push(root);
    tokio::task::spawn_blocking(move || {
        std::process::Command::new(bin)
            .args(argv)
            .output()
            .expect("spawn rsia")
    })
    .await
    .expect("join spawn_blocking")
}

/// Run the `rsia` binary against the running daemon's root.
async fn run(running: &Running, args: &[&str]) -> Output {
    run_at(&running.root, args).await
}

/// The daemon methods that touched a credential, in wire order.
fn credential_methods(running: &Running) -> Vec<(String, Value)> {
    running
        .daemon
        .requests()
        .into_iter()
        .filter(|request| request.method.starts_with("credential."))
        .map(|request| (request.method, request.params))
        .collect()
}

#[tokio::test]
async fn a_device_login_writes_an_oat1_bundle_and_never_prints_it() {
    let server = HttpServer::start(routes());
    let config = oauth_config(&server.base(), "store:providers/alpha", false);
    let running = Running::start(server, config, credential_script(false, false));

    let out = run(&running, &["provider", "login", "alpha", "--device"]).await;

    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    for stream in [&*stdout, &*stderr] {
        assert!(!stream.contains("access-1"), "{stream}");
        assert!(!stream.contains("refresh-1"), "{stream}");
    }

    let methods = credential_methods(&running);
    assert_eq!(
        methods
            .iter()
            .map(|(method, _)| method.as_str())
            .collect::<Vec<_>>(),
        vec!["credential.status", "credential.put"],
        "one presence probe, then one write"
    );
    let put = &methods[1].1;
    assert_eq!(put["secret_ref"], "store:providers/alpha");
    let value = put["value"].as_str().expect("the bundle");
    assert!(value.starts_with("oat1:"), "the value is an OAuth bundle");
    let tokens = OAuthTokens::decode(value).expect("a decodable bundle");
    assert_eq!(tokens.access_token, "access-1");
    assert_eq!(tokens.refresh_token.as_deref(), Some("refresh-1"));

    assert!(running.server.requests().iter().any(|r| r.path == "/token"));
    assert!(
        running
            .server
            .requests()
            .iter()
            .any(|r| r.path == "/v1/chat/completions")
    );
}

#[tokio::test]
async fn login_refuses_a_missing_secret_ref() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(
        root.path().join("config.toml"),
        oauth_config("http://127.0.0.1:9", "", false),
    )
    .unwrap();
    let out = run_at(root.path(), &["provider", "login", "alpha", "--device"]).await;
    assert_eq!(out.status.code(), Some(5));
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(text.contains("keychain:alpha"), "{text}");
    assert!(text.contains("store:providers/alpha"), "{text}");
    assert!(!root.path().join("secrets").exists());
}

#[tokio::test]
async fn login_refuses_an_invalid_oauth_endpoint() {
    let root = tempfile::tempdir().unwrap();
    let config = oauth_config("http://127.0.0.1:9", "store:providers/alpha", false)
        .replace("http://127.0.0.1:9/token", "http://alpha.test/token");
    std::fs::write(root.path().join("config.toml"), config).unwrap();
    let out = run_at(root.path(), &["provider", "login", "alpha", "--device"]).await;
    assert_eq!(out.status.code(), Some(5));
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(text.contains("providers.0.oauth.token_url"), "{text}");
    assert!(text.contains("rsia config validate"), "{text}");
    assert!(!root.path().join("secrets").exists());
}

#[tokio::test]
async fn login_refuses_a_removed_env_reference() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(
        root.path().join("config.toml"),
        oauth_config("http://127.0.0.1:9", "env:ALPHA_KEY", false),
    )
    .unwrap();
    let out = run_at(root.path(), &["provider", "login", "alpha", "--device"]).await;
    assert_eq!(out.status.code(), Some(5));
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(text.contains("env:ALPHA_KEY"), "{text}");
    assert!(text.contains("removed"), "{text}");
    assert!(text.contains("keychain:alpha"), "{text}");
    assert!(text.contains("store:providers/alpha"), "{text}");
}

#[tokio::test]
async fn a_rejected_verification_writes_nothing() {
    let server = HttpServer::start(routes_with_verification_status(401));
    let config = oauth_config(&server.base(), "store:providers/alpha", false);
    let running = Running::start(server, config, credential_script(true, false));

    let out = run(&running, &["provider", "login", "alpha", "--device"]).await;

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(4), "stderr: {stderr}");
    assert!(!stderr.contains("access-1"), "{stderr}");
    assert!(!stderr.contains("refresh-1"), "{stderr}");
    assert!(
        credential_methods(&running).is_empty(),
        "write-after-verify: the rejected token must never reach the daemon"
    );
    assert!(
        running
            .server
            .requests()
            .iter()
            .any(|r| r.path == "/v1/chat/completions")
    );
}

#[tokio::test]
async fn an_unanswered_verification_writes_nothing() {
    let server = HttpServer::start(routes_with_verification_status(500));
    let config = oauth_config(&server.base(), "store:providers/alpha", false);
    let running = Running::start(server, config, credential_script(true, false));

    let out = run(&running, &["provider", "login", "alpha", "--device"]).await;

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "stderr: {stderr}");
    assert!(!stderr.contains("access-1"), "{stderr}");
    assert!(!stderr.contains("refresh-1"), "{stderr}");
    assert!(credential_methods(&running).is_empty());
}

#[tokio::test]
async fn login_json_failure_envelope_carries_no_token() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(
        root.path().join("config.toml"),
        oauth_config("http://127.0.0.1:9", "", false),
    )
    .unwrap();
    let out = run_at(
        root.path(),
        &["provider", "login", "alpha", "--device", "--json"],
    )
    .await;
    assert_eq!(out.status.code(), Some(5));
    let envelope: Value = serde_json::from_slice(&out.stdout).expect("json envelope");
    assert_eq!(envelope["ok"], Value::Bool(false));
    assert_eq!(
        envelope["error"]["code"],
        Value::String("config_invalid".into())
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    for stream in [&*stdout, &*stderr] {
        assert!(!stream.contains("access-1"), "{stream}");
        assert!(!stream.contains("refresh-1"), "{stream}");
    }
}

#[tokio::test]
async fn logout_refuses_an_api_key_provider_with_clear_key() {
    let root = tempfile::tempdir().unwrap();
    write_plain_config(root.path(), "store:providers/alpha");
    let out = run_at(root.path(), &["provider", "logout", "alpha"]).await;
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("provider clear-key alpha"));
}

#[tokio::test]
async fn logout_refuses_an_api_key_provider_in_json() {
    let root = tempfile::tempdir().unwrap();
    write_plain_config(root.path(), "store:providers/alpha");
    let out = run_at(root.path(), &["provider", "logout", "alpha", "--json"]).await;
    assert_eq!(out.status.code(), Some(1));
    let envelope: Value = serde_json::from_slice(&out.stdout).expect("json envelope");
    assert_eq!(envelope["ok"], Value::Bool(false));
    assert!(
        envelope["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .contains("provider clear-key alpha"),
        "{envelope}"
    );
}

#[tokio::test]
async fn logout_deletes_only_and_reports_no_remote_revocation() {
    let server = HttpServer::start(routes());
    let config = oauth_config(&server.base(), "store:providers/alpha", true);
    let running = Running::start(server, config, credential_script(true, true));

    let out = run(&running, &["provider", "logout", "alpha"]).await;

    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("removed true"), "{stdout}");
    assert!(stdout.contains("revoked unsupported"), "{stdout}");
    assert!(
        stdout.contains("remote session was not revoked"),
        "{stdout}"
    );
    let methods = credential_methods(&running);
    assert_eq!(methods.len(), 1, "one delete and no read");
    assert_eq!(methods[0].0, "credential.delete");
    assert_eq!(methods[0].1["secret_ref"], "store:providers/alpha");
    assert!(
        !running
            .server
            .requests()
            .iter()
            .any(|r| r.path == "/revoke"),
        "logout must not revoke remotely"
    );
}

#[tokio::test]
async fn logout_without_a_session_is_idempotent() {
    let server = HttpServer::start(routes());
    let config = oauth_config(&server.base(), "store:providers/alpha", false);
    let running = Running::start(server, config, credential_script(false, false));

    let first = run(&running, &["provider", "logout", "alpha"]).await;
    assert_eq!(first.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&first.stdout).contains("removed false"));
    let second = run(&running, &["provider", "logout", "alpha"]).await;
    assert_eq!(second.status.code(), Some(0));
    assert_eq!(running.daemon.requests_named("credential.delete").len(), 2);
}

#[tokio::test]
async fn a_timed_out_login_writes_nothing() {
    let server = HttpServer::start(routes_with_pending_device());
    let config = oauth_config(&server.base(), "store:providers/alpha", false);
    let running = Running::start(server, config, credential_script(false, false));

    let out = run(&running, &["provider", "login", "alpha", "--device"]).await;

    assert_eq!(out.status.code(), Some(1));
    assert!(credential_methods(&running).is_empty());
}

#[tokio::test]
async fn logout_json_carries_the_no_revocation_note() {
    let server = HttpServer::start(routes());
    let config = oauth_config(&server.base(), "store:providers/alpha", false);
    let running = Running::start(server, config, credential_script(true, true));

    let out = run(&running, &["provider", "logout", "alpha", "--json"]).await;

    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let envelope: Value = serde_json::from_slice(&out.stdout).expect("json envelope");
    assert_eq!(envelope["data"]["removed"], Value::Bool(true));
    assert_eq!(
        envelope["data"]["revoked"],
        Value::String("unsupported".into())
    );
    assert_eq!(
        envelope["data"]["note"],
        Value::String("the remote session was not revoked".into())
    );
}
