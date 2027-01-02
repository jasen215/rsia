#![allow(dead_code, unused_imports)]
//! CLI parsing and exit codes (spec 32 §5).

#![cfg(unix)]

use crate::support;

use std::path::PathBuf;
use std::process::Output;

use rsia_cli::cli;
use rsia_client::ClientError;
use rsia_protocol::{
    ErrorCode, FinishReasonView, ProviderRequestShapeView, ProviderTestView, SecretStateView,
};
use serde_json::{Value, json};
use support::fake_daemon::{FakeDaemon, Reply, Script};

const BIN: &str = env!("CARGO_BIN_EXE_rsia");

/// A fake daemon answering `provider.test` with a fixed view.
struct RunningDaemon {
    daemon: FakeDaemon,
    _dir: tempfile::TempDir,
}

impl RunningDaemon {
    fn root(&self) -> PathBuf {
        self.daemon.root()
    }
}

fn provider_test_view() -> Value {
    json!({
        "provider_id": "p",
        "model": "m",
        "latency_ms": 12,
        "input_tokens": 3,
        "output_tokens": 1,
        "finish_reason": "stop",
    })
}

fn provider_test_daemon() -> RunningDaemon {
    let dir = tempfile::tempdir().unwrap();
    let mut script = Script::new();
    script.on("provider.test", |_, _| Reply::Value(provider_test_view()));
    let daemon = script.start(dir.path());
    RunningDaemon { daemon, _dir: dir }
}

/// Run the `rsia` binary with `args` and capture its output.
async fn run_binary(args: &[&str]) -> Output {
    let bin = BIN.to_string();
    let argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    tokio::task::spawn_blocking(move || {
        std::process::Command::new(bin)
            .args(argv)
            .output()
            .expect("spawn rsia")
    })
    .await
    .expect("join spawn_blocking")
}

#[test]
fn parses_provider_test_with_an_optional_model_and_socket() {
    let command = cli::parse_args([
        "provider".to_string(),
        "test".to_string(),
        "--model".to_string(),
        "m".to_string(),
        "--socket".to_string(),
        "/tmp/s".to_string(),
    ]);
    assert_eq!(
        command,
        Ok(cli::Command::Provider {
            command: cli::ProviderCommand::Test {
                provider: Vec::new(),
                model: vec!["m".into()],
                words: Vec::new(),
            },
            connection: cli::GlobalArgs {
                socket: Some("/tmp/s".into()),
                ..cli::GlobalArgs::default()
            }
        })
    );
    assert_eq!(
        cli::parse_args(["provider".to_string(), "test".to_string()]),
        Ok(cli::Command::Provider {
            command: cli::ProviderCommand::Test {
                provider: Vec::new(),
                model: Vec::new(),
                words: Vec::new(),
            },
            connection: cli::GlobalArgs::default()
        })
    );
}

#[test]
fn parses_provider_test_with_an_explicit_provider() {
    assert_eq!(
        cli::parse_args([
            "provider".to_string(),
            "test".to_string(),
            "--provider".to_string(),
            "q".to_string(),
        ]),
        Ok(cli::Command::Provider {
            command: cli::ProviderCommand::Test {
                provider: vec!["q".into()],
                model: Vec::new(),
                words: Vec::new(),
            },
            connection: cli::GlobalArgs::default()
        })
    );
}

#[test]
fn maps_unauthorized_config_and_endpoint_failures() {
    assert_eq!(cli::exit_code_for(error_with(ErrorCode::Unauthorized)), 4);
    assert_eq!(cli::exit_code_for(error_with(ErrorCode::ConfigInvalid)), 5);
    assert_eq!(cli::exit_code_for(error_with(ErrorCode::ProviderError)), 1);
    assert_eq!(cli::exit_code_for(ClientError::Closed), 1);
    assert_eq!(
        cli::exit_code_for(ClientError::PermissionDenied {
            path: "/tmp/x.sock".into(),
        }),
        4
    );
}

#[test]
fn renders_none_for_absent_reasoning_effort() {
    let view = ProviderTestView {
        provider_id: "p".into(),
        model: "m".into(),
        latency_ms: 12,
        input_tokens: 3,
        output_tokens: 1,
        finish_reason: FinishReasonView::Stop,
        reasoning_effort: None,
        secret_state: None,
        secret_ref: None,
        request_shape: None,
    };
    let line = cli::render(&view);
    assert!(line.contains("reasoning=none"), "{line}");
    assert!(
        line.starts_with("provider=p model=m latency=12ms"),
        "{line}"
    );
    assert!(!line.contains("secret_"), "{line}");
}

#[test]
fn render_names_the_reference_state_without_a_value() {
    let view = ProviderTestView {
        provider_id: "p".into(),
        model: "m".into(),
        latency_ms: 1,
        input_tokens: 1,
        output_tokens: 1,
        finish_reason: FinishReasonView::Stop,
        reasoning_effort: None,
        secret_state: Some(SecretStateView::Present),
        secret_ref: Some("keychain:p".into()),
        request_shape: None,
    };
    let line = rsia_cli::cli::render(&view);
    assert!(line.contains("secret_state=present"), "{line}");
    assert!(line.contains("secret_ref=keychain:p"), "{line}");
}

#[tokio::test]
async fn provider_test_json_wraps_the_view() {
    let daemon = provider_test_daemon();
    let root = daemon.root();
    let out = run_binary(&[
        "provider",
        "test",
        "--json",
        "--root",
        root.to_str().unwrap(),
    ])
    .await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: Value = serde_json::from_slice(&out.stdout).expect("json stdout");
    assert_eq!(json["data"], provider_test_view());
}

#[tokio::test]
async fn provider_test_carries_a_fresh_idempotency_key() {
    let daemon = provider_test_daemon();
    let root = daemon.root();
    let out = run_binary(&["provider", "test", "--root", root.to_str().unwrap()]).await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let params = daemon
        .daemon
        .wait_for("provider.test", std::time::Duration::from_secs(5))
        .expect("provider.test request");
    let key = params["idempotency_key"].as_str().expect("idempotency key");
    assert!(!key.is_empty());
}

#[tokio::test]
async fn provider_test_text_renders_the_line() {
    let daemon = provider_test_daemon();
    let root = daemon.root();
    let out = run_binary(&["provider", "test", "--root", root.to_str().unwrap()]).await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("provider=p model=m latency=12ms"), "{text}");
}

#[tokio::test]
async fn provider_test_quiet_suppresses_the_text_line() {
    let daemon = provider_test_daemon();
    let root = daemon.root();
    let out = run_binary(&[
        "provider",
        "test",
        "--quiet",
        "--root",
        root.to_str().unwrap(),
    ])
    .await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "");
}

fn error_with(code: ErrorCode) -> ClientError {
    ClientError::Server {
        code,
        class: code.class(),
        retryable: false,
        message: String::new(),
        data: None,
    }
}

#[test]
fn renders_off_as_a_regular_reasoning_level() {
    let view = ProviderTestView {
        provider_id: "p".into(),
        model: "m".into(),
        latency_ms: 1,
        input_tokens: 1,
        output_tokens: 1,
        finish_reason: FinishReasonView::Stop,
        reasoning_effort: Some("off".into()),
        secret_state: None,
        secret_ref: None,
        request_shape: None,
    };
    let line = cli::render(&view);
    assert!(line.contains("reasoning=off"), "{line}");
}

#[tokio::test]
async fn provider_test_sends_an_alias_token_literally() {
    let daemon = provider_test_daemon();
    let root = daemon.root();
    std::fs::write(
        root.join("config.toml"),
        "[model]\ndefault_provider = \"p\"\ndefault_model = \"fast\"\n\
         \n[[providers]]\nprovider_id = \"p\"\nkind = \"openai_compatible\"\n\
         base_url = \"https://p.invalid/v1\"\n\
         \n[[providers.models]]\nmodel = \"m\"\ncontext_window = 8192\n\
         max_output_tokens = 1024\n\
         \n[model_aliases.fast]\nprovider_id = \"p\"\nmodel = \"m\"\n",
    )
    .expect("config.toml");
    let out = run_binary(&[
        "provider",
        "test",
        "--provider",
        "p",
        "--model",
        "fast",
        "--root",
        root.to_str().unwrap(),
    ])
    .await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let requests = daemon.daemon.requests_named("provider.test");
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].params["model"], serde_json::json!("fast"));
}

#[test]
fn renders_the_request_shape_tokens_when_present() {
    let view = ProviderTestView {
        provider_id: "p".into(),
        model: "m".into(),
        latency_ms: 12,
        input_tokens: 3,
        output_tokens: 1,
        finish_reason: FinishReasonView::Stop,
        reasoning_effort: Some("medium".into()),
        secret_state: None,
        secret_ref: None,
        request_shape: Some(ProviderRequestShapeView {
            dialect: "openrouter".into(),
            effort: Some("medium".into()),
            fields: vec!["reasoning.effort".into(), "max_tokens".into()],
            body_bytes: 1843,
        }),
    };
    let line = cli::render(&view);
    assert!(
        line.ends_with(
            "dialect=openrouter effort=medium request_fields=reasoning.effort,max_tokens request_bytes=1843"
        ),
        "{line}"
    );
}

#[test]
fn renders_no_shape_tokens_for_an_old_daemon() {
    let view = ProviderTestView {
        provider_id: "p".into(),
        model: "m".into(),
        latency_ms: 12,
        input_tokens: 3,
        output_tokens: 1,
        finish_reason: FinishReasonView::Stop,
        reasoning_effort: None,
        secret_state: None,
        secret_ref: None,
        request_shape: None,
    };
    let line = cli::render(&view);
    assert!(!line.contains("dialect="), "{line}");
    assert!(!line.contains("request_bytes="), "{line}");
}
