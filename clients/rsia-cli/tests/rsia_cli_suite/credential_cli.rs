#![allow(dead_code, unused_imports)]
//! `credential.put|delete|status` over the daemon (spec 33.6).
//!
//! Every case runs against the scriptable fake daemon. No test touches a real
//! keychain, and no case reads the value back from a reply or an error.

#![cfg(unix)]

use crate::support;

use std::path::PathBuf;

use rsia_cli::cli::GlobalArgs;
use rsia_cli::commands::CliError;
use rsia_cli::commands::credential;
use rsia_protocol::ErrorCode;
use serde_json::json;
use support::fake_daemon::{FakeDaemon, Reply, Script};

/// A credential value no reply, view, or error may echo.
const VALUE: &str = "sk-legacy-credential-value";

/// A fake daemon plus the temp root that keeps its socket alive.
struct RunningDaemon {
    daemon: FakeDaemon,
    _dir: tempfile::TempDir,
}

impl RunningDaemon {
    /// A daemon serving `script` on a temporary root.
    fn start(script: Script) -> Self {
        let dir = tempfile::tempdir().expect("temp root");
        let daemon = script.start(dir.path());
        Self { daemon, _dir: dir }
    }

    /// A connection pointing at this daemon's socket.
    fn connection(&self) -> GlobalArgs {
        GlobalArgs {
            socket: Some(self.daemon.socket()),
            ..GlobalArgs::default()
        }
    }
}

#[tokio::test]
async fn a_put_sends_the_reference_and_value_once() {
    let mut script = Script::new();
    script.on("credential.put", |_, _| {
        Reply::Value(json!({"secret_ref": "keychain:providers/demo", "state": "present"}))
    });
    let running = RunningDaemon::start(script);

    let view = credential::put(&running.connection(), "keychain:providers/demo", VALUE)
        .await
        .expect("put succeeds");

    assert_eq!(view.secret_ref, "keychain:providers/demo");
    assert!(!format!("{view:?}").contains(VALUE));
    let sent = running.daemon.requests_named("credential.put");
    assert_eq!(sent.len(), 1, "the value crosses the wire exactly once");
    assert_eq!(
        sent[0].params,
        json!({
            "protocol_version": "1.0",
            "secret_ref": "keychain:providers/demo",
            "value": VALUE,
        })
    );
}

#[tokio::test]
async fn an_unreachable_daemon_fails_closed() {
    let connection = GlobalArgs {
        socket: Some(PathBuf::from("/tmp/rsia-nonexistent-p336/rsia.sock")),
        ..GlobalArgs::default()
    };

    let error = credential::status(&connection)
        .await
        .expect_err("an unreachable daemon must fail");

    assert!(
        matches!(error, CliError::Unavailable(_)),
        "expected Unavailable, got {error:?}"
    );
    assert!(
        error.display_message().contains("rsia daemon start"),
        "{}",
        error.display_message()
    );
}

#[tokio::test]
async fn an_old_daemon_names_the_restart() {
    let mut script = Script::new();
    script.on("credential.put", |_, _| Reply::Error {
        code: ErrorCode::MethodNotFound,
        message: ErrorCode::MethodNotFound.default_message().to_string(),
    });
    let running = RunningDaemon::start(script);

    let error = credential::put(&running.connection(), "keychain:providers/demo", VALUE)
        .await
        .expect_err("a daemon without the method must fail");

    assert!(
        matches!(error, CliError::Unavailable(_)),
        "expected Unavailable, got {error:?}"
    );
    let message = error.display_message();
    assert!(message.contains("restart"), "{message}");
    assert!(!message.contains(VALUE), "{message}");
}

#[tokio::test]
async fn a_denied_error_without_details_uses_the_sent_reference() {
    let mut script = Script::new();
    // No `secret_ref` in the details: the requester's own reference is the
    // only identity the CLI has left.
    script.on("credential.put", |_, _| Reply::ErrorData {
        code: ErrorCode::Forbidden,
        message: "forbidden".to_string(),
        data: json!({"state": "denied"}),
    });
    let running = RunningDaemon::start(script);

    let error = credential::put(&running.connection(), "keychain:legacy", VALUE)
        .await
        .expect_err("a denied backend must fail");

    let message = error.display_message();
    assert!(message.contains("authorize"), "{message}");
    assert!(
        message.contains("security delete-generic-password"),
        "{message}"
    );
    assert!(message.contains("-a legacy"), "{message}");
    assert!(!message.contains("-a `"), "{message}");
    assert!(!message.contains(VALUE), "{message}");
}

#[tokio::test]
async fn a_legacy_denied_names_the_remediation() {
    let mut script = Script::new();
    // `Reply::ErrorData` puts `data` under the error's `details`, which is the
    // shape the real daemon's `secret_error_object` produces.
    script.on("credential.put", |_, _| Reply::ErrorData {
        code: ErrorCode::Forbidden,
        message: "forbidden".to_string(),
        data: json!({"secret_ref": "keychain:legacy", "state": "denied"}),
    });
    let running = RunningDaemon::start(script);

    let error = credential::put(&running.connection(), "keychain:legacy", VALUE)
        .await
        .expect_err("a denied backend must fail");

    assert!(
        matches!(&error, CliError::Server { data } if data.code == "forbidden"),
        "expected a forbidden server error, got {error:?}"
    );
    let message = error.display_message();
    assert!(message.contains("authorize"), "{message}");
    assert!(
        message.contains("security delete-generic-password"),
        "{message}"
    );
    assert!(message.contains("-a legacy"), "{message}");
    assert!(!message.contains(VALUE), "{message}");
}
