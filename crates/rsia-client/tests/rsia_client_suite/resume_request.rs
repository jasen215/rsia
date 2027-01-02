use crate::support;

use std::time::Duration;

use rsia_client::{ClientError, ResumeOptions};
use rsia_protocol::{ErrorCode, IdempotencyKey};
use serde_json::json;
use support::resume::{Harness, attachment_id, client, model_state, session_id};

#[tokio::test]
async fn ac17_a_command_without_a_key_returns_validation_and_writes_nothing() {
    let harness = Harness::new();
    let (mut resume, _events) = client(&harness, model_state(0), ResumeOptions::default());
    let server = tokio::spawn({
        let harness = harness.clone();
        async move {
            let (mut reader, mut writer) = harness.accept().await;
            support::resume::serve_attach(
                &mut reader,
                &mut writer,
                session_id(),
                attachment_id(),
                0,
                0,
            )
            .await;
            support::expect_no_bytes(&mut reader, Duration::from_millis(100)).await;
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
    resume.connect().await.unwrap();
    let error = resume
        .request("turn.start", json!({"input": "hi"}), None)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        ClientError::Server {
            code: ErrorCode::Validation_,
            ..
        }
    ));
    assert!(resume.state().pending.is_empty());
    server.abort();
}

#[tokio::test]
async fn ac14_a_request_before_attach_returns_disconnected_sent_false() {
    let harness = Harness::new();
    let (mut resume, _events) = client(&harness, model_state(0), ResumeOptions::default());
    let error = resume
        .request(
            "turn.start",
            json!({"input": "hi"}),
            Some(IdempotencyKey::parse("op-1").unwrap()),
        )
        .await
        .unwrap_err();
    assert!(matches!(error, ClientError::Disconnected { sent: false }));
    assert!(resume.state().pending.is_empty());
    assert_eq!(harness.attempts(), 0);
}

/// Rule 15 wins over caller validation: a command missing its key while the
/// driver is not attached is refused as not-sent, not as a validation error.
#[tokio::test]
async fn a_command_without_a_key_before_attach_returns_disconnected() {
    let harness = Harness::new();
    let (mut resume, _events) = client(&harness, model_state(0), ResumeOptions::default());
    let error = resume
        .request("turn.start", json!({"input": "hi"}), None)
        .await
        .unwrap_err();
    assert!(matches!(error, ClientError::Disconnected { sent: false }));
    assert!(resume.state().pending.is_empty());
    assert_eq!(harness.attempts(), 0);
}

#[tokio::test]
async fn a_answered_request_is_removed_from_pending() {
    let harness = Harness::new();
    let (mut resume, _events) = client(&harness, model_state(0), ResumeOptions::default());
    let server = tokio::spawn({
        let harness = harness.clone();
        async move {
            let (mut reader, mut writer) = harness.accept().await;
            support::resume::serve_attach(
                &mut reader,
                &mut writer,
                session_id(),
                attachment_id(),
                0,
                0,
            )
            .await;
            let request = support::read_request(&mut reader).await.unwrap();
            assert_eq!(request.params["idempotency_key"], "op-1");
            support::send(
                &mut writer,
                rsia_protocol::Response::success(request.id, json!({"disposition": "started"})),
            )
            .await;
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
    resume.connect().await.unwrap();
    let value = resume
        .request(
            "turn.start",
            json!({"input": "hi"}),
            Some(IdempotencyKey::parse("op-1").unwrap()),
        )
        .await
        .unwrap();
    assert_eq!(value["disposition"], "started");
    assert!(resume.state().pending.is_empty());
    server.abort();
}

#[tokio::test]
async fn a_keyed_command_with_non_object_params_is_rejected_before_the_socket() {
    let harness = Harness::new();
    let (mut resume, _events) = client(&harness, model_state(0), ResumeOptions::default());
    let server = tokio::spawn({
        let harness = harness.clone();
        async move {
            let (mut reader, mut writer) = harness.accept().await;
            support::resume::serve_attach(
                &mut reader,
                &mut writer,
                session_id(),
                attachment_id(),
                0,
                0,
            )
            .await;
            support::expect_no_bytes(&mut reader, Duration::from_millis(100)).await;
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
    resume.connect().await.unwrap();
    let error = resume
        .request(
            "turn.start",
            json!("x"),
            Some(IdempotencyKey::parse("op-1").unwrap()),
        )
        .await
        .unwrap_err();
    assert!(matches!(error, ClientError::NotSent { .. }));
    assert!(resume.state().pending.is_empty());
    server.abort();
}

#[tokio::test]
async fn a_non_idempotent_command_is_sent_without_a_key() {
    let harness = Harness::new();
    let (mut resume, _events) = client(&harness, model_state(0), ResumeOptions::default());
    let server = tokio::spawn({
        let harness = harness.clone();
        async move {
            let (mut reader, mut writer) = harness.accept().await;
            support::resume::serve_attach(
                &mut reader,
                &mut writer,
                session_id(),
                attachment_id(),
                0,
                0,
            )
            .await;
            let request = support::read_request(&mut reader).await.unwrap();
            assert_eq!(request.method, "shell.user_exec");
            assert!(
                request.params.get("idempotency_key").is_none(),
                "a non-idempotent command must not carry a key"
            );
            support::send(
                &mut writer,
                rsia_protocol::Response::success(
                    request.id,
                    json!({"run_id": "01JCE7Y8Z6QK4M2N8V3T5B9X40"}),
                ),
            )
            .await;
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
    resume.connect().await.unwrap();
    let value = resume
        .request_once(
            "shell.user_exec",
            json!({"session_id": session_id(), "command": "echo hi"}),
        )
        .await
        .unwrap();
    assert_eq!(value["run_id"], "01JCE7Y8Z6QK4M2N8V3T5B9X40");
    assert!(resume.state().pending.is_empty());
    server.abort();
}

#[tokio::test]
async fn a_non_idempotent_command_is_not_resent_after_a_drop() {
    let harness = Harness::new();
    let options = ResumeOptions {
        jitter: 0.0,
        base_delay: Duration::from_millis(10),
        max_delay: Duration::from_millis(10),
        ..ResumeOptions::default()
    };
    let (mut resume, _events) = client(&harness, model_state(0), options);
    let server = tokio::spawn({
        let harness = harness.clone();
        async move {
            let (mut reader, mut writer) = harness.accept().await;
            support::resume::serve_attach(
                &mut reader,
                &mut writer,
                session_id(),
                attachment_id(),
                0,
                0,
            )
            .await;
            let _request = support::read_request(&mut reader).await.unwrap();
            // Drop the socket without answering: the command may already have
            // run, so the client must never replay it.
            drop(reader);
            drop(writer);

            let (mut reader, mut writer) =
                tokio::time::timeout(Duration::from_secs(2), harness.accept())
                    .await
                    .expect("the client must reconnect");
            support::resume::serve_attach(
                &mut reader,
                &mut writer,
                session_id(),
                attachment_id(),
                0,
                0,
            )
            .await;
            support::expect_no_bytes(&mut reader, Duration::from_millis(100)).await;
        }
    });
    resume.connect().await.unwrap();
    let result = resume
        .request_once(
            "shell.user_exec",
            json!({"session_id": session_id(), "command": "echo hi"}),
        )
        .await;
    assert!(
        matches!(
            result,
            Err(ClientError::Disconnected { sent: true })
                | Err(ClientError::Timeout { sent: true, .. })
                | Err(ClientError::Closed)
        ),
        "unexpected result: {result:?}"
    );
    server.await.unwrap();
}
