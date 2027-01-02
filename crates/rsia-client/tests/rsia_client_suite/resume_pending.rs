use crate::support;

use std::time::Duration;

use rsia_client::{ClientError, PendingRequest, ResumeOptions, ResumeState};
use rsia_protocol::{IdempotencyKey, Timestamp};
use serde_json::json;
use support::resume::{Harness, attachment_id, client, model_state, session_id};

fn now() -> Timestamp {
    Timestamp::from_millis(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64,
    )
}

#[tokio::test(start_paused = true)]
async fn ac3_ac6_and_ac7_resend_is_decided_by_sent_and_the_key() {
    let harness = Harness::new();
    let options = ResumeOptions {
        jitter: 0.0,
        base_delay: Duration::from_millis(10),
        max_delay: Duration::from_millis(10),
        ..ResumeOptions::default()
    };
    // AC-3: sent, keyed, inside the window (resent); AC-6: not sent (resent);
    // AC-7: sent, no key (never resent, removed without a reply).
    let pending = vec![
        PendingRequest {
            method: "turn.start".into(),
            params: json!({"input": "keyed", "idempotency_key": "op-1"}),
            idempotency_key: Some(IdempotencyKey::parse("op-1").unwrap()),
            sent: true,
            sent_at: Some(now()),
        },
        PendingRequest {
            method: "turn.start".into(),
            params: json!({"input": "unsent", "idempotency_key": "op-2"}),
            idempotency_key: Some(IdempotencyKey::parse("op-2").unwrap()),
            sent: false,
            sent_at: None,
        },
        PendingRequest {
            method: "turn.start".into(),
            params: json!({"input": "nokey"}),
            idempotency_key: None,
            sent: true,
            sent_at: Some(now()),
        },
    ];
    let state = ResumeState {
        session_id: session_id(),
        last_seq: 0,
        pending,
    };
    let (mut resume, _events) = client(&harness, state, options);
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
            let mut seen: Vec<(String, String)> = Vec::new();
            for _ in 0..2 {
                let request = support::read_request(&mut reader).await.unwrap();
                let key = request.params["idempotency_key"]
                    .as_str()
                    .unwrap()
                    .to_string();
                let input = request.params["input"].as_str().unwrap().to_string();
                seen.push((key, input));
                support::send(
                    &mut writer,
                    rsia_protocol::Response::success(
                        request.id,
                        json!({"disposition": "replayed"}),
                    ),
                )
                .await;
            }
            seen.sort();
            // Exactly the two keyed slots are resent, same key and same params;
            // the AC-7 slot (sent, no key) is never written and nothing is sent
            // twice.
            assert_eq!(
                seen,
                vec![
                    ("op-1".to_string(), "keyed".to_string()),
                    ("op-2".to_string(), "unsent".to_string()),
                ]
            );
            support::expect_no_bytes(&mut reader, Duration::from_millis(200)).await;
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
    // Initial connect resends both (sent=true is still inside the window).
    resume.connect().await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(resume.state().pending.is_empty());
    server.abort();
}

#[tokio::test(start_paused = true)]
async fn ac11_an_expired_key_is_returned_not_resent() {
    let harness = Harness::new();
    let options = ResumeOptions {
        jitter: 0.0,
        ..ResumeOptions::default()
    };
    let long_ago = Timestamp::from_millis(now().as_millis() - 600_000 - 5_000);
    let pending = vec![PendingRequest {
        method: "turn.start".into(),
        params: json!({"input": "old", "idempotency_key": "op-old"}),
        idempotency_key: Some(IdempotencyKey::parse("op-old").unwrap()),
        sent: true,
        sent_at: Some(long_ago),
    }];
    let state = ResumeState {
        session_id: session_id(),
        last_seq: 0,
        pending,
    };
    let (mut resume, _events) = client(&harness, state, options);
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
    assert!(resume.state().pending.is_empty());
    server.abort();
}

#[tokio::test(start_paused = true)]
async fn ac7_sent_without_key_returns_the_original_error_without_resend() {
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
            // Return without answering; the socket closes.
        }
    });
    resume.connect().await.unwrap();
    // The client-side request has no key: a lost response cannot be retried.
    let result = resume.request("daemon.health", json!({}), None).await;
    // The daemon read the frame (so `sent=true`) and never answered: the caller
    // must get the original transport error, never a fabricated success and
    // never a silent resend.
    assert!(
        matches!(
            result,
            Err(ClientError::Disconnected { sent: true }) | Err(ClientError::Timeout { .. })
        ),
        "unexpected result: {result:?}"
    );
    server.abort();
}
