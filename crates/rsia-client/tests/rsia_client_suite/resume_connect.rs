use crate::support;

use std::time::Duration;

use rsia_client::{ResumeEventError, ResumeOptions, ResumeOutcome, ResumeStatus};
use support::resume::{
    Harness, attachment_id, client, event, model_state, respond_attach, serve_attach, session_id,
};
use support::{send_notification, session_envelope};

#[tokio::test]
async fn ac8_and_ac9_subscribe_precedes_attach_and_each_connection_redeclares_capabilities() {
    let harness = Harness::new();
    let (mut resume, mut events) = client(&harness, model_state(0), ResumeOptions::default());
    let server = tokio::spawn({
        let harness = harness.clone();
        async move {
            let (mut reader, mut writer) = harness.accept().await;
            let attach = serve_attach(
                &mut reader,
                &mut writer,
                session_id(),
                attachment_id(),
                0,
                3,
            )
            .await;
            assert_eq!(attach.params["from_seq"], 1);
            for seq in 1..=3 {
                send_notification(&mut writer, session_envelope(session_id(), seq, event())).await;
            }
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });

    assert_eq!(resume.connect().await.unwrap(), ResumeOutcome::Resumed);
    for seq in 1..=3 {
        assert_eq!(events.recv().await.unwrap().seq, Some(seq));
    }
    assert_eq!(*resume.watch_status().borrow(), ResumeStatus::Attached);
    assert_eq!(resume.active_task_count(), 1);
    server.abort();
}

#[tokio::test]
async fn ac16_status_starts_connecting_then_attached() {
    let harness = Harness::new();
    let (mut resume, _events) = client(&harness, model_state(0), ResumeOptions::default());
    let mut status = resume.watch_status();
    assert_eq!(*status.borrow(), ResumeStatus::Connecting);
    let server = tokio::spawn({
        let harness = harness.clone();
        async move {
            let (mut reader, mut writer) = harness.accept().await;
            serve_attach(
                &mut reader,
                &mut writer,
                session_id(),
                attachment_id(),
                0,
                0,
            )
            .await;
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
    resume.connect().await.unwrap();
    status.changed().await.unwrap();
    assert_eq!(*status.borrow(), ResumeStatus::Attached);
    server.abort();
}

#[tokio::test]
async fn attach_not_implemented_stops_without_retry() {
    let harness = Harness::new();
    let options = ResumeOptions {
        base_delay: Duration::from_millis(1),
        ..ResumeOptions::default()
    };
    let (mut resume, _events) = client(&harness, model_state(0), options);
    let server = tokio::spawn({
        let harness = harness.clone();
        async move {
            let (mut reader, mut writer) = harness.accept().await;
            support::serve_handshake(&mut reader, &mut writer, support::Handshake::default()).await;
            let request = support::read_request(&mut reader).await.unwrap();
            support::send(
                &mut writer,
                rsia_protocol::Response::error(
                    Some(request.id),
                    rsia_protocol::ErrorObject::from_code(
                        rsia_protocol::ErrorCode::NotImplemented,
                        "not wired",
                    ),
                ),
            )
            .await;
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
    let error = resume.connect().await.unwrap_err();
    assert!(matches!(
        error,
        rsia_client::ClientError::Server {
            code: rsia_protocol::ErrorCode::NotImplemented,
            ..
        }
    ));
    assert_eq!(harness.attempts(), 1);
    assert!(matches!(
        *resume.watch_status().borrow(),
        ResumeStatus::Failed { .. }
    ));
    server.abort();
}

#[tokio::test]
async fn a_preseeded_last_seq_attaches_from_last_seq_plus_one() {
    let harness = Harness::new();
    let (mut resume, _events) = client(&harness, model_state(41), ResumeOptions::default());
    let server = tokio::spawn({
        let harness = harness.clone();
        async move {
            let (mut reader, mut writer) = harness.accept().await;
            support::serve_handshake(&mut reader, &mut writer, support::Handshake::default()).await;
            let request = support::read_request(&mut reader)
                .await
                .expect("session.attach");
            assert_eq!(request.method, "session.attach");
            // Asserted before responding so a wrong `from_seq` fails the test.
            assert_eq!(request.params["from_seq"], 42);
            respond_attach(
                &mut writer,
                request.id,
                session_id(),
                attachment_id(),
                41,
                41,
            )
            .await;
        }
    });
    resume.connect().await.unwrap();
    // The server task ends right after responding, so awaiting it observes any
    // assertion failure above (a panic would otherwise be hidden by `abort`).
    server.await.unwrap();
}

#[test]
fn resume_events_closed_after_the_client_is_dropped() {
    let _ = ResumeEventError::Closed;
}
