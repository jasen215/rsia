use crate::support;

use std::time::Duration;

use rsia_client::{ResumeOptions, ResumeOutcome, ResumeStatus};
use rsia_protocol::{ErrorCode, ErrorObject, Response};
use support::resume::{
    Harness, attach_only, attachment_id, client, event, model_state, serve_attach, session_id,
};
use support::{send_notification, session_envelope};

#[tokio::test]
async fn ac4_resync_clears_dedupe_and_replays_every_event_once() {
    let harness = Harness::new();
    let (mut resume, mut events) = client(&harness, model_state(9), ResumeOptions::default());
    let replay = [event(), event(), event()];
    let server = tokio::spawn({
        let harness = harness.clone();
        async move {
            let (mut reader, mut writer) = harness.accept().await;
            support::serve_handshake(&mut reader, &mut writer, support::Handshake::default()).await;
            let first = support::read_request(&mut reader).await.unwrap();
            assert_eq!(first.params["from_seq"], 10);
            support::send(
                &mut writer,
                Response::error(
                    Some(first.id),
                    ErrorObject::from_code(ErrorCode::ResyncRequired, "collected"),
                ),
            )
            .await;
            let second = attach_only(
                &mut reader,
                &mut writer,
                session_id(),
                attachment_id(),
                0,
                3,
            )
            .await;
            assert_eq!(second.params["from_seq"], 1);
            for (seq, event) in (1..=3).zip(replay) {
                send_notification(&mut writer, session_envelope(session_id(), seq, event)).await;
            }
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
    assert_eq!(
        resume.connect().await.unwrap(),
        ResumeOutcome::Replayed { from_seq: 1 }
    );
    for expected in 1..=3 {
        assert_eq!(events.recv().await.unwrap().seq, Some(expected));
    }
    // `attachment.opened` carries the snapshot tail (seq 3) and is not delivered.
    assert_eq!(resume.state().last_seq, 3);
    server.abort();
}

#[tokio::test]
async fn ac4_a_second_resync_is_returned_to_the_caller() {
    let harness = Harness::new();
    let (mut resume, _events) = client(&harness, model_state(9), ResumeOptions::default());
    let server = tokio::spawn({
        let harness = harness.clone();
        async move {
            let (mut reader, mut writer) = harness.accept().await;
            support::serve_handshake(&mut reader, &mut writer, support::Handshake::default()).await;
            for _ in 0..2 {
                let request = support::read_request(&mut reader).await.unwrap();
                support::send(
                    &mut writer,
                    Response::error(
                        Some(request.id),
                        ErrorObject::from_code(ErrorCode::ResyncRequired, "collected"),
                    ),
                )
                .await;
            }
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
    let error = resume.connect().await.unwrap_err();
    assert!(matches!(
        error,
        rsia_client::ClientError::Server {
            code: ErrorCode::ResyncRequired,
            ..
        }
    ));
    server.abort();
}

#[tokio::test]
async fn ac12_a_seq_gap_triggers_detach_and_attach_on_the_same_connection() {
    let harness = Harness::new();
    let (mut resume, mut events) = client(&harness, model_state(0), ResumeOptions::default());
    let first_event = event();
    let gap_event = event();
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
            send_notification(&mut writer, session_envelope(session_id(), 1, first_event)).await;
            send_notification(&mut writer, session_envelope(session_id(), 3, gap_event)).await;
            let detach = support::read_request(&mut reader).await.unwrap();
            assert_eq!(detach.method, "session.detach");
            support::send(
                &mut writer,
                Response::success(detach.id, serde_json::json!({"ack": true})),
            )
            .await;
            let reattach = attach_only(
                &mut reader,
                &mut writer,
                session_id(),
                attachment_id(),
                1,
                2,
            )
            .await;
            assert_eq!(reattach.params["from_seq"], 2);
            // The replay re-sends the same log events: seq 3 keeps its original
            // `event_id`, so the overlap is deduped rather than delivered twice.
            send_notification(&mut writer, session_envelope(session_id(), 2, event())).await;
            send_notification(&mut writer, session_envelope(session_id(), 3, gap_event)).await;
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
    resume.connect().await.unwrap();
    let mut seen = Vec::new();
    while seen.len() < 3 {
        seen.push(events.recv().await.unwrap().seq.unwrap());
    }
    assert_eq!(seen, vec![1, 2, 3]);
    assert_eq!(harness.attempts(), 1, "still the same connection");
    server.abort();
}

#[tokio::test]
async fn gap_reattach_overlapping_events_are_delivered_once() {
    let harness = Harness::new();
    let (mut resume, mut events) = client(&harness, model_state(0), ResumeOptions::default());
    let seen_before = event();
    let gap_event = event();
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
            send_notification(&mut writer, session_envelope(session_id(), 1, seen_before)).await;
            send_notification(&mut writer, session_envelope(session_id(), 3, gap_event)).await;
            let detach = support::read_request(&mut reader).await.unwrap();
            assert_eq!(detach.method, "session.detach");
            support::send(
                &mut writer,
                Response::success(detach.id, serde_json::json!({"ack": true})),
            )
            .await;
            attach_only(
                &mut reader,
                &mut writer,
                session_id(),
                attachment_id(),
                1,
                3,
            )
            .await;
            // Overlap: seq 1 repeats; seq 2 fills the hole; seq 3 repeats.
            send_notification(&mut writer, session_envelope(session_id(), 1, seen_before)).await;
            send_notification(&mut writer, session_envelope(session_id(), 2, event())).await;
            send_notification(&mut writer, session_envelope(session_id(), 3, gap_event)).await;
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
    resume.connect().await.unwrap();
    let mut seen = Vec::new();
    while seen.len() < 3 {
        seen.push(events.recv().await.unwrap().seq.unwrap());
    }
    assert_eq!(seen, vec![1, 2, 3]);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let extra = tokio::time::timeout(Duration::from_millis(50), events.recv()).await;
    assert!(extra.is_err());
    server.abort();
}

#[tokio::test]
async fn resync_after_a_drop_replays_the_already_delivered_prefix() {
    let harness = Harness::new();
    let (mut resume, mut events) = client(&harness, model_state(0), ResumeOptions::default());

    // Connection 1: attach, deliver seq 1 and 2, then drop the connection.
    let conn1 = tokio::spawn({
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
            send_notification(&mut writer, session_envelope(session_id(), 1, event())).await;
            send_notification(&mut writer, session_envelope(session_id(), 2, event())).await;
            // Dropping the writer tears the connection down and triggers a reconnect.
        }
    });
    resume.connect().await.unwrap();
    assert_eq!(events.recv().await.unwrap().seq, Some(1));
    assert_eq!(events.recv().await.unwrap().seq, Some(2));

    // Connection 2: the first attach resumes from 3 (last_seq is now 2); the
    // daemon has collected its log, so it answers `ResyncRequired`, then the
    // client reattaches from 1 and the daemon replays seq 1..=3.
    let conn2 = tokio::spawn({
        let harness = harness.clone();
        async move {
            let (mut reader, mut writer) = harness.accept().await;
            support::serve_handshake(&mut reader, &mut writer, support::Handshake::default()).await;
            let first = support::read_request(&mut reader).await.unwrap();
            assert_eq!(first.params["from_seq"], 3);
            support::send(
                &mut writer,
                Response::error(
                    Some(first.id),
                    ErrorObject::from_code(ErrorCode::ResyncRequired, "collected"),
                ),
            )
            .await;
            let second = attach_only(
                &mut reader,
                &mut writer,
                session_id(),
                attachment_id(),
                0,
                3,
            )
            .await;
            assert_eq!(second.params["from_seq"], 1);
            for seq in 1..=3 {
                send_notification(&mut writer, session_envelope(session_id(), seq, event())).await;
            }
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });

    conn1.await.unwrap();
    // The replayed prefix is delivered again on the new connection (the dedupe
    // window is not carried across connections), so the consumer sees 1, 2, 3.
    for expected in 1..=3 {
        assert_eq!(events.recv().await.unwrap().seq, Some(expected));
    }
    // Three events replayed; the control `attachment.opened` carries the
    // snapshot tail (seq 3).
    assert_eq!(resume.state().last_seq, 3);
    conn2.abort();
}

#[tokio::test]
async fn a_detach_failure_forces_a_full_reconnect() {
    let harness = Harness::new();
    let (mut resume, _events) = client(&harness, model_state(0), ResumeOptions::default());

    // Connection 1: attach, then a seq gap; answer the gap repair's `session.detach`
    // with a server error.
    let first = tokio::spawn({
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
            send_notification(&mut writer, session_envelope(session_id(), 1, event())).await;
            send_notification(&mut writer, session_envelope(session_id(), 3, event())).await;
            let detach = support::read_request(&mut reader).await.unwrap();
            assert_eq!(detach.method, "session.detach");
            support::send(
                &mut writer,
                Response::error(
                    Some(detach.id),
                    ErrorObject::from_code(ErrorCode::InternalError, "detach boom"),
                ),
            )
            .await;
        }
    });

    // Connection 2: the full reconnect after the failed detach.
    let second = tokio::spawn({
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
    first.await.unwrap();
    // The reconnect blocks until the new connection attaches.
    assert_eq!(resume.reconnect().await.unwrap(), ResumeOutcome::Resumed);
    assert_eq!(
        harness.attempts(),
        2,
        "a failed detach must not reuse the old connection"
    );
    second.abort();
}

#[tokio::test(start_paused = true)]
async fn a_snapshot_tail_completes_a_replay_that_omits_seqs() {
    let harness = Harness::new();
    let options = ResumeOptions {
        attempt_timeout: Duration::from_secs(5),
        ..ResumeOptions::default()
    };
    let (mut resume, mut events) = client(&harness, model_state(9), options);

    let server = tokio::spawn({
        let harness = harness.clone();
        async move {
            let (mut reader, mut writer) = harness.accept().await;
            support::serve_handshake(&mut reader, &mut writer, support::Handshake::default()).await;
            // Attach resumes from 10; the log was collected.
            let first = support::read_request(&mut reader).await.unwrap();
            assert_eq!(first.params["from_seq"], 10);
            support::send(
                &mut writer,
                Response::error(
                    Some(first.id),
                    ErrorObject::from_code(ErrorCode::ResyncRequired, "collected"),
                ),
            )
            .await;
            // Reattach from 1 with snapshot tail 3, but only seq 1 has a
            // rebuildable notification. `attachment.opened` at seq 3 completes
            // the replay; the missing seqs are deliberate omissions.
            let second = attach_only(
                &mut reader,
                &mut writer,
                session_id(),
                attachment_id(),
                3,
                3,
            )
            .await;
            assert_eq!(second.params["from_seq"], 1);
            send_notification(&mut writer, session_envelope(session_id(), 1, event())).await;
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });

    assert_eq!(
        resume.connect().await.unwrap(),
        ResumeOutcome::Replayed { from_seq: 1 }
    );
    assert_eq!(events.recv().await.unwrap().seq, Some(1));

    // The opened frame carries the snapshot tail, so no replay deadline fires
    // and the client stays attached after the attempt timeout would have passed.
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(
        *resume.watch_status().borrow(),
        ResumeStatus::Attached,
        "a projection replay completes at attachment.opened"
    );

    server.abort();
}
