use crate::support;

use std::time::Duration;

use rsia_client::ResumeOptions;
use support::resume::{
    Harness, attachment_id, client, event, model_state, opened_envelope, serve_attach, session_id,
};
use support::{send_notification, session_envelope};

#[tokio::test]
async fn ac1_replay_and_live_events_are_merged_in_seq_order() {
    let harness = Harness::new();
    let options = ResumeOptions {
        jitter: 0.0,
        base_delay: Duration::from_millis(1),
        ..ResumeOptions::default()
    };
    let (mut resume, mut events) = client(&harness, model_state(0), options);
    let server = tokio::spawn({
        let harness = harness.clone();
        async move {
            let (mut reader, mut writer) = harness.accept().await;
            support::serve_handshake(&mut reader, &mut writer, support::Handshake::default()).await;
            let request = support::read_request(&mut reader).await.unwrap();
            assert_eq!(request.method, "session.attach");
            support::send(
                &mut writer,
                rsia_protocol::Response::success(
                    request.id,
                    serde_json::json!({"attachment_id": attachment_id(), "last_seq": 3}),
                ),
            )
            .await;
            // The daemon sends `attachment.opened` at the snapshot tail (seq 3).
            // The live event seq 4 overtakes the replay 1..3 and must be
            // buffered, then merged: 1,2,3,4 (opened is control, not forwarded).
            send_notification(&mut writer, session_envelope(session_id(), 4, event())).await;
            for seq in 1..=3 {
                send_notification(&mut writer, session_envelope(session_id(), seq, event())).await;
            }
            send_notification(
                &mut writer,
                opened_envelope(session_id(), attachment_id(), 3, 3, event()),
            )
            .await;
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
    resume.connect().await.unwrap();
    let mut seen = Vec::new();
    while seen.len() < 4 {
        let envelope = tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .expect("timed out waiting for a merged event")
            .unwrap();
        seen.push(envelope.seq.unwrap());
    }
    assert_eq!(seen, vec![1, 2, 3, 4]);
    assert_eq!(resume.state().last_seq, 4);
    server.abort();
}

#[tokio::test]
async fn ac2_a_duplicate_event_id_is_delivered_once() {
    let harness = Harness::new();
    let (mut resume, mut events) = client(&harness, model_state(0), ResumeOptions::default());
    let duplicate = event();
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
            // `attachment.opened` consumed seq 1; the duplicated event is seq 2.
            send_notification(&mut writer, session_envelope(session_id(), 2, duplicate)).await;
            send_notification(&mut writer, session_envelope(session_id(), 2, duplicate)).await;
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
    resume.connect().await.unwrap();
    assert_eq!(events.recv().await.unwrap().seq, Some(2));
    let extra = tokio::time::timeout(Duration::from_millis(50), events.recv()).await;
    assert!(extra.is_err(), "the duplicate must not be delivered");
    server.abort();
}

// The epoch rule (stale task results cannot rewind) is covered by the
// `a_stale_task_result_is_dropped_and_leaves_the_slot_pending` unit test in
// `src/resume/driver.rs`. This integration test proves only that one reconnect
// follows a drop (no reconnect loop) and that `last_seq` advances without
// rewinding.
#[tokio::test(start_paused = true)]
async fn ac13_reconnect_does_not_loop_or_rewind() {
    let harness = Harness::new();
    let options = ResumeOptions {
        jitter: 0.0,
        base_delay: Duration::from_millis(10),
        max_delay: Duration::from_millis(10),
        ..ResumeOptions::default()
    };
    let (mut resume, mut events) = client(&harness, model_state(0), options);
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
            // Drop the socket: connection one ends.
        }
    });
    resume.connect().await.unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .expect("timed out waiting for seq 1")
            .unwrap()
            .seq,
        Some(1)
    );
    first.await.unwrap();

    let second = tokio::spawn({
        let harness = harness.clone();
        async move {
            let (mut reader, mut writer) = harness.accept().await;
            serve_attach(
                &mut reader,
                &mut writer,
                session_id(),
                attachment_id(),
                1,
                1,
            )
            .await;
            send_notification(&mut writer, session_envelope(session_id(), 2, event())).await;
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .expect("timed out waiting for seq 2")
            .unwrap()
            .seq,
        Some(2)
    );
    let attempts = harness.attempts();
    tokio::time::advance(Duration::from_secs(30)).await;
    assert_eq!(harness.attempts(), attempts, "no second reconnect");
    assert_eq!(resume.state().last_seq, 2);
    second.abort();
}

#[tokio::test]
async fn slow_consumer_backpressures_instead_of_losing_events() {
    let harness = Harness::new();
    let capacity = 4usize;
    let options = ResumeOptions {
        event_capacity: capacity,
        ..ResumeOptions::default()
    };
    let (mut resume, mut events) = client(&harness, model_state(0), options);
    let total = capacity + 32;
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
            for seq in 1..=total as u64 {
                send_notification(&mut writer, session_envelope(session_id(), seq, event())).await;
            }
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
    resume.connect().await.unwrap();
    for expected in 1..=total as u64 {
        assert_eq!(events.recv().await.unwrap().seq, Some(expected));
    }
    assert_eq!(resume.state().last_seq, total as u64);
    server.abort();
}

/// A replay bigger than `event_capacity` must attach and deliver every event in
/// order. It is streamed into the delivery tracker and backpressured into
/// `ResumeEvents` instead of being buffered (and oldest-dropped) until
/// `attachment.opened`.
#[tokio::test]
async fn a_replay_larger_than_event_capacity_is_delivered_in_order() {
    let harness = Harness::new();
    let capacity = 4usize;
    let options = ResumeOptions {
        event_capacity: capacity,
        jitter: 0.0,
        ..ResumeOptions::default()
    };
    let (mut resume, events) = client(&harness, model_state(0), options);
    let total = capacity + 32;
    let server = tokio::spawn({
        let harness = harness.clone();
        async move {
            let (mut reader, mut writer) = harness.accept().await;
            support::serve_handshake(&mut reader, &mut writer, support::Handshake::default()).await;
            let request = support::read_request(&mut reader).await.unwrap();
            assert_eq!(request.method, "session.attach");
            assert_eq!(request.params["from_seq"], 1);
            support::send(
                &mut writer,
                rsia_protocol::Response::success(
                    request.id,
                    serde_json::json!({
                        "attachment_id": attachment_id(),
                        "last_seq": total as u64,
                    }),
                ),
            )
            .await;
            // The whole replay arrives before the `attachment.opened` handoff.
            for seq in 1..=total as u64 {
                send_notification(&mut writer, session_envelope(session_id(), seq, event())).await;
            }
            send_notification(
                &mut writer,
                opened_envelope(
                    session_id(),
                    attachment_id(),
                    total as u64,
                    total as u64,
                    event(),
                ),
            )
            .await;
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });

    // The pump backpressures a slow consumer, so drain while `connect` waits for
    // the opened handoff.
    let collector = tokio::spawn(async move {
        let mut events = events;
        let mut seen = Vec::new();
        while seen.len() < total {
            seen.push(events.recv().await.unwrap().seq.unwrap());
        }
        seen
    });

    resume.connect().await.unwrap();
    let seen = tokio::time::timeout(Duration::from_secs(5), collector)
        .await
        .expect("replay delivery timed out")
        .unwrap();
    assert_eq!(seen, (1..=total as u64).collect::<Vec<_>>());
    // `attachment.opened` carries the snapshot tail, which is the last replay seq.
    assert_eq!(resume.state().last_seq, total as u64);
    server.abort();
}

/// `event_capacity = 0` is clamped to `1` instead of panicking or disabling the
/// dedupe window.
#[tokio::test]
async fn event_capacity_zero_is_clamped_to_one() {
    let harness = Harness::new();
    let options = ResumeOptions {
        event_capacity: 0,
        jitter: 0.0,
        ..ResumeOptions::default()
    };
    let (mut resume, mut events) = client(&harness, model_state(0), options);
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
            for seq in 1..=5 {
                send_notification(&mut writer, session_envelope(session_id(), seq, event())).await;
            }
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
    resume.connect().await.unwrap();
    for expected in 1..=5 {
        assert_eq!(events.recv().await.unwrap().seq, Some(expected));
    }
    assert_eq!(resume.state().last_seq, 5);
    server.abort();
}

/// A live event can overtake the replay before `attachment.opened`. It must be
/// buffered and merged, not treated as an unfixable live gap that fails the
/// attempt (the pre-handoff phase is gap-tolerant).
#[tokio::test]
async fn a_live_event_overtaking_the_replay_is_merged_in_order() {
    let harness = Harness::new();
    let (mut resume, mut events) = client(&harness, model_state(0), ResumeOptions::default());
    let live = event();
    let server = tokio::spawn({
        let harness = harness.clone();
        async move {
            let (mut reader, mut writer) = harness.accept().await;
            support::serve_handshake(&mut reader, &mut writer, support::Handshake::default()).await;
            let request = support::read_request(&mut reader).await.unwrap();
            assert_eq!(request.method, "session.attach");
            support::send(
                &mut writer,
                rsia_protocol::Response::success(
                    request.id,
                    serde_json::json!({"attachment_id": attachment_id(), "last_seq": 0}),
                ),
            )
            .await;
            // Replay 1..20, then a live event that overtakes the rest of the
            // replay, then the replay catches up and re-sends the same log event
            // at seq 60.
            for seq in 1..=20 {
                send_notification(&mut writer, session_envelope(session_id(), seq, event())).await;
            }
            send_notification(&mut writer, session_envelope(session_id(), 60, live)).await;
            for seq in 21..=59 {
                send_notification(&mut writer, session_envelope(session_id(), seq, event())).await;
            }
            send_notification(&mut writer, session_envelope(session_id(), 60, live)).await;
            send_notification(
                &mut writer,
                opened_envelope(session_id(), attachment_id(), 60, 60, event()),
            )
            .await;
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
    assert_eq!(
        resume.connect().await.unwrap(),
        rsia_client::ResumeOutcome::Resumed
    );
    for expected in 1..=60 {
        assert_eq!(events.recv().await.unwrap().seq, Some(expected));
    }
    // `attachment.opened` carries the snapshot tail, not the seq after it.
    assert_eq!(resume.state().last_seq, 60);
    let extra = tokio::time::timeout(Duration::from_millis(50), events.recv()).await;
    assert!(extra.is_err(), "every event must be delivered exactly once");
    server.abort();
}
