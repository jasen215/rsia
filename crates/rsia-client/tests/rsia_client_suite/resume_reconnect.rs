use crate::support;

use std::time::Duration;

use rsia_client::{ClientError, ResumeOptions, ResumeOutcome, ResumeStatus};
use support::resume::{
    Harness, attachment_id, client, event, model_state, serve_attach, session_id,
};
use support::{send_notification, session_envelope};

#[tokio::test]
async fn ac18_transport_factory_errors_are_retried_and_two_memory_streams_reconnect() {
    let harness = Harness::new();
    let options = ResumeOptions {
        base_delay: Duration::from_millis(10),
        max_delay: Duration::from_millis(10),
        jitter: 0.0,
        attempt_timeout: Duration::from_secs(5),
        reconnect_max_attempts: Some(4),
        ..ResumeOptions::default()
    };
    let (mut resume, _events) = client(&harness, model_state(0), options);

    // First connection: serve the attach, then park so the connection stays up
    // until we explicitly tear it down below.
    let first = tokio::spawn({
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
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
    resume.connect().await.unwrap();

    // Subscribe to status before the drop so the transition is not missed, and
    // pre-arm the server for the successful retry.
    let mut status = resume.watch_status();
    let second = tokio::spawn({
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
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });

    // Drop the first connection after arming one factory failure, so the driver
    // reconnects through a failing attempt and then a succeeding one.
    harness.fail_next(1);
    first.abort();
    let _ = first.await;

    // Wait until the driver notices the drop and leaves `Attached`.
    while *status.borrow_and_update() == ResumeStatus::Attached {
        status.changed().await.unwrap();
    }

    // `reconnect` blocks until the driver is attached again (the auto reconnect
    // completes) and reports the outcome.
    assert_eq!(resume.reconnect().await.unwrap(), ResumeOutcome::Resumed);
    assert!(harness.attempts() >= 3, "attempts = {}", harness.attempts());
    second.abort();
}

#[tokio::test]
async fn ac16_automatic_reconnect_publishes_reconnecting_attempt_one() {
    let harness = Harness::new();
    let options = ResumeOptions {
        base_delay: Duration::from_millis(100),
        max_delay: Duration::from_millis(100),
        jitter: 0.0,
        // A zero `stable_after` resets the attempt counter to 1 on every
        // reconnect, so a single drop publishes `Reconnecting { attempt: 1 }`.
        stable_after: Duration::ZERO,
        reconnect_max_attempts: Some(2),
        attempt_timeout: Duration::from_secs(5),
        ..ResumeOptions::default()
    };
    let (mut resume, _events) = client(&harness, model_state(0), options);

    let first = tokio::spawn({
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
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
    resume.connect().await.unwrap();

    let second = tokio::spawn({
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
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });

    let mut status = resume.watch_status();
    first.abort();
    let _ = first.await;

    // The automatic reconnect must publish `Reconnecting { attempt: 1,
    // next_delay: base_delay }` before reattaching.
    loop {
        let current = status.borrow_and_update().clone();
        match current {
            ResumeStatus::Reconnecting {
                attempt,
                next_delay,
            } => {
                assert_eq!(attempt, 1, "single reconnect should start at attempt 1");
                assert_eq!(next_delay, Duration::from_millis(100));
                break;
            }
            ResumeStatus::Attached => {
                status.changed().await.unwrap();
            }
            other => panic!("unexpected status {other:?}"),
        }
    }

    // Let the episode finish and confirm the driver attaches again.
    assert_eq!(resume.reconnect().await.unwrap(), ResumeOutcome::Resumed);
    second.abort();
}

#[tokio::test(start_paused = true)]
async fn ac5_the_budget_stops_the_loop_and_reports_failed() {
    let harness = Harness::new();
    harness.fail_next(100);
    let options = ResumeOptions {
        base_delay: Duration::from_millis(1),
        max_delay: Duration::from_millis(1),
        jitter: 0.0,
        reconnect_max_attempts: Some(3),
        attempt_timeout: Duration::from_millis(50),
        ..ResumeOptions::default()
    };
    let (mut resume, _events) = client(&harness, model_state(0), options);
    let error = resume.connect().await.unwrap_err();
    assert!(matches!(error, ClientError::DaemonUnavailable { .. }));
    assert_eq!(harness.attempts(), 1);
    assert!(matches!(
        *resume.watch_status().borrow(),
        ResumeStatus::Failed { .. }
    ));
}

#[tokio::test]
async fn ac15_an_attach_that_never_opens_times_out_with_no_leftover_tasks() {
    let harness = Harness::new();
    let options = ResumeOptions {
        base_delay: Duration::from_millis(10),
        max_delay: Duration::from_millis(10),
        jitter: 0.0,
        attempt_timeout: Duration::from_millis(100),
        reconnect_max_attempts: Some(2),
        ..ResumeOptions::default()
    };
    let (mut resume, _events) = client(&harness, model_state(0), options);
    let server = tokio::spawn({
        let harness = harness.clone();
        async move {
            let (mut reader, mut writer) = harness.accept().await;
            support::serve_handshake(&mut reader, &mut writer, support::Handshake::default()).await;
            let _attach = support::read_request(&mut reader).await.unwrap();
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
    let error = resume.connect().await.unwrap_err();
    assert!(matches!(
        error,
        ClientError::ConnectTimeout { .. } | ClientError::Timeout { .. }
    ));
    assert_eq!(resume.active_task_count(), 1);
    server.abort();
}

/// A daemon that drops the socket while `session.attach` is in flight is a
/// failed attempt, not the user's `close`. Budget exhaustion must park in
/// `Failed`, keep `ResumeEvents` open, and leave a later manual reconnect able
/// to succeed.
#[tokio::test]
async fn a_closed_stream_during_attach_is_failed_not_closed() {
    let harness = Harness::new();
    let options = ResumeOptions {
        base_delay: Duration::from_millis(10),
        max_delay: Duration::from_millis(10),
        jitter: 0.0,
        stable_after: Duration::ZERO,
        reconnect_max_attempts: Some(1),
        attempt_timeout: Duration::from_secs(5),
        ..ResumeOptions::default()
    };
    let (mut resume, mut events) = client(&harness, model_state(0), options);

    // Connection 1: attach succeeds, then the daemon drops the socket so the
    // automatic reconnect episode starts.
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
            // Returning drops both halves of the stream.
        }
    });
    // Connection 2: the single reconnect attempt. The daemon closes the socket
    // during the attach handshake (before `attachment.opened`).
    let failing = tokio::spawn({
        let harness = harness.clone();
        async move {
            let (mut reader, mut writer) = harness.accept().await;
            support::serve_handshake(&mut reader, &mut writer, support::Handshake::default()).await;
            let attach = support::read_request(&mut reader).await.unwrap();
            assert_eq!(attach.method, "session.attach");
            // Returning drops the socket without answering.
        }
    });

    let mut status = resume.watch_status();
    resume.connect().await.unwrap();
    first.await.unwrap();
    failing.await.unwrap();

    // The budget of one attempt is exhausted: `Failed`, never `Closed`.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let current = status.borrow_and_update().clone();
            match &current {
                ResumeStatus::Failed { .. } => break,
                ResumeStatus::Closed => panic!("a closed stream must not look like close()"),
                _ => {
                    status.changed().await.unwrap();
                }
            }
        }
    })
    .await
    .expect("the episode never reported Failed");
    assert!(!matches!(
        *resume.watch_status().borrow(),
        ResumeStatus::Closed
    ));

    // Budget exhaustion keeps the merged event stream open for a later recovery.
    assert!(
        tokio::time::timeout(Duration::from_millis(50), events.recv())
            .await
            .is_err(),
        "the event stream must stay open after Failed"
    );

    // A manual reconnect starts a fresh episode and succeeds.
    let third = tokio::spawn({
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
    assert_eq!(resume.reconnect().await.unwrap(), ResumeOutcome::Resumed);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .expect("reconnect events must still flow")
            .unwrap()
            .seq,
        Some(2)
    );
    third.abort();
}
