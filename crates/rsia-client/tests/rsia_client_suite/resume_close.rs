use crate::support;

use std::time::Duration;

use rsia_client::{ResumeEventError, ResumeOptions, ResumeStatus};
use support::resume::{Harness, attachment_id, client, model_state, serve_attach, session_id};

#[tokio::test(start_paused = true)]
async fn ac10_close_stops_attempts_and_leaves_no_tasks() {
    let harness = Harness::new();
    let options = ResumeOptions {
        jitter: 0.0,
        base_delay: Duration::from_secs(1),
        max_delay: Duration::from_secs(1),
        reconnect_window: Duration::from_secs(60),
        ..ResumeOptions::default()
    };
    let (mut resume, _events) = client(&harness, model_state(0), options);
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
            // Drop the socket: auto reconnect starts.
        }
    });
    resume.connect().await.unwrap();
    server.await.unwrap();
    let attempts = harness.attempts();
    resume.close().await.unwrap();
    assert_eq!(*resume.watch_status().borrow(), ResumeStatus::Closed);
    tokio::time::advance(Duration::from_secs(120)).await;
    assert_eq!(harness.attempts(), attempts);
    assert_eq!(resume.active_task_count(), 0);
}

/// `close` must terminate the merged event stream instead of leaving `recv`
/// waiting on a sender that outlives the driver.
#[tokio::test(start_paused = true)]
async fn close_terminates_the_merged_event_stream() {
    let harness = Harness::new();
    let (mut resume, mut events) = client(&harness, model_state(0), ResumeOptions::default());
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
        }
    });
    resume.connect().await.unwrap();
    server.await.unwrap();

    resume.close().await.unwrap();
    let result = tokio::time::timeout(Duration::from_secs(1), events.recv()).await;
    assert!(matches!(result, Ok(Err(ResumeEventError::Closed))));
}

#[tokio::test(start_paused = true)]
async fn ac16_status_is_observable_across_reconnect() {
    let harness = Harness::new();
    let options = ResumeOptions {
        jitter: 0.0,
        base_delay: Duration::from_millis(10),
        max_delay: Duration::from_millis(10),
        ..ResumeOptions::default()
    };
    let (mut resume, _events) = client(&harness, model_state(0), options);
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
        }
    });
    let mut status = resume.watch_status();
    resume.connect().await.unwrap();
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
                0,
                0,
            )
            .await;
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
    let mut seen = vec![(*status.borrow()).clone()];
    for _ in 0..2 {
        status.changed().await.unwrap();
        seen.push((*status.borrow()).clone());
    }
    assert!(seen.contains(&ResumeStatus::Attached));
    assert!(
        seen.iter()
            .any(|status| matches!(status, ResumeStatus::Reconnecting { .. }))
    );
    second.abort();
}
