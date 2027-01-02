use crate::support;

use std::time::Duration;

use rsia_client::{ClientError, ResumeOptions, ResumeOutcome, ResumeStatus};
use support::resume::{Harness, attachment_id, client, model_state, serve_attach, session_id};

/// Wait until `status` satisfies `pred`. Waiting on the published status keeps
/// the manual reconnect issued while the auto episode is provably in progress
/// instead of relying on scheduler ordering.
async fn wait_for(
    status: &mut tokio::sync::watch::Receiver<ResumeStatus>,
    pred: impl Fn(&ResumeStatus) -> bool,
) {
    while !pred(&status.borrow()) {
        status.changed().await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn ac14_a_manual_reconnect_during_auto_reconnect_reuses_the_winner() {
    let harness = Harness::new();
    let options = ResumeOptions {
        jitter: 0.0,
        base_delay: Duration::from_millis(20),
        max_delay: Duration::from_millis(20),
        attempt_timeout: Duration::from_millis(100),
        reconnect_max_attempts: Some(2),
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
    resume.connect().await.unwrap();
    first.await.unwrap();
    // The auto episode publishes `Reconnecting` before its first delay, so this
    // returns while the episode is still waiting to attempt.
    let mut status = resume.watch_status();
    wait_for(&mut status, |status| {
        matches!(status, ResumeStatus::Reconnecting { .. })
    })
    .await;
    harness.fail_next(10);
    let manual = tokio::spawn(async move { resume.reconnect().await });
    // Let the manual command reach the driver's channel before the episode's
    // attempt budget is consumed, so it is provably a queued request.
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(1)).await;
    let result = manual.await.unwrap();
    assert!(matches!(
        result,
        Err(ClientError::Disconnected { sent: false })
    ));
}

#[tokio::test(start_paused = true)]
async fn ac14_a_manual_reconnect_during_a_successful_auto_episode_reports_its_outcome() {
    let harness = Harness::new();
    let options = ResumeOptions {
        jitter: 0.0,
        base_delay: Duration::from_millis(20),
        max_delay: Duration::from_millis(20),
        attempt_timeout: Duration::from_millis(100),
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
    resume.connect().await.unwrap();
    first.await.unwrap();

    // The auto reconnect episode publishes `Reconnecting` before its first
    // delay; wait for it, then issue the manual reconnect while it runs.
    let mut status = resume.watch_status();
    wait_for(&mut status, |status| {
        matches!(status, ResumeStatus::Reconnecting { .. })
    })
    .await;
    let manual = tokio::spawn(async move { resume.reconnect().await });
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

    let result = manual.await.unwrap();
    assert!(matches!(result, Ok(ResumeOutcome::Resumed)));
    second.abort();
}
