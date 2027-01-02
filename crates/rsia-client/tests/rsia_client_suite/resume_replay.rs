//! The replay window published from `attachment.opened`.

use crate::support;

use std::time::Duration;

use rsia_client::{ReplayWindow, ResumeOptions};
use support::resume::{Harness, attachment_id, client, model_state, serve_attach, session_id};
use tokio::sync::watch;

async fn wait_for_window(
    replay: &mut watch::Receiver<Option<ReplayWindow>>,
) -> Option<ReplayWindow> {
    loop {
        let current = *replay.borrow_and_update();
        if current.is_some() {
            return current;
        }
        replay.changed().await.expect("replay watcher open");
    }
}

async fn wait_for_clear(
    replay: &mut watch::Receiver<Option<ReplayWindow>>,
) -> Option<ReplayWindow> {
    loop {
        let current = *replay.borrow_and_update();
        if current.is_none() {
            return current;
        }
        replay.changed().await.expect("replay watcher open");
    }
}

#[tokio::test]
async fn the_attachment_window_is_published_then_cleared_on_close() {
    let harness = Harness::new();
    let (mut resume, _events) = client(&harness, model_state(0), ResumeOptions::default());
    let mut replay = resume.watch_replay();
    assert_eq!(*replay.borrow_and_update(), None);

    let server = tokio::spawn({
        let harness = harness.clone();
        async move {
            let (mut reader, mut writer) = harness.accept().await;
            serve_attach(
                &mut reader,
                &mut writer,
                session_id(),
                attachment_id(),
                // The snapshot tail is 12 while the replay only covers 9.
                12,
                9,
            )
            .await;
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });

    resume.connect().await.unwrap();
    let window = tokio::time::timeout(Duration::from_secs(2), wait_for_window(&mut replay))
        .await
        .expect("window published");
    assert_eq!(
        window,
        Some(ReplayWindow {
            from_seq: 1,
            replayed_through: 9,
            snapshot_tail: 12,
        })
    );

    resume.close().await.unwrap();
    let cleared = tokio::time::timeout(Duration::from_secs(2), wait_for_clear(&mut replay))
        .await
        .expect("window cleared");
    assert_eq!(cleared, None);
    server.abort();
}
