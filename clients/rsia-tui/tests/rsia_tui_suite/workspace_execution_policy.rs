//! Retired grant management must not open a panel; unknown slashes remain text.
#![cfg(unix)]

use crate::support;
use rsia_protocol::WorkspaceTrust;
use support::fake_daemon::fake_with_workspace_trust;
use support::harness::Harness;

#[tokio::test(start_paused = true)]
async fn retired_write_auth_is_plain_text_not_a_panel() {
    let mut harness = Harness::new(fake_with_workspace_trust(WorkspaceTrust::Trusted), 80, 24);
    harness.run_until_quiet().await;
    let requests_before = harness.daemon.requests();
    harness.type_text("/write-auth").await;
    harness.enter().await;
    harness
        .wait_until("the literal text turn", |_, daemon| {
            !daemon.turn_requests().is_empty()
        })
        .await;
    let requests = harness.daemon.turn_requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].text, "/write-auth");
    assert_eq!(harness.daemon.requests(), requests_before + 1);
    assert!(harness.snapshot().last().unwrap().panel_kind.is_none());
}
