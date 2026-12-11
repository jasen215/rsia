//! `security.status` posture reports the workspace write authorization (AC8).
//!
//! Every test dispatches `security.status { session_id }` through the real
//! router and asserts the `result["posture"]` wire nesting, so the handler
//! wiring and the serde shape are part of the contract under test.

#![cfg(unix)]

#[allow(dead_code)]
mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use rsia_core::turn::Clock;
use rsia_protocol::{Timestamp, TurnId};
use rsia_storage::registry::Registry;
use serde_json::{Value, json};
use support::method_fixture::Fixture;

/// An injectable wall clock in Unix milliseconds.
struct FixedClock {
    now: AtomicI64,
}

impl FixedClock {
    fn new(millis: i64) -> Self {
        Self {
            now: AtomicI64::new(millis),
        }
    }

    fn advance(&self, millis: i64) {
        self.now.fetch_add(millis, Ordering::SeqCst);
    }
}

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_millis(self.now.load(Ordering::SeqCst))
    }
}

/// The instant every clock reports until a test advances it.
const NOW_MS: i64 = 1_793_232_000_000;

/// The scope every evaluated authorization reports, granted or not.
const SCOPE: &str = "workspace-write";

fn auth_clock(clock: &Arc<FixedClock>) -> Arc<dyn Clock> {
    Arc::clone(clock) as Arc<dyn Clock>
}

/// Start the fixture's turn so a posture row exists.
fn start_turn(fixture: &Fixture) {
    fixture
        .runtime
        .context
        .start(fixture.session, TurnId::new())
        .expect("start");
}

/// Dispatch `security.status { session_id }` and return the posture object.
async fn posture(fixture: &Fixture) -> Value {
    let router = rsia_daemon::Router::from_catalog(fixture.shared(true));
    let value = router
        .dispatch(
            "security.status",
            json!({"session_id": fixture.session.to_string()}),
            &fixture.conn(),
        )
        .await
        .expect("status");
    assert!(
        value["posture"].is_object(),
        "the session posture is present: {value}"
    );
    value["posture"].clone()
}

#[tokio::test]
async fn ac8_the_posture_reports_an_active_workspace_authorization() {
    let clock = Arc::new(FixedClock::new(NOW_MS));
    let fixture = Fixture::new_with_write_authorizations(vec![], auth_clock(&clock));
    start_turn(&fixture);
    let workspace = fixture
        .registry
        .get_workspace(fixture.workspace.clone())
        .expect("the workspace reads");
    fixture
        .runtime
        .write_authorizations
        .grant_workspace(&workspace, Some(600), "local_operator")
        .expect("the workspace grant is stored");

    let posture = posture(&fixture).await;
    assert_eq!(posture["workspace_write"], "authorized");
    assert_eq!(posture["workspace_write_scope"], SCOPE);
    // The wire carries Unix seconds; the store keeps whole seconds.
    assert_eq!(
        posture["workspace_write_expires_at"],
        json!(NOW_MS / 1000 + 600)
    );
    assert!(posture.get("workspace_write_reason").is_none());
}

#[tokio::test]
async fn ac8_the_posture_distinguishes_absent_expired_and_revoked() {
    let clock = Arc::new(FixedClock::new(NOW_MS));
    let fixture = Fixture::new_with_write_authorizations(vec![], auth_clock(&clock));
    start_turn(&fixture);
    let workspace = fixture
        .registry
        .get_workspace(fixture.workspace.clone())
        .expect("the workspace reads");

    let absent = posture(&fixture).await;
    assert_eq!(absent["workspace_write"], "not_configured");
    assert_eq!(absent["workspace_write_scope"], SCOPE);
    assert_eq!(
        absent["workspace_write_reason"],
        "no workspace write authorization is configured"
    );
    assert!(absent.get("workspace_write_expires_at").is_none());

    fixture
        .runtime
        .write_authorizations
        .grant_workspace(&workspace, Some(1), "local_operator")
        .expect("the workspace grant is stored");
    clock.advance(2_000);
    let expired = posture(&fixture).await;
    assert_eq!(expired["workspace_write"], "expired");
    assert_eq!(expired["workspace_write_scope"], SCOPE);
    assert_eq!(
        expired["workspace_write_reason"],
        "the workspace write authorization expired"
    );
    assert!(expired.get("workspace_write_expires_at").is_none());

    fixture
        .runtime
        .write_authorizations
        .grant_workspace(&workspace, Some(600), "local_operator")
        .expect("the workspace grant is stored");
    fixture
        .runtime
        .write_authorizations
        .revoke_workspace(&workspace)
        .expect("the workspace grant is revoked");
    let revoked = posture(&fixture).await;
    assert_eq!(revoked["workspace_write"], "revoked");
    assert_eq!(revoked["workspace_write_scope"], SCOPE);
    assert_eq!(
        revoked["workspace_write_reason"],
        "the workspace write authorization was revoked"
    );
    assert!(revoked.get("workspace_write_expires_at").is_none());
}

#[tokio::test]
async fn ac8_a_session_authorization_reports_the_session_lifetime_without_an_expiry() {
    let clock = Arc::new(FixedClock::new(NOW_MS));
    let fixture = Fixture::new_with_write_authorizations(vec![], auth_clock(&clock));
    start_turn(&fixture);
    let workspace = fixture
        .registry
        .get_workspace(fixture.workspace.clone())
        .expect("the workspace reads");
    fixture
        .runtime
        .write_authorizations
        .grant_session(fixture.session, &workspace)
        .expect("the session grant is stored");

    let posture = posture(&fixture).await;
    assert_eq!(posture["workspace_write"], "authorized");
    assert_eq!(posture["workspace_write_scope"], SCOPE);
    assert!(posture.get("workspace_write_expires_at").is_none());
    assert!(posture.get("workspace_write_reason").is_none());
}

#[tokio::test]
async fn ac8_an_unavailable_store_reports_unavailable() {
    let clock = Arc::new(FixedClock::new(NOW_MS));
    let fixture = Fixture::new_with_unavailable_write_authorizations(vec![], auth_clock(&clock));
    start_turn(&fixture);

    let posture = posture(&fixture).await;
    assert_eq!(posture["workspace_write"], "unavailable");
    assert_eq!(posture["workspace_write_scope"], SCOPE);
    assert!(posture.get("workspace_write_expires_at").is_none());
    assert_eq!(
        posture["workspace_write_reason"],
        "authorization store unavailable"
    );
    let reason = posture["workspace_write_reason"]
        .as_str()
        .expect("the fixed reason");
    assert!(
        !reason.contains('/'),
        "the reason never echoes a path: {reason}"
    );
}
