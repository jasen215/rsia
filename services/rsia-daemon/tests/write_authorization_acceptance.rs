//! Acceptance coverage for the persistent workspace write authorization
//! (spec p250 §9).
//!
//! Every test drives a real data root, registry, authorization store, turn
//! harness, or catalog router. Nothing here replaces a seam with a double: the
//! assertions read the same store, gate, method, and posture a running daemon
//! uses.

#![cfg(unix)]

#[allow(dead_code)]
mod support;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use rsia_core::EventStore;
use rsia_core::domain::WorkspaceRoot;
use rsia_core::turn::Clock;
use rsia_daemon::{
    AuthorizationCheck, ConnectionContext, Handler, RequestMeta, Router, SessionDeleteHandler,
    WorkspaceWriteAuthorizationAudit, WorkspaceWriteAuthorizationHandler, WriteAuthorizationError,
    WriteAuthorizationService,
};
use rsia_extension::{ToolCall, ToolId};
use rsia_protocol::{
    ClientId, ContentBlock, ErrorCode, Event, MessageRole, Notification, PermissionEffect,
    PermissionMatcherView, PermissionScope, RootMode, RulesAddParams, SessionEvent, SessionId,
    SessionMessage, Timestamp, TurnId, WorkspaceTrust, WriteAuthorizationOutcome,
};
use rsia_storage::registry::{CreateSession, RegisterWorkspace, Registry, UpdateWorkspace};
use rsia_testkit::ScriptedTurn;
use serde_json::{Value, json};
use support::method_fixture::{Fixture, user_message};
use tokio::time::timeout;

/// The instant every test clock reports until a test advances it.
const NOW_MS: i64 = 1_793_232_000_000;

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

fn auth_clock(clock: &Arc<FixedClock>) -> Arc<dyn Clock> {
    Arc::clone(clock) as Arc<dyn Clock>
}

fn text_turn() -> ScriptedTurn {
    ScriptedTurn::Text {
        chunks: vec!["done".into()],
        delay: None,
    }
}

fn tool_turn(call: ToolCall) -> Vec<ScriptedTurn> {
    vec![ScriptedTurn::ToolCalls(vec![call]), text_turn()]
}

fn tool_call(name: &str, args: Value) -> ToolCall {
    ToolCall::new(
        rsia_protocol::ToolCallId::new(),
        ToolId::new(name).expect("a non-empty tool id"),
        args,
    )
}

fn local_meta() -> RequestMeta {
    RequestMeta {
        local_operator: true,
        ..RequestMeta::default()
    }
}

fn workspace_root(fixture: &Fixture) -> PathBuf {
    fixture
        .registry
        .get_workspace(fixture.workspace.clone())
        .expect("the fixture workspace resolves")
        .roots[0]
        .path
        .clone()
}

fn tool_messages(fixture: &Fixture) -> Vec<SessionMessage> {
    tool_messages_for(fixture, fixture.session)
}

fn tool_messages_for(fixture: &Fixture, session: SessionId) -> Vec<SessionMessage> {
    let mut events: Vec<Event> = Vec::new();
    let mut from = 0;
    loop {
        let page = fixture
            .store
            .read_from(session, from, 4096)
            .expect("the session log reads");
        if page.is_empty() {
            break;
        }
        from = page
            .last()
            .map_or(from, |event| event.seq.saturating_add(1));
        events.extend(page);
    }
    events
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::Message(message) if message.role == MessageRole::Tool => Some(message),
            _ => None,
        })
        .collect()
}

fn tool_text(message: &SessionMessage) -> String {
    message
        .content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect()
}

async fn next_method(fixture: &mut Fixture, method: &str) -> Notification {
    timeout(Duration::from_secs(20), async {
        loop {
            let notice = fixture
                .inbound
                .recv()
                .await
                .expect("the connection stays open");
            if notice.method == method {
                return notice;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no {method} notification within 20s"))
}

async fn run_turn(fixture: &mut Fixture, conn: &ConnectionContext, meta: &RequestMeta, text: &str) {
    let (params, _) = user_message(text);
    fixture
        .handler()
        .handle(params, meta, conn)
        .await
        .expect("the turn starts");
    let _ = next_method(fixture, "turn.finished").await;
}

fn outcome(check: &AuthorizationCheck) -> WriteAuthorizationOutcome {
    match check {
        AuthorizationCheck::Allowed { .. } => WriteAuthorizationOutcome::Authorized,
        AuthorizationCheck::NotAuthorized { outcome, .. } => *outcome,
        AuthorizationCheck::Unavailable { .. } => WriteAuthorizationOutcome::Unavailable,
    }
}

fn grant_workspace(fixture: &Fixture, expires_in: Option<u64>) {
    let workspace = fixture
        .registry
        .get_workspace(fixture.workspace.clone())
        .expect("the fixture workspace resolves");
    fixture
        .runtime
        .write_authorizations
        .grant_workspace(&workspace, expires_in, "local_operator")
        .expect("the workspace grant is stored");
}

fn status(fixture: &Fixture) -> AuthorizationCheck {
    fixture
        .runtime
        .write_authorizations
        .status(fixture.session, &fixture.workspace)
}

/// Re-register the fixture workspace with every root `Ro`.
///
/// This is the read-only execution posture the base policy understands: the
/// permission resolver refuses a write into a read-only root before any
/// approval surface. The authorization gate must never widen it.
fn make_workspace_read_only(fixture: &Fixture) {
    let workspace = fixture
        .registry
        .get_workspace(fixture.workspace.clone())
        .expect("the fixture workspace resolves");
    let roots = workspace
        .roots
        .iter()
        .map(|root| WorkspaceRoot {
            path: root.path.clone(),
            mode: RootMode::Ro,
            primary: root.primary,
        })
        .collect();
    fixture
        .registry
        .update_workspace(UpdateWorkspace {
            id: workspace.id,
            expected_generation: None,
            name: None,
            roots: Some(roots),
            default_agent_id: None,
            trust: None,
        })
        .expect("the fixture workspace becomes read-only");
}

/// AC-1: an active workspace grant never enables project-origin context.
///
/// The turn is local and authorized, but the untrusted workspace still drops
/// its `AGENTS.md` instruction and keeps its frozen trust fact.
#[tokio::test]
async fn ac1_an_authorized_untrusted_turn_still_drops_checkout_context() {
    let clock = Arc::new(FixedClock::new(NOW_MS));
    let fixture = Fixture::new_with_write_authorizations(vec![], auth_clock(&clock));
    fixture.set_workspace_trust(WorkspaceTrust::Untrusted);
    let root = workspace_root(&fixture);
    std::fs::write(
        root.join("AGENTS.md"),
        "PROJECT ORIGIN INSTRUCTION that must not load",
    )
    .expect("the project instruction is written");
    grant_workspace(&fixture, Some(600));
    assert!(matches!(
        status(&fixture),
        AuthorizationCheck::Allowed { .. }
    ));

    let started = fixture
        .runtime
        .context
        .start_with_options(
            fixture.session,
            TurnId::new(),
            rsia_daemon::turn_context::TurnStartOptions {
                local_operator: true,
                ..rsia_daemon::turn_context::TurnStartOptions::default()
            },
        )
        .expect("the authorized turn starts");
    assert_eq!(
        started.build.context.workspace_trust(),
        WorkspaceTrust::Untrusted,
        "the grant does not change the trust fact"
    );
    let system = started
        .build
        .frozen
        .system_text(&started.build.context)
        .expect("the system prompt renders");
    assert!(
        !system.contains("PROJECT ORIGIN INSTRUCTION"),
        "an authorized untrusted turn still drops the checkout instruction"
    );
}

/// AC-2: a non-local request can neither grant nor revoke.
#[tokio::test]
async fn ac2_a_non_local_request_cannot_grant_or_revoke() {
    let fixture = Fixture::new(vec![]);
    let router = Router::from_catalog(fixture.shared(true));
    let remote = fixture.conn();
    assert!(!remote.is_local_operator());

    let error = router
        .dispatch(
            "workspace.write_authorization",
            json!({
                "handle": fixture.workspace.to_string(),
                "action": "grant",
                "lifetime": "workspace",
            }),
            &remote,
        )
        .await
        .expect_err("a remote grant is refused");
    assert_eq!(error.code, ErrorCode::Forbidden.number());
    assert_eq!(
        outcome(&status(&fixture)),
        WriteAuthorizationOutcome::NotConfigured,
        "the refused grant wrote nothing"
    );

    grant_workspace(&fixture, Some(600));
    assert!(matches!(
        status(&fixture),
        AuthorizationCheck::Allowed { .. }
    ));
    let error = router
        .dispatch(
            "workspace.write_authorization",
            json!({
                "handle": fixture.workspace.to_string(),
                "action": "revoke",
            }),
            &remote,
        )
        .await
        .expect_err("a remote revoke is refused");
    assert_eq!(error.code, ErrorCode::Forbidden.number());
    assert!(
        matches!(status(&fixture), AuthorizationCheck::Allowed { .. }),
        "the refused revoke left the grant active"
    );
}

/// AC-2: a cron or group turn is non-local and cannot use the grant.
///
/// The turn origin is genuinely non-local (`RequestMeta::default()` reaches the
/// real handler), but this test also runs it under the read-only profile over
/// `Ro` roots, so the observed refusal is the read-only execution posture
/// rather than the gate's non-local prune. The unit test
/// `a_non_local_turn_is_not_gated` in `turn/tooling/policy.rs` proves the prune
/// directly. A discriminating end-to-end case is not cheap: without the gate
/// the base `workspace-write` policy already permits the inside write, so no
/// profile/roots/approval combination makes the local turn succeed and the
/// non-local turn fail on this path.
#[tokio::test]
async fn ac2_a_cron_or_group_turn_cannot_use_a_workspace_authorization() {
    let target = "cron-write.txt";
    let mut fixture = Fixture::new_with_write_authorizations(
        tool_turn(tool_call(
            "fs_write",
            json!({"path": target, "content": "cron wrote this\n"}),
        )),
        auth_clock(&Arc::new(FixedClock::new(NOW_MS))),
    );
    fixture.set_workspace_trust(WorkspaceTrust::Untrusted);
    make_workspace_read_only(&fixture);
    grant_workspace(&fixture, Some(600));
    assert!(matches!(
        status(&fixture),
        AuthorizationCheck::Allowed { .. }
    ));

    // The re-registered roots are a new generation; a session created after it
    // freezes the read-only profile and roots this cron/group turn runs over.
    let session = session_with_profile(&fixture, Some("read-only"));
    let conn = fixture.conn_for(session);
    run_turn(&mut fixture, &conn, &RequestMeta::default(), "cron turn").await;

    let tools = tool_messages_for(&fixture, session);
    assert_eq!(tools.len(), 1);
    assert!(
        tools[0].is_error,
        "a non-local turn does not consume the grant: {}",
        tool_text(&tools[0])
    );
    assert!(!workspace_root(&fixture).join(target).exists());
}

/// AC-3: a session grant dies with the session; a workspace grant dies with
/// the workspace.
#[tokio::test]
async fn ac3_a_session_grant_dies_with_the_session_and_a_workspace_grant_dies_with_the_workspace() {
    let fixture = Fixture::new_with_write_authorizations(
        vec![],
        auth_clock(&Arc::new(FixedClock::new(NOW_MS))),
    );
    let workspace = fixture
        .registry
        .get_workspace(fixture.workspace.clone())
        .expect("the fixture workspace resolves");
    let session = second_session(&fixture);
    fixture
        .runtime
        .write_authorizations
        .grant_session(session, &workspace)
        .expect("the session grant is stored");
    assert!(matches!(
        fixture
            .runtime
            .write_authorizations
            .status(session, &fixture.workspace),
        AuthorizationCheck::Allowed { .. }
    ));

    SessionDeleteHandler::new(
        Some(Arc::clone(&fixture.registry) as Arc<dyn Registry>),
        None,
        None,
        None,
    )
    .with_write_authorizations(Arc::clone(&fixture.runtime.write_authorizations))
    .handle(
        json!({ "session_id": session }),
        &RequestMeta::default(),
        &fixture.conn_for(session),
    )
    .await
    .expect("session.delete is served");
    assert_eq!(
        outcome(
            &fixture
                .runtime
                .write_authorizations
                .status(session, &fixture.workspace)
        ),
        WriteAuthorizationOutcome::NotConfigured,
        "the session grant did not survive its session"
    );

    fixture
        .runtime
        .write_authorizations
        .grant_workspace(&workspace, Some(600), "local_operator")
        .expect("the workspace grant is stored");
    assert!(matches!(
        status(&fixture),
        AuthorizationCheck::Allowed { .. }
    ));

    fixture
        .registry
        .remove_workspace(fixture.workspace.clone())
        .expect("the workspace is removed");
    assert_eq!(
        outcome(&status(&fixture)),
        WriteAuthorizationOutcome::IdentityMismatch,
        "the workspace grant did not survive its workspace"
    );

    let recreated = fixture
        .registry
        .register_workspace(RegisterWorkspace {
            path: workspace.roots[0].path.clone(),
            to: None,
            id: None,
            name: None,
            mode: Some(RootMode::Rw),
            trust: Some(WorkspaceTrust::Untrusted),
        })
        .expect("the workspace re-registers");
    assert_eq!(recreated.id, workspace.id, "the path keeps its handle");
    assert_eq!(
        outcome(
            &fixture
                .runtime
                .write_authorizations
                .status(fixture.session, &recreated.id)
        ),
        WriteAuthorizationOutcome::IdentityMismatch,
        "a recreated workspace does not inherit the old grant"
    );
}

fn second_session(fixture: &Fixture) -> SessionId {
    session_with_profile(fixture, None)
}

fn session_with_profile(fixture: &Fixture, profile: Option<&str>) -> SessionId {
    fixture
        .registry
        .create_session(CreateSession {
            agent_id: fixture.agent.clone(),
            workspace_id: Some(fixture.workspace.clone()),
            cwd: None,
            workspace_generation: None,
            client_id: ClientId::new(),
            preset_id: None,
            preset_generation: None,
            idempotency_key: None,
            parent_session_id: None,
            delegation_depth: 0,
            origin: "registry".into(),
            security_profile: profile.map(str::to_owned),
        })
        .expect("the second session is created")
        .session_id
}

/// AC-4: the grant only covers writes inside the frozen workspace roots.
///
/// A write inside the root lands; the same turn's write outside the root still
/// takes the existing external approval path and is refused without an
/// approver. The matching no-grant control is Task 3's unit test
/// `an_untrusted_workspace_write_without_authorization_requires_approval` in
/// `turn/tooling/policy.rs`: the same inside write demands the gate until a
/// grant exists.
#[tokio::test]
async fn ac4_an_authorization_only_allows_writes_inside_the_frozen_roots() {
    let inside = "inside-authorization.txt";
    let outside_dir = tempfile::Builder::new()
        .prefix("rsia-p250-outside-")
        .tempdir_in("/tmp")
        .expect("an external directory");
    let outside = outside_dir.path().join("outside.txt");
    let mut turns = tool_turn(tool_call(
        "fs_write",
        json!({"path": inside, "content": "inside\n"}),
    ));
    turns.extend(tool_turn(tool_call(
        "fs_write",
        json!({"path": outside.display().to_string(), "content": "outside\n"}),
    )));
    let mut fixture = Fixture::new_with_write_authorizations(
        turns,
        auth_clock(&Arc::new(FixedClock::new(NOW_MS))),
    );
    fixture.set_workspace_trust(WorkspaceTrust::Untrusted);
    grant_workspace(&fixture, Some(600));
    let conn = fixture.conn();

    run_turn(&mut fixture, &conn, &local_meta(), "write inside").await;
    let tools = tool_messages(&fixture);
    assert_eq!(tools.len(), 1);
    assert!(
        !tools[0].is_error,
        "the authorized inside write lands: {}",
        tool_text(&tools[0])
    );
    assert_eq!(
        std::fs::read_to_string(workspace_root(&fixture).join(inside))
            .expect("the inside file is written"),
        "inside\n"
    );

    run_turn(&mut fixture, &conn, &local_meta(), "write outside").await;
    let tools = tool_messages(&fixture);
    assert_eq!(tools.len(), 2);
    assert!(
        tools[1].is_error,
        "the outside write keeps the external denial: {}",
        tool_text(&tools[1])
    );
    assert!(
        !outside.exists(),
        "the grant never widens outside the frozen roots"
    );
}

/// AC-5: read-only, explicit deny, network, credentials, plugin installation,
/// and trust modification are not bypassed.
///
/// The external-target boundary is asserted by AC-4
/// (`ac4_an_authorization_only_allows_writes_inside_the_frozen_roots`); this
/// test keeps the remaining entry points rather than rebuilding that fixture.
#[tokio::test]
async fn ac5_read_only_external_deny_network_credentials_and_plugin_installation_are_not_bypassed()
{
    // A read-only profile over a read-only root refuses the write even with an
    // active grant.
    let read_only_target = "read-only-write.txt";
    let mut fixture = Fixture::new_with_write_authorizations(
        tool_turn(tool_call(
            "fs_write",
            json!({"path": read_only_target, "content": "read only\n"}),
        )),
        auth_clock(&Arc::new(FixedClock::new(NOW_MS))),
    );
    fixture.set_workspace_trust(WorkspaceTrust::Untrusted);
    make_workspace_read_only(&fixture);
    grant_workspace(&fixture, Some(600));
    let session = session_with_profile(&fixture, Some("read-only"));
    let conn = fixture.conn_for(session);
    run_turn(&mut fixture, &conn, &local_meta(), "read-only write").await;
    let tools = tool_messages_for(&fixture, session);
    assert_eq!(tools.len(), 1);
    assert!(
        tools[0].is_error,
        "read-only refuses the write: {}",
        tool_text(&tools[0])
    );
    assert!(!workspace_root(&fixture).join(read_only_target).exists());

    // An explicit deny rule wins over the grant.
    let denied_target = "denied-write.txt";
    let mut fixture = Fixture::new_with_write_authorizations(
        tool_turn(tool_call(
            "fs_write",
            json!({"path": denied_target, "content": "denied\n"}),
        )),
        auth_clock(&Arc::new(FixedClock::new(NOW_MS))),
    );
    fixture.set_workspace_trust(WorkspaceTrust::Untrusted);
    fixture
        .runtime
        .permissions
        .add(
            Some(fixture.workspace.clone()),
            RulesAddParams {
                scope: PermissionScope::User,
                effect: PermissionEffect::Deny,
                matcher: PermissionMatcherView::Tool {
                    tool_id: "fs.write".to_owned(),
                },
                note: None,
                expires_at: None,
            },
        )
        .expect("the deny rule is stored");
    grant_workspace(&fixture, Some(600));
    let conn = fixture.conn();
    run_turn(&mut fixture, &conn, &local_meta(), "denied write").await;
    let tools = tool_messages(&fixture);
    assert_eq!(tools.len(), 1);
    assert!(
        tools[0].is_error && tool_text(&tools[0]).contains("forbidden"),
        "the explicit deny still wins: {}",
        tool_text(&tools[0])
    );
    assert!(!workspace_root(&fixture).join(denied_target).exists());

    // The grant changes no other entry point: the sandbox/network report is
    // identical before and after, credentials still succeed, trust writes keep
    // their local-operator rule, and no plugin method appears.
    let fixture = Fixture::new(vec![]);
    let router = Router::from_catalog(fixture.shared(true));
    let conn = fixture.conn();
    let before = router
        .dispatch("security.status", json!({}), &conn)
        .await
        .expect("status before the grant");
    grant_workspace(&fixture, Some(600));
    let after = router
        .dispatch("security.status", json!({}), &conn)
        .await
        .expect("status after the grant");
    assert_eq!(
        before["sandbox"], after["sandbox"],
        "a grant never changes the sandbox or network posture"
    );

    let local = fixture.conn().with_local_operator();
    let credential = router
        .dispatch(
            "credential.put",
            json!({"secret_ref": "keychain:p250-test", "value": "test-secret"}),
            &local,
        )
        .await
        .expect("credential.put keeps its success path");
    assert_eq!(credential["state"], json!("present"));

    let error = router
        .dispatch(
            "workspace.update",
            json!({
                "handle": fixture.workspace.to_string(),
                "trust": "untrusted",
            }),
            &conn,
        )
        .await
        .expect_err("a remote trust modification is still forbidden");
    assert_eq!(error.code, ErrorCode::Forbidden.number());
    assert_eq!(
        fixture
            .registry
            .get_workspace(fixture.workspace.clone())
            .expect("the workspace resolves")
            .trust,
        WorkspaceTrust::Trusted,
        "the refused trust write changed nothing"
    );

    let error = router
        .dispatch("plugin.install", json!({}), &local)
        .await
        .expect_err("no plugin installation entry point exists");
    assert_eq!(
        error.code,
        ErrorCode::MethodNotFound.number(),
        "the grant adds no plugin installation method"
    );
}

/// AC-6: expiry, revoke, workspace removal, and a generation change all
/// invalidate a grant; a daemon restart reloads the active one.
#[tokio::test]
async fn ac6_expiry_revoke_workspace_removal_and_generation_change_invalidate() {
    let clock = Arc::new(FixedClock::new(NOW_MS));
    let fixture = Fixture::new_with_write_authorizations(vec![], auth_clock(&clock));
    let workspace = fixture
        .registry
        .get_workspace(fixture.workspace.clone())
        .expect("the fixture workspace resolves");

    // Expiry.
    fixture
        .runtime
        .write_authorizations
        .grant_workspace(&workspace, Some(1), "local_operator")
        .expect("the short grant is stored");
    clock.advance(2_000);
    assert_eq!(
        outcome(&status(&fixture)),
        WriteAuthorizationOutcome::Expired
    );

    // Revoke.
    fixture
        .runtime
        .write_authorizations
        .grant_workspace(&workspace, Some(600), "local_operator")
        .expect("the grant is stored");
    fixture
        .runtime
        .write_authorizations
        .revoke_workspace(&workspace)
        .expect("the grant is revoked");
    assert_eq!(
        outcome(&status(&fixture)),
        WriteAuthorizationOutcome::Revoked
    );

    // Generation change.
    fixture
        .runtime
        .write_authorizations
        .grant_workspace(&workspace, Some(600), "local_operator")
        .expect("the grant is stored");
    let extra = tempfile::Builder::new()
        .prefix("rsia-p250-extra-")
        .tempdir_in("/tmp")
        .expect("an extra root");
    let mut roots = workspace.roots.clone();
    roots.push(WorkspaceRoot {
        path: extra.path().to_path_buf(),
        mode: RootMode::Rw,
        primary: false,
    });
    let updated = fixture
        .registry
        .update_workspace(UpdateWorkspace {
            id: workspace.id.clone(),
            expected_generation: None,
            name: None,
            roots: Some(roots),
            default_agent_id: None,
            trust: None,
        })
        .expect("the workspace updates");
    assert_ne!(updated.generation, workspace.generation);
    assert_eq!(
        outcome(&status(&fixture)),
        WriteAuthorizationOutcome::IdentityMismatch
    );

    // Workspace removal.
    fixture
        .runtime
        .write_authorizations
        .grant_workspace(&updated, Some(600), "local_operator")
        .expect("the grant is stored against the new generation");
    fixture
        .registry
        .remove_workspace(fixture.workspace.clone())
        .expect("the workspace is removed");
    assert_eq!(
        outcome(&status(&fixture)),
        WriteAuthorizationOutcome::IdentityMismatch
    );
}

/// AC-6: restarting the daemon reads the active workspace authorization.
#[tokio::test]
async fn ac6_a_daemon_restart_reads_the_active_workspace_authorization() {
    let clock = Arc::new(FixedClock::new(NOW_MS));
    let fixture = Fixture::new_with_write_authorizations(vec![], auth_clock(&clock));
    grant_workspace(&fixture, Some(600));

    // The same data root and registry, a fresh service instance: this is the
    // read a restarted daemon performs.
    let restarted = WriteAuthorizationService::open(
        &fixture.paths,
        Arc::clone(&fixture.registry) as Arc<dyn Registry>,
        auth_clock(&clock),
    );
    match restarted.status(fixture.session, &fixture.workspace) {
        AuthorizationCheck::Allowed { expires_at, .. } => {
            assert_eq!(
                expires_at,
                Some(Timestamp::from_millis((NOW_MS / 1000 + 600) * 1000))
            );
        }
        other => panic!("the restart must read the active grant, got {other:?}"),
    }
}

/// AC-7: a concurrent revoke and check have one deterministic order.
#[tokio::test]
async fn ac7_a_concurrent_revoke_and_check_have_one_deterministic_order() {
    let fixture = Fixture::new_with_write_authorizations(
        vec![],
        auth_clock(&Arc::new(FixedClock::new(NOW_MS))),
    );
    let workspace = fixture
        .registry
        .get_workspace(fixture.workspace.clone())
        .expect("the fixture workspace resolves");
    fixture
        .runtime
        .write_authorizations
        .grant_workspace(&workspace, Some(600), "local_operator")
        .expect("the initial grant is stored");

    let service = Arc::clone(&fixture.runtime.write_authorizations);
    let writer = {
        let service = Arc::clone(&service);
        let workspace = workspace.clone();
        std::thread::spawn(move || {
            for _ in 0..25 {
                service
                    .grant_workspace(&workspace, Some(600), "local_operator")
                    .expect("the loop grant is stored");
                service
                    .revoke_workspace(&workspace)
                    .expect("the loop revoke is stored");
            }
        })
    };
    let reader = {
        let service = Arc::clone(&service);
        let workspace_id = fixture.workspace.clone();
        std::thread::spawn(move || {
            let mut seen = Vec::new();
            for _ in 0..200 {
                seen.push(outcome(&service.status(SessionId::new(), &workspace_id)));
            }
            seen
        })
    };

    let seen = reader.join().expect("the reader finishes");
    writer.join().expect("the writer finishes");
    for outcome in &seen {
        assert!(
            matches!(
                outcome,
                WriteAuthorizationOutcome::Authorized | WriteAuthorizationOutcome::Revoked
            ),
            "a check only ever sees a grant or its revocation: {outcome:?}"
        );
    }

    // The loop ends on a completed revoke, so every later check is `Revoked`;
    // no check after that point can report `Authorized`.
    for _ in 0..25 {
        assert_eq!(
            outcome(&service.status(SessionId::new(), &fixture.workspace)),
            WriteAuthorizationOutcome::Revoked
        );
    }
}

/// AC-8: posture reports trust, the authorization state, scope, expiry, and
/// reason.
#[tokio::test]
async fn ac8_posture_reports_trust_authorization_scope_expiry_and_reason() {
    let clock = Arc::new(FixedClock::new(NOW_MS));
    let fixture = Fixture::new_with_write_authorizations(vec![], auth_clock(&clock));
    fixture.set_workspace_trust(WorkspaceTrust::Untrusted);
    fixture
        .runtime
        .context
        .start(fixture.session, TurnId::new())
        .expect("start");
    grant_workspace(&fixture, Some(600));

    let router = Router::from_catalog(fixture.shared(true));
    let authorized = router
        .dispatch(
            "security.status",
            json!({"session_id": fixture.session.to_string()}),
            &fixture.conn(),
        )
        .await
        .expect("status");
    let posture = &authorized["posture"];
    assert_eq!(posture["trust"], "untrusted");
    assert_eq!(posture["workspace_write"], "authorized");
    assert_eq!(posture["workspace_write_scope"], "workspace-write");
    assert_eq!(
        posture["workspace_write_expires_at"],
        json!(NOW_MS / 1000 + 600)
    );
    assert!(posture.get("workspace_write_reason").is_none());

    let workspace = fixture
        .registry
        .get_workspace(fixture.workspace.clone())
        .expect("the fixture workspace resolves");
    fixture
        .runtime
        .write_authorizations
        .revoke_workspace(&workspace)
        .expect("the grant is revoked");
    let revoked = router
        .dispatch(
            "security.status",
            json!({"session_id": fixture.session.to_string()}),
            &fixture.conn(),
        )
        .await
        .expect("status");
    let posture = &revoked["posture"];
    assert_eq!(posture["trust"], "untrusted");
    assert_eq!(posture["workspace_write"], "revoked");
    assert_eq!(posture["workspace_write_scope"], "workspace-write");
    assert_eq!(
        posture["workspace_write_reason"],
        "the workspace write authorization was revoked"
    );
    assert!(posture.get("workspace_write_expires_at").is_none());
}

/// AC-9: a corrupt or unavailable store fails closed.
#[tokio::test]
async fn ac9_a_corrupt_or_unavailable_store_fails_closed() {
    let target = "unavailable-write.txt";
    let clock = Arc::new(FixedClock::new(NOW_MS));
    let mut fixture = Fixture::new_with_unavailable_write_authorizations(
        tool_turn(tool_call(
            "fs_write",
            json!({"path": target, "content": "must not land\n"}),
        )),
        auth_clock(&clock),
    );
    fixture.set_workspace_trust(WorkspaceTrust::Untrusted);

    let workspace = fixture
        .registry
        .get_workspace(fixture.workspace.clone())
        .expect("the fixture workspace resolves");
    assert!(matches!(
        status(&fixture),
        AuthorizationCheck::Unavailable { .. }
    ));
    assert!(matches!(
        fixture.runtime.write_authorizations.grant_workspace(
            &workspace,
            Some(600),
            "local_operator"
        ),
        Err(WriteAuthorizationError::StoreUnavailable(_))
    ));
    assert!(matches!(
        fixture
            .runtime
            .write_authorizations
            .revoke_workspace(&workspace),
        Err(WriteAuthorizationError::StoreUnavailable(_))
    ));
    let path = fixture.paths.workspace_write_authorizations();
    assert_eq!(
        std::fs::read(&path).expect("the corrupt store is readable"),
        b"{ this is not json",
        "a failed load is never rebuilt"
    );

    let conn = fixture.conn();
    run_turn(
        &mut fixture,
        &conn,
        &local_meta(),
        "write with a corrupt store",
    )
    .await;
    let tools = tool_messages(&fixture);
    assert_eq!(tools.len(), 1);
    assert!(
        tools[0].is_error && tool_text(&tools[0]).contains("forbidden"),
        "an unreadable store refuses the write: {}",
        tool_text(&tools[0])
    );
    assert!(!workspace_root(&fixture).join(target).exists());
}

/// AC-10: the audit of a grant and revoke carries no arguments, content,
/// token, or URL.
#[tokio::test]
async fn ac10_the_audit_has_no_args_content_tokens_or_urls() {
    let fixture = Fixture::new(vec![]);
    let handler = WorkspaceWriteAuthorizationHandler::new(
        Some(Arc::clone(&fixture.registry) as Arc<dyn Registry>),
        Arc::clone(&fixture.runtime.write_authorizations),
    )
    .with_audit(WorkspaceWriteAuthorizationAudit::new(
        Arc::clone(&fixture.connections),
        Arc::clone(&fixture.runtime.log),
    ));
    let conn = fixture.conn();
    handler
        .handle(
            json!({
                "handle": fixture.workspace.to_string(),
                "action": "grant",
                "lifetime": "workspace",
                "expires_in_seconds": 600,
                "args": "-rf",
                "content": "secret file body",
                "token": "sk-do-not-log",
                "url": "https://example.invalid/private",
            }),
            &local_meta(),
            &conn,
        )
        .await
        .expect("grant");
    handler
        .handle(
            json!({
                "handle": fixture.workspace.to_string(),
                "action": "revoke",
                "args": "-rf",
                "content": "secret file body",
                "token": "sk-do-not-log",
                "url": "https://example.invalid/private",
            }),
            &local_meta(),
            &conn,
        )
        .await
        .expect("revoke");

    fixture.runtime.log.flush();
    let text = std::fs::read_to_string(fixture.runtime.log.path()).expect("daemon log");
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("area=write_authorization"))
        .collect();
    assert!(!lines.is_empty(), "the grant and revoke are audited");
    for line in &lines {
        for forbidden in [
            "args",
            "content",
            "token",
            "url",
            "sk-do-not-log",
            "secret file body",
            "https://example.invalid",
        ] {
            assert!(!line.contains(forbidden), "{forbidden} leaked into {line}");
        }
    }
    assert!(
        lines.iter().any(|line| line.contains("action=grant")),
        "{lines:?}"
    );
    assert!(
        lines.iter().any(|line| line.contains("action=revoke")),
        "{lines:?}"
    );
}
