#![allow(dead_code, unused_imports)]
#![cfg(unix)]
//! Acceptance for the ledger-backed session grants (spec 316.2 §3.1, §3.3).
//!
//! Every legacy approval input is mapped onto one `CapabilityGrant` without
//! widening what the approver agreed to, and every session grant the daemon
//! reports is derived from that ledger instead of a second store.

pub mod support;

use std::path::PathBuf;
use std::sync::Arc;

use rsia_core::permissions::{PathAccess as CoreAccess, PermissionMatcher, SessionGrant};
use rsia_core::security::{GrantFilter, GrantLedger, SecurityPublication, grant_covers};
use rsia_core::tools::policy::ApprovalCache;
use rsia_daemon::approval_grants::{
    capability_for_matcher, grant_id_of, rule_id_of, session_grant_from, subject_for_root,
};
use rsia_daemon::permissions::{PermissionService, SESSION_GRANT_LIMIT};
use rsia_protocol::security::{
    Action, CapabilityGrant, ExecutionSurfaceId, GrantScope, Principal, RequestDigest,
    RequestedEffect, ResourceSelector, SecurityRequest, SecuritySubject, SessionBindingRef,
};
use rsia_protocol::{
    AgentId, ApprovalId, GrantId, PathAccess as WireAccess, PermissionRuleId, SessionId,
    SnapshotId, Timestamp, TurnId, WorkspaceId,
};

const DIGEST_A: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const DIGEST_B: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

fn fixture() -> (tempfile::TempDir, PermissionService) {
    let dir = tempfile::tempdir().expect("temporary directory");
    let service = PermissionService::for_test(dir.path().join("data"), dir.path().join("projects"));
    (dir, service)
}

fn subject(root: SessionId) -> SecuritySubject {
    SecuritySubject {
        agent_id: AgentId::parse("agent-a").expect("agent id"),
        session_id: root,
        turn_id: None,
    }
}

fn workspace() -> WorkspaceId {
    WorkspaceId::parse("workspace-a").expect("workspace id")
}

fn grant_of(service: &PermissionService, grant_id: GrantId) -> CapabilityGrant {
    service
        .ledger()
        .grants_for(&GrantFilter::All)
        .into_iter()
        .find(|grant| grant.id == grant_id)
        .expect("the grant is in the ledger")
}

fn digest(hex: &str) -> RequestDigest {
    RequestDigest::parse(hex).expect("digest")
}

#[test]
fn m_01_a_path_matcher_maps_to_a_path_selector_with_its_access() {
    let (_dir, service) = fixture();
    let root = SessionId::new();
    let at = Timestamp::from_millis(1_000);
    let read = service
        .record_session_grant(
            &subject(root),
            root,
            workspace(),
            PathBuf::from("/work/a"),
            PermissionMatcher::Path {
                path: PathBuf::from("/work/secret"),
                access: CoreAccess::Read,
            },
            at,
            ApprovalId::new(),
        )
        .expect("the grant fits")
        .expect("a path matcher maps");
    let grant = grant_of(&service, read);
    assert_eq!(grant.action, Action::FsRead);
    assert_eq!(
        grant.resource,
        ResourceSelector::Path {
            path: "/work/secret".to_owned(),
            access: WireAccess::Read,
        }
    );
    assert_eq!(grant.constraints.path_access, Some(WireAccess::Read));
    assert_eq!(grant.constraints.command_prefix, None);
    assert_eq!(grant.execution_surface.0, ExecutionSurfaceId::FS);

    let write = service
        .record_session_grant(
            &subject(root),
            root,
            workspace(),
            PathBuf::from("/work/a"),
            PermissionMatcher::Path {
                path: PathBuf::from("/work/out"),
                access: CoreAccess::Write,
            },
            at,
            ApprovalId::new(),
        )
        .expect("the grant fits")
        .expect("a write path maps");
    let grant = grant_of(&service, write);
    assert_eq!(grant.action, Action::FsWrite);
    assert_eq!(grant.constraints.path_access, Some(WireAccess::Write));
}

#[test]
fn m_02_a_command_prefix_maps_to_a_command_selector_with_a_prefix() {
    let (_dir, service) = fixture();
    let root = SessionId::new();
    let at = Timestamp::from_millis(2_000);
    let argv = vec!["cargo".to_owned(), "nextest".to_owned()];
    let grant_id = service
        .record_session_grant(
            &subject(root),
            root,
            workspace(),
            PathBuf::from("/work/a"),
            PermissionMatcher::CommandPrefix { argv: argv.clone() },
            at,
            ApprovalId::new(),
        )
        .expect("the grant fits")
        .expect("a command prefix maps");
    let grant = grant_of(&service, grant_id);
    assert_eq!(grant.action, Action::ShellExec);
    assert_eq!(
        grant.resource,
        ResourceSelector::Command { argv: argv.clone() }
    );
    assert_eq!(grant.constraints.command_prefix, Some(argv));
    assert_eq!(grant.constraints.path_access, None);
    assert_eq!(grant.execution_surface.0, ExecutionSurfaceId::SHELL);
}

#[test]
fn m_03_a_tool_matcher_has_no_grant_and_is_counted_conservative() {
    let (_dir, service) = fixture();
    let root = SessionId::new();
    let keys = rsia_core::permissions::SessionGrantKey {
        approval_root: root,
        workspace: workspace(),
        cwd: PathBuf::from("/work/a"),
        matcher: PermissionMatcher::Tool {
            tool_id: rsia_extension::ToolId::new("mcp__github__create_issue").expect("tool id"),
        },
    };
    let mapped = capability_for_matcher(
        &subject(root),
        Principal::User,
        &keys,
        &keys.matcher,
        Timestamp::from_millis(1_000),
        ApprovalId::new(),
    );
    assert!(mapped.is_none(), "a tool matcher has no v1 grant");

    let written = service
        .record_session_grant(
            &subject(root),
            root,
            workspace(),
            PathBuf::from("/work/a"),
            keys.matcher.clone(),
            Timestamp::from_millis(1_000),
            ApprovalId::new(),
        )
        .expect("an unmappable matcher is not a failure");
    assert!(written.is_none());
    assert!(service.session_grants(root).is_empty());
}

#[test]
fn m_04_the_session_scope_carries_the_approval_root_workspace_and_cwd() {
    let (_dir, service) = fixture();
    let root = SessionId::new();
    let at = Timestamp::from_millis(3_000);
    let grant_id = service
        .record_session_grant(
            &subject(root),
            root,
            workspace(),
            PathBuf::from("/work/a/../a//b"),
            PermissionMatcher::CommandPrefix {
                argv: vec!["git".to_owned(), "status".to_owned()],
            },
            at,
            ApprovalId::new(),
        )
        .expect("the grant fits")
        .expect("a command prefix maps");
    let grant = grant_of(&service, grant_id);
    assert_eq!(
        grant.scope,
        GrantScope::Session {
            approval_root: root,
            workspace_id: workspace(),
        }
    );
    assert_eq!(
        grant.constraints.cwd, "/work/a/b",
        "the cwd is normalized like the ledger validates it"
    );
}

#[test]
fn m_05_the_remember_grant_binds_the_frozen_request_digest() {
    let (_dir, service) = fixture();
    let root = SessionId::new();
    let at = Timestamp::from_millis(4_000);
    let grant_id = service
        .record_remember_grant(
            &subject(root),
            root,
            workspace(),
            PathBuf::from("/work/a"),
            PermissionMatcher::CommandPrefix {
                argv: vec!["cargo".to_owned(), "test".to_owned()],
            },
            at,
            ApprovalId::new(),
            digest(DIGEST_A),
        )
        .expect("the grant fits")
        .expect("a command prefix maps");
    let grant = grant_of(&service, grant_id);
    assert_eq!(grant.constraints.exact_args_digest, Some(digest(DIGEST_A)));

    let effect = RequestedEffect {
        action: Action::ShellExec,
        resource: ResourceSelector::Command {
            argv: vec!["cargo".to_owned(), "test".to_owned()],
        },
    };
    let request = |digest_hex: &str| SecurityRequest {
        request_id: rsia_protocol::security::RequestId::new(),
        subject: subject(root),
        authorizer: Principal::User,
        required_effects: vec![effect.clone()],
        execution_surface: ExecutionSurfaceId(ExecutionSurfaceId::SHELL.to_owned()),
        session_binding: SessionBindingRef {
            approval_root: root,
            workspace_id: workspace(),
            cwd: "/work/a".to_owned(),
        },
        snapshot_id: SnapshotId::new(),
        request_digest: digest(digest_hex),
    };
    assert!(
        grant_covers(&grant, &effect, &request(DIGEST_A), at),
        "the frozen request is covered"
    );
    assert!(
        !grant_covers(&grant, &effect, &request(DIGEST_B), at),
        "another request with the same argv is not covered"
    );
}

#[test]
fn m_06_an_unmappable_input_never_widens() {
    let (_dir, service) = fixture();
    let root = SessionId::new();
    let at = Timestamp::from_millis(5_000);

    let empty_prefix = service
        .record_session_grant(
            &subject(root),
            root,
            workspace(),
            PathBuf::from("/work/a"),
            PermissionMatcher::CommandPrefix { argv: Vec::new() },
            at,
            ApprovalId::new(),
        )
        .expect("an unmappable matcher is not a failure");
    assert!(empty_prefix.is_none(), "an empty prefix would widen to all");
    assert!(service.session_grants(root).is_empty());

    let relative_cwd = service
        .record_session_grant(
            &subject(root),
            root,
            workspace(),
            PathBuf::from("work/a"),
            PermissionMatcher::Path {
                path: PathBuf::from("/work/secret"),
                access: CoreAccess::Read,
            },
            at,
            ApprovalId::new(),
        )
        .expect("an unmappable cwd is not a failure");
    assert!(relative_cwd.is_none(), "a relative cwd maps to nothing");
    assert!(service.ledger().grants_for(&GrantFilter::All).is_empty());
}

#[test]
fn m_07_the_session_grant_projection_is_derived_from_the_ledger() {
    let (_dir, service) = fixture();
    let root = SessionId::new();
    let other_root = SessionId::new();
    let other_workspace = WorkspaceId::parse("workspace-b").expect("workspace id");
    let matcher = |argv: &[&str]| PermissionMatcher::CommandPrefix {
        argv: argv.iter().map(|token| (*token).to_owned()).collect(),
    };

    let first = service
        .record_session_grant(
            &subject(root),
            root,
            workspace(),
            PathBuf::from("/work/a"),
            matcher(&["cargo", "test"]),
            Timestamp::from_millis(10),
            ApprovalId::new(),
        )
        .expect("fits")
        .expect("maps");
    let second = service
        .record_session_grant(
            &subject(other_root),
            other_root,
            workspace(),
            PathBuf::from("/work/b"),
            matcher(&["cargo", "build"]),
            Timestamp::from_millis(20),
            ApprovalId::new(),
        )
        .expect("fits")
        .expect("maps");
    let third = service
        .record_session_grant(
            &subject(other_root),
            other_root,
            other_workspace,
            PathBuf::from("/work/c"),
            matcher(&["cargo", "check"]),
            Timestamp::from_millis(30),
            ApprovalId::new(),
        )
        .expect("fits")
        .expect("maps");

    let grants = service.session_grants(root);
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].rule_id, rule_id_of(first));
    assert_eq!(grants[0].rule_id, PermissionRuleId(first.0));
    assert_eq!(grants[0].key.cwd, PathBuf::from("/work/a"));
    assert_eq!(grants[0].key.matcher, matcher(&["cargo", "test"]));

    let listed = service.session_grants_for_workspace(workspace());
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].rule_id, rule_id_of(first));
    assert_eq!(listed[1].rule_id, rule_id_of(second));
    assert!(listed[0].created_at <= listed[1].created_at);

    // Re-adding an equal grant returns the same id and writes nothing.
    let repeat = service
        .record_session_grant(
            &subject(root),
            root,
            workspace(),
            PathBuf::from("/work/a"),
            matcher(&["cargo", "test"]),
            Timestamp::from_millis(40),
            ApprovalId::new(),
        )
        .expect("fits")
        .expect("maps");
    assert_eq!(repeat, first);
    assert_eq!(service.session_grants(root).len(), 1);

    // A ledger clear empties the projection.
    service
        .ledger()
        .clear_session(root, Timestamp::from_millis(50))
        .expect("the clear lands");
    assert!(service.session_grants(root).is_empty());
    assert_eq!(service.session_grants(other_root).len(), 2);
    assert_eq!(grant_id_of(grants[0].rule_id), first);
    assert_ne!(third, first);
}

#[test]
fn m_08_clearing_the_root_drops_the_ledger_grant_and_the_memory_entries() {
    let (_dir, service) = fixture();
    let root = SessionId::new();
    let other_root = SessionId::new();
    let at = Timestamp::from_millis(6_000);
    for root in [root, other_root] {
        service
            .record_session_grant(
                &subject(root),
                root,
                workspace(),
                PathBuf::from("/work/a"),
                PermissionMatcher::CommandPrefix {
                    argv: vec!["cargo".to_owned(), "test".to_owned()],
                },
                at,
                ApprovalId::new(),
            )
            .expect("fits")
            .expect("maps");
    }
    service
        .add_session_memory(
            root,
            workspace(),
            PathBuf::from("/work/a"),
            rsia_core::permissions::SessionMemoryKey::ShellGit(
                rsia_core::permissions::ShellGitSessionKey {
                    tool_id: rsia_extension::ToolId::new("shell.exec").expect("tool id"),
                    repo: PathBuf::from("/work/a"),
                    subcommand: rsia_core::permissions::GitNetworkSubcommand::Fetch,
                },
            ),
            at,
        )
        .expect("the memory entry fits");
    assert_eq!(service.session_memory_count(root), 1);
    assert!(service.session_grant_has_capacity(root));

    service.clear_session_grants(Some(root));
    assert!(service.session_grants(root).is_empty());
    assert_eq!(service.session_memory_count(root), 0);
    assert_eq!(
        service.session_grants(other_root).len(),
        1,
        "another root keeps its grant"
    );

    service.clear_session_grants(None);
    assert!(service.ledger().grants_for(&GrantFilter::All).is_empty());
}

#[test]
fn m_09_the_projection_round_trips_a_grant_through_session_grant_from() {
    let (_dir, service) = fixture();
    let root = SessionId::new();
    let at = Timestamp::from_millis(7_000);
    let grant_id = service
        .record_session_grant(
            &subject(root),
            root,
            workspace(),
            PathBuf::from("/work/a"),
            PermissionMatcher::Path {
                path: PathBuf::from("/work/secret"),
                access: CoreAccess::Write,
            },
            at,
            ApprovalId::new(),
        )
        .expect("fits")
        .expect("maps");
    let grant = grant_of(&service, grant_id);
    let projected = session_grant_from(&grant).expect("a session grant projects");
    assert_eq!(
        projected.key.matcher,
        PermissionMatcher::Path {
            path: PathBuf::from("/work/secret"),
            access: CoreAccess::Write,
        }
    );
    assert_eq!(projected.rule_id, rule_id_of(grant_id));
    assert_eq!(
        subject_for_root(root)
            .expect("the placeholder agent parses")
            .session_id,
        root
    );
}

// --- spec 316.2 §3.2.3: the answer path writes the ledger ---

use rsia_core::tools::policy::{ApprovalFreeze, ApprovalSuggestion};
use rsia_daemon::{ConnectionContext, Handler, RequestMeta};
use rsia_protocol::security::{ApprovalPrompt, PermitState};
use serde_json::json;
use support::method_fixture::{Fixture, pending_request};

fn freeze() -> ApprovalFreeze {
    ApprovalFreeze {
        prompt: ApprovalPrompt {
            request_id: rsia_protocol::security::RequestId::new(),
            request_digest: digest(DIGEST_A),
            snapshot_id: SnapshotId::new(),
            policy_epoch: rsia_protocol::security::PolicyEpoch(1),
            surface: ExecutionSurfaceId(ExecutionSurfaceId::FS.to_owned()),
            bundle: Vec::new(),
            display_data: None,
            deadline: None,
        },
        policy_digest: digest(DIGEST_B),
        grantable: true,
    }
}

async fn accepting_conn(fixture: &Fixture) -> ConnectionContext {
    let conn = fixture.conn();
    fixture
        .client_capabilities_handler()
        .handle(
            json!({"accepts": ["approval"]}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("the connection accepts approvals");
    conn
}

async fn respond(
    fixture: &Fixture,
    conn: &ConnectionContext,
    body: serde_json::Value,
) -> serde_json::Value {
    fixture
        .approval_respond_handler()
        .handle(body, &RequestMeta::default(), conn)
        .await
        .expect("the answer is accepted")
}

fn session_meta() -> rsia_core::tools::policy::ApprovalRequestMeta {
    rsia_core::tools::policy::ApprovalRequestMeta {
        rememberable: true,
        rule_resolvable: true,
        suggestions: vec![ApprovalSuggestion {
            scope: rsia_core::permissions::PermissionScope::Project,
            summary: "always allow cargo test".to_owned(),
            matcher: PermissionMatcher::CommandPrefix {
                argv: vec!["cargo".to_owned(), "test".to_owned()],
            },
        }],
        session_rememberable: true,
    }
}

#[tokio::test]
async fn g_01_a_once_answer_with_a_frozen_prompt_issues_one_permit() {
    let fixture = Fixture::new(vec![]);
    let conn = accepting_conn(&fixture).await;
    let freeze = freeze();
    let request_id = freeze.prompt.request_id;
    let mut request = pending_request(fixture.session, fixture.agent.clone());
    request.approval = Some(freeze);
    let approval_id = request.approval_id;
    fixture
        .approval_hub()
        .broker()
        .register(request)
        .expect("the approval registers");

    let ack = respond(
        &fixture,
        &conn,
        json!({"approval_id": approval_id, "decision": "allow", "grant": "once"}),
    )
    .await;
    assert_eq!(ack["accepted"], json!(true));
    let permit = fixture
        .approval_hub()
        .permits()
        .lookup(&request_id, Timestamp::from_millis(0))
        .expect("the once answer issued one permit");
    assert_eq!(permit.state, PermitState::Issued);
    assert!(
        fixture
            .runtime
            .permissions
            .session_grants(fixture.session)
            .is_empty(),
        "an once answer writes no grant"
    );
}

#[tokio::test]
async fn g_02_a_once_answer_without_a_frozen_prompt_keeps_the_legacy_allow() {
    let fixture = Fixture::new(vec![]);
    let conn = accepting_conn(&fixture).await;
    let request = pending_request(fixture.session, fixture.agent.clone());
    let approval_id = request.approval_id;
    fixture
        .approval_hub()
        .broker()
        .register(request)
        .expect("the approval registers");

    let ack = respond(
        &fixture,
        &conn,
        json!({"approval_id": approval_id, "decision": "allow", "grant": "once"}),
    )
    .await;
    assert_eq!(ack["accepted"], json!(true));
    assert_eq!(ack["idempotent_replay"], json!(false));
    assert!(
        fixture
            .runtime
            .permissions
            .session_grants(fixture.session)
            .is_empty(),
        "no grant is written"
    );
}

#[tokio::test]
async fn g_03_a_session_answer_writes_one_session_grant() {
    let fixture = Fixture::new(vec![]);
    let conn = accepting_conn(&fixture).await;
    let mut request = pending_request(fixture.session, fixture.agent.clone());
    request.meta = session_meta();
    let approval_id = request.approval_id;
    fixture
        .approval_hub()
        .broker()
        .register(request)
        .expect("the approval registers");

    let ack = respond(
        &fixture,
        &conn,
        json!({"approval_id": approval_id, "decision": "allow", "grant": "session"}),
    )
    .await;
    assert_eq!(ack["accepted"], json!(true));
    let grants = fixture.runtime.permissions.session_grants(fixture.session);
    assert_eq!(grants.len(), 1, "{grants:?}");
    assert_eq!(
        grants[0].key.matcher,
        PermissionMatcher::CommandPrefix {
            argv: vec!["cargo".to_owned(), "test".to_owned()],
        }
    );
}

#[tokio::test]
async fn g_08_an_unknown_grant_is_denied_and_audited_by_its_wire_name() {
    let fixture = Fixture::new(vec![]);
    let conn = accepting_conn(&fixture).await;
    let mut request = pending_request(fixture.session, fixture.agent.clone());
    request.meta = session_meta();
    let approval_id = request.approval_id;
    fixture
        .approval_hub()
        .broker()
        .register(request)
        .expect("the approval registers");

    let ack = respond(
        &fixture,
        &conn,
        json!({"approval_id": approval_id, "decision": "allow", "grant": "turn"}),
    )
    .await;
    assert_eq!(ack["accepted"], json!(true));
    assert_eq!(ack["idempotent_replay"], json!(false));
    assert!(
        fixture
            .runtime
            .permissions
            .session_grants(fixture.session)
            .is_empty(),
        "an unknown grant writes nothing"
    );
    fixture.runtime.log.flush();
    let log = std::fs::read_to_string(fixture.runtime.log.path()).expect("the daemon log");
    let decided = log
        .lines()
        .find(|line| line.contains("approval.audit event=decided"))
        .unwrap_or_else(|| panic!("a decided line:\n{log}"));
    assert!(decided.contains("grant_rejected=turn"), "{decided}");
    assert!(
        !decided.contains("grant=unknown"),
        "the fallback token never reaches the audit: {decided}"
    );
}

#[tokio::test]
async fn g_10_a_second_answer_is_a_replay_ack_and_writes_nothing() {
    let fixture = Fixture::new(vec![]);
    let conn = accepting_conn(&fixture).await;
    let mut request = pending_request(fixture.session, fixture.agent.clone());
    request.meta = session_meta();
    let approval_id = request.approval_id;
    fixture
        .approval_hub()
        .broker()
        .register(request)
        .expect("the approval registers");

    let first = respond(
        &fixture,
        &conn,
        json!({"approval_id": approval_id, "decision": "allow", "grant": "session"}),
    )
    .await;
    assert_eq!(first["idempotent_replay"], json!(false));
    let second = respond(
        &fixture,
        &conn,
        json!({"approval_id": approval_id, "decision": "allow", "grant": "session"}),
    )
    .await;
    assert_eq!(second["accepted"], json!(true));
    assert_eq!(second["idempotent_replay"], json!(true));
    assert_eq!(
        fixture
            .runtime
            .permissions
            .session_grants(fixture.session)
            .len(),
        1,
        "the replay wrote nothing"
    );
}

// --- spec 316.2 §3.2.4: the derived listing and the revoke entry ---

use rsia_daemon::approval_grants::{GrantListScope, RevokedGrantViews, session_grant_views};
use rsia_protocol::methods::SessionGrantState;

fn record_write(service: &PermissionService, root: SessionId, at: Timestamp) -> GrantId {
    service
        .record_session_grant(
            &subject(root),
            root,
            workspace(),
            PathBuf::from("/work/a"),
            PermissionMatcher::Path {
                path: PathBuf::from("/work/a.txt"),
                access: CoreAccess::Write,
            },
            at,
            ApprovalId::new(),
        )
        .expect("the grant is recorded")
        .expect("the matcher maps")
}

#[test]
fn r_01_an_active_grant_lists_with_state_grant_id_and_source() {
    let (_dir, service) = fixture();
    let root = SessionId::new();
    let at = Timestamp::from_millis(1_000);
    let grant_id = record_write(&service, root, at);

    let views = session_grant_views(
        service.ledger(),
        service.revoked_grants(),
        &GrantListScope::Root(root),
        Timestamp::from_millis(2_000),
    );
    assert_eq!(views.len(), 1);
    let view = &views[0];
    assert_eq!(view.state, Some(SessionGrantState::Active));
    assert_eq!(view.grant_id, Some(grant_id));
    assert_eq!(view.rule_id, PermissionRuleId(grant_id.0));
    assert_eq!(view.session_id, root);
    let source = grant_of(&service, grant_id).source_approval_id;
    assert_eq!(view.source_approval_id, Some(source));
    assert_eq!(view.created_at, at);
    assert!(view.revoked_reason.is_none());
    assert!(view.revoked_at.is_none());
}

#[test]
fn r_02_a_grant_past_its_expiry_lists_as_expired() {
    let (_dir, service) = fixture();
    let root = SessionId::new();
    let ledger = GrantLedger::new(Arc::new(SecurityPublication::new()));
    let mut grant = capability_for_matcher(
        &subject(root),
        Principal::User,
        &rsia_core::permissions::SessionGrantKey {
            approval_root: root,
            workspace: workspace(),
            cwd: PathBuf::from("/work/a"),
            matcher: PermissionMatcher::Path {
                path: PathBuf::from("/work/a.txt"),
                access: CoreAccess::Write,
            },
        },
        &PermissionMatcher::Path {
            path: PathBuf::from("/work/a.txt"),
            access: CoreAccess::Write,
        },
        Timestamp::from_millis(1_000),
        ApprovalId::new(),
    )
    .expect("the matcher maps");
    grant.expires_at = Some(Timestamp::from_millis(2_000));
    ledger
        .commit_grants(std::slice::from_ref(&grant), Timestamp::from_millis(1_000))
        .expect("the grant commits");

    let before = session_grant_views(
        &ledger,
        service.revoked_grants(),
        &GrantListScope::Root(root),
        Timestamp::from_millis(1_500),
    );
    assert_eq!(before[0].state, Some(SessionGrantState::Active));
    assert_eq!(before[0].expires_at, Some(Timestamp::from_millis(2_000)));

    // The sweep has not run, so the grant is still in `active()`; the view is
    // derived from the expiry against `now` rather than from a stored state.
    let after = session_grant_views(
        &ledger,
        service.revoked_grants(),
        &GrantListScope::Root(root),
        Timestamp::from_millis(2_000),
    );
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].state, Some(SessionGrantState::Expired));
}

#[test]
fn r_03_a_revoked_grant_stays_listed_with_reason_and_time() {
    let (_dir, service) = fixture();
    let root = SessionId::new();
    let at = Timestamp::from_millis(1_000);
    let grant_id = record_write(&service, root, at);
    let before = session_grant_views(
        service.ledger(),
        service.revoked_grants(),
        &GrantListScope::Root(root),
        Timestamp::from_millis(1_500),
    );
    assert_eq!(before.len(), 1);

    assert!(service.revoke_grant(grant_id));
    let after = session_grant_views(
        service.ledger(),
        service.revoked_grants(),
        &GrantListScope::Root(root),
        Timestamp::from_millis(2_000),
    );
    assert_eq!(after.len(), 1);
    let view = &after[0];
    assert_eq!(view.state, Some(SessionGrantState::Revoked));
    assert_eq!(view.revoked_reason.as_deref(), Some("revoked_by_operator"));
    assert!(view.revoked_at.is_some());
    assert_eq!(view.matcher, before[0].matcher);
    assert_eq!(view.created_at, before[0].created_at);
    assert_eq!(view.grant_id, Some(grant_id));
}

#[test]
fn r_04_revoking_a_grant_writes_a_tombstone_and_counts_one() {
    let (_dir, service) = fixture();
    let root = SessionId::new();
    let grant_id = record_write(&service, root, Timestamp::from_millis(1_000));

    assert!(service.revoke_grant(grant_id), "the live grant revokes");
    assert!(
        !service
            .ledger()
            .active()
            .grants
            .iter()
            .any(|grant| grant.id == grant_id),
        "the grant left the active set"
    );
    let tombstone = service
        .ledger()
        .tombstone(grant_id)
        .expect("a tombstone is kept");
    assert_eq!(tombstone.reason, "revoked_by_operator");

    let unknown = GrantId::new();
    assert!(
        !service.revoke_grant(unknown),
        "an unknown grant id counts zero, not an error"
    );
    assert_eq!(service.ledger().tombstones(root).len(), 1);
}

#[tokio::test]
async fn r_06_the_existing_session_revoke_count_is_unchanged() {
    let fixture = Fixture::new(vec![]);
    let conn = accepting_conn(&fixture).await;
    let root = fixture.session;
    let grant_id = record_write(
        &fixture.runtime.permissions,
        root,
        Timestamp::from_millis(1_000),
    );
    fixture
        .runtime
        .permissions
        .add_session_memory(
            root,
            fixture.workspace.clone(),
            PathBuf::from("/work/repo"),
            rsia_core::permissions::SessionMemoryKey::ShellExact(
                rsia_core::permissions::ShellExactSessionKey::new(
                    rsia_extension::ToolId::new("shell.exec").expect("a tool id"),
                    vec!["gh".to_owned(), "api".to_owned()],
                    PathBuf::from("/work/repo"),
                    Vec::new(),
                ),
            ),
            Timestamp::from_millis(1_000),
        )
        .expect("the store has room");
    assert_eq!(fixture.runtime.permissions.session_grants(root).len(), 1);

    let router = rsia_daemon::Router::from_catalog(fixture.shared(true));
    let revoked = router
        .dispatch(
            "approval.rules.revoke",
            json!({"session": root.to_string(), "all": true}),
            &conn,
        )
        .await
        .expect("the router serves a session revoke");
    assert_eq!(
        revoked["revoked"],
        json!(2),
        "one grant and one memory entry"
    );
    assert!(fixture.runtime.permissions.session_grants(root).is_empty());
    assert!(fixture.runtime.permissions.session_memory_count(root) == 0);
    assert!(
        fixture
            .runtime
            .permissions
            .ledger()
            .tombstone(grant_id)
            .is_none()
    );

    let listed = router
        .dispatch(
            "approval.rules.list",
            json!({"session": root.to_string()}),
            &conn,
        )
        .await
        .expect("the router serves a listing");
    assert!(
        !listed["session_grants"]
            .as_array()
            .is_some_and(|grants| !grants.is_empty()),
        "the cleared root lists nothing: {listed}"
    );
}

// --- spec 316.2 C8, D11: the startup grant-migration diagnostic ---

fn service_with_log(dir: &tempfile::TempDir) -> (PermissionService, Arc<rsia_daemon::DaemonLog>) {
    let log = Arc::new(
        rsia_daemon::DaemonLog::open(&dir.path().join("logs")).expect("the daemon log opens"),
    );
    let service = PermissionService::for_test(dir.path().join("data"), dir.path().join("projects"))
        .with_log(Arc::clone(&log));
    (service, log)
}

fn add_rule(
    service: &PermissionService,
    workspace: Option<WorkspaceId>,
    effect: rsia_protocol::PermissionEffect,
    matcher: PermissionMatcher,
) {
    let scope = if workspace.is_some() {
        rsia_protocol::PermissionScope::Project
    } else {
        rsia_protocol::PermissionScope::User
    };
    let view = match &matcher {
        PermissionMatcher::Path { path, access } => rsia_protocol::PermissionMatcherView::Path {
            path: path.to_string_lossy().into_owned(),
            access: match access {
                CoreAccess::Read => WireAccess::Read,
                CoreAccess::Write => WireAccess::Write,
            },
        },
        PermissionMatcher::CommandPrefix { argv } => {
            rsia_protocol::PermissionMatcherView::CommandPrefix { argv: argv.clone() }
        }
        PermissionMatcher::Tool { tool_id } => rsia_protocol::PermissionMatcherView::Tool {
            tool_id: tool_id.to_string(),
        },
    };
    service
        .add(
            workspace,
            rsia_protocol::RulesAddParams {
                scope,
                effect,
                matcher: view,
                note: None,
                expires_at: None,
            },
        )
        .expect("the rule is stored");
}

#[test]
fn d_01_the_startup_line_counts_rules() {
    let dir = tempfile::tempdir().expect("temporary directory");
    let (service, log) = service_with_log(&dir);
    let targets = tempfile::tempdir().expect("a target directory");
    let target = targets.path().join("a.txt");
    std::fs::write(&target, "x").expect("the target file");
    add_rule(
        &service,
        None,
        rsia_protocol::PermissionEffect::Allow,
        PermissionMatcher::Path {
            path: target,
            access: CoreAccess::Write,
        },
    );
    add_rule(
        &service,
        Some(workspace()),
        rsia_protocol::PermissionEffect::Allow,
        PermissionMatcher::CommandPrefix {
            argv: vec!["cargo".to_owned(), "test".to_owned()],
        },
    );
    add_rule(
        &service,
        Some(workspace()),
        rsia_protocol::PermissionEffect::Deny,
        PermissionMatcher::Tool {
            tool_id: rsia_extension::ToolId::new("fs.write").expect("a tool id"),
        },
    );

    service.log_grant_migration();
    log.flush();
    let text = std::fs::read_to_string(log.path()).expect("the daemon log");
    let line = text
        .lines()
        .find(|line| line.contains("security.grant_migration "))
        .unwrap_or_else(|| panic!("a grant migration line:\n{text}"));
    assert!(
        line.contains("security.grant_migration rules=3 mapped=2 conservative=1 surfaces=fs,shell"),
        "{line}"
    );
    assert!(!line.contains("/work"), "no path reaches the line: {line}");
    assert!(
        !line.contains("cargo"),
        "no command reaches the line: {line}"
    );
    assert!(
        !line.contains("fs.write"),
        "no tool id reaches the line: {line}"
    );
}

#[test]
fn d_02_a_conservative_matcher_warns_once_per_category() {
    let dir = tempfile::tempdir().expect("temporary directory");
    let (service, log) = service_with_log(&dir);
    for tool in ["fs.write", "web.fetch"] {
        add_rule(
            &service,
            None,
            rsia_protocol::PermissionEffect::Deny,
            PermissionMatcher::Tool {
                tool_id: rsia_extension::ToolId::new(tool).expect("a tool id"),
            },
        );
    }
    let rules_path = dir.path().join("data").join("permissions.toml");
    let before = std::fs::read(&rules_path).expect("the rule file");

    service.log_grant_migration();
    log.flush();
    let text = std::fs::read_to_string(log.path()).expect("the daemon log");
    assert_eq!(
        text.lines()
            .filter(|line| line.contains("security.grant_migration_conservative"))
            .count(),
        1,
        "one warning per category, not per rule:\n{text}"
    );
    assert!(
        std::fs::read(&rules_path).expect("the rule file") == before,
        "the rule file bytes are unchanged"
    );
}

#[test]
fn d_03_an_empty_rule_set_still_logs_the_line() {
    let dir = tempfile::tempdir().expect("temporary directory");
    let (service, log) = service_with_log(&dir);

    service.log_grant_migration();
    log.flush();
    let text = std::fs::read_to_string(log.path()).expect("the daemon log");
    let line = text
        .lines()
        .find(|line| line.contains("security.grant_migration "))
        .unwrap_or_else(|| panic!("a grant migration line:\n{text}"));
    assert!(
        line.contains("security.grant_migration rules=0 mapped=0 conservative=0 surfaces=fs,shell"),
        "{line}"
    );
    assert!(
        !text.contains("security.grant_migration_conservative"),
        "no conservative warning without a conservative rule"
    );
}
