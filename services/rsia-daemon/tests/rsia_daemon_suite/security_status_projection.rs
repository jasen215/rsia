//! `security.status` projects the published security snapshot, epoch,
//! evaluator version, and diagnostics (spec 315.5 §3.1).

#![cfg(unix)]
// The shared fixture module is used only partly by this target.
#![allow(dead_code)]

use crate::support;

use std::sync::Arc;

use rsia_core::security::{
    CompiledPolicy, EVALUATOR_VERSION, PolicyPublication, PolicyPublish, SecurityPublication,
};
use rsia_daemon::{ConnectionContext, DaemonShared};
use rsia_protocol::security::{
    Action, CapabilityGrant, EffectiveSecurityPolicy, ExecutionSurfaceId, GrantConstraints,
    GrantId, GrantScope, PolicyEpoch, PolicyIntent, PolicyNarrowingReason, ReadScope,
    ResourcePolicy, ResourceSelector, SecuritySubject, SourceTrust,
};
use rsia_protocol::{
    AgentId, ApprovalId, ApprovalPolicy, BlobRef, PathAccess, RootMode, SandboxMode, SessionId,
    Timestamp, WorkspaceId, WorkspaceRootView, WorkspaceTrust,
};
use serde_json::{Value, json};
use support::method_fixture::Fixture;

const T0: i64 = 1_793_232_000_000;
const T1: i64 = T0 + 60_000;

fn subject(fixture: &Fixture) -> SecuritySubject {
    subject_for(&fixture.agent, fixture.session)
}

fn subject_for(agent: &AgentId, session: SessionId) -> SecuritySubject {
    SecuritySubject {
        agent_id: agent.clone(),
        session_id: session,
        turn_id: None,
    }
}

fn log_text(fixture: &Fixture) -> String {
    fixture.runtime.log.flush();
    std::fs::read_to_string(fixture.runtime.log.path()).expect("the daemon log")
}

fn active_policy() -> EffectiveSecurityPolicy {
    EffectiveSecurityPolicy {
        profile: SandboxMode::WorkspaceWrite,
        source: SourceTrust::LocalInteractive,
        trust: WorkspaceTrust::Untrusted,
        read_scope: ReadScope::FullDisk,
        actions: vec![Action::FsRead, Action::FsWrite, Action::ShellExec],
        resources: ResourcePolicy {
            workspace_roots: vec![
                WorkspaceRootView {
                    path: "/Users/dev/project".to_owned(),
                    mode: RootMode::Rw,
                    primary: true,
                },
                WorkspaceRootView {
                    path: "/Users/dev/project-ro".to_owned(),
                    mode: RootMode::Ro,
                    primary: false,
                },
            ],
            denied_paths: vec![
                "/Users/dev/project/.env".to_owned(),
                "/Users/dev/project/.git/objects".to_owned(),
            ],
        },
        approval: ApprovalPolicy::Ask,
    }
}

fn requested() -> PolicyIntent {
    PolicyIntent {
        profile: SandboxMode::DangerFullAccess,
        read_scope: ReadScope::FullDisk,
        approval: ApprovalPolicy::Ask,
    }
}

fn publication(
    workspace_id: &WorkspaceId,
    subject: SecuritySubject,
    reasons: &[PolicyNarrowingReason],
) -> PolicyPublication {
    PolicyPublication {
        subject,
        workspace_id: workspace_id.clone(),
        requested: requested(),
        compiled: CompiledPolicy {
            effective: active_policy(),
            narrowed_reasons: reasons.to_vec(),
        },
        ceiling_profile: SandboxMode::DangerFullAccess,
        rule_set_digest: BlobRef::parse(&"b".repeat(64)).expect("a valid blob ref"),
        now: Timestamp::from_millis(T0),
    }
}

fn publish(
    publication_store: &SecurityPublication,
    workspace_id: &WorkspaceId,
    subject: SecuritySubject,
    reasons: &[PolicyNarrowingReason],
) -> PolicyPublish {
    publication_store
        .publish_policy(PolicyEpoch(0), &publication(workspace_id, subject, reasons))
        .expect("publish succeeds")
}

fn invalid_grant(fixture: &Fixture) -> CapabilityGrant {
    CapabilityGrant {
        id: GrantId::new(),
        subject: subject(fixture),
        authorizer: rsia_protocol::security::Principal::User,
        action: Action::FsRead,
        resource: ResourceSelector::Path {
            path: "/Users/dev/project/src/lib.rs".to_owned(),
            access: PathAccess::Read,
        },
        execution_surface: ExecutionSurfaceId(ExecutionSurfaceId::FS.to_owned()),
        constraints: GrantConstraints {
            cwd: "relative/cwd".to_owned(),
            path_access: Some(PathAccess::Read),
            command_prefix: None,
            exact_args_digest: None,
        },
        scope: GrantScope::Session {
            approval_root: fixture.session,
            workspace_id: fixture.workspace.clone(),
        },
        source_approval_id: ApprovalId::new(),
        created_at: Timestamp::from_millis(T0),
        expires_at: None,
    }
}

async fn status(shared: &Arc<DaemonShared>, params: Value, conn: &ConnectionContext) -> Value {
    rsia_daemon::Router::from_catalog(Arc::clone(shared))
        .dispatch("security.status", params, conn)
        .await
        .expect("security.status")
}

#[tokio::test]
async fn security_status_omits_policy_and_reports_epoch_zero_before_any_publication() {
    let fixture = Fixture::new(vec![]);
    let shared = fixture.shared(false);
    let value = status(&shared, json!({}), &fixture.conn()).await;
    assert!(value.get("policy").is_none(), "{value}");
    assert_eq!(value["policy_epoch"], json!(0), "{value}");
    assert_eq!(value["evaluator_version"], json!(EVALUATOR_VERSION.0));
    assert!(value.get("policy_integrity").is_none(), "{value}");
    assert!(value.get("surfaces").is_some(), "{value}");
    assert_eq!(
        value["surfaces"].as_array().expect("surfaces array").len(),
        15,
        "{value}"
    );
    assert!(value.get("posture").is_none(), "{value}");
    assert!(
        !log_text(&fixture).contains("policy projection omitted"),
        "a policy that is not published yet is a quiet steady state"
    );
}

#[tokio::test]
async fn security_status_projects_the_published_snapshot_for_the_attached_session() {
    let fixture = Fixture::new(vec![]);
    let shared = fixture.shared(false);
    let published = publish(
        &shared.security_publication,
        &fixture.workspace,
        subject(&fixture),
        &[
            PolicyNarrowingReason::Ceiling,
            PolicyNarrowingReason::Origin,
        ],
    );
    assert_eq!(
        published,
        PolicyPublish::Published {
            epoch: PolicyEpoch(1)
        }
    );
    let conn = fixture.conn();
    let value = status(&shared, json!({}), &conn).await;

    let materialized = shared
        .security_publication
        .snapshot_for(&subject(&fixture), Timestamp::from_millis(T1))
        .expect("snapshot materializes");
    assert_eq!(
        value["policy"]["snapshot"],
        serde_json::to_value(&*materialized.snapshot).unwrap(),
        "{value}"
    );
    assert_eq!(
        value["policy"]["snapshot"]["subject"],
        json!({
            "agent_id": fixture.agent.to_string(),
            "session_id": fixture.session.to_string(),
            "turn_id": null,
        })
    );
    assert_eq!(
        value["policy"]["snapshot"]["requested_policy"]["profile"],
        "danger_full_access"
    );
    assert_eq!(
        value["policy"]["snapshot"]["active_policy"],
        serde_json::to_value(active_policy()).unwrap()
    );
    assert_eq!(
        value["policy"]["narrowed_reasons"],
        json!(["ceiling", "origin"])
    );
    assert_eq!(value["policy_epoch"], json!(1));
    assert_eq!(
        value["policy_epoch"],
        value["policy"]["snapshot"]["policy_epoch"]
    );
    assert_eq!(value["evaluator_version"], json!(EVALUATOR_VERSION.0));
    assert_eq!(
        value["evaluator_version"],
        value["policy"]["snapshot"]["evaluator_version"]
    );
    let frozen_at = value["policy"]["snapshot"]["frozen_at"]
        .as_i64()
        .expect("frozen_at is a number");
    assert!(frozen_at > 0, "{value}");

    let again = status(&shared, json!({}), &conn).await;
    assert_eq!(
        again["policy"]["snapshot"]["snapshot_id"],
        value["policy"]["snapshot"]["snapshot_id"]
    );
    assert_eq!(again["policy"]["snapshot"]["frozen_at"], json!(frozen_at));
}

#[tokio::test]
async fn security_status_projects_an_explicit_session_id_over_the_active_session() {
    let fixture = Fixture::new(vec![]);
    let other = fixture.add_session();
    let shared = fixture.shared(false);
    publish(
        &shared.security_publication,
        &fixture.workspace,
        subject_for(&fixture.agent, other),
        &[PolicyNarrowingReason::Origin],
    );
    let conn = fixture.conn();

    let explicit = status(&shared, json!({"session_id": other.to_string()}), &conn).await;
    assert_eq!(
        explicit["policy"]["snapshot"]["subject"]["session_id"],
        json!(other.to_string())
    );
    assert_eq!(explicit["policy"]["narrowed_reasons"], json!(["origin"]));

    let attached = status(&shared, json!({}), &conn).await;
    assert!(attached.get("policy").is_none(), "{attached}");
    assert_eq!(attached["policy_epoch"], json!(1));
}

#[tokio::test]
async fn security_status_omits_policy_for_an_unknown_or_unbound_session() {
    let fixture = Fixture::new(vec![]);
    let shared = fixture.shared(false);
    publish(
        &shared.security_publication,
        &fixture.workspace,
        subject(&fixture),
        &[],
    );

    let unknown = status(
        &shared,
        json!({"session_id": SessionId::new().to_string()}),
        &fixture.conn(),
    )
    .await;
    assert!(unknown.get("policy").is_none(), "{unknown}");
    assert_eq!(unknown["policy_epoch"], json!(1));

    let unbound = status(&shared, json!({}), &fixture.conn_unattached()).await;
    assert!(unbound.get("policy").is_none(), "{unbound}");

    let no_registry = fixture.shared_without_registry(false);
    let missing = status(
        &no_registry,
        json!({"session_id": fixture.session.to_string()}),
        &fixture.conn_unattached(),
    )
    .await;
    assert!(missing.get("policy").is_none(), "{missing}");
}

#[tokio::test]
async fn policy_projection_does_not_create_or_overwrite_posture() {
    let fixture = Fixture::new(vec![]);
    let shared = fixture.shared(false);
    let conn = fixture.conn();

    let before = status(&shared, json!({}), &conn).await;
    assert!(before.get("policy").is_none(), "{before}");
    publish(
        &shared.security_publication,
        &fixture.workspace,
        subject(&fixture),
        &[PolicyNarrowingReason::Origin],
    );
    let after = status(&shared, json!({}), &conn).await;
    assert!(after.get("policy").is_some(), "{after}");
    assert!(after.get("posture").is_none(), "{after}");
    assert_eq!(before.get("sandbox"), after.get("sandbox"));
    assert_eq!(before.get("permissions"), after.get("permissions"));
}

#[tokio::test]
async fn reading_security_status_does_not_advance_the_epoch_or_mint_a_new_snapshot() {
    let fixture = Fixture::new(vec![]);
    let shared = fixture.shared(false);
    publish(
        &shared.security_publication,
        &fixture.workspace,
        subject(&fixture),
        &[],
    );
    let conn = fixture.conn();

    let first = status(&shared, json!({}), &conn).await;
    let second = status(
        &shared,
        json!({"session_id": fixture.session.to_string()}),
        &conn,
    )
    .await;
    assert_eq!(first["policy_epoch"], json!(1));
    assert_eq!(second["policy_epoch"], json!(1));
    assert_eq!(
        second["policy"]["snapshot"]["snapshot_id"],
        first["policy"]["snapshot"]["snapshot_id"]
    );
    assert_eq!(shared.security_publication.epoch(), PolicyEpoch(1));
    assert_eq!(
        shared.security_publication.grant_snapshot().policy_epoch,
        PolicyEpoch(1)
    );
}

#[tokio::test]
async fn security_status_omits_policy_and_logs_when_snapshot_for_fails_closed() {
    let fixture = Fixture::new(vec![]);
    let shared = fixture.shared(false);
    publish(
        &shared.security_publication,
        &fixture.workspace,
        subject(&fixture),
        &[],
    );
    let grant = invalid_grant(&fixture);
    shared
        .security_publication
        .commit_grants(|draft| {
            draft.push(grant.clone());
            Ok::<(), ()>(())
        })
        .expect("commit succeeds");
    assert_eq!(shared.security_publication.epoch(), PolicyEpoch(2));

    let conn = fixture.conn();
    let failed = status(
        &shared,
        json!({"session_id": fixture.session.to_string()}),
        &conn,
    )
    .await;
    assert!(failed.get("policy").is_none(), "{failed}");
    assert_eq!(failed["policy_epoch"], json!(2));
    assert_eq!(failed["evaluator_version"], json!(EVALUATOR_VERSION.0));
    assert!(
        log_text(&fixture).contains("security.status policy projection omitted"),
        "the omitted projection is logged"
    );

    shared
        .security_publication
        .commit_grants(|draft| {
            draft.clear();
            Ok::<(), ()>(())
        })
        .expect("cleanup commit succeeds");
    assert_eq!(shared.security_publication.epoch(), PolicyEpoch(3));

    let recovered = status(
        &shared,
        json!({"session_id": fixture.session.to_string()}),
        &conn,
    )
    .await;
    assert_eq!(recovered["policy_epoch"], json!(3));
    assert_eq!(recovered["policy"]["snapshot"]["policy_epoch"], json!(3));
}

#[test]
fn estop_status_view_omits_the_projection_fields() {
    let fixture = Fixture::new(vec![]);
    let shared = fixture.shared(false);
    let view = shared.estop.snapshot().state.status_view();
    assert_eq!(view.policy, None);
    assert_eq!(view.policy_epoch, None);
    assert_eq!(view.evaluator_version, None);
    assert_eq!(view.policy_integrity, None);
    assert_eq!(view.surfaces, None);
}

#[tokio::test]
async fn surfaces_are_reported_with_an_active_policy_and_an_unavailable_shell() {
    let fixture = Fixture::new(vec![]);
    let shared = fixture.shared(false);
    publish(
        &shared.security_publication,
        &fixture.workspace,
        subject(&fixture),
        &[PolicyNarrowingReason::Ceiling],
    );
    let value = status(&shared, json!({}), &fixture.conn()).await;
    assert_eq!(
        value["policy"]["snapshot"]["active_policy"]["profile"], "workspace_write",
        "{value}"
    );
    let surfaces = value["surfaces"].as_array().expect("surfaces array");
    assert_eq!(surfaces.len(), 15);
    let shell = surfaces
        .iter()
        .find(|row| row["id"] == "shell")
        .expect("shell row");
    assert_eq!(shell["availability"], "unavailable", "{value}");
    assert_eq!(shell["guarantee"]["level"], "declared", "{value}");
    assert!(
        shell["guarantee"]["limitation"].is_string(),
        "an unavailable shell must disclose its limitation: {value}"
    );
}
