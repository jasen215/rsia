//! Grant contract serde and golden tests (spec 316.1 §3.1, AC-1).
//!
//! `CapabilityGrant`/`GrantConstraints`/`GrantScope`/`GrantSnapshot`/
//! `OneShotPermit`/`PermitState` were mirrored by 315.1; this file freezes
//! their wire shape and the `ApprovalPrompt` domain projection 316.1 owns.

use std::fmt::Debug;

use rsia_protocol::security::{
    Action, ApprovalPrompt, CapabilityGrant, ExecutionSurfaceId, GrantConstraints, GrantId,
    GrantScope, GrantSnapshot, OneShotPermit, PermitState, PolicyEpoch, Principal, RequestId,
    RequestedEffect, ResourceSelector, SecuritySubject, SnapshotId,
};
use rsia_protocol::{
    AgentId, ApprovalDisplayView, ApprovalId, BlobRef, PathAccess, SessionId, Timestamp, TurnId,
    WorkspaceId,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

const SNAPSHOT_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1A";
const REQUEST_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1B";
const AGENT_ID: &str = "dev-agent";
const SESSION_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1D";
const TURN_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1E";
const WORKSPACE_ID: &str = "dev-project";
const APPROVAL_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1G";
const GRANT_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1H";
const REQUEST_DIGEST: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const POLICY_DIGEST: &str = "f1fbea1fdb3ba45a765146bf85b8f7c8d5900f3c99e870b33e6679b13096d2e9";
const TIMESTAMP_MS: i64 = 1_793_232_000_000;

const PROMPT_GOLDEN: &str = include_str!("../contract/security/approval_prompt.json");

fn agent_id() -> AgentId {
    AgentId::parse(AGENT_ID).expect("fixture agent id")
}

fn session_id() -> SessionId {
    SessionId::parse(SESSION_ID).expect("fixture session id")
}

fn turn_id() -> TurnId {
    TurnId::parse(TURN_ID).expect("fixture turn id")
}

fn workspace_id() -> WorkspaceId {
    WorkspaceId::parse(WORKSPACE_ID).expect("fixture workspace id")
}

fn approval_id() -> ApprovalId {
    ApprovalId::parse(APPROVAL_ID).expect("fixture approval id")
}

fn grant_id() -> GrantId {
    GrantId::parse(GRANT_ID).expect("fixture grant id")
}

fn snapshot_id() -> SnapshotId {
    SnapshotId::parse(SNAPSHOT_ID).expect("fixture snapshot id")
}

fn security_request_id() -> RequestId {
    RequestId::parse(REQUEST_ID).expect("fixture request id")
}

fn digest(hex: &str) -> BlobRef {
    BlobRef::parse(hex).expect("fixture digest")
}

fn timestamp() -> Timestamp {
    Timestamp::from_millis(TIMESTAMP_MS)
}

fn subject(turn: Option<TurnId>) -> SecuritySubject {
    SecuritySubject {
        agent_id: agent_id(),
        session_id: session_id(),
        turn_id: turn,
    }
}

fn path_effect() -> RequestedEffect {
    RequestedEffect {
        action: Action::FsRead,
        resource: ResourceSelector::Path {
            path: "/Users/dev/project/src/lib.rs".to_owned(),
            access: PathAccess::Read,
        },
    }
}

fn session_grant() -> CapabilityGrant {
    CapabilityGrant {
        id: grant_id(),
        subject: subject(None),
        authorizer: Principal::User,
        action: Action::FsRead,
        resource: ResourceSelector::Path {
            path: "/Users/dev/project/src".to_owned(),
            access: PathAccess::Read,
        },
        execution_surface: ExecutionSurfaceId(ExecutionSurfaceId::FS.to_owned()),
        constraints: GrantConstraints {
            cwd: "/Users/dev/project".to_owned(),
            path_access: Some(PathAccess::Read),
            command_prefix: None,
            exact_args_digest: None,
        },
        scope: GrantScope::Session {
            approval_root: session_id(),
            workspace_id: workspace_id(),
        },
        source_approval_id: approval_id(),
        created_at: timestamp(),
        expires_at: None,
    }
}

fn turn_grant() -> CapabilityGrant {
    CapabilityGrant {
        id: grant_id(),
        subject: subject(Some(turn_id())),
        authorizer: Principal::User,
        action: Action::ShellExec,
        resource: ResourceSelector::Command {
            argv: vec!["cargo".to_owned(), "test".to_owned()],
        },
        execution_surface: ExecutionSurfaceId(ExecutionSurfaceId::SHELL.to_owned()),
        constraints: GrantConstraints {
            cwd: "/Users/dev/project".to_owned(),
            path_access: None,
            command_prefix: Some(vec!["cargo".to_owned(), "test".to_owned()]),
            exact_args_digest: None,
        },
        scope: GrantScope::Turn {
            turn_id: turn_id(),
            workspace_id: workspace_id(),
        },
        source_approval_id: approval_id(),
        created_at: timestamp(),
        expires_at: Some(Timestamp::from_millis(TIMESTAMP_MS + 60_000)),
    }
}

fn prompt() -> ApprovalPrompt {
    ApprovalPrompt {
        request_id: security_request_id(),
        request_digest: digest(REQUEST_DIGEST),
        snapshot_id: snapshot_id(),
        policy_epoch: PolicyEpoch(7),
        surface: ExecutionSurfaceId(ExecutionSurfaceId::FS.to_owned()),
        bundle: vec![path_effect()],
        display_data: Some(ApprovalDisplayView {
            action: rsia_protocol::ApprovalAction::ReadFile,
            target: "/Users/dev/project/src/lib.rs".to_owned(),
        }),
        deadline: Some(Timestamp::from_millis(TIMESTAMP_MS + 60_000)),
    }
}

fn round_trip<T>(value: &T)
where
    T: Serialize + DeserializeOwned + PartialEq + Debug,
{
    let encoded = serde_json::to_value(value).expect("serialize");
    let decoded: T = serde_json::from_value(encoded).expect("deserialize");
    assert_eq!(&decoded, value);
}

#[test]
fn contract_grant_serde_round_trips() {
    round_trip(&session_grant());
    round_trip(&turn_grant());
    round_trip(&GrantConstraints {
        cwd: "/Users/dev/project".to_owned(),
        path_access: None,
        command_prefix: None,
        exact_args_digest: Some(digest(REQUEST_DIGEST)),
    });
    round_trip(&GrantSnapshot {
        policy_epoch: PolicyEpoch(7),
        grants: vec![session_grant(), turn_grant()],
    });
    for state in [
        PermitState::Issued,
        PermitState::Consumed,
        PermitState::Revoked,
        PermitState::Expired,
    ] {
        round_trip(&state);
    }
    round_trip(&OneShotPermit {
        approval_id: approval_id(),
        request_id: security_request_id(),
        request_digest: digest(REQUEST_DIGEST),
        policy_digest: digest(POLICY_DIGEST),
        snapshot_id: snapshot_id(),
        expires_at: timestamp(),
        state: PermitState::Issued,
    });
    round_trip(&prompt());
}

#[test]
fn contract_grant_scope_is_snake_case_struct_variant() {
    let turn = serde_json::to_value(turn_grant().scope).expect("serialize scope");
    assert_eq!(
        turn,
        json!({
            "turn": {"turn_id": TURN_ID, "workspace_id": WORKSPACE_ID}
        })
    );
    let session = serde_json::to_value(session_grant().scope).expect("serialize scope");
    assert_eq!(
        session,
        json!({
            "session": {"approval_root": SESSION_ID, "workspace_id": WORKSPACE_ID}
        })
    );
}

#[test]
fn contract_grant_constraints_encodes_none_as_null() {
    let constraints = GrantConstraints {
        cwd: "/Users/dev/project".to_owned(),
        path_access: None,
        command_prefix: None,
        exact_args_digest: None,
    };
    assert_eq!(
        serde_json::to_value(&constraints).expect("serialize constraints"),
        json!({
            "cwd": "/Users/dev/project",
            "path_access": null,
            "command_prefix": null,
            "exact_args_digest": null,
        })
    );
}

#[test]
fn contract_approval_prompt_golden() {
    let expected: Value = serde_json::from_str(PROMPT_GOLDEN).expect("golden is JSON");
    let value = serde_json::to_value(prompt()).expect("serialize prompt");
    assert_eq!(value, expected);
    round_trip(&prompt());

    // The two optional fields are omitted, never `null`, when absent.
    let mut bare = prompt();
    bare.display_data = None;
    bare.deadline = None;
    let bare_value = serde_json::to_value(&bare).expect("serialize bare prompt");
    let object = bare_value.as_object().expect("prompt object");
    assert!(!object.contains_key("display_data"));
    assert!(!object.contains_key("deadline"));
    round_trip(&bare);
}

#[test]
fn contract_capability_grant_rejects_unknown_fields() {
    let base = serde_json::to_value(session_grant()).expect("serialize grant");
    for key in ["audience", "parent_grant", "delegable"] {
        let mut value = base.clone();
        value[key] = json!(null);
        assert!(
            serde_json::from_value::<CapabilityGrant>(value).is_err(),
            "{key} must be refused: v1 has no delegation or audience dimension"
        );
    }
    for key in ["sensitive_excludes", "reusable"] {
        let mut value = base.clone();
        value["constraints"][key] = json!([]);
        assert!(
            serde_json::from_value::<CapabilityGrant>(value).is_err(),
            "constraints.{key} must be refused"
        );
    }
}

#[test]
fn contract_permit_state_denies_unknown_variant() {
    for raw in ["\"expired_soft\"", "\"revoked_soft\"", "1", "null"] {
        assert!(
            serde_json::from_str::<PermitState>(raw).is_err(),
            "{raw} must not decode into PermitState"
        );
    }
    assert_eq!(
        serde_json::to_value(PermitState::Consumed).expect("serialize state"),
        json!("consumed")
    );
}

#[test]
fn contract_grant_scope_denies_unknown_variant() {
    let value = json!({"persistent": {"workspace_id": WORKSPACE_ID}});
    assert!(serde_json::from_value::<GrantScope>(value).is_err());
}
