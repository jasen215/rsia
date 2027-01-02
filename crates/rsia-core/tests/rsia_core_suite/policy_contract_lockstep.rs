//! Field-set lockstep between `CapabilityGrant` and `CanonicalGrant`
//! (spec 315.1 X-01, 316.1 §3.1).
//!
//! The digest form drops exactly the audit fields and the subject; any new
//! `CapabilityGrant` field must land here and in `CanonicalGrant` in the same
//! change, and bump `EVALUATOR_VERSION`.

use std::collections::BTreeSet;

use rsia_core::security::{CanonicalGrant, canonical_grant};
use rsia_protocol::security::{
    Action, CapabilityGrant, ExecutionSurfaceId, GrantConstraints, GrantId, GrantScope, Principal,
    ResourceSelector, SecuritySubject,
};
use rsia_protocol::{
    AgentId, ApprovalId, BlobRef, PathAccess, SessionId, Timestamp, TurnId, WorkspaceId,
};
use serde_json::Value;

const REQUEST_DIGEST: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const AGENT_ID: &str = "dev-agent";
const SESSION_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1D";
const TURN_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1E";
const WORKSPACE_ID: &str = "dev-project";
const APPROVAL_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1G";
const GRANT_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1H";

fn grant() -> CapabilityGrant {
    CapabilityGrant {
        id: GrantId::parse(GRANT_ID).expect("fixture grant id"),
        subject: SecuritySubject {
            agent_id: AgentId::parse(AGENT_ID).expect("fixture agent id"),
            session_id: SessionId::parse(SESSION_ID).expect("fixture session id"),
            turn_id: Some(TurnId::parse(TURN_ID).expect("fixture turn id")),
        },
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
            exact_args_digest: Some(BlobRef::parse(REQUEST_DIGEST).expect("fixture digest")),
        },
        scope: GrantScope::Session {
            approval_root: SessionId::parse(SESSION_ID).expect("fixture session id"),
            workspace_id: WorkspaceId::parse(WORKSPACE_ID).expect("fixture workspace id"),
        },
        source_approval_id: ApprovalId::parse(APPROVAL_ID).expect("fixture approval id"),
        created_at: Timestamp::from_millis(1_793_232_000_000),
        expires_at: None,
    }
}

fn keys(value: &Value) -> BTreeSet<String> {
    value.as_object().expect("object").keys().cloned().collect()
}

#[test]
fn canonical_grant_field_set_matches_capability_grant_minus_audit_and_subject() {
    let grant = grant();
    // Exhaustive destructure: a new `CapabilityGrant` field stops this file
    // from compiling until it is mapped into `CanonicalGrant` as well.
    let CapabilityGrant {
        id,
        subject: _,
        authorizer,
        action,
        resource,
        execution_surface,
        constraints,
        scope,
        source_approval_id: _,
        created_at: _,
        expires_at,
    } = grant.clone();
    let mapped = CanonicalGrant {
        id,
        authorizer,
        action,
        resource,
        execution_surface,
        constraints,
        scope,
        expires_at,
    };
    assert_eq!(mapped, canonical_grant(&grant));

    let grant_keys = keys(&serde_json::to_value(&grant).expect("grant json"));
    let canonical_keys = keys(&serde_json::to_value(&mapped).expect("canonical json"));
    let dropped: BTreeSet<String> = grant_keys.difference(&canonical_keys).cloned().collect();
    assert_eq!(
        dropped,
        BTreeSet::from([
            "created_at".to_owned(),
            "source_approval_id".to_owned(),
            "subject".to_owned(),
        ]),
        "the digest form drops exactly the audit fields and the subject"
    );
    assert_eq!(
        canonical_keys,
        BTreeSet::from([
            "id".to_owned(),
            "authorizer".to_owned(),
            "action".to_owned(),
            "resource".to_owned(),
            "execution_surface".to_owned(),
            "constraints".to_owned(),
            "scope".to_owned(),
            "expires_at".to_owned(),
        ]),
        "the v1 digest form has exactly eight fields"
    );
    assert_eq!(
        keys(&serde_json::to_value(&grant.constraints).expect("constraints json")),
        BTreeSet::from([
            "cwd".to_owned(),
            "path_access".to_owned(),
            "command_prefix".to_owned(),
            "exact_args_digest".to_owned(),
        ])
    );
}
