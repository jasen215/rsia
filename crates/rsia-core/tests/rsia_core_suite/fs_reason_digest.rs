#![allow(dead_code, unused_imports)]
//! AC-6: `reason` never reaches `request_digest` (spec 301.1 §3.2, §7).
//!
//! `request_digest` covers only the canonical `SecurityRequest` fields, and the
//! 317.1 request normalizer derives `required_effects` from `path` and the
//! access class alone. This test pins that boundary structurally: two raw fs
//! arg maps that differ only in `reason` normalize to the same request and the
//! same digest. Once the 317.1 normalizer lands in production, this file is the
//! place to point the same assertion at it.

use rsia_core::security::request_digest;
use rsia_protocol::security::{
    Action, ExecutionSurfaceId, Principal, RequestId, RequestedEffect, ResourceSelector,
    SecurityRequest, SecuritySubject, SessionBindingRef, SnapshotId,
};
use rsia_protocol::{AgentId, PathAccess, SessionId, WorkspaceId};
use serde_json::{Value, json};

const SNAPSHOT_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1A";
const REQUEST_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1B";
const AGENT_ID: &str = "dev-agent";
const SESSION_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1D";
const WORKSPACE_ID: &str = "dev-project";
const PATH: &str = "/Users/dev/project/src/lib.rs";
/// The zero placeholder `request_digest` before it is recomputed below.
const UNSET_DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// The requested effect a 317.1 normalizer derives from the raw fs args: only
/// `path` and the access class, never `reason`.
fn effect_from_args(args: &Value, access: PathAccess) -> RequestedEffect {
    RequestedEffect {
        action: Action::FsRead,
        resource: ResourceSelector::Path {
            path: args["path"].as_str().expect("a path").to_owned(),
            access,
        },
    }
}

fn request_from_args(args: &Value) -> SecurityRequest {
    let mut request = SecurityRequest {
        request_id: RequestId::parse(REQUEST_ID).unwrap(),
        subject: SecuritySubject {
            agent_id: AgentId::parse(AGENT_ID).unwrap(),
            session_id: SessionId::parse(SESSION_ID).unwrap(),
            turn_id: None,
        },
        authorizer: Principal::User,
        required_effects: vec![effect_from_args(args, PathAccess::Read)],
        execution_surface: ExecutionSurfaceId(ExecutionSurfaceId::FS.to_owned()),
        session_binding: SessionBindingRef {
            approval_root: SessionId::parse(SESSION_ID).unwrap(),
            workspace_id: WorkspaceId::parse(WORKSPACE_ID).unwrap(),
            cwd: "/Users/dev/project".to_owned(),
        },
        snapshot_id: SnapshotId::parse(SNAPSHOT_ID).unwrap(),
        request_digest: rsia_protocol::BlobRef::parse(UNSET_DIGEST).unwrap(),
    };
    request.request_digest = request_digest(&request).expect("a valid request");
    request
}

#[test]
fn an_fs_reason_does_not_change_the_request_digest() {
    let bare = json!({ "path": PATH });
    let with_reason = json!({ "path": PATH, "reason": "why" });

    let first = request_from_args(&bare);
    let second = request_from_args(&with_reason);
    assert_eq!(first.request_digest, second.request_digest);
    assert_eq!(
        first.required_effects, second.required_effects,
        "reason never enters required_effects"
    );

    let serialized = serde_json::to_string(&second).expect("a serializable request");
    assert!(
        !serialized.contains("reason"),
        "the request carries no reason field: {serialized}"
    );
}
