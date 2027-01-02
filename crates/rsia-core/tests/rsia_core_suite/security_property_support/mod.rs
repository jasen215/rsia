//! Shared fixtures for the 315.2 property tests.
//!
//! The identity pool is fixed: an id never changes a policy decision except
//! through subject binding, grant scope and the one-shot permit, so the
//! generators vary the decision-relevant dimensions instead.
#![allow(dead_code, unused_imports)]

pub mod grants;
pub mod strategies;

use rsia_protocol::security::{
    Action, GrantId, PolicyEpoch, PolicyNarrowingReason, ReadScope, RequestId, SecuritySubject,
    SessionBindingRef, SnapshotId,
};
use rsia_protocol::{
    AgentId, ApprovalId, BlobRef, PermissionRuleId, SandboxMode, SessionId, Timestamp, TurnId,
    WorkspaceId,
};

pub const SNAPSHOT_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1A";
pub const OTHER_SNAPSHOT_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1M";
pub const REQUEST_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1B";
pub const AGENT_ID: &str = "dev-agent";
pub const OTHER_AGENT_ID: &str = "other-agent";
pub const SESSION_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1D";
pub const TURN_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1E";
pub const WORKSPACE_ID: &str = "dev-project";
pub const APPROVAL_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1G";
pub const RULE_ID: &str = "prm_01JCE7Y8Z6QK4M2N8V3T5B9X1A";
/// Ascending grant ids, so `min` over a set is predictable.
pub const GRANT_IDS: &[&str] = &[
    "01JCE7Y8Z6QK4M2N8V3T5B9X1H",
    "01JCE7Y8Z6QK4M2N8V3T5B9X1J",
    "01JCE7Y8Z6QK4M2N8V3T5B9X1P",
];
pub const POLICY_DIGEST: &str = "f1fbea1fdb3ba45a765146bf85b8f7c8d5900f3c99e870b33e6679b13096d2e9";
pub const OTHER_DIGEST: &str = "d1eec1fa33eaa619e12047ff1b29405adc1d432027ef015eb9a635f29af8a1df";
pub const NOW_MS: i64 = 1_793_232_000_000;
pub const CWD: &str = "/Users/dev/project";
pub const POLICY_EPOCH: PolicyEpoch = PolicyEpoch(3);

pub fn now() -> Timestamp {
    Timestamp::from_millis(NOW_MS)
}

pub fn agent_id() -> AgentId {
    AgentId::parse(AGENT_ID).expect("fixture agent id")
}

pub fn other_agent_id() -> AgentId {
    AgentId::parse(OTHER_AGENT_ID).expect("fixture agent id")
}

pub fn session_id() -> SessionId {
    SessionId::parse(SESSION_ID).expect("fixture session id")
}

pub fn turn_id() -> TurnId {
    TurnId::parse(TURN_ID).expect("fixture turn id")
}

pub fn workspace_id() -> WorkspaceId {
    WorkspaceId::parse(WORKSPACE_ID).expect("fixture workspace id")
}

pub fn snapshot_id() -> SnapshotId {
    SnapshotId::parse(SNAPSHOT_ID).expect("fixture snapshot id")
}

pub fn other_snapshot_id() -> SnapshotId {
    SnapshotId::parse(OTHER_SNAPSHOT_ID).expect("fixture snapshot id")
}

pub fn request_id() -> RequestId {
    RequestId::parse(REQUEST_ID).expect("fixture request id")
}

pub fn approval_id() -> ApprovalId {
    ApprovalId::parse(APPROVAL_ID).expect("fixture approval id")
}

pub fn rule_id() -> PermissionRuleId {
    PermissionRuleId::parse(RULE_ID).expect("fixture rule id")
}

pub fn grant_id(raw: &str) -> GrantId {
    GrantId::parse(raw).expect("fixture grant id")
}

pub fn digest(raw: &str) -> BlobRef {
    BlobRef::parse(raw).expect("fixture digest")
}

pub fn subject() -> SecuritySubject {
    SecuritySubject {
        agent_id: agent_id(),
        session_id: session_id(),
        turn_id: None,
    }
}

pub fn session_binding() -> SessionBindingRef {
    SessionBindingRef {
        approval_root: session_id(),
        workspace_id: workspace_id(),
        cwd: CWD.to_owned(),
    }
}

/// The documented canonical path form (315.1): `/` separators, no empty or
/// `.` segment, `..` pops one segment, and a relative path is refused.
pub fn normalized(path: &str) -> Option<String> {
    let unified = path.replace('\\', "/");
    if !unified.starts_with('/') {
        return None;
    }
    let mut segments: Vec<&str> = Vec::new();
    for segment in unified.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    if segments.is_empty() {
        Some("/".to_owned())
    } else {
        Some(format!("/{}", segments.join("/")))
    }
}

/// The fixed `profile -> actions` baseline (315.2 §3.1): a read-only profile
/// excludes `FsWrite`, every other profile allows all three v1 actions.
pub fn profile_allows(profile: SandboxMode, action: Action) -> bool {
    !matches!((profile, action), (SandboxMode::ReadOnly, Action::FsWrite))
}

pub fn baseline_actions(profile: SandboxMode) -> Vec<Action> {
    [Action::FsRead, Action::FsWrite, Action::ShellExec]
        .into_iter()
        .filter(|action| profile_allows(profile, *action))
        .collect()
}

/// The narrowing-reason order of 315.2 §3.1 rule 8.
pub fn reason_rank(reason: PolicyNarrowingReason) -> u8 {
    match reason {
        PolicyNarrowingReason::Ceiling => 0,
        PolicyNarrowingReason::Origin => 1,
        PolicyNarrowingReason::ReadScopeFallback => 2,
    }
}

pub fn profile_rank(profile: SandboxMode) -> u8 {
    match profile {
        SandboxMode::ReadOnly => 0,
        SandboxMode::WorkspaceWrite => 1,
        SandboxMode::DangerFullAccess => 2,
    }
}

/// Whether `left` is a wider read scope than `right`.
pub fn wider_read_scope(left: ReadScope, right: ReadScope) -> bool {
    left == ReadScope::FullDisk && right == ReadScope::Scoped
}
