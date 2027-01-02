//! Shared fixtures for the 315.3 snapshot publication tests.
#![allow(dead_code, unused_imports)]

use rsia_core::security::{
    CanonicalGrant, CanonicalPolicyInput, CompiledPolicy, EVALUATOR_VERSION, PolicyPublication,
    PolicyPublish, PolicyPublishError, PublishedSnapshot, SecurityPublication, SnapshotError,
    canonical_grant, policy_digest,
};
use rsia_protocol::security::{
    Action, CapabilityGrant, EffectiveSecurityPolicy, ExecutionSurfaceId, GrantConstraints,
    GrantId, GrantScope, PolicyDigest, PolicyEpoch, PolicyIntent, PolicyNarrowingReason, Principal,
    ReadScope, ResourcePolicy, ResourceSelector, SecuritySubject, SourceTrust,
};
use rsia_protocol::{
    AgentId, ApprovalId, ApprovalPolicy, BlobRef, PathAccess, RootMode, SandboxMode, SessionId,
    Timestamp, TurnId, WorkspaceId, WorkspaceRootView, WorkspaceTrust,
};

pub const REQUEST_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1B";
pub const AGENT_ID: &str = "dev-agent";
pub const OTHER_AGENT_ID: &str = "other-agent";
pub const SESSION_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1D";
pub const SESSION_B_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1J";
pub const TURN_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1E";
pub const WORKSPACE_ID: &str = "dev-project";
pub const OTHER_WORKSPACE_ID: &str = "dev-project-b";
pub const APPROVAL_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1G";
pub const GRANT_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1H";
pub const GRANT_ID_B: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1K";
pub const CWD: &str = "/Users/dev/project";
pub const T0_MS: i64 = 1_793_232_000_000;
pub const T1_MS: i64 = T0_MS + 60_000;
pub const T2_MS: i64 = T0_MS + 120_000;

/// Crockford Base32 alphabet without the ambiguous letters.
const ULID_DIGITS: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

pub fn timestamp(ms: i64) -> Timestamp {
    Timestamp::from_millis(ms)
}

pub fn subject(agent: &str, session: &str) -> SecuritySubject {
    SecuritySubject {
        agent_id: AgentId::parse(agent).unwrap(),
        session_id: SessionId::parse(session).unwrap(),
        turn_id: None,
    }
}

pub fn subject_a() -> SecuritySubject {
    subject(AGENT_ID, SESSION_ID)
}

pub fn subject_b() -> SecuritySubject {
    subject(OTHER_AGENT_ID, SESSION_B_ID)
}

pub fn turn_id() -> TurnId {
    TurnId::parse(TURN_ID).unwrap()
}

pub fn workspace_id(workspace: &str) -> WorkspaceId {
    WorkspaceId::parse(workspace).unwrap()
}

/// One ULID that differs per `index` (`0..=25`), valid Crockford Base32.
pub fn grant_id(index: usize) -> GrantId {
    let digit = ULID_DIGITS[index % ULID_DIGITS.len()] as char;
    GrantId::parse(&format!("01JCE7Y8Z6QK4M2N8V3T5B9X1{digit}")).unwrap()
}

pub fn requested_intent() -> PolicyIntent {
    PolicyIntent {
        profile: SandboxMode::DangerFullAccess,
        read_scope: ReadScope::FullDisk,
        approval: ApprovalPolicy::Ask,
    }
}

pub fn active_policy() -> EffectiveSecurityPolicy {
    active_policy_with(ApprovalPolicy::Ask)
}

pub fn active_policy_always() -> EffectiveSecurityPolicy {
    active_policy_with(ApprovalPolicy::Always)
}

pub fn active_policy_never() -> EffectiveSecurityPolicy {
    active_policy_with(ApprovalPolicy::Never)
}

pub fn active_policy_with(approval: ApprovalPolicy) -> EffectiveSecurityPolicy {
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
        approval,
    }
}

pub fn policy_publication(
    subject: &SecuritySubject,
    workspace: &str,
    active: EffectiveSecurityPolicy,
    reasons: Vec<PolicyNarrowingReason>,
    now_ms: i64,
) -> PolicyPublication {
    PolicyPublication {
        subject: subject.clone(),
        workspace_id: workspace_id(workspace),
        requested: requested_intent(),
        compiled: CompiledPolicy {
            effective: active,
            narrowed_reasons: reasons,
        },
        ceiling_profile: CEILING_PROFILE,
        rule_set_digest: rule_set_digest_fixture(),
        now: timestamp(now_ms),
    }
}

/// The L0 ceiling the fixture compiles against.
pub const CEILING_PROFILE: SandboxMode = SandboxMode::DangerFullAccess;

/// A fixed L2 rule-set digest for fixtures; `publish_policy` only carries it
/// into `policy_digest`, so its value never has to match a real rule set.
pub fn rule_set_digest_fixture() -> BlobRef {
    BlobRef::parse(&"b".repeat(64)).unwrap()
}

pub fn expect_published(
    result: Result<PolicyPublish, PolicyPublishError>,
    epoch: u64,
) -> PolicyEpoch {
    assert_eq!(
        result,
        Ok(PolicyPublish::Published {
            epoch: PolicyEpoch(epoch)
        })
    );
    PolicyEpoch(epoch)
}

/// Publish `request` as the successor of `expected` and assert the exact
/// successor epoch.
pub fn publish_ok(
    publication: &SecurityPublication,
    expected: u64,
    request: &PolicyPublication,
) -> PolicyEpoch {
    expect_published(
        publication.publish_policy(PolicyEpoch(expected), request),
        expected + 1,
    )
}

/// Publish `subject_a`'s base policy at epoch 0 and assert epoch 1.
pub fn publish_initial(publication: &SecurityPublication) {
    publish_ok(
        publication,
        0,
        &policy_publication(
            &subject_a(),
            WORKSPACE_ID,
            active_policy(),
            Vec::new(),
            T0_MS,
        ),
    );
}

pub fn expect_snapshot(result: Result<PublishedSnapshot, SnapshotError>) -> PublishedSnapshot {
    match result {
        Ok(read) => read,
        Err(error) => panic!("expected a snapshot, got {error:?}"),
    }
}

fn base_grant(id: &str, subject: &SecuritySubject, scope: GrantScope) -> CapabilityGrant {
    CapabilityGrant {
        id: GrantId::parse(id).unwrap(),
        subject: subject.clone(),
        authorizer: Principal::User,
        action: Action::FsRead,
        resource: ResourceSelector::Path {
            path: "/Users/dev/project/src/lib.rs".to_owned(),
            access: PathAccess::Read,
        },
        execution_surface: ExecutionSurfaceId(ExecutionSurfaceId::FS.to_owned()),
        constraints: GrantConstraints {
            cwd: CWD.to_owned(),
            path_access: Some(PathAccess::Read),
            command_prefix: None,
            exact_args_digest: None,
        },
        scope,
        source_approval_id: ApprovalId::parse(APPROVAL_ID).unwrap(),
        created_at: timestamp(T0_MS),
        expires_at: None,
    }
}

pub fn session_scope(workspace: &str) -> GrantScope {
    GrantScope::Session {
        approval_root: SessionId::parse(SESSION_ID).unwrap(),
        workspace_id: workspace_id(workspace),
    }
}

pub fn turn_scope(workspace: &str, turn: &str) -> GrantScope {
    GrantScope::Turn {
        turn_id: TurnId::parse(turn).unwrap(),
        workspace_id: workspace_id(workspace),
    }
}

/// A `GrantScope::Session` read grant bound to `subject` and `workspace`.
pub fn session_grant(id: &str, subject: &SecuritySubject, workspace: &str) -> CapabilityGrant {
    base_grant(id, subject, session_scope(workspace))
}

/// A `GrantScope::Turn` read grant bound to `subject`, `workspace` and `turn`.
pub fn turn_grant(
    id: &str,
    subject: &SecuritySubject,
    workspace: &str,
    turn: &str,
) -> CapabilityGrant {
    base_grant(id, subject, turn_scope(workspace, turn))
}

pub fn expected_digest(
    active: &EffectiveSecurityPolicy,
    mut grants: Vec<CanonicalGrant>,
) -> PolicyDigest {
    grants.sort_by_key(|grant| grant.id);
    policy_digest(&CanonicalPolicyInput {
        evaluator_version: EVALUATOR_VERSION,
        policy: active.clone(),
        grants,
        rule_set_digest: rule_set_digest_fixture(),
    })
    .unwrap()
}

pub fn canonical_grants(grants: &[CapabilityGrant]) -> Vec<CanonicalGrant> {
    grants.iter().map(canonical_grant).collect()
}
