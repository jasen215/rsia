use rsia_core::security::{
    EVALUATOR_VERSION, EvaluationInput, RuleDecision, RuleDenyOrigin, evaluate, request_digest,
};
use rsia_protocol::security::{
    Action, EffectiveSecurityPolicy, ExecutionSurfaceId, GrantSnapshot, PolicyEpoch, PolicyIntent,
    PolicyLayer, Principal, ReadScope, RequestId, RequestedEffect, ResourcePolicy,
    ResourceSelector, SecurityRequest, SecuritySnapshot, SecuritySubject, SessionBindingRef,
    SnapshotId, SourceTrust,
};
use rsia_protocol::{
    AgentId, ApprovalPolicy, BlobRef, PathAccess, RootMode, SandboxMode, SessionId, Timestamp,
    WorkspaceId, WorkspaceRootView, WorkspaceTrust,
};

const SNAPSHOT_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1A";
const REQUEST_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1B";
const AGENT_ID: &str = "dev-agent";
const SESSION_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1D";
const WORKSPACE_ID: &str = "dev-project";
const POLICY_DIGEST: &str = "f1fbea1fdb3ba45a765146bf85b8f7c8d5900f3c99e870b33e6679b13096d2e9";
const NOW_MS: i64 = 1_793_232_000_000;

const COMPILE_SOURCE: &str = include_str!("../src/security/compile.rs");
const EVALUATE_SOURCE: &str = include_str!("../src/security/evaluate.rs");
const GRANT_SOURCE: &str = include_str!("../src/security/grant.rs");
const REQUEST_SOURCE: &str = include_str!("../src/security/request.rs");

fn now() -> Timestamp {
    Timestamp::from_millis(NOW_MS)
}

fn subject() -> SecuritySubject {
    SecuritySubject {
        agent_id: AgentId::parse(AGENT_ID).unwrap(),
        session_id: SessionId::parse(SESSION_ID).unwrap(),
        turn_id: None,
    }
}

fn snapshot() -> SecuritySnapshot {
    SecuritySnapshot {
        snapshot_id: SnapshotId::parse(SNAPSHOT_ID).unwrap(),
        subject: subject(),
        policy_epoch: PolicyEpoch(3),
        requested_policy: PolicyIntent {
            profile: SandboxMode::WorkspaceWrite,
            read_scope: ReadScope::FullDisk,
            approval: ApprovalPolicy::Ask,
        },
        active_policy: EffectiveSecurityPolicy {
            profile: SandboxMode::WorkspaceWrite,
            source: SourceTrust::LocalInteractive,
            trust: WorkspaceTrust::Untrusted,
            read_scope: ReadScope::FullDisk,
            actions: vec![Action::FsRead, Action::FsWrite, Action::ShellExec],
            resources: ResourcePolicy {
                workspace_roots: vec![WorkspaceRootView {
                    path: "/Users/dev/project".to_owned(),
                    mode: RootMode::Rw,
                    primary: true,
                }],
                denied_paths: vec!["/Users/dev/project/.env".to_owned()],
            },
            approval: ApprovalPolicy::Ask,
        },
        policy_digest: BlobRef::parse(POLICY_DIGEST).unwrap(),
        evaluator_version: EVALUATOR_VERSION,
        frozen_at: now(),
    }
}

fn request(effects: Vec<RequestedEffect>) -> SecurityRequest {
    let mut request = SecurityRequest {
        request_id: RequestId::parse(REQUEST_ID).unwrap(),
        subject: subject(),
        authorizer: Principal::User,
        required_effects: effects,
        execution_surface: ExecutionSurfaceId(ExecutionSurfaceId::FS.to_owned()),
        session_binding: SessionBindingRef {
            approval_root: SessionId::parse(SESSION_ID).unwrap(),
            workspace_id: WorkspaceId::parse(WORKSPACE_ID).unwrap(),
            cwd: "/Users/dev/project".to_owned(),
        },
        snapshot_id: SnapshotId::parse(SNAPSHOT_ID).unwrap(),
        request_digest: BlobRef::parse(POLICY_DIGEST).unwrap(),
    };
    request.request_digest = request_digest(&request).unwrap();
    request
}

fn read(path: &str) -> RequestedEffect {
    RequestedEffect {
        action: Action::FsRead,
        resource: ResourceSelector::Path {
            path: path.to_owned(),
            access: PathAccess::Read,
        },
    }
}

#[test]
fn evaluate_is_repeatable_with_fixed_now() {
    let snapshot = snapshot();
    let grants = GrantSnapshot {
        policy_epoch: PolicyEpoch(3),
        grants: Vec::new(),
    };
    let cases = [
        (
            request(vec![read("/Users/dev/project/src/lib.rs")]),
            vec![RuleDecision::FallThrough],
        ),
        (
            request(vec![read("/Users/dev/project/src/lib.rs")]),
            vec![RuleDecision::Ask {
                grantable: true,
                rule_id: None,
            }],
        ),
        (
            request(vec![read("/Users/dev/project/.env")]),
            vec![RuleDecision::Deny {
                origin: RuleDenyOrigin::SensitiveName,
                rule_id: None,
            }],
        ),
    ];

    for (request, rules) in &cases {
        let input = EvaluationInput {
            snapshot: &snapshot,
            ceiling_profile: SandboxMode::DangerFullAccess,
            rule_decisions: rules,
            grant_view: &grants,
            once_permit: None,
            now: now(),
        };
        let first = evaluate(request, &input);
        assert!(matches!(
            first.verdict,
            rsia_protocol::security::AuthorizationVerdict::Allow { .. }
                | rsia_protocol::security::AuthorizationVerdict::Ask { .. }
                | rsia_protocol::security::AuthorizationVerdict::Deny(_)
        ));
        for _ in 0..100 {
            assert_eq!(evaluate(request, &input), first);
        }
    }
}

#[test]
fn security_module_reads_no_clock_fs_env_network() {
    let forbidden = [
        "std::time",
        "std::fs",
        "std::env",
        "std::net",
        "std::process",
        "std::thread",
        "SystemTime",
        "Instant",
        "rand",
        "unsafe",
        "read_to_string",
        "fs::",
        "env::",
        "net::",
        "File::",
        "Command::",
        "Utc",
        "Local::now",
    ];
    for (name, source) in [
        ("compile.rs", COMPILE_SOURCE),
        ("evaluate.rs", EVALUATE_SOURCE),
        ("grant.rs", GRANT_SOURCE),
        ("request.rs", REQUEST_SOURCE),
    ] {
        for pattern in forbidden {
            assert!(
                !source.contains(pattern),
                "{name} contains forbidden ambient effect pattern {pattern:?}"
            );
        }
    }
}

#[test]
fn evaluate_never_reports_a_layer_it_did_not_read() {
    // Sanity guard for the purity claim: the verdict layer set is closed.
    let snapshot = snapshot();
    let grants = GrantSnapshot {
        policy_epoch: PolicyEpoch(3),
        grants: Vec::new(),
    };
    let request = request(vec![read("/Users/dev/project/src/lib.rs")]);
    let input = EvaluationInput {
        snapshot: &snapshot,
        ceiling_profile: SandboxMode::DangerFullAccess,
        rule_decisions: &[RuleDecision::Ask {
            grantable: true,
            rule_id: None,
        }],
        grant_view: &grants,
        once_permit: None,
        now: now(),
    };
    let decision = evaluate(&request, &input);
    assert_eq!(
        decision.verdict,
        rsia_protocol::security::AuthorizationVerdict::Ask {
            layer: PolicyLayer::Rule
        }
    );
}
