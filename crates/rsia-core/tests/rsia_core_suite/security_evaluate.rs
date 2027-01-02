use rsia_core::security::{
    EVALUATOR_VERSION, EvaluationInput, RuleDecision, RuleDenyOrigin, evaluate, permit_valid,
    request_digest,
};
use rsia_protocol::security::{
    Action, AuthorityRef, AuthorizationDecision, AuthorizationVerdict, CapabilityGrant,
    EffectiveSecurityPolicy, EvaluatorVersion, ExecutionSurfaceId, GrantConstraints, GrantId,
    GrantScope, GrantSnapshot, OneShotPermit, PermitState, PolicyDenyReason, PolicyEpoch,
    PolicyIntent, PolicyLayer, Principal, ReadScope, RequestId, RequestedEffect, ResourcePolicy,
    ResourceSelector, SecurityRequest, SecuritySnapshot, SecuritySubject, SessionBindingRef,
    SnapshotId, SourceTrust,
};
use rsia_protocol::{
    AgentId, ApprovalId, ApprovalPolicy, BlobRef, PathAccess, PermissionRuleId, RootMode,
    SandboxMode, SessionId, Timestamp, TurnId, WorkspaceId, WorkspaceRootView, WorkspaceTrust,
};

const SNAPSHOT_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1A";
const REQUEST_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1B";
const OTHER_REQUEST_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X2B";
const OTHER_SNAPSHOT_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1M";
const AGENT_ID: &str = "dev-agent";
const SESSION_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1D";
const OTHER_SESSION_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1K";
const TURN_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1E";
const OTHER_TURN_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1N";
const WORKSPACE_ID: &str = "dev-project";
const OTHER_WORKSPACE_ID: &str = "other-project";
const APPROVAL_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1G";
const GRANT_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1H";
const GRANT_ID_B: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1J";
const RULE_ID: &str = "prm_01JCE7Y8Z6QK4M2N8V3T5B9X1A";
const POLICY_DIGEST: &str = "f1fbea1fdb3ba45a765146bf85b8f7c8d5900f3c99e870b33e6679b13096d2e9";
const OTHER_POLICY_DIGEST: &str =
    "d1eec1fa33eaa619e12047ff1b29405adc1d432027ef015eb9a635f29af8a1df";
const REQUEST_DIGEST: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const NOW_MS: i64 = 1_793_232_000_000;

fn now() -> Timestamp {
    Timestamp::from_millis(NOW_MS)
}

fn root(path: &str, mode: RootMode, primary: bool) -> WorkspaceRootView {
    WorkspaceRootView {
        path: path.to_owned(),
        mode,
        primary,
    }
}

fn effective_policy() -> EffectiveSecurityPolicy {
    EffectiveSecurityPolicy {
        profile: SandboxMode::WorkspaceWrite,
        source: SourceTrust::LocalInteractive,
        trust: WorkspaceTrust::Untrusted,
        read_scope: ReadScope::FullDisk,
        actions: vec![Action::FsRead, Action::FsWrite, Action::ShellExec],
        resources: ResourcePolicy {
            workspace_roots: vec![
                root("/Users/dev/project", RootMode::Rw, true),
                root("/Users/dev/project-ro", RootMode::Ro, false),
            ],
            denied_paths: vec![
                "/Users/dev/project/.env".to_owned(),
                "/Users/dev/project/.git/objects".to_owned(),
            ],
        },
        approval: ApprovalPolicy::Ask,
    }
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
        active_policy: effective_policy(),
        ceiling_profile: SandboxMode::DangerFullAccess,
        policy_digest: BlobRef::parse(POLICY_DIGEST).unwrap(),
        evaluator_version: EVALUATOR_VERSION,
        frozen_at: now(),
    }
}

fn session_binding() -> SessionBindingRef {
    SessionBindingRef {
        approval_root: SessionId::parse(SESSION_ID).unwrap(),
        workspace_id: WorkspaceId::parse(WORKSPACE_ID).unwrap(),
        cwd: "/Users/dev/project".to_owned(),
    }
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

fn write(path: &str) -> RequestedEffect {
    RequestedEffect {
        action: Action::FsWrite,
        resource: ResourceSelector::Path {
            path: path.to_owned(),
            access: PathAccess::Write,
        },
    }
}

fn shell(argv: &[&str]) -> RequestedEffect {
    RequestedEffect {
        action: Action::ShellExec,
        resource: ResourceSelector::Command {
            argv: argv.iter().map(|arg| (*arg).to_owned()).collect(),
        },
    }
}

fn seal(mut request: SecurityRequest) -> SecurityRequest {
    request.request_digest = request_digest(&request).unwrap();
    request
}

fn raw_request(effects: Vec<RequestedEffect>, surface: &str) -> SecurityRequest {
    SecurityRequest {
        request_id: RequestId::parse(REQUEST_ID).unwrap(),
        subject: subject(),
        authorizer: Principal::User,
        required_effects: effects,
        execution_surface: ExecutionSurfaceId(surface.to_owned()),
        session_binding: session_binding(),
        snapshot_id: SnapshotId::parse(SNAPSHOT_ID).unwrap(),
        request_digest: BlobRef::parse(REQUEST_DIGEST).unwrap(),
    }
}

fn request(effects: Vec<RequestedEffect>, surface: &str) -> SecurityRequest {
    seal(raw_request(effects, surface))
}

fn fs_request(effects: Vec<RequestedEffect>) -> SecurityRequest {
    request(effects, ExecutionSurfaceId::FS)
}

fn shell_request(effects: Vec<RequestedEffect>) -> SecurityRequest {
    request(effects, ExecutionSurfaceId::SHELL)
}

fn grant_view(grants: Vec<CapabilityGrant>) -> GrantSnapshot {
    GrantSnapshot {
        policy_epoch: PolicyEpoch(3),
        grants,
    }
}

fn session_scope() -> GrantScope {
    GrantScope::Session {
        approval_root: SessionId::parse(SESSION_ID).unwrap(),
        workspace_id: WorkspaceId::parse(WORKSPACE_ID).unwrap(),
    }
}

fn base_grant(id: &str, effect: &RequestedEffect, surface: &str) -> CapabilityGrant {
    CapabilityGrant {
        id: GrantId::parse(id).unwrap(),
        subject: subject(),
        authorizer: Principal::User,
        action: effect.action,
        resource: effect.resource.clone(),
        execution_surface: ExecutionSurfaceId(surface.to_owned()),
        constraints: GrantConstraints {
            cwd: "/Users/dev/project".to_owned(),
            path_access: Some(PathAccess::Read),
            command_prefix: None,
            exact_args_digest: None,
        },
        scope: session_scope(),
        source_approval_id: ApprovalId::parse(APPROVAL_ID).unwrap(),
        created_at: now(),
        expires_at: None,
    }
}

fn rule_id() -> Option<PermissionRuleId> {
    Some(PermissionRuleId::parse(RULE_ID).unwrap())
}

fn permit_for(request: &SecurityRequest, snapshot: &SecuritySnapshot) -> OneShotPermit {
    OneShotPermit {
        approval_id: ApprovalId::parse(APPROVAL_ID).unwrap(),
        request_id: request.request_id,
        request_digest: request.request_digest.clone(),
        policy_digest: snapshot.policy_digest.clone(),
        snapshot_id: snapshot.snapshot_id,
        expires_at: Timestamp::from_millis(NOW_MS + 1_000),
        state: PermitState::Issued,
    }
}

fn eval_with(
    request: &SecurityRequest,
    snapshot: &SecuritySnapshot,
    ceiling_profile: SandboxMode,
    rules: &[RuleDecision],
    grants: &GrantSnapshot,
    permit: Option<&OneShotPermit>,
) -> AuthorizationDecision {
    // The L0 ceiling travels on the snapshot (315.1 §3.4); the helper overrides
    // it on a copy so each case still states the ceiling it evaluates under.
    let mut frozen = snapshot.clone();
    frozen.ceiling_profile = ceiling_profile;
    evaluate(
        request,
        &EvaluationInput {
            snapshot: &frozen,
            rule_decisions: rules,
            grant_view: grants,
            once_permit: permit,
            now: now(),
        },
    )
}

fn eval_default(request: &SecurityRequest, rules: &[RuleDecision]) -> AuthorizationDecision {
    let snapshot = snapshot();
    let grants = grant_view(Vec::new());
    eval_with(
        request,
        &snapshot,
        SandboxMode::DangerFullAccess,
        rules,
        &grants,
        None,
    )
}

fn allow_verdict(decision: &AuthorizationDecision) -> (AuthorityRef, PolicyLayer) {
    match &decision.verdict {
        AuthorizationVerdict::Allow { authority, layer } => (authority.clone(), *layer),
        other => panic!("expected allow, got {other:?}"),
    }
}

#[test]
fn verdict_carries_snapshot_identity() {
    let snapshot = snapshot();
    let grants = grant_view(Vec::new());

    let allow_request = shell_request(vec![shell(&["echo", "hi"])]);
    let allow = eval_with(
        &allow_request,
        &snapshot,
        SandboxMode::DangerFullAccess,
        &[RuleDecision::FallThrough],
        &grants,
        None,
    );
    let ask_request = fs_request(vec![read("/Users/dev/project/src/lib.rs")]);
    let ask = eval_with(
        &ask_request,
        &snapshot,
        SandboxMode::DangerFullAccess,
        &[RuleDecision::Ask {
            grantable: true,
            rule_id: None,
        }],
        &grants,
        None,
    );
    let deny_request = fs_request(vec![read("/Users/dev/project/.env")]);
    let deny = eval_with(
        &deny_request,
        &snapshot,
        SandboxMode::DangerFullAccess,
        &[RuleDecision::Deny {
            origin: RuleDenyOrigin::SensitiveName,
            rule_id: None,
        }],
        &grants,
        None,
    );

    assert!(matches!(allow.verdict, AuthorizationVerdict::Allow { .. }));
    assert!(matches!(ask.verdict, AuthorizationVerdict::Ask { .. }));
    assert!(matches!(deny.verdict, AuthorizationVerdict::Deny(_)));
    for decision in [allow, ask, deny] {
        assert_eq!(decision.snapshot_id, snapshot.snapshot_id);
        assert_eq!(decision.policy_digest, snapshot.policy_digest);
        assert_eq!(decision.policy_epoch, snapshot.policy_epoch);
    }
}

#[test]
fn baseline_allow_reports_mode_layer() {
    let request = shell_request(vec![shell(&["echo", "hi"])]);
    let decision = eval_default(&request, &[RuleDecision::FallThrough]);
    assert_eq!(
        allow_verdict(&decision),
        (AuthorityRef::Baseline, PolicyLayer::Mode)
    );
}

#[test]
fn rule_allow_reports_rule_layer() {
    let request = fs_request(vec![read("/Users/dev/project/src/lib.rs")]);
    let decision = eval_default(&request, &[RuleDecision::Allow { rule_id: rule_id() }]);
    assert_eq!(
        allow_verdict(&decision),
        (AuthorityRef::Baseline, PolicyLayer::Rule)
    );
}

#[test]
fn rule_ask_needs_confirmation_and_returns_one_ask() {
    let request = fs_request(vec![read("/Users/dev/project/src/lib.rs")]);
    let decision = eval_default(
        &request,
        &[RuleDecision::Ask {
            grantable: true,
            rule_id: rule_id(),
        }],
    );
    assert_eq!(
        decision.verdict,
        AuthorizationVerdict::Ask {
            layer: PolicyLayer::Rule
        }
    );
}

#[test]
fn ask_with_grantable_false_is_not_granted() {
    let snapshot = snapshot();
    let effect = read("/Users/dev/project/src/lib.rs");
    let request = fs_request(vec![effect.clone()]);
    let grants = grant_view(vec![base_grant(GRANT_ID, &effect, ExecutionSurfaceId::FS)]);
    let rules = [RuleDecision::Ask {
        grantable: false,
        rule_id: None,
    }];

    let denied = eval_with(
        &request,
        &snapshot,
        SandboxMode::DangerFullAccess,
        &rules,
        &grants,
        None,
    );
    assert_eq!(
        denied.verdict,
        AuthorizationVerdict::Ask {
            layer: PolicyLayer::Rule
        }
    );

    let permit = permit_for(&request, &snapshot);
    let allowed = eval_with(
        &request,
        &snapshot,
        SandboxMode::DangerFullAccess,
        &rules,
        &grants,
        Some(&permit),
    );
    assert_eq!(
        allow_verdict(&allowed),
        (
            AuthorityRef::OneShot(ApprovalId::parse(APPROVAL_ID).unwrap()),
            PolicyLayer::OneShot
        )
    );
}

#[test]
fn never_approval_denies_unmet_confirmation() {
    let mut snapshot = snapshot();
    snapshot.active_policy.approval = ApprovalPolicy::Never;
    let effect = read("/Users/dev/project/src/lib.rs");
    let request = fs_request(vec![effect.clone()]);
    let grants = grant_view(vec![base_grant(GRANT_ID, &effect, ExecutionSurfaceId::FS)]);
    let rules = [RuleDecision::Ask {
        grantable: true,
        rule_id: None,
    }];

    let decision = eval_with(
        &request,
        &snapshot,
        SandboxMode::DangerFullAccess,
        &rules,
        &grants,
        None,
    );
    assert_eq!(
        decision.verdict,
        AuthorizationVerdict::Deny(PolicyDenyReason::ApprovalDenied)
    );

    let permit = permit_for(&request, &snapshot);
    let with_permit = eval_with(
        &request,
        &snapshot,
        SandboxMode::DangerFullAccess,
        &rules,
        &grants,
        Some(&permit),
    );
    assert_eq!(
        with_permit.verdict,
        AuthorizationVerdict::Deny(PolicyDenyReason::ApprovalDenied)
    );
}

#[test]
fn rule_deny_origin_maps_to_hard_deny_or_rule() {
    let request = fs_request(vec![read("/Users/dev/project/.env")]);
    for origin in [
        RuleDenyOrigin::SensitiveName,
        RuleDenyOrigin::CredentialOrSystemPath,
    ] {
        let decision = eval_default(
            &request,
            &[RuleDecision::Deny {
                origin,
                rule_id: None,
            }],
        );
        assert_eq!(
            decision.verdict,
            AuthorizationVerdict::Deny(PolicyDenyReason::Layer(PolicyLayer::HardDeny))
        );
    }
    let decision = eval_default(
        &request,
        &[RuleDecision::Deny {
            origin: RuleDenyOrigin::RuleOrBoundary,
            rule_id: None,
        }],
    );
    assert_eq!(
        decision.verdict,
        AuthorizationVerdict::Deny(PolicyDenyReason::Layer(PolicyLayer::Rule))
    );

    // The evaluator never calls the 306 predicate: a sensitive-looking path
    // passes when the rule projection falls through.
    let sensitive = fs_request(vec![read("/Users/dev/.ssh/id_rsa")]);
    let decision = eval_default(&sensitive, &[RuleDecision::FallThrough]);
    assert_eq!(
        allow_verdict(&decision),
        (AuthorityRef::Baseline, PolicyLayer::Mode)
    );
}

#[test]
fn ceiling_profile_denies_above_l0_and_mode_below_l0() {
    let grants = grant_view(Vec::new());
    let request = fs_request(vec![write("/Users/dev/project/a.txt")]);

    let snapshot = snapshot();
    let decision = eval_with(
        &request,
        &snapshot,
        SandboxMode::ReadOnly,
        &[RuleDecision::FallThrough],
        &grants,
        None,
    );
    assert_eq!(
        decision.verdict,
        AuthorizationVerdict::Deny(PolicyDenyReason::Layer(PolicyLayer::Ceiling))
    );

    let mut read_only = snapshot.clone();
    read_only.active_policy.profile = SandboxMode::ReadOnly;
    read_only.active_policy.actions = vec![Action::FsRead, Action::ShellExec];
    let decision = eval_with(
        &request,
        &read_only,
        SandboxMode::WorkspaceWrite,
        &[RuleDecision::FallThrough],
        &grants,
        None,
    );
    assert_eq!(
        decision.verdict,
        AuthorizationVerdict::Deny(PolicyDenyReason::Layer(PolicyLayer::Mode))
    );

    let decision = eval_with(
        &request,
        &read_only,
        SandboxMode::ReadOnly,
        &[RuleDecision::FallThrough],
        &grants,
        None,
    );
    assert_eq!(
        decision.verdict,
        AuthorizationVerdict::Deny(PolicyDenyReason::Layer(PolicyLayer::Ceiling))
    );
}

#[test]
fn mode_dimension_never_matches_paths() {
    let request_write = fs_request(vec![write("/Users/dev/project/a.txt")]);
    let request_read = fs_request(vec![read("/Users/dev/project/a.txt")]);

    let mut other = snapshot();
    other.active_policy.resources.workspace_roots =
        vec![root("/Users/dev/project-ro", RootMode::Ro, false)];
    other.active_policy.resources.denied_paths = vec!["/Users/dev/project/a.txt".to_owned()];
    let base = snapshot();
    let grants = grant_view(Vec::new());

    let deny_rule = [RuleDecision::Deny {
        origin: RuleDenyOrigin::RuleOrBoundary,
        rule_id: None,
    }];
    let first = eval_with(
        &request_write,
        &base,
        SandboxMode::DangerFullAccess,
        &deny_rule,
        &grants,
        None,
    );
    let second = eval_with(
        &request_write,
        &other,
        SandboxMode::DangerFullAccess,
        &deny_rule,
        &grants,
        None,
    );
    assert_eq!(first.verdict, second.verdict);
    assert_eq!(
        first.verdict,
        AuthorizationVerdict::Deny(PolicyDenyReason::Layer(PolicyLayer::Rule))
    );

    let first = eval_with(
        &request_read,
        &base,
        SandboxMode::DangerFullAccess,
        &[RuleDecision::FallThrough],
        &grants,
        None,
    );
    let second = eval_with(
        &request_read,
        &other,
        SandboxMode::DangerFullAccess,
        &[RuleDecision::FallThrough],
        &grants,
        None,
    );
    assert_eq!(first.verdict, second.verdict);
    assert_eq!(
        allow_verdict(&first),
        (AuthorityRef::Baseline, PolicyLayer::Mode)
    );
}

#[test]
fn empty_or_mismatched_effects_fail_closed_with_invalid_effect() {
    let snapshot = snapshot();
    let grants = grant_view(Vec::new());
    let fallthrough = [RuleDecision::FallThrough];

    let empty = fs_request(Vec::new());
    let decision = eval_with(
        &empty,
        &snapshot,
        SandboxMode::DangerFullAccess,
        &[],
        &grants,
        None,
    );
    assert_eq!(
        decision.verdict,
        AuthorizationVerdict::Deny(PolicyDenyReason::InvalidEffect)
    );

    let one = fs_request(vec![read("/Users/dev/project/a")]);
    let decision = eval_with(
        &one,
        &snapshot,
        SandboxMode::DangerFullAccess,
        &[],
        &grants,
        None,
    );
    assert_eq!(
        decision.verdict,
        AuthorizationVerdict::Deny(PolicyDenyReason::InvalidEffect)
    );

    let invalid_effects = vec![
        raw_request(vec![read("")], ExecutionSurfaceId::FS),
        raw_request(vec![read("src/lib.rs")], ExecutionSurfaceId::FS),
        raw_request(vec![shell(&[])], ExecutionSurfaceId::SHELL),
        raw_request(vec![shell(&[""])], ExecutionSurfaceId::SHELL),
    ];
    for request in invalid_effects {
        let decision = eval_with(
            &request,
            &snapshot,
            SandboxMode::DangerFullAccess,
            &fallthrough,
            &grants,
            None,
        );
        assert_eq!(
            decision.verdict,
            AuthorizationVerdict::Deny(PolicyDenyReason::InvalidEffect)
        );
    }
}

#[test]
fn request_digest_is_stable_across_cwd_and_path_spellings() {
    let base = raw_request(
        vec![read("/Users/dev/project/src/lib.rs")],
        ExecutionSurfaceId::FS,
    );
    let sealed = seal(base.clone());
    let mut variant = base;
    variant.session_binding.cwd = "/Users/dev/./project/".to_owned();
    variant.required_effects = vec![read("/Users/dev/project//src/./lib.rs")];
    let sealed_variant = seal(variant);
    assert_eq!(sealed.request_digest, sealed_variant.request_digest);
}

#[test]
fn request_digest_mismatch_fails_closed_with_invalid_effect() {
    let snapshot = snapshot();
    let grants = grant_view(Vec::new());
    let valid = shell_request(vec![shell(&["echo", "hi"])]);
    let allowed = eval_with(
        &valid,
        &snapshot,
        SandboxMode::DangerFullAccess,
        &[RuleDecision::FallThrough],
        &grants,
        None,
    );
    assert_eq!(
        allow_verdict(&allowed),
        (AuthorityRef::Baseline, PolicyLayer::Mode)
    );

    let mut tampered = valid.clone();
    tampered.request_digest = BlobRef::parse(OTHER_POLICY_DIGEST).unwrap();
    let decision = eval_with(
        &tampered,
        &snapshot,
        SandboxMode::DangerFullAccess,
        &[RuleDecision::FallThrough],
        &grants,
        None,
    );
    assert_eq!(
        decision.verdict,
        AuthorizationVerdict::Deny(PolicyDenyReason::InvalidEffect)
    );
}

#[test]
fn snapshot_identity_mismatch_fails_closed_with_snapshot_mismatch() {
    let snapshot = snapshot();
    let grants = grant_view(Vec::new());
    let rules = [RuleDecision::FallThrough];
    let request = shell_request(vec![shell(&["echo", "hi"])]);

    let mut other_agent = request.clone();
    other_agent.subject.agent_id = AgentId::parse("other-agent").unwrap();
    let mut other_session = request.clone();
    other_session.subject.session_id = SessionId::parse(OTHER_SESSION_ID).unwrap();
    let mut other_snapshot_ref = request.clone();
    other_snapshot_ref.snapshot_id = SnapshotId::parse(OTHER_SNAPSHOT_ID).unwrap();

    for mismatched in [other_agent, other_session, other_snapshot_ref] {
        let decision = eval_with(
            &mismatched,
            &snapshot,
            SandboxMode::DangerFullAccess,
            &rules,
            &grants,
            None,
        );
        assert_eq!(
            decision.verdict,
            AuthorizationVerdict::Deny(PolicyDenyReason::SnapshotMismatch)
        );
    }

    let stale_grants = GrantSnapshot {
        policy_epoch: PolicyEpoch(4),
        grants: Vec::new(),
    };
    let decision = eval_with(
        &request,
        &snapshot,
        SandboxMode::DangerFullAccess,
        &rules,
        &stale_grants,
        None,
    );
    assert_eq!(
        decision.verdict,
        AuthorizationVerdict::Deny(PolicyDenyReason::SnapshotMismatch)
    );

    let mut old_evaluator = snapshot.clone();
    old_evaluator.evaluator_version = EvaluatorVersion(EVALUATOR_VERSION.0 + 1);
    let decision = eval_with(
        &request,
        &old_evaluator,
        SandboxMode::DangerFullAccess,
        &rules,
        &grants,
        None,
    );
    assert_eq!(
        decision.verdict,
        AuthorizationVerdict::Deny(PolicyDenyReason::SnapshotMismatch)
    );

    // `turn_id` is not part of the subject identity comparison.
    let mut turn_request = raw_request(vec![shell(&["echo", "hi"])], ExecutionSurfaceId::SHELL);
    turn_request.subject.turn_id = Some(TurnId::parse(TURN_ID).unwrap());
    let turn_request = seal(turn_request);
    let decision = eval_with(
        &turn_request,
        &snapshot,
        SandboxMode::DangerFullAccess,
        &rules,
        &grants,
        None,
    );
    assert_eq!(
        allow_verdict(&decision),
        (AuthorityRef::Baseline, PolicyLayer::Mode)
    );

    // Snapshot identity wins over invalid effects.
    let mut invalid = raw_request(vec![read("src/lib.rs")], ExecutionSurfaceId::FS);
    invalid.snapshot_id = SnapshotId::parse(OTHER_SNAPSHOT_ID).unwrap();
    let decision = eval_with(
        &invalid,
        &snapshot,
        SandboxMode::DangerFullAccess,
        &rules,
        &grants,
        None,
    );
    assert_eq!(
        decision.verdict,
        AuthorizationVerdict::Deny(PolicyDenyReason::SnapshotMismatch)
    );
}

#[test]
fn grant_covers_grantable_ask_only_when_subject_active_unexpired_and_matched() {
    let snapshot = snapshot();
    let effect = read("/Users/dev/project/src/lib.rs");
    let request = fs_request(vec![effect.clone()]);
    let rule = [RuleDecision::Ask {
        grantable: true,
        rule_id: None,
    }];
    let ask = AuthorizationVerdict::Ask {
        layer: PolicyLayer::Rule,
    };
    let grant = base_grant(GRANT_ID, &effect, ExecutionSurfaceId::FS);

    let run = |grant: &CapabilityGrant| {
        let grants = grant_view(vec![grant.clone()]);
        eval_with(
            &request,
            &snapshot,
            SandboxMode::DangerFullAccess,
            &rule,
            &grants,
            None,
        )
        .verdict
    };

    assert_eq!(
        run(&grant),
        AuthorizationVerdict::Allow {
            authority: AuthorityRef::Grant(GrantId::parse(GRANT_ID).unwrap()),
            layer: PolicyLayer::Grant,
        }
    );

    let mut expired = grant.clone();
    expired.expires_at = Some(now());
    assert_eq!(run(&expired), ask);
    expired.expires_at = Some(Timestamp::from_millis(NOW_MS - 1));
    assert_eq!(run(&expired), ask);
    expired.expires_at = Some(Timestamp::from_millis(NOW_MS + 1));
    assert_eq!(
        run(&expired),
        AuthorizationVerdict::Allow {
            authority: AuthorityRef::Grant(GrantId::parse(GRANT_ID).unwrap()),
            layer: PolicyLayer::Grant,
        }
    );

    let mut other_agent = grant.clone();
    other_agent.subject.agent_id = AgentId::parse("other-agent").unwrap();
    assert_eq!(run(&other_agent), ask);

    let mut other_session = grant.clone();
    other_session.subject.session_id = SessionId::parse(OTHER_SESSION_ID).unwrap();
    assert_eq!(run(&other_session), ask);

    let mut other_root = grant.clone();
    other_root.scope = GrantScope::Session {
        approval_root: SessionId::parse(OTHER_SESSION_ID).unwrap(),
        workspace_id: WorkspaceId::parse(WORKSPACE_ID).unwrap(),
    };
    assert_eq!(run(&other_root), ask);

    let mut other_workspace = grant.clone();
    other_workspace.scope = GrantScope::Session {
        approval_root: SessionId::parse(SESSION_ID).unwrap(),
        workspace_id: WorkspaceId::parse(OTHER_WORKSPACE_ID).unwrap(),
    };
    assert_eq!(run(&other_workspace), ask);

    let mut other_cwd = grant.clone();
    other_cwd.constraints.cwd = "/tmp".to_owned();
    assert_eq!(run(&other_cwd), ask);

    let mut other_action = grant.clone();
    other_action.action = Action::FsWrite;
    assert_eq!(run(&other_action), ask);

    let mut other_path = grant.clone();
    other_path.resource = ResourceSelector::Path {
        path: "/Users/dev/other/file".to_owned(),
        access: PathAccess::Read,
    };
    assert_eq!(run(&other_path), ask);

    let mut missing_path_access = grant.clone();
    missing_path_access.constraints.path_access = None;
    assert_eq!(run(&missing_path_access), ask);

    let mut stray_command_prefix = grant.clone();
    stray_command_prefix.constraints.command_prefix = Some(vec!["echo".to_owned()]);
    assert_eq!(run(&stray_command_prefix), ask);

    let write_effect = write("/Users/dev/project/src/lib.rs");
    let write_request = fs_request(vec![write_effect.clone()]);
    let run_write = |grant: &CapabilityGrant| {
        let grants = grant_view(vec![grant.clone()]);
        eval_with(
            &write_request,
            &snapshot,
            SandboxMode::DangerFullAccess,
            &rule,
            &grants,
            None,
        )
        .verdict
    };
    let mut write_grant = base_grant(GRANT_ID, &write_effect, ExecutionSurfaceId::FS);
    write_grant.constraints.path_access = Some(PathAccess::Write);
    assert_eq!(
        run_write(&write_grant),
        AuthorizationVerdict::Allow {
            authority: AuthorityRef::Grant(GrantId::parse(GRANT_ID).unwrap()),
            layer: PolicyLayer::Grant,
        }
    );
    let mut read_access = write_grant.clone();
    read_access.constraints.path_access = Some(PathAccess::Read);
    assert_eq!(run_write(&read_access), ask);

    let mut turn_request = raw_request(vec![effect.clone()], ExecutionSurfaceId::FS);
    turn_request.subject.turn_id = Some(TurnId::parse(TURN_ID).unwrap());
    let turn_request = seal(turn_request);
    let grants = grant_view(vec![grant.clone()]);
    let decision = eval_with(
        &turn_request,
        &snapshot,
        SandboxMode::DangerFullAccess,
        &rule,
        &grants,
        None,
    );
    assert_eq!(
        allow_verdict(&decision),
        (
            AuthorityRef::Grant(GrantId::parse(GRANT_ID).unwrap()),
            PolicyLayer::Grant
        )
    );
}

#[test]
fn non_local_source_does_not_get_reusable_grant() {
    let mut snapshot = snapshot();
    snapshot.active_policy.source = SourceTrust::NonLocal;
    let effect = read("/Users/dev/project/src/lib.rs");
    let request = fs_request(vec![effect.clone()]);
    let grants = grant_view(vec![base_grant(GRANT_ID, &effect, ExecutionSurfaceId::FS)]);
    let rules = [RuleDecision::Ask {
        grantable: true,
        rule_id: None,
    }];

    let decision = eval_with(
        &request,
        &snapshot,
        SandboxMode::DangerFullAccess,
        &rules,
        &grants,
        None,
    );
    assert_eq!(
        decision.verdict,
        AuthorizationVerdict::Ask {
            layer: PolicyLayer::Rule
        }
    );

    let permit = permit_for(&request, &snapshot);
    let decision = eval_with(
        &request,
        &snapshot,
        SandboxMode::DangerFullAccess,
        &rules,
        &grants,
        Some(&permit),
    );
    assert_eq!(
        allow_verdict(&decision),
        (
            AuthorityRef::OneShot(ApprovalId::parse(APPROVAL_ID).unwrap()),
            PolicyLayer::OneShot
        )
    );
}

#[test]
fn grant_authority_is_deterministic_first_effect_then_smallest_id() {
    let snapshot = snapshot();
    let effect_a = read("/Users/dev/project/a");
    let effect_b = read("/Users/dev/project/b");
    let request = fs_request(vec![effect_a.clone(), effect_b.clone()]);
    let rules = [
        RuleDecision::Ask {
            grantable: true,
            rule_id: None,
        },
        RuleDecision::Ask {
            grantable: true,
            rule_id: None,
        },
    ];
    let grant_a = base_grant(GRANT_ID_B, &effect_a, ExecutionSurfaceId::FS);
    let grant_b = base_grant(GRANT_ID, &effect_b, ExecutionSurfaceId::FS);

    let forward = grant_view(vec![grant_a.clone(), grant_b.clone()]);
    let expected = AuthorizationVerdict::Allow {
        authority: AuthorityRef::Grant(GrantId::parse(GRANT_ID_B).unwrap()),
        layer: PolicyLayer::Grant,
    };
    let first = eval_with(
        &request,
        &snapshot,
        SandboxMode::DangerFullAccess,
        &rules,
        &forward,
        None,
    );
    assert_eq!(first.verdict, expected);
    let repeat = eval_with(
        &request,
        &snapshot,
        SandboxMode::DangerFullAccess,
        &rules,
        &forward,
        None,
    );
    assert_eq!(repeat.verdict, expected);

    let reversed = grant_view(vec![grant_b, grant_a.clone()]);
    let again = eval_with(
        &request,
        &snapshot,
        SandboxMode::DangerFullAccess,
        &rules,
        &reversed,
        None,
    );
    assert_eq!(again.verdict, expected);

    // Two grants match the first effect: the smallest GrantId wins.
    let smaller = base_grant(GRANT_ID, &effect_a, ExecutionSurfaceId::FS);
    let larger = base_grant(GRANT_ID_B, &effect_a, ExecutionSurfaceId::FS);
    let other_effect_grant = base_grant(GRANT_ID_B, &effect_b, ExecutionSurfaceId::FS);
    let request = fs_request(vec![effect_a, effect_b]);
    let grants = grant_view(vec![larger, smaller, other_effect_grant]);
    let decision = eval_with(
        &request,
        &snapshot,
        SandboxMode::DangerFullAccess,
        &rules,
        &grants,
        None,
    );
    assert_eq!(
        allow_verdict(&decision),
        (
            AuthorityRef::Grant(GrantId::parse(GRANT_ID).unwrap()),
            PolicyLayer::Grant
        )
    );
}

#[test]
fn bundle_deny_wins_with_layer_priority() {
    let grants = grant_view(Vec::new());
    let hard_deny_plus_ceiling = [
        RuleDecision::Deny {
            origin: RuleDenyOrigin::SensitiveName,
            rule_id: None,
        },
        RuleDecision::FallThrough,
    ];
    let request = fs_request(vec![
        read("/Users/dev/project/secret"),
        write("/Users/dev/project/a.txt"),
    ]);
    let decision = eval_with(
        &request,
        &snapshot(),
        SandboxMode::ReadOnly,
        &hard_deny_plus_ceiling,
        &grants,
        None,
    );
    assert_eq!(
        decision.verdict,
        AuthorizationVerdict::Deny(PolicyDenyReason::Layer(PolicyLayer::Ceiling))
    );

    let mut read_only = snapshot();
    read_only.active_policy.profile = SandboxMode::ReadOnly;
    read_only.active_policy.actions = vec![Action::FsRead, Action::ShellExec];
    let decision = eval_with(
        &request,
        &read_only,
        SandboxMode::DangerFullAccess,
        &hard_deny_plus_ceiling,
        &grants,
        None,
    );
    assert_eq!(
        decision.verdict,
        AuthorizationVerdict::Deny(PolicyDenyReason::Layer(PolicyLayer::HardDeny))
    );

    let request = fs_request(vec![
        write("/Users/dev/project/a.txt"),
        read("/Users/dev/project/b"),
    ]);
    let decision = eval_with(
        &request,
        &read_only,
        SandboxMode::DangerFullAccess,
        &[
            RuleDecision::FallThrough,
            RuleDecision::Deny {
                origin: RuleDenyOrigin::RuleOrBoundary,
                rule_id: None,
            },
        ],
        &grants,
        None,
    );
    assert_eq!(
        decision.verdict,
        AuthorizationVerdict::Deny(PolicyDenyReason::Layer(PolicyLayer::Mode))
    );

    let mut never = snapshot();
    never.active_policy.approval = ApprovalPolicy::Never;
    let request = fs_request(vec![
        read("/Users/dev/project/a"),
        read("/Users/dev/project/b"),
    ]);
    let decision = eval_with(
        &request,
        &never,
        SandboxMode::DangerFullAccess,
        &[
            RuleDecision::Deny {
                origin: RuleDenyOrigin::RuleOrBoundary,
                rule_id: None,
            },
            RuleDecision::Ask {
                grantable: true,
                rule_id: None,
            },
        ],
        &grants,
        None,
    );
    assert_eq!(
        decision.verdict,
        AuthorizationVerdict::Deny(PolicyDenyReason::Layer(PolicyLayer::Rule))
    );
    let decision = eval_with(
        &request,
        &never,
        SandboxMode::DangerFullAccess,
        &[
            RuleDecision::Ask {
                grantable: false,
                rule_id: None,
            },
            RuleDecision::Deny {
                origin: RuleDenyOrigin::RuleOrBoundary,
                rule_id: None,
            },
        ],
        &grants,
        None,
    );
    assert_eq!(
        decision.verdict,
        AuthorizationVerdict::Deny(PolicyDenyReason::ApprovalDenied)
    );
}

#[test]
fn bundle_is_all_or_nothing_for_grant_coverage() {
    let snapshot = snapshot();
    let effect_a = read("/Users/dev/project/a");
    let effect_b = read("/Users/dev/project/b");
    let request = fs_request(vec![effect_a.clone(), effect_b.clone()]);
    let ask = RuleDecision::Ask {
        grantable: true,
        rule_id: None,
    };
    let not_grantable = RuleDecision::Ask {
        grantable: false,
        rule_id: None,
    };

    let one_grant = grant_view(vec![base_grant(
        GRANT_ID,
        &effect_a,
        ExecutionSurfaceId::FS,
    )]);
    let decision = eval_with(
        &request,
        &snapshot,
        SandboxMode::DangerFullAccess,
        &[ask.clone(), ask.clone()],
        &one_grant,
        None,
    );
    assert_eq!(
        decision.verdict,
        AuthorizationVerdict::Ask {
            layer: PolicyLayer::Rule
        }
    );

    let both = grant_view(vec![
        base_grant(GRANT_ID, &effect_a, ExecutionSurfaceId::FS),
        base_grant(GRANT_ID_B, &effect_b, ExecutionSurfaceId::FS),
    ]);
    let decision = eval_with(
        &request,
        &snapshot,
        SandboxMode::DangerFullAccess,
        &[ask.clone(), ask.clone()],
        &both,
        None,
    );
    assert_eq!(
        allow_verdict(&decision),
        (
            AuthorityRef::Grant(GrantId::parse(GRANT_ID).unwrap()),
            PolicyLayer::Grant
        )
    );

    let decision = eval_with(
        &request,
        &snapshot,
        SandboxMode::DangerFullAccess,
        &[not_grantable, ask],
        &both,
        None,
    );
    assert_eq!(
        decision.verdict,
        AuthorizationVerdict::Ask {
            layer: PolicyLayer::Rule
        }
    );
}

#[test]
fn valid_one_shot_permit_allows_the_whole_bundle() {
    let snapshot = snapshot();
    let effect_a = read("/Users/dev/project/a");
    let effect_b = read("/Users/dev/project/b");
    let request = fs_request(vec![effect_a.clone(), effect_b.clone()]);
    let rules = [
        RuleDecision::Ask {
            grantable: false,
            rule_id: None,
        },
        RuleDecision::Ask {
            grantable: true,
            rule_id: None,
        },
    ];
    let none = grant_view(Vec::new());
    let permit = permit_for(&request, &snapshot);
    let decision = eval_with(
        &request,
        &snapshot,
        SandboxMode::DangerFullAccess,
        &rules,
        &none,
        Some(&permit),
    );
    assert_eq!(
        allow_verdict(&decision),
        (
            AuthorityRef::OneShot(ApprovalId::parse(APPROVAL_ID).unwrap()),
            PolicyLayer::OneShot
        )
    );

    let ask = AuthorizationVerdict::Ask {
        layer: PolicyLayer::Rule,
    };
    let mut invalid_variants = Vec::new();
    for state in [
        PermitState::Consumed,
        PermitState::Revoked,
        PermitState::Expired,
    ] {
        let mut variant = permit.clone();
        variant.state = state;
        invalid_variants.push(variant);
    }
    let mut variant = permit.clone();
    variant.request_id = RequestId::parse(OTHER_REQUEST_ID).unwrap();
    invalid_variants.push(variant);
    let mut variant = permit.clone();
    variant.request_digest = BlobRef::parse(OTHER_POLICY_DIGEST).unwrap();
    invalid_variants.push(variant);
    let mut variant = permit.clone();
    variant.policy_digest = BlobRef::parse(OTHER_POLICY_DIGEST).unwrap();
    invalid_variants.push(variant);
    let mut variant = permit.clone();
    variant.expires_at = now();
    invalid_variants.push(variant);
    let mut variant = permit.clone();
    variant.expires_at = Timestamp::from_millis(NOW_MS - 1);
    invalid_variants.push(variant);
    for variant in &invalid_variants {
        let decision = eval_with(
            &request,
            &snapshot,
            SandboxMode::DangerFullAccess,
            &rules,
            &none,
            Some(variant),
        );
        assert_eq!(decision.verdict, ask);
    }

    // An invalid permit falls through to grant coverage.
    let grantable_rules = [
        RuleDecision::Ask {
            grantable: true,
            rule_id: None,
        },
        RuleDecision::Ask {
            grantable: true,
            rule_id: None,
        },
    ];
    let both = grant_view(vec![
        base_grant(GRANT_ID, &effect_a, ExecutionSurfaceId::FS),
        base_grant(GRANT_ID_B, &effect_b, ExecutionSurfaceId::FS),
    ]);
    let decision = eval_with(
        &request,
        &snapshot,
        SandboxMode::DangerFullAccess,
        &grantable_rules,
        &both,
        Some(&invalid_variants[0]),
    );
    assert_eq!(
        allow_verdict(&decision),
        (
            AuthorityRef::Grant(GrantId::parse(GRANT_ID).unwrap()),
            PolicyLayer::Grant
        )
    );
}

#[test]
fn permit_valid_is_a_single_predicate() {
    let snapshot = snapshot();
    let request = fs_request(vec![read("/Users/dev/project/a")]);
    let permit = permit_for(&request, &snapshot);
    assert!(permit_valid(&permit, &request, &snapshot, now()));

    for state in [
        PermitState::Consumed,
        PermitState::Revoked,
        PermitState::Expired,
    ] {
        let mut variant = permit.clone();
        variant.state = state;
        assert!(!permit_valid(&variant, &request, &snapshot, now()));
    }

    let mut variant = permit.clone();
    variant.request_id = RequestId::parse(OTHER_REQUEST_ID).unwrap();
    assert!(!permit_valid(&variant, &request, &snapshot, now()));

    let mut variant = permit.clone();
    variant.request_digest = BlobRef::parse(OTHER_POLICY_DIGEST).unwrap();
    assert!(!permit_valid(&variant, &request, &snapshot, now()));

    let mut variant = permit.clone();
    variant.policy_digest = BlobRef::parse(OTHER_POLICY_DIGEST).unwrap();
    assert!(!permit_valid(&variant, &request, &snapshot, now()));

    let mut variant = permit.clone();
    variant.expires_at = now();
    assert!(!permit_valid(&variant, &request, &snapshot, now()));
    variant.expires_at = Timestamp::from_millis(NOW_MS - 1);
    assert!(!permit_valid(&variant, &request, &snapshot, now()));

    // Only the snapshot id differs: the permit is still valid.
    let mut other_snapshot = snapshot.clone();
    other_snapshot.snapshot_id = SnapshotId::parse(OTHER_SNAPSHOT_ID).unwrap();
    assert!(permit_valid(&permit, &request, &other_snapshot, now()));
}

#[test]
fn turn_grants_apply_at_turn_scope_and_session_grants_at_session_scope() {
    let snapshot = snapshot();
    let effect = read("/Users/dev/project/src/lib.rs");
    let rules = [RuleDecision::Ask {
        grantable: true,
        rule_id: None,
    }];
    let ask = AuthorizationVerdict::Ask {
        layer: PolicyLayer::Rule,
    };

    let mut turn_request = raw_request(vec![effect.clone()], ExecutionSurfaceId::FS);
    turn_request.subject.turn_id = Some(TurnId::parse(TURN_ID).unwrap());
    let turn_request = seal(turn_request);

    let mut turn_grant = base_grant(GRANT_ID, &effect, ExecutionSurfaceId::FS);
    turn_grant.scope = GrantScope::Turn {
        turn_id: TurnId::parse(TURN_ID).unwrap(),
        workspace_id: WorkspaceId::parse(WORKSPACE_ID).unwrap(),
    };
    let grants = grant_view(vec![turn_grant.clone()]);
    let decision = eval_with(
        &turn_request,
        &snapshot,
        SandboxMode::DangerFullAccess,
        &rules,
        &grants,
        None,
    );
    assert_eq!(
        allow_verdict(&decision),
        (
            AuthorityRef::Grant(GrantId::parse(GRANT_ID).unwrap()),
            PolicyLayer::Grant
        )
    );

    // No turn on the request: a turn grant does not apply.
    let plain_request = fs_request(vec![effect.clone()]);
    let decision = eval_with(
        &plain_request,
        &snapshot,
        SandboxMode::DangerFullAccess,
        &rules,
        &grants,
        None,
    );
    assert_eq!(decision.verdict, ask);

    let mut other_turn_request = raw_request(vec![effect.clone()], ExecutionSurfaceId::FS);
    other_turn_request.subject.turn_id = Some(TurnId::parse(OTHER_TURN_ID).unwrap());
    let other_turn_request = seal(other_turn_request);
    let decision = eval_with(
        &other_turn_request,
        &snapshot,
        SandboxMode::DangerFullAccess,
        &rules,
        &grants,
        None,
    );
    assert_eq!(decision.verdict, ask);

    let mut other_root = base_grant(GRANT_ID, &effect, ExecutionSurfaceId::FS);
    other_root.scope = GrantScope::Session {
        approval_root: SessionId::parse(OTHER_SESSION_ID).unwrap(),
        workspace_id: WorkspaceId::parse(WORKSPACE_ID).unwrap(),
    };
    let grants = grant_view(vec![other_root]);
    let decision = eval_with(
        &plain_request,
        &snapshot,
        SandboxMode::DangerFullAccess,
        &rules,
        &grants,
        None,
    );
    assert_eq!(decision.verdict, ask);

    let mut other_workspace = base_grant(GRANT_ID, &effect, ExecutionSurfaceId::FS);
    other_workspace.scope = GrantScope::Session {
        approval_root: SessionId::parse(SESSION_ID).unwrap(),
        workspace_id: WorkspaceId::parse(OTHER_WORKSPACE_ID).unwrap(),
    };
    let grants = grant_view(vec![other_workspace]);
    let decision = eval_with(
        &plain_request,
        &snapshot,
        SandboxMode::DangerFullAccess,
        &rules,
        &grants,
        None,
    );
    assert_eq!(decision.verdict, ask);
}

#[test]
fn each_action_does_not_imply_another() {
    let snapshot = snapshot();
    let rules = [RuleDecision::Ask {
        grantable: true,
        rule_id: None,
    }];
    let write_effect = write("/Users/dev/project/a");
    let write_request = fs_request(vec![write_effect.clone()]);
    let read_grant = base_grant(
        GRANT_ID,
        &read("/Users/dev/project/a"),
        ExecutionSurfaceId::FS,
    );
    let grants = grant_view(vec![read_grant]);
    let decision = eval_with(
        &write_request,
        &snapshot,
        SandboxMode::DangerFullAccess,
        &rules,
        &grants,
        None,
    );
    assert_eq!(
        decision.verdict,
        AuthorizationVerdict::Ask {
            layer: PolicyLayer::Rule
        }
    );

    let mut read_only = snapshot.clone();
    read_only.active_policy.profile = SandboxMode::ReadOnly;
    read_only.active_policy.actions = vec![Action::FsRead];
    let shell_request_message = shell_request(vec![shell(&["echo", "hi"])]);
    let decision = eval_with(
        &shell_request_message,
        &read_only,
        SandboxMode::DangerFullAccess,
        &[RuleDecision::FallThrough],
        &grant_view(Vec::new()),
        None,
    );
    assert_eq!(
        decision.verdict,
        AuthorizationVerdict::Deny(PolicyDenyReason::Layer(PolicyLayer::Mode))
    );

    let mixed = shell_request(vec![shell(&["echo", "hi"]), read("/Users/dev/project/a")]);
    let decision = eval_default(
        &mixed,
        &[
            RuleDecision::FallThrough,
            RuleDecision::Ask {
                grantable: true,
                rule_id: None,
            },
        ],
    );
    assert_eq!(
        decision.verdict,
        AuthorizationVerdict::Ask {
            layer: PolicyLayer::Rule
        }
    );
}

#[test]
fn ask_is_returned_once_for_the_whole_bundle() {
    let request = fs_request(vec![
        read("/Users/dev/project/a"),
        read("/Users/dev/project/b"),
        read("/Users/dev/project/c"),
    ]);
    let rules = [
        RuleDecision::Ask {
            grantable: true,
            rule_id: None,
        },
        RuleDecision::Ask {
            grantable: true,
            rule_id: None,
        },
        RuleDecision::Ask {
            grantable: true,
            rule_id: None,
        },
    ];
    let decision = eval_default(&request, &rules);
    assert_eq!(
        decision.verdict,
        AuthorizationVerdict::Ask {
            layer: PolicyLayer::Rule
        }
    );
}
