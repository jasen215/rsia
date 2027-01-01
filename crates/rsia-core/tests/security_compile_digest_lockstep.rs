use rsia_core::security::{
    CanonicalPolicyInput, CompileInputs, EVALUATOR_VERSION, compile, policy_digest,
};
use rsia_protocol::security::{PolicyIntent, ReadScope, SourceTrust};
use rsia_protocol::{
    ApprovalPolicy, BlobRef, RootMode, SandboxMode, WorkspaceRootView, WorkspaceTrust,
};

fn rule_digest() -> BlobRef {
    BlobRef::parse(&"b".repeat(64)).expect("a 64-digit hex blob ref is valid")
}

fn root(path: &str) -> WorkspaceRootView {
    WorkspaceRootView {
        path: path.to_owned(),
        mode: RootMode::Rw,
        primary: true,
    }
}

#[test]
fn path_deny_projection_changes_the_digest() {
    let requested = PolicyIntent {
        profile: SandboxMode::WorkspaceWrite,
        read_scope: ReadScope::FullDisk,
        approval: ApprovalPolicy::Ask,
    };
    let roots = vec![root("/Users/dev/project")];
    let trust = WorkspaceTrust::Untrusted;
    let denied_a = vec!["/Users/dev/project/.env".to_owned()];
    let denied_b = vec![
        "/Users/dev/project/.env".to_owned(),
        "/Users/dev/project/.ssh".to_owned(),
    ];

    let compile_with = |denied: &[String]| {
        compile(&CompileInputs {
            source: SourceTrust::LocalInteractive,
            requested: &requested,
            read_scope_explicit: false,
            ceiling_profile: SandboxMode::DangerFullAccess,
            trust: &trust,
            roots: &roots,
            denied_paths: denied,
            read_scope_ceiling: ReadScope::FullDisk,
            parent_policy: None,
        })
        .unwrap()
    };
    let with_a = compile_with(&denied_a);
    let with_b = compile_with(&denied_b);
    assert_ne!(
        with_a.effective.resources.denied_paths,
        with_b.effective.resources.denied_paths
    );

    let digest_of = |policy: &rsia_protocol::security::EffectiveSecurityPolicy| {
        policy_digest(&CanonicalPolicyInput {
            evaluator_version: EVALUATOR_VERSION,
            policy: policy.clone(),
            grants: Vec::new(),
            rule_set_digest: rule_digest(),
        })
        .unwrap()
    };
    assert_ne!(digest_of(&with_a.effective), digest_of(&with_b.effective));

    // Non-path deny and Ask/Allow rules are not compiled fields: they reach the
    // decision through `rule_decisions` and the digest through
    // `CanonicalPolicyInput.rule_set_digest` (315.1 §3.5 rule 11), so the same
    // compile inputs always produce the same policy and digest.
    let again = compile_with(&denied_a);
    assert_eq!(with_a, again);
    assert_eq!(digest_of(&with_a.effective), digest_of(&again.effective));
}
