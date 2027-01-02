use rsia_core::security::{CompileError, CompileInputs, CompiledPolicy, compile};
use rsia_protocol::security::{
    Action, EffectiveSecurityPolicy, PolicyIntent, PolicyNarrowingReason, ReadScope,
    ResourcePolicy, SourceTrust,
};
use rsia_protocol::{ApprovalPolicy, RootMode, SandboxMode, WorkspaceRootView, WorkspaceTrust};

fn root(path: &str, mode: RootMode, primary: bool) -> WorkspaceRootView {
    WorkspaceRootView {
        path: path.to_owned(),
        mode,
        primary,
    }
}

fn intent(profile: SandboxMode, read_scope: ReadScope, approval: ApprovalPolicy) -> PolicyIntent {
    PolicyIntent {
        profile,
        read_scope,
        approval,
    }
}

fn default_roots() -> Vec<WorkspaceRootView> {
    vec![
        root("/Users/dev/project", RootMode::Rw, true),
        root("/Users/dev/project-ro", RootMode::Ro, false),
    ]
}

fn default_denied() -> Vec<String> {
    vec![
        "/Users/dev/project/.env".to_owned(),
        "/Users/dev/project/.git/objects".to_owned(),
    ]
}

fn compile_inputs<'a>(
    requested: &'a PolicyIntent,
    roots: &'a [WorkspaceRootView],
    denied_paths: &'a [String],
    trust: &'a WorkspaceTrust,
) -> CompileInputs<'a> {
    CompileInputs {
        source: SourceTrust::LocalInteractive,
        requested,
        read_scope_explicit: false,
        ceiling_profile: SandboxMode::DangerFullAccess,
        trust,
        roots,
        denied_paths,
        read_scope_ceiling: ReadScope::FullDisk,
        parent_policy: None,
    }
}

fn compile_defaults(requested: &PolicyIntent) -> Result<CompiledPolicy, CompileError> {
    let roots = default_roots();
    let denied = default_denied();
    let trust = WorkspaceTrust::Untrusted;
    compile(&compile_inputs(requested, &roots, &denied, &trust))
}

fn parent_policy() -> EffectiveSecurityPolicy {
    EffectiveSecurityPolicy {
        profile: SandboxMode::ReadOnly,
        source: SourceTrust::LocalInteractive,
        trust: WorkspaceTrust::Trusted,
        read_scope: ReadScope::Scoped,
        actions: vec![Action::FsRead, Action::ShellExec],
        resources: ResourcePolicy {
            workspace_roots: vec![root("/Users/dev/project", RootMode::Ro, true)],
            denied_paths: vec!["/Users/dev/project/.env".to_owned()],
        },
        approval: ApprovalPolicy::Ask,
    }
}

fn matching_parent(approval: ApprovalPolicy) -> EffectiveSecurityPolicy {
    EffectiveSecurityPolicy {
        profile: SandboxMode::WorkspaceWrite,
        source: SourceTrust::LocalInteractive,
        trust: WorkspaceTrust::Untrusted,
        read_scope: ReadScope::FullDisk,
        actions: vec![Action::FsRead, Action::FsWrite, Action::ShellExec],
        resources: ResourcePolicy {
            workspace_roots: default_roots(),
            denied_paths: default_denied(),
        },
        approval,
    }
}

#[test]
fn profile_maps_to_the_fixed_action_baseline() {
    for (profile, expected_actions) in [
        (
            SandboxMode::ReadOnly,
            vec![Action::FsRead, Action::ShellExec],
        ),
        (
            SandboxMode::WorkspaceWrite,
            vec![Action::FsRead, Action::FsWrite, Action::ShellExec],
        ),
        (
            SandboxMode::DangerFullAccess,
            vec![Action::FsRead, Action::FsWrite, Action::ShellExec],
        ),
    ] {
        let requested = intent(profile, ReadScope::FullDisk, ApprovalPolicy::Ask);
        let compiled = compile_defaults(&requested).unwrap();
        assert_eq!(compiled.effective.profile, profile);
        assert_eq!(compiled.effective.actions, expected_actions);
        assert_eq!(compiled.effective.source, SourceTrust::LocalInteractive);
        assert_eq!(compiled.effective.trust, WorkspaceTrust::Untrusted);
        assert_eq!(compiled.effective.approval, ApprovalPolicy::Ask);
        assert_eq!(compiled.effective.read_scope, ReadScope::FullDisk);
        assert!(compiled.narrowed_reasons.is_empty());
    }
}

#[test]
fn ceiling_profile_narrows_and_records_ceiling() {
    let roots = default_roots();
    let denied = default_denied();
    let trust = WorkspaceTrust::Untrusted;

    let requested = intent(
        SandboxMode::DangerFullAccess,
        ReadScope::FullDisk,
        ApprovalPolicy::Ask,
    );
    let mut inputs = compile_inputs(&requested, &roots, &denied, &trust);
    inputs.ceiling_profile = SandboxMode::WorkspaceWrite;
    let compiled = compile(&inputs).unwrap();
    assert_eq!(compiled.effective.profile, SandboxMode::WorkspaceWrite);
    assert_eq!(
        compiled.narrowed_reasons,
        vec![PolicyNarrowingReason::Ceiling]
    );

    let requested = intent(
        SandboxMode::WorkspaceWrite,
        ReadScope::FullDisk,
        ApprovalPolicy::Ask,
    );
    let mut inputs = compile_inputs(&requested, &roots, &denied, &trust);
    inputs.ceiling_profile = SandboxMode::ReadOnly;
    let compiled = compile(&inputs).unwrap();
    assert_eq!(compiled.effective.profile, SandboxMode::ReadOnly);
    assert!(!compiled.effective.actions.contains(&Action::FsWrite));
    assert_eq!(
        compiled.narrowed_reasons,
        vec![PolicyNarrowingReason::Ceiling]
    );

    for ceiling in [SandboxMode::WorkspaceWrite, SandboxMode::DangerFullAccess] {
        let requested = intent(
            SandboxMode::WorkspaceWrite,
            ReadScope::FullDisk,
            ApprovalPolicy::Ask,
        );
        let mut inputs = compile_inputs(&requested, &roots, &denied, &trust);
        inputs.ceiling_profile = ceiling;
        let compiled = compile(&inputs).unwrap();
        assert_eq!(compiled.effective.profile, SandboxMode::WorkspaceWrite);
        assert!(compiled.narrowed_reasons.is_empty());
    }
}

#[test]
fn non_local_downgrades_danger_full_access_and_records_origin() {
    let roots = default_roots();
    let denied = default_denied();
    let trust = WorkspaceTrust::Untrusted;

    let requested = intent(
        SandboxMode::DangerFullAccess,
        ReadScope::FullDisk,
        ApprovalPolicy::Ask,
    );
    let mut inputs = compile_inputs(&requested, &roots, &denied, &trust);
    inputs.source = SourceTrust::NonLocal;
    inputs.read_scope_explicit = true;
    let compiled = compile(&inputs).unwrap();
    assert_eq!(compiled.effective.profile, SandboxMode::WorkspaceWrite);
    assert_eq!(compiled.effective.read_scope, ReadScope::FullDisk);
    assert_eq!(
        compiled.narrowed_reasons,
        vec![PolicyNarrowingReason::Origin]
    );

    let mut inputs = compile_inputs(&requested, &roots, &denied, &trust);
    inputs.source = SourceTrust::NonLocal;
    inputs.read_scope_explicit = true;
    inputs.ceiling_profile = SandboxMode::WorkspaceWrite;
    let compiled = compile(&inputs).unwrap();
    assert_eq!(compiled.effective.profile, SandboxMode::WorkspaceWrite);
    assert_eq!(
        compiled.narrowed_reasons,
        vec![PolicyNarrowingReason::Ceiling]
    );

    let requested = intent(
        SandboxMode::WorkspaceWrite,
        ReadScope::FullDisk,
        ApprovalPolicy::Ask,
    );
    let mut inputs = compile_inputs(&requested, &roots, &denied, &trust);
    inputs.source = SourceTrust::NonLocal;
    inputs.read_scope_explicit = true;
    let compiled = compile(&inputs).unwrap();
    assert_eq!(compiled.effective.profile, SandboxMode::WorkspaceWrite);
    assert!(compiled.narrowed_reasons.is_empty());
}

#[test]
fn non_local_without_explicit_read_scope_narrows_to_scoped_with_origin() {
    let roots = default_roots();
    let denied = default_denied();
    let trust = WorkspaceTrust::Untrusted;
    let requested = intent(
        SandboxMode::WorkspaceWrite,
        ReadScope::FullDisk,
        ApprovalPolicy::Ask,
    );

    let mut inputs = compile_inputs(&requested, &roots, &denied, &trust);
    inputs.source = SourceTrust::NonLocal;
    let compiled = compile(&inputs).unwrap();
    assert_eq!(compiled.effective.read_scope, ReadScope::Scoped);
    assert_eq!(
        compiled.narrowed_reasons,
        vec![PolicyNarrowingReason::Origin]
    );

    inputs.read_scope_explicit = true;
    let compiled = compile(&inputs).unwrap();
    assert_eq!(compiled.effective.read_scope, ReadScope::FullDisk);
    assert!(compiled.narrowed_reasons.is_empty());
}

#[test]
fn approval_never_narrows_implicit_read_scope_to_scoped() {
    let roots = default_roots();
    let denied = default_denied();
    let trust = WorkspaceTrust::Untrusted;

    let requested = intent(
        SandboxMode::WorkspaceWrite,
        ReadScope::FullDisk,
        ApprovalPolicy::Never,
    );
    let inputs = compile_inputs(&requested, &roots, &denied, &trust);
    let compiled = compile(&inputs).unwrap();
    assert_eq!(compiled.effective.read_scope, ReadScope::Scoped);
    assert_eq!(
        compiled.narrowed_reasons,
        vec![PolicyNarrowingReason::Origin]
    );

    let mut explicit = compile_inputs(&requested, &roots, &denied, &trust);
    explicit.read_scope_explicit = true;
    let compiled = compile(&explicit).unwrap();
    assert_eq!(compiled.effective.read_scope, ReadScope::FullDisk);
    assert!(compiled.narrowed_reasons.is_empty());

    for approval in [ApprovalPolicy::Ask, ApprovalPolicy::Always] {
        let requested = intent(SandboxMode::WorkspaceWrite, ReadScope::FullDisk, approval);
        let compiled = compile_defaults(&requested).unwrap();
        assert_eq!(compiled.effective.read_scope, ReadScope::FullDisk);
        assert!(compiled.narrowed_reasons.is_empty());
    }
}

#[test]
fn explicit_full_disk_limitation_records_read_scope_fallback() {
    let roots = default_roots();
    let denied = default_denied();
    let trust = WorkspaceTrust::Untrusted;
    let requested = intent(
        SandboxMode::WorkspaceWrite,
        ReadScope::FullDisk,
        ApprovalPolicy::Ask,
    );

    let mut inputs = compile_inputs(&requested, &roots, &denied, &trust);
    inputs.read_scope_explicit = true;
    inputs.read_scope_ceiling = ReadScope::Scoped;
    let compiled = compile(&inputs).unwrap();
    assert_eq!(compiled.effective.read_scope, ReadScope::Scoped);
    assert_eq!(
        compiled.narrowed_reasons,
        vec![PolicyNarrowingReason::ReadScopeFallback]
    );

    let mut inputs = compile_inputs(&requested, &roots, &denied, &trust);
    inputs.read_scope_ceiling = ReadScope::Scoped;
    let compiled = compile(&inputs).unwrap();
    assert_eq!(compiled.effective.read_scope, ReadScope::Scoped);
    assert_eq!(
        compiled.narrowed_reasons,
        vec![PolicyNarrowingReason::ReadScopeFallback]
    );

    let requested = intent(
        SandboxMode::WorkspaceWrite,
        ReadScope::Scoped,
        ApprovalPolicy::Ask,
    );
    let mut inputs = compile_inputs(&requested, &roots, &denied, &trust);
    inputs.read_scope_explicit = true;
    inputs.read_scope_ceiling = ReadScope::FullDisk;
    let compiled = compile(&inputs).unwrap();
    assert_eq!(compiled.effective.read_scope, ReadScope::Scoped);
    assert!(compiled.narrowed_reasons.is_empty());
}

#[test]
fn the_producer_default_is_scoped_with_read_scope_not_explicit() {
    let roots = default_roots();
    let denied = default_denied();
    let trust = WorkspaceTrust::Untrusted;
    let requested = intent(
        SandboxMode::WorkspaceWrite,
        ReadScope::Scoped,
        ApprovalPolicy::Ask,
    );
    let inputs = compile_inputs(&requested, &roots, &denied, &trust);
    assert!(!inputs.read_scope_explicit);
    let compiled = compile(&inputs).unwrap();
    assert_eq!(compiled.effective.read_scope, ReadScope::Scoped);
    assert!(
        !compiled
            .narrowed_reasons
            .contains(&PolicyNarrowingReason::ReadScopeFallback)
    );
    assert!(
        !compiled
            .narrowed_reasons
            .contains(&PolicyNarrowingReason::Origin)
    );
    assert_eq!(ReadScope::default(), ReadScope::FullDisk);
}

#[test]
fn a_scoped_ceiling_falls_back_full_disk_and_records_the_reason() {
    let roots = default_roots();
    let denied = default_denied();
    let trust = WorkspaceTrust::Untrusted;
    let requested = intent(
        SandboxMode::WorkspaceWrite,
        ReadScope::FullDisk,
        ApprovalPolicy::Ask,
    );
    let mut inputs = compile_inputs(&requested, &roots, &denied, &trust);
    inputs.read_scope_explicit = true;
    inputs.read_scope_ceiling = ReadScope::Scoped;
    let compiled = compile(&inputs).unwrap();
    assert_eq!(compiled.effective.read_scope, ReadScope::Scoped);
    assert_eq!(
        compiled.narrowed_reasons,
        vec![PolicyNarrowingReason::ReadScopeFallback]
    );
}

#[test]
fn non_local_explicit_full_disk_stays_full_disk_without_a_scoped_ceiling() {
    let roots = default_roots();
    let denied = default_denied();
    let trust = WorkspaceTrust::Untrusted;
    let requested = intent(
        SandboxMode::WorkspaceWrite,
        ReadScope::FullDisk,
        ApprovalPolicy::Ask,
    );
    let mut inputs = compile_inputs(&requested, &roots, &denied, &trust);
    inputs.source = SourceTrust::NonLocal;
    inputs.read_scope_explicit = true;
    let compiled = compile(&inputs).unwrap();
    assert_eq!(compiled.effective.read_scope, ReadScope::FullDisk);
    assert!(compiled.narrowed_reasons.is_empty());

    inputs.read_scope_ceiling = ReadScope::Scoped;
    let compiled = compile(&inputs).unwrap();
    assert_eq!(compiled.effective.read_scope, ReadScope::Scoped);
    assert_eq!(
        compiled.narrowed_reasons,
        vec![PolicyNarrowingReason::ReadScopeFallback]
    );
}

#[test]
fn read_scope_takes_the_narrowest_across_requested_ceiling_and_source() {
    let roots = default_roots();
    let denied = default_denied();
    let trust = WorkspaceTrust::Untrusted;
    let requested = intent(
        SandboxMode::DangerFullAccess,
        ReadScope::FullDisk,
        ApprovalPolicy::Ask,
    );

    let mut inputs = compile_inputs(&requested, &roots, &denied, &trust);
    inputs.read_scope_explicit = true;
    inputs.ceiling_profile = SandboxMode::WorkspaceWrite;
    inputs.read_scope_ceiling = ReadScope::Scoped;
    let compiled = compile(&inputs).unwrap();
    assert_eq!(compiled.effective.profile, SandboxMode::WorkspaceWrite);
    assert_eq!(compiled.effective.read_scope, ReadScope::Scoped);
    assert_eq!(
        compiled.narrowed_reasons,
        vec![
            PolicyNarrowingReason::Ceiling,
            PolicyNarrowingReason::ReadScopeFallback
        ]
    );

    let requested = intent(
        SandboxMode::WorkspaceWrite,
        ReadScope::Scoped,
        ApprovalPolicy::Ask,
    );
    let mut inputs = compile_inputs(&requested, &roots, &denied, &trust);
    inputs.source = SourceTrust::NonLocal;
    let compiled = compile(&inputs).unwrap();
    assert_eq!(compiled.effective.read_scope, ReadScope::Scoped);
    assert!(compiled.narrowed_reasons.is_empty());
}

#[test]
fn subagent_narrows_by_parent_policy_and_records_origin() {
    let parent = parent_policy();
    let roots = default_roots();
    let denied = default_denied();
    let trust = WorkspaceTrust::Untrusted;
    let requested = intent(
        SandboxMode::DangerFullAccess,
        ReadScope::FullDisk,
        ApprovalPolicy::Ask,
    );
    let mut inputs = compile_inputs(&requested, &roots, &denied, &trust);
    inputs.source = SourceTrust::Subagent;
    inputs.read_scope_explicit = true;
    inputs.parent_policy = Some(&parent);

    let compiled = compile(&inputs).unwrap();
    assert_eq!(compiled.effective.profile, SandboxMode::ReadOnly);
    assert_eq!(
        compiled.effective.actions,
        vec![Action::FsRead, Action::ShellExec]
    );
    assert_eq!(
        compiled.effective.resources.workspace_roots,
        vec![root("/Users/dev/project", RootMode::Ro, true)]
    );
    assert_eq!(
        compiled.effective.resources.denied_paths,
        vec![
            "/Users/dev/project/.env".to_owned(),
            "/Users/dev/project/.git/objects".to_owned()
        ]
    );
    assert_eq!(compiled.effective.read_scope, ReadScope::Scoped);
    assert_eq!(compiled.effective.approval, ApprovalPolicy::Ask);
    assert_eq!(
        compiled.narrowed_reasons,
        vec![PolicyNarrowingReason::Origin]
    );
}

#[test]
fn subagent_approval_is_inherited_not_narrowed() {
    for approval in [ApprovalPolicy::Never, ApprovalPolicy::Always] {
        for parent_approval in [ApprovalPolicy::Ask, ApprovalPolicy::Always] {
            let parent = matching_parent(parent_approval);
            let roots = default_roots();
            let denied = default_denied();
            let trust = WorkspaceTrust::Untrusted;
            let requested = intent(SandboxMode::WorkspaceWrite, ReadScope::FullDisk, approval);
            let mut inputs = compile_inputs(&requested, &roots, &denied, &trust);
            inputs.source = SourceTrust::Subagent;
            inputs.read_scope_explicit = true;
            inputs.parent_policy = Some(&parent);

            let compiled = compile(&inputs).unwrap();
            assert_eq!(compiled.effective.approval, parent_approval);
            assert!(compiled.narrowed_reasons.is_empty());
        }
    }
}

#[test]
fn subagent_roots_and_denied_paths_intersect_and_union() {
    let parent = EffectiveSecurityPolicy {
        profile: SandboxMode::WorkspaceWrite,
        source: SourceTrust::LocalInteractive,
        trust: WorkspaceTrust::Untrusted,
        read_scope: ReadScope::FullDisk,
        actions: vec![Action::FsRead, Action::FsWrite, Action::ShellExec],
        resources: ResourcePolicy {
            workspace_roots: vec![root("/Users/dev/project/", RootMode::Ro, true)],
            denied_paths: vec![
                "/Users/dev/project/.env".to_owned(),
                "/Users/dev/other/.env".to_owned(),
            ],
        },
        approval: ApprovalPolicy::Ask,
    };
    let roots = vec![
        root("/Users/dev/project", RootMode::Rw, true),
        root("/Users/dev/project-ro", RootMode::Ro, false),
        root("/Users/dev/extra", RootMode::Rw, false),
    ];
    let denied = vec!["/Users/dev/project/.env".to_owned()];
    let trust = WorkspaceTrust::Untrusted;
    let requested = intent(
        SandboxMode::WorkspaceWrite,
        ReadScope::FullDisk,
        ApprovalPolicy::Ask,
    );
    let mut inputs = compile_inputs(&requested, &roots, &denied, &trust);
    inputs.source = SourceTrust::Subagent;
    inputs.read_scope_explicit = true;
    inputs.parent_policy = Some(&parent);

    let compiled = compile(&inputs).unwrap();
    assert_eq!(
        compiled.effective.resources.workspace_roots,
        vec![root("/Users/dev/project", RootMode::Ro, true)]
    );
    assert_eq!(
        compiled.effective.resources.denied_paths,
        vec![
            "/Users/dev/other/.env".to_owned(),
            "/Users/dev/project/.env".to_owned()
        ]
    );
    assert_eq!(
        compiled.narrowed_reasons,
        vec![PolicyNarrowingReason::Origin]
    );
}

#[test]
fn subagent_missing_parent_policy_fails_closed() {
    let roots = default_roots();
    let denied = default_denied();
    let trust = WorkspaceTrust::Untrusted;
    let requested = intent(
        SandboxMode::WorkspaceWrite,
        ReadScope::FullDisk,
        ApprovalPolicy::Ask,
    );
    let mut inputs = compile_inputs(&requested, &roots, &denied, &trust);
    inputs.source = SourceTrust::Subagent;
    assert_eq!(compile(&inputs).unwrap_err(), CompileError::MissingInput);
}

#[test]
fn non_subagent_with_parent_policy_fails_closed() {
    let parent = parent_policy();
    let roots = default_roots();
    let denied = default_denied();
    let trust = WorkspaceTrust::Untrusted;
    let requested = intent(
        SandboxMode::WorkspaceWrite,
        ReadScope::FullDisk,
        ApprovalPolicy::Ask,
    );
    for source in [SourceTrust::LocalInteractive, SourceTrust::NonLocal] {
        let mut inputs = compile_inputs(&requested, &roots, &denied, &trust);
        inputs.source = source;
        inputs.parent_policy = Some(&parent);
        assert_eq!(
            compile(&inputs).unwrap_err(),
            CompileError::ConflictingInput
        );
    }
}

#[test]
fn paths_are_normalized_deduplicated_and_sorted() {
    let roots = vec![
        root("/x", RootMode::Rw, true),
        root("/x", RootMode::Ro, false),
        root("/x/./", RootMode::Ro, true),
        root("/x", RootMode::Rw, false),
        root("/Users/dev/./project//", RootMode::Rw, true),
        root("/Users/dev/project/", RootMode::Rw, true),
        root("/a//b/../b/", RootMode::Rw, false),
        root("/a/./b", RootMode::Rw, false),
    ];
    let denied = vec![
        "/b/".to_owned(),
        "/a".to_owned(),
        "/A".to_owned(),
        "/a/./".to_owned(),
    ];
    let trust = WorkspaceTrust::Untrusted;
    let requested = intent(
        SandboxMode::WorkspaceWrite,
        ReadScope::FullDisk,
        ApprovalPolicy::Ask,
    );
    let inputs = compile_inputs(&requested, &roots, &denied, &trust);
    let compiled = compile(&inputs).unwrap();
    assert_eq!(
        compiled.effective.resources.workspace_roots,
        vec![
            root("/Users/dev/project", RootMode::Rw, true),
            root("/a/b", RootMode::Rw, false),
            root("/x", RootMode::Ro, false),
            root("/x", RootMode::Ro, true),
            root("/x", RootMode::Rw, false),
            root("/x", RootMode::Rw, true),
        ]
    );
    assert_eq!(
        compiled.effective.resources.denied_paths,
        vec!["/A".to_owned(), "/a".to_owned(), "/b".to_owned()]
    );

    let roots = vec![root("/", RootMode::Ro, false)];
    let denied = vec![
        "/".to_owned(),
        "/.".to_owned(),
        "//".to_owned(),
        "/..".to_owned(),
    ];
    let inputs = compile_inputs(&requested, &roots, &denied, &trust);
    let compiled = compile(&inputs).unwrap();
    assert_eq!(
        compiled.effective.resources.workspace_roots,
        vec![root("/", RootMode::Ro, false)]
    );
    assert_eq!(
        compiled.effective.resources.denied_paths,
        vec!["/".to_owned()]
    );
}

#[test]
fn relative_or_empty_paths_fail_closed() {
    let roots = default_roots();
    let denied = default_denied();
    let trust = WorkspaceTrust::Untrusted;
    let requested = intent(
        SandboxMode::WorkspaceWrite,
        ReadScope::FullDisk,
        ApprovalPolicy::Ask,
    );
    for invalid in ["Users/dev", "./x", "~/x", ""] {
        let bad_roots = vec![root(invalid, RootMode::Rw, true)];
        let inputs = compile_inputs(&requested, &bad_roots, &denied, &trust);
        assert_eq!(
            compile(&inputs).unwrap_err(),
            CompileError::ConflictingInput,
            "root {invalid:?}"
        );

        let bad_denied = vec![invalid.to_owned()];
        let inputs = compile_inputs(&requested, &roots, &bad_denied, &trust);
        assert_eq!(
            compile(&inputs).unwrap_err(),
            CompileError::ConflictingInput,
            "denied {invalid:?}"
        );
    }
}

#[test]
fn narrowed_reasons_are_deduped_and_ordered() {
    let mut parent = matching_parent(ApprovalPolicy::Ask);
    parent
        .resources
        .denied_paths
        .push("/Users/dev/other/.env".to_owned());
    let roots = default_roots();
    let denied = default_denied();
    let trust = WorkspaceTrust::Untrusted;
    let requested = intent(
        SandboxMode::DangerFullAccess,
        ReadScope::FullDisk,
        ApprovalPolicy::Ask,
    );
    let mut inputs = compile_inputs(&requested, &roots, &denied, &trust);
    inputs.source = SourceTrust::Subagent;
    inputs.read_scope_explicit = true;
    inputs.ceiling_profile = SandboxMode::WorkspaceWrite;
    inputs.read_scope_ceiling = ReadScope::Scoped;
    inputs.parent_policy = Some(&parent);

    let compiled = compile(&inputs).unwrap();
    assert_eq!(
        compiled.narrowed_reasons,
        vec![
            PolicyNarrowingReason::Ceiling,
            PolicyNarrowingReason::Origin,
            PolicyNarrowingReason::ReadScopeFallback
        ]
    );
}

#[test]
fn compile_is_deterministic_and_pure() {
    let requested = intent(
        SandboxMode::DangerFullAccess,
        ReadScope::FullDisk,
        ApprovalPolicy::Ask,
    );
    let roots = default_roots();
    let denied = default_denied();
    let trust = WorkspaceTrust::Untrusted;
    let inputs = compile_inputs(&requested, &roots, &denied, &trust);
    let roots_before = roots.clone();
    let denied_before = denied.clone();

    let first = compile(&inputs).unwrap();
    let second = compile(&inputs).unwrap();
    assert_eq!(first, second);
    assert_eq!(roots, roots_before);
    assert_eq!(denied, denied_before);
}

#[test]
fn danger_full_access_keeps_roots_and_read_only_does_not_rewrite_modes() {
    let roots = vec![root("/Users/dev/project", RootMode::Rw, true)];
    let denied: Vec<String> = Vec::new();
    let trust = WorkspaceTrust::Untrusted;

    let requested = intent(
        SandboxMode::DangerFullAccess,
        ReadScope::FullDisk,
        ApprovalPolicy::Ask,
    );
    let inputs = compile_inputs(&requested, &roots, &denied, &trust);
    let compiled = compile(&inputs).unwrap();
    assert_eq!(
        compiled.effective.resources.workspace_roots,
        vec![root("/Users/dev/project", RootMode::Rw, true)]
    );

    let requested = intent(
        SandboxMode::ReadOnly,
        ReadScope::FullDisk,
        ApprovalPolicy::Ask,
    );
    let inputs = compile_inputs(&requested, &roots, &denied, &trust);
    let compiled = compile(&inputs).unwrap();
    assert_eq!(
        compiled.effective.resources.workspace_roots,
        vec![root("/Users/dev/project", RootMode::Rw, true)]
    );
    assert_eq!(
        compiled.effective.actions,
        vec![Action::FsRead, Action::ShellExec]
    );
}
