use rsia_core::security::{CompileInputs, compile};
use rsia_protocol::security::{
    Action, EffectiveSecurityPolicy, PolicyIntent, ReadScope, ResourcePolicy, SourceTrust,
};
use rsia_protocol::{ApprovalPolicy, RootMode, SandboxMode, WorkspaceRootView, WorkspaceTrust};

const FIXTURE: &str = include_str!("fixtures/security_compile_golden.json");

fn root(path: &str, mode: RootMode, primary: bool) -> WorkspaceRootView {
    WorkspaceRootView {
        path: path.to_owned(),
        mode,
        primary,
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

fn golden_intent(name: &str) -> PolicyIntent {
    let (profile, read_scope, approval) = match name {
        "profile_read_only" => (
            SandboxMode::ReadOnly,
            ReadScope::FullDisk,
            ApprovalPolicy::Ask,
        ),
        "profile_workspace_write" | "non_local_implicit_scope" | "explicit_full_disk_fallback" => (
            SandboxMode::WorkspaceWrite,
            ReadScope::FullDisk,
            ApprovalPolicy::Ask,
        ),
        "profile_danger_full_access"
        | "ceiling_narrows"
        | "non_local_downgrades"
        | "subagent_narrows" => (
            SandboxMode::DangerFullAccess,
            ReadScope::FullDisk,
            ApprovalPolicy::Ask,
        ),
        other => panic!("unknown golden case {other}"),
    };
    PolicyIntent {
        profile,
        read_scope,
        approval,
    }
}

fn golden_inputs<'a>(
    name: &str,
    requested: &'a PolicyIntent,
    roots: &'a [WorkspaceRootView],
    denied: &'a [String],
    trust: &'a WorkspaceTrust,
    parent: &'a EffectiveSecurityPolicy,
) -> CompileInputs<'a> {
    let mut inputs = CompileInputs {
        source: SourceTrust::LocalInteractive,
        requested,
        read_scope_explicit: false,
        ceiling_profile: SandboxMode::DangerFullAccess,
        trust,
        roots,
        denied_paths: denied,
        read_scope_ceiling: ReadScope::FullDisk,
        parent_policy: None,
    };
    match name {
        "ceiling_narrows" => inputs.ceiling_profile = SandboxMode::WorkspaceWrite,
        "non_local_downgrades" | "non_local_implicit_scope" => {
            inputs.source = SourceTrust::NonLocal;
        }
        "explicit_full_disk_fallback" => {
            inputs.read_scope_explicit = true;
            inputs.read_scope_ceiling = ReadScope::Scoped;
        }
        "subagent_narrows" => {
            inputs.source = SourceTrust::Subagent;
            inputs.read_scope_explicit = true;
            inputs.parent_policy = Some(parent);
        }
        _ => {}
    }
    inputs
}

#[test]
fn compile_input_mapping_golden_cases_are_frozen() {
    let fixture: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
    let cases = fixture["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 8);
    let roots = default_roots();
    let denied = default_denied();
    let trust = WorkspaceTrust::Untrusted;
    let parent = parent_policy();

    for case in cases {
        let name = case["name"].as_str().unwrap();
        let requested = golden_intent(name);
        let inputs = golden_inputs(name, &requested, &roots, &denied, &trust, &parent);
        let compiled = compile(&inputs).unwrap();
        assert_eq!(
            serde_json::to_value(&compiled.effective).unwrap(),
            case["effective"],
            "effective mismatch in case {name}"
        );
        assert_eq!(
            serde_json::to_value(&compiled.narrowed_reasons).unwrap(),
            case["narrowed_reasons"],
            "reasons mismatch in case {name}"
        );
    }
}
