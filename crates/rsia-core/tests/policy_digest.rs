use rsia_core::context::{blob_of, canonical_json};
use rsia_core::security::{
    CanonicalGrant, CanonicalPolicyInput, EVALUATOR_VERSION, MAX_ACTIONS,
    MAX_CANONICAL_POLICY_BYTES, MAX_DENIED_PATHS, MAX_GRANTS, MAX_POLICY_PATH_BYTES,
    MAX_WORKSPACE_ROOTS, POLICY_DIGEST_PREFIX, PolicyCanonicalError, policy_digest,
};
use rsia_core::tools::shell::types::DEFAULT_MAX_COMMAND_BYTES;
use rsia_protocol::security::{
    Action, EffectiveSecurityPolicy, EvaluatorVersion, ExecutionSurfaceId, GrantConstraints,
    GrantId, GrantScope, PolicyDigest, PolicyEpoch, PolicyIntent, Principal, ReadScope,
    ResourcePolicy, ResourceSelector, SecuritySnapshot, SecuritySubject, SourceTrust,
};
use rsia_protocol::{
    AgentId, ApprovalPolicy, BlobRef, PathAccess, RootMode, SandboxMode, SessionId, Timestamp,
    TurnId, WorkspaceId, WorkspaceRootView, WorkspaceTrust,
};
use sha2::{Digest, Sha256};

const SNAPSHOT_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1A";
const AGENT_ID: &str = "dev-agent";
const SESSION_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1D";
const WORKSPACE_ID: &str = "dev-project";
const GRANT_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1H";
const GRANT_ID_B: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1J";
const REQUEST_DIGEST: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const POLICY_DIGEST: &str = "fb20d51621f184644787a6c8149d9ef48839a866129fd3884fcf6ea45e0c3088";
const RULE_SET_DIGEST: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const TIMESTAMP_MS: i64 = 1_793_232_000_000;

const G1_CANONICAL: &str = concat!(
    r#"{"evaluator_version":2,"grants":[],"policy":{"actions":["fs_read","fs_write","shell_exec"],"#,
    r#""approval":"ask","profile":"workspace_write","read_scope":"full_disk","resources":{"#,
    r#""denied_paths":["/Users/dev/project/.env","/Users/dev/project/.git/objects"],"#,
    r#""workspace_roots":[{"mode":"rw","path":"/Users/dev/project","primary":true},"#,
    r#"{"mode":"ro","path":"/Users/dev/project-ro","primary":false}]},"#,
    r#""source":"local_interactive","trust":"untrusted"},"#,
    r#""rule_set_digest":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}"#,
);

fn root(path: &str, mode: RootMode, primary: bool) -> WorkspaceRootView {
    WorkspaceRootView {
        path: path.to_owned(),
        mode,
        primary,
    }
}

fn base_policy() -> EffectiveSecurityPolicy {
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

fn rule_set_digest() -> BlobRef {
    BlobRef::parse(RULE_SET_DIGEST).expect("a 64-digit hex blob ref is valid")
}

fn base_input() -> CanonicalPolicyInput {
    input_from_policy(base_policy())
}

fn input_from_policy(policy: EffectiveSecurityPolicy) -> CanonicalPolicyInput {
    CanonicalPolicyInput {
        evaluator_version: EVALUATOR_VERSION,
        policy,
        grants: Vec::new(),
        rule_set_digest: rule_set_digest(),
    }
}

fn policy_input(
    actions: Vec<Action>,
    roots: Vec<WorkspaceRootView>,
    denied_paths: Vec<String>,
) -> CanonicalPolicyInput {
    let mut policy = base_policy();
    policy.actions = actions;
    policy.resources = ResourcePolicy {
        workspace_roots: roots,
        denied_paths,
    };
    input_from_policy(policy)
}

fn input_with_grants(grants: Vec<CanonicalGrant>) -> CanonicalPolicyInput {
    let mut input = input_from_policy(base_policy());
    input.grants = grants;
    input
}

fn grant(id: &str, path: &str, access: PathAccess) -> CanonicalGrant {
    CanonicalGrant {
        id: GrantId::parse(id).unwrap(),
        authorizer: Principal::User,
        action: Action::FsRead,
        resource: ResourceSelector::Path {
            path: path.to_owned(),
            access,
        },
        execution_surface: ExecutionSurfaceId(ExecutionSurfaceId::FS.to_owned()),
        constraints: GrantConstraints {
            cwd: "/Users/dev/project".to_owned(),
            path_access: None,
            command_prefix: None,
            exact_args_digest: None,
        },
        scope: GrantScope::Session {
            approval_root: SessionId::parse(SESSION_ID).unwrap(),
            workspace_id: WorkspaceId::parse(WORKSPACE_ID).unwrap(),
        },
        expires_at: None,
    }
}

fn command_grant(argv: Vec<String>) -> CanonicalGrant {
    let mut value = grant(GRANT_ID, "/Users/dev/project", PathAccess::Read);
    value.action = Action::ShellExec;
    value.resource = ResourceSelector::Command { argv };
    value
}

fn digest_of(input: &CanonicalPolicyInput) -> PolicyDigest {
    policy_digest(input).expect("digest succeeds")
}

fn digest_hex(input: &CanonicalPolicyInput) -> String {
    digest_of(input).as_str().to_owned()
}

fn json_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn prefixed_hex(prefix: &str, json: &str) -> String {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(prefix.as_bytes());
    bytes.extend_from_slice(&(json.len() as u64).to_le_bytes());
    bytes.extend_from_slice(json.as_bytes());
    json_hex(&Sha256::digest(&bytes))
}

fn g2_input() -> CanonicalPolicyInput {
    let mut input = base_input();
    input.policy.actions = vec![Action::ShellExec, Action::FsWrite, Action::FsRead];
    input.policy.resources.workspace_roots = vec![
        root("/Users/dev/./project-ro//", RootMode::Ro, false),
        root("/Users/dev/project/", RootMode::Rw, true),
    ];
    input.policy.resources.denied_paths = vec![
        "/Users/dev/project/.git/./objects/".to_owned(),
        "/Users/dev/project/sub/../.env".to_owned(),
    ];
    input
}

fn g3_input() -> CanonicalPolicyInput {
    let mut input = base_input();
    input.policy.resources.denied_paths = vec![
        "/Users/dev/project/.env".to_owned(),
        "/Users/dev/project/.env/".to_owned(),
        "/Users/dev/project/.git/objects".to_owned(),
    ];
    input
}

fn g4_input() -> CanonicalPolicyInput {
    policy_input(
        vec![Action::ShellExec, Action::FsWrite, Action::FsRead],
        vec![
            root("/data", RootMode::Rw, false),
            root("/data", RootMode::Ro, true),
            root("/data", RootMode::Ro, false),
            root("/data", RootMode::Rw, true),
        ],
        vec!["/b".to_owned(), "/a".to_owned(), "/A".to_owned()],
    )
}

fn sorted_actions() -> Vec<Action> {
    vec![Action::FsRead, Action::FsWrite, Action::ShellExec]
}

#[test]
fn policy_digest_hashes_prefix_length_prefixed_canonical_json() {
    let input = base_input();
    let json = canonical_json(&serde_json::to_value(&input).unwrap());
    assert_eq!(json, G1_CANONICAL);
    assert_eq!(json.len(), 525);
    assert_eq!(prefixed_hex(POLICY_DIGEST_PREFIX, &json), POLICY_DIGEST);
    assert_eq!(digest_hex(&input), POLICY_DIGEST);
}

#[test]
fn policy_digest_is_domain_separated_from_request_and_blob_digests() {
    let input = base_input();
    let json = canonical_json(&serde_json::to_value(&input).unwrap());
    assert_eq!(
        prefixed_hex("rsia.request/v1", &json),
        "5038be488b218b453e674a398322efa45574cd3ae4554e22a5bc0ad55c7f24f0"
    );
    assert_eq!(
        prefixed_hex("rsia.security.request/v1", &json),
        "9cfc4b8e8db1eec394ec3e6adf1868b2ac1876f727f6be712e9a0331c111d3bb"
    );
    let bare = blob_of(json.as_bytes()).as_str().to_owned();
    let policy = digest_hex(&input);
    assert_ne!(
        policy,
        "5038be488b218b453e674a398322efa45574cd3ae4554e22a5bc0ad55c7f24f0"
    );
    assert_ne!(
        policy,
        "9cfc4b8e8db1eec394ec3e6adf1868b2ac1876f727f6be712e9a0331c111d3bb"
    );
    assert_ne!(policy, bare);
    assert_eq!(POLICY_DIGEST_PREFIX, "rsia.policy/v1");
}

#[test]
fn policy_digest_is_deterministic_and_idempotent() {
    let input = base_input();
    assert_eq!(digest_of(&input), digest_of(&input));
    let cloned = input.clone();
    assert_eq!(digest_of(&input), digest_of(&cloned));
}

#[test]
fn normalized_paths_do_not_change_the_digest_or_entry_count() {
    assert_eq!(digest_hex(&g2_input()), digest_hex(&base_input()));
    assert_eq!(
        digest_hex(&g3_input()),
        "7db25a121c69d14271b9a87d63a580c0d9e34dc52bc8287a5be992dfb9ea38c1"
    );
    assert_ne!(digest_hex(&g3_input()), POLICY_DIGEST);
}

#[test]
fn path_normalization_collapses_dot_segments_and_separators() {
    let normalized_root = digest_hex(&policy_input(
        sorted_actions(),
        vec![root("/a/b", RootMode::Ro, false)],
        Vec::new(),
    ));
    for raw in ["/a/./b", "/a//b", "/a/b/", "/a/x/../b", "/a\\b"] {
        assert_eq!(
            digest_hex(&policy_input(
                sorted_actions(),
                vec![root(raw, RootMode::Ro, false)],
                Vec::new(),
            )),
            normalized_root,
            "root {raw}"
        );
    }
    let normalized_root_a = digest_hex(&policy_input(
        sorted_actions(),
        vec![root("/a", RootMode::Ro, false)],
        Vec::new(),
    ));
    for raw in ["/../a", "/a/", "/a/./"] {
        assert_eq!(
            digest_hex(&policy_input(
                sorted_actions(),
                vec![root(raw, RootMode::Ro, false)],
                Vec::new(),
            )),
            normalized_root_a,
            "root {raw}"
        );
    }
    let normalized_root_c = digest_hex(&policy_input(
        sorted_actions(),
        vec![root("/a/c", RootMode::Ro, false)],
        Vec::new(),
    ));
    assert_eq!(
        digest_hex(&policy_input(
            sorted_actions(),
            vec![root("/a/b/../c", RootMode::Ro, false)],
            Vec::new(),
        )),
        normalized_root_c
    );
    let normalized_denied = digest_hex(&policy_input(
        sorted_actions(),
        Vec::new(),
        vec!["/a/b".to_owned()],
    ));
    for raw in ["/a/./b", "/a//b", "/a/b/", "/a/x/../b", "/a\\b"] {
        assert_eq!(
            digest_hex(&policy_input(
                sorted_actions(),
                Vec::new(),
                vec![raw.to_owned()],
            )),
            normalized_denied,
            "denied {raw}"
        );
    }
    let path_ok = digest_hex(&input_with_grants(vec![grant(
        GRANT_ID,
        "/a/b",
        PathAccess::Read,
    )]));
    for raw in ["/a/./b", "/a//b", "/a/b/", "/a/x/../b", "/a\\b"] {
        assert_eq!(
            digest_hex(&input_with_grants(vec![grant(
                GRANT_ID,
                raw,
                PathAccess::Read
            )])),
            path_ok,
            "grant path {raw}"
        );
    }
    let mut cwd_grant = grant(GRANT_ID, "/a", PathAccess::Read);
    cwd_grant.constraints.cwd = "/a/b".to_owned();
    let cwd_ok = digest_hex(&input_with_grants(vec![cwd_grant.clone()]));
    for raw in ["/a/./b", "/a//b", "/a/b/", "/a/x/../b", "/a\\b"] {
        cwd_grant.constraints.cwd = raw.to_owned();
        assert_eq!(
            digest_hex(&input_with_grants(vec![cwd_grant.clone()])),
            cwd_ok
        );
    }
    let upper = digest_hex(&policy_input(
        sorted_actions(),
        Vec::new(),
        vec!["/A".to_owned()],
    ));
    let lower = digest_hex(&policy_input(
        sorted_actions(),
        Vec::new(),
        vec!["/a".to_owned()],
    ));
    assert_ne!(upper, lower);
}

#[test]
fn path_normalization_preserves_root_slash() {
    let expected = digest_hex(&policy_input(
        sorted_actions(),
        vec![root("/", RootMode::Ro, false)],
        vec!["/".to_owned(), "/".to_owned(), "/a/b".to_owned()],
    ));
    for raw in ["/", "/.", "/..", "//"] {
        let input = policy_input(
            sorted_actions(),
            vec![root(raw, RootMode::Ro, false)],
            vec!["/".to_owned(), "/".to_owned(), "/a/b".to_owned()],
        );
        assert_eq!(digest_hex(&input), expected, "root {raw}");
        let json = canonical_json(&serde_json::to_value(&input).unwrap());
        assert!(!json.contains("\"path\":\"\""));
    }
    assert_eq!(
        expected,
        "69b4c9e3200e897bade56c3836443a154ecfac03ce2c20644aca86ace78ec266"
    );
}

#[test]
fn relative_paths_fail_closed_with_path_not_absolute() {
    let mut inputs = vec![
        policy_input(
            sorted_actions(),
            vec![root("Users/dev/project", RootMode::Ro, false)],
            Vec::new(),
        ),
        policy_input(
            sorted_actions(),
            vec![root("./project", RootMode::Ro, false)],
            Vec::new(),
        ),
        policy_input(
            sorted_actions(),
            vec![root("../project", RootMode::Ro, false)],
            Vec::new(),
        ),
        policy_input(sorted_actions(), Vec::new(), vec!["./cache".to_owned()]),
        policy_input(
            sorted_actions(),
            Vec::new(),
            vec!["relative/file".to_owned()],
        ),
        policy_input(sorted_actions(), Vec::new(), vec![String::new()]),
        policy_input(
            sorted_actions(),
            vec![root("~/x", RootMode::Ro, false)],
            Vec::new(),
        ),
    ];
    inputs.push(input_with_grants(vec![grant(
        GRANT_ID,
        "src/lib.rs",
        PathAccess::Read,
    )]));
    let mut bad_cwd = grant(GRANT_ID, "/a", PathAccess::Read);
    bad_cwd.constraints.cwd = "..".to_owned();
    inputs.push(input_with_grants(vec![bad_cwd]));
    for input in inputs {
        assert_eq!(
            policy_digest(&input),
            Err(PolicyCanonicalError::PathNotAbsolute)
        );
    }
    let argv_grant = command_grant(vec!["cargo".to_owned(), "src/lib.rs".to_owned()]);
    assert!(policy_digest(&input_with_grants(vec![argv_grant])).is_ok());
}

#[test]
fn actions_sort_by_derived_order_and_keep_duplicates() {
    let sorted = policy_input(sorted_actions(), Vec::new(), Vec::new());
    let shuffled = policy_input(
        vec![Action::ShellExec, Action::FsRead, Action::FsWrite],
        Vec::new(),
        Vec::new(),
    );
    assert_eq!(digest_hex(&sorted), digest_hex(&shuffled));
    let once = policy_input(vec![Action::FsRead], Vec::new(), Vec::new());
    let twice = policy_input(vec![Action::FsRead, Action::FsRead], Vec::new(), Vec::new());
    assert_ne!(digest_hex(&once), digest_hex(&twice));
    let without = policy_input(
        vec![Action::FsRead, Action::FsWrite],
        Vec::new(),
        Vec::new(),
    );
    assert_ne!(digest_hex(&sorted), digest_hex(&without));
}

#[test]
fn workspace_roots_sort_by_normalized_path_then_wire_mode_then_primary() {
    assert_eq!(
        digest_hex(&g4_input()),
        "4c00974c4b51d68d6f50896fde11c0f364775ebfc3acc05289f24a2d5b070527"
    );
    let sorted = policy_input(
        sorted_actions(),
        vec![
            root("/data", RootMode::Ro, false),
            root("/data", RootMode::Ro, true),
            root("/data", RootMode::Rw, false),
            root("/data", RootMode::Rw, true),
        ],
        vec!["/A".to_owned(), "/a".to_owned(), "/b".to_owned()],
    );
    assert_eq!(digest_hex(&g4_input()), digest_hex(&sorted));
    let mut mode_changed = sorted.clone();
    mode_changed.policy.resources.workspace_roots[0] = root("/data", RootMode::Rw, false);
    assert_ne!(digest_hex(&sorted), digest_hex(&mode_changed));
    let mut primary_changed = sorted.clone();
    primary_changed.policy.resources.workspace_roots[0] = root("/data", RootMode::Ro, true);
    assert_ne!(digest_hex(&sorted), digest_hex(&primary_changed));
    let mut path_changed = sorted;
    path_changed.policy.resources.workspace_roots[0] = root("/other", RootMode::Ro, false);
    assert_ne!(digest_hex(&g4_input()), digest_hex(&path_changed));
}

#[test]
fn denied_paths_sort_by_utf8_bytes_without_locale() {
    let input = policy_input(
        sorted_actions(),
        base_policy().resources.workspace_roots,
        vec!["/é".to_owned(), "/z".to_owned(), "/Z".to_owned()],
    );
    assert_eq!(
        digest_hex(&input),
        "bd3c61063edc7402e5028d82dda3110dce520f25026b875e045b05a5adc24548"
    );
    let sorted = policy_input(
        sorted_actions(),
        base_policy().resources.workspace_roots,
        vec!["/Z".to_owned(), "/z".to_owned(), "/é".to_owned()],
    );
    assert_eq!(digest_hex(&input), digest_hex(&sorted));
}

#[test]
fn grants_sort_by_grant_id_and_include_every_canonical_field() {
    let first = grant(GRANT_ID, "/Users/dev/project/a", PathAccess::Read);
    let second = grant(GRANT_ID_B, "/Users/dev/project/b", PathAccess::Read);
    let ordered = input_with_grants(vec![first.clone(), second.clone()]);
    let shuffled = input_with_grants(vec![second.clone(), first.clone()]);
    assert_eq!(digest_hex(&ordered), digest_hex(&shuffled));
    let swapped = input_with_grants(vec![
        grant(GRANT_ID, "/Users/dev/project/b", PathAccess::Read),
        grant(GRANT_ID_B, "/Users/dev/project/a", PathAccess::Read),
    ]);
    assert_ne!(digest_hex(&ordered), digest_hex(&swapped));
}

#[test]
fn arrays_are_not_deduplicated() {
    let single = policy_input(sorted_actions(), Vec::new(), vec!["/a".to_owned()]);
    let duplicate = policy_input(
        sorted_actions(),
        Vec::new(),
        vec!["/a".to_owned(), "/a/".to_owned()],
    );
    assert_ne!(digest_hex(&single), digest_hex(&duplicate));
    let one_action = policy_input(vec![Action::FsRead], Vec::new(), Vec::new());
    let two_actions = policy_input(vec![Action::FsRead, Action::FsRead], Vec::new(), Vec::new());
    assert_ne!(digest_hex(&one_action), digest_hex(&two_actions));
    let one_root = policy_input(
        sorted_actions(),
        vec![root("/a", RootMode::Ro, false)],
        Vec::new(),
    );
    let two_roots = policy_input(
        sorted_actions(),
        vec![
            root("/a", RootMode::Ro, false),
            root("/a/", RootMode::Ro, false),
        ],
        Vec::new(),
    );
    assert_ne!(digest_hex(&one_root), digest_hex(&two_roots));
    let one_grant = input_with_grants(vec![grant(GRANT_ID, "/a", PathAccess::Read)]);
    let two_grants = input_with_grants(vec![
        grant(GRANT_ID, "/a", PathAccess::Read),
        grant(GRANT_ID, "/a/", PathAccess::Read),
    ]);
    assert_ne!(digest_hex(&one_grant), digest_hex(&two_grants));
}

#[test]
fn every_effective_policy_field_changes_the_digest() {
    let base = digest_hex(&base_input());
    let mut cases: Vec<(String, CanonicalPolicyInput)> = Vec::new();
    let mutate = |name: &str, change: &dyn Fn(&mut EffectiveSecurityPolicy)| {
        let mut input = base_input();
        change(&mut input.policy);
        (name.to_owned(), input)
    };
    cases.push(mutate("profile ReadOnly", &|p| {
        p.profile = SandboxMode::ReadOnly
    }));
    cases.push(mutate("profile DangerFullAccess", &|p| {
        p.profile = SandboxMode::DangerFullAccess
    }));
    cases.push(mutate("source Subagent", &|p| {
        p.source = SourceTrust::Subagent
    }));
    cases.push(mutate("source NonLocal", &|p| {
        p.source = SourceTrust::NonLocal
    }));
    cases.push(mutate("trust Trusted", &|p| {
        p.trust = WorkspaceTrust::Trusted
    }));
    cases.push(mutate("read_scope Scoped", &|p| {
        p.read_scope = ReadScope::Scoped
    }));
    cases.push(mutate("remove action", &|p| {
        p.actions.pop();
    }));
    cases.push(mutate("add action", &|p| p.actions.push(Action::FsRead)));
    cases.push(mutate("root path", &|p| {
        p.resources.workspace_roots[0].path = "/Users/dev/other".to_owned();
    }));
    cases.push(mutate("root mode", &|p| {
        p.resources.workspace_roots[0].mode = RootMode::Ro;
    }));
    cases.push(mutate("root primary", &|p| {
        p.resources.workspace_roots[0].primary = false;
    }));
    cases.push(mutate("remove root", &|p| {
        p.resources.workspace_roots.pop();
    }));
    cases.push(mutate("add root", &|p| {
        p.resources
            .workspace_roots
            .push(root("/extra", RootMode::Ro, false));
    }));
    cases.push(mutate("add denied path", &|p| {
        p.resources.denied_paths.push("/extra".to_owned());
    }));
    cases.push(mutate("remove denied path", &|p| {
        p.resources.denied_paths.pop();
    }));
    cases.push(mutate("change denied path", &|p| {
        p.resources.denied_paths[0] = "/other".to_owned();
    }));
    cases.push(mutate("approval Never", &|p| {
        p.approval = ApprovalPolicy::Never
    }));
    cases.push(mutate("approval Always", &|p| {
        p.approval = ApprovalPolicy::Always
    }));
    let mut evaluator = base_input();
    evaluator.evaluator_version = EvaluatorVersion(EVALUATOR_VERSION.0 + 1);
    cases.push(("a newer evaluator_version".to_owned(), evaluator));
    for (name, input) in cases {
        assert_ne!(digest_hex(&input), base, "{name}");
    }
}

#[test]
fn every_canonical_grant_field_changes_the_digest() {
    let base_grant = grant(GRANT_ID, "/Users/dev/project/src/lib.rs", PathAccess::Read);
    let base = digest_hex(&input_with_grants(vec![base_grant.clone()]));
    let mut cases = Vec::new();
    let mut changed = base_grant.clone();
    changed.id = GrantId::parse(GRANT_ID_B).unwrap();
    cases.push(("id", changed));
    let mut changed = base_grant.clone();
    changed.authorizer = Principal::Daemon;
    cases.push(("authorizer", changed));
    let mut changed = base_grant.clone();
    changed.action = Action::ShellExec;
    cases.push(("action", changed));
    let mut changed = base_grant.clone();
    changed.resource = ResourceSelector::Path {
        path: "/Users/dev/project/src/main.rs".to_owned(),
        access: PathAccess::Read,
    };
    cases.push(("resource path", changed));
    let mut changed = base_grant.clone();
    changed.resource = ResourceSelector::Path {
        path: "/Users/dev/project/src/lib.rs".to_owned(),
        access: PathAccess::Write,
    };
    cases.push(("resource access", changed));
    let mut changed = base_grant.clone();
    changed.resource = ResourceSelector::Command {
        argv: vec!["cargo".to_owned(), "test".to_owned()],
    };
    cases.push(("resource command", changed));
    let mut changed = base_grant.clone();
    changed.execution_surface = ExecutionSurfaceId(ExecutionSurfaceId::SHELL.to_owned());
    cases.push(("execution_surface", changed));
    let mut changed = base_grant.clone();
    changed.constraints.cwd = "/Users/dev/other".to_owned();
    cases.push(("cwd", changed));
    let mut changed = base_grant.clone();
    changed.constraints.path_access = Some(PathAccess::Read);
    cases.push(("path_access", changed));
    let mut changed = base_grant.clone();
    changed.constraints.command_prefix = Some(vec!["cargo".to_owned(), "test".to_owned()]);
    cases.push(("command_prefix", changed));
    let mut changed = base_grant.clone();
    changed.constraints.exact_args_digest = Some(BlobRef::parse(REQUEST_DIGEST).unwrap());
    cases.push(("exact_args_digest", changed));
    let mut changed = base_grant.clone();
    changed.scope = GrantScope::Turn {
        turn_id: TurnId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1E").unwrap(),
        workspace_id: WorkspaceId::parse(WORKSPACE_ID).unwrap(),
    };
    cases.push(("scope", changed));
    let mut changed = base_grant.clone();
    changed.expires_at = Some(Timestamp::from_millis(TIMESTAMP_MS));
    cases.push(("expires_at", changed));
    for (name, grant) in cases {
        assert_ne!(digest_hex(&input_with_grants(vec![grant])), base, "{name}");
    }
    let mut prefix = base_grant.clone();
    prefix.constraints.command_prefix = Some(vec!["cargo".to_owned(), "test".to_owned()]);
    let mut swapped = prefix.clone();
    swapped.constraints.command_prefix = Some(vec!["test".to_owned(), "cargo".to_owned()]);
    assert_ne!(
        digest_hex(&input_with_grants(vec![prefix])),
        digest_hex(&input_with_grants(vec![swapped]))
    );
    let command = |argv: &[&str]| {
        let mut value = base_grant.clone();
        value.action = Action::ShellExec;
        value.resource = ResourceSelector::Command {
            argv: argv.iter().map(|arg| (*arg).to_owned()).collect(),
        };
        digest_hex(&input_with_grants(vec![value]))
    };
    let cargo_test = command(&["cargo", "test"]);
    assert_ne!(cargo_test, command(&["test", "cargo"]));
    assert_ne!(cargo_test, command(&["cargo", "build"]));
}

#[test]
fn optional_fields_serialize_as_null_never_omitted() {
    let value = grant(GRANT_ID, "/Users/dev/project", PathAccess::Read);
    let json = serde_json::to_value(&value).unwrap();
    assert!(json.as_object().unwrap().contains_key("expires_at"));
    assert!(json["expires_at"].is_null());
    for key in ["path_access", "command_prefix", "exact_args_digest"] {
        assert!(json["constraints"].as_object().unwrap().contains_key(key));
        assert!(json["constraints"][key].is_null());
    }
    let canonical = canonical_json(&json);
    assert!(canonical.contains("\"expires_at\":null"));
    assert_eq!(
        serde_json::from_value::<CanonicalGrant>(json).unwrap(),
        value
    );

    let subject = SecuritySubject {
        agent_id: AgentId::parse(AGENT_ID).unwrap(),
        session_id: SessionId::parse(SESSION_ID).unwrap(),
        turn_id: None,
    };
    let subject_json = serde_json::to_value(&subject).unwrap();
    assert!(subject_json.as_object().unwrap().contains_key("turn_id"));
    assert!(subject_json["turn_id"].is_null());
}

#[test]
fn canonical_grant_has_exactly_the_eight_v1_fields() {
    let value = serde_json::to_value(grant(GRANT_ID, "/a", PathAccess::Read)).unwrap();
    let keys: Vec<&str> = value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    for expected in [
        "id",
        "authorizer",
        "action",
        "resource",
        "execution_surface",
        "constraints",
        "scope",
        "expires_at",
    ] {
        assert!(keys.contains(&expected), "missing {expected}");
    }
    assert_eq!(keys.len(), 8);
    for forbidden in [
        "subject",
        "source_approval_id",
        "created_at",
        "audience",
        "parent_grant",
        "delegable",
    ] {
        assert!(!keys.contains(&forbidden));
    }
    for expected in ["cwd", "path_access", "command_prefix", "exact_args_digest"] {
        assert!(
            value["constraints"]
                .as_object()
                .unwrap()
                .contains_key(expected)
        );
    }
    assert_eq!(value["constraints"].as_object().unwrap().len(), 4);
}

#[test]
fn canonical_policy_input_has_exactly_four_fields() {
    let input = base_input();
    let value = serde_json::to_value(&input).unwrap();
    let keys: Vec<&str> = value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys.len(), 4);
    for expected in ["evaluator_version", "policy", "grants", "rule_set_digest"] {
        assert!(keys.contains(&expected));
    }
    let canonical = canonical_json(&value);
    for forbidden in [
        "policy_epoch",
        "snapshot_id",
        "frozen_at",
        "subject",
        "requested_policy",
        "source_approval_id",
        "created_at",
        "approval_id",
        "permit",
        "permit_state",
        "narrowed_reasons",
    ] {
        assert!(
            !canonical.contains(&format!("\"{forbidden}\"")),
            "unexpected {forbidden}"
        );
    }
}

#[test]
fn excluded_snapshot_fields_do_not_change_the_digest() {
    let snapshot = |snapshot_id: &str,
                    agent: &str,
                    session: &str,
                    epoch: u64,
                    frozen_at: i64,
                    profile: SandboxMode| SecuritySnapshot {
        snapshot_id: rsia_protocol::SnapshotId::parse(snapshot_id).unwrap(),
        subject: SecuritySubject {
            agent_id: AgentId::parse(agent).unwrap(),
            session_id: SessionId::parse(session).unwrap(),
            turn_id: None,
        },
        policy_epoch: PolicyEpoch(epoch),
        requested_policy: PolicyIntent {
            profile,
            read_scope: ReadScope::FullDisk,
            approval: ApprovalPolicy::Ask,
        },
        active_policy: base_policy(),
        ceiling_profile: SandboxMode::DangerFullAccess,
        policy_digest: digest_of(&base_input()),
        evaluator_version: EVALUATOR_VERSION,
        frozen_at: Timestamp::from_millis(frozen_at),
    };
    let first = snapshot(
        SNAPSHOT_ID,
        AGENT_ID,
        SESSION_ID,
        1,
        TIMESTAMP_MS,
        SandboxMode::DangerFullAccess,
    );
    let mut second = first.clone();
    second.snapshot_id = rsia_protocol::SnapshotId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1K").unwrap();
    second.subject.agent_id = AgentId::parse("other-agent").unwrap();
    second.subject.session_id = SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1M").unwrap();
    second.policy_epoch = PolicyEpoch(2);
    second.requested_policy.profile = SandboxMode::ReadOnly;
    second.frozen_at = Timestamp::from_millis(TIMESTAMP_MS + 1);
    let from_snapshot = |snapshot: &SecuritySnapshot| {
        let input = CanonicalPolicyInput {
            evaluator_version: snapshot.evaluator_version,
            policy: snapshot.active_policy.clone(),
            grants: Vec::new(),
            rule_set_digest: rule_set_digest(),
        };
        digest_hex(&input)
    };
    assert_eq!(from_snapshot(&first), POLICY_DIGEST);
    assert_eq!(from_snapshot(&first), from_snapshot(&second));
}

#[test]
fn collection_count_limits_fail_closed_without_truncation() {
    let eight_actions = policy_input(vec![Action::FsRead; 8], Vec::new(), Vec::new());
    assert!(policy_digest(&eight_actions).is_ok());
    let nine_actions = policy_input(vec![Action::FsRead; 9], Vec::new(), Vec::new());
    assert_eq!(
        policy_digest(&nine_actions),
        Err(PolicyCanonicalError::LimitExceeded {
            field: "actions",
            limit: MAX_ACTIONS
        })
    );
    let roots = |count: usize| -> Vec<WorkspaceRootView> {
        (0..count)
            .map(|i| root(&format!("/r{i}"), RootMode::Ro, false))
            .collect()
    };
    assert!(policy_digest(&policy_input(sorted_actions(), roots(64), Vec::new())).is_ok());
    assert_eq!(
        policy_digest(&policy_input(sorted_actions(), roots(65), Vec::new())),
        Err(PolicyCanonicalError::LimitExceeded {
            field: "workspace_roots",
            limit: MAX_WORKSPACE_ROOTS
        })
    );
    let denied = |count: usize| -> Vec<String> { (0..count).map(|i| format!("/d{i}")).collect() };
    assert!(policy_digest(&policy_input(sorted_actions(), Vec::new(), denied(1024))).is_ok());
    assert_eq!(
        policy_digest(&policy_input(sorted_actions(), Vec::new(), denied(1025))),
        Err(PolicyCanonicalError::LimitExceeded {
            field: "denied_paths",
            limit: MAX_DENIED_PATHS
        })
    );
    let one = grant(GRANT_ID, "/a", PathAccess::Read);
    let grants = vec![one; 4097];
    assert_eq!(
        policy_digest(&input_with_grants(grants)),
        Err(PolicyCanonicalError::LimitExceeded {
            field: "grants",
            limit: MAX_GRANTS
        })
    );
}

#[test]
fn path_and_cwd_byte_limits_are_enforced_by_utf8_bytes() {
    let ok_ascii = format!("/{}", "a".repeat(4095));
    let bad_ascii = format!("/{}", "a".repeat(4096));
    let error = Err(PolicyCanonicalError::LimitExceeded {
        field: "path",
        limit: MAX_POLICY_PATH_BYTES,
    });
    let root_ok = policy_input(
        sorted_actions(),
        vec![root(&ok_ascii, RootMode::Ro, false)],
        Vec::new(),
    );
    let root_bad = policy_input(
        sorted_actions(),
        vec![root(&bad_ascii, RootMode::Ro, false)],
        Vec::new(),
    );
    assert!(policy_digest(&root_ok).is_ok());
    assert_eq!(policy_digest(&root_bad), error);
    let denied_ok = policy_input(sorted_actions(), Vec::new(), vec![ok_ascii.clone()]);
    let denied_bad = policy_input(sorted_actions(), Vec::new(), vec![bad_ascii.clone()]);
    assert!(policy_digest(&denied_ok).is_ok());
    assert_eq!(policy_digest(&denied_bad), error);
    assert!(
        policy_digest(&input_with_grants(vec![grant(
            GRANT_ID,
            &ok_ascii,
            PathAccess::Read
        )]))
        .is_ok()
    );
    assert_eq!(
        policy_digest(&input_with_grants(vec![grant(
            GRANT_ID,
            &bad_ascii,
            PathAccess::Read
        )])),
        error
    );
    let mut cwd = grant(GRANT_ID, "/a", PathAccess::Read);
    cwd.constraints.cwd = ok_ascii;
    assert!(policy_digest(&input_with_grants(vec![cwd.clone()])).is_ok());
    cwd.constraints.cwd = bad_ascii;
    assert_eq!(policy_digest(&input_with_grants(vec![cwd])), error);

    let ok_multi = format!("/{}a", "é".repeat(2047));
    let bad_multi = format!("/{}", "é".repeat(2048));
    assert_eq!(ok_multi.len(), 4096);
    assert!(
        policy_digest(&policy_input(
            sorted_actions(),
            vec![root(&ok_multi, RootMode::Ro, false)],
            Vec::new()
        ))
        .is_ok()
    );
    assert_eq!(
        policy_digest(&policy_input(
            sorted_actions(),
            vec![root(&bad_multi, RootMode::Ro, false)],
            Vec::new()
        )),
        error
    );
    assert!(
        policy_digest(&policy_input(
            sorted_actions(),
            Vec::new(),
            vec![ok_multi.clone()]
        ))
        .is_ok()
    );
    assert_eq!(
        policy_digest(&policy_input(
            sorted_actions(),
            Vec::new(),
            vec![bad_multi.clone()]
        )),
        error
    );
    assert!(
        policy_digest(&input_with_grants(vec![grant(
            GRANT_ID,
            &ok_multi,
            PathAccess::Read
        )]))
        .is_ok()
    );
    assert_eq!(
        policy_digest(&input_with_grants(vec![grant(
            GRANT_ID,
            &bad_multi,
            PathAccess::Read
        )])),
        error
    );
    let mut cwd_multi = grant(GRANT_ID, "/a", PathAccess::Read);
    cwd_multi.constraints.cwd = ok_multi;
    assert!(policy_digest(&input_with_grants(vec![cwd_multi.clone()])).is_ok());
    cwd_multi.constraints.cwd = bad_multi;
    assert_eq!(policy_digest(&input_with_grants(vec![cwd_multi])), error);
}

#[test]
fn command_argv_total_bytes_limit_is_sum_of_arg_bytes() {
    let single_ok = command_grant(vec!["a".repeat(65_536)]);
    assert!(policy_digest(&input_with_grants(vec![single_ok])).is_ok());
    let single_bad = command_grant(vec!["a".repeat(65_537)]);
    assert_eq!(
        policy_digest(&input_with_grants(vec![single_bad])),
        Err(PolicyCanonicalError::LimitExceeded {
            field: "command_argv",
            limit: DEFAULT_MAX_COMMAND_BYTES,
        })
    );
    let multi_ok = command_grant(vec!["a".repeat(32_768), "b".repeat(32_768)]);
    assert!(policy_digest(&input_with_grants(vec![multi_ok])).is_ok());
    let multi_bad = command_grant(vec!["a".repeat(32_768), format!("{}b", "b".repeat(32_768))]);
    assert_eq!(
        policy_digest(&input_with_grants(vec![multi_bad])),
        Err(PolicyCanonicalError::LimitExceeded {
            field: "command_argv",
            limit: DEFAULT_MAX_COMMAND_BYTES,
        })
    );
    assert_eq!(DEFAULT_MAX_COMMAND_BYTES, 65_536);
}

fn input_with_canonical_size(target: usize) -> CanonicalPolicyInput {
    let build = |full_paths: usize, tail_chars: usize| {
        let mut paths: Vec<String> = (0..full_paths)
            .map(|_| format!("/{}", "a".repeat(2_999)))
            .collect();
        paths.push(format!("/{}", "a".repeat(tail_chars)));
        policy_input(sorted_actions(), Vec::new(), paths)
    };
    let canonical_len =
        |input: &CanonicalPolicyInput| canonical_json(&serde_json::to_value(input).unwrap()).len();
    let (mut low, mut high) = (0, target / 3_000 + 1);
    while low < high {
        let mid = (low + high).div_ceil(2);
        if canonical_len(&build(mid, 0)) <= target {
            low = mid;
        } else {
            high = mid - 1;
        }
    }
    let input = build(low, target - canonical_len(&build(low, 0)));
    assert_eq!(canonical_len(&input), target);
    input
}

#[test]
fn canonical_json_total_bytes_limit_is_one_mebibyte() {
    let ok = input_with_canonical_size(MAX_CANONICAL_POLICY_BYTES);
    assert!(policy_digest(&ok).is_ok());
    let bad = input_with_canonical_size(MAX_CANONICAL_POLICY_BYTES + 1);
    assert_eq!(
        policy_digest(&bad),
        Err(PolicyCanonicalError::LimitExceeded {
            field: "canonical_json",
            limit: MAX_CANONICAL_POLICY_BYTES,
        })
    );
    assert_eq!(MAX_CANONICAL_POLICY_BYTES, 1_048_576);
}

#[test]
fn limit_checks_precede_encoding_and_report_the_offending_field() {
    let many_actions: Vec<Action> = (0..9).map(|_| Action::FsRead).collect();
    let roots: Vec<WorkspaceRootView> = (0..65)
        .map(|i| root(&format!("/r{i}"), RootMode::Ro, false))
        .collect();
    let both = policy_input(many_actions, roots, Vec::new());
    assert_eq!(
        policy_digest(&both),
        Err(PolicyCanonicalError::LimitExceeded {
            field: "actions",
            limit: MAX_ACTIONS
        })
    );
    let grants = vec![grant(GRANT_ID, "/a", PathAccess::Read); 4097];
    assert_eq!(
        policy_digest(&input_with_grants(grants)),
        Err(PolicyCanonicalError::LimitExceeded {
            field: "grants",
            limit: MAX_GRANTS
        })
    );
    let roots_65: Vec<WorkspaceRootView> = (0..65)
        .map(|i| root(&format!("/r{i}"), RootMode::Ro, false))
        .collect();
    let denied_1025: Vec<String> = (0..1025).map(|i| format!("/d{i}")).collect();
    let both = policy_input(sorted_actions(), roots_65, denied_1025);
    assert_eq!(
        policy_digest(&both),
        Err(PolicyCanonicalError::LimitExceeded {
            field: "workspace_roots",
            limit: MAX_WORKSPACE_ROOTS
        })
    );
}

#[test]
fn path_not_absolute_wins_before_limits_when_both_apply() {
    let many_actions: Vec<Action> = (0..9).map(|_| Action::FsRead).collect();
    let relative = policy_input(
        many_actions,
        vec![root("relative/path", RootMode::Ro, false)],
        Vec::new(),
    );
    assert_eq!(
        policy_digest(&relative),
        Err(PolicyCanonicalError::PathNotAbsolute)
    );
}

#[test]
fn canonical_input_path_has_no_skip_serializing_if() {
    let value = grant(GRANT_ID, "/a", PathAccess::Read);
    let input = input_with_grants(vec![value]);
    let json = serde_json::to_value(&input).unwrap();
    let grant_json = &json["grants"][0];
    assert!(grant_json.as_object().unwrap().contains_key("expires_at"));
    assert!(grant_json["expires_at"].is_null());
    for key in ["path_access", "command_prefix", "exact_args_digest"] {
        assert!(
            grant_json["constraints"]
                .as_object()
                .unwrap()
                .contains_key(key)
        );
        assert!(grant_json["constraints"][key].is_null());
    }
    let subject = SecuritySubject {
        agent_id: AgentId::parse(AGENT_ID).unwrap(),
        session_id: SessionId::parse(SESSION_ID).unwrap(),
        turn_id: None,
    };
    assert!(serde_json::to_value(&subject).unwrap()["turn_id"].is_null());
    assert!(canonical_json(&json).contains("\"cwd\":\"/Users/dev/project\""));
}
