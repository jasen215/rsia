#![allow(dead_code, unused_imports)]
//! The `shell.exec` concurrent admission predicate (spec 52.8 §2.1, §3 rule 1).
//!
//! `may_overlap` is the single predicate: it reads only the frozen
//! `plan.verdict` (`level` and each finding's `kind`), the fields of the one
//! parsed `ShellRequest`, and the sticky switch, in the fixed order C1
//! dependency, C2 session, C3 not safe, C4 network.

use crate::support;

use rsia_core::permissions::RiskKind;
use rsia_core::tools::policy::{HookFacts, OverlapAdmission, OverlapReason};
use rsia_core::tools::shell::{
    Access, Plan, RiskFinding, RiskLevel, RiskVerdict, ShellEscalation, ShellRequest, evaluate,
    may_overlap,
};
use support::shell::{command_request, fixture, request as request_argv};

/// A plan for one safe command under the shared fixture policy.
fn safe_plan() -> (Plan, support::shell::Fixture) {
    let fixture = fixture();
    let request = request_argv(&["ls"]);
    let plan = evaluate(&request, &fixture.policy, &fixture.rw, None).expect("ls evaluates");
    assert_eq!(plan.verdict.level, RiskLevel::Safe, "ls stays Safe");
    (plan, fixture)
}

fn with_network(plan: &mut Plan) {
    plan.verdict.findings.push(RiskFinding {
        rule_id: "test.network".to_owned(),
        reason: "network".to_owned(),
        kind: RiskKind::Network,
    });
}

#[test]
fn a01_safe_commands_may_overlap() {
    let fixture = fixture();
    for request in [
        request_argv(&["ls"]),
        request_argv(&["echo", "hi"]),
        request_argv(&["git", "status"]),
    ] {
        let plan = evaluate(&request, &fixture.policy, &fixture.rw, None).expect("evaluates");
        assert_eq!(plan.verdict.level, RiskLevel::Safe, "{request:?}");
        assert_eq!(
            may_overlap(&plan, &request, false),
            OverlapAdmission::Allow,
            "{request:?}"
        );
    }
}

#[test]
fn a02_wait_for_previous_is_a_dependency_barrier() {
    let (plan, _fixture) = safe_plan();
    let mut request = request_argv(&["ls"]);
    request.wait_for_previous = true;
    assert_eq!(
        may_overlap(&plan, &request, false),
        OverlapAdmission::Barrier(OverlapReason::Dependency)
    );
}

#[test]
fn a03_an_escalated_request_is_a_session_barrier() {
    let (plan, _fixture) = safe_plan();
    let mut request = request_argv(&["ls"]);
    request.escalate = Some(ShellEscalation {
        root: "/tmp/x".to_owned(),
        access: Access::Read,
    });
    assert_eq!(
        may_overlap(&plan, &request, false),
        OverlapAdmission::Barrier(OverlapReason::Session)
    );
}

#[test]
fn a03b_an_explicit_session_window_is_a_session_barrier() {
    let (plan, _fixture) = safe_plan();
    for (yield_ms, pty) in [(Some(0), None), (Some(500), None), (None, Some(true))] {
        let mut request = request_argv(&["ls"]);
        request.yield_ms = yield_ms;
        request.pty = pty;
        assert_eq!(
            may_overlap(&plan, &request, false),
            OverlapAdmission::Barrier(OverlapReason::Session),
            "yield_ms={yield_ms:?} pty={pty:?}"
        );
    }
    let mut one_shot = request_argv(&["ls"]);
    one_shot.pty = Some(false);
    assert_eq!(
        may_overlap(&plan, &one_shot, false),
        OverlapAdmission::Allow,
        "pty: false is the same as no pty (52.4 §3 rule 4)"
    );
}

#[test]
fn a03c_a_sticky_reuse_call_is_a_session_barrier() {
    let (plan, fixture) = safe_plan();
    let mut sticky_request = command_request("ls");
    let sticky_plan = evaluate(&sticky_request, &fixture.policy, &fixture.rw, None)
        .expect("a sticky command evaluates");
    assert_eq!(
        may_overlap(&sticky_plan, &sticky_request, true),
        OverlapAdmission::Barrier(OverlapReason::Session),
        "sticky reuse must not share a concurrent segment (52.6 §3 rule 5)"
    );
    assert_eq!(
        may_overlap(&sticky_plan, &sticky_request, false),
        OverlapAdmission::Allow,
        "without sticky reuse the same command may overlap"
    );
    sticky_request.yield_ms = Some(0);
    assert_eq!(
        may_overlap(&plan, &sticky_request, false),
        OverlapAdmission::Barrier(OverlapReason::Session)
    );
}

#[test]
fn a04_a_non_safe_level_is_a_barrier() {
    let fixture = fixture();
    let write = command_request("touch x");
    let plan = evaluate(&write, &fixture.policy, &fixture.rw, None).expect("touch evaluates");
    assert_eq!(plan.verdict.level, RiskLevel::Low);
    assert_eq!(
        may_overlap(&plan, &write, false),
        OverlapAdmission::Barrier(OverlapReason::NotSafe)
    );
    let destructive = command_request("rm -rf x");
    let plan = evaluate(&destructive, &fixture.policy, &fixture.rw, None).expect("evaluates");
    assert_eq!(plan.verdict.level, RiskLevel::Confirm);
    assert_eq!(
        may_overlap(&plan, &destructive, false),
        OverlapAdmission::Barrier(OverlapReason::NotSafe)
    );
    // `echo $(ls)` is provably read-only since spec 52.13 recurses command
    // substitutions, so a still-opaque structure stands in for the barrier row.
    let opaque = command_request("case $x in a) ls; esac");
    let plan = evaluate(&opaque, &fixture.policy, &fixture.rw, None).expect("evaluates");
    assert_ne!(plan.verdict.level, RiskLevel::Safe);
    assert_eq!(
        may_overlap(&plan, &opaque, false),
        OverlapAdmission::Barrier(OverlapReason::NotSafe)
    );
    let substitution = command_request("echo \"$(ls)\"");
    let plan = evaluate(&substitution, &fixture.policy, &fixture.rw, None).expect("evaluates");
    assert_eq!(plan.verdict.level, RiskLevel::Safe);
    assert_eq!(
        may_overlap(&plan, &substitution, false),
        OverlapAdmission::Allow
    );
    let (mut plan, _fixture) = safe_plan();
    let request = request_argv(&["ls"]);
    for level in [RiskLevel::Contained, RiskLevel::Confirm, RiskLevel::Deny] {
        plan.verdict = RiskVerdict::new(level);
        assert_eq!(
            may_overlap(&plan, &request, false),
            OverlapAdmission::Barrier(OverlapReason::NotSafe),
            "{level:?}"
        );
    }
}

#[test]
fn a05_a_network_finding_is_a_barrier_even_when_the_level_is_safe() {
    let fixture = fixture();
    let request = request_argv(&["curl", "https://example.com"]);
    let plan = evaluate(&request, &fixture.policy, &fixture.rw, None).expect("curl evaluates");
    assert_eq!(
        plan.verdict.level,
        RiskLevel::Safe,
        "RemoteFetch keeps Safe"
    );
    assert!(
        plan.verdict
            .findings
            .iter()
            .any(|finding| finding.kind == RiskKind::Network),
        "{:?}",
        plan.verdict.findings
    );
    assert_eq!(
        may_overlap(&plan, &request, false),
        OverlapAdmission::Barrier(OverlapReason::Network)
    );
}

#[test]
fn a06_the_criteria_run_in_order_and_the_first_failure_wins() {
    let (mut plan, _fixture) = safe_plan();
    let mut request = command_request("rm -rf x");
    request.wait_for_previous = true;
    // C1 beats C3 even when the plan is Confirm.
    plan.verdict = RiskVerdict::new(RiskLevel::Confirm);
    assert_eq!(
        may_overlap(&plan, &request, false),
        OverlapAdmission::Barrier(OverlapReason::Dependency)
    );
    request.wait_for_previous = false;
    request.escalate = Some(ShellEscalation {
        root: "/tmp/x".to_owned(),
        access: Access::Read,
    });
    // C2 beats C3.
    assert_eq!(
        may_overlap(&plan, &request, false),
        OverlapAdmission::Barrier(OverlapReason::Session)
    );
    request.escalate = None;
    with_network(&mut plan);
    // C3 beats C4.
    assert_eq!(
        may_overlap(&plan, &request, false),
        OverlapAdmission::Barrier(OverlapReason::NotSafe)
    );
}

#[test]
fn a07_only_a_network_finding_blocks_a_safe_plan() {
    let (mut plan, _fixture) = safe_plan();
    let request = request_argv(&["ls"]);
    plan.verdict.findings.push(RiskFinding {
        rule_id: "test.other".to_owned(),
        reason: "other".to_owned(),
        kind: RiskKind::Other,
    });
    assert_eq!(may_overlap(&plan, &request, false), OverlapAdmission::Allow);
}

#[test]
fn a08_the_predicate_reads_only_the_verdict_and_the_request() {
    let (mut plan, _fixture) = safe_plan();
    let request = request_argv(&["ls"]);
    plan.paths.clear();
    plan.destructive_targets.push("x".to_owned());
    plan.policy_writes.push("src/main.rs".to_owned());
    assert_eq!(may_overlap(&plan, &request, false), OverlapAdmission::Allow);
    plan.verdict = RiskVerdict::new(RiskLevel::Low);
    assert_eq!(
        may_overlap(&plan, &request, false),
        OverlapAdmission::Barrier(OverlapReason::NotSafe)
    );
}

#[test]
fn a09_overlap_reason_has_fixed_string_names() {
    let names = [
        (OverlapReason::Dependency, "dependency"),
        (OverlapReason::Session, "session"),
        (OverlapReason::NotSafe, "not_safe"),
        (OverlapReason::Network, "network"),
        (OverlapReason::FactsMissing, "facts_missing"),
    ];
    for (reason, name) in names {
        assert_eq!(reason.as_str(), name);
    }
    assert_eq!(OverlapAdmission::Allow.as_str(), "allow");
    assert_eq!(
        OverlapAdmission::Barrier(OverlapReason::Network).as_str(),
        "network"
    );
}

#[test]
fn a10_hook_facts_defaults_to_a_facts_missing_barrier() {
    let facts = HookFacts::default();
    assert_eq!(
        facts.overlap,
        OverlapAdmission::Barrier(OverlapReason::FactsMissing)
    );
    assert_eq!(
        OverlapAdmission::default(),
        OverlapAdmission::Barrier(OverlapReason::FactsMissing),
        "the default is the fail-closed barrier"
    );
    let copy: OverlapAdmission = facts.overlap;
    assert_eq!(copy, facts.overlap);
}

// --- H group: the shell hook publishes the overlap fact on the same plan ---

use std::sync::Arc;

use rsia_core::permissions::EffectiveRoots;
use rsia_core::tools::policy::ToolPolicyHook;
use rsia_core::tools::shell::{
    ExecutionBackend, SandboxCapabilities, ShellOrigin, ShellPolicyHook, ShellToolConfig,
    UnavailableRebinder,
};
use rsia_extension::{ToolCall, ToolId};
use rsia_protocol::ToolCallId;
use support::policy::turn_context;
use support::shell::{RecordingAudit, RecordingExecutor, redaction};

fn hook_config() -> (ShellToolConfig, tempfile::TempDir) {
    let fixture = fixture();
    let config = ShellToolConfig {
        sticky: None,
        session_policy: None,
        policy: fixture.policy,
        cwd: fixture.rw,
        executor: Arc::new(RecordingExecutor::new(b"", b"")),
        audit: Arc::new(RecordingAudit::default()),
        redaction: redaction(),
        roots: Vec::new(),
        rebind: Arc::new(UnavailableRebinder),
        git_author: None,
        client_env: None,
        origin: ShellOrigin::Agent,
        remember_git_session: true,
        execution: ExecutionBackend::Process,
        policy_integrity: None,
        sessions: None,
        foreground_budget_ms: None,
        spill_dir: None,
    };
    (config, fixture.temp)
}

fn shell_call(args: serde_json::Value) -> ToolCall {
    ToolCall::new(ToolCallId::new(), ToolId::new("shell.exec").unwrap(), args)
}

fn no_roots() -> EffectiveRoots {
    EffectiveRoots {
        workspace: Vec::new(),
        external: Vec::new(),
        one_shot: Vec::new(),
    }
}

fn hook_overlap(config: &ShellToolConfig, args: serde_json::Value) -> OverlapAdmission {
    let hook = ShellPolicyHook::from_config(config);
    hook.hook_facts(&shell_call(args), &turn_context(), &no_roots())
        .overlap
}

#[test]
fn h01_a_safe_command_publishes_allow() {
    let (config, _temp) = hook_config();
    assert_eq!(
        hook_overlap(&config, serde_json::json!({"argv": ["ls"]})),
        OverlapAdmission::Allow
    );
}

#[test]
fn h02_a_confirm_command_publishes_not_safe() {
    let (config, _temp) = hook_config();
    assert_eq!(
        hook_overlap(&config, serde_json::json!({"argv": ["rm", "-rf", "x"]})),
        OverlapAdmission::Barrier(OverlapReason::NotSafe)
    );
}

#[test]
fn h03_wait_for_previous_publishes_dependency() {
    let (config, _temp) = hook_config();
    assert_eq!(
        hook_overlap(
            &config,
            serde_json::json!({"argv": ["ls"], "wait_for_previous": true})
        ),
        OverlapAdmission::Barrier(OverlapReason::Dependency)
    );
}

#[test]
fn h04_an_escalated_call_publishes_session() {
    let (mut config, temp) = hook_config();
    config.policy.capabilities = SandboxCapabilities::enforced();
    let root = temp.path().join("rw");
    assert_eq!(
        hook_overlap(
            &config,
            serde_json::json!({
                "argv": ["ls"],
                "escalate": {"root": root.to_str().unwrap(), "access": "read"}
            })
        ),
        OverlapAdmission::Barrier(OverlapReason::Session)
    );
}

#[test]
fn h05_a_network_fetch_publishes_network() {
    let (config, _temp) = hook_config();
    assert_eq!(
        hook_overlap(
            &config,
            serde_json::json!({"argv": ["curl", "https://example.com"]})
        ),
        OverlapAdmission::Barrier(OverlapReason::Network)
    );
}

#[test]
fn h06_an_unavailable_sandbox_publishes_facts_missing() {
    let (mut config, _temp) = hook_config();
    config.policy.capabilities = SandboxCapabilities::unavailable();
    assert_eq!(
        hook_overlap(&config, serde_json::json!({"argv": ["ls"]})),
        OverlapAdmission::Barrier(OverlapReason::FactsMissing)
    );
}

#[test]
fn h07_a_malformed_request_publishes_facts_missing() {
    let (config, _temp) = hook_config();
    assert_eq!(
        hook_overlap(&config, serde_json::json!({"nope": 1})),
        OverlapAdmission::Barrier(OverlapReason::FactsMissing)
    );
}

#[test]
fn h08_a_deny_verdict_publishes_facts_missing() {
    let (config, _temp) = hook_config();
    assert_eq!(
        hook_overlap(&config, serde_json::json!({"command": "sudo ls"})),
        OverlapAdmission::Barrier(OverlapReason::FactsMissing)
    );
}

/// A hook that implements nothing: the trait default must fail closed.
struct MinimalHook;

impl ToolPolicyHook for MinimalHook {}

#[test]
fn h09_a_hook_without_the_fact_publishes_facts_missing() {
    let facts = MinimalHook.hook_facts(
        &shell_call(serde_json::json!({"argv": ["ls"]})),
        &turn_context(),
        &no_roots(),
    );
    assert_eq!(
        facts.overlap,
        OverlapAdmission::Barrier(OverlapReason::FactsMissing)
    );
}

#[test]
fn h10_the_hook_fact_matches_the_predicate_on_the_same_request() {
    let (config, temp) = hook_config();
    let fixture = fixture();
    for (argv, args) in [
        (vec!["ls"], serde_json::json!({"argv": ["ls"]})),
        (
            vec!["touch", "x"],
            serde_json::json!({"argv": ["touch", "x"]}),
        ),
    ] {
        let request = request_argv(&argv);
        let plan = evaluate(&request, &fixture.policy, &fixture.rw, None).expect("evaluates");
        assert_eq!(
            hook_overlap(&config, args),
            may_overlap(&plan, &request, false),
            "{argv:?}"
        );
    }
    drop(temp);
}
