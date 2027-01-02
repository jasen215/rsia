#![allow(dead_code, unused_imports)]
//! The bounded-containment matrix (spec 45.9 §3.5, AC-5, AC-6, AC-7).

use crate::support;

use rsia_core::permissions::RiskKind;
use rsia_core::tools::shell::{
    Plan, RiskLevel, RiskVerdict, SandboxCapabilities, ShellError, WriteApproval, containable,
    containable_single_axis, evaluate,
};
use support::shell::request;

fn verdict(kind: RiskKind, rule_id: &str, extra: &[(&str, RiskKind, RiskLevel)]) -> RiskVerdict {
    let mut verdict = RiskVerdict::new(RiskLevel::Confirm);
    verdict.add_kind(RiskLevel::Confirm, kind, rule_id, "test finding");
    for (rule_id, kind, level) in extra {
        verdict.add_kind(*level, *kind, *rule_id, "test finding");
    }
    verdict
}

#[test]
fn network_package_operator_and_wrappers_are_containable() {
    for (kind, rule_id) in [
        (RiskKind::Interpreter, "shell.risk.interpreter"),
        (RiskKind::ExecVehicle, "shell.risk.exec_vehicle"),
        // The classifier represents an opaque command as `Other` plus the
        // opaque rule id; there is no `RiskKind::Opaque` variant.
        (RiskKind::Other, "shell.risk.opaque"),
        (RiskKind::Unknown, "shell.risk.unknown"),
        (RiskKind::Network, "shell.risk.read_only"),
        (RiskKind::Package, "shell.risk.package"),
        (RiskKind::Operator, "shell.risk.wrapper"),
        (RiskKind::Operator, "shell.risk.wrapper_unresolved"),
    ] {
        assert!(
            containable(
                &verdict(kind, rule_id, &[]),
                &SandboxCapabilities::enforced()
            ),
            "{kind:?} {rule_id}"
        );
    }
    assert!(containable(
        &verdict(
            RiskKind::ExecVehicle,
            "shell.risk.exec_vehicle",
            &[("shell.risk.package", RiskKind::Package, RiskLevel::Confirm)]
        ),
        &SandboxCapabilities::enforced()
    ));
}

#[test]
fn an_unclassified_payload_is_containable_under_proxy() {
    assert!(containable(
        &verdict(RiskKind::Interpreter, "shell.risk.payload_unparsed", &[]),
        &SandboxCapabilities::files_only_proxy()
    ));
}

#[test]
fn network_open_and_files_off_are_not_containable() {
    let verdict = verdict(RiskKind::Interpreter, "shell.risk.interpreter", &[]);
    for caps in [
        SandboxCapabilities::files_only_allow(),
        SandboxCapabilities::unavailable(),
        SandboxCapabilities::danger_full_access(),
    ] {
        assert!(!containable(&verdict, &caps), "{caps:?}");
    }
}

#[test]
fn files_only_allow_contains_interpreter_and_operator_leads() {
    let caps = SandboxCapabilities::files_only_allow();
    for (kind, rule_id) in [
        (RiskKind::Interpreter, "shell.risk.interpreter"),
        (RiskKind::Operator, "shell.risk.shell_operator"),
    ] {
        assert!(
            containable_single_axis(&verdict(kind, rule_id, &[]), &caps),
            "{kind:?}"
        );
    }
    assert!(!containable_single_axis(
        &verdict(RiskKind::Unknown, "shell.risk.unknown", &[]),
        &caps
    ));
}

#[test]
fn files_only_allow_keeps_non_single_axis_findings_confirm() {
    let caps = SandboxCapabilities::files_only_allow();
    for (kind, rule_id) in [
        (RiskKind::Unknown, "shell.risk.unknown"),
        (RiskKind::Package, "shell.risk.package"),
        (RiskKind::ExecVehicle, "shell.risk.exec_vehicle"),
        (RiskKind::Network, "shell.risk.read_only"),
    ] {
        let finding = verdict(kind, rule_id, &[]);
        assert!(!containable(&finding, &caps), "{kind:?}");
        assert!(!containable_single_axis(&finding, &caps), "{kind:?}");
    }
}

#[test]
fn a_blocking_finding_blocks_single_axis_containment() {
    let caps = SandboxCapabilities::files_only_allow();
    for (rule_id, kind) in [
        ("shell.risk.destructive", RiskKind::Destructive),
        ("shell.risk.package", RiskKind::Package),
        ("shell.risk.read_only", RiskKind::Network),
        ("shell.risk.unknown", RiskKind::Unknown),
        ("shell.hardline.root_remove", RiskKind::Other),
        ("shell.path.outside_write", RiskKind::Other),
    ] {
        assert!(
            !containable_single_axis(
                &verdict(
                    RiskKind::Interpreter,
                    "shell.risk.interpreter",
                    &[(rule_id, kind, RiskLevel::Confirm)]
                ),
                &caps
            ),
            "{kind:?}"
        );
    }
    assert!(containable_single_axis(
        &verdict(
            RiskKind::Interpreter,
            "shell.risk.interpreter",
            &[(
                "shell.risk.shell_operator",
                RiskKind::Operator,
                RiskLevel::Confirm
            )]
        ),
        &caps
    ));
}

#[test]
fn host_and_unavailable_never_contain_an_interpreter() {
    let finding = verdict(RiskKind::Interpreter, "shell.risk.interpreter", &[]);
    for caps in [
        SandboxCapabilities::host(),
        SandboxCapabilities::unavailable(),
        SandboxCapabilities::danger_full_access(),
    ] {
        assert!(!containable_single_axis(&finding, &caps), "{caps:?}");
    }
}

#[test]
fn destructive_hardline_path_and_wrapper_unverified_are_not_containable() {
    let caps = SandboxCapabilities::enforced();
    assert!(!containable(
        &verdict(
            RiskKind::ExecVehicle,
            "shell.risk.exec_vehicle",
            &[(
                "shell.risk.destructive",
                RiskKind::Destructive,
                RiskLevel::Confirm
            )]
        ),
        &caps
    ));
    assert!(!containable(
        &verdict(
            RiskKind::Interpreter,
            "shell.risk.interpreter",
            &[(
                "shell.hardline.system_command",
                RiskKind::Other,
                RiskLevel::Deny
            )]
        ),
        &caps
    ));
    assert!(!containable(
        &verdict(RiskKind::Destructive, "shell.risk.destructive", &[]),
        &caps
    ));
    assert!(!containable(
        &verdict(
            RiskKind::Interpreter,
            "shell.risk.interpreter",
            &[(
                "shell.path.cwd_outside_roots",
                RiskKind::Other,
                RiskLevel::Deny
            )]
        ),
        &caps
    ));
    assert!(!containable(
        &verdict(
            RiskKind::Unknown,
            "shell.risk.unknown",
            &[(
                "shell.risk.wrapper_unverified",
                RiskKind::Other,
                RiskLevel::Confirm
            )]
        ),
        &caps
    ));
}

fn plan_for(
    argv: &[&str],
    capabilities: SandboxCapabilities,
    write_approval: WriteApproval,
) -> Plan {
    let fixture = support::shell::fixture();
    let mut policy = fixture.policy;
    policy.capabilities = capabilities;
    policy.write_approval = write_approval;
    evaluate(&request(argv), &policy, &fixture.rw, None).unwrap()
}

#[test]
fn an_enforced_interpreter_verdict_becomes_contained() {
    let plan = plan_for(
        &["python3", "-c", "print(1)"],
        SandboxCapabilities::enforced(),
        WriteApproval::Bounded,
    );
    assert_eq!(plan.verdict.level, RiskLevel::Contained);
}

#[test]
fn a_destructive_verdict_stays_confirm_under_enforced() {
    let plan = plan_for(
        &["rm", "src/main.rs"],
        SandboxCapabilities::enforced(),
        WriteApproval::Bounded,
    );
    assert_eq!(plan.verdict.level, RiskLevel::Confirm);
}

#[test]
fn write_approval_all_still_asks_after_containment() {
    let plan = plan_for(
        &["python3", "-c", "print(1)"],
        SandboxCapabilities::enforced(),
        WriteApproval::All,
    );
    assert_eq!(plan.verdict.level, RiskLevel::Confirm);
}

#[test]
fn files_only_proxy_contains_style_findings() {
    for argv in [
        &["python3", "-c", "print(1)"][..],
        &["some-unknown-binary"][..],
        &["bash", "-c", "git ls-files | wc -l"][..],
    ] {
        let plan = plan_for(
            argv,
            SandboxCapabilities::files_only_proxy(),
            WriteApproval::Bounded,
        );
        assert_eq!(plan.verdict.level, RiskLevel::Contained, "{argv:?}");
    }
}

#[test]
fn a_version_probe_never_prompts_under_proxy() {
    let plan = plan_for(
        &["rustc", "--version"],
        SandboxCapabilities::files_only_proxy(),
        WriteApproval::Bounded,
    );
    assert!(matches!(
        plan.verdict.level,
        RiskLevel::Safe | RiskLevel::Contained
    ));
}

#[test]
fn files_only_allow_contains_python_node_and_bash() {
    for argv in [
        &["python3", "-c", "print(1)"][..],
        &["node", "-e", "1"][..],
        &["bash", "-c", "git ls-files | wc -l"][..],
    ] {
        let plan = plan_for(
            argv,
            SandboxCapabilities::files_only_allow(),
            WriteApproval::Bounded,
        );
        assert_eq!(plan.verdict.level, RiskLevel::Contained, "{argv:?}");
    }
}

#[test]
fn files_only_allow_keeps_unknown_at_confirm() {
    let plan = plan_for(
        &["some-unknown-binary"],
        SandboxCapabilities::files_only_allow(),
        WriteApproval::Bounded,
    );
    assert_eq!(plan.verdict.level, RiskLevel::Confirm);
}

#[test]
fn curl_makes_no_shell_prompt_under_proxy() {
    let caps = SandboxCapabilities::files_only_proxy();
    for host in ["https://allowed.example", "https://unknown.example"] {
        let plan = plan_for(&["curl", host], caps, WriteApproval::Bounded);
        // A remote fetch to stdout is already `Safe` in the classifier, which
        // is stronger than `Contained`: no shell approval either way. The host
        // decision belongs to the proxy (139.1), never to this verdict; host
        // admission is proven only by 139.1's proxy tests.
        assert!(
            matches!(plan.verdict.level, RiskLevel::Safe | RiskLevel::Contained),
            "{host}: {:?}",
            plan.verdict.level
        );
    }
}

#[test]
fn proxy_containment_keeps_hardline_and_destructive() {
    let fixture = support::shell::fixture();
    let mut policy = fixture.policy.clone();
    policy.capabilities = SandboxCapabilities::files_only_proxy();
    // `rm -rf /` is the hardline refusal (`shell.hardline.root_remove`); it
    // never reaches the delete channel.
    let error = evaluate(&request(&["rm", "-rf", "/"]), &policy, &fixture.rw, None)
        .expect_err("a hardline delete is blocked, never prompted");
    let verdict = match error {
        ShellError::Blocked { verdict } => verdict,
        other => panic!("a hardline delete is blocked, never prompted: {other:?}"),
    };
    assert_eq!(verdict.level, RiskLevel::Deny);
    assert!(
        verdict
            .rule_ids()
            .iter()
            .any(|rule_id| rule_id == "shell.hardline.root_remove"),
        "{:?}",
        verdict.rule_ids()
    );

    let outside = plan_for(
        &["rm", "src/main.rs"],
        policy.capabilities,
        WriteApproval::Bounded,
    );
    assert_eq!(outside.verdict.level, RiskLevel::Confirm);
}

#[test]
fn permission_changes_keep_their_prompt_under_bounded_capabilities() {
    let programs = [
        &["chmod", "600", "src/main.rs"][..],
        &["chown", "user", "src/main.rs"][..],
        &["setfacl", "-m", "u:user:r", "src/main.rs"][..],
        &["xattr", "-w", "key", "value", "src/main.rs"][..],
    ];
    for caps in [
        SandboxCapabilities::enforced(),
        SandboxCapabilities::files_only_proxy(),
    ] {
        for argv in programs {
            let plan = plan_for(argv, caps, WriteApproval::Bounded);
            assert_eq!(plan.verdict.level, RiskLevel::Confirm, "{argv:?} {caps:?}");
        }
    }
}

#[test]
fn an_allowlist_miss_keeps_its_prompt_under_bounded_capabilities() {
    let fixture = support::shell::fixture();
    for caps in [
        SandboxCapabilities::enforced(),
        SandboxCapabilities::files_only_proxy(),
    ] {
        let mut policy = fixture.policy.clone();
        policy.capabilities = caps;
        policy.allowed_commands = vec!["git".to_owned()];
        policy.require_approval_for_unknown = true;
        let plan = evaluate(
            &request(&["touch", "tmp-rsia-allowlist.txt"]),
            &policy,
            &fixture.rw,
            None,
        )
        .expect("the write evaluates");
        assert_eq!(plan.verdict.level, RiskLevel::Confirm, "{caps:?}");
    }
}

#[test]
fn write_approval_all_still_asks_under_proxy() {
    let plan = plan_for(
        &["python3", "-c", "print(1)"],
        SandboxCapabilities::files_only_proxy(),
        WriteApproval::All,
    );
    assert_eq!(plan.verdict.level, RiskLevel::Confirm);
}

#[test]
fn runner_containment_reuses_274_file_boundary() {
    let fixture = support::shell::fixture();

    let local_runners: &[&[&str]] = &[
        &["pytest", "tests/test_a.py"],
        &["uv", "run", "python", "script.py"],
        &["uv", "run", "pytest"],
        &["bun", "run", "./script.ts"],
        &["bun", "run", "./scripts/run.ts"],
        &["bun", "run", "../shared/run.ts"],
        &["bun", "test"],
        &["deno", "run", "scripts/run.ts"],
        &["deno", "test"],
        &["deno", "eval", "console.log(1)"],
    ];
    for argv in local_runners {
        for caps in [
            SandboxCapabilities::enforced(),
            SandboxCapabilities::files_only_proxy(),
            SandboxCapabilities::files_only_allow(),
        ] {
            let contained = evaluate(&request(argv), &fixture.policy, &fixture.rw, None)
                .expect("local runner evaluates");
            assert_eq!(
                contained.verdict.level,
                RiskLevel::Contained,
                "{argv:?} {caps:?}"
            );
            let mut all_policy = fixture.policy.clone();
            all_policy.capabilities = caps;
            all_policy.write_approval = WriteApproval::All;
            let all = evaluate(&request(argv), &all_policy, &fixture.rw, None)
                .expect("local runner evaluates");
            assert_eq!(
                all.verdict.level,
                RiskLevel::Confirm,
                "{argv:?} {caps:?} WriteApproval::All"
            );
        }
        for caps in [
            SandboxCapabilities::unavailable(),
            SandboxCapabilities::host(),
        ] {
            let mut host_policy = fixture.policy.clone();
            host_policy.capabilities = caps;
            let host = evaluate(&request(argv), &host_policy, &fixture.rw, None)
                .expect("local runner evaluates");
            assert_eq!(host.verdict.level, RiskLevel::Confirm, "{argv:?} {caps:?}");
        }
    }

    for argv in [
        &["uv", "sync"][..],
        &["uv", "run", "--with", "pkg", "python", "script.py"][..],
        &[
            "uv",
            "run",
            "--with-requirements",
            "reqs.txt",
            "python",
            "script.py",
        ][..],
        &[
            "uv",
            "run",
            "--with-requirements=reqs.txt",
            "python",
            "script.py",
        ][..],
        &["uv", "run", "--with-editable", ".", "python", "script.py"][..],
        &["uv", "run", "--with-editable=.", "python", "script.py"][..],
        &[
            "uv",
            "run",
            "env",
            "UV_INDEX_URL=https://example.test",
            "python",
            "script.py",
        ][..],
        &[
            "uv",
            "run",
            "--",
            "env",
            "UV_INDEX_URL=https://example.test",
            "python",
            "script.py",
        ][..],
        &["uv", "run", "-w", "pkg", "python", "script.py"][..],
        &["uv", "run", "-wpkg", "python", "script.py"][..],
        &["bun", "install"][..],
        &["bun", "run", "@scope/pkg"][..],
        &["bun", "run", "--", "@scope/pkg"][..],
        &["bun", "run", "pkg/subpath"][..],
        &["bun", "run", "nested/path/script.ts"][..],
        &["bun", "run", "fs"][..],
        &["bun", "run", "undici"][..],
        &["bun", "run", "test"][..],
        &["bun", "run", "script.ts"][..],
        &["bun", "run", "https://example.test/a.ts"][..],
        &["deno", "run", "npm:pkg"][..],
        &["deno", "run", "jsr:@scope/pkg"][..],
        &["deno", "run", "--allow-read", "scripts/run.ts"][..],
        &["deno", "run", "--allow-write", "scripts/run.ts"][..],
        &["deno", "run", "--allow-net", "scripts/run.ts"][..],
        &["deno", "run", "--deny-write", "scripts/run.ts"][..],
        &["deno", "run", "--unstable-kv", "scripts/run.ts"][..],
        &["deno", "run", "--no-remote", "scripts/run.ts"][..],
        &["deno", "install"][..],
    ] {
        let plan = plan_for(
            argv,
            SandboxCapabilities::files_only_allow(),
            WriteApproval::Bounded,
        );
        assert_eq!(plan.verdict.level, RiskLevel::Confirm, "{argv:?}");
    }
}
