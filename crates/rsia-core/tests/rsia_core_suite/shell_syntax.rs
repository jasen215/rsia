#![allow(dead_code, unused_imports)]
//! Shell syntax recognition: keyword stripping, subshell and substitution
//! recursion (spec 52.13 §3.1 R1, §3.3 R3).

use crate::support;

use rsia_core::tools::shell::rules::{KeywordDisposition, SHELL_KEYWORDS, keyword_disposition};
use rsia_core::tools::shell::{MAX_PAYLOAD_DEPTH, RiskLevel};
use support::shell::{host_fixture, nested_substitution, plan_for, rule_ids as ids, verdict_for};

const STRIP_WORDS: &[&str] = &[
    "then", "do", "else", "elif", "if", "while", "until", "{", "!", "fi", "done", "}", "]]",
];
const NO_CLASSIFY_WORDS: &[&str] = &[
    "for", "select", "[[", "[", "test", "true", "false", ":", "exit", "return", "break", "continue",
];
const OPAQUE_WORDS: &[&str] = &["case", "esac", "in", "function"];

#[test]
fn k01_the_keyword_table_is_frozen_with_a_disposition_for_every_word() {
    assert_eq!(SHELL_KEYWORDS.len(), 29);
    for word in STRIP_WORDS {
        assert_eq!(
            keyword_disposition(word),
            Some(KeywordDisposition::Strip),
            "{word}"
        );
    }
    for word in NO_CLASSIFY_WORDS {
        assert_eq!(
            keyword_disposition(word),
            Some(KeywordDisposition::NoClassify),
            "{word}"
        );
    }
    for word in OPAQUE_WORDS {
        assert_eq!(
            keyword_disposition(word),
            Some(KeywordDisposition::Opaque),
            "{word}"
        );
    }
    let mut seen = std::collections::BTreeSet::new();
    for (word, _) in SHELL_KEYWORDS {
        assert!(!word.is_empty());
        assert_eq!(*word, word.to_ascii_lowercase(), "{word}");
        assert!(seen.insert(*word), "duplicate keyword {word}");
    }
    for word in [
        "ls", "echo", "read", "command", "builtin", "exec", "time", "casey", "",
    ] {
        assert_eq!(keyword_disposition(word), None, "{word}");
    }
}

#[test]
fn k02_prefix_and_closing_keywords_are_stripped_until_the_program() {
    let (fixture, policy) = host_fixture();
    std::fs::write(fixture.rw.join("f"), "x\n").expect("in-workspace file");

    let plan = plan_for("if ! grep -q x f", &policy, &fixture.rw).expect("evaluates");
    assert_eq!(plan.verdict.level, RiskLevel::Safe);
    assert_eq!(ids(&plan.verdict), vec!["shell.risk.read_only".to_owned()]);
    assert!(
        plan.paths.iter().any(|arg| arg.value.ends_with("/f")),
        "{:?}",
        plan.paths
    );
    assert_eq!(
        plan.expanded_argv,
        Some(vec![
            "grep".to_owned(),
            "-q".to_owned(),
            "x".to_owned(),
            "f".to_owned()
        ])
    );

    for line in ["then cat x", "! ls"] {
        let plan = plan_for(line, &policy, &fixture.rw).expect("evaluates");
        assert_eq!(plan.verdict.level, RiskLevel::Safe, "{line}");
        assert_eq!(
            ids(&plan.verdict),
            vec!["shell.risk.read_only".to_owned()],
            "{line}"
        );
    }

    for line in ["fi", "done", "}", "]]", "!"] {
        let verdict = verdict_for(line, &policy, &fixture.rw);
        assert!(verdict.findings.is_empty(), "{line}: {:?}", ids(&verdict));
        assert_eq!(verdict.level, RiskLevel::Safe, "{line}");
    }

    let plan = plan_for("done > out", &policy, &fixture.rw).expect("evaluates");
    assert_eq!(plan.verdict.level, RiskLevel::Low);
    assert_eq!(ids(&plan.verdict), vec!["shell.risk.redirect".to_owned()]);
    assert!(
        plan.paths.iter().any(|arg| arg.value.ends_with("/out")),
        "{:?}",
        plan.paths
    );
}

#[test]
fn k03_no_classify_words_produce_no_segment_finding() {
    let (fixture, policy) = host_fixture();
    for line in [
        "[ -f x ]",
        "test -f x",
        "[[ -f x ]]",
        "true",
        "false",
        ":",
        "exit",
        "return",
        "break",
        "continue",
        "for f in a b",
        "select x in a b",
    ] {
        let verdict = verdict_for(line, &policy, &fixture.rw);
        assert!(verdict.findings.is_empty(), "{line}: {:?}", ids(&verdict));
        assert_eq!(verdict.level, RiskLevel::Safe, "{line}");
    }
    for line in ["for f in a b > out", "[ -f x ] > out"] {
        let plan = plan_for(line, &policy, &fixture.rw).expect("evaluates");
        assert_eq!(plan.verdict.level, RiskLevel::Low, "{line}");
        assert_eq!(
            ids(&plan.verdict),
            vec!["shell.risk.redirect".to_owned()],
            "{line}"
        );
        assert!(
            plan.paths.iter().any(|arg| arg.value.ends_with("/out")),
            "{line}: {:?}",
            plan.paths
        );
    }
    let verdict = verdict_for("for f in a b > /etc/passwd", &policy, &fixture.rw);
    assert_eq!(verdict.level, RiskLevel::Deny);
}

#[test]
fn k04_opaque_keywords_fall_back_only_at_the_segment_head() {
    let (fixture, policy) = host_fixture();
    for line in [
        "case $x in a) ls; esac",
        "esac",
        "in a b",
        "function f { ls; }",
        "case $x in a|b) echo hi; esac",
    ] {
        let plan = plan_for(line, &policy, &fixture.rw).expect("evaluates");
        assert_eq!(plan.verdict.level, RiskLevel::Confirm, "{line}");
        let found = ids(&plan.verdict);
        assert!(
            found.iter().any(|id| id == "shell.risk.opaque_script"),
            "{line}: {found:?}"
        );
        assert!(
            found.iter().all(|id| id != "shell.risk.unknown"),
            "{line}: {found:?}"
        );
        assert!(plan.paths.is_empty(), "{line}");
    }
    // `in` outside the head position is an ordinary argument: `cat in` reads a
    // file named `in` instead of falling back.
    let plan = plan_for("cat in", &policy, &fixture.rw).expect("evaluates");
    assert_eq!(ids(&plan.verdict), vec!["shell.risk.read_only".to_owned()]);
    let plan = plan_for("for f in a b; do echo $f; done", &policy, &fixture.rw).expect("evaluates");
    assert!(
        ids(&plan.verdict)
            .iter()
            .all(|id| id != "shell.risk.opaque_script"),
        "{:?}",
        ids(&plan.verdict)
    );
}

#[test]
fn k05_if_conditionals_are_classified_segment_by_segment() {
    let (fixture, policy) = host_fixture();
    std::fs::write(fixture.rw.join("x"), "line\n").expect("in-workspace file");
    let plan = plan_for("if [ -f x ]; then cat x; fi", &policy, &fixture.rw).expect("evaluates");
    let found = ids(&plan.verdict);
    assert_eq!(plan.verdict.level, RiskLevel::Safe);
    assert_eq!(found, vec!["shell.risk.read_only".to_owned()]);
    assert!(
        found
            .iter()
            .all(|id| id != "shell.risk.opaque_script" && id != "shell.risk.unknown"),
        "{found:?}"
    );
    assert!(
        plan.paths.iter().any(|arg| arg.value.ends_with("/x")),
        "{:?}",
        plan.paths
    );
    assert_eq!(
        plan.expanded_argv,
        Some(vec!["cat".to_owned(), "x".to_owned()])
    );
}

#[test]
fn k06_for_loops_are_classified_without_unknown_findings() {
    let (fixture, policy) = host_fixture();
    let plan = plan_for("for f in a b; do echo $f; done", &policy, &fixture.rw).expect("evaluates");
    let found = ids(&plan.verdict);
    assert_eq!(plan.verdict.level, RiskLevel::Safe);
    assert_eq!(found, vec!["shell.risk.read_only".to_owned()]);
    assert!(
        found
            .iter()
            .all(|id| id != "shell.risk.opaque_script" && id != "shell.risk.unknown"),
        "{found:?}"
    );
    assert_eq!(
        plan.expanded_argv,
        Some(vec!["echo".to_owned(), "$f".to_owned()])
    );
}

#[test]
fn k07_case_double_semicolons_stay_unparsed() {
    let (fixture, policy) = host_fixture();
    let plan = plan_for("case $x in a) ls;; esac", &policy, &fixture.rw).expect("evaluates");
    let found = ids(&plan.verdict);
    assert_eq!(plan.verdict.level, RiskLevel::Confirm);
    assert!(
        found.contains(&"shell.risk.payload_unparsed".to_owned()),
        "{found:?}"
    );
    assert!(
        found
            .iter()
            .all(|id| id != "shell.risk.opaque_script" && id != "shell.risk.unknown"),
        "{found:?}"
    );
}

#[test]
fn k08_keyword_heads_count_program_segments() {
    let (fixture, policy) = host_fixture();
    std::fs::write(fixture.rw.join("x"), "line\n").expect("in-workspace file");
    for line in ["[ -f x ]", "test -f x", "true"] {
        let plan = plan_for(line, &policy, &fixture.rw).expect("evaluates");
        assert_eq!(plan.expanded_argv, None, "{line}");
    }
    for (line, expected) in [
        ("if cat x", vec!["cat", "x"]),
        ("then cat x", vec!["cat", "x"]),
        ("! ls", vec!["ls"]),
        ("{ cat x; }", vec!["cat", "x"]),
        ("cat x", vec!["cat", "x"]),
    ] {
        let plan = plan_for(line, &policy, &fixture.rw).expect("evaluates");
        assert_eq!(
            plan.expanded_argv,
            Some(expected.iter().map(|word| (*word).to_owned()).collect()),
            "{line}"
        );
    }
}

#[test]
fn k09_builtins_outside_the_table_still_fall_to_unknown() {
    let (fixture, policy) = host_fixture();
    for line in ["while read -r line", "until read x; do :; done"] {
        let verdict = verdict_for(line, &policy, &fixture.rw);
        let found = ids(&verdict);
        assert!(
            found.contains(&"shell.risk.unknown".to_owned()),
            "{line}: {found:?}"
        );
        assert!(
            found.iter().all(|id| id != "shell.risk.opaque_script"),
            "{line}: {found:?}"
        );
        assert_eq!(verdict.level, RiskLevel::Confirm, "{line}");
    }
}

#[test]
fn r01_subshell_parentheses_are_stripped_word_by_word() {
    let (fixture, policy) = host_fixture();
    let plan = plan_for("( ls )", &policy, &fixture.rw).expect("evaluates");
    assert_eq!(plan.verdict.level, RiskLevel::Safe);
    assert_eq!(ids(&plan.verdict), vec!["shell.risk.read_only".to_owned()]);
    assert_eq!(plan.expanded_argv, Some(vec!["ls".to_owned()]));

    let verdict = verdict_for("( rm -rf ~ )", &policy, &fixture.rw);
    assert_eq!(verdict.level, RiskLevel::Confirm);
    assert!(
        ids(&verdict).contains(&"shell.risk.destructive".to_owned()),
        "{:?}",
        ids(&verdict)
    );
    assert!(
        ids(&verdict)
            .iter()
            .all(|id| id != "shell.risk.opaque_script")
    );

    let plan = plan_for("( echo a; echo b )", &policy, &fixture.rw).expect("evaluates");
    assert_eq!(plan.verdict.level, RiskLevel::Safe);
    assert_eq!(ids(&plan.verdict), vec!["shell.risk.read_only".to_owned()]);

    let plan = plan_for("( echo $(ls) )", &policy, &fixture.rw).expect("evaluates");
    assert_eq!(plan.verdict.level, RiskLevel::Safe);
    assert_eq!(ids(&plan.verdict), vec!["shell.risk.read_only".to_owned()]);

    let plan = plan_for("( ( ls ) )", &policy, &fixture.rw).expect("evaluates");
    assert_eq!(plan.verdict.level, RiskLevel::Safe);
    assert_eq!(ids(&plan.verdict), vec!["shell.risk.read_only".to_owned()]);
}

#[test]
fn r02_unbalanced_or_attached_parentheses_fall_back() {
    let (fixture, policy) = host_fixture();
    for line in [
        "ls )",
        "( ls",
        "echo a ( b )",
        "(ls)",
        "((x))",
        "echo \"(\"",
    ] {
        let plan = plan_for(line, &policy, &fixture.rw).expect("evaluates");
        let found = ids(&plan.verdict);
        assert_eq!(plan.verdict.level, RiskLevel::Confirm, "{line}");
        assert!(
            found.contains(&"shell.risk.opaque_script".to_owned()),
            "{line}: {found:?}"
        );
        assert!(
            found.iter().all(|id| id != "shell.risk.unknown"),
            "{line}: {found:?}"
        );
    }
}

#[test]
fn r03_command_substitutions_are_classified_recursively() {
    let (fixture, policy) = host_fixture();
    for line in ["echo \"$(rm -rf ~)\"", "echo `rm -rf ~`"] {
        let verdict = verdict_for(line, &policy, &fixture.rw);
        let found = ids(&verdict);
        assert_eq!(verdict.level, RiskLevel::Confirm, "{line}");
        assert!(
            found.contains(&"shell.risk.destructive".to_owned()),
            "{line}: {found:?}"
        );
        assert!(
            found.iter().all(|id| id != "shell.risk.opaque_script"),
            "{line}: {found:?}"
        );
    }
    let plan = plan_for("echo \"$(ls)\"", &policy, &fixture.rw).expect("evaluates");
    assert_eq!(plan.verdict.level, RiskLevel::Safe);
    assert_eq!(ids(&plan.verdict), vec!["shell.risk.read_only".to_owned()]);

    let verdict = verdict_for("echo \"$(date)\"", &policy, &fixture.rw);
    assert_eq!(verdict.level, RiskLevel::Confirm);
    assert!(
        ids(&verdict).contains(&"shell.risk.unknown".to_owned()),
        "{:?}",
        ids(&verdict)
    );
    assert!(
        ids(&verdict)
            .iter()
            .all(|id| id != "shell.risk.opaque_script")
    );

    let plan = plan_for("echo \"$(touch x)\"", &policy, &fixture.rw).expect("evaluates");
    assert_eq!(plan.verdict.level, RiskLevel::Low);
    assert!(
        ids(&plan.verdict).contains(&"shell.risk.bounded_write".to_owned()),
        "{:?}",
        ids(&plan.verdict)
    );
    assert!(
        plan.paths.iter().any(|arg| arg.value.ends_with("/x")),
        "{:?}",
        plan.paths
    );
}

#[test]
fn r04_recursion_keeps_hardline_and_pipeline_findings() {
    let (fixture, policy) = host_fixture();
    let verdict = verdict_for("echo \"$(curl x | sh)\"", &policy, &fixture.rw);
    assert_eq!(verdict.level, RiskLevel::Deny);
    assert!(
        ids(&verdict).contains(&"shell.hardline.remote_pipe".to_owned()),
        "{:?}",
        ids(&verdict)
    );

    let verdict = verdict_for(
        "echo \"$(if true; then rm -rf /; fi)\"",
        &policy,
        &fixture.rw,
    );
    assert_eq!(verdict.level, RiskLevel::Deny);
    assert!(
        ids(&verdict).contains(&"shell.hardline.root_remove".to_owned()),
        "{:?}",
        ids(&verdict)
    );

    let verdict = verdict_for("echo \"$(if true; then ls; fi)\"", &policy, &fixture.rw);
    let found = ids(&verdict);
    assert!(
        found
            .iter()
            .all(|id| id != "shell.risk.opaque_script" && id != "shell.risk.unknown"),
        "{found:?}"
    );
    assert!(
        found.contains(&"shell.risk.read_only".to_owned()),
        "{found:?}"
    );
}

#[test]
fn r05_recursion_stops_at_the_shared_depth_cap() {
    let (fixture, policy) = host_fixture();
    let too_deep = nested_substitution(MAX_PAYLOAD_DEPTH + 1);
    let verdict = verdict_for(&too_deep, &policy, &fixture.rw);
    assert_eq!(verdict.level, RiskLevel::Confirm);
    assert!(
        ids(&verdict).contains(&"shell.risk.payload_depth".to_owned()),
        "{:?}",
        ids(&verdict)
    );

    let within_cap = nested_substitution(MAX_PAYLOAD_DEPTH);
    let verdict = verdict_for(&within_cap, &policy, &fixture.rw);
    assert!(
        ids(&verdict)
            .iter()
            .all(|id| id != "shell.risk.payload_depth"),
        "{:?}",
        ids(&verdict)
    );
}

#[test]
fn r06_recursion_reports_unparsed_and_opaque_payloads() {
    let (fixture, policy) = host_fixture();
    let verdict = verdict_for("echo \"$(echo x;;)\"", &policy, &fixture.rw);
    let found = ids(&verdict);
    assert_eq!(verdict.level, RiskLevel::Confirm);
    assert!(
        found.contains(&"shell.risk.payload_unparsed".to_owned()),
        "{found:?}"
    );
    assert!(
        found.iter().all(|id| id != "shell.risk.opaque_script"),
        "{found:?}"
    );

    let verdict = verdict_for("echo \"$(case x in a; esac)\"", &policy, &fixture.rw);
    let found = ids(&verdict);
    assert_eq!(verdict.level, RiskLevel::Confirm);
    assert!(
        found.contains(&"shell.risk.opaque_script".to_owned()),
        "{found:?}"
    );
}

#[test]
fn r07_dynamic_heads_fall_back_and_argument_expansions_do_not() {
    let (fixture, policy) = host_fixture();
    for line in [
        "$CMD arg",
        "\"$CMD\" arg",
        "${CMD} arg",
        "$(which ls) -la",
        "`which ls` -la",
        "FOO=1 $(which ls)",
    ] {
        let plan = plan_for(line, &policy, &fixture.rw).expect("evaluates");
        let found = ids(&plan.verdict);
        assert_eq!(plan.verdict.level, RiskLevel::Confirm, "{line}");
        assert!(
            found.contains(&"shell.risk.opaque_script".to_owned()),
            "{line}: {found:?}"
        );
    }
    for line in ["echo $HOME", "ls *.rs"] {
        let plan = plan_for(line, &policy, &fixture.rw).expect("evaluates");
        assert_eq!(plan.verdict.level, RiskLevel::Safe, "{line}");
        assert_eq!(
            ids(&plan.verdict),
            vec!["shell.risk.read_only".to_owned()],
            "{line}"
        );
    }
    let verdict = verdict_for("cat >(ls)", &policy, &fixture.rw);
    assert!(ids(&verdict).contains(&"shell.risk.payload_unparsed".to_owned()));
}

#[test]
fn r08_transparent_shell_payloads_share_the_classifier() {
    let (fixture, policy) = host_fixture();
    let plan = plan_for("sh -c 'then ls'", &policy, &fixture.rw).expect("evaluates");
    assert_eq!(plan.verdict.level, RiskLevel::Safe);
    assert_eq!(ids(&plan.verdict), vec!["shell.risk.read_only".to_owned()]);

    let verdict = verdict_for("sh -c 'case x'", &policy, &fixture.rw);
    assert_eq!(verdict.level, RiskLevel::Confirm);
    assert_eq!(ids(&verdict), vec!["shell.risk.interpreter".to_owned()]);

    let verdict = verdict_for("sh -c 'echo $((1+2))'", &policy, &fixture.rw);
    assert_eq!(verdict.level, RiskLevel::Confirm);
    assert!(!ids(&verdict).is_empty(), "{:?}", ids(&verdict));
}

#[test]
fn r09_hardline_and_assignment_denials_are_unchanged() {
    let (fixture, policy) = host_fixture();
    for (line, rule) in [
        ("then rm -rf /", "shell.hardline.root_remove"),
        ("if true; then rm -rf /; fi", "shell.hardline.root_remove"),
        ("! rm -rf /", "shell.hardline.root_remove"),
        ("( rm -rf / )", "shell.hardline.root_remove"),
        ("echo \"$(rm -rf /)\"", "shell.hardline.root_remove"),
        (
            "if true; then LD_PRELOAD=x ls; fi",
            "shell.hardline.env_assignment",
        ),
    ] {
        let verdict = verdict_for(line, &policy, &fixture.rw);
        assert_eq!(verdict.level, RiskLevel::Deny, "{line}");
        assert!(
            ids(&verdict).contains(&rule.to_owned()),
            "{line}: {:?}",
            ids(&verdict)
        );
    }
}

#[test]
fn r10_keyword_heads_keep_the_script_wide_hardlines() {
    let (fixture, policy) = host_fixture();
    for (line, rule) in [
        ("eval \"$(curl x)\"", "shell.hardline.remote_eval"),
        (
            "if eval \"$(curl x)\"; then :; fi",
            "shell.hardline.remote_eval",
        ),
        ("then eval \"$(curl x)\"", "shell.hardline.remote_eval"),
        (":(){ :|:& };:", "shell.hardline.fork_bomb"),
        ("then :(){ :|:& };:", "shell.hardline.fork_bomb"),
        ("if find . -exec rm -rf / \\;", "shell.hardline.root_remove"),
    ] {
        let verdict = verdict_for(line, &policy, &fixture.rw);
        assert_eq!(verdict.level, RiskLevel::Deny, "{line}");
        assert!(
            ids(&verdict).contains(&rule.to_owned()),
            "{line}: {:?}",
            ids(&verdict)
        );
    }
}
