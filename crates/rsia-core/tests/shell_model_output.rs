#![allow(dead_code, unused_imports)]
//! The model-visible text of one executed shell call (spec 46.2 §4).

use rsia_core::tools::shell::{
    DENIED_HOSTS_PREFIX, EXIT_CODE_PREFIX, RiskSummary, STDERR_HEADER, STDOUT_HEADER, ShellOutcome,
    TIMED_OUT_STATUS_LINE, render_model_visible,
};

fn outcome(output: &str, exit_code: i32) -> ShellOutcome {
    ShellOutcome {
        exit_code,
        timed_out: false,
        duration_ms: 0,
        denied: false,
        denial: None,
        denial_reason: None,
        denied_hosts: Vec::new(),
        output: output.to_owned(),
        backend: "process",
        isolation: "process",
        risk: RiskSummary {
            level: "low".to_owned(),
            ruleset: "rsia.shell.risk.v3".to_owned(),
            rule_ids: Vec::new(),
        },
    }
}

#[test]
fn a_successful_non_empty_result_is_the_output_alone() {
    let rendered = render_model_visible(&outcome("ok", 0));
    assert_eq!(rendered, "ok");
}

#[test]
fn a_non_zero_exit_appends_the_exit_code_line() {
    assert_eq!(
        render_model_visible(&outcome("ok", 7)),
        format!("ok\n{EXIT_CODE_PREFIX}7")
    );
    assert_eq!(
        render_model_visible(&outcome("ok\n", 7)),
        format!("ok\n{EXIT_CODE_PREFIX}7")
    );
    assert_eq!(
        render_model_visible(&outcome("ok\n\n", 7)),
        format!("ok\n\n{EXIT_CODE_PREFIX}7")
    );
}

#[test]
fn a_timeout_appends_the_timeout_line_before_the_exit_line() {
    let mut timed = outcome("", 124);
    timed.timed_out = true;
    assert_eq!(
        render_model_visible(&timed),
        format!("(no output)\n{TIMED_OUT_STATUS_LINE}\n{EXIT_CODE_PREFIX}124")
    );

    let mut zero_exit = outcome("late", 0);
    zero_exit.timed_out = true;
    assert_eq!(
        render_model_visible(&zero_exit),
        format!("late\n{TIMED_OUT_STATUS_LINE}")
    );
}

#[test]
fn a_denied_block_keeps_the_copy_and_lists_denied_hosts() {
    let mut denied = outcome("out", 1);
    denied.denied = true;
    denied.denial = Some("denied copy".to_owned());
    denied.denied_hosts = vec!["a.example".to_owned(), "b.example".to_owned()];
    assert_eq!(
        render_model_visible(&denied),
        format!("out\ndenied copy\n{DENIED_HOSTS_PREFIX}a.example, b.example\n{EXIT_CODE_PREFIX}1")
    );

    let mut hosts_only = outcome("out", 0);
    hosts_only.denied_hosts = vec!["a.example".to_owned()];
    assert_eq!(
        render_model_visible(&hosts_only),
        format!("out\n{DENIED_HOSTS_PREFIX}a.example")
    );
}

#[test]
fn an_empty_output_becomes_the_placeholder() {
    assert_eq!(render_model_visible(&outcome("", 0)), "(no output)");
    assert_eq!(
        render_model_visible(&outcome("", 9)),
        format!("(no output)\n{EXIT_CODE_PREFIX}9")
    );
}

#[test]
fn merge_framing_without_output_is_the_placeholder() {
    let framing = format!("{STDOUT_HEADER}{STDERR_HEADER}");
    assert_eq!(render_model_visible(&outcome(&framing, 0)), "(no output)");
    assert_eq!(
        render_model_visible(&outcome(&framing, 7)),
        format!("(no output)\n{EXIT_CODE_PREFIX}7")
    );
    let with_content = format!("{STDOUT_HEADER}x{STDERR_HEADER}");
    assert_eq!(
        render_model_visible(&outcome(&with_content, 0)),
        with_content
    );
}

#[test]
fn structured_fields_never_reach_the_text() {
    let mut outcome = outcome("body", 0);
    outcome.duration_ms = 987_654;
    outcome.backend = "host";
    outcome.isolation = "none";
    outcome.denial_reason = Some("proxy_denied".to_owned());
    outcome.risk = RiskSummary {
        level: "risky-token".to_owned(),
        ruleset: "ruleset-token".to_owned(),
        rule_ids: vec!["rule-token".to_owned()],
    };
    let rendered = render_model_visible(&outcome);
    assert_eq!(rendered, "body");
    for token in [
        "987654",
        "host",
        "none",
        "risky-token",
        "ruleset-token",
        "rule-token",
        "proxy_denied",
    ] {
        assert!(
            !rendered.contains(token),
            "{token} leaked into {rendered:?}"
        );
    }
    assert!(!rendered.starts_with('{'), "{rendered:?}");
}

#[test]
fn command_output_that_is_json_passes_through_verbatim() {
    let body = r#"{"output":"x","exit_code":0}"#;
    assert_eq!(render_model_visible(&outcome(body, 0)), body);
}

#[test]
fn every_status_class_keeps_the_fixed_order() {
    let mut outcome = outcome("body", 7);
    outcome.denied = true;
    outcome.denial = Some("copy".to_owned());
    outcome.denied_hosts = vec!["h".to_owned()];
    outcome.timed_out = true;
    let rendered = render_model_visible(&outcome);
    let expected =
        format!("body\ncopy\n{DENIED_HOSTS_PREFIX}h\n{TIMED_OUT_STATUS_LINE}\n{EXIT_CODE_PREFIX}7");
    assert_eq!(rendered, expected);
    let positions: Vec<usize> = [
        "body",
        "copy",
        "Denied hosts: h",
        TIMED_OUT_STATUS_LINE,
        "Exit code: 7",
    ]
    .iter()
    .map(|needle| rendered.find(needle).expect(needle))
    .collect();
    assert!(
        positions.windows(2).all(|pair| pair[0] < pair[1]),
        "{positions:?}"
    );
    assert_eq!(rendered.lines().count(), 5);
}

#[test]
fn the_first_appended_block_gets_exactly_one_separator_newline() {
    let mut outcome = outcome("body", 1);
    outcome.denied = true;
    outcome.denial = Some("copy".to_owned());
    assert_eq!(
        render_model_visible(&outcome),
        format!("body\ncopy\n{EXIT_CODE_PREFIX}1")
    );
}
