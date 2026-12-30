#![allow(dead_code, unused_imports)]
//! The model-visible text of one executed shell call (spec 46.2 §4).

use rsia_core::tools::shell::{
    DENIED_HOSTS_PREFIX, EXIT_CODE_PREFIX, IN_PLACE_EDIT_GUIDANCE, NO_OUTPUT_PLACEHOLDER,
    RiskSummary, STDERR_HEADER, STDOUT_HEADER, ShellOutcome, TIMED_OUT_STATUS_LINE,
    render_model_visible,
};

fn outcome(output: &str, exit_code: i32) -> ShellOutcome {
    ShellOutcome {
        session: None,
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
            ruleset: "rsia.shell.risk.v4".to_owned(),
            rule_ids: Vec::new(),
        },
        output_spill: None,
    }
}

#[test]
fn a_successful_non_empty_result_is_the_output_alone() {
    let rendered = render_model_visible(&outcome("ok", 0), None);
    assert_eq!(rendered, "ok");
}

#[test]
fn a_non_zero_exit_appends_the_exit_code_line() {
    assert_eq!(
        render_model_visible(&outcome("ok", 7), None),
        format!("ok\n{EXIT_CODE_PREFIX}7")
    );
    assert_eq!(
        render_model_visible(&outcome("ok\n", 7), None),
        format!("ok\n{EXIT_CODE_PREFIX}7")
    );
    assert_eq!(
        render_model_visible(&outcome("ok\n\n", 7), None),
        format!("ok\n\n{EXIT_CODE_PREFIX}7")
    );
}

#[test]
fn a_timeout_appends_the_timeout_line_before_the_exit_line() {
    let mut timed = outcome("", 124);
    timed.timed_out = true;
    assert_eq!(
        render_model_visible(&timed, None),
        format!("(no output)\n{TIMED_OUT_STATUS_LINE}\n{EXIT_CODE_PREFIX}124")
    );

    let mut zero_exit = outcome("late", 0);
    zero_exit.timed_out = true;
    assert_eq!(
        render_model_visible(&zero_exit, None),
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
        render_model_visible(&denied, None),
        format!("out\ndenied copy\n{DENIED_HOSTS_PREFIX}a.example, b.example\n{EXIT_CODE_PREFIX}1")
    );

    let mut hosts_only = outcome("out", 0);
    hosts_only.denied_hosts = vec!["a.example".to_owned()];
    assert_eq!(
        render_model_visible(&hosts_only, None),
        format!("out\n{DENIED_HOSTS_PREFIX}a.example")
    );
}

#[test]
fn an_empty_output_becomes_the_placeholder() {
    assert_eq!(render_model_visible(&outcome("", 0), None), "(no output)");
    assert_eq!(
        render_model_visible(&outcome("", 9), None),
        format!("(no output)\n{EXIT_CODE_PREFIX}9")
    );
}

#[test]
fn merge_framing_without_output_is_the_placeholder() {
    let framing = format!("{STDOUT_HEADER}{STDERR_HEADER}");
    assert_eq!(
        render_model_visible(&outcome(&framing, 0), None),
        "(no output)"
    );
    assert_eq!(
        render_model_visible(&outcome(&framing, 7), None),
        format!("(no output)\n{EXIT_CODE_PREFIX}7")
    );
    let with_content = format!("{STDOUT_HEADER}x{STDERR_HEADER}");
    assert_eq!(
        render_model_visible(&outcome(&with_content, 0), None),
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
    let rendered = render_model_visible(&outcome, None);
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
    assert_eq!(render_model_visible(&outcome(body, 0), None), body);
}

#[test]
fn every_status_class_keeps_the_fixed_order() {
    let mut outcome = outcome("body", 7);
    outcome.denied = true;
    outcome.denial = Some("copy".to_owned());
    outcome.denied_hosts = vec!["h".to_owned()];
    outcome.timed_out = true;
    let rendered = render_model_visible(&outcome, None);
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
        render_model_visible(&outcome, None),
        format!("body\ncopy\n{EXIT_CODE_PREFIX}1")
    );
}

#[test]
fn guidance_follows_the_output_and_precedes_the_exit_line() {
    assert_eq!(
        render_model_visible(&outcome("ok", 7), Some(IN_PLACE_EDIT_GUIDANCE)),
        format!("ok\n{IN_PLACE_EDIT_GUIDANCE}\n{EXIT_CODE_PREFIX}7")
    );
}

#[test]
fn guidance_follows_the_empty_output_placeholder() {
    assert_eq!(
        render_model_visible(&outcome("", 0), Some(IN_PLACE_EDIT_GUIDANCE)),
        format!("{NO_OUTPUT_PLACEHOLDER}\n{IN_PLACE_EDIT_GUIDANCE}")
    );
    assert_eq!(
        render_model_visible(&outcome("", 9), Some(IN_PLACE_EDIT_GUIDANCE)),
        format!("{NO_OUTPUT_PLACEHOLDER}\n{IN_PLACE_EDIT_GUIDANCE}\n{EXIT_CODE_PREFIX}9")
    );
    let framing = format!("{STDOUT_HEADER}{STDERR_HEADER}");
    assert_eq!(
        render_model_visible(&outcome(&framing, 0), Some(IN_PLACE_EDIT_GUIDANCE)),
        format!("{NO_OUTPUT_PLACEHOLDER}\n{IN_PLACE_EDIT_GUIDANCE}")
    );
}

#[test]
fn guidance_after_an_output_ending_in_newline_gets_one_separator() {
    assert_eq!(
        render_model_visible(&outcome("ok\n", 7), Some(IN_PLACE_EDIT_GUIDANCE)),
        format!("ok\n{IN_PLACE_EDIT_GUIDANCE}\n{EXIT_CODE_PREFIX}7")
    );
    assert_eq!(
        render_model_visible(&outcome("ok\n\n", 7), Some(IN_PLACE_EDIT_GUIDANCE)),
        format!("ok\n\n{IN_PLACE_EDIT_GUIDANCE}\n{EXIT_CODE_PREFIX}7")
    );
}

#[test]
fn guidance_precedes_the_denied_block_and_timeout_line() {
    let mut outcome = outcome("body", 7);
    outcome.denied = true;
    outcome.denial = Some("copy".to_owned());
    outcome.denied_hosts = vec!["h".to_owned()];
    outcome.timed_out = true;
    let rendered = render_model_visible(&outcome, Some(IN_PLACE_EDIT_GUIDANCE));
    assert_eq!(
        rendered,
        format!(
            "body\n{IN_PLACE_EDIT_GUIDANCE}\ncopy\n{DENIED_HOSTS_PREFIX}h\n{TIMED_OUT_STATUS_LINE}\n{EXIT_CODE_PREFIX}7"
        )
    );
}

#[test]
fn no_guidance_keeps_the_46_2_text_unchanged() {
    assert_eq!(
        render_model_visible(&outcome("body", 1), None),
        format!("body\n{EXIT_CODE_PREFIX}1")
    );
    assert_eq!(
        render_model_visible(&outcome("", 0), None),
        NO_OUTPUT_PLACEHOLDER
    );
    assert_eq!(render_model_visible(&outcome("ok", 0), None), "ok");
}

#[test]
fn the_truncation_marker_and_the_guidance_are_both_kept() {
    let output = "... [truncated 10 bytes of 20 total; next start_line=1] ...\nbody";
    let rendered = render_model_visible(&outcome(output, 0), Some(IN_PLACE_EDIT_GUIDANCE));
    assert_eq!(rendered, format!("{output}\n{IN_PLACE_EDIT_GUIDANCE}"));
    assert!(
        rendered.find("... [truncated").expect("marker") < rendered.find("body").expect("body")
    );
    assert!(
        rendered.find("body").expect("body")
            < rendered.find(IN_PLACE_EDIT_GUIDANCE).expect("guidance")
    );
}
