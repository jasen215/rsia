#![allow(dead_code, unused_imports)]
//! Shared global connection, output, and approval flags (spec 41 §3).

use std::path::PathBuf;

use rsia_cli::cli::{
    ApprovalPolicy, GlobalArgs, OutputFlags, OutputMode, UsageError, default_for_tty,
};

fn parse(words: &str) -> Result<GlobalArgs, UsageError> {
    let mut args = GlobalArgs::default();
    let mut words = words.split_whitespace().map(str::to_string).peekable();
    while let Some(flag) = words.next() {
        let value = match flag.as_str() {
            "--socket" | "--root" | "--workspace" | "--approval" | "--allow-tool" => {
                Some(words.next().expect("value"))
            }
            _ => None,
        };
        if !args.apply(&flag, value.clone())? {
            return Err(UsageError::new(format!("unknown argument: {flag}")));
        }
        let _ = value;
    }
    args.validate()?;
    Ok(args)
}

#[test]
fn json_conflicts_with_ndjson_and_plain() {
    assert_eq!(parse("--json --ndjson").unwrap_err().exit_code(), 2);
    assert_eq!(parse("--plain --json").unwrap_err().exit_code(), 2);
}

#[test]
fn socket_and_root_are_exclusive() {
    assert_eq!(parse("--socket /s --root /r").unwrap_err().exit_code(), 2);
    assert_eq!(
        parse("--root /r").unwrap().socket().unwrap(),
        PathBuf::from("/r/run/rsia.sock")
    );
}

#[test]
fn allow_tool_requires_deny() {
    let implicit = parse("--allow-tool fs.read").unwrap();
    assert_eq!(
        implicit.approval_policy(false).unwrap(),
        ApprovalPolicy::Deny
    );
    assert_eq!(implicit.approval_policy(true).unwrap_err().exit_code(), 2);
    assert_eq!(
        parse("--approval allow --allow-tool fs.read")
            .unwrap_err()
            .exit_code(),
        2
    );
    let args = parse("--approval deny --allow-tool fs.read --allow-tool shell.exec").unwrap();
    assert_eq!(args.allow_tool, ["fs.read", "shell.exec"]);
}

#[test]
fn approval_defaults_follow_the_terminal() {
    assert_eq!(default_for_tty(true).approval, Some(ApprovalPolicy::Ask));
    assert_eq!(default_for_tty(false).approval, Some(ApprovalPolicy::Deny));
    assert_eq!(
        GlobalArgs::default().approval_policy(false).unwrap(),
        ApprovalPolicy::Deny
    );
    assert_eq!(
        GlobalArgs::default().approval_policy(true).unwrap(),
        ApprovalPolicy::Ask
    );
}

#[test]
fn no_color_honours_the_environment() {
    let mut flags = OutputFlags::default();
    flags.resolve_no_color(Some("1"));
    assert!(flags.no_color);
}

#[test]
fn json_and_no_color_combine_in_either_order() {
    for words in ["--json --no-color", "--no-color --json"] {
        let args = parse(words).unwrap();
        assert_eq!(args.output.mode, OutputMode::Json, "{words}");
        assert!(args.output.no_color, "{words}");
    }
}

#[test]
fn repeated_no_color_and_json_are_exit_two() {
    assert_eq!(parse("--no-color --no-color").unwrap_err().exit_code(), 2);
    assert_eq!(parse("--json --json").unwrap_err().exit_code(), 2);
}

#[test]
fn no_start_is_a_global_switch_and_repeats_are_exit_two() {
    assert!(parse("--no-start").unwrap().no_start);
    assert_eq!(parse("--no-start --no-start").unwrap_err().exit_code(), 2);
}
