#![allow(dead_code, unused_imports)]
//! Parsing for `rsia agent ...` (spec 143.1 §3.1, §3.3).
//!
//! The helper keeps the words verbatim, so a quoted value with spaces
//! (`"Scout One"`) arrives as one argument, exactly as the shell would pass it.

use rsia_cli::cli::{self, AgentCommand, Command};
use rsia_protocol::PresetId;

fn parse(words: &[&str]) -> Result<Command, cli::UsageError> {
    cli::parse_args(words.iter().map(|word| (*word).to_string()))
}

#[test]
fn parses_agent_list() {
    assert!(matches!(
        parse(&["agent", "list"]),
        Ok(Command::Agent(AgentCommand::List {
            workspace: None,
            ..
        }))
    ));
    assert!(matches!(
        parse(&["agent", "list", "--bind-workspace", "home"]),
        Ok(Command::Agent(AgentCommand::List { workspace: Some(w), .. })) if w == "home"
    ));
}

#[test]
fn parses_agent_create_with_defaults() {
    assert!(matches!(
        parse(&["agent", "create", "scout"]),
        Ok(Command::Agent(AgentCommand::Create(o)))
            if o.id.as_str() == "scout"
                && o.name.is_none()
                && o.workspace.is_none()
                && o.preset.is_none()
    ));
}

#[test]
fn parses_agent_create_with_every_option() {
    assert!(matches!(
        parse(&[
            "agent",
            "create",
            "scout",
            "--name",
            "Scout One",
            "--bind-workspace",
            "home",
            "--provider",
            "p",
            "--model",
            "m",
            "--preset",
            "minimal",
        ]),
        Ok(Command::Agent(AgentCommand::Create(o)))
            if o.name.as_deref() == Some("Scout One")
                && o.workspace.as_deref() == Some("home")
                && o.provider.as_deref() == Some("p")
                && o.model.as_deref() == Some("m")
                && o.preset == Some(PresetId::minimal())
    ));
}

#[test]
fn accepts_a_preset_id() {
    assert!(matches!(
        parse(&[
            "agent",
            "create",
            "scout",
            "--preset",
            "01JCE7Y8Z6QK4M2N8V3T5B9X20",
        ]),
        Ok(Command::Agent(AgentCommand::Create(o)))
            if o.preset == PresetId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X20").ok()
    ));
}

#[test]
fn rejects_an_invalid_agent_id() {
    for id in ["Scout", "main", "default", "e_deadbeefdeadbeef", ""] {
        assert_eq!(
            parse(&["agent", "create", id]).unwrap_err().exit_code(),
            2,
            "{id}"
        );
    }
}

#[test]
fn personal_create_parses() {
    let Command::Agent(AgentCommand::Create(options)) =
        parse(&["agent", "create", "article", "--personal"]).expect("parse")
    else {
        panic!("agent create");
    };
    assert!(options.personal);
    assert!(options.workspace.is_none());
    assert_eq!(options.id.as_str(), "article");
}

#[test]
fn personal_and_bind_workspace_are_mutually_exclusive_in_either_order() {
    for words in [
        [
            "agent",
            "create",
            "article",
            "--personal",
            "--bind-workspace",
            "home",
        ],
        [
            "agent",
            "create",
            "article",
            "--bind-workspace",
            "home",
            "--personal",
        ],
    ] {
        let error = parse(&words).expect_err("exclusive");
        assert_eq!(error.exit_code(), 2);
        assert_eq!(error.to_string(), "unknown argument: --bind-workspace");
    }
}

#[test]
fn a_duplicate_personal_flag_is_a_usage_error() {
    let error =
        parse(&["agent", "create", "article", "--personal", "--personal"]).expect_err("duplicate");
    assert_eq!(error.exit_code(), 2);
    assert_eq!(error.to_string(), "--personal given more than once");
}

#[test]
fn rejects_a_provider_without_a_model_and_the_reverse() {
    assert_eq!(
        parse(&["agent", "create", "scout", "--provider", "p"])
            .unwrap_err()
            .exit_code(),
        2
    );
    assert_eq!(
        parse(&["agent", "create", "scout", "--model", "m"])
            .unwrap_err()
            .exit_code(),
        2
    );
}

#[test]
fn rejects_extra_positionals() {
    assert_eq!(
        parse(&["agent", "create", "scout", "extra"])
            .unwrap_err()
            .exit_code(),
        2
    );
    assert_eq!(
        parse(&["agent", "list", "extra"]).unwrap_err().exit_code(),
        2
    );
    assert_eq!(parse(&["agent", "create"]).unwrap_err().exit_code(), 2);
    assert_eq!(parse(&["agent"]).unwrap_err().exit_code(), 2);
}

#[test]
fn rejects_ndjson() {
    assert_eq!(
        parse(&["agent", "create", "scout", "--ndjson"])
            .unwrap_err()
            .exit_code(),
        2
    );
    assert_eq!(
        parse(&["agent", "list", "--ndjson"])
            .unwrap_err()
            .exit_code(),
        2
    );
}

#[test]
fn rejects_a_bad_display_name() {
    for name in ["", " Scout", "Scout ", "a\u{7}b"] {
        assert_eq!(
            parse(&["agent", "create", "scout", "--name", name])
                .unwrap_err()
                .exit_code(),
            2,
            "{name:?}"
        );
    }
}

#[test]
fn rejects_a_duplicate_flag() {
    for words in [
        &[
            "agent",
            "create",
            "scout",
            "--bind-workspace",
            "a",
            "--bind-workspace",
            "b",
        ][..],
        &["agent", "create", "scout", "--name", "a", "--name", "b"][..],
        &[
            "agent",
            "create",
            "scout",
            "--provider",
            "p",
            "--provider",
            "q",
        ][..],
        &["agent", "create", "scout", "--model", "a", "--model", "b"][..],
        &[
            "agent", "create", "scout", "--preset", "standard", "--preset", "minimal",
        ][..],
        &[
            "agent",
            "list",
            "--bind-workspace",
            "a",
            "--bind-workspace",
            "b",
        ][..],
    ] {
        assert_eq!(parse(words).unwrap_err().exit_code(), 2, "{words:?}");
    }
}

#[test]
fn rejects_an_unknown_preset() {
    assert_eq!(
        parse(&["agent", "create", "scout", "--preset", "huge"])
            .unwrap_err()
            .exit_code(),
        2
    );
}

#[test]
fn bind_workspace_and_session_workspace_are_distinct() {
    let Command::Agent(AgentCommand::Create(options)) =
        parse(&["agent", "create", "scout", "--bind-workspace", "w"]).expect("parse")
    else {
        panic!("agent create");
    };
    assert_eq!(options.workspace.as_deref(), Some("w"));
    assert!(options.connection.workspace.is_none());

    let Command::Agent(AgentCommand::Create(options)) =
        parse(&["agent", "create", "scout", "--workspace", "s"]).expect("parse")
    else {
        panic!("agent create");
    };
    assert!(options.workspace.is_none());
    assert_eq!(options.connection.workspace.as_deref(), Some("s"));
}

#[test]
fn accepts_shared_flags() {
    assert!(matches!(
        parse(&["agent", "list", "--json", "--root", "/srv/rsia"]),
        Ok(Command::Agent(AgentCommand::List { connection, .. }))
            if connection.output.mode == cli::OutputMode::Json
                && connection.root.as_deref() == Some(std::path::Path::new("/srv/rsia"))
    ));
}
