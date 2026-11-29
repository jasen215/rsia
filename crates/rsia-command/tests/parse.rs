use rsia_command::{CommandInput, ParseError, parse};

fn command(input: &str) -> (String, Vec<String>) {
    match parse(input).unwrap() {
        CommandInput::Command(parsed) => (
            parsed.name.to_string(),
            parsed.args.iter().map(|arg| (*arg).to_string()).collect(),
        ),
        other => panic!("expected a command, got {other:?}"),
    }
}

#[test]
fn ac2_only_position_zero_is_a_command() {
    assert!(matches!(
        parse("echo /help").unwrap(),
        CommandInput::Text("echo /help")
    ));
    assert!(matches!(
        parse(" /help").unwrap(),
        CommandInput::Text(" /help")
    ));
    assert!(matches!(
        parse("hello").unwrap(),
        CommandInput::Text("hello")
    ));
    assert_eq!(command("/help"), ("help".into(), vec![]));
}

#[test]
fn ac2_the_old_approvals_command_points_at_permissions() {
    let error = parse("/approvals list").unwrap_err();
    assert_eq!(
        error.to_string(),
        "unknown command: /approvals; use /permissions (type /help)"
    );
}

#[test]
fn ac2_unknown_names_are_errors_and_never_text() {
    for input in ["/usr/bin", "/Help", "/nope", "/"] {
        let error = parse(input).unwrap_err();
        match error {
            ParseError::UnknownCommand { name } => {
                assert_eq!(
                    name,
                    input
                        .trim_start_matches('/')
                        .split([' ', '\t'])
                        .next()
                        .unwrap()
                );
            }
            other => panic!("{input}: {other:?}"),
        }
    }
    assert!(matches!(
        parse("/").unwrap_err(),
        ParseError::UnknownCommand { ref name } if name.is_empty()
    ));
}

#[test]
fn ac2_double_slash_is_a_literal_escape() {
    assert!(matches!(
        parse("//help").unwrap(),
        CommandInput::Literal("/help")
    ));
    assert!(matches!(
        parse("///help").unwrap(),
        CommandInput::Literal("//help")
    ));
    assert!(matches!(parse("//").unwrap(), CommandInput::Literal("/")));
}

#[test]
fn ac2_arguments_split_on_ascii_whitespace_and_drop_double_dash() {
    assert_eq!(command("/help new"), ("help".into(), vec!["new".into()]));
    assert_eq!(command("/help\tnew"), ("help".into(), vec!["new".into()]));
    assert_eq!(command("/help -- new"), ("help".into(), vec!["new".into()]));
    assert_eq!(command("/help --"), ("help".into(), vec![]));
    assert_eq!(command("/new --"), ("new".into(), vec![]));
    // No quote or backslash escaping: quotes stay literal and the space splits.
    assert_eq!(
        command("/help \"a\""),
        ("help".into(), vec!["\"a\"".into()])
    );
    assert!(matches!(
        parse("/help \"a b\"").unwrap_err(),
        ParseError::BadArguments { usage } if usage == "/help [command]"
    ));
}

#[test]
fn ac2_arity_is_enforced_with_exact_usage() {
    assert!(matches!(
        parse("/help a b").unwrap_err(),
        ParseError::BadArguments { usage } if usage == "/help [command]"
    ));
    assert!(matches!(
        parse("/new x").unwrap_err(),
        ParseError::BadArguments { usage } if usage == "/new"
    ));
    assert!(matches!(
        parse("/resume x").unwrap_err(),
        ParseError::BadArguments { usage } if usage == "/resume"
    ));
    assert!(matches!(
        parse("/status x").unwrap_err(),
        ParseError::BadArguments { usage } if usage == "/status"
    ));
}

#[test]
fn aliases_resolve_in_the_parsed_name() {
    assert_eq!(command("/clear"), ("new".into(), vec![]));
    assert_eq!(command("/sessions"), ("resume".into(), vec![]));
    assert_eq!(command("/exit"), ("quit".into(), vec![]));
    assert_eq!(command("/?"), ("help".into(), vec![]));
}

#[test]
fn copy_and_effort_accept_zero_or_one_argument() {
    assert!(matches!(parse("/copy"), Ok(CommandInput::Command(command)) if command.name == "copy"));
    assert!(
        matches!(parse("/effort"), Ok(CommandInput::Command(command)) if command.name == "effort")
    );
    // C12 takes one optional argument (spec 60.20.1 §3.1); a second argument
    // alone is still `BadArguments`.
    assert!(
        matches!(parse("/effort high"), Ok(CommandInput::Command(command)) if command.args == ["high"])
    );
    assert!(matches!(
        parse("/effort low extra"),
        Err(ParseError::BadArguments { usage }) if usage == "/effort [off|low|medium|high]"
    ));
    assert!(
        matches!(parse("/copy code"), Ok(CommandInput::Command(command)) if command.args == ["code"])
    );
    assert!(matches!(
        parse("/copy a b"),
        Err(ParseError::BadArguments { .. })
    ));
}

#[test]
fn model_accepts_zero_or_one_argument() {
    assert!(
        matches!(parse("/model"), Ok(CommandInput::Command(command)) if command.args.is_empty())
    );
    assert!(
        matches!(parse("/model fast"), Ok(CommandInput::Command(command)) if command.args == ["fast"])
    );
    assert!(matches!(
        parse("/model fast extra"),
        Err(ParseError::BadArguments { usage }) if usage == "/model [alias]"
    ));
}

#[test]
fn raw_keeps_the_original_input() {
    match parse("/help new").unwrap() {
        CommandInput::Command(parsed) => assert_eq!(parsed.raw, "/help new"),
        other => panic!("{other:?}"),
    }
}
