use rsia_command::{CommandInput, ParseError, parse};

#[test]
fn skill_needs_a_name() {
    assert!(matches!(
        parse("/skill").unwrap_err(),
        ParseError::BadArguments { .. }
    ));
    assert!(matches!(
        parse("/skill foo").unwrap(),
        CommandInput::Command(_)
    ));
}

#[test]
fn skill_keeps_the_raw_remainder() {
    let CommandInput::Command(parsed) = parse("/skill foo run cargo test -- --nocapture").unwrap()
    else {
        panic!("expected a command");
    };
    assert_eq!(parsed.args, ["foo", "run", "cargo", "test", "--nocapture"]);
    assert_eq!(parsed.rest, " foo run cargo test -- --nocapture");
}

#[test]
fn skill_with_repeated_spaces_keeps_them_in_the_remainder() {
    let CommandInput::Command(parsed) = parse("/skill foo a  b   c").unwrap() else {
        panic!("expected a command");
    };
    assert_eq!(parsed.rest, " foo a  b   c");
}

#[test]
fn the_new_arity_and_category_render() {
    assert_eq!(rsia_command::Arity::OneOrMore.as_str(), "one_or_more");
    assert_eq!(rsia_command::Category::Skill.as_str(), "skill");
    assert_eq!(
        rsia_command::usage(rsia_command::find("skill").unwrap()),
        "/skill <name> [instruction...]"
    );
}
