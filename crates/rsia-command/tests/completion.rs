use rsia_command::{CompletionEdit, completions};

#[test]
fn theme_offers_auto_dark_and_light() {
    assert_eq!(
        rsia_command::argument_completions("/theme ", 7),
        ["auto", "dark", "light"]
    );
    assert_eq!(rsia_command::argument_completions("/theme d", 8), ["dark"]);
}

#[test]
fn skill_parameter_finds_the_first_argument() {
    let param = rsia_command::skill_parameter("/skill fo").unwrap();
    assert_eq!(param.token, "fo");
    assert_eq!(param.range, 7..9);
    assert!(rsia_command::skill_parameter("/skill").is_none());
    assert_eq!(
        rsia_command::skill_parameter("/skill  foo bar")
            .unwrap()
            .token,
        "foo"
    );
}

#[test]
fn skill_completions_filter_by_prefix_and_close_on_a_unique_full_match() {
    let names = vec!["foo".to_string(), "foobar".to_string(), "web".to_string()];
    assert_eq!(
        rsia_command::skill_completions("/skill ", 7, &names),
        ["foo", "foobar", "web"]
    );
    assert_eq!(
        rsia_command::skill_completions("/skill f", 8, &names),
        ["foo", "foobar"]
    );
    assert!(rsia_command::skill_completions("/skill foo", 10, &names).is_empty());
    assert_eq!(
        rsia_command::skill_completions("/skill FOO", 10, &names),
        ["foo"]
    );
    assert!(rsia_command::skill_completions("/skill foo ", 11, &names).is_empty());
    // A cursor inside the first argument still completes even when a second argument exists.
    assert_eq!(
        rsia_command::skill_completions("/skill fo x", 7, &names),
        ["foo", "foobar"]
    );
}

fn names(input: &str) -> Vec<&'static str> {
    completions(input, input.len())
        .matches
        .iter()
        .map(|row| row.name)
        .collect()
}

#[test]
fn ac16_completion_lists_canonical_names_in_table_order() {
    assert_eq!(
        names("/"),
        [
            "help",
            "new",
            "resume",
            "todos",
            "status",
            "model",
            "config",
            "permissions",
            "quit",
            "copy",
            "attach",
            "skill",
            "effort",
            "theme",
            "trust",
            "write-auth"
        ]
    );
    assert_eq!(names("/s"), ["status", "skill"]);
    assert_eq!(names("/sk"), ["skill"]);
    assert_eq!(names("/re"), ["resume"]);
    assert_eq!(names("/p"), ["permissions"]);
    assert!(names("/z").is_empty());
}

#[test]
fn ac16_aliases_never_appear() {
    assert_eq!(names("/c"), ["config", "copy"]);
    assert_eq!(names("/co"), ["config", "copy"]);
    assert_eq!(names("/e"), ["effort"]);
}

#[test]
fn ac16_leading_space_case_and_arguments_disable_completion() {
    assert!(names(" /he").is_empty());
    assert!(names("/He").is_empty());
    assert!(names("/help ").is_empty());
    assert!(names("/help n").is_empty());
    assert!(names("echo /he").is_empty());
}

#[test]
fn ac16_tab_extends_to_the_longest_common_prefix() {
    let completion = completions("/", 1);
    assert_eq!(
        completion.edit,
        Some(CompletionEdit {
            range: 0..1,
            text: "/".to_string()
        })
    );

    let completion = completions("/re", 3);
    assert_eq!(
        completion.edit,
        Some(CompletionEdit {
            range: 0..3,
            text: "/resume".to_string()
        })
    );
}

#[test]
fn ac16_a_complete_argument_taking_name_gets_one_space() {
    let completion = completions("/help", 5);
    assert_eq!(
        completion.edit,
        Some(CompletionEdit {
            range: 0..5,
            text: "/help ".to_string()
        })
    );

    let completion = completions("/new", 4);
    assert_eq!(
        completion.edit,
        Some(CompletionEdit {
            range: 0..4,
            text: "/new".to_string()
        })
    );
}

#[test]
fn ac16_lists_every_match_without_a_cap() {
    let completion = completions("/", 1);
    assert_eq!(completion.matches.len(), 16);
    assert!(completions("/", 0).matches.is_empty());
    assert_eq!(names("/he"), ["help"]);
}

#[test]
fn argument_token_finds_the_first_argument_of_any_command() {
    let param = rsia_command::argument_token("/copy m", "copy").unwrap();
    assert_eq!(param.token, "m");
    assert_eq!(param.range, 6..7);

    assert!(rsia_command::argument_token("/copyfoo x", "copy").is_none());
    assert!(rsia_command::argument_token("/help foo", "copy").is_none());

    // `/permissions` is 12 bytes; two spaces then `add`.
    let param = rsia_command::argument_token("/permissions  add allow", "permissions").unwrap();
    assert_eq!(param.token, "add");
    assert_eq!(param.range, 14..17);
}

#[test]
fn argument_token_uses_ascii_separators_only() {
    assert!(rsia_command::argument_token("/copy", "copy").is_none());
    assert!(rsia_command::argument_token("/copy\u{a0}m", "copy").is_none());

    // After an ASCII separator, the NBSP stays part of the token.
    let input = "/copy \u{a0}m";
    let param = rsia_command::argument_token(input, "copy").unwrap();
    assert_eq!(param.token, "\u{a0}m");
    assert_eq!(param.range, 6..input.len());
}

#[test]
fn static_choices_filter_by_case_insensitive_prefix() {
    assert_eq!(
        rsia_command::argument_completions("/copy ", 6),
        ["message", "code"]
    );
    assert_eq!(
        rsia_command::argument_completions("/copy m", 7),
        ["message"]
    );
    assert_eq!(
        rsia_command::argument_completions("/permissions ", 13),
        ["list", "add", "revoke"]
    );
    assert_eq!(
        rsia_command::argument_completions("/permissions re", 15),
        ["revoke"]
    );
    assert!(rsia_command::argument_completions("/copy message", 13).is_empty());
    assert_eq!(
        rsia_command::argument_completions("/copy M", 7),
        ["message"]
    );
    // Only the casing differs: the table spelling is offered alone.
    assert_eq!(
        rsia_command::argument_completions("/copy MESSAGE", 13),
        ["message"]
    );
}

#[test]
fn help_offers_only_visible_canonical_names() {
    // The table order at 60.21; a literal list keeps this independent of the
    // implementation's own `visible` filter.
    assert_eq!(
        rsia_command::argument_completions("/help ", 6),
        [
            "help",
            "new",
            "resume",
            "todos",
            "status",
            "model",
            "config",
            "permissions",
            "quit",
            "copy",
            "attach",
            "skill",
            "effort",
            "theme",
            "trust",
            "write-auth",
        ]
    );
    assert_eq!(
        rsia_command::argument_completions("/help st", 8),
        ["status"]
    );
    assert!(rsia_command::argument_completions("/help status", 12).is_empty());
    // `?` is an alias; `clear` is an alias of `new`; neither is offered.
    assert!(rsia_command::argument_completions("/help ?", 7).is_empty());
    assert!(rsia_command::argument_completions("/help cl", 8).is_empty());
}

#[test]
fn arguments_outside_the_first_token_or_future_arguments_are_ignored() {
    // Cursor inside the command token.
    assert!(rsia_command::argument_completions("/copy m", 2).is_empty());
    // Cursor after the first token / inside a second argument.
    assert!(rsia_command::argument_completions("/copy message", 14).is_empty());
    assert!(rsia_command::argument_completions("/copy m x", 9).is_empty());
    // Out of bounds, unknown command, no leading slash.
    assert!(rsia_command::argument_completions("/copy m", 99).is_empty());
    assert!(rsia_command::argument_completions("/nope ", 6).is_empty());
    assert!(rsia_command::argument_completions("copy ", 5).is_empty());
    // Commands without a static domain and not `help`.
    assert!(rsia_command::argument_completions("/effort ", 8).is_empty());
    assert!(rsia_command::argument_completions("/attach src", 11).is_empty());
}

#[test]
fn command_argument_pairs_the_descriptor_with_the_first_argument() {
    let (row, param) = rsia_command::command_argument("/copy m", 7).unwrap();
    assert_eq!(row.name, "copy");
    assert_eq!(param.token, "m");
    assert!(rsia_command::command_argument("/copy m", 2).is_none());
    assert!(rsia_command::command_argument("/copy", 5).is_none());
    assert!(rsia_command::command_argument("copy m", 6).is_none());
    assert!(rsia_command::command_argument("/nope m", 7).is_none());
}
