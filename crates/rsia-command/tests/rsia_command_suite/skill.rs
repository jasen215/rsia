use rsia_command::skill_invocation;

fn names(items: &[&str]) -> Vec<String> {
    items.iter().map(|name| (*name).to_string()).collect()
}

#[test]
fn ac1_returns_the_canonical_name_and_the_raw_remainder() {
    assert_eq!(
        skill_invocation("/foo run a  b", &names(&["foo"])),
        Some(("foo".to_string(), " run a  b"))
    );
}

#[test]
fn no_instruction_returns_an_empty_remainder() {
    assert_eq!(
        skill_invocation("/foo", &names(&["foo"])),
        Some(("foo".to_string(), ""))
    );
}

#[test]
fn ac4_case_is_folded_and_escapes_paths_and_leading_space_are_rejected() {
    assert_eq!(
        skill_invocation("/FOO", &names(&["foo"])),
        Some(("foo".to_string(), ""))
    );
    assert_eq!(skill_invocation("//foo", &names(&["foo"])), None);
    assert_eq!(skill_invocation(" /foo", &names(&["foo"])), None);
    assert_eq!(skill_invocation("/usr/bin", &names(&["foo"])), None);
}

#[test]
fn only_a_whole_first_token_matches() {
    assert_eq!(skill_invocation("/foobar", &names(&["foo"])), None);
    assert_eq!(skill_invocation("/", &names(&["foo"])), None);
    assert_eq!(
        skill_invocation("/foo\tgo", &names(&["foo"])),
        Some(("foo".to_string(), "\tgo"))
    );
}

#[test]
fn a_static_command_or_alias_name_stays_static() {
    assert_eq!(skill_invocation("/help", &names(&["help"])), None);
    assert_eq!(skill_invocation("/Help", &names(&["help"])), None);
    assert_eq!(skill_invocation("/clear", &names(&["clear"])), None);
}

#[test]
fn a_reserved_name_does_not_hide_a_later_real_match() {
    assert_eq!(
        skill_invocation("/foo", &names(&["help", "foo"])),
        Some(("foo".to_string(), ""))
    );
}
