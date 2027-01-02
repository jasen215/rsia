//! Persistent workspace write grants are not a slash-command capability.

use rsia_command::{CommandInput, find, parse};

#[test]
fn write_auth_is_not_a_known_command() {
    for input in ["/write-auth", "/write-auth grant"] {
        assert!(matches!(parse(input), Ok(CommandInput::Text(_))), "{input}");
    }
    assert!(find("write-auth").is_none());
    assert!(find("trust").is_some());
}
