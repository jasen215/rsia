use rsia_command::{BangInput, parse_bang};

#[test]
fn ac1_only_a_leading_bang_with_a_command_executes() {
    assert_eq!(parse_bang("!ls"), BangInput::Execute("ls"));
    assert_eq!(parse_bang("  ! ls"), BangInput::Execute("ls"));
    assert_eq!(parse_bang("!  ls"), BangInput::Execute(" ls"));
    assert_eq!(parse_bang("!Git Status"), BangInput::Execute("Git Status"));
    assert_eq!(parse_bang("a!b"), BangInput::Text);
    assert_eq!(parse_bang("fix this!"), BangInput::Text);
}

#[test]
fn ac1_usage_and_context_exclusion_are_explicit_refusals() {
    assert_eq!(parse_bang("!"), BangInput::Usage);
    assert_eq!(parse_bang("!   "), BangInput::Usage);
    assert_eq!(parse_bang("!!ls"), BangInput::ContextExcluded);
    assert_eq!(parse_bang("  !!ls"), BangInput::ContextExcluded);
}

#[test]
fn ac1_markdown_images_and_multiline_text_are_text() {
    assert_eq!(parse_bang("![alt](url)"), BangInput::Text);
    assert_eq!(parse_bang("![alt][ref]"), BangInput::Text);
    assert_eq!(parse_bang("![alt]"), BangInput::Text);
    assert_eq!(parse_bang("!echo hi\nrm -rf /"), BangInput::Text);
    assert_eq!(parse_bang("!echo hi\r\nrm"), BangInput::Text);
}
