use rsia_ui_model::tool::{args_summary, args_summary_preview, display_name};
use serde_json::json;

#[test]
fn display_name_normalizes_the_seven_known_tools() {
    for (wire, shown) in [
        ("fs_read", "read"),
        ("fs.read", "read"),
        ("fs_list", "list"),
        ("fs.list", "list"),
        ("fs_write", "write"),
        ("fs.write", "write"),
        ("fs_edit", "edit"),
        ("fs.edit", "edit"),
        ("shell_exec", "bash"),
        ("shell.exec", "bash"),
        ("skill_manage", "skill_manage"),
        ("todo_write", "todo"),
        ("todo.write", "todo"),
    ] {
        assert_eq!(display_name(wire), shown, "wire name {wire}");
    }
}

#[test]
fn display_name_returns_unknown_and_mcp_names_unchanged() {
    assert_eq!(display_name("mcp__gh__search"), "mcp__gh__search");
    assert_eq!(display_name("some_future_tool"), "some_future_tool");
    assert_eq!(display_name(""), "");
}

#[test]
fn bash_prefers_command_then_joins_argv() {
    assert_eq!(
        args_summary("shell.exec", &json!({"command": "git diff --stat"})),
        "git diff --stat"
    );
    assert_eq!(
        args_summary("shell_exec", &json!({"argv": ["git", "status", "--short"]})),
        "git status --short"
    );
}

#[test]
fn file_tools_summarize_the_path() {
    assert_eq!(
        args_summary(
            "fs.read",
            &json!({"path": "src/main.rs", "start_line": 10, "end_line": 20})
        ),
        "src/main.rs:10-20"
    );
    assert_eq!(
        args_summary("fs_read", &json!({"path": "src/main.rs", "start_line": 10})),
        "src/main.rs:10"
    );
    assert_eq!(
        args_summary("fs.write", &json!({"path": "src/main.rs"})),
        "src/main.rs"
    );
    assert_eq!(
        args_summary("fs_list", &json!({"path": "crates"})),
        "crates"
    );
}

#[test]
fn skill_and_todo_summaries_use_their_own_fields() {
    assert_eq!(
        args_summary("skill_manage", &json!({"action": "list", "name": "tdd"})),
        "list tdd"
    );
    assert_eq!(
        args_summary("skill_manage", &json!({"action": "list"})),
        "list"
    );
    assert_eq!(
        args_summary(
            "todo_write",
            &json!({"todos": [
                {"content": "a", "status": "pending"},
                {"content": "b", "status": "pending"}
            ]})
        ),
        "2 items"
    );
    assert_eq!(args_summary("todo_write", &json!({"todos": []})), "0 items");
}

#[test]
fn unknown_and_mcp_tools_use_the_first_string_field_by_key() {
    assert_eq!(
        args_summary(
            "mcp__gh__search",
            &json!({"z": "last", "a": "first", "n": 1})
        ),
        "first"
    );
    assert_eq!(
        args_summary("mcp__gh__search", &json!({"n": 1})),
        r#"{"n":1}"#
    );
}

#[test]
fn empty_known_args_produce_an_empty_summary() {
    assert_eq!(args_summary("fs_read", &json!({})), "");
    assert_eq!(args_summary("shell_exec", &json!({})), "");
    assert_eq!(args_summary("skill_manage", &json!({})), "");
    assert_eq!(args_summary("todo_write", &json!({})), "");
}

#[test]
fn a_summary_is_one_line_and_capped_at_512_bytes() {
    assert_eq!(
        args_summary("shell_exec", &json!({"command": "a\nb"})),
        "a b"
    );

    let long = "x".repeat(600);
    let summary = args_summary("fs_read", &json!({"path": long}));
    assert_eq!(summary.len(), 512);
    assert!(summary.len() <= 512);

    let multibyte = "é".repeat(400);
    let summary = args_summary("fs_read", &json!({"path": multibyte}));
    assert!(summary.len() <= 512);
    assert!(summary.is_char_boundary(summary.len()));
}

#[test]
fn a_preview_that_is_not_json_falls_back_to_its_own_text() {
    assert_eq!(
        args_summary_preview("shell_exec", "git diff\n--stat"),
        "git diff --stat"
    );
    assert_eq!(args_summary_preview("fs_read", ""), "");
}

#[test]
fn empty_unknown_args_produce_an_empty_summary() {
    assert_eq!(args_summary("mcp__gh__search", &json!({})), "");
}

#[test]
fn control_characters_become_spaces() {
    assert_eq!(
        args_summary("shell_exec", &json!({"command": "a\tb\u{7}c"})),
        "a b c"
    );
}
