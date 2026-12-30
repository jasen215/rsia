//! The tool-row display name and argument summary (spec 61.3 §3.4, spec 239).
//!
//! Every case states why the byte matters: the row is rebuilt from the event
//! log after a reconnect, so a summary that depends on argument key order, on
//! the tool's output, or on which spelling the caller used would make the same
//! card read differently before and after.

use rsia_ui_model::tool::{args_summary, args_summary_preview, display_name};
use serde_json::{Value, json};

/// A cron job id, spelled the way the protocol spells it.
const ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1C";

/// Asserts one row of the spec 239 §3.3 table.
///
/// Both spellings must give the byte, and an unrelated key must not change it
/// under either spelling: the noise half is what fails an implementation that
/// falls back to "first string field in key order", because `aaa` sorts before
/// every significant field. Every payload here is an object, so a non-object
/// one is a mistake in the caller and panics rather than silently dropping the
/// noise assertion.
fn assert_row(wire: &str, dotted: &str, args: Value, expected: &str) {
    assert_eq!(args_summary(wire, &args), expected, "{wire}");
    assert_eq!(args_summary(dotted, &args), expected, "{dotted}");

    let mut noisy = args;
    noisy
        .as_object_mut()
        .expect("assert_row takes an object payload")
        .insert("aaa".into(), json!("zzz"));
    assert_eq!(args_summary(wire, &noisy), expected, "{wire} + aaa");
    assert_eq!(args_summary(dotted, &noisy), expected, "{dotted} + aaa");
}

#[test]
fn display_name_normalizes_every_registered_tool_in_both_spellings() {
    // The table holds wire names only; the dotted id is matched by
    // comparison, so a row can never exist for one spelling and miss the
    // other. That mismatch is exactly what this feature fixes.
    for (wire, dotted, shown) in [
        ("fs_read", "fs.read", "read"),
        ("fs_list", "fs.list", "list"),
        ("fs_write", "fs.write", "write"),
        ("fs_edit", "fs.edit", "edit"),
        ("shell_exec", "shell.exec", "bash"),
        ("ssh_exec", "ssh.exec", "ssh"),
        (
            "permission_request",
            "permission.request",
            "permission_request",
        ),
        ("todo_write", "todo.write", "todo"),
        ("skill_manage", "skill.manage", "skill_manage"),
        ("memory_write", "memory.write", "memory_write"),
        ("goal_create", "goal.create", "goal_create"),
        ("goal_read", "goal.read", "goal_read"),
        ("goal_update", "goal.update", "goal_update"),
        ("cron_create", "cron.create", "cron_create"),
        ("cron_list", "cron.list", "cron_list"),
        ("cron_get", "cron.get", "cron_get"),
        ("cron_update", "cron.update", "cron_update"),
        ("cron_delete", "cron.delete", "cron_delete"),
        ("task_delegate", "task.delegate", "task_delegate"),
        ("task_complete", "task.complete", "task_complete"),
        ("git_push", "git.push", "push"),
        ("tool_search", "tool.search", "tool_search"),
        ("tool_describe", "tool.describe", "tool_describe"),
    ] {
        assert_eq!(display_name(wire), shown, "wire name {wire}");
        assert_eq!(display_name(dotted), shown, "dotted id {dotted}");
    }
}

#[test]
fn display_name_keeps_a_display_name_and_rejects_a_partial_match() {
    // Dispatch is on the display name, so a display name fed back in must be
    // stable; and the equivalence step compares length first, so a name that
    // only resembles a row (`fs_re` for `fs_read`) must not borrow it.
    for shown in ["read", "bash", "todo", "memory_write"] {
        assert_eq!(display_name(shown), shown);
    }
    assert_eq!(display_name("fs_re"), "fs_re");
    assert_eq!(display_name("fs.read."), "fs.read.");
}

#[test]
fn display_name_returns_unknown_and_mcp_names_unchanged() {
    assert_eq!(display_name("mcp__gh__search"), "mcp__gh__search");
    assert_eq!(display_name("some_future_tool"), "some_future_tool");
    assert_eq!(display_name(""), "");
}

#[test]
fn bash_prefers_command_then_joins_argv() {
    assert_row(
        "shell_exec",
        "shell.exec",
        json!({"command": "git diff --stat"}),
        "git diff --stat",
    );
    assert_row(
        "shell_exec",
        "shell.exec",
        json!({"argv": ["git", "status", "--short"]}),
        "git status --short",
    );
}

#[test]
fn every_single_field_tool_shows_its_significant_field() {
    assert_row("fs_list", "fs.list", json!({"path": "crates"}), "crates");
    assert_row(
        "fs_write",
        "fs.write",
        json!({"path": "src/lib.rs", "content": "x".repeat(4096)}),
        "src/lib.rs",
    );
    assert_row(
        "fs_edit",
        "fs.edit",
        json!({"path": "src/lib.rs", "old": "a", "new": "y".repeat(4096)}),
        "src/lib.rs",
    );
    assert_row(
        "memory_write",
        "memory.write",
        json!({"action": "replace", "content": "a fact", "old": "a fac"}),
        "replace",
    );
    assert_row(
        "goal_create",
        "goal.create",
        json!({"objective": "ship 239"}),
        "ship 239",
    );
    assert_row(
        "goal_update",
        "goal.update",
        json!({"status": "blocked", "blocked_reason": "stuck"}),
        "blocked",
    );
    assert_row(
        "cron_create",
        "cron.create",
        json!({"title": "nightly", "prompt": "p", "kind": "agent"}),
        "nightly",
    );
    assert_row(
        "cron_list",
        "cron.list",
        json!({"status": "active"}),
        "active",
    );
    assert_row("cron_get", "cron.get", json!({"id": ID}), ID);
    assert_row(
        "cron_update",
        "cron.update",
        json!({"id": ID, "expected_revision": 3, "title": "renamed"}),
        ID,
    );
    assert_row("cron_delete", "cron.delete", json!({"id": ID}), ID);
    assert_row(
        "task_complete",
        "task.complete",
        json!({"status": "completed", "summary": "done", "reason": "because"}),
        "completed",
    );
    assert_row(
        "tool_search",
        "tool.search",
        json!({"query": "sandbox deny"}),
        "sandbox deny",
    );
    assert_row(
        "tool_describe",
        "tool.describe",
        json!({"names": ["fs_read", "fs_list", "shell_exec"]}),
        "3 names",
    );
    assert_row(
        "todo_write",
        "todo.write",
        json!({"todos": [
            {"content": "a", "status": "pending"},
            {"content": "b", "status": "pending"}
        ]}),
        "2 items",
    );
}

#[test]
fn ssh_shows_the_host_and_the_first_two_argv_words() {
    assert_row(
        "ssh_exec",
        "ssh.exec",
        json!({
            "host": "build",
            "command": ["uname", "-a", "--extra"],
            "cwd": null,
            "timeout_ms": 30000
        }),
        "build uname -a",
    );
    assert_eq!(args_summary("ssh_exec", &json!({"host": "build"})), "build");
}

#[test]
fn git_push_shows_the_repository() {
    assert_row(
        "git_push",
        "git.push",
        json!({"repo": "crates/rsia-core", "remote": "origin", "branch": "main"}),
        "crates/rsia-core",
    );
}

#[test]
fn git_fetch_shows_operation_remote_and_branch() {
    assert_row(
        "git_fetch",
        "git.fetch",
        json!({
            "operation": "fetch",
            "repo": "crates/rsia-core",
            "remote": "origin",
            "branch": "main"
        }),
        "fetch origin main",
    );
    assert_eq!(
        args_summary(
            "git_fetch",
            &json!({"operation": "ls_remote", "repo": "r", "remote": "origin"})
        ),
        "ls_remote origin"
    );
}

#[test]
fn a_zero_length_array_is_still_a_summary() {
    // R8 drops a missing field, not an empty collection: "0 items" tells the
    // reader the model cleared the list, while an empty segment would be
    // indistinguishable from a malformed call.
    assert_eq!(args_summary("todo_write", &json!({"todos": []})), "0 items");
    assert_eq!(
        args_summary("tool_describe", &json!({"names": []})),
        "0 names"
    );
}

#[test]
fn a_non_string_significant_field_is_treated_as_missing() {
    // The schema says string; a malformed call must degrade to "no segment"
    // rather than panic or print a number that means something else.
    assert_eq!(args_summary("fs_read", &json!({"path": 3})), "");
    assert_eq!(args_summary("cron_get", &json!({"id": 7})), "");
    assert_eq!(args_summary("task_complete", &json!({"status": null})), "");
}

#[test]
fn a_missing_field_leaves_only_the_tool_name() {
    assert_eq!(args_summary("fs_list", &json!({"depth": 2})), "");
    assert_eq!(args_summary("goal_read", &json!({})), "");
    assert_eq!(args_summary("cron_list", &json!({"limit": 5})), "");
    assert_eq!(args_summary("task_complete", &json!({"summary": "s"})), "");
    assert_eq!(args_summary("skill_manage", &json!({})), "");
}

#[test]
fn read_shows_the_line_range_in_four_states() {
    // R9. The end-only form is a behavior change: the old code dropped
    // `end_line` when `start_line` was absent, so a card reading lines 1-20
    // looked like a whole-file read.
    assert_row(
        "fs_read",
        "fs.read",
        json!({"path": "src/main.rs"}),
        "src/main.rs",
    );
    assert_row(
        "fs_read",
        "fs.read",
        json!({"path": "src/main.rs", "start_line": 10}),
        "src/main.rs:10",
    );
    assert_row(
        "fs_read",
        "fs.read",
        json!({"path": "src/main.rs", "start_line": 10, "end_line": 20}),
        "src/main.rs:10-20",
    );
    assert_row(
        "fs_read",
        "fs.read",
        json!({"path": "src/main.rs", "end_line": 20}),
        "src/main.rs:1-20",
    );
    assert_eq!(args_summary("fs_read", &json!({"end_line": 20})), "");
}

#[test]
fn skill_manage_needs_an_action_to_say_anything() {
    // R10: `name` alone is not an action, and inventing one would disguise a
    // missing argument as a completed call.
    assert_row(
        "skill_manage",
        "skill.manage",
        json!({"action": "read", "name": "tdd"}),
        "read tdd",
    );
    assert_row(
        "skill_manage",
        "skill.manage",
        json!({"action": "list"}),
        "list",
    );
    assert_eq!(args_summary("skill_manage", &json!({"name": "tdd"})), "");
}

#[test]
fn task_delegate_appends_the_preset_in_parentheses() {
    assert_row(
        "task_delegate",
        "task.delegate",
        json!({"objective": "probe the daemon", "acceptance": ["a"]}),
        "probe the daemon",
    );
    assert_row(
        "task_delegate",
        "task.delegate",
        json!({"objective": "probe the daemon", "acceptance": ["a"], "preset_id": "reviewer"}),
        "probe the daemon (reviewer)",
    );
    assert_eq!(
        args_summary(
            "task_delegate",
            &json!({"acceptance": ["a"], "preset_id": "reviewer"})
        ),
        ""
    );
}

#[test]
fn empty_known_args_produce_an_empty_summary() {
    assert_eq!(args_summary("fs_read", &json!({})), "");
    assert_eq!(args_summary("shell_exec", &json!({})), "");
    assert_eq!(args_summary("todo_write", &json!({})), "");
}

#[test]
fn an_unknown_tool_uses_the_fixed_priority_keys() {
    // R12. The old fallback sorted keys, so `aaa` won and the summary said
    // nothing about the call; and a body-only object was flattened into JSON,
    // pushing up to 512 bytes of arbitrary write content onto the row.
    //
    // This list mirrors `GENERIC_KEYS` in `tool.rs` by hand. The keys are
    // private, and the alternative — exporting them — would add public API for
    // the only benefit of a test that restates its input. The cost is real and
    // one-directional: adding a key in `tool.rs` does not fail this test, so
    // whoever adds a key must extend this list too. Reordering or dropping one
    // does fail, which is the case that would change a summary byte.
    let keys = [
        "query", "text", "command", "path", "name", "prompt", "code", "goal",
    ];
    for (index, key) in keys.iter().enumerate() {
        // `zzz` sorts first but is not a priority key; every lower-priority
        // key is present too, so only the documented order can pick `value`.
        let mut args = serde_json::Map::new();
        args.insert("zzz".into(), json!("zzz"));
        args.insert((*key).into(), json!("value"));
        for later in keys.iter().skip(index + 1) {
            args.insert((*later).into(), json!("later"));
        }
        assert_eq!(
            args_summary("mcp__gh__search", &Value::Object(args)),
            "value",
            "{key} must win over zzz and over every later key"
        );
    }
}

#[test]
fn an_unknown_tool_never_flattens_json_into_the_row() {
    assert_eq!(args_summary("mcp__gh__search", &json!({"n": 1})), "");
    assert_eq!(
        args_summary("mcp__gh__search", &json!({"zzz": "last", "aaa": "first"})),
        ""
    );
    assert_eq!(args_summary("mcp__gh__search", &json!({})), "");
    assert_eq!(args_summary("mcp__gh__search", &Value::Null), "");
    assert_eq!(args_summary("mcp__gh__search", &json!([])), "");
    assert_eq!(args_summary("mcp__gh__search", &json!(["a"])), "");
}

#[test]
fn an_unknown_tool_that_was_given_a_string_shows_its_text() {
    // §5: a bare string argument is the whole argument, so it is the summary —
    // without the JSON quotes the old code added.
    assert_eq!(args_summary("mcp__gh__search", &json!("hello")), "hello");
    assert_eq!(
        args_summary_preview("mcp__gh__search", "\"hello\""),
        "hello"
    );
}

#[test]
fn the_priority_key_wins_over_a_large_body() {
    // Readability and leak surface at once (R11): the body of a write tool
    // must never reach the 512-byte payload.
    let summary = args_summary(
        "mcp__gh__create",
        &json!({"query": "q", "text": "z".repeat(4096)}),
    );
    assert_eq!(summary, "q");
}

#[test]
fn a_summary_is_one_line_and_capped_at_512_bytes() {
    assert_eq!(
        args_summary("shell_exec", &json!({"command": "a\nb\tc\u{7}d"})),
        "a b c d"
    );

    let long = "x".repeat(600);
    assert_eq!(args_summary("fs_read", &json!({"path": long})).len(), 512);

    // 400 two-byte characters are 800 bytes, so the cap lands inside the run:
    // 512 bytes is exactly 256 of them. Asserting the whole value — rather than
    // `is_char_boundary(len())`, which is true for every `String` — is what
    // actually shows the cut respected a character boundary.
    let multibyte = "é".repeat(400);
    let summary = args_summary("fs_read", &json!({"path": multibyte}));
    assert_eq!(summary, "é".repeat(256));

    // A three-byte character at byte 510 cannot fit: 510 + 3 > 512, so the cap
    // must stop before it instead of emitting a fragment. 512 is a multiple of
    // two and of four, so only an odd offset like this one exercises the rule.
    let three_byte = format!("{}€{}", "x".repeat(510), "y".repeat(10));
    let summary = args_summary("fs_read", &json!({"path": three_byte}));
    assert_eq!(summary, "x".repeat(510));

    assert!(
        !summary.ends_with('…'),
        "truncation is a wire boundary, not a display one"
    );
}

#[test]
fn a_write_tool_body_never_reaches_the_row() {
    // R11: only the significant field is read, so a large payload cannot push
    // its own text — or anything derived from it — onto the row.
    let body = "y".repeat(8 * 1024);
    assert_eq!(
        args_summary("fs_write", &json!({"path": "src/lib.rs", "content": body})),
        "src/lib.rs"
    );
    assert_eq!(
        args_summary(
            "fs_edit",
            &json!({"path": "a.rs", "old": "a", "new": "z".repeat(4096)})
        ),
        "a.rs"
    );
    assert_eq!(
        args_summary(
            "memory_write",
            &json!({"action": "add", "content": "c".repeat(240)})
        ),
        "add"
    );
}

#[test]
fn preview_matches_the_direct_call_byte_for_byte() {
    // Invariant 1: the live path parses `args_preview` and the rebuild path
    // passes the decoded object, so both must land on the same bytes. Any
    // deviation means the same card reads differently after a reconnect.
    for (tool, args, expected) in [
        (
            "skill.manage",
            json!({"action": "read", "name": "tdd"}),
            "read tdd",
        ),
        (
            "skill_manage",
            json!({"action": "read", "name": "tdd"}),
            "read tdd",
        ),
        (
            "cron.create",
            json!({"title": "nightly", "prompt": "p", "kind": "agent"}),
            "nightly",
        ),
        (
            "task.complete",
            json!({"status": "completed", "reason": "because"}),
            "completed",
        ),
        (
            "tool.describe",
            json!({"names": ["a", "b", "c"]}),
            "3 names",
        ),
        (
            "goal.update",
            json!({"status": "blocked", "blocked_reason": "stuck"}),
            "blocked",
        ),
        (
            "tool.search",
            json!({"query": "sandbox deny"}),
            "sandbox deny",
        ),
    ] {
        let canonical = serde_json::to_string(&args).expect("the fixture serializes");
        assert_eq!(args_summary_preview(tool, &canonical), expected, "{tool}");
        assert_eq!(args_summary(tool, &args), expected, "{tool}");
    }
}

#[test]
fn a_preview_that_is_not_json_keeps_its_own_text() {
    // The producer truncates the preview at 509 bytes plus `...`; the object is
    // then unparseable and the raw text is the only honest summary.
    assert_eq!(
        args_summary_preview("shell_exec", "git diff\n--stat"),
        "git diff --stat"
    );
    assert_eq!(args_summary_preview("fs_read", ""), "");
}
