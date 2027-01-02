#![allow(dead_code, unused_imports)]
//! `rsia ask --add-dir`: a Turn-scoped external root (spec 45.2 §3.4).
//!
//! The root is registered on `turn.start`, mounted for every call in that one
//! turn, and never written to a rule file. The next turn without the flag asks
//! again, and an invalid path is rejected before the turn is accepted.
//!
//! The last four tests also pin spec 45.10's explicit read grant: a
//! workspace-covered root is dropped, an outside root reads for one turn, and
//! a queued steer does not inherit it.

#![cfg(unix)]

use crate::support;

use std::path::PathBuf;
use std::time::Duration;

use rsia_daemon::{ConnectionContext, Handler, RequestMeta};
use rsia_extension::{ToolCall, ToolId};
use rsia_protocol::{ApprovalId, ErrorCode, SessionEvent, ToolCallId};
use rsia_storage::registry::Registry;
use rsia_testkit::ScriptedTurn;
use serde_json::{Value, json};
use support::method_fixture::{Fixture, user_message};
use tokio::time::timeout;

fn tool_call(tool: &str, args: Value) -> ToolCall {
    ToolCall::new(
        ToolCallId::new(),
        ToolId::new(tool).expect("a non-empty tool id"),
        args,
    )
}

fn add_dir(path: &std::path::Path, write: bool) -> Value {
    json!({ "path": path.display().to_string(), "write": write })
}

async fn accepting_conn(fixture: &Fixture) -> ConnectionContext {
    let conn = fixture.conn();
    fixture
        .client_capabilities_handler()
        .handle(
            json!({"accepts": ["approval"]}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("the connection accepts approvals");
    conn
}

fn tool_messages(fixture: &Fixture) -> Vec<rsia_protocol::SessionMessage> {
    fixture
        .events()
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::Message(message) if message.role == rsia_protocol::MessageRole::Tool => {
                Some(message)
            }
            _ => None,
        })
        .collect()
}

async fn next_method(fixture: &mut Fixture, method: &str) -> rsia_protocol::Notification {
    timeout(Duration::from_secs(20), async {
        loop {
            let notice = fixture
                .inbound
                .recv()
                .await
                .expect("the connection stays open");
            if notice.method == method {
                return notice;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no {method} notification within 20s"))
}

fn project_permissions(fixture: &Fixture) -> PathBuf {
    fixture
        .paths
        .workspaces
        .join(fixture.workspace.to_string())
        .join("PERMISSIONS.toml")
}

/// Start one turn and wait for it to finish, returning every notice's method.
async fn run_turn(
    fixture: &mut Fixture,
    conn: &ConnectionContext,
    text: &str,
    add_dirs: Value,
) -> Vec<String> {
    let (mut params, _) = user_message(text);
    params["add_dirs"] = add_dirs;
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), conn)
        .await
        .expect("the turn starts");
    let mut seen = Vec::new();
    let finished = timeout(Duration::from_secs(20), async {
        loop {
            let notice = fixture
                .inbound
                .recv()
                .await
                .expect("the connection stays open");
            seen.push(notice.method.clone());
            if notice.method == "turn.finished" {
                return;
            }
        }
    })
    .await;
    assert!(finished.is_ok(), "the turn finishes; notices={seen:?}");
    seen
}

#[tokio::test]
async fn an_add_dir_rw_root_reads_and_writes_without_approval_for_one_turn_only() {
    let outside = tempfile::Builder::new()
        .prefix("rsia-add-dir-")
        .tempdir_in("/tmp")
        .expect("an external directory");
    let note = outside.path().join("note.txt");
    std::fs::write(&note, "before\n").expect("the external file");

    let read = tool_call("fs_read", json!({ "path": note.display().to_string() }));
    let write = tool_call(
        "fs_write",
        json!({ "path": note.display().to_string(), "content": "after\n" }),
    );
    let turns = vec![
        ScriptedTurn::ToolCalls(vec![read.clone(), write]),
        ScriptedTurn::Text {
            chunks: vec!["done".into()],
            delay: None,
        },
        ScriptedTurn::ToolCalls(vec![read]),
        ScriptedTurn::Text {
            chunks: vec!["done".into()],
            delay: None,
        },
    ];
    let mut fixture = Fixture::new(turns);
    let conn = accepting_conn(&fixture).await;

    let notices = run_turn(
        &mut fixture,
        &conn,
        "work outside",
        json!([add_dir(outside.path(), true)]),
    )
    .await;
    assert!(
        !notices.iter().any(|method| method == "approval.requested"),
        "the Turn-scoped root authorizes the calls: {notices:?}"
    );
    let tools = tool_messages(&fixture);
    assert_eq!(tools.len(), 2, "one read and one write");
    assert!(!tools[0].is_error, "the read runs under the one-shot root");
    assert!(!tools[1].is_error, "the write runs under the one-shot root");
    assert_eq!(
        std::fs::read_to_string(&note).expect("the written file"),
        "after\n"
    );
    assert!(
        !project_permissions(&fixture).exists(),
        "--add-dir writes no rule file"
    );

    // The same read in the next turn without the flag asks again: the root did
    // not survive the turn.
    let (params, _) = user_message("read it again");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &conn)
        .await
        .expect("the second turn starts");
    let requested = next_method(&mut fixture, "approval.requested").await;
    let approval_id: ApprovalId =
        serde_json::from_value(requested.params["payload"]["approval_id"].clone())
            .expect("an approval id");
    fixture
        .approval_respond_handler()
        .handle(
            json!({"approval_id": approval_id, "decision": "deny"}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("the request is denied");
    let _ = next_method(&mut fixture, "turn.finished").await;
}

#[tokio::test]
async fn a_relative_or_protected_add_dir_is_rejected_before_the_turn() {
    for (path, write, code) in [
        ("relative/dir", true, ErrorCode::InvalidParams),
        ("/", true, ErrorCode::Forbidden),
        (
            "/tmp/rsia-does-not-exist-45-2",
            true,
            ErrorCode::InvalidParams,
        ),
    ] {
        let fixture = Fixture::new(vec![]);
        let conn = accepting_conn(&fixture).await;
        let (mut params, _) = user_message("work outside");
        params["add_dirs"] = json!([{ "path": path, "write": write }]);
        let error = fixture
            .handler()
            .handle(params, &RequestMeta::default(), &conn)
            .await
            .expect_err("the add-dir is rejected");
        assert_eq!(error.code_enum(), code, "path={path}: {error:?}");
        assert!(
            !project_permissions(&fixture).exists(),
            "no rule file is written for {path}"
        );
        assert!(
            !fixture
                .events()
                .iter()
                .any(|event| matches!(event.event, SessionEvent::TurnStart { .. })),
            "no turn is accepted for {path}"
        );
    }
}

#[tokio::test]
async fn a_read_only_add_dir_reads_but_refuses_a_write_without_approval() {
    let outside = tempfile::Builder::new()
        .prefix("rsia-add-dir-ro-")
        .tempdir_in("/tmp")
        .expect("an external directory");
    let note = outside.path().join("note.txt");
    std::fs::write(&note, "read me\n").expect("the external file");

    let read = tool_call("fs_read", json!({ "path": note.display().to_string() }));
    let write = tool_call(
        "fs_write",
        json!({ "path": note.display().to_string(), "content": "nope\n" }),
    );
    let turns = vec![
        ScriptedTurn::ToolCalls(vec![read, write]),
        ScriptedTurn::Text {
            chunks: vec!["done".into()],
            delay: None,
        },
    ];
    let mut fixture = Fixture::new(turns);
    let conn = accepting_conn(&fixture).await;
    let notices = run_turn(
        &mut fixture,
        &conn,
        "read outside",
        json!([add_dir(outside.path(), false)]),
    )
    .await;
    assert!(
        !notices.iter().any(|method| method == "approval.requested"),
        "a read-only root never asks: {notices:?}"
    );
    let tools = tool_messages(&fixture);
    assert_eq!(tools.len(), 2);
    assert!(!tools[0].is_error, "the read runs");
    assert!(tools[1].is_error, "the write is refused");
    let body: Value = serde_json::from_str(
        tools[1]
            .content
            .iter()
            .find_map(|block| match block {
                rsia_protocol::ContentBlock::Text { text } => Some(text.as_str()),
                _ => None,
            })
            .expect("the write carries a text result"),
    )
    .expect("the write result is JSON");
    assert_eq!(body["error"]["code"], json!("forbidden"), "{body}");
    assert_eq!(
        std::fs::read_to_string(&note).expect("the file is unchanged"),
        "read me\n"
    );
}

#[tokio::test]
async fn a_workspace_covered_read_root_does_not_downgrade_a_write() {
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::ToolCalls(vec![
            // Relative paths resolve against the session cwd; the fixture has
            // no explicit cwd, so the primary workspace root is the base.
            tool_call("fs_read", json!({ "path": "sub/inside.md" })),
            tool_call(
                "fs_write",
                json!({ "path": "sub/inside.md", "content": "after\n" }),
            ),
        ]),
        ScriptedTurn::Text {
            chunks: vec!["done".into()],
            delay: None,
        },
    ]);
    let workspace = fixture
        .registry
        .get_workspace(fixture.workspace.clone())
        .expect("the fixture workspace");
    let sub = workspace.primary_root.join("sub");
    std::fs::create_dir_all(&sub).expect("the workspace subdirectory");
    let inside = sub.join("inside.md");
    std::fs::write(&inside, "before\n").expect("the workspace file");
    let conn = accepting_conn(&fixture).await;
    let notices = run_turn(
        &mut fixture,
        &conn,
        "work inside",
        json!([add_dir(&inside, false)]),
    )
    .await;

    assert!(
        !notices.iter().any(|method| method == "approval.requested"),
        "a workspace-covered read root never asks: {notices:?}"
    );
    let tools = tool_messages(&fixture);
    assert_eq!(tools.len(), 2, "one read and one write");
    assert!(!tools[0].is_error, "the read succeeds");
    assert!(
        !tools[1].is_error,
        "the write stays allowed: no nested Ro root downgrades the workspace"
    );
    assert_eq!(
        std::fs::read_to_string(&inside).expect("the written file"),
        "after\n"
    );

    fixture.runtime.log.flush();
    let log = std::fs::read_to_string(fixture.runtime.log.path()).expect("read the daemon log");
    assert!(
        !log.contains("explicit path read grant:"),
        "a dropped root is not a grant: {log}"
    );
}

#[tokio::test]
async fn an_explicit_read_only_root_reads_without_approval_and_records_the_read() {
    let outside = tempfile::Builder::new()
        .prefix("rsia-explicit-read-")
        .tempdir_in("/tmp")
        .expect("an external directory");
    let note = outside.path().join("note.md");
    std::fs::write(&note, "read me\n").expect("the external file");

    let turns = vec![
        ScriptedTurn::ToolCalls(vec![tool_call(
            "fs_read",
            json!({ "path": note.display().to_string() }),
        )]),
        ScriptedTurn::Text {
            chunks: vec!["done".into()],
            delay: None,
        },
    ];
    let mut fixture = Fixture::new(turns);
    let conn = accepting_conn(&fixture).await;
    let notices = run_turn(
        &mut fixture,
        &conn,
        "read it",
        json!([add_dir(&note, false)]),
    )
    .await;

    assert!(
        !notices.iter().any(|method| method == "approval.requested"),
        "the explicit read root authorizes the read: {notices:?}"
    );
    let tools = tool_messages(&fixture);
    assert_eq!(tools.len(), 1);
    assert!(!tools[0].is_error, "the read runs under the one-shot root");

    use rsia_core::tools::fs::ReadRecordStore;
    use rsia_storage::SqliteReadRecordStore;
    let canonical = std::fs::canonicalize(&note)
        .expect("canonical path")
        .to_string_lossy()
        .into_owned();
    let store = SqliteReadRecordStore::new(std::sync::Arc::clone(&fixture.index));
    assert!(
        store
            .get(fixture.session, &canonical)
            .expect("the read record store answers")
            .is_some(),
        "fs.read writes a file_reads row for {canonical}"
    );

    fixture.runtime.log.flush();
    let log = std::fs::read_to_string(fixture.runtime.log.path()).expect("read the daemon log");
    assert!(
        log.contains("explicit path read grant:"),
        "the turn records the explicit read grant: {log}"
    );
    assert!(
        !project_permissions(&fixture).exists(),
        "the explicit read root writes no rule file"
    );
}

#[tokio::test]
async fn an_explicit_read_only_root_expires_after_the_turn() {
    let outside = tempfile::Builder::new()
        .prefix("rsia-explicit-ro-")
        .tempdir_in("/tmp")
        .expect("an external directory");
    let note = outside.path().join("note.txt");
    std::fs::write(&note, "read me\n").expect("the external file");

    let read = tool_call("fs_read", json!({ "path": note.display().to_string() }));
    let write = tool_call(
        "fs_write",
        json!({ "path": note.display().to_string(), "content": "nope\n" }),
    );
    let turns = vec![
        ScriptedTurn::ToolCalls(vec![read.clone(), write]),
        ScriptedTurn::Text {
            chunks: vec!["done".into()],
            delay: None,
        },
        ScriptedTurn::ToolCalls(vec![read]),
        ScriptedTurn::Text {
            chunks: vec!["done".into()],
            delay: None,
        },
    ];
    let mut fixture = Fixture::new(turns);
    let conn = accepting_conn(&fixture).await;
    let notices = run_turn(
        &mut fixture,
        &conn,
        "read outside",
        json!([add_dir(&note, false)]),
    )
    .await;

    assert!(
        !notices.iter().any(|method| method == "approval.requested"),
        "the read-only root never asks: {notices:?}"
    );
    let tools = tool_messages(&fixture);
    assert_eq!(tools.len(), 2);
    assert!(!tools[0].is_error, "the read runs");
    assert!(tools[1].is_error, "the write is refused by the Ro root");
    assert_eq!(
        std::fs::read_to_string(&note).expect("the file is unchanged"),
        "read me\n"
    );

    // The next message without an explicit attachment reads the same path and
    // asks for external-read approval again.
    let (params, _) = user_message("read it again");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &conn)
        .await
        .expect("the second turn starts");
    let requested = next_method(&mut fixture, "approval.requested").await;
    let approval_id: ApprovalId =
        serde_json::from_value(requested.params["payload"]["approval_id"].clone())
            .expect("an approval id");
    fixture
        .approval_respond_handler()
        .handle(
            json!({ "approval_id": approval_id, "decision": "deny" }),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("the request is denied");
    let _ = next_method(&mut fixture, "turn.finished").await;
}

#[tokio::test]
async fn a_queued_steer_does_not_carry_its_read_root() {
    let outside = tempfile::Builder::new()
        .prefix("rsia-steer-read-")
        .tempdir_in("/tmp")
        .expect("an external directory");
    let note = outside.path().join("note.txt");
    std::fs::write(&note, "read me\n").expect("the external file");
    let read = tool_call("fs_read", json!({ "path": note.display().to_string() }));

    let turns = vec![
        ScriptedTurn::TextThenHang {
            chunks: vec!["parked".into()],
        },
        ScriptedTurn::ToolCalls(vec![read]),
        ScriptedTurn::Text {
            chunks: vec!["done".into()],
            delay: None,
        },
    ];
    let mut fixture = Fixture::new(turns);
    let conn = accepting_conn(&fixture).await;

    let (first, _) = user_message("one");
    let started = fixture
        .handler()
        .handle(first, &RequestMeta::default(), &conn)
        .await
        .expect("the first turn starts");
    let turn_id: rsia_protocol::TurnId =
        serde_json::from_value(started["turn_id"].clone()).expect("a turn id");
    fixture.notification("message.delta").await;

    let (mut steer, _) = user_message("steer");
    steer["steer_when_busy"] = json!(true);
    steer["add_dirs"] = json!([add_dir(&note, false)]);
    let queued = fixture
        .handler()
        .handle(steer, &RequestMeta::default(), &conn)
        .await
        .expect("the steer joins the open turn");
    assert_eq!(queued["disposition"], json!("queued"));

    fixture.runtime.log.flush();
    let log = std::fs::read_to_string(fixture.runtime.log.path()).expect("read the daemon log");
    assert!(
        !log.contains("explicit path read grant:"),
        "a queued steer logs no grant: {log}"
    );

    fixture
        .cancel_handler()
        .handle(
            json!({ "turn_id": turn_id }),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("turn.cancel is acknowledged");
    let finished = fixture.notification("turn.finished").await;
    assert_eq!(finished.params["payload"]["reason"], json!("cancelled"));

    // The next turn folds the queued message but does not inherit the steer's
    // read root: the same path asks again.
    let (trigger, _) = user_message("trigger");
    fixture
        .handler()
        .handle(trigger, &RequestMeta::default(), &conn)
        .await
        .expect("the next turn folds the parked input");
    let requested = next_method(&mut fixture, "approval.requested").await;
    let approval_id: ApprovalId =
        serde_json::from_value(requested.params["payload"]["approval_id"].clone())
            .expect("an approval id");
    fixture
        .approval_respond_handler()
        .handle(
            json!({ "approval_id": approval_id, "decision": "deny" }),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("the request is denied");
    let _ = next_method(&mut fixture, "turn.finished").await;
}
