#![cfg(unix)]
//! End-to-end behaviour of the `permission.request` builtin (spec 305).
//!
//! The core and hook suites cover the frozen shape, the rule-layer fixed
//! points (R, T, D, A, H tests). This file drives a real turn: one card for a
//! batch, the `s`/`o`/`d` answers, the session-grant capacity precheck, and
//! the security boundaries.

pub mod support;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rsia_core::permissions::{PathAccess, PermissionMatcher, PermissionScope};
use rsia_core::tools::policy::{
    ApprovalDenyReason, ApprovalOutcome, ApprovalRequest, ApprovalRequestMeta, ApprovalSuggestion,
    PolicyClock,
};
use rsia_core::turn::AbortCell;
use rsia_daemon::{ConnectionContext, Handler, RequestMeta, SESSION_GRANT_LIMIT};
use rsia_extension::{SeamFuture, ToolCall, ToolId};
use rsia_protocol::{
    ApprovalId, ContentBlock, ErrorObject, MessageRole, Notification, SessionEvent, SessionMessage,
    Timestamp, ToolCallId, WorkspaceId,
};
use rsia_testkit::ScriptedTurn;
use serde_json::{Value, json};
use support::method_fixture::{Fixture, files_only_sandbox, pending_request, user_message};
use tokio::task::JoinHandle;
use tokio::time::timeout;

/// A clock that never reaches a deadline, so only the decision resolves.
struct FrozenClock;

impl PolicyClock for FrozenClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_millis(1)
    }

    fn sleep_until(&self, _deadline: Timestamp) -> SeamFuture<'_, ()> {
        Box::pin(std::future::pending::<()>())
    }
}

fn text_turn() -> ScriptedTurn {
    ScriptedTurn::Text {
        chunks: vec!["done".into()],
        delay: None,
    }
}

fn tool_turn(call: ToolCall) -> Vec<ScriptedTurn> {
    vec![ScriptedTurn::ToolCalls(vec![call]), text_turn()]
}

fn tool_call(name: &str, args: Value) -> ToolCall {
    ToolCall::new(
        ToolCallId::new(),
        ToolId::new(name).expect("a non-empty tool id"),
        args,
    )
}

fn request_call(entries: Value, reason: Option<&str>) -> ToolCall {
    let mut args = json!({ "entries": entries });
    if let Some(reason) = reason {
        args["reason"] = json!(reason);
    }
    tool_call("permission_request", args)
}

fn entry(path: &Path, access: &str) -> Value {
    json!({ "path": path.display().to_string(), "access": access })
}

fn external_dir(prefix: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in("/tmp")
        .expect("an external directory")
}

fn canonical(dir: &tempfile::TempDir) -> PathBuf {
    std::fs::canonicalize(dir.path()).expect("a canonical external dir")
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

async fn start_turn(fixture: &Fixture, conn: &ConnectionContext, text: &str) {
    let (params, _) = user_message(text);
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), conn)
        .await
        .expect("the turn starts");
}

async fn next_method(fixture: &mut Fixture, method: &str) -> Notification {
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

async fn drain_until(fixture: &mut Fixture, method: &str) -> Vec<Notification> {
    let mut seen = Vec::new();
    timeout(Duration::from_secs(20), async {
        loop {
            let notice = fixture
                .inbound
                .recv()
                .await
                .expect("the connection stays open");
            let done = notice.method == method;
            seen.push(notice);
            if done {
                return;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no {method} notification within 20s"));
    seen
}

async fn respond_body(
    fixture: &Fixture,
    conn: &ConnectionContext,
    approval_id: ApprovalId,
    extra: Value,
) -> Result<Value, ErrorObject> {
    let mut params = json!({ "approval_id": approval_id, "decision": "allow" });
    if let Value::Object(fields) = extra {
        for (key, value) in fields {
            params[&key] = value;
        }
    }
    fixture
        .approval_respond_handler()
        .handle(params, &RequestMeta::default(), conn)
        .await
}

fn approval_id_of(notice: &Notification) -> ApprovalId {
    serde_json::from_value(notice.params["payload"]["approval_id"].clone()).expect("an approval id")
}

fn tool_messages(fixture: &Fixture) -> Vec<SessionMessage> {
    fixture
        .events()
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::Message(message) if message.role == MessageRole::Tool => Some(message),
            _ => None,
        })
        .collect()
}

fn tool_body(message: &SessionMessage) -> Value {
    let text = message
        .content
        .iter()
        .find_map(|block| match block {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .expect("a tool message carries text");
    serde_json::from_str(text).expect("a tool result is JSON")
}

fn last_tool_body(fixture: &Fixture) -> Value {
    let messages = tool_messages(fixture);
    let last = messages.last().expect("a tool message was recorded");
    tool_body(last)
}

// --- Task 10: end-to-end acceptance (E) ---

/// E-01: one valid cross-directory request prompts once, the card names the
/// batch, and one-shot acknowledgement reports every stored root.
#[tokio::test]
async fn e_01_a_batched_request_asks_once_and_reports_the_acknowledged_roots() {
    let a_dir = external_dir("rsia-305-a-");
    let b_dir = external_dir("rsia-305-b-");
    let a = canonical(&a_dir);
    let b = canonical(&b_dir);
    let call = request_call(
        json!([entry(&a, "read"), entry(&b, "write")]),
        Some("read the shared drop"),
    );
    let mut fixture = Fixture::new_with_sandbox_config(tool_turn(call), files_only_sandbox());
    let conn = accepting_conn(&fixture).await;
    start_turn(&fixture, &conn, "request it").await;
    let requested = next_method(&mut fixture, "approval.requested").await;
    let payload = &requested.params["payload"];

    assert_eq!(payload["tool_id"], json!("permission.request"), "{payload}");
    assert_eq!(payload["can_remember"], json!(false), "{payload}");
    assert_eq!(payload["can_remember_session"], json!(true), "{payload}");
    assert_eq!(
        payload["display"]["action"],
        json!("write_file"),
        "{payload}"
    );
    assert_eq!(
        payload["display"]["target"],
        json!(format!("2 paths (first: {})", a.display())),
        "{payload}"
    );
    let suggestions = payload["suggestions"].as_array().expect("suggestions");
    assert_eq!(suggestions.len(), 2, "{payload}");
    assert_eq!(
        suggestions[0]["summary"],
        json!(format!("read {}", a.display()))
    );
    assert_eq!(
        suggestions[1]["summary"],
        json!(format!("write {}", b.display()))
    );
    let summary = payload["summary"].as_str().expect("a summary");
    assert!(
        summary.contains(&format!("read {}; write {}", a.display(), b.display())),
        "{summary}"
    );
    assert!(
        summary.contains(" Model note: read the shared drop"),
        "{summary}"
    );

    respond_body(
        &fixture,
        &conn,
        approval_id_of(&requested),
        json!({"grant": "once"}),
    )
    .await
    .expect("an allow-once answer");
    let _ = next_method(&mut fixture, "turn.finished").await;

    let body = last_tool_body(&fixture);
    assert_eq!(body["status"], json!("acknowledged"), "{body}");
    assert!(body.get("scope").is_none(), "{body}");
    assert_eq!(
        body["roots"][0]["path"],
        json!(a.display().to_string()),
        "{body}"
    );
    assert_eq!(body["roots"][0]["access"], json!("read"), "{body}");
    assert_eq!(
        body["roots"][0]["mount_root"],
        json!(a.display().to_string()),
        "{body}"
    );
    assert_eq!(
        body["roots"][1]["mount_root"],
        json!(b.display().to_string()),
        "{body}"
    );
}

/// E-01: an invalid request fails before any card is built.
#[tokio::test]
async fn e_01_an_invalid_request_fails_without_a_card() {
    let good_dir = external_dir("rsia-305-good-");
    let good = canonical(&good_dir);
    let missing = good.join("new-file.txt");
    let calls = vec![
        ScriptedTurn::ToolCalls(vec![request_call(
            json!([entry(&good, "read"), entry(&missing, "write")]),
            None,
        )]),
        ScriptedTurn::ToolCalls(vec![request_call(
            json!([entry(&good, "read"), entry(&good, "write")]),
            None,
        )]),
        text_turn(),
    ];
    let mut fixture = Fixture::new_with_sandbox_config(calls, files_only_sandbox());
    let conn = accepting_conn(&fixture).await;
    start_turn(&fixture, &conn, "request it").await;
    let notices = drain_until(&mut fixture, "turn.finished").await;
    assert!(
        notices
            .iter()
            .all(|notice| notice.method != "approval.requested"),
        "an invalid request never prompts"
    );

    let messages = tool_messages(&fixture);
    assert_eq!(messages.len(), 2, "{messages:?}");
    let first = tool_body(&messages[0]);
    assert_eq!(first["error"]["code"], json!("invalid_params"), "{first}");
    assert_eq!(
        first["error"]["details"]["field"],
        json!("entries[1].path"),
        "{first}"
    );
    assert!(
        first["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("parent directory")),
        "{first}"
    );
    let second = tool_body(&messages[1]);
    assert_eq!(second["error"]["code"], json!("invalid_params"), "{second}");
    assert_eq!(
        second["error"]["details"]["field"],
        json!("entries[1].path"),
        "{second}"
    );
}

/// E-03: a valid entry beside a hard-line path refuses the whole request with
/// the offending index, and no card is built.
#[tokio::test]
async fn e_03_a_hard_line_entry_refuses_the_whole_request() {
    let good_dir = external_dir("rsia-305-ok-");
    let good = canonical(&good_dir);
    // `/etc` is a statically protected system root on every unix host.
    let protected = PathBuf::from("/etc");

    let call = request_call(
        json!([entry(&good, "read"), entry(&protected, "read")]),
        None,
    );
    let mut fixture = Fixture::new_with_sandbox_config(tool_turn(call), files_only_sandbox());
    let conn = accepting_conn(&fixture).await;
    start_turn(&fixture, &conn, "request it").await;
    let notices = drain_until(&mut fixture, "turn.finished").await;
    assert!(
        notices
            .iter()
            .all(|notice| notice.method != "approval.requested"),
        "a hard-line entry never prompts"
    );
    let body = last_tool_body(&fixture);
    assert_eq!(body["error"]["code"], json!("forbidden"), "{body}");
    assert_eq!(body["error"]["details"]["entry"], json!(1), "{body}");
    assert_eq!(
        body["error"]["details"]["field"],
        json!("entries[1].path"),
        "{body}"
    );
    assert!(
        body["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("entries[1]")),
        "{body}"
    );
}

/// E-02: a partly covered batch still prompts and lists every entry.
#[tokio::test]
async fn e_02_a_partly_covered_batch_still_lists_every_entry() {
    let a_dir = external_dir("rsia-305-a-");
    let b_dir = external_dir("rsia-305-b-");
    let a = canonical(&a_dir);
    let b = canonical(&b_dir);
    let call = request_call(json!([entry(&a, "read"), entry(&b, "read")]), None);
    let mut fixture = Fixture::new_with_sandbox_config(tool_turn(call), files_only_sandbox());
    let conn = accepting_conn(&fixture).await;
    let workspace = fixture.workspace.clone();
    seed_session_grant(&fixture, workspace, &a, PathAccess::Read);

    start_turn(&fixture, &conn, "request it").await;
    let requested = next_method(&mut fixture, "approval.requested").await;
    let payload = &requested.params["payload"];
    assert_eq!(
        payload["suggestions"].as_array().map(Vec::len),
        Some(2),
        "{payload}"
    );
    assert_eq!(
        payload["display"]["target"],
        json!(format!("2 paths (first: {})", a.display())),
        "{payload}"
    );
    respond_body(
        &fixture,
        &conn,
        approval_id_of(&requested),
        json!({"grant": "once"}),
    )
    .await
    .expect("an allow-once answer");
    let _ = next_method(&mut fixture, "turn.finished").await;
}

/// E-02: a fully covered batch skips the prompt and reports the stored roots.
#[tokio::test]
async fn e_02_a_fully_covered_batch_is_already_granted() {
    let a_dir = external_dir("rsia-305-a-");
    let b_dir = external_dir("rsia-305-b-");
    let a = canonical(&a_dir);
    let b = canonical(&b_dir);
    let call = request_call(json!([entry(&a, "read"), entry(&b, "read")]), None);
    let mut fixture = Fixture::new_with_sandbox_config(tool_turn(call), files_only_sandbox());
    let conn = accepting_conn(&fixture).await;
    let workspace = fixture.workspace.clone();
    seed_session_grant(&fixture, workspace.clone(), &a, PathAccess::Read);
    seed_session_grant(&fixture, workspace, &b, PathAccess::Read);

    start_turn(&fixture, &conn, "request it").await;
    let notices = drain_until(&mut fixture, "turn.finished").await;
    assert!(
        notices
            .iter()
            .all(|notice| notice.method != "approval.requested"),
        "a covered batch needs no card"
    );
    let body = last_tool_body(&fixture);
    assert_eq!(body["status"], json!("already_granted"), "{body}");
    assert!(body.get("scope").is_none(), "{body}");
    assert_eq!(body["roots"].as_array().map(Vec::len), Some(2), "{body}");
}

/// E-04 / B-01: `s` on a batch records one session grant per entry and the
/// covered paths stop prompting, while a new path still asks.
#[tokio::test]
async fn e_04_a_session_grant_covers_every_entry() {
    let a_dir = external_dir("rsia-305-a-");
    let b_dir = external_dir("rsia-305-b-");
    let c_dir = external_dir("rsia-305-c-");
    let a = canonical(&a_dir);
    let b = canonical(&b_dir);
    let c = canonical(&c_dir);
    let call = request_call(json!([entry(&a, "read"), entry(&b, "write")]), None);
    let list_a = tool_call("fs_list", json!({ "path": a.display().to_string() }));
    let list_c = tool_call("fs_list", json!({ "path": c.display().to_string() }));
    let mut turns = tool_turn(call);
    turns.extend(tool_turn(list_a));
    turns.extend(tool_turn(list_c));
    let mut fixture = Fixture::new_with_sandbox_config(turns, files_only_sandbox());
    let conn = accepting_conn(&fixture).await;

    start_turn(&fixture, &conn, "grant it").await;
    let requested = next_method(&mut fixture, "approval.requested").await;
    respond_body(
        &fixture,
        &conn,
        approval_id_of(&requested),
        json!({"grant": "session"}),
    )
    .await
    .expect("a session grant answer");
    let _ = next_method(&mut fixture, "turn.finished").await;

    let body = last_tool_body(&fixture);
    assert_eq!(body["status"], json!("granted"), "{body}");
    assert_eq!(body["scope"], json!("session"), "{body}");
    let grants = fixture.runtime.permissions.session_grants(fixture.session);
    assert_eq!(grants.len(), 2, "one grant per entry: {grants:?}");
    assert!(grants.iter().any(|grant| grant.key.matcher
        == PermissionMatcher::Path {
            path: a.clone(),
            access: PathAccess::Read,
        }));
    assert!(grants.iter().any(|grant| grant.key.matcher
        == PermissionMatcher::Path {
            path: b.clone(),
            access: PathAccess::Write,
        }));

    // The next covered read needs no prompt.
    start_turn(&fixture, &conn, "list the first").await;
    let notices = drain_until(&mut fixture, "turn.finished").await;
    assert!(
        notices
            .iter()
            .all(|notice| notice.method != "approval.requested"),
        "the session grant covers the listed directory"
    );

    // A directory the batch did not name still asks.
    start_turn(&fixture, &conn, "list the third").await;
    let requested = next_method(&mut fixture, "approval.requested").await;
    respond_body(
        &fixture,
        &conn,
        approval_id_of(&requested),
        json!({"decision": "deny"}),
    )
    .await
    .expect("a deny answer");
    let _ = next_method(&mut fixture, "turn.finished").await;
    let body = last_tool_body(&fixture);
    assert_eq!(body["error"]["code"], json!("approval_denied"), "{body}");
}

/// E-04: `o` acknowledges without granting anything; the same path asks again.
#[tokio::test]
async fn e_04_an_acknowledgement_grants_nothing() {
    let a_dir = external_dir("rsia-305-a-");
    let a = canonical(&a_dir);
    let request = request_call(json!([entry(&a, "read")]), None);
    let list = tool_call("fs_list", json!({ "path": a.display().to_string() }));
    let mut turns = tool_turn(request);
    turns.extend(tool_turn(list));
    let mut fixture = Fixture::new_with_sandbox_config(turns, files_only_sandbox());
    let conn = accepting_conn(&fixture).await;

    start_turn(&fixture, &conn, "acknowledge it").await;
    let requested = next_method(&mut fixture, "approval.requested").await;
    respond_body(
        &fixture,
        &conn,
        approval_id_of(&requested),
        json!({"grant": "once"}),
    )
    .await
    .expect("an allow-once answer");
    let _ = next_method(&mut fixture, "turn.finished").await;
    let body = last_tool_body(&fixture);
    assert_eq!(body["status"], json!("acknowledged"), "{body}");
    assert!(
        fixture
            .runtime
            .permissions
            .session_grants(fixture.session)
            .is_empty(),
        "an acknowledgement records no session grant"
    );

    start_turn(&fixture, &conn, "list it").await;
    let requested = next_method(&mut fixture, "approval.requested").await;
    respond_body(
        &fixture,
        &conn,
        approval_id_of(&requested),
        json!({"decision": "deny"}),
    )
    .await
    .expect("a deny answer");
    let _ = next_method(&mut fixture, "turn.finished").await;
}

/// E-04: `d` denies the call and records nothing.
#[tokio::test]
async fn e_04_a_denial_records_nothing() {
    let a_dir = external_dir("rsia-305-a-");
    let a = canonical(&a_dir);
    let call = request_call(json!([entry(&a, "read")]), None);
    let mut fixture = Fixture::new_with_sandbox_config(tool_turn(call), files_only_sandbox());
    let conn = accepting_conn(&fixture).await;

    start_turn(&fixture, &conn, "deny it").await;
    let requested = next_method(&mut fixture, "approval.requested").await;
    respond_body(
        &fixture,
        &conn,
        approval_id_of(&requested),
        json!({"decision": "deny"}),
    )
    .await
    .expect("a deny answer");
    let _ = next_method(&mut fixture, "turn.finished").await;
    let body = last_tool_body(&fixture);
    assert_eq!(body["error"]["code"], json!("approval_denied"), "{body}");
    assert!(
        fixture
            .runtime
            .permissions
            .session_grants(fixture.session)
            .is_empty(),
        "a denial records no session grant"
    );
}

/// E-05: a persistent rule answer is refused for a batched path request.
#[tokio::test]
async fn e_05_a_persistent_rule_answer_is_refused() {
    let a_dir = external_dir("rsia-305-a-");
    let a = canonical(&a_dir);
    let call = request_call(json!([entry(&a, "read")]), None);
    let mut fixture = Fixture::new_with_sandbox_config(tool_turn(call), files_only_sandbox());
    let conn = accepting_conn(&fixture).await;

    start_turn(&fixture, &conn, "remember it").await;
    let requested = next_method(&mut fixture, "approval.requested").await;
    let approval_id = approval_id_of(&requested);
    // A card that offers no project rule refuses the answer by failing closed:
    // the answer is accepted, the approval leaves the pending table, and no
    // rule is written (spec 316.2 §3.2.3).
    let ack = respond_body(&fixture, &conn, approval_id, json!({"scope": "project"}))
        .await
        .expect("the answer is accepted and fails closed");
    assert_eq!(ack["accepted"], json!(true));
    assert_eq!(ack["idempotent_replay"], json!(false));
    assert_eq!(
        fixture.approvals.broker().pending_count(fixture.session),
        0,
        "a refused capability gate leaves no pending approval"
    );
    // A second answer to the same id is a replay that writes nothing.
    let replay = respond_body(&fixture, &conn, approval_id, json!({"remember": true}))
        .await
        .expect("the second answer is a replay ack");
    assert_eq!(replay["accepted"], json!(true));
    assert_eq!(replay["idempotent_replay"], json!(true));
    let _ = next_method(&mut fixture, "turn.finished").await;
}

/// E-05: the approval cache never covers this tool, so the same request asks
/// twice.
#[tokio::test]
async fn e_05_a_repeated_request_asks_again() {
    let a_dir = external_dir("rsia-305-a-");
    let a = canonical(&a_dir);
    let first = request_call(json!([entry(&a, "read")]), None);
    let second = request_call(json!([entry(&a, "read")]), None);
    let mut turns = tool_turn(first);
    turns.extend(tool_turn(second));
    let mut fixture = Fixture::new_with_sandbox_config(turns, files_only_sandbox());
    let conn = accepting_conn(&fixture).await;

    start_turn(&fixture, &conn, "ask once").await;
    let requested = next_method(&mut fixture, "approval.requested").await;
    respond_body(
        &fixture,
        &conn,
        approval_id_of(&requested),
        json!({"grant": "once"}),
    )
    .await
    .expect("an allow-once answer");
    let _ = next_method(&mut fixture, "turn.finished").await;

    // The same request on the next turn asks again: nothing cached the answer.
    start_turn(&fixture, &conn, "ask twice").await;
    let requested = next_method(&mut fixture, "approval.requested").await;
    respond_body(
        &fixture,
        &conn,
        approval_id_of(&requested),
        json!({"decision": "deny"}),
    )
    .await
    .expect("a deny answer");
    let _ = next_method(&mut fixture, "turn.finished").await;
}

// --- Task 8: batch session grants and audit (B) ---

fn path_suggestion(path: &Path, access: PathAccess) -> ApprovalSuggestion {
    let verb = match access {
        PathAccess::Read => "read",
        PathAccess::Write => "write",
    };
    ApprovalSuggestion {
        scope: PermissionScope::Project,
        matcher: PermissionMatcher::Path {
            path: path.to_path_buf(),
            access,
        },
        summary: format!("{verb} {}", path.display()),
    }
}

fn session_meta(suggestions: Vec<ApprovalSuggestion>) -> ApprovalRequestMeta {
    ApprovalRequestMeta {
        rememberable: false,
        rule_resolvable: true,
        session_rememberable: true,
        suggestions,
    }
}

async fn begin_pending(
    fixture: &Fixture,
    meta: ApprovalRequestMeta,
) -> (ApprovalId, JoinHandle<ApprovalOutcome>) {
    fixture
        .approvals
        .router()
        .register_approver(fixture.session, 1);
    let request = ApprovalRequest {
        meta,
        ..pending_request(fixture.session, fixture.agent.clone())
    };
    let broker = Arc::clone(fixture.approvals.broker());
    let clock = Arc::new(FrozenClock);
    let abort = Arc::new(AbortCell::new());
    let handle = tokio::spawn(async move {
        broker
            .request(request, clock.as_ref(), abort.as_ref())
            .await
            .into_parts()
            .0
    });
    let approval_id = timeout(Duration::from_secs(5), async {
        loop {
            if let Some(view) = fixture
                .approvals
                .broker()
                .pending_views(fixture.session)
                .first()
            {
                return view.approval_id;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the approval registers");
    (approval_id, handle)
}

async fn respond_grant(
    fixture: &Fixture,
    conn: &ConnectionContext,
    approval_id: ApprovalId,
    grant: &str,
) -> Result<Value, ErrorObject> {
    fixture
        .approval_respond_handler()
        .handle(
            json!({
                "approval_id": approval_id,
                "decision": "allow",
                "grant": grant,
            }),
            &RequestMeta::default(),
            conn,
        )
        .await
}

fn seed_session_grant(fixture: &Fixture, workspace: WorkspaceId, path: &Path, access: PathAccess) {
    fixture
        .runtime
        .permissions
        .add_session_grant(
            fixture.session,
            workspace,
            PathBuf::from("/ws"),
            PermissionMatcher::Path {
                path: path.to_path_buf(),
                access,
            },
            Timestamp::from_millis(0),
        )
        .expect("a seeded grant fits");
}

/// B-02: a batch that overlaps a live grant adds only the missing matcher and
/// keeps the existing grant's id.
#[tokio::test]
async fn b_02_a_partly_covered_batch_adds_only_the_missing_grant() {
    let fixture = Fixture::new(Vec::new());
    let conn = accepting_conn(&fixture).await;
    let a_dir = external_dir("rsia-305-a-");
    let b_dir = external_dir("rsia-305-b-");
    let a = canonical(&a_dir);
    let b = canonical(&b_dir);
    seed_session_grant(&fixture, fixture.workspace.clone(), &a, PathAccess::Read);
    let before = fixture.runtime.permissions.session_grants(fixture.session);
    let (approval_id, handle) = begin_pending(
        &fixture,
        session_meta(vec![
            path_suggestion(&a, PathAccess::Read),
            path_suggestion(&b, PathAccess::Read),
        ]),
    )
    .await;

    respond_grant(&fixture, &conn, approval_id, "session")
        .await
        .expect("a session grant answer");
    assert!(matches!(
        handle.await.expect("the approval task"),
        ApprovalOutcome::Allowed { .. }
    ));
    let after = fixture.runtime.permissions.session_grants(fixture.session);
    assert_eq!(after.len(), 2, "{after:?}");
    let kept = after
        .iter()
        .find(|grant| {
            grant.key.matcher
                == PermissionMatcher::Path {
                    path: a.clone(),
                    access: PathAccess::Read,
                }
        })
        .expect("the existing grant");
    assert_eq!(
        kept.rule_id, before[0].rule_id,
        "the existing grant is kept"
    );
    assert_eq!(kept.created_at, before[0].created_at);
    assert!(after.iter().any(|grant| grant.key.matcher
        == PermissionMatcher::Path {
            path: b.clone(),
            access: PathAccess::Read,
        }));
}

/// B-03: the batch capacity precheck fails the whole batch closed when the
/// store cannot take every new matcher.
#[tokio::test]
async fn b_03_a_full_store_fails_the_whole_batch_closed() {
    let fixture = Fixture::new(Vec::new());
    let conn = accepting_conn(&fixture).await;
    let a_dir = external_dir("rsia-305-a-");
    let b_dir = external_dir("rsia-305-b-");
    let a = canonical(&a_dir);
    let b = canonical(&b_dir);
    for index in 0..SESSION_GRANT_LIMIT - 1 {
        fixture
            .runtime
            .permissions
            .add_session_grant(
                fixture.session,
                fixture.workspace.clone(),
                PathBuf::from("/ws"),
                PermissionMatcher::Path {
                    path: PathBuf::from(format!("/seed/{index}")),
                    access: PathAccess::Read,
                },
                Timestamp::from_millis(0),
            )
            .expect("a seed grant fits below the cap");
    }
    let before = fixture
        .runtime
        .permissions
        .session_grants(fixture.session)
        .len();
    assert_eq!(before, SESSION_GRANT_LIMIT - 1);

    let (approval_id, handle) = begin_pending(
        &fixture,
        session_meta(vec![
            path_suggestion(&a, PathAccess::Read),
            path_suggestion(&b, PathAccess::Read),
        ]),
    )
    .await;
    respond_grant(&fixture, &conn, approval_id, "session")
        .await
        .expect("the answer is accepted and fails closed");
    assert!(
        matches!(
            handle.await.expect("the approval task"),
            ApprovalOutcome::Denied(ApprovalDenyReason::RouteFailed)
        ),
        "the batch fails closed"
    );
    assert_eq!(
        fixture
            .runtime
            .permissions
            .session_grants(fixture.session)
            .len(),
        before,
        "nothing was recorded for the refused batch"
    );
}

/// B-03: a batch that fits exactly is recorded, and a repeated matcher takes
/// no new slot even when the store is full.
#[tokio::test]
async fn b_03_a_batch_that_fits_is_recorded_and_a_repeat_is_idempotent() {
    let fixture = Fixture::new(Vec::new());
    let conn = accepting_conn(&fixture).await;
    let a_dir = external_dir("rsia-305-a-");
    let b_dir = external_dir("rsia-305-b-");
    let a = canonical(&a_dir);
    let b = canonical(&b_dir);
    for index in 0..SESSION_GRANT_LIMIT - 2 {
        fixture
            .runtime
            .permissions
            .add_session_grant(
                fixture.session,
                fixture.workspace.clone(),
                PathBuf::from("/ws"),
                PermissionMatcher::Path {
                    path: PathBuf::from(format!("/seed/{index}")),
                    access: PathAccess::Read,
                },
                Timestamp::from_millis(0),
            )
            .expect("a seed grant fits below the cap");
    }
    let (approval_id, handle) = begin_pending(
        &fixture,
        session_meta(vec![
            path_suggestion(&a, PathAccess::Read),
            path_suggestion(&b, PathAccess::Read),
        ]),
    )
    .await;
    respond_grant(&fixture, &conn, approval_id, "session")
        .await
        .expect("a session grant answer");
    assert!(matches!(
        handle.await.expect("the approval task"),
        ApprovalOutcome::Allowed { .. }
    ));
    let grants = fixture.runtime.permissions.session_grants(fixture.session);
    assert_eq!(
        grants.len(),
        SESSION_GRANT_LIMIT,
        "{grant_count}",
        grant_count = grants.len()
    );

    // With the store full, a batch whose matcher is already present succeeds
    // without adding a slot.
    let (approval_id, handle) = begin_pending(
        &fixture,
        session_meta(vec![path_suggestion(&a, PathAccess::Read)]),
    )
    .await;
    respond_grant(&fixture, &conn, approval_id, "session")
        .await
        .expect("a session grant answer");
    assert!(matches!(
        handle.await.expect("the approval task"),
        ApprovalOutcome::Allowed { .. }
    ));
    assert_eq!(
        fixture
            .runtime
            .permissions
            .session_grants(fixture.session)
            .len(),
        SESSION_GRANT_LIMIT
    );
}

/// B-05: the audit line lists every covered root in suggestion order.
#[tokio::test]
async fn b_05_the_audit_line_lists_every_root() {
    let fixture = Fixture::new(Vec::new());
    let conn = accepting_conn(&fixture).await;
    let a_dir = external_dir("rsia-305-a-");
    let b_dir = external_dir("rsia-305-b-");
    let a = canonical(&a_dir);
    let b = canonical(&b_dir);
    let (approval_id, handle) = begin_pending(
        &fixture,
        session_meta(vec![
            path_suggestion(&a, PathAccess::Read),
            path_suggestion(&b, PathAccess::Write),
        ]),
    )
    .await;
    respond_body(&fixture, &conn, approval_id, json!({"grant": "once"}))
        .await
        .expect("an allow-once answer");
    assert!(matches!(
        handle.await.expect("the approval task"),
        ApprovalOutcome::Allowed { .. }
    ));

    fixture.runtime.log.flush();
    let log = std::fs::read_to_string(fixture.runtime.log.path()).expect("the daemon log");
    let decided = log
        .lines()
        .find(|line| line.contains("approval.audit event=decided"))
        .unwrap_or_else(|| panic!("a decided line; log:\n{log}"));
    assert!(
        decided.contains(&format!("one_shot={}:ro,{}:rw", a.display(), b.display())),
        "{decided}"
    );
}
