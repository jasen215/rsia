#![allow(dead_code, unused_imports)]
//! End-to-end acceptance for the 45.2 approval rules (spec §7).
//!
//! Most ACs already have a focused test in `rsia-core`, the daemon's
//! `permission_rules`/`external_roots`, the TUI, or the CLI. This file records
//! that mapping and adds real tests only for the ACs that had no end-to-end
//! coverage: AC-3 (`FileNotRead`/`StaleRead` survives the default allow),
//! AC-4 (an external path with no approver), AC-19 (the exact cache is cleared
//! without touching rules), and AC-20 (the audit fields).
//!
//! Mapped elsewhere:
//! - AC-1: `permission_gate::a_normal_write_inside_an_rw_root_does_not_ask`
//! - AC-2: `permission_gate::a_read_inside_an_ro_root_does_not_ask_but_a_write_is_forbidden_without_approval`
//! - AC-3 busy: `turn_tool_loop::a_second_session_gets_workspace_busy_until_release`
//! - AC-4 deny: `permission_gate::external_deny_returns_forbidden_without_an_approval`
//! - AC-5: `external_roots::an_external_read_rule_reads_and_a_read_only_root_refuses_a_write`
//! - AC-6: `permission_external_roots::{a_read_rule_becomes_an_ro_root_and_a_write_rule_an_rw_root,
//!   a_parent_write_rule_and_a_child_read_rule_keep_both_modes}`
//! - AC-7/AC-8/AC-9: `permission_rules`, `approval`, `activation_guard`
//! - AC-10/AC-11/AC-12/AC-13/AC-14: `permission_matching`, `permission_rules`
//! - AC-15: `permission_rules::a_read_only_rule_file_splits_the_failure_by_mount_need`
//! - AC-16: `permission_validation::protected_data_root_home_and_credential_paths_are_forbidden`
//! - AC-17: `permission_rules::a_corrupt_project_file_does_not_block_startup_and_is_reported`
//! - AC-18: `permission_rules::project_rules_do_not_leak_to_another_workspace_but_user_rules_do`
//! - AC-19 rule half: `permission_rules::revoke_takes_effect_on_the_next_snapshot_only`
//! - AC-21: `permission_rules::{an_old_client_remember_true_still_uses_the_exact_argument_cache,
//!   external_remember_true_alone_returns_validation}`
//! - AC-22: `permission_validation::suggestions_stop_at_flags_numbers_uuids_long_tokens_and_out_of_root_paths`
//! - AC-23: `permission_rules::{o_writes_nothing_and_the_same_call_still_asks_next_time,
//!   an_external_path_o_gets_a_one_shot_mount_that_does_not_survive}`
//!
//! `session.rewind` is a catalog placeholder in this branch (p63 owns the
//! method). AC-19's cache test therefore exercises the exact cache operation
//! the rewind handler will call, `ApprovalCache::clear_session`; it does not
//! pretend the wire method exists.

#![cfg(unix)]

pub mod support;

use std::path::PathBuf;
use std::time::Duration;

use rsia_core::permissions::PermissionMatcher;
use rsia_daemon::{
    ConnectionContext, Handler, RequestMeta, SESSION_GRANT_LIMIT, SecurityStatusHandler,
};
use rsia_extension::{ToolCall, ToolId};
use rsia_protocol::{
    ApprovalId, ApprovalStatus, ContentBlock, EnforcementView, ErrorCode, MessageRole,
    NetworkEgressView, Notification, PathAccess, PermissionEffect, PermissionMatcherView,
    PermissionScope, RulesAddParams, SessionEvent, SessionMessage, Timestamp, ToolCallId,
    WorkspaceId, WorkspaceTrust,
};
use rsia_storage::registry::Registry;
use rsia_testkit::ScriptedTurn;
use serde_json::{Value, json};
use support::method_fixture::{Fixture, files_only_sandbox, proxy_sandbox, user_message};
use tokio::time::timeout;

fn tool_call(name: &str, args: Value) -> ToolCall {
    ToolCall::new(
        ToolCallId::new(),
        ToolId::new(name).expect("a non-empty tool id"),
        args,
    )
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

async fn accepting_conn_for(
    fixture: &Fixture,
    session: rsia_protocol::SessionId,
) -> ConnectionContext {
    let conn = fixture.conn_for(session);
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

fn workspace_root(fixture: &Fixture) -> PathBuf {
    let workspace = fixture
        .registry
        .get_workspace(fixture.workspace.clone())
        .expect("the fixture workspace resolves");
    workspace.roots[0].path.clone()
}

fn project_permissions(fixture: &Fixture, workspace: WorkspaceId) -> PathBuf {
    fixture
        .paths
        .workspaces
        .join(workspace.to_string())
        .join("PERMISSIONS.toml")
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
    serde_json::from_str(text).expect("a tool error is JSON")
}

async fn run_turn(fixture: &mut Fixture, conn: &ConnectionContext, text: &str) {
    let (params, _) = user_message(text);
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), conn)
        .await
        .expect("the turn starts");
    let _ = next_method(fixture, "turn.finished").await;
}

async fn respond(
    fixture: &Fixture,
    conn: &ConnectionContext,
    approval_id: ApprovalId,
    decision: &str,
    scope: Option<&str>,
    remember: bool,
) -> Result<Value, rsia_protocol::ErrorObject> {
    let mut params = json!({ "approval_id": approval_id, "decision": decision });
    if let Some(scope) = scope {
        params["scope"] = json!(scope);
    }
    if remember {
        params["remember"] = json!(true);
    }
    fixture
        .approval_respond_handler()
        .handle(params, &RequestMeta::default(), conn)
        .await
}

/// AC-3: the workspace default allows the call but never skips the fs
/// preconditions. `WorkspaceBusy` is mapped to
/// `turn_tool_loop::a_second_session_gets_workspace_busy_until_release`.
#[tokio::test]
async fn ac_3_the_default_allow_still_enforces_file_not_read_and_stale_read() {
    // FileNotRead: a write to an existing unread workspace file.
    let name = "unread.txt";
    let call = tool_call("fs_write", json!({ "path": name, "content": "nope\n" }));
    let mut fixture = Fixture::new(tool_turn(call));
    let conn = fixture.conn();
    let target = workspace_root(&fixture).join(name);
    std::fs::write(&target, "before\n").expect("the workspace file");
    run_turn(&mut fixture, &conn, "write without reading").await;
    let tools = tool_messages(&fixture);
    assert_eq!(tools.len(), 1);
    let body = tool_body(&tools[0]);
    assert_eq!(body["error"]["code"], json!("file_not_read"), "{body}");
    assert_eq!(
        std::fs::read_to_string(&target).expect("the file is unchanged"),
        "before\n"
    );

    // StaleRead: read in one turn, change the file, then write in the next.
    let name = "stale.txt";
    let target = workspace_root(&fixture).join(name);
    std::fs::write(&target, "first\n").expect("the workspace file");
    let read = tool_call("fs_read", json!({ "path": name }));
    let write = tool_call("fs_write", json!({ "path": name, "content": "second\n" }));
    let mut turns = tool_turn(read);
    turns.extend(tool_turn(write));
    let mut fixture = Fixture::new(turns);
    let conn = fixture.conn();
    let target = workspace_root(&fixture).join(name);
    std::fs::write(&target, "first\n").expect("the workspace file");
    run_turn(&mut fixture, &conn, "read it").await;
    std::fs::write(&target, "changed underneath\n").expect("the file changes");
    run_turn(&mut fixture, &conn, "write it").await;
    let tools = tool_messages(&fixture);
    assert_eq!(tools.len(), 2);
    let body = tool_body(&tools[1]);
    assert_eq!(body["error"]["code"], json!("stale_read"), "{body}");
    assert_eq!(
        std::fs::read_to_string(&target).expect("the file is unchanged"),
        "changed underneath\n"
    );
}

/// AC-3: trust does not participate in execution authorization. An untrusted
/// workspace's write, already allowed by the same profile, roots, deny rules,
/// and approvals as a trusted one, lands and leaves the trust unchanged.
#[tokio::test]
async fn ac3_an_allowed_write_on_an_untrusted_workspace_leaves_trust_untrusted() {
    let name = "trusted-write.txt";
    let read = tool_call("fs_read", json!({ "path": name }));
    let write = tool_call("fs_write", json!({ "path": name, "content": "after\n" }));
    let mut turns = tool_turn(read);
    turns.extend(tool_turn(write));
    let mut fixture = Fixture::new(turns);
    let conn = fixture.conn();
    let target = workspace_root(&fixture).join(name);
    std::fs::write(&target, "before\n").expect("the workspace file");
    fixture.set_workspace_trust(WorkspaceTrust::Untrusted);

    run_turn(&mut fixture, &conn, "read it").await;
    run_turn(&mut fixture, &conn, "write it").await;

    let tools = tool_messages(&fixture);
    assert_eq!(tools.len(), 2);
    let body = tool_body(&tools[1]);
    assert!(
        body.get("error").is_none(),
        "the allowed write is not refused by trust: {body}"
    );
    assert_eq!(
        std::fs::read_to_string(&target).expect("the file is written"),
        "after\n"
    );
    assert_eq!(
        fixture
            .registry
            .get_workspace(fixture.workspace.clone())
            .expect("the workspace resolves")
            .trust,
        WorkspaceTrust::Untrusted,
        "an allowed execution does not change the workspace trust"
    );
}

/// AC-4: a non-interactive external path has no approver and is not executed.
#[tokio::test]
async fn ac_4_an_external_path_without_an_approver_is_denied() {
    let outside = tempfile::Builder::new()
        .prefix("rsia-accept-")
        .tempdir_in("/tmp")
        .expect("an external directory");
    let note = outside.path().join("note.txt");
    std::fs::write(&note, "external content\n").expect("the external file");
    let call = tool_call("fs_read", json!({ "path": note.display().to_string() }));
    let mut fixture = Fixture::new(tool_turn(call));
    // No `client.capabilities` with `approval`: this is the non-interactive
    // shape, and the gate must deny synchronously instead of waiting.
    let conn = fixture.conn();
    let started = std::time::Instant::now();
    let (params, _) = user_message("read outside");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &conn)
        .await
        .expect("the turn starts");
    timeout(Duration::from_secs(2), async {
        loop {
            let notice = fixture
                .inbound
                .recv()
                .await
                .expect("the connection stays open");
            if notice.method == "turn.finished" {
                return;
            }
        }
    })
    .await
    .expect("the no-approver denial is synchronous, not a wait");
    assert!(started.elapsed() < Duration::from_secs(1));
    let tools = tool_messages(&fixture);
    assert_eq!(tools.len(), 1);
    let body = tool_body(&tools[0]);
    assert_eq!(body["error"]["code"], json!("approval_denied"), "{body}");
    assert_eq!(body["error"]["details"]["reason"], json!("no_approver"));
    assert!(
        !body.to_string().contains("external content"),
        "the denied call returned no content: {body}"
    );
}

/// AC-19: clearing the session's exact-argument cache forgets one approval and
/// leaves the rule file untouched. This is the operation the rewind handler
/// will call; the wire method itself is a p63 placeholder in this branch.
#[tokio::test]
async fn ac_19_clearing_the_exact_cache_keeps_the_project_rule() {
    let call = ToolCall::new(
        ToolCallId::new(),
        ToolId::new("shell_exec").expect("a non-empty tool id"),
        json!({ "argv": ["python", "script.py"] }),
    );
    let mut turns = tool_turn(call.clone());
    turns.extend(tool_turn(call.clone()));
    turns.extend(tool_turn(call));
    // The exact-argument cache needs a prompt to answer. `workspace_write =
    // "ask"` lifts the contained call to `WriteApproval::All`.
    let mut fixture = Fixture::new(turns);
    ask_for_every_workspace_write(&fixture).await;
    let conn = accepting_conn(&fixture).await;

    // An unrelated project rule proves the file survives the cache reset.
    fixture
        .runtime
        .permissions
        .add(
            Some(fixture.workspace.clone()),
            RulesAddParams {
                scope: PermissionScope::Project,
                effect: PermissionEffect::Allow,
                matcher: PermissionMatcherView::CommandPrefix {
                    argv: vec!["cargo".into(), "test".into()],
                },
                note: None,
                expires_at: None,
            },
        )
        .expect("the project rule is storable");
    let rule_file = project_permissions(&fixture, fixture.workspace.clone());
    let rule_before = std::fs::read_to_string(&rule_file).expect("the project rule file");

    // An old client's `remember=true` fills the exact-argument cache.
    let (params, _) = user_message("run the script");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &conn)
        .await
        .expect("the first turn starts");
    let requested = next_method(&mut fixture, "approval.requested").await;
    let approval_id: ApprovalId =
        serde_json::from_value(requested.params["payload"]["approval_id"].clone())
            .expect("an approval id");
    respond(&fixture, &conn, approval_id, "allow", None, true)
        .await
        .expect("remember is accepted");
    let _ = next_method(&mut fixture, "turn.finished").await;
    assert_eq!(
        fixture.approvals.cache().len(),
        1,
        "the exact arguments are cached"
    );

    // The identical call does not ask while the cache holds.
    run_turn_with_existing(&mut fixture, &conn).await;
    // A rewind clears only this session's exact cache.
    fixture.approvals.cache().clear_session(fixture.session);
    assert_eq!(fixture.approvals.cache().len(), 0);
    assert_eq!(
        std::fs::read_to_string(&rule_file).expect("the project rule file"),
        rule_before,
        "clearing the cache never rewrites rules"
    );

    // The same call asks again after the cache is cleared.
    let (params, _) = user_message("run the script again");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &conn)
        .await
        .expect("the third turn starts");
    let again = next_method(&mut fixture, "approval.requested").await;
    let again_id: ApprovalId =
        serde_json::from_value(again.params["payload"]["approval_id"].clone())
            .expect("an approval id");
    respond(&fixture, &conn, again_id, "deny", None, false)
        .await
        .expect("the call asks again");
    let _ = next_method(&mut fixture, "turn.finished").await;
}

/// AC-13 (cache half): the exact-argument approval cache is session scoped.
#[tokio::test]
async fn ac_13_a_remembered_approval_does_not_leak_to_another_session() {
    let call = ToolCall::new(
        ToolCallId::new(),
        ToolId::new("shell_exec").expect("a non-empty tool id"),
        json!({ "argv": ["python", "script.py"] }),
    );
    let mut turns = tool_turn(call.clone());
    turns.extend(tool_turn(call));
    // See `ac_19_clearing_the_exact_cache_keeps_the_project_rule`.
    let mut fixture = Fixture::new(turns);
    ask_for_every_workspace_write(&fixture).await;
    let first = accepting_conn(&fixture).await;

    let (params, _) = user_message("run the script");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &first)
        .await
        .expect("the first session starts a turn");
    let requested = next_method(&mut fixture, "approval.requested").await;
    let approval_id: ApprovalId =
        serde_json::from_value(requested.params["payload"]["approval_id"].clone())
            .expect("an approval id");
    respond(&fixture, &first, approval_id, "allow", None, true)
        .await
        .expect("remember is accepted");
    let _ = next_method(&mut fixture, "turn.finished").await;
    assert_eq!(fixture.approvals.cache().len(), 1);

    // The same call in another session must ask: the cache is keyed by the
    // approving root session.
    let second_session = fixture.add_session();
    let second = accepting_conn_for(&fixture, second_session).await;
    let (params, _) = user_message("run the script elsewhere");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &second)
        .await
        .expect("the second session starts a turn");
    let again = next_method(&mut fixture, "approval.requested").await;
    let again_id: ApprovalId =
        serde_json::from_value(again.params["payload"]["approval_id"].clone())
            .expect("an approval id");
    respond(&fixture, &second, again_id, "deny", None, false)
        .await
        .expect("the second session's call asks");
    let _ = next_method(&mut fixture, "turn.finished").await;
}

/// Runs a turn whose scripted call is the same `python script.py`; the second
/// identical call is answered by the exact cache without a notification.
async fn run_turn_with_existing(fixture: &mut Fixture, conn: &ConnectionContext) {
    let (params, _) = user_message("run it again");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), conn)
        .await
        .expect("the cached turn starts");
    let notices = drain_until(fixture, "turn.finished").await;
    assert!(
        !notices
            .iter()
            .any(|notice| notice.method == "approval.requested"),
        "the exact cache answered the repeated call"
    );
}

/// AC-20: every request and decision carries the normalized key, the matched
/// rule, the suggestion, and the write/one-shot outcome, and never the content.
#[tokio::test]
async fn ac_20_the_audit_carries_the_key_rule_suggestion_and_outcome() {
    let outside = tempfile::Builder::new()
        .prefix("rsia-audit-")
        .tempdir_in("/tmp")
        .expect("an external directory");
    let note = outside.path().join("note.txt");
    std::fs::write(&note, "top-secret-content\n").expect("the external file");
    let call = tool_call("fs_read", json!({ "path": note.display().to_string() }));
    let mut fixture = Fixture::new(tool_turn(call));
    let conn = accepting_conn(&fixture).await;

    let (params, _) = user_message("read outside");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &conn)
        .await
        .expect("the turn starts");
    let requested = next_method(&mut fixture, "approval.requested").await;
    let approval_id: ApprovalId =
        serde_json::from_value(requested.params["payload"]["approval_id"].clone())
            .expect("an approval id");
    respond(&fixture, &conn, approval_id, "allow", None, false)
        .await
        .expect("the one-shot allow is accepted");
    let _ = next_method(&mut fixture, "turn.finished").await;

    fixture.runtime.log.flush();
    let log = std::fs::read_to_string(fixture.runtime.log.path()).expect("the daemon log");
    let request_line = log
        .lines()
        .find(|line| line.contains("approval.audit event=request"))
        .unwrap_or_else(|| panic!("a request audit line; log:\n{log}"));
    let key = request_line
        .split_whitespace()
        .find_map(|field| field.strip_prefix("key="))
        .expect("the normalized key");
    assert_eq!(key.len(), 64, "a SHA-256 hex key: {request_line}");
    assert!(key.chars().all(|c| c.is_ascii_hexdigit()));
    assert!(request_line.contains("rule=-"), "{request_line}");
    assert!(
        request_line.contains("suggestion=") && !request_line.contains("suggestion=-"),
        "{request_line}"
    );
    assert!(request_line.contains("can_remember=true"), "{request_line}");
    assert!(request_line.contains("approval="), "{request_line}");

    let decided_line = log
        .lines()
        .find(|line| line.contains("approval.audit event=decided"))
        .expect("a decision audit line");
    assert!(decided_line.contains("decision=allow"), "{decided_line}");
    assert!(decided_line.contains("approval="), "{decided_line}");
    assert!(decided_line.contains("key="), "{decided_line}");
    assert!(decided_line.contains("rule=-"), "{decided_line}");
    assert!(decided_line.contains("write=skipped"), "{decided_line}");
    assert!(decided_line.contains("one_shot="), "{decided_line}");
    assert!(
        !log.contains("top-secret-content"),
        "the audit never carries file content"
    );
}

/// Task 10: a contained `Enforced` command never prompts, and its only record
/// is the `allowed` line naming the containment promise.
#[tokio::test]
async fn a_contained_command_logs_allowed_with_containment() {
    let call = tool_call("shell_exec", json!({"argv": ["python3", "-c", "print(1)"]}));
    let mut fixture = Fixture::new(tool_turn(call));
    let conn = accepting_conn(&fixture).await;
    run_turn(&mut fixture, &conn, "run it").await;

    fixture.runtime.log.flush();
    let log = std::fs::read_to_string(fixture.runtime.log.path()).expect("the daemon log");
    assert!(log.contains("approval.audit event=allowed"), "{log}");
    assert!(log.contains("containment=enforced"), "{log}");
    assert!(
        log.contains("capabilities=files:full,network:isolated"),
        "{log}"
    );
    assert!(!log.contains("event=request"), "{log}");

    let status = fixture
        .runtime
        .permissions
        .status(Some(fixture.workspace.clone()), &[]);
    assert_eq!(status.approval_requests, 0, "{status:?}");
    assert_eq!(status.approval_suppressed_contained, 1, "{status:?}");
    assert_eq!(status.session_grants, 0, "{status:?}");
}

/// Task 10: a request line says why the gate asked, which rule ids decided it,
/// and whether the approver may remember it for the session.
#[tokio::test]
async fn a_request_line_carries_reason_rule_ids_and_can_remember_session() {
    let call = tool_call("shell_exec", json!({"argv": ["cargo", "publish"]}));
    // 45.7 retires the package style prompt under `Enforced`, so this
    // request-line test runs with the `FilesOnly` promise it was written for.
    let mut fixture = Fixture::new_with_sandbox_config(tool_turn(call), files_only_sandbox());
    let conn = accepting_conn(&fixture).await;
    let (params, _) = user_message("publish it");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &conn)
        .await
        .expect("the turn starts");
    let requested = next_method(&mut fixture, "approval.requested").await;
    let approval_id: ApprovalId =
        serde_json::from_value(requested.params["payload"]["approval_id"].clone())
            .expect("an approval id");
    respond(&fixture, &conn, approval_id, "deny", None, false)
        .await
        .expect("the deny is accepted");
    let _ = next_method(&mut fixture, "turn.finished").await;

    fixture.runtime.log.flush();
    let log = std::fs::read_to_string(fixture.runtime.log.path()).expect("the daemon log");
    let line = log
        .lines()
        .find(|line| line.contains("event=request"))
        .unwrap_or_else(|| panic!("a request audit line; log:\n{log}"));
    assert!(line.contains("reason=shell_risk"), "{line}");
    assert!(line.contains("rule_ids="), "{line}");
    assert!(line.contains("can_remember_session=true"), "{line}");

    let status = fixture
        .runtime
        .permissions
        .status(Some(fixture.workspace.clone()), &[]);
    assert_eq!(status.approval_requests, 1, "{status:?}");
    assert_eq!(status.approval_suppressed_contained, 0, "{status:?}");
}

/// Task 10: an explicit `Allow` rule is a decision too, so it logs `allowed`
/// with the deciding rule id and never logs a request.
#[tokio::test]
async fn a_rule_allow_logs_allowed_without_a_request() {
    let call = tool_call("shell_exec", json!({"argv": ["cargo", "publish"]}));
    let mut fixture = Fixture::new(tool_turn(call));
    let rule = fixture
        .runtime
        .permissions
        .add(
            Some(fixture.workspace.clone()),
            RulesAddParams {
                scope: PermissionScope::Project,
                effect: PermissionEffect::Allow,
                matcher: PermissionMatcherView::CommandPrefix {
                    argv: vec!["cargo".into(), "publish".into()],
                },
                note: None,
                expires_at: None,
            },
        )
        .expect("the project rule is storable");
    let conn = accepting_conn(&fixture).await;
    run_turn(&mut fixture, &conn, "publish it").await;

    fixture.runtime.log.flush();
    let log = std::fs::read_to_string(fixture.runtime.log.path()).expect("the daemon log");
    assert!(log.contains("approval.audit event=allowed"), "{log}");
    assert!(log.contains("reason=rule"), "{log}");
    assert!(log.contains(&format!("rule_ids={}", rule.id)), "{log}");
    assert!(!log.contains("event=request"), "{log}");

    let status = fixture
        .runtime
        .permissions
        .status(Some(fixture.workspace.clone()), &[]);
    assert_eq!(status.approval_requests, 0, "{status:?}");
}

/// Task 10: a rule-decided allow wins over containment, so the call still
/// produces exactly one `allowed` line (`reason=rule`) that carries the
/// containment fact without a second line.
#[tokio::test]
async fn an_allow_rule_beats_containment_and_logs_one_allowed_line() {
    let call = tool_call("shell_exec", json!({"argv": ["python3", "script.py"]}));
    let mut fixture = Fixture::new(tool_turn(call));
    let rule = fixture
        .runtime
        .permissions
        .add(
            Some(fixture.workspace.clone()),
            RulesAddParams {
                scope: PermissionScope::Project,
                effect: PermissionEffect::Allow,
                matcher: PermissionMatcherView::CommandPrefix {
                    argv: vec!["python3".into(), "script.py".into()],
                },
                note: None,
                expires_at: None,
            },
        )
        .expect("the project rule is storable");
    let conn = accepting_conn(&fixture).await;
    run_turn(&mut fixture, &conn, "run it").await;

    fixture.runtime.log.flush();
    let log = std::fs::read_to_string(fixture.runtime.log.path()).expect("the daemon log");
    let allowed: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("approval.audit event=allowed"))
        .collect();
    assert_eq!(allowed.len(), 1, "exactly one allowed line; log:\n{log}");
    let line = allowed[0];
    assert!(line.contains("reason=rule"), "{line}");
    assert!(line.contains(&format!("rule_ids={}", rule.id)), "{line}");
    assert!(line.contains("containment=enforced"), "{line}");
    assert!(line.contains("grant=-"), "{line}");
    assert!(!log.contains("event=request"), "{log}");
}

/// A shell call that the gate asks about (`python script.py` is an
/// interpreter, so it is rememberable).
fn shell_call(argv: &[&str]) -> ToolCall {
    ToolCall::new(
        ToolCallId::new(),
        ToolId::new("shell_exec").expect("a non-empty tool id"),
        json!({ "argv": argv }),
    )
}

/// Starts a turn and returns the approval id once the gate prompts.
async fn start_shell_approval(
    fixture: &mut Fixture,
    conn: &ConnectionContext,
    text: &str,
) -> ApprovalId {
    let (params, _) = user_message(text);
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), conn)
        .await
        .expect("the turn starts");
    let requested = next_method(fixture, "approval.requested").await;
    serde_json::from_value(requested.params["payload"]["approval_id"].clone())
        .expect("an approval id")
}

/// The daemon log's lines once everything buffered has been flushed.
fn log_lines(fixture: &Fixture) -> Vec<String> {
    fixture.runtime.log.flush();
    std::fs::read_to_string(fixture.runtime.log.path())
        .expect("the daemon log")
        .lines()
        .map(str::to_owned)
        .collect()
}

/// Answers one pending approval with an arbitrary params body.
async fn respond_body(
    fixture: &Fixture,
    conn: &ConnectionContext,
    approval_id: ApprovalId,
    extra: Value,
) -> Result<Value, rsia_protocol::ErrorObject> {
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

/// Runs a `config.apply` that reloads `config.toml` successfully.
async fn apply_config(fixture: &Fixture) {
    let handler = rsia_daemon::ConfigApplyHandler::new(fixture.shared(true));
    handler
        .handle(json!({}), &RequestMeta::default(), &fixture.conn())
        .await
        .expect("config.apply succeeds");
}

/// Task 13: a session grant answers the prompt for the next matching call in
/// the same session, never writes a rule file, and is audited as `grant=session`.
#[tokio::test]
async fn a_session_grant_is_not_persisted_and_stops_the_next_prompt() {
    let mut turns = tool_turn(shell_call(&["cargo", "publish"]));
    turns.extend(tool_turn(shell_call(&["cargo", "publish"])));
    // 45.7 retires the package style prompt under `Enforced`; keep the
    // `FilesOnly` promise this session-grant test was written for.
    let mut fixture = Fixture::new_with_sandbox_config(turns, files_only_sandbox());
    let conn = accepting_conn(&fixture).await;

    let approval_id = start_shell_approval(&mut fixture, &conn, "publish it").await;
    respond_body(&fixture, &conn, approval_id, json!({"grant": "session"}))
        .await
        .expect("a session grant is accepted");
    let _ = next_method(&mut fixture, "turn.finished").await;

    let first = log_lines(&fixture).join("\n");
    let decided = first
        .lines()
        .find(|line| line.contains("approval.audit event=decided"))
        .unwrap_or_else(|| panic!("a decided line; log:\n{first}"));
    assert!(decided.contains("grant=session"), "{decided}");
    assert!(
        !project_permissions(&fixture, fixture.workspace.clone()).exists(),
        "a session grant is never written to disk"
    );

    let mark = log_lines(&fixture).len();
    run_turn(&mut fixture, &conn, "publish it again").await;
    let second = log_lines(&fixture)[mark..].join("\n");
    assert!(!second.contains("approval.audit event=request"), "{second}");
    let allowed = second
        .lines()
        .find(|line| line.contains("approval.audit event=allowed"))
        .unwrap_or_else(|| panic!("an allowed line; log:\n{second}"));
    assert!(allowed.contains("grant=session"), "{allowed}");
}

/// A known CLI prefix is offered as a session grant (`s`): the first call
/// asks with `can_remember=false` and `can_remember_session=true`, the grant
/// covers the same prefix on the next call, and an off-table subcommand still
/// asks.
#[tokio::test]
async fn a_known_cli_session_grant_stops_the_next_prompt() {
    let mut turns = tool_turn(shell_call(&["gh", "pr", "list"]));
    turns.extend(tool_turn(shell_call(&["gh", "pr", "list"])));
    turns.extend(tool_turn(shell_call(&["gh", "pr", "merge"])));
    let mut fixture = Fixture::new_with_sandbox_config(turns, files_only_sandbox());
    let conn = accepting_conn(&fixture).await;

    let (params, _) = user_message("list it");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &conn)
        .await
        .expect("the turn starts");
    let requested = next_method(&mut fixture, "approval.requested").await;
    let payload = &requested.params["payload"];
    assert_eq!(payload["can_remember"], json!(false), "{payload}");
    assert_eq!(payload["can_remember_session"], json!(true), "{payload}");
    let approval_id: ApprovalId =
        serde_json::from_value(payload["approval_id"].clone()).expect("an approval id");
    respond_body(&fixture, &conn, approval_id, json!({"grant": "session"}))
        .await
        .expect("a session grant is accepted");
    let _ = next_method(&mut fixture, "turn.finished").await;

    let first = log_lines(&fixture).join("\n");
    let line = first
        .lines()
        .find(|line| line.contains("approval.audit event=request"))
        .unwrap_or_else(|| panic!("a request line; log:\n{first}"));
    assert!(line.contains("can_remember=false"), "{line}");
    assert!(line.contains("can_remember_session=true"), "{line}");
    assert!(
        !project_permissions(&fixture, fixture.workspace.clone()).exists(),
        "a session grant is never written to disk"
    );

    let mark = log_lines(&fixture).len();
    run_turn(&mut fixture, &conn, "list it again").await;
    let second = log_lines(&fixture)[mark..].join("\n");
    assert!(!second.contains("approval.audit event=request"), "{second}");
    let allowed = second
        .lines()
        .find(|line| line.contains("approval.audit event=allowed"))
        .unwrap_or_else(|| panic!("an allowed line; log:\n{second}"));
    assert!(allowed.contains("grant=session"), "{allowed}");

    // `gh pr merge` is outside the table, so the prefix grant does not cover it.
    let mark = log_lines(&fixture).len();
    let approval_id = start_shell_approval(&mut fixture, &conn, "merge it").await;
    let _ = respond(&fixture, &conn, approval_id, "deny", None, false).await;
    let _ = next_method(&mut fixture, "turn.finished").await;
    let third = log_lines(&fixture)[mark..].join("\n");
    assert!(third.contains("approval.audit event=request"), "{third}");
}

/// Task 13 ruling: `remember=true` stays the session cache, so it writes no
/// rule and records no session grant; only `grant=project` is durable.
#[tokio::test]
async fn remember_true_writes_no_project_rule_and_records_no_session_grant() {
    use rsia_core::permissions::PermissionMatcher;
    use rsia_core::tools::policy::{ApprovalRequest, ApprovalRequestMeta, ApprovalSuggestion};

    let fixture = Fixture::new(vec![]);
    let conn = accepting_conn(&fixture).await;
    let matcher = PermissionMatcher::CommandPrefix {
        argv: vec!["cargo".into(), "test".into()],
    };
    let request = ApprovalRequest {
        meta: ApprovalRequestMeta {
            rememberable: true,
            rule_resolvable: true,
            session_rememberable: true,
            suggestions: vec![ApprovalSuggestion {
                scope: rsia_core::permissions::PermissionScope::Project,
                summary: "always allow cargo test (this project)".to_owned(),
                matcher,
            }],
        },
        ..support::method_fixture::pending_request(fixture.session, fixture.agent.clone())
    };
    let registration = fixture
        .approvals
        .broker()
        .register(request)
        .expect("the pending table accepts one request");
    respond_body(
        &fixture,
        &conn,
        registration.approval_id,
        json!({"remember": true}),
    )
    .await
    .expect("remember is accepted");

    assert!(
        !project_permissions(&fixture, fixture.workspace.clone()).exists(),
        "remember=true never writes a rule"
    );
    assert!(
        fixture
            .runtime
            .permissions
            .session_grants(fixture.session)
            .is_empty(),
        "remember=true is not a session grant either"
    );
    let log = log_lines(&fixture).join("\n");
    let decided = log
        .lines()
        .find(|line| line.contains("approval.audit event=decided"))
        .unwrap_or_else(|| panic!("a decided line; log:\n{log}"));
    assert!(decided.contains("grant=-"), "{decided}");
}

/// Task 13: the in-memory store refuses the 257th grant and logs the refusal
/// exactly once from `PermissionService::add_session_grant`.
#[test]
fn the_257th_session_grant_is_refused_and_logged() {
    use rsia_core::permissions::PermissionMatcher;
    use rsia_protocol::{SessionId, Timestamp};
    use std::sync::Arc;

    let data = tempfile::tempdir().expect("a data root");
    let log = Arc::new(
        rsia_daemon::DaemonLog::open(&data.path().join("logs")).expect("the daemon log opens"),
    );
    let service = rsia_daemon::PermissionService::for_test(
        data.path().join("data"),
        data.path().join("projects"),
    )
    .with_log(Arc::clone(&log));
    let root = SessionId::new();
    let workspace = WorkspaceId::parse("workspace-a").unwrap();
    let cwd = PathBuf::from("/ws");
    let at = Timestamp::from_millis(1);
    for index in 0..rsia_daemon::SESSION_GRANT_LIMIT {
        service
            .add_session_grant(
                root,
                workspace.clone(),
                cwd.clone(),
                PermissionMatcher::CommandPrefix {
                    argv: vec!["rtk".into(), "grep".into(), index.to_string()],
                },
                at,
            )
            .expect("a grant below the cap fits");
    }
    let error = service
        .add_session_grant(
            root,
            workspace.clone(),
            cwd,
            PermissionMatcher::CommandPrefix {
                argv: vec!["rtk".into(), "grep".into(), "overflow".into()],
            },
            at,
        )
        .expect_err("the 257th grant is refused");
    assert_eq!(
        error,
        rsia_daemon::SessionGrantLimit {
            approval_root: root,
        }
    );
    log.flush();
    let contents = std::fs::read_to_string(log.path()).expect("the daemon log");
    assert!(
        contents.contains("reason=session_grant_limit"),
        "{contents}"
    );
}

/// Task 13: a successful non-dry-run `config.apply` drops every session grant.
#[tokio::test]
async fn config_apply_clears_session_grants() {
    let mut turns = tool_turn(shell_call(&["cargo", "publish"]));
    turns.extend(tool_turn(shell_call(&["cargo", "publish"])));
    // 45.7 retires the package style prompt under `Enforced`; keep the
    // `FilesOnly` promise this grant-invalidation test was written for.
    let mut fixture = Fixture::new_with_sandbox_config(turns, files_only_sandbox());
    let conn = accepting_conn(&fixture).await;
    let approval_id = start_shell_approval(&mut fixture, &conn, "publish it").await;
    respond_body(&fixture, &conn, approval_id, json!({"grant": "session"}))
        .await
        .expect("a session grant is accepted");
    let _ = next_method(&mut fixture, "turn.finished").await;

    apply_config(&fixture).await;

    let mark = log_lines(&fixture).len();
    let (params, _) = user_message("publish it again");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &conn)
        .await
        .expect("the second turn starts");
    let requested = next_method(&mut fixture, "approval.requested").await;
    let again: ApprovalId =
        serde_json::from_value(requested.params["payload"]["approval_id"].clone())
            .expect("an approval id");
    assert!(
        log_lines(&fixture)[mark..]
            .join("\n")
            .contains("approval.audit event=request"),
        "the cleared store asks again"
    );
    respond_body(&fixture, &conn, again, json!({"decision": "deny"}))
        .await
        .expect("the denial cleans up");
    let _ = next_method(&mut fixture, "turn.finished").await;
}

/// The concatenated text blocks of one tool message.
fn tool_text(message: &SessionMessage) -> String {
    message
        .content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect()
}

/// A raw external `TempDir` named for spec 142. Callers canonicalize
/// `path()` and keep the guard alive.
fn external_dir(prefix: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in("/tmp")
        .expect("an external directory")
}

/// AC-1: an `Allow` read rule for an external directory needs no approval, and
/// the same turn can list and read the directory.
#[tokio::test]
async fn ac_1_an_external_read_rule_needs_no_approval_and_reads_in_the_same_turn() {
    let outside_dir = external_dir("rsia-ac1-");
    let outside = std::fs::canonicalize(outside_dir.path()).expect("a canonical external dir");
    let note = outside.join("outside-142.txt");
    std::fs::write(&note, "outside-142\n").expect("the external file");

    let list = tool_call("fs_list", json!({ "path": outside.display().to_string() }));
    let read = tool_call("fs_read", json!({ "path": note.display().to_string() }));
    let mut fixture = Fixture::new(vec![ScriptedTurn::ToolCalls(vec![list, read]), text_turn()]);
    fixture
        .runtime
        .permissions
        .add(
            Some(fixture.workspace.clone()),
            RulesAddParams {
                scope: PermissionScope::Project,
                effect: PermissionEffect::Allow,
                matcher: PermissionMatcherView::Path {
                    path: outside.display().to_string(),
                    access: PathAccess::Read,
                },
                note: None,
                expires_at: None,
            },
        )
        .expect("the external read rule is storable");
    let conn = accepting_conn(&fixture).await;
    run_turn(&mut fixture, &conn, "read the external directory").await;

    let log = log_lines(&fixture).join("\n");
    assert!(!log.contains("approval.audit event=request"), "{log}");
    let tools = tool_messages(&fixture);
    assert_eq!(tools.len(), 2, "both calls ran in the same turn");
    assert!(!tools[0].is_error, "fs_list: {}", tool_text(&tools[0]));
    assert!(
        tool_text(&tools[0]).contains("outside-142.txt"),
        "the listing names the external file: {}",
        tool_text(&tools[0])
    );
    assert!(!tools[1].is_error, "fs_read: {}", tool_text(&tools[1]));
    assert!(
        tool_text(&tools[1]).contains("outside-142"),
        "the external content is returned: {}",
        tool_text(&tools[1])
    );
}

/// AC-2b: a new external read leaves no record naming a retired
/// `shell.path.outside_*` rule id.
#[tokio::test]
async fn ac_2b_no_new_record_names_a_retired_rule() {
    let outside_dir = external_dir("rsia-ac2b-");
    let outside = std::fs::canonicalize(outside_dir.path()).expect("a canonical external dir");
    let note = outside.join("outside-142.txt");
    std::fs::write(&note, "outside-142\n").expect("the external file");

    let read = tool_call("fs_read", json!({ "path": note.display().to_string() }));
    let mut fixture = Fixture::new(tool_turn(read));
    fixture
        .runtime
        .permissions
        .add(
            Some(fixture.workspace.clone()),
            RulesAddParams {
                scope: PermissionScope::Project,
                effect: PermissionEffect::Allow,
                matcher: PermissionMatcherView::Path {
                    path: outside.display().to_string(),
                    access: PathAccess::Read,
                },
                note: None,
                expires_at: None,
            },
        )
        .expect("the external read rule is storable");
    let conn = accepting_conn(&fixture).await;
    run_turn(&mut fixture, &conn, "read the external file").await;

    // The read actually ran under the rule.
    let tools = tool_messages(&fixture);
    assert_eq!(tools.len(), 1);
    assert!(!tools[0].is_error, "fs_read: {}", tool_text(&tools[0]));
    assert!(
        tool_text(&tools[0]).contains("outside-142"),
        "the external content is returned: {}",
        tool_text(&tools[0])
    );

    let log = log_lines(&fixture).join("\n");
    assert!(!log.contains("shell.path.outside_read_roots"), "{log}");
    assert!(!log.contains("shell.path.outside_write_roots"), "{log}");

    // The tool result and the security surface name the same rule ids the
    // gate used, never a retired one.
    let tool_surface = tools[0]
        .content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<String>();
    assert!(!tool_surface.contains("shell.path.outside_read_roots"));
    assert!(!tool_surface.contains("shell.path.outside_write_roots"));
    let status = SecurityStatusHandler::new(fixture.shared(true))
        .handle(json!({}), &RequestMeta::default(), &conn)
        .await
        .expect("security.status is served");
    let status_text = status.to_string();
    assert!(
        !status_text.contains("shell.path.outside_read_roots"),
        "{status}"
    );
    assert!(
        !status_text.contains("shell.path.outside_write_roots"),
        "{status}"
    );

    // The persisted rule and its summary name the path, never a retired id.
    let rule_file = project_permissions(&fixture, fixture.workspace.clone());
    let rules = std::fs::read_to_string(&rule_file).expect("the project rule file");
    assert!(!rules.contains("shell.path.outside_read_roots"), "{rules}");
    assert!(!rules.contains("shell.path.outside_write_roots"), "{rules}");
}

/// AC-3: an `Enforced` interpreter is contained, so no `approval.requested` is
/// sent and exactly one `allowed` line names the containment promise.
#[tokio::test]
async fn ac_3_a_contained_interpreter_logs_allowed_and_bumps_the_counter() {
    let call = tool_call("shell_exec", json!({"argv": ["python3", "-c", "print(1)"]}));
    let mut fixture = Fixture::new(tool_turn(call));
    let conn = accepting_conn(&fixture).await;

    let (params, _) = user_message("run it");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &conn)
        .await
        .expect("the turn starts");
    let notices = drain_until(&mut fixture, "turn.finished").await;
    assert!(
        !notices
            .iter()
            .any(|notice| notice.method == "approval.requested"),
        "containment sends no approval.requested"
    );

    let log = log_lines(&fixture).join("\n");
    let allowed: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("approval.audit event=allowed"))
        .collect();
    assert_eq!(allowed.len(), 1, "exactly one allowed line; log:\n{log}");
    assert!(
        allowed[0].contains("containment=enforced"),
        "{}",
        allowed[0]
    );

    let status = SecurityStatusHandler::new(fixture.shared(true))
        .handle(json!({}), &RequestMeta::default(), &conn)
        .await
        .expect("security.status is served");
    let suppressed = status["permissions"]["approval_suppressed_contained"]
        .as_u64()
        .unwrap_or_default();
    assert!(suppressed >= 1, "{status}");
}

/// AC-6: a `FilesOnly` probe contains an interpreter because the file axis
/// holds; network is policy, not a containment prerequisite.
#[tokio::test]
async fn ac_6_files_only_contains_the_interpreter_without_an_approval() {
    let call = tool_call("shell_exec", json!({"argv": ["python3", "-c", "print(1)"]}));
    let mut fixture = Fixture::new_with_sandbox_config(tool_turn(call), files_only_sandbox());
    let conn = accepting_conn(&fixture).await;

    let (params, _) = user_message("run it");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &conn)
        .await
        .expect("the turn starts");

    // Prove the promise: files are fully isolated while egress is allowed, the
    // two facts `sandbox_capabilities` summarizes as `FilesOnly` (spec 139).
    let view = fixture
        .sandbox
        .status_view()
        .expect("the turn ran a full probe");
    assert_eq!(view.network_egress, Some(NetworkEgressView::Allow));
    assert_eq!(view.dimensions.files, EnforcementView::Full);
    let notices = drain_until(&mut fixture, "turn.finished").await;
    assert!(
        !notices
            .iter()
            .any(|notice| notice.method == "approval.requested"),
        "the file axis contains the interpreter without a prompt"
    );
    let log = log_lines(&fixture).join("\n");
    let allowed = log
        .lines()
        .find(|line| line.contains("approval.audit event=allowed"))
        .unwrap_or_else(|| panic!("an allowed line; log:\n{log}"));
    assert!(allowed.contains("containment=files_only"), "{allowed}");
    assert!(allowed.contains("reason=contained"), "{allowed}");
    assert!(
        allowed.contains(" capabilities=files:full,network:open turn="),
        "{allowed}"
    );
    let executed = log
        .lines()
        .find(|line| line.contains("shell.audit kind=Executed"))
        .unwrap_or_else(|| panic!("an executed line; log:\n{log}"));
    assert!(executed.contains("level=contained"), "{executed}");
}

/// AC-7: `workspace_write = "ask"` lifts the call to `WriteApproval::All`
/// before containment, so a contained interpreter still asks.
#[tokio::test]
async fn ac_7_workspace_write_ask_keeps_the_interpreter_prompt() {
    let call = tool_call("shell_exec", json!({"argv": ["python3", "-c", "print(1)"]}));
    let mut fixture = Fixture::new(tool_turn(call));
    ask_for_every_workspace_write(&fixture).await;
    assert_eq!(
        fixture.runtime.permissions.defaults().workspace_write,
        rsia_core::permissions::WorkspaceWriteDefault::Ask,
        "the published default reached the permission service"
    );

    let conn = accepting_conn(&fixture).await;
    let (params, _) = user_message("run it");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &conn)
        .await
        .expect("the turn starts");
    let requested = next_method(&mut fixture, "approval.requested").await;
    let approval_id: ApprovalId =
        serde_json::from_value(requested.params["payload"]["approval_id"].clone())
            .expect("an approval id");

    // The fixture keeps the default `network_egress = Deny`, so the probe
    // reports the three `Full` dimensions `sandbox_capabilities` summarizes as
    // `Enforced`.
    // That is the promise containment would need; the `ask` lift still asks.
    let view = fixture
        .sandbox
        .status_view()
        .expect("the turn ran a full probe");
    assert_eq!(view.network_egress, Some(NetworkEgressView::Deny));
    assert_eq!(view.dimensions.files, EnforcementView::Full);
    assert_eq!(view.dimensions.network, EnforcementView::Full);
    assert_eq!(view.dimensions.sockets, EnforcementView::Full);
    assert!(
        log_lines(&fixture)
            .join("\n")
            .contains("approval.audit event=request"),
        "`workspace_write = ask` asks even though the promise is `Enforced`"
    );

    respond(&fixture, &conn, approval_id, "deny", None, false)
        .await
        .expect("the denial resolves the prompt");
    let _ = next_method(&mut fixture, "turn.finished").await;
}

/// Set `workspace_write = "ask"` and publish it to the running permission
/// service, so a contained call still asks.
async fn ask_for_every_workspace_write(fixture: &Fixture) {
    let config_file = fixture.paths.root.join("config.toml");
    let mut config = std::fs::read_to_string(&config_file).expect("the deployment document");
    config.push_str("\n[permissions]\nworkspace_write = \"ask\"\n");
    std::fs::write(&config_file, config).expect("the deployment document is writable");
    apply_config(fixture).await;
}

/// AC-3: an interpreter may no longer prompt for its identity, but a declared
/// external write still asks before the call runs and mounts only that root.
#[tokio::test]
async fn an_interpreter_escalation_still_asks_and_mounts_only_the_grant() {
    let outside = tempfile::Builder::new()
        .prefix("rsia-274-")
        .tempdir_in("/tmp")
        .expect("an external directory");
    let outside = std::fs::canonicalize(outside.path()).expect("canonical");
    let call = tool_call(
        "shell_exec",
        json!({
            "argv": ["python3", "-c", "print(1)"],
            "escalate": {"root": outside.display().to_string(), "access": "write"}
        }),
    );
    let mut fixture = Fixture::new_with_sandbox_config(tool_turn(call), proxy_sandbox());
    let conn = accepting_conn(&fixture).await;
    let (params, _) = user_message("write it");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &conn)
        .await
        .expect("the turn starts");
    let requested = next_method(&mut fixture, "approval.requested").await;
    let approval_id: ApprovalId =
        serde_json::from_value(requested.params["payload"]["approval_id"].clone())
            .expect("an approval id");
    respond_body(&fixture, &conn, approval_id, json!({"grant": "once"}))
        .await
        .expect("an allow-once answers the prompt");
    let _ = next_method(&mut fixture, "turn.finished").await;

    let lines = log_lines(&fixture);
    let log = lines.join("\n");
    let decided = lines
        .iter()
        .find(|line| line.contains("approval.audit event=decided"))
        .unwrap_or_else(|| panic!("a decided line; log:\n{log}"));
    assert!(
        decided.contains(&format!("one_shot={}:rw", outside.display())),
        "the allow-once mounts only the declared write root: {decided}"
    );
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.contains("shell.audit kind=Executed"))
            .count(),
        1,
        "no daemon rerun: {log}"
    );
}

/// AC-2/AC-12: under `FilesOnly + proxy` a shell pipeline is contained, sends
/// no `approval.requested`, and the allowed line names both axes.
#[tokio::test]
async fn ac2_a_proxy_bounded_pipeline_is_contained_and_logged() {
    let call = tool_call(
        "shell_exec",
        json!({"argv": ["bash", "-c", "git ls-files | wc -l"]}),
    );
    let mut fixture = Fixture::new_with_sandbox_config(tool_turn(call), proxy_sandbox());
    let conn = accepting_conn(&fixture).await;
    let (params, _) = user_message("count them");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &conn)
        .await
        .expect("the turn starts");
    let notices = drain_until(&mut fixture, "turn.finished").await;
    assert!(
        !notices
            .iter()
            .any(|notice| notice.method == "approval.requested"),
        "containment sends no approval.requested"
    );
    let log = log_lines(&fixture).join("\n");
    let allowed = log
        .lines()
        .find(|line| line.contains("approval.audit event=allowed"))
        .unwrap_or_else(|| panic!("an allowed line; log:\n{log}"));
    assert!(allowed.contains("containment=files_only"), "{allowed}");
    assert!(allowed.contains("reason=contained"), "{allowed}");
    assert!(
        allowed.contains(" capabilities=files:full,network:allowlisted turn="),
        "{allowed}"
    );
    // AC-12: the execution audit names the decided level.
    let executed = log
        .lines()
        .find(|line| line.contains("shell.audit kind=Executed"))
        .unwrap_or_else(|| panic!("an executed line; log:\n{log}"));
    assert!(executed.contains("level=contained"), "{executed}");
}

/// AC-7: `FilesOnly + proxy` accepts `escalate` and asks before the call runs.
#[tokio::test]
async fn ac7_a_proxy_bounded_escalate_asks_once_and_runs_once() {
    let outside = tempfile::Builder::new()
        .prefix("rsia-45-9-")
        .tempdir_in("/tmp")
        .expect("an external directory");
    let outside = std::fs::canonicalize(outside.path()).expect("canonical");
    let source = outside.join("source");
    std::fs::write(&source, "payload").expect("the external source");
    let call = tool_call(
        "shell_exec",
        json!({
            "argv": ["cat", source.display().to_string()],
            "escalate": {"root": outside.display().to_string(), "access": "read"}
        }),
    );
    let mut fixture = Fixture::new_with_sandbox_config(tool_turn(call), proxy_sandbox());
    let conn = accepting_conn(&fixture).await;
    let (params, _) = user_message("read it");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &conn)
        .await
        .expect("the turn starts");
    let requested = next_method(&mut fixture, "approval.requested").await;
    let approval_id: ApprovalId =
        serde_json::from_value(requested.params["payload"]["approval_id"].clone())
            .expect("an approval id");
    respond_body(&fixture, &conn, approval_id, json!({"grant": "once"}))
        .await
        .expect("an allow-once answers the prompt");
    let _ = next_method(&mut fixture, "turn.finished").await;

    let lines = log_lines(&fixture);
    let log = lines.join("\n");
    let decided = lines
        .iter()
        .find(|line| line.contains("approval.audit event=decided"))
        .unwrap_or_else(|| panic!("a decided line; log:\n{log}"));
    assert!(decided.contains("grant=once"), "{decided}");
    assert!(
        decided.contains(&format!("one_shot={}:ro", outside.display())),
        "the allow-once mounts the declared read root: {decided}"
    );
    let request_index = lines
        .iter()
        .position(|line| line.contains("approval.audit event=request"))
        .unwrap_or_else(|| panic!("a request line; log:\n{log}"));
    let decided_index = lines
        .iter()
        .position(|line| line.contains("approval.audit event=decided"))
        .expect("the decided line exists");
    let executed_index = lines
        .iter()
        .position(|line| line.contains("shell.audit kind=Executed"))
        .unwrap_or_else(|| panic!("an executed line; log:\n{log}"));
    assert!(
        request_index < executed_index,
        "the request precedes execution: {log}"
    );
    assert!(
        decided_index < executed_index,
        "the decision precedes execution: {log}"
    );
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.contains("shell.audit kind=Executed"))
            .count(),
        1,
        "no daemon rerun: {log}"
    );
    let tools = tool_messages(&fixture);
    assert_eq!(tools.len(), 1, "the command ran exactly once: {log}");
    // The fixture sandbox is a double that refuses every real command (see
    // `ac2_an_escalated_read_shows_the_root_and_runs_once`), so the execution
    // evidence is its post-spawn denial, not stdout. A tool message carrying
    // the sandbox's own `Permission denied` proves the approved call reached
    // the sandbox after the decision, which `Executed` alone does not.
    let text = tool_text(&tools[0]);
    assert!(
        text.contains(rsia_core::tools::shell::SANDBOX_DENIAL_NOTICE),
        "the sandbox denied it: {text}"
    );
    assert!(
        text.contains("Permission denied"),
        "the sandbox spoke: {text}"
    );
}

/// Adds one `Ask` rule for `python script.py` at `scope`.
fn add_ask_rule_for_script(fixture: &Fixture, scope: PermissionScope) {
    fixture
        .runtime
        .permissions
        .add(
            Some(fixture.workspace.clone()),
            RulesAddParams {
                scope,
                effect: PermissionEffect::Ask,
                matcher: PermissionMatcherView::CommandPrefix {
                    argv: vec!["python".into(), "script.py".into()],
                },
                note: None,
                expires_at: None,
            },
        )
        .expect("the ask rule is storable");
}

/// Starts one `python script.py` turn and returns the approval id and payload.
async fn script_approval(fixture: &mut Fixture, conn: &ConnectionContext) -> (ApprovalId, Value) {
    let (params, _) = user_message("run the script");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), conn)
        .await
        .expect("the turn starts");
    let requested = next_method(fixture, "approval.requested").await;
    let approval_id = serde_json::from_value(requested.params["payload"]["approval_id"].clone())
        .expect("an approval id");
    (approval_id, requested.params["payload"].clone())
}

/// AC-8b: a matching user-scope `Ask` rule owns the call, so `s` is not
/// offered (the grant could never apply) and `grant=session` is refused.
#[tokio::test]
async fn ac_8b_a_user_ask_rule_withholds_the_session_grant() {
    let mut fixture = Fixture::new_with_sandbox_config(
        tool_turn(shell_call(&["python", "script.py"])),
        files_only_sandbox(),
    );
    add_ask_rule_for_script(&fixture, PermissionScope::User);
    let conn = accepting_conn(&fixture).await;
    let (approval_id, payload) = script_approval(&mut fixture, &conn).await;

    assert_eq!(payload["can_remember"], json!(true), "{payload}");
    assert!(
        payload.get("can_remember_session").is_none(),
        "a user Ask withholds `s`: {payload}"
    );
    let views = fixture.approvals.broker().pending_views(fixture.session);
    assert_eq!(views.len(), 1);
    assert!(!views[0].can_remember_session, "{views:?}");

    // A card that withholds `s` refuses the grant by failing closed, not with
    // a retryable validation error (spec 316.2 §3.2.3).
    let ack = respond_body(&fixture, &conn, approval_id, json!({"grant": "session"}))
        .await
        .expect("the answer is accepted and fails closed");
    assert_eq!(ack["accepted"], json!(true));
    assert_eq!(ack["idempotent_replay"], json!(false));
    assert!(
        fixture
            .runtime
            .permissions
            .session_grants(fixture.session)
            .is_empty(),
        "no session grant was recorded"
    );
    let _ = next_method(&mut fixture, "turn.finished").await;
}

/// AC-8b: a project-scope `Ask` rule does not own the call, so `s` is offered.
#[tokio::test]
async fn ac_8b_a_project_ask_rule_still_offers_the_session_grant() {
    let mut fixture = Fixture::new_with_sandbox_config(
        tool_turn(shell_call(&["python", "script.py"])),
        files_only_sandbox(),
    );
    add_ask_rule_for_script(&fixture, PermissionScope::Project);
    let conn = accepting_conn(&fixture).await;
    let (approval_id, payload) = script_approval(&mut fixture, &conn).await;

    assert_eq!(payload["can_remember_session"], json!(true), "{payload}");
    let views = fixture.approvals.broker().pending_views(fixture.session);
    assert_eq!(views.len(), 1);
    assert!(views[0].can_remember_session, "{views:?}");

    respond_body(&fixture, &conn, approval_id, json!({"grant": "session"}))
        .await
        .expect("a project Ask may be granted for the session");
    let _ = next_method(&mut fixture, "turn.finished").await;
}

/// AC-8b: a full grant store withholds `s` before the approver can choose a
/// grant the store would refuse.
#[tokio::test]
async fn ac_8b_a_full_session_grant_store_withholds_the_session_grant() {
    let mut fixture = Fixture::new_with_sandbox_config(
        tool_turn(shell_call(&["python", "script.py"])),
        files_only_sandbox(),
    );
    let cwd = workspace_root(&fixture);
    for index in 0..SESSION_GRANT_LIMIT {
        fixture
            .runtime
            .permissions
            .add_session_grant(
                fixture.session,
                fixture.workspace.clone(),
                cwd.clone(),
                PermissionMatcher::CommandPrefix {
                    argv: vec!["rtk".into(), "grep".into(), index.to_string()],
                },
                Timestamp::from_millis(1),
            )
            .expect("a grant below the cap fits");
    }
    assert!(
        !fixture
            .runtime
            .permissions
            .session_grant_has_capacity(fixture.session)
    );
    add_ask_rule_for_script(&fixture, PermissionScope::Project);
    let conn = accepting_conn(&fixture).await;
    let (approval_id, payload) = script_approval(&mut fixture, &conn).await;

    assert!(
        payload.get("can_remember_session").is_none(),
        "a full store withholds `s`: {payload}"
    );
    let views = fixture.approvals.broker().pending_views(fixture.session);
    assert_eq!(views.len(), 1);
    assert!(!views[0].can_remember_session, "{views:?}");

    respond_body(&fixture, &conn, approval_id, json!({"decision": "deny"}))
        .await
        .expect("the denial resolves the prompt");
    let _ = next_method(&mut fixture, "turn.finished").await;
}

/// AC-2/AC-11: an escalated retry shows the root, runs exactly once, and the
/// audit keeps the existing request/decided/allowed shape.
///
/// The fixture's sandbox is a double that refuses every command, so this test
/// proves the card, the `one_shot` mount in the audit, and that the daemon runs
/// the approved call exactly once. That the mount is actually enforced is
/// proven on the real backend by
/// `rsia-core::sandbox_rebind::a_rebound_read_root_is_readable_and_was_denied_before`.
#[tokio::test]
async fn ac2_an_escalated_read_shows_the_root_and_runs_once() {
    let outside = tempfile::Builder::new()
        .prefix("rsia-escalate-")
        .tempdir_in("/tmp")
        .expect("an external directory");
    let outside = std::fs::canonicalize(outside.path()).expect("canonical");
    let source = outside.join("source");
    std::fs::write(&source, "payload").expect("the external source");
    let call = tool_call(
        "shell_exec",
        json!({
            "argv": [
                "cat",
                source.display().to_string()
            ],
            "escalate": {"root": outside.display().to_string(), "access": "read"}
        }),
    );
    let mut fixture = Fixture::new(tool_turn(call));
    let conn = accepting_conn(&fixture).await;
    let (params, _) = user_message("read it");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &conn)
        .await
        .expect("the turn starts");
    let requested = next_method(&mut fixture, "approval.requested").await;
    assert_eq!(
        requested.params["payload"]["display"]["action"],
        "read_file"
    );
    assert_eq!(
        requested.params["payload"]["display"]["target"],
        outside.display().to_string()
    );
    let approval_id: ApprovalId =
        serde_json::from_value(requested.params["payload"]["approval_id"].clone())
            .expect("an approval id");
    respond_body(&fixture, &conn, approval_id, json!({"grant": "once"}))
        .await
        .expect("an allow-once answers the prompt");
    let _ = next_method(&mut fixture, "turn.finished").await;

    let log = log_lines(&fixture).join("\n");
    assert!(log.contains("event=request"), "{log}");
    assert!(log.contains("event=decided"), "{log}");
    assert!(log.contains("grant=once"), "{log}");
    assert!(
        log.contains(&format!("one_shot={}:ro", outside.display())),
        "the allow-once mounts the declared read root: {log}"
    );
    let tools = tool_messages(&fixture);
    let tool_text = tools.iter().map(tool_text).collect::<Vec<_>>().join("\n");
    assert_eq!(tools.len(), 1, "the command ran exactly once: {tool_text}");
    assert_eq!(
        log.lines()
            .filter(|line| line.contains("shell.audit kind=Executed"))
            .count(),
        1,
        "one execution attempt, no daemon rerun: {log}"
    );

    let approvals: Vec<_> = fixture
        .events()
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::Approval {
                approval_id,
                status,
                targets,
                ..
            } => Some((approval_id, status, targets)),
            _ => None,
        })
        .collect();
    assert_eq!(approvals.len(), 2, "{approvals:?}");
    assert_eq!(approvals[0].0, approval_id);
    assert_eq!(approvals[1].0, approval_id);
    assert_eq!(approvals[0].1, ApprovalStatus::Pending);
    assert_eq!(approvals[1].1, ApprovalStatus::Approved);
    assert_eq!(
        approvals[0].2,
        vec![outside.display().to_string()],
        "the pending event carries the declared root"
    );
    assert_eq!(approvals[0].2, approvals[1].2);
}

/// AC-4: `s` stops the next prompt for the same declared root.
///
/// The other half of AC-4, that a different root still asks, is covered by
/// `rsia-core::shell_gate::ac9_an_escalation_inside_the_roots_does_not_ask`
/// (in-roots is the no-prompt side) plus the per-root grant key in
/// `rsia-core::session_grants`.
#[tokio::test]
async fn ac4_an_escalate_session_grant_stops_the_next_prompt() {
    let outside = tempfile::tempdir().expect("an external directory");
    let outside = std::fs::canonicalize(outside.path()).expect("canonical");
    let call = tool_call(
        "shell_exec",
        json!({
            "argv": ["python3", "-c", "print(1)"],
            "escalate": {"root": outside.display().to_string(), "access": "read"}
        }),
    );
    let mut turns = tool_turn(call.clone());
    turns.extend(tool_turn(call));
    let mut fixture = Fixture::new(turns);
    let conn = accepting_conn(&fixture).await;

    let approval_id = start_shell_approval(&mut fixture, &conn, "run it").await;
    respond_body(&fixture, &conn, approval_id, json!({"grant": "session"}))
        .await
        .expect("a session grant is accepted");
    let _ = next_method(&mut fixture, "turn.finished").await;

    let mark = log_lines(&fixture).len();
    let (params, _) = user_message("run it again");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &conn)
        .await
        .expect("the second turn starts");
    let notices = drain_until(&mut fixture, "turn.finished").await;
    assert!(
        !notices
            .iter()
            .any(|notice| notice.method == "approval.requested"),
        "the session grant answers the second call"
    );

    let second = log_lines(&fixture)[mark..].join("\n");
    assert!(!second.contains("event=request"), "{second}");
    let allowed = second
        .lines()
        .find(|line| line.contains("approval.audit event=allowed"))
        .unwrap_or_else(|| panic!("an allowed line; log:\n{second}"));
    assert!(allowed.contains("grant=session"), "{allowed}");

    let log = log_lines(&fixture).join("\n");
    assert_eq!(
        log.lines()
            .filter(|line| line.contains("approval.audit event=request"))
            .count(),
        1,
        "exactly one prompt; log:\n{log}"
    );
}

/// AC-14: a `.gitignore` hit is reference information for the approval card,
/// never an exemption: the delete still asks, and the summary carries the hint.
#[tokio::test]
async fn ac14_a_gitignored_delete_still_asks_and_notes_the_hint() {
    if !git_available() {
        eprintln!("git is unavailable; skipping the AC-14 ignore-hint assertion");
        return;
    }
    let call = tool_call("shell_exec", json!({"argv": ["rm", ".env.local"]}));
    let mut fixture = Fixture::new(tool_turn(call));
    let cwd = PathBuf::from(
        fixture
            .registry
            .session_cwd(fixture.session)
            .expect("the session binding")
            .expect("a registered workspace cwd"),
    );
    let init = std::process::Command::new("git")
        .arg("-C")
        .arg(&cwd)
        .arg("init")
        .arg("-q")
        .status()
        .expect("git init runs");
    assert!(init.success(), "git init succeeds");
    std::fs::write(cwd.join(".gitignore"), "*.local\n").expect("a .gitignore");

    let conn = accepting_conn(&fixture).await;
    let (params, _) = user_message("clean up");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &conn)
        .await
        .expect("the turn starts");
    let requested = next_method(&mut fixture, "approval.requested").await;
    let summary = requested.params["payload"]["summary"]
        .as_str()
        .expect("a summary");
    assert!(summary.contains("note=gitignored"), "{summary}");

    let approval_id: ApprovalId =
        serde_json::from_value(requested.params["payload"]["approval_id"].clone())
            .expect("an approval id");
    respond_body(&fixture, &conn, approval_id, json!({"decision": "deny"}))
        .await
        .expect("the deny resolves the prompt");
    let _ = next_method(&mut fixture, "turn.finished").await;
}

#[tokio::test]
async fn confirm_baseline_refuses_when_the_switch_is_off() {
    let config = format!(
        "{}\n[permissions]\npolicy_baseline_reconfirm = false\n",
        support::method_fixture::pinned_config("m1")
    );
    let fixture = Fixture::with_config(Vec::new(), config);
    assert!(!fixture.runtime.permissions.policy_baseline_reconfirm());
    let error = fixture
        .runtime
        .permissions
        .confirm_baseline(&fixture.runtime.log)
        .expect_err("the switch is off");
    let error = error.into_error();
    assert_eq!(error.code, ErrorCode::Conflict_);
    assert!(
        error.message.contains("policy_baseline_reconfirm"),
        "{}",
        error.message
    );
}

#[tokio::test]
async fn the_baseline_confirm_handler_is_local_only() {
    let fixture = Fixture::new(Vec::new());
    let handler = rsia_daemon::BaselineConfirmHandler::new(std::sync::Arc::clone(&fixture.runtime));
    let error = handler
        .handle(json!({}), &RequestMeta::default(), &fixture.bare_conn())
        .await
        .expect_err("a remote connection cannot confirm the baseline");
    assert_eq!(error.code_enum(), ErrorCode::Forbidden);
    let local = RequestMeta {
        local_operator: true,
        ..RequestMeta::default()
    };
    let value = handler
        .handle(
            json!({}),
            &local,
            &fixture.bare_conn().with_local_operator(),
        )
        .await
        .expect("the local operator confirms");
    assert_eq!(value["generation"], 1, "{value}");
    assert!(
        value["files"].as_u64().is_some_and(|files| files >= 1),
        "{value}"
    );
}

fn git_available() -> bool {
    std::process::Command::new("git")
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}
