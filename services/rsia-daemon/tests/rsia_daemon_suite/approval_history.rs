#![allow(dead_code, unused_imports)]
//! End-to-end approval history acceptance (spec 45.8 §7).

#![cfg(unix)]

use crate::support;

use std::time::Duration;

use rsia_daemon::{ConnectionContext, Handler, RequestMeta};
use rsia_extension::{ToolCall, ToolId};
use rsia_protocol::{
    ApprovalId, ApprovalStatus, ErrorObject, MessageRole, Notification, PermissionMatcherView,
    SessionEvent, ToolCallId,
};
use rsia_testkit::ScriptedTurn;
use serde_json::{Value, json};
use support::method_fixture::{Fixture, user_message};
use support::turn_fixture::FailOn;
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

async fn recv_method(fixture: &mut Fixture, method: &str) -> Notification {
    recv_method_within(fixture, method, Duration::from_secs(120)).await
}

/// Waits for `method` within `limit` of (paused) test time.
///
/// Under `start_paused` the runtime jumps to the earliest pending timer, so a
/// limit that is too close to the approval timeouts it has to outlast fires
/// first; pass a generous limit when several approvals expire before the
/// awaited notification.
async fn recv_method_within(fixture: &mut Fixture, method: &str, limit: Duration) -> Notification {
    timeout(limit, async {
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
    .unwrap_or_else(|_| panic!("no {method} notification within {limit:?}"))
}

async fn respond(
    fixture: &Fixture,
    conn: &ConnectionContext,
    approval_id: ApprovalId,
    decision: &str,
) -> Result<Value, ErrorObject> {
    fixture
        .approval_respond_handler()
        .handle(
            json!({"approval_id": approval_id, "decision": decision}),
            &RequestMeta::default(),
            conn,
        )
        .await
}

fn approval_events(fixture: &Fixture) -> Vec<(ApprovalId, ApprovalStatus, Option<String>)> {
    fixture
        .events()
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::Approval {
                approval_id,
                status,
                reason,
                ..
            } => Some((approval_id, status, reason)),
            _ => None,
        })
        .collect()
}

fn tool_message_count(fixture: &Fixture) -> usize {
    fixture
        .events()
        .into_iter()
        .filter(|event| {
            matches!(
                &event.event,
                SessionEvent::Message(message) if message.role == MessageRole::Tool
            )
        })
        .count()
}

fn field<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    line.split_whitespace()
        .find_map(|part| part.strip_prefix(name))
}

fn log_text(fixture: &Fixture) -> String {
    fixture.runtime.log.flush();
    std::fs::read_to_string(fixture.runtime.log.path()).expect("the daemon log")
}

async fn start_read(fixture: &mut Fixture, conn: &ConnectionContext) -> ApprovalId {
    let (params, _) = user_message("read outside");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), conn)
        .await
        .expect("the turn starts");
    let requested = next_method(fixture, "approval.requested").await;
    serde_json::from_value(requested.params["payload"]["approval_id"].clone())
        .expect("an approval id")
}

/// One external read whose tempdir must outlive the fixture it feeds.
fn external_read_call() -> (tempfile::TempDir, ToolCall) {
    let outside = tempfile::Builder::new()
        .prefix("rsia-history-")
        .tempdir_in("/tmp")
        .expect("an external directory");
    let note = outside.path().join("note.txt");
    std::fs::write(&note, "top-secret-content\n").expect("the external file");
    let call = tool_call("fs_read", json!({ "path": note.display().to_string() }));
    (outside, call)
}

#[tokio::test]
async fn ac1_allow_pairs_pending_and_approved_and_shares_the_id_with_the_lines() {
    let (_outside, call) = external_read_call();
    let mut fixture = Fixture::new(tool_turn(call));
    let conn = accepting_conn(&fixture).await;
    let approval_id = start_read(&mut fixture, &conn).await;
    respond(&fixture, &conn, approval_id, "allow")
        .await
        .expect("the allow is accepted");
    let _ = next_method(&mut fixture, "turn.finished").await;

    let events = approval_events(&fixture);
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[0].0, approval_id);
    assert_eq!(events[0].1, ApprovalStatus::Pending);
    assert_eq!(events[1].0, approval_id);
    assert_eq!(events[1].1, ApprovalStatus::Approved);
    assert_eq!(events[1].2, None);

    let log = log_text(&fixture);
    let request = log
        .lines()
        .find(|line| line.contains("approval.audit event=request"))
        .unwrap_or_else(|| panic!("a request line: {log}"));
    let decided = log
        .lines()
        .find(|line| line.contains("approval.audit event=decided"))
        .unwrap_or_else(|| panic!("a decided line: {log}"));
    assert!(
        request.contains(&format!("approval={approval_id}")),
        "{request}"
    );
    assert!(
        decided.contains(&format!("approval={approval_id}")),
        "{decided}"
    );
    let key = field(decided, "key=").expect("a decided key");
    assert_eq!(key.len(), 64, "{decided}");
    assert!(key.chars().all(|c| c.is_ascii_hexdigit()), "{decided}");
    assert!(
        !log.contains("approval.audit event=allowed"),
        "a prompted allow has no allowed line: {log}"
    );
}

#[tokio::test]
async fn ac2_deny_writes_one_denied_event_and_a_decided_line_with_the_key() {
    let (_outside, call) = external_read_call();
    let mut fixture = Fixture::new(tool_turn(call));
    let conn = accepting_conn(&fixture).await;
    let approval_id = start_read(&mut fixture, &conn).await;
    respond(&fixture, &conn, approval_id, "deny")
        .await
        .expect("the deny is accepted");
    let _ = next_method(&mut fixture, "turn.finished").await;

    let events = approval_events(&fixture);
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[0].1, ApprovalStatus::Pending);
    assert_eq!(events[1].0, approval_id);
    assert_eq!(events[1].1, ApprovalStatus::Denied);
    assert_eq!(events[1].2.as_deref(), Some("denied"));

    let log = log_text(&fixture);
    let decided = log
        .lines()
        .find(|line| line.contains("approval.audit event=decided"))
        .unwrap_or_else(|| panic!("a decided line: {log}"));
    assert!(decided.contains("decision=deny"), "{decided}");
    assert!(
        decided.contains(&format!("approval={approval_id}")),
        "{decided}"
    );
    let key = field(decided, "key=").expect("a decided key");
    assert_eq!(key.len(), 64, "{decided}");
}

#[tokio::test]
async fn ac9_a_failed_history_append_does_not_block_the_approval() {
    let (_outside, call) = external_read_call();
    let mut fixture = Fixture::new_with_failing_store(tool_turn(call), FailOn::Approval);
    let conn = accepting_conn(&fixture).await;
    let approval_id = start_read(&mut fixture, &conn).await;
    respond(&fixture, &conn, approval_id, "allow")
        .await
        .expect("the allow is still accepted");
    let _ = next_method(&mut fixture, "turn.finished").await;

    assert!(approval_events(&fixture).is_empty(), "the appends failed");
    assert_eq!(tool_message_count(&fixture), 1, "the tool still ran");
    let log = log_text(&fixture);
    assert!(log.contains("approval.event_append_failed"), "{log}");
    assert!(log.contains("approval.audit event=request"), "{log}");
    assert!(log.contains("approval.audit event=decided"), "{log}");
}

#[tokio::test]
async fn ac10_the_events_carry_no_file_content() {
    let (_outside, call) = external_read_call();
    let mut fixture = Fixture::new(tool_turn(call));
    let conn = accepting_conn(&fixture).await;
    let approval_id = start_read(&mut fixture, &conn).await;
    respond(&fixture, &conn, approval_id, "allow")
        .await
        .expect("the allow is accepted");
    let _ = next_method(&mut fixture, "turn.finished").await;

    let approvals: Vec<SessionEvent> = fixture
        .events()
        .into_iter()
        .filter_map(|event| match event.event {
            event @ SessionEvent::Approval { .. } => Some(event),
            _ => None,
        })
        .collect();
    assert_eq!(approvals.len(), 2);
    let counters = serde_json::to_string(&approvals).expect("serialize approval events");
    assert!(!counters.contains("top-secret-content"), "{counters}");
    assert!(!counters.contains("note.txt"), "{counters}");
    for event in &approvals {
        let SessionEvent::Approval { key, .. } = event else {
            unreachable!("filtered to approvals");
        };
        let key = key.as_deref().expect("a keyed approval");
        assert_eq!(key.len(), 64, "a digest, not content");
        assert!(key.chars().all(|c| c.is_ascii_hexdigit()), "{key}");
    }

    let log = log_text(&fixture);
    let lines: Vec<&str> = log
        .lines()
        .filter(|line| {
            line.contains("approval.audit event=request")
                || line.contains("approval.audit event=decided")
        })
        .collect();
    assert_eq!(lines.len(), 2, "{log}");
    for line in lines {
        assert!(!line.contains("top-secret-content"), "{line}");
        assert!(!line.contains("note.txt"), "{line}");
    }
}

#[tokio::test(start_paused = true)]
async fn timeout_is_expired_not_denied() {
    let (_outside, call) = external_read_call();
    let mut fixture = Fixture::new(tool_turn(call));
    let conn = accepting_conn(&fixture).await;
    let (params, _) = user_message("read outside");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &conn)
        .await
        .expect("the turn starts");
    let requested = recv_method(&mut fixture, "approval.requested").await;
    let approval_id: ApprovalId =
        serde_json::from_value(requested.params["payload"]["approval_id"].clone())
            .expect("an approval id");

    let _ = recv_method(&mut fixture, "turn.finished").await;

    let events = approval_events(&fixture);
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[0].1, ApprovalStatus::Pending);
    assert_eq!(events[1].0, approval_id);
    assert_eq!(events[1].1, ApprovalStatus::Expired);
    assert_eq!(events[1].2.as_deref(), Some("timeout"));

    let log = log_text(&fixture);
    assert!(
        log.lines()
            .any(|line| line.contains("approval.audit event=expired")
                && line.contains(&format!("approval={approval_id}"))
                && line.contains("reason=timeout")),
        "{log}"
    );
    assert!(!log.contains("approval.audit event=denied"), "{log}");
}

#[tokio::test(start_paused = true)]
async fn a_repeated_unanswered_call_fast_fails_without_another_approval() {
    let (_outside, call) = external_read_call();
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::ToolCalls(vec![call.clone()]),
        ScriptedTurn::ToolCalls(vec![call.clone()]),
        ScriptedTurn::ToolCalls(vec![call]),
        text_turn(),
    ]);
    let conn = accepting_conn(&fixture).await;
    let (params, _) = user_message("read outside");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &conn)
        .await
        .expect("the turn starts");

    // Two 60s approval timeouts expire before the turn finishes, so the
    // paused-clock wait must outlast both of them.
    let _ = recv_method_within(&mut fixture, "turn.finished", Duration::from_secs(600)).await;

    let events = approval_events(&fixture);
    assert_eq!(events.len(), 4, "{events:?}");
    assert_eq!(events[0].1, ApprovalStatus::Pending);
    assert_eq!(events[1].1, ApprovalStatus::Expired);
    assert_eq!(events[2].1, ApprovalStatus::Pending);
    assert_eq!(events[3].1, ApprovalStatus::Expired);
    for (_, status, reason) in &events {
        if *status == ApprovalStatus::Expired {
            assert_eq!(reason.as_deref(), Some("timeout"));
        }
    }

    let log = log_text(&fixture);
    let requests = log
        .lines()
        .filter(|line| line.contains("approval.audit event=request"))
        .count();
    let expired = log
        .lines()
        .filter(|line| line.contains("approval.audit event=expired"))
        .count();
    assert_eq!(requests, 2, "the third call never prompts: {log}");
    assert_eq!(expired, 2, "{log}");
    assert!(!log.contains("approval.audit event=denied"), "{log}");

    let guard_lines: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("approval.repeat_guard "))
        .collect();
    assert_eq!(guard_lines.len(), 1, "{log}");
    let line = guard_lines[0];
    assert_eq!(field(line, "result="), Some("fast_fail"), "{line}");
    assert_eq!(field(line, "count="), Some("2"), "{line}");
    assert_eq!(field(line, "tool="), Some("fs.read"), "{line}");
    let session = fixture.session.to_string();
    assert_eq!(field(line, "session="), Some(session.as_str()), "{line}");
    assert!(
        field(line, "turn=").is_some_and(|turn| !turn.is_empty() && turn != "-"),
        "{line}"
    );
    let key = field(line, "key=").expect("a key digest");
    assert_eq!(key.len(), 16, "{line}");
    assert!(key.chars().all(|c| c.is_ascii_hexdigit()), "{line}");
    assert!(
        !line.contains("note.txt") && !line.contains("top-secret-content"),
        "the line is secret-free: {line}"
    );
}

fn approval_suggestions(fixture: &Fixture) -> Vec<(ApprovalStatus, Vec<PermissionMatcherView>)> {
    fixture
        .events()
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::Approval {
                status,
                suggestions,
                ..
            } => Some((status, suggestions)),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn a_client_allow_carries_the_offered_suggestion_on_the_approved_event() {
    let (outside, call) = external_read_call();
    let mut fixture = Fixture::new(tool_turn(call));
    let conn = accepting_conn(&fixture).await;
    let approval_id = start_read(&mut fixture, &conn).await;
    respond(&fixture, &conn, approval_id, "allow")
        .await
        .expect("the allow is accepted");
    let _ = next_method(&mut fixture, "turn.finished").await;

    let events = approval_suggestions(&fixture);
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[0].0, ApprovalStatus::Pending);
    assert!(events[0].1.is_empty(), "pending carries no suggestions");
    assert_eq!(events[1].0, ApprovalStatus::Approved);
    assert_eq!(events[1].1.len(), 1, "{events:?}");
    match &events[1].1[0] {
        PermissionMatcherView::Path { path, access } => {
            assert_eq!(access, &rsia_protocol::PathAccess::Read);
            assert_eq!(
                std::path::Path::new(path),
                outside.path().canonicalize().expect("the dir resolves")
            );
        }
        other => panic!("expected a read path suggestion, got {other:?}"),
    }
    let log = log_text(&fixture);
    let decided = log
        .lines()
        .find(|line| line.contains("approval.audit event=decided"))
        .expect("a decided line");
    assert!(!decided.contains("suggestion="), "{decided}");
}

#[tokio::test]
async fn a_client_deny_writes_no_suggestions() {
    let (_outside, call) = external_read_call();
    let mut fixture = Fixture::new(tool_turn(call));
    let conn = accepting_conn(&fixture).await;
    let approval_id = start_read(&mut fixture, &conn).await;
    respond(&fixture, &conn, approval_id, "deny")
        .await
        .expect("the deny is accepted");
    let _ = next_method(&mut fixture, "turn.finished").await;

    let events = approval_suggestions(&fixture);
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[1].0, ApprovalStatus::Denied);
    assert!(
        events[0].1.is_empty() && events[1].1.is_empty(),
        "{events:?}"
    );
}

struct FrozenClock;

impl rsia_core::tools::policy::PolicyClock for FrozenClock {
    fn now(&self) -> rsia_protocol::Timestamp {
        rsia_protocol::Timestamp::from_millis(1)
    }

    fn sleep_until(
        &self,
        _deadline: rsia_protocol::Timestamp,
    ) -> rsia_extension::SeamFuture<'_, ()> {
        Box::pin(std::future::pending::<()>())
    }
}

#[tokio::test]
async fn an_approval_without_rememberable_suggestions_stays_empty() {
    use std::sync::Arc;

    use rsia_core::tools::policy::{ApprovalOutcome, ApprovalRequest, ApprovalRequestMeta};
    use rsia_core::turn::AbortCell;
    use support::method_fixture::pending_request;

    let fixture = Fixture::new(vec![]);
    let conn = accepting_conn(&fixture).await;
    fixture
        .approvals
        .router()
        .register_approver(fixture.session, 1);
    let request = ApprovalRequest {
        meta: ApprovalRequestMeta::none(),
        ..pending_request(fixture.session, fixture.agent.clone())
    };
    let broker = Arc::clone(fixture.approvals.broker());
    let clock = Arc::new(FrozenClock);
    let abort = Arc::new(AbortCell::new());
    let wait = tokio::spawn(async move {
        broker
            .request(request, clock.as_ref(), abort.as_ref())
            .await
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
    respond(&fixture, &conn, approval_id, "allow")
        .await
        .expect("the allow is accepted");
    let outcome = timeout(Duration::from_secs(5), wait)
        .await
        .expect("the wait resolves")
        .expect("no panic");
    assert!(matches!(outcome.outcome(), ApprovalOutcome::Allowed { .. }));

    let events = approval_suggestions(&fixture);
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].0, ApprovalStatus::Approved);
    assert!(events[0].1.is_empty(), "{events:?}");
}
