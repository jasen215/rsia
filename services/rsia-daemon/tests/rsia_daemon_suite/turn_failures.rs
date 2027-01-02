#![allow(dead_code, unused_imports)]
//! Failure, cancel, and budget tails of one turn (spec 38 §5).
//!
//! Every test drives the real `run_turn` against a temp log and index, so the
//! assertions cover what a daemon writes and what a client sees, not an
//! in-memory imitation of either. A provider failure is never a `TurnError`:
//! it closes the turn with a `turn.end` that names the failure class.

use crate::support;

use std::sync::Arc;
use std::time::Duration;

use rsia_core::config::{Compat, ModelSpec, ProviderConfig, RetryPolicy, Timeouts};
use rsia_core::turn::{AbortCause, Meter};
use rsia_daemon::DaemonDiagnostics;
use rsia_daemon::turn::TurnError;
use rsia_extension::{FinishReason, ProviderError, ToolCall, Usage};
use rsia_protocol::{
    Budget, ContentBlock, ContextForm, ErrorCode, Event, EventKind, MessageRole,
    PROVIDER_RETRY_KIND, SessionEvent, SessionMessage, ToolCallId, TurnEndReason, TurnUsage,
};
use rsia_provider::OpenAiCompatibleProvider;
use rsia_provider::diagnostics::{
    DiagnosticEvent, DiagnosticOutcome, NoDiagnostics, ProviderDiagnostics,
};
use rsia_provider::transport::Transport;
use rsia_testkit::ScriptedTurn;
use rsia_testkit::sse::{ScriptedChunk, ScriptedResponse, ScriptedTransport};
use support::provider_fixture::{fast_retry, retry_payloads, scripted_config, success_sse};
use support::turn_fixture::{
    AdvancingClock, AppendObserver, CLOCK_MILLIS, CountingStore, FailOn, RecordingNotifier,
    StubProvider, TurnFixture, default_input,
};

/// A provider usage with the given token counts.
fn usage(input_tokens: u64, output_tokens: u64) -> Usage {
    let mut usage = Usage::default();
    usage.input_tokens = input_tokens;
    usage.output_tokens = output_tokens;
    usage
}

/// Records `used` as already consumed by this turn.
fn seed_usage(fixture: &TurnFixture, used: TurnUsage) {
    fixture.meter.record(fixture.build.context.turn_id(), &used);
}

/// A scripted text turn with no delay.
fn text(chunks: &[&str]) -> ScriptedTurn {
    ScriptedTurn::Text {
        chunks: chunks.iter().map(|chunk| (*chunk).to_owned()).collect(),
        delay: None,
    }
}

/// The concatenated `Text` blocks of one message.
fn text_of(message: &SessionMessage) -> String {
    message
        .content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect()
}

/// Every message on the log, in order.
fn messages(events: &[Event]) -> Vec<SessionMessage> {
    events
        .iter()
        .filter_map(|event| match &event.event {
            SessionEvent::Message(message) => Some(message.clone()),
            _ => None,
        })
        .collect()
}

/// The assistant messages on the log, in order.
fn assistant_messages(events: &[Event]) -> Vec<SessionMessage> {
    messages(events)
        .into_iter()
        .filter(|message| message.role == MessageRole::Assistant)
        .collect()
}

/// The `turn.end` event of the only turn on the log.
fn turn_end(events: &[Event]) -> &Event {
    events
        .iter()
        .find(|event| matches!(&event.event, SessionEvent::TurnEnd { .. }))
        .expect("the turn closed with turn.end")
}

/// The event kinds on the log, in order.
fn kinds(events: &[Event]) -> Vec<EventKind> {
    events.iter().map(|event| event.event.kind()).collect()
}

#[tokio::test]
async fn a_provider_error_before_text_writes_turn_end_with_no_message() {
    let recorder = Arc::new(RecordingNotifier::default());
    let fixture = TurnFixture::new(
        vec![ScriptedTurn::Error(ProviderError::ProviderTimeout)],
        "hello",
    )
    .with_retry(runtime_retry(0))
    .with_notifier(recorder.clone());

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("a provider failure still closes the turn");

    assert_eq!(outcome.reason, TurnEndReason::Failed);
    assert_eq!(outcome.error_code, Some(ErrorCode::ProviderTimeout));
    assert_eq!(outcome.output_message_id, None);
    assert!(
        assistant_messages(&fixture.events()).is_empty(),
        "no text arrived, so no assistant message is written"
    );
    assert!(recorder.completed().is_empty(), "no success notice");
    assert_eq!(fixture.turn_ends(), 1);

    let events = fixture.events();
    let end = turn_end(&events);
    let SessionEvent::TurnEnd {
        usage,
        output_message_id,
        ..
    } = &end.event
    else {
        unreachable!("turn.end is on the log");
    };
    assert_eq!(*output_message_id, None);
    assert_eq!(usage, &Some(outcome.usage.clone()));
}

#[tokio::test]
async fn an_error_after_text_keeps_a_partial_message() {
    let recorder = Arc::new(RecordingNotifier::default());
    let fixture = TurnFixture::new(
        vec![ScriptedTurn::TextThenError {
            chunks: vec!["par".into()],
            error: ProviderError::ProviderUnavailable,
        }],
        "hello",
    )
    .with_notifier(recorder.clone());

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn closes");

    assert_eq!(outcome.reason, TurnEndReason::Failed);
    assert_eq!(outcome.error_code, Some(ErrorCode::ProviderUnavailable));

    let assistants = assistant_messages(&fixture.events());
    assert_eq!(assistants.len(), 1);
    assert!(assistants[0].is_error);
    assert_eq!(assistants[0].source.producer, "kernel:interrupted");
    assert_eq!(text_of(&assistants[0]), "par");
    assert_eq!(outcome.output_message_id, Some(assistants[0].id));

    let events = fixture.events();
    let end = turn_end(&events);
    assert!(matches!(
        &end.event,
        SessionEvent::TurnEnd {
            output_message_id: Some(id),
            ..
        } if *id == assistants[0].id
    ));
    assert!(
        recorder.completed().is_empty(),
        "a failed turn sends no success notice"
    );
    assert_eq!(fixture.turn_ends(), 1);
}

#[tokio::test]
async fn cancelling_after_text_ends_cancelled_with_a_partial_message() {
    let recorder = Arc::new(RecordingNotifier::default());
    let fixture = TurnFixture::new(
        vec![ScriptedTurn::TextThenHang {
            chunks: vec!["par".into()],
        }],
        "hello",
    )
    .with_notifier(recorder.clone());

    let cancel = fixture.cancel.clone();
    let observed = Arc::clone(&recorder);
    let watcher = tokio::spawn(async move {
        loop {
            if !observed.deltas().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        cancel.cancel();
    });

    let outcome = tokio::time::timeout(
        Duration::from_secs(5),
        fixture.run(fixture.input_message_id),
    )
    .await
    .expect("the turn closes after cancellation")
    .expect("a cancelled turn is not an error");
    watcher.await.expect("the cancellation watcher ends");

    assert_eq!(outcome.reason, TurnEndReason::Cancelled);
    assert_eq!(outcome.error_code, None);
    let assistants = assistant_messages(&fixture.events());
    assert_eq!(assistants.len(), 1);
    assert!(assistants[0].is_error);
    assert_eq!(text_of(&assistants[0]), "par");
    assert_eq!(outcome.output_message_id, Some(assistants[0].id));
    assert!(
        recorder.completed().is_empty(),
        "a cancelled turn sends no success notice"
    );
    assert_eq!(fixture.turn_ends(), 1);
}

#[tokio::test]
async fn cancelling_before_text_writes_no_message() {
    let recorder = Arc::new(RecordingNotifier::default());
    let fixture =
        TurnFixture::new(vec![ScriptedTurn::Hang], "hello").with_notifier(recorder.clone());
    fixture.cancel.cancel();

    let outcome = tokio::time::timeout(
        Duration::from_secs(5),
        fixture.run(fixture.input_message_id),
    )
    .await
    .expect("the turn closes after cancellation")
    .expect("a cancelled turn is not an error");

    assert_eq!(outcome.reason, TurnEndReason::Cancelled);
    assert_eq!(outcome.error_code, None);
    assert_eq!(outcome.output_message_id, None);
    assert!(assistant_messages(&fixture.events()).is_empty());
    assert_eq!(fixture.turn_ends(), 1);
}

#[tokio::test]
async fn usage_over_the_limit_keeps_the_message_and_ends_budget_exceeded() {
    let mut input = default_input();
    input.budget_limits.tokens_out = 64;
    let recorder = Arc::new(RecordingNotifier::default());
    let fixture = TurnFixture::new_with_input(
        input,
        vec![ScriptedTurn::TextWithUsage {
            chunks: vec!["hi".into()],
            usage: usage(7, 65),
        }],
        "hello",
    )
    .with_notifier(recorder.clone());

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn closes");

    assert_eq!(outcome.reason, TurnEndReason::BudgetExceeded);
    assert_eq!(outcome.error_code, Some(ErrorCode::BudgetExceeded));
    assert_eq!(outcome.usage.budget.tokens_out, 65);

    let events = fixture.events();
    let assistants = assistant_messages(&events);
    assert_eq!(assistants.len(), 1, "the completed message is kept");
    assert!(!assistants[0].is_error);
    assert_eq!(outcome.output_message_id, Some(assistants[0].id));
    assert!(
        events
            .iter()
            .any(|event| event.event.kind() == EventKind::ContextBuilt),
        "context.built stays"
    );

    let end = turn_end(&events);
    let SessionEvent::TurnEnd {
        usage, error_code, ..
    } = &end.event
    else {
        unreachable!("turn.end is on the log");
    };
    assert_eq!(*error_code, Some(ErrorCode::BudgetExceeded));
    assert_eq!(
        usage.as_ref().map(|usage| usage.budget.tokens_out),
        Some(65)
    );
    assert!(
        recorder.completed().is_empty(),
        "an over-budget turn sends no success notice"
    );
    assert_eq!(fixture.turn_ends(), 1);
}

#[tokio::test]
async fn a_missing_usage_is_estimated_and_advances_the_budget() {
    let fixture = TurnFixture::new(vec![text(&["hi"])], "hello");
    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn completes");

    assert!(outcome.usage.estimated);
    assert!(outcome.usage.budget.tokens_out > 0);
    let meter = fixture.meter.usage(fixture.build.context.turn_id());
    assert_eq!(meter, outcome.usage);
}

#[tokio::test]
async fn a_zero_output_cap_skips_the_provider_and_context_build() {
    // A zero limit means "no limit", so the cap reaches zero only when the
    // meter already holds at least the explicit limit (p59).
    let mut input = default_input();
    input.budget_limits.tokens_out = 64;
    let fixture = TurnFixture::new_with_input(input, vec![text(&["hi"])], "hello");
    seed_usage(
        &fixture,
        TurnUsage {
            budget: Budget {
                tokens_out: 64,
                ..Budget::default()
            },
            cache_read_tokens: None,
            cache_write_tokens: None,
            reasoning_tokens: None,
            attempts: 0,
            estimated: false,
        },
    );

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn closes");

    assert_eq!(outcome.reason, TurnEndReason::BudgetExceeded);
    assert_eq!(outcome.error_code, Some(ErrorCode::BudgetExceeded));
    assert_eq!(outcome.output_message_id, None);
    let events = fixture.events();
    assert_eq!(
        kinds(&events),
        vec![EventKind::Message, EventKind::TurnStart, EventKind::TurnEnd]
    );
    assert!(fixture.provider.calls().is_empty());
}

#[tokio::test]
async fn a_zero_wall_clock_budget_ends_budget_exceeded_before_the_call() {
    // The remaining wall clock is zero when the meter has consumed the whole
    // explicit limit.
    let input = default_input();
    let fixture = TurnFixture::new_with_input(input, vec![text(&["hi"])], "hello");
    seed_usage(
        &fixture,
        TurnUsage {
            budget: Budget {
                wall_time_ms: 60_000,
                ..Budget::default()
            },
            cache_read_tokens: None,
            cache_write_tokens: None,
            reasoning_tokens: None,
            attempts: 0,
            estimated: false,
        },
    );

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn closes");

    assert_eq!(outcome.reason, TurnEndReason::BudgetExceeded);
    assert_eq!(outcome.error_code, Some(ErrorCode::BudgetExceeded));
    let events = fixture.events();
    assert_eq!(
        kinds(&events),
        vec![EventKind::Message, EventKind::TurnStart, EventKind::TurnEnd]
    );
    assert!(fixture.provider.calls().is_empty());
}

#[tokio::test]
async fn tool_calls_from_v1_are_a_failed_turn() {
    let recorder = Arc::new(RecordingNotifier::default());
    let fixture = TurnFixture::new(
        vec![ScriptedTurn::ToolCalls(vec![ToolCall::new(
            ToolCallId::new(),
            rsia_extension::ToolId::new("skill_manage").expect("a non-empty tool id"),
            serde_json::json!({}),
        )])],
        "hello",
    )
    .with_notifier(recorder.clone());

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn closes");

    assert_eq!(outcome.reason, TurnEndReason::Failed);
    assert_eq!(outcome.error_code, Some(ErrorCode::InternalError));
    let assistants = assistant_messages(&fixture.events());
    assert_eq!(assistants.len(), 1, "the provider message is persisted");
    assert!(
        assistants[0].is_error,
        "the persisted message marks the failure"
    );
    assert_eq!(outcome.output_message_id, Some(assistants[0].id));
    assert!(matches!(
        assistants[0].content.first(),
        Some(ContentBlock::ToolCall { .. })
    ));
    assert!(
        recorder.completed().is_empty(),
        "a failed turn sends no success notice"
    );
    assert_eq!(fixture.turn_ends(), 1);
}

#[tokio::test]
async fn a_reasoning_only_error_keeps_a_partial_reasoning_message() {
    let recorder = Arc::new(RecordingNotifier::default());
    let provider = Arc::new(StubProvider::reasoning_error(
        "thinking",
        ProviderError::ProviderUnavailable,
    ));
    let fixture = TurnFixture::new(vec![], "hello")
        .with_provider(provider)
        .with_notifier(recorder.clone());

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn closes");

    assert_eq!(outcome.reason, TurnEndReason::Failed);
    assert_eq!(outcome.error_code, Some(ErrorCode::ProviderUnavailable));
    let assistants = assistant_messages(&fixture.events());
    assert_eq!(assistants.len(), 1);
    assert!(assistants[0].is_error);
    assert_eq!(
        assistants[0].content,
        vec![ContentBlock::Reasoning {
            text: "thinking".into(),
            signature: None,
        }],
        "only the reasoning block is written"
    );
    assert_eq!(outcome.output_message_id, Some(assistants[0].id));
    assert!(recorder.completed().is_empty());
    assert_eq!(fixture.turn_ends(), 1);
}

#[tokio::test]
async fn every_turn_writes_one_turn_end_line() {
    let fixture = TurnFixture::new(vec![text(&["hi"])], "hello");
    let _ = fixture
        .run(fixture.input_message_id)
        .await
        .expect("turn closes");
    fixture.log.flush();
    let text = std::fs::read_to_string(fixture.log.path()).expect("log readable");
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("turn.end session="))
        .collect();
    assert_eq!(lines.len(), 1, "exactly one turn.end line: {text}");
    let line = lines[0];
    assert!(line.contains("reason=completed"), "{line}");
    assert!(line.contains("code=-"), "{line}");
    assert!(line.contains("continuations_length=0"), "{line}");
    assert!(line.contains("continuations_empty=0"), "{line}");
    assert!(line.contains("visible_chars=2"), "{line}");
}

#[tokio::test]
async fn terminal_notification_waits_for_the_durable_append() {
    let fixture = TurnFixture::new(vec![text(&["hi"])], "hello");
    let counting = Arc::new(CountingStore::new(Arc::clone(&fixture.store)));
    let store: Arc<dyn rsia_core::EventStore> = counting.clone();
    let observer = Arc::new(AppendObserver::new(Arc::clone(&counting)));
    let fixture = fixture
        .with_store(store)
        .with_notifier(observer.clone())
        .with_writer_announcer(observer.clone());

    fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn completes");

    let total = counting.appends();
    assert!(total >= 4, "the log grew through the assistant append");
    let seen = observer.seen();
    let completed = seen
        .iter()
        .find(|(kind, _)| *kind == "message.completed")
        .expect("message.completed was sent");
    let finished = seen
        .iter()
        .find(|(kind, _)| *kind == "turn.end")
        .expect("turn.end was announced");
    assert_eq!(
        completed.1, total,
        "message.completed follows every append, including the assistant one"
    );
    assert_eq!(finished.1, total, "turn.end is announced after its append");
    // `turn.end` is announced inside its own append; the live-only
    // `message.completed` follows it. Both observe the final append count, so
    // neither can precede the durable event it names.
    assert!(
        seen.iter().any(|(kind, _)| *kind == "message.completed"),
        "message.completed was sent"
    );
}

#[tokio::test]
async fn an_assistant_append_failure_sends_no_success_notice() {
    let recorder = Arc::new(RecordingNotifier::default());
    let fixture = TurnFixture::new(vec![text(&["hi"])], "hello").with_notifier(recorder.clone());
    let store = fixture.failing(FailOn::AssistantMessage);
    let fixture = fixture.with_store(store);

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("turn.end is still writable");
    assert_eq!(outcome.reason, TurnEndReason::Failed);
    assert_eq!(outcome.error_code, Some(ErrorCode::StorageFull));
    assert_eq!(outcome.output_message_id, None);
    assert!(assistant_messages(&fixture.events()).is_empty());
    assert!(recorder.completed().is_empty());
    assert_eq!(fixture.turn_ends(), 1);
}

#[tokio::test]
async fn a_turn_end_append_failure_returns_an_error_and_notifies_nothing() {
    let recorder = Arc::new(RecordingNotifier::default());
    let fixture = TurnFixture::new(vec![text(&["hi"])], "hello").with_notifier(recorder.clone());
    let store = fixture.failing(FailOn::AssistantMessageAndEnd);
    let fixture = fixture.with_store(store);

    let error = fixture
        .run(fixture.input_message_id)
        .await
        .expect_err("turn.end could not be written");
    assert!(matches!(error, TurnError::Storage(_)));
    assert!(
        !recorder
            .notices()
            .iter()
            .any(|notice| notice.kind() == "message.completed")
    );
}

#[tokio::test]
async fn a_build_failure_closes_with_only_turn_end() {
    // The turn-start build has no history and fits the default 128k window.
    // The first model call adds one user message larger than the effective
    // input budget, and the mandatory tail cannot be trimmed: the production
    // shape of a build failure after the turn has started.
    let oversized = "x".repeat(600_000);
    let fixture = TurnFixture::new(vec![text(&["hi"])], &oversized);

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("a build failure closes the turn");

    assert_eq!(outcome.reason, TurnEndReason::Failed);
    assert_eq!(
        outcome.error_code,
        Some(ErrorCode::ContextBudgetTooSmall),
        "the budget shortfall is named, not folded into internal_error"
    );
    assert_eq!(outcome.output_message_id, None);
    assert_eq!(
        kinds(&fixture.events()),
        vec![EventKind::Message, EventKind::TurnStart, EventKind::TurnEnd]
    );
    assert!(assistant_messages(&fixture.events()).is_empty());
    assert!(fixture.provider.calls().is_empty());
}

#[tokio::test]
async fn a_snapshot_append_failure_keeps_context_built_and_fails_the_turn() {
    let recorder = Arc::new(RecordingNotifier::default());
    let fixture = TurnFixture::new(vec![text(&["hi"])], "hello").with_notifier(recorder.clone());
    let store = fixture.failing(FailOn::SnapshotMessage);
    let fixture = fixture.with_store(store);

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn closes");

    assert_eq!(outcome.reason, TurnEndReason::Failed);
    assert_eq!(outcome.error_code, Some(ErrorCode::StorageFull));
    assert_eq!(outcome.output_message_id, None);
    let events = fixture.events();
    assert_eq!(
        kinds(&events),
        vec![
            EventKind::Message,
            EventKind::TurnStart,
            EventKind::ContextBuilt,
            EventKind::TurnEnd,
        ]
    );
    assert!(fixture.provider.calls().is_empty(), "no model call ran");
    assert!(assistant_messages(&events).is_empty());
    assert!(recorder.completed().is_empty());
    assert_eq!(fixture.turn_ends(), 1);

    let snapshots = messages(&events)
        .into_iter()
        .filter(|message| message.source.form == Some(ContextForm::Snapshot))
        .count();
    assert_eq!(snapshots, 0);
}

#[tokio::test]
async fn a_context_built_append_failure_closes_the_turn() {
    let fixture = TurnFixture::new(vec![text(&["hi"])], "hello");
    let store = fixture.failing(FailOn::ContextBuilt);
    let fixture = fixture.with_store(store);

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn closes");

    assert_eq!(outcome.reason, TurnEndReason::Failed);
    assert_eq!(outcome.error_code, Some(ErrorCode::StorageFull));
    assert_eq!(outcome.output_message_id, None);
    assert_eq!(
        kinds(&fixture.events()),
        vec![EventKind::Message, EventKind::TurnStart, EventKind::TurnEnd]
    );
    assert!(fixture.provider.calls().is_empty());
}

#[tokio::test]
async fn a_stream_mismatch_logs_a_diagnostic_but_stays_completed() {
    let recorder = Arc::new(RecordingNotifier::default());
    let provider = Arc::new(StubProvider::new("shown", "different", FinishReason::Stop));
    let fixture = TurnFixture::new(vec![], "hello")
        .with_provider(provider)
        .with_notifier(recorder.clone());

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("a mismatch never fails the turn");

    assert_eq!(outcome.reason, TurnEndReason::Completed);
    assert_eq!(outcome.error_code, None);

    fixture.log.flush();
    let log = std::fs::read_to_string(fixture.log.path()).expect("the daemon log is readable");
    assert!(
        log.contains("turn.stream_mismatch"),
        "the mismatch is logged: {log}"
    );

    let assistants = assistant_messages(&fixture.events());
    assert_eq!(assistants.len(), 1);
    assert_eq!(
        text_of(&assistants[0]),
        "different",
        "the completion body is the persisted message"
    );

    let deltas = recorder.deltas();
    let streamed: String = deltas.iter().map(|delta| delta.text.as_str()).collect();
    assert_eq!(streamed, "shown", "no extra delta is synthesized");
    assert_eq!(
        deltas.iter().map(|delta| delta.revision as usize).max(),
        Some(deltas.len().saturating_sub(1))
    );
    assert_eq!(
        deltas.iter().map(|delta| delta.text.len()).sum::<usize>(),
        "shown".len()
    );
}

#[tokio::test]
async fn a_budget_cause_closes_budget_exceeded_before_the_provider() {
    let recorder = Arc::new(RecordingNotifier::default());
    let fixture = TurnFixture::new(vec![text(&["hi"])], "hello").with_notifier(recorder.clone());
    fixture.abort.raise(AbortCause::BudgetExceeded);

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("a raised budget cause still closes the turn");

    assert_eq!(outcome.reason, TurnEndReason::BudgetExceeded);
    assert_eq!(outcome.error_code, Some(ErrorCode::BudgetExceeded));
    assert!(fixture.provider.calls().is_empty(), "no model call ran");
    let events = fixture.events();
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(&event.event, SessionEvent::TurnEnd { .. }))
            .count(),
        1,
        "exactly one turn.end is written"
    );
}

#[tokio::test]
async fn a_cancelled_turn_records_estimated_usage() {
    let recorder = Arc::new(RecordingNotifier::default());
    let fixture = TurnFixture::new(
        vec![ScriptedTurn::TextThenHang {
            chunks: vec!["par".into()],
        }],
        "hello",
    )
    .with_notifier(recorder.clone());

    let abort = fixture.abort.clone();
    let observed = Arc::clone(&recorder);
    let watcher = tokio::spawn(async move {
        loop {
            if !observed.deltas().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        abort.raise(AbortCause::UserCancel);
    });

    let outcome = tokio::time::timeout(
        Duration::from_secs(5),
        fixture.run(fixture.input_message_id),
    )
    .await
    .expect("the turn closes after cancellation")
    .expect("a cancelled turn is not an error");
    watcher.await.expect("the cancellation watcher ends");

    assert_eq!(outcome.reason, TurnEndReason::Cancelled);
    assert!(outcome.usage.estimated, "usage is estimated");
    assert!(
        outcome.usage.budget.tokens_out > 0,
        "output tokens are estimated from the visible text"
    );
    let assistants = assistant_messages(&fixture.events());
    assert_eq!(assistants.len(), 1);
    assert!(assistants[0].is_error);
    assert_eq!(outcome.output_message_id, Some(assistants[0].id));
}

#[tokio::test]
async fn a_cancel_racing_a_completion_leaves_exactly_one_last_turn_end() {
    let recorder = Arc::new(RecordingNotifier::default());
    let fixture = TurnFixture::new(
        vec![ScriptedTurn::Text {
            chunks: vec!["a".into(), "b".into(), "c".into()],
            delay: Some(Duration::from_millis(2)),
        }],
        "hello",
    )
    .with_notifier(recorder.clone());

    let abort = fixture.abort.clone();
    let observed = Arc::clone(&recorder);
    let watcher = tokio::spawn(async move {
        loop {
            if !observed.deltas().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        abort.raise(AbortCause::UserCancel);
    });

    let outcome = tokio::time::timeout(
        Duration::from_secs(5),
        fixture.run(fixture.input_message_id),
    )
    .await
    .expect("the turn closes")
    .expect("the turn closes");
    watcher.await.expect("the cancellation watcher ends");

    assert!(matches!(
        outcome.reason,
        TurnEndReason::Cancelled | TurnEndReason::Completed
    ));

    let events = fixture.events();
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(&event.event, SessionEvent::TurnEnd { .. }))
            .count(),
        1,
        "exactly one turn.end is written"
    );
    assert!(
        matches!(
            &events.last().expect("the log is non-empty").event,
            SessionEvent::TurnEnd { .. }
        ),
        "turn.end is the last event"
    );
}

#[tokio::test]
async fn tool_calls_over_the_limit_closes_before_the_provider() {
    let mut input = default_input();
    input.budget_limits.tool_calls = 2;
    let fixture = TurnFixture::new_with_input(input, vec![text(&["hi"])], "hello");
    seed_usage(
        &fixture,
        TurnUsage {
            budget: Budget {
                tool_calls: 2,
                ..Budget::default()
            },
            cache_read_tokens: None,
            cache_write_tokens: None,
            reasoning_tokens: None,
            attempts: 0,
            estimated: false,
        },
    );

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn closes");

    assert_eq!(outcome.reason, TurnEndReason::BudgetExceeded);
    assert_eq!(outcome.error_code, Some(ErrorCode::BudgetExceeded));
    assert!(fixture.provider.calls().is_empty(), "no provider call ran");
    let events = fixture.events();
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(&event.event, SessionEvent::TurnEnd { .. }))
            .count(),
        1,
        "exactly one turn.end is written"
    );
}

#[tokio::test]
async fn zero_tool_and_wall_limits_do_not_bound_the_turn() {
    let mut input = default_input();
    input.budget_limits = Budget::default();
    let fixture = TurnFixture::new_with_input(input, vec![text(&["hi"])], "hello");
    seed_usage(
        &fixture,
        TurnUsage {
            budget: Budget {
                tool_calls: u32::MAX,
                wall_time_ms: u64::MAX,
                ..Budget::default()
            },
            cache_read_tokens: None,
            cache_write_tokens: None,
            reasoning_tokens: None,
            attempts: 0,
            estimated: false,
        },
    );

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn completes");

    assert_eq!(outcome.reason, TurnEndReason::Completed);
    assert_eq!(fixture.provider.calls().len(), 1, "the provider is called");
}

#[tokio::test]
async fn wall_usage_over_the_limit_after_the_call_keeps_the_message() {
    let mut input = default_input();
    input.budget_limits.wall_time_ms = 5;
    let fixture = TurnFixture::new_with_input(input, vec![text(&["hi"])], "hello")
        .with_clock(Arc::new(AdvancingClock::new(CLOCK_MILLIS, 10)));

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn closes");

    assert_eq!(outcome.reason, TurnEndReason::BudgetExceeded);
    assert_eq!(outcome.error_code, Some(ErrorCode::BudgetExceeded));
    assert!(
        outcome.usage.budget.wall_time_ms >= 10,
        "the elapsed wall time is recorded: {}",
        outcome.usage.budget.wall_time_ms
    );
    let assistants = assistant_messages(&fixture.events());
    assert_eq!(assistants.len(), 1, "the completed message is kept");
    assert!(!assistants[0].is_error);
    assert_eq!(outcome.output_message_id, Some(assistants[0].id));
}

#[tokio::test]
async fn cancel_and_budget_together_close_budget_exceeded() {
    let mut input = default_input();
    input.budget_limits.tokens_out = 64;
    let fixture = TurnFixture::new_with_input(input, vec![text(&["hi"])], "hello");
    seed_usage(
        &fixture,
        TurnUsage {
            budget: Budget {
                tokens_out: 64,
                ..Budget::default()
            },
            cache_read_tokens: None,
            cache_write_tokens: None,
            reasoning_tokens: None,
            attempts: 0,
            estimated: false,
        },
    );
    fixture.abort.raise(AbortCause::UserCancel);

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn closes");

    // The budget checkpoint outranks a user cancellation (rank 1 > 0).
    assert_eq!(outcome.reason, TurnEndReason::BudgetExceeded);
    assert_eq!(outcome.error_code, Some(ErrorCode::BudgetExceeded));
}

#[tokio::test]
async fn a_failed_turn_writes_exactly_one_turn_end_line() {
    let fixture = TurnFixture::new(
        vec![ScriptedTurn::Error(ProviderError::StreamInterrupted)],
        "hello",
    )
    .with_retry(runtime_retry(0));

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn closes failed");
    fixture.log.flush();
    let log = std::fs::read_to_string(fixture.log.path()).expect("the daemon log reads");
    let lines: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("turn.end session="))
        .collect();
    assert_eq!(lines.len(), 1, "{log}");
    let line = lines[0];
    assert!(
        line.contains(&format!("session={}", fixture.session_id)),
        "{line}"
    );
    assert!(
        line.contains(&format!("turn={}", outcome.turn_id)),
        "{line}"
    );
    assert!(line.contains("reason=failed"), "{line}");
    assert!(line.contains("code=provider_stream_interrupted"), "{line}");
    for field in ["wall_ms=", "tool_calls=0", "out_tokens=0"] {
        assert!(line.contains(field), "{line}");
    }

    let events = fixture.events();
    let end_code = events.iter().find_map(|event| match &event.event {
        SessionEvent::TurnEnd { error_code, .. } => Some(*error_code),
        _ => None,
    });
    assert_eq!(end_code, Some(Some(ErrorCode::ProviderStreamInterrupted)));
}

#[tokio::test]
async fn a_completed_turn_writes_code_dash() {
    let fixture = TurnFixture::new(vec![text(&["hi"])], "hello");

    fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn completes");
    fixture.log.flush();
    let log = std::fs::read_to_string(fixture.log.path()).expect("the daemon log reads");
    let lines: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("turn.end session="))
        .collect();
    assert_eq!(lines.len(), 1, "{log}");
    assert!(lines[0].contains("reason=completed code=-"), "{log}");
}

#[tokio::test]
async fn a_real_adapter_stream_failure_reaches_turn_end_and_log() {
    let fixture = TurnFixture::new(Vec::new(), "hello");
    let diagnostics = Arc::new(DaemonDiagnostics::new(Arc::clone(&fixture.log)));
    let config = ProviderConfig {
        provider_id: "scripted".into(),
        kind: "openai_compatible".into(),
        base_url: "https://example.test/v1".into(),
        models: vec![ModelSpec {
            model: "scripted-model".into(),
            label: None,
            context_window: 4096,
            max_output_tokens: 512,
            capabilities: None,
            reasoning: None,
        }],
        secret_ref: None,
        oauth: None,
        native_compaction: None,
        compat: Compat::default(),
        timeouts: Timeouts::default(),
        retry: RetryPolicy::default(),
    };
    let transport = Arc::new(ScriptedTransport::new(vec![ScriptedResponse::sse(
        200,
        vec![ScriptedChunk::Bytes(
            b"data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n".to_vec(),
        )],
    )]));
    let provider = OpenAiCompatibleProvider::new(
        Arc::new(config),
        Arc::clone(&transport) as Arc<dyn Transport>,
        diagnostics,
    )
    .expect("the adapter builds");
    let fixture = fixture.with_provider(Arc::new(provider));

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn closes failed");
    assert_eq!(outcome.reason, TurnEndReason::Failed);
    assert_eq!(
        outcome.error_code,
        Some(ErrorCode::ProviderStreamInterrupted)
    );

    fixture.log.flush();
    let log = std::fs::read_to_string(fixture.log.path()).expect("the daemon log reads");
    assert!(
        log.contains(&format!(
            "provider id=scripted model=scripted-model turn={}",
            outcome.turn_id
        )),
        "{log}"
    );
    assert!(
        log.contains("outcome=failed code=provider_stream_interrupted"),
        "{log}"
    );
    assert!(
        log.contains(&format!(
            "turn.end session={} turn={} reason=failed code=provider_stream_interrupted",
            fixture.session_id, outcome.turn_id
        )),
        "{log}"
    );
}

#[tokio::test]
async fn a_failed_call_writes_the_retry_summary_before_turn_end() {
    let transport = Arc::new(ScriptedTransport::new(
        (0..4).map(|_| ScriptedResponse::json(500, "{}")).collect(),
    ));
    let provider = OpenAiCompatibleProvider::new(
        Arc::new(scripted_config()),
        Arc::clone(&transport) as Arc<dyn Transport>,
        Arc::new(NoDiagnostics),
    )
    .expect("the adapter builds")
    .with_retry_override(fast_retry());
    // This p220 test isolates the adapter's own exhausted retry summary.
    let fixture = TurnFixture::new(Vec::new(), "hello")
        .with_provider(Arc::new(provider))
        .with_retry(runtime_retry(0));

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn closes");
    assert_eq!(outcome.reason, TurnEndReason::Failed);

    let events = fixture.events();
    let summaries = retry_payloads(&events);
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].attempts, 3);
    let retry_seq = events
        .iter()
        .find(|event| {
            matches!(
                &event.event,
                SessionEvent::Custom { kind, .. } if kind == PROVIDER_RETRY_KIND
            )
        })
        .expect("the summary event")
        .seq;
    assert!(retry_seq < turn_end(&events).seq);
}

#[derive(Default)]
struct Probe {
    events: std::sync::Mutex<Vec<DiagnosticEvent>>,
}

impl ProviderDiagnostics for Probe {
    fn record(&self, event: DiagnosticEvent) {
        self.events.lock().expect("probe lock").push(event);
    }
}

impl Probe {
    fn failed(&self) -> usize {
        self.events
            .lock()
            .expect("probe lock")
            .iter()
            .filter(|event| matches!(event.outcome, DiagnosticOutcome::Failed { .. }))
            .count()
    }
}

#[tokio::test]
async fn cancelling_during_backoff_still_writes_the_summary() {
    let probe = Arc::new(Probe::default());
    let transport = Arc::new(ScriptedTransport::new(vec![ScriptedResponse::json(
        500, "{}",
    )]));
    let provider = OpenAiCompatibleProvider::new(
        Arc::new(scripted_config()),
        Arc::clone(&transport) as Arc<dyn Transport>,
        Arc::clone(&probe) as Arc<dyn ProviderDiagnostics>,
    )
    .expect("the adapter builds")
    .with_retry_override(RetryPolicy {
        base_delay_ms: 60_000,
        max_delay_ms: 60_000,
        jitter_ratio: 0.0,
        ..RetryPolicy::default()
    });
    // Cancellation is exercised inside Layer 1's backoff, not a second runtime layer.
    let fixture = TurnFixture::new(Vec::new(), "hello")
        .with_provider(Arc::new(provider))
        .with_retry(runtime_retry(0));

    let cancel = fixture.cancel.clone();
    let watched = Arc::clone(&probe);
    tokio::spawn(async move {
        while watched.failed() == 0 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        cancel.cancel();
    });

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn closes");
    assert_eq!(outcome.reason, TurnEndReason::Cancelled);
    let summaries = retry_payloads(&fixture.events());
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].attempts, 1);
}

#[tokio::test]
async fn a_retry_summary_append_failure_does_not_fail_the_turn() {
    let transport = Arc::new(ScriptedTransport::new(vec![
        ScriptedResponse::json(429, r#"{"error":{"message":"rate limit reached"}}"#),
        success_sse("hi"),
    ]));
    let provider = OpenAiCompatibleProvider::new(
        Arc::new(scripted_config()),
        Arc::clone(&transport) as Arc<dyn Transport>,
        Arc::new(NoDiagnostics),
    )
    .expect("the adapter builds")
    .with_retry_override(fast_retry());
    let fixture = TurnFixture::new(Vec::new(), "hello").with_provider(Arc::new(provider));
    let store = fixture.failing(FailOn::ProviderRetry);
    let fixture = fixture.with_store(store);

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn completes");
    assert_eq!(outcome.reason, TurnEndReason::Completed);
    assert!(retry_payloads(&fixture.events()).is_empty());

    fixture.log.flush();
    let log = std::fs::read_to_string(fixture.log.path()).expect("the daemon log reads");
    assert!(log.contains("provider.retry append failed"));
}

fn runtime_retry(max_retries: u32) -> RetryPolicy {
    RetryPolicy {
        max_retries,
        base_delay_ms: 1,
        max_delay_ms: 1,
        jitter_ratio: 0.0,
        ..RetryPolicy::default()
    }
}

async fn run_bounded(fixture: &TurnFixture) -> rsia_core::turn::TurnOutcome {
    tokio::time::timeout(
        Duration::from_secs(5),
        fixture.run(fixture.input_message_id),
    )
    .await
    .expect("the bounded turn must not hang")
    .expect("provider recovery is a turn outcome, not an engine error")
}

#[tokio::test]
async fn configured_turn_retry_defaults_and_zero_disable() {
    let fixture = TurnFixture::new(
        vec![
            ScriptedTurn::Error(ProviderError::ProviderUnavailable),
            text(&["done"]),
        ],
        "hello",
    );
    let provider = Arc::clone(&fixture.provider);
    let outcome = run_bounded(&fixture).await;
    assert_eq!(outcome.reason, TurnEndReason::Completed);
    assert_eq!(provider.calls().len(), 2);
    assert_eq!(outcome.usage.attempts, 2);

    let fixture = TurnFixture::new(
        vec![
            ScriptedTurn::Error(ProviderError::ProviderUnavailable),
            text(&["unused"]),
        ],
        "hello",
    )
    .with_retry(runtime_retry(0));
    let provider = Arc::clone(&fixture.provider);
    let outcome = run_bounded(&fixture).await;
    assert_eq!(outcome.reason, TurnEndReason::Failed);
    assert_eq!(outcome.error_code, Some(ErrorCode::ProviderUnavailable));
    assert_eq!(provider.calls().len(), 1);
    assert!(retry_payloads(&fixture.events()).is_empty());
}

#[tokio::test]
async fn transient_errors_recover_in_the_original_turn() {
    let errors = [
        ProviderError::StreamInterrupted,
        ProviderError::StreamError,
        ProviderError::ProviderTimeout,
        ProviderError::ProviderUnavailable,
        ProviderError::Classified {
            failure: rsia_extension::ProviderFailure::Connect,
            retry_after_ms: None,
        },
        ProviderError::Classified {
            failure: rsia_extension::ProviderFailure::RateLimited,
            retry_after_ms: Some(0),
        },
        ProviderError::Classified {
            failure: rsia_extension::ProviderFailure::ServerError,
            retry_after_ms: None,
        },
        ProviderError::Classified {
            failure: rsia_extension::ProviderFailure::Timeout,
            retry_after_ms: None,
        },
    ];
    for error in errors {
        let fixture = TurnFixture::new(
            vec![ScriptedTurn::Error(error.clone()), text(&["done"])],
            "hello",
        )
        .with_retry(runtime_retry(1));
        let provider = Arc::clone(&fixture.provider);
        let outcome = run_bounded(&fixture).await;
        assert_eq!(outcome.reason, TurnEndReason::Completed, "{error:?}");
        assert_eq!(provider.calls().len(), 2, "{error:?}");
        assert!(
            provider
                .calls()
                .iter()
                .all(|call| call.turn_id == Some(outcome.turn_id))
        );
        assert_eq!(retry_payloads(&fixture.events()).len(), 1);
        assert_eq!(fixture.turn_ends(), 1);
    }
}

#[tokio::test]
async fn visible_output_is_never_replayed_but_reasoning_is() {
    for chunks in [vec!["par".into()], vec![" \n".into()]] {
        let fixture = TurnFixture::new(
            vec![
                ScriptedTurn::TextThenError {
                    chunks,
                    error: ProviderError::StreamInterrupted,
                },
                text(&["unused"]),
            ],
            "hello",
        )
        .with_retry(runtime_retry(3));
        let provider = Arc::clone(&fixture.provider);
        let outcome = run_bounded(&fixture).await;
        assert_eq!(outcome.reason, TurnEndReason::Failed);
        assert_eq!(provider.calls().len(), 1);
        assert!(retry_payloads(&fixture.events()).is_empty());
        assert_eq!(assistant_messages(&fixture.events()).len(), 1);
    }
    let transport = Arc::new(ScriptedTransport::new(vec![
        ScriptedResponse::sse(200, vec![ScriptedChunk::Bytes(b"data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"why\"}}]}\n\ndata: {\"error\":{\"message\":\"upstream\"}}\n\n".to_vec())]),
        success_sse("done"),
    ]));
    let mut config = scripted_config();
    config.retry.stream_replays = 0;
    let provider = Arc::new(
        OpenAiCompatibleProvider::new(Arc::new(config), transport, Arc::new(NoDiagnostics))
            .unwrap(),
    );
    let fixture = TurnFixture::new(vec![], "hello")
        .with_provider(provider)
        .with_retry(runtime_retry(1));
    let outcome = run_bounded(&fixture).await;
    assert_eq!(outcome.reason, TurnEndReason::Completed);
    assert_eq!(assistant_messages(&fixture.events()).len(), 1);
    assert_eq!(text_of(&assistant_messages(&fixture.events())[0]), "done");
    assert_eq!(retry_payloads(&fixture.events()).len(), 1);
}

#[tokio::test]
async fn retry_after_zero_retries_and_an_excessive_hint_does_not() {
    let error = |retry_after_ms| ProviderError::Classified {
        failure: rsia_extension::ProviderFailure::RateLimited,
        retry_after_ms,
    };
    let mut policy = runtime_retry(1);
    policy.max_retry_after_ms = 10;
    let fixture = TurnFixture::new(
        vec![ScriptedTurn::Error(error(Some(0))), text(&["done"])],
        "hello",
    )
    .with_retry(policy.clone());
    assert_eq!(run_bounded(&fixture).await.reason, TurnEndReason::Completed);
    let fixture = TurnFixture::new(
        vec![ScriptedTurn::Error(error(Some(11))), text(&["unused"])],
        "hello",
    )
    .with_retry(policy);
    let provider = Arc::clone(&fixture.provider);
    let outcome = run_bounded(&fixture).await;
    assert_eq!(outcome.error_code, Some(ErrorCode::ProviderUnavailable));
    assert_eq!(provider.calls().len(), 1);
    assert!(retry_payloads(&fixture.events()).is_empty());
}

#[tokio::test]
async fn transient_retry_budget_exhausts_on_one_call() {
    let fixture = TurnFixture::new(
        (0..4)
            .map(|_| ScriptedTurn::Error(ProviderError::ProviderUnavailable))
            .collect(),
        "hello",
    )
    .with_retry(runtime_retry(3));
    let provider = Arc::clone(&fixture.provider);
    let outcome = run_bounded(&fixture).await;
    assert_eq!(outcome.error_code, Some(ErrorCode::ProviderUnavailable));
    assert_eq!(provider.calls().len(), 4);
    assert_eq!(retry_payloads(&fixture.events()).len(), 3);
    assert_eq!(
        retry_payloads(&fixture.events()).last().unwrap().attempts,
        3
    );
}

#[tokio::test]
async fn successful_rounds_reset_the_single_call_retry_counter() {
    let call = ScriptedTurn::ToolCalls(vec![ToolCall::new(
        ToolCallId::new(),
        rsia_extension::ToolId::new("fs_read").unwrap(),
        serde_json::json!({}),
    )]);
    let fixture = TurnFixture::new(
        vec![
            ScriptedTurn::Error(ProviderError::StreamInterrupted),
            call,
            ScriptedTurn::Error(ProviderError::StreamInterrupted),
            text(&["done"]),
        ],
        "hello",
    )
    .with_retry(runtime_retry(1));
    let spec = rsia_core::tools::builtin_tool_specs()
        .into_iter()
        .find(|spec| spec.id.as_str() == "fs.read")
        .expect("the builtin read spec exists");
    let tooling = Arc::new(rsia_testkit::harness::EchoToolExecutor::new(
        spec,
        false,
        fixture.session_id,
        fixture.build.context.turn_id(),
    ));
    let fixture = fixture.with_tool_executor(tooling);
    let provider = Arc::clone(&fixture.provider);
    assert_eq!(run_bounded(&fixture).await.reason, TurnEndReason::Completed);
    assert_eq!(provider.calls().len(), 4);
    assert_eq!(retry_payloads(&fixture.events()).len(), 2);
    assert!(
        retry_payloads(&fixture.events())
            .iter()
            .all(|payload| payload.attempts == 1)
    );
}

#[tokio::test]
async fn retries_advance_context_without_duplicate_snapshot() {
    let fixture = TurnFixture::new(
        vec![
            ScriptedTurn::Error(ProviderError::StreamInterrupted),
            ScriptedTurn::Error(ProviderError::ProviderTimeout),
            text(&["done"]),
        ],
        "hello",
    )
    .with_retry(runtime_retry(2));
    let provider = Arc::clone(&fixture.provider);
    assert_eq!(run_bounded(&fixture).await.reason, TurnEndReason::Completed);
    let events = fixture.events();
    let indexes = events
        .iter()
        .filter_map(|event| match &event.event {
            SessionEvent::ContextBuilt {
                model_call_index, ..
            } => Some(*model_call_index),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(indexes, vec![0, 1, 2]);
    assert_eq!(
        messages(&events)
            .iter()
            .filter(|message| message.source.form == Some(ContextForm::Snapshot))
            .count(),
        1
    );
    assert_eq!(
        provider.calls()[0]
            .messages
            .iter()
            .map(text_of)
            .collect::<Vec<_>>(),
        provider.calls()[2]
            .messages
            .iter()
            .map(text_of)
            .collect::<Vec<_>>()
    );
    assert_eq!(
        retry_payloads(&events)
            .iter()
            .map(|payload| payload.attempts)
            .collect::<Vec<_>>(),
        vec![1, 2]
    );
}

struct CancelAfterRetryAppend {
    inner: Arc<dyn rsia_core::EventStore>,
    abort: rsia_core::turn::AbortCell,
}

impl rsia_core::EventStore for CancelAfterRetryAppend {
    fn append(&self, event: Event) -> Result<u64, rsia_core::StorageError> {
        let retry = matches!(&event.event, SessionEvent::Custom { kind, .. } if kind == PROVIDER_RETRY_KIND);
        let seq = self.inner.append(event);
        if retry && seq.is_ok() {
            self.abort.raise(AbortCause::UserCancel);
        }
        seq
    }

    fn read_from(
        &self,
        session: rsia_protocol::SessionId,
        seq: u64,
        limit: usize,
    ) -> Result<Vec<Event>, rsia_core::StorageError> {
        self.inner.read_from(session, seq, limit)
    }
}

#[tokio::test]
async fn cancellation_during_runtime_backoff_prevents_the_next_call() {
    let mut policy = runtime_retry(1);
    policy.base_delay_ms = 10_000;
    policy.max_delay_ms = 10_000;
    let fixture = TurnFixture::new(
        vec![
            ScriptedTurn::Error(ProviderError::ProviderUnavailable),
            text(&["unused"]),
        ],
        "hello",
    )
    .with_retry(policy);
    let inner = Arc::clone(&fixture.store);
    let abort = fixture.abort.clone();
    let fixture = fixture.with_store(Arc::new(CancelAfterRetryAppend { inner, abort }));
    let provider = Arc::clone(&fixture.provider);
    let outcome = run_bounded(&fixture).await;
    assert_eq!(outcome.reason, TurnEndReason::Cancelled);
    assert_eq!(fixture.abort.cause(), Some(AbortCause::UserCancel));
    assert_eq!(outcome.error_code, None);
    assert_eq!(provider.calls().len(), 1);
    assert_eq!(retry_payloads(&fixture.events()).len(), 1);
}

#[tokio::test]
async fn terminal_errors_never_enter_runtime_retry() {
    for error in [
        ProviderError::Aborted,
        ProviderError::ProviderAuthError,
        ProviderError::ProviderCapability,
        ProviderError::DecodeError,
        ProviderError::OutputCap,
        ProviderError::InternalError,
        ProviderError::Classified {
            failure: rsia_extension::ProviderFailure::Auth,
            retry_after_ms: None,
        },
        ProviderError::Classified {
            failure: rsia_extension::ProviderFailure::QuotaExceeded,
            retry_after_ms: None,
        },
        ProviderError::Classified {
            failure: rsia_extension::ProviderFailure::Rejected,
            retry_after_ms: None,
        },
    ] {
        let fixture = TurnFixture::new(
            vec![ScriptedTurn::Error(error.clone()), text(&["unused"])],
            "hello",
        )
        .with_retry(runtime_retry(3));
        let provider = Arc::clone(&fixture.provider);
        let outcome = run_bounded(&fixture).await;
        let expected = if error == ProviderError::Aborted {
            TurnEndReason::Cancelled
        } else {
            TurnEndReason::Failed
        };
        assert_eq!(outcome.reason, expected, "{error:?}");
        assert_eq!(provider.calls().len(), 1, "{error:?}");
        assert!(retry_payloads(&fixture.events()).is_empty());
    }
}

struct DelayedProvider {
    inner: Arc<rsia_testkit::ScriptedProvider>,
}

impl rsia_extension::Provider for DelayedProvider {
    fn id(&self) -> rsia_extension::ProviderId {
        self.inner.id()
    }
    fn complete<'a>(
        &'a self,
        request: rsia_extension::CompletionRequest,
        sink: &'a dyn rsia_extension::DeltaSink,
        ctx: &'a rsia_extension::CallCtx<'_>,
    ) -> rsia_extension::SeamFuture<'a, Result<rsia_extension::Completion, ProviderError>> {
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(600)).await;
            self.inner.complete(request, sink, ctx).await
        })
    }
    fn meters_failed_attempts(&self) -> bool {
        self.inner.meters_failed_attempts()
    }
}

#[tokio::test]
async fn runtime_backoff_does_not_cross_turn_or_session_wall_limits() {
    for session_limit in [false, true] {
        let mut input = default_input();
        if !session_limit {
            input.budget_limits.wall_time_ms = 1_000;
        }
        let mut retry = runtime_retry(1);
        retry.base_delay_ms = 1_000;
        retry.max_delay_ms = 1_000;
        let fixture = TurnFixture::new_with_input(
            input,
            vec![
                ScriptedTurn::Error(ProviderError::Classified {
                    failure: rsia_extension::ProviderFailure::ServerError,
                    retry_after_ms: None,
                }),
                text(&["unused"]),
            ],
            "hello",
        )
        .with_retry(retry)
        .with_clock(Arc::new(AdvancingClock::new(CLOCK_MILLIS, 500)));
        let fixture = if session_limit {
            fixture.with_session_budget(Budget {
                wall_time_ms: 1_000,
                ..Budget::default()
            })
        } else {
            fixture
        };
        let provider = Arc::new(DelayedProvider {
            inner: Arc::clone(&fixture.provider),
        });
        let observed = provider.clone();
        let fixture = fixture.with_provider(provider);
        let outcome = run_bounded(&fixture).await;
        assert_eq!(
            outcome.reason,
            TurnEndReason::BudgetExceeded,
            "session_limit={session_limit}"
        );
        assert_eq!(observed.inner.calls().len(), 1);
        assert!(retry_payloads(&fixture.events()).is_empty());
    }
}

struct EstopAfterProviderFailure {
    inner: Arc<rsia_testkit::ScriptedProvider>,
    abort: rsia_core::turn::AbortCell,
}

impl rsia_extension::Provider for EstopAfterProviderFailure {
    fn id(&self) -> rsia_extension::ProviderId {
        self.inner.id()
    }

    fn complete<'a>(
        &'a self,
        request: rsia_extension::CompletionRequest,
        sink: &'a dyn rsia_extension::DeltaSink,
        ctx: &'a rsia_extension::CallCtx<'_>,
    ) -> rsia_extension::SeamFuture<'a, Result<rsia_extension::Completion, ProviderError>> {
        Box::pin(async move {
            let result = self.inner.complete(request, sink, ctx).await;
            if result.is_err() {
                self.abort.raise(AbortCause::Estop);
            }
            result
        })
    }

    fn meters_failed_attempts(&self) -> bool {
        self.inner.meters_failed_attempts()
    }
}

#[tokio::test]
async fn estop_wins_over_an_excessive_retry_after_hint() {
    let fixture = TurnFixture::new(
        vec![
            ScriptedTurn::Error(ProviderError::Classified {
                failure: rsia_extension::ProviderFailure::RateLimited,
                retry_after_ms: Some(120_000),
            }),
            text(&["unused"]),
        ],
        "hello",
    )
    .with_retry(runtime_retry(3));
    let provider = Arc::new(EstopAfterProviderFailure {
        inner: Arc::clone(&fixture.provider),
        abort: fixture.abort.clone(),
    });
    let provider_for_turn = Arc::clone(&provider);
    let fixture = fixture.with_provider(provider_for_turn);
    let outcome = run_bounded(&fixture).await;
    assert_eq!(outcome.reason, TurnEndReason::Cancelled);
    assert_eq!(fixture.abort.cause(), Some(AbortCause::Estop));
    assert_eq!(provider.inner.calls().len(), 1);
    assert!(retry_payloads(&fixture.events()).is_empty());
}

#[tokio::test]
async fn runtime_retry_append_failure_does_not_fail_the_turn() {
    let fixture = TurnFixture::new(
        vec![
            ScriptedTurn::Error(ProviderError::ProviderUnavailable),
            text(&["done"]),
        ],
        "hello",
    )
    .with_retry(runtime_retry(1));
    let store = fixture.failing(FailOn::ProviderRetry);
    let fixture = fixture.with_store(store);
    assert_eq!(run_bounded(&fixture).await.reason, TurnEndReason::Completed);
    assert!(retry_payloads(&fixture.events()).is_empty());
    fixture.log.flush();
    let log = std::fs::read_to_string(fixture.log.path()).unwrap();
    assert!(log.contains("provider.retry append failed"));
}

#[tokio::test]
async fn context_overflow_retry_does_not_spend_transient_retry_budget() {
    let mut fixture = TurnFixture::new(
        vec![
            text(&["earlier answer"]),
            text(&["second earlier answer"]),
            ScriptedTurn::Error(ProviderError::Classified {
                failure: rsia_extension::ProviderFailure::ServerError,
                retry_after_ms: None,
            }),
            ScriptedTurn::Error(ProviderError::ContextOverflow),
            ScriptedTurn::Error(ProviderError::Classified {
                failure: rsia_extension::ProviderFailure::ServerError,
                retry_after_ms: None,
            }),
            text(&["done"]),
        ],
        "hello",
    )
    // Two transient failures fit a budget of two. The overflow must not add a third.
    .with_retry(runtime_retry(2))
    .with_compaction_rule_only();
    assert_eq!(
        fixture
            .run(fixture.input_message_id)
            .await
            .expect("the seed turn closes")
            .reason,
        TurnEndReason::Completed
    );
    // A completed prior turn supplies substantive history for the real rule summary.
    fixture.input_message_id = fixture.advance(Vec::new(), "second prior request");
    assert_eq!(
        fixture
            .run(fixture.input_message_id)
            .await
            .expect("the second seed turn closes")
            .reason,
        TurnEndReason::Completed
    );
    fixture.input_message_id = fixture.advance(Vec::new(), "hello");
    let turn_context = fixture.build.context.id();
    let provider = Arc::clone(&fixture.provider);
    let outcome = run_bounded(&fixture).await;
    assert_eq!(outcome.reason, TurnEndReason::Completed);
    assert_eq!(
        provider
            .calls()
            .iter()
            .filter(|call| call.turn_id == Some(fixture.build.context.turn_id()))
            .count(),
        4
    );
    let events = fixture.events();
    let current_events = events
        .iter()
        .filter(|event| event.turn_context_id == Some(turn_context))
        .cloned()
        .collect::<Vec<_>>();
    let retries = retry_payloads(&current_events);
    assert_eq!(retries.len(), 2);
    assert_eq!(
        retries
            .iter()
            .map(|payload| payload.attempts)
            .collect::<Vec<_>>(),
        vec![1, 2]
    );
    assert_eq!(
        current_events
            .iter()
            .filter(|event| matches!(event.event, SessionEvent::Message(ref message) if message.source.producer == "kernel:snapshot"))
            .count(),
        1
    );
}
