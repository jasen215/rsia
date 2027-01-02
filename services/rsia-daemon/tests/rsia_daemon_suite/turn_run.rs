#![allow(dead_code, unused_imports)]
//! One turn from `turn.start` to `turn.end` (spec 38 §4).
//!
//! Every test drives the real `run_turn` against a temp log and index, so the
//! assertions cover what a daemon writes and what a client sees, not an
//! in-memory imitation of either.

use crate::support;

use std::sync::Arc;
use std::time::Duration;

use rsia_core::context::budget::HistoryEntry;
use rsia_core::context::model_limits::ModelLimits;
use rsia_core::context::turn_context::history_entries;
use rsia_core::context::{render_system, request_content_hash};
use rsia_core::surface::project;
use rsia_core::turn::{MAX_STREAM_OUTPUT_BYTES, Meter, SNAPSHOT_CLEAR_TEXT, output_cap};
use rsia_daemon::turn::TurnError;
use rsia_extension::{FinishReason, SnapshotInput, Usage};
use rsia_protocol::{
    Budget, ContentBlock, ContextForm, ErrorCode, Event, EventKind, MessageId, MessageRole,
    PROVIDER_RETRY_KIND, SessionEvent, SessionMessage, TurnEndReason, TurnUsage,
};
use rsia_provider::OpenAiCompatibleProvider;
use rsia_provider::diagnostics::NoDiagnostics;
use rsia_provider::transport::Transport;
use rsia_testkit::ScriptedTurn;
use rsia_testkit::sse::{ScriptedResponse, ScriptedTransport};
use support::provider_fixture::{fast_retry, retry_payloads, scripted_config, success_sse};
use support::turn_fixture::{
    CLOCK_MILLIS, DiscardingNotifier, FailOn, RecordingNotifier, StubProvider, TurnFixture,
    default_input,
};

/// A provider usage with the given token counts.
fn usage(input_tokens: u64, output_tokens: u64) -> Usage {
    let mut usage = Usage::default();
    usage.input_tokens = input_tokens;
    usage.output_tokens = output_tokens;
    usage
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

/// The snapshot messages on the log, in order.
fn snapshot_messages(events: &[Event]) -> Vec<SessionMessage> {
    messages(events)
        .into_iter()
        .filter(|message| message.source.form == Some(ContextForm::Snapshot))
        .collect()
}

#[tokio::test]
async fn a_stop_completion_persists_in_order_and_notifies_once() {
    let recorder = Arc::new(RecordingNotifier::default());
    let fixture =
        TurnFixture::new(vec![text(&["h", "i"])], "hello").with_notifier(recorder.clone());

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn completes");

    assert_eq!(outcome.reason, TurnEndReason::Completed);
    let events = fixture.events();
    let kinds: Vec<EventKind> = events.iter().map(|event| event.event.kind()).collect();
    // The first turn of a session has no effective snapshot, so it appends the
    // candidate before the assistant message (spec 38 rule 12).
    assert_eq!(
        kinds,
        vec![
            EventKind::Message,
            EventKind::TurnStart,
            EventKind::ContextBuilt,
            EventKind::Message,
            EventKind::Message,
            EventKind::TurnEnd,
        ]
    );
    let snapshot = &messages(&events)[1];
    assert_eq!(snapshot.source.form, Some(ContextForm::Snapshot));
    for (index, event) in events.iter().enumerate() {
        assert_eq!(event.seq, index as u64 + 1, "seqs are contiguous from one");
    }
    let assistants = assistant_messages(&events);
    assert_eq!(assistants.len(), 1);
    assert_eq!(text_of(&assistants[0]), "hi");
    assert_eq!(outcome.output_message_id, Some(assistants[0].id));

    let notices = recorder.notices();
    assert!(
        notices
            .iter()
            .any(|notice| notice.kind() == "message.delta"),
        "at least one delta was reported"
    );
    assert_eq!(
        notices.last().map(|notice| notice.kind()),
        Some("message.completed"),
        "message.completed is the last live-only enhancement"
    );
    assert_eq!(fixture.turn_ends(), 1, "turn.end is durable exactly once");
    for notice in &notices {
        if notice.kind() == "message.delta" {
            assert_eq!(notice.seq(), None, "a delta never carries a seq");
        }
    }
}

#[tokio::test]
async fn the_first_delta_message_id_is_the_persisted_assistant_id() {
    let recorder = Arc::new(RecordingNotifier::default());
    let fixture =
        TurnFixture::new(vec![text(&["h", "i"])], "hello").with_notifier(recorder.clone());

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn completes");
    let assistant_id = outcome.output_message_id.expect("a message was written");

    let events = fixture.events();
    let end = events
        .iter()
        .find_map(|event| match &event.event {
            SessionEvent::TurnEnd {
                output_message_id, ..
            } => Some(*output_message_id),
            _ => None,
        })
        .flatten();
    assert_eq!(end, Some(assistant_id));

    let deltas = recorder.deltas();
    assert!(!deltas.is_empty(), "the sink emitted at least one frame");
    let mut assembled = String::new();
    for (index, delta) in deltas.iter().enumerate() {
        assert_eq!(delta.message_id, assistant_id);
        assert_eq!(delta.revision, index as u32);
        assert_eq!(delta.offset, assembled.len() as u64);
        assembled.push_str(&delta.text);
    }
    assert_eq!(assembled, "hi");
}

#[tokio::test]
async fn an_empty_completion_does_not_persist_a_message() {
    let fixture = TurnFixture::new((0..4).map(|_| text(&[])).collect(), "hello");
    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn closes with its empty-completion code");

    let events = fixture.events();
    assert!(assistant_messages(&events).is_empty());
    assert_eq!(fixture.provider.calls().len(), 4);
    assert_eq!(outcome.reason, TurnEndReason::Failed);
    assert_eq!(
        outcome.error_code,
        Some(rsia_protocol::ErrorCode::ProviderEmptyCompletion)
    );
    let usage = events
        .iter()
        .find_map(|event| match &event.event {
            SessionEvent::TurnEnd { usage, .. } => usage.clone(),
            _ => None,
        })
        .expect("turn.end records usage");
    assert!(usage.estimated, "an unreported usage is estimated");
    assert_eq!(outcome.output_message_id, None);
}

#[tokio::test]
async fn usage_is_the_same_value_on_message_completed_and_turn_end() {
    let recorder = Arc::new(RecordingNotifier::default());
    let fixture = TurnFixture::new(
        vec![ScriptedTurn::TextWithUsage {
            chunks: vec!["hi".into()],
            usage: usage(7, 3),
        }],
        "hello",
    )
    .with_notifier(recorder.clone());

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn completes");

    assert_eq!(outcome.usage.budget.tokens_in, 7);
    assert_eq!(outcome.usage.budget.tokens_out, 3);
    assert!(!outcome.usage.estimated);

    let completed = recorder.completed();
    assert_eq!(completed.len(), 1);
    assert_eq!(fixture.turn_ends(), 1);
    let finished_usage = fixture
        .events()
        .into_iter()
        .find_map(|event| match event.event {
            SessionEvent::TurnEnd { usage, .. } => usage,
            _ => None,
        });
    assert_eq!(
        completed[0].usage,
        finished_usage.expect("turn.end carries usage")
    );
    assert_eq!(completed[0].usage, outcome.usage);
    assert!(
        completed[0].context_tokens.is_some_and(|tokens| tokens > 0),
        "the final message reports the latest prompt estimate"
    );

    let events = fixture.events();
    let end_usage = events
        .iter()
        .find_map(|event| match &event.event {
            SessionEvent::TurnEnd { usage, .. } => usage.clone(),
            _ => None,
        })
        .expect("turn.end records usage");
    assert_eq!(end_usage, completed[0].usage);
}

#[tokio::test]
async fn the_request_has_system_first_no_system_field_and_a_frozen_tool_table() {
    let fixture = TurnFixture::new(vec![text(&["hi"])], "hello");
    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn completes");

    let calls = fixture.provider.calls();
    assert_eq!(calls.len(), 1);
    let call = &calls[0];
    assert_eq!(call.first_role, Some(MessageRole::System));
    // One leading System message, the outbound history (the user message), and
    // the candidate snapshot the turn appended: no separate `system` field.
    assert_eq!(call.message_count, 3);
    let tool_ids: Vec<&str> = fixture
        .build
        .frozen
        .tools
        .iter()
        .map(|tool| tool.id.as_str())
        .collect();
    assert_eq!(call.tool_ids, tool_ids);
    assert_eq!(call.message_id, outcome.output_message_id);
    assert_eq!(
        call.max_output_tokens,
        output_cap(4_096, 0, 4_096),
        "the cap is the frozen turn limit"
    );
}

#[tokio::test]
async fn content_hash_matches_the_parts_actually_sent() {
    let fixture = TurnFixture::new(vec![text(&["hi"])], "hello");
    fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn completes");

    let events = fixture.events();
    let context_hash = events
        .iter()
        .find_map(|event| match &event.event {
            SessionEvent::ContextBuilt {
                model_call_index,
                context_hash,
                ..
            } if *model_call_index == 0 => Some(context_hash.clone()),
            _ => None,
        })
        .expect("context.built was appended");

    let user = messages(&events)
        .into_iter()
        .find(|message| message.role == MessageRole::User)
        .expect("the user message is on the log");
    let user_seq = events
        .iter()
        .find(
            |event| matches!(&event.event, SessionEvent::Message(message) if message.id == user.id),
        )
        .expect("the user message has a seq")
        .seq;
    let surface = project(&events).expect("the log projects");
    let history: Vec<HistoryEntry> = history_entries(&events, &surface)
        .expect("history resolves")
        .into_iter()
        .filter(|entry| entry.seq == user_seq)
        .collect();
    assert_eq!(history.len(), 1, "the request carried one history message");

    let candidates = fixture
        .build
        .render_candidates()
        .expect("the candidates render");
    let candidate = candidates.snapshot.clone();
    let cap = output_cap(4_096, 0, 4_096);
    let rebuilt = fixture
        .build
        .build_model_call(
            candidates,
            &history,
            SnapshotInput::Candidate {
                text: candidate.clone(),
                message_id: MessageId::new(),
            },
            u32::try_from(cap).expect("the cap fits"),
            fixture.build.built.truncated_total,
        )
        .expect("the request rebuilds");

    assert_eq!(rebuilt.content_hash, context_hash);
    let call = &fixture.provider.calls()[0];
    assert_eq!(
        call.messages.len(),
        1 + rebuilt.outbound_history.len() + 1,
        "the provider saw exactly the hashed parts"
    );
    assert_eq!(call.message_count, call.messages.len());

    // The actual request bytes: System first, then the budgeted outbound
    // history, then the snapshot message the turn appended.
    let sent_system = &call.messages[0];
    assert_eq!(sent_system.role, MessageRole::System);
    let sent_system_text = text_of(sent_system);
    assert_eq!(sent_system_text, render_system(&rebuilt.segments));

    let snapshots = snapshot_messages(&events);
    assert_eq!(snapshots.len(), 1, "the first turn appended one snapshot");
    let mut expected = rebuilt.outbound_history.clone();
    expected.push(snapshots[0].clone());
    assert_eq!(&call.messages[1..], expected.as_slice());

    assert_eq!(
        request_content_hash(
            &sent_system_text,
            None,
            &rebuilt.outbound_history,
            Some(&candidate),
            &fixture.build.frozen.tools,
        ),
        context_hash,
        "the hash covers the parts actually sent"
    );
}

#[tokio::test]
async fn a_completed_turn_updates_the_session_row() {
    let fixture = TurnFixture::new(vec![text(&["hi"])], "hello");
    fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn completes");

    let events = fixture.events();
    let (seq, created_at) = events
        .iter()
        .find_map(|event| match &event.event {
            SessionEvent::TurnEnd { .. } => Some((event.seq, event.created_at)),
            _ => None,
        })
        .expect("turn.end is on the log");

    let (last_seq, last_active): (i64, i64) = fixture
        .index
        .with_connection(|conn| {
            conn.query_row(
                "SELECT last_seq, last_active_at FROM sessions WHERE id = ?1",
                [fixture.session_id.to_string()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
        })
        .expect("the sessions row is readable");
    assert_eq!(u64::try_from(last_seq).expect("non-negative"), seq);
    assert_eq!(last_active, created_at.as_millis());
    assert_eq!(created_at.as_millis(), CLOCK_MILLIS);
}

#[tokio::test]
async fn a_closed_notifier_does_not_cancel_the_turn() {
    let fixture =
        TurnFixture::new(vec![text(&["hi"])], "hello").with_notifier(Arc::new(DiscardingNotifier));

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("a dropped notice never fails the turn");
    assert_eq!(outcome.reason, TurnEndReason::Completed);
    let assistants = assistant_messages(&fixture.events());
    assert_eq!(assistants.len(), 1);
    assert_eq!(text_of(&assistants[0]), "hi");
}

#[tokio::test]
async fn snapshot_content_is_appended_once_and_then_stays_stable() {
    let mut fixture = TurnFixture::new(vec![text(&["one"]), text(&["two"])], "hello");

    let first = fixture.input_message_id;
    fixture.run(first).await.expect("the first turn completes");
    let after_first = snapshot_messages(&fixture.events());
    assert_eq!(after_first.len(), 1, "the first turn appends one snapshot");
    assert_ne!(text_of(&after_first[0]), SNAPSHOT_CLEAR_TEXT);

    let second = fixture.advance(vec!["/work (rw, primary)".into()], "");
    fixture
        .run(second)
        .await
        .expect("the second turn completes");
    let after_second = snapshot_messages(&fixture.events());
    assert_eq!(
        after_second.len(),
        1,
        "an unchanged candidate appends nothing"
    );
    assert_eq!(after_second[0].id, after_first[0].id);
}

#[tokio::test]
async fn a_cleared_snapshot_does_not_repeat() {
    let mut fixture = TurnFixture::new(
        vec![
            text(&["one"]),
            text(&["two"]),
            text(&["three"]),
            text(&["four"]),
        ],
        "hello",
    );

    let first = fixture.input_message_id;
    fixture.run(first).await.expect("the first turn completes");
    assert_eq!(snapshot_messages(&fixture.events()).len(), 1);

    let second = fixture.advance_without_snapshot("");
    fixture
        .run(second)
        .await
        .expect("the clearing turn completes");
    let snapshots = snapshot_messages(&fixture.events());
    assert_eq!(snapshots.len(), 2, "the clear marker is appended once");
    assert_eq!(text_of(&snapshots[1]), SNAPSHOT_CLEAR_TEXT);

    let third = fixture.advance_without_snapshot("");
    fixture
        .run(third)
        .await
        .expect("the still-empty turn completes");
    assert_eq!(
        snapshot_messages(&fixture.events()).len(),
        2,
        "an empty candidate after a clear marker appends nothing"
    );

    let fourth = fixture.advance(vec!["/work (rw, primary)".into()], "");
    fixture
        .run(fourth)
        .await
        .expect("the refilling turn completes");
    let snapshots = snapshot_messages(&fixture.events());
    assert_eq!(snapshots.len(), 3, "a non-empty candidate appends again");
    assert_ne!(text_of(&snapshots[2]), SNAPSHOT_CLEAR_TEXT);
    assert_eq!(
        snapshots
            .iter()
            .filter(|message| text_of(message) == SNAPSHOT_CLEAR_TEXT)
            .count(),
        1,
        "exactly one clear marker exists"
    );
}

#[tokio::test]
async fn a_second_run_on_the_same_turn_is_a_precondition_failure() {
    let fixture = TurnFixture::new(vec![text(&["hi"])], "hello");
    fixture
        .run(fixture.input_message_id)
        .await
        .expect("the first run completes");
    let before = fixture.events();

    let error = fixture
        .run(fixture.input_message_id)
        .await
        .expect_err("the turn already ended");
    assert!(matches!(error, TurnError::Precondition(_)));

    let after = fixture.events();
    assert_eq!(after, before, "a failed precondition writes nothing");
}

#[tokio::test]
async fn a_failed_snapshot_append_closes_the_turn() {
    let recorder = Arc::new(RecordingNotifier::default());
    let fixture = TurnFixture::new(vec![text(&["hi"])], "hello").with_notifier(recorder.clone());
    let store = fixture.failing(FailOn::SnapshotMessage);
    let fixture = fixture.with_store(store);

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("a failed append still closes the turn");
    assert_eq!(outcome.reason, TurnEndReason::Failed);
    assert_eq!(outcome.error_code, Some(ErrorCode::StorageFull));
    assert_eq!(outcome.output_message_id, None);

    let events = fixture.events();
    let kinds: Vec<EventKind> = events.iter().map(|event| event.event.kind()).collect();
    assert_eq!(
        kinds,
        vec![
            EventKind::Message,
            EventKind::TurnStart,
            EventKind::ContextBuilt,
            EventKind::TurnEnd,
        ],
        "context.built stays; no snapshot and no assistant message"
    );
    assert!(assistant_messages(&events).is_empty());
    assert!(fixture.provider.calls().is_empty(), "no model call ran");
    assert!(recorder.completed().is_empty());
    assert_eq!(fixture.turn_ends(), 1);
}

#[tokio::test]
async fn a_failed_assistant_append_still_writes_turn_end() {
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

    let events = fixture.events();
    assert!(assistant_messages(&events).is_empty());
    assert!(events.iter().any(|event| matches!(
        &event.event,
        SessionEvent::TurnEnd {
            error_code: Some(ErrorCode::StorageFull),
            ..
        }
    )));
    assert!(recorder.completed().is_empty());
    assert_eq!(fixture.turn_ends(), 1);
}

#[tokio::test]
async fn a_failed_turn_end_append_returns_a_storage_error() {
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
        fixture.turn_ends() == 0,
        "no terminal notice without a durable turn.end"
    );
}

#[tokio::test]
async fn an_aborted_stream_cancels_and_persists_an_interrupted_message() {
    let fixture = TurnFixture::new(
        vec![ScriptedTurn::TextThenError {
            chunks: vec!["partial".into()],
            error: rsia_extension::ProviderError::Aborted,
        }],
        "hello",
    );

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn closes");
    // `ProviderError::Aborted` means the consumer cancelled the call, so the
    // turn closes as `cancelled` with no error code (spec 38 §5).
    assert_eq!(outcome.reason, TurnEndReason::Cancelled);
    assert_eq!(outcome.error_code, None);

    let assistants = assistant_messages(&fixture.events());
    assert_eq!(assistants.len(), 1);
    assert!(assistants[0].is_error);
    assert_eq!(assistants[0].source.producer, "kernel:interrupted");
    assert_eq!(text_of(&assistants[0]), "partial");
}

#[tokio::test]
async fn a_truncated_stream_closes_as_failed() {
    let recorder = Arc::new(RecordingNotifier::default());
    let chunk = "x".repeat(MAX_STREAM_OUTPUT_BYTES + 1);
    let fixture =
        TurnFixture::new(vec![text(&[chunk.as_str()])], "hello").with_notifier(recorder.clone());

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn closes");
    assert_eq!(outcome.reason, TurnEndReason::Failed);
    assert_eq!(outcome.error_code, Some(ErrorCode::InternalError));
    assert!(recorder.completed().is_empty(), "no success notice");
    assert_eq!(fixture.turn_ends(), 1);

    let assistants = assistant_messages(&fixture.events());
    assert_eq!(assistants.len(), 1);
    assert!(assistants[0].is_error);
    assert_eq!(
        text_of(&assistants[0]).len(),
        MAX_STREAM_OUTPUT_BYTES,
        "the durable message stops at the ceiling"
    );
}

#[tokio::test]
async fn an_exhausted_budget_closes_before_the_provider() {
    // An explicit limit at or below what the meter already holds is the only
    // way to a zero cap: a zero limit means "no limit" (p59).
    for (tokens_out, wall_time_ms, used_tokens, used_wall) in [
        (64_u64, 60_000_u64, 64_u64, 0_u64),
        (4_096, 60_000, 0, 60_000),
    ] {
        let mut input = default_input();
        input.budget_limits.tokens_out = tokens_out;
        input.budget_limits.wall_time_ms = wall_time_ms;
        let fixture = TurnFixture::new_with_input(input, vec![text(&["hi"])], "hello");
        let turn_id = fixture.build.context.turn_id();
        fixture.meter.record(
            turn_id,
            &TurnUsage {
                budget: Budget {
                    tokens_out: used_tokens,
                    wall_time_ms: used_wall,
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
        let kinds: Vec<EventKind> = events.iter().map(|event| event.event.kind()).collect();
        assert_eq!(
            kinds,
            vec![EventKind::Message, EventKind::TurnStart, EventKind::TurnEnd],
            "no context.built and no provider call"
        );
        let usage = events
            .iter()
            .find_map(|event| match &event.event {
                SessionEvent::TurnEnd { usage, .. } => usage.clone(),
                _ => None,
            })
            .expect("turn.end carries the pre-seeded usage");
        assert_eq!(usage.budget.tokens_out, used_tokens);
        assert_eq!(usage.budget.wall_time_ms, used_wall);
        assert!(fixture.provider.calls().is_empty());
    }
}

#[tokio::test]
async fn a_default_zero_budget_means_no_limit_and_calls_the_provider() {
    // An all-zero `Budget` means "no turn-level limit", so the call rides on
    // the model's own output cap. (Daemon config resolution separately supplies
    // a 2h default wall clock; this test drives the kernel directly.)
    for (model_max, expected) in [(4_096_u32, 4_096_u64), (65_536, 65_536)] {
        let mut input = default_input();
        input.budget_limits = Budget::default();
        let window = input.model_limits.context_window;
        input.model_limits = ModelLimits::from_config(window, model_max);
        let fixture = TurnFixture::new_with_input(input, vec![text(&["hi"])], "hello");

        let outcome = fixture
            .run(fixture.input_message_id)
            .await
            .expect("the turn completes");
        assert_eq!(outcome.reason, TurnEndReason::Completed);
        assert_eq!(outcome.error_code, None);

        let calls = fixture.provider.calls();
        assert_eq!(calls.len(), 1, "the provider is called");
        assert_eq!(
            calls[0].max_output_tokens, expected,
            "the cap is the model's own limit"
        );
    }
}

#[tokio::test]
async fn a_zero_output_limit_with_a_seeded_meter_still_uses_the_model_cap() {
    let mut input = default_input();
    input.budget_limits = Budget::default();
    let window = input.model_limits.context_window;
    input.model_limits = ModelLimits::from_config(window, 65_536);
    let fixture = TurnFixture::new_with_input(input, vec![text(&["hi"])], "hello");
    let turn_id = fixture.build.context.turn_id();
    fixture.meter.record(
        turn_id,
        &TurnUsage {
            budget: Budget {
                tokens_out: 10_000,
                wall_time_ms: 5_000,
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
    let calls = fixture.provider.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0].max_output_tokens, 65_536,
        "consumed tokens never shrink a limit that does not exist"
    );
}

#[tokio::test]
async fn context_built_reports_the_frozen_model_output_cap() {
    // No turn-level output limit, so the model cap is the one effective value
    // on the wire and in the diagnostic.
    let fixture = TurnFixture::new(vec![text(&["hi"])], "hello")
        .with_model_output_cap(65_536)
        .with_turn_budget(0);

    fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn completes");

    let events = fixture.events();
    let reservation = events.iter().find_map(|event| match &event.event {
        SessionEvent::ContextBuilt {
            model_call_index,
            model_output_reservation,
            ..
        } if *model_call_index == 0 => *model_output_reservation,
        _ => None,
    });
    assert_eq!(reservation, Some(65_536));
    assert_eq!(fixture.provider.calls()[0].max_output_tokens, 65_536);
}

#[tokio::test]
async fn a_tool_call_completion_records_the_provider_usage() {
    let provider =
        Arc::new(StubProvider::new("", "", FinishReason::ToolCalls).with_usage(usage(11, 5)));
    let fixture = TurnFixture::new(Vec::new(), "hello").with_provider(provider);

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn closes");

    // v1 sends no tools, so the completion is a contract violation; the usage
    // the provider reported is still the truthful record.
    assert_eq!(outcome.reason, TurnEndReason::Failed);
    assert_eq!(outcome.error_code, Some(ErrorCode::InternalError));
    assert_eq!(outcome.usage.budget.tokens_in, 11);
    assert_eq!(outcome.usage.budget.tokens_out, 5);
    assert!(!outcome.usage.estimated);

    let events = fixture.events();
    let end_usage = events
        .iter()
        .find_map(|event| match &event.event {
            SessionEvent::TurnEnd { usage, .. } => usage.clone(),
            _ => None,
        })
        .expect("turn.end records usage");
    assert_eq!(end_usage.budget.tokens_in, 11);
    assert_eq!(end_usage.budget.tokens_out, 5);
}

#[tokio::test]
async fn the_timer_flushes_frames_before_the_message_completes() {
    let recorder = Arc::new(RecordingNotifier::default());
    let chunks: Vec<String> = (0..5).map(|_| "a".repeat(1024)).collect();
    let fixture = TurnFixture::new(
        vec![ScriptedTurn::Text {
            chunks,
            delay: Some(Duration::from_millis(60)),
        }],
        "hello",
    )
    .with_notifier(recorder.clone());

    fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn completes");

    let notices = recorder.notices();
    let first_delta = notices
        .iter()
        .position(|notice| notice.kind() == "message.delta")
        .expect("a delta was reported");
    let completed = notices
        .iter()
        .position(|notice| notice.kind() == "message.completed")
        .expect("message.completed was reported");
    assert!(
        first_delta < completed,
        "the first delta precedes the terminal notice"
    );

    let deltas = recorder.deltas();
    assert!(!deltas.is_empty());
    assert!(
        deltas.len() <= 5,
        "the timer never emits more frames than pushes"
    );
    let mut assembled = String::new();
    for (index, delta) in deltas.iter().enumerate() {
        assert_eq!(delta.revision, index as u32, "revisions increase");
        assert_eq!(delta.offset, assembled.len() as u64);
        assembled.push_str(&delta.text);
    }
    assert_eq!(assembled.len(), 5 * 1024);
}

#[tokio::test]
async fn the_byte_threshold_coalesces_pushes_into_fewer_frames() {
    let recorder = Arc::new(RecordingNotifier::default());
    let chunks: Vec<String> = (0..5).map(|_| "b".repeat(1024)).collect();
    let fixture = TurnFixture::new(
        vec![ScriptedTurn::Text {
            chunks,
            delay: Some(Duration::from_millis(5)),
        }],
        "hello",
    )
    .with_notifier(recorder.clone());

    fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn completes");

    let deltas = recorder.deltas();
    assert!(!deltas.is_empty());
    assert!(
        deltas.len() < 5,
        "the 4 KiB threshold coalesces pushes: {} frames for 5 pushes",
        deltas.len()
    );
    let mut assembled = String::new();
    for (index, delta) in deltas.iter().enumerate() {
        assert_eq!(delta.revision, index as u32);
        assert_eq!(delta.offset, assembled.len() as u64);
        assembled.push_str(&delta.text);
    }
    assert_eq!(assembled.len(), 5 * 1024);
    assert_eq!(assembled, "b".repeat(5 * 1024));
}

#[tokio::test]
async fn the_remaining_wall_clock_is_the_call_timeout() {
    let mut input = default_input();
    input.budget_limits.wall_time_ms = 1_000;
    let fixture = TurnFixture::new_with_input(input, vec![text(&["hi"])], "hello");
    let turn_id = fixture.build.context.turn_id();
    fixture.meter.record(
        turn_id,
        &TurnUsage {
            budget: Budget {
                wall_time_ms: 250,
                ..Budget::default()
            },
            cache_read_tokens: None,
            cache_write_tokens: None,
            reasoning_tokens: None,
            attempts: 0,
            estimated: false,
        },
    );

    fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn completes");

    let calls = fixture.provider.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].timeout_ms, 750);
}

#[tokio::test]
async fn a_zero_wall_limit_passes_u64_max_to_the_call() {
    let mut input = default_input();
    input.budget_limits = Budget::default();
    let fixture = TurnFixture::new_with_input(input, vec![text(&["hi"])], "hello");

    fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn completes");

    let calls = fixture.provider.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].timeout_ms, u64::MAX);
}

#[tokio::test]
async fn a_text_attachment_reaches_the_provider_request_inline() {
    use rsia_daemon::attachment::{AttachmentInput, AttachmentService, BlobAttachmentService};

    let mut fixture = TurnFixture::new(vec![text(&["ok"])], "hi");
    let service = BlobAttachmentService::new(fixture.paths.clone());
    let body = vec![b'a'; 100 * 1024];
    let text_blob = service
        .put(AttachmentInput {
            name: "big.log".into(),
            mime: "text/plain".into(),
            bytes: body,
        })
        .expect("the text blob is stored");
    let image_blob = service
        .put(AttachmentInput {
            name: "shot.png".into(),
            mime: "image/png".into(),
            bytes: b"\x89PNG\r\n\x1a\n".to_vec(),
        })
        .expect("the image blob is stored");
    fixture.append_content_message(
        MessageRole::User,
        vec![
            ContentBlock::File {
                name: "big.log".into(),
                mime: "text/plain".into(),
                blob: text_blob,
            },
            ContentBlock::Image {
                mime: "image/png".into(),
                blob: image_blob,
            },
        ],
    );

    let input_message_id = fixture.advance(Vec::new(), "hi");
    let stub = Arc::new(StubProvider::new("ok", "ok", FinishReason::Stop));
    fixture.set_provider(Arc::clone(&stub) as Arc<dyn rsia_extension::Provider>);
    fixture
        .run(input_message_id)
        .await
        .expect("the turn closes");

    let request = stub.last_request().expect("the provider saw one call");
    let mut text = String::new();
    let mut saw_image = false;
    for message in &request.messages {
        for block in &message.content {
            match block {
                ContentBlock::Text { text: block_text } => {
                    text.push_str(block_text);
                    text.push('\n');
                }
                ContentBlock::Image { mime, .. } => {
                    assert_eq!(mime, "image/png");
                    saw_image = true;
                }
                _ => {}
            }
        }
    }
    assert!(text.contains("[attachment big.log]"), "{text}");
    assert!(
        text.contains("[attachment truncated: big.log, 32768 of 102400 bytes]"),
        "{text}"
    );
    assert!(saw_image, "the image block reaches the request as an image");
}

#[tokio::test]
async fn a_retried_call_writes_one_summary_before_the_assistant_message() {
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

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn completes");
    assert_eq!(outcome.reason, TurnEndReason::Completed);

    let events = fixture.events();
    let summaries = retry_payloads(&events);
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].attempts, 1);
    assert_eq!(
        summaries[0].message,
        "provider scheduled 1 retry; last failure: provider_unavailable (HTTP 429) from scripted/scripted-model"
    );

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
    let assistant_id = assistant_messages(&events)[0].id;
    let assistant_event_seq = events
        .iter()
        .find(|event| {
            matches!(
                &event.event,
                SessionEvent::Message(message) if message.id == assistant_id
            )
        })
        .expect("the assistant message")
        .seq;
    assert!(retry_seq < assistant_event_seq);

    let surface = project(&events).expect("the surface projects");
    assert!(
        surface
            .messages
            .iter()
            .all(|message| !text_of(message).contains("provider scheduled")),
        "the summary is not model-visible"
    );
}

#[tokio::test]
async fn a_call_without_a_retry_writes_no_summary() {
    let fixture = TurnFixture::new(vec![text(&["hi"])], "hello");
    fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn completes");
    assert!(retry_payloads(&fixture.events()).is_empty());
}
