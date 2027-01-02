#![allow(dead_code, unused_imports)]
//! Truncated and empty completions continue inside one turn (spec 38.1).
//!
//! Every test drives the real `run_turn` over a temp log, index, and session
//! row, with a provider that serves a different answer per call. The assertions
//! cover what the model receives, what the log keeps, and how the turn ends.

use crate::support;

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use rsia_core::config::{Compat, ModelSpec, ProviderConfig, RetryPolicy, Timeouts};
use rsia_core::context::compaction::{CompactionError, Trigger, TriggerPoint};
use rsia_core::context::turn_context::TurnContextInput;
use rsia_core::turn::{
    AbortCause, AbortCell, Clock, EMPTY_VISIBLE_CONTINUATION, IdSource, LENGTH_CONTINUATION,
    TurnMeter,
};
use rsia_core::{EventStore, StorageError};
use rsia_daemon::attachment::{AttachmentBlobReader, BlobAttachmentService};
use rsia_daemon::turn::{
    CompactionDeps, CompactionService, DaemonCompaction, DaemonLogSink, DaemonProvider,
    DaemonSessionStore, SessionMeterService, TurnError,
};
use rsia_daemon::{DaemonDiagnostics, DaemonLog};
use rsia_extension::{
    CallCtx, CancelToken, Completion, CompletionRequest, DeltaSink, FinishReason, Provider,
    ProviderError, ProviderId, SeamFuture, Usage,
};
use rsia_protocol::{
    ContentBlock, ErrorCode, MessageRole, SessionEvent, SessionId, SessionMessage, Timestamp,
    TurnEndReason,
};
use rsia_provider::OpenAiCompatibleProvider;
use rsia_provider::transport::Transport;
use rsia_runtime::{CompactionOutcome, CompactionRequest, TurnCompaction};
use rsia_storage::SqliteIndex;
use rsia_testkit::sse::{ScriptedChunk, ScriptedResponse, ScriptedTransport};
use support::sequence::{SequenceInputs, SequenceProvider, SequenceResponse};
use support::turn_fixture::{FailOn, TurnFixture, provider_usage};

/// A text-only `user` message, as a queued input would arrive.
fn user(text: &str) -> SessionMessage {
    SessionMessage::new(
        rsia_protocol::MessageId::new(),
        MessageRole::User,
        vec![ContentBlock::Text {
            text: text.to_owned(),
        }],
        rsia_protocol::MessageSource {
            producer: "fixture:user".to_owned(),
            form: None,
        },
        None,
        false,
        Timestamp::from_millis(0),
    )
    .expect("the fixture user message is valid")
}

/// The concatenated visible text of one message.
fn message_text(message: &SessionMessage) -> String {
    message
        .content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect()
}

/// A sequence fixture with no prior history.
fn sequence_fixture(responses: Vec<SequenceResponse>) -> (TurnFixture, Arc<SequenceProvider>) {
    let provider = Arc::new(SequenceProvider::new(responses));
    let fixture =
        TurnFixture::new(vec![], "hello").with_provider(Arc::clone(&provider) as Arc<dyn Provider>);
    (fixture, provider)
}

/// A `Length` completion that carries `text` and optional usage.
fn length_text(text: &str, usage: Option<Usage>) -> SequenceResponse {
    SequenceResponse {
        streamed: text.to_owned(),
        completion: text.to_owned(),
        reasoning: None,
        finish_reason: FinishReason::Length,
        usage,
        raise_after: None,
    }
}

/// A `Length` completion with no visible text, only reasoning.
fn empty_length(usage: Option<Usage>) -> SequenceResponse {
    SequenceResponse {
        streamed: String::new(),
        completion: String::new(),
        reasoning: Some("thinking".into()),
        finish_reason: FinishReason::Length,
        usage,
        raise_after: None,
    }
}

/// A `Stop` completion with no visible text, only reasoning.
fn empty_stop() -> SequenceResponse {
    SequenceResponse {
        streamed: String::new(),
        completion: String::new(),
        reasoning: Some("thinking".into()),
        finish_reason: FinishReason::Stop,
        usage: None,
        raise_after: None,
    }
}

/// The `(reason, error_code)` of the only `turn.end`.
fn turn_end_status(fixture: &TurnFixture) -> (TurnEndReason, Option<ErrorCode>) {
    match turn_end(fixture) {
        SessionEvent::TurnEnd {
            reason, error_code, ..
        } => (reason, error_code),
        other => panic!("expected turn.end, got {other:?}"),
    }
}

/// Every assistant message on the log, in order.
fn assistant_messages(fixture: &TurnFixture) -> Vec<SessionMessage> {
    fixture
        .events()
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::Message(message) if message.role == MessageRole::Assistant => {
                Some(message)
            }
            _ => None,
        })
        .collect()
}

/// The `turn.end` event of the only turn on the log.
fn turn_end(fixture: &TurnFixture) -> SessionEvent {
    fixture
        .events()
        .into_iter()
        .find(|event| matches!(event.event, SessionEvent::TurnEnd { .. }))
        .expect("the turn closed with turn.end")
        .event
}

/// The committed model-call indexes on the log, in order.
fn model_call_indexes(fixture: &TurnFixture) -> Vec<u32> {
    fixture
        .events()
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::ContextBuilt {
                model_call_index, ..
            } => Some(model_call_index),
            _ => None,
        })
        .collect()
}

/// The last request's final message.
fn last_request_message(provider: &SequenceProvider) -> SessionMessage {
    provider
        .requests()
        .last()
        .expect("at least one request")
        .messages
        .last()
        .expect("the request has a final message")
        .clone()
}

fn merged_prompt(base: &str, prompt: &str) -> String {
    format!("{base}\n\n{prompt}")
}

#[tokio::test]
async fn an_empty_length_completion_continues_with_the_empty_prompt() {
    let (fixture, provider) =
        sequence_fixture(vec![empty_length(None), SequenceResponse::text("done")]);

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn continues and completes");

    assert_eq!(provider.calls(), 2);
    let last = last_request_message(&provider);
    assert_eq!(last.role, MessageRole::User);
    assert_eq!(message_text(&last), EMPTY_VISIBLE_CONTINUATION);
    assert!(!fixture.events().iter().any(|event| matches!(
        &event.event,
        SessionEvent::Message(message) if message.source.producer == "kernel:continuation"
    )));
    assert_eq!(model_call_indexes(&fixture), vec![0, 1]);
    assert_eq!(fixture.turn_ends(), 1);
    assert_eq!(outcome.reason, TurnEndReason::Completed);
}

#[tokio::test]
async fn a_length_completion_with_text_continues_and_completes() {
    let (fixture, provider) = sequence_fixture(vec![
        SequenceResponse {
            streamed: "half".into(),
            completion: "half".into(),
            reasoning: None,
            finish_reason: FinishReason::Length,
            usage: Some(provider_usage(10, 5)),
            raise_after: None,
        },
        SequenceResponse {
            streamed: " the rest".into(),
            completion: " the rest".into(),
            reasoning: None,
            finish_reason: FinishReason::Stop,
            usage: Some(provider_usage(20, 7)),
            raise_after: None,
        },
    ]);

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn continues and completes");

    assert_eq!(provider.calls(), 2);
    assert_eq!(
        message_text(&last_request_message(&provider)),
        LENGTH_CONTINUATION
    );
    let assistants = assistant_messages(&fixture);
    assert_eq!(assistants.len(), 2);
    assert_eq!(message_text(&assistants[0]), "half");
    assert_eq!(message_text(&assistants[1]), " the rest");
    assert_eq!(outcome.usage.budget.tokens_in, 30);
    assert_eq!(outcome.usage.budget.tokens_out, 12);
    assert_eq!(outcome.reason, TurnEndReason::Completed);
    assert!(matches!(
        turn_end(&fixture),
        SessionEvent::TurnEnd {
            reason: TurnEndReason::Completed,
            finish_reason: None,
            ..
        }
    ));
}

#[tokio::test]
async fn a_stop_with_no_visible_text_continues_then_completes() {
    let (fixture, provider) = sequence_fixture(vec![
        SequenceResponse {
            streamed: String::new(),
            completion: String::new(),
            reasoning: Some("only thinking".into()),
            finish_reason: FinishReason::Stop,
            usage: None,
            raise_after: None,
        },
        SequenceResponse::text("answer"),
    ]);

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn continues and completes");

    assert_eq!(provider.calls(), 2);
    assert_eq!(
        message_text(&last_request_message(&provider)),
        EMPTY_VISIBLE_CONTINUATION
    );
    assert_eq!(outcome.reason, TurnEndReason::Completed);
    fixture.log.flush();
    let log = std::fs::read_to_string(fixture.log.path()).expect("log readable");
    assert!(log.contains("continuations_empty=1"), "{log}");
}

#[tokio::test]
async fn pending_user_input_wins_without_an_empty_assistant() {
    let (fixture, provider) = sequence_fixture(vec![
        SequenceResponse {
            streamed: String::new(),
            completion: String::new(),
            reasoning: Some("thinking".into()),
            finish_reason: FinishReason::Stop,
            usage: None,
            raise_after: None,
        },
        SequenceResponse::text("answer"),
    ]);
    let fixture = fixture.with_inputs(Arc::new(SequenceInputs::new(vec![user("继续")])));

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn injects the user input and completes");

    assert_eq!(provider.calls(), 2);
    let request = provider.requests().last().expect("two requests").clone();
    let last_user = request
        .messages
        .iter()
        .rev()
        .find(|message| {
            message.role == MessageRole::User
                && message.source.form != Some(rsia_protocol::ContextForm::Snapshot)
        })
        .expect("the request carries a user message");
    assert_eq!(message_text(last_user), "继续");
    assert!(
        !request
            .messages
            .iter()
            .any(|message| message_text(message) == EMPTY_VISIBLE_CONTINUATION),
        "the queued input replaces the empty continuation prompt"
    );
    assert_eq!(outcome.reason, TurnEndReason::Completed);
    let assistants = assistant_messages(&fixture);
    assert_eq!(
        assistants.len(),
        1,
        "only the queued request's answer is saved"
    );
    assert_eq!(message_text(&assistants[0]), "answer");
    let roles = fixture
        .events()
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::Message(message)
                if message.source.form != Some(rsia_protocol::ContextForm::Snapshot) =>
            {
                Some(message.role)
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        roles,
        vec![MessageRole::User, MessageRole::User, MessageRole::Assistant]
    );
    fixture.log.flush();
    let log = std::fs::read_to_string(fixture.log.path()).expect("log readable");
    assert!(log.contains("continuations_empty=0"), "{log}");
}

#[tokio::test]
async fn three_length_continuations_then_provider_output_incomplete() {
    let (fixture, provider) = sequence_fixture(vec![
        empty_length(Some(provider_usage(5, 10))),
        empty_length(Some(provider_usage(5, 10))),
        empty_length(Some(provider_usage(5, 10))),
        empty_length(Some(provider_usage(5, 10))),
    ]);

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn closes failed, not with a TurnError");

    assert_eq!(
        provider.calls(),
        4,
        "the fourth attempt exhausts the budget"
    );
    assert_eq!(
        turn_end_status(&fixture),
        (
            TurnEndReason::Failed,
            Some(ErrorCode::ProviderOutputIncomplete)
        )
    );
    assert_eq!(outcome.usage.budget.tokens_in, 20);
    assert_eq!(outcome.usage.budget.tokens_out, 40);
    fixture.log.flush();
    let log = std::fs::read_to_string(fixture.log.path()).expect("log readable");
    assert!(log.contains("continuations_length=3"), "{log}");
    assert!(log.contains("visible_chars=0"), "{log}");
}

#[tokio::test]
async fn four_empty_stops_exhaust_the_independent_continuation_budget() {
    let (fixture, provider) =
        sequence_fixture(vec![empty_stop(), empty_stop(), empty_stop(), empty_stop()]);

    let _ = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn closes failed, not with a TurnError");

    assert_eq!(
        provider.calls(),
        4,
        "the fourth attempt exhausts the budget"
    );
    assert_eq!(
        turn_end_status(&fixture),
        (
            TurnEndReason::Failed,
            Some(ErrorCode::ProviderEmptyCompletion)
        )
    );
    fixture.log.flush();
    let log = std::fs::read_to_string(fixture.log.path()).expect("log readable");
    assert!(log.contains("continuations_empty=3"), "{log}");
    assert!(assistant_messages(&fixture).is_empty());
}

#[tokio::test]
async fn a_reported_output_at_the_model_cap_fails_without_a_second_call() {
    // The model's configured output budget is 4096.
    let (fixture, provider) =
        sequence_fixture(vec![length_text("body", Some(provider_usage(0, 4096)))]);
    let fixture = fixture.with_turn_budget(0);
    let _ = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn closes failed");
    assert_eq!(provider.calls(), 1);
    assert_eq!(
        turn_end_status(&fixture),
        (
            TurnEndReason::Failed,
            Some(ErrorCode::ProviderOutputIncomplete)
        )
    );

    let (fixture, provider) = sequence_fixture(vec![
        length_text("body", Some(provider_usage(0, 4095))),
        SequenceResponse::text("rest"),
    ]);
    let fixture = fixture.with_turn_budget(0);
    let _ = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn continues");
    assert_eq!(provider.calls(), 2);
    assert_eq!(turn_end_status(&fixture).0, TurnEndReason::Completed);

    let (fixture, provider) = sequence_fixture(vec![
        length_text("body", None),
        SequenceResponse::text("rest"),
    ]);
    let fixture = fixture.with_turn_budget(0);
    let _ = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn continues");
    assert_eq!(provider.calls(), 2);
    assert_eq!(turn_end_status(&fixture).0, TurnEndReason::Completed);
}

#[tokio::test]
async fn cancelling_after_the_first_truncation_keeps_the_partial_message() {
    let base = TurnFixture::new(vec![], "hello");
    let provider = Arc::new(
        SequenceProvider::new(vec![{
            let mut response = length_text("partial", None);
            response.raise_after = Some(AbortCause::UserCancel);
            response
        }])
        .with_abort(base.abort.clone()),
    );
    let fixture = base.with_provider(Arc::clone(&provider) as Arc<dyn Provider>);

    let _ = fixture
        .run(fixture.input_message_id)
        .await
        .expect("a cancelled turn still closes");

    assert_eq!(provider.calls(), 1);
    assert_eq!(turn_end_status(&fixture).0, TurnEndReason::Cancelled);
    let assistants = assistant_messages(&fixture);
    assert_eq!(assistants.len(), 1);
    assert_eq!(message_text(&assistants[0]), "partial");
    fixture.log.flush();
    let log = std::fs::read_to_string(fixture.log.path()).expect("log readable");
    assert!(!log.contains("provider_output_incomplete"), "{log}");
}

#[tokio::test]
async fn a_budget_hit_after_the_first_truncation_closes_budget_exceeded() {
    let (fixture, provider) = sequence_fixture(vec![length_text(
        "partial",
        Some(provider_usage(0, 20_000)),
    )]);
    let fixture = fixture
        .with_model_output_cap(65_536)
        .with_turn_budget(20_000);

    let _ = fixture
        .run(fixture.input_message_id)
        .await
        .expect("a budget hit still closes the turn");

    assert_eq!(provider.calls(), 1);
    assert_eq!(
        provider.requests()[0].max_output_tokens,
        20_000,
        "the wire cap is the remaining turn budget, not the model cap"
    );
    assert_eq!(turn_end_status(&fixture).0, TurnEndReason::BudgetExceeded);
    assert_eq!(assistant_messages(&fixture).len(), 1);
}

/// An earlier exchange large enough to compact away, with padding sized from
/// the trigger so the first call still fits under the current tool
/// descriptions.
fn below_trigger_continuation_fixture() -> TurnFixture {
    let mut probe = TurnFixture::new(vec![], "hello");
    probe.append_message(MessageRole::User, "earlier question");
    let _ = probe.advance(vec![], "");
    let probe = probe
        .with_turn_budget(0)
        .with_compaction_rule_only()
        .with_context_budget_total(100_000);
    let (tokens, effective_total) = probe.tokens_estimate();
    let threshold = probe
        .compaction
        .policy()
        .trigger_threshold(effective_total, effective_total)
        .expect("the compaction policy has a threshold");
    let padding_tokens = threshold.saturating_sub(tokens) / 2;
    let padding = usize::try_from(padding_tokens).expect("the padding fits") * 4;

    let mut base = TurnFixture::new(vec![], "hello");
    base.append_message(MessageRole::User, "earlier question");
    base.append_message(MessageRole::Assistant, &"y".repeat(padding));
    let _ = base.advance(vec![], "");
    base.with_turn_budget(0)
        .with_compaction_rule_only()
        .with_context_budget_total(100_000)
}

#[tokio::test]
async fn a_continuation_compacts_before_the_second_call() {
    // The fold needs an earlier exchange to drop; the turn's own answer stays
    // as the kept recent message.
    let base = below_trigger_continuation_fixture();
    let (tokens_before, effective_total) = base.tokens_estimate();
    let threshold = base
        .compaction
        .policy()
        .trigger_threshold(effective_total, effective_total)
        .expect("the compaction policy has a threshold");
    assert!(
        tokens_before < threshold,
        "the turn must not compact before the first call: {tokens_before} >= {threshold}"
    );
    let body = "x".repeat(((threshold - tokens_before) as usize) * 4 + 64);
    let provider = Arc::new(SequenceProvider::new(vec![
        length_text(&body, None),
        SequenceResponse::text("done"),
    ]));
    let fixture = base.with_provider(Arc::clone(&provider) as Arc<dyn Provider>);

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn compacts and completes");

    assert_eq!(provider.calls(), 2);
    assert_eq!(outcome.reason, TurnEndReason::Completed);
    assert_eq!(
        message_text(&last_request_message(&provider)),
        LENGTH_CONTINUATION
    );
    assert_eq!(model_call_indexes(&fixture), vec![0, 1]);

    let all = fixture.events();
    let start = all
        .iter()
        .rposition(|event| matches!(event.event, SessionEvent::TurnStart { .. }))
        .expect("the turn starts");
    let events = &all[start..];
    let first_assistant = events
        .iter()
        .position(|event| {
            matches!(
                &event.event,
                SessionEvent::Message(message) if message.role == MessageRole::Assistant
            )
        })
        .expect("the truncated answer is persisted");
    let compaction = events
        .iter()
        .position(|event| matches!(&event.event, SessionEvent::Compaction { .. }))
        .expect("a compaction precedes the second call");
    let second_build = events
        .iter()
        .enumerate()
        .filter(|(_, event)| matches!(&event.event, SessionEvent::ContextBuilt { .. }))
        .nth(1)
        .map(|(index, _)| index)
        .expect("the continuation commits a second build");
    assert!(
        first_assistant < compaction && compaction < second_build,
        "the compaction sits between the answer and the next build"
    );
}

#[tokio::test]
async fn a_compaction_failure_closes_failed_without_a_second_call() {
    let base = below_trigger_continuation_fixture();
    let (tokens_before, effective_total) = base.tokens_estimate();
    let threshold = base
        .compaction
        .policy()
        .trigger_threshold(effective_total, effective_total)
        .expect("the compaction policy has a threshold");
    assert!(
        tokens_before < threshold,
        "the failure fixture must reach the first model call: {tokens_before} >= {threshold}"
    );
    let body = "x".repeat(((threshold - tokens_before) as usize) * 4 + 64);
    let failing = base.failing(FailOn::Compaction);
    let base = base.with_store(failing);
    let provider = Arc::new(SequenceProvider::new(vec![
        length_text(&body, None),
        SequenceResponse::text("done"),
    ]));
    let fixture = base.with_provider(Arc::clone(&provider) as Arc<dyn Provider>);

    let _ = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn closes failed, not with a TurnError");

    assert_eq!(provider.calls(), 1);
    assert_eq!(
        turn_end_status(&fixture),
        (TurnEndReason::Failed, Some(ErrorCode::InternalError))
    );
    let events = fixture.events();
    let start = events
        .iter()
        .rposition(|event| matches!(event.event, SessionEvent::TurnStart { .. }))
        .expect("the turn starts");
    let assistants = events[start..]
        .iter()
        .filter(|event| {
            matches!(
                &event.event,
                SessionEvent::Message(message) if message.role == MessageRole::Assistant
            )
        })
        .count();
    assert_eq!(assistants, 1, "the first assistant message stays durable");
}

#[tokio::test]
async fn the_continuation_prompt_never_enters_the_log_or_the_index() {
    let (fixture, provider) =
        sequence_fixture(vec![empty_length(None), SequenceResponse::text("done")]);

    let _ = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn continues and completes");
    assert_eq!(provider.calls(), 2);

    let events = fixture.events();
    assert!(
        !events.iter().any(|event| matches!(
            &event.event,
            SessionEvent::Message(message) if message.source.producer == "kernel:continuation"
        )),
        "the synthetic prompt has no message event"
    );
    for event in &events {
        if let SessionEvent::Message(message) = &event.event {
            assert!(
                !message_text(message).contains("[System reminder:"),
                "no persisted message carries the prompt: {message:?}"
            );
        }
    }

    fixture
        .index
        .with_connection(|connection| {
            let rows: i64 = connection.query_row(
                "SELECT COUNT(*) FROM session_messages WHERE content_json LIKE '%System reminder:%'",
                [],
                |row| row.get(0),
            )?;
            assert_eq!(rows, 0, "the message projection excludes the prompt");
            let fts: i64 = connection.query_row(
                "SELECT COUNT(*) FROM message_fts WHERE message_fts MATCH '\"System reminder\"'",
                [],
                |row| row.get(0),
            )?;
            assert_eq!(fts, 0, "the search index excludes the prompt");
            Ok::<(), rusqlite::Error>(())
        })
        .expect("the fixture index answers");

    // The real answer and the user input still replay.
    let assistants = assistant_messages(&fixture);
    assert_eq!(assistants.len(), 2);
    assert_eq!(message_text(&assistants[1]), "done");
    assert!(
        events.iter().any(|event| matches!(
            &event.event,
            SessionEvent::Message(message)
                if message.role == MessageRole::User && message_text(message) == "hello"
        )),
        "the turn input stays on the log"
    );
}

/// One `data:` frame, as the adapter's decoder expects it.
fn sse_frame(payload: &str) -> Vec<u8> {
    format!("data: {payload}\n\n").into_bytes()
}

/// The provider config the fixture's default input names.
fn scripted_provider_config() -> ProviderConfig {
    ProviderConfig {
        provider_id: "scripted".into(),
        kind: "openai_compatible".into(),
        base_url: "https://example.test/v1".into(),
        models: vec![ModelSpec {
            model: "scripted-model".into(),
            label: None,
            context_window: 128_000,
            max_output_tokens: 4_096,
            capabilities: None,
            reasoning: None,
        }],
        secret_ref: None,
        oauth: None,
        native_compaction: None,
        compat: Compat::default(),
        timeouts: Timeouts::default(),
        retry: RetryPolicy::default(),
    }
}

/// A turn driven by the real adapter over a scripted transport.
fn adapter_fixture(responses: Vec<ScriptedResponse>) -> (TurnFixture, Arc<ScriptedTransport>) {
    let transport = Arc::new(ScriptedTransport::new(responses));
    let fixture = TurnFixture::new(Vec::new(), "hello");
    let diagnostics = Arc::new(DaemonDiagnostics::new(Arc::clone(&fixture.log)));
    let provider = OpenAiCompatibleProvider::new(
        Arc::new(scripted_provider_config()),
        Arc::clone(&transport) as Arc<dyn Transport>,
        diagnostics,
    )
    .expect("the adapter builds");
    (fixture.with_provider(Arc::new(provider)), transport)
}

#[tokio::test]
async fn a_fully_dropped_tool_round_continues_with_the_length_prompt() {
    let (fixture, transport) = adapter_fixture(vec![
        ScriptedResponse::sse(
            200,
            vec![ScriptedChunk::Bytes(
                [
                    sse_frame(r#"{"choices":[{"delta":{"content":"working"}}]}"#),
                    sse_frame(
                        r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"a","function":{"arguments":"{}"}}]}}]}"#,
                    ),
                    sse_frame(r#"{"choices":[{"delta":{},"finish_reason":"tool_calls"}]}"#),
                    b"data: [DONE]\n\n".to_vec(),
                ]
                .concat(),
            )],
        ),
        ScriptedResponse::sse(
            200,
            vec![ScriptedChunk::Bytes(
                [
                    sse_frame(
                        r#"{"choices":[{"delta":{"content":"finished"},"finish_reason":"stop"}]}"#,
                    ),
                    b"data: [DONE]\n\n".to_vec(),
                ]
                .concat(),
            )],
        ),
    ]);

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn retries once and completes");

    assert_eq!(outcome.reason, TurnEndReason::Completed);
    assert_eq!(transport.request_count(), 2, "exactly one continuation");
    let second = transport.requests()[1].body.clone();
    let second = String::from_utf8(second).expect("the request body is UTF-8");
    assert!(second.contains(LENGTH_CONTINUATION), "{second}");
    let assistants = assistant_messages(&fixture);
    assert_eq!(assistants.len(), 2);
    assert_eq!(message_text(&assistants[0]), "working");
    assert_eq!(message_text(&assistants[1]), "finished");
    fixture.log.flush();
    let log = std::fs::read_to_string(fixture.log.path()).expect("the daemon log reads");
    assert!(log.contains("dropped=1"), "{log}");
}

#[tokio::test]
async fn a_dropped_call_at_the_output_cap_fails_incomplete() {
    // The turn's own `tokens_out` budget must outlast this call, otherwise
    // checkpoint d reports `budget_exceeded` before the classifier runs and
    // this test would never reach the branch it names.
    let (fixture, _transport) = adapter_fixture(vec![ScriptedResponse::sse(
        200,
        vec![ScriptedChunk::Bytes(
            [
                sse_frame(r#"{"choices":[{"delta":{"content":"working"}}]}"#),
                sse_frame(
                    r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"a","function":{"arguments":"{}"}}]}}]}"#,
                ),
                sse_frame(
                    r#"{"choices":[{"delta":{},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":10,"completion_tokens":4096}}"#,
                ),
                b"data: [DONE]\n\n".to_vec(),
            ]
            .concat(),
        )],
    )]);
    let fixture = fixture.with_turn_budget(1_000_000);

    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn closes failed, not with a TurnError");

    assert_eq!(
        turn_end_status(&fixture),
        (
            TurnEndReason::Failed,
            Some(ErrorCode::ProviderOutputIncomplete)
        )
    );
    assert_eq!(outcome.reason, TurnEndReason::Failed);
}

fn with_fs_read_tool(fixture: TurnFixture) -> TurnFixture {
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
    fixture.with_tool_executor(tooling)
}

fn empty_scripted_stop() -> rsia_testkit::ScriptedTurn {
    rsia_testkit::ScriptedTurn::TextWithFinish {
        chunks: Vec::new(),
        finish_reason: FinishReason::Stop,
        usage: Usage::default(),
    }
}

fn read_call() -> rsia_extension::ToolCall {
    rsia_extension::ToolCall::new(
        rsia_protocol::ToolCallId::new(),
        rsia_extension::ToolId::new("fs_read").expect("a valid wire tool id"),
        serde_json::json!({ "path": "hello.txt" }),
    )
}

#[tokio::test]
async fn empty_continuations_do_not_spend_tool_rounds() {
    let fixture = TurnFixture::new(
        vec![
            rsia_testkit::ScriptedTurn::ToolCalls(vec![read_call()]),
            empty_scripted_stop(),
            empty_scripted_stop(),
            empty_scripted_stop(),
            rsia_testkit::ScriptedTurn::Text {
                chunks: vec!["done".into()],
                delay: None,
            },
        ],
        "hello",
    );
    let mut fixture = with_fs_read_tool(fixture).with_retry(RetryPolicy {
        stream_replays: 0,
        ..RetryPolicy::default()
    });
    fixture.max_tool_rounds = 2;
    let provider = Arc::clone(&fixture.provider);
    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn completes");
    assert_eq!(outcome.reason, TurnEndReason::Completed);
    assert_eq!(provider.calls().len(), 5);
    assert_eq!(assistant_messages(&fixture).len(), 2);
}

#[tokio::test]
async fn empty_completion_after_a_tool_keeps_tool_then_user_order() {
    let fixture = TurnFixture::new(
        vec![
            rsia_testkit::ScriptedTurn::ToolCalls(vec![read_call()]),
            empty_scripted_stop(),
            rsia_testkit::ScriptedTurn::Text {
                chunks: vec!["done".into()],
                delay: None,
            },
        ],
        "hello",
    );
    let fixture = with_fs_read_tool(fixture).with_retry(RetryPolicy {
        stream_replays: 0,
        ..RetryPolicy::default()
    });
    let provider = Arc::clone(&fixture.provider);
    assert_eq!(
        fixture
            .run(fixture.input_message_id)
            .await
            .expect("the turn completes")
            .reason,
        TurnEndReason::Completed
    );
    let request = &provider.calls()[2].messages;
    let conversation = request
        .iter()
        .filter(|message| message.source.form != Some(rsia_protocol::ContextForm::Snapshot))
        .collect::<Vec<_>>();
    let last = &conversation[conversation.len() - 2..];
    assert_eq!(
        last.iter().map(|message| message.role).collect::<Vec<_>>(),
        vec![MessageRole::Tool, MessageRole::User]
    );
    assert_eq!(message_text(last[1]), EMPTY_VISIBLE_CONTINUATION);
    assert_eq!(assistant_messages(&fixture).len(), 2);
}

#[tokio::test]
async fn empty_completion_merges_the_last_non_snapshot_user_request_copy() {
    let provider = Arc::new(SequenceProvider::new(vec![
        empty_stop(),
        empty_stop(),
        SequenceResponse::text("done"),
    ]));
    let image = ContentBlock::Image {
        mime: "image/png".into(),
        blob: rsia_protocol::BlobRef::parse(&"0".repeat(64)).expect("a valid blob ref"),
    };
    let fixture = TurnFixture::new_with_materialized_snapshot(
        support::turn_fixture::default_input(),
        vec![],
        vec![
            ContentBlock::Text {
                text: "request".into(),
            },
            image,
        ],
    )
    .with_provider(Arc::clone(&provider) as Arc<dyn Provider>);
    let id = fixture.input_message_id;
    let before = fixture
        .events()
        .into_iter()
        .find_map(|event| match event.event {
            SessionEvent::Message(message) if message.id == id => Some(message),
            _ => None,
        })
        .expect("the original user is durable");
    assert_eq!(
        fixture
            .run(fixture.input_message_id)
            .await
            .expect("the turn completes")
            .reason,
        TurnEndReason::Completed
    );
    let merged = last_request_message(&provider);
    assert_eq!(merged.id, before.id);
    assert_eq!(merged.role, before.role);
    assert_eq!(merged.source, before.source);
    assert_eq!(merged.created_at, before.created_at);
    assert_eq!(merged.tool_call_id, before.tool_call_id);
    assert_eq!(merged.is_error, before.is_error);
    assert_eq!(&merged.content[1..], &before.content[1..]);
    assert_eq!(
        message_text(&merged),
        merged_prompt("request", EMPTY_VISIBLE_CONTINUATION)
    );
    assert_eq!(
        message_text(&last_request_message(&provider)),
        message_text(&merged)
    );
    assert_eq!(
        provider
            .requests()
            .iter()
            .filter(
                |request| message_text(request.messages.last().expect("a final message"))
                    == message_text(&merged)
            )
            .count(),
        2
    );
    assert!(!fixture.events().iter().any(|event| matches!(&event.event, SessionEvent::Message(message) if message_text(message).contains(EMPTY_VISIBLE_CONTINUATION))));
    assert_eq!(assistant_messages(&fixture).len(), 1);
}

#[tokio::test]
async fn retrying_an_injected_continuation_does_not_repeat_the_guidance() {
    let fixture = TurnFixture::new_with_materialized_snapshot(
        support::turn_fixture::default_input(),
        vec![
            empty_scripted_stop(),
            rsia_testkit::ScriptedTurn::Error(rsia_extension::ProviderError::Classified {
                failure: rsia_extension::ProviderFailure::ServerError,
                retry_after_ms: None,
            }),
            rsia_testkit::ScriptedTurn::Text {
                chunks: vec!["done".into()],
                delay: None,
            },
        ],
        vec![ContentBlock::Text {
            text: "hello".into(),
        }],
    )
    .with_retry(RetryPolicy {
        max_retries: 1,
        base_delay_ms: 1,
        max_delay_ms: 1,
        jitter_ratio: 0.0,
        stream_replays: 0,
        ..RetryPolicy::default()
    });
    let input_id = fixture.input_message_id;
    let provider = Arc::clone(&fixture.provider);
    assert_eq!(
        fixture
            .run(input_id)
            .await
            .expect("the turn recovers")
            .reason,
        TurnEndReason::Completed
    );
    let calls = provider.calls();
    assert_eq!(calls.len(), 3);
    let injected = calls[1].messages.last().expect("the injected User");
    let recovered = calls[2].messages.last().expect("the recovered User");
    assert_eq!(injected.id, input_id);
    assert_eq!(injected, recovered);
    assert_eq!(
        message_text(recovered),
        merged_prompt("hello", EMPTY_VISIBLE_CONTINUATION)
    );
    assert_eq!(model_call_indexes(&fixture), vec![0, 1, 2]);
}

#[tokio::test]
async fn empty_completion_appends_a_temporary_user_after_a_snapshot() {
    let provider = Arc::new(SequenceProvider::new(vec![
        empty_stop(),
        SequenceResponse::text("done"),
    ]));
    let snapshot = SessionMessage::new(
        rsia_protocol::MessageId::new(),
        MessageRole::User,
        vec![ContentBlock::Text {
            text: "earlier context".into(),
        }],
        rsia_protocol::MessageSource {
            producer: "kernel:snapshot".into(),
            form: Some(rsia_protocol::ContextForm::Snapshot),
        },
        None,
        false,
        Timestamp::from_millis(0),
    )
    .expect("a valid snapshot message");
    let snapshot_id = snapshot.id;
    let fixture = TurnFixture::new_with_context(
        support::turn_fixture::default_input(),
        vec![],
        vec![ContentBlock::Text {
            text: "hello".into(),
        }],
        vec![snapshot],
    )
    .with_provider(Arc::clone(&provider) as Arc<dyn Provider>);
    assert_eq!(
        fixture
            .run(fixture.input_message_id)
            .await
            .expect("the turn completes")
            .reason,
        TurnEndReason::Completed
    );
    let last = last_request_message(&provider);
    assert_eq!(last.role, MessageRole::User);
    assert_eq!(last.source.form, None);
    assert_eq!(message_text(&last), EMPTY_VISIBLE_CONTINUATION);
    let second = &provider.requests()[1].messages;
    let preceding = &second[second.len() - 2];
    assert_eq!(
        preceding.source.form,
        Some(rsia_protocol::ContextForm::Snapshot)
    );
    let original = fixture
        .events()
        .into_iter()
        .find_map(|event| match event.event {
            SessionEvent::Message(message) if message.id == snapshot_id => Some(message),
            _ => None,
        })
        .expect("the snapshot remains durable");
    assert_eq!(
        original.source.form,
        Some(rsia_protocol::ContextForm::Snapshot)
    );
    assert_eq!(message_text(&original), "earlier context");
    assert_eq!(assistant_messages(&fixture).len(), 1);
}

#[derive(Clone, Copy)]
enum CompactionScript {
    ProviderFailure,
    NoSafeBoundary,
    Delegate,
}

#[derive(Clone, Debug)]
struct CompactionRecord {
    trigger: Trigger,
    trigger_point: TriggerPoint,
    tokens_before: u64,
    effective_total: u64,
}

struct ScriptedCompaction {
    service: Arc<CompactionService>,
    provider: Arc<dyn Provider>,
    store: Arc<dyn EventStore>,
    index: Arc<SqliteIndex>,
    meter: Arc<TurnMeter>,
    session_meter: Arc<SessionMeterService>,
    abort: AbortCell,
    clock: Arc<dyn Clock>,
    ids: Arc<support::turn_fixture::UlidIds>,
    log: Arc<DaemonLog>,
    blobs: Arc<AttachmentBlobReader>,
    script: CompactionScript,
    records: Mutex<Vec<CompactionRecord>>,
    outcomes: Mutex<Vec<String>>,
}

impl ScriptedCompaction {
    fn new(fixture: &TurnFixture, provider: Arc<dyn Provider>, script: CompactionScript) -> Self {
        Self {
            service: Arc::clone(&fixture.compaction),
            provider,
            store: Arc::clone(&fixture.store),
            index: Arc::clone(&fixture.index),
            meter: Arc::clone(&fixture.meter),
            session_meter: Arc::clone(&fixture.session_meter),
            abort: fixture.abort.clone(),
            clock: Arc::clone(&fixture.clock),
            ids: Arc::clone(&fixture.ids),
            log: Arc::clone(&fixture.log),
            blobs: Arc::new(AttachmentBlobReader::new(Arc::new(
                BlobAttachmentService::new(fixture.paths.clone()),
            ))),
            script,
            records: Mutex::new(Vec::new()),
            outcomes: Mutex::new(Vec::new()),
        }
    }

    fn calls(&self) -> usize {
        self.records
            .lock()
            .expect("compaction records are readable")
            .len()
    }

    fn records(&self) -> Vec<CompactionRecord> {
        self.records
            .lock()
            .expect("compaction records are readable")
            .clone()
    }
    fn outcomes(&self) -> Vec<String> {
        self.outcomes
            .lock()
            .expect("compaction outcomes are readable")
            .clone()
    }
}

impl TurnCompaction for ScriptedCompaction {
    fn threshold(&self, effective_total: u64) -> Result<Option<u64>, CompactionError> {
        self.service
            .policy()
            .trigger_threshold(effective_total, effective_total)
            .map(Some)
    }

    fn claim_overflow(&self, turn: rsia_protocol::TurnId) -> bool {
        self.service.claim_overflow(turn)
    }

    fn finish_turn(&self, turn: rsia_protocol::TurnId) {
        self.service.finish_turn(turn);
    }

    fn compact<'a>(
        &'a self,
        request: CompactionRequest<'a>,
        sink: &'a dyn rsia_runtime::TurnEventSink,
    ) -> SeamFuture<'a, Result<CompactionOutcome, CompactionError>> {
        self.records
            .lock()
            .expect("compaction records are writable")
            .push(CompactionRecord {
                trigger: request.trigger,
                trigger_point: request.trigger_point,
                tokens_before: request.tokens_before,
                effective_total: request.effective_total,
            });
        Box::pin(async move {
            match self.script {
                CompactionScript::ProviderFailure => Err(CompactionError::Provider),
                CompactionScript::NoSafeBoundary => {
                    Ok(CompactionOutcome::Skipped(CompactionError::NoSafeBoundary))
                }
                CompactionScript::Delegate => {
                    let scrubber = rsia_provider::secret::SecretScrubber::new();
                    let provider = DaemonProvider::new(self.provider.as_ref(), None);
                    let log = DaemonLogSink::new(&self.log, &scrubber);
                    let session = DaemonSessionStore::new(
                        self.store.as_ref(),
                        self.index.as_ref(),
                        &self.log,
                    );
                    let inner = DaemonCompaction::new(
                        self.service.as_ref(),
                        &session,
                        self.meter.as_ref(),
                        &provider,
                        &self.abort,
                        self.clock.as_ref(),
                        self.ids.as_ref(),
                        &log,
                        self.blobs.as_ref(),
                    );
                    let result = inner.compact(request, sink).await;
                    let outcome = match &result {
                        Ok(CompactionOutcome::Written(_)) => "written".to_owned(),
                        Ok(CompactionOutcome::AlreadyApplied(_)) => "already_applied".to_owned(),
                        Ok(CompactionOutcome::Skipped(error)) => format!("skipped:{error:?}"),
                        Err(error) => format!("error:{error:?}"),
                    };
                    self.outcomes
                        .lock()
                        .expect("compaction outcomes are writable")
                        .push(outcome);
                    result
                }
            }
        })
    }
}

struct FailReadsAfterEmptyProvider {
    inner: Arc<SequenceProvider>,
    fail_reads: Arc<AtomicBool>,
}

impl Provider for FailReadsAfterEmptyProvider {
    fn id(&self) -> ProviderId {
        self.inner.id()
    }

    fn complete<'a>(
        &'a self,
        request: CompletionRequest,
        sink: &'a dyn DeltaSink,
        context: &'a CallCtx<'_>,
    ) -> SeamFuture<'a, Result<Completion, ProviderError>> {
        Box::pin(async move {
            let result = self.inner.complete(request, sink, context).await;
            self.fail_reads.store(true, Ordering::Release);
            result
        })
    }
}

struct FailReadsStore {
    inner: Arc<dyn EventStore>,
    fail: Arc<AtomicBool>,
}

impl EventStore for FailReadsStore {
    fn append(&self, event: rsia_protocol::Event) -> Result<u64, StorageError> {
        self.inner.append(event)
    }

    fn read_from(
        &self,
        session: SessionId,
        seq: u64,
        limit: usize,
    ) -> Result<Vec<rsia_protocol::Event>, StorageError> {
        if self.fail.load(Ordering::Acquire) {
            return Err(StorageError::StorageFull {
                path: std::path::PathBuf::from("failing-empty-reload"),
            });
        }
        self.inner.read_from(session, seq, limit)
    }
}

fn current_turn_events(fixture: &TurnFixture) -> Vec<rsia_protocol::Event> {
    let events = fixture.events();
    let start = events
        .iter()
        .rposition(|event| matches!(&event.event, SessionEvent::TurnStart { turn_id, .. } if *turn_id == fixture.build.context.turn_id()))
        .expect("the current turn starts");
    events.into_iter().skip(start).collect()
}

fn current_turn_assistants(fixture: &TurnFixture) -> Vec<SessionMessage> {
    current_turn_events(fixture)
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::Message(message) if message.role == MessageRole::Assistant => {
                Some(message)
            }
            _ => None,
        })
        .collect()
}

fn compaction_events(fixture: &TurnFixture) -> usize {
    current_turn_events(fixture)
        .iter()
        .filter(|event| matches!(event.event, SessionEvent::Compaction { .. }))
        .count()
}

fn compaction_ids(fixture: &TurnFixture) -> Vec<rsia_protocol::EventId> {
    current_turn_events(fixture)
        .iter()
        .filter_map(|event| {
            matches!(event.event, SessionEvent::Compaction { .. }).then_some(event.id)
        })
        .collect()
}

fn budget_input() -> TurnContextInput {
    let mut input = support::turn_fixture::default_input();
    // This catalog input cap leaves exactly 64k after the default window's slack.
    input.model_limits.max_input_tokens = Some(65_280);
    input
}

fn high_context_fixture(history_tokens: u64, current_input: &str) -> TurnFixture {
    let mut fixture = TurnFixture::new_with_input(budget_input(), vec![], "hello");
    fixture.append_message(MessageRole::User, "earlier question");
    let chars = usize::try_from(history_tokens).expect("history padding fits") * 4;
    fixture.append_message(MessageRole::Assistant, &"y".repeat(chars));
    let _ = fixture.advance(vec![], current_input);
    fixture
        .with_context_budget_total(64_000)
        .with_turn_budget(0)
        .with_compaction_rule_only()
        .with_compaction_policy(support::turn_fixture::rule_policy_with_trigger(0.8))
}

fn high_context_empty_fixture(
    responses: Vec<SequenceResponse>,
    below_half: bool,
) -> (TurnFixture, Arc<SequenceProvider>) {
    let probe = TurnFixture::new_with_input(budget_input(), vec![], "hello")
        .with_context_budget_total(64_000);
    let (base, total) = probe.tokens_estimate();
    let target = if below_half {
        total / 2 - 1
    } else {
        total / 2 + 64
    };
    let history_tokens = target.saturating_sub(base).saturating_sub(64);
    let provider = Arc::new(SequenceProvider::new(responses));
    let fixture = high_context_fixture(history_tokens, "hello")
        .with_provider(Arc::clone(&provider) as Arc<dyn Provider>);
    let (tokens, measured_total) = fixture.tokens_estimate();
    assert_eq!(measured_total, total);
    if below_half {
        assert!(tokens < total / 2, "the request is below half: {tokens}");
    } else {
        assert!(
            tokens >= total / 2 && tokens < total * 4 / 5,
            "the request must be between half and the existing trigger: {tokens}"
        );
    }
    assert_eq!(
        compaction_events(&fixture),
        0,
        "initial events: {:?}",
        fixture
            .events()
            .iter()
            .map(|event| event.event.kind())
            .collect::<Vec<_>>()
    );
    (fixture, provider)
}

#[tokio::test]
async fn empty_completion_compacts_at_half_the_effective_window() {
    let (fixture, provider) =
        high_context_empty_fixture(vec![empty_stop(), SequenceResponse::text("done")], false);
    let port = Arc::new(ScriptedCompaction::new(
        &fixture,
        Arc::clone(&provider) as Arc<dyn Provider>,
        CompactionScript::Delegate,
    ));
    let fixture = fixture.with_compaction_port(Arc::clone(&port) as Arc<dyn TurnCompaction>);
    let input = fixture.input_message_id;
    assert_eq!(
        fixture.run(input).await.expect("the turn completes").reason,
        TurnEndReason::Completed
    );
    assert_eq!(provider.calls(), 2);
    assert_eq!(port.calls(), 1);
    let record = &port.records()[0];
    assert!(matches!(record.trigger, Trigger::Threshold));
    assert!(matches!(record.trigger_point, TriggerPoint::TurnBoundary));
    assert_eq!(record.effective_total, 64_000);
    assert!(record.tokens_before >= 32_000 && record.tokens_before < 51_200);
    assert_eq!(
        compaction_events(&fixture),
        1,
        "ids={:?} kinds={:?}",
        compaction_ids(&fixture),
        fixture
            .events()
            .iter()
            .map(|event| event.event.kind())
            .collect::<Vec<_>>()
    );
    let events = current_turn_events(&fixture);
    let compacted = events
        .iter()
        .rposition(|event| matches!(event.event, SessionEvent::Compaction { .. }))
        .expect("one compaction is durable");
    let second_build = events
        .iter()
        .enumerate()
        .filter(|(_, event)| matches!(event.event, SessionEvent::ContextBuilt { .. }))
        .nth(1)
        .map(|(index, _)| index)
        .expect("the second call builds after compaction");
    assert!(compacted < second_build);
    let assistants = current_turn_assistants(&fixture);
    assert_eq!(assistants.len(), 1);
    assert_eq!(message_text(&assistants[0]), "done");
    let last = last_request_message(&provider);
    assert_eq!(last.source.form, None);
    assert_eq!(message_text(&last), EMPTY_VISIBLE_CONTINUATION);
}

#[tokio::test]
async fn empty_completion_below_half_does_not_compact_for_empty_reply() {
    let (fixture, provider) =
        high_context_empty_fixture(vec![empty_stop(), SequenceResponse::text("done")], true);
    let port = Arc::new(ScriptedCompaction::new(
        &fixture,
        Arc::clone(&provider) as Arc<dyn Provider>,
        CompactionScript::Delegate,
    ));
    let fixture = fixture.with_compaction_port(Arc::clone(&port) as Arc<dyn TurnCompaction>);
    let input = fixture.input_message_id;
    assert_eq!(
        fixture.run(input).await.expect("the turn completes").reason,
        TurnEndReason::Completed
    );
    assert_eq!(provider.calls(), 2);
    assert_eq!(
        port.calls(),
        0,
        "records={:?} outcomes={:?}",
        port.records(),
        port.outcomes()
    );
    assert_eq!(compaction_events(&fixture), 0);
}

#[tokio::test]
async fn empty_reply_compaction_skip_or_failure_still_continues() {
    for script in [
        CompactionScript::ProviderFailure,
        CompactionScript::NoSafeBoundary,
    ] {
        let (fixture, provider) =
            high_context_empty_fixture(vec![empty_stop(), SequenceResponse::text("done")], false);
        let port = Arc::new(ScriptedCompaction::new(
            &fixture,
            Arc::clone(&provider) as Arc<dyn Provider>,
            script,
        ));
        let fixture = fixture.with_compaction_port(Arc::clone(&port) as Arc<dyn TurnCompaction>);
        let input = fixture.input_message_id;
        assert_eq!(
            fixture
                .run(input)
                .await
                .expect("the turn still completes")
                .reason,
            TurnEndReason::Completed
        );
        assert_eq!(provider.calls(), 2);
        assert_eq!(
            compaction_events(&fixture),
            0,
            "ids={:?} records={:?} outcomes={:?}",
            compaction_ids(&fixture),
            port.records(),
            port.outcomes()
        );
        assert_eq!(port.calls(), 1);
        assert_eq!(current_turn_assistants(&fixture).len(), 1);
        fixture.log.flush();
        let log = std::fs::read_to_string(fixture.log.path()).expect("log readable");
        let marker = match script {
            CompactionScript::ProviderFailure => "compaction_failed",
            CompactionScript::NoSafeBoundary => "compaction_skipped",
            CompactionScript::Delegate => unreachable!(),
        };
        assert!(log.contains(marker), "{log}");
    }
}

#[tokio::test]
async fn empty_compaction_business_failures_are_attempted_only_once() {
    for script in [
        CompactionScript::ProviderFailure,
        CompactionScript::NoSafeBoundary,
    ] {
        let (fixture, provider) = high_context_empty_fixture(
            vec![empty_stop(), empty_stop(), SequenceResponse::text("done")],
            false,
        );
        let port = Arc::new(ScriptedCompaction::new(
            &fixture,
            Arc::clone(&provider) as Arc<dyn Provider>,
            script,
        ));
        let fixture = fixture.with_compaction_port(Arc::clone(&port) as Arc<dyn TurnCompaction>);
        let input = fixture.input_message_id;
        assert_eq!(
            fixture.run(input).await.expect("the turn completes").reason,
            TurnEndReason::Completed
        );
        assert_eq!(provider.calls(), 3);
        assert_eq!(
            port.calls(),
            1,
            "records={:?} outcomes={:?}",
            port.records(),
            port.outcomes()
        );
        assert_eq!(compaction_events(&fixture), 0);
        let assistants = current_turn_assistants(&fixture);
        assert_eq!(assistants.len(), 1);
        assert_eq!(message_text(&assistants[0]), "done");
    }
}

#[tokio::test]
async fn empty_reply_compaction_runs_at_most_once_per_turn() {
    let (fixture, provider) = high_context_empty_fixture(
        vec![empty_stop(), empty_stop(), SequenceResponse::text("done")],
        false,
    );
    let (tokens, total) = fixture.tokens_estimate();
    assert!(tokens >= total / 2 && tokens < total);
    let port = Arc::new(ScriptedCompaction::new(
        &fixture,
        Arc::clone(&provider) as Arc<dyn Provider>,
        CompactionScript::Delegate,
    ));
    let fixture = fixture.with_compaction_port(Arc::clone(&port) as Arc<dyn TurnCompaction>);
    let input = fixture.input_message_id;
    assert_eq!(
        fixture.run(input).await.expect("the turn completes").reason,
        TurnEndReason::Completed
    );
    assert_eq!(provider.calls(), 3);
    assert_eq!(
        port.calls(),
        1,
        "records={:?} outcomes={:?} events={}",
        port.records(),
        port.outcomes(),
        compaction_events(&fixture)
    );
    assert_eq!(
        compaction_events(&fixture),
        1,
        "ids={:?} kinds={:?}",
        compaction_ids(&fixture),
        fixture
            .events()
            .iter()
            .map(|event| event.event.kind())
            .collect::<Vec<_>>()
    );
    assert_eq!(port.outcomes(), vec!["written"]);
    let assistants = current_turn_assistants(&fixture);
    assert_eq!(assistants.len(), 1);
    assert_eq!(message_text(&assistants[0]), "done");
}

#[tokio::test]
async fn empty_reply_compaction_storage_failures_are_not_swallowed() {
    let (fixture, provider) =
        high_context_empty_fixture(vec![empty_stop(), SequenceResponse::text("done")], false);
    let port = Arc::new(ScriptedCompaction::new(
        &fixture,
        Arc::clone(&provider) as Arc<dyn Provider>,
        CompactionScript::Delegate,
    ));
    let failing = fixture.failing(FailOn::Compaction);
    let fixture = fixture
        .with_compaction_port(Arc::clone(&port) as Arc<dyn TurnCompaction>)
        .with_store(failing);
    let input = fixture.input_message_id;
    let outcome = fixture
        .run(input)
        .await
        .expect("storage failure closes the turn");
    assert_eq!(outcome.reason, TurnEndReason::Failed);
    assert_eq!(provider.calls(), 1);
    assert_eq!(port.calls(), 1);
    assert_eq!(compaction_events(&fixture), 0);

    let (fixture, provider) =
        high_context_empty_fixture(vec![empty_stop(), SequenceResponse::text("done")], false);
    let fail = Arc::new(AtomicBool::new(false));
    let failing = Arc::new(FailReadsAfterEmptyProvider {
        inner: Arc::clone(&provider),
        fail_reads: Arc::clone(&fail),
    });
    let port = Arc::new(ScriptedCompaction::new(
        &fixture,
        Arc::clone(&failing) as Arc<dyn Provider>,
        CompactionScript::Delegate,
    ));
    let original_store = Arc::clone(&fixture.store);
    let fixture = fixture
        .with_provider(failing)
        .with_compaction_port(Arc::clone(&port) as Arc<dyn TurnCompaction>)
        .with_store(Arc::new(FailReadsStore {
            inner: original_store,
            fail,
        }));
    let input = fixture.input_message_id;
    assert!(matches!(
        fixture.run(input).await,
        Err(TurnError::Storage(_))
    ));
    assert_eq!(provider.calls(), 1);
    assert_eq!(port.calls(), 0);
}

#[tokio::test]
async fn length_continuations_still_spend_tool_rounds() {
    let fixture = TurnFixture::new(
        vec![
            rsia_testkit::ScriptedTurn::ToolCalls(vec![read_call()]),
            rsia_testkit::ScriptedTurn::TextWithFinish {
                chunks: vec!["partial".into()],
                finish_reason: FinishReason::Length,
                usage: Usage::default(),
            },
            rsia_testkit::ScriptedTurn::Text {
                chunks: vec!["unused".into()],
                delay: None,
            },
        ],
        "hello",
    );
    let mut fixture = with_fs_read_tool(fixture);
    fixture.max_tool_rounds = 2;
    let provider = Arc::clone(&fixture.provider);
    let outcome = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn closes");
    assert_eq!(outcome.reason, TurnEndReason::BudgetExceeded);
    assert_eq!(provider.calls().len(), 2);
    assert_eq!(assistant_messages(&fixture).len(), 2);
}

#[tokio::test]
async fn length_with_text_still_persists_before_continuing() {
    let (fixture, provider) = sequence_fixture(vec![
        length_text("partial", None),
        SequenceResponse::text("done"),
    ]);
    assert_eq!(
        fixture
            .run(fixture.input_message_id)
            .await
            .expect("the turn completes")
            .reason,
        TurnEndReason::Completed
    );
    assert_eq!(provider.calls(), 2);
    let assistants = assistant_messages(&fixture);
    assert_eq!(
        assistants.iter().map(message_text).collect::<Vec<_>>(),
        vec!["partial", "done"]
    );
}
