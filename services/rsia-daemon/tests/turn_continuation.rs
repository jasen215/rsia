#![allow(dead_code, unused_imports)]
//! Truncated and empty completions continue inside one turn (spec 38.1).
//!
//! Every test drives the real `run_turn` over a temp log, index, and session
//! row, with a provider that serves a different answer per call. The assertions
//! cover what the model receives, what the log keeps, and how the turn ends.

pub mod support;

use std::sync::Arc;

use rsia_core::config::{Compat, ModelSpec, ProviderConfig, RetryPolicy, Timeouts};
use rsia_core::turn::{AbortCause, EMPTY_VISIBLE_CONTINUATION, LENGTH_CONTINUATION};
use rsia_daemon::DaemonDiagnostics;
use rsia_extension::{FinishReason, Provider, Usage};
use rsia_protocol::{
    ContentBlock, ErrorCode, MessageRole, SessionEvent, SessionMessage, Timestamp, TurnEndReason,
};
use rsia_provider::OpenAiCompatibleProvider;
use rsia_provider::transport::Transport;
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
async fn pending_user_input_wins_over_the_empty_prompt() {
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
async fn two_empty_continuations_then_provider_empty_completion() {
    let (fixture, provider) = sequence_fixture(vec![empty_stop(), empty_stop(), empty_stop()]);

    let _ = fixture
        .run(fixture.input_message_id)
        .await
        .expect("the turn closes failed, not with a TurnError");

    assert_eq!(provider.calls(), 3, "the third attempt exhausts the budget");
    assert_eq!(
        turn_end_status(&fixture),
        (
            TurnEndReason::Failed,
            Some(ErrorCode::ProviderEmptyCompletion)
        )
    );
    fixture.log.flush();
    let log = std::fs::read_to_string(fixture.log.path()).expect("log readable");
    assert!(log.contains("continuations_empty=2"), "{log}");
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

#[tokio::test]
async fn a_continuation_compacts_before_the_second_call() {
    // The fold needs an earlier exchange to drop; the turn's own answer stays
    // as the kept recent message.
    let mut base = TurnFixture::new(vec![], "hello");
    base.append_message(MessageRole::User, "earlier question");
    // Leave headroom for the current tool descriptions before the first call.
    base.append_message(MessageRole::Assistant, &"y".repeat(3_900));
    let _ = base.advance(vec![], "");
    let base = base
        .with_turn_budget(0)
        .with_compaction_rule_only()
        .with_context_budget_total(64_000);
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
    let mut base = TurnFixture::new(vec![], "hello");
    base.append_message(MessageRole::User, "earlier question");
    // Leave headroom for the current tool descriptions before the first call.
    base.append_message(MessageRole::Assistant, &"y".repeat(3_900));
    let _ = base.advance(vec![], "");
    let base = base
        .with_turn_budget(0)
        .with_compaction_rule_only()
        .with_context_budget_total(64_000);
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
