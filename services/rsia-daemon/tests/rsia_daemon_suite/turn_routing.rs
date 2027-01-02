#![allow(dead_code, unused_imports)]
//! Routed turns at the method layer (spec 124, AC-1 to AC-10).
//!
//! Every test builds the real data root, reconciles a multi-provider
//! deployment, and starts a turn through `turn.start`. The assertions read the
//! session log the daemon wrote, so each acceptance criterion is judged on the
//! observable the spec names: `route.attempt`/`route.decision` events, the
//! `turn.end` reason and usage, and the scripted calls each candidate received.

#![cfg(unix)]

use crate::support;

use std::collections::BTreeMap;
use std::sync::Arc;

use rsia_core::config::{Compat, ModelSpec, ProviderConfig, RetryPolicy, Timeouts};
use rsia_core::context::compaction::CompactionPolicy;
use rsia_daemon::{ConfigApplyRequest, Handler, RequestMeta};
use rsia_extension::{Provider, ProviderError, ProviderFailure};
use rsia_protocol::{
    CandidateRef, ConfigApplyStatus, ContentBlock, ErrorCode, MessageId, MessageRole,
    MessageSource, PROVIDER_RETRY_KIND, ProviderRetryPayload, ROUTE_ATTEMPT_KIND,
    ROUTE_DECISION_KIND, RouteAttemptOutcome, RouteAttemptPayload, RouteFailure, RouteSkip,
    SessionEvent, SessionMessage, Timestamp, TurnEndReason, TurnId, TurnUsage,
};
use rsia_provider::OpenAiCompatibleProvider;
use rsia_provider::diagnostics::NoDiagnostics;
use rsia_provider::secret::SecretSource;
use rsia_provider::transport::Transport;
use rsia_testkit::sse::{ScriptedChunk, ScriptedResponse, ScriptedTransport};
use rsia_testkit::{ScriptedProvider, ScriptedTurn};
use serde_json::json;
use support::method_fixture::{Fixture, receipt_turn_id, user_message};
use support::turn_fixture::rule_policy_with_trigger;

/// The provider instances a routed fixture reconciles, keyed by `provider_id`.
type ProviderMap = BTreeMap<String, Arc<dyn Provider>>;

/// The scripted handles a test asserts on, keyed by `provider_id`.
type ScriptedHandles = BTreeMap<String, Arc<ScriptedProvider>>;

/// The two-provider deployment the routing acceptance tests start from.
///
/// `a` is preferred and `b` is the fallback. The `# ...-extra` comment lines
/// are splice points: a variant replaces one with the field it needs, which
/// keeps each test's deployment visible next to the test.
pub const ROUTED_CONFIG: &str = r#"
[model]
default_provider = "a"
default_model = "model-a"

[context]
agent_instructions = 4000

[agents.agent-a]
name = "Scout"
workspace_mode = "follow"
# agent-extra

[agents.agent-a.route]
max_attempts = 3

[[agents.agent-a.route.candidates]]
provider_id = "a"
model = "model-a"
# candidate-a-extra

[[agents.agent-a.route.candidates]]
provider_id = "b"
model = "model-b"
# candidate-b-extra

[[providers]]
provider_id = "a"
kind = "openai_compatible"
base_url = "https://a.example.test/v1"
retry = { max_retries = 0, stream_replays = 0 }
# provider-a-extra

[[providers.models]]
model = "model-a"
context_window = 200000
max_output_tokens = 8192
# model-a-extra

[[providers]]
provider_id = "b"
kind = "openai_compatible"
base_url = "https://b.example.test/v1"
retry = { max_retries = 0, stream_replays = 0 }
# provider-b-extra

[[providers.models]]
model = "model-b"
context_window = 200000
max_output_tokens = 8192
# model-b-extra
"#;

/// The same deployment with `b` preferred, for the config-change test.
fn flipped_config() -> String {
    const CANDIDATE_A: &str = "provider_id = \"a\"\nmodel = \"model-a\"";
    const CANDIDATE_B: &str = "provider_id = \"b\"\nmodel = \"model-b\"";
    const DEFAULT_A: &str = "default_provider = \"a\"\ndefault_model = \"model-a\"";
    const DEFAULT_B: &str = "default_provider = \"b\"\ndefault_model = \"model-b\"";
    ROUTED_CONFIG
        .replace(DEFAULT_A, DEFAULT_B)
        .replace(CANDIDATE_A, "@@candidate-a@@")
        .replace(CANDIDATE_B, CANDIDATE_A)
        .replace("@@candidate-a@@", CANDIDATE_B)
}

/// The deployment with one extra candidate `c`, capped at two attempts.
fn three_way_config() -> String {
    let mut document = ROUTED_CONFIG.replace("max_attempts = 3", "max_attempts = 2");
    document = document.replace(
        "# candidate-b-extra",
        "# candidate-b-extra\n\n[[agents.agent-a.route.candidates]]\n\
         provider_id = \"c\"\nmodel = \"model-c\"",
    );
    document.push_str(
        "\n[[providers]]\nprovider_id = \"c\"\nkind = \"openai_compatible\"\n\
         base_url = \"https://c.example.test/v1\"\n\n[[providers.models]]\n\
         model = \"model-c\"\ncontext_window = 200000\nmax_output_tokens = 8192\n",
    );
    document
}

/// [`ROUTED_CONFIG`] whose provider `a` carries an OAuth table and a managed
/// store reference, so its candidate can fail credential resolution (p137 AC-2).
fn oauth_first_route_config() -> String {
    ROUTED_CONFIG.replace(
        "# provider-a-extra",
        "secret_ref = \"store:providers/a\"\n\n[providers.oauth]\n\
         authorization_url = \"https://auth.example/authorize\"\n\
         token_url = \"https://auth.example/token\"\n\
         client_id = \"rsia\"\nscopes = [\"read\"]",
    )
}

/// The deployment with the default model written as the `fast` alias (p148 AC-2).
const ALIAS_DEFAULT_CONFIG: &str = r#"
[model]
default_provider = "a"
default_model = "fast"

[context]
agent_instructions = 4000

[agents.agent-a]
name = "Scout"
workspace_mode = "follow"

[[providers]]
provider_id = "a"
kind = "openai_compatible"
base_url = "https://a.example.test/v1"

[[providers.models]]
model = "model-a"
context_window = 200000
max_output_tokens = 8192

[model_aliases.fast]
provider_id = "a"
model = "model-a"
"#;

/// [`ROUTED_CONFIG`] whose first route candidate is written as the `fast` alias
/// (p148 AC-4).
fn alias_route_config() -> String {
    let mut document = ROUTED_CONFIG.replace(
        "[[agents.agent-a.route.candidates]]\nprovider_id = \"a\"\nmodel = \"model-a\"",
        "[[agents.agent-a.route.candidates]]\nprovider_id = \"a\"\nmodel = \"fast\"",
    );
    document.push_str("\n[model_aliases.fast]\nprovider_id = \"a\"\nmodel = \"model-a\"\n");
    document
}

/// A deployment whose literal model id `fast` must win over the same-named
/// alias (p148 AC-5).
const LITERAL_WINS_CONFIG: &str = r#"
[model]
default_provider = "b"
default_model = "fast"

[context]
agent_instructions = 4000

[agents.agent-a]
name = "Scout"
workspace_mode = "follow"

[[providers]]
provider_id = "a"
kind = "openai_compatible"
base_url = "https://a.example.test/v1"

[[providers.models]]
model = "model-a"
context_window = 200000
max_output_tokens = 8192

[[providers]]
provider_id = "b"
kind = "openai_compatible"
base_url = "https://b.example.test/v1"

[[providers.models]]
model = "fast"
context_window = 200000
max_output_tokens = 8192

[model_aliases.fast]
provider_id = "a"
model = "model-a"
"#;

/// One scripted text turn.
fn text(chunk: &str) -> ScriptedTurn {
    ScriptedTurn::Text {
        chunks: vec![chunk.into()],
        delay: None,
    }
}

/// One provider error with the given terminal class.
fn failed(failure: ProviderFailure, retry_after_ms: Option<u64>) -> ScriptedTurn {
    ScriptedTurn::Error(ProviderError::Classified {
        failure,
        retry_after_ms,
    })
}

/// The provider map reconciliation reads, plus the handles a test asserts on.
fn scripted_providers(specs: &[(&str, Vec<ScriptedTurn>)]) -> (ProviderMap, ScriptedHandles) {
    let mut by_id: ProviderMap = BTreeMap::new();
    let mut handles = BTreeMap::new();
    for (id, turns) in specs {
        let provider = Arc::new(ScriptedProvider::new(turns.clone()));
        by_id.insert((*id).to_owned(), Arc::clone(&provider) as Arc<dyn Provider>);
        handles.insert((*id).to_owned(), provider);
    }
    (by_id, handles)
}

/// Every `route.attempt` payload in the session log, in write order.
fn attempts(fixture: &Fixture) -> Vec<RouteAttemptPayload> {
    fixture
        .events()
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::Custom { kind, payload, .. } if kind == ROUTE_ATTEMPT_KIND => {
                serde_json::from_value(payload).expect("a route.attempt payload")
            }
            _ => None,
        })
        .collect()
}

/// Every `provider.retry` payload in the session log, in write order.
fn retry_payloads(fixture: &Fixture) -> Vec<ProviderRetryPayload> {
    fixture
        .events()
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::Custom { kind, payload, .. } if kind == PROVIDER_RETRY_KIND => {
                Some(serde_json::from_value(payload).expect("a provider.retry payload"))
            }
            _ => None,
        })
        .collect()
}

/// The `turn.end` event for `turn_id`.
fn turn_end(fixture: &Fixture, turn_id: TurnId) -> (TurnEndReason, Option<TurnUsage>) {
    fixture
        .events()
        .into_iter()
        .find_map(|event| match event.event {
            SessionEvent::TurnEnd {
                turn_id: ended,
                reason,
                usage,
                ..
            } if ended == turn_id => Some((reason, usage)),
            _ => None,
        })
        .expect("the turn has a turn.end event")
}

/// The `turn.end.error_code` for `turn_id`.
fn turn_end_code(fixture: &Fixture, turn_id: TurnId) -> ErrorCode {
    fixture
        .events()
        .into_iter()
        .find_map(|event| match event.event {
            SessionEvent::TurnEnd {
                turn_id: ended,
                error_code,
                ..
            } if ended == turn_id => error_code,
            _ => None,
        })
        .expect("the turn has a turn.end event")
}

/// How many `Compaction` events the session log holds.
fn compactions(fixture: &Fixture) -> usize {
    fixture
        .events()
        .into_iter()
        .filter(|event| matches!(event.event, SessionEvent::Compaction { .. }))
        .count()
}

/// Whether `candidate` is cooling on the daemon's shared table.
fn is_cooling(fixture: &Fixture, candidate: &CandidateRef) -> bool {
    let now_ms = u64::try_from(fixture.runtime.clock.now().as_millis()).unwrap_or(0);
    fixture
        .runtime
        .route_cooldowns
        .is_cooling(candidate, now_ms)
}

/// The preferred candidate of [`ROUTED_CONFIG`].
fn preferred() -> CandidateRef {
    CandidateRef {
        provider_id: "a".into(),
        model: "model-a".into(),
    }
}

/// A rule policy whose pre-call trigger never fires, so the turn reaches the
/// provider and the overflow branch is what compacts.
fn overflow_policy() -> CompactionPolicy {
    rule_policy_with_trigger(0.99)
}

/// Append a transcript the overflow fold can profitably shrink.
///
/// The messages land before `turn.start`, so the frozen build sees them as
/// ordinary history and the fold has a boundary to move.
fn oversized_history(fixture: &Fixture) {
    for (role, text) in [
        (MessageRole::User, "the oldest user text marker".to_owned()),
        (MessageRole::Assistant, "filler ".repeat(30_000)),
        (MessageRole::User, "the latest question marker".to_owned()),
    ] {
        let message = SessionMessage::new(
            MessageId::new(),
            role,
            vec![ContentBlock::Text { text }],
            MessageSource {
                producer: "fixture".into(),
                form: None,
            },
            None,
            false,
            Timestamp::from_millis(1_760_000_000_000),
        )
        .expect("the fixture history message is valid");
        fixture.emit(SessionEvent::Message(message));
    }
}

/// Every assistant message's concatenated text.
fn message_texts(fixture: &Fixture) -> Vec<String> {
    fixture
        .events()
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::Message(message) => Some(
                message
                    .content
                    .iter()
                    .filter_map(|block| match block {
                        ContentBlock::Text { text } => Some(text.as_str()),
                        _ => None,
                    })
                    .collect::<String>(),
            ),
            _ => None,
        })
        .collect()
}

/// The attempts made for `provider_id`.
fn attempts_for<'a>(
    all: &'a [RouteAttemptPayload],
    provider_id: &str,
) -> Vec<&'a RouteAttemptPayload> {
    all.iter()
        .filter(|attempt| attempt.candidate.provider_id == provider_id)
        .collect()
}

/// AC-1: a rate-limited preferred candidate falls back before any delta.
#[tokio::test]
async fn ac1_a_rate_limited_primary_falls_back_before_any_delta() {
    let (providers, handles) = scripted_providers(&[
        ("a", vec![failed(ProviderFailure::RateLimited, Some(1_000))]),
        ("b", vec![text("answered")]),
    ]);
    let mut fixture = Fixture::new_routed(ROUTED_CONFIG, providers);

    let turn_id = fixture.run_turn("hello").await;
    let decision = fixture.route_decision(turn_id).await;

    let (reason, _) = turn_end(&fixture, turn_id);
    assert_eq!(reason, TurnEndReason::Completed, "the fallback completed");
    handles["a"].assert_call_count(1);
    handles["b"].assert_call_count(1);

    let all = attempts(&fixture);
    assert_eq!(all.len(), 2, "one attempt per candidate");
    assert_eq!(
        all[0].outcome,
        RouteAttemptOutcome::FailedBeforeDelta {
            reason: RouteFailure::RateLimited
        }
    );
    assert_eq!(all[1].outcome, RouteAttemptOutcome::Committed);
    assert_eq!(
        decision.committed,
        Some(1),
        "the second candidate committed"
    );
}

/// AC-7 (p171): every candidate exhausting quota ends the turn with code 1052,
/// and each candidate is tried exactly once.
#[tokio::test]
async fn ac7_a_turn_whose_candidates_all_exhaust_quota_ends_with_1052() {
    let (providers, handles) = scripted_providers(&[
        ("a", vec![failed(ProviderFailure::QuotaExceeded, None)]),
        ("b", vec![failed(ProviderFailure::QuotaExceeded, None)]),
    ]);
    let mut fixture = Fixture::new_routed(ROUTED_CONFIG, providers);

    let turn_id = fixture.run_turn("hello").await;

    let (reason, _) = turn_end(&fixture, turn_id);
    assert_eq!(reason, TurnEndReason::Failed);
    assert_eq!(
        turn_end_code(&fixture, turn_id),
        ErrorCode::ProviderQuotaExceeded
    );
    handles["a"].assert_call_count(1);
    handles["b"].assert_call_count(1);
    let all = attempts(&fixture);
    assert_eq!(all.len(), 2, "one attempt per candidate, none retried");
    for attempt in &all {
        assert_eq!(
            attempt.outcome,
            RouteAttemptOutcome::FailedBeforeDelta {
                reason: RouteFailure::QuotaExceeded
            }
        );
    }
}

/// AC-2: a failure after the first delta does not fall back.
#[tokio::test]
async fn ac2_a_failure_after_delta_does_not_fall_back() {
    let (providers, handles) = scripted_providers(&[
        (
            "a",
            vec![ScriptedTurn::TextThenError {
                chunks: vec!["part".into()],
                error: ProviderError::Classified {
                    failure: ProviderFailure::ServerError,
                    retry_after_ms: None,
                },
            }],
        ),
        ("b", vec![text("unused")]),
    ]);
    let mut fixture = Fixture::new_routed(ROUTED_CONFIG, providers);

    let turn_id = fixture.run_turn("hello").await;
    let decision = fixture.route_decision(turn_id).await;

    let (reason, _) = turn_end(&fixture, turn_id);
    assert_eq!(reason, TurnEndReason::Failed, "a mid-stream failure fails");
    handles["b"].assert_call_count(0);
    assert!(
        message_texts(&fixture).iter().any(|text| text == "part"),
        "the partial output is kept"
    );

    let all = attempts(&fixture);
    let last = all.last().expect("the failed attempt was recorded");
    assert_eq!(
        last.outcome,
        RouteAttemptOutcome::FailedAfterDelta {
            reason: RouteFailure::ServerError
        }
    );
    assert_eq!(
        decision.committed,
        Some(0),
        "the delta-producing candidate owns the turn"
    );
}

/// AC-2 (p175): the preferred candidate overflowing switches before any delta
/// and leaves no cooldown behind.
#[tokio::test]
async fn ac2_a_context_overflow_switches_before_any_delta_without_cooling() {
    let (providers, handles) = scripted_providers(&[
        (
            "a",
            vec![ScriptedTurn::Error(ProviderError::ContextOverflow)],
        ),
        ("b", vec![text("answered")]),
    ]);
    let mut fixture = Fixture::new_routed(ROUTED_CONFIG, providers);

    let turn_id = fixture.run_turn("hello").await;
    let decision = fixture.route_decision(turn_id).await;

    let (reason, _) = turn_end(&fixture, turn_id);
    assert_eq!(reason, TurnEndReason::Completed, "the fallback completed");
    handles["a"].assert_call_count(1);
    handles["b"].assert_call_count(1);
    assert_eq!(
        decision.committed,
        Some(1),
        "the second candidate committed"
    );
    let all = attempts(&fixture);
    assert_eq!(
        all[0].outcome,
        RouteAttemptOutcome::FailedBeforeDelta {
            reason: RouteFailure::ContextOverflow
        }
    );
    assert_eq!(all[1].outcome, RouteAttemptOutcome::Committed);
    assert!(
        !is_cooling(&fixture, &preferred()),
        "an overflow must not cool the candidate (p175 R3)"
    );
}

/// AC-3 (p175): a switch that fits costs no compaction at all.
#[tokio::test]
async fn ac3_a_switch_that_fits_compacts_nothing() {
    let (providers, handles) = scripted_providers(&[
        (
            "a",
            vec![ScriptedTurn::Error(ProviderError::ContextOverflow)],
        ),
        ("b", vec![text("answered")]),
    ]);
    let mut fixture =
        Fixture::new_routed_with_compaction(ROUTED_CONFIG, providers, overflow_policy());

    let turn_id = fixture.run_turn("hello").await;

    let (reason, _) = turn_end(&fixture, turn_id);
    assert_eq!(reason, TurnEndReason::Completed);
    handles["a"].assert_call_count(1);
    handles["b"].assert_call_count(1);
    assert_eq!(
        compactions(&fixture),
        0,
        "a fitting candidate needs no fold"
    );
    assert!(
        message_texts(&fixture)
            .iter()
            .any(|text| text == "answered"),
        "the history is untouched: the answer is the fallback's own output"
    );
}

/// AC-5 (p175): an overflow after the first delta does not switch candidates.
#[tokio::test]
async fn ac5_an_overflow_after_a_delta_does_not_switch() {
    let (providers, handles) = scripted_providers(&[
        (
            "a",
            vec![ScriptedTurn::TextThenError {
                chunks: vec!["part".into()],
                error: ProviderError::ContextOverflow,
            }],
        ),
        ("b", vec![text("unused")]),
    ]);
    let mut fixture = Fixture::new_routed(ROUTED_CONFIG, providers);

    let turn_id = fixture.run_turn("hello").await;

    let (reason, _) = turn_end(&fixture, turn_id);
    assert_eq!(reason, TurnEndReason::Failed);
    assert_eq!(
        turn_end_code(&fixture, turn_id),
        ErrorCode::ProviderContextOverflow
    );
    handles["b"].assert_call_count(0);
    assert!(
        message_texts(&fixture).iter().any(|text| text == "part"),
        "the partial output is kept (p124 rule 4)"
    );
    let all = attempts(&fixture);
    let last = all.last().expect("the failed attempt was recorded");
    assert_eq!(
        last.outcome,
        RouteAttemptOutcome::FailedAfterDelta {
            reason: RouteFailure::ContextOverflow
        }
    );
}

/// AC-4 (p175): every candidate overflowing compacts exactly once, the retry
/// walks the whole order again, and a second exhaustion fails with 1051.
#[tokio::test]
async fn ac4_all_candidates_overflowing_compacts_once_then_fails_with_1051() {
    let overflow = || ScriptedTurn::Error(ProviderError::ContextOverflow);
    let (providers, handles) = scripted_providers(&[
        ("a", vec![overflow(), overflow()]),
        ("b", vec![overflow(), overflow()]),
    ]);
    let mut fixture =
        Fixture::new_routed_with_compaction(ROUTED_CONFIG, providers, overflow_policy());
    oversized_history(&fixture);

    let turn_id = fixture.run_turn("hello").await;

    let (reason, _) = turn_end(&fixture, turn_id);
    assert_eq!(reason, TurnEndReason::Failed);
    assert_eq!(
        turn_end_code(&fixture, turn_id),
        ErrorCode::ProviderContextOverflow
    );
    assert_eq!(compactions(&fixture), 1, "one fold for the whole turn");
    handles["a"].assert_call_count(2);
    handles["b"].assert_call_count(2);
    let all = attempts(&fixture);
    assert_eq!(all.len(), 4, "two candidates in each of the two rounds");
    for attempt in &all {
        assert_eq!(
            attempt.outcome,
            RouteAttemptOutcome::FailedBeforeDelta {
                reason: RouteFailure::ContextOverflow
            }
        );
    }
}

/// AC-7 (p175): every candidate overflowing with no profitable boundary fails
/// the turn with 1051 and tries each candidate once.
#[tokio::test]
async fn ac7_all_candidates_overflowing_without_a_boundary_fails_with_1051() {
    let policy = CompactionPolicy {
        keep_recent_tokens: u64::MAX,
        ..overflow_policy()
    };
    let overflow = || ScriptedTurn::Error(ProviderError::ContextOverflow);
    let (providers, handles) =
        scripted_providers(&[("a", vec![overflow()]), ("b", vec![overflow()])]);
    let mut fixture = Fixture::new_routed_with_compaction(ROUTED_CONFIG, providers, policy);
    oversized_history(&fixture);

    let turn_id = fixture.run_turn("hello").await;

    let (reason, _) = turn_end(&fixture, turn_id);
    assert_eq!(reason, TurnEndReason::Failed);
    assert_eq!(
        turn_end_code(&fixture, turn_id),
        ErrorCode::ProviderContextOverflow
    );
    handles["a"].assert_call_count(1);
    handles["b"].assert_call_count(1);
    assert_eq!(
        compactions(&fixture),
        0,
        "a keep floor above the transcript leaves no boundary, so nothing folds"
    );
}

/// AC-3: a candidate without the required capability is skipped without a
/// request.
#[tokio::test]
async fn ac3_an_image_route_skips_a_candidate_without_vision() {
    let document = ROUTED_CONFIG
        .replace("# model-a-extra", "capabilities = [\"tools\"]")
        .replace(
            "# candidate-a-extra",
            "required_capabilities = [\"vision\"]",
        );
    let (providers, handles) =
        scripted_providers(&[("a", vec![text("unused")]), ("b", vec![text("answered")])]);
    let mut fixture = Fixture::new_routed(&document, providers);

    let turn_id = fixture.run_turn("describe this image").await;

    let (reason, _) = turn_end(&fixture, turn_id);
    assert_eq!(reason, TurnEndReason::Completed);
    handles["a"].assert_call_count(0);
    handles["b"].assert_call_count(1);

    let all = attempts(&fixture);
    assert_eq!(
        all[0].outcome,
        RouteAttemptOutcome::Skipped {
            reason: RouteSkip::Capability
        }
    );
}

/// AC-4: a candidate outside the agent's grant is not attempted, and the turn
/// does not widen the grant.
#[tokio::test]
async fn ac4_a_candidate_outside_the_agent_grant_is_not_attempted() {
    let document = ROUTED_CONFIG.replace("# agent-extra", "allowed_provider_ids = [\"a\"]");
    let (providers, handles) = scripted_providers(&[
        ("a", vec![failed(ProviderFailure::ServerError, None)]),
        ("b", vec![text("unauthorized")]),
    ]);
    let mut fixture = Fixture::new_routed(&document, providers);

    let turn_id = fixture.run_turn("hello").await;
    let decision = fixture.route_decision(turn_id).await;

    let (reason, _) = turn_end(&fixture, turn_id);
    assert_eq!(reason, TurnEndReason::Failed);
    handles["a"].assert_call_count(1);
    handles["b"].assert_call_count(0);
    assert_eq!(decision.committed, None);

    let all = attempts(&fixture);
    let outside = attempts_for(&all, "b");
    assert_eq!(outside.len(), 1, "the excluded candidate is attributed");
    assert_eq!(
        outside[0].outcome,
        RouteAttemptOutcome::Skipped {
            reason: RouteSkip::OutsideGrant
        }
    );
}

/// AC-5: a config change only affects the next turn.
#[tokio::test]
async fn ac5_a_config_change_only_affects_the_next_turn() {
    let (providers, _handles) =
        scripted_providers(&[("a", vec![text("first")]), ("b", vec![text("second")])]);
    let mut fixture = Fixture::new_routed(ROUTED_CONFIG, providers);

    let first = fixture.run_turn("hello").await;
    let first_decision = fixture.route_decision(first).await;
    assert_eq!(
        first_decision
            .order
            .iter()
            .map(|candidate| candidate.provider_id.as_str())
            .collect::<Vec<_>>(),
        vec!["a", "b"]
    );

    let applied = fixture
        .config
        .apply(ConfigApplyRequest {
            generation: None,
            dry_run: false,
            content: Some(flipped_config()),
            expected_version: None,
        })
        .expect("the flipped deployment applies");
    assert_eq!(applied.status, ConfigApplyStatus::Applied);

    let second = fixture.run_turn("again").await;
    let second_decision = fixture.route_decision(second).await;

    // The first turn's frozen order is still on its own decision, even though
    // the published order changed before it was read.
    let first_after = fixture.route_decision(first).await;
    assert_eq!(
        first_after
            .order
            .iter()
            .map(|candidate| candidate.provider_id.as_str())
            .collect::<Vec<_>>(),
        vec!["a", "b"],
        "turn 1 keeps the order it froze"
    );
    assert_eq!(
        second_decision
            .order
            .iter()
            .map(|candidate| candidate.provider_id.as_str())
            .collect::<Vec<_>>(),
        vec!["b", "a"],
        "turn 2 reads the flipped order"
    );
}

/// AC-6: a failed attempt bills the turn budget.
#[tokio::test]
async fn ac6_failed_attempts_bill_the_turn_budget() {
    let document = ROUTED_CONFIG.replace("# agent-extra", "budget = { tokens_in = 1 }");
    let (providers, handles) = scripted_providers(&[
        ("a", vec![failed(ProviderFailure::RateLimited, None)]),
        ("b", vec![text("answered")]),
    ]);
    let mut fixture = Fixture::new_routed(&document, providers);

    let turn_id = fixture.run_turn("hello").await;

    let (reason, usage) = turn_end(&fixture, turn_id);
    assert_eq!(reason, TurnEndReason::Completed);
    handles["b"].assert_call_count(1);

    let all = attempts(&fixture);
    let failed = attempts_for(&all, "a");
    let failed_usage = failed[0]
        .usage
        .as_ref()
        .expect("the failed attempt records its estimate");
    assert!(
        failed_usage.estimated,
        "a failed attempt is billed as an estimate"
    );
    let total = usage.expect("the turn reports usage");
    assert_eq!(total.attempts, 2);
    assert!(
        total.budget.tokens_in >= failed_usage.budget.tokens_in,
        "the turn bills at least the failed attempt: {} >= {}",
        total.budget.tokens_in,
        failed_usage.budget.tokens_in
    );
    assert!(
        total.budget.tokens_in >= 1,
        "the failed attempt spends the configured input budget"
    );
}

#[tokio::test]
async fn session_input_budget_stops_before_the_next_candidate() {
    let document = ROUTED_CONFIG.replace("# agent-extra", "session_budget = { tokens_in = 1 }");
    let (providers, handles) = scripted_providers(&[
        ("a", vec![failed(ProviderFailure::RateLimited, None)]),
        ("b", vec![text("must not run")]),
    ]);
    let mut fixture = Fixture::new_routed(&document, providers);

    let turn_id = fixture.run_turn("hello").await;
    let (reason, usage) = turn_end(&fixture, turn_id);
    assert_eq!(reason, TurnEndReason::BudgetExceeded);
    assert_eq!(usage.unwrap().attempts, 1);
    handles["a"].assert_call_count(1);
    handles["b"].assert_call_count(0);
}

/// AC-6: `max_attempts` and the budget are both caps; the attempt cap stops
/// before the third candidate when it is the one reached first.
#[tokio::test]
async fn ac6_max_attempts_stops_before_the_budget() {
    let (providers, handles) = scripted_providers(&[
        ("a", vec![failed(ProviderFailure::RateLimited, None)]),
        ("b", vec![failed(ProviderFailure::ServerError, None)]),
        ("c", vec![text("never")]),
    ]);
    let mut fixture = Fixture::new_routed(&three_way_config(), providers);

    let turn_id = fixture.run_turn("hello").await;

    let (reason, _) = turn_end(&fixture, turn_id);
    assert_eq!(reason, TurnEndReason::Failed);
    handles["a"].assert_call_count(1);
    handles["b"].assert_call_count(1);
    handles["c"].assert_call_count(0);
    assert_eq!(attempts(&fixture).len(), 2, "only two attempts were made");
}

/// AC-7: the same candidates, grant, and cooldown state resolve the same order.
#[tokio::test]
async fn ac7_the_same_state_resolves_the_same_order() {
    let (providers, handles) = scripted_providers(&[
        (
            "a",
            vec![
                failed(ProviderFailure::RateLimited, Some(60_000)),
                failed(ProviderFailure::RateLimited, Some(60_000)),
            ],
        ),
        ("b", vec![text("one"), text("two")]),
    ]);
    let mut fixture = Fixture::new_routed(ROUTED_CONFIG, providers);

    let first = fixture.run_turn("hello").await;
    let first_decision = fixture.route_decision(first).await;
    // `a` is cooling after the first turn, so the second turn filters it but
    // must not reorder the plan.
    let second = fixture.run_turn("again").await;
    let second_decision = fixture.route_decision(second).await;

    assert_eq!(
        first_decision.order, second_decision.order,
        "the frozen order is stable across resolutions"
    );
    assert_eq!(
        first_decision
            .order
            .iter()
            .map(|candidate| candidate.provider_id.as_str())
            .collect::<Vec<_>>(),
        vec!["a", "b"]
    );
    // `a` was attempted once and then cooled; `b` served both turns.
    handles["a"].assert_call_count(1);
    handles["b"].assert_call_count(2);
    let all = attempts(&fixture);
    assert_eq!(all.len(), 4, "two attempts per turn");
    assert_eq!(
        all[2].outcome,
        RouteAttemptOutcome::Skipped {
            reason: RouteSkip::Cooldown
        },
        "the cooled candidate is skipped, not reordered"
    );
}

/// AC-8: the audit is attributable and carries no credential.
#[tokio::test]
async fn ac8_route_events_carry_no_credential() {
    const SECRET: &str = "sk-p124-secret";
    let document = ROUTED_CONFIG.replace("# provider-a-extra", "secret_ref = \"keychain:a\"");
    let (providers, handles) =
        scripted_providers(&[("a", vec![text("answered")]), ("b", vec![text("unused")])]);
    let mut fixture = Fixture::new_routed(&document, providers);
    fixture.insert_secret(
        SecretSource::Keychain {
            provider_id: "a".into(),
        },
        SECRET,
    );

    let turn_id = fixture.run_turn("hello").await;
    let decision = fixture.route_decision(turn_id).await;

    handles["a"].assert_call_count(1);
    let all = attempts(&fixture);
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].candidate.provider_id, "a");
    assert_eq!(all[0].outcome, RouteAttemptOutcome::Committed);
    assert!(
        all[0].usage.is_some(),
        "the committed attempt records its usage"
    );
    assert_eq!(decision.order.len(), 2, "the decision names the candidates");

    let serialized = serde_json::to_string(&fixture.events()).expect("the log serializes");
    assert!(
        !serialized.contains(SECRET),
        "no event carries the credential"
    );
}

/// AC-9: a credential failure on one candidate does not block the next.
#[tokio::test]
async fn ac9_candidate_a_credential_failure_does_not_block_candidate_b() {
    let document = ROUTED_CONFIG.replace("# provider-a-extra", "secret_ref = \"keychain:a\"");
    let (providers, handles) =
        scripted_providers(&[("a", vec![text("unused")]), ("b", vec![text("answered")])]);
    let mut fixture = Fixture::new_routed(&document, providers);

    let turn_id = fixture.run_turn("hello").await;
    let decision = fixture.route_decision(turn_id).await;

    let (reason, _) = turn_end(&fixture, turn_id);
    assert_eq!(reason, TurnEndReason::Completed);
    handles["a"].assert_call_count(0);
    handles["b"].assert_call_count(1);
    assert_eq!(
        attempts(&fixture)[0].outcome,
        RouteAttemptOutcome::Skipped {
            reason: RouteSkip::CredentialMissing
        }
    );
    assert_eq!(decision.committed, Some(1));
}

/// p137 AC-2/AC-4: an OAuth bundle that cannot be renewed is a credential
/// skip, not a turn failure. Provider `a` holds an expired bundle with no
/// refresh token, so the manager reports it unusable; the router records
/// `CredentialMissing` and provider `b` answers. The `Permanent` branch itself
/// is covered at the manager layer by
/// `a_permanent_rejection_is_not_retried_until_the_bundle_changes`.
#[tokio::test]
async fn ac9_an_unrenewable_oauth_bundle_is_a_credential_skip() {
    let (providers, handles) =
        scripted_providers(&[("a", vec![text("unused")]), ("b", vec![text("answered")])]);
    let mut fixture = Fixture::new_routed(&oauth_first_route_config(), providers);
    fixture.insert_secret(
        SecretSource::Store {
            entry_id: "providers/a".into(),
        },
        r#"oat1:{"access_token":"old","expires_at":0}"#,
    );

    let turn_id = fixture.run_turn("hello").await;
    let decision = fixture.route_decision(turn_id).await;

    let (reason, _) = turn_end(&fixture, turn_id);
    assert_eq!(reason, TurnEndReason::Completed);
    handles["a"].assert_call_count(0);
    handles["b"].assert_call_count(1);
    assert_eq!(
        attempts(&fixture)[0].outcome,
        RouteAttemptOutcome::Skipped {
            reason: RouteSkip::CredentialMissing
        }
    );
    assert_eq!(decision.committed, Some(1));
}

/// AC-10: cancellation wins over fallback after a delta.
///
/// The spec's observables are that the turn is recorded as `Cancelled`, the
/// next candidate is not attempted, and the partial output stays attributable.
/// A cancelled in-flight attempt is dropped by the turn loop, so it may leave
/// no `route.attempt`; the router records the commit at the first delta
/// instead, so `route.decision.committed` names the candidate that produced
/// the partial text.
#[tokio::test]
async fn ac10_cancel_wins_over_fallback() {
    let (providers, handles) = scripted_providers(&[
        (
            "a",
            vec![ScriptedTurn::TextThenHang {
                chunks: vec!["part".into()],
            }],
        ),
        ("b", vec![text("unused")]),
    ]);
    let mut fixture = Fixture::new_routed(ROUTED_CONFIG, providers);

    let handler = fixture.handler();
    let (params, _) = user_message("hello");
    let receipt = handler
        .handle(params, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("turn.start is served");
    let turn_id = receipt_turn_id(&receipt);

    // The delta arrives before the candidate hangs, so the cancel lands with a
    // delta already produced.
    fixture.notification("message.delta").await;
    let ack = fixture
        .cancel_handler()
        .handle(
            json!({ "turn_id": turn_id }),
            &RequestMeta::default(),
            &fixture.conn(),
        )
        .await
        .expect("turn.cancel is served");
    assert_eq!(ack, json!({ "accepted": true, "idempotent_replay": false }));

    let finished = fixture.notification("turn.finished").await;
    assert_eq!(finished.params["payload"]["reason"], "cancelled");
    let decision = fixture.route_decision(turn_id).await;

    let (reason, _) = turn_end(&fixture, turn_id);
    assert_eq!(reason, TurnEndReason::Cancelled);
    // The cancel drops the in-flight future, so the scripted call is recorded
    // only when the provider future completed before the cancel token was
    // polled. Either way at most one attempt reached `a`.
    assert!(handles["a"].calls().len() <= 1);
    handles["b"].assert_call_count(0);

    let all = attempts(&fixture);
    assert!(
        all.iter()
            .all(|attempt| attempt.candidate.provider_id != "b"),
        "the fallback was never attempted"
    );
    for attempt in &all {
        assert_eq!(
            attempt.outcome,
            RouteAttemptOutcome::FailedAfterDelta {
                reason: RouteFailure::Cancelled
            },
            "a recorded attempt is the cancelled one"
        );
    }
    assert_eq!(
        decision
            .order
            .iter()
            .map(|candidate| candidate.provider_id.as_str())
            .collect::<Vec<_>>(),
        vec!["a", "b"],
        "the frozen order is unchanged"
    );
    assert_eq!(
        decision.committed,
        Some(0),
        "the delta committed candidate a before the cancel landed"
    );
}

/// A context without a route keeps the single-provider path and writes no
/// route audit events.
#[tokio::test]
async fn a_single_provider_turn_writes_no_route_events() {
    let mut fixture = Fixture::new(vec![ScriptedTurn::Text {
        chunks: vec!["hi".into()],
        delay: None,
    }]);
    let handler = fixture.handler();
    let (params, _) = user_message("hello");
    handler
        .handle(params, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("turn.start is served");
    fixture.notification("turn.finished").await;

    let events = fixture.events();
    let route_custom = |kind: &str| {
        events.iter().any(|event| {
            matches!(&event.event, SessionEvent::Custom { kind: recorded, .. } if recorded == kind)
        })
    };
    assert!(!route_custom(ROUTE_ATTEMPT_KIND), "no route.attempt");
    assert!(!route_custom(ROUTE_DECISION_KIND), "no route.decision");
}

/// p148 AC-2: a default written as an alias reaches the provider request as its
/// concrete pair.
#[tokio::test]
async fn ac2_an_alias_default_reaches_the_provider_request() {
    let (providers, handles) = scripted_providers(&[("a", vec![text("answered")])]);
    let mut fixture = Fixture::new_routed(ALIAS_DEFAULT_CONFIG, providers);

    let _turn_id = fixture.run_turn("hello").await;

    let calls = handles["a"].calls();
    assert_eq!(calls.len(), 1, "the default candidate is attempted once");
    assert_eq!(
        calls[0].model, "model-a",
        "the request carries the concrete model"
    );
}

/// p148 AC-4: a route candidate written as an alias is attempted and reported
/// as its concrete pair.
#[tokio::test]
async fn ac4_an_alias_route_candidate_is_reported_concrete() {
    let (providers, handles) =
        scripted_providers(&[("a", vec![text("answered")]), ("b", vec![text("fallback")])]);
    let mut fixture = Fixture::new_routed(&alias_route_config(), providers);

    let turn_id = fixture.run_turn("hello").await;
    let decision = fixture.route_decision(turn_id).await;
    let all = attempts(&fixture);

    let expected = CandidateRef {
        provider_id: "a".into(),
        model: "model-a".into(),
    };
    assert_eq!(decision.order.first(), Some(&expected));
    assert_eq!(all[0].candidate, expected);
    handles["a"].assert_call_count(1);
    handles["b"].assert_call_count(0);
    assert!(
        !serde_json::to_string(&decision)
            .expect("decision json")
            .contains("fast")
            && !serde_json::to_string(&all[0])
                .expect("attempt json")
                .contains("fast"),
        "neither route event carries the alias"
    );
}

/// p148 AC-5: a listed literal model id wins over a same-named alias, including
/// in the request body.
#[tokio::test]
async fn ac5_a_literal_model_id_wins_over_an_alias() {
    let (providers, handles) =
        scripted_providers(&[("a", vec![text("alias")]), ("b", vec![text("literal")])]);
    let mut fixture = Fixture::new_routed(LITERAL_WINS_CONFIG, providers);

    let _turn_id = fixture.run_turn("hello").await;

    let calls = handles["b"].calls();
    assert_eq!(calls.len(), 1, "the literal provider is attempted");
    assert_eq!(calls[0].model, "fast", "the literal id is sent verbatim");
    handles["a"].assert_call_count(0);
}

/// AC-7: the same candidate replays before the route switches.
#[tokio::test]
async fn ac7_a_zero_commit_candidate_replays_before_the_route_switches() {
    let transport = Arc::new(ScriptedTransport::new(vec![
        ScriptedResponse::sse(200, vec![ScriptedChunk::Error("reset".into())]),
        ScriptedResponse::sse(200, vec![ScriptedChunk::Error("reset".into())]),
    ]));
    let config = ProviderConfig {
        provider_id: "a".into(),
        kind: "openai_compatible".into(),
        base_url: "https://a.example.test/v1".into(),
        models: vec![ModelSpec {
            model: "model-a".into(),
            label: None,
            context_window: 200_000,
            max_output_tokens: 8_192,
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
    let real = Arc::new(
        OpenAiCompatibleProvider::new(
            Arc::new(config),
            Arc::clone(&transport) as Arc<dyn Transport>,
            Arc::new(NoDiagnostics),
        )
        .expect("the adapter builds"),
    );
    let (mut providers, handles) = scripted_providers(&[("b", vec![text("answered")])]);
    providers.insert("a".into(), real as Arc<dyn Provider>);
    let mut fixture = Fixture::new_routed(ROUTED_CONFIG, providers);

    let turn_id = fixture.run_turn("hello").await;
    let decision = fixture.route_decision(turn_id).await;

    assert_eq!(
        transport.request_count(),
        2,
        "the same candidate was replayed once before the switch"
    );
    let requests = transport.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[0], requests[1],
        "the replay resends the identical request"
    );
    handles["b"].assert_call_count(1);
    let all = attempts(&fixture);
    assert_eq!(all.len(), 2, "one route.attempt per candidate call");
    assert_eq!(
        all[0].outcome,
        RouteAttemptOutcome::FailedBeforeDelta {
            reason: RouteFailure::ServerError
        }
    );
    assert_eq!(all[1].outcome, RouteAttemptOutcome::Committed);
    assert_eq!(decision.committed, Some(1));
    assert_eq!(turn_end(&fixture, turn_id).0, TurnEndReason::Completed);
}

#[tokio::test]
async fn a_candidate_switch_writes_one_retry_summary() {
    let (providers, handles) = scripted_providers(&[
        (
            "a",
            vec![ScriptedTurn::Error(ProviderError::ProviderUnavailable)],
        ),
        ("b", vec![text("answered")]),
    ]);
    let mut fixture = Fixture::new_routed(ROUTED_CONFIG, providers);

    let turn_id = fixture.run_turn("hello").await;
    let summaries = retry_payloads(&fixture);

    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].attempts, 1);
    assert!(summaries[0].message.contains("from a/model-a"));
    assert!(summaries[0].message.contains("provider_unavailable"));
    assert_eq!(attempts(&fixture).len(), 2);
    assert_eq!(turn_end(&fixture, turn_id).0, TurnEndReason::Completed);
    handles["b"].assert_call_count(1);
}

#[tokio::test]
async fn the_last_candidate_failure_adds_no_summary_for_itself() {
    let (providers, _) = scripted_providers(&[
        (
            "a",
            vec![ScriptedTurn::Error(ProviderError::ProviderUnavailable)],
        ),
        (
            "b",
            vec![ScriptedTurn::Error(ProviderError::ProviderUnavailable)],
        ),
    ]);
    let mut fixture = Fixture::new_routed(ROUTED_CONFIG, providers);

    let turn_id = fixture.run_turn("hello").await;
    let summaries = retry_payloads(&fixture);

    assert_eq!(summaries.len(), 1, "only the a -> b switch is a retry");
    assert_eq!(summaries[0].attempts, 1);
    assert_eq!(attempts(&fixture).len(), 2);
    assert_eq!(turn_end(&fixture, turn_id).0, TurnEndReason::Failed);
}

#[tokio::test]
async fn an_attempt_budget_without_a_runnable_next_candidate_writes_nothing() {
    let config = ROUTED_CONFIG.replace("max_attempts = 3", "max_attempts = 1");
    let (providers, handles) = scripted_providers(&[
        (
            "a",
            vec![ScriptedTurn::Error(ProviderError::ProviderUnavailable)],
        ),
        ("b", vec![text("answered")]),
    ]);
    let mut fixture = Fixture::new_routed(&config, providers);

    let _ = fixture.run_turn("hello").await;

    assert!(retry_payloads(&fixture).is_empty());
    handles["b"].assert_call_count(0);
}

#[tokio::test]
async fn an_http_retry_before_a_switch_accumulates_in_one_summary() {
    let transport = Arc::new(ScriptedTransport::new(vec![
        ScriptedResponse::json(429, r#"{"error":{"message":"rate limit reached"}}"#),
        ScriptedResponse::json(500, "{}"),
    ]));
    let config = ProviderConfig {
        provider_id: "a".into(),
        kind: "openai_compatible".into(),
        base_url: "https://a.example.test/v1".into(),
        models: vec![ModelSpec {
            model: "model-a".into(),
            label: None,
            context_window: 200_000,
            max_output_tokens: 8_192,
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
    let real = Arc::new(
        OpenAiCompatibleProvider::new(
            Arc::new(config),
            Arc::clone(&transport) as Arc<dyn Transport>,
            Arc::new(NoDiagnostics),
        )
        .expect("the adapter builds")
        .with_retry_override(RetryPolicy {
            max_retries: 1,
            base_delay_ms: 0,
            max_delay_ms: 0,
            jitter_ratio: 0.0,
            ..RetryPolicy::default()
        }),
    );
    let (mut providers, handles) = scripted_providers(&[("b", vec![text("answered")])]);
    providers.insert("a".into(), real as Arc<dyn Provider>);
    let mut fixture = Fixture::new_routed(ROUTED_CONFIG, providers);

    let turn_id = fixture.run_turn("hello").await;
    let summaries = retry_payloads(&fixture);

    assert_eq!(
        transport.request_count(),
        2,
        "A retried once before switching"
    );
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].attempts, 2, "HTTP retry plus candidate switch");
    assert!(summaries[0].message.contains("from a/model-a"));
    assert_eq!(turn_end(&fixture, turn_id).0, TurnEndReason::Completed);
    handles["b"].assert_call_count(1);
}
