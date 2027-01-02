#![allow(dead_code, unused_imports)]
//! Compaction service: single flight, rule commit, idempotency, and audit
//! (spec 65 §§4-7).
//!
//! Every test drives the real service against a temp event log, so the
//! assertions cover what a daemon writes and how the projection sees it. Some
//! tests drive the service directly at the turn boundary; the trigger tests run
//! the whole turn so the pre-call wiring is exercised end to end.

use crate::support;

use std::collections::{HashSet, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rsia_core::EventStore;
use rsia_core::StorageError;
use rsia_core::context::COMPACTION_INTRO;
use rsia_core::context::compaction::{
    CompactionError, CompactionPolicy, INJECTION_GUARD, SUMMARY_HEADINGS, SummarizerKind, Trigger,
    strip_stale_todo_sections,
};
use rsia_core::context::turn_context::history_entries;
use rsia_core::surface::project;
use rsia_core::turn::{AbortCause, Meter};
use rsia_daemon::turn::{CompactionOutcome, CompactionService, NoopInvalidator, TurnJournal};
use rsia_protocol::{
    ContentBlock, ContextForm, ErrorCode, Event, EventId, MessageId, MessageRole, SessionEvent,
    SessionId, Timestamp, TurnEndReason,
};
use rsia_testkit::ScriptedTurn;
use support::turn_fixture::{CLOCK_MILLIS, FailOn, TurnFixture, provider_usage};

/// A body long enough that folding it saves more than a rule summary costs.
fn long_body(tag: &str) -> String {
    format!("{tag} ").repeat(400)
}

/// A user body large enough to fill the 2048-token summary ceiling.
fn giant_body() -> String {
    "alpha ".repeat(2_000)
}

/// Every `Compaction` event in the log, in order.
fn compactions(events: &[Event]) -> Vec<&Event> {
    events
        .iter()
        .filter(|event| matches!(event.event, SessionEvent::Compaction { .. }))
        .collect()
}

/// Every `compaction.call` audit payload in the log, in order.
fn audits(events: &[Event]) -> Vec<&serde_json::Value> {
    events
        .iter()
        .filter_map(|event| match &event.event {
            SessionEvent::Custom { kind, payload, .. } if kind == "compaction.call" => {
                Some(payload)
            }
            _ => None,
        })
        .collect()
}

/// The message events in the log, in order.
fn message_count(events: &[Event]) -> usize {
    events
        .iter()
        .filter(|event| matches!(event.event, SessionEvent::Message(_)))
        .count()
}

/// Seed one historical exchange and the user message the fold must keep.
fn seed_history(fx: &TurnFixture, tag: &str) {
    fx.append_message(MessageRole::User, &format!("user-{tag}"));
    fx.append_message(
        MessageRole::Assistant,
        &long_body(&format!("assistant-{tag}")),
    );
    fx.append_message(MessageRole::User, &format!("current question {tag}"));
}

/// Append one exchange after a compaction so the next round has new content.
fn seed_next_exchange(fx: &TurnFixture, tag: &str) {
    fx.append_message(MessageRole::User, &format!("next question {tag}"));
    fx.append_message(MessageRole::Assistant, &long_body(&format!("tail-{tag}")));
    fx.append_message(MessageRole::User, &format!("follow-up question {tag}"));
}

/// Append a `Compaction` event carrying `summary`.
///
/// It shadows every message already in the log and keeps nothing before it, so
/// the projection stays valid while `summary` becomes the latest previous
/// summary. Tests seed fresh history after it.
fn append_compaction(fx: &TurnFixture, summary: &str) {
    let shadowed: Vec<EventId> = fx
        .events()
        .iter()
        .filter(|event| matches!(event.event, SessionEvent::Message(_)))
        .map(|event| event.id)
        .collect();
    let mut journal = TurnJournal::load_after(fx.writer.as_ref(), fx.session_id, None)
        .expect("the fixture locates the log tail");
    journal
        .append(SessionEvent::Compaction {
            summary: summary.to_owned(),
            shadowed_event_ids: shadowed,
            first_kept_event_id: None,
            tokens_before: 0,
            tokens_after: 0,
        })
        .expect("the fixture appends the compaction");
}

/// Append one `User(form=Snapshot)` message to the history.
fn append_snapshot(fx: &TurnFixture, text: &str) {
    let mut journal = TurnJournal::load_after(fx.writer.as_ref(), fx.session_id, None)
        .expect("the fixture locates the log tail");
    let message = rsia_protocol::SessionMessage::new(
        MessageId::new(),
        MessageRole::User,
        vec![ContentBlock::Text {
            text: text.to_owned(),
        }],
        rsia_protocol::MessageSource {
            producer: "kernel:snapshot".into(),
            form: Some(ContextForm::Snapshot),
        },
        None,
        false,
        Timestamp::from_millis(CLOCK_MILLIS),
    )
    .expect("the fixture snapshot message is valid");
    journal
        .append(SessionEvent::Message(message))
        .expect("the fixture appends the snapshot message");
}

/// A store wrapper that appends queued events after every empty-tail read.
///
/// A `read_pages` walk ends on its empty page, so injecting there places the
/// queued events exactly between the service's selection and its revalidation.
struct InterveningStore {
    inner: Arc<dyn EventStore>,
    queued: Mutex<VecDeque<SessionEvent>>,
    empty_reads: AtomicUsize,
}

impl InterveningStore {
    fn new(inner: Arc<dyn EventStore>, queued: Vec<SessionEvent>) -> Self {
        Self {
            inner,
            queued: Mutex::new(queued.into()),
            empty_reads: AtomicUsize::new(0),
        }
    }

    /// How many empty-tail pages this store has served.
    fn empty_reads(&self) -> usize {
        self.empty_reads.load(Ordering::Acquire)
    }

    fn inject_once(&self, session: SessionId) {
        let next = {
            let mut queued = lock(&self.queued);
            queued.pop_front()
        };
        let Some(event) = next else {
            return;
        };
        let seq = self.tail_seq(session).saturating_add(1);
        let appended = Event::new(
            EventId::new(),
            session,
            seq,
            event,
            None,
            None,
            Timestamp::from_millis(CLOCK_MILLIS),
        )
        .expect("the injected event is valid");
        self.inner
            .append(appended)
            .expect("the wrapper appends the injected event");
    }

    fn tail_seq(&self, session: SessionId) -> u64 {
        let mut from = 0;
        let mut last = 0;
        loop {
            let page = self
                .inner
                .read_from(session, from, 4096)
                .expect("the wrapper reads its inner log");
            let Some(tail) = page.last() else {
                return last;
            };
            last = tail.seq;
            from = tail.seq.saturating_add(1);
        }
    }
}

impl EventStore for InterveningStore {
    fn append(&self, event: Event) -> Result<u64, StorageError> {
        self.inner.append(event)
    }

    fn read_from(
        &self,
        session: SessionId,
        seq: u64,
        limit: usize,
    ) -> Result<Vec<Event>, StorageError> {
        let page = self.inner.read_from(session, seq, limit)?;
        if page.is_empty() {
            self.empty_reads.fetch_add(1, Ordering::AcqRel);
            self.inject_once(session);
        }
        Ok(page)
    }
}

/// Lock a mutex, recovering a poisoned lock.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[tokio::test]
async fn one_compaction_writes_one_event_and_one_audit_event() {
    let fx = TurnFixture::new(vec![], "hello").with_compaction_rule_only();
    seed_history(&fx, "one");

    let outcome = fx
        .compact(Trigger::Threshold)
        .await
        .expect("the fold commits");
    assert!(matches!(outcome, CompactionOutcome::Written(_)));

    let events = fx.events();
    assert_eq!(compactions(&events).len(), 1, "exactly one Compaction");
    let audit = audits(&events);
    assert_eq!(audit.len(), 1, "exactly one compaction.call audit");
    assert_eq!(audit[0]["trigger"], "threshold");
    assert_eq!(audit[0]["fallback"], true);
    assert_eq!(audit[0]["attempts"], 0);
    assert_eq!(audit[0]["input_truncated"], false);
    assert!(audit[0]["usage"].is_null(), "the rule summary has no usage");
    let compaction = compactions(&events)[0];
    assert_eq!(
        audit[0]["compaction_event_id"],
        compaction.id.to_string(),
        "the audit names the Compaction it records"
    );
    assert_eq!(audit[0]["provider"], "scripted");
    assert_eq!(audit[0]["model"], "scripted-model");
}

#[tokio::test]
async fn replay_keeps_every_event_and_surface_keeps_the_kept_messages() {
    let fx = TurnFixture::new(vec![], "hello").with_compaction_rule_only();
    seed_history(&fx, "replay");
    let raw_before = message_count(&fx.events());
    assert_eq!(raw_before, 4, "fixture message plus three seeded messages");

    fx.compact(Trigger::Threshold)
        .await
        .expect("the fold commits");

    let events = fx.events();
    assert_eq!(message_count(&events), raw_before, "no message is deleted");
    let surface = project(&events).expect("the compacted log projects");
    assert!(
        surface.messages.len() < raw_before,
        "the surface hides folded messages"
    );
    assert_eq!(
        surface.messages.len(),
        1,
        "only the last user message stays"
    );
    assert_eq!(surface.messages[0].role, MessageRole::User);
    let text = surface.messages[0]
        .content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<String>();
    assert_eq!(text, "current question replay");
}

#[tokio::test]
async fn applying_the_same_boundary_twice_is_idempotent() {
    let fx = TurnFixture::new(vec![], "hello").with_compaction_rule_only();
    seed_history(&fx, "twice");

    let first = fx
        .compact(Trigger::Threshold)
        .await
        .expect("the fold commits");
    let CompactionOutcome::Written(written) = first else {
        panic!("the first compaction must write");
    };
    let after_first = fx.events();

    let second = fx
        .compact(Trigger::Threshold)
        .await
        .expect("the repeat is a no-op");
    let CompactionOutcome::AlreadyApplied(replayed) = second else {
        panic!("a repeat returns AlreadyApplied");
    };
    assert_eq!(
        (replayed.first_kept, replayed.shadowed.clone()),
        (written.first_kept, written.shadowed),
        "the replay carries the applied key"
    );
    assert_eq!(
        fx.events().len(),
        after_first.len(),
        "the repeat writes nothing"
    );
}

#[tokio::test]
async fn an_empty_assistant_message_inside_the_fold_keeps_the_boundary_valid() {
    let fx = TurnFixture::new(vec![], "hello").with_compaction_rule_only();
    fx.append_message(MessageRole::User, "user-empty");
    let empty_id = fx.append_empty_message(MessageRole::Assistant);
    fx.append_message(MessageRole::Assistant, &long_body("after-empty"));
    fx.append_message(MessageRole::User, "current question empty");

    let outcome = fx
        .compact(Trigger::Threshold)
        .await
        .expect("the fold commits");
    let CompactionOutcome::Written(result) = outcome else {
        panic!("an empty assistant message must not change the boundary: {outcome:?}");
    };

    let events = fx.events();
    let empty_event = events
        .iter()
        .find(
            |event| matches!(&event.event, SessionEvent::Message(message) if message.id == empty_id),
        )
        .expect("the empty assistant event is in the log");
    assert!(
        result.shadowed.contains(&empty_event.id),
        "the empty assistant message is shadowed"
    );
    let surface = project(&events).expect("the compacted log projects");
    assert_eq!(surface.messages.len(), 1);
    assert_eq!(surface.messages[0].role, MessageRole::User);
}

#[tokio::test]
async fn rule_only_mode_never_calls_the_provider() {
    let fx = TurnFixture::new(vec![], "hello").with_compaction_rule_only();
    seed_history(&fx, "no-provider");

    let outcome = fx
        .compact(Trigger::Threshold)
        .await
        .expect("the fold commits");
    assert!(matches!(outcome, CompactionOutcome::Written(_)));
    assert!(
        fx.provider.calls().is_empty(),
        "the rule summarizer makes no model call"
    );
}

#[tokio::test]
async fn a_summary_the_final_build_drops_writes_nothing() {
    let policy = CompactionPolicy {
        summarizer: SummarizerKind::Rule,
        trigger_ratio: 0.10,
        target_ratio: 0.0,
        keep_recent_tokens: 0,
        min_keep_messages: 1,
        min_savings_tokens: 0,
        // Allow the rule summary to fill the 2048-token channel, whose
        // rendering overhead then exceeds the per-kind cap.
        summary_max_bytes: 64_000,
        summary_max_tokens: 2_048,
        ..CompactionPolicy::default()
    };
    let fx = TurnFixture::new(vec![], "hello").with_compaction_policy(policy);
    let giant = giant_body();
    fx.append_message(MessageRole::User, &giant);
    fx.append_message(MessageRole::Assistant, &long_body("after-giant"));
    fx.append_message(MessageRole::User, "current question giant");
    let before = fx.events().len();

    let outcome = fx
        .compact(Trigger::Threshold)
        .await
        .expect("a safe no-op is not an error");
    assert!(
        matches!(outcome, CompactionOutcome::Skipped(_)),
        "a dropped summary segment is a no-op: {outcome:?}"
    );
    assert_eq!(
        fx.events().len(),
        before,
        "a dropped summary writes no Compaction"
    );
}

#[tokio::test]
async fn a_second_concurrent_compaction_for_one_session_returns_conflict() {
    let service = CompactionService::new(Default::default(), Arc::new(NoopInvalidator));
    let session = SessionId::new();
    let guard = service.begin(session).expect("the first flight starts");
    assert_eq!(
        service.begin(session).unwrap_err(),
        CompactionError::Conflict
    );
    drop(guard);
    assert!(
        service.begin(session).is_ok(),
        "the guard releases the flight"
    );
}

#[tokio::test]
async fn a_failed_compaction_append_leaves_the_surface_unchanged() {
    let fx = TurnFixture::new(vec![], "hello").with_compaction_rule_only();
    seed_history(&fx, "failed");
    let before = fx.events();
    let before_surface = project(&before).expect("the log projects");
    let failing = fx.failing(FailOn::Compaction);

    let outcome = fx.compact_with(failing, Trigger::Threshold).await;
    assert_eq!(outcome, Err(CompactionError::WriteFailed));
    let after = fx.events();
    assert!(compactions(&after).is_empty(), "no Compaction was written");
    assert_eq!(
        project(&after).expect("the log still projects"),
        before_surface
    );
}

#[tokio::test]
async fn a_failed_audit_append_does_not_roll_back_the_compaction() {
    let fx = TurnFixture::new(vec![], "hello").with_compaction_rule_only();
    seed_history(&fx, "audit");
    let failing = fx.failing(FailOn::Custom);

    let outcome = fx
        .compact_with(failing, Trigger::Threshold)
        .await
        .expect("the audit failure is ignored");
    assert!(matches!(outcome, CompactionOutcome::Written(_)));
    let events = fx.events();
    assert_eq!(compactions(&events).len(), 1, "the Compaction survives");
    assert!(audits(&events).is_empty(), "the audit append failed");
    assert!(project(&events).is_ok(), "projection needs no audit event");
}

#[tokio::test]
async fn the_invalidator_is_called_with_the_session() {
    let invalidator = Arc::new(support::turn_fixture::RecordingInvalidator::default());
    let fx = TurnFixture::new(vec![], "hello")
        .with_compaction_rule_only()
        .with_invalidator(Arc::clone(&invalidator));
    seed_history(&fx, "invalidate");

    fx.compact(Trigger::Threshold)
        .await
        .expect("the fold commits");
    assert_eq!(
        fx.recorded_invalidations(),
        vec![fx.session_id],
        "the provider session is invalidated exactly once"
    );
}

#[tokio::test]
async fn a_turn_stops_after_two_rounds() {
    let fx = TurnFixture::new(vec![], "hello").with_compaction_rule_only();
    seed_history(&fx, "round-0");

    for tag in 1..=2 {
        let outcome = fx
            .compact(Trigger::Threshold)
            .await
            .expect("the round commits");
        assert!(matches!(outcome, CompactionOutcome::Written(_)), "{tag}");
        seed_next_exchange(&fx, &format!("round-{tag}"));
    }

    assert_eq!(
        fx.compact(Trigger::Threshold).await,
        Ok(CompactionOutcome::Skipped(CompactionError::MaxRounds))
    );

    fx.finish_turn();
    let outcome = fx
        .compact(Trigger::Threshold)
        .await
        .expect("finish_turn clears the counter");
    assert!(matches!(outcome, CompactionOutcome::Written(_)));
}

#[tokio::test]
async fn a_reset_during_summary_forces_reselection_without_writing() {
    let fx = TurnFixture::new(vec![], "hello").with_compaction_rule_only();
    seed_history(&fx, "reset");
    let store = Arc::new(InterveningStore::new(
        Arc::clone(&fx.store),
        vec![SessionEvent::Reset {
            reason: "test reset".into(),
        }],
    ));

    let outcome = fx
        .compact_with(
            Arc::clone(&store) as Arc<dyn EventStore>,
            Trigger::Threshold,
        )
        .await
        .expect("a reset is not a write failure");
    assert_eq!(
        outcome,
        CompactionOutcome::Skipped(CompactionError::NoSafeBoundary)
    );
    assert!(
        store.empty_reads() >= 2,
        "the reset forced a second selection pass, empty reads={}",
        store.empty_reads()
    );
    assert!(
        compactions(&fx.events()).is_empty(),
        "no wrong boundary is written"
    );
}

#[tokio::test]
async fn repeated_intervening_appends_force_conflict() {
    let fx = TurnFixture::new(vec![], "hello").with_compaction_rule_only();
    seed_history(&fx, "conflict");
    let store = Arc::new(InterveningStore::new(
        Arc::clone(&fx.store),
        // The store injects one event after each completed read. The first
        // lands after selection, the second after the first revalidation, and
        // the third after the reselection, so the second revalidation still
        // sees a changed tail.
        vec![
            SessionEvent::Message(user_message("intervening one")),
            SessionEvent::Message(user_message("intervening two")),
            SessionEvent::Message(user_message("intervening three")),
        ],
    ));

    let outcome = fx
        .compact_with(
            Arc::clone(&store) as Arc<dyn EventStore>,
            Trigger::Threshold,
        )
        .await;
    assert_eq!(outcome, Err(CompactionError::Conflict));
    assert!(
        compactions(&fx.events()).is_empty(),
        "a conflicting commit writes nothing"
    );
}

#[tokio::test]
async fn a_second_compaction_starts_at_the_previous_first_kept() {
    let fx = TurnFixture::new(vec![], "hello").with_compaction_rule_only();
    seed_history(&fx, "chain");

    let first = fx
        .compact(Trigger::Threshold)
        .await
        .expect("the fold commits");
    let CompactionOutcome::Written(first_result) = first else {
        panic!("the first compaction must write");
    };
    let first_kept = first_result.first_kept.expect("the fold keeps a message");

    // A long assistant message makes the second fold profitable even though its
    // own rule summary is short. The folded user message proves the cumulative
    // `All User Messages` section keeps the first fold's list.
    fx.append_message(MessageRole::User, "folded user chain");
    fx.append_message(MessageRole::Assistant, &long_body("tail-chain"));
    fx.append_message(MessageRole::User, "final question chain");

    let second = fx
        .compact(Trigger::Threshold)
        .await
        .expect("the fold commits");
    let CompactionOutcome::Written(second_result) = second else {
        panic!("the second compaction must write");
    };

    assert_eq!(
        second_result.shadowed.first().copied(),
        Some(first_kept),
        "the second fold starts at the previous first kept event"
    );
    assert_ne!(
        second_result.first_kept, first_result.first_kept,
        "the boundary advanced"
    );
    assert!(
        second_result.summary.contains("Previous summary:"),
        "the rule summary carries the earlier summary forward"
    );
    assert!(
        second_result.summary.contains("- user-chain"),
        "the first fold's substantive user message survives: {}",
        second_result.summary
    );
    assert!(
        second_result.summary.contains("- folded user chain"),
        "the second fold's user message is appended: {}",
        second_result.summary
    );
    assert!(
        second_result
            .summary
            .contains(&strip_stale_todo_sections(&first_result.summary)),
        "the earlier summary's non-todo text survives into the next summary"
    );
    // The todo-owned sections are re-rendered from the active projection, so
    // the earlier summary must not stack a second list (spec 57 AC-11).
    assert_eq!(
        second_result.summary.matches("## Progress").count(),
        1,
        "the second summary carries exactly one Progress section"
    );
    assert_eq!(
        second_result.summary.matches("## Next Steps").count(),
        1,
        "the second summary carries exactly one Next Steps section"
    );
}

#[tokio::test]
async fn a_model_summary_without_kernel_sections_still_gets_them() {
    let model_only = "## Constraints & Preferences\nNone.\n## Progress\nDone.\n## Key Decisions\nOne.\n## Next Steps\nRun.\n## Critical Context\nNone.";
    let fx = TurnFixture::new(vec![summary_turn(model_only)], "hello")
        .with_compaction_policy(model_policy());
    seed_history(&fx, "kernel-sections");

    let outcome = fx
        .compact(Trigger::Threshold)
        .await
        .expect("the summary commits");
    let CompactionOutcome::Written(result) = outcome else {
        panic!("a model summary without Goal must still write: {outcome:?}");
    };
    assert!(
        result
            .summary
            .contains("## Goal\nOriginal request (background):")
    );
    assert!(
        result
            .summary
            .contains("## All User Messages\n- user-kernel-sections")
    );
}

/// A summary carrying all seven required headings and the real goal text.
fn valid_summary(goal: &str) -> String {
    format!(
        "## Goal\n{goal}\n## All User Messages\n- {goal}\n## Constraints & Preferences\nNone beyond the spec.\n## Progress\nDone.\n## Key Decisions\nOne.\n## Next Steps\nRun the tests.\n## Critical Context\nNone."
    )
}

/// A policy that asks the model for the summary.
fn model_policy() -> CompactionPolicy {
    CompactionPolicy {
        summarizer: SummarizerKind::Model,
        trigger_ratio: 0.10,
        target_ratio: 0.0,
        keep_recent_tokens: 0,
        min_keep_messages: 1,
        min_savings_tokens: 0,
        ..CompactionPolicy::default()
    }
}

/// One scripted summary completion.
fn summary_turn(text: &str) -> ScriptedTurn {
    ScriptedTurn::TextWithUsage {
        chunks: vec![text.to_owned()],
        usage: provider_usage(10, 5),
    }
}

/// The summary with its `Next Steps` heading made invalid.
fn invalid_summary(goal: &str) -> String {
    valid_summary(goal).replace("## Next Steps", "Next steps (unstructured)")
}

/// Every text block of one message, concatenated.
fn blocks_text(message: &rsia_protocol::SessionMessage) -> String {
    message
        .content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn the_summary_request_reuses_the_frozen_prefix_and_ends_with_the_instruction() {
    let policy = model_policy();
    let fx = TurnFixture::new(vec![summary_turn(&valid_summary("user-guard"))], "hello")
        .with_compaction_policy(policy.clone());
    seed_history(&fx, "guard");

    let outcome = fx
        .compact(Trigger::Threshold)
        .await
        .expect("the summary call commits");
    assert!(
        matches!(outcome, CompactionOutcome::Written(_)),
        "{outcome:?}"
    );

    let calls = fx.provider.calls();
    assert_eq!(calls.len(), 1, "the summary is one model call");
    let call = &calls[0];
    assert!(
        !call.tool_ids.is_empty(),
        "the summary call reuses the frozen tool table"
    );
    assert_eq!(call.max_output_tokens, policy.summary_max_tokens);
    assert_eq!(call.messages[0].role, MessageRole::System);
    let instruction = call.messages.last().expect("an instruction message");
    assert_eq!(instruction.source.producer, "kernel:compaction");
    let instruction = blocks_text(instruction);
    assert!(
        instruction.contains(INJECTION_GUARD),
        "the guard prompt is sent"
    );
    for heading in SUMMARY_HEADINGS {
        assert!(
            instruction.contains(&format!("## {heading}")),
            "the fixed structure names {heading}"
        );
    }
    assert!(instruction.contains("user-guard"));
    assert!(
        call.messages
            .iter()
            .any(|message| blocks_text(message).contains("user-guard")),
        "the folded messages are sent verbatim"
    );
}

#[tokio::test]
async fn a_todo_only_previous_summary_is_omitted_from_the_model_prompt() {
    let fx = TurnFixture::new(
        vec![summary_turn(&valid_summary("user-todo-only-previous"))],
        "hello",
    )
    .with_compaction_policy(model_policy());
    append_compaction(&fx, "## Progress\nold progress\n## Next Steps\nold step");
    seed_history(&fx, "todo-only-previous");

    let outcome = fx
        .compact(Trigger::Threshold)
        .await
        .expect("the summary call commits");
    assert!(
        matches!(outcome, CompactionOutcome::Written(_)),
        "{outcome:?}"
    );

    // A todo-only previous summary strips to empty, is filtered to `None`, and
    // so renders no block in the final instruction.
    let calls = fx.provider.calls();
    assert_eq!(calls.len(), 1, "the summary is one model call");
    let body = blocks_text(calls[0].messages.last().expect("the instruction"));
    assert!(
        !body.contains("Previous summary:"),
        "a todo-only previous summary must not render a block: {body:?}"
    );
    assert!(!body.contains("old progress"));
    assert!(!body.contains("old step"));
}

#[tokio::test]
async fn a_valid_model_summary_is_written_with_fallback_false() {
    let fx = TurnFixture::new(vec![summary_turn(&valid_summary("user-valid"))], "hello")
        .with_compaction_policy(model_policy());
    seed_history(&fx, "valid");

    let outcome = fx
        .compact(Trigger::Threshold)
        .await
        .expect("the summary call commits");
    let CompactionOutcome::Written(result) = outcome else {
        panic!("a valid summary must write: {outcome:?}");
    };
    assert!(
        result
            .summary
            .contains("Original request (background):\nuser-valid")
    );
    assert!(
        result
            .summary
            .contains("Current task:\ncurrent question valid")
    );
    assert!(!result.input_truncated, "the fixture input fits whole");

    let events = fx.events();
    let audit = audits(&events);
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0]["fallback"], false);
    assert_eq!(audit[0]["attempts"], 1);
    assert_eq!(
        audit[0]["summary_hash"],
        rsia_core::context::compaction::summary_hash(&result.summary)
    );
}

#[tokio::test]
async fn an_invalid_summary_is_retried_once_then_falls_back_to_rule() {
    let fx = TurnFixture::new(
        vec![
            summary_turn(&invalid_summary("user-retry-valid")),
            summary_turn(&valid_summary("user-retry-valid")),
        ],
        "hello",
    )
    .with_compaction_policy(model_policy());
    seed_history(&fx, "retry-valid");

    let outcome = fx
        .compact(Trigger::Threshold)
        .await
        .expect("the retry commits");
    let CompactionOutcome::Written(result) = outcome else {
        panic!("the second summary is valid: {outcome:?}");
    };
    assert!(
        result
            .summary
            .contains("Original request (background):\nuser-retry-valid")
    );
    assert!(
        result
            .summary
            .contains("Current task:\ncurrent question retry-valid")
    );
    let events = fx.events();
    let audit = audits(&events);
    assert_eq!(audit[0]["fallback"], false);
    assert_eq!(
        audit[0]["attempts"], 2,
        "the invalid call consumed one attempt"
    );

    let fx = TurnFixture::new(
        vec![
            summary_turn(&invalid_summary("user-retry-both")),
            summary_turn(&invalid_summary("user-retry-both")),
        ],
        "hello",
    )
    .with_compaction_policy(model_policy());
    seed_history(&fx, "retry-both");

    let outcome = fx
        .compact(Trigger::Threshold)
        .await
        .expect("the rule fallback commits");
    let CompactionOutcome::Written(result) = outcome else {
        panic!("both invalid summaries fall back to the rule: {outcome:?}");
    };
    assert!(
        result.summary.contains("## Next Steps"),
        "the rule summary restores the fixed structure"
    );
    assert!(
        result.summary.contains("user-retry-both"),
        "the rule summary comes from the folded messages"
    );
    let events = fx.events();
    let audit = audits(&events);
    assert_eq!(audit[0]["fallback"], true);
    assert_eq!(audit[0]["attempts"], 2);
}

#[tokio::test]
async fn a_rule_fallback_summary_is_written_without_a_second_redaction() {
    // `rules.rs` redacts every section body; the daemon must not redact the
    // result again, so the fallback summary is written as the rule path built
    // it.
    let fx = TurnFixture::new(vec![], "hello").with_compaction_rule_only();
    fx.append_message(MessageRole::User, "key sk-abcdefghijklmnopqrstuvwx");
    fx.append_message(MessageRole::Assistant, &long_body("assistant-secret"));
    fx.append_message(MessageRole::User, "current question secret");

    let outcome = fx
        .compact(Trigger::Threshold)
        .await
        .expect("the rule fallback commits");
    let CompactionOutcome::Written(result) = outcome else {
        panic!("a rule summary must write without a redaction error: {outcome:?}");
    };
    assert!(
        !result.summary.contains("sk-abcdefghijklmnopqrstuvwx"),
        "the secret is redacted once, by the rule path"
    );
    assert_eq!(
        result.summary.matches("[[redacted:prefix.openai]]").count(),
        3,
        "the goal, user list, and constraints carry the single-pass sentinel"
    );
    let events = fx.events();
    assert_eq!(audits(&events)[0]["fallback"], true);
}

#[tokio::test]
async fn a_context_overflow_consumes_an_attempt_without_recursing() {
    let fx = TurnFixture::new(
        vec![
            ScriptedTurn::Error(rsia_extension::ProviderError::ContextOverflow),
            summary_turn(&valid_summary("user-provider-error")),
        ],
        "hello",
    )
    .with_compaction_policy(model_policy());
    seed_history(&fx, "provider-error");

    let outcome = fx
        .compact(Trigger::Threshold)
        .await
        .expect("the retry commits");
    let CompactionOutcome::Written(result) = outcome else {
        panic!("the retry is valid: {outcome:?}");
    };
    assert!(
        result
            .summary
            .contains("Original request (background):\nuser-provider-error")
    );
    let events = fx.events();
    let audit = audits(&events);
    assert_eq!(audit[0]["fallback"], false);
    assert_eq!(audit[0]["attempts"], 2);
    assert_eq!(
        fx.provider.calls().len(),
        2,
        "an overflow is one failed attempt, not a compaction recursion"
    );
}

#[tokio::test]
async fn a_too_long_summary_falls_back_without_truncation() {
    let policy = CompactionPolicy {
        summary_max_bytes: 300,
        ..model_policy()
    };
    let too_long = format!(
        "{}\nMODELTOOLONG {}",
        valid_summary("user-too-long"),
        "x".repeat(400)
    );
    let fx = TurnFixture::new(
        vec![summary_turn(&too_long), summary_turn(&too_long)],
        "hello",
    )
    .with_compaction_policy(policy);
    seed_history(&fx, "too-long");

    let outcome = fx
        .compact(Trigger::Threshold)
        .await
        .expect("the rule fallback commits");
    let CompactionOutcome::Written(result) = outcome else {
        panic!("a too-long summary falls back to the rule: {outcome:?}");
    };
    assert!(
        result.summary.len() <= 300,
        "the written summary respects the ceiling"
    );
    assert!(
        !result.summary.contains("MODELTOOLONG"),
        "no truncated model text is written"
    );
    let events = fx.events();
    let audit = audits(&events);
    assert_eq!(audit[0]["fallback"], true);
    assert_eq!(audit[0]["attempts"], 2);
}

#[tokio::test]
async fn an_input_that_cannot_fit_the_summary_budget_falls_back_to_rule() {
    // A one-token summary input budget cannot hold the folded transcript, so no
    // model call is possible. The service must still write the rule summary.
    let policy = CompactionPolicy {
        summary_max_tokens: 127_999,
        ..model_policy()
    };
    let fx = TurnFixture::new(vec![], "hello")
        .with_compaction_policy(policy)
        .with_compaction_summary_budget(130_000);
    seed_history(&fx, "no-input");

    let outcome = fx
        .compact(Trigger::Threshold)
        .await
        .expect("the rule fallback commits");
    let CompactionOutcome::Written(result) = outcome else {
        panic!("an unbuildable summary input falls back to the rule: {outcome:?}");
    };
    assert!(result.summary.contains("## Next Steps"));
    assert!(!result.input_truncated);
    assert!(
        fx.provider.calls().is_empty(),
        "no model call is possible without a summary input"
    );
    let events = fx.events();
    let audit = audits(&events);
    assert_eq!(audit[0]["fallback"], true);
    assert_eq!(audit[0]["attempts"], 0);
}

#[tokio::test]
async fn a_spent_wall_budget_skips_the_model_summary() {
    let fx =
        TurnFixture::new(vec![ScriptedTurn::Hang], "hello").with_compaction_policy(model_policy());
    seed_history(&fx, "wall");
    let turn_id = fx.build.context.turn_id();
    fx.meter.record(
        turn_id,
        &rsia_protocol::TurnUsage {
            budget: rsia_protocol::Budget {
                wall_time_ms: 60_000,
                ..rsia_protocol::Budget::default()
            },
            cache_read_tokens: None,
            cache_write_tokens: None,
            reasoning_tokens: None,
            attempts: 0,
            estimated: false,
        },
    );

    let outcome = fx
        .compact(Trigger::Threshold)
        .await
        .expect("the rule fallback commits");
    let CompactionOutcome::Written(result) = outcome else {
        panic!("an exhausted wall budget falls back to the rule: {outcome:?}");
    };
    assert!(result.summary.contains("## Next Steps"));
    assert!(
        fx.provider.calls().is_empty(),
        "no model call runs without wall budget"
    );
    let events = fx.events();
    let audit = audits(&events);
    assert_eq!(audit[0]["fallback"], true);
    assert_eq!(audit[0]["attempts"], 0);
}

#[tokio::test]
async fn summary_usage_is_counted_once_in_turn_end() {
    let fx = TurnFixture::new(
        vec![ScriptedTurn::TextWithUsage {
            chunks: vec![valid_summary("user-usage")],
            usage: provider_usage(100, 20),
        }],
        "hello",
    )
    .with_compaction_policy(model_policy());
    seed_history(&fx, "usage");

    fx.compact(Trigger::Threshold)
        .await
        .expect("the summary call commits");

    let usage = fx.meter.usage(fx.build.context.turn_id());
    assert_eq!(
        (usage.budget.tokens_in, usage.budget.tokens_out),
        (100, 20),
        "the summary usage is metered exactly once"
    );
    let events = fx.events();
    let audit = audits(&events);
    assert_eq!(
        (
            audit[0]["usage"]["budget"]["tokens_in"].as_u64(),
            audit[0]["usage"]["budget"]["tokens_out"].as_u64()
        ),
        (Some(100), Some(20)),
        "the audit copies the same usage without metering it again"
    );
}

#[tokio::test]
async fn a_cancelled_summary_writes_no_compaction() {
    let fx =
        TurnFixture::new(vec![ScriptedTurn::Hang], "hello").with_compaction_policy(model_policy());
    seed_history(&fx, "cancel");
    let abort = fx.abort.clone();
    let handle = tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        abort.raise(AbortCause::UserCancel);
    });

    let outcome = fx.compact(Trigger::Threshold).await;
    handle.await.expect("the cancel task joins");

    assert_eq!(outcome, Err(CompactionError::Cancelled));
    assert!(
        compactions(&fx.events()).is_empty(),
        "a cancelled summary writes no Compaction"
    );
}

#[tokio::test]
async fn a_tiny_rule_summary_budget_writes_no_compaction() {
    let policy = CompactionPolicy {
        summarizer: SummarizerKind::Rule,
        summary_max_tokens: 50,
        summary_max_bytes: 4096,
        ..model_policy()
    };
    // The rule summary fits validation at 50 tokens, but the rendered segment
    // plus its headings pushes it past the 50-token per-kind cap, so the final
    // build drops it whole.
    let fx = TurnFixture::new(vec![], "hello")
        .with_compaction_policy(policy)
        .with_compaction_summary_budget(50);
    seed_history(&fx, "dropped");
    let before = fx.events().len();

    let outcome = fx
        .compact(Trigger::Threshold)
        .await
        .expect("a dropped summary is a safe no-op");
    assert!(
        matches!(
            outcome,
            CompactionOutcome::Skipped(
                CompactionError::NoSafeBoundary | CompactionError::SummaryRejected(_)
            )
        ),
        "a summary that cannot fit is a safe no-op: {outcome:?}"
    );
    assert_eq!(
        fx.events().len(),
        before,
        "a dropped summary writes no Compaction"
    );
}

/// A valid user message for the intervention store.
fn user_message(text: &str) -> rsia_protocol::SessionMessage {
    rsia_protocol::SessionMessage::new(
        rsia_protocol::MessageId::new(),
        MessageRole::User,
        vec![ContentBlock::Text {
            text: text.to_owned(),
        }],
        rsia_protocol::MessageSource {
            producer: "test".into(),
            form: None,
        },
        None,
        false,
        Timestamp::from_millis(CLOCK_MILLIS),
    )
    .expect("the intervening message is valid")
}

/// A history big enough that its estimate clears the default 10% trigger.
///
/// The fixture budget totals 100_000 tokens and the rule policy triggers at
/// 0.10, so the transcript must exceed 10_000 estimated tokens (roughly 40_000
/// ASCII characters) while the post-compaction surface stays well below it.
fn oversized_history(fx: &TurnFixture) {
    fx.append_message(MessageRole::User, "the oldest user text marker");
    fx.append_message(MessageRole::Assistant, &"filler ".repeat(10_000));
    fx.append_message(MessageRole::User, "the latest question marker");
}

/// The first `seq` whose event matches `predicate`.
fn first_seq(events: &[Event], predicate: fn(&Event) -> bool) -> Option<u64> {
    events
        .iter()
        .find(|event| predicate(event))
        .map(|event| event.seq)
}

fn is_compaction(event: &Event) -> bool {
    matches!(event.event, SessionEvent::Compaction { .. })
}

fn is_context_built(event: &Event) -> bool {
    matches!(event.event, SessionEvent::ContextBuilt { .. })
}

/// Every text block of every message, concatenated.
fn request_text(messages: &[rsia_protocol::SessionMessage]) -> String {
    messages
        .iter()
        .map(blocks_text)
        .collect::<Vec<_>>()
        .join("\n")
}

#[tokio::test]
async fn below_the_threshold_no_compaction_is_written() {
    let fx = TurnFixture::new(
        vec![ScriptedTurn::Text {
            chunks: vec!["ok".into()],
            delay: None,
        }],
        "hello",
    )
    .with_compaction_policy(CompactionPolicy {
        trigger_ratio: 0.99,
        summarizer: SummarizerKind::Rule,
        ..CompactionPolicy::default()
    });

    let outcome = fx
        .run(fx.input_message_id)
        .await
        .expect("the turn closes normally");

    assert_eq!(outcome.reason, TurnEndReason::Completed);
    assert!(
        compactions(&fx.events()).is_empty(),
        "a request below the threshold must not compact"
    );
}

#[tokio::test]
async fn at_the_threshold_one_compaction_precedes_the_first_context_built() {
    let mut fx = TurnFixture::new(
        vec![ScriptedTurn::Text {
            chunks: vec!["ok".into()],
            delay: None,
        }],
        "hello",
    )
    .with_compaction_rule_only();
    oversized_history(&fx);
    fx.advance(vec![], "hello");

    let outcome = fx
        .run(fx.input_message_id)
        .await
        .expect("the turn closes normally");
    assert_eq!(outcome.reason, TurnEndReason::Completed);

    let events = fx.events();
    assert_eq!(compactions(&events).len(), 1, "the threshold fires once");
    let compaction_seq = first_seq(&events, is_compaction).expect("a compaction was written");
    let built_seq =
        first_seq(&events, is_context_built).expect("the committed call wrote context.built");
    assert!(
        compaction_seq < built_seq,
        "compaction {compaction_seq} must precede the first context.built {built_seq}"
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| is_context_built(event))
            .count(),
        1,
        "the discarded pre-compaction build is never written"
    );
}

#[tokio::test]
async fn the_threshold_uses_the_effective_total_not_the_configured_total() {
    // The configured total is far above what the 128k window leaves, so the
    // p35 build clamps `effective_total`. A build whose estimate sits between
    // `effective * ratio` and `config * ratio` must still compact.
    const CONFIGURED_TOTAL: usize = 200_000;
    const RATIO: f64 = 0.5;
    let policy = CompactionPolicy {
        summarizer: SummarizerKind::Rule,
        trigger_ratio: RATIO as f32,
        target_ratio: 0.0,
        keep_recent_tokens: 0,
        min_keep_messages: 1,
        min_savings_tokens: 0,
        ..CompactionPolicy::default()
    };
    let mut fx = TurnFixture::new(
        vec![ScriptedTurn::Text {
            chunks: vec!["ok".into()],
            delay: None,
        }],
        "hello",
    )
    .with_compaction_policy(policy);
    fx.append_message(MessageRole::User, "the oldest user text marker");
    fx.append_message(MessageRole::Assistant, &"filler ".repeat(38_000));
    fx.append_message(MessageRole::User, "the latest question marker");
    fx.advance(vec![], "hello");
    let fx = fx.with_context_budget_total(CONFIGURED_TOTAL);

    let (estimated, effective_total) = fx.tokens_estimate();
    let effective = effective_total as f64;
    let configured = CONFIGURED_TOTAL as f64;
    assert!(
        effective_total < CONFIGURED_TOTAL as u64,
        "the window must clamp the configured total: effective={effective_total}"
    );
    assert!(
        (estimated as f64) >= effective * RATIO,
        "the estimate must reach the effective threshold: estimated={estimated}"
    );
    assert!(
        (estimated as f64) < configured * RATIO,
        "the estimate must stay below the configured threshold: estimated={estimated}"
    );

    let outcome = fx
        .run(fx.input_message_id)
        .await
        .expect("the turn closes normally");
    assert_eq!(outcome.reason, TurnEndReason::Completed);
    assert_eq!(
        compactions(&fx.events()).len(),
        1,
        "the effective total is the trigger base"
    );
}

#[tokio::test]
async fn the_summary_request_keeps_a_folded_snapshot_for_prefix_reuse() {
    let fx = TurnFixture::new(vec![summary_turn(&valid_summary("user-goal"))], "hello")
        .with_compaction_policy(model_policy());
    append_snapshot(&fx, "SNAPSHOT_ONLY_BODY");
    seed_history(&fx, "goal");

    let outcome = fx
        .compact(Trigger::Threshold)
        .await
        .expect("the summary call commits");
    assert!(
        matches!(outcome, CompactionOutcome::Written(_)),
        "{outcome:?}"
    );
    let calls = fx.provider.calls();
    assert_eq!(calls.len(), 1);
    assert!(
        calls[0]
            .messages
            .iter()
            .any(|message| blocks_text(message).contains("SNAPSHOT_ONLY_BODY")),
        "the snapshot message stays in the summary request"
    );
}

#[tokio::test]
async fn a_shadowed_goal_is_reinserted_with_its_frame() {
    let mut fx = TurnFixture::new(
        vec![
            summary_turn(&valid_summary("user-goal")),
            ScriptedTurn::Text {
                chunks: vec!["ok".into()],
                delay: None,
            },
        ],
        "hello",
    )
    .with_compaction_policy(model_policy());
    fx.append_message(MessageRole::User, "user-goal");
    fx.append_message(MessageRole::Assistant, &long_body("goal-assistant"));
    for tag in 0..12 {
        fx.append_message(MessageRole::User, &format!("question {tag}"));
        fx.append_message(MessageRole::Assistant, &long_body(&format!("answer {tag}")));
    }
    fx.advance(vec![], "hello");

    fx.run(fx.input_message_id)
        .await
        .expect("the turn closes normally");

    let calls = fx.provider.calls();
    assert_eq!(
        compactions(&fx.events()).len(),
        1,
        "the goal test must compact"
    );
    let main = calls.last().expect("the main call ran");
    let text = request_text(&main.messages);
    assert!(text.contains("Original session goal"), "{text}");
    assert!(text.contains("user-goal"));
}

#[tokio::test]
async fn a_snapshot_body_never_becomes_user_text_in_the_rule_summary() {
    let fx = TurnFixture::new(vec![], "hello").with_compaction_rule_only();
    fx.append_message(MessageRole::User, "user goal");
    fx.append_message(MessageRole::Assistant, &long_body("assistant"));
    append_snapshot(&fx, "SNAPSHOT_ONLY_BODY");

    let outcome = fx
        .compact(Trigger::Threshold)
        .await
        .expect("the rule summary commits");
    let CompactionOutcome::Written(result) = outcome else {
        panic!("the rule summary must write: {outcome:?}");
    };
    assert!(!result.summary.contains("SNAPSHOT_ONLY_BODY"));
    assert!(result.summary.contains("user goal"));
}

#[tokio::test]
async fn the_post_compaction_request_contains_the_summary_and_drops_shadowed_messages() {
    let mut fx = TurnFixture::new(
        vec![
            summary_turn(&valid_summary("the oldest user text marker")),
            ScriptedTurn::Text {
                chunks: vec!["ok".into()],
                delay: None,
            },
        ],
        "hello",
    )
    .with_compaction_policy(model_policy());
    oversized_history(&fx);
    fx.advance(vec![], "hello");

    fx.run(fx.input_message_id)
        .await
        .expect("the turn closes normally");

    let calls = fx.provider.calls();
    assert_eq!(calls.len(), 2, "one summary call then the main call");
    let main = calls.last().expect("the main call ran");
    let text = request_text(&main.messages);
    assert!(
        text.contains(COMPACTION_INTRO),
        "the request carries the compaction intro"
    );
    assert!(
        text.contains("## All User Messages"),
        "the request carries the summary body"
    );
    assert!(
        !text.contains("filler filler filler"),
        "the folded message is dropped from the request"
    );

    // The summary reaches the request through the snapshot channel: the
    // appended message is `User(form=Snapshot)`, and no ordinary history
    // `Message` event carries the summary text.
    let events = fx.events();
    let carries_summary = |message: &rsia_protocol::SessionMessage| {
        blocks_text(message).contains("## All User Messages")
    };
    let snapshot_messages = events
        .iter()
        .filter(|event| {
            matches!(
                &event.event,
                SessionEvent::Message(message)
                    if message.source.form == Some(ContextForm::Snapshot)
                        && carries_summary(message)
            )
        })
        .count();
    assert_eq!(
        snapshot_messages, 1,
        "the summary is carried by one Snapshot message"
    );
    assert!(
        !events.iter().any(|event| matches!(
            &event.event,
            SessionEvent::Message(message)
                if message.source.form != Some(ContextForm::Snapshot)
                    && carries_summary(message)
        )),
        "no ordinary history Message event carries the summary"
    );
}

#[tokio::test]
async fn the_snapshot_is_appended_after_a_compaction_changed_the_summary() {
    let mut fx = TurnFixture::new(
        vec![ScriptedTurn::Text {
            chunks: vec!["ok".into()],
            delay: None,
        }],
        "hello",
    )
    .with_compaction_rule_only();
    oversized_history(&fx);
    fx.advance(vec![], "hello");

    fx.run(fx.input_message_id)
        .await
        .expect("the turn closes normally");

    let events = fx.events();
    let compaction = compactions(&events)
        .first()
        .copied()
        .expect("a compaction was written");
    let snapshots = events
        .iter()
        .filter(|event| event.seq > compaction.seq)
        .filter(|event| {
            matches!(
                &event.event,
                SessionEvent::Message(message)
                    if message.source.form == Some(ContextForm::Snapshot)
            )
        })
        .count();
    assert_eq!(
        snapshots, 1,
        "exactly one snapshot follows the compaction that changed the summary"
    );
}

#[tokio::test]
async fn finish_turn_resets_the_round_counter() {
    let mut fx = TurnFixture::new(
        vec![ScriptedTurn::Text {
            chunks: vec!["ok".into()],
            delay: None,
        }],
        "hello",
    )
    .with_compaction_rule_only();
    oversized_history(&fx);
    fx.advance(vec![], "hello");

    fx.run(fx.input_message_id)
        .await
        .expect("the turn closes normally");
    assert_eq!(
        compactions(&fx.events()).len(),
        1,
        "the turn itself compacted once, using one round"
    );

    // If close_turn did not call finish_turn, this direct round would be the
    // second and the next one would hit max_rounds. The reset makes both fit.
    seed_next_exchange(&fx, "after-close-1");
    let first = fx
        .compact(Trigger::Threshold)
        .await
        .expect("the round commits");
    assert!(
        matches!(first, CompactionOutcome::Written(_)),
        "round one after the reset: {first:?}"
    );

    seed_next_exchange(&fx, "after-close-2");
    let second = fx
        .compact(Trigger::Threshold)
        .await
        .expect("the second round commits");
    assert!(
        matches!(second, CompactionOutcome::Written(_)),
        "round two after the reset: {second:?}"
    );

    assert_eq!(
        fx.compact(Trigger::Threshold).await,
        Ok(CompactionOutcome::Skipped(CompactionError::MaxRounds)),
        "the counter still bounds the turn at two rounds"
    );
}

#[tokio::test]
async fn the_next_turn_after_a_compaction_carries_the_summary() {
    let mut fx = TurnFixture::new(
        vec![
            ScriptedTurn::Text {
                chunks: vec!["first".into()],
                delay: None,
            },
            ScriptedTurn::Text {
                chunks: vec!["second".into()],
                delay: None,
            },
        ],
        "hello",
    )
    .with_compaction_rule_only();
    oversized_history(&fx);
    fx.advance(vec![], "hello");

    fx.run(fx.input_message_id)
        .await
        .expect("the compacting turn closes");
    let after_compaction = fx.events();
    assert_eq!(compactions(&after_compaction).len(), 1);
    let summary = match &compactions(&after_compaction)[0].event {
        SessionEvent::Compaction { summary, .. } => summary.clone(),
        _ => unreachable!("the filter selected a compaction"),
    };

    // Turn N+1 starts from the compacted log and must see the summary that
    // replaced the folded messages, even though its own estimate is far below
    // the threshold and it compacts nothing.
    fx.advance(vec![], "hello again");
    let boundary = fx.events().last().map_or(0, |event| event.seq);
    fx.run(fx.input_message_id)
        .await
        .expect("the follow-up turn closes");

    let calls = fx.provider.calls();
    assert_eq!(calls.len(), 2, "each rule-policy turn makes one model call");
    let text = request_text(&calls[1].messages);
    assert!(
        text.contains(COMPACTION_INTRO),
        "the follow-up request carries the compaction summary channel"
    );
    assert!(
        text.contains(&summary),
        "the follow-up request carries the summary body"
    );

    let events = fx.events();
    assert_eq!(
        compactions(&events).len(),
        1,
        "below the threshold the follow-up turn writes no second compaction"
    );
    let new_snapshots: Vec<_> = events
        .iter()
        .filter(|event| event.seq > boundary)
        .filter_map(|event| match &event.event {
            SessionEvent::Message(message)
                if message.source.form == Some(ContextForm::Snapshot) =>
            {
                Some(message.clone())
            }
            _ => None,
        })
        .collect();
    for snapshot in &new_snapshots {
        assert!(
            blocks_text(snapshot).contains(COMPACTION_INTRO),
            "a follow-up snapshot must include the injected summary, never a summary-free copy"
        );
    }
}

/// A rule policy that only compacts when the log is nearly full.
///
/// The 0.99 trigger keeps the pre-call threshold from firing, so these tests
/// reach the provider and observe the overflow retry instead of a threshold
/// compaction. The fold floors stay relaxed so the rule summary can shrink the
/// fixture transcript.
fn overflow_policy() -> CompactionPolicy {
    CompactionPolicy {
        summarizer: SummarizerKind::Rule,
        trigger_ratio: 0.99,
        target_ratio: 0.0,
        keep_recent_tokens: 0,
        min_keep_messages: 1,
        min_savings_tokens: 0,
        ..CompactionPolicy::default()
    }
}

/// The `model_call_index` of every `context.built`, in order.
fn context_built_indexes(events: &[Event]) -> Vec<u32> {
    events
        .iter()
        .filter_map(|event| match &event.event {
            SessionEvent::ContextBuilt {
                model_call_index, ..
            } => Some(*model_call_index),
            _ => None,
        })
        .collect()
}

/// Every `turn.end` reason, in order.
fn turn_ends(events: &[Event]) -> Vec<TurnEndReason> {
    events
        .iter()
        .filter_map(|event| match &event.event {
            SessionEvent::TurnEnd { reason, .. } => Some(*reason),
            _ => None,
        })
        .collect()
}

/// Every snapshot `Message` in the log, in order.
fn snapshots(events: &[Event]) -> Vec<&rsia_protocol::SessionMessage> {
    events
        .iter()
        .filter_map(|event| match &event.event {
            SessionEvent::Message(message)
                if message.source.form == Some(ContextForm::Snapshot) =>
            {
                Some(message)
            }
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn a_context_overflow_with_a_moved_boundary_retries_once() {
    let mut fx = TurnFixture::new(
        vec![
            ScriptedTurn::Error(rsia_extension::ProviderError::ContextOverflow),
            ScriptedTurn::Text {
                chunks: vec!["recovered".into()],
                delay: None,
            },
        ],
        "hello",
    )
    .with_compaction_policy(overflow_policy());
    oversized_history(&fx);
    fx.advance(vec![], "hello");

    let outcome = fx
        .run(fx.input_message_id)
        .await
        .expect("the turn closes normally");

    assert_eq!(outcome.reason, TurnEndReason::Completed);
    assert_eq!(outcome.error_code, None);
    assert_eq!(
        fx.provider.calls().len(),
        2,
        "the overflowing call and exactly one retry"
    );
    let events = fx.events();
    assert_eq!(
        compactions(&events).len(),
        1,
        "the overflow compacts exactly once"
    );
    assert_eq!(
        context_built_indexes(&events),
        vec![0, 1],
        "the overflowing request stays as index 0 and the retry is index 1"
    );
    let snapshots = snapshots(&events);
    assert_eq!(
        snapshots.len(),
        2,
        "each attempt appends exactly one snapshot"
    );
    let snapshot_ids: HashSet<_> = snapshots.iter().map(|message| message.id).collect();
    assert_eq!(
        snapshot_ids.len(),
        snapshots.len(),
        "the retry must not reuse the first attempt's snapshot id"
    );
    let surface = project(&events).expect("the log projects");
    let entries = history_entries(&events, &surface).expect("history entries resolve");
    let snapshot_seqs: Vec<u64> = entries
        .iter()
        .filter(|entry| entry.message.source.form == Some(ContextForm::Snapshot))
        .map(|entry| entry.seq)
        .collect();
    let unique_seqs: HashSet<_> = snapshot_seqs.iter().copied().collect();
    assert_eq!(
        unique_seqs.len(),
        snapshot_seqs.len(),
        "each snapshot message has a distinct seq in history_entries"
    );
    assert_eq!(
        turn_ends(&events),
        vec![TurnEndReason::Completed],
        "one turn.end for the whole retry"
    );
}

#[tokio::test]
async fn the_overflow_retry_keeps_truncated_total_monotone() {
    // The overflowing first build truncates history; the post-compaction retry
    // must carry that committed count forward instead of restarting from the
    // turn-start snapshot.
    let mut fx = TurnFixture::new(
        vec![
            ScriptedTurn::Error(rsia_extension::ProviderError::ContextOverflow),
            ScriptedTurn::Text {
                chunks: vec!["recovered".into()],
                delay: None,
            },
        ],
        "hello",
    )
    .with_compaction_policy(overflow_policy());
    // The oldest junk overflows the history budget and is dropped, so the
    // first committed build truncates. It is small enough that the later
    // content still gives the overflow compaction a profitable boundary.
    fx.append_message(MessageRole::User, "the oldest user text marker");
    fx.append_message(MessageRole::Assistant, &"junk ".repeat(5_000));
    fx.append_message(MessageRole::Assistant, &"filler ".repeat(30_000));
    fx.append_message(MessageRole::User, "a middle question marker");
    fx.append_message(MessageRole::Assistant, &"filler ".repeat(52_000));
    fx.append_message(MessageRole::User, "the latest question marker");
    fx.advance(vec![], "hello");

    let outcome = fx
        .run(fx.input_message_id)
        .await
        .expect("the turn closes normally");
    assert_eq!(outcome.reason, TurnEndReason::Completed);

    let events = fx.events();
    assert_eq!(
        context_built_indexes(&events),
        vec![0, 1],
        "the overflowed call stays index 0 and the retry is index 1"
    );
    let totals: Vec<u64> = events
        .iter()
        .filter_map(|event| match &event.event {
            SessionEvent::ContextBuilt {
                truncated_total, ..
            } => *truncated_total,
            _ => None,
        })
        .collect();
    assert_eq!(totals.len(), 2, "both committed calls record a total");
    assert!(
        totals[0] > 0,
        "the first build must truncate for this test to bite: {totals:?}"
    );
    assert!(
        totals[1] >= totals[0],
        "the retry must not lower the monotone counter: {totals:?}"
    );
}

#[tokio::test]
async fn a_context_overflow_without_a_moved_boundary_does_not_retry() {
    // A keep floor larger than the transcript leaves no safe boundary, so the
    // overflow compaction is a safe no-op and the turn cannot retry.
    let policy = CompactionPolicy {
        keep_recent_tokens: u64::MAX,
        ..overflow_policy()
    };
    let mut fx = TurnFixture::new(
        vec![ScriptedTurn::Error(
            rsia_extension::ProviderError::ContextOverflow,
        )],
        "hello",
    )
    .with_compaction_policy(policy);
    oversized_history(&fx);
    fx.advance(vec![], "hello");

    let outcome = fx
        .run(fx.input_message_id)
        .await
        .expect("the turn closes failed");

    assert_eq!(outcome.reason, TurnEndReason::Failed);
    assert_eq!(outcome.error_code, Some(ErrorCode::ProviderContextOverflow));
    assert_eq!(
        fx.provider.calls().len(),
        1,
        "without a moved boundary there is no retry"
    );
    assert!(
        compactions(&fx.events()).is_empty(),
        "a skipped compaction writes no Compaction"
    );
    assert_eq!(turn_ends(&fx.events()), vec![TurnEndReason::Failed]);
}

#[tokio::test]
async fn the_overflow_summary_usage_is_metered_through_the_turn() {
    let mut fx = TurnFixture::new(
        vec![
            ScriptedTurn::Error(rsia_extension::ProviderError::ContextOverflow),
            summary_turn(&valid_summary("the oldest user text marker")),
            ScriptedTurn::Text {
                chunks: vec!["recovered".into()],
                delay: None,
            },
        ],
        "hello",
    )
    .with_compaction_policy(CompactionPolicy {
        trigger_ratio: 0.99,
        ..model_policy()
    });
    oversized_history(&fx);
    fx.advance(vec![], "hello");

    let outcome = fx
        .run(fx.input_message_id)
        .await
        .expect("the turn closes normally");

    assert_eq!(outcome.reason, TurnEndReason::Completed);
    assert_eq!(fx.provider.calls().len(), 3, "overflow, summary, retry");
    assert_eq!(compactions(&fx.events()).len(), 1);
    assert!(
        outcome.usage.budget.tokens_out >= 5,
        "the summary's reported output tokens are in the turn usage: {:?}",
        outcome.usage
    );
}

#[tokio::test]
async fn a_second_context_overflow_in_the_same_turn_is_not_retried() {
    let mut fx = TurnFixture::new(
        vec![
            ScriptedTurn::Error(rsia_extension::ProviderError::ContextOverflow),
            ScriptedTurn::Error(rsia_extension::ProviderError::ContextOverflow),
        ],
        "hello",
    )
    .with_compaction_policy(overflow_policy());
    oversized_history(&fx);
    fx.advance(vec![], "hello");

    let outcome = fx
        .run(fx.input_message_id)
        .await
        .expect("the turn closes failed");

    assert_eq!(outcome.reason, TurnEndReason::Failed);
    assert_eq!(outcome.error_code, Some(ErrorCode::ProviderContextOverflow));
    assert_eq!(
        fx.provider.calls().len(),
        2,
        "one overflow, one retry, and no third call"
    );
    let events = fx.events();
    assert_eq!(
        compactions(&events).len(),
        1,
        "the second overflow does not compact again"
    );
    assert_eq!(
        context_built_indexes(&events),
        vec![0, 1],
        "both attempted calls carry their own build record"
    );
    assert_eq!(turn_ends(&events), vec![TurnEndReason::Failed]);
}

#[tokio::test]
async fn an_http_413_is_not_a_compaction_trigger() {
    // An HTTP 413 surfaces as `InternalError`; it must bypass the overflow
    // branch entirely, even with a log that could be compacted.
    let mut fx = TurnFixture::new(
        vec![ScriptedTurn::Error(
            rsia_extension::ProviderError::InternalError,
        )],
        "hello",
    )
    .with_compaction_policy(overflow_policy());
    oversized_history(&fx);
    fx.advance(vec![], "hello");

    let outcome = fx
        .run(fx.input_message_id)
        .await
        .expect("the turn closes failed");

    assert_eq!(outcome.reason, TurnEndReason::Failed);
    assert_eq!(outcome.error_code, Some(ErrorCode::InternalError));
    assert_eq!(fx.provider.calls().len(), 1, "no retry");
    assert!(
        compactions(&fx.events()).is_empty(),
        "a non-overflow provider error never compacts"
    );
}
