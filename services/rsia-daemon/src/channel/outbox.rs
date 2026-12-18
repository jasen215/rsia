//! The durable outbound outbox (spec 110 §4.2).
//!
//! A finished turn becomes one or more [`ChannelOutboxRow`]s in one insert;
//! the rows are already redacted and rendered, so a worker only sends. Each
//! send worker claims one part at a time for its bot, marks the outcome, and
//! parks a retryable failure instead of sleeping, so another peer is served
//! while the row waits.
//!
//! Invariants this module keeps:
//!
//! - a body enters the outbox only after [`redact`] and never in original form;
//! - the approval prompt outranks every other body;
//! - every storage write in the enqueue path is retried three times and never
//!   re-runs the turn;
//! - interactive parts are always claimed before background parts, and the
//!   background lane is reserved one of the bot's two send slots. The claim
//!   enforces that against the caller's count; no production path writes a
//!   background row yet, so the service passes `0`.

use std::sync::Arc;
use std::time::Duration;

use rsia_channel::{
    ApprovalCard, ChannelError, OutboundPart, PartFormat, SendErrorKind, SendFailure,
};
use rsia_core::config::channel::DEFAULT_PART_INTERVAL_MS;
use rsia_core::tools::output::redact;
use rsia_core::turn::Clock;
use rsia_extension::tool::output::{RedactionHit, RedactionPolicy};
use rsia_protocol::{
    ContentBlock, ConversationKey, ErrorCode, Event, MessageId, PartId, SessionEvent, SessionId,
    TurnEndReason, TurnId,
};
use rsia_storage::SqliteIndex;
use rsia_storage::channel::{ChannelOutboxRow, OutboundFormat, OutboundLane, OutboundStatus};
use tokio::sync::Notify;

use crate::channel::draft::DraftRegistry;
use crate::channel::reactions::ReactionService;
use crate::channel::redaction_policy;
use crate::channel::settings::{AdapterLookup, BotKey};
use crate::log::DaemonLog;

/// The send budget of one bot: one interactive task plus one background task.
pub const SEND_SLOTS_PER_BOT: u32 = 2;

/// The row cap `prune` enforces after the retention window.
const OUTBOX_ROW_CAP: u32 = 2000;

/// How many times one enqueue retries its single insert before giving up.
const ENQUEUE_ATTEMPTS: u32 = 3;

/// The fixed reply for a successful turn that produced no text.
const EMPTY_COMPLETED_BODY: &str = "(completed, no output)";

/// The body that marks a part whose retry ladder is exhausted.
pub const PART_FAILED_NOTICE: &str = "⚠️ This part was not delivered";

/// The retry schedule, in milliseconds, indexed by the attempt that failed.
const RETRY_SCHEDULE_MS: [i64; 3] = [1_000, 30_000, 120_000];

/// A platform suggestion above this is parked, and the worker moves on.
const RETRY_AFTER_YIELD: Duration = Duration::from_millis(60_000);

/// One approval prompt's enqueue handle (spec 110.10 §3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnqueuedApproval {
    /// The prompt's outbox row.
    pub part_id: PartId,
    /// The already redacted card; `Some` only when the row format is card.
    pub card: Option<ApprovalCard>,
}

/// The outbox: turn-finished enqueue, two send workers per bot, recovery, and
/// retention.
pub struct OutboxService {
    index: Arc<SqliteIndex>,
    clock: Arc<dyn Clock>,
    log: Arc<DaemonLog>,
    adapters: Arc<dyn AdapterLookup>,
    drafts: Arc<DraftRegistry>,
    /// Signalled after every durable enqueue, reschedule, and recovery, so a
    /// worker that is parked picks a new row up without waiting for a turn.
    wake: Arc<Notify>,
    reactions: Option<Arc<ReactionService>>,
}

impl OutboxService {
    /// Build the service over the process index, clock, log, and bot lookup.
    pub fn new(
        index: Arc<SqliteIndex>,
        clock: Arc<dyn Clock>,
        log: Arc<DaemonLog>,
        adapters: Arc<dyn AdapterLookup>,
        drafts: Arc<DraftRegistry>,
    ) -> Self {
        Self {
            index,
            clock,
            log,
            adapters,
            drafts,
            wake: Arc::new(Notify::new()),
            reactions: None,
        }
    }

    /// Attach receipt withdrawal to durable terminal outbox outcomes.
    #[must_use]
    pub fn with_reactions(mut self, reactions: Arc<ReactionService>) -> Self {
        self.reactions = Some(reactions);
        self
    }

    fn notify_turn_settled(&self, key: &ConversationKey, turn_id: Option<TurnId>) {
        if let (Some(reactions), Some(turn_id)) = (self.reactions.as_ref(), turn_id) {
            reactions.finish_turn(key, turn_id);
        }
    }

    /// The signal a send worker waits on.
    ///
    /// Every successful enqueue and reschedule wakes it, so a reply that no
    /// turn produced (a pairing code, a rejection) is still sent.
    #[must_use]
    pub fn waker(&self) -> Arc<Notify> {
        Arc::clone(&self.wake)
    }

    /// Turn one `TurnEnd` into outbox rows.
    ///
    /// A session with no channel conversation and any non-`TurnEnd` event are
    /// ignored. Redaction, rendering, and storage failures drop the reply and
    /// log; none of them re-runs the turn.
    ///
    /// When the turn streamed, its first part settles on the open preview and
    /// the remaining parts are queued; every other path abandons the preview so
    /// the registry never leaks an entry for a finished turn.
    pub async fn enqueue_turn_finished(&self, event: &Event) -> Result<(), ChannelError> {
        self.enqueue_turn_finished_with_anchor(event, None).await
    }

    /// Turn one `TurnEnd` into outbox rows, anchored at `reply_to`.
    ///
    /// `reply_to` is the platform message id of the turn's own trigger, which
    /// the queue owns; when it is absent the Session's last inbound row is the
    /// fallback.
    ///
    /// When the turn streamed, its first part settles on the open preview and
    /// the remaining parts are queued; every other path abandons the preview so
    /// the registry never leaks an entry for a finished turn.
    ///
    /// # Errors
    ///
    /// Returns the storage failure of the conversation lookup or the insert.
    pub async fn enqueue_turn_finished_with_anchor(
        &self,
        event: &Event,
        reply_to: Option<&str>,
    ) -> Result<(), ChannelError> {
        let SessionEvent::TurnEnd { turn_id, .. } = &event.event else {
            return Ok(());
        };
        // One exit owns the draft cleanup: `finish` already removed the entry on
        // success, and `abandon` is a no-op then; every early return releases it.
        let result = self.enqueue_turn_end(event, reply_to).await;
        self.drafts.abandon(*turn_id);
        result
    }

    /// Forget a turn's draft after the fan-out could not reach the outbox path.
    pub fn abandon_draft(&self, turn_id: TurnId) {
        self.drafts.abandon(turn_id);
    }

    async fn enqueue_turn_end(
        &self,
        event: &Event,
        reply_to: Option<&str>,
    ) -> Result<(), ChannelError> {
        let SessionEvent::TurnEnd {
            turn_id,
            reason,
            output_message_id,
            error_code,
            ..
        } = &event.event
        else {
            return Ok(());
        };
        // `/new` moves the conversation pointer, so a turn that ends after the
        // switch resolves through the append-only scope row instead.
        let conversation = crate::channel::scope::conversation_key(&self.index, event.session_id)
            .map_err(storage_error)?;
        let Some(conversation) = conversation else {
            return Ok(());
        };

        let text = self
            .message_text(*output_message_id)
            .map_err(storage_error)?;
        // The fixed notice a completed turn without text sends is not the
        // streamed answer, so it must never settle a preview.
        let has_output = !text.trim().is_empty();
        let body = self.body(*reason, *error_code, text);

        let policy = redaction_policy();
        let Ok(redacted) = redact(&body, &policy) else {
            self.log.error(&format!(
                "channel.redact_failed session={}",
                event.session_id
            ));
            return Ok(());
        };
        if !redacted.hits.is_empty() {
            self.log_redaction(
                &format!("session={}", event.session_id),
                &policy,
                &redacted.hits,
            );
        }

        let bot = BotKey::from(&conversation);
        let Some(parts) = self.render(&bot, event.session_id, *turn_id, &redacted.text) else {
            return Ok(());
        };
        if parts.is_empty() {
            return Ok(());
        }

        let finalize = (*reason == TurnEndReason::Completed && has_output)
            .then(|| parts.first())
            .flatten();
        let delivered = match finalize {
            Some(first) => self.drafts.finish(*turn_id, &first.outbound()).await,
            None => None,
        };

        let reply_to = match reply_to {
            Some(anchor) => Some(anchor.to_string()),
            None => self
                .index
                .channel_last_inbound(event.session_id)
                .map_err(storage_error)?
                .map(|inbound| inbound.platform_message_id),
        };
        let now = self.clock.now();
        let interval = self.part_interval_ms(&bot);
        let rows: Vec<ChannelOutboxRow> = parts
            .iter()
            .enumerate()
            .map(|(index, part)| {
                let offset =
                    i64::from(u32::try_from(index).unwrap_or(u32::MAX)) * i64::from(interval);
                ChannelOutboxRow {
                    part_id: PartId::new(),
                    channel_id: conversation.channel_id.clone(),
                    bot_id: conversation.bot_id.clone(),
                    target_kind: conversation.target_kind,
                    target_id: conversation.target_id.clone(),
                    thread_id: conversation.thread_id.clone(),
                    turn_id: Some(*turn_id),
                    part_no: part.part_no,
                    body: part.text.clone(),
                    plain_body: part.plain_body.clone(),
                    format: part.format,
                    status: if index == 0 && delivered.is_some() {
                        OutboundStatus::Delivered
                    } else {
                        OutboundStatus::Pending
                    },
                    lane: OutboundLane::Interactive,
                    attempts: 0,
                    next_attempt_at: (index > 0)
                        .then(|| now.checked_add_millis(offset).unwrap_or(now)),
                    platform_message_id: (index == 0).then(|| delivered.clone()).flatten(),
                    reply_to: reply_to.clone(),
                    created_at: now,
                    updated_at: now,
                }
            })
            .collect();

        if rows.len() > 1 {
            self.log.info(&format!(
                "channel.outbound_enqueued channel={} bot={} peer={} turn={turn_id} parts={} \
                 bytes={}",
                bot.channel_id,
                bot.bot_id,
                conversation.target_id,
                rows.len(),
                rows.iter().map(|row| row.body.len()).sum::<usize>()
            ));
        }

        self.insert_rows(
            &rows,
            &format!("session={} turn={turn_id}", event.session_id),
        )
        .map_err(storage_error)?;
        self.wake.notify_waiters();
        self.wake.notify_one();
        Ok(())
    }

    /// Enqueue one plain interactive reply that no turn produced.
    ///
    /// Pairing and command replies go through here: they have no turn, so each
    /// part gets a fresh `PartId` and the row carries no turn id.
    pub fn enqueue_text(
        &self,
        key: &ConversationKey,
        text: String,
        reply_to: Option<String>,
    ) -> Result<(), ChannelError> {
        let policy = redaction_policy();
        let Ok(redacted) = redact(&text, &policy) else {
            self.log.error(&format!(
                "channel.redact_failed channel={} bot={}",
                key.channel_id, key.bot_id
            ));
            return Err(ChannelError::Transport("redaction failed".to_string()));
        };
        if !redacted.hits.is_empty() {
            self.log_redaction(
                &format!("channel={} bot={}", key.channel_id, key.bot_id),
                &policy,
                &redacted.hits,
            );
        }

        let now = self.clock.now();
        let row = ChannelOutboxRow {
            part_id: PartId::new(),
            channel_id: key.channel_id.clone(),
            bot_id: key.bot_id.clone(),
            target_kind: key.target_kind,
            target_id: key.target_id.clone(),
            thread_id: key.thread_id.clone(),
            turn_id: None,
            part_no: 1,
            body: redacted.text,
            plain_body: None,
            format: OutboundFormat::Plain,
            status: OutboundStatus::Pending,
            lane: OutboundLane::Interactive,
            attempts: 0,
            next_attempt_at: None,
            platform_message_id: None,
            reply_to,
            created_at: now,
            updated_at: now,
        };
        self.insert_rows(
            &[row],
            &format!("channel={} bot={}", key.channel_id, key.bot_id),
        )
        .map_err(storage_error)?;
        self.wake.notify_waiters();
        self.wake.notify_one();
        Ok(())
    }

    /// Enqueue one approval prompt that no turn produced.
    ///
    /// The prompt is one part: the adapter's card when it has one, otherwise
    /// the plain text form. A card row carries the prompt's own plain text as
    /// its fallback, so a rejected card still resolves to the full prompt.
    ///
    /// # Errors
    ///
    /// Returns a transport error when redaction or the insert fails; nothing is
    /// enqueued in that case.
    pub fn enqueue_approval(
        &self,
        key: &ConversationKey,
        card: &ApprovalCard,
        reply_to: Option<String>,
    ) -> Result<EnqueuedApproval, ChannelError> {
        let policy = redaction_policy();
        let scope = format!("channel={} bot={}", key.channel_id, key.bot_id);
        let redact_field = |value: &str| {
            redact(value, &policy).map_err(|_| {
                self.log.error(&format!("channel.redact_failed {scope}"));
                ChannelError::Transport("redaction failed".to_string())
            })
        };
        let title = redact_field(&card.title)?;
        let body = redact_field(&card.body)?;
        let text = redact_field(&card.text)?;
        let hits: Vec<RedactionHit> = title
            .hits
            .into_iter()
            .chain(body.hits)
            .chain(text.hits)
            .collect();
        if !hits.is_empty() {
            self.log_redaction(&scope, &policy, &hits);
        }

        let redacted_card = ApprovalCard {
            title: title.text,
            body: body.text,
            text: text.text,
            choices: card.choices.clone(),
            tone: card.tone,
        };
        let part = match self.adapters.adapter(&BotKey::from(key)) {
            Some(adapter) => adapter.render_approval(&redacted_card),
            None => redacted_card.plain_part(),
        };
        let format = match part.format {
            PartFormat::Card => OutboundFormat::Card,
            PartFormat::Plain => OutboundFormat::Plain,
        };

        let part_id = PartId::new();
        let returned_card = (format == OutboundFormat::Card).then_some(redacted_card);
        let plain_body = returned_card.as_ref().map(|card| card.text.clone());
        let now = self.clock.now();
        let row = ChannelOutboxRow {
            part_id,
            channel_id: key.channel_id.clone(),
            bot_id: key.bot_id.clone(),
            target_kind: key.target_kind,
            target_id: key.target_id.clone(),
            thread_id: key.thread_id.clone(),
            turn_id: None,
            part_no: 1,
            body: part.text,
            plain_body,
            format,
            status: OutboundStatus::Pending,
            lane: OutboundLane::Interactive,
            attempts: 0,
            next_attempt_at: None,
            platform_message_id: None,
            reply_to,
            created_at: now,
            updated_at: now,
        };
        self.insert_rows(&[row], &scope).map_err(storage_error)?;
        self.wake.notify_waiters();
        self.wake.notify_one();
        Ok(EnqueuedApproval {
            part_id,
            card: returned_card,
        })
    }

    /// Send every due part of one bot.
    ///
    /// Interactive rows are claimed before background rows by the repository,
    /// so the first rows sent are always the replies a peer is waiting for.
    /// `background_in_flight` is how many background sends the caller already
    /// has running for this bot; the claim refuses a background row when that
    /// reaches the reserved slot. The count is the caller's, so overlapping
    /// drain tasks must pass their real in-flight number; no background row is
    /// produced yet, and the service's two workers both pass `0`.
    ///
    /// Returns how long until the earliest future-dated pending part of this
    /// bot comes due, so the worker can sleep until then instead of waiting a
    /// fixed tick. `None` means no pending part is scheduled ahead, or the
    /// drain stopped on a failure.
    pub async fn drain_bot(&self, key: &BotKey, background_in_flight: u32) -> Option<Duration> {
        loop {
            let now = self.clock.now();
            let claimed = self.index.channel_outbox_claim(
                &key.channel_id,
                &key.bot_id,
                now,
                background_in_flight,
                SEND_SLOTS_PER_BOT / 2,
            );
            let row = match claimed {
                Ok(Some(row)) => row,
                Ok(None) => return self.next_wait(key, now),
                Err(error) => {
                    self.log.error(&format!(
                        "channel.outbox_claim_failed channel={} bot={} error={error}",
                        key.channel_id, key.bot_id
                    ));
                    return None;
                }
            };
            if !self.send_row(&row).await {
                return None;
            }
        }
    }

    /// How long until the earliest future pending part of this bot, if any.
    fn next_wait(&self, key: &BotKey, now: rsia_protocol::Timestamp) -> Option<Duration> {
        match self
            .index
            .channel_outbox_next_due(&key.channel_id, &key.bot_id, now)
        {
            Ok(Some(due)) => {
                let millis = due.as_millis().saturating_sub(now.as_millis()).max(0);
                Some(Duration::from_millis(
                    u64::try_from(millis).unwrap_or(u64::MAX),
                ))
            }
            Ok(None) => None,
            Err(error) => {
                self.log.error(&format!(
                    "channel.outbox_next_due_failed channel={} bot={} error={error}",
                    key.channel_id, key.bot_id
                ));
                None
            }
        }
    }

    /// Return every `attempting` row to `pending` and add its duplicate prefix.
    pub fn recover(&self) -> Result<u64, rsia_core::StorageError> {
        let recovered = self
            .index
            .channel_outbox_recover_attempting(self.clock.now())?;
        self.wake.notify_waiters();
        self.wake.notify_one();
        Ok(recovered)
    }

    /// Delete terminal rows past retention and cap the table.
    pub fn prune(&self) -> Result<u64, rsia_core::StorageError> {
        self.index
            .channel_outbox_prune(self.clock.now(), OUTBOX_ROW_CAP)
    }

    /// The text of the assistant message one turn produced, or `""`.
    fn message_text(&self, output: Option<MessageId>) -> Result<String, rsia_core::StorageError> {
        let Some(output) = output else {
            return Ok(String::new());
        };
        let Some(message) = self.index.message_by_id(output)? else {
            return Ok(String::new());
        };
        let mut text = String::new();
        for block in message.content {
            if let ContentBlock::Text { text: chunk } = block {
                if !text.is_empty() {
                    text.push('\n');
                }
                text.push_str(&chunk);
            }
        }
        Ok(text)
    }

    /// Pick the body a finished turn sends, in the spec's precedence order.
    fn body(&self, reason: TurnEndReason, error_code: Option<ErrorCode>, text: String) -> String {
        if reason == TurnEndReason::Completed && text.trim().is_empty() {
            return EMPTY_COMPLETED_BODY.to_string();
        }
        if reason != TurnEndReason::Completed {
            let code = error_code.map_or_else(|| "unknown".to_string(), |code| code.to_string());
            return format!(
                "This turn did not finish: {code}. Send /status for the current state."
            );
        }
        text
    }

    /// Render the redacted text into the parts an outbox row carries.
    ///
    /// A render failure logs and returns `None`; the caller never falls back to
    /// the unrendered or unredacted text. A bot with no adapter is served by
    /// the plain renderer only. Every part carries its own plain-text form, so
    /// the fallback is stored as-is and never re-split.
    fn render(
        &self,
        bot: &BotKey,
        session: SessionId,
        turn_id: rsia_protocol::TurnId,
        text: &str,
    ) -> Option<Vec<RenderedPart>> {
        let Some(adapter) = self.adapters.adapter(bot) else {
            return Some(
                rsia_channel::plain_parts(text)
                    .into_iter()
                    .map(|part| RenderedPart {
                        part_no: part.part_no,
                        text: part.text,
                        plain_body: None,
                        format: OutboundFormat::Plain,
                    })
                    .collect(),
            );
        };
        let draft = rsia_channel::OutboundDraft {
            session_id: session,
            turn_id: Some(turn_id),
            text: text.to_string(),
        };
        let parts = match adapter.render(&draft) {
            Ok(parts) => parts,
            Err(_) => {
                self.log
                    .error(&format!("channel.render_failed session={session}"));
                return None;
            }
        };
        Some(
            parts
                .into_iter()
                .map(|part| {
                    let format = match part.format {
                        PartFormat::Card => OutboundFormat::Card,
                        PartFormat::Plain => OutboundFormat::Plain,
                    };
                    let plain_body = (format == OutboundFormat::Card).then_some(part.plain_text);
                    RenderedPart {
                        part_no: part.part_no,
                        text: part.text,
                        plain_body,
                        format,
                    }
                })
                .collect(),
        )
    }

    /// The spacing between consecutive parts of one turn.
    ///
    /// Configuration is the only source; a bot without settings uses the
    /// default. The value never enters `ChannelCapabilities`.
    fn part_interval_ms(&self, bot: &BotKey) -> u32 {
        self.adapters
            .settings(bot)
            .map_or(DEFAULT_PART_INTERVAL_MS, |settings| {
                settings.part_interval_ms
            })
    }

    /// Insert every row in one transaction, retrying the single call.
    fn insert_rows(
        &self,
        rows: &[ChannelOutboxRow],
        context: &str,
    ) -> Result<(), rsia_core::StorageError> {
        let mut last = None;
        for _ in 0..ENQUEUE_ATTEMPTS {
            match self.index.channel_outbox_insert_all(rows) {
                Ok(()) => return Ok(()),
                Err(error) => last = Some(error),
            }
        }
        self.log.error(&format!(
            "outbound_enqueue_failed {context} parts={}",
            rows.len()
        ));
        Err(last.unwrap_or_else(|| rsia_core::StorageError::Database {
            detail: "the outbox insert was never attempted".to_string(),
        }))
    }

    fn log_redaction(&self, scope: &str, policy: &RedactionPolicy, hits: &[RedactionHit]) {
        let total: usize = hits.iter().map(|hit| hit.count).sum();
        let rules = hits
            .iter()
            .map(|hit| format!("{}:{}", hit.rule_id, hit.count))
            .collect::<Vec<_>>()
            .join(",");
        self.log.info(&format!(
            "channel.redact {scope} ruleset={} hits={total} rules={rules}",
            policy.ruleset
        ));
    }

    /// Record the outcome of one claimed part.
    ///
    /// Returns `false` when the worker must stop draining this bot.
    async fn send_row(&self, row: &ChannelOutboxRow) -> bool {
        let bot = BotKey {
            channel_id: row.channel_id.clone(),
            bot_id: row.bot_id.clone(),
        };
        let Some(adapter) = self.adapters.adapter(&bot) else {
            // No running adapter: leave the part claimable rather than
            // stranding it in `attempting` until the next restart.
            let now = self.clock.now();
            let _ = self.index.channel_outbox_retry(row.part_id, now, now);
            return false;
        };
        let key = ConversationKey {
            channel_id: row.channel_id.clone(),
            bot_id: row.bot_id.clone(),
            target_kind: row.target_kind,
            target_id: row.target_id.clone(),
            thread_id: row.thread_id.clone(),
        };
        let part = rsia_channel::OutboundPart {
            part_no: row.part_no,
            text: row.body.clone(),
            plain_text: row.plain_body.clone().unwrap_or_else(|| row.body.clone()),
            format: match row.format {
                OutboundFormat::Card => PartFormat::Card,
                OutboundFormat::Plain => PartFormat::Plain,
            },
        };
        let result = adapter.send(&key, &part, row.reply_to.as_deref()).await;
        let now = self.clock.now();
        match result {
            Ok(sent) => {
                let platform_id = sent.platform_message_id.unwrap_or_default();
                if let Err(error) =
                    self.index
                        .channel_outbox_delivered(row.part_id, &platform_id, now)
                {
                    self.log_outbox_error("delivered", row, &error);
                    return false;
                }
                let _ = self
                    .index
                    .channel_touch_outbound(&row.channel_id, &row.bot_id, now);
                self.log.info(&format!(
                    "channel.outbox_delivered channel={} bot={} part_no={}",
                    row.channel_id, row.bot_id, row.part_no
                ));
                self.notify_turn_settled(&key, row.turn_id);
                true
            }
            Err(SendFailure::Permanent {
                kind: SendErrorKind::BadFormat,
            }) if row.format == OutboundFormat::Card && row.plain_body.is_some() => {
                match self.index.channel_outbox_plain_fallback(row.part_id, now) {
                    Ok(()) => {
                        self.log.warn(&format!(
                            "channel.outbox_plain_fallback channel={} bot={} part_no={}",
                            row.channel_id, row.bot_id, row.part_no
                        ));
                        true
                    }
                    Err(error) => {
                        self.log_outbox_error("plain_fallback", row, &error);
                        false
                    }
                }
            }
            Err(SendFailure::Permanent {
                kind: SendErrorKind::NotFound,
            }) if row.reply_to.is_some() => {
                match self.index.channel_outbox_clear_reply(row.part_id, now) {
                    Ok(()) => {
                        self.log.warn(&format!(
                            "channel.outbox_reply_anchor_gone channel={} bot={} part_no={}",
                            row.channel_id, row.bot_id, row.part_no
                        ));
                        true
                    }
                    Err(error) => {
                        self.log_outbox_error("clear_reply", row, &error);
                        false
                    }
                }
            }
            Err(SendFailure::Permanent { kind }) => {
                if let Err(error) = self.index.channel_outbox_failed(row.part_id, now) {
                    self.log_outbox_error("failed", row, &error);
                    return false;
                }
                self.log.warn(&format!(
                    "channel.outbox_failed channel={} bot={} part_no={} kind={kind:?}",
                    row.channel_id, row.bot_id, row.part_no
                ));
                self.notify_turn_settled(&key, row.turn_id);
                true
            }
            Err(SendFailure::Retryable { kind, retry_after }) => {
                if let Some(delay) = retry_after
                    && delay > RETRY_AFTER_YIELD
                {
                    let millis = i64::try_from(delay.as_millis()).unwrap_or(i64::MAX);
                    let next = now.checked_add_millis(millis).unwrap_or(now);
                    if let Err(error) = self.index.channel_outbox_retry(row.part_id, next, now) {
                        self.log_outbox_error("retry", row, &error);
                        return false;
                    }
                    self.wake.notify_waiters();
                    self.wake.notify_one();
                    self.log.info(&format!(
                        "channel.outbox_yield channel={} bot={} part_no={} attempt={} kind={kind:?}",
                        row.channel_id, row.bot_id, row.part_no, row.attempts
                    ));
                    return true;
                }
                self.retry_by_schedule(&key, row, now, kind)
            }
        }
    }

    /// Apply the fixed 1s/30s/120s retry ladder, abandoning the fourth failure.
    ///
    /// When the ladder is exhausted the body is replaced by
    /// [`PART_FAILED_NOTICE`] and sent once more outside the ladder, so the
    /// part's position never silently becomes empty. A second failure of the
    /// notice abandons the part.
    fn retry_by_schedule(
        &self,
        key: &ConversationKey,
        row: &ChannelOutboxRow,
        now: rsia_protocol::Timestamp,
        kind: SendErrorKind,
    ) -> bool {
        let attempt = usize::try_from(row.attempts).unwrap_or(usize::MAX);
        if let Some(delay) = attempt
            .checked_sub(1)
            .and_then(|index| RETRY_SCHEDULE_MS.get(index))
        {
            let next = now.checked_add_millis(*delay).unwrap_or(now);
            if let Err(error) = self.index.channel_outbox_retry(row.part_id, next, now) {
                self.log_outbox_error("retry", row, &error);
                return false;
            }
            self.wake.notify_waiters();
            self.wake.notify_one();
            self.log.info(&format!(
                "channel.outbox_retry channel={} bot={} part_no={} attempt={} kind={kind:?} \
                 next={}",
                row.channel_id,
                row.bot_id,
                row.part_no,
                row.attempts,
                next.as_millis()
            ));
            return true;
        }
        if row.body != PART_FAILED_NOTICE {
            if let Err(error) =
                self.index
                    .channel_outbox_replace_body(row.part_id, PART_FAILED_NOTICE, now)
            {
                self.log_outbox_error("notice", row, &error);
                return false;
            }
            self.wake.notify_waiters();
            self.wake.notify_one();
            self.log.warn(&format!(
                "channel.outbox_notice channel={} bot={} part_no={} attempts={} kind={kind:?}",
                row.channel_id, row.bot_id, row.part_no, row.attempts
            ));
            return true;
        }
        if let Err(error) = self.index.channel_outbox_abandon(row.part_id, now) {
            self.log_outbox_error("abandon", row, &error);
            return false;
        }
        self.log.error(&format!(
            "channel.outbox_abandoned channel={} bot={} part_no={} attempts={} kind={kind:?}",
            row.channel_id, row.bot_id, row.part_no, row.attempts
        ));
        self.notify_turn_settled(key, row.turn_id);
        true
    }

    fn log_outbox_error(
        &self,
        stage: &str,
        row: &ChannelOutboxRow,
        error: &rsia_core::StorageError,
    ) {
        self.log.error(&format!(
            "channel.outbox_storage_failed stage={stage} channel={} bot={} part_no={} error={error}",
            row.channel_id, row.bot_id, row.part_no
        ));
    }
}

/// One rendered part plus the fallback the platform may need.
struct RenderedPart {
    part_no: u32,
    text: String,
    plain_body: Option<String>,
    format: OutboundFormat,
}

impl RenderedPart {
    /// The renderer's view of this part, as the draft driver takes it.
    fn outbound(&self) -> OutboundPart {
        OutboundPart {
            part_no: self.part_no,
            text: self.text.clone(),
            plain_text: self.plain_body.clone().unwrap_or_else(|| self.text.clone()),
            format: match self.format {
                OutboundFormat::Card => PartFormat::Card,
                OutboundFormat::Plain => PartFormat::Plain,
            },
        }
    }
}

fn storage_error(error: rsia_core::StorageError) -> ChannelError {
    ChannelError::Transport(error.to_string())
}
