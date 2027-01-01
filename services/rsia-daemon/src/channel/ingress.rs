//! Inbound admission and session mapping (spec 110 §4.1 and §4.4).
//!
//! The adapter only parses; every decision is made here, and every event leaves
//! one `channel_inbound` row so a platform redelivery is absorbed by the dedup
//! key instead of producing a second reply.
//!
//! The admission order is the brief's, not the spec table's:
//!
//! 1. insert the dedup row (`Pending`) and resolve the bot's settings; a
//!    duplicate stops here;
//! 2. a non-direct message is rejected silently, before any content check, so
//!    a group photo never receives an "unsupported media" reply;
//! 3. media has no text and is rejected with a fixed reply;
//! 4. text that is empty after zero-width stripping is rejected;
//! 5. oversize text is rejected with a fixed reply;
//! 6. an unbound or frozen binding is rejected, replied to at most once per
//!    ten minutes;
//! 7. a bound peer's session target comes from the bot's configuration;
//! 8. a recognized command runs without a turn;
//! 9. a full queue is rejected, replied to at most once per thirty seconds;
//! 10. otherwise the peer's session is located or created;
//! 11. the turn is minted and queued.
//!
//! Only a storage failure returns `Err`, so the adapter does not acknowledge
//! and the platform redelivers.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use rsia_channel::{
    ApprovalCardTone, BotTarget, ChannelError, ChannelLifecycle, InboundEvent, InboundIngress,
    IngestOutcome, RejectReason, channel_producer,
};
use rsia_core::context::backlog_content_token_cap;
use rsia_core::tools::policy::{ApprovalGrant, ApprovalHistoryFacts, Responder};
use rsia_core::turn::Clock;
use rsia_extension::{BacklogEntry, SeamFuture};
use rsia_protocol::{
    ApprovalDecision, ApprovalKind, ApprovalStatus, BindingStatus, ClientId, ContentBlock,
    ConversationKey, MemberState, MessageId, MessageRole, MessageSource, PeerId, SessionId,
    SessionMessage, TargetKind, Timestamp, TurnId,
};
use rsia_storage::channel::{
    ChannelConversationRow, ChannelInboundRow, ChannelPendingMessageRow, ChannelSessionScopeRow,
    InboundOutcome,
};
use rsia_storage::registry::{CreateSession, Registry};
use rsia_storage::{SqliteIndex, session_status};

use crate::approval_history::{self, ApprovalEvent};
use crate::channel::addressing;
use crate::channel::approval::{
    ALLOWED_BODY, CANCELLED_BODY, ChannelApprovalService, DECIDED_ELSEWHERE_BODY, DENIED_BODY,
};
use crate::channel::backlog;
use crate::channel::commands::{
    self, ControlCommand, EXPIRED_REPLY, GROUP_OWNER_ONLY_REPLY, HELP_REPLY,
    NOT_REMEMBERABLE_REPLY, NOT_RUNNING_REPLY, OWNER_ONLY_REPLY, RULE_WRITE_FAILED_REPLY,
    STOPPED_REPLY,
};
use crate::channel::draft::DraftRegistry;
use crate::channel::labels::{sanitize_label, unique_label};
use crate::channel::members::MemberService;
use crate::channel::outbox::OutboxService;
use crate::channel::pairing::PairingService;
use crate::channel::queues::{PENDING_CAPACITY, QueuedTurn, SessionQueues};
use crate::channel::reactions::ReactionService;
use crate::channel::settings::{AdapterLookup, BotKey, storage_error, target_hash};
use crate::log::DaemonLog;
use crate::sync::lock;
use crate::turn::{TurnRuntime, TurnStartHandler};

/// The largest accepted text, in UTF-8 bytes.
pub const MAX_TEXT_BYTES: usize = 32 * 1024;

/// The pairing-code reply interval, per peer.
const PAIRING_REPLY_INTERVAL_MS: i64 = 10 * 60 * 1000;

/// The frozen-binding reply interval, per peer.
const FROZEN_REPLY_INTERVAL_MS: i64 = 10 * 60 * 1000;

/// The queue-full reply interval, per peer.
const QUEUE_FULL_REPLY_INTERVAL_MS: i64 = 30 * 1000;

/// The non-Owner approval hint interval, per conversation.
const OWNER_ONLY_REPLY_INTERVAL_MS: i64 = 60 * 1000;

/// The group notice interval, per group.
const GROUP_NOTICE_INTERVAL_MS: i64 = 60 * 1000;

/// The most pending messages one conversation keeps.
const PENDING_KEEP: u32 = 50;

/// How long an unaddressed group message stays in the backlog.
const PENDING_TTL_MS: i64 = 30 * 60 * 1000;

/// The fixed reply for a media-only message.
const UNSUPPORTED_MEDIA_REPLY: &str = "This kind of message is not supported yet";

/// The fixed reply for an addressed message that is only a mention.
const EMPTY_MENTION_REPLY: &str = "What would you like me to do?";

/// The fixed reply for text over [`MAX_TEXT_BYTES`].
const TOO_LARGE_REPLY: &str = "The message is too long";

/// The fixed reply while the peer already has a turn running.
const QUEUE_FULL_REPLY: &str = "Still processing the previous message";

/// The fixed reply for a frozen binding.
const FROZEN_REPLY: &str = "The channel is paused";

/// The zero-width characters the ingress strips before judging emptiness.
const ZERO_WIDTH: [char; 4] = ['\u{200B}', '\u{200C}', '\u{200D}', '\u{FEFF}'];

/// The services one ingress needs.
pub struct IngressDeps {
    /// The read index every decision writes to.
    pub index: Arc<SqliteIndex>,
    /// The registry that creates a peer's session.
    pub registry: Arc<dyn Registry>,
    /// The turn starter the queue drain calls.
    pub start: Arc<TurnStartHandler>,
    /// The runtime commands read activity, model, and approvals from.
    pub runtime: Arc<TurnRuntime>,
    /// The ingress's only time source.
    pub clock: Arc<dyn Clock>,
    /// The process log.
    pub log: Arc<DaemonLog>,
    /// The configured bots.
    pub adapters: Arc<dyn AdapterLookup>,
    /// The pairing service that issues codes.
    pub pairing: Arc<PairingService>,
    /// The member table the group path admits speakers against.
    pub members: Arc<MemberService>,
    /// The outbox fixed replies enter.
    pub outbox: Arc<OutboxService>,
    /// The acknowledgement receipts the ingress spawns at acceptance.
    pub reactions: Arc<ReactionService>,
    /// The live streaming drafts the drain attaches before a turn starts.
    pub drafts: Arc<DraftRegistry>,
    /// The channel approval tokens and pending notices commands answer.
    pub approval: Arc<ChannelApprovalService>,
}

/// The per-peer reply brakes. They are in memory only: a restart may repeat one
/// courtesy reply, which is harmless.
#[derive(Debug, Default)]
struct Throttles {
    pairing: BTreeMap<ConversationKey, Timestamp>,
    frozen: BTreeMap<ConversationKey, Timestamp>,
    queue_full: BTreeMap<ConversationKey, Timestamp>,
    /// The once-per-minute non-Owner approval hint, per conversation.
    owner_only: BTreeMap<ConversationKey, Timestamp>,
    /// The once-per-minute group notice, keyed without the topic.
    group_notice: BTreeMap<ConversationKey, Timestamp>,
}

/// The three `/approve`-family answers.
#[derive(Debug, Clone)]
enum ApprovalAnswer {
    /// Allow once.
    Once,
    /// Deny, with the optional free-text reason the user attached.
    Deny { reason: Option<String> },
    /// Persist the offered project rule and allow.
    Always,
}

/// The outcome of persisting the project rule an `/always` answer offered.
#[derive(Debug, Clone, Copy)]
enum RuleWrite {
    /// The rule was written.
    Ok,
    /// The rule write failed; the answer still allows once.
    Failed,
    /// No rule was offered or the answer is not `/always`.
    Skipped,
}

impl RuleWrite {
    /// The stable audit spelling of this outcome.
    fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Failed => "failed",
            Self::Skipped => "skipped",
        }
    }
}

/// The frozen facts of one channel approval answer.
///
/// One value replaces the five copies of the note-then-respond-then-audit
/// sequence: the notice written for a broker fan-out that finds nothing, the
/// broker decision and grant, and the audit attribution. `scope` and `rule` are
/// `None` rather than the audit's `"-"` sentinel.
struct CommitAnswer<'a> {
    session: SessionId,
    approval_id: rsia_protocol::ApprovalId,
    decision: ApprovalDecision,
    grant: ApprovalGrant,
    /// The free-text reason attached to a denial, `None` otherwise.
    user_reason: Option<String>,
    /// The notice recorded before the broker answer.
    reply: &'a str,
    /// The audit decision label.
    decision_label: &'a str,
    /// The scope of a persisted rule, `None` when none was written.
    scope: Option<&'a str>,
    /// The id of a persisted rule, `None` when none was written.
    rule: Option<&'a str>,
    write: RuleWrite,
    /// The frozen approval metadata carrying the offered suggestions.
    meta: &'a rsia_core::tools::policy::ApprovalRequestMeta,
    conversation: &'a ConversationKey,
    speaker: &'a PeerId,
}

/// Inbound admission, the peer-to-session mapping, and the control commands.
pub struct IngressService {
    index: Arc<SqliteIndex>,
    registry: Arc<dyn Registry>,
    runtime: Arc<TurnRuntime>,
    clock: Arc<dyn Clock>,
    log: Arc<DaemonLog>,
    adapters: Arc<dyn AdapterLookup>,
    pairing: Arc<PairingService>,
    members: Arc<MemberService>,
    outbox: Arc<OutboxService>,
    approval: Arc<ChannelApprovalService>,
    queues: Arc<SessionQueues>,
    reactions: Arc<ReactionService>,
    throttles: Mutex<Throttles>,
}

impl IngressService {
    /// Build the ingress, including the queues the drain owns.
    pub fn new(deps: IngressDeps) -> Arc<Self> {
        let queues = Arc::new(SessionQueues::new(
            Arc::clone(&deps.start),
            Arc::clone(&deps.reactions),
            Arc::clone(&deps.outbox),
            Arc::clone(&deps.index),
            Arc::clone(&deps.clock),
            Arc::clone(&deps.log),
            Arc::clone(&deps.adapters),
            Arc::clone(&deps.drafts),
        ));
        Arc::new(Self {
            index: deps.index,
            registry: deps.registry,
            runtime: deps.runtime,
            clock: deps.clock,
            log: deps.log,
            adapters: deps.adapters,
            pairing: deps.pairing,
            members: deps.members,
            outbox: deps.outbox,
            approval: deps.approval,
            reactions: deps.reactions,
            queues,
            throttles: Mutex::new(Throttles::default()),
        })
    }

    /// The queues this ingress feeds, for the event loop's `TurnEnd` and for
    /// status reads.
    #[must_use]
    pub fn queues(&self) -> &Arc<SessionQueues> {
        &self.queues
    }

    /// The member table group admission reads.
    #[must_use]
    pub fn members(&self) -> &Arc<MemberService> {
        &self.members
    }

    /// Report one turn finished so the peer's drain can take the next item.
    pub fn turn_finished(&self, key: &ConversationKey, turn_id: TurnId) {
        self.queues.finished(key, turn_id);
    }

    /// Admit one normalized inbound event in the fixed order.
    ///
    /// # Errors
    ///
    /// Returns [`ChannelError::Transport`] when the index refuses the dedup or
    /// audit write, so the adapter does not acknowledge the event.
    pub async fn ingest(&self, event: InboundEvent) -> Result<IngestOutcome, ChannelError> {
        // An unknown chat type arrives as `target_kind = None`. The key below
        // is only the NOT NULL placeholder for the dedup/audit row: the event
        // is rejected as `NotDirect` before any group work, so the placeholder
        // never becomes a conversation.
        let key = ConversationKey {
            channel_id: event.channel_id.clone(),
            bot_id: event.bot_id.clone(),
            target_kind: event.target_kind.unwrap_or(TargetKind::Direct),
            target_id: event.target_id.clone(),
            thread_id: event.thread_id.clone(),
        };

        // 0. Dedup first: the platform redelivers events, so a repeated event id
        // is absorbed before it can cause a second reply.
        let inserted = self
            .index
            .channel_inbound_insert(&ChannelInboundRow {
                channel_id: key.channel_id.clone(),
                bot_id: key.bot_id.clone(),
                external_id: event.external_id.clone(),
                sender_id: event.sender_id.clone(),
                target_kind: key.target_kind,
                target_id: key.target_id.clone(),
                thread_id: key.thread_id.clone(),
                platform_message_id: event.platform_message_id.clone(),
                session_id: None,
                received_at: event.received_at,
                outcome: InboundOutcome::Pending,
            })
            .map_err(storage_error)?;
        if !inserted {
            return Ok(IngestOutcome::Duplicate);
        }

        // Every bot the adapter serves is configured; a missing row means the
        // configuration and the running adapter disagree.
        let Some(settings) = self.adapters.settings(&BotKey::from(&key)) else {
            return Err(ChannelError::Config(format!(
                "channel bot {} is not configured",
                key.bot_id
            )));
        };

        // 1. A bot's own message never reaches the model, in any chat type.
        if event.sender_is_bot {
            self.set_outcome(&event, InboundOutcome::SelfLoop, None)?;
            self.log.info(&format!(
                "channel.inbound.self_loop channel={} bot={} target_hash={} external_id={}",
                key.channel_id,
                key.bot_id,
                target_hash(&key),
                event.external_id
            ));
            return Ok(IngestOutcome::Rejected(RejectReason::SelfLoop));
        }

        match event.target_kind {
            Some(TargetKind::Direct) => self.ingest_direct(event, &key, &settings.target).await,
            Some(TargetKind::Group) => self.ingest_group(event, &key, &settings.target).await,
            None => {
                self.set_outcome(&event, InboundOutcome::NotDirect, None)?;
                self.log.info(&format!(
                    "channel.inbound.not_direct channel={} bot={} target_hash={} external_id={}",
                    key.channel_id,
                    key.bot_id,
                    target_hash(&key),
                    event.external_id
                ));
                Ok(IngestOutcome::Rejected(RejectReason::NotDirect))
            }
        }
    }

    /// The 110 admission order for one direct message.
    async fn ingest_direct(
        &self,
        event: InboundEvent,
        key: &ConversationKey,
        target: &BotTarget,
    ) -> Result<IngestOutcome, ChannelError> {
        // Media has no text; the adapter makes no other judgement.
        let Some(raw_text) = event.text.as_deref() else {
            self.set_outcome(&event, InboundOutcome::UnsupportedMedia, None)?;
            self.reply(
                key,
                UNSUPPORTED_MEDIA_REPLY,
                Some(&event.platform_message_id),
            );
            return Ok(IngestOutcome::Rejected(RejectReason::UnsupportedMedia));
        };

        // Invisible characters make a message that looks empty, so they are
        // stripped before the emptiness test.
        let text = strip_and_trim(raw_text);
        if text.is_empty() {
            self.set_outcome(&event, InboundOutcome::EmptyText, None)?;
            return Ok(IngestOutcome::Rejected(RejectReason::EmptyText));
        }

        // The cap is on UTF-8 bytes, which is what the model context and the
        // platform both measure.
        if text.len() > MAX_TEXT_BYTES {
            self.set_outcome(&event, InboundOutcome::TooLarge, None)?;
            self.reply(key, TOO_LARGE_REPLY, Some(&event.platform_message_id));
            return Ok(IngestOutcome::Rejected(RejectReason::TooLarge));
        }

        // The binding answers "may this peer talk to this bot"; the target comes
        // from configuration.
        let binding = self
            .index
            .channel_binding(
                &key.channel_id,
                &key.bot_id,
                TargetKind::Direct,
                &key.target_id,
            )
            .map_err(storage_error)?;
        let binding = match binding {
            Some(binding) if binding.status == BindingStatus::Frozen => {
                self.set_outcome(&event, InboundOutcome::Frozen, None)?;
                if self.throttle_frozen(key) {
                    self.reply(key, FROZEN_REPLY, Some(&event.platform_message_id));
                }
                return Ok(IngestOutcome::Rejected(RejectReason::Frozen));
            }
            Some(binding) if binding.status == BindingStatus::Normal => binding,
            _ => {
                self.set_outcome(&event, InboundOutcome::Unpaired, None)?;
                if self.throttle_pairing(key) {
                    self.reply_pairing_code(key, &event);
                }
                return Ok(IngestOutcome::Rejected(RejectReason::Unpaired));
            }
        };

        // Commands bypass the queue: `/stop` and `/status` must work while a
        // turn is running and the queue is full.
        if let Some(command) = commands::parse(&text) {
            self.log_command(&event, key);
            let session_id = self
                .execute_command(command, key, Some(&event.platform_message_id))
                .await?;
            self.set_outcome(&event, InboundOutcome::Command, session_id)?;
            self.touch(key);
            return Ok(IngestOutcome::Command { session_id });
        }

        // A full queue rejects, not blocks; the reply is rate-limited so a
        // burst does not flood the conversation.
        if self.queues.pending(key) >= PENDING_CAPACITY {
            return self.reject_queue_full(&event, key);
        }

        // Locate the peer's session, or create one when it is missing or the old
        // one was archived.
        let session_id = match self
            .index
            .channel_conversation(key)
            .map_err(storage_error)?
        {
            Some(row)
                if row.binding_id == binding.binding_id
                    && self.session_active(row.session_id)? =>
            {
                row.session_id
            }
            _ => self.create_session(key, target, binding.binding_id)?,
        };

        let message = self.user_message(key, text)?;
        self.accept_turn(&event, key, session_id, message, Vec::new())
    }

    /// The group admission order: identity, address, binding, membership,
    /// content, command, queue, session, assemble.
    async fn ingest_group(
        &self,
        event: InboundEvent,
        key: &ConversationKey,
        target: &BotTarget,
    ) -> Result<IngestOutcome, ChannelError> {
        // A bot that cannot name itself cannot decide whether a message
        // mentions it, so every group event fails closed.
        if !event.bot_identity_known {
            self.set_outcome(&event, InboundOutcome::IdentityUnknown, None)?;
            self.log.info(&format!(
                "channel.inbound.identity_unknown channel={} bot={} target_hash={} external_id={}",
                key.channel_id,
                key.bot_id,
                target_hash(key),
                event.external_id
            ));
            return Ok(IngestOutcome::Rejected(RejectReason::IdentityUnknown));
        }

        // A topic group reports no thread on some events; the adapter tried to
        // backfill it from the message and its root. Count the miss, then fall
        // back to the whole-group key.
        if event.thread_id.is_none() && event.root_message_id.is_some() {
            self.log.info(&format!(
                "channel.thread_unresolved channel={} bot={} target_hash={} external_id={}",
                key.channel_id,
                key.bot_id,
                target_hash(key),
                event.external_id
            ));
        }

        // One read-only binding lookup before the addressed decision: rule 7
        // test 5 needs the binding status, and the row is reused below.
        let binding = self
            .index
            .channel_binding(
                &key.channel_id,
                &key.bot_id,
                TargetKind::Group,
                &key.target_id,
            )
            .map_err(storage_error)?;
        let conversation = self
            .index
            .channel_conversation(key)
            .map_err(storage_error)?;
        // A conversation from an older binding must not be reused: a rebind
        // creates a new binding id, and its first addressed message opens a
        // fresh session rather than inheriting the old one.
        let conversation_exists = match (&binding, &conversation) {
            (Some(current), Some(row)) => row.binding_id == current.binding_id,
            _ => false,
        };
        let binding_normal = binding
            .as_ref()
            .is_some_and(|row| row.status == BindingStatus::Normal);
        let addressed =
            addressing::is_addressed(&event, binding_normal, conversation_exists, |anchor| {
                self.index
                    .channel_outbox_has_message(&key.channel_id, &key.bot_id, anchor)
                    .map_err(storage_error)
            })?;

        if !addressed {
            // A read-only member test decides the backlog. Unbound groups,
            // candidates, and strangers are dropped without any write.
            self.record_unaddressed(&event, key, binding.as_ref())?;
            self.set_outcome(&event, InboundOutcome::NotAddressed, None)?;
            self.log.info(&format!(
                "channel.inbound.not_addressed channel={} bot={} target_hash={} external_id={}",
                key.channel_id,
                key.bot_id,
                target_hash(key),
                event.external_id
            ));
            return Ok(IngestOutcome::Rejected(RejectReason::NotAddressed));
        }

        let binding = match binding {
            Some(row) if row.status == BindingStatus::Frozen => {
                self.set_outcome(&event, InboundOutcome::Frozen, None)?;
                if self.throttle_frozen(key) {
                    self.reply(key, FROZEN_REPLY, Some(&event.platform_message_id));
                }
                return Ok(IngestOutcome::Rejected(RejectReason::Frozen));
            }
            Some(row) if row.status == BindingStatus::Normal => row,
            // A deleted binding is silent: re-pairing is an operator action,
            // and an old group must not be able to enqueue a new request.
            Some(_deleted) => {
                self.set_outcome(&event, InboundOutcome::Unpaired, None)?;
                self.log.info(&format!(
                    "channel.inbound.unpaired channel={} bot={} target_hash={} external_id={}",
                    key.channel_id,
                    key.bot_id,
                    target_hash(key),
                    event.external_id
                ));
                return Ok(IngestOutcome::Rejected(RejectReason::Unpaired));
            }
            // Never bound: issue the group request once, silently.
            None => {
                self.issue_group_pending(key, &event);
                self.set_outcome(&event, InboundOutcome::Unpaired, None)?;
                self.log.info(&format!(
                    "channel.inbound.unpaired channel={} bot={} target_hash={} external_id={}",
                    key.channel_id,
                    key.bot_id,
                    target_hash(key),
                    event.external_id
                ));
                return Ok(IngestOutcome::Rejected(RejectReason::Unpaired));
            }
        };

        // Only an active member may speak. A candidate is remembered silently;
        // a stranger is remembered the same way and never told.
        let member = match self
            .members
            .role(binding.binding_id, &event.sender_id)
            .map_err(storage_error)?
        {
            Some(row) if row.state == MemberState::Active => row,
            _ => {
                self.members
                    .record_candidate(
                        binding.binding_id,
                        &event.sender_id,
                        event.sender_name.as_deref(),
                        event.received_at,
                    )
                    .map_err(storage_error)?;
                self.set_outcome(&event, InboundOutcome::NotMember, None)?;
                self.log.info(&format!(
                    "channel.inbound.not_member channel={} bot={} target_hash={} external_id={}",
                    key.channel_id,
                    key.bot_id,
                    target_hash(key),
                    event.external_id
                ));
                return Ok(IngestOutcome::Rejected(RejectReason::NotMember));
            }
        };

        // Content checks run only for an addressed member of a bound group, so
        // a stranger's photo or an unbound group's photo gets no reply.
        let Some(raw_text) = event.text.as_deref() else {
            self.set_outcome(&event, InboundOutcome::UnsupportedMedia, None)?;
            if self.throttle_group_notice(key) {
                self.reply(
                    key,
                    UNSUPPORTED_MEDIA_REPLY,
                    Some(&event.platform_message_id),
                );
            }
            return Ok(IngestOutcome::Rejected(RejectReason::UnsupportedMedia));
        };
        let text = strip_and_trim(raw_text);
        if text.is_empty() {
            self.set_outcome(&event, InboundOutcome::EmptyText, None)?;
            if self.throttle_group_notice(key) {
                self.reply(key, EMPTY_MENTION_REPLY, Some(&event.platform_message_id));
            }
            return Ok(IngestOutcome::Rejected(RejectReason::EmptyText));
        }
        if text.len() > MAX_TEXT_BYTES {
            self.set_outcome(&event, InboundOutcome::TooLarge, None)?;
            if self.throttle_group_notice(key) {
                self.reply(key, TOO_LARGE_REPLY, Some(&event.platform_message_id));
            }
            return Ok(IngestOutcome::Rejected(RejectReason::TooLarge));
        }

        // Commands carry the speaking member so the Owner gate applies. The
        // adapter already dropped the bot's own mention and expanded other
        // people's, so the text is exactly what the sender wrote; a leading
        // `@Alice` belongs to Alice and must not expose her command here.
        if let Some(command) = commands::parse(&text) {
            self.log_command(&event, key);
            if owner_only(&command) && !self.is_group_owner(binding.binding_id, &event.sender_id)? {
                if self.throttle_owner_only(key) {
                    self.reply(
                        key,
                        owner_only_reply(&command),
                        Some(&event.platform_message_id),
                    );
                }
                let session_id = conversation.as_ref().map(|row| row.session_id);
                self.set_outcome(&event, InboundOutcome::Command, session_id)?;
                return Ok(IngestOutcome::Command { session_id });
            }
            let session_id = self
                .execute_command_in(
                    command,
                    key,
                    &event.sender_id,
                    Some(&event.platform_message_id),
                )
                .await?;
            self.set_outcome(&event, InboundOutcome::Command, session_id)?;
            self.touch(key);
            return Ok(IngestOutcome::Command { session_id });
        }

        if self.queues.pending(key) >= PENDING_CAPACITY {
            return self.reject_queue_full(&event, key);
        }

        // One session per full ConversationKey, so two topics never share.
        let session_id = match conversation {
            Some(row)
                if row.binding_id == binding.binding_id
                    && self.session_active(row.session_id)? =>
            {
                row.session_id
            }
            _ => self.create_session(key, target, binding.binding_id)?,
        };

        // Assemble the attributed body, then freeze the pending rows the turn
        // will carry. Enqueue never deletes them; the drain does after dequeue.
        let label = self.sender_label(binding.binding_id, &event, member.display.as_deref())?;
        let message = self.user_message(key, format!("[{label}] {text}"))?;
        let rows = self
            .index
            .channel_pending_for(key, binding.binding_id, self.clock.now(), PENDING_TTL_MS)
            .map_err(storage_error)?;
        let capture = backlog::freeze(&rows, backlog_content_token_cap());
        self.accept_turn(&event, key, session_id, message, capture.entries)
    }

    /// Insert one active member's unaddressed text into the backlog.
    fn record_unaddressed(
        &self,
        event: &InboundEvent,
        key: &ConversationKey,
        binding: Option<&rsia_storage::channel::ChannelBindingRow>,
    ) -> Result<(), ChannelError> {
        let Some(binding) = binding.filter(|row| row.status == BindingStatus::Normal) else {
            return Ok(());
        };
        let Some(member) = self
            .members
            .role(binding.binding_id, &event.sender_id)
            .map_err(storage_error)?
            .filter(|row| row.state == MemberState::Active)
        else {
            return Ok(());
        };
        let Some(raw_text) = event.text.as_deref() else {
            return Ok(());
        };
        let text = strip_and_trim(raw_text);
        if text.is_empty() {
            return Ok(());
        }
        // The backlog only shows who spoke; uniqueness is not needed here, so
        // the member row already read above supplies the label without a
        // second member-list scan.
        let label = sanitize_label(
            member.display.as_deref().or(event.sender_name.as_deref()),
            &event.sender_id,
        );
        self.index
            .channel_pending_insert(
                &ChannelPendingMessageRow {
                    binding_id: binding.binding_id,
                    thread_id: key.thread_id.clone(),
                    platform_message_id: event.platform_message_id.clone(),
                    sender_id: event.sender_id.clone(),
                    sender_label: label,
                    body: text,
                    received_at: event.received_at,
                },
                PENDING_KEEP,
            )
            .map_err(storage_error)
    }

    /// Record one group join request without replying.
    fn issue_group_pending(&self, key: &ConversationKey, event: &InboundEvent) {
        if let Err(error) = self.pairing.issue_group_pending(
            key,
            &event.sender_id,
            event.sender_name.as_deref(),
            event.target_label.as_deref(),
        ) {
            self.log.error(&format!(
                "channel.group_pending.failed channel={} bot={} error={error}",
                key.channel_id, key.bot_id
            ));
        }
    }

    /// The `[<label>]` value for one speaker.
    fn sender_label(
        &self,
        binding_id: rsia_protocol::BindingId,
        event: &InboundEvent,
        display: Option<&str>,
    ) -> Result<String, ChannelError> {
        let base = sanitize_label(display.or(event.sender_name.as_deref()), &event.sender_id);
        let members = self
            .members
            .list(binding_id)
            .map_err(|error| ChannelError::Transport(error.to_string()))?;
        let taken: BTreeSet<String> = members
            .iter()
            .filter(|row| row.peer_id != event.sender_id)
            .map(|row| sanitize_label(row.display.as_deref(), &row.peer_id))
            .collect();
        Ok(unique_label(&base, &event.sender_id, &taken))
    }

    /// Build one user message from the session's producer.
    fn user_message(
        &self,
        key: &ConversationKey,
        text: String,
    ) -> Result<SessionMessage, ChannelError> {
        SessionMessage::new(
            MessageId::new(),
            MessageRole::User,
            vec![ContentBlock::Text { text }],
            MessageSource {
                producer: channel_producer(key),
                form: None,
            },
            None,
            false,
            self.clock.now(),
        )
        .map_err(|error| ChannelError::Transport(error.to_string()))
    }

    /// Mint the turn and enqueue it, recording `QueueFull` on refusal.
    fn accept_turn(
        &self,
        event: &InboundEvent,
        key: &ConversationKey,
        session_id: SessionId,
        message: SessionMessage,
        backlog: Vec<BacklogEntry>,
    ) -> Result<IngestOutcome, ChannelError> {
        let turn_id = TurnId::new();
        let queued = QueuedTurn {
            key: key.clone(),
            session_id,
            turn_id,
            message,
            external_id: event.external_id.clone(),
            platform_message_id: event.platform_message_id.clone(),
            backlog,
            sender_id: Some(event.sender_id.clone()),
            enqueued_at: self.clock.now(),
            queued_notice_sent: false,
        };
        if self.queues.enqueue(queued).is_err() {
            return self.reject_queue_full(event, key);
        }
        self.set_outcome(event, InboundOutcome::Accepted, Some(session_id))?;
        self.touch(key);
        self.log.info(&format!(
            "channel.inbound.accepted channel={} bot={} peer_hash={} session={} turn={}",
            key.channel_id,
            key.bot_id,
            target_hash(key),
            session_id,
            turn_id
        ));
        // The receipt belongs to acceptance, not to the turn start: a message
        // queued behind a running turn must show its acknowledgement promptly.
        // The add is spawned so a slow platform call never delays admission.
        // `ReactionService::add` owns the form: an emoji reaction when the
        // platform has one, a typing indicator when it does not.
        let emoji = self
            .adapters
            .settings(&BotKey::from(key))
            .map(|settings| settings.ack_emoji().map(str::to_owned).unwrap_or_default());
        if let Some(emoji) = emoji {
            let reactions = Arc::clone(&self.reactions);
            let receipt_key = key.clone();
            let platform_message_id = event.platform_message_id.clone();
            tokio::spawn(async move {
                reactions
                    .add(&receipt_key, &platform_message_id, turn_id, &emoji)
                    .await;
            });
        }
        Ok(IngestOutcome::Accepted {
            session_id,
            turn_id,
        })
    }

    /// Record and reply to a full queue.
    fn reject_queue_full(
        &self,
        event: &InboundEvent,
        key: &ConversationKey,
    ) -> Result<IngestOutcome, ChannelError> {
        self.set_outcome(event, InboundOutcome::QueueFull, None)?;
        if self.throttle_queue_full(key) {
            self.reply(key, QUEUE_FULL_REPLY, Some(&event.platform_message_id));
        }
        Ok(IngestOutcome::Rejected(RejectReason::QueueFull))
    }

    /// Run one control command and reply to the peer.
    ///
    /// The returned session is the one the command addressed, so the audit row
    /// records it; `/new` returns the session it created and `/help` returns
    /// `None`.
    ///
    /// # Errors
    ///
    /// Returns [`ChannelError::Transport`] when a required read or write fails,
    /// and [`ChannelError::Config`] when `/new` addresses an unconfigured bot.
    pub async fn execute_command(
        &self,
        command: ControlCommand,
        key: &ConversationKey,
        reply_to: Option<&str>,
    ) -> Result<Option<SessionId>, ChannelError> {
        self.execute_command_in(command, key, &key.target_id, reply_to)
            .await
    }

    /// Run one control command addressed to `conversation` by `speaker`.
    ///
    /// A direct message routes here through [`execute_command`]; a group
    /// admission passes the group key and the speaking member, so the Owner
    /// gate applies to the group's own commands.
    ///
    /// # Errors
    ///
    /// Returns the same failures as [`execute_command`], plus a storage error
    /// when the member table cannot be read.
    pub async fn execute_command_in(
        &self,
        command: ControlCommand,
        conversation: &ConversationKey,
        speaker: &PeerId,
        reply_to: Option<&str>,
    ) -> Result<Option<SessionId>, ChannelError> {
        let row = self
            .index
            .channel_conversation(conversation)
            .map_err(storage_error)?;
        match command {
            ControlCommand::Help => {
                self.reply(conversation, HELP_REPLY, reply_to);
                Ok(None)
            }
            ControlCommand::Stop => {
                let Some(row) = row else {
                    self.reply(conversation, NOT_RUNNING_REPLY, reply_to);
                    return Ok(None);
                };
                // Close the channel cards before the broker's System/Deny
                // fan-out, so `/stop` closes them grey rather than red.
                self.approval.cancel_session(row.session_id, CANCELLED_BODY);
                let cancelled = self.runtime.active.cancel_session(row.session_id);
                self.runtime.approvals.broker().cancel_session(
                    row.session_id,
                    rsia_core::tools::policy::CancelCause::Cancelled,
                );
                if cancelled {
                    self.reply(conversation, STOPPED_REPLY, reply_to);
                } else {
                    self.reply(conversation, NOT_RUNNING_REPLY, reply_to);
                }
                Ok(Some(row.session_id))
            }
            ControlCommand::New => {
                let bot = BotKey {
                    channel_id: conversation.channel_id.clone(),
                    bot_id: conversation.bot_id.clone(),
                };
                let Some(settings) = self.adapters.settings(&bot) else {
                    return Err(ChannelError::Config(format!(
                        "channel bot {} is not configured",
                        conversation.bot_id
                    )));
                };
                let session = self.create_session(
                    conversation,
                    &settings.target,
                    self.binding_id(conversation, row.as_ref())?,
                )?;
                let pair = match self.runtime.context.effective_model(session) {
                    Ok(pair) => Some(pair),
                    Err(error) => {
                        self.log.info(&format!(
                            "channel.command.model_info_failed channel={} bot={} session={} reason={}",
                            conversation.channel_id,
                            conversation.bot_id,
                            session,
                            error.reason()
                        ));
                        None
                    }
                };
                let short = commands::short_session(session);
                let reply = commands::new_session_reply(
                    &short,
                    pair.as_ref()
                        .map(|(provider_id, model)| (provider_id.as_str(), model.as_str())),
                );
                self.reply(conversation, &reply, reply_to);
                Ok(Some(session))
            }
            ControlCommand::Status => {
                let Some(row) = row else {
                    self.reply(
                        conversation,
                        "Session none\nModel default\nStatus idle\nPending 0",
                        reply_to,
                    );
                    return Ok(None);
                };
                let model = self
                    .runtime
                    .context
                    .current_model(row.session_id)
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| "default".to_string());
                let activity = if self.runtime.active.active(row.session_id).is_some() {
                    "busy"
                } else {
                    "idle"
                };
                let pending = self
                    .index
                    .channel_outbox_pending_count(&conversation.channel_id, &conversation.bot_id)
                    .unwrap_or(0);
                self.reply(
                    conversation,
                    &format!(
                        "Session {}\nModel {model}\nStatus {activity}\nPending {pending}",
                        commands::short_session(row.session_id)
                    ),
                    reply_to,
                );
                Ok(Some(row.session_id))
            }
            ControlCommand::ModelUsage => {
                self.reply(conversation, commands::MODEL_USAGE_REPLY, reply_to);
                Ok(None)
            }
            ControlCommand::Model { alias: None } => {
                let snapshot = self.runtime.config.snapshot().0;
                let reply = commands::aliases_reply(
                    snapshot.deployment.model_aliases.keys().map(String::as_str),
                );
                self.reply(conversation, &reply, reply_to);
                Ok(row.as_ref().map(|row| row.session_id))
            }
            ControlCommand::Model { alias: Some(alias) } => {
                let Some(row) = row else {
                    self.reply(conversation, commands::MODEL_NO_SESSION_REPLY, reply_to);
                    return Ok(None);
                };
                match crate::session_model::set(
                    &self.runtime,
                    row.session_id,
                    crate::session_model::SessionModelTarget::Alias(&alias),
                    None,
                ) {
                    Ok(view) => {
                        self.reply(conversation, &commands::model_switch_reply(&view), reply_to);
                    }
                    Err(error) => {
                        let reply = commands::model_switch_failure_reply(&alias, &error);
                        if !commands::is_unknown_alias(&error) {
                            self.log.error(&format!(
                                "channel.command.model_switch_failed channel={} bot={} session={} reason={}",
                                conversation.channel_id,
                                conversation.bot_id,
                                row.session_id,
                                error.message
                            ));
                        }
                        self.reply(conversation, &reply, reply_to);
                    }
                }
                Ok(Some(row.session_id))
            }
            ControlCommand::Approve { token } => {
                self.answer_approval(
                    ApprovalAnswer::Once,
                    token,
                    conversation,
                    speaker,
                    row.as_ref(),
                    reply_to,
                )
                .await
            }
            ControlCommand::Deny { token, reason } => {
                self.answer_approval(
                    ApprovalAnswer::Deny { reason },
                    token,
                    conversation,
                    speaker,
                    row.as_ref(),
                    reply_to,
                )
                .await
            }
            ControlCommand::Always { token } => {
                self.answer_approval(
                    ApprovalAnswer::Always,
                    token,
                    conversation,
                    speaker,
                    row.as_ref(),
                    reply_to,
                )
                .await
            }
        }
    }

    /// The binding id `/new` keeps on the switched conversation.
    fn binding_id(
        &self,
        conversation: &ConversationKey,
        row: Option<&ChannelConversationRow>,
    ) -> Result<rsia_protocol::BindingId, ChannelError> {
        if let Some(row) = row {
            return Ok(row.binding_id);
        }
        self.index
            .channel_binding(
                &conversation.channel_id,
                &conversation.bot_id,
                conversation.target_kind,
                &conversation.target_id,
            )
            .map_err(storage_error)?
            .map(|binding| binding.binding_id)
            .ok_or_else(|| ChannelError::Config("a command without a binding".to_string()))
    }

    /// Answer one `/approve`-family command.
    ///
    /// In a group the role gate runs before the token is resolved, so a
    /// non-Owner cannot probe for a live token. A DM answer must resolve the
    /// token first to learn its owning group session; the lookup only matches
    /// tokens sent to that exact DM, and the sender is then re-checked as the
    /// group's active Owner. The pending record is removed before the broker
    /// answer, so the broker's own `decided` notification finds nothing and
    /// cannot race into a second result.
    async fn answer_approval(
        &self,
        answer: ApprovalAnswer,
        token: String,
        conversation: &ConversationKey,
        speaker: &PeerId,
        row: Option<&ChannelConversationRow>,
        reply_to: Option<&str>,
    ) -> Result<Option<SessionId>, ChannelError> {
        let (session, approval_id) = match conversation.target_kind {
            TargetKind::Group => {
                let Some(row) = row else {
                    self.reply(conversation, EXPIRED_REPLY, reply_to);
                    return Ok(None);
                };
                let session = row.session_id;
                if !self.is_approval_owner(row, speaker)? {
                    if self.throttle_owner_only(conversation) {
                        self.reply(conversation, OWNER_ONLY_REPLY, reply_to);
                    }
                    return Ok(Some(session));
                }
                let Some(approval_id) = self.approval.resolve_token(session, &token) else {
                    self.reply(conversation, EXPIRED_REPLY, reply_to);
                    return Ok(Some(session));
                };
                (session, approval_id)
            }
            // An Owner-DM prompt belongs to the group session that froze the
            // approval, not to the DM's own conversation session. The token's
            // recorded destination is the DM it was sent to; a token shared by
            // two pending approvals of that destination is refused, not
            // guessed.
            TargetKind::Direct => {
                let Some((owning_session, approval_id)) = self
                    .approval
                    .resolve_token_in_conversation(conversation, &token)
                else {
                    self.reply(conversation, EXPIRED_REPLY, reply_to);
                    return Ok(row.map(|row| row.session_id));
                };
                if !self.is_dm_owner(owning_session, speaker)? {
                    if self.throttle_owner_only(conversation) {
                        self.reply(conversation, OWNER_ONLY_REPLY, reply_to);
                    }
                    return Ok(Some(owning_session));
                }
                (owning_session, approval_id)
            }
        };
        let Some(binding) = self.runtime.registry.session_binding(session).ok() else {
            self.reply(conversation, EXPIRED_REPLY, reply_to);
            return Ok(Some(session));
        };
        let responder = Responder {
            session_id: session,
            agent_id: binding.agent_id,
        };
        let Some(meta) = self
            .runtime
            .approvals
            .broker()
            .pending_meta(responder, approval_id)
        else {
            self.reply(conversation, EXPIRED_REPLY, reply_to);
            return Ok(Some(session));
        };
        match answer {
            ApprovalAnswer::Once => {
                let grant = crate::approval::channel_grant(&self.runtime, &meta, false);
                self.commit_answer(CommitAnswer {
                    session,
                    approval_id,
                    decision: ApprovalDecision::Allow,
                    grant,
                    user_reason: None,
                    reply: ALLOWED_BODY,
                    decision_label: "allow",
                    scope: None,
                    rule: None,
                    write: RuleWrite::Skipped,
                    meta: &meta,
                    conversation,
                    speaker,
                });
            }
            ApprovalAnswer::Deny { reason } => {
                self.commit_answer(CommitAnswer {
                    session,
                    approval_id,
                    decision: ApprovalDecision::Deny,
                    grant: ApprovalGrant::default(),
                    user_reason: reason,
                    reply: DENIED_BODY,
                    decision_label: "deny",
                    scope: None,
                    rule: None,
                    write: RuleWrite::Skipped,
                    meta: &meta,
                    conversation,
                    speaker,
                });
            }
            ApprovalAnswer::Always => {
                self.write_always_rule(
                    binding.workspace_id,
                    session,
                    approval_id,
                    &meta,
                    conversation,
                    speaker,
                );
            }
        }
        Ok(Some(session))
    }

    /// `/always`: persist the offered rule, then allow; a failed write still
    /// allows once and says so.
    fn write_always_rule(
        &self,
        workspace: rsia_protocol::WorkspaceId,
        session: SessionId,
        approval_id: rsia_protocol::ApprovalId,
        meta: &rsia_core::tools::policy::ApprovalRequestMeta,
        conversation: &ConversationKey,
        speaker: &PeerId,
    ) {
        match crate::approval::write_project_rule(&self.runtime, session, Some(workspace), meta) {
            Some(Ok((rule, _))) => {
                let grant = crate::approval::channel_grant(&self.runtime, meta, true);
                let rule_id = rule.id.to_string();
                self.commit_answer(CommitAnswer {
                    session,
                    approval_id,
                    decision: ApprovalDecision::Allow,
                    grant,
                    user_reason: None,
                    reply: ALLOWED_BODY,
                    decision_label: "allow",
                    scope: Some("project"),
                    rule: Some(&rule_id),
                    write: RuleWrite::Ok,
                    meta,
                    conversation,
                    speaker,
                });
            }
            Some(Err(error)) => {
                self.runtime.log.warn(&format!(
                    "channel.approval.rule_write_failed session={session} approval={approval_id} error={error:?}"
                ));
                let grant = crate::approval::channel_grant(&self.runtime, meta, false);
                self.commit_answer(CommitAnswer {
                    session,
                    approval_id,
                    decision: ApprovalDecision::Allow,
                    grant,
                    user_reason: None,
                    reply: RULE_WRITE_FAILED_REPLY,
                    decision_label: "allow",
                    scope: Some("project"),
                    rule: None,
                    write: RuleWrite::Failed,
                    meta,
                    conversation,
                    speaker,
                });
            }
            None => {
                let grant = crate::approval::channel_grant(&self.runtime, meta, false);
                self.commit_answer(CommitAnswer {
                    session,
                    approval_id,
                    decision: ApprovalDecision::Allow,
                    grant,
                    user_reason: None,
                    reply: NOT_REMEMBERABLE_REPLY,
                    decision_label: "allow",
                    scope: None,
                    rule: None,
                    write: RuleWrite::Skipped,
                    meta,
                    conversation,
                    speaker,
                });
            }
        }
    }

    /// Record, answer, and audit one channel answer.
    ///
    /// The pending record is removed before the broker answer, so the broker's
    /// own `decided` fan-out finds nothing and cannot race into a second
    /// result. The card is closed after the answer: allowed or denied when the
    /// broker accepted, expired when it did not. The audit line is written only
    /// when the broker accepted the answer. Returns whether it did.
    fn commit_answer(&self, facts: CommitAnswer<'_>) -> bool {
        let Some((history, kind)) = self
            .runtime
            .approvals
            .pending_channel_facts(facts.session, facts.approval_id)
        else {
            self.runtime.log.warn(&format!(
                "channel.approval.answer_not_found session={} approval={}",
                facts.session, facts.approval_id
            ));
            return false;
        };
        let network = kind == ApprovalKind::Network;
        let record = self
            .approval
            .take_decision(facts.session, facts.approval_id);
        let accepted = self.respond_channel(
            facts.session,
            facts.approval_id,
            facts.decision,
            facts.grant.clone(),
            facts.user_reason,
        );
        let (tone, text) = if accepted {
            match facts.decision {
                ApprovalDecision::Allow => (ApprovalCardTone::Allowed, facts.reply),
                ApprovalDecision::Deny => (ApprovalCardTone::Denied, facts.reply),
            }
        } else {
            (ApprovalCardTone::Expired, DECIDED_ELSEWHERE_BODY)
        };
        if let Some(record) = record {
            self.approval.finish(record, tone, text);
        }
        if !accepted {
            return false;
        }
        self.audit(
            facts.approval_id,
            &history,
            facts.decision_label,
            facts.scope.unwrap_or("-"),
            facts.rule.unwrap_or("-"),
            facts.write.as_str(),
            &facts.grant.one_shot,
            facts.conversation,
            facts.speaker,
        );
        // The network approver owns both network events: it is the only writer
        // that also sees timeout, no-approver, and cancellation.
        if !network {
            let (status, reason) = match facts.decision {
                ApprovalDecision::Allow => (ApprovalStatus::Approved, None),
                ApprovalDecision::Deny => (ApprovalStatus::Denied, Some("denied")),
            };
            let key = history.key.as_ref().map(|key| key.hex());
            approval_history::append(
                &self.runtime.writer,
                &self.runtime.log,
                ApprovalEvent {
                    session: history.session_id,
                    approval_id: facts.approval_id,
                    status,
                    key: key.as_deref(),
                    host: history.host.as_deref(),
                    port: history.port,
                    rule_ids: &history.rule_ids,
                    reason,
                    targets: &history.targets,
                    suggestions: &facts.meta.suggestions,
                },
            );
        }
        true
    }

    /// Commit one channel answer, logging an ownership race without a token.
    ///
    /// Returns whether the broker accepted the answer.
    fn respond_channel(
        &self,
        session: SessionId,
        approval_id: rsia_protocol::ApprovalId,
        decision: ApprovalDecision,
        grant: ApprovalGrant,
        user_reason: Option<String>,
    ) -> bool {
        if self
            .runtime
            .approvals
            .respond_grant_from_channel(session, approval_id, decision, grant, user_reason)
            .is_err()
        {
            self.runtime.log.warn(&format!(
                "channel.approval.answer_not_found session={session} approval={approval_id}"
            ));
            return false;
        }
        true
    }

    /// One approval audit line with channel attribution (45.3 rule 10).
    #[allow(clippy::too_many_arguments)] // The frozen audit facts are distinct.
    fn audit(
        &self,
        approval_id: rsia_protocol::ApprovalId,
        history: &ApprovalHistoryFacts,
        decision: &str,
        scope: &str,
        rule: &str,
        write: &str,
        one_shot: &[rsia_core::permissions::OneShotRoot],
        conversation: &ConversationKey,
        speaker: &PeerId,
    ) {
        crate::approval::audit_channel_answer(
            &self.runtime,
            approval_id,
            history,
            decision,
            scope,
            rule,
            write,
            one_shot,
            &conversation.channel_id,
            speaker,
        );
    }

    /// Whether `speaker` may answer this conversation's approvals.
    fn is_approval_owner(
        &self,
        row: &ChannelConversationRow,
        speaker: &PeerId,
    ) -> Result<bool, ChannelError> {
        match row.target_kind {
            // A direct conversation belongs to the peer that paired it.
            TargetKind::Direct => Ok(row.target_id == *speaker),
            TargetKind::Group => Ok(self
                .members
                .role(row.binding_id, speaker)
                .map_err(storage_error)?
                .is_some_and(|member| member.is_active_owner())),
        }
    }

    /// Whether `speaker` is the Owner of the session a DM answer belongs to.
    ///
    /// A group prompt delivered to the Owner's DM is answered in that DM; the
    /// peer must still be the active Owner of the group's conversation. A
    /// Direct approval is answered by the peer that owns the Direct
    /// conversation.
    fn is_dm_owner(&self, session: SessionId, speaker: &PeerId) -> Result<bool, ChannelError> {
        let Some(conversation) = self
            .index
            .channel_conversation_by_session(session)
            .map_err(storage_error)?
        else {
            return Ok(false);
        };
        match conversation.target_kind {
            TargetKind::Group => Ok(self
                .members
                .role(conversation.binding_id, speaker)
                .map_err(storage_error)?
                .is_some_and(|member| member.is_active_owner())),
            TargetKind::Direct => Ok(conversation.target_id == *speaker),
        }
    }

    /// Whether `speaker` is an active Owner of one group binding.
    fn is_group_owner(
        &self,
        binding_id: rsia_protocol::BindingId,
        speaker: &PeerId,
    ) -> Result<bool, ChannelError> {
        Ok(self
            .members
            .role(binding_id, speaker)
            .map_err(storage_error)?
            .is_some_and(|member| member.is_active_owner()))
    }

    /// Create the peer's session and point the conversation at it.
    fn create_session(
        &self,
        conversation: &ConversationKey,
        target: &BotTarget,
        binding_id: rsia_protocol::BindingId,
    ) -> Result<SessionId, ChannelError> {
        let origin = match conversation.target_kind {
            TargetKind::Group => "channel-group",
            TargetKind::Direct => "channel",
        };
        let created = self
            .registry
            .create_session(CreateSession {
                agent_id: target.agent_id.clone(),
                workspace_id: Some(target.workspace_id.clone()),
                cwd: None,
                workspace_generation: None,
                client_id: ClientId::CHANNEL,
                preset_id: target.preset_id,
                preset_generation: None,
                idempotency_key: None,
                parent_session_id: None,
                delegation_depth: 0,
                origin: origin.to_string(),

                security_profile: None,
            })
            .map_err(|error| ChannelError::Transport(error.to_string()))?;
        self.index
            .channel_upsert_conversation(&ChannelConversationRow {
                channel_id: conversation.channel_id.clone(),
                bot_id: conversation.bot_id.clone(),
                target_kind: conversation.target_kind,
                target_id: conversation.target_id.clone(),
                thread_id: conversation.thread_id.clone(),
                binding_id,
                session_id: created.session_id,
                last_turn_id: None,
                updated_at: self.clock.now(),
            })
            .map_err(storage_error)?;
        // Freeze the binding's posture for this Session. The table is
        // insert-only: `/new` writes a new row and never touches an old one.
        let binding = self
            .index
            .channel_binding_by_id(binding_id)
            .map_err(storage_error)?
            .ok_or_else(|| {
                ChannelError::Config("a session without a stored binding".to_string())
            })?;
        self.index
            .channel_insert_session_scope(&ChannelSessionScopeRow {
                session_id: created.session_id,
                binding_id,
                key: conversation.clone(),
                tool_profile: binding.tool_profile,
                shared_root: binding.shared_root,
                frozen_at: self.clock.now(),
            })
            .map_err(storage_error)?;
        Ok(created.session_id)
    }

    /// Whether a session may still take a turn.
    fn session_active(&self, session: SessionId) -> Result<bool, ChannelError> {
        match session_status(&self.index, session).map_err(storage_error)? {
            Some(rsia_core::domain::SessionStatus::Active) => Ok(true),
            _ => Ok(false),
        }
    }

    /// Log one command with the platform event id, never its text or token.
    fn log_command(&self, event: &InboundEvent, key: &ConversationKey) {
        self.log.info(&format!(
            "channel.inbound.command channel={} bot={} target_hash={} external_id={}",
            key.channel_id,
            key.bot_id,
            target_hash(key),
            event.external_id
        ));
    }

    /// Record the decision taken for one inbound event.
    fn set_outcome(
        &self,
        event: &InboundEvent,
        outcome: InboundOutcome,
        session_id: Option<SessionId>,
    ) -> Result<(), ChannelError> {
        self.index
            .channel_inbound_set_outcome(
                &event.channel_id,
                &event.bot_id,
                &event.external_id,
                outcome,
                session_id,
            )
            .map_err(storage_error)
    }

    /// Record the inbound heartbeat. A failure is logged; the event is already
    /// decided, and redelivery would only hit the dedup row.
    fn touch(&self, key: &ConversationKey) {
        if let Err(error) =
            self.index
                .channel_touch_inbound(&key.channel_id, &key.bot_id, self.clock.now())
        {
            self.log.warn(&format!(
                "channel.touch_failed bot={} error={error}",
                key.bot_id
            ));
        }
    }

    /// Enqueue one fixed reply. A failure is logged and never changes the
    /// admission decision: refusal must still be acknowledged.
    fn reply(&self, conversation: &ConversationKey, text: &str, reply_to: Option<&str>) {
        if let Err(error) =
            self.outbox
                .enqueue_text(conversation, text.to_string(), reply_to.map(str::to_string))
        {
            self.log.error(&format!(
                "channel.reply_enqueue_failed channel={} bot={} error={error}",
                conversation.channel_id, conversation.bot_id
            ));
        }
    }

    /// Issue a code and reply with it.
    fn reply_pairing_code(&self, key: &ConversationKey, event: &InboundEvent) {
        match self.pairing.issue_code(key) {
            Ok(code) => self.reply(
                key,
                &format!(
                    "Pairing code `{}`. Valid for 10 minutes. Run `rsia channel approve {}` on your computer.",
                    code.display, code.display
                ),
                Some(&event.platform_message_id),
            ),
            Err(error) => self.log.error(&format!(
                "channel.pairing.failed channel={} bot={} error={error}",
                key.channel_id, key.bot_id
            )),
        }
    }

    /// Whether the pairing reply is due for this peer.
    fn throttle_pairing(&self, key: &ConversationKey) -> bool {
        let now = self.clock.now();
        let mut throttles = lock(&self.throttles);
        due(&mut throttles.pairing, key, now, PAIRING_REPLY_INTERVAL_MS)
    }

    /// Whether the frozen reply is due for this peer.
    fn throttle_frozen(&self, key: &ConversationKey) -> bool {
        let now = self.clock.now();
        let mut throttles = lock(&self.throttles);
        due(&mut throttles.frozen, key, now, FROZEN_REPLY_INTERVAL_MS)
    }

    /// Whether the queue-full reply is due for this peer.
    fn throttle_queue_full(&self, key: &ConversationKey) -> bool {
        let now = self.clock.now();
        let mut throttles = lock(&self.throttles);
        due(
            &mut throttles.queue_full,
            key,
            now,
            QUEUE_FULL_REPLY_INTERVAL_MS,
        )
    }

    /// Whether the non-Owner approval hint is due for this conversation.
    fn throttle_owner_only(&self, conversation: &ConversationKey) -> bool {
        let now = self.clock.now();
        let mut throttles = lock(&self.throttles);
        due(
            &mut throttles.owner_only,
            conversation,
            now,
            OWNER_ONLY_REPLY_INTERVAL_MS,
        )
    }

    /// Whether the group notice is due, once per group regardless of topic.
    fn throttle_group_notice(&self, key: &ConversationKey) -> bool {
        let mut group_key = key.clone();
        group_key.thread_id = None;
        let now = self.clock.now();
        let mut throttles = lock(&self.throttles);
        due(
            &mut throttles.group_notice,
            &group_key,
            now,
            GROUP_NOTICE_INTERVAL_MS,
        )
    }
}

impl InboundIngress for IngressService {
    fn ingest(&self, event: InboundEvent) -> SeamFuture<'_, Result<IngestOutcome, ChannelError>> {
        Box::pin(async move { IngressService::ingest(self, event).await })
    }

    fn lifecycle(&self, event: ChannelLifecycle) -> SeamFuture<'_, Result<(), ChannelError>> {
        Box::pin(async move {
            let target_hash = rsia_channel::feishu::event::peer_hash(&event.target_id);
            // A removed bot or a disbanded chat closes the binding's turn path
            // permanently, but every row is kept: the session, its members, and
            // its frozen scope stay readable for audit.
            let freeze = matches!(
                event.kind,
                rsia_channel::ChannelLifecycleKind::BotRemoved
                    | rsia_channel::ChannelLifecycleKind::ChatDisbanded
            );
            if freeze {
                match self.index.channel_binding(
                    &event.channel_id,
                    &event.bot_id,
                    event.target_kind,
                    &event.target_id,
                ) {
                    Ok(Some(binding)) if binding.status == BindingStatus::Normal => {
                        self.index
                            .channel_set_binding_status(
                                binding.binding_id,
                                BindingStatus::Frozen,
                                self.clock.now(),
                            )
                            .map_err(storage_error)?;
                        self.log.info(&format!(
                            "channel.binding.frozen channel={} bot={} target_hash={target_hash} kind={:?}",
                            event.channel_id, event.bot_id, event.kind
                        ));
                    }
                    Ok(Some(binding)) => {
                        self.log.info(&format!(
                            "channel.lifecycle channel={} bot={} target_hash={target_hash} \
                             kind={:?} binding={} status={}",
                            event.channel_id,
                            event.bot_id,
                            event.kind,
                            binding.binding_id,
                            match binding.status {
                                BindingStatus::Normal => "normal",
                                BindingStatus::Frozen => "frozen",
                                BindingStatus::Deleted => "deleted",
                            }
                        ));
                    }
                    Ok(None) => {
                        self.log.info(&format!(
                            "channel.lifecycle channel={} bot={} target_hash={target_hash} kind={:?} \
                             binding=absent",
                            event.channel_id, event.bot_id, event.kind
                        ));
                    }
                    Err(error) => return Err(storage_error(error)),
                }
            } else {
                self.log.info(&format!(
                    "channel.lifecycle channel={} bot={} target_hash={target_hash} kind={:?}",
                    event.channel_id, event.bot_id, event.kind
                ));
            }
            Ok(())
        })
    }
}

/// Whether `interval_ms` has elapsed since the last allowed reply for `key`.
///
/// A clock overflow is treated as elapsed, so a reply is never withheld
/// forever.
fn due<K>(last: &mut BTreeMap<K, Timestamp>, key: &K, now: Timestamp, interval_ms: i64) -> bool
where
    K: Ord + Clone,
{
    if let Some(previous) = last.get(key) {
        let ready = previous
            .checked_add_millis(interval_ms)
            .is_none_or(|ready| now >= ready);
        if !ready {
            return false;
        }
    }
    last.insert(key.clone(), now);
    true
}

/// Whether a group command requires an active Owner.
fn owner_only(command: &ControlCommand) -> bool {
    matches!(
        command,
        ControlCommand::Model { .. }
            | ControlCommand::ModelUsage
            | ControlCommand::New
            | ControlCommand::Status
            | ControlCommand::Approve { .. }
            | ControlCommand::Deny { .. }
            | ControlCommand::Always { .. }
    )
}

/// The fixed hint for a non-Owner group command.
fn owner_only_reply(command: &ControlCommand) -> &'static str {
    match command {
        ControlCommand::Approve { .. }
        | ControlCommand::Deny { .. }
        | ControlCommand::Always { .. } => OWNER_ONLY_REPLY,
        _ => GROUP_OWNER_ONLY_REPLY,
    }
}

/// Remove the zero-width characters a phone keyboard can insert, then trim.
fn strip_and_trim(text: &str) -> String {
    text.chars()
        .filter(|character| !ZERO_WIDTH.contains(character))
        .collect::<String>()
        .trim()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::{MAX_TEXT_BYTES, strip_and_trim};

    #[test]
    fn zero_width_characters_and_whitespace_are_stripped() {
        assert_eq!(strip_and_trim("\u{200B}  hi \u{FEFF}"), "hi");
        assert_eq!(strip_and_trim("\u{200B}\u{200C}\u{200D}\u{FEFF}"), "");
    }

    #[test]
    fn the_cap_is_32_kib() {
        assert_eq!(MAX_TEXT_BYTES, 32 * 1024);
    }
}
