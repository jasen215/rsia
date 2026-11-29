//! Channel approval delivery and token ownership (spec 45.3 rules 3-9).
//!
//! One service turns a frozen `ApprovalRoute::Channel` into a rendered prompt
//! in the conversation's outbox, remembers which token names which approval
//! for the session's `/approve` family, and closes the prompt once a decision
//! is taken. A delivered card is rewritten in place; every other case falls
//! back to the unchanged result text.
//!
//! Invariants this module keeps:
//!
//! - at most [`PENDING_CAP`] approvals wait per session; the fifth is refused,
//!   never queued;
//! - a token is 4 lowercase Crockford characters, grown to 6 when the session
//!   already holds that prefix;
//! - a group prompt goes to the Owner's Direct conversation when one exists,
//!   and otherwise stays in the group without the target or summary;
//! - a taken record is the only permission to close its prompt, so a second
//!   click or a late broker notice cannot rewrite or re-send a result;
//! - a successful rewrite sends no result text, and the edit is never awaited;
//! - no token or absolute path is ever logged.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use rsia_channel::{ApprovalCard, ApprovalCardTone, ApprovalChoice, PartFormat};
use rsia_core::StorageError;
use rsia_core::tools::policy::{
    ApprovalRoute, ChannelApprovalDelivery, ChannelApprovalNotice, RouteError,
    render_approval_target, render_approval_title, render_channel_notice, render_valid_until,
};
use rsia_protocol::BindingStatus;
use rsia_protocol::{
    ApprovalDecidedBy, ApprovalDecidedPayload, ApprovalId, ApprovalRequestedPayload, BotId,
    ChannelId, ConversationKey, MemberState, PartId, PeerId, SessionId, TargetKind,
};
use rsia_storage::SqliteIndex;
use rsia_storage::channel::{ChannelBindingRow, OutboundFormat};

use crate::channel::outbox::{EnqueuedApproval, OutboxService};
use crate::channel::settings::{AdapterLookup, BotKey, channel_log, direct_key};
use crate::log::DaemonLog;
use crate::sync::lock;

/// The most approvals one session may hold pending at once (rule 4).
pub const PENDING_CAP: usize = 4;

/// The characters a token keeps: lowercase Crockford without `0`, `1`, `o`,
/// `i`, `l`, and `u`.
const TOKEN_ALPHABET: &str = "23456789abcdefghjkmnpqrstvwxyz";

/// The two preferred token lengths: four characters, then six on collision.
///
/// More than two concurrent approvals can share both prefixes (ULIDs minted in
/// one millisecond share a long timestamp prefix), so the service keeps
/// growing the token by two characters until the session holds it uniquely.
const TOKEN_SHORT: usize = 4;
const TOKEN_LONG: usize = 6;

/// What a decision taken by another surface reports in the channel.
pub(crate) const DECIDED_ELSEWHERE_BODY: &str = "Already handled elsewhere";

/// What an allowed approval reports in the channel.
pub(crate) const ALLOWED_BODY: &str = "Allowed";

/// What a denied approval reports in the channel.
pub(crate) const DENIED_BODY: &str = "Denied";

/// What a system-denied approval reports in the channel: the turn ended
/// without the user answering, so the card closes as expired rather than red.
pub const EXPIRED_BODY: &str = "The approval expired without an answer";

/// What a cancelled turn reports in the channel.
pub const CANCELLED_BODY: &str = "The turn was stopped; the approval is void";

/// One approval waiting for an answer in a channel session.
pub struct PendingApproval {
    session: SessionId,
    token: String,
    approval_id: ApprovalId,
    destination: ConversationKey,
    reply_to: Option<String>,
    /// The prompt's outbox row, used to find the platform message id after
    /// delivery.
    part_id: PartId,
    /// The already redacted card; `Some` only when the row format is card.
    card: Option<ApprovalCard>,
}

// The token is the capability to answer, so it must never reach a debug print.
impl std::fmt::Debug for PendingApproval {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingApproval")
            .field("approval_id", &self.approval_id)
            .field("has_card", &self.card.is_some())
            .finish_non_exhaustive()
    }
}

/// Channel approval delivery, tokens, and the per-session pending table.
pub struct ChannelApprovalService {
    index: Arc<SqliteIndex>,
    outbox: Arc<OutboxService>,
    log: Arc<DaemonLog>,
    adapters: Arc<dyn AdapterLookup>,
    pending: Mutex<Vec<PendingApproval>>,
}

impl ChannelApprovalService {
    /// Build the service over the process index, outbox, and log.
    #[must_use]
    pub fn new(
        index: Arc<SqliteIndex>,
        outbox: Arc<OutboxService>,
        log: Arc<DaemonLog>,
        adapters: Arc<dyn AdapterLookup>,
    ) -> Arc<Self> {
        Arc::new(Self {
            index,
            outbox,
            log,
            adapters,
            pending: Mutex::new(Vec::new()),
        })
    }

    /// The approval id `token` names in `session`, if it is still pending.
    #[must_use]
    pub fn resolve_token(&self, session: SessionId, token: &str) -> Option<ApprovalId> {
        let wanted = token.trim().to_ascii_lowercase();
        let pending = lock(&self.pending);
        pending
            .iter()
            .find(|entry| entry.session == session && entry.token == wanted)
            .map(|entry| entry.approval_id)
    }

    /// The owning session and approval id a token names in `destination`.
    ///
    /// A group prompt delivered to the Owner's DM must be answerable from that
    /// DM, whose own conversation session differs from the group session that
    /// owns the approval. Matching the recorded destination proves the token
    /// was sent there; a token that two pending approvals of the destination
    /// share is ambiguous and resolves to `None` instead of guessing.
    #[must_use]
    pub fn resolve_token_in_conversation(
        &self,
        destination: &ConversationKey,
        token: &str,
    ) -> Option<(SessionId, ApprovalId)> {
        let wanted = token.trim().to_ascii_lowercase();
        let pending = lock(&self.pending);
        let mut resolved = None;
        for entry in pending
            .iter()
            .filter(|entry| entry.destination == *destination && entry.token == wanted)
        {
            if resolved.is_some() {
                return None;
            }
            resolved = Some((entry.session, entry.approval_id));
        }
        resolved
    }

    /// Remove and return the record a channel answer names.
    ///
    /// `None` means the record is already gone: a second click, a late broker
    /// notification, or a repeated system decision. The caller must not send a
    /// second result.
    #[must_use]
    pub fn take_decision(
        &self,
        session: SessionId,
        approval_id: ApprovalId,
    ) -> Option<PendingApproval> {
        self.take_where(|entry| entry.session == session && entry.approval_id == approval_id)
    }

    /// Remove and return the record a broker decision names.
    ///
    /// The `decided` payload carries no session, so the approval id is the
    /// only key.
    #[must_use]
    pub fn take_decided(&self, approval_id: ApprovalId) -> Option<PendingApproval> {
        self.take_where(|entry| entry.approval_id == approval_id)
    }

    /// Remove and return the first record that matches `predicate`.
    fn take_where(&self, predicate: impl Fn(&PendingApproval) -> bool) -> Option<PendingApproval> {
        let mut pending = lock(&self.pending);
        pending
            .iter()
            .position(predicate)
            .map(|index| pending.remove(index))
    }

    /// Remove and return every record of one session.
    #[must_use]
    pub fn take_session(&self, session: SessionId) -> Vec<PendingApproval> {
        let mut pending = lock(&self.pending);
        let mut kept = Vec::with_capacity(pending.len());
        let mut removed = Vec::new();
        for entry in pending.drain(..) {
            if entry.session == session {
                removed.push(entry);
            } else {
                kept.push(entry);
            }
        }
        *pending = kept;
        removed
    }

    /// Close one taken record.
    ///
    /// A resolvable card is edited in place; every other case enqueues `text`
    /// unchanged. The edit is dispatched, never awaited, so the caller's ack
    /// path is not extended.
    pub fn finish(&self, record: PendingApproval, tone: ApprovalCardTone, text: &str) {
        let Some(card) = record.card.as_ref() else {
            self.fallback(&record, text, "no_card");
            return;
        };
        let facts = match self.index.channel_outbox_part(record.part_id) {
            Ok(Some(facts)) => facts,
            Ok(None) | Err(_) => {
                self.fallback(&record, text, "not_delivered");
                return;
            }
        };
        if facts.format != OutboundFormat::Card {
            self.fallback(&record, text, "not_delivered");
            return;
        }
        let Some(platform_message_id) = facts.platform_message_id.filter(|id| !id.is_empty())
        else {
            self.fallback(&record, text, "not_delivered");
            return;
        };
        let bot = BotKey::from(&record.destination);
        let Some(adapter) = self.adapters.adapter(&bot) else {
            self.fallback(&record, text, "not_editable");
            return;
        };
        if !adapter.capabilities().supports_message_edit {
            self.fallback(&record, text, "not_editable");
            return;
        }
        let part = adapter.render_approval(&card.resolved(tone, text));
        if part.format != PartFormat::Card {
            self.fallback(&record, text, "not_editable");
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            self.fallback(&record, text, "no_runtime");
            return;
        };
        let key = record.destination.clone();
        let reply_to = record.reply_to.clone();
        let approval_id = record.approval_id;
        let fallback_text = text.to_string();
        let outbox = Arc::clone(&self.outbox);
        let log = Arc::clone(&self.log);
        handle.spawn(async move {
            if adapter
                .update_message(&key, &platform_message_id, &part)
                .await
            {
                log.info(&channel_log(
                    "channel.approval.card_updated",
                    &bot,
                    &format!("approval={approval_id}"),
                ));
                return;
            }
            log.warn(&channel_log(
                "channel.approval.card_update_failed",
                &bot,
                &format!("approval={approval_id} reason=rejected"),
            ));
            enqueue_text(&outbox, &log, &key, reply_to, &fallback_text, approval_id);
        });
    }

    /// Invalidate every pending approval of one cancelled turn.
    pub fn cancel_session(&self, session: SessionId, text: &str) {
        let mut told: BTreeSet<ConversationKey> = BTreeSet::new();
        for record in self.take_session(session) {
            if record.card.is_some() {
                self.finish(record, ApprovalCardTone::Expired, text);
                continue;
            }
            if told.insert(record.destination.clone()) {
                self.enqueue(&record, text);
            }
        }
    }

    /// The Owner's Direct conversation for one bot, when a binding exists.
    ///
    /// # Errors
    ///
    /// Returns the storage error of the direct-binding lookup.
    pub fn owner_dm(
        &self,
        channel: &ChannelId,
        bot: &BotId,
        owner: &PeerId,
    ) -> Result<Option<ConversationKey>, StorageError> {
        let bindings = self.index.channel_direct_bindings(channel, bot)?;
        let binding = bindings
            .into_iter()
            .find(|binding| binding.target_id == *owner && binding.status == BindingStatus::Normal);
        Ok(binding.map(|binding: ChannelBindingRow| {
            direct_key(&binding.channel_id, &binding.bot_id, &binding.target_id)
        }))
    }

    /// The session and destination one channel route names.
    fn resolve_route(
        &self,
        key: &ConversationKey,
    ) -> Result<Option<(SessionId, ConversationKey, bool)>, StorageError> {
        let Some(conversation) = self.index.channel_conversation(key)? else {
            return Ok(None);
        };
        if conversation.target_kind == TargetKind::Group {
            if let Some(owner) = self.index.channel_owner(conversation.binding_id)?
                && owner.state == MemberState::Active
                && let Some(dm) = self.owner_dm(&key.channel_id, &key.bot_id, &owner.peer_id)?
            {
                return Ok(Some((conversation.session_id, dm, false)));
            }
            return Ok(Some((conversation.session_id, key.clone(), true)));
        }
        Ok(Some((conversation.session_id, key.clone(), false)))
    }

    /// The reply anchor of one session, when an inbound row exists.
    fn reply_anchor(&self, session: SessionId) -> Option<String> {
        match self.index.channel_last_inbound(session) {
            Ok(row) => row.map(|row| row.platform_message_id),
            Err(error) => {
                self.log.warn(&format!(
                    "channel.approval.anchor_failed session={session} error={error}"
                ));
                None
            }
        }
    }

    /// Enqueue one rendered approval notice to its destination.
    fn enqueue(&self, record: &PendingApproval, text: &str) {
        enqueue_text(
            &self.outbox,
            &self.log,
            &record.destination,
            record.reply_to.clone(),
            text,
            record.approval_id,
        );
    }

    /// Log one failed card update and enqueue the unchanged result text.
    fn fallback(&self, record: &PendingApproval, text: &str, reason: &str) {
        self.log.warn(&channel_log(
            "channel.approval.card_update_failed",
            &BotKey::from(&record.destination),
            &format!("approval={} reason={reason}", record.approval_id),
        ));
        self.enqueue(record, text);
    }
}

/// Enqueue the result text and log a failure against the approval.
fn enqueue_text(
    outbox: &OutboxService,
    log: &DaemonLog,
    key: &ConversationKey,
    reply_to: Option<String>,
    text: &str,
    approval_id: ApprovalId,
) {
    if let Err(error) = outbox.enqueue_text(key, text.to_string(), reply_to) {
        log.error(&channel_log(
            "channel.approval.enqueue_failed",
            &BotKey::from(key),
            &format!("approval={approval_id} error={error}"),
        ));
    }
}

impl ChannelApprovalDelivery for ChannelApprovalService {
    fn request(
        &self,
        route: &ApprovalRoute,
        payload: &ApprovalRequestedPayload,
    ) -> Result<(), RouteError> {
        let Some(key) = route.conversation() else {
            return Err(RouteError::NoApprover);
        };
        let (session, destination, group) = match self.resolve_route(&key) {
            Ok(Some(resolved)) => resolved,
            Ok(None) => {
                self.log.warn(&channel_log(
                    "channel.approval.no_conversation",
                    &BotKey::from(&key),
                    "code=no_approver_channel",
                ));
                return Err(RouteError::NoApprover);
            }
            Err(error) => {
                self.log.error(&channel_log(
                    "channel.approval.route_failed",
                    &BotKey::from(&key),
                    &format!("error={error}"),
                ));
                return Err(RouteError::SendFailed);
            }
        };

        let notice = ChannelApprovalNotice {
            approval_id: payload.approval_id,
            token: String::new(),
            kind: payload.kind,
            action: payload
                .display
                .as_ref()
                .map(|display| display.action.as_str().to_string()),
            target: payload
                .display
                .as_ref()
                .map(|display| display.target.clone()),
            summary: Some(payload.summary.clone()).filter(|summary| !summary.is_empty()),
            deadline: payload.deadline,
            rememberable: payload.can_remember.unwrap_or(false),
        };
        // The cap, the token, and the insert are one critical section: two
        // concurrent requests of one session must not both see room for a
        // fourth approval or mint the same token.
        let (destination, reply_to, text, card) = {
            let mut pending = lock(&self.pending);
            let count = pending
                .iter()
                .filter(|entry| entry.session == session)
                .count();
            if count >= PENDING_CAP {
                drop(pending);
                self.log.warn(&format!(
                    "channel.approval.cap session={session} pending={PENDING_CAP}"
                ));
                return Err(RouteError::SendFailed);
            }
            let Some(token) = mint_token(&pending, &destination, payload.approval_id) else {
                drop(pending);
                self.log.error(&format!(
                    "channel.approval.token_ambiguous session={session} approval={}",
                    payload.approval_id
                ));
                return Err(RouteError::SendFailed);
            };
            let mut notice = notice;
            notice.token.clone_from(&token);
            // A group prompt stays plain text and never renders a card; only a
            // Direct conversation, or a group routed to the Owner's DM, gets one.
            let (text, card) = if group {
                (render_channel_notice(&notice, true), None)
            } else {
                (String::new(), Some(approval_card(&notice)))
            };
            // An Owner-DM prompt must not carry a reply anchor from the group
            // conversation; only the route's own conversation can anchor it.
            let reply_to = if destination == key {
                self.reply_anchor(session)
            } else {
                None
            };
            let record = PendingApproval {
                session,
                token,
                approval_id: payload.approval_id,
                destination: destination.clone(),
                reply_to: reply_to.clone(),
                // Filled by `attach` once the row exists. A record taken before
                // that point has no delivered row and falls back to text.
                part_id: PartId::new(),
                card: None,
            };
            pending.push(record);
            (destination, reply_to, text, card)
        };
        let enqueued = match &card {
            Some(card) => self
                .outbox
                .enqueue_approval(&destination, card, reply_to.clone())
                .map(Some),
            None => self
                .outbox
                .enqueue_text(&destination, text, reply_to.clone())
                .map(|()| None),
        };
        match enqueued {
            Ok(Some(enqueued)) => self.attach(session, payload.approval_id, enqueued),
            Ok(None) => {}
            Err(error) => {
                self.forget(session, payload.approval_id);
                self.log.error(&channel_log(
                    "channel.approval.enqueue_failed",
                    &BotKey::from(&destination),
                    &format!("approval={} error={error}", payload.approval_id),
                ));
                return Err(RouteError::SendFailed);
            }
        }
        self.log.info(&format!(
            "channel.approval.request session={session} approval={} group={group}",
            payload.approval_id
        ));
        Ok(())
    }

    fn decided(&self, _route: &ApprovalRoute, payload: &ApprovalDecidedPayload) {
        let Some(record) = self.take_decided(payload.approval_id) else {
            return;
        };
        let (tone, text) = match payload.decided_by {
            ApprovalDecidedBy::User => (ApprovalCardTone::Expired, DECIDED_ELSEWHERE_BODY),
            ApprovalDecidedBy::System => match payload.decision {
                rsia_protocol::ApprovalDecision::Allow => (ApprovalCardTone::Allowed, ALLOWED_BODY),
                rsia_protocol::ApprovalDecision::Deny => (ApprovalCardTone::Expired, EXPIRED_BODY),
            },
        };
        self.finish(record, tone, text);
    }
}

impl ChannelApprovalService {
    /// Record the outbox row and redacted card of a freshly enqueued prompt.
    fn attach(&self, session: SessionId, approval_id: ApprovalId, enqueued: EnqueuedApproval) {
        let mut pending = lock(&self.pending);
        if let Some(entry) = pending
            .iter_mut()
            .find(|entry| entry.session == session && entry.approval_id == approval_id)
        {
            entry.part_id = enqueued.part_id;
            entry.card = enqueued.card;
        }
    }

    /// Drop one pending record after a failed enqueue.
    fn forget(&self, session: SessionId, approval_id: ApprovalId) {
        let mut pending = lock(&self.pending);
        if let Some(index) = pending
            .iter()
            .position(|entry| entry.session == session && entry.approval_id == approval_id)
        {
            pending.remove(index);
        }
    }
}

/// The card form of one Direct approval prompt.
///
/// The body carries the operation and the validity only: the buttons carry the
/// token, so the body never repeats a `/approve`, `/deny`, or `/always` line.
fn approval_card(notice: &ChannelApprovalNotice) -> ApprovalCard {
    let valid_until = render_valid_until(notice.deadline);
    let body = match (render_approval_target(notice), notice.private_warning()) {
        (Some(target), Some(warning)) => format!("{target}\n\n{warning}\n\n{valid_until}"),
        (Some(target), None) => format!("{target}\n\n{valid_until}"),
        (None, _) => valid_until,
    };
    let choice = |label: &str, command: &str| ApprovalChoice {
        label: label.to_string(),
        command: format!("{command} {}", notice.token),
    };
    let mut choices = vec![choice("Allow once", "/approve")];
    if notice.rememberable {
        choices.push(choice("Always allow", "/always"));
    }
    choices.push(choice("Deny", "/deny"));
    ApprovalCard {
        title: render_approval_title(notice, false),
        body,
        text: render_channel_notice(notice, false),
        choices,
        tone: ApprovalCardTone::Pending,
    }
}

/// The token alphabet projection of one approval id.
fn token_body(text: &str) -> String {
    text.chars()
        .map(|character| character.to_ascii_lowercase())
        .filter(|character| TOKEN_ALPHABET.contains(*character))
        .collect()
}

/// Mint a token for `approval_id` that no other pending token sent to the same
/// `destination` shares.
///
/// The caller holds the pending-table lock, so the mint and the insert that
/// follows it are one reservation. Uniqueness is keyed by destination rather
/// than by session: two group sessions can deliver to the same Owner DM, and a
/// token shared there would make the Owner's answer ambiguous.
fn mint_token(
    pending: &[PendingApproval],
    destination: &ConversationKey,
    approval_id: ApprovalId,
) -> Option<String> {
    let raw = token_body(&approval_id.to_string());
    if raw.len() < TOKEN_SHORT {
        return None;
    }
    let taken = |candidate: &str| {
        pending
            .iter()
            .any(|entry| entry.destination == *destination && entry.token == candidate)
    };
    let lengths = std::iter::once(TOKEN_SHORT)
        .chain(std::iter::once(TOKEN_LONG))
        .chain((TOKEN_LONG + 2..=raw.len()).step_by(2));
    for length in lengths {
        let candidate = raw.get(..length)?;
        if !taken(candidate) {
            return Some(candidate.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use rsia_protocol::{ApprovalId, ApprovalKind, Timestamp};

    use rsia_core::tools::policy::{ChannelApprovalNotice, render_channel_notice};

    use super::{approval_card, token_body};

    fn notice_fixture() -> ChannelApprovalNotice {
        ChannelApprovalNotice {
            approval_id: ApprovalId::parse("01ARZ3NDEKTSV4RRFFQ69G5FAV")
                .expect("the fixture ulid is valid"),
            token: "a1b2".to_string(),
            kind: ApprovalKind::Tool,
            action: Some("write_file".to_string()),
            target: Some("/Users/x/secret".to_string()),
            summary: Some("write /Users/x/secret".to_string()),
            deadline: Timestamp::from_millis(1_793_232_000_000),
            rememberable: true,
        }
    }

    #[test]
    fn approval_card_has_three_choices_and_no_instructions_in_the_body() {
        let notice = notice_fixture();
        let card = approval_card(&notice);
        assert_eq!(card.title, "Your approval is required (tool call)");
        assert_eq!(card.body, "write_file /Users/x/secret\n\nValid until 08:00");
        assert_eq!(
            card.choices
                .iter()
                .map(|c| (c.label.as_str(), c.command.as_str()))
                .collect::<Vec<_>>(),
            vec![
                ("Allow once", "/approve a1b2"),
                ("Always allow", "/always a1b2"),
                ("Deny", "/deny a1b2"),
            ]
        );
        assert_eq!(card.text, render_channel_notice(&notice, false));
        assert!(!card.body.contains("/approve"));
    }

    #[test]
    fn approval_card_omits_the_always_choice_when_not_rememberable() {
        let notice = ChannelApprovalNotice {
            rememberable: false,
            ..notice_fixture()
        };
        let card = approval_card(&notice);
        assert_eq!(card.choices.len(), 2);
        assert!(
            !card
                .choices
                .iter()
                .any(|c| c.command.starts_with("/always"))
        );
    }

    #[test]
    fn a_private_network_card_body_carries_the_warning() {
        let notice = ChannelApprovalNotice {
            kind: ApprovalKind::Network,
            action: Some("network".to_owned()),
            target: Some("127.0.0.1".to_owned()),
            ..notice_fixture()
        };
        let card = approval_card(&notice);
        assert!(
            card.body.contains("127.0.0.1 is a private-network address"),
            "{}",
            card.body
        );
        assert!(!card.body.contains("/approve"));
    }

    #[test]
    fn the_token_alphabet_drops_ambiguous_characters() {
        assert_eq!(
            token_body("01ARZ3NDEKTSV4RRFFQ69G5FAV"),
            "arz3ndektsv4rrffq69g5fav"
        );
    }

    #[test]
    fn a_token_is_the_filtered_prefix() {
        let id = ApprovalId::parse("01ARZ3NDEKTSV4RRFFQ69G5FAV").expect("valid fixture");
        assert_eq!(&token_body(&id.to_string())[..4], "arz3");
    }
}
