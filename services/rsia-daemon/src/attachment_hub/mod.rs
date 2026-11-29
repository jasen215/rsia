//! Per-attachment delivery for multi-client sessions (feature 69).
//!
//! One session log feeds several clients. Each `session.attach` creates an
//! [`Attachment`] here; the hub fans every committed event out to that
//! attachment's own bounded [`NotificationQueue`]. A connection therefore never
//! starves another, and one slow client can be closed without touching the
//! others.
//!
//! While a client replays its snapshot, live events are buffered per
//! attachment in `seq` order. [`AttachmentHub::open`] appends the
//! `attachment.opened` marker, flushes everything buffered around it, and only
//! then lets the attachment go live, so the client never sees the marker before
//! the events it already missed.
//!
//! The replay buffer is bounded by [`ATTACHMENT_QUEUE_CAPACITY`] frames, not
//! bytes, so its memory cost follows the frame sizes the session produced.
//!
//! The hub never blocks the append path: a full queue closes that attachment
//! (`slow`) and a frame over [`MAX_FRAME_BYTES`] closes every attachment of the
//! session (`oversize`), both scheduled off the publishing thread.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, OnceLock};

use rsia_core::StorageError;
use rsia_core::turn::Clock;
use rsia_protocol::{
    AttachmentId, ClientId, Event, MAX_FRAME_BYTES, NotificationEnvelope, Outgoing,
    ProtocolVersion, SessionEvent, SessionId, Timestamp, encode_frame,
};
use serde_json::json;
use tokio::sync::mpsc;

use crate::announce::live_notifications;
use crate::connection::{NotificationQueue, SendOutcome};
use crate::log::DaemonLog;
use crate::session_events::SessionEventWriter;
use crate::sync::lock;
use crate::turn::AppendedEvent;

pub use crate::connection::ATTACHMENT_QUEUE_CAPACITY;

/// The custom event kind written when an attachment becomes live.
pub(crate) const OPENED_KIND: &str = "attachment.opened";

/// The custom event kind written when an attachment closes.
pub(crate) const CLOSED_KIND: &str = "attachment.closed";

/// Why an attachment was closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseReason {
    /// The client detached.
    Detached,
    /// The attachment's queue overflowed, so the client fell behind.
    Slow,
    /// A single live or replayed frame exceeded the frame limit.
    Oversize,
    /// The session was archived.
    SessionArchived,
    /// The connection went away.
    Closed,
}

impl CloseReason {
    /// The wire value written in `attachment.closed`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Detached => "detached",
            Self::Slow => "slow",
            Self::Oversize => "oversize",
            Self::SessionArchived => "session_archived",
            Self::Closed => "closed",
        }
    }
}

/// One client's attachment to one session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attachment {
    /// The identifier the client receives in `attachment.opened`.
    pub id: AttachmentId,
    /// The session this attachment follows.
    pub session_id: SessionId,
    /// The connection that owns the attachment.
    pub connection_id: u64,
    /// The client that created the session.
    pub client_id: ClientId,
    /// The first `seq` the client asked to replay.
    pub from_seq: u64,
    /// When the attachment was registered.
    pub opened_at: Timestamp,
}

/// One attachment's outbound channels.
struct Channels {
    outbound: NotificationQueue,
    frame: Option<mpsc::Sender<Outgoing>>,
}

/// One attached client.
struct Slot {
    attachment: Attachment,
    outbound: NotificationQueue,
    frame: Option<mpsc::Sender<Outgoing>>,
    state: SlotState,
}

/// Where an attachment is in its replay/live lifecycle.
enum SlotState {
    /// Buffering live events until the replay reaches the log tail.
    Replaying(VecDeque<NotificationEnvelope>),
    /// Delivering every live event immediately.
    Live,
}

/// The hub's mutable state.
#[derive(Default)]
struct HubState {
    /// Active attachments per session, keyed by attachment id.
    sessions: BTreeMap<SessionId, BTreeMap<AttachmentId, Slot>>,
    /// Channels of attachments removed but not yet closed.
    ///
    /// A detach or an overflow removes the slot first and lets the caller close
    /// it afterwards, so the closing frame still needs a way to reach the
    /// client.
    ///
    /// Every entry is consumed by exactly one [`AttachmentHub::close_sync`]. A
    /// caller that detaches without closing keeps the sender alive until the
    /// hub itself drops.
    retired: BTreeMap<AttachmentId, Channels>,
}

/// Every attachment this process is delivering to.
pub struct AttachmentHub {
    protocol_version: ProtocolVersion,
    clock: Arc<dyn Clock>,
    log: Arc<DaemonLog>,
    writer: OnceLock<Arc<SessionEventWriter>>,
    state: std::sync::Mutex<HubState>,
}

impl AttachmentHub {
    /// An empty hub over one protocol version.
    #[must_use]
    pub fn new(
        protocol_version: ProtocolVersion,
        clock: Arc<dyn Clock>,
        log: Arc<DaemonLog>,
    ) -> Self {
        Self {
            protocol_version,
            clock,
            log,
            writer: OnceLock::new(),
            state: std::sync::Mutex::new(HubState::default()),
        }
    }

    /// Install the one writer the hub appends lifecycle events through.
    ///
    /// Startup calls this before any connection can attach. A later install is
    /// ignored and logged.
    pub fn install_writer(&self, writer: Arc<SessionEventWriter>) {
        if self.writer.set(writer).is_err() {
            self.log
                .warn("attachment hub writer already installed; keeping the first");
        }
    }

    /// Register one attachment and start buffering its live events.
    pub fn attach(
        &self,
        session: SessionId,
        connection: u64,
        client_id: ClientId,
        from_seq: u64,
        outbound: NotificationQueue,
        frame: Option<mpsc::Sender<Outgoing>>,
    ) -> Attachment {
        self.attach_with_id(
            AttachmentId::new(),
            session,
            connection,
            client_id,
            from_seq,
            outbound,
            frame,
        )
    }

    /// Register one attachment under an id the caller already reserved.
    ///
    /// The connection layer reserves the same id on its own attachment slots,
    /// so `AttachmentHandle.attachment_id` and the hub's `attachment.closed`
    /// name one value and detach can release the matching slot.
    #[allow(clippy::too_many_arguments)]
    pub fn attach_with_id(
        &self,
        id: AttachmentId,
        session: SessionId,
        connection: u64,
        client_id: ClientId,
        from_seq: u64,
        outbound: NotificationQueue,
        frame: Option<mpsc::Sender<Outgoing>>,
    ) -> Attachment {
        let attachment = Attachment {
            id,
            session_id: session,
            connection_id: connection,
            client_id,
            from_seq,
            opened_at: self.clock.now(),
        };
        let slot = Slot {
            attachment: attachment.clone(),
            outbound,
            frame,
            state: SlotState::Replaying(VecDeque::new()),
        };
        lock(&self.state)
            .sessions
            .entry(session)
            .or_default()
            .insert(attachment.id, slot);
        attachment
    }

    /// Remove one attachment owned by `connection`.
    pub fn detach(&self, id: AttachmentId, connection: u64) -> Option<Attachment> {
        let mut state = lock(&self.state);
        let session = state
            .sessions
            .iter()
            .find(|(_, slots)| {
                slots
                    .get(&id)
                    .is_some_and(|slot| slot.attachment.connection_id == connection)
            })
            .map(|(session, _)| *session)?;
        let slot = remove_slot(&mut state, session, id)?;
        let attachment = slot.attachment.clone();
        retire(&mut state, slot);
        Some(attachment)
    }

    /// Remove every attachment of `session`.
    pub fn detach_session(&self, session: SessionId) -> Vec<Attachment> {
        let mut state = lock(&self.state);
        let slots = state.sessions.remove(&session).unwrap_or_default();
        let mut removed = Vec::with_capacity(slots.len());
        for slot in slots.into_values() {
            removed.push(slot.attachment.clone());
            retire(&mut state, slot);
        }
        removed
    }

    /// Remove every attachment owned by `connection`.
    pub fn detach_connection(&self, connection: u64) -> Vec<Attachment> {
        let mut state = lock(&self.state);
        let sessions: Vec<SessionId> = state.sessions.keys().copied().collect();
        let mut removed = Vec::new();
        for session in sessions {
            let ids: Vec<AttachmentId> = state
                .sessions
                .get(&session)
                .map(|slots| {
                    slots
                        .iter()
                        .filter(|(_, slot)| slot.attachment.connection_id == connection)
                        .map(|(id, _)| *id)
                        .collect()
                })
                .unwrap_or_default();
            for id in ids {
                if let Some(slot) = remove_slot(&mut state, session, id) {
                    removed.push(slot.attachment.clone());
                    retire(&mut state, slot);
                }
            }
        }
        removed
    }

    /// Detach and close every attachment of `connection`.
    ///
    /// Returns how many attachments were closed. The channels are removed
    /// before each close, so a connection close never waits on the hub lock.
    pub fn close_connection(self: &Arc<Self>, connection: u64, reason: CloseReason) -> usize {
        let attachments = self.detach_connection(connection);
        let closed = attachments.len();
        for attachment in attachments {
            self.close_sync(attachment, reason);
        }
        closed
    }

    /// Switch one attachment from buffering to live delivery.
    ///
    /// Buffered events at or below `snapshot_tail` were already replayed by the
    /// caller, so they are dropped; the rest are delivered in `seq` order.
    pub fn finish_replay(&self, id: AttachmentId, snapshot_tail: u64) {
        let mut state = lock(&self.state);
        let Some(session) = session_of(&state, id) else {
            return;
        };
        let Some(slot) = state
            .sessions
            .get_mut(&session)
            .and_then(|slots| slots.get_mut(&id))
        else {
            return;
        };
        let SlotState::Replaying(buffer) = &mut slot.state else {
            return;
        };
        let mut failure: Option<CloseReason> = None;
        while let Some(envelope) = buffer.pop_front() {
            let Some(seq) = envelope.seq else {
                continue;
            };
            if seq <= snapshot_tail {
                continue;
            }
            match slot.outbound.try_send(envelope.to_notification()) {
                SendOutcome::Sent => {}
                SendOutcome::Full => {
                    failure = Some(CloseReason::Slow);
                    break;
                }
                SendOutcome::Closed => {
                    failure = Some(CloseReason::Closed);
                    break;
                }
            }
        }
        match failure {
            None => {
                slot.state = SlotState::Live;
            }
            Some(reason) => {
                if let Some(slot) = remove_slot(&mut state, session, id) {
                    let attachment = slot.attachment.clone();
                    retire(&mut state, slot);
                    drop(state);
                    // The caller is not inside the append path, so a direct
                    // close is safe here.
                    self.close_sync(attachment, reason);
                }
            }
        }
    }

    /// Announce one committed event to every attachment of its session.
    pub fn publish(self: &Arc<Self>, event: &Event) {
        if self.is_empty(event.session_id) {
            return;
        }
        for envelope in live_notifications(event, self.protocol_version) {
            self.broadcast(event.session_id, envelope);
        }
    }

    /// Forget one attachment without appending a lifecycle event.
    ///
    /// Used when a client detaches during replay: the attachment never opened,
    /// so it must not write `attachment.closed`, and its retired channels must
    /// not leak. Call this only after `detach` returned `Some`; when it returns
    /// `None` the hub already removed the slot and scheduled its own close,
    /// which still needs the retired channels.
    pub fn discard(&self, id: AttachmentId) {
        let mut state = lock(&self.state);
        if let Some(session) = session_of(&state, id) {
            remove_slot(&mut state, session, id);
        }
        state.retired.remove(&id);
    }

    /// Forget `id` when it is still live on `connection`, without an event.
    ///
    /// Combines the ownership check with the cleanup in one lock. Returns
    /// `false` when the slot is already gone or belongs to another connection,
    /// leaving any scheduled close's retired channels untouched.
    pub fn discard_if_live(&self, id: AttachmentId, connection: u64) -> bool {
        let mut state = lock(&self.state);
        let Some(session) = state
            .sessions
            .iter()
            .find(|(_, slots)| {
                slots
                    .get(&id)
                    .is_some_and(|slot| slot.attachment.connection_id == connection)
            })
            .map(|(session, _)| *session)
        else {
            return false;
        };
        remove_slot(&mut state, session, id);
        state.retired.remove(&id);
        true
    }

    /// Deliver one notification to every attachment of `session`.
    pub fn broadcast(self: &Arc<Self>, session: SessionId, envelope: NotificationEnvelope) {
        if self.is_empty(session) {
            return;
        }
        let notification = envelope.to_notification();
        let bytes = match encode_frame(&Outgoing::Notification(notification.clone())) {
            Ok(bytes) => bytes.len(),
            Err(error) => {
                self.log
                    .warn(&format!("attachment frame could not be encoded: {error}"));
                return;
            }
        };
        let mut closes: Vec<(Attachment, CloseReason)> = Vec::new();
        {
            let mut state = lock(&self.state);
            // The frame limit excludes the trailing newline `encode_frame` adds.
            if bytes.saturating_sub(1) > MAX_FRAME_BYTES {
                let slots = state.sessions.remove(&session).unwrap_or_default();
                for slot in slots.into_values() {
                    closes.push((slot.attachment.clone(), CloseReason::Oversize));
                    retire(&mut state, slot);
                }
            } else if let Some(slots) = state.sessions.get_mut(&session) {
                let mut slow = Vec::new();
                let mut closed = Vec::new();
                for (id, slot) in slots.iter_mut() {
                    let Slot {
                        outbound,
                        frame: _,
                        state: slot_state,
                        ..
                    } = slot;
                    match slot_state {
                        SlotState::Replaying(buffer) => {
                            if envelope.seq.is_none() {
                                match outbound.try_send(notification.clone()) {
                                    SendOutcome::Sent => {}
                                    SendOutcome::Full => slow.push(*id),
                                    SendOutcome::Closed => closed.push(*id),
                                }
                            } else if buffer.len() < ATTACHMENT_QUEUE_CAPACITY {
                                buffer.push_back(envelope.clone());
                            } else {
                                slow.push(*id);
                            }
                        }
                        SlotState::Live => match outbound.try_send(notification.clone()) {
                            SendOutcome::Sent => {}
                            SendOutcome::Full => slow.push(*id),
                            SendOutcome::Closed => closed.push(*id),
                        },
                    }
                }
                // A closed queue means the connection is gone. Removing the
                // slot here and closing it off-thread keeps the publisher from
                // re-entering the writer's per-session lock through
                // `close_sync`'s append.
                for (ids, reason) in [(slow, CloseReason::Slow), (closed, CloseReason::Closed)] {
                    for id in ids {
                        if let Some(slot) = remove_slot(&mut state, session, id) {
                            closes.push((slot.attachment.clone(), reason));
                            retire(&mut state, slot);
                        }
                    }
                }
            }
        }
        for (attachment, reason) in closes {
            self.close_async(attachment, reason);
        }
    }

    /// Append `attachment.opened`, flush buffered events around it, and go live.
    ///
    /// Returns the appended marker, or `None` when the attachment was removed
    /// while it was opening or a buffered frame no longer fit.
    ///
    /// # Errors
    ///
    /// Returns the store's error when the marker cannot be appended.
    pub fn open(
        &self,
        attachment: &Attachment,
        replayed_through: u64,
        snapshot_tail: u64,
    ) -> Result<Option<AppendedEvent>, StorageError> {
        if !self.contains(attachment.id) {
            return Ok(None);
        }
        let payload = json!({
            "attachment_id": attachment.id,
            "client_id": attachment.client_id,
            "from_seq": attachment.from_seq,
        });
        let appended = self.writer().append(
            attachment.session_id,
            None,
            SessionEvent::Custom {
                kind: OPENED_KIND.into(),
                payload,
                display: false,
            },
        )?;
        let opened = NotificationEnvelope::session(
            OPENED_KIND,
            self.protocol_version.to_string(),
            appended.event_id,
            attachment.session_id,
            appended.seq,
            appended.created_at,
            json!({
                "attachment_id": attachment.id,
                "replayed_through": replayed_through,
                "last_seq": snapshot_tail,
            }),
        );
        let mut state = lock(&self.state);
        let Some(session) = session_of(&state, attachment.id) else {
            drop(state);
            self.log.warn(&format!(
                "attachment {} was removed before it opened",
                attachment.id
            ));
            return Ok(None);
        };
        let Some(slot) = state
            .sessions
            .get_mut(&session)
            .and_then(|slots| slots.get_mut(&attachment.id))
        else {
            drop(state);
            self.log.warn(&format!(
                "attachment {} was removed before it opened",
                attachment.id
            ));
            return Ok(None);
        };
        let mut failed = false;
        match &mut slot.state {
            SlotState::Live => {
                if !send_control(&slot.outbound, slot.frame.as_ref(), opened) {
                    failed = true;
                }
            }
            SlotState::Replaying(buffer) => {
                let buffered = std::mem::take(buffer);
                let mut later = VecDeque::new();
                for envelope in buffered {
                    let Some(seq) = envelope.seq else {
                        continue;
                    };
                    if seq <= snapshot_tail {
                        continue;
                    }
                    if seq < appended.seq {
                        if slot.outbound.try_send(envelope.to_notification()) != SendOutcome::Sent {
                            failed = true;
                            break;
                        }
                    } else {
                        later.push_back(envelope);
                    }
                }
                if !failed && !send_control(&slot.outbound, slot.frame.as_ref(), opened) {
                    failed = true;
                }
                if !failed {
                    while let Some(envelope) = later.pop_front() {
                        if slot.outbound.try_send(envelope.to_notification()) != SendOutcome::Sent {
                            failed = true;
                            break;
                        }
                    }
                }
                if !failed {
                    slot.state = SlotState::Live;
                }
            }
        }
        if !failed {
            drop(state);
            self.log.line(&format!(
                "attachment opened {} for session {}",
                attachment.id, attachment.session_id
            ));
            return Ok(Some(appended));
        }
        if let Some(slot) = remove_slot(&mut state, session, attachment.id) {
            let attachment = slot.attachment.clone();
            retire(&mut state, slot);
            drop(state);
            // `open` is not called from the append path, so a direct close is
            // safe here.
            self.close_sync(attachment, CloseReason::Slow);
        }
        Ok(None)
    }

    /// Append `attachment.closed`, tell the client, and log the close.
    ///
    /// The attachment no longer needs to be registered, so a caller may detach
    /// first and close afterwards.
    pub fn close_sync(&self, attachment: Attachment, reason: CloseReason) {
        let channels = {
            let mut state = lock(&self.state);
            let removed = remove_slot(&mut state, attachment.session_id, attachment.id);
            match removed {
                Some(slot) => {
                    let channels = Channels {
                        outbound: slot.outbound,
                        frame: slot.frame,
                    };
                    state.retired.remove(&attachment.id);
                    Some(channels)
                }
                None => state.retired.remove(&attachment.id),
            }
        };
        let Some(channels) = channels else {
            self.log.warn(&format!(
                "attachment {} closed twice; ignoring the second close",
                attachment.id
            ));
            return;
        };
        let appended = self.writer().append(
            attachment.session_id,
            None,
            SessionEvent::Custom {
                kind: CLOSED_KIND.into(),
                payload: json!({
                    "attachment_id": attachment.id,
                    "reason": reason.as_str(),
                }),
                display: false,
            },
        );
        let appended = match appended {
            Ok(appended) => appended,
            Err(error) => {
                self.log.warn(&format!(
                    "attachment {} close event was not appended: {error}",
                    attachment.id
                ));
                return;
            }
        };
        let closed = NotificationEnvelope::session(
            CLOSED_KIND,
            self.protocol_version.to_string(),
            appended.event_id,
            attachment.session_id,
            appended.seq,
            appended.created_at,
            json!({
                "attachment_id": attachment.id,
                "reason": reason.as_str(),
            }),
        );
        if !send_control(&channels.outbound, channels.frame.as_ref(), closed) {
            self.log.warn(&format!(
                "attachment {} closed frame was dropped: the queue is full",
                attachment.id
            ));
        }
        self.log.line(&format!(
            "attachment closed {} ({})",
            attachment.id,
            reason.as_str()
        ));
    }

    /// Close an attachment off the publishing thread.
    ///
    /// The caller must not hold the hub lock; the spawned task appends the
    /// close event, which must never re-enter a lock the publisher holds.
    pub fn close_async(self: &Arc<Self>, attachment: Attachment, reason: CloseReason) {
        let hub = Arc::clone(self);
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                handle.spawn(async move {
                    hub.close_sync(attachment, reason);
                });
            }
            Err(_) => {
                // The publisher may hold the writer's per-session lock, so the
                // close must not run on this thread even without a runtime.
                std::thread::spawn(move || hub.close_sync(attachment, reason));
            }
        }
    }

    /// How many attachments follow `session`.
    #[must_use]
    pub fn len(&self, session: SessionId) -> usize {
        lock(&self.state)
            .sessions
            .get(&session)
            .map_or(0, BTreeMap::len)
    }

    /// Whether `session` has no attachments.
    #[must_use]
    pub fn is_empty(&self, session: SessionId) -> bool {
        self.len(session) == 0
    }

    /// Whether `id` is currently attached.
    #[must_use]
    pub fn contains(&self, id: AttachmentId) -> bool {
        let state = lock(&self.state);
        session_of(&state, id).is_some()
    }

    /// The writer every lifecycle event goes through.
    ///
    /// Startup installs it before any attachment can be opened or closed.
    fn writer(&self) -> &SessionEventWriter {
        self.writer
            .get()
            .expect("attachment hub writer installed before open or close")
    }
}

/// The session holding `id`, if any.
fn session_of(state: &HubState, id: AttachmentId) -> Option<SessionId> {
    state
        .sessions
        .iter()
        .find(|(_, slots)| slots.contains_key(&id))
        .map(|(session, _)| *session)
}

/// Remove one slot and drop its empty session entry.
fn remove_slot(state: &mut HubState, session: SessionId, id: AttachmentId) -> Option<Slot> {
    let slots = state.sessions.get_mut(&session)?;
    let slot = slots.remove(&id)?;
    if slots.is_empty() {
        state.sessions.remove(&session);
    }
    Some(slot)
}

/// Keep a removed slot's channels so a later close can reach the client.
fn retire(state: &mut HubState, slot: Slot) {
    state.retired.insert(
        slot.attachment.id,
        Channels {
            outbound: slot.outbound,
            frame: slot.frame,
        },
    );
}

/// Send one control frame without blocking.
///
/// The bounded queue is the primary path because the connection's raw writer
/// channel would let the frame overtake notifications already queued for the
/// attachment. A full queue is a failure: the marker must not jump the frames
/// ahead of it. Only a closed queue falls through to the raw writer, where
/// order no longer matters.
#[must_use]
fn send_control(
    outbound: &NotificationQueue,
    frame: Option<&mpsc::Sender<Outgoing>>,
    notification: NotificationEnvelope,
) -> bool {
    let notification = notification.to_notification();
    match outbound.try_send(notification.clone()) {
        SendOutcome::Sent => true,
        SendOutcome::Full => false,
        SendOutcome::Closed => {
            frame.is_some_and(|frame| frame.try_send(Outgoing::Notification(notification)).is_ok())
        }
    }
}

#[cfg(test)]
mod tests;
