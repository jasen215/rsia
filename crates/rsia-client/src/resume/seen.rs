//! Bounded dedupe and delivery ordering for session events.
//!
//! [`SeenWindow`] keeps the most recent `(seq, event_id)` pairs for a session
//! so a redelivered `event_id` is recognised without growing without bound, and
//! [`Delivery`] tracks `last_seq`, buffers out-of-order session events, and
//! asks for a reattach when a live gap opens.
//!
//! Only *delivered* events are recorded in the window. An event parked in the
//! gap buffer is not "seen" yet: a later gap-repair replay sends the same log
//! event (same `event_id`) and must still be deliverable.

use std::collections::{BTreeMap, HashSet};

use rsia_protocol::methods::NotificationSpec;
use rsia_protocol::{EventId, NotificationEnvelope, NotificationScope, SessionId};

/// A bounded set of recently-delivered session events.
///
/// Internally a `BTreeMap<u64, EventId>` (ordering by `seq`) plus a
/// `HashSet<EventId>` for membership. When the map exceeds `capacity` the
/// lowest `seq` is dropped and its id removed from the set.
///
#[derive(Debug, Default)]
pub(crate) struct SeenWindow {
    capacity: usize,
    by_seq: BTreeMap<u64, EventId>,
    seen: HashSet<EventId>,
}

impl SeenWindow {
    /// A window that retains at most `capacity` entries.
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            capacity,
            by_seq: BTreeMap::new(),
            seen: HashSet::new(),
        }
    }

    /// Whether `id` was retained to the window.
    pub(crate) fn contains(&self, id: &EventId) -> bool {
        self.seen.contains(id)
    }

    /// Record `(seq, id)`, evicting the lowest `seq` if over capacity.
    pub(crate) fn insert(&mut self, seq: u64, id: EventId) {
        // Re-inserting a `seq` replaces its old id, which must leave `seen` too,
        // otherwise an evicted/replaced id lingers (wrong dedupe and, on repeated
        // replacement of the same `seq`, unbounded growth).
        if let Some(old) = self.by_seq.insert(seq, id) {
            self.seen.remove(&old);
        }
        self.seen.insert(id);
        while self.by_seq.len() > self.capacity {
            let (_, evicted) = self.by_seq.pop_first().expect("len > capacity");
            self.seen.remove(&evicted);
        }
    }

    /// Remove every retained entry.
    pub(crate) fn clear(&mut self) {
        self.by_seq.clear();
        self.seen.clear();
    }

    /// The number of retained `(seq, id)` pairs (test-only).
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.by_seq.len()
    }
}

/// What [`Delivery::offer`] decided to do with one envelope.
#[derive(Debug, Default)]
pub(crate) struct Offer {
    /// Envelopes to deliver, in delivery order.
    pub(crate) deliver: Vec<NotificationEnvelope>,
    /// Ask the driver to (re)attach because a live gap or overflow stopped
    /// contiguous delivery.
    pub(crate) need_attach: bool,
}

/// Orders and de-duplicates session events against a per-session `last_seq`.
#[derive(Debug)]
pub(crate) struct Delivery {
    session: SessionId,
    last_seq: u64,
    capacity: usize,
    window: SeenWindow,
    buffer: BTreeMap<u64, NotificationEnvelope>,
    /// Ids of the envelopes currently parked in `buffer`. They are not in
    /// `window` (they have not been delivered), but a duplicate copy must still
    /// be dropped.
    buffered_ids: HashSet<EventId>,
    replay_target: Option<u64>,
}

impl Delivery {
    /// A delivery tracker for `session` continuing from `last_seq`.
    pub(crate) fn new(session: SessionId, last_seq: u64, capacity: usize) -> Self {
        Self {
            session,
            last_seq,
            capacity,
            window: SeenWindow::new(capacity),
            buffer: BTreeMap::new(),
            buffered_ids: HashSet::new(),
            replay_target: None,
        }
    }

    /// The highest `seq` delivered (or followed, for an out-of-order event).
    pub(crate) fn last_seq(&self) -> u64 {
        self.last_seq
    }

    /// Enter a replay that is expected to cover the range up to
    /// `replayed_through`; gaps within capacity do not reattach while active.
    pub(crate) fn begin_replay(&mut self, replayed_through: u64) {
        self.replay_target = Some(replayed_through);
    }

    /// Finish a replay at `target`: release every buffered frame up to the
    /// target in ascending order, even when the log seqs are not contiguous.
    ///
    /// A replay projects only the notifications it can rebuild, so the seqs a
    /// client sees during replay have deliberate holes. After
    /// `attachment.opened` names the target, those holes are known omissions
    /// rather than a lost event, and the buffered frames must not wait for a
    /// seq that will never arrive.
    pub(crate) fn finish_replay(
        &mut self,
        replayed_through: u64,
        snapshot_tail: u64,
    ) -> Vec<NotificationEnvelope> {
        let through: Vec<u64> = self
            .buffer
            .range(..=replayed_through)
            .map(|(seq, _)| *seq)
            .collect();
        let mut flushed = Vec::with_capacity(through.len());
        for seq in through {
            if let Some(envelope) = self.release_buffered(seq) {
                flushed.push(envelope);
            }
        }
        // The snapshot tail is the highest seq the daemon read, so every
        // omitted seq up to it is a known non-projection, not a lost frame.
        // Advancing to it keeps the `attachment.opened` frame itself (seq =
        // tail) out of the gap buffer.
        self.last_seq = self.last_seq.max(replayed_through).max(snapshot_tail);
        self.replay_target = None;
        flushed
    }

    /// Take the snapshot tail from `attachment.opened` without rewinding and
    /// release any live frame that was buffered behind it.
    ///
    /// The opened frame is control, not part of the consumer projection, so it
    /// must not pass through [`offer`](Self::offer) and lower `last_seq` back to
    /// the snapshot tail when a live event already advanced past it.
    pub(crate) fn open_attachment(&mut self, snapshot_tail: u64) -> Vec<NotificationEnvelope> {
        self.last_seq = self.last_seq.max(snapshot_tail);
        self.replay_target = None;
        let mut released = Vec::new();
        self.drain_contiguous(&mut released);
        released
    }

    /// Whether the tracker is inside a replay.
    pub(crate) fn is_replaying(&self) -> bool {
        self.replay_target.is_some()
    }

    /// Clear window, buffer, and replay target, and restart from `seq 0`.
    pub(crate) fn reset(&mut self) {
        self.window.clear();
        self.buffer.clear();
        self.buffered_ids.clear();
        self.replay_target = None;
        self.last_seq = 0;
    }

    /// Drop the buffered out-of-order events and end any replay, while keeping
    /// the dedupe window and `last_seq`. A gap-repair reattach replays the
    /// dropped range, so the stale buffered copies must go; they were never
    /// delivered, so (with delivery-only dedupe) they never entered the window
    /// and the replayed copies are accepted.
    pub(crate) fn clear_buffer(&mut self) {
        self.buffer.clear();
        self.buffered_ids.clear();
        self.replay_target = None;
    }

    /// Feed one envelope and decide what to deliver.
    pub(crate) fn offer(&mut self, envelope: NotificationEnvelope) -> Offer {
        // Non-session events, and session events for a foreign session, pass
        // through without seq bookkeeping (p30 already filters by scope).
        if envelope.scope != NotificationScope::Session || envelope.session_id != Some(self.session)
        {
            return Offer {
                deliver: vec![envelope],
                need_attach: false,
            };
        }

        // Approval control frames share the parent's `task.delegated` seq, so
        // they must not be deduped, buffered as a gap, or move the watermark.
        let spec = NotificationSpec::find(&envelope.method);
        if spec.is_some_and(NotificationSpec::is_control_frame) {
            return Offer {
                deliver: vec![envelope],
                need_attach: false,
            };
        }

        // A matching session event: drop a redelivered `event_id`. A copy that
        // is still parked in the gap buffer was never delivered, so it is a
        // duplicate too (it will be delivered when the gap closes).
        if self.window.contains(&envelope.event_id)
            || self.buffered_ids.contains(&envelope.event_id)
        {
            return Offer {
                deliver: Vec::new(),
                need_attach: false,
            };
        }

        let seq = envelope.seq.expect("session envelope carries a seq");

        let mut deliver = Vec::new();
        let mut need_attach = false;

        // `window.insert` happens only where the event is actually delivered
        // (here or in `drain_contiguous`), never on admission to the buffer.
        if seq <= self.last_seq + 1 {
            // A live-only overlay (`tool.call`, `tool.result`,
            // `message.completed`) deliberately reuses the seq of the durable
            // event it enhances, so it can arrive below `last_seq` after a
            // later overlay moved the watermark. It must still be delivered,
            // but the watermark is the highest seq seen and may never move
            // backwards: rewinding would make the next real event look like a
            // gap and park it in the buffer (spec 61.6).
            self.last_seq = self.last_seq.max(seq);
            self.window.insert(seq, envelope.event_id);
            deliver.push(envelope);
            self.drain_contiguous(&mut deliver);
        } else {
            // seq > last_seq + 1: a gap. Buffer it without recording it as
            // seen; it is not delivered until the gap is repaired. A second
            // copy at the same seq replaces the first and releases its id.
            let id = envelope.event_id;
            if let Some(previous) = self.buffer.insert(seq, envelope) {
                self.buffered_ids.remove(&previous.event_id);
            }
            self.buffered_ids.insert(id);
            if !self.is_replaying() || self.buffer.len() > self.capacity {
                need_attach = true;
            }
        }

        // Once the replay range has been covered, leave replay mode.
        if let Some(target) = self.replay_target
            && self.last_seq >= target
        {
            self.replay_target = None;
        }

        Offer {
            deliver,
            need_attach,
        }
    }

    /// Pop buffered events that are `last_seq + 1`, appending to `deliver`.
    fn drain_contiguous(&mut self, deliver: &mut Vec<NotificationEnvelope>) {
        while !self.buffer.is_empty() {
            let Some(seq) = self.buffer.keys().next().copied() else {
                break;
            };
            if seq != self.last_seq + 1 {
                break;
            }
            if let Some(envelope) = self.release_buffered(seq) {
                deliver.push(envelope);
            }
        }
    }

    /// Move one buffered event into the dedupe window and advance `last_seq`.
    fn release_buffered(&mut self, seq: u64) -> Option<NotificationEnvelope> {
        let envelope = self.buffer.remove(&seq)?;
        self.buffered_ids.remove(&envelope.event_id);
        self.window.insert(seq, envelope.event_id);
        self.last_seq = seq;
        Some(envelope)
    }

    /// Number of events retained in the dedupe window (test-only).
    #[cfg(test)]
    pub(crate) fn seen_len_for_test(&self) -> usize {
        self.window.len()
    }
}

#[cfg(test)]
mod tests {
    use rsia_protocol::{EventId, NotificationEnvelope, SessionId, Timestamp};
    use serde_json::json;

    use super::{Delivery, SeenWindow};

    fn session() -> SessionId {
        SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").unwrap()
    }

    fn envelope(seq: u64, event: EventId) -> NotificationEnvelope {
        NotificationEnvelope::session(
            "turn.started",
            "1.0",
            event,
            session(),
            seq,
            Timestamp::from_millis(1_793_232_000_000),
            json!({}),
        )
    }

    fn approval_envelope(seq: u64, event: EventId) -> NotificationEnvelope {
        NotificationEnvelope::session(
            "approval.requested",
            "1.0",
            event,
            session(),
            seq,
            Timestamp::from_millis(1_793_232_000_000),
            json!({}),
        )
    }

    #[test]
    fn an_approval_control_frame_is_delivered_without_touching_the_watermark() {
        let mut delivery = Delivery::new(session(), 3, 8);
        let id = EventId::new();
        let frame = delivery.offer(approval_envelope(5, id));
        assert_eq!(frame.deliver.len(), 1);
        assert!(!frame.need_attach);
        assert_eq!(delivery.last_seq(), 3);
        let again = delivery.offer(approval_envelope(5, id));
        assert_eq!(again.deliver.len(), 1, "control frames are not deduped");
        let next = delivery.offer(envelope(4, EventId::new()));
        assert_eq!(next.deliver.len(), 1);
        assert_eq!(delivery.last_seq(), 4);
    }

    #[test]
    fn a_duplicate_event_id_is_dropped_and_does_not_move_last_seq() {
        let mut delivery = Delivery::new(session(), 0, 8);
        let event = EventId::new();
        let first = delivery.offer(envelope(1, event));
        assert_eq!(first.deliver.len(), 1);
        let second = delivery.offer(envelope(1, event));
        assert!(second.deliver.is_empty());
        assert_eq!(delivery.last_seq(), 1);
    }

    #[test]
    fn the_dedupe_window_evicts_by_seq_and_stays_bounded() {
        let mut delivery = Delivery::new(session(), 0, 2);
        let oldest = EventId::new();
        delivery.offer(envelope(1, oldest));
        delivery.offer(envelope(2, EventId::new()));
        delivery.offer(envelope(3, EventId::new()));
        // seq 1 is no longer retained, so the duplicate is not recognised.
        let redelivered = delivery.offer(envelope(1, oldest));
        assert_eq!(redelivered.deliver.len(), 1);
        assert_eq!(delivery.seen_len_for_test(), 2);
    }

    #[test]
    fn a_gap_asks_for_reattach_and_a_replay_buffers_until_contiguous() {
        let mut delivery = Delivery::new(session(), 0, 8);
        delivery.begin_replay(3);
        let late = delivery.offer(envelope(3, EventId::new()));
        assert!(late.deliver.is_empty());
        assert!(!late.need_attach);
        let first = delivery.offer(envelope(1, EventId::new()));
        assert_eq!(
            first
                .deliver
                .iter()
                .map(|e| e.seq.unwrap())
                .collect::<Vec<_>>(),
            vec![1]
        );
        let second = delivery.offer(envelope(2, EventId::new()));
        assert_eq!(
            second
                .deliver
                .iter()
                .map(|e| e.seq.unwrap())
                .collect::<Vec<_>>(),
            vec![2, 3]
        );
        assert!(!delivery.is_replaying());
    }

    #[test]
    fn a_finished_replay_flushes_projected_frames_and_jumps_to_the_tail() {
        let mut delivery = Delivery::new(session(), 0, 8);
        delivery.begin_replay(u64::MAX);
        assert!(
            delivery
                .offer(envelope(2, EventId::new()))
                .deliver
                .is_empty()
        );
        assert!(
            delivery
                .offer(envelope(4, EventId::new()))
                .deliver
                .is_empty()
        );
        assert!(delivery.is_replaying());

        let flushed = delivery.finish_replay(4, 6);
        assert_eq!(
            flushed
                .iter()
                .map(|event| event.seq.unwrap())
                .collect::<Vec<_>>(),
            vec![2, 4],
            "a replay delivers what was projected, not every log seq"
        );
        // seq 5 and 6 carried no rebuildable notification, so the replay's
        // tail is 6 even though the last projected frame was 4.
        assert_eq!(delivery.last_seq(), 6);
        assert!(!delivery.is_replaying());
        let opened = delivery.offer(envelope(6, EventId::new()));
        assert_eq!(opened.deliver.len(), 1);
        assert!(
            !opened.need_attach,
            "the snapshot-tail opened frame is not a gap"
        );
    }

    #[test]
    fn a_finished_replay_with_no_projected_frames_jumps_to_the_tail() {
        let mut delivery = Delivery::new(session(), 0, 8);
        delivery.begin_replay(u64::MAX);
        assert!(delivery.finish_replay(0, 3).is_empty());
        assert_eq!(delivery.last_seq(), 3);
        assert!(!delivery.is_replaying());
    }

    #[test]
    fn an_older_seq_is_delivered_without_rewinding_the_watermark() {
        let mut delivery = Delivery::new(session(), 3, 8);
        let gap = delivery.offer(envelope(5, EventId::new()));
        assert!(gap.deliver.is_empty());
        assert!(gap.need_attach);
        let older = delivery.offer(envelope(2, EventId::new()));
        assert_eq!(older.deliver.len(), 1);
        assert_eq!(
            delivery.last_seq(),
            3,
            "a stale overlay is delivered but never rewinds the watermark"
        );
    }

    #[test]
    fn daemon_notifications_bypass_seq_handling_and_reset_clears_everything() {
        let mut delivery = Delivery::new(session(), 4, 2);
        let daemon = NotificationEnvelope::daemon(
            "daemon.warning",
            "1.0",
            EventId::new(),
            Timestamp::from_millis(1),
            json!({}),
        );
        assert_eq!(delivery.offer(daemon).deliver.len(), 1);
        delivery.reset();
        assert_eq!(delivery.last_seq(), 0);
        assert_eq!(delivery.seen_len_for_test(), 0);
    }

    #[test]
    fn reinserting_a_seq_releases_the_replaced_id() {
        let mut window = SeenWindow::new(8);
        let first = EventId::new();
        let second = EventId::new();
        window.insert(1, first);
        assert!(window.contains(&first));
        window.insert(1, second);
        assert!(!window.contains(&first), "replaced id must leave the set");
        assert!(window.contains(&second));
        assert_eq!(window.len(), 1);
    }

    #[test]
    fn a_buffered_gap_event_is_delivered_once_after_clear_and_replay() {
        // A live gap event is parked, never delivered, and therefore must not be
        // deduped away when the gap repair replays the same log event (same id).
        let mut delivery = Delivery::new(session(), 3, 8);
        let gap_id = EventId::new();
        let replayed = [EventId::new(), gap_id, EventId::new(), EventId::new()];

        let gap = delivery.offer(envelope(5, gap_id));
        assert!(gap.deliver.is_empty());
        assert!(gap.need_attach);
        assert_eq!(delivery.last_seq(), 3);

        delivery.clear_buffer();
        delivery.begin_replay(7);
        let mut delivered = Vec::new();
        for (seq, id) in (4..=7).zip(replayed) {
            let offer = delivery.offer(envelope(seq, id));
            assert_eq!(
                offer
                    .deliver
                    .iter()
                    .map(|e| e.seq.unwrap())
                    .collect::<Vec<_>>(),
                vec![seq],
                "seq {seq} must be delivered exactly once"
            );
            delivered.extend(offer.deliver.into_iter().map(|e| e.seq.unwrap()));
        }

        assert_eq!(delivered, vec![4, 5, 6, 7]);
        assert_eq!(delivery.last_seq(), 7);
        assert!(!delivery.is_replaying());
    }

    #[test]
    fn a_duplicate_copy_of_a_buffered_event_is_dropped() {
        let mut delivery = Delivery::new(session(), 0, 8);
        let id = EventId::new();
        assert!(delivery.offer(envelope(2, id)).need_attach);
        let duplicate = delivery.offer(envelope(2, id));
        assert!(duplicate.deliver.is_empty());
        assert!(!duplicate.need_attach);
        // The retained copy is delivered once the hole is filled.
        let first = delivery.offer(envelope(1, EventId::new()));
        assert_eq!(
            first
                .deliver
                .iter()
                .map(|e| e.seq.unwrap())
                .collect::<Vec<_>>(),
            vec![1, 2]
        );
    }
}

#[cfg(test)]
mod overlay_tests {
    use rsia_protocol::{EventId, NotificationEnvelope, SessionId, Timestamp};
    use serde_json::json;

    use super::Delivery;

    fn session() -> SessionId {
        SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").unwrap()
    }

    fn frame(method: &str, seq: u64) -> NotificationEnvelope {
        NotificationEnvelope::session(
            method,
            "1.0",
            EventId::new(),
            session(),
            seq,
            Timestamp::from_millis(1_793_232_000_000),
            json!({}),
        )
    }

    /// The live frames of a three-call batch. Every `tool.call` reuses the
    /// assistant message's seq and every `tool.result` reuses its tool
    /// message's seq, so the per-call overlays repeat a seq the watermark has
    /// already passed.
    #[test]
    fn a_multi_call_batch_delivers_every_overlay_without_a_gap() {
        let mut delivery = Delivery::new(session(), 12, 64);
        let frames = [
            ("message.created", 13),
            ("tool.call", 13),
            ("message.created", 14),
            ("tool.result", 14),
            ("tool.call", 13),
            ("message.created", 15),
            ("tool.result", 15),
            ("tool.call", 13),
            ("message.created", 16),
            ("tool.result", 16),
        ];
        let mut delivered = Vec::new();
        for (method, seq) in frames {
            let offer = delivery.offer(frame(method, seq));
            assert!(
                !offer.need_attach,
                "{method} at seq {seq} must not ask for a reattach"
            );
            delivered.extend(offer.deliver);
        }
        assert_eq!(delivered.len(), frames.len(), "every overlay is delivered");
        assert_eq!(
            delivered.iter().map(|e| e.seq.unwrap()).collect::<Vec<_>>(),
            vec![13, 13, 14, 14, 13, 15, 15, 13, 16, 16],
            "delivery order is arrival order"
        );
        assert_eq!(delivery.last_seq(), 16);
    }

    /// A user echo that follows a stale overlay must not be parked behind a
    /// gap; it is what the transcript shows as the submitted prompt.
    #[test]
    fn a_user_echo_after_a_stale_overlay_is_delivered_immediately() {
        let mut delivery = Delivery::new(session(), 3, 64);
        // A late overlay for an earlier event, e.g. a repeated tool.result.
        let stale = delivery.offer(frame("tool.result", 2));
        assert_eq!(stale.deliver.len(), 1);
        let echo = delivery.offer(frame("message.created", 4));
        assert_eq!(
            echo.deliver
                .iter()
                .map(|e| e.seq.unwrap())
                .collect::<Vec<_>>(),
            vec![4],
            "the user message must reach the projection"
        );
        assert!(!echo.need_attach);
        assert_eq!(delivery.last_seq(), 4);
    }
}
