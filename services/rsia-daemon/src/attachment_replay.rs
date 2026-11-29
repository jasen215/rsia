//! Bounded replay for `session.attach` (feature 69).
//!
//! A replay walks the session log from the client's `from_seq` to the tail,
//! projecting each rebuildable event onto its notification. Work is grouped
//! into pages of at most [`REPLAY_PAGE_EVENTS`] events and
//! [`REPLAY_PAGE_BYTES`] encoded bytes so a large log never allocates or sends
//! one unbounded batch.
//!
//! The read is a blocking [`EventStore::read_from`] call inside this async
//! function; a page boundary yields so a live broadcast to another attachment
//! can run between reads.

use rsia_core::EventStore;
use rsia_core::StorageError;
use rsia_protocol::{
    MAX_FRAME_BYTES, Notification, NotificationEnvelope, Outgoing, ProtocolVersion, SessionId,
    encode_frame,
};

use crate::announce::replay_notification;
use crate::attachment_hub::CloseReason;

/// The most events one replay read asks for.
pub const REPLAY_PAGE_EVENTS: usize = 256;

/// The most encoded bytes one replay page carries, unless one event is larger.
pub const REPLAY_PAGE_BYTES: usize = 512 * 1024;

/// What happened to one frame offered to the replay sink.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplaySend {
    /// The frame was queued.
    Sent,
    /// The queue is full; the client fell behind.
    Full,
    /// The queue is gone; the client detached.
    Closed,
}

/// How one replay ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayStatus {
    /// The replay reached the log tail.
    Complete,
    /// The replay stopped on a closed attachment.
    Closed(CloseReason),
    /// The client's queue is gone.
    Detached,
}

/// One page of frames actually sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayPage {
    /// Frames in the page.
    pub events: usize,
    /// Encoded content bytes in the page, excluding each frame's newline.
    pub bytes: usize,
    /// The last `seq` sent in the page.
    pub last_seq: u64,
}

/// The outcome of one replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayReport {
    /// Every fully accepted page, in order.
    pub pages: Vec<ReplayPage>,
    /// The highest `seq` the client actually received.
    pub replayed_through: u64,
    /// The highest `seq` the log read, including unrebuildable events.
    pub snapshot_tail: u64,
    /// Why the replay stopped.
    pub status: ReplayStatus,
}

/// Replay `session` from `from_seq` to the tail through `send`.
///
/// Each notification is offered to `send`; a rejected frame ends the replay
/// with the matching status rather than failing the attach.
///
/// # Errors
///
/// Returns the store's error when a page cannot be read, and a serialization
/// error when a notification cannot be encoded for its size check.
pub async fn replay(
    events: &dyn EventStore,
    session: SessionId,
    from_seq: u64,
    version: ProtocolVersion,
    mut send: impl FnMut(Notification) -> ReplaySend + Send,
) -> Result<ReplayReport, StorageError> {
    let mut from = from_seq;
    let mut snapshot_tail = from_seq.saturating_sub(1);
    let mut replayed_through = 0;
    let mut pages = Vec::new();
    loop {
        let page = events.read_from(session, from, REPLAY_PAGE_EVENTS)?;
        if page.is_empty() {
            break;
        }
        let mut batch = Vec::new();
        let mut batch_bytes = 0usize;
        for event in &page {
            snapshot_tail = event.seq;
            let Some(envelope) = replay_notification(event, version) else {
                continue;
            };
            let notification = envelope.to_notification();
            let encoded =
                encode_frame(&Outgoing::Notification(notification.clone())).map_err(|error| {
                    StorageError::Serialization {
                        detail: error.to_string(),
                    }
                })?;
            let bytes = encoded.len().saturating_sub(1);
            if bytes > MAX_FRAME_BYTES {
                return Ok(ReplayReport {
                    pages,
                    replayed_through,
                    snapshot_tail,
                    status: ReplayStatus::Closed(CloseReason::Oversize),
                });
            }
            if !batch.is_empty()
                && batch_bytes + bytes > REPLAY_PAGE_BYTES
                && let Some(status) = flush(
                    &mut batch,
                    &mut batch_bytes,
                    &mut send,
                    &mut replayed_through,
                    &mut pages,
                )
            {
                return Ok(ReplayReport {
                    pages,
                    replayed_through,
                    snapshot_tail,
                    status,
                });
            }
            batch_bytes += bytes;
            batch.push((envelope, notification, bytes));
        }
        if let Some(status) = flush(
            &mut batch,
            &mut batch_bytes,
            &mut send,
            &mut replayed_through,
            &mut pages,
        ) {
            return Ok(ReplayReport {
                pages,
                replayed_through,
                snapshot_tail,
                status,
            });
        }
        from = snapshot_tail.saturating_add(1);
        tokio::task::yield_now().await;
    }
    Ok(ReplayReport {
        pages,
        replayed_through,
        snapshot_tail,
        status: ReplayStatus::Complete,
    })
}

/// Send one page, recording it when every frame was accepted.
fn flush(
    batch: &mut Vec<(NotificationEnvelope, Notification, usize)>,
    batch_bytes: &mut usize,
    send: &mut impl FnMut(Notification) -> ReplaySend,
    replayed_through: &mut u64,
    pages: &mut Vec<ReplayPage>,
) -> Option<ReplayStatus> {
    if batch.is_empty() {
        return None;
    }
    let mut last_seq = *replayed_through;
    for (envelope, notification, _) in batch.iter() {
        match send(notification.clone()) {
            ReplaySend::Sent => {
                if let Some(seq) = envelope.seq {
                    *replayed_through = seq;
                    last_seq = seq;
                }
            }
            ReplaySend::Full => return Some(ReplayStatus::Closed(CloseReason::Slow)),
            ReplaySend::Closed => return Some(ReplayStatus::Detached),
        }
    }
    pages.push(ReplayPage {
        events: batch.len(),
        bytes: *batch_bytes,
        last_seq,
    });
    batch.clear();
    *batch_bytes = 0;
    None
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::{Condvar, Mutex};
    use std::time::Duration;

    use rsia_core::EventStore;
    use rsia_core::StorageError;
    use rsia_core::turn::SystemClock;
    use rsia_protocol::{
        ApprovalId, ApprovalStatus, ContentBlock, Event, EventId, MAX_FRAME_BYTES, MessageId,
        MessageRole, MessageSource, NotificationEnvelope, Outgoing, ProtocolVersion, SessionEvent,
        SessionId, SessionMessage, Timestamp, TurnId, encode_frame,
    };
    use serde_json::json;

    use super::{REPLAY_PAGE_BYTES, REPLAY_PAGE_EVENTS, ReplaySend, ReplayStatus, replay};
    use crate::announce::replay_notification;
    use crate::attachment_hub::{AttachmentHub, CloseReason};

    const SESSION: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1B";

    fn session() -> SessionId {
        SessionId::parse(SESSION).unwrap()
    }

    fn version() -> ProtocolVersion {
        ProtocolVersion { major: 1, minor: 0 }
    }

    fn event(seq: u64, event: SessionEvent) -> Event {
        event_on(session(), seq, event)
    }

    fn event_on(session: SessionId, seq: u64, event: SessionEvent) -> Event {
        Event {
            id: EventId::new(),
            session_id: session,
            seq,
            event,
            causation_id: None,
            correlation_id: None,
            turn_context_id: None,
            created_at: Timestamp::from_millis(i64::try_from(seq).unwrap()),
        }
    }

    fn turn_start(seq: u64) -> Event {
        event(
            seq,
            SessionEvent::TurnStart {
                turn_id: TurnId::new(),
                input_message_id: MessageId::new(),
            },
        )
    }

    fn message(seq: u64, filler: usize) -> Event {
        let message = SessionMessage::new(
            MessageId::new(),
            MessageRole::User,
            vec![ContentBlock::Text {
                text: "x".repeat(filler),
            }],
            MessageSource {
                producer: "client".into(),
                form: None,
            },
            None,
            false,
            Timestamp::from_millis(i64::try_from(seq).unwrap()),
        )
        .expect("a valid test message");
        event(seq, SessionEvent::Message(message))
    }

    fn content_len(event: &Event) -> usize {
        let envelope = replay_notification(event, version()).expect("a rebuildable event");
        encode_frame(&Outgoing::Notification(envelope.to_notification()))
            .unwrap()
            .len()
            - 1
    }

    /// One message event whose encoded notification content is `target` bytes.
    fn message_of_content_len(seq: u64, target: usize) -> Event {
        let mut filler = target;
        loop {
            let event = message(seq, filler);
            let current = content_len(&event);
            match current.cmp(&target) {
                std::cmp::Ordering::Equal => return event,
                std::cmp::Ordering::Less => filler += target - current,
                std::cmp::Ordering::Greater => filler -= current - target,
            }
        }
    }

    #[derive(Default)]
    struct MemoryStore {
        sessions: Mutex<std::collections::BTreeMap<SessionId, Vec<Event>>>,
    }

    impl MemoryStore {
        fn new(events: Vec<Event>) -> Self {
            let mut sessions = std::collections::BTreeMap::new();
            for event in events {
                sessions
                    .entry(event.session_id)
                    .or_insert_with(Vec::new)
                    .push(event);
            }
            Self {
                sessions: Mutex::new(sessions),
            }
        }
    }

    impl EventStore for MemoryStore {
        fn append(&self, _event: Event) -> Result<u64, StorageError> {
            Err(StorageError::Serialization {
                detail: "read-only test store".into(),
            })
        }

        fn read_from(
            &self,
            session: SessionId,
            seq: u64,
            limit: usize,
        ) -> Result<Vec<Event>, StorageError> {
            let sessions = self.sessions.lock().unwrap();
            Ok(sessions
                .get(&session)
                .map(|events| {
                    events
                        .iter()
                        .filter(|event| event.seq >= seq)
                        .take(limit)
                        .cloned()
                        .collect()
                })
                .unwrap_or_default())
        }
    }

    struct BlockingStore {
        inner: MemoryStore,
        released: Mutex<bool>,
        changed: Condvar,
    }

    impl BlockingStore {
        fn new(events: Vec<Event>) -> Self {
            Self {
                inner: MemoryStore::new(events),
                released: Mutex::new(false),
                changed: Condvar::new(),
            }
        }

        fn release(&self) {
            *self.released.lock().unwrap() = true;
            self.changed.notify_all();
        }
    }

    impl EventStore for BlockingStore {
        fn append(&self, event: Event) -> Result<u64, StorageError> {
            self.inner.append(event)
        }

        fn read_from(
            &self,
            session: SessionId,
            seq: u64,
            limit: usize,
        ) -> Result<Vec<Event>, StorageError> {
            let mut released = self.released.lock().unwrap();
            while !*released {
                released = self.changed.wait(released).unwrap();
            }
            self.inner.read_from(session, seq, limit)
        }
    }

    async fn report_for(events: Vec<Event>) -> super::ReplayReport {
        let store = MemoryStore::new(events);
        replay(&store, session(), 1, version(), |_| ReplaySend::Sent)
            .await
            .expect("the in-memory read succeeds")
    }

    #[tokio::test]
    async fn ten_thousand_events_are_sent_in_pages_of_at_most_256() {
        let events = (1..=10_000).map(turn_start).collect();
        let mut sent = 0usize;
        let store = MemoryStore::new(events);
        let report = replay(&store, session(), 1, version(), |_| {
            sent += 1;
            ReplaySend::Sent
        })
        .await
        .unwrap();

        assert_eq!(report.status, ReplayStatus::Complete);
        assert_eq!(report.pages.len(), 40);
        assert!(
            report
                .pages
                .iter()
                .all(|page| page.events <= REPLAY_PAGE_EVENTS)
        );
        assert_eq!(sent, 10_000);
    }

    #[tokio::test]
    async fn a_page_never_exceeds_512_kib_unless_a_single_event_is_larger() {
        let events = (1..=600).map(|seq| message(seq, 1_000)).collect();
        let report = report_for(events).await;
        for page in &report.pages {
            assert!(
                page.bytes <= REPLAY_PAGE_BYTES || page.events == 1,
                "page {} bytes across {} events",
                page.bytes,
                page.events
            );
        }
    }

    #[tokio::test]
    async fn an_oversize_event_closes_without_sending_the_frame() {
        let mut sent = 0usize;
        let store = MemoryStore::new(vec![message(1, 1_100_000)]);
        let report = replay(&store, session(), 1, version(), |_| {
            sent += 1;
            ReplaySend::Sent
        })
        .await
        .unwrap();

        assert_eq!(report.status, ReplayStatus::Closed(CloseReason::Oversize));
        assert_eq!(sent, 0);
    }

    #[tokio::test]
    async fn a_single_event_between_512_kib_and_1_mib_is_sent_alone() {
        let report = report_for(vec![message(1, 600 * 1024)]).await;
        assert_eq!(report.status, ReplayStatus::Complete);
        assert_eq!(report.pages.len(), 1);
        assert_eq!(report.pages[0].events, 1);
        assert!(report.pages[0].bytes > REPLAY_PAGE_BYTES);
    }

    #[tokio::test]
    async fn a_full_sink_returns_slow_and_a_closed_sink_returns_detached() {
        let full = MemoryStore::new(vec![turn_start(1)]);
        let report = replay(&full, session(), 1, version(), |_| ReplaySend::Full)
            .await
            .unwrap();
        assert_eq!(report.status, ReplayStatus::Closed(CloseReason::Slow));
        assert_eq!(report.replayed_through, 0);

        let closed = MemoryStore::new(vec![turn_start(1)]);
        let report = replay(&closed, session(), 1, version(), |_| ReplaySend::Closed)
            .await
            .unwrap();
        assert_eq!(report.status, ReplayStatus::Detached);
        assert_eq!(report.replayed_through, 0);
    }

    #[tokio::test]
    async fn skipped_events_advance_the_snapshot_tail_but_not_replayed_through() {
        let events = vec![
            turn_start(1),
            event(
                2,
                SessionEvent::approval(ApprovalId::new(), ApprovalStatus::Pending),
            ),
        ];
        let report = report_for(events).await;
        assert_eq!(report.status, ReplayStatus::Complete);
        assert_eq!(report.snapshot_tail, 2);
        assert_eq!(report.replayed_through, 1);
        assert_eq!(report.pages.len(), 1);
        assert_eq!(report.pages[0].last_seq, 1);
    }

    #[tokio::test]
    async fn a_frame_exactly_at_the_limit_is_delivered() {
        let event = message_of_content_len(1, MAX_FRAME_BYTES);
        assert_eq!(content_len(&event), MAX_FRAME_BYTES);
        let mut sent = 0usize;
        let store = MemoryStore::new(vec![event]);
        let report = replay(&store, session(), 1, version(), |_| {
            sent += 1;
            ReplaySend::Sent
        })
        .await
        .unwrap();
        assert_eq!(report.status, ReplayStatus::Complete);
        assert_eq!(sent, 1);
    }

    #[tokio::test]
    async fn a_frame_one_byte_over_the_limit_closes_without_sending() {
        let event = message_of_content_len(1, MAX_FRAME_BYTES + 1);
        assert_eq!(content_len(&event), MAX_FRAME_BYTES + 1);
        let mut sent = 0usize;
        let store = MemoryStore::new(vec![event]);
        let report = replay(&store, session(), 1, version(), |_| {
            sent += 1;
            ReplaySend::Sent
        })
        .await
        .unwrap();
        assert_eq!(report.status, ReplayStatus::Closed(CloseReason::Oversize));
        assert_eq!(sent, 0);
    }

    #[tokio::test]
    async fn a_partial_page_reports_only_the_delivered_seq() {
        let mut calls = 0usize;
        let store = MemoryStore::new(vec![turn_start(1), turn_start(2), turn_start(3)]);
        let report = replay(&store, session(), 1, version(), |_| {
            calls += 1;
            if calls == 3 {
                ReplaySend::Full
            } else {
                ReplaySend::Sent
            }
        })
        .await
        .unwrap();
        assert_eq!(report.status, ReplayStatus::Closed(CloseReason::Slow));
        assert_eq!(report.replayed_through, 2);
        assert!(report.pages.is_empty(), "a partial page is not recorded");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_blocked_log_read_does_not_block_live_publish_to_another_attachment() {
        let fixture = HubFixture::new();
        let other_session = SessionId::new();
        let (queue, mut inbound) = crate::connection::NotificationQueue::channel();
        let attachment = fixture.hub.attach(
            other_session,
            2,
            rsia_protocol::ClientId::new(),
            1,
            queue,
            None,
        );
        fixture.hub.finish_replay(attachment.id, 0);

        let store = Arc::new(BlockingStore::new(vec![turn_start(1)]));
        let replayed = tokio::spawn({
            let store = Arc::clone(&store);
            async move {
                replay(store.as_ref(), session(), 1, version(), |_| {
                    ReplaySend::Sent
                })
                .await
                .unwrap()
            }
        });

        tokio::time::sleep(Duration::from_millis(50)).await;
        let envelope = NotificationEnvelope::session(
            "turn.started",
            version().to_string(),
            EventId::new(),
            other_session,
            1,
            Timestamp::from_millis(1),
            json!({ "turn_id": TurnId::new() }),
        );
        fixture.hub.broadcast(other_session, envelope);
        let frame = tokio::time::timeout(Duration::from_secs(1), inbound.recv())
            .await
            .expect("live delivery is not blocked by the replay read")
            .expect("the queue stays open");
        assert_eq!(frame.method, "turn.started");

        store.release();
        let report = replayed.await.unwrap();
        assert_eq!(report.status, ReplayStatus::Complete);
    }

    struct HubFixture {
        _logs: tempfile::TempDir,
        hub: Arc<AttachmentHub>,
    }

    impl HubFixture {
        fn new() -> Self {
            let logs = tempfile::tempdir().unwrap();
            let log = Arc::new(crate::log::DaemonLog::open(logs.path()).unwrap());
            Self {
                _logs: logs,
                hub: Arc::new(AttachmentHub::new(version(), Arc::new(SystemClock), log)),
            }
        }
    }
}
