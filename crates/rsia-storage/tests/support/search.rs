//! Builders for the session search tests: one fixture holding an index, a log
//! store, and the search surface over both.

use std::path::Path;
use std::sync::Arc;

use rsia_protocol::{
    AgentId, ContentBlock, Event, EventId, MessageId, MessageRole, MessageSource, SessionEvent,
    SessionId, SessionMessage, Timestamp,
};
use rsia_storage::index::SqliteIndex;
use rsia_storage::{EventIndex, JsonlEventStore, SqliteSessionSearch};

const BASE_MILLIS: i64 = 1_793_232_000_000;

/// An index, its log store, and the search surface over them, plus the agent
/// the tests search as.
pub struct SearchFixture {
    pub index: Arc<SqliteIndex>,
    pub store: Arc<JsonlEventStore>,
    pub search: SqliteSessionSearch,
    pub agent: AgentId,
    /// Owns the temp directory when a builder under this module created it;
    /// `None` when the caller owns the directory it opened.
    pub dir: Option<tempfile::TempDir>,
}

/// Open a fixture under `dir`. With `attach_index` the store indexes every
/// append; without it the index stays empty while the log fills, which is the
/// missing-index case search must repair.
pub fn open_search(dir: &Path, attach_index: bool) -> SearchFixture {
    let index = Arc::new(SqliteIndex::open(dir.join("rsia.db")).expect("open index"));
    let store = JsonlEventStore::open(dir.join("sessions"));
    let store = if attach_index {
        let hook: Arc<dyn EventIndex> = index.clone();
        store.with_index(hook)
    } else {
        store
    };
    let store = Arc::new(store);
    let search = SqliteSessionSearch::new(Arc::clone(&index), Arc::clone(&store));
    SearchFixture {
        index,
        store,
        search,
        agent: AgentId::parse("agent-a").expect("agent id"),
        dir: None,
    }
}

/// A store over the same sessions root as [`open_search`], with no index hook.
pub fn store_without_index(dir: &Path) -> JsonlEventStore {
    JsonlEventStore::open(dir.join("sessions"))
}

/// Insert one `sessions` row and return its id.
pub fn seed_session(
    fixture: &SearchFixture,
    agent: &str,
    origin: &str,
    status: &str,
    last_seq: u64,
    last_active_at: i64,
) -> SessionId {
    let session = SessionId::new();
    fixture.index.with_connection(|conn| {
        conn.execute(
            "INSERT INTO sessions \
             (id, agent_id, status, origin, last_seq, created_at, last_active_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            rusqlite::params![
                session.to_string(),
                agent,
                status,
                origin,
                last_seq as i64,
                last_active_at,
                last_active_at,
            ],
        )
        .expect("seed session row");
    });
    session
}

/// Set one session row's `last_seq`.
pub fn set_last_seq(index: &SqliteIndex, session: SessionId, last_seq: u64) {
    index.with_connection(|conn| {
        conn.execute(
            "UPDATE sessions SET last_seq = ?2 WHERE id = ?1",
            rusqlite::params![session.to_string(), last_seq as i64],
        )
        .expect("set last_seq");
    });
}

/// A message event under `session`, with `tag` as its source producer and
/// `body` as its text.
pub fn message(session: SessionId, seq: u64, tag: &str, body: impl Into<String>) -> Event {
    message_event(session, seq, tag, body).0
}

/// A message event and its id, so a test can reference the event from a cut.
pub fn message_event(
    session: SessionId,
    seq: u64,
    tag: &str,
    body: impl Into<String>,
) -> (Event, MessageId) {
    let created_at = Timestamp::from_millis(BASE_MILLIS + seq as i64);
    let message = SessionMessage::new(
        MessageId::new(),
        MessageRole::User,
        vec![ContentBlock::Text { text: body.into() }],
        MessageSource {
            producer: tag.into(),
            form: None,
        },
        None,
        false,
        created_at,
    )
    .expect("message");
    let id = message.id;
    (
        event(session, seq, SessionEvent::Message(message), created_at),
        id,
    )
}

/// A reset event under `session`.
pub fn reset_event(session: SessionId, seq: u64) -> Event {
    let created_at = Timestamp::from_millis(BASE_MILLIS + seq as i64);
    event(
        session,
        seq,
        SessionEvent::Reset {
            reason: "test".into(),
        },
        created_at,
    )
}

/// A branch event under `session` inheriting through `inherited`.
pub fn branch_event(session: SessionId, seq: u64, inherited: EventId) -> Event {
    let created_at = Timestamp::from_millis(BASE_MILLIS + seq as i64);
    event(
        session,
        seq,
        SessionEvent::Branch {
            parent_session_id: session,
            fork_event_id: Some(inherited),
            inherited_cut: Some(inherited),
        },
        created_at,
    )
}

/// A compaction event under `session` keeping `first_kept` and shadowing
/// `shadowed`.
pub fn compaction_event(
    session: SessionId,
    seq: u64,
    first_kept: EventId,
    shadowed: Vec<EventId>,
    summary: &str,
) -> Event {
    let created_at = Timestamp::from_millis(BASE_MILLIS + seq as i64);
    event(
        session,
        seq,
        SessionEvent::Compaction {
            summary: summary.into(),
            shadowed_event_ids: shadowed,
            first_kept_event_id: Some(first_kept),
            tokens_before: 0,
            tokens_after: 0,
        },
        created_at,
    )
}

fn event(session: SessionId, seq: u64, event: SessionEvent, created_at: Timestamp) -> Event {
    Event::new(EventId::new(), session, seq, event, None, None, created_at).expect("event")
}

impl SearchFixture {
    /// Append one event to the log, indexing it when the store has the hook.
    pub fn append(&self, event: Event) {
        self.store.append(event).expect("append event");
    }
}

/// The message ids of [`cascaded_fixture`], in log order.
pub struct CascadedIds {
    pub m1: MessageId,
    pub m2: MessageId,
    pub m3: MessageId,
    pub m4: MessageId,
    pub m5: MessageId,
    pub m6: MessageId,
}

/// A log whose two cuts cascade: a reset drops m1, a branch moves the cut to
/// m3, and a compaction moves it to m5.
///
/// The compaction's `shadowed_event_ids` is `[m3, m4]`, exactly what
/// `rsia_core::surface::project` expects: the branch already hid everything
/// before m3, so the compaction's own interval `[m3, m5)` holds m3 and m4.
/// m3 is therefore shadowed by the compaction, not current.
pub fn cascaded_fixture() -> (SearchFixture, SessionId, CascadedIds) {
    let dir = tempfile::tempdir().expect("temp dir");
    let mut fixture = open_search(dir.path(), true);
    let session = seed_session(&fixture, "agent-a", "cli", "active", 9, 10);
    let (m1, m1_id) = message_event(session, 1, "needle", "needle reset");
    let reset = reset_event(session, 2);
    let (m2, m2_id) = message_event(session, 3, "needle", "needle branch");
    let (m3, m3_id) = message_event(session, 4, "needle", "needle branch compacted");
    let branch = branch_event(session, 5, m3.id);
    let (m4, m4_id) = message_event(session, 6, "needle", "needle compaction shadowed");
    let (m5, m5_id) = message_event(session, 7, "needle", "needle compaction kept");
    let compaction = compaction_event(session, 8, m5.id, vec![m3.id, m4.id], "compaction summary");
    let (m6, m6_id) = message_event(session, 9, "needle", "needle current");
    for event in [m1, reset, m2, m3, branch, m4, m5, compaction, m6] {
        fixture.append(event);
    }
    fixture.dir = Some(dir);
    let ids = CascadedIds {
        m1: m1_id,
        m2: m2_id,
        m3: m3_id,
        m4: m4_id,
        m5: m5_id,
        m6: m6_id,
    };
    (fixture, session, ids)
}
