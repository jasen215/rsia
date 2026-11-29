//! The p56 write store and the p57 projection subset (specs 56 and 57).
//!
//! The event log stays the source of truth and compaction injects the active
//! items. There is no Todo cache file: the projection is recomputed from
//! events (spec 57 rule 4). The daemon's `TodoWriteStore` reads the same
//! projection before a replacement. [`project_todos`] is pure;
//! [`decide_follow_up`] is the one stateful piece, and [`TodoFollowUpState`]
//! holds its memory-only cycle state (spec 57 rules 9-13).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use rsia_protocol::{Event, SessionEvent, TurnEndReason};

pub use rsia_protocol::TODO_UPDATED_KIND;

/// The prefix only the kernel uses for its synthetic producers.
pub const KERNEL_PRODUCER_PREFIX: &str = "kernel:";

/// Whether `producer` names a kernel-authored message.
#[must_use]
pub fn is_kernel_producer(producer: &str) -> bool {
    producer.starts_with(KERNEL_PRODUCER_PREFIX)
}

/// Whether `producer` names the synthetic todo follow-up.
#[must_use]
pub fn is_todo_follow_up_producer(producer: &str) -> bool {
    producer == TODO_FOLLOW_UP_PRODUCER
}

/// One todo item's state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TodoStatus {
    Pending,
    InProgress,
    Completed,
    Cancelled,
}

impl TodoStatus {
    /// The frozen wire spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            TodoStatus::Pending => "pending",
            TodoStatus::InProgress => "in_progress",
            TodoStatus::Completed => "completed",
            TodoStatus::Cancelled => "cancelled",
        }
    }
}

/// One item in the projected list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TodoItem {
    pub content: String,
    pub status: TodoStatus,
}

/// The projected todo list, derived only from events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TodoList {
    pub version: u64,
    pub items: Vec<TodoItem>,
    pub fingerprint: String,
}

/// The payload of one `todo.updated` event. It replaces the whole list.
#[derive(Deserialize)]
struct TodoUpdate {
    version: u64,
    todos: Vec<TodoItem>,
}

/// Project the authoritative todo list from the event log.
///
/// The input must come from one session. Events carrying another
/// `session_id` are skipped with a warning, so a caller that accidentally
/// passes a merged stream can never make two sessions' lists overwrite each
/// other (spec 57 §3 rule 1, AC-18).
///
/// Updates apply in `seq` order and replace the list wholesale. A `Rewind`
/// discards the updates between its target and the rewind itself; updates
/// appended after the rewind apply to the new branch (spec 57 §3 rule 2); a
/// rewind whose target is not in the log leaves the current list unchanged and
/// is skipped. An
/// undecodable update is skipped and the previous list survives. Both skips
/// emit a warning (spec 57 §5).
pub fn project_todos(events: &[Event]) -> TodoList {
    let Some(session) = events
        .iter()
        .min_by_key(|event| event.seq)
        .map(|event| event.session_id)
    else {
        return TodoList {
            version: 0,
            items: Vec::new(),
            fingerprint: todo_fingerprint(&[]),
        };
    };
    let foreign = events
        .iter()
        .filter(|event| event.session_id != session)
        .count();
    if foreign > 0 {
        tracing::warn!(
            %session,
            foreign,
            "ignoring todo events from other sessions"
        );
    }
    let mut ordered: Vec<&Event> = events
        .iter()
        .filter(|event| event.session_id == session)
        .collect();
    ordered.sort_by_key(|event| event.seq);

    let state = replay(&ordered);
    let fingerprint = todo_fingerprint(&state.items);

    TodoList {
        version: state.version,
        items: state.items,
        fingerprint,
    }
}

/// Keep only the items compaction may inject: `pending` and `in_progress`,
/// in list order.
pub fn active_only(list: &TodoList) -> Vec<TodoItem> {
    list.items
        .iter()
        .filter(|item| matches!(item.status, TodoStatus::Pending | TodoStatus::InProgress))
        .cloned()
        .collect()
}

/// SHA-256 over the normalized list, one `content NUL status LF` line per
/// item, in list order. Item identity is the unique content, so the
/// fingerprint does not include a separate id.
pub fn todo_fingerprint(items: &[TodoItem]) -> String {
    let mut hasher = Sha256::new();
    for item in items {
        hasher.update(item.content.as_bytes());
        hasher.update([0]);
        hasher.update(item.status.as_str().as_bytes());
        hasher.update(b"\n");
    }
    format!("{:x}", hasher.finalize())
}

/// The durable producer of a synthetic follow-up message. Consumers such as
/// UI projections and user-message counters exclude this producer by value,
/// never by matching the text (spec 57 rule 13).
pub const TODO_FOLLOW_UP_PRODUCER: &str = "kernel:todo";

/// The maximum number of follow-up pokes in one user-Turn cycle.
pub const TODO_FOLLOW_UP_LIMIT: u8 = 3;

/// SHA-256 over the active items, using the same `content NUL status LF`
/// encoding as [`todo_fingerprint`]. Completed and cancelled items do not
/// participate (spec 57 rule 3).
#[must_use]
pub fn active_fingerprint(list: &TodoList) -> String {
    todo_fingerprint(&active_only(list))
}

/// The memory-only stale-reminder state for one Session.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TodoFollowUpState {
    last_key: Option<String>,
    pokes: u8,
}

impl TodoFollowUpState {
    /// Forget the last key and the poke count.
    pub fn clear(&mut self) {
        self.last_key = None;
        self.pokes = 0;
    }

    /// Whether this state carries no cycle and no dedupe key.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.last_key.is_none() && self.pokes == 0
    }
}

/// What one completed Turn should do about the active todo list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TodoFollowUp {
    /// Send this message and start a new Turn.
    Poke { message: String },
    /// Do not send; the caller logs one notice per `Stop`.
    Stop { notice: String },
    /// Nothing to do.
    None,
}

/// Decide one follow-up after a Turn.
///
/// A user Turn clears the cycle before the decision. Any non-`Completed`
/// outcome or an empty active list clears it and returns `None`. The same
/// `active_fingerprint` never pokes twice; the fourth distinct key returns
/// `Stop` without incrementing (spec 57 rules 9-12).
#[must_use]
pub fn decide_follow_up(
    state: &mut TodoFollowUpState,
    list: &TodoList,
    outcome: TurnEndReason,
    input_is_user: bool,
) -> TodoFollowUp {
    if input_is_user {
        state.clear();
    }
    if outcome != TurnEndReason::Completed {
        state.clear();
        return TodoFollowUp::None;
    }
    let active = active_only(list);
    if active.is_empty() {
        state.clear();
        return TodoFollowUp::None;
    }
    let key = todo_fingerprint(&active);
    if state.last_key.as_deref() == Some(key.as_str()) {
        return TodoFollowUp::None;
    }
    if state.pokes >= TODO_FOLLOW_UP_LIMIT {
        return TodoFollowUp::Stop {
            notice: format!("todo.follow_up_limit pokes={TODO_FOLLOW_UP_LIMIT}"),
        };
    }
    state.pokes = state.pokes.saturating_add(1);
    state.last_key = Some(key);
    TodoFollowUp::Poke {
        message: format!(
            "[auto] You have {} incomplete todos. Continue working, or update the todo tool.",
            active.len()
        ),
    }
}

/// The running projection.
#[derive(Clone, Default)]
struct State {
    version: u64,
    items: Vec<TodoItem>,
}

/// Apply events already ordered by `seq`.
///
/// Rewinds are absolute jumps, so one forward pass suffices: every applied
/// update leaves a checkpoint keyed by its `seq`, and a rewind restores the
/// latest checkpoint at or before its target. Replaying the prefix per rewind
/// is exponential when a log rewinds to the event just written, so it is
/// forbidden (spec 57 §3 rule 2).
fn replay(events: &[&Event]) -> State {
    let mut state = State::default();
    let mut seq_of: std::collections::HashMap<rsia_protocol::EventId, u64> =
        std::collections::HashMap::new();
    let mut checkpoints: Vec<(u64, State)> = Vec::new();

    for event in events {
        match &event.event {
            SessionEvent::Custom { kind, payload, .. } if kind == TODO_UPDATED_KIND => {
                match decode_update(payload) {
                    Some(update) => {
                        state.version = update.version;
                        state.items = update.todos;
                        checkpoints.push((event.seq, state.clone()));
                    }
                    None => {
                        tracing::warn!(seq = event.seq, "skipping undecodable todo.updated event");
                    }
                }
            }
            SessionEvent::Rewind { to_event_id } => {
                if let Some(target_seq) = seq_of.get(to_event_id) {
                    // Checkpoints are pushed in `seq` order, so the partition
                    // point is the first one after the target.
                    let count = checkpoints.partition_point(|(seq, _)| seq <= target_seq);
                    state = match count.checked_sub(1).and_then(|i| checkpoints.get(i)) {
                        Some((_, checkpoint)) => checkpoint.clone(),
                        None => State::default(),
                    };
                } else {
                    tracing::warn!(
                        seq = event.seq,
                        target = %to_event_id,
                        "rewind target not found; ignoring rewind"
                    );
                }
            }
            _ => {}
        }
        seq_of.insert(event.id, event.seq);
    }

    state
}

fn decode_update(payload: &serde_json::Value) -> Option<TodoUpdate> {
    serde_json::from_value(payload.clone()).ok()
}
