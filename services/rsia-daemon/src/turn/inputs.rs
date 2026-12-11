//! Session-scoped queue of user input that arrived while a turn was open
//! (spec 145).
//!
//! The queue is the daemon's memory of "the user typed this while the model
//! was busy". A running turn drains it at its two safe boundaries through
//! [`TurnInputQueue`], and the next turn folds whatever is left into its first
//! round. An empty queue is also the goal-admission predicate (spec 145 §3.5):
//! a goal turn may not start while queued user input is waiting.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex};

use rsia_protocol::{MessageId, SessionId, SessionMessage, TurnId};
use rsia_runtime::{MAX_INPUT_INJECTIONS_PER_TURN, TurnInputs};

use crate::sync::lock;

/// The most inputs one session may park in its queue (spec 145 §3.6).
///
/// Derived from the per-turn injection cap so the queue and the runtime cannot
/// drift into two different notions of "full".
pub const PENDING_INPUT_CAPACITY: usize = MAX_INPUT_INJECTIONS_PER_TURN as usize;

/// One queued input and the turn it was submitted against.
#[derive(Debug, Clone, PartialEq)]
pub struct QueuedInput {
    /// The user message waiting to be injected.
    pub message: SessionMessage,
    /// The turn the message was submitted against, for `queued` receipts and
    /// diagnostics.
    pub turn_id: TurnId,
    /// Whether the submitting request came from the local operator.
    ///
    /// A queued steer re-opens the session as its own turn
    /// ([`continue_from_queue`]). That turn has no wire request to read
    /// `local_operator` from, so the origin must ride with the message. A
    /// cron, channel, or group steer submits with this `false`, so carrying it
    /// can never promote a non-local turn.
    ///
    /// [`continue_from_queue`]: crate::turn::handler::continue_from_queue
    pub local_operator: bool,
}

/// The queue refused an input because it is at [`PENDING_INPUT_CAPACITY`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueFull {
    /// The depth at which the queue refused, always [`PENDING_INPUT_CAPACITY`]
    /// while the capacity is honoured.
    pub depth: usize,
}

impl fmt::Display for QueueFull {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "input queue is full at depth {}", self.depth)
    }
}

impl std::error::Error for QueueFull {}

/// Per-session FIFO queues of parked user input.
///
/// The whole map is behind one mutex: queue operations are short, and keeping
/// the map and its deques under one lock makes removal, draining, and the
/// capacity check atomic with respect to each other.
#[derive(Debug, Default)]
pub struct SessionInputQueue {
    queues: Mutex<HashMap<SessionId, VecDeque<QueuedInput>>>,
}

impl SessionInputQueue {
    /// An empty queue set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Append `message` to `session`'s queue.
    ///
    /// Returns the new depth on success. Refuses with [`QueueFull`] once the
    /// queue already holds [`PENDING_INPUT_CAPACITY`] inputs; a refused input
    /// leaves the queue untouched.
    ///
    /// # Errors
    ///
    /// Returns [`QueueFull`] when the session's queue is at capacity.
    pub fn enqueue(
        &self,
        session: SessionId,
        message: SessionMessage,
        turn_id: TurnId,
        local_operator: bool,
    ) -> Result<u32, QueueFull> {
        let mut queues = lock(&self.queues);
        let queue = queues.entry(session).or_default();
        if queue.len() >= PENDING_INPUT_CAPACITY {
            return Err(QueueFull { depth: queue.len() });
        }
        queue.push_back(QueuedInput {
            message,
            turn_id,
            local_operator,
        });
        Ok(u32::try_from(queue.len()).unwrap_or(u32::MAX))
    }

    /// Remove and return every input queued for `session`, in submission order.
    pub fn drain_all(&self, session: SessionId) -> Vec<QueuedInput> {
        let mut queues = lock(&self.queues);
        queues
            .remove(&session)
            .map_or_else(Vec::new, |queue| queue.into_iter().collect())
    }

    /// Remove and return the oldest input for `session`.
    pub fn pop_front(&self, session: SessionId) -> Option<QueuedInput> {
        let mut queues = lock(&self.queues);
        let queue = queues.get_mut(&session)?;
        let input = queue.pop_front();
        if queue.is_empty() {
            queues.remove(&session);
        }
        input
    }

    /// Put `input` at the front of `session`'s queue.
    ///
    /// Used to return a popped input when its injection is abandoned. It may
    /// push the queue past [`PENDING_INPUT_CAPACITY`]: the input was already
    /// admitted, so refusing it here would drop user text. New steers are
    /// refused while the queue is over capacity and the next fold drains it in
    /// submission order.
    pub fn push_front(&self, session: SessionId, input: QueuedInput) {
        let mut queues = lock(&self.queues);
        queues.entry(session).or_default().push_front(input);
    }

    /// Return `inputs` to the front of `session`'s queue in submission order.
    ///
    /// Used when a fold or injection could not be appended to the log: those
    /// messages must stay parked for the next turn (spec 145 §5).
    pub fn requeue(&self, session: SessionId, inputs: Vec<QueuedInput>) {
        let mut queues = lock(&self.queues);
        let queue = queues.entry(session).or_default();
        for input in inputs.into_iter().rev() {
            queue.push_front(input);
        }
    }

    /// Remove and return at most `limit` inputs for `session`, oldest first.
    pub fn take(&self, session: SessionId, limit: usize) -> Vec<QueuedInput> {
        if limit == 0 {
            return Vec::new();
        }
        let mut queues = lock(&self.queues);
        let Some(queue) = queues.get_mut(&session) else {
            return Vec::new();
        };
        let count = limit.min(queue.len());
        let taken: Vec<QueuedInput> = queue.drain(..count).collect();
        if queue.is_empty() {
            queues.remove(&session);
        }
        taken
    }

    /// Drop the input with `message_id` from `session`'s queue.
    ///
    /// Returns whether anything was removed. Used to roll back an input whose
    /// idempotency record or receipt could not be written, so a retry with a
    /// fresh key does not inject it twice.
    pub fn remove(&self, session: SessionId, message_id: MessageId) -> bool {
        let mut queues = lock(&self.queues);
        let Some(queue) = queues.get_mut(&session) else {
            return false;
        };
        let before = queue.len();
        queue.retain(|input| input.message.id != message_id);
        let removed = queue.len() != before;
        if queue.is_empty() {
            queues.remove(&session);
        }
        removed
    }

    /// How many inputs are waiting for `session`.
    pub fn len(&self, session: SessionId) -> usize {
        lock(&self.queues).get(&session).map_or(0, VecDeque::len)
    }

    /// Whether `session` has no waiting input.
    ///
    /// This is the goal-admission predicate (spec 145 §3.5): a goal turn may
    /// start only when this is `true`.
    pub fn is_empty(&self, session: SessionId) -> bool {
        self.len(session) == 0
    }
}

/// The per-turn view one running turn drains at its injection boundaries
/// (spec 145 §3.4).
///
/// `remaining` is the turn's leftover injection budget. A turn folds
/// `folded` inputs into its first round, so those count against
/// [`MAX_INPUT_INJECTIONS_PER_TURN`] and the adapter starts with the
/// difference. In a continuation the first folded input is the trigger that
/// opened the turn, not an injection, so `folded` is the post-trigger
/// remainder.
#[derive(Debug)]
pub struct TurnInputQueue {
    queue: Arc<SessionInputQueue>,
    session: SessionId,
    turn_id: TurnId,
    remaining: Mutex<u32>,
    /// The origin of every message this adapter took but has not committed.
    ///
    /// [`TurnInputs`] hands the runtime bare messages, so a message that a
    /// failed append sends back through `restore` has lost its origin unless
    /// the adapter remembers it here. Bounded by the per-turn injection cap.
    taken_origins: Mutex<Vec<(MessageId, bool)>>,
}

impl TurnInputQueue {
    /// Bind `session`'s queue to one turn whose first round folded `folded`
    /// inputs.
    pub fn new(
        queue: Arc<SessionInputQueue>,
        session: SessionId,
        turn_id: TurnId,
        folded: u32,
    ) -> Self {
        Self {
            queue,
            session,
            turn_id,
            remaining: Mutex::new(MAX_INPUT_INJECTIONS_PER_TURN.saturating_sub(folded)),
            taken_origins: Mutex::new(Vec::new()),
        }
    }
}

impl TurnInputs for TurnInputQueue {
    fn take_pending(&self) -> Vec<SessionMessage> {
        let mut remaining = lock(&self.remaining);
        let limit = usize::try_from(*remaining).unwrap_or(usize::MAX);
        let taken = self.queue.take(self.session, limit);
        let injected = u32::try_from(taken.len()).unwrap_or(u32::MAX);
        *remaining = remaining.saturating_sub(injected);
        {
            let mut origins = lock(&self.taken_origins);
            origins.extend(
                taken
                    .iter()
                    .map(|input| (input.message.id, input.local_operator)),
            );
        }
        taken.into_iter().map(|input| input.message).collect()
    }

    fn restore(&self, messages: Vec<SessionMessage>) {
        if messages.is_empty() {
            return;
        }
        let restored = u32::try_from(messages.len()).unwrap_or(u32::MAX);
        {
            let mut remaining = lock(&self.remaining);
            *remaining = remaining
                .saturating_add(restored)
                .min(MAX_INPUT_INJECTIONS_PER_TURN);
        }
        let turn_id = self.turn_id;
        let inputs = {
            let mut origins = lock(&self.taken_origins);
            messages
                .into_iter()
                .map(|message| {
                    let known = origins
                        .iter()
                        .position(|(id, _)| *id == message.id)
                        .map(|index| origins.swap_remove(index));
                    // A message this adapter never took has no observable
                    // origin. Treat it as local so the workspace write gate
                    // still applies: a needless prompt fails closed, while
                    // `false` would silently skip the grant.
                    let local_operator = match known {
                        Some((_, local)) => local,
                        None => true,
                    };
                    QueuedInput {
                        message,
                        turn_id,
                        local_operator,
                    }
                })
                .collect()
        };
        self.queue.requeue(self.session, inputs);
    }
}

#[cfg(test)]
mod tests {
    use super::{PENDING_INPUT_CAPACITY, QueuedInput, SessionInputQueue, TurnInputQueue};
    use rsia_protocol::{
        ContentBlock, MessageId, MessageRole, MessageSource, SessionId, SessionMessage, Timestamp,
        TurnId,
    };
    use rsia_runtime::TurnInputs;
    use std::sync::Arc;

    fn message(text: &str) -> SessionMessage {
        SessionMessage::new(
            MessageId::new(),
            MessageRole::User,
            vec![ContentBlock::Text {
                text: text.to_string(),
            }],
            MessageSource {
                producer: "test".to_string(),
                form: None,
            },
            None,
            false,
            Timestamp::from_millis(0),
        )
        .expect("a user message is valid")
    }

    fn text_of(message: &SessionMessage) -> &str {
        match message.content.first() {
            Some(ContentBlock::Text { text }) => text,
            _ => panic!("expected a text block"),
        }
    }

    #[test]
    fn the_queue_is_fifo_capped_at_eight() {
        let queue = SessionInputQueue::new();
        let session = SessionId::new();
        let turn = TurnId::new();

        assert_eq!(PENDING_INPUT_CAPACITY, 8);
        for index in 0..PENDING_INPUT_CAPACITY {
            let depth = queue
                .enqueue(session, message(&format!("m{index}")), turn, false)
                .expect("a slot is free");
            assert_eq!(depth, u32::try_from(index + 1).unwrap());
        }
        assert_eq!(queue.len(session), PENDING_INPUT_CAPACITY);

        let ninth = message("m8");
        let refused = queue
            .enqueue(session, ninth, turn, false)
            .expect_err("the ninth input is refused");
        assert_eq!(refused.depth, PENDING_INPUT_CAPACITY);
        assert_eq!(queue.len(session), PENDING_INPUT_CAPACITY);

        let drained = queue.drain_all(session);
        let texts: Vec<&str> = drained
            .iter()
            .map(|input| text_of(&input.message))
            .collect();
        assert_eq!(texts, ["m0", "m1", "m2", "m3", "m4", "m5", "m6", "m7"]);
    }

    #[test]
    fn remove_and_push_front_preserve_order() {
        let queue = SessionInputQueue::new();
        let session = SessionId::new();
        let turn = TurnId::new();

        let first = message("a");
        let first_id = first.id;
        let second = message("b");
        queue.enqueue(session, first, turn, false).expect("fits");
        queue.enqueue(session, second, turn, false).expect("fits");

        assert!(queue.remove(session, first_id));
        assert!(!queue.remove(session, first_id), "already gone");
        let first = QueuedInput {
            message: message("a"),
            turn_id: turn,
            local_operator: false,
        };
        queue.push_front(session, first);

        let taken = queue.take(session, 8);
        let texts: Vec<&str> = taken.iter().map(|input| text_of(&input.message)).collect();
        assert_eq!(texts, ["a", "b"]);
    }

    #[test]
    fn the_turn_adapter_stops_at_the_injection_cap() {
        let queue = Arc::new(SessionInputQueue::new());
        let session = SessionId::new();
        let turn = TurnId::new();
        for index in 0..PENDING_INPUT_CAPACITY {
            queue
                .enqueue(session, message(&format!("m{index}")), turn, false)
                .expect("fits");
        }

        let adapter = TurnInputQueue::new(Arc::clone(&queue), session, turn, 3);
        let injected = adapter.take_pending();
        assert_eq!(injected.len(), 5);
        assert_eq!(text_of(&injected[0]), "m0");
        assert_eq!(text_of(&injected[4]), "m4");

        assert!(adapter.take_pending().is_empty(), "the budget is spent");
        assert_eq!(queue.len(session), 3, "the remainder stays queued");
    }

    #[test]
    fn restoring_an_injection_refunds_the_budget_and_keeps_order() {
        let queue = Arc::new(SessionInputQueue::new());
        let session = SessionId::new();
        let turn = TurnId::new();
        queue
            .enqueue(session, message("a"), turn, true)
            .expect("fits");
        queue
            .enqueue(session, message("b"), turn, false)
            .expect("fits");

        // Seven folded inputs leave exactly one injection in the budget.
        let adapter = TurnInputQueue::new(Arc::clone(&queue), session, turn, 7);
        let injected = adapter.take_pending();
        assert_eq!(injected.len(), 1, "one slot is left");
        assert!(adapter.take_pending().is_empty(), "the budget is spent");

        adapter.restore(injected);
        assert_eq!(queue.len(session), 2);
        // A later steer lands behind the restored message, and the refunded
        // slot lets the older text leave first.
        queue
            .enqueue(session, message("c"), turn, false)
            .expect("fits");
        let again = adapter.take_pending();
        let texts: Vec<&str> = again.iter().map(text_of).collect();
        assert_eq!(texts, ["a"]);
        let left: Vec<_> = queue.drain_all(session);
        let texts: Vec<&str> = left.iter().map(|input| text_of(&input.message)).collect();
        assert_eq!(texts, ["b", "c"], "the rest stays in submission order");
    }

    #[test]
    fn an_empty_queue_is_the_goal_admission_predicate() {
        let queue = SessionInputQueue::new();
        let session = SessionId::new();

        assert!(
            queue.is_empty(session),
            "no queued input admits a goal turn"
        );
        queue
            .enqueue(session, message("a"), TurnId::new(), false)
            .expect("fits");
        assert!(!queue.is_empty(session), "queued input blocks a goal turn");

        queue.drain_all(session);
        assert!(queue.is_empty(session), "draining reopens admission");
    }

    #[test]
    fn a_restored_input_keeps_the_operator_origin() {
        let queue = Arc::new(SessionInputQueue::new());
        let session = SessionId::new();
        let turn = TurnId::new();
        queue
            .enqueue(session, message("local"), turn, true)
            .expect("fits");
        queue
            .enqueue(session, message("channel"), turn, false)
            .expect("fits");

        // A failed injection returns both messages to the front of the queue.
        // The runtime only sees bare messages, so the adapter must reattach the
        // origin it remembered; a local operator's steer that comes back as
        // non-local would skip the workspace write gate.
        let adapter = TurnInputQueue::new(Arc::clone(&queue), session, turn, 0);
        let injected = adapter.take_pending();
        assert_eq!(injected.len(), 2);
        adapter.restore(injected);

        let restored = queue.take(session, 2);
        let origins: Vec<bool> = restored.iter().map(|input| input.local_operator).collect();
        assert_eq!(origins, [true, false]);
    }
}
