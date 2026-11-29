//! The streaming draft driver (spec 110.5 §3.1 and §4).
//!
//! When a bot streams, the turn's first non-empty delta is sent as one preview
//! card and every later delta edits that card in place instead of sending a
//! second message. The registry owns one driver task per attached turn, and
//! `finish` hands the rendered final part to that task so the preview settles on
//! the durable answer.
//!
//! Invariants this module keeps:
//!
//! - nothing leaves the driver before it is redacted and rendered;
//! - at most one preview is established per turn, and an edit never starts
//!   sooner than [`DRAFT_EDIT_INTERVAL_MS`] after the previous one;
//! - a platform that cannot edit (or a delta gap) stops the draft instead of
//!   sending unedited text.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rsia_channel::{ChannelAdapter, ConversationKey, OutboundDraft, OutboundPart, SentPart};
use rsia_core::tools::output::redact;
use rsia_protocol::{SessionId, TurnId};
use tokio::sync::{mpsc, oneshot, watch};

use crate::channel::redaction_policy;
use crate::channel::settings::{AdapterLookup, BotKey};
use crate::log::DaemonLog;
use crate::sync::lock;
use crate::turn::{DraftNotifier, DraftSnapshot};

/// The minimum delay between two edits of the same preview card.
pub const DRAFT_EDIT_INTERVAL_MS: u64 = 600;

/// How long `finish` waits for the driver to answer its final edit.
const DRAFT_FINISH_TIMEOUT: Duration = Duration::from_secs(5);

/// What the registry sends to one turn's driver.
enum DraftCommand {
    /// Edit the preview with the final part, then report the preview id when
    /// the edit succeeded.
    Finish(OutboundPart, oneshot::Sender<Option<String>>),
}

/// One attached turn: the driver's command channel and a handle that keeps the
/// turn's snapshot sender alive.
///
/// The driver stops when its command channel closes or its snapshot channel
/// closes. Because the turn task may drop the notifier it was given before the
/// turn settles its final card, the registry holds one clone: only `abandon`
/// or a completed `finish` may end the driver.
struct DraftSlot {
    commands: mpsc::Sender<DraftCommand>,
    _notifier: Arc<DraftNotifier>,
    task: tokio::task::JoinHandle<()>,
}

/// The live draft of every streaming turn.
pub struct DraftRegistry {
    adapters: Arc<dyn AdapterLookup>,
    log: Arc<DaemonLog>,
    entries: Mutex<BTreeMap<TurnId, DraftSlot>>,
}

impl DraftRegistry {
    /// Build the registry over the process's bot lookup and log.
    #[must_use]
    pub fn new(adapters: Arc<dyn AdapterLookup>, log: Arc<DaemonLog>) -> Self {
        Self {
            adapters,
            log,
            entries: Mutex::new(BTreeMap::new()),
        }
    }

    /// Attach a draft to one turn, when the turn streams and its adapter can
    /// edit a sent card.
    ///
    /// The returned notifier mirrors the turn's deltas. The registry holds its
    /// own handle, so only `finish` or `abandon` ends the driver.
    pub fn attach(
        &self,
        session: SessionId,
        turn: TurnId,
        key: ConversationKey,
        reply_to: String,
        streaming: bool,
    ) -> Option<Arc<DraftNotifier>> {
        if !streaming {
            return None;
        }
        let adapter = self.adapters.adapter(&BotKey::from(&key))?;
        if !adapter.capabilities().supports_message_edit {
            return None;
        }
        let (notifier, snapshot) = DraftNotifier::new(session, turn);
        let notifier = Arc::new(notifier);
        let (tx, rx) = mpsc::channel(4);
        let task = tokio::spawn(drive(
            rx,
            snapshot,
            DraftTarget {
                adapter,
                key,
                reply_to,
                session,
                turn,
                log: Arc::clone(&self.log),
            },
        ));
        lock(&self.entries).insert(
            turn,
            DraftSlot {
                commands: tx,
                _notifier: Arc::clone(&notifier),
                task,
            },
        );
        Some(notifier)
    }

    /// Edit the turn's preview with its final part.
    ///
    /// Returns the preview's platform message id only when the edit succeeded;
    /// a turn without a preview, a failed edit, or a lost driver is `None`.
    pub async fn finish(&self, turn: TurnId, part: &OutboundPart) -> Option<String> {
        // The slot outlives the reply: its notifier keeps the driver's snapshot
        // channel open until the final edit has been answered.
        let slot = lock(&self.entries).remove(&turn)?;
        let (responder, rx) = oneshot::channel();
        if slot
            .commands
            .send(DraftCommand::Finish(part.clone(), responder))
            .await
            .is_err()
        {
            slot.task.abort();
            return None;
        }
        let reply = match tokio::time::timeout(DRAFT_FINISH_TIMEOUT, rx).await {
            Ok(reply) => reply.ok().flatten(),
            Err(_) => None,
        };
        slot.task.abort();
        reply
    }

    /// Forget one turn's draft and stop its driver.
    pub fn abandon(&self, turn: TurnId) {
        if let Some(slot) = lock(&self.entries).remove(&turn) {
            slot.task.abort();
        }
    }

    /// Stop every live driver, for process shutdown.
    pub fn clear(&self) {
        for (_, slot) in std::mem::take(&mut *lock(&self.entries)) {
            slot.task.abort();
        }
    }
}

/// Everything one driver needs to address its turn's peer and log.
struct DraftTarget {
    adapter: Arc<dyn ChannelAdapter>,
    key: ConversationKey,
    reply_to: String,
    session: SessionId,
    turn: TurnId,
    log: Arc<DaemonLog>,
}

/// Drive one turn's preview: send the first non-empty snapshot, then edit it no
/// more often than the interval, and answer a finish command.
async fn drive(
    mut commands: mpsc::Receiver<DraftCommand>,
    mut snapshots: watch::Receiver<DraftSnapshot>,
    target: DraftTarget,
) {
    let mut platform_id: Option<String> = None;
    loop {
        tokio::select! {
            command = commands.recv() => {
                // A finish can arrive before the driver's first tick. Flush
                // the accepted snapshot first, so the final edit settles on a
                // preview instead of dropping the answer on the floor.
                if platform_id.is_none() {
                    platform_id = target.flush(&snapshots).await;
                }
                target.reply(command, &platform_id).await;
                return;
            }
            changed = snapshots.changed() => {
                if changed.is_err() {
                    return;
                }
            }
        }
        let snapshot = snapshots.borrow_and_update().clone();
        if snapshot.stopped {
            return;
        }
        if snapshot.text.trim().is_empty() {
            continue;
        }
        let Some(part) = (match target.first_part(&snapshot.text) {
            Ok(part) => part,
            // A redaction failure is not retryable within this turn: stop
            // editing and let the outbox deliver the final answer.
            Err(()) => return,
        }) else {
            continue;
        };
        match &platform_id {
            // The first send establishes the preview; a send the platform did
            // not acknowledge with a message id has no card to edit.
            None => match target
                .adapter
                .send(&target.key, &part, Some(&target.reply_to))
                .await
            {
                Ok(SentPart {
                    platform_message_id: Some(id),
                }) => platform_id = Some(id),
                _ => return,
            },
            Some(id) => {
                if !target.adapter.update_message(&target.key, id, &part).await {
                    return;
                }
            }
        }
        tokio::select! {
            command = commands.recv() => {
                target.reply(command, &platform_id).await;
                return;
            }
            () = tokio::time::sleep(Duration::from_millis(DRAFT_EDIT_INTERVAL_MS)) => {}
        }
    }
}

impl DraftTarget {
    /// Establish the preview from the latest accepted snapshot, if any.
    ///
    /// Used when a finish arrives before the driver has sent the first edit;
    /// a stopped or empty snapshot has no preview to settle on.
    async fn flush(&self, snapshots: &watch::Receiver<DraftSnapshot>) -> Option<String> {
        let snapshot = snapshots.borrow().clone();
        if snapshot.stopped || snapshot.text.trim().is_empty() {
            return None;
        }
        let Ok(Some(part)) = self.first_part(&snapshot.text) else {
            return None;
        };
        match self
            .adapter
            .send(&self.key, &part, Some(&self.reply_to))
            .await
        {
            Ok(SentPart {
                platform_message_id: Some(id),
            }) => Some(id),
            _ => None,
        }
    }

    /// Answer the driver's only command: a finish edits the preview with the
    /// final part and reports the preview id when the platform took the edit.
    async fn reply(&self, command: Option<DraftCommand>, platform_id: &Option<String>) {
        let Some(DraftCommand::Finish(part, responder)) = command else {
            return;
        };
        let result = match platform_id {
            Some(id) if self.adapter.update_message(&self.key, id, &part).await => Some(id.clone()),
            _ => None,
        };
        let _ = responder.send(result);
    }

    /// Redact, render, and keep the first non-empty part of one snapshot.
    ///
    /// A redaction failure is logged and returns `Err(())`: unredacted text
    /// never reaches the platform and the caller stops the draft.
    fn first_part(&self, text: &str) -> Result<Option<OutboundPart>, ()> {
        let policy = redaction_policy();
        let Ok(redacted) = redact(text, &policy) else {
            self.log.error(&format!(
                "channel.draft_redact_failed session={}",
                self.session
            ));
            return Err(());
        };
        let draft = OutboundDraft {
            session_id: self.session,
            turn_id: Some(self.turn),
            text: redacted.text,
        };
        let parts = match self.adapter.render(&draft) {
            Ok(parts) => parts,
            Err(_) => return Ok(None),
        };
        Ok(parts
            .into_iter()
            .next()
            .filter(|part| !part.text.is_empty()))
    }
}
