//! One owner's view of the shared process session registry (spec 52.7 §3
//! rule 10).
//!
//! 52.1 built one `SessionManager` per turn. 52.7 moves the records into the
//! daemon-held [`SessionRegistry`] and keeps `SessionManager` as the per-turn
//! view over it: every action is forwarded with this view's `owner`, so a
//! Session can only see, count, and terminate its own sessions. Dropping a
//! view terminates nothing; the registry outlives every turn.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use rsia_extension::tool::output::RedactionPolicy;
use rsia_extension::{CallCtx, CancelToken};
use rsia_protocol::{SessionId, ToolCallId};

use crate::process::identity::IdentityRegistry;
use crate::process::lifecycle::GroupKill;

use super::error::SessionError;
use super::registry::{
    FrozenWrite, ResideOutcome, SessionDenialView, SessionLimits, SessionOneShot, SessionRegistry,
    SessionSpawn, WaitOutcome, WriteSurface,
};
use super::types::{
    OutputSlice, ProcessSessionId, SessionHandle, SessionSummary, TerminationReason,
    TerminationSource,
};
use crate::tools::shell::types::{CommandPolicy, SandboxCapabilities};

/// How many frozen payloads one view keeps. A denied or timed-out approval
/// never reaches the provider, so the oldest entry is evicted once the map is
/// full instead of holding up to 8 KiB per refused call for the whole turn.
const MAX_FROZEN_WRITES: usize = 16;

/// The frozen payloads of one view in insertion order.
#[derive(Default)]
struct FrozenWrites {
    entries: HashMap<ToolCallId, FrozenWrite>,
    order: VecDeque<ToolCallId>,
}

/// One Session's view of the daemon-held registry (spec 52.7 §3 rule 10).
pub struct SessionManager {
    registry: Arc<SessionRegistry>,
    owner: SessionId,
    /// Payloads encoded before approval, keyed by the call that will write them.
    frozen: Mutex<FrozenWrites>,
}

impl SessionRegistry {
    /// Builds the per-turn view of `owner` over this registry (spec 52.7 §3
    /// rule 10).
    #[must_use]
    pub fn scope(self: &Arc<Self>, owner: SessionId) -> Arc<SessionManager> {
        Arc::new(SessionManager {
            registry: Arc::clone(self),
            owner,
            frozen: Mutex::new(FrozenWrites::default()),
        })
    }
}

impl SessionManager {
    /// A standalone view with its own registry, for tests and one-off callers
    /// that do not share sessions across turns (spec 52.1 D2).
    #[must_use]
    pub fn new(
        limits: SessionLimits,
        redaction: RedactionPolicy,
        identity_registry: Option<Arc<IdentityRegistry>>,
    ) -> Self {
        let registry = Arc::new(SessionRegistry::new(limits, redaction, identity_registry));
        Self {
            registry,
            owner: SessionId::new(),
            frozen: Mutex::new(FrozenWrites::default()),
        }
    }

    /// Starts one session owned by this view's Session (spec 52.1 §3 rule 7,
    /// spec 52.7 §3 rule 10).
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::PtyUnavailable`], [`SessionError::SessionLimit`],
    /// or [`SessionError::Internal`] as [`SessionRegistry::open`] does.
    pub async fn open(
        &self,
        spawn: SessionSpawn,
        ctx: &CallCtx<'_>,
    ) -> Result<SessionHandle, SessionError> {
        self.registry.open(&self.owner, spawn, ctx).await
    }

    /// Reads the output at or after `offset`.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown, closed, or other
    /// owner's id.
    pub fn read(
        &self,
        id: &str,
        offset: Option<u64>,
        max_output_bytes: usize,
    ) -> Result<(SessionHandle, OutputSlice), SessionError> {
        self.registry
            .read(&self.owner, id, offset, max_output_bytes)
    }

    /// Reads the handoff output from the buffer start.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown, closed, or other
    /// owner's id.
    pub fn read_handoff(
        &self,
        id: &str,
        max_output_bytes: usize,
    ) -> Result<(SessionHandle, OutputSlice), SessionError> {
        self.registry
            .read_handoff(&self.owner, id, max_output_bytes)
    }

    /// Waits until the process exits, is terminated, its output is idle, or
    /// `timeout_ms` expires.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown, closed, or other
    /// owner's id and [`SessionError::Cancelled`] when `cancel` fires.
    pub async fn wait(
        &self,
        id: &str,
        timeout_ms: u64,
        idle_ms: u64,
        max_output_bytes: usize,
        cancel: CancelToken,
    ) -> Result<WaitOutcome, SessionError> {
        self.registry
            .wait(
                &self.owner,
                id,
                timeout_ms,
                idle_ms,
                max_output_bytes,
                cancel,
            )
            .await
    }

    /// Waits for the process to exit within `yield_ms`, or hands the running
    /// process off as a handle.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown, closed, or other
    /// owner's id and [`SessionError::Cancelled`] when `cancel` fires.
    pub async fn await_exit_or_yield(
        &self,
        id: &str,
        yield_ms: u64,
        timeout_ms: Option<u64>,
        cancel: CancelToken,
    ) -> Result<SessionHandle, SessionError> {
        self.registry
            .await_exit_or_yield(&self.owner, id, yield_ms, timeout_ms, cancel)
            .await
    }

    /// Terminates the process group and keeps the record.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown, closed, or other
    /// owner's id.
    pub async fn kill(&self, id: &str) -> Result<(SessionHandle, Option<GroupKill>), SessionError> {
        self.registry.kill(&self.owner, id).await
    }

    /// Terminates the process group and releases the record.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown, closed, or other
    /// owner's id and [`SessionError::KillUnconfirmed`] when the process group
    /// did not disappear.
    pub async fn close(
        &self,
        id: &str,
    ) -> Result<(ProcessSessionId, Option<GroupKill>), SessionError> {
        self.registry.close(&self.owner, id).await
    }

    /// Writes `text` and one optional submit byte to the session stdin.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown, closed, or other
    /// owner's id, [`SessionError::InvalidParams`] when the session has
    /// exited, and [`SessionError::Internal`] when stdin is closed or the
    /// write fails.
    pub fn write(
        &self,
        id: &str,
        text: &str,
        submit: bool,
    ) -> Result<(SessionHandle, u64), SessionError> {
        self.registry.write(&self.owner, id, text, submit)
    }

    /// Writes the exact bytes of a prepared payload to the session stdin.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown, closed, or other
    /// owner's id, [`SessionError::InvalidParams`] when the session has
    /// exited, and [`SessionError::Internal`] when stdin is closed or the
    /// write fails.
    pub fn write_payload(
        &self,
        id: &str,
        bytes: &[u8],
    ) -> Result<(SessionHandle, u64), SessionError> {
        self.registry.write_payload(&self.owner, id, bytes)
    }

    /// The surface a key or paste write reads before approval.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown, closed, or other
    /// owner's id.
    pub fn write_surface(&self, id: &str) -> Result<WriteSurface, SessionError> {
        self.registry.write_surface(&self.owner, id)
    }

    /// Whether session `id` was declared `persist` (spec 52.10 §3 rule 6).
    #[must_use]
    pub fn is_persist(&self, id: &str) -> bool {
        self.registry.is_persist(&self.owner, id)
    }

    /// The launch command summary of one session, for the approval card.
    #[must_use]
    pub fn command_summary(&self, id: &str) -> Option<String> {
        self.registry.command_summary(&self.owner, id)
    }

    /// Declares a running session resident across turns (spec 52.7 §3 rule
    /// 1).
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown, closed, or other
    /// owner's id, and [`SessionError::InvalidParams`] when the session has
    /// already exited or been terminated.
    pub fn reside(&self, id: &str, ttl_ms: Option<u64>) -> Result<ResideOutcome, SessionError> {
        self.registry.reside(&self.owner, id, ttl_ms)
    }

    /// Marks the terminal state observed by a terminal `wait` (spec 52.7 §3
    /// rule 6).
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown, closed, or other
    /// owner's id.
    pub fn mark_observed(&self, id: &str) -> Result<(), SessionError> {
        self.registry.mark_observed(&self.owner, id)
    }

    /// Marks the terminal state observed by a terminal `read` once readers
    /// drained (spec 52.7 §3 rule 6).
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown, closed, or other
    /// owner's id.
    pub fn mark_observed_if_drained(&self, id: &str) -> Result<(), SessionError> {
        self.registry.mark_observed_if_drained(&self.owner, id)
    }

    /// Whether the terminal state was already observed (spec 52.7 §3 rule 6).
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown, closed, or other
    /// owner's id.
    pub fn terminal_observed(&self, id: &str) -> Result<bool, SessionError> {
        self.registry.terminal_observed(&self.owner, id)
    }

    /// What ended the session, or `None` while it still runs (spec 52.7 §3
    /// rule 5).
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown, closed, or other
    /// owner's id.
    pub fn termination_source(&self, id: &str) -> Result<Option<TerminationSource>, SessionError> {
        self.registry.termination_source(&self.owner, id)
    }

    /// When the session ended, in milliseconds since the Unix epoch (spec
    /// 52.7 §3 rule 1).
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown, closed, or other
    /// owner's id.
    pub fn ended_at_ms(&self, id: &str) -> Result<Option<u64>, SessionError> {
        self.registry.ended_at_ms(&self.owner, id)
    }

    /// The one-shot shape of an exited session (spec 52.4 §3 rule 9, D27).
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown, closed, or other
    /// owner's id.
    pub async fn one_shot_view(&self, id: &str) -> Result<SessionOneShot, SessionError> {
        self.registry.one_shot_view(&self.owner, id).await
    }

    /// The status, denial facts, and stderr tail of one session (spec 52.14
    /// §3 rule 3).
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown, closed, or other
    /// owner's id.
    pub async fn denial_view(&self, id: &str) -> Result<SessionDenialView, SessionError> {
        self.registry.denial_view(&self.owner, id).await
    }

    /// Whether `current` no longer covers the boundary the session started
    /// under (spec 52.14 §3 rule 1).
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown, closed, or other
    /// owner's id.
    pub fn posture_narrowed(
        &self,
        id: &str,
        current: Option<&CommandPolicy>,
    ) -> Result<bool, SessionError> {
        self.registry.posture_narrowed(&self.owner, id, current)
    }

    /// The sandbox capabilities the session started under (spec 52.14 §3
    /// rule 3).
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown, closed, or other
    /// owner's id.
    pub fn start_capabilities(
        &self,
        id: &str,
    ) -> Result<Option<SandboxCapabilities>, SessionError> {
        self.registry.start_capabilities(&self.owner, id)
    }

    /// The Session this view acts for (spec 52.9 §3 rule 2).
    #[must_use]
    pub fn owner(&self) -> SessionId {
        self.owner
    }

    /// Hands one of this view's running sessions to `parent` (spec 52.9 §3
    /// rules 4 and 5).
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::NotFound`] for an unknown, closed, evicted, or
    /// other owner's id, [`SessionError::InvalidParams`] when the session is
    /// no longer running, and [`SessionError::ParentSessionLimit`] when the
    /// parent Session already holds the active limit.
    pub fn handoff(&self, parent: &SessionId, id: &str, data: &str) -> Result<(), SessionError> {
        self.registry.handoff(&self.owner, parent, id, data)
    }

    /// Lists this Session's sessions, its active count, and the active limit.
    #[must_use]
    pub fn list(&self) -> (Vec<SessionSummary>, usize, usize) {
        self.registry.list(&self.owner)
    }

    /// Terminates every running session this view owns (spec 52.1 §3 rules 4
    /// and 13; spec 52.7 §3 rule 10).
    pub async fn shutdown_all(&self, reason: TerminationReason) {
        self.registry.shutdown_owned(&self.owner, reason).await;
    }

    /// Freezes the bytes of one key or paste write for `call_id` so the write
    /// after approval sends exactly what was approved (spec 52.5 §3 rule 3).
    pub fn freeze_write(&self, call_id: &ToolCallId, write: FrozenWrite) {
        let mut frozen = lock(&self.frozen);
        if frozen.entries.insert(*call_id, write).is_none() {
            frozen.order.push_back(*call_id);
        }
        while frozen.entries.len() > MAX_FROZEN_WRITES {
            let Some(oldest) = frozen.order.pop_front() else {
                break;
            };
            frozen.entries.remove(&oldest);
        }
    }

    /// Takes the frozen write for `call_id`, if any. Only the first taker
    /// receives it.
    #[must_use]
    pub fn take_frozen_write(&self, call_id: &ToolCallId) -> Option<FrozenWrite> {
        lock(&self.frozen).entries.remove(call_id)
    }
}

/// A recovered mutex guard; a poisoned view still holds valid bookkeeping.
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
