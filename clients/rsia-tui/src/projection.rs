//! Projecting session notifications onto [`TuiState`] (spec 60).
//!
//! The projection owns the one local watermark, [`UiPage::last_seq`]. The
//! client already orders and deduplicates events; the TUI never sorts or drops
//! by `last_seq`, and a reconnect only upserts. The page is cleared and rebuilt
//! only when the replay window says `from_seq <= 1` (spec 60.8 §3.7 rule 5).
//!
//! Session-scope events carry a `seq` and own the watermark. Stream-scope
//! events are `message.delta` frames that never enter the log, so they are
//! mapped but never move the watermark or count toward a replay. Daemon and
//! agent scopes are not rendered by this projection.

use rsia_client::{ClientError, ReplayWindow, ResumeClient};
use rsia_protocol::{ErrorCode, MessageId, NotificationEnvelope, NotificationScope, SessionId};
use rsia_ui_model::{ApplyReport, Mapper};
use serde_json::Value;

use crate::session::{PageFetch, decode_page};
use crate::state::TuiState;

/// What one notification did to the projection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The projection consumed the event: a node or facts delta was applied,
    /// or the mapper deliberately ignored the payload.
    Applied,
    /// The event needs a fresh page before it can be completed.
    NeedsPage,
    /// The event was outside session scope, or was a control frame that maps
    /// to no node.
    Ignored,
    /// The method is unknown to this build.
    Unknown,
    /// A full replay just delivered its last event.
    ReplayFinished,
}

/// How far a full replay has progressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayProgress {
    /// Session-scope events mapped to `Applied`, `NeedsPage`, or `Ignored`
    /// since the replay began. Stream frames and `attachment.opened` control
    /// frames are not counted.
    pub applied: u64,
    /// The last `seq` the attachment will replay, when it has said so.
    pub through: Option<u64>,
    /// The daemon's snapshot tail when the attachment opened.
    pub snapshot_tail: Option<u64>,
    /// Whether the replay was abandoned before its target.
    pub cancelled: bool,
}

/// Projection state: the pure mapper plus local replay bookkeeping.
#[derive(Debug, Default)]
pub struct Projection {
    mapper: Mapper,
    progress: Option<ReplayProgress>,
    /// Whether a replay already emitted [`Step::ReplayFinished`].
    finished: bool,
}

impl Projection {
    /// An empty projection.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Map one notification onto `state`.
    pub fn apply(&mut self, state: &mut TuiState, envelope: &NotificationEnvelope) -> Step {
        match envelope.scope {
            NotificationScope::Session => {}
            // Stream frames are `message.delta` content. They carry no `seq`,
            // so they never touch the watermark or replay detection.
            NotificationScope::Stream => {
                let report = self.mapper.apply(&mut state.page, envelope);
                return step_for(report);
            }
            NotificationScope::Daemon | NotificationScope::Agent => return Step::Ignored,
        }

        // An attachment report is replay metadata, never a transcript node.
        if envelope.method == "attachment.opened" {
            self.observe_attachment(envelope);
            advance_watermark(state, envelope.seq);
            // `attachment.opened` travels at the log tail, so its own `seq` is
            // the snapshot tail while `replayed_through` is the highest event
            // the replay covers. A fixture whose control frame already sits at
            // or beyond that target finishes the replay here, still emitting no
            // node. Production never sees this frame: the client filters it and
            // publishes the window through `watch_replay` instead.
            if self.replay_active() && self.reached_target(envelope.seq) {
                self.finished = true;
            }
            return Step::Ignored;
        }

        // Approval control frames update the interaction facts but are anchored
        // at the parent's `task.delegated` seq: applying one must not move the
        // watermark or count toward replay progress.
        if rsia_protocol::methods::NotificationSpec::find(&envelope.method)
            .is_some_and(rsia_protocol::methods::NotificationSpec::is_control_frame)
        {
            // The mapper advances `last_seq` for every applied envelope; a
            // control frame is not positioned in the log, so snapshot and
            // restore it to keep the watermark and replay progress still.
            let watermark = state.page.last_seq;
            let report = self.mapper.apply(&mut state.page, envelope);
            state.page.last_seq = watermark;
            return step_for(report);
        }

        // A `session.model` frame is both the client's display source and a
        // positioned log event, so it moves the watermark and counts toward a
        // replay like any session node (spec 60.19 §3.6).
        if envelope.method == rsia_protocol::SESSION_MODEL_KIND {
            apply_session_model(state, &envelope.payload);
            let replaying = self.replay_active();
            advance_watermark(state, envelope.seq);
            if replaying {
                if let Some(progress) = self.progress.as_mut() {
                    progress.applied = progress.applied.saturating_add(1);
                }
                if self.reached_target(envelope.seq) {
                    self.finished = true;
                    return Step::ReplayFinished;
                }
            }
            return Step::Applied;
        }

        if envelope.method == rsia_protocol::SESSION_EFFORT_KIND {
            apply_session_effort(state, &envelope.payload);
            let replaying = self.replay_active();
            advance_watermark(state, envelope.seq);
            if replaying {
                if let Some(progress) = self.progress.as_mut() {
                    progress.applied = progress.applied.saturating_add(1);
                }
                if self.reached_target(envelope.seq) {
                    self.finished = true;
                    return Step::ReplayFinished;
                }
            }
            return Step::Applied;
        }

        let replaying = self.replay_active();
        let report = self
            .mapper
            .apply_with_replay(&mut state.page, envelope, replaying);
        if matches!(
            report,
            ApplyReport::Applied | ApplyReport::NeedsPage | ApplyReport::Ignored
        ) {
            advance_watermark(state, envelope.seq);
        }

        if replaying {
            if !matches!(report, ApplyReport::Unknown)
                && let Some(progress) = self.progress.as_mut()
            {
                progress.applied = progress.applied.saturating_add(1);
            }
            if self.reached_target(envelope.seq) {
                self.finished = true;
                // A page reload is never hidden by the replay ending: only a
                // locally completed frame reports the finish.
                if matches!(report, ApplyReport::Applied | ApplyReport::Ignored) {
                    return Step::ReplayFinished;
                }
            }
        }

        step_for(report)
    }

    /// Whether the replay target is known and `seq` has reached it.
    fn reached_target(&self, seq: Option<u64>) -> bool {
        seq.is_some_and(|seq| self.reached(seq))
    }

    /// Drain the user message ids applied since the last call.
    pub fn take_user_messages(&mut self) -> Vec<MessageId> {
        self.mapper.take_user_messages()
    }

    /// Whether a full replay is still running.
    pub fn replay_active(&self) -> bool {
        self.progress
            .as_ref()
            .is_some_and(|progress| !progress.cancelled)
            && !self.finished
    }

    /// The current replay progress, when one has been started.
    #[must_use]
    pub fn progress(&self) -> Option<&ReplayProgress> {
        self.progress.as_ref()
    }

    /// The `(applied, through)` pair the composer's note segment renders.
    ///
    /// Gated on [`Self::replay_active`]: `progress` keeps its last window after
    /// the replay finishes, and the mirror must clear in the same turn
    /// (spec 61.8 §5, AC-13).
    #[must_use]
    pub fn replay_mirror(&self) -> Option<(u64, u64)> {
        if !self.replay_active() {
            return None;
        }
        let progress = self.progress()?;
        Some((progress.applied, progress.through?))
    }

    /// Clear the page and start a replay from seq 1.
    ///
    /// `from_seq == 1` is the only signal that the daemon's log was collected or
    /// otherwise restarted, so the whole projection is rebuilt from the replay
    /// (spec 60.8 §3.7 rule 5). A normal reconnect never calls this.
    pub fn begin_rebuild(&mut self, state: &mut TuiState) {
        state.page.clear_transcript();
        // A rebuilt page has none of the rows the old offset addressed
        // (spec 237).
        state.transcript_scroll = 0;
        state.session_model.clear();
        state.session_effort.clear();
        self.begin_full_replay();
    }

    /// Start a full replay; its target arrives with `attachment.opened`.
    pub fn begin_full_replay(&mut self) {
        self.progress = Some(ReplayProgress {
            applied: 0,
            through: None,
            snapshot_tail: None,
            cancelled: false,
        });
        self.finished = false;
    }

    /// Update the current replay's target from [`ResumeClient::watch_replay`].
    ///
    /// Production path: the client filters `attachment.opened` out of
    /// [`rsia_client::ResumeEvents`], so a projection learns the window here.
    /// Ignored unless [`Self::begin_full_replay`] already ran, and `None` never
    /// starts or clears a replay.
    ///
    /// A window with `replayed_through == 0` means the attachment replayed
    /// nothing: it finishes a replay that was armed optimistically, so a
    /// fallback attach cannot leave the loop permanently "replaying".
    pub fn set_replay_window(&mut self, window: Option<ReplayWindow>) {
        let Some(window) = window else {
            return;
        };
        let Some(progress) = self.progress.as_mut() else {
            // No replay was armed. A zero window is a no-op; a non-zero one is
            // ordinary live traffic that the caller did not ask to track.
            return;
        };
        progress.through = Some(window.replayed_through);
        progress.snapshot_tail = Some(window.snapshot_tail);
        if window.replayed_through == 0 {
            self.finished = true;
        }
    }

    /// Whether the replay target is known and `last_seq` has already reached it.
    ///
    /// A window published after the final replayed event must finish the
    /// replay immediately: no later event remains to trigger the check inside
    /// [`Self::apply`].
    #[must_use]
    pub fn reached(&self, last_seq: u64) -> bool {
        self.progress
            .as_ref()
            .and_then(|progress| progress.through)
            .is_some_and(|through| last_seq >= through)
    }

    /// Finish the current replay without applying another event.
    pub fn finish_replay(&mut self) {
        if self.progress.is_some() {
            self.finished = true;
        }
    }

    /// Abandon the current replay; it emits no finish.
    pub fn cancel_replay(&mut self) {
        if let Some(progress) = self.progress.as_mut() {
            progress.cancelled = true;
        }
    }

    /// Read the attachment's replay window out of `attachment.opened`.
    ///
    /// Production obtains the window from [`ResumeClient::watch_replay`] and
    /// calls [`Self::set_replay_window`], because the client filters this
    /// control notification out of the event stream. This path stays for unit
    /// fixtures and forward compatibility.
    fn observe_attachment(&mut self, envelope: &NotificationEnvelope) {
        let Some(progress) = self.progress.as_mut() else {
            return;
        };
        if let Some(through) = envelope
            .payload
            .get("replayed_through")
            .and_then(Value::as_u64)
        {
            progress.through = Some(through);
        }
        if let Some(tail) = envelope.payload.get("last_seq").and_then(Value::as_u64) {
            progress.snapshot_tail = Some(tail);
        }
    }
}

/// Map a mapper outcome onto the projection's step vocabulary.
fn step_for(report: ApplyReport) -> Step {
    match report {
        ApplyReport::NeedsPage => Step::NeedsPage,
        ApplyReport::Unknown => Step::Unknown,
        ApplyReport::Applied | ApplyReport::Ignored => Step::Applied,
    }
}

/// Advance the single local watermark, never backwards.
fn advance_watermark(state: &mut TuiState, seq: Option<u64>) {
    if let Some(seq) = seq
        && seq > state.page.last_seq
    {
        state.page.last_seq = seq;
    }
}

/// Fold one `session.model` payload into the local override.
///
/// A missing or mistyped pair changes nothing, so a malformed frame can never
/// erase a display the user is relying on.
fn apply_session_model(state: &mut TuiState, payload: &Value) {
    if payload.get("reset").and_then(Value::as_bool) == Some(true) {
        state.session_model.clear();
        return;
    }
    if let (Some(provider_id), Some(model)) = (
        payload.get("provider_id").and_then(Value::as_str),
        payload.get("model").and_then(Value::as_str),
    ) {
        state
            .session_model
            .set(provider_id.to_string(), model.to_string());
    }
}

/// Fold one `session.effort` payload into the local override.
///
/// A missing or unknown level changes nothing, so a malformed frame can never
/// erase a display the user is relying on.
fn apply_session_effort(state: &mut TuiState, payload: &Value) {
    if payload.get("reset").and_then(Value::as_bool) == Some(true) {
        state.session_effort.clear();
        return;
    }
    if let Some(level) = payload.get("effort").and_then(Value::as_str) {
        state.session_effort.set(level);
    }
}

/// Load one page over the resume client.
///
/// `before_seq` is the exclusive upper bound for older history; `None` asks for
/// the newest page. The single attempt is bounded by [`PAGE_TIMEOUT`].
pub async fn load_page(
    client: &mut ResumeClient,
    session_id: SessionId,
    before_seq: Option<u64>,
    limit: u16,
) -> Result<PageFetch, ClientError> {
    let params = page_params_for(session_id, before_seq, limit)?;
    let value = match tokio::time::timeout(
        crate::session::PAGE_TIMEOUT,
        client.request("session.ui_page", params, None),
    )
    .await
    {
        Ok(Ok(value)) => value,
        Ok(Err(ClientError::Server { code, .. }))
            if code == ErrorCode::MethodNotFound || code == ErrorCode::NotImplemented =>
        {
            return Ok(PageFetch::Unsupported);
        }
        Ok(Err(error)) => return Err(error),
        Err(_) => {
            return Err(ClientError::Timeout {
                method: "session.ui_page".to_string(),
                after: crate::session::PAGE_TIMEOUT,
                sent: true,
            });
        }
    };
    decode_page(value).map(PageFetch::Page)
}

/// The newest page, for a full reload.
pub async fn reload_page(
    client: &mut ResumeClient,
    session_id: SessionId,
) -> Result<PageFetch, ClientError> {
    load_page(client, session_id, None, crate::session::PAGE_LIMIT).await
}

pub(crate) fn page_params_for(
    session_id: SessionId,
    before_seq: Option<u64>,
    limit: u16,
) -> Result<Value, ClientError> {
    serde_json::to_value(rsia_protocol::SessionUiPageParams {
        session_id,
        before_seq,
        limit: Some(limit),
    })
    .map_err(|error| ClientError::HandshakeFailed {
        reason: format!("session.ui_page params: {error}"),
    })
}
