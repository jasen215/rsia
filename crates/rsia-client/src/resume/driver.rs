//! The resume driver: connect, attach, forward events, and answer requests.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use rsia_protocol::{AttachmentHandle, AttachmentId, NotificationEnvelope};
use serde_json::json;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::resume::backoff::Backoff;
use crate::resume::core::{ActiveGuard, Core};
use crate::resume::pending::{PendingSlot, RetryDecision, decide, now_millis};
use crate::resume::seen::Delivery;
use crate::{
    Client, ClientError, ConnectionState, NotificationError, NotificationStream, ReconnectPlan,
    ReplayWindow, ResumeOutcome, ResumeStatus,
};

pub(crate) enum Command {
    Connect {
        reply: oneshot::Sender<Result<ResumeOutcome, ClientError>>,
    },
    Reconnect {
        requested_at: Instant,
        reply: oneshot::Sender<Result<ResumeOutcome, ClientError>>,
    },
    Request {
        slot: Arc<PendingSlot>,
    },
    Close {
        reply: oneshot::Sender<()>,
    },
}

/// Queue a `Connect` and wait for the driver's outcome.
pub(crate) async fn connect_command(
    commands: &mpsc::Sender<Command>,
) -> Result<ResumeOutcome, ClientError> {
    call(commands, |reply| Command::Connect { reply }).await
}

/// Queue a `Reconnect` (whose episode clock starts now) and wait for the
/// outcome.
pub(crate) async fn reconnect_command(
    commands: &mpsc::Sender<Command>,
) -> Result<ResumeOutcome, ClientError> {
    call(commands, |reply| Command::Reconnect {
        requested_at: Instant::now(),
        reply,
    })
    .await
}

async fn call(
    commands: &mpsc::Sender<Command>,
    command: impl FnOnce(oneshot::Sender<Result<ResumeOutcome, ClientError>>) -> Command,
) -> Result<ResumeOutcome, ClientError> {
    let (reply, rx) = oneshot::channel();
    commands
        .send(command(reply))
        .await
        .map_err(|_| ClientError::Closed)?;
    rx.await.map_err(|_| ClientError::Closed)?
}

/// A live connection plus the delivery state that orders and de-duplicates its
/// session events. `client` is held so dropping it does not tear the connection
/// down while events are still being forwarded.
struct Connected {
    client: Client,
    stream: NotificationStream,
    delivery: Delivery,
    attachment: AttachmentId,
    /// Whether a same-connection reattach (gap repair) has already run; a
    /// second need for one forces a full reconnect instead.
    reattach_used: bool,
    /// Deadline by which the in-progress replay must complete. `None` when no
    /// replay is active. Re-armed whenever a new replay begins (fresh attach or
    /// gap repair) so a stale deadline from a previous replay cannot fire
    /// immediately against the new one.
    replay_deadline: Option<Instant>,
}

struct Driver {
    core: Arc<Core>,
    plan: ReconnectPlan,
    commands: mpsc::Receiver<Command>,
    tasks: JoinSet<TaskResult>,
    closed_rx: watch::Receiver<bool>,
    connected: Option<Connected>,
    last_outcome: Option<ResumeOutcome>,
    last_episode_at: Option<Instant>,
    /// Whether the most recent reconnect episode ended in failure.
    last_episode_failed: bool,
    /// The attempt number at which the current connection was established.
    last_attempt: u32,
    /// When the current connection attached, used for the `stable_after` reset.
    attached_at: Option<Instant>,
}

/// Why the driver left the attached loop.
enum Exit {
    Disconnected,
    Shutdown,
    Close(oneshot::Sender<()>),
}

/// How an `await_attach` call resolved.
enum Wake {
    Attached,
    Shutdown,
    Close,
}

/// The result of one spawned request task, reported back to the attached loop.
struct TaskResult {
    epoch: u64,
    token: u64,
    result: Result<serde_json::Value, ClientError>,
}

impl Driver {
    /// The outcome of the most recent successful attach. Every caller reads it
    /// only while attached, where `attempt` has already stored it.
    fn outcome(&self) -> ResumeOutcome {
        self.last_outcome.clone().unwrap_or(ResumeOutcome::Resumed)
    }

    /// One bounded connect + attach + attach-ack handshake. On success the
    /// connection becomes the live `connected` connection and the epoch advances.
    /// `next_delay` is the delay that would precede the next attempt if this
    /// connection drops, so `resend_pending` can bound the idempotency window
    /// against it.
    async fn attempt(&mut self, next_delay: Duration) -> Result<ResumeOutcome, ClientError> {
        let timeout = self.core.options.attempt_timeout;
        let (connected, replayed) = tokio::time::timeout(timeout, self.attempt_inner())
            .await
            .map_err(|_| ClientError::Timeout {
                method: "session.attach".to_string(),
                after: timeout,
                sent: false,
            })??;
        // Advance the epoch before the new connection goes live. The previous
        // `Connected` (and its `watch_state` receiver) is dropped when
        // `attached_loop` returns, so old state transitions can no longer reach
        // the driver; the epoch check in `handle_task_result` likewise drops any
        // task result that raced in from an older connection. That check is what
        // enforces rule 10's "no rewind" for task results and backoff timers.
        self.core.epoch.fetch_add(1, Ordering::SeqCst);
        // Resend pending requests before publishing `Attached` so the daemon
        // sees them on this connection and their replies flow back through
        // `handle_task_result`.
        self.resend_pending(connected.client.clone(), next_delay);
        self.core.set_status(ResumeStatus::Attached);
        self.connected = Some(connected);
        self.attached_at = Some(Instant::now());
        let outcome = if replayed {
            ResumeOutcome::Replayed { from_seq: 1 }
        } else {
            ResumeOutcome::Resumed
        };
        self.last_outcome = Some(outcome.clone());
        Ok(outcome)
    }

    /// Record the end of a reconnect episode. A request issued before this
    /// instant arrived while the episode was still running, so its outcome is
    /// this episode's outcome (rule 14).
    fn record_episode(&mut self, reconnect: bool, succeeded: bool) {
        if reconnect {
            self.last_episode_at = Some(Instant::now());
            self.last_episode_failed = !succeeded;
        }
    }

    async fn attempt_inner(&mut self) -> Result<(Connected, bool), ClientError> {
        let transport = (self.plan.make_transport)()?;
        let client = Client::connect(transport, self.plan.connect.clone()).await?;
        let mut stream = client.subscribe_session(self.core.session_id);

        // The delivery tracker is created before the handshake so replay
        // envelopes can be forwarded as they arrive (preserving backpressure)
        // instead of being buffered up to `event_capacity` and silently dropping
        // the oldest, which would lose exactly the events the consumer needs.
        let mut delivery = Delivery::new(
            self.core.session_id,
            self.core.last_seq.load(Ordering::SeqCst),
            self.core.options.event_capacity,
        );
        let (handle, replayed) = match self.attach_once(&client, &mut stream, &mut delivery).await {
            Ok(handle) => (handle, false),
            Err(ClientError::Server {
                code: rsia_protocol::ErrorCode::ResyncRequired,
                ..
            }) => {
                // The daemon collected its log. Clear the resume position
                // (the pending set is preserved) and replay from seq 1. A
                // second `ResyncRequired` on the retry propagates to the
                // caller.
                self.core.last_seq.store(0, Ordering::SeqCst);
                delivery.reset();
                let handle = self
                    .attach_once(&client, &mut stream, &mut delivery)
                    .await?;
                (handle, true)
            }
            Err(error) => return Err(error),
        };

        // Arm the replay deadline only if a replay is still in progress (the
        // `attachment.opened` normally drains it here; an out-of-order replay can
        // spill into the attached loop).
        let replay_deadline = arm_replay_deadline(&delivery, self.core.options.attempt_timeout);

        Ok((
            Connected {
                client,
                stream,
                delivery,
                attachment: handle.attachment_id,
                reattach_used: false,
                replay_deadline,
            },
            replayed,
        ))
    }

    /// Send one `session.attach` from `delivery.last_seq() + 1` and forward every
    /// envelope up to the matching `attachment.opened` straight into `delivery`.
    async fn attach_once(
        &mut self,
        client: &Client,
        stream: &mut NotificationStream,
        delivery: &mut Delivery,
    ) -> Result<AttachmentHandle, ClientError> {
        let from_seq = delivery.last_seq() + 1;
        let value = client
            .request(
                "session.attach",
                json!({ "session_id": self.core.session_id, "from_seq": from_seq }),
            )
            .await?;
        let handle: AttachmentHandle =
            serde_json::from_value(value).map_err(|error| ClientError::HandshakeFailed {
                reason: format!("bad session.attach response: {error}"),
            })?;
        self.read_until_opened(stream, &handle, delivery, from_seq)
            .await?;
        Ok(handle)
    }

    /// Read the stream until the `attachment.opened` matching `handle`, streaming
    /// every other envelope into `delivery` as it arrives. A gap or overflow
    /// before the handoff fails the attempt (the caller reconnects) rather than
    /// silently dropping replay events.
    async fn read_until_opened(
        &mut self,
        stream: &mut NotificationStream,
        handle: &AttachmentHandle,
        delivery: &mut Delivery,
        from_seq: u64,
    ) -> Result<(), ClientError> {
        let mut send_closed = self.closed_rx.clone();
        // Until the handoff we do not know `replayed_through` yet, but the daemon
        // may deliver live events that overtake the replay. Arm an unreachable
        // provisional target so those events are buffered (bounded by
        // `event_capacity`) instead of being mistaken for a live gap that fails
        // the attempt. The real target replaces it at `attachment.opened`.
        delivery.begin_replay(u64::MAX);
        loop {
            let envelope = match stream.recv().await {
                Ok(envelope) => envelope,
                // A closed or lagged stream is an attempt failure, not the
                // user's `close`. Reporting it as `Disconnected` keeps
                // `ClientError::Closed` reserved for an explicit close.
                Err(NotificationError::Closed) => {
                    return Err(ClientError::Disconnected { sent: false });
                }
                Err(NotificationError::Lagged { skipped }) => {
                    let _ = skipped;
                    return Err(ClientError::Disconnected { sent: false });
                }
            };
            if let Some(opened) = OpenedView::from_envelope(&envelope)
                && opened.attachment_id == handle.attachment_id
            {
                let target = opened.replayed_through;
                let snapshot_tail = envelope.seq.unwrap_or(handle.last_seq);
                // `attachment.opened` is filtered out of the consumer stream,
                // so publish its window for projections that watch for it.
                self.core.replay_tx.send_replace(Some(ReplayWindow {
                    from_seq,
                    replayed_through: target,
                    snapshot_tail,
                }));
                // The daemon's replay projects only rebuildable
                // notifications, so the buffered seqs have deliberate
                // holes. Release them in order now that the target is known.
                for event in delivery.finish_replay(target, handle.last_seq) {
                    if !deliver_one(&self.core, &mut send_closed, delivery, event).await {
                        return Err(ClientError::Disconnected { sent: false });
                    }
                }
                for event in delivery.open_attachment(snapshot_tail) {
                    if !deliver_one(&self.core, &mut send_closed, delivery, event).await {
                        return Err(ClientError::Disconnected { sent: false });
                    }
                }
                return Ok(());
            }
            if forward(&self.core, &mut send_closed, delivery, envelope).await {
                return Err(ClientError::Disconnected { sent: false });
            }
        }
    }

    /// Gap self-heal on the live connection: best-effort `session.detach` of the
    /// current attachment, reattach from `last_seq + 1`, and rebuild the delivery
    /// around the replay while keeping the dedupe window. On success the delivery
    /// and attachment are updated in place; any detach/attach failure signals a
    /// full reconnect.
    async fn gap_repair(
        &mut self,
        client: &Client,
        stream: &mut NotificationStream,
        delivery: &mut Delivery,
        attachment: &mut AttachmentId,
        replay_deadline: &mut Option<Instant>,
    ) -> Result<(), ClientError> {
        // A detach failure is fatal: the daemon may retain the old attachment,
        // and reattaching anyway risks duplicate/divergent delivery (the dedupe
        // window only mitigates it). Signal a full reconnect. Bound the detach by
        // the attempt budget so a slow response cannot stall the attached loop
        // past the replay deadline.
        client
            .request_with_timeout(
                "session.detach",
                json!({ "attachment_id": *attachment }),
                self.core.options.attempt_timeout,
            )
            .await?;

        // A `ResyncRequired` from this reattach is deliberately NOT handled
        // same-connection. A mid-stream reset has no channel to tell the consumer
        // `Replayed { from_seq }`, so silently clearing `last_seq` and replaying
        // here would corrupt the projection (rule 4 requires the caller to
        // rebuild, which only the `connect`/`reconnect` outcome can signal). It
        // propagates as an error and forces a full reconnect instead.
        // Drop the stale buffered events before reading the replay (the replay
        // re-sends them) but keep the dedupe window so the delivered overlap is
        // not delivered twice. Buffered events were never delivered, so they
        // never entered the window and the replayed copies are accepted.
        delivery.clear_buffer();
        // A gap encountered while streaming the repair's replay means the repair
        // cannot converge; the attempt fails and a full reconnect takes over.
        let handle = self.attach_once(client, stream, delivery).await?;

        *attachment = handle.attachment_id;
        // Re-arm the deadline for the new replay. If a replay is still in
        // progress it gets a fresh `attempt_timeout` of grace; the stale (possibly
        // already-expired) deadline from the previous replay must not fire
        // immediately against it.
        *replay_deadline = arm_replay_deadline(delivery, self.core.options.attempt_timeout);
        Ok(())
    }

    /// After a successful attach, resend the pending requests that rule 5 says
    /// are still safe to resend, and answer (remove + reply the stored error)
    /// those that are not. `next_delay` is an approximation of the delay that
    /// would precede the next attempt if this connection drops, used by `decide`
    /// to bound the idempotency window. A pre-seeded slot has no reply sender, so
    /// removal and `reply` are both safe no-ops for it.
    fn resend_pending(&mut self, client: Client, next_delay: Duration) {
        let epoch = self.core.epoch.load(Ordering::SeqCst);
        let now = now_millis();
        let slots = self.core.pending.lock().unwrap().slots();
        for slot in slots {
            if slot.abandoned.load(Ordering::SeqCst) || slot.in_flight.load(Ordering::SeqCst) {
                continue;
            }
            match decide(&slot, now, next_delay) {
                RetryDecision::Retry => {
                    spawn_request(&self.core, &mut self.tasks, client.clone(), slot, epoch);
                }
                RetryDecision::ReturnOriginal => {
                    if self
                        .core
                        .pending
                        .lock()
                        .unwrap()
                        .remove(slot.token)
                        .is_some()
                    {
                        let error = slot
                            .last_error
                            .lock()
                            .unwrap()
                            .take()
                            .unwrap_or(ClientError::Disconnected { sent: true });
                        slot.reply(Err(error));
                    }
                }
            }
        }
    }

    /// Drive connect (`reconnect == false`, no window, status stays
    /// `Connecting`) or reconnect (`reconnect == true`, window + attempt budget +
    /// `Reconnecting` publishes) until an attach succeeds or the budget is
    /// exhausted (status already set to `Failed`).
    async fn connect(&mut self, backoff: &Backoff, reconnect: bool) -> Result<(), ClientError> {
        let max_attempts = if reconnect {
            self.core.options.reconnect_max_attempts
        } else {
            self.core.options.initial_max_attempts
        };
        let window_deadline = if reconnect {
            Some(Instant::now() + self.core.options.reconnect_window)
        } else {
            None
        };

        // Reset the counter when the previous connection was stable; otherwise
        // continue the previous backoff so rapid flaps keep growing the delay.
        let stable = self
            .attached_at
            .map(|at| Instant::now().duration_since(at) >= self.core.options.stable_after)
            .unwrap_or(false);
        let start_attempt = if reconnect && !stable {
            self.last_attempt.saturating_add(1)
        } else {
            1
        };
        let mut attempt = start_attempt;

        let mut last_error: Option<ClientError> = None;

        loop {
            // Give up before attempting once the counter exceeds the budget or
            // this attempt's delay would overrun the window.
            if max_attempts.is_some_and(|max| attempt > max) {
                self.record_episode(reconnect, false);
                return fail(
                    &self.core,
                    last_error.unwrap_or(ClientError::Disconnected { sent: false }),
                );
            }
            let delay = backoff.delay_for(attempt);
            if window_deadline.is_some_and(|deadline| Instant::now() + delay > deadline) {
                self.record_episode(reconnect, false);
                return fail(
                    &self.core,
                    last_error.unwrap_or(ClientError::Disconnected { sent: false }),
                );
            }

            // The reconnect loop publishes `Reconnecting{attempt, delay_for(attempt)}`
            // and sleeps that delay before every attempt, including attempt 1. The
            // initial connect keeps status `Connecting` and runs its first attempt
            // immediately (retries still back off).
            if reconnect {
                self.core.set_status(ResumeStatus::Reconnecting {
                    attempt,
                    next_delay: delay,
                });
            }
            if reconnect || attempt > start_attempt {
                tokio::select! {
                    _ = tokio::time::sleep(delay) => {}
                    _ = self.closed_rx.changed() => return Err(ClientError::Closed),
                }
            }

            // The delay `decide` uses to bound the idempotency window for requests
            // resent after this attach. It is an approximation of the delay that
            // would precede the next attempt, not an exact bound: it under-estimates
            // on the initial connect (delay_for(1) versus the real delay_for(2)
            // after a fresh reconnect) and over-estimates across a `stable_after`
            // reset. Either way the error is negligible against the 10-minute
            // window.
            let next_delay = if reconnect {
                backoff.delay_for(attempt.saturating_add(1))
            } else {
                backoff.delay_for(1)
            };
            // A close cancels an in-progress attempt. Dropping the partially
            // built connection is safe: its `Connected` (and stream) is dropped
            // and no task from it reaches the live epoch.
            let mut closed = self.closed_rx.clone();
            if *closed.borrow_and_update() {
                return Err(ClientError::Closed);
            }
            // A replay window belongs to one attachment; never carry it across
            // attempts.
            self.core.replay_tx.send_replace(None);
            let result = tokio::select! {
                _ = closed.changed() => return Err(ClientError::Closed),
                result = self.attempt(next_delay) => result,
            };
            match result {
                Ok(_) => {
                    self.last_attempt = attempt;
                    self.record_episode(reconnect, true);
                    return Ok(());
                }
                Err(error) => {
                    if is_unsupported(&error) {
                        self.record_episode(reconnect, false);
                        return fail(&self.core, error);
                    }
                    last_error = Some(error);
                }
            }
            attempt += 1;
        }
    }

    /// Serve `Connect`/`Reconnect`/`Close` until a connection attaches, the
    /// client is closed, or the driver is shut down. Used both before the first
    /// connection and while parked in the `Failed` state after budget exhaustion.
    async fn await_attach(&mut self, backoff: &Backoff) -> Wake {
        loop {
            tokio::select! {
                _ = self.closed_rx.changed() => return Wake::Shutdown,
                command = self.commands.recv() => {
                    let Some(command) = command else { return Wake::Shutdown };
                    match command {
                        Command::Connect { reply } => {
                            let reconnect = self.last_episode_at.is_some();
                            match self.connect(backoff, reconnect).await {
                                Ok(()) => {
                                    let _ = reply.send(Ok(self.outcome()));
                                    return Wake::Attached;
                                }
                                Err(error) => {
                                    let _ = reply.send(Err(error));
                                }
                            }
                        }
                        Command::Reconnect { requested_at, reply } => {
                            // Rule 14: a request issued during the episode that
                            // just failed shares its outcome instead of starting
                            // a fresh one.
                            if self.last_episode_failed
                                && self.last_episode_at.is_some_and(|at| at >= requested_at)
                            {
                                let _ = reply.send(Err(ClientError::Disconnected { sent: false }));
                                continue;
                            }
                            match self.connect(backoff, true).await {
                                Ok(()) => {
                                    let _ = reply.send(Ok(self.outcome()));
                                    return Wake::Attached;
                                }
                                Err(error) => {
                                    let _ = reply.send(Err(error));
                                }
                            }
                        }
                        Command::Close { reply } => {
                            let _ = reply.send(());
                            return Wake::Close;
                        }
                        Command::Request { slot } => {
                            // The driver is not attached: rule 15 says the caller
                            // must be answered now. Dropping the command would
                            // leave `request()` awaiting a reply that never
                            // arrives.
                            answer_queued_request(&self.core, &slot);
                        }
                    }
                }
            }
        }
    }

    /// The attached loop: forward events, answer requests, and report
    /// request-task results until the connection drops, the client closes, or
    /// the driver is shut down.
    async fn attached_loop(&mut self, backoff: &Backoff) -> Exit {
        let epoch = self.core.epoch.load(Ordering::SeqCst);
        let mut connected = self
            .connected
            .take()
            .expect("attached_loop requires a live connection");
        let mut shutdown = self.closed_rx.clone();
        let mut send_closed = self.closed_rx.clone();
        let mut state = connected.client.watch_state();

        let exit = loop {
            // Clear the deadline once the replay completes. A new replay (fresh
            // attach or gap repair) re-arms it, so an expired deadline never
            // lingers against a later replay.
            if !connected.delivery.is_replaying() {
                connected.replay_deadline = None;
            }

            let need_attach = tokio::select! {
                _ = shutdown.changed() => break Exit::Shutdown,
                result = connected.stream.recv() => {
                    match result {
                        Ok(envelope) => {
                            forward(&self.core, &mut send_closed, &mut connected.delivery, envelope).await
                        }
                        Err(NotificationError::Closed) => break Exit::Disconnected,
                        Err(NotificationError::Lagged { skipped }) => {
                            let _ = skipped;
                            true
                        }
                    }
                }
                _ = state.changed() => {
                    match *state.borrow() {
                        ConnectionState::Disconnected => break Exit::Disconnected,
                        // `Closed` never triggers reconnect (rule 10).
                        ConnectionState::Closed => {}
                        ConnectionState::Connecting | ConnectionState::Connected => {}
                    }
                    false
                }
                command = self.commands.recv() => {
                    let Some(command) = command else {
                        // The client (the only sender) is gone; treat it as a
                        // shutdown rather than a network disconnect.
                        break Exit::Shutdown;
                    };
                    match command {
                        Command::Request { slot } => {
                            spawn_request(&self.core, &mut self.tasks, connected.client.clone(), slot, epoch);
                        }
                        Command::Reconnect { reply, .. } => {
                            // Still attached; report the last outcome.
                            let _ = reply.send(Ok(self.outcome()));
                        }
                        Command::Close { reply } => break Exit::Close(reply),
                        Command::Connect { reply } => {
                            // Already attached; a second connect is a no-op.
                            let _ = reply.send(Ok(self.outcome()));
                        }
                    }
                    false
                }
                Some(result) = self.tasks.join_next(), if !self.tasks.is_empty() => {
                    if let Ok(result) = result {
                        handle_task_result(&self.core, backoff, result);
                    }
                    false
                }
                _ = replay_timer(connected.replay_deadline) => {
                    true
                }
            };

            if need_attach {
                if connected.reattach_used {
                    // Already repaired once on this connection; give up and let
                    // a full reconnect take over.
                    break Exit::Disconnected;
                }
                connected.reattach_used = true;
                if self
                    .gap_repair(
                        &connected.client,
                        &mut connected.stream,
                        &mut connected.delivery,
                        &mut connected.attachment,
                        &mut connected.replay_deadline,
                    )
                    .await
                    .is_err()
                {
                    break Exit::Disconnected;
                }
            }
        };

        // Leave `Attached` before draining: the drain can last up to
        // `request_timeout` while the socket is still alive, and rule 15 says a
        // `request` issued while not attached must fail fast instead of being
        // queued. The reconnect loop publishes again; that is harmless.
        if matches!(exit, Exit::Disconnected) {
            self.core.set_status(ResumeStatus::Reconnecting {
                attempt: 1,
                next_delay: backoff.delay_for(1),
            });
        }

        // Drain the request tasks so every in-flight request records its
        // `sent`/`sent_at` and `last_error` before `resend_pending`
        // reads them. The connection's end fails pending requests with
        // `Disconnected`/`Closed`, so this drain is bounded.
        while let Some(result) = self.tasks.join_next().await {
            if let Ok(result) = result {
                handle_task_result(&self.core, backoff, result);
            }
        }
        exit
    }

    /// Stop the driver for good: publish `Closed`, close the live connection,
    /// abort and drain every request task, fail pending callers, and answer any
    /// queued command so no caller hangs on shutdown.
    async fn shutdown(&mut self) {
        self.core.set_status(ResumeStatus::Closed);
        self.core.replay_tx.send_replace(None);
        if let Some(connected) = self.connected.take() {
            let _ = connected.client.close().await;
            drop(connected);
        }
        self.tasks.abort_all();
        while self.tasks.join_next().await.is_some() {}
        // Answer queued `Request` commands before clearing the pending set, so a
        // caller whose command had not been read yet does not hang. Dropping the
        // remaining reply senders resolves still-waiting callers with `Closed`.
        drain_commands(&self.core, &mut self.commands);
        self.core.pending.lock().unwrap().clear();
        // Close the merged event stream. This is deliberately done only here,
        // not on reconnect-budget exhaustion: the driver stays alive after
        // `Failed` to serve a later manual reconnect (AC-5, rule 12), and
        // closing the stream then would make that reconnect's events
        // undeliverable.
        let _ = self.core.events_tx.lock().unwrap().take();
    }
}

/// Answer one `Request` that was queued while no connection could serve it.
fn answer_queued_request(core: &Arc<Core>, slot: &Arc<PendingSlot>) {
    // A stale in-flight flag can only come from a task that already ended; keep
    // the slot eligible for a later resend if it is not removed below.
    slot.in_flight.store(false, Ordering::SeqCst);
    let error = slot
        .last_error
        .lock()
        .unwrap()
        .take()
        .unwrap_or(ClientError::Disconnected { sent: false });
    let _ = core.pending.lock().unwrap().remove(slot.token);
    slot.reply(Err(error));
}

/// Answer every queued command so no caller waits on a driver that is stopping.
fn drain_commands(core: &Arc<Core>, commands: &mut mpsc::Receiver<Command>) {
    while let Ok(command) = commands.try_recv() {
        match command {
            Command::Connect { reply } | Command::Reconnect { reply, .. } => {
                let _ = reply.send(Err(ClientError::Closed));
            }
            Command::Close { reply } => {
                let _ = reply.send(());
            }
            Command::Request { slot } => {
                // The driver is stopping, so no reply will ever arrive from the
                // connection.
                answer_queued_request(core, &slot);
            }
        }
    }
}

pub(crate) async fn run(
    core: Arc<Core>,
    plan: ReconnectPlan,
    commands: mpsc::Receiver<Command>,
    closed: watch::Receiver<bool>,
    _guard: ActiveGuard,
) {
    let backoff = Backoff::with_seed(&core.options, core.backoff_seed);
    let mut driver = Driver {
        core: Arc::clone(&core),
        plan,
        commands,
        tasks: JoinSet::new(),
        closed_rx: closed,
        connected: None,
        last_outcome: None,
        last_episode_at: None,
        last_episode_failed: false,
        last_attempt: 0,
        attached_at: None,
    };

    // Wait for the first connection.
    match driver.await_attach(&backoff).await {
        Wake::Shutdown | Wake::Close => {
            driver.shutdown().await;
            return;
        }
        Wake::Attached => {}
    }

    // Attached: reconnect on disconnect for the rest of the driver's lifetime.
    loop {
        let exit = driver.attached_loop(&backoff).await;
        match exit {
            Exit::Shutdown => {
                driver.shutdown().await;
                return;
            }
            Exit::Close(reply) => {
                driver.shutdown().await;
                let _ = reply.send(());
                return;
            }
            Exit::Disconnected => {
                // Auto reconnect. On budget exhaustion the driver stays alive
                // (status `Failed`) and serves later manual `Reconnect` commands.
                match driver.connect(&backoff, true).await {
                    Ok(()) => {}
                    // The user asked to close mid-episode: stop now instead of
                    // parking in the command loop. A failed attempt whose
                    // notification stream merely closed is NOT a user close, so
                    // it parks in `Failed` and can be retried manually (AC-5).
                    Err(_) if *driver.closed_rx.borrow() => {
                        driver.shutdown().await;
                        return;
                    }
                    Err(error) => {
                        // A budget-exhausted episode already published `Failed`;
                        // republishing keeps the promise that a parked driver
                        // reports why it stopped even for other error variants.
                        driver.core.set_status(ResumeStatus::Failed {
                            reason: error.to_string(),
                        });
                        match driver.await_attach(&backoff).await {
                            Wake::Shutdown | Wake::Close => {
                                driver.shutdown().await;
                                return;
                            }
                            Wake::Attached => {}
                        }
                    }
                }
            }
        }
    }
}

/// Forward the events this envelope makes contiguous, keeping the control
/// notification (`attachment.opened`) out of the projection. Returns whether the
/// offer opened a live gap or overflowed, signalling the driver to reattach.
async fn forward(
    core: &Arc<Core>,
    closed: &mut watch::Receiver<bool>,
    delivery: &mut Delivery,
    envelope: NotificationEnvelope,
) -> bool {
    let offer = delivery.offer(envelope);
    // A live gap or overflow sets `offer.need_attach`; the driver repairs it.
    for event in offer.deliver {
        let seq = event.seq;
        if event.method == "attachment.opened" {
            // The control notification advances `last_seq` and is deduped but is
            // not part of the consumer's projection.
            core.last_seq
                .store(seq.unwrap_or_else(|| delivery.last_seq()), Ordering::SeqCst);
            continue;
        }
        let seq = event.seq;
        if !push_event(core, closed, event).await {
            break;
        }
        // Record this event's own position after its successful push: an attempt
        // cancelled mid-batch must resume after the last event the consumer
        // actually saw, not after the whole batch.
        core.last_seq
            .store(seq.unwrap_or_else(|| delivery.last_seq()), Ordering::SeqCst);
    }
    offer.need_attach
}

/// Deliver one non-control event and record its position.
async fn deliver_one(
    core: &Arc<Core>,
    closed: &mut watch::Receiver<bool>,
    delivery: &Delivery,
    event: NotificationEnvelope,
) -> bool {
    let seq = event.seq;
    if !push_event(core, closed, event).await {
        return false;
    }
    core.last_seq
        .store(seq.unwrap_or_else(|| delivery.last_seq()), Ordering::SeqCst);
    true
}

/// Push one event to the projection, backpressuring on a slow consumer but still
/// honouring `close`.
async fn push_event(
    core: &Arc<Core>,
    closed: &mut watch::Receiver<bool>,
    event: NotificationEnvelope,
) -> bool {
    // Clone the sender under a short lock; the guard must not cross the await.
    let sender = { core.events_tx.lock().unwrap().clone() };
    let Some(sender) = sender else {
        return false;
    };
    tokio::select! {
        result = sender.send(event) => result.is_ok(),
        _ = closed.changed() => false,
    }
}

/// Spawn one request on the live connection and report its outcome back.
fn spawn_request(
    core: &Arc<Core>,
    tasks: &mut JoinSet<TaskResult>,
    client: Client,
    slot: Arc<PendingSlot>,
    epoch: u64,
) {
    // A slot is spawned at most once at a time. The resend path and a queued
    // `Command::Request` can both name the same slot; whichever arrives second
    // must not open a second request with the same idempotency key.
    if slot.abandoned.load(Ordering::SeqCst) || slot.in_flight.swap(true, Ordering::SeqCst) {
        return;
    }
    // One send per slot per connection: a queued `Command::Request` may be read
    // after the resend's task already finished, and must not send again.
    if slot.last_epoch.swap(epoch, Ordering::SeqCst) == epoch {
        slot.in_flight.store(false, Ordering::SeqCst);
        return;
    }
    // Pin the attempt start so `mark_sent` records the actual send time rather
    // than slot creation, which matters when a pre-seeded slot is resent.
    slot.begin_attempt();
    let token = slot.token;
    let method = slot.method.clone();
    let params = slot.params.clone();
    let timeout = core.request_timeout;
    let guard = core.active_guard();
    tasks.spawn(async move {
        let _guard = guard;
        let result = client.request_with_timeout(&method, params, timeout).await;
        TaskResult {
            epoch,
            token,
            result,
        }
    });
}

/// Whether a task result from `epoch` may still affect the connection that is
/// now at `current`. Results from any older epoch are dropped (rule 10: no
/// rewind), so a request that raced in from a previous connection cannot
/// remove or answer a slot on the live one.
fn accept_result(epoch: u64, current: u64) -> bool {
    epoch == current
}

/// Classify one finished request per rule 5: success removes and replies; a
/// transient failure is recorded and left pending; any other error removes and
/// replies. A sent failure that can no longer be resent idempotently is answered
/// immediately instead of waiting for the next connection.
///
/// `backoff` is the driver's schedule; its base delay approximates the delay
/// that would precede the next attempt.
fn handle_task_result(core: &Arc<Core>, backoff: &Backoff, result: TaskResult) {
    // The task that owned this slot has finished, whatever the epoch. Clearing
    // the flag before the epoch check keeps a slot resendable after a stale
    // result is dropped.
    if let Some(slot) = core.pending.lock().unwrap().get(result.token) {
        slot.in_flight.store(false, Ordering::SeqCst);
    }
    if !accept_result(result.epoch, core.epoch.load(Ordering::SeqCst)) {
        // A stale result from a previous connection.
        return;
    }
    match result.result {
        Ok(value) => {
            if let Some(slot) = core.pending.lock().unwrap().remove(result.token) {
                slot.reply(Ok(value));
            }
        }
        Err(error) => {
            let transient = matches!(
                &error,
                ClientError::NotSent { .. }
                    | ClientError::Timeout { .. }
                    | ClientError::Disconnected { .. }
            );
            if transient {
                // `NotSent` never marks the request sent and always stays for the
                // next connection. A sent `Timeout`/`Disconnected` is decided by
                // rule 5 with a permissive `next_delay` approximation (the base
                // delay), so a request that can no longer be resent idempotently
                // is answered immediately instead of lingering until the next
                // connection.
                let sent = matches!(
                    &error,
                    ClientError::Timeout { sent: true, .. }
                        | ClientError::Disconnected { sent: true }
                );
                let Some(slot) = core.pending.lock().unwrap().get(result.token) else {
                    return;
                };
                if sent {
                    slot.mark_sent();
                    let next_delay = backoff.delay_for(1);
                    if decide(&slot, now_millis(), next_delay) == RetryDecision::ReturnOriginal {
                        if let Some(slot) = core.pending.lock().unwrap().remove(result.token) {
                            slot.reply(Err(error));
                        }
                        return;
                    }
                }
                *slot.last_error.lock().unwrap() = Some(error);
            } else if let Some(slot) = core.pending.lock().unwrap().remove(result.token) {
                slot.reply(Err(error));
            }
        }
    }
}

/// Publish `Failed` and return the error.
fn fail(core: &Arc<Core>, error: ClientError) -> Result<(), ClientError> {
    core.set_status(ResumeStatus::Failed {
        reason: error.to_string(),
    });
    Err(error)
}

/// Whether an attach failure is final (not retried).
fn is_unsupported(error: &ClientError) -> bool {
    matches!(
        error,
        ClientError::Server {
            code: rsia_protocol::ErrorCode::NotImplemented,
            ..
        } | ClientError::Server {
            code: rsia_protocol::ErrorCode::MethodNotFound,
            ..
        }
    )
}

/// The typed fields of an `attachment.opened` control payload.
struct OpenedView {
    attachment_id: AttachmentId,
    /// Highest `seq` the replay covers; `0` when absent (nothing replayed).
    replayed_through: u64,
}

impl OpenedView {
    /// Decode the payload in one place. `None` for any other notification
    /// method or a malformed attachment id; `replayed_through` defaults to `0`.
    fn from_envelope(envelope: &NotificationEnvelope) -> Option<Self> {
        if envelope.method != "attachment.opened" {
            return None;
        }
        let attachment_id = envelope
            .payload
            .get("attachment_id")
            .and_then(|value| serde_json::from_value::<AttachmentId>(value.clone()).ok())?;
        let replayed_through = envelope
            .payload
            .get("replayed_through")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        Some(Self {
            attachment_id,
            replayed_through,
        })
    }
}

/// The deadline for a replay that is still in progress, re-armed from now so a
/// stale deadline from a previous replay cannot fire against a new one.
fn arm_replay_deadline(delivery: &Delivery, timeout: Duration) -> Option<Instant> {
    if delivery.is_replaying() {
        Some(Instant::now() + timeout)
    } else {
        None
    }
}

/// A select-ready future that resolves at `deadline`, or never when `deadline`
/// is `None` (no replay in progress).
async fn replay_timer(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending::<()>().await,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use rsia_protocol::SessionId;
    use serde_json::json;
    use tokio::sync::{mpsc, oneshot, watch};

    use super::{Command, Core, TaskResult, accept_result, drain_commands, handle_task_result};
    use crate::resume::backoff::Backoff;
    use crate::resume::core::StatusCell;
    use crate::resume::pending::PendingSet;
    use crate::{ClientError, ResumeOptions, ResumeStatus};

    /// A minimal `Core` at the given `epoch`, `last_seq = 7`, `Attached`.
    fn core(epoch: u64) -> Arc<Core> {
        let (events_tx, _rx) = mpsc::channel(1);
        let (status_tx, _) = watch::channel(ResumeStatus::Connecting);
        let (closed_tx, _closed_rx) = watch::channel(false);
        let (replay_tx, _) = watch::channel(None);
        Arc::new(Core {
            session_id: SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").unwrap(),
            options: ResumeOptions::default(),
            close_timeout: Duration::from_secs(1),
            request_timeout: Duration::from_secs(1),
            status: std::sync::Mutex::new(StatusCell::new(ResumeStatus::Attached)),
            status_tx,
            closed_tx,
            replay_tx,
            events_tx: std::sync::Mutex::new(Some(events_tx)),
            pending: std::sync::Mutex::new(PendingSet::default()),
            last_seq: std::sync::atomic::AtomicU64::new(7),
            epoch: std::sync::atomic::AtomicU64::new(epoch),
            active: std::sync::atomic::AtomicUsize::new(0),
            backoff_seed: 0,
        })
    }

    #[test]
    fn accept_result_rejects_any_non_current_epoch() {
        assert!(accept_result(2, 2));
        assert!(!accept_result(1, 2));
        assert!(!accept_result(3, 2));
    }

    /// The public API gives `ResumeClient` one `&mut` owner, so a real caller
    /// cannot queue a `Reconnect` and then call `close` on the same client.
    /// This exercises the shutdown drain directly: every queued command is
    /// answered so no caller waits on a stopping driver.
    #[tokio::test]
    async fn shutdown_answers_every_queued_command() {
        let core = core(0);
        let (tx, mut rx) = mpsc::channel(4);
        let (connect_tx, connect_rx) = oneshot::channel();
        tx.send(Command::Connect { reply: connect_tx })
            .await
            .unwrap();
        let (reconnect_tx, reconnect_rx) = oneshot::channel();
        tx.send(Command::Reconnect {
            requested_at: tokio::time::Instant::now(),
            reply: reconnect_tx,
        })
        .await
        .unwrap();
        let (close_tx, close_rx) = oneshot::channel();
        tx.send(Command::Close { reply: close_tx }).await.unwrap();
        // A request queued while the driver is stopping must be answered, not
        // left awaiting a reply that will never arrive.
        let slot = core
            .pending
            .lock()
            .unwrap()
            .insert("turn.start".to_string(), json!({}), None);
        let token = slot.token;
        let (request_tx, request_rx) = oneshot::channel();
        *slot.reply.lock().unwrap() = Some(request_tx);
        tx.send(Command::Request {
            slot: std::sync::Arc::clone(&slot),
        })
        .await
        .unwrap();

        drain_commands(&core, &mut rx);

        assert!(matches!(
            connect_rx.await.unwrap(),
            Err(ClientError::Closed)
        ));
        assert!(matches!(
            reconnect_rx.await.unwrap(),
            Err(ClientError::Closed)
        ));
        close_rx.await.unwrap();
        assert!(matches!(
            request_rx.await.unwrap(),
            Err(ClientError::Disconnected { sent: false })
        ));
        assert!(core.pending.lock().unwrap().get(token).is_none());
    }

    #[test]
    fn a_stale_task_result_is_dropped_and_leaves_the_slot_pending() {
        let core = core(2);
        let slot = core
            .pending
            .lock()
            .unwrap()
            .insert("turn.start".to_string(), json!({}), None);
        let token = slot.token;
        let (reply_tx, mut reply_rx) = oneshot::channel();
        *slot.reply.lock().unwrap() = Some(reply_tx);

        handle_task_result(
            &core,
            &Backoff::new(&core.options),
            TaskResult {
                epoch: 1,
                token,
                result: Ok(json!({ "stale": true })),
            },
        );

        // The slot survives and its reply channel is untouched.
        assert!(core.pending.lock().unwrap().get(token).is_some());
        assert!(reply_rx.try_recv().is_err());
        // Status and resume position are unchanged.
        assert_eq!(core.status_now(), ResumeStatus::Attached);
        assert_eq!(core.last_seq.load(Ordering::SeqCst), 7);
    }
}
