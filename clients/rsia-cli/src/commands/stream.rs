//! Streaming turn runner: connect, resume, run one turn, map to an exit code.

use std::path::PathBuf;

use rsia_client::{
    ClientError, ReconnectPlan, ResumeClient, ResumeEvents, ResumeOptions, ResumeState,
    ResumeStatus, Transport,
};
use rsia_protocol::{ErrorCode, MessageId, NotificationEnvelope, SessionId, TurnEndReason, TurnId};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tokio::sync::mpsc;

use super::approval::ApprovalGate;
use super::diagnostics::Diagnostics;
use super::{CliError, connect_options};

/// Resume options for a single-turn CLI command: one connect attempt.
#[must_use]
pub fn resume_options() -> ResumeOptions {
    ResumeOptions {
        initial_max_attempts: Some(1),
        ..ResumeOptions::default()
    }
}

/// Build the resume client for `socket`, resuming `session` at `last_seq`.
#[must_use]
pub fn open_stream(
    socket: PathBuf,
    session: SessionId,
    last_seq: u64,
) -> (ResumeClient, ResumeEvents) {
    let plan = ReconnectPlan {
        make_transport: Box::new(move || Ok(Transport::Unix(socket.clone()))),
        connect: connect_options(),
    };
    let state = ResumeState {
        session_id: session,
        last_seq,
        pending: Vec::new(),
    };
    ResumeClient::new(plan, state, resume_options())
}

/// One finished turn, parsed from a `turn.finished` payload.
#[derive(Debug, Clone, PartialEq)]
pub struct TurnOutcome {
    /// The turn this payload closes.
    pub turn_id: TurnId,
    /// Why the turn ended.
    pub reason: TurnEndReason,
    /// The final assistant message, when one was produced.
    pub output_message_id: Option<MessageId>,
    /// The usage object, when the daemon reported one.
    pub usage: Option<Value>,
    /// A terminal error code, for example `estop_active`.
    pub error_code: Option<ErrorCode>,
}

impl TurnOutcome {
    /// Parse a `turn.finished` payload; optional fields may be absent or null.
    ///
    /// # Errors
    ///
    /// [`CliError::Io`] when a required field is missing or malformed.
    pub fn from_payload(payload: &Value) -> Result<Self, CliError> {
        let turn_id = required(payload, "turn_id")?;
        let reason = required(payload, "reason")?;
        let output_message_id = optional(payload, "output_message_id")?;
        let usage = payload
            .get("usage")
            .filter(|value| !value.is_null())
            .cloned();
        let error_code = optional(payload, "error_code")?;
        Ok(Self {
            turn_id,
            reason,
            output_message_id,
            usage,
            error_code,
        })
    }
}

fn required<T: DeserializeOwned>(payload: &Value, field: &str) -> Result<T, CliError> {
    serde_json::from_value(payload.get(field).cloned().unwrap_or(Value::Null)).map_err(|error| {
        CliError::Io(format!(
            "turn.finished missing or invalid `{field}`: {error}"
        ))
    })
}

fn optional<T: DeserializeOwned>(payload: &Value, field: &str) -> Result<Option<T>, CliError> {
    match payload.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => serde_json::from_value(value.clone())
            .map(Some)
            .map_err(|error| CliError::Io(format!("turn.finished invalid `{field}`: {error}"))),
    }
}

/// The frozen process exit code for a finished turn (spec 41 §3).
///
#[must_use]
pub fn exit_code_for_turn(outcome: &TurnOutcome) -> u8 {
    match outcome.reason {
        TurnEndReason::Completed | TurnEndReason::Forked => 0,
        TurnEndReason::Cancelled => {
            if outcome.error_code == Some(ErrorCode::EstopActive) {
                crate::cli::exit_code_for_code(ErrorCode::EstopActive)
            } else {
                130
            }
        }
        TurnEndReason::Failed | TurnEndReason::BudgetExceeded => 1,
    }
}

/// Interrupt sources the runner selects over.
pub enum Interrupts {
    /// SIGINT delivered by a spawned forwarding task.
    CtrlC(mpsc::Receiver<()>),
    /// A test-injected channel.
    Channel(mpsc::Receiver<()>),
}

impl Interrupts {
    /// The next interrupt, or `None` once the source is closed.
    pub async fn recv(&mut self) -> Option<()> {
        match self {
            Self::CtrlC(rx) => rx.recv().await,
            Self::Channel(rx) => rx.recv().await,
        }
    }

    /// One task that loops on SIGINT and forwards each event.
    #[must_use]
    pub fn ctrl_c() -> Interrupts {
        let (tx, rx) = mpsc::channel(1);
        tokio::spawn(async move {
            loop {
                if tokio::signal::ctrl_c().await.is_err() {
                    break;
                }
                if tx.send(()).await.is_err() {
                    break;
                }
            }
        });
        Interrupts::CtrlC(rx)
    }

    /// A channel-driven source for tests.
    #[must_use]
    pub fn channel() -> (Interrupts, mpsc::Sender<()>) {
        let (tx, rx) = mpsc::channel(16);
        (Interrupts::Channel(rx), tx)
    }
}

/// Drive one turn to `turn.finished`, answering approvals and honouring
/// interrupts (spec 41 §4).
///
/// # Errors
///
/// [`CliError::Interrupted`] on a second interrupt, [`CliError::Io`] when the
/// event stream ends before `turn.finished` or the session fails to reconnect.
pub async fn wait_turn(
    events: &mut ResumeEvents,
    client: &mut ResumeClient,
    turn_id: TurnId,
    gate: &ApprovalGate,
    on_notification: &mut dyn FnMut(&NotificationEnvelope) -> Result<(), CliError>,
    on_interrupt: &mut Interrupts,
    diagnostics: &Diagnostics,
) -> Result<TurnOutcome, CliError> {
    let mut status = client.watch_status();
    let mut interrupted = false;
    let mut interrupts_open = true;

    loop {
        tokio::select! {
            event = events.recv() => match event {
                Ok(envelope) => {
                    diagnostics.observe(&envelope);
                    if envelope.method == "approval.requested" {
                        gate.respond(client, &envelope.payload).await?;
                    }
                    if envelope.method == "turn.finished" {
                        return TurnOutcome::from_payload(&envelope.payload);
                    }
                    on_notification(&envelope)?;
                }
                Err(_) => {
                    return Err(CliError::Io(
                        "event stream ended before turn.finished".to_string(),
                    ));
                }
            },
            changed = status.changed() => match changed {
                Ok(()) => {
                    let current = status.borrow().clone();
                    diagnostics.status(&current);
                    match current {
                        ResumeStatus::Failed { reason } => {
                            return Err(CliError::Io(format!("session reconnect failed: {reason}")));
                        }
                        ResumeStatus::Closed => {
                            return Err(CliError::Io("session closed".to_string()));
                        }
                        _ => {}
                    }
                },
                Err(_) => {
                    return Err(CliError::Io("status stream ended".to_string()));
                }
            },
            interrupt = on_interrupt.recv(), if interrupts_open => match interrupt {
                Some(()) => {
                    if interrupted {
                        return Err(CliError::Interrupted);
                    }
                    interrupted = true;
                    let cancel_key = super::mint_idempotency_key()?;
                    if let Err(error) = client
                        .request("turn.cancel", json!({ "turn_id": turn_id }), Some(cancel_key))
                        .await
                    {
                        // A cancel during a mid-turn reconnect can come back
                        // `Disconnected` (the resume connection is not up yet).
                        // That is not a process failure: keep `interrupted` set
                        // and wait for `turn.finished`, which ends as `Cancelled`
                        // (130). Only a resume failure below maps to exit 1.
                        if !matches!(error, ClientError::Disconnected { .. }) {
                            return Err(CliError::from_client(error));
                        }
                    }
                    diagnostics.interrupt(turn_id);
                }
                None => interrupts_open = false,
            },
        }
    }
}
