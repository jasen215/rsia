//! `rsia chat`: the interactive turn loop (spec 41 §4).

use std::io::{IsTerminal, Write};
use std::sync::Arc;

use rsia_client::{ResumeClient, ResumeStatus};
use rsia_protocol::{
    ClientId, Disposition, NotificationEnvelope, SessionHandle, SessionId, TurnId, TurnReceipt,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt};
use tokio::sync::mpsc;

use crate::cli::{GlobalArgs, OutputMode};

use super::ask::{self, ResolvedContext, resolve_context};
use super::client::connect_one_shot;
use super::diagnostics::Diagnostics;
use super::stream::{Interrupts, TurnOutcome, open_stream};
use super::tool_step::ToolSteps;
use super::{CliError, failure_envelope, success_envelope, write_json};

/// One action the interactive loop reacts to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChatAction {
    /// Send a line as a new turn.
    Send(String),
    /// Cancel the running turn.
    CancelTurn,
    /// Clear an idle draft.
    ClearDraft,
    /// Nothing to do (idle with no draft).
    Noop,
    /// Exit the loop (Ctrl-D on an empty line).
    Exit,
}

/// The chat loop's state: a buffered draft line and the resume status. Whether
/// a turn is running lives in `running: Option<TurnId>` at the call site; this
/// type is the single source of the draft/status pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatState {
    pub draft: Option<String>,
    pub status: ResumeStatus,
}

impl ChatState {
    /// Accept one typed line: `Some(line)` when attached and ready to send,
    /// else `None` (a line while reconnecting is dropped and the draft kept).
    pub fn accept_line(&mut self, line: &str) -> Option<String> {
        if self.status == ResumeStatus::Attached {
            Some(line.to_string())
        } else {
            None
        }
    }

    /// Record a status change. `Reconnecting` stops input and keeps the draft;
    /// `Attached` resumes.
    pub fn on_status(&mut self, status: ResumeStatus) {
        self.status = status;
    }

    /// React to Ctrl-C. A running turn is always cancelled; an idle turn clears
    /// a buffered draft; idle with no draft is a no-op.
    pub fn on_interrupt(&mut self, running: bool) -> ChatAction {
        if running {
            ChatAction::CancelTurn
        } else if self.draft.take().is_some() {
            ChatAction::ClearDraft
        } else {
            ChatAction::Noop
        }
    }
}

/// `rsia chat` (and bare `rsia`): loop over stdin, one turn per line.
pub async fn run(connection: GlobalArgs, interrupts: Interrupts) -> u8 {
    let is_tty = std::io::stdin().is_terminal();
    run_with_reader(
        connection,
        tokio::io::BufReader::new(tokio::io::stdin()),
        interrupts,
        is_tty,
    )
    .await
}

/// The chat loop over an arbitrary async reader, for tests and `run`.
pub async fn run_with_reader<R: AsyncBufRead + Unpin + Send + 'static>(
    connection: GlobalArgs,
    reader: R,
    interrupts: Interrupts,
    is_tty: bool,
) -> u8 {
    if !is_tty {
        eprintln!("non-interactive: use `rsia ask <prompt>`");
        return 2;
    }
    match run_chat(&connection, reader, interrupts).await {
        Ok(code) => code,
        Err(error) => {
            if connection.output.mode == OutputMode::Json {
                write_json(&failure_envelope(&error));
            }
            eprintln!("{error}");
            error.exit_code()
        }
    }
}

/// Create one session, resume it, and run one turn per input line until EOF.
async fn run_chat<R: AsyncBufRead + Unpin + Send + 'static>(
    connection: &GlobalArgs,
    reader: R,
    mut interrupts: Interrupts,
) -> Result<u8, CliError> {
    let mode = connection.output.mode;
    let json = mode == OutputMode::Json;

    let ResolvedContext {
        root,
        socket,
        agent_id,
        workspace_id,
        cwd,
        mut gate,
    } = resolve_context(connection, true)?;
    let diagnostics = Diagnostics::new(connection.output.verbose);
    diagnostics.socket(&socket);

    await_activation(
        super::service::ensure_started(connection, &socket, &root, true),
        &mut interrupts,
    )
    .await?;

    // A shared line channel: one reader task feeds both the chat loop and the
    // approval prompt, so a raw stdin read never races the reader that owns
    // stdin. The loop keeps reading while a turn runs so a typed line can steer
    // it (spec 145 §3.7); an approval prompt still gets the next line because
    // `respond` holds this mutex for the duration of its read.
    let (line_tx, line_rx) = mpsc::channel::<String>(16);
    let line_rx = Arc::new(tokio::sync::Mutex::new(line_rx));
    gate.prompt = Some(Arc::clone(&line_rx));
    tokio::spawn(read_lines(reader, line_tx));

    // One key for `session.create`; each turn mints its own.
    let key = super::mint_idempotency_key()?;
    let client_id = ClientId::new();

    let client = connect_one_shot(connection).await?;
    let result = client
        .request(
            "session.create",
            json!({
                "agent_id": agent_id,
                "workspace_id": workspace_id.map(|id| id.to_string()),
                "cwd": cwd.display().to_string(),
                "client_id": client_id,
                "idempotency_key": key.as_str(),
            }),
        )
        .await
        .map_err(CliError::from_client)?;
    let _ = client.close().await;
    let handle: SessionHandle = serde_json::from_value(result)
        .map_err(|error| CliError::Io(format!("invalid session.create result: {error}")))?;
    diagnostics.session(handle.session_id);

    let (mut client, mut events) = open_stream(socket, handle.session_id, handle.last_seq);
    client.connect().await.map_err(CliError::from_client)?;

    let mut status = client.watch_status();
    let mut state = ChatState {
        draft: None,
        status: ResumeStatus::Attached,
    };
    let mut running: Option<TurnId> = None;
    // A line typed while a turn runs steers it, but only once the turn has
    // emitted an event. Input buffered before the turn says anything is held
    // back so an approval prompt (the same line stream) can claim it first.
    let mut turn_streaming = false;
    let mut turns: Vec<Value> = Vec::new();
    let mut tool_steps = ToolSteps::default();
    let mut interrupts_open = true;

    loop {
        tokio::select! {
            line = async { line_rx.lock().await.recv().await }, if running.is_none() || turn_streaming => {
                match line {
                    Some(line) => {
                        let line = line.trim_end().to_string();
                        if line.is_empty() {
                            continue;
                        }
                        if let Some(prompt) = state.accept_line(&line) {
                            super::user_input::show(connection.output, &prompt);
                            if submit_line(
                                &mut client,
                                &mut state,
                                &mut running,
                                prompt,
                                &diagnostics,
                            )
                            .await?
                            {
                                turn_streaming = false;
                            }
                        }
                    }
                    None => {
                        let _ = client.close().await;
                        if json {
                            write_json(&success_envelope(chat_data(handle.session_id, &turns)));
                        }
                        return Ok(0);
                    }
                }
            }
            event = events.recv() => {
                match event {
                    Ok(envelope) => {
                        turn_streaming = true;
                        diagnostics.observe(&envelope);
                        if envelope.method == "approval.requested" {
                            gate.respond(&mut client, &envelope.payload).await?;
                        } else if envelope.method == "turn.finished" {
                            let outcome = TurnOutcome::from_payload(&envelope.payload)?;
                            running = None;
                            if json {
                                turns.push(turn_object(&outcome));
                            } else {
                                println!();
                            }
                            maybe_send_draft(&mut client, &mut state, &mut running, &diagnostics)
                                .await?;
                        } else {
                            stream_delta(mode, &envelope);
                            if !json
                                && !connection.output.quiet
                                && let Some(line) =
                                    tool_steps.line(&envelope.method, &envelope.payload)
                            {
                                eprintln!("{line}");
                            }
                        }
                    }
                    Err(_) => {
                        return Err(CliError::Io(
                            "event stream ended before turn.finished".to_string(),
                        ));
                    }
                }
            }
            changed = status.changed() => {
                match changed {
                    Ok(()) => {
                        let current = status.borrow().clone();
                        state.on_status(current.clone());
                        diagnostics.status(&current);
                        match current {
                            ResumeStatus::Failed { reason } => {
                                return Err(CliError::Io(format!(
                                    "session reconnect failed: {reason}"
                                )));
                            }
                            ResumeStatus::Closed => {
                                return Err(CliError::Io("session closed".to_string()));
                            }
                            ResumeStatus::Attached => {
                                maybe_send_draft(
                                    &mut client,
                                    &mut state,
                                    &mut running,
                                    &diagnostics,
                                )
                                .await?;
                            }
                            _ => {}
                        }
                    }
                    Err(_) => return Err(CliError::Io("status stream ended".to_string())),
                }
            }
            interrupt = interrupts.recv(), if interrupts_open => {
                match interrupt {
                    Some(()) => {
                        match state.on_interrupt(running.is_some()) {
                            ChatAction::CancelTurn => {
                                if let Some(turn_id) = running {
                                    client
                                        .request(
                                            "turn.cancel",
                                            json!({ "turn_id": turn_id }),
                                            Some(key.clone()),
                                        )
                                        .await
                                        .map_err(CliError::from_client)?;
                                    diagnostics.interrupt(turn_id);
                                }
                            }
                            ChatAction::ClearDraft
                            | ChatAction::Noop
                            | ChatAction::Send(_)
                            | ChatAction::Exit => {}
                        }
                    }
                    None => interrupts_open = false,
                }
            }
        }
    }
}

/// Race activation against an already-installed interrupt source.
///
/// `main` creates `Interrupts::ctrl_c()` before `chat::run`, so SIGINT is
/// forwarded into the loop's channel instead of terminating the process.
/// During activation that channel has no other reader; consume the interrupt
/// here and return the documented 130 without stopping a service that has
/// already started.
async fn await_activation<F>(future: F, interrupts: &mut Interrupts) -> Result<(), CliError>
where
    F: std::future::Future<Output = Result<(), CliError>>,
{
    tokio::pin!(future);
    tokio::select! {
        result = &mut future => result,
        interrupt = interrupts.recv() => match interrupt {
            Some(()) => Err(CliError::Interrupted),
            // A closed source cannot deliver another interrupt.
            None => future.await,
        },
    }
}

/// Read lines from `reader` and forward them on `tx` until EOF or an error.
async fn read_lines<R: AsyncBufRead + Unpin>(reader: R, tx: mpsc::Sender<String>) {
    let mut lines = reader.lines();
    while let Ok(Some(line)) = lines.next_line().await {
        if tx.send(line).await.is_err() {
            break;
        }
    }
}

/// Start one turn for `prompt` on the shared resume client.
async fn start_turn(
    client: &mut ResumeClient,
    running: &mut Option<TurnId>,
    prompt: &str,
    diagnostics: &Diagnostics,
) -> Result<bool, CliError> {
    let request_id = ulid::Ulid::new().to_string();
    let input = ask::turn_input(prompt, &request_id);
    // A key names one command (feature 15), so every turn mints its own; a
    // reconnect resends the stored request and keeps this key.
    let key = super::mint_idempotency_key()?;
    let result = client
        .request("turn.start", input, Some(key))
        .await
        .map_err(CliError::from_client)?;
    let receipt: TurnReceipt = serde_json::from_value(result)
        .map_err(|error| CliError::Io(format!("invalid turn.start result: {error}")))?;
    match receipt.disposition {
        // The daemon folded the message into the already-running turn; the
        // current turn id is unchanged and the depth is the observable result
        // (spec 145 §3.7). stdout stays model text only.
        Disposition::Queued => eprintln!("queued: {}", receipt.queue_depth),
        Disposition::Started | Disposition::Replayed => {
            *running = Some(receipt.turn_id);
            diagnostics.turn(receipt.turn_id);
            return Ok(true);
        }
    }
    Ok(false)
}

/// Send the buffered draft while attached.
///
/// A running turn no longer blocks the send: the message is submitted as a
/// steer and the daemon queues it into that turn (spec 145 §3.7).
async fn maybe_send_draft(
    client: &mut ResumeClient,
    state: &mut ChatState,
    running: &mut Option<TurnId>,
    diagnostics: &Diagnostics,
) -> Result<(), CliError> {
    if state.status == ResumeStatus::Attached
        && let Some(draft) = state.draft.take()
    {
        submit_line(client, state, running, draft, diagnostics).await?;
    }
    Ok(())
}

/// Submit one line, keeping it in the draft when the daemon refuses it.
///
/// A full queue or a rejected message is an ordinary answer the user should
/// see and retry; only a transport failure tears the session down (spec 145
/// §3.5).
async fn submit_line(
    client: &mut ResumeClient,
    state: &mut ChatState,
    running: &mut Option<TurnId>,
    prompt: String,
    diagnostics: &Diagnostics,
) -> Result<bool, CliError> {
    match start_turn(client, running, &prompt, diagnostics).await {
        Ok(started) => Ok(started),
        Err(error @ CliError::Server { .. }) => {
            eprintln!("{error}");
            state.draft = Some(prompt);
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

/// One finished turn in the `--json` buffer shape.
fn turn_object(outcome: &TurnOutcome) -> Value {
    json!({
        "turn_id": outcome.turn_id,
        "reason": outcome.reason,
        "output_message_id": outcome.output_message_id,
        "usage": outcome.usage,
    })
}

/// The `--json` `data` object: one session and its finished turns.
fn chat_data(session: SessionId, turns: &[Value]) -> Value {
    json!({ "session_id": session, "turns": turns })
}

/// Stream one `message.delta` in text mode; `--json` buffers instead.
fn stream_delta(mode: OutputMode, envelope: &NotificationEnvelope) {
    if mode == OutputMode::Json {
        return;
    }
    if envelope.method == "message.delta"
        && let Some(delta) = envelope.payload.get("text").and_then(Value::as_str)
    {
        print!("{delta}");
        let _ = std::io::stdout().flush();
    }
}

#[cfg(test)]
mod tests {
    use std::future::pending;

    use crate::commands::stream::Interrupts;

    use super::await_activation;

    #[tokio::test]
    async fn activation_stops_on_an_interrupt_with_exit_130() {
        let (mut interrupts, tx) = Interrupts::channel();
        tx.send(()).await.unwrap();
        let error = await_activation(pending(), &mut interrupts)
            .await
            .unwrap_err();
        assert_eq!(error.exit_code(), 130);
    }
}
