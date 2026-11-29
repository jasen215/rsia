//! `rsia session attach`: follow a session's event stream (spec 41 §5).

use std::collections::BTreeSet;
use std::io::IsTerminal;

use rsia_client::ResumeStatus;
use rsia_protocol::{NotificationEnvelope, SessionId};
use serde_json::{Value, json};

use crate::cli::{ApprovalPolicy, GlobalArgs, OutputMode};

use super::approval::ApprovalGate;
use super::diagnostics::Diagnostics;
use super::stream::{Interrupts, open_stream};
use super::{CliError, Ndjson, failure_envelope, success_envelope, write_json};

/// `rsia session attach <id>`: open a stream for `id` and follow notifications
/// until the attachment closes. No `session.create` and no `turn.start`.
pub async fn run(id: String, from_seq: u64, connection: GlobalArgs, interrupts: Interrupts) -> u8 {
    match run_attach(&id, from_seq, &connection, interrupts).await {
        Ok(code) => code,
        Err(error) => {
            match connection.output.mode {
                OutputMode::Ndjson => Ndjson.emit(&Ndjson::line_error(&error)),
                OutputMode::Json => write_json(&failure_envelope(&error)),
                _ => {}
            }
            eprintln!("{error}");
            error.exit_code()
        }
    }
}

async fn run_attach(
    id: &str,
    from_seq: u64,
    connection: &GlobalArgs,
    mut interrupts: Interrupts,
) -> Result<u8, CliError> {
    let mode = connection.output.mode;

    let session =
        SessionId::parse(id).map_err(|_| CliError::Usage(format!("invalid session id: {id}")))?;

    let is_tty = std::io::stdin().is_terminal();
    let policy = connection.approval_policy(is_tty).map_err(CliError::from)?;
    if policy == ApprovalPolicy::Ask && !is_tty {
        return Err(CliError::Usage(
            "--approval ask requires an interactive terminal".into(),
        ));
    }
    let gate = ApprovalGate {
        policy,
        allow: connection
            .allow_tool
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>(),
        prompt: None,
    };

    let socket = connection.socket().map_err(CliError::from)?;
    let diagnostics = Diagnostics::new(connection.output.verbose);
    diagnostics.socket(&socket);
    diagnostics.session(session);

    let (mut client, mut events) = open_stream(socket, session, from_seq - 1);
    client.connect().await.map_err(CliError::from_client)?;

    if mode == OutputMode::Ndjson {
        Ndjson.emit(&Ndjson::line_start(session, None));
    }

    let mut buffered: Vec<Value> = Vec::new();
    let mut status = client.watch_status();
    let mut interrupts_open = true;
    let mut code = 0u8;

    loop {
        tokio::select! {
            event = events.recv() => match event {
                Ok(envelope) => {
                    diagnostics.observe(&envelope);
                    if envelope.method == "approval.requested" {
                        gate.respond(&mut client, &envelope.payload).await?;
                        continue;
                    }
                    if envelope.method == "attachment.closed" {
                        break;
                    }
                    render_notification(mode, &envelope, &mut buffered);
                }
                Err(_) => break,
            },
            changed = status.changed() => match changed {
                Ok(()) => {
                    let current = status.borrow().clone();
                    diagnostics.status(&current);
                    match current {
                        ResumeStatus::Failed { reason } => {
                            eprintln!("session reconnect failed: {reason}");
                            code = 1;
                            break;
                        }
                        ResumeStatus::Closed => break,
                        _ => {}
                    }
                },
                Err(_) => break,
            },
            interrupt = interrupts.recv(), if interrupts_open => match interrupt {
                Some(()) => {
                    code = 130;
                    break;
                }
                None => interrupts_open = false,
            },
        }
    }

    if mode == OutputMode::Json {
        write_json(&success_envelope(attach_data(session, &buffered)));
    } else if mode == OutputMode::Ndjson {
        Ndjson.emit(&Ndjson::line_done(code));
    }

    let _ = client.close().await;
    Ok(code)
}

/// Render one notification: a text line, an NDJSON line, or a buffered object.
fn render_notification(
    mode: OutputMode,
    envelope: &NotificationEnvelope,
    buffered: &mut Vec<Value>,
) {
    match mode {
        OutputMode::Text | OutputMode::Plain => {
            let seq = envelope.seq.map_or_else(String::new, |seq| seq.to_string());
            println!("{seq} {} {}", envelope.method, summary_of(envelope));
        }
        OutputMode::Ndjson => Ndjson.emit(&Ndjson::line_notification(envelope)),
        OutputMode::Json => buffered.push(Ndjson::line_notification(envelope)),
    }
}

/// One notification's summary: the payload `text` when present, else compact
/// JSON.
fn summary_of(envelope: &NotificationEnvelope) -> String {
    if let Some(text) = envelope.payload.get("text").and_then(Value::as_str) {
        return text.to_string();
    }
    serde_json::to_string(&envelope.payload).unwrap_or_default()
}

/// The `--json` `data` object: the session id and every buffered notification.
fn attach_data(session: SessionId, events: &[Value]) -> Value {
    json!({ "session_id": session, "events": events })
}
