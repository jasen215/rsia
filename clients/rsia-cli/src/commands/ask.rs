//! `rsia ask`: create one session, run one turn, stream the answer (spec 41 §4).

use std::collections::BTreeSet;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use rsia_client::attachment::{PreparedAttachment, prepare_path};
use rsia_protocol::attachment::MAX_TURN_ATTACHMENT_BYTES;
use rsia_protocol::{
    AddDirParams, AgentId, ClientId, ContentBlock, Disposition, MessageId, MessageRole,
    MessageSource, NotificationEnvelope, SessionHandle, SessionId, SessionMessage, Timestamp,
    TurnInput, TurnReceipt, WorkspaceId,
};
use serde_json::{Value, json};

use crate::cli::{ApprovalPolicy, GlobalArgs, OutputMode, environment_workspace};
use crate::workspace::{
    Catalog, Profile, ResolutionError, ResolutionInput, RootWarnings, WorkspaceResolution, resolve,
};

use super::approval::ApprovalGate;
use super::client::connect_one_shot;
use super::diagnostics::Diagnostics;
use super::stream::{Interrupts, TurnOutcome, exit_code_for_turn, open_stream, wait_turn};
use super::tool_step::ToolSteps;
use super::{CliError, Ndjson, failure_envelope, success_envelope, write_json};

static ROOT_WARNINGS: LazyLock<RootWarnings> = LazyLock::new(RootWarnings::default);

/// Build the `session.create` params both `ask` and `chat` send.
pub(crate) fn session_create_params(
    agent_id: AgentId,
    workspace_id: Option<WorkspaceId>,
    cwd: &Path,
    client_id: ClientId,
    key: &str,
) -> Value {
    let mut params = json!({
        "agent_id": agent_id,
        "workspace_id": workspace_id.map(|id| id.to_string()),
        "cwd": cwd.display().to_string(),
        "client_id": client_id,
        "idempotency_key": key,
    });
    rsia_client::client_env::attach(&mut params);
    params
}

/// `rsia ask <prompt>`: create one session, run one turn, stream, and exit with
/// the turn's exit code.
pub async fn run(
    prompt: String,
    connection: GlobalArgs,
    stream: bool,
    add_dirs: Vec<AddDirParams>,
    attachments: Vec<PathBuf>,
    interrupts: Interrupts,
) -> u8 {
    match run_ask(
        &prompt,
        &connection,
        stream,
        &add_dirs,
        &attachments,
        interrupts,
    )
    .await
    {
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

/// Build the `turn.start` params (`TurnInput`) for one prompt.
#[must_use]
pub fn turn_input(prompt: &str, request_id: &str) -> Value {
    turn_input_with_dirs(prompt, request_id, Vec::new())
}

/// Build the `turn.start` params (`TurnInput`) with Turn-scoped `--add-dir`
/// roots (spec 45.2 §3.4).
#[must_use]
pub fn turn_input_with_dirs(prompt: &str, request_id: &str, add_dirs: Vec<AddDirParams>) -> Value {
    turn_input_with_attachments(prompt, request_id, add_dirs, &[])
}

/// Build the `turn.start` params with uploaded attachments.
///
/// The message carries the text prompt followed by one block per attachment, in
/// upload order; the manifest lists the same blobs so the daemon can check that
/// the two descriptions agree.
#[must_use]
pub fn turn_input_with_attachments(
    prompt: &str,
    request_id: &str,
    add_dirs: Vec<AddDirParams>,
    attachments: &[PreparedAttachment],
) -> Value {
    let mut content = vec![ContentBlock::Text {
        text: prompt.to_string(),
    }];
    content.extend(attachments.iter().map(PreparedAttachment::content_block));
    let blobs = attachments.iter().map(|item| item.blob.clone()).collect();
    let message = SessionMessage::new(
        MessageId::new(),
        MessageRole::User,
        content,
        MessageSource {
            producer: "rsia-cli".into(),
            form: None,
        },
        None,
        false,
        now_timestamp(),
    )
    .expect("a user message with validated attachments is valid");
    serde_json::to_value(TurnInput {
        request_id: request_id.to_string(),
        message,
        attachments: blobs,
        add_dirs,
        // `rsia ask` and `rsia chat` both submit through this builder: a busy
        // session queues the message into its running turn instead of failing
        // (spec 145 §3.7).
        steer_when_busy: true,
    })
    .expect("TurnInput always serializes")
}

fn prepare_attachments(paths: &[PathBuf]) -> Result<Vec<PreparedAttachment>, CliError> {
    let mut prepared = Vec::with_capacity(paths.len());
    let mut total = 0u64;
    for path in paths {
        let item = prepare_path(path).map_err(|error| CliError::Usage(error.to_string()))?;
        total = total.saturating_add(item.bytes.len() as u64);
        prepared.push(item);
    }
    if total > MAX_TURN_ATTACHMENT_BYTES {
        return Err(CliError::Usage(format!(
            "attachments total {total} bytes, limit {MAX_TURN_ATTACHMENT_BYTES}"
        )));
    }
    Ok(prepared)
}

/// The `--json` data object: one session and its single finished turn.
#[must_use]
pub fn ask_data(session: SessionId, outcome: &TurnOutcome) -> Value {
    json!({
        "session_id": session,
        "turn_id": outcome.turn_id,
        "reason": outcome.reason,
        "output_message_id": outcome.output_message_id,
        "usage": outcome.usage,
    })
}

/// The current Unix time in milliseconds.
///
/// The protocol's [`Timestamp`] exposes only `from_millis`/`as_millis` and no
/// `now()` constructor (crates/rsia-protocol/src/time.rs), so the CLI derives
/// the clock here rather than adding a wall-clock dependency to the protocol.
fn now_timestamp() -> Timestamp {
    let millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0);
    Timestamp::from_millis(millis)
}

async fn run_ask(
    prompt: &str,
    connection: &GlobalArgs,
    stream: bool,
    add_dirs: &[AddDirParams],
    attachments: &[PathBuf],
    mut interrupts: Interrupts,
) -> Result<u8, CliError> {
    let mode = connection.output.mode;
    // `--json` implies `--no-stream`; `--ndjson` implies `--stream` (spec 41 §3.2).
    let stream = match mode {
        OutputMode::Json => false,
        OutputMode::Ndjson => true,
        _ => stream,
    };

    let is_tty = std::io::stdin().is_terminal();
    let ResolvedContext {
        root: _,
        socket,
        agent_id,
        workspace_id,
        cwd,
        gate,
    } = resolve_context(connection, is_tty)?;
    let diagnostics = Diagnostics::new(connection.output.verbose);
    diagnostics.socket(&socket);
    let prepared = prepare_attachments(attachments)?;

    // One key and one client id for this invocation (spec 41 §3.4 rule 17).
    let key = super::mint_idempotency_key()?;
    let client_id = ClientId::new();

    // Create the session on a one-shot client, then close it.
    let client = connect_one_shot(connection).await?;
    let params = session_create_params(agent_id, workspace_id, &cwd, client_id, key.as_str());
    let result = client
        .request("session.create", params)
        .await
        .map_err(CliError::from_client)?;
    let _ = client.close().await;
    let handle: SessionHandle = serde_json::from_value(result)
        .map_err(|error| CliError::Io(format!("invalid session.create result: {error}")))?;
    diagnostics.session(handle.session_id);

    // Resume the session, start the turn, and stream to completion.
    let (mut client, mut events) = open_stream(socket, handle.session_id, handle.last_seq);
    client.connect().await.map_err(CliError::from_client)?;
    for item in &prepared {
        client
            .upload_blob(item)
            .await
            .map_err(CliError::from_client)?;
    }

    let request_id = ulid::Ulid::new().to_string();
    let input = turn_input_with_attachments(prompt, &request_id, add_dirs.to_vec(), &prepared);
    // A key names one command (feature 15), so the turn cannot reuse the
    // create key; the stored request keeps this one across a resend.
    let turn_key = super::mint_idempotency_key()?;
    let result = client
        .request("turn.start", input, Some(turn_key.clone()))
        .await
        .map_err(CliError::from_client)?;
    let receipt: TurnReceipt = serde_json::from_value(result)
        .map_err(|error| CliError::Io(format!("invalid turn.start result: {error}")))?;
    if receipt.disposition == Disposition::Queued {
        // `ask` owns the session it just created, so a queued receipt would
        // mean the daemon folded the message into another turn. Waiting for
        // this receipt's `turn_id` would then stream the wrong turn.
        eprintln!(
            "queued: {} (this command cannot follow a queued turn)",
            receipt.queue_depth
        );
        return Ok(1);
    }
    diagnostics.turn(receipt.turn_id);

    // Decoration on stderr; stdout stays model text only (spec 41 §3.2 rule 1,
    // §3.4 rule 20).
    super::user_input::show(connection.output, prompt);

    if mode == OutputMode::Ndjson {
        Ndjson.emit(&Ndjson::line_start(
            handle.session_id,
            Some(receipt.turn_id),
        ));
    }

    let mut text = String::new();
    let mut tool_steps = ToolSteps::default();
    let show_tools = stream && !connection.output.quiet;
    let mut on_notification = |envelope: &NotificationEnvelope| -> Result<(), CliError> {
        render_notification(
            mode,
            stream,
            &mut text,
            &mut tool_steps,
            show_tools,
            envelope,
        );
        Ok(())
    };

    let outcome = wait_turn(
        &mut events,
        &mut client,
        receipt.turn_id,
        &gate,
        &mut on_notification,
        &mut interrupts,
        &diagnostics,
    )
    .await?;

    let code = exit_code_for_turn(&outcome);
    render_done(mode, stream, &text, handle.session_id, &outcome, code);
    let _ = client.close().await;
    Ok(code)
}

/// Everything `ask` and `chat` resolve before opening a stream: the socket,
/// agent, workspace, and approval gate (spec 41 §4).
pub(crate) struct ResolvedContext {
    pub root: PathBuf,
    pub socket: PathBuf,
    pub agent_id: AgentId,
    /// `None` for an unlisted directory: `session.create` omits the id and the
    /// daemon derives an ephemeral workspace from `cwd`.
    pub workspace_id: Option<WorkspaceId>,
    pub cwd: PathBuf,
    pub gate: ApprovalGate,
}

/// Resolve the socket, catalog, profile, workspace, agent, and approval gate
/// for one CLI invocation.
///
/// # Errors
///
/// [`CliError`] for a `--socket`/`--root` conflict, a missing or unreadable
/// catalog/profile, an unresolved workspace, a missing agent, or an approval
/// policy that requires an interactive terminal.
pub(crate) fn resolve_context(
    connection: &GlobalArgs,
    is_tty: bool,
) -> Result<ResolvedContext, CliError> {
    // Resolve the socket first so `--socket` with `--root` is exit 2 before the
    // data root is consulted (spec 41 §4 step 1).
    let socket = connection.socket()?;
    let root = connection
        .data_root()
        .map_err(|error| CliError::Io(error.to_string()))?;

    let catalog = Catalog::load(&root).map_err(|error| CliError::Io(error.to_string()))?;
    let profile = Profile::load(&root, None).map_err(CliError::from)?;
    let cwd = std::env::current_dir().map_err(|error| CliError::Io(error.to_string()))?;
    let cwd = std::fs::canonicalize(&cwd).map_err(|error| {
        CliError::Resolution(ResolutionError::InvalidPath {
            path: cwd,
            reason: if error.kind() == std::io::ErrorKind::NotFound {
                "not_found"
            } else {
                "unreadable"
            },
        })
    })?;
    let env = environment_workspace();
    let input = ResolutionInput {
        cwd: &cwd,
        explicit: connection.workspace.as_deref(),
        env: env.as_deref(),
        profile: &profile,
    };
    let workspace_id = resolve_workspace(&input, &catalog)?;

    let agent_id = profile.agent_id.ok_or_else(|| {
        CliError::Usage("no agent configured; run `rsia init` or configure an agent".into())
    })?;

    let policy = connection.approval_policy(is_tty)?;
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

    Ok(ResolvedContext {
        root,
        socket,
        agent_id,
        workspace_id,
        cwd,
        gate,
    })
}

/// Resolve the current Workspace, mapping each outcome to its documented exit
/// behaviour (spec 40 §5).
fn resolve_workspace(
    input: &ResolutionInput<'_>,
    catalog: &Catalog,
) -> Result<Option<WorkspaceId>, CliError> {
    match resolve(input, catalog) {
        Ok(WorkspaceResolution::RootMissing { id, path }) => {
            if ROOT_WARNINGS.warn_once(&id) {
                eprintln!(
                    "workspace root {} is missing; run `rsia workspace add {}`",
                    path.display(),
                    path.display()
                );
            }
            Ok(Some(id))
        }
        Ok(WorkspaceResolution::Ephemeral(ephemeral)) => {
            eprintln!(
                "workspace not listed; using ephemeral workspace at {} (run `rsia workspace add {}` to list it)",
                ephemeral.primary_root.display(),
                ephemeral.primary_root.display()
            );
            Ok(None)
        }
        Ok(resolution) => resolution
            .id()
            .map(Some)
            .ok_or_else(|| CliError::Usage("no workspace resolved from here".into())),
        Err(error) => Err(CliError::Resolution(error)),
    }
}

/// Render one notification according to the output mode and stream flag.
fn render_notification(
    mode: OutputMode,
    stream: bool,
    text: &mut String,
    tool_steps: &mut ToolSteps,
    show_tools: bool,
    envelope: &NotificationEnvelope,
) {
    match mode {
        OutputMode::Text | OutputMode::Plain => {
            if envelope.method == "message.delta"
                && let Some(delta) = envelope.payload.get("text").and_then(Value::as_str)
            {
                if stream {
                    print!("{delta}");
                    use std::io::Write;
                    let _ = std::io::stdout().flush();
                } else {
                    text.push_str(delta);
                }
            }
            if show_tools && let Some(line) = tool_steps.line(&envelope.method, &envelope.payload) {
                eprintln!("{line}");
            }
        }
        OutputMode::Ndjson => Ndjson.emit(&Ndjson::line_notification(envelope)),
        OutputMode::Json => {}
    }
}

/// Render the final output once the turn has finished.
fn render_done(
    mode: OutputMode,
    stream: bool,
    text: &str,
    session: SessionId,
    outcome: &TurnOutcome,
    code: u8,
) {
    match mode {
        OutputMode::Text | OutputMode::Plain => {
            if !stream {
                print!("{text}");
            }
            println!();
        }
        OutputMode::Json => write_json(&success_envelope(ask_data(session, outcome))),
        OutputMode::Ndjson => Ndjson.emit(&Ndjson::line_done(code)),
    }
}
