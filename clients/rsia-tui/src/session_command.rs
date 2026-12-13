//! The session command actor.
//!
//! The interactive loop never borrows the [`ResumeClient`]: it hands commands
//! to a [`SessionCommandSender`] and receives outcomes as [`SessionNotice`]s on
//! one channel, so rendering, input, and networking stay in separate tasks.
//!
//! The actor owns the client and therefore also owns every `&mut` request. It
//! only sends when the caller has already applied [`submit_decision`] and the
//! resume driver reports `Attached`; a request issued while disconnected fails
//! locally with `Disconnected { sent: false }` and never reaches the daemon.
//!
//! Reloads are the exception to "request immediately": after a reconnect,
//! events may arrive before the status flips to `Attached` (spec 60.0 rule 5),
//! so the actor waits for attachment (bounded by the resume attempt budget)
//! before asking for a fresh page.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rsia_client::attachment::PreparedAttachment;
use rsia_client::{ClientError, ResumeClient, ResumeStatus};
use rsia_protocol::{
    AddDirParams, AgentId, ApprovalDecision, ApprovalGrantScope, ApprovalId, ApprovalRespondParams,
    DEFAULT_WORKSPACE_AUTHORIZATION_SECONDS, Disposition, ErrorCode, IdempotencyKey,
    McpServerState, MessageId, ModelCatalogView, SecurityStatusView, SessionId, SessionIdParams,
    SessionMessage, ShellUserExecView, SkillsList, Timestamp, TurnInput, TurnReceipt,
    UserShellRunId, WorkspaceId, WorkspaceTrust, WorkspaceUpdateParams, WorkspaceView,
    WorkspaceWriteAuthorizationParams, WorkspaceWriteAuthorizationView, WriteAuthorizationAction,
    WriteAuthorizationLifetime,
};
use serde_json::Value;
use tokio::sync::{mpsc, oneshot, watch};
use ulid::Ulid;

use crate::projection;
use crate::session::PageFetch;

/// How many notices may queue before the actor applies backpressure.
const NOTICE_DEPTH: usize = 64;
/// The producer identity stamped on every user message this client sends.
pub(crate) const PRODUCER: &str = "rsia-tui";
/// How long a starting MCP host is re-queried before the count settles.
const MCP_SETTLE_WINDOW: Duration = Duration::from_secs(15);
/// How often the count is re-queried inside the settle window.
const MCP_SETTLE_INTERVAL: Duration = Duration::from_secs(1);

/// The top bar's view of one `security.status` answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct McpCount {
    /// Servers whose state is `ready`.
    ready: usize,
    /// Whether any server is still `starting`.
    starting: bool,
}

/// The bounded window in which a starting MCP host is re-queried.
#[derive(Debug, Clone, Copy)]
struct McpSettle {
    /// The window end; a query at or after it does not arm another deadline.
    until: tokio::time::Instant,
    /// The next re-query. `Some` while the window is live.
    next: Option<tokio::time::Instant>,
}

impl McpSettle {
    /// The settle state after one query: `None` once the chain stops.
    fn after(until: tokio::time::Instant, next: Option<tokio::time::Instant>) -> Option<Self> {
        next.map(|next| Self {
            until,
            next: Some(next),
        })
    }
}

/// Whether the draft may be submitted, decided from the live resume status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmitDecision {
    /// The session is attached; send this exact text.
    Send(String),
    /// The session is connecting, reconnecting, failed, or closed: keep the
    /// draft and send nothing.
    NotReady,
    /// The trimmed draft is empty: nothing to send.
    Empty,
}

/// Decides what pressing Enter does, before any command reaches the actor.
///
/// An empty draft always loses: there is nothing to keep or send.
#[must_use]
pub fn submit_decision(status: &ResumeStatus, draft: &str) -> SubmitDecision {
    if draft.trim().is_empty() {
        return SubmitDecision::Empty;
    }
    if matches!(status, ResumeStatus::Attached) {
        SubmitDecision::Send(draft.to_string())
    } else {
        SubmitDecision::NotReady
    }
}

/// What the actor did with one command.
// The brief fixes `PageReloaded(PageFetch)`; the page is a large value that is
// delivered exactly once, so indirection here would only change the contract.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum SessionNotice {
    /// `turn.start` succeeded; the receipt says whether it started or queued.
    Submitted(Submitted),
    /// `turn.start` failed; the caller keeps the draft. The composer note is
    /// the only surface, so a repeated failure cannot leave a card behind; the
    /// full error goes to the debug log.
    SubmitFailed(String),
    /// The request was written but its outcome is unknown; wait for the replay
    /// to confirm or deny it (spec 60.8 §3.9 rule 6).
    SubmitUnconfirmed(String),
    /// `turn.start` was retried without the rejected explicit read roots.
    SubmitAdjusted(String),
    /// `session.cancel` succeeded.
    Cancelled,
    /// `session.cancel` failed.
    CancelFailed(String),
    /// `approval.respond` succeeded.
    ApprovalSent,
    /// `approval.respond` failed.
    ApprovalFailed(String),
    /// A manual reconnect finished.
    Reconnected(Result<rsia_client::ResumeOutcome, String>),
    /// The page was reloaded; `Unsupported` means the daemon has no page API.
    PageReloaded(PageFetch),
    /// The page reload failed; the previous page stays on screen.
    PageReloadFailed(String),
    /// One prefetch or older page arrived.
    PageLoaded(PageLoad),
    /// One prefetch or older page failed.
    PageLoadFailed {
        /// Whether the request walked backwards.
        older: bool,
        /// Why the request failed.
        reason: String,
    },
    /// The daemon's skill names, or `None` when it has no skills API.
    SkillsListed(Option<Vec<String>>),
    /// The loaded MCP server count (`state == ready`), or `None` when the
    /// daemon has no `security.status` API.
    McpCountListed(Option<usize>),
    /// One `config.models` result for the paste capability gate; `None` means
    /// the query failed, so the gate refuses image pastes (spec 70.2 §3 rule 4).
    ModelsListed(Option<ModelCatalogView>),
    /// One attachment finished uploading and is ready for the next message.
    AttachmentUploaded(Box<PreparedAttachment>),
    /// One attachment upload failed; the draft is untouched. The name lets
    /// the loop drop the staged entry (spec 70.3 §3 rule 2).
    AttachmentFailed { name: String, reason: String },
    /// `shell.user_exec` returned the run id.
    ShellStarted(UserShellRunId),
    /// `shell.user_exec` was refused; the loop restores the draft.
    ShellStartFailed {
        code: Option<ErrorCode>,
        reason: String,
    },
    /// `shell.user_cancel` failed. The run stays cancellable.
    ShellCancelFailed(String),
    /// `workspace.update` finished with the new trust or the failure reason.
    TrustUpdated(Result<WorkspaceTrust, String>),
    /// `workspace.write_authorization` finished with the accepted action or
    /// the failure reason.
    WriteAuthorizationChanged {
        /// The action the user accepted, so the success notice names it even
        /// when the daemon's status cannot distinguish a revoke from an
        /// initial `not_configured` view.
        action: WriteAuthorizationAction,
        error: Option<String>,
    },
}

/// One accepted `turn.start` receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Submitted {
    /// Whether the turn started now, was queued, or was replayed.
    pub disposition: Disposition,
    /// The message the daemon accepted, or the submitted message's id when
    /// the receipt omits it.
    pub message_id: MessageId,
    /// The session queue depth after acceptance; `0` for `started`.
    pub queue_depth: u32,
}

/// One non-replacing page result.
#[derive(Debug)]
pub struct PageLoad {
    /// Whether the page walked backwards from the oldest retained node.
    pub older: bool,
    /// The decoded page or the unsupported marker.
    pub fetch: PageFetch,
}

/// One command for the session actor.
enum SessionCommand {
    Submit {
        message: SessionMessage,
        attachments: Vec<rsia_protocol::BlobRef>,
        add_dirs: Vec<AddDirParams>,
        key: IdempotencyKey,
    },
    UploadAttachment {
        prepared: PreparedAttachment,
    },
    ShellExec {
        command: String,
    },
    ShellCancel {
        run_id: String,
    },
    Cancel,
    RespondApproval {
        approval_id: ApprovalId,
        decision: ApprovalDecision,
        grant: Option<ApprovalGrantScope>,
    },
    Reconnect,
    ReloadPage,
    LoadSkills,
    LoadMcpCount,
    LoadModels(AgentId),
    LoadPage {
        before_seq: Option<u64>,
        limit: u16,
        older: bool,
    },
    UpdateTrust {
        workspace: WorkspaceId,
        trust: WorkspaceTrust,
    },
    SetWriteAuthorization {
        workspace: WorkspaceId,
        action: WriteAuthorizationAction,
        lifetime: Option<WriteAuthorizationLifetime>,
        session: Option<SessionId>,
    },
    Request {
        method: &'static str,
        params: Value,
        key: Option<IdempotencyKey>,
        reply: oneshot::Sender<Result<Value, ClientError>>,
    },
    Close(oneshot::Sender<()>),
}

/// A cloneable handle to the session actor.
#[derive(Debug, Clone)]
pub struct SessionCommandSender {
    commands: mpsc::UnboundedSender<SessionCommand>,
}

impl SessionCommandSender {
    /// Queues one user turn the caller already built and keyed.
    pub fn submit(
        &self,
        message: SessionMessage,
        attachments: Vec<rsia_protocol::BlobRef>,
        add_dirs: Vec<AddDirParams>,
        key: IdempotencyKey,
    ) {
        let _ = self.commands.send(SessionCommand::Submit {
            message,
            attachments,
            add_dirs,
            key,
        });
    }

    /// Uploads one prepared attachment for the next message.
    pub fn upload_attachment(&self, prepared: PreparedAttachment) {
        let _ = self
            .commands
            .send(SessionCommand::UploadAttachment { prepared });
    }

    /// Submits one local `!cmd` run to the daemon.
    pub fn shell_exec(&self, command: String) {
        let _ = self.commands.send(SessionCommand::ShellExec { command });
    }

    /// Asks the daemon to cancel one local shell run.
    pub fn shell_cancel(&self, run_id: String) {
        let _ = self.commands.send(SessionCommand::ShellCancel { run_id });
    }

    /// Asks the daemon to cancel the session's running turn.
    pub fn cancel(&self) {
        let _ = self.commands.send(SessionCommand::Cancel);
    }

    /// Sends one approval decision. `grant` is the rule layer an `allow`
    /// writes; the legacy `remember` and `scope` fields stay unset.
    pub fn respond_approval(
        &self,
        approval_id: ApprovalId,
        decision: ApprovalDecision,
        grant: Option<ApprovalGrantScope>,
    ) {
        let _ = self.commands.send(SessionCommand::RespondApproval {
            approval_id,
            decision,
            grant,
        });
    }

    /// Asks the resume driver to reconnect now.
    pub fn reconnect(&self) {
        let _ = self.commands.send(SessionCommand::Reconnect);
    }

    /// Reloads the newest UI page once the session is attached again.
    pub fn reload_page(&self) {
        let _ = self.commands.send(SessionCommand::ReloadPage);
    }

    /// Asks for the daemon's skill names, to seed the skill-name cache.
    pub fn load_skills(&self) {
        let _ = self.commands.send(SessionCommand::LoadSkills);
    }

    /// Asks for the loaded MCP server count shown in the top bar.
    pub fn load_mcp_count(&self) {
        let _ = self.commands.send(SessionCommand::LoadMcpCount);
    }

    /// Asks for the model catalogue the paste gate reads at paste time.
    pub fn load_models(&self, agent_id: AgentId) {
        let _ = self.commands.send(SessionCommand::LoadModels(agent_id));
    }

    /// Loads one page; `older` merges it instead of replacing the page.
    pub fn load_page(&self, before_seq: Option<u64>, limit: u16, older: bool) {
        let _ = self.commands.send(SessionCommand::LoadPage {
            before_seq,
            limit,
            older,
        });
    }

    /// Writes one workspace trust through `workspace.update`.
    pub fn update_trust(&self, workspace: WorkspaceId, trust: WorkspaceTrust) {
        let _ = self
            .commands
            .send(SessionCommand::UpdateTrust { workspace, trust });
    }

    /// Writes one workspace write authorization through
    /// `workspace.write_authorization`.
    pub fn set_write_authorization(
        &self,
        workspace: WorkspaceId,
        action: WriteAuthorizationAction,
        lifetime: Option<WriteAuthorizationLifetime>,
        session: Option<SessionId>,
    ) {
        let _ = self.commands.send(SessionCommand::SetWriteAuthorization {
            workspace,
            action,
            lifetime,
            session,
        });
    }

    /// Sends one protocol request and resolves with its result.
    ///
    /// Query commands pass `key = None`; a command that mutates daemon state
    /// must pass an idempotency key so a resend after a disconnect is safe. A
    /// dropped receiver is not an error: the caller simply stopped waiting.
    #[must_use]
    pub fn request(
        &self,
        method: &'static str,
        params: Value,
        key: Option<IdempotencyKey>,
    ) -> oneshot::Receiver<Result<Value, ClientError>> {
        let (reply, receiver) = oneshot::channel();
        let _ = self.commands.send(SessionCommand::Request {
            method,
            params,
            key,
            reply,
        });
        receiver
    }

    /// Closes the session and resolves once the client has shut down.
    #[must_use]
    pub fn close(&self) -> oneshot::Receiver<()> {
        let (reply, ack) = oneshot::channel();
        let _ = self.commands.send(SessionCommand::Close(reply));
        ack
    }
}

/// Starts the actor that owns `client`.
///
/// The current status receiver is captured **before** the client moves into
/// the task, so page reloads can wait for attachment without a second borrow.
/// Dropping every [`SessionCommandSender`] closes the session as if
/// [`SessionCommandSender::close`] had been called.
#[must_use]
pub fn spawn_session(
    session_id: SessionId,
    client: ResumeClient,
    attempt_timeout: Duration,
) -> (SessionCommandSender, mpsc::Receiver<SessionNotice>) {
    let status = client.watch_status();
    let (commands, command_rx) = mpsc::unbounded_channel();
    let (notices, notice_rx) = mpsc::channel(NOTICE_DEPTH);
    tokio::spawn(run(
        session_id,
        client,
        status,
        command_rx,
        notices,
        attempt_timeout,
    ));
    (SessionCommandSender { commands }, notice_rx)
}

/// The actor loop: one command at a time against the owned client.
async fn run(
    session_id: SessionId,
    mut client: ResumeClient,
    mut status: watch::Receiver<ResumeStatus>,
    mut commands: mpsc::UnboundedReceiver<SessionCommand>,
    notices: mpsc::Sender<SessionNotice>,
    attempt_timeout: Duration,
) {
    let mut settle: Option<McpSettle> = None;
    loop {
        let command = match settle {
            Some(McpSettle {
                until,
                next: Some(deadline),
            }) => {
                tokio::select! {
                    // Commands win a tie: a fresh `LoadMcpCount` replaces,
                    // rather than duplicates, the armed deadline (spec 251
                    // §3.4).
                    biased;
                    command = commands.recv() => command,
                    () = tokio::time::sleep_until(deadline) => {
                        match mcp_settle_query(&mut client, &notices, until).await {
                            Ok(next) => settle = McpSettle::after(until, next),
                            Err(()) => break,
                        }
                        continue;
                    }
                }
            }
            _ => commands.recv().await,
        };
        let Some(command) = command else {
            break;
        };
        match command {
            SessionCommand::Submit {
                message,
                attachments,
                add_dirs,
                key,
            } => {
                let notice =
                    match submit_turn(&mut client, &message, attachments, add_dirs, key).await {
                        Ok((receipt, note)) => {
                            if let Some(note) = note
                                && notices
                                    .send(SessionNotice::SubmitAdjusted(note))
                                    .await
                                    .is_err()
                            {
                                break;
                            }
                            SessionNotice::Submitted(Submitted {
                                disposition: receipt.disposition,
                                message_id: receipt.message_id.unwrap_or(message.id),
                                queue_depth: receipt.queue_depth,
                            })
                        }
                        Err(error) => submit_failure(error),
                    };
                if notices.send(notice).await.is_err() {
                    break;
                }
            }
            SessionCommand::UploadAttachment { prepared } => {
                let notice = match client.upload_blob(&prepared).await {
                    Ok(_) => SessionNotice::AttachmentUploaded(Box::new(prepared)),
                    Err(error) => SessionNotice::AttachmentFailed {
                        name: prepared.name.clone(),
                        reason: error.to_string(),
                    },
                };
                if notices.send(notice).await.is_err() {
                    break;
                }
            }
            SessionCommand::ShellExec { command } => {
                let params = serde_json::json!({
                    "session_id": session_id,
                    "command": command,
                });
                let notice = match client.request_once("shell.user_exec", params).await {
                    Ok(value) => match serde_json::from_value::<ShellUserExecView>(value) {
                        Ok(view) => SessionNotice::ShellStarted(view.run_id),
                        Err(error) => SessionNotice::ShellStartFailed {
                            code: None,
                            reason: format!("shell.user_exec result: {error}"),
                        },
                    },
                    Err(error) => shell_start_failure(error),
                };
                if notices.send(notice).await.is_err() {
                    break;
                }
            }
            SessionCommand::ShellCancel { run_id } => {
                let params = serde_json::json!({
                    "session_id": session_id,
                    "run_id": run_id,
                });
                match client.request_once("shell.user_cancel", params).await {
                    Ok(value) => {
                        if value.get("cancelled").and_then(Value::as_bool) != Some(true)
                            && notices
                                .send(SessionNotice::ShellCancelFailed(
                                    "the run is no longer running".to_string(),
                                ))
                                .await
                                .is_err()
                        {
                            break;
                        }
                    }
                    Err(error) => {
                        if notices
                            .send(SessionNotice::ShellCancelFailed(error.to_string()))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            SessionCommand::Cancel => {
                let notice = match cancel_session(&mut client, session_id).await {
                    Ok(()) => SessionNotice::Cancelled,
                    Err(error) => SessionNotice::CancelFailed(error),
                };
                if notices.send(notice).await.is_err() {
                    break;
                }
            }
            SessionCommand::RespondApproval {
                approval_id,
                decision,
                grant,
            } => {
                let notice = match respond_approval(&mut client, approval_id, decision, grant).await
                {
                    Ok(()) => SessionNotice::ApprovalSent,
                    Err(error) => SessionNotice::ApprovalFailed(error),
                };
                if notices.send(notice).await.is_err() {
                    break;
                }
            }
            SessionCommand::Reconnect => {
                let outcome = client.reconnect().await.map_err(|error| error.to_string());
                let reconnected = outcome.is_ok();
                if notices
                    .send(SessionNotice::Reconnected(outcome))
                    .await
                    .is_err()
                {
                    break;
                }
                // A fresh connection re-queries the skill names, so a
                // transient attach-time failure does not refuse a skill invocation for
                // the whole session (spec 60.18 v1.8).
                if reconnected
                    && let Some(notice) = skills_notice(&mut client).await
                    && notices.send(notice).await.is_err()
                {
                    break;
                }
                if reconnected
                    && refresh_mcp_settle(&mut client, &notices, &mut settle)
                        .await
                        .is_err()
                {
                    break;
                }
            }
            SessionCommand::ReloadPage => {
                let notice = reload(&mut client, &mut status, session_id, attempt_timeout).await;
                if notices.send(notice).await.is_err() {
                    break;
                }
            }
            SessionCommand::LoadSkills => {
                if let Some(notice) = skills_notice(&mut client).await
                    && notices.send(notice).await.is_err()
                {
                    break;
                }
            }
            SessionCommand::LoadMcpCount => {
                if refresh_mcp_settle(&mut client, &notices, &mut settle)
                    .await
                    .is_err()
                {
                    break;
                }
            }
            SessionCommand::LoadModels(agent_id) => {
                let notice = models_notice(&mut client, agent_id).await;
                if notices.send(notice).await.is_err() {
                    break;
                }
            }
            SessionCommand::LoadPage {
                before_seq,
                limit,
                older,
            } => {
                let notice = load(
                    &mut client,
                    &mut status,
                    session_id,
                    before_seq,
                    limit,
                    older,
                    attempt_timeout,
                )
                .await;
                if notices.send(notice).await.is_err() {
                    break;
                }
            }
            SessionCommand::Request {
                method,
                params,
                key,
                reply,
            } => {
                let result = client.request(method, params, key).await;
                // A dropped receiver is not an error: no notice, keep serving.
                let _ = reply.send(result);
            }
            SessionCommand::UpdateTrust { workspace, trust } => {
                let notice = update_trust_notice(&mut client, &workspace, trust).await;
                if notices.send(notice).await.is_err() {
                    break;
                }
            }
            SessionCommand::SetWriteAuthorization {
                workspace,
                action,
                lifetime,
                session,
            } => {
                let notice = set_write_authorization_notice(
                    &mut client,
                    &workspace,
                    action,
                    lifetime,
                    session,
                )
                .await;
                if notices.send(notice).await.is_err() {
                    break;
                }
            }
            SessionCommand::Close(reply) => {
                let _ = client.close().await;
                let _ = reply.send(());
                return;
            }
        }
    }
    // Every sender is gone: shut the session down instead of leaving the
    // driver and its event stream alive.
    let _ = client.close().await;
}

/// Sends one `skills.list` and decodes the names.
async fn skills_list(client: &mut ResumeClient) -> Result<Vec<String>, ClientError> {
    let value = client
        .request("skills.list", serde_json::json!({}), None)
        .await?;
    let list: SkillsList =
        serde_json::from_value(value).map_err(|error| ClientError::HandshakeFailed {
            reason: format!("skills.list result: {error}"),
        })?;
    Ok(list.names.iter().map(ToString::to_string).collect())
}

/// One `skills.list` as a notice, or `None` on a transient failure.
///
/// A permanent "no skills API" surfaces as [`SessionNotice::SkillsListed`] with
/// `None`; a transient error says nothing so a skill invocation keeps its last known
/// list.
async fn models_list(
    client: &mut ResumeClient,
    agent_id: AgentId,
) -> Result<ModelCatalogView, ClientError> {
    let value = client
        .request(
            "config.models",
            serde_json::json!({ "agent_id": agent_id }),
            None,
        )
        .await?;
    serde_json::from_value(value).map_err(|error| ClientError::HandshakeFailed {
        reason: format!("config.models result: {error}"),
    })
}

/// One `config.models` as a notice; a failure surfaces as `None`, which the
/// paste gate treats as "no declared capabilities" (spec 70.2 §3 rule 4).
async fn models_notice(client: &mut ResumeClient, agent_id: AgentId) -> SessionNotice {
    let view = models_list(client, agent_id).await.ok();
    SessionNotice::ModelsListed(view)
}

async fn skills_notice(client: &mut ResumeClient) -> Option<SessionNotice> {
    match skills_list(client).await {
        Ok(names) => Some(SessionNotice::SkillsListed(Some(names))),
        Err(error) if crate::command::method_unavailable(&error) => {
            Some(SessionNotice::SkillsListed(None))
        }
        Err(_) => None,
    }
}

/// Sends one `security.status` and summarizes its MCP server rows.
///
/// `ready` counts the loaded servers and `starting` records whether any server
/// is still starting; the other lifecycle states count toward neither.
async fn mcp_status_summary(client: &mut ResumeClient) -> Result<McpCount, ClientError> {
    let value = client
        .request("security.status", serde_json::json!({}), None)
        .await?;
    let view: SecurityStatusView =
        serde_json::from_value(value).map_err(|error| ClientError::HandshakeFailed {
            reason: format!("security.status result: {error}"),
        })?;
    let Some(servers) = view.mcp else {
        return Ok(McpCount {
            ready: 0,
            starting: false,
        });
    };
    Ok(McpCount {
        ready: servers
            .iter()
            .filter(|server| matches!(server.state, McpServerState::Ready))
            .count(),
        starting: servers
            .iter()
            .any(|server| matches!(server.state, McpServerState::Starting)),
    })
}

/// Sends one `security.status`, publishes the ready count, and returns the
/// next re-query time when a server is still starting inside `until`.
///
/// A permanent "no status API" surfaces as [`SessionNotice::McpCountListed`]
/// with `None`; a transient error says nothing so the top bar keeps the last
/// known count and the settle chain stops. `Err(())` means the notice receiver
/// is gone and the actor should close.
async fn mcp_settle_query(
    client: &mut ResumeClient,
    notices: &mpsc::Sender<SessionNotice>,
    until: tokio::time::Instant,
) -> Result<Option<tokio::time::Instant>, ()> {
    match mcp_status_summary(client).await {
        Ok(count) => {
            let notice = SessionNotice::McpCountListed(Some(count.ready));
            if notices.send(notice).await.is_err() {
                return Err(());
            }
            let now = tokio::time::Instant::now();
            let next = if count.starting && now < until {
                Some((now + MCP_SETTLE_INTERVAL).min(until))
            } else {
                None
            };
            Ok(next)
        }
        Err(error) if crate::command::method_unavailable(&error) => {
            if notices
                .send(SessionNotice::McpCountListed(None))
                .await
                .is_err()
            {
                return Err(());
            }
            Ok(None)
        }
        Err(_) => Ok(None),
    }
}

/// Starts a fresh settle window and publishes its first count.
async fn refresh_mcp_settle(
    client: &mut ResumeClient,
    notices: &mpsc::Sender<SessionNotice>,
    settle: &mut Option<McpSettle>,
) -> Result<(), ()> {
    let until = tokio::time::Instant::now() + MCP_SETTLE_WINDOW;
    match mcp_settle_query(client, notices, until).await {
        Ok(next) => {
            *settle = McpSettle::after(until, next);
            Ok(())
        }
        Err(()) => Err(()),
    }
}

/// The note shown when the read roots were dropped and the turn retried.
const RETRY_NOTE: &str = "explicit path read grant refused; retried without it";

/// Sends one `turn.start` and waits for the receipt.
///
/// A `Forbidden` or `InvalidParams` failure that names `params.add_dirs` is
/// retried once with an empty `add_dirs`; the note tells the user the read
/// roots were dropped.
async fn submit_turn(
    client: &mut ResumeClient,
    message: &SessionMessage,
    attachments: Vec<rsia_protocol::BlobRef>,
    add_dirs: Vec<AddDirParams>,
    key: IdempotencyKey,
) -> Result<(TurnReceipt, Option<String>), ClientError> {
    let retryable = !add_dirs.is_empty();
    let first = turn_params(message, &attachments, add_dirs)?;
    match client.request("turn.start", first, Some(key.clone())).await {
        Ok(value) => decode_receipt(value).map(|receipt| (receipt, None)),
        Err(error) if retryable && add_dir_rejection(&error) => {
            let retry = turn_params(message, &attachments, Vec::new())?;
            let value = client.request("turn.start", retry, Some(key)).await?;
            decode_receipt(value).map(|receipt| (receipt, Some(RETRY_NOTE.to_owned())))
        }
        Err(error) => Err(error),
    }
}

fn turn_params(
    message: &SessionMessage,
    attachments: &[rsia_protocol::BlobRef],
    add_dirs: Vec<AddDirParams>,
) -> Result<Value, ClientError> {
    serde_json::to_value(TurnInput {
        request_id: Ulid::new().to_string(),
        message: message.clone(),
        attachments: attachments.to_vec(),
        add_dirs,
        steer_when_busy: true,
    })
    .map_err(|error| ClientError::HandshakeFailed {
        reason: format!("turn.start params: {error}"),
    })
}

fn decode_receipt(value: Value) -> Result<TurnReceipt, ClientError> {
    serde_json::from_value(value).map_err(|error| ClientError::HandshakeFailed {
        reason: format!("turn.start result: {error}"),
    })
}

/// Whether one `turn.start` failure names `params.add_dirs`.
fn add_dir_rejection(error: &ClientError) -> bool {
    let ClientError::Server { code, data, .. } = error else {
        return false;
    };
    matches!(*code, ErrorCode::Forbidden | ErrorCode::InvalidParams)
        && detail_str(data, "path").is_some_and(is_add_dirs_path)
}

/// Whether a `details.path` names the `add_dirs` parameter or one of its items.
fn is_add_dirs_path(path: &str) -> bool {
    path == "params.add_dirs" || path.starts_with("params.add_dirs[")
}

/// Classify one failed send: a written request may still have committed.
fn submit_failure(error: ClientError) -> SessionNotice {
    let unconfirmed = matches!(
        error,
        ClientError::Disconnected { sent: true } | ClientError::Timeout { sent: true, .. }
    );
    if unconfirmed {
        SessionNotice::SubmitUnconfirmed(error.to_string())
    } else {
        // The composer note is the only surface, so keep the full text in the
        // log for diagnosis.
        tracing::debug!(error = %error, "submit failed");
        SessionNotice::SubmitFailed(failure_note(&error))
    }
}

/// How many characters a composer note keeps before it is clipped.
///
/// The composer renders one line; a longer note cannot be read there, so the
/// note keeps only its opening.
const NOTE_CHARS: usize = 48;

/// The shortest text that still identifies a failed send.
///
/// A server error shows its catalog code and the field the daemon named; a
/// local error already displays short.
fn failure_note(error: &ClientError) -> String {
    let text = match error {
        ClientError::Server {
            code,
            message,
            data,
            ..
        } => match field_of(data) {
            Some(field) => format!("{}: {field}", code.as_str()),
            None => message.clone(),
        },
        other => other.to_string(),
    };
    clip(&text)
}

/// The dotted field the server's `details` carries, when it carries one.
fn field_of(data: &Option<Value>) -> Option<&str> {
    detail_str(data, "field")
}

/// One string member of the server's `details` object.
fn detail_str<'a>(data: &'a Option<Value>, key: &str) -> Option<&'a str> {
    data.as_ref()?.get("details")?.get(key)?.as_str()
}

/// Cut `text` to [`NOTE_CHARS`] characters, marking the cut.
fn clip(text: &str) -> String {
    match text.char_indices().nth(NOTE_CHARS) {
        Some((index, _)) => format!("{}…", &text[..index]),
        None => text.to_owned(),
    }
}

/// Classifies one failed `shell.user_exec`.
fn shell_start_failure(error: ClientError) -> SessionNotice {
    let code = match &error {
        ClientError::Server { code, .. } => Some(*code),
        _ => None,
    };
    SessionNotice::ShellStartFailed {
        code,
        reason: error.to_string(),
    }
}

/// Sends one `session.cancel` for this session.
async fn cancel_session(client: &mut ResumeClient, session_id: SessionId) -> Result<(), String> {
    let key = fresh_key()?;
    let params =
        serde_json::to_value(SessionIdParams { session_id }).map_err(|error| error.to_string())?;
    client
        .request("session.cancel", params, Some(key))
        .await
        .map(|_value: Value| ())
        .map_err(|error| error.to_string())
}

/// Sends one `approval.respond` for a pending request.
async fn respond_approval(
    client: &mut ResumeClient,
    approval_id: ApprovalId,
    decision: ApprovalDecision,
    grant: Option<ApprovalGrantScope>,
) -> Result<(), String> {
    let key = fresh_key()?;
    let params = serde_json::to_value(ApprovalRespondParams {
        approval_id,
        decision,
        reason: None,
        grant,
        remember: None,
        scope: None,
    })
    .map_err(|error| error.to_string())?;
    client
        .request("approval.respond", params, Some(key))
        .await
        .map(|_value: Value| ())
        .map_err(|error| error.to_string())
}

/// Sends one `workspace.update` for the trust field only.
async fn update_trust_notice(
    client: &mut ResumeClient,
    workspace: &WorkspaceId,
    trust: WorkspaceTrust,
) -> SessionNotice {
    let result = async {
        let key = fresh_key()?;
        let params = serde_json::to_value(WorkspaceUpdateParams {
            handle: workspace.to_string(),
            name: None,
            roots: None,
            default_agent: None,
            expected_generation: None,
            trust: Some(trust.as_str().to_string()),
        })
        .map_err(|error| error.to_string())?;
        let value = client
            .request("workspace.update", params, Some(key))
            .await
            .map_err(|error| error.to_string())?;
        serde_json::from_value::<WorkspaceView>(value)
            .map_err(|error| format!("invalid result: {error}"))
    }
    .await;
    match result {
        Ok(view) => SessionNotice::TrustUpdated(Ok(view.trust)),
        Err(error) => SessionNotice::TrustUpdated(Err(error)),
    }
}

/// Sends one `workspace.write_authorization` and decodes the status.
///
/// A workspace grant that names no expiry gets the seven-day default. A failed
/// request reports its error; the notice names only the action and the failure.
async fn set_write_authorization_notice(
    client: &mut ResumeClient,
    workspace: &WorkspaceId,
    action: WriteAuthorizationAction,
    lifetime: Option<WriteAuthorizationLifetime>,
    session: Option<SessionId>,
) -> SessionNotice {
    let expires_in_seconds = (action == WriteAuthorizationAction::Grant
        && lifetime == Some(WriteAuthorizationLifetime::Workspace))
    .then_some(DEFAULT_WORKSPACE_AUTHORIZATION_SECONDS);
    let result = async {
        let key = fresh_key()?;
        let params = serde_json::to_value(WorkspaceWriteAuthorizationParams {
            handle: workspace.to_string(),
            action,
            lifetime,
            expires_in_seconds,
            session_id: session,
        })
        .map_err(|error| error.to_string())?;
        let value = client
            .request("workspace.write_authorization", params, Some(key))
            .await
            .map_err(|error| error.to_string())?;
        serde_json::from_value::<WorkspaceWriteAuthorizationView>(value)
            .map(|_| ())
            .map_err(|error| format!("invalid result: {error}"))
    }
    .await;
    match result {
        Ok(()) => SessionNotice::WriteAuthorizationChanged {
            action,
            error: None,
        },
        Err(error) => SessionNotice::WriteAuthorizationChanged {
            action,
            error: Some(error),
        },
    }
}

/// Waits for attachment, then reloads the page.
async fn reload(
    client: &mut ResumeClient,
    status: &mut watch::Receiver<ResumeStatus>,
    session_id: SessionId,
    budget: Duration,
) -> SessionNotice {
    if let Err(error) = wait_attached(status, budget).await {
        return SessionNotice::PageReloadFailed(error);
    }
    match projection::reload_page(client, session_id).await {
        Ok(fetch) => SessionNotice::PageReloaded(fetch),
        Err(error) => SessionNotice::PageReloadFailed(error.to_string()),
    }
}

/// Loads one page, waiting for attachment only when it replaces the page.
#[allow(clippy::too_many_arguments)]
async fn load(
    client: &mut ResumeClient,
    status: &mut watch::Receiver<ResumeStatus>,
    session_id: SessionId,
    before_seq: Option<u64>,
    limit: u16,
    older: bool,
    budget: Duration,
) -> SessionNotice {
    if before_seq.is_none()
        && let Err(error) = wait_attached(status, budget).await
    {
        return SessionNotice::PageLoadFailed {
            older,
            reason: error,
        };
    }
    match projection::load_page(client, session_id, before_seq, limit).await {
        Ok(fetch) => SessionNotice::PageLoaded(PageLoad { older, fetch }),
        Err(error) => SessionNotice::PageLoadFailed {
            older,
            reason: error.to_string(),
        },
    }
}

/// Waits until the session is attached, or fails once the budget is spent.
///
/// The status watch always starts at the current value, so an already attached
/// session returns immediately. `Failed` and `Closed` are terminal for this
/// wait: a later manual reconnect would need a fresh reload command anyway.
async fn wait_attached(
    status: &mut watch::Receiver<ResumeStatus>,
    budget: Duration,
) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + budget;
    loop {
        let current = status.borrow().clone();
        match current {
            ResumeStatus::Attached => return Ok(()),
            ResumeStatus::Closed => return Err("session closed before reload".into()),
            ResumeStatus::Failed { reason } => {
                return Err(format!("session failed before reload: {reason}"));
            }
            ResumeStatus::Connecting | ResumeStatus::Reconnecting { .. } => {}
        }

        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(format!(
                "timed out after {}s waiting for attachment",
                budget.as_secs()
            ));
        }
        match tokio::time::timeout(remaining, status.changed()).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return Err("status watch closed before reload".into()),
            Err(_) => {
                return Err(format!(
                    "timed out after {}s waiting for attachment",
                    budget.as_secs()
                ));
            }
        }
    }
}

/// A fresh, unique idempotency key for exactly one command.
pub(crate) fn fresh_key() -> Result<IdempotencyKey, String> {
    IdempotencyKey::parse(Ulid::new().to_string()).map_err(|error| error.to_string())
}

/// The current Unix time in milliseconds.
///
/// [`Timestamp`] has no `now` constructor; the CLI derives the clock the same
/// way rather than adding a wall-clock dependency to the protocol crate.
pub(crate) fn now_timestamp() -> Timestamp {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0);
    Timestamp::from_millis(millis)
}

#[cfg(test)]
mod tests {
    use rsia_protocol::{ErrorClass, ErrorCode, ErrorObject};
    use serde_json::json;

    use super::*;

    fn server(message: &str, data: Option<Value>) -> ClientError {
        ClientError::Server {
            code: ErrorCode::ConfigInvalid,
            class: ErrorClass::Config,
            retryable: false,
            message: message.to_owned(),
            data,
        }
    }

    fn server_code(code: ErrorCode, data: Option<Value>) -> ClientError {
        ClientError::Server {
            code,
            class: code.class(),
            retryable: false,
            message: "failed".into(),
            data,
        }
    }

    #[test]
    fn only_an_add_dirs_rejection_is_retried() {
        let add_dir = server_code(
            ErrorCode::Forbidden,
            Some(json!({ "details": { "path": "params.add_dirs[0].path" } })),
        );
        assert!(add_dir_rejection(&add_dir));

        let other = server_code(
            ErrorCode::Forbidden,
            Some(json!({ "details": { "path": "params.message.source.producer" } })),
        );
        assert!(!add_dir_rejection(&other));

        let lookalike = server_code(
            ErrorCode::Forbidden,
            Some(json!({ "details": { "path": "params.add_dirs_extra" } })),
        );
        assert!(!add_dir_rejection(&lookalike));

        let internal = server_code(
            ErrorCode::InternalError,
            Some(json!({ "details": { "path": "params.add_dirs[0].path" } })),
        );
        assert!(!add_dir_rejection(&internal));
    }

    #[test]
    fn a_coded_failure_shows_its_field_and_not_the_full_message() {
        let error = server(
            "model_aliases.ds.provider_id: provider \"missing\" does not exist; \
             fix config.toml and run `rsia config apply`",
            Some(json!({ "details": { "field": "model_aliases.ds.provider_id" } })),
        );
        assert_eq!(
            failure_note(&error),
            "config_invalid: model_aliases.ds.provider_id"
        );
    }

    #[test]
    fn a_coded_failure_without_a_field_keeps_a_short_message() {
        let error = server("agent ghost not found", None);
        assert_eq!(failure_note(&error), "agent ghost not found");
    }

    #[test]
    fn a_long_note_is_clipped_at_the_composer_budget() {
        let long = "x".repeat(NOTE_CHARS + 10);
        let clipped = failure_note(&server(&long, None));
        assert_eq!(clipped.chars().count(), NOTE_CHARS + 1);
        assert!(clipped.ends_with('…'));
    }

    #[test]
    fn a_submit_failure_carries_only_the_composer_note() {
        let notice = submit_failure(server("long detail", None));
        match notice {
            SessionNotice::SubmitFailed(note) => assert_eq!(note, "long detail"),
            other => panic!("expected a submit failure, got {other:?}"),
        }
    }

    #[test]
    fn an_error_object_without_details_names_no_field() {
        let object = ErrorObject::from_code(ErrorCode::ConfigInvalid, "bad");
        let data = serde_json::to_value(&object).expect("the object serializes");
        assert_eq!(field_of(&Some(data)), None);
    }
}
