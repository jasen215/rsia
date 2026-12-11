//! The four session wire handlers (spec p27.3 §3.2).
//!
//! This module only maps wire parameters onto the registry, projects committed
//! events onto notifications, and keeps one connection's attachment ids. Every
//! persistence and binding rule stays in `rsia_storage::registry`.

use std::collections::BTreeSet;
use std::sync::Arc;

use rsia_core::config::SecurityProfile;
use rsia_core::sandbox::SocketReject;
use rsia_protocol::{
    Ack, AttachmentHandle, AttachmentId, DomainError, ErrorCode, ErrorObject, SessionAttachParams,
    SessionCreateParams, SessionDetachParams, SessionIdParams, SessionListParams,
};
use rsia_storage::registry::{CreateSession, Registry};
use serde_json::{Value, json};

use crate::approval::ApprovalHub;
use crate::attachment_hub::{AttachmentHub, CloseReason};
use crate::attachment_replay::{ReplaySend, ReplayStatus, replay};
use crate::client_env::{
    ClientEnvDrop, ClientEnvStore, resolve_client_env, socket_inside_workspace,
};
use crate::handlers::{
    RegistryHandle, decode_params as decode, encode, not_implemented, opaque_internal as internal,
    registry, wire,
};
use crate::log::DaemonLog;
use crate::permissions::PermissionService;
use crate::publication::ConfigService;
use crate::router::{ConnectionContext, Handler, HandlerFuture, RequestMeta};
use crate::skill_cache::KnownWorkspace;
use crate::turn::{SessionInputQueue, TurnRuntime};

/// The fixed page size of `session.list` (spec p27.3 rule 13).
const SESSION_LIST_LIMIT: u16 = 50;

/// One connection's attachment bookkeeping. Not persisted.
#[derive(Debug, Default)]
pub struct ConnectionAttachments {
    issued: BTreeSet<AttachmentId>,
}

impl ConnectionAttachments {
    /// Record an identifier this connection issued.
    pub fn record(&mut self, id: AttachmentId) -> bool {
        self.issued.insert(id)
    }

    /// Remove `id`; true when this connection had issued it.
    pub fn take(&mut self, id: AttachmentId) -> bool {
        self.issued.remove(&id)
    }

    /// Identifiers this connection issued whose hub slot is gone.
    ///
    /// A hub-initiated close (slow, oversize, archive, control-path failure)
    /// removes the hub slot but cannot reach this connection's reservation.
    /// The attach path calls this before taking a new slot so a client that
    /// lost attachments to those closes does not stay at the cap.
    pub fn stale(&self, live: impl Fn(AttachmentId) -> bool) -> Vec<AttachmentId> {
        self.issued
            .iter()
            .copied()
            .filter(|id| !live(*id))
            .collect()
    }
}

/// Whether the client asked for events the log no longer holds.
///
/// v1 has no event GC, so the log always starts at seq 1 and this predicate
/// cannot fire yet. It stays as the single rule the attach handler applies once
/// the store can report a retention floor.
#[must_use]
pub(crate) fn requires_resync(earliest: Option<u64>, from_seq: u64) -> bool {
    earliest.is_some_and(|seq| seq > from_seq)
}

/// `session.create`: map the wire params onto the registry's create request.
pub struct SessionCreateHandler {
    registry: RegistryHandle,
    config: Arc<ConfigService>,
    client_env: Option<Arc<ClientEnvStore>>,
    log: Option<Arc<DaemonLog>>,
}

impl SessionCreateHandler {
    /// A handler over `registry`, or one that reports `NotImplemented`.
    #[must_use]
    pub fn new(registry: Option<Arc<dyn Registry>>, config: Arc<ConfigService>) -> Self {
        Self {
            registry,
            config,
            client_env: None,
            log: None,
        }
    }

    /// Also store the client environment a local session was created with.
    #[must_use]
    pub fn with_client_env(mut self, store: Arc<ClientEnvStore>, log: Arc<DaemonLog>) -> Self {
        self.client_env = Some(store);
        self.log = Some(log);
        self
    }
}

impl Handler for SessionCreateHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let registry = registry(&self.registry)?;
            let params: SessionCreateParams = decode(params)?;
            let daemon_has_agent = std::env::var_os("SSH_AUTH_SOCK").is_some();
            let resolved = match resolve_client_env(
                params.client_env.as_ref(),
                meta.local_operator,
                daemon_has_agent,
            ) {
                Ok(resolved) => resolved,
                Err(reason) => {
                    if let Some(log) = self.log.as_ref() {
                        log.line(&format!("client_env.dropped reason={}", reason.as_str()));
                    }
                    return Err(ErrorObject::from_code(
                        ErrorCode::InvalidParams,
                        "client_env.ssh_auth_sock is a forbidden agent socket",
                    )
                    .with_details(json!({
                        "field": "client_env.ssh_auth_sock",
                        "reason": reason.as_str(),
                    })));
                }
            };
            let security_profile = match params.security_profile.as_deref() {
                None => None,
                Some(raw) => {
                    let snapshot = self.config.snapshot().0;
                    let agent = snapshot.agents().get(&params.agent_id).ok_or_else(|| {
                        ErrorObject::from_code(
                            ErrorCode::NotFound_,
                            format!("agent {} not found", params.agent_id),
                        )
                    })?;
                    let (_, ceiling) = agent
                        .security_profiles(&params.agent_id)
                        .map_err(|error| ErrorObject::from(DomainError::from(error)))?;
                    let requested = SecurityProfile::parse(raw).ok_or_else(|| {
                        ErrorObject::from_code(
                            ErrorCode::InvalidParams,
                            ErrorCode::InvalidParams.default_message(),
                        )
                        .with_details(serde_json::json!({ "field": "security_profile" }))
                    })?;
                    if requested > ceiling {
                        return Err(ErrorObject::from_code(
                            ErrorCode::InvalidParams,
                            "security_profile is above the agent's max_security_profile",
                        )
                        .with_details(serde_json::json!({ "field": "security_profile" })));
                    }
                    if requested == SecurityProfile::DangerFullAccess && !meta.local_operator {
                        return Err(ErrorObject::from_code(
                            ErrorCode::Forbidden,
                            "danger-full-access requires a local operator",
                        )
                        .with_details(serde_json::json!({ "field": "security_profile" })));
                    }
                    Some(raw.to_owned())
                }
            };
            let handle = registry
                .create_session(CreateSession {
                    agent_id: params.agent_id,
                    workspace_id: params.workspace_id,
                    cwd: params.cwd,
                    workspace_generation: params.workspace_generation,
                    client_id: params.client_id,
                    preset_id: params.preset_id,
                    preset_generation: params.preset_generation,
                    idempotency_key: meta.idempotency_key.clone(),
                    parent_session_id: None,
                    delegation_depth: 0,
                    origin: "registry".into(),

                    security_profile,
                })
                .map_err(wire)?;
            if resolved.present {
                if !meta.local_operator {
                    // A non-local transport never keeps its snapshot: the
                    // client's environment describes a machine the daemon
                    // cannot verify.
                    if let Some(log) = self.log.as_ref() {
                        log.line(&format!(
                            "client_env.dropped reason={} session={}",
                            ClientEnvDrop::Transport.as_str(),
                            handle.session_id
                        ));
                    }
                } else if let Some(store) = self.client_env.as_ref() {
                    let mut env = resolved.env;
                    let mut agent_source = resolved.agent_source;
                    let mut dropped = resolved.dropped;
                    if let Some(canonical) = resolved.canonical_sock.as_ref() {
                        let roots = registry
                            .session_binding(handle.session_id)
                            .and_then(|binding| {
                                registry.resolve_workspace_generation(
                                    binding.workspace_id,
                                    binding.workspace_generation,
                                )
                            })
                            .map(|generation| {
                                generation
                                    .roots
                                    .into_iter()
                                    .map(|root| root.path)
                                    .collect::<Vec<_>>()
                            });
                        let reason = match roots {
                            Ok(roots) if socket_inside_workspace(canonical, &roots) => {
                                Some(ClientEnvDrop::WorkspacePath)
                            }
                            Ok(_) => None,
                            Err(_) => Some(ClientEnvDrop::Socket(SocketReject::Unresolvable)),
                        };
                        if let Some(reason) = reason {
                            env.ssh_auth_sock = None;
                            agent_source = if daemon_has_agent {
                                "daemon"
                            } else {
                                "missing"
                            };
                            dropped.push(reason);
                        }
                    }
                    if let Some(log) = self.log.as_ref() {
                        if env.path.is_some() {
                            log.line(&format!(
                                "client_env path_entries={} path_source={} path_dropped={} truncated={} session={}",
                                resolved.path_entries,
                                resolved.path_source,
                                resolved.path_dropped,
                                resolved.path_truncated,
                                handle.session_id
                            ));
                        }
                        log.line(&format!(
                            "client_env ssh_agent={agent_source} session={}",
                            handle.session_id
                        ));
                        for reason in &dropped {
                            log.line(&format!(
                                "client_env.dropped reason={} session={}",
                                reason.as_str(),
                                handle.session_id
                            ));
                        }
                    }
                    if env.path.is_some() || env.ssh_auth_sock.is_some() {
                        store.set_if_absent(handle.session_id, env);
                    }
                }
            }
            encode(handle)
        })
    }
}

/// `session.list`: page one agent's sessions, newest activity first.
pub struct SessionListHandler {
    registry: RegistryHandle,
}

impl SessionListHandler {
    /// A handler over `registry`, or one that reports `NotImplemented`.
    #[must_use]
    pub fn new(registry: Option<Arc<dyn Registry>>) -> Self {
        Self { registry }
    }
}

impl Handler for SessionListHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let registry = registry(&self.registry)?;
            let params: SessionListParams = decode(params)?;
            let page = registry
                .list_sessions(
                    params.agent_id,
                    params.include_archived.unwrap_or(false),
                    params.cursor,
                    SESSION_LIST_LIMIT,
                )
                .map_err(wire)?;
            encode(page)
        })
    }
}

/// `session.attach`: bind the connection, reserve a slot, replay the control
/// plane, and hand the client an `attachment.opened` frame.
pub struct SessionAttachHandler {
    registry: RegistryHandle,
    turn: Option<Arc<TurnRuntime>>,
}

impl SessionAttachHandler {
    /// A handler over the registry and turn runtime, or one reporting
    /// `NotImplemented` when either is absent.
    #[must_use]
    pub fn new(registry: Option<Arc<dyn Registry>>, turn: Option<Arc<TurnRuntime>>) -> Self {
        Self { registry, turn }
    }
}

impl Handler for SessionAttachHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let registry = registry(&self.registry)?;
            let turn = self.turn.clone().ok_or_else(not_implemented)?;
            let params: SessionAttachParams = decode(params)?;
            if params.from_seq == 0 {
                return Err(ErrorObject::from_code(
                    ErrorCode::InvalidParams,
                    ErrorCode::InvalidParams.default_message(),
                )
                .with_details(json!({ "path": "params.from_seq" })));
            }
            // The binding read also resolves the pinned generations, so a
            // session whose workspace or preset vanished reports the same
            // `NotFound` family it would from `get_session`.
            let binding = registry.session_binding(params.session_id).map_err(wire)?;
            // Record the workspace so `skills.list` can enumerate the project
            // root's third source. The turn runtime owns the process-wide
            // cache, and this handler already requires that runtime, so no
            // second handle is needed. A generation with no root records
            // nothing: attach still succeeds, while a turn for the same
            // workspace fails before it can scan a skill root.
            let listed = turn
                .context
                .listed_workspace(&binding.workspace_id)
                .map_err(|error| error.to_error_object())?;
            let generation = registry
                .resolve_workspace_generation(
                    binding.workspace_id.clone(),
                    binding.workspace_generation,
                )
                .map_err(wire)?;
            if let Some(known) = KnownWorkspace::from_generation(&generation, listed) {
                turn.context.skills().note_workspace(known);
            }
            let earliest = turn
                .events
                .read_from(params.session_id, 1, 1)
                .map_err(|error| {
                    turn.log
                        .error(&format!("session.attach resync check failed: {error}"));
                    internal()
                })?;
            if requires_resync(earliest.first().map(|event| event.seq), params.from_seq) {
                return Err(ErrorObject::from_code(
                    ErrorCode::ResyncRequired,
                    ErrorCode::ResyncRequired.default_message(),
                ));
            }
            // The attachment records the session's creator, the only client
            // identity the wire parameters carry (spec 69 §4).
            let client_id = registry
                .get_session(params.session_id)
                .map_err(wire)?
                .client_id;
            conn.release_stale_attachments(&turn.attachment_hub);
            let attachment_id = AttachmentId::new();
            conn.reserve_attachment(attachment_id)?;
            // Bind only after every validation passed: a `ResyncRequired`
            // return must not leave the connection attached to the session.
            if let Err(error) = conn.attach_session(params.session_id) {
                conn.release_attachment(attachment_id);
                return Err(ErrorObject::from(error));
            }
            // Register before replay: a reconnect can land while a request is
            // already pending, and a late registration would answer it with
            // `no_approver`.
            turn.approvals.register_if_capable(conn, params.session_id);
            let hub = Arc::clone(&turn.attachment_hub);
            let attachment = hub.attach_with_id(
                attachment_id,
                params.session_id,
                conn.id,
                client_id,
                params.from_seq,
                conn.outbound_sender(),
                conn.frame_writer(),
            );

            let report = replay(
                turn.events.as_ref(),
                params.session_id,
                params.from_seq,
                turn.protocol_version,
                |notification| {
                    if !hub.contains(attachment_id) {
                        return ReplaySend::Closed;
                    }
                    match conn.outbound.try_send(notification) {
                        crate::connection::SendOutcome::Sent => ReplaySend::Sent,
                        crate::connection::SendOutcome::Full => ReplaySend::Full,
                        crate::connection::SendOutcome::Closed => ReplaySend::Closed,
                    }
                },
            )
            .await;
            let report = match report {
                Ok(report) => report,
                Err(error) => {
                    turn.log
                        .error(&format!("session.attach replay failed: {error}"));
                    hub.discard_if_live(attachment_id, conn.id);
                    conn.release_attachment(attachment_id);
                    return Err(internal());
                }
            };

            match report.status {
                ReplayStatus::Detached => {
                    hub.discard_if_live(attachment_id, conn.id);
                    conn.release_attachment(attachment_id);
                    encode(AttachmentHandle {
                        attachment_id,
                        last_seq: report.replayed_through,
                    })
                }
                ReplayStatus::Closed(reason) => {
                    hub.close_sync(attachment, reason);
                    conn.release_attachment(attachment_id);
                    encode(AttachmentHandle {
                        attachment_id,
                        last_seq: report.replayed_through,
                    })
                }
                ReplayStatus::Complete => {
                    match hub.open(&attachment, report.replayed_through, report.snapshot_tail) {
                        Ok(Some(_)) => encode(AttachmentHandle {
                            attachment_id,
                            last_seq: report.snapshot_tail,
                        }),
                        Ok(None) => {
                            conn.release_attachment(attachment_id);
                            encode(AttachmentHandle {
                                attachment_id,
                                last_seq: report.replayed_through,
                            })
                        }
                        Err(error) => {
                            turn.log
                                .error(&format!("session.attach opened append failed: {error}"));
                            hub.discard_if_live(attachment_id, conn.id);
                            conn.release_attachment(attachment_id);
                            Err(internal())
                        }
                    }
                }
            }
        })
    }
}

/// `session.detach`: release this connection's slot and close its attachment.
pub struct SessionDetachHandler {
    attachments: Option<Arc<AttachmentHub>>,
}

impl SessionDetachHandler {
    /// A handler that only releases connection bookkeeping.
    #[must_use]
    pub fn new() -> Self {
        Self { attachments: None }
    }

    /// Also close the hub attachment this detach releases.
    #[must_use]
    pub fn with_attachments(mut self, attachments: Arc<AttachmentHub>) -> Self {
        self.attachments = Some(attachments);
        self
    }
}

impl Default for SessionDetachHandler {
    fn default() -> Self {
        Self::new()
    }
}

impl Handler for SessionDetachHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let params: SessionDetachParams = decode(params)?;
            conn.release_attachment(params.attachment_id);
            if let Some(hub) = self.attachments.as_ref()
                && let Some(attachment) = hub.detach(params.attachment_id, conn.id)
            {
                hub.close_sync(attachment, CloseReason::Detached);
            }
            encode(Ack {
                accepted: true,
                idempotent_replay: false,
            })
        })
    }
}

/// `session.delete`: archive the session and forget its approval scope.
///
/// Deleting is archival under feature 26, so the event log keeps every turn
/// and no `session.deleted` custom event is written. Clearing the approval
/// cache, router, and session grants is the daemon's own bookkeeping: all are
/// keyed by the approving root, so only the deleted session's entries are
/// removed.
pub struct SessionDeleteHandler {
    registry: RegistryHandle,
    approvals: Option<Arc<ApprovalHub>>,
    permissions: Option<Arc<PermissionService>>,
    proxy: Option<Arc<crate::sandbox_proxy::SandboxProxyRegistry>>,
    inputs: Option<Arc<SessionInputQueue>>,
    attachments: Option<Arc<AttachmentHub>>,
    client_env: Option<Arc<ClientEnvStore>>,
    write_authorizations: Option<Arc<crate::write_authorization::WriteAuthorizationService>>,
}

impl SessionDeleteHandler {
    /// A handler over the registry and approval hub, or one reporting
    /// `NotImplemented` when the registry is absent.
    ///
    /// The parameters are spelled out rather than taking [`RegistryHandle`]
    /// so callers outside this crate can name them.
    #[must_use]
    pub fn new(
        registry: Option<Arc<dyn Registry>>,
        approvals: Option<Arc<ApprovalHub>>,
        permissions: Option<Arc<PermissionService>>,
        proxy: Option<Arc<crate::sandbox_proxy::SandboxProxyRegistry>>,
    ) -> Self {
        Self {
            registry,
            approvals,
            permissions,
            proxy,
            inputs: None,
            attachments: None,
            client_env: None,
            write_authorizations: None,
        }
    }

    /// Also drop the session's parked input when it is archived.
    ///
    /// The queue is in-memory and session-scoped, so an archived session can
    /// never drain it; without this the entries live for the daemon's lifetime.
    #[must_use]
    pub fn with_inputs(mut self, inputs: Arc<SessionInputQueue>) -> Self {
        self.inputs = Some(inputs);
        self
    }

    /// Also close every attachment of the archived session.
    #[must_use]
    pub fn with_attachments(mut self, attachments: Arc<AttachmentHub>) -> Self {
        self.attachments = Some(attachments);
        self
    }

    /// Also drop the session's stored client environment snapshot.
    #[must_use]
    pub fn with_client_env(mut self, store: Arc<ClientEnvStore>) -> Self {
        self.client_env = Some(store);
        self
    }

    /// Also drop the session's in-memory write authorization grant.
    #[must_use]
    pub fn with_write_authorizations(
        mut self,
        service: Arc<crate::write_authorization::WriteAuthorizationService>,
    ) -> Self {
        self.write_authorizations = Some(service);
        self
    }
}

impl Handler for SessionDeleteHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let registry = registry(&self.registry)?;
            let params: SessionIdParams = decode(params)?;
            let summary = registry.archive_session(params.session_id).map_err(wire)?;
            if let Some(store) = self.client_env.as_ref() {
                store.remove(params.session_id);
            }
            if let Some(hub) = self.attachments.as_ref() {
                for attachment in hub.detach_session(params.session_id) {
                    hub.close_sync(attachment, CloseReason::SessionArchived);
                }
            }
            if let Some(hub) = self.approvals.as_ref() {
                hub.cache().clear_session(params.session_id);
                hub.router().clear_session(params.session_id);
            }
            if let Some(permissions) = self.permissions.as_ref() {
                permissions.clear_session_grants(Some(params.session_id));
            }
            if let Some(proxy) = self.proxy.as_ref() {
                proxy.stop(params.session_id);
            }
            if let Some(inputs) = self.inputs.as_ref() {
                inputs.drain_all(params.session_id);
            }
            if let Some(service) = self.write_authorizations.as_ref() {
                service.clear_session(params.session_id);
            }
            encode(summary)
        })
    }
}

#[cfg(test)]
mod tests {
    use rsia_protocol::{
        ErrorCode, Event, EventId, MessageId, MessageRole, MessageSource, ProtocolVersion,
        SessionEvent, SessionId, SessionMessage, TODO_UPDATED_KIND, Timestamp, TurnEndReason,
        TurnId, TurnUsage,
    };
    use serde_json::json;

    use super::requires_resync;

    const SESSION: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1B";

    fn event(seq: u64, event: SessionEvent) -> Event {
        Event::new(
            EventId::new(),
            SessionId::parse(SESSION).unwrap(),
            seq,
            event,
            None,
            None,
            Timestamp::from_millis(10 + i64::try_from(seq).unwrap()),
        )
        .expect("valid test event")
    }

    fn version() -> ProtocolVersion {
        ProtocolVersion { major: 1, minor: 0 }
    }

    fn todo_pairs(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(content, status)| ((*content).to_owned(), (*status).to_owned()))
            .collect()
    }

    fn many_todos(count: usize) -> Vec<(String, String)> {
        (0..count)
            .map(|index| (format!("item {index}"), "pending".to_owned()))
            .collect()
    }

    /// An event shaped like the p56/p57 producer: the todo array is carried
    /// verbatim, with no ids, and `item_count` states the producer's count.
    fn todo_event_with(todos: &[(String, String)], item_count: usize) -> Event {
        let todos: Vec<_> = todos
            .iter()
            .map(|(content, status)| json!({ "content": content, "status": status }))
            .collect();
        event(
            7,
            SessionEvent::Custom {
                kind: TODO_UPDATED_KIND.into(),
                payload: json!({
                    "version": 1,
                    "fingerprint": "f",
                    "item_count": item_count,
                    "todos": todos,
                }),
                display: false,
            },
        )
    }

    #[test]
    fn turn_start_becomes_turn_started() {
        let turn_id = TurnId::new();
        let source = event(
            2,
            SessionEvent::TurnStart {
                turn_id,
                input_message_id: MessageId::new(),
            },
        );
        let envelope = crate::announce::replay_notification(&source, version())
            .expect("turn.start is projected");
        assert_eq!(envelope.method, "turn.started");
        assert_eq!(envelope.payload, json!({ "turn_id": turn_id }));
        assert_eq!(envelope.seq, Some(2));
        assert_eq!(envelope.session_id, Some(source.session_id));
        assert_eq!(envelope.event_id, source.id);
        assert_eq!(envelope.created_at, source.created_at);
    }

    #[test]
    fn turn_end_copies_reason_and_keeps_usage_null() {
        let turn_id = TurnId::new();
        let source = event(
            3,
            SessionEvent::TurnEnd {
                turn_id,
                reason: TurnEndReason::Failed,
                output_message_id: None,
                finish_reason: None,
                usage: None,
                error_code: Some(ErrorCode::InternalError),
                abort_cause: None,
            },
        );
        let envelope = crate::announce::replay_notification(&source, version())
            .expect("turn.end is projected");
        assert_eq!(envelope.method, "turn.finished");
        assert_eq!(envelope.payload["turn_id"], json!(turn_id));
        assert_eq!(envelope.payload["reason"], json!("failed"));
        assert_eq!(envelope.payload["usage"], json!(null));
        assert_eq!(
            envelope.payload["error_code"],
            json!(ErrorCode::InternalError)
        );
        assert!(envelope.payload.get("output_message_id").is_none());
        assert!(envelope.payload.get("finish_reason").is_none());
    }

    #[test]
    fn turn_end_with_usage_and_output_copies_them() {
        let turn_id = TurnId::new();
        let output = MessageId::new();
        let source = event(
            4,
            SessionEvent::TurnEnd {
                turn_id,
                reason: TurnEndReason::Completed,
                output_message_id: Some(output),
                finish_reason: None,
                usage: Some(TurnUsage {
                    budget: Default::default(),
                    cache_read_tokens: None,
                    cache_write_tokens: None,
                    reasoning_tokens: None,
                    attempts: 0,
                    estimated: false,
                }),
                error_code: None,
                abort_cause: None,
            },
        );
        let envelope = crate::announce::replay_notification(&source, version())
            .expect("turn.end is projected");
        assert_eq!(envelope.payload["output_message_id"], json!(output));
        assert!(
            envelope
                .payload
                .get("usage")
                .is_some_and(|usage| usage.is_object())
        );
    }

    #[test]
    fn a_whitelisted_todo_payload_is_copied() {
        let source = event(
            5,
            SessionEvent::Custom {
                kind: "todo.updated".into(),
                payload: json!({
                    "version": 3,
                    "fingerprint": "f",
                    "item_count": 2,
                    "extra": true
                }),
                display: true,
            },
        );
        let envelope = crate::announce::replay_notification(&source, version())
            .expect("todo.updated is projected");
        assert_eq!(envelope.method, "todo.updated");
        assert_eq!(
            envelope.payload,
            json!({ "version": 3, "fingerprint": "f", "item_count": 2 })
        );
    }

    #[test]
    fn a_small_todo_update_notification_carries_the_full_list() {
        let pairs = todo_pairs(&[("a", "pending"), ("b", "in_progress")]);
        let source = todo_event_with(&pairs, 2);
        let envelope = crate::announce::replay_notification(&source, version())
            .expect("todo.updated is projected");
        assert_eq!(envelope.payload["item_count"], 2);
        assert_eq!(envelope.payload["todos"][0]["content"], "a");
        assert_eq!(envelope.payload["todos"][1]["status"], "in_progress");
        assert!(envelope.payload["fingerprint"].is_string());
    }

    #[test]
    fn a_list_over_32_items_omits_todos_but_keeps_the_counts() {
        let pairs = many_todos(33);
        let source = todo_event_with(&pairs, 33);
        let envelope = crate::announce::replay_notification(&source, version())
            .expect("todo.updated is projected");
        assert!(envelope.payload.get("todos").is_none());
        assert_eq!(envelope.payload["item_count"], 33);
        assert!(envelope.payload["fingerprint"].is_string());
    }

    #[test]
    fn a_list_over_16_kib_omits_todos_but_keeps_the_counts() {
        let pairs: Vec<_> = (0..32)
            .map(|index| (format!("{index}").repeat(300), "pending".to_owned()))
            .collect();
        let source = todo_event_with(&pairs, pairs.len());
        let envelope = crate::announce::replay_notification(&source, version())
            .expect("todo.updated is projected");
        assert!(envelope.payload.get("todos").is_none());
        assert_eq!(envelope.payload["item_count"], 32);
        assert!(envelope.payload["fingerprint"].is_string());
    }

    #[test]
    fn a_mismatched_item_count_omits_todos_but_keeps_the_counts() {
        let pairs = todo_pairs(&[("a", "pending"), ("b", "completed")]);
        let source = todo_event_with(&pairs, 3);
        let envelope = crate::announce::replay_notification(&source, version())
            .expect("todo.updated is projected");
        assert!(envelope.payload.get("todos").is_none());
        assert_eq!(envelope.payload["item_count"], 3);
    }

    #[test]
    fn a_partial_todo_payload_is_not_projected() {
        let source = event(
            6,
            SessionEvent::Custom {
                kind: "todo.updated".into(),
                payload: json!({ "version": 3, "fingerprint": "f" }),
                display: true,
            },
        );
        assert!(crate::announce::replay_notification(&source, version()).is_none());
    }

    #[test]
    fn only_rebuildable_events_are_projected() {
        let message = SessionMessage::new(
            MessageId::new(),
            MessageRole::User,
            Vec::new(),
            MessageSource {
                producer: "client".into(),
                form: None,
            },
            None,
            false,
            Timestamp::from_millis(1),
        )
        .unwrap();
        let events = [
            SessionEvent::Message(message),
            SessionEvent::ContextBuilt {
                turn_id: TurnId::new(),
                model_call_index: 0,
                context_hash: "c".into(),
                system_prompt_hash: "s".into(),
                snapshot_hash: None,
                tokens_estimated: 0,
                segments: Vec::new(),
                truncated: Vec::new(),
                tool_table_tokens: None,
                truncated_total: None,
                deduped: Vec::new(),
                skill_skipped: Vec::new(),
                model_context_window: None,
                model_input_limit: None,
                model_output_reservation: None,
                model_window_source: None,
                model_input_source: None,
                model_limit_source: None,
                estimate_ratio: None,
                estimate_factor: None,
                fallback: None,
                observed_above_window: None,
                catalog_status: None,
                model_capability_vision_source: None,
                history_first_seq: None,
                history_last_seq: None,
                history_entry_count: None,
                history_wire_message_count: None,
                history_prefix_hash: None,
                prefix_state: None,
            },
            SessionEvent::Custom {
                kind: "attachment.opened".into(),
                payload: json!({}),
                display: false,
            },
            SessionEvent::Custom {
                kind: "other".into(),
                payload: json!({}),
                display: false,
            },
        ];
        for (offset, variant) in events.into_iter().enumerate() {
            let event = event(10 + u64::try_from(offset).unwrap(), variant);
            let projected = crate::announce::replay_notification(&event, version()).is_some();
            // The user message is rebuildable; the context build and both
            // non-display customs leave a hole declared by `last_seq`.
            let expected = offset == 0;
            assert_eq!(projected, expected, "event {offset}");
        }
    }

    #[test]
    fn resync_is_required_only_when_the_earliest_event_is_past_from_seq() {
        assert!(requires_resync(Some(5), 3));
        assert!(!requires_resync(Some(1), 3));
        assert!(!requires_resync(None, 3));
    }
}
