//! `workspace.write_authorization` (spec p250).
//!
//! The method is the local operator's management surface for the durable
//! workspace write authorization and the in-memory session grant. It adds no
//! gate of its own: a grant created here is the grant
//! [`WriteAuthorizationService`] evaluates when a turn writes, and every
//! request is refused unless it arrived on the local operator's socket.
//!
//! The audit line and the broadcast carry only the workspace handle, the
//! action, the lifetime, the actor, and the transport. No argument, file
//! content, token, URL, or path is ever written.

use std::sync::Arc;

use rsia_core::turn::{Clock as _, SystemClock};
use rsia_protocol::{
    ErrorCode, ErrorObject, EventId, NotificationEnvelope, WorkspaceWriteAuthorizationParams,
    WriteAuthorizationAction, WriteAuthorizationLifetime,
};
use serde_json::Value;

use crate::connection::ConnectionSenders;
use crate::handlers::{RegistryHandle, decode_params, encode, opaque_internal, registry, wire};
use crate::log::DaemonLog;
use crate::router::{ConnectionContext, Handler, HandlerFuture, RequestMeta};
use crate::write_authorization::{WriteAuthorizationError, WriteAuthorizationService};

/// The actor every grant records. The method is local-operator only, so the
/// persisted `created_by` never names a remote peer or a token.
const ACTOR: &str = "local_operator";

/// The `security.state_changed` area this method broadcasts under.
const AREA: &str = "write_authorization";

/// The log and broadcast sink for a successful grant or revoke.
pub struct WorkspaceWriteAuthorizationAudit {
    connections: Arc<ConnectionSenders>,
    log: Arc<DaemonLog>,
}

impl WorkspaceWriteAuthorizationAudit {
    /// Audit through `connections` and `log`.
    #[must_use]
    pub fn new(connections: Arc<ConnectionSenders>, log: Arc<DaemonLog>) -> Self {
        Self { connections, log }
    }
}

/// `workspace.write_authorization`.
pub struct WorkspaceWriteAuthorizationHandler {
    registry: RegistryHandle,
    service: Arc<WriteAuthorizationService>,
    audit: Option<WorkspaceWriteAuthorizationAudit>,
}

impl WorkspaceWriteAuthorizationHandler {
    /// A handler over the registry and the one authorization store the write
    /// gate reads.
    #[must_use]
    pub fn new(registry: RegistryHandle, service: Arc<WriteAuthorizationService>) -> Self {
        Self {
            registry,
            service,
            audit: None,
        }
    }

    /// Log and broadcast successful grants and revokes.
    #[must_use]
    pub fn with_audit(mut self, audit: WorkspaceWriteAuthorizationAudit) -> Self {
        self.audit = Some(audit);
        self
    }

    /// Map a service failure onto the frozen wire codes without leaking the
    /// store's detail.
    fn service_error(&self, error: WriteAuthorizationError) -> ErrorObject {
        match error {
            WriteAuthorizationError::InvalidLifetime(_) => invalid_params("expires_in_seconds"),
            WriteAuthorizationError::NoActiveSession
            | WriteAuthorizationError::SessionWorkspaceMismatch => invalid_params("session_id"),
            WriteAuthorizationError::StoreUnavailable(detail) => {
                self.log_failure("store_unavailable", &detail);
                opaque_internal()
            }
            WriteAuthorizationError::WorkspaceUnavailable(detail) => {
                self.log_failure("workspace_unavailable", &detail);
                opaque_internal()
            }
        }
    }

    /// Keep the detail in the daemon log; the client only sees `InternalError`.
    fn log_failure(&self, kind: &str, detail: &str) {
        if let Some(audit) = self.audit.as_ref() {
            audit.log.error(&format!(
                "workspace_write_authorization error={kind} detail={detail}"
            ));
        }
    }

    /// Log and broadcast one successful grant or revoke.
    ///
    /// `lifetime` is the wire spelling of the grant's lifetime, or `all` when a
    /// revoke clears both scopes.
    fn announce(
        &self,
        workspace_handle: &str,
        action: &str,
        lifetime: &str,
        conn: &ConnectionContext,
    ) {
        let Some(audit) = self.audit.as_ref() else {
            return;
        };
        let actor = format!("connection:{}", conn.id);
        audit.log.warn(&format!(
            "security.state_changed area={AREA} handle={workspace_handle} action={action} lifetime={lifetime} actor={actor} transport=local"
        ));
        audit.connections.broadcast(
            NotificationEnvelope::daemon(
                "security.state_changed",
                crate::config::DAEMON_PROTOCOL_VERSION.to_string(),
                EventId::new(),
                SystemClock.now(),
                serde_json::json!({
                    "area": AREA,
                    "handle": workspace_handle,
                    "action": action,
                    "lifetime": lifetime,
                    "actor": actor,
                    "transport": "local",
                }),
            )
            .to_notification(),
        );
    }
}

impl Handler for WorkspaceWriteAuthorizationHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        meta: &'a RequestMeta,
        conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            // Decided before the registry or the store is touched: a remote
            // request can neither read nor write the authorization state.
            if !meta.local_operator {
                return Err(ErrorObject::from_code(
                    ErrorCode::Forbidden,
                    "workspace write authorization is local-operator only",
                ));
            }
            let registry = registry(&self.registry)?;
            let params: WorkspaceWriteAuthorizationParams = decode_params(params)?;
            let workspace =
                crate::workspace::resolve(registry.as_ref(), &params.handle).map_err(wire)?;
            let handle = workspace.id.to_string();

            let view = match params.action {
                WriteAuthorizationAction::Status => self.service.status_view(
                    params.session_id.or_else(|| conn.active_session()),
                    &workspace,
                ),
                WriteAuthorizationAction::Grant => {
                    // The binding contract names the missing lifetime after the
                    // field that carries it, matching `InvalidLifetime`.
                    let lifetime = params
                        .lifetime
                        .ok_or_else(|| invalid_params("expires_in_seconds"))?;
                    let view = match lifetime {
                        WriteAuthorizationLifetime::Workspace => self.service.grant_workspace(
                            &workspace,
                            params.expires_in_seconds,
                            ACTOR,
                        ),
                        WriteAuthorizationLifetime::Session => {
                            let session = params
                                .session_id
                                .or_else(|| conn.active_session())
                                .ok_or_else(|| invalid_params("session_id"))?;
                            self.service.grant_session(session, &workspace)
                        }
                    }
                    .map_err(|error| self.service_error(error))?;
                    self.announce(&handle, "grant", lifetime.as_str(), conn);
                    view
                }
                WriteAuthorizationAction::Revoke => {
                    let view = match params.lifetime {
                        Some(WriteAuthorizationLifetime::Workspace) => {
                            self.service.revoke_workspace(&workspace)
                        }
                        Some(WriteAuthorizationLifetime::Session) => {
                            let session = params
                                .session_id
                                .or_else(|| conn.active_session())
                                .ok_or_else(|| invalid_params("session_id"))?;
                            self.service.revoke_session(session, &workspace)
                        }
                        None => {
                            // Revoke the session first, then the durable grant,
                            // so the returned view describes the store.
                            let session = params.session_id.or_else(|| conn.active_session());
                            if let Some(session) = session {
                                self.service
                                    .revoke_session(session, &workspace)
                                    .map_err(|error| self.service_error(error))?;
                            }
                            self.service.revoke_workspace(&workspace)
                        }
                    }
                    .map_err(|error| self.service_error(error))?;
                    let lifetime = params
                        .lifetime
                        .map_or("all", WriteAuthorizationLifetime::as_str);
                    self.announce(&handle, "revoke", lifetime, conn);
                    view
                }
            };
            encode(view)
        })
    }
}

/// A coded `InvalidParams` naming the offending field.
fn invalid_params(field: &'static str) -> ErrorObject {
    ErrorObject::from_code(
        ErrorCode::InvalidParams,
        ErrorCode::InvalidParams.default_message(),
    )
    .with_details(serde_json::json!({ "field": field }))
}
