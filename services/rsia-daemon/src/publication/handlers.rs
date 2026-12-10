//! The `config.status`, `config.apply`, and `config.get` handlers.

use std::str::FromStr;
use std::sync::Arc;

use rsia_core::turn::{Clock as _, SystemClock};
use rsia_protocol::{
    ConfigApplyParams, ConfigApplyView, ConfigGetParams, ConfigGetView, ConfigStatusView,
    ErrorCode, ErrorObject, EventId, NoParams, NotificationEnvelope, TuiKeybindingsView,
};
use serde_json::Value;

use crate::DaemonLog;
use crate::connection::ConnectionSenders;
use crate::permissions::PermissionService;
use crate::publication::{ConfigApplyRequest, ConfigService};
use crate::router::{ConnectionContext, DaemonShared, Handler, HandlerFuture, RequestMeta};

/// `config.status` (spec 29 rule 7).
pub struct ConfigStatusHandler {
    config: Arc<ConfigService>,
}

impl ConfigStatusHandler {
    /// A handler over the process configuration service.
    pub fn new(shared: Arc<DaemonShared>) -> Self {
        Self {
            config: Arc::clone(&shared.config),
        }
    }
}

impl Handler for ConfigStatusHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let _: NoParams = serde_json::from_value(params).map_err(|_| {
                ErrorObject::from_code(
                    ErrorCode::InvalidParams,
                    ErrorCode::InvalidParams.default_message(),
                )
            })?;
            let status = self
                .config
                .status()
                .map_err(|error| error.to_error_object())?;
            let view = ConfigStatusView {
                saved: status.saved,
                applied: status.applied,
                generation: status.generation.to_string(),
                restart_required: status.restart_required,
                cold_paths: status.cold_paths,
                overridden_paths: status.overridden_paths,
                error: status.error,
            };
            serde_json::to_value(&view).map_err(|_| {
                ErrorObject::from_code(
                    ErrorCode::InternalError,
                    ErrorCode::InternalError.default_message(),
                )
            })
        })
    }
}

/// `config.get` (spec 24 §3.2, extended by spec 28.1 §3.6.2).
///
/// The content and version come from the file; the `[tui]` overrides come from
/// the published snapshot, so a reader never sees a value the runtime refused.
pub struct ConfigGetHandler {
    config: Arc<ConfigService>,
}

impl ConfigGetHandler {
    /// A handler over the process configuration service.
    pub fn new(shared: Arc<DaemonShared>) -> Self {
        Self {
            config: Arc::clone(&shared.config),
        }
    }
}

impl Handler for ConfigGetHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let ConfigGetParams { path, .. } = crate::handlers::decode_params(params)?;
            // `agent_id` is part of the request shape but does not select a
            // document: the configuration root is process-wide.
            let document = self
                .config
                .get_document(&path)
                .map_err(|error| error.to_error_object())?;
            let view = ConfigGetView {
                content: document.content,
                version: document.version,
                tui: document.tui.map(|tui| TuiKeybindingsView(tui.0)),
                tui_theme: document.tui_theme.map(str::to_owned),
                tui_notifications: document.tui_notifications,
            };
            crate::handlers::encode(view)
        })
    }
}

/// `config.apply` (spec 29 rules 1-9).
///
/// A successful, non-dry-run publication may change the permission defaults,
/// so it invalidates every in-memory session grant (spec 142 §3.5).
pub struct ConfigApplyHandler {
    config: Arc<ConfigService>,
    permissions: Option<Arc<PermissionService>>,
    connections: Arc<ConnectionSenders>,
    log: Arc<DaemonLog>,
}

impl ConfigApplyHandler {
    /// A handler over the process configuration service.
    pub fn new(shared: Arc<DaemonShared>) -> Self {
        Self {
            config: Arc::clone(&shared.config),
            permissions: shared
                .turn
                .as_ref()
                .map(|turn| Arc::clone(&turn.permissions)),
            connections: Arc::clone(&shared.connections),
            log: Arc::clone(&shared.log),
        }
    }
}

impl Handler for ConfigApplyHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let invalid = || {
                ErrorObject::from_code(
                    ErrorCode::InvalidParams,
                    ErrorCode::InvalidParams.default_message(),
                )
            };
            let params: ConfigApplyParams =
                serde_json::from_value(params).map_err(|_| invalid())?;
            let generation = match params.generation.as_deref() {
                Some(raw) => Some(u64::from_str(raw).map_err(|_| {
                    invalid().with_details(serde_json::json!({"path": "params.generation"}))
                })?),
                None => None,
            };
            let request = ConfigApplyRequest {
                generation,
                dry_run: params.dry_run.unwrap_or(false),
                content: params.content,
                expected_version: params.expected_version,
            };
            let dry_run = request.dry_run;
            let before = self.config.snapshot().0;
            // Every failure message reaches the wire redacted: the stored
            // `status.error` is already redacted where it is recorded.
            let outcome = self
                .config
                .apply(request)
                .map_err(|error| redacted_error_object(&error))?;
            if !dry_run {
                if let Some(permissions) = self.permissions.as_ref() {
                    permissions.clear_session_grants(None);
                }
                let after = self.config.snapshot().0;
                if profiles_changed(&before, &after) {
                    self.log.warn("security.state_changed area=profile");
                    self.connections.broadcast(
                        NotificationEnvelope::daemon(
                            "security.state_changed",
                            crate::config::DAEMON_PROTOCOL_VERSION.to_string(),
                            EventId::new(),
                            SystemClock.now(),
                            serde_json::json!({
                                "engaged": false,
                                "scope": "global",
                                "reason": "security profile configuration changed",
                                "area": "profile",
                            }),
                        )
                        .to_notification(),
                    );
                }
            }
            let view = ConfigApplyView {
                generation: outcome.generation.to_string(),
                status: outcome.status,
                cold_paths: outcome.cold_paths,
                overridden_paths: outcome.overridden_paths,
            };
            serde_json::to_value(&view).map_err(|_| {
                ErrorObject::from_code(
                    ErrorCode::InternalError,
                    ErrorCode::InternalError.default_message(),
                )
            })
        })
    }
}

/// Whether any agent's default or ceiling profile changed between snapshots.
fn profiles_changed(
    before: &rsia_core::config::publication::PublicationSnapshot,
    after: &rsia_core::config::publication::PublicationSnapshot,
) -> bool {
    let pair = |snapshot: &rsia_core::config::publication::PublicationSnapshot| {
        snapshot
            .agents()
            .iter()
            .map(|(id, agent)| {
                (
                    id.clone(),
                    (
                        agent.security_profile.clone(),
                        agent.max_security_profile.clone(),
                    ),
                )
            })
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    pair(before) != pair(after)
}

/// Build the wire error for a service failure, redacting its message.
fn redacted_error_object(error: &crate::publication::ConfigServiceError) -> ErrorObject {
    let object = error.to_error_object();
    let message = super::redacted(&object.message);
    ErrorObject { message, ..object }
}
