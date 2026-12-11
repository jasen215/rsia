//! The daemon-side workspace write authorization store (spec p250).
//!
//! A workspace grant is durable: it lives in
//! `state/workspace_write_authorizations.json` and survives a restart. It is
//! bound to the workspace identity (creation time plus primary root) and to
//! the workspace generation, so a removed/recreated workspace or a changed
//! root set can never inherit an old grant. A session grant is memory-only and
//! disappears with the session.
//!
//! The store is fail-closed. A document that cannot be read or parsed leaves
//! every check `Unavailable` and every grant or revoke `StoreUnavailable`; the
//! file is never rebuilt behind the operator's back.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

use rsia_core::domain::Workspace;
use rsia_core::turn::Clock;
use rsia_protocol::{
    DEFAULT_WORKSPACE_AUTHORIZATION_SECONDS, MAX_WORKSPACE_AUTHORIZATION_SECONDS, SessionId,
    Timestamp, WorkspaceId, WorkspaceWriteAuthorizationView, WriteAuthorizationFile,
    WriteAuthorizationLifetime, WriteAuthorizationOutcome, WriteAuthorizationRecord,
    WriteAuthorizationState,
};
use rsia_storage::DataPaths;
use rsia_storage::paths::PlatformFs;
use rsia_storage::registry::{Registry, RegistryError};

pub use rsia_protocol::WORKSPACE_WRITE_SCOPE;

/// The fixed wire reason for an unreadable authorization store.
///
/// The underlying I/O detail names a path, so neither the status view nor the
/// session posture ever forwards it.
pub(crate) const UNAVAILABLE_REASON: &str = "authorization store unavailable";

/// The result of evaluating one session's write authorization for a workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorizationCheck {
    /// A session or workspace grant authorizes the write.
    Allowed {
        /// How long the matching grant lasts.
        lifetime: WriteAuthorizationLifetime,
        /// The workspace grant's expiry, in Unix milliseconds. `None` for a
        /// session grant.
        expires_at: Option<Timestamp>,
        /// The workspace grant's identifier. `None` for a session grant.
        authorization_id: Option<String>,
    },
    /// No grant authorizes the write, and the store is readable.
    NotAuthorized {
        /// Why the write is refused.
        outcome: WriteAuthorizationOutcome,
        /// A human-readable explanation; never contains a path secret.
        reason: String,
    },
    /// The authorization store cannot be read.
    Unavailable {
        /// Why the store is unusable.
        reason: String,
    },
}

/// Why a grant or revoke could not be applied.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WriteAuthorizationError {
    /// The requested lifetime is `0` or longer than the maximum.
    #[error("invalid workspace write authorization lifetime: {0}")]
    InvalidLifetime(String),
    /// The session named by a session grant does not exist.
    #[error("no active session is bound to this workspace")]
    NoActiveSession,
    /// The session exists but is bound to a different workspace.
    #[error("the session is not bound to this workspace")]
    SessionWorkspaceMismatch,
    /// The durable store cannot be read or written.
    #[error("the workspace write authorization store is unavailable: {0}")]
    StoreUnavailable(String),
    /// The workspace could not be read from the registry.
    #[error("the workspace is unavailable: {0}")]
    WorkspaceUnavailable(String),
}

/// The outcome of opening the durable document.
#[derive(Debug, Clone, PartialEq, Eq)]
enum LoadState {
    /// The document was read, or was absent (an empty document).
    Ready,
    /// The document exists but cannot be read or parsed.
    Failed(String),
}

/// One session's in-memory grant.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SessionGrant {
    workspace: WorkspaceId,
    /// The workspace identity the grant was created against.
    identity: String,
}

/// The workspace write authorization store.
pub struct WriteAuthorizationService {
    path: PathBuf,
    registry: Arc<dyn Registry>,
    clock: Arc<dyn Clock>,
    state: RwLock<WriteAuthorizationFile>,
    load: RwLock<LoadState>,
    sessions: Mutex<HashMap<SessionId, SessionGrant>>,
}

impl WriteAuthorizationService {
    /// Open the store under `paths`.
    ///
    /// A failed read or parse is recorded as a load failure. It is never
    /// repaired automatically, so every later check and mutation fails closed
    /// until an operator fixes the file.
    #[must_use]
    pub fn open(paths: &DataPaths, registry: Arc<dyn Registry>, clock: Arc<dyn Clock>) -> Self {
        let path = paths.workspace_write_authorizations();
        let (state, load) = match WriteAuthorizationFile::read(&path) {
            Ok(file) => (file, LoadState::Ready),
            Err(error) => (
                WriteAuthorizationFile::default(),
                LoadState::Failed(error.to_string()),
            ),
        };
        Self {
            path,
            registry,
            clock,
            state: RwLock::new(state),
            load: RwLock::new(load),
            sessions: Mutex::new(HashMap::new()),
        }
    }

    /// Whether `session` may write `workspace`.
    #[must_use]
    pub fn status(&self, session: SessionId, workspace: &WorkspaceId) -> AuthorizationCheck {
        self.check(Some(session), workspace)
    }

    /// The wire view of the same check. `session` is absent when the caller
    /// only asks about the workspace grant.
    #[must_use]
    pub fn status_view(
        &self,
        session: Option<SessionId>,
        workspace: &Workspace,
    ) -> WorkspaceWriteAuthorizationView {
        let check = self.check(session, &workspace.id);
        let mut view = WorkspaceWriteAuthorizationView {
            workspace_write: WriteAuthorizationOutcome::NotConfigured.as_str().into(),
            scope: WORKSPACE_WRITE_SCOPE.into(),
            lifetime: None,
            expires_at: None,
            authorization_id: None,
            reason: None,
        };
        match check {
            AuthorizationCheck::Allowed {
                lifetime,
                expires_at,
                authorization_id,
            } => {
                view.workspace_write = WriteAuthorizationOutcome::Authorized.as_str().into();
                view.lifetime = Some(lifetime);
                view.expires_at = expires_at.map(|instant| instant.as_millis() / 1000);
                view.authorization_id = authorization_id;
            }
            AuthorizationCheck::NotAuthorized { outcome, reason } => {
                view.workspace_write = outcome.as_str().into();
                view.reason = Some(reason);
            }
            AuthorizationCheck::Unavailable { .. } => {
                view.workspace_write = WriteAuthorizationOutcome::Unavailable.as_str().into();
                view.reason = Some(UNAVAILABLE_REASON.to_owned());
            }
        }
        view
    }

    /// Create or replace the workspace grant.
    ///
    /// # Errors
    ///
    /// [`WriteAuthorizationError::InvalidLifetime`] when `expires_in` is `0` or
    /// above [`MAX_WORKSPACE_AUTHORIZATION_SECONDS`],
    /// [`WriteAuthorizationError::WorkspaceUnavailable`] when the workspace
    /// cannot be read from the registry, [`WriteAuthorizationError::StoreUnavailable`]
    /// when the document cannot be read or written.
    pub fn grant_workspace(
        &self,
        workspace: &Workspace,
        expires_in: Option<u64>,
        actor: &str,
    ) -> Result<WorkspaceWriteAuthorizationView, WriteAuthorizationError> {
        self.ensure_loaded()?;
        let current = self.current_workspace(workspace)?;
        let seconds = expires_in.unwrap_or(DEFAULT_WORKSPACE_AUTHORIZATION_SECONDS);
        if seconds == 0 || seconds > MAX_WORKSPACE_AUTHORIZATION_SECONDS {
            return Err(WriteAuthorizationError::InvalidLifetime(format!(
                "expires_in_seconds must be between 1 and {MAX_WORKSPACE_AUTHORIZATION_SECONDS}"
            )));
        }

        let now = self.clock.now();
        let created_at = now.as_millis() / 1000;
        let expires_at = created_at.saturating_add(i64::try_from(seconds).unwrap_or(i64::MAX));
        let handle = current.id.to_string();
        let record = WriteAuthorizationRecord {
            authorization_id: ulid::Ulid::new().to_string(),
            workspace_handle: handle.clone(),
            workspace_identity: workspace_identity(&current),
            workspace_generation: current.generation,
            scope: WORKSPACE_WRITE_SCOPE.into(),
            created_by: actor.to_owned(),
            created_at,
            expires_at,
            state: WriteAuthorizationState::Active,
        };

        {
            let mut state = self.state_mut();
            let mut next = state.clone();
            revoke_active_records(&mut next, &handle);
            next.authorizations.push(record);
            self.persist(&next)?;
            *state = next;
        }

        Ok(self.status_view(None, &current))
    }

    /// Authorize `session` for `workspace` until the session ends.
    ///
    /// # Errors
    ///
    /// [`WriteAuthorizationError::NoActiveSession`] when the session does not
    /// exist, [`WriteAuthorizationError::SessionWorkspaceMismatch`] when it is
    /// bound elsewhere, [`WriteAuthorizationError::StoreUnavailable`] when the
    /// durable store is unreadable.
    pub fn grant_session(
        &self,
        session: SessionId,
        workspace: &Workspace,
    ) -> Result<WorkspaceWriteAuthorizationView, WriteAuthorizationError> {
        self.ensure_loaded()?;
        let binding = self
            .registry
            .session_binding(session)
            .map_err(|error| match error {
                RegistryError::NotFound { .. } => WriteAuthorizationError::NoActiveSession,
                other => WriteAuthorizationError::StoreUnavailable(other.to_string()),
            })?;
        if binding.workspace_id != workspace.id {
            return Err(WriteAuthorizationError::SessionWorkspaceMismatch);
        }
        self.sessions_mut().insert(
            session,
            SessionGrant {
                workspace: workspace.id.clone(),
                identity: workspace_identity(workspace),
            },
        );
        Ok(self.status_view(Some(session), workspace))
    }

    /// Revoke every active grant for `workspace`.
    ///
    /// # Errors
    ///
    /// [`WriteAuthorizationError::WorkspaceUnavailable`] when the workspace
    /// cannot be read from the registry, [`WriteAuthorizationError::StoreUnavailable`]
    /// when the document cannot be read or written.
    pub fn revoke_workspace(
        &self,
        workspace: &Workspace,
    ) -> Result<WorkspaceWriteAuthorizationView, WriteAuthorizationError> {
        self.ensure_loaded()?;
        let current = self.current_workspace(workspace)?;
        let handle = current.id.to_string();
        {
            let mut state = self.state_mut();
            let mut next = state.clone();
            // A revoke with nothing to revoke is a successful no-op: the
            // returned view is unchanged and the store is not rewritten.
            if revoke_active_records(&mut next, &handle) {
                self.persist(&next)?;
                *state = next;
            }
        }
        Ok(self.status_view(None, &current))
    }

    /// Revoke `session`'s in-memory grant for `workspace`.
    ///
    /// # Errors
    ///
    /// [`WriteAuthorizationError::NoActiveSession`] when the session does not
    /// exist, [`WriteAuthorizationError::SessionWorkspaceMismatch`] when it is
    /// bound to another workspace or holds a grant recorded against another
    /// workspace.
    /// [`WriteAuthorizationError::StoreUnavailable`] when the durable store is
    /// unreadable, matching every other grant or revoke.
    pub fn revoke_session(
        &self,
        session: SessionId,
        workspace: &Workspace,
    ) -> Result<WorkspaceWriteAuthorizationView, WriteAuthorizationError> {
        self.ensure_loaded()?;
        // Check the live binding exactly as `grant_session` does, so a request
        // naming workspace A can never revoke a session grant for workspace B.
        let binding = self
            .registry
            .session_binding(session)
            .map_err(|error| match error {
                RegistryError::NotFound { .. } => WriteAuthorizationError::NoActiveSession,
                other => WriteAuthorizationError::StoreUnavailable(other.to_string()),
            })?;
        if binding.workspace_id != workspace.id {
            return Err(WriteAuthorizationError::SessionWorkspaceMismatch);
        }
        // A stale binding must not let this request delete a grant recorded
        // against another workspace.
        {
            let grants = self.sessions_mut();
            if let Some(grant) = grants.get(&session)
                && grant.workspace != workspace.id
            {
                return Err(WriteAuthorizationError::SessionWorkspaceMismatch);
            }
        }
        self.sessions_mut().remove(&session);
        Ok(self.status_view(Some(session), workspace))
    }

    /// Drop every in-memory grant for `session`, called when a session ends.
    pub fn clear_session(&self, session: SessionId) {
        self.sessions_mut().remove(&session);
    }

    fn check(&self, session: Option<SessionId>, workspace: &WorkspaceId) -> AuthorizationCheck {
        if let Some(reason) = self.failure() {
            return AuthorizationCheck::Unavailable { reason };
        }

        let current = match self.registry.get_workspace(workspace.clone()) {
            Ok(current) => current,
            Err(RegistryError::NotFound { .. }) => {
                if let Some(session) = session {
                    self.sessions_mut().remove(&session);
                }
                return AuthorizationCheck::NotAuthorized {
                    outcome: WriteAuthorizationOutcome::IdentityMismatch,
                    reason: "the workspace no longer exists".into(),
                };
            }
            Err(error) => {
                return AuthorizationCheck::Unavailable {
                    reason: format!("the registry is unavailable: {error}"),
                };
            }
        };

        let handle = workspace.to_string();
        let identity = workspace_identity(&current);

        // A session grant carries no expiry of its own: it dies with its
        // session or as soon as the workspace it was created against changes.
        if let Some(session) = session {
            let grant = self
                .sessions_mut()
                .get(&session)
                .filter(|grant| grant.workspace == *workspace)
                .cloned();
            if let Some(grant) = grant {
                let binding = match self.registry.session_binding(session) {
                    Ok(binding) => binding,
                    Err(RegistryError::NotFound { .. }) => {
                        self.sessions_mut().remove(&session);
                        return AuthorizationCheck::NotAuthorized {
                            outcome: WriteAuthorizationOutcome::IdentityMismatch,
                            reason: "the session no longer exists".into(),
                        };
                    }
                    Err(error) => {
                        return AuthorizationCheck::Unavailable {
                            reason: format!("the registry is unavailable: {error}"),
                        };
                    }
                };
                if binding.workspace_id != current.id
                    || binding.workspace_generation != current.generation
                    || grant.identity != identity
                {
                    self.sessions_mut().remove(&session);
                    return AuthorizationCheck::NotAuthorized {
                        outcome: WriteAuthorizationOutcome::IdentityMismatch,
                        reason: "the workspace was recreated or its generation changed".into(),
                    };
                }
                return AuthorizationCheck::Allowed {
                    lifetime: WriteAuthorizationLifetime::Session,
                    expires_at: None,
                    authorization_id: None,
                };
            }
        }

        let now_seconds = self.clock.now().as_millis() / 1000;

        // The common path only reads: a valid or clearly refused record never
        // needs the write lock.
        let (check, expired_index) = {
            let state = self.state_read();
            let Some(index) = state
                .authorizations
                .iter()
                .rposition(|record| record.workspace_handle == handle)
            else {
                return AuthorizationCheck::NotAuthorized {
                    outcome: WriteAuthorizationOutcome::NotConfigured,
                    reason: "no workspace write authorization is configured".into(),
                };
            };
            let record = &state.authorizations[index];
            match record.state {
                WriteAuthorizationState::Revoked => (
                    AuthorizationCheck::NotAuthorized {
                        outcome: WriteAuthorizationOutcome::Revoked,
                        reason: "the workspace write authorization was revoked".into(),
                    },
                    None,
                ),
                WriteAuthorizationState::Expired => (
                    AuthorizationCheck::NotAuthorized {
                        outcome: WriteAuthorizationOutcome::Expired,
                        reason: "the workspace write authorization expired".into(),
                    },
                    None,
                ),
                WriteAuthorizationState::Active => {
                    if now_seconds >= record.expires_at {
                        (
                            AuthorizationCheck::NotAuthorized {
                                outcome: WriteAuthorizationOutcome::Expired,
                                reason: "the workspace write authorization expired".into(),
                            },
                            Some(index),
                        )
                    } else if record.workspace_identity != identity
                        || record.workspace_generation != current.generation
                    {
                        (
                            AuthorizationCheck::NotAuthorized {
                                outcome: WriteAuthorizationOutcome::IdentityMismatch,
                                reason: "the workspace was recreated or its generation changed"
                                    .into(),
                            },
                            None,
                        )
                    } else {
                        (
                            AuthorizationCheck::Allowed {
                                lifetime: WriteAuthorizationLifetime::Workspace,
                                expires_at: Some(Timestamp::from_millis(
                                    record.expires_at.saturating_mul(1000),
                                )),
                                authorization_id: Some(record.authorization_id.clone()),
                            },
                            None,
                        )
                    }
                }
            }
        };

        if let Some(index) = expired_index {
            // The expiry persist is rare, so hold the write lock across it.
            // Releasing the lock first would let a concurrent grant or revoke
            // persist a newer document that this expired snapshot then
            // overwrites. The write is still best effort: an unwritable
            // document denies the write and the in-memory state mirrors it.
            let mut state = self.state_mut();
            let now_seconds = self.clock.now().as_millis() / 1000;
            let still_expired = state.authorizations.get(index).is_some_and(|record| {
                record.state == WriteAuthorizationState::Active
                    && record.workspace_handle == handle
                    && now_seconds >= record.expires_at
            });
            if still_expired {
                state.authorizations[index].state = WriteAuthorizationState::Expired;
                let _ = self.persist(&state);
            }
        }

        check
    }

    /// The registry's current record for `workspace`'s handle.
    ///
    /// A grant is frozen against this record, never against the caller's
    /// possibly stale snapshot, so a removed workspace cannot gain a new
    /// authorization.
    fn current_workspace(
        &self,
        workspace: &Workspace,
    ) -> Result<Workspace, WriteAuthorizationError> {
        self.registry
            .get_workspace(workspace.id.clone())
            .map_err(|error| {
                let detail = match error {
                    RegistryError::NotFound { .. } => {
                        format!("workspace {} no longer exists", workspace.id)
                    }
                    other => other.to_string(),
                };
                WriteAuthorizationError::WorkspaceUnavailable(detail)
            })
    }

    /// The recorded load failure, if opening the document failed.
    fn failure(&self) -> Option<String> {
        match &*self.load_read() {
            LoadState::Ready => None,
            LoadState::Failed(reason) => Some(reason.clone()),
        }
    }

    /// Fail with `StoreUnavailable` after a load failure.
    fn ensure_loaded(&self) -> Result<(), WriteAuthorizationError> {
        match self.failure() {
            Some(reason) => Err(WriteAuthorizationError::StoreUnavailable(reason)),
            None => Ok(()),
        }
    }

    fn persist(&self, file: &WriteAuthorizationFile) -> Result<(), WriteAuthorizationError> {
        let bytes = serde_json::to_vec_pretty(file).map_err(|error| {
            WriteAuthorizationError::StoreUnavailable(format!("cannot encode the store: {error}"))
        })?;
        if let Some(parent) = self.path.parent() {
            PlatformFs::create_dir_private(parent).map_err(|error| {
                WriteAuthorizationError::StoreUnavailable(format!(
                    "cannot create {}: {error}",
                    parent.display()
                ))
            })?;
        }
        PlatformFs::write_atomic(&self.path, &bytes).map_err(|error| {
            WriteAuthorizationError::StoreUnavailable(format!(
                "cannot write {}: {error}",
                self.path.display()
            ))
        })
    }

    fn load_read(&self) -> RwLockReadGuard<'_, LoadState> {
        match self.load.read() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn state_read(&self) -> RwLockReadGuard<'_, WriteAuthorizationFile> {
        match self.state.read() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn state_mut(&self) -> RwLockWriteGuard<'_, WriteAuthorizationFile> {
        match self.state.write() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn sessions_mut(&self) -> MutexGuard<'_, HashMap<SessionId, SessionGrant>> {
        match self.sessions.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

/// Flip every active record for `handle` to revoked.
///
/// Returns whether any record changed, so a caller can skip persisting an
/// unchanged document.
fn revoke_active_records(file: &mut WriteAuthorizationFile, handle: &str) -> bool {
    let mut changed = false;
    for existing in &mut file.authorizations {
        if existing.workspace_handle == handle && existing.state == WriteAuthorizationState::Active
        {
            existing.state = WriteAuthorizationState::Revoked;
            changed = true;
        }
    }
    changed
}

/// The identity a grant is frozen against: creation time plus primary root.
fn workspace_identity(workspace: &Workspace) -> String {
    format!(
        "{}:{}",
        workspace.created_at.as_millis(),
        workspace.primary_root.display()
    )
}
