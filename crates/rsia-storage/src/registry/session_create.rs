//! Session create: append the header event, then insert the `sessions` row,
//! returning the `SessionHandle` (spec 27; plan Task 5, wrapped for idempotency
//! by Task 8).
//!
//! The header event is appended and durable before the `sessions` row exists,
//! so a failed row write still leaves a recoverable directory for feature
//! 27.2. `session_create_inner` does no locking, so the idempotency wrapper
//! can hold the single writer lock around the whole call.

use std::path::PathBuf;

use rsia_core::Capability;
use rsia_core::StorageError;
use rsia_core::domain::{Session, SessionStatus};
use rsia_protocol::{
    DomainError, ErrorCode, Event, EventId, IdempotencyKey, PresetRef, SessionEvent, SessionHandle,
    SessionHeader, SessionId, WorkspaceId,
};

use super::identity::{WorkspaceIdentity, canonical_cwd};
use super::paths::path_within;
use super::sandbox::encode_session_sandbox;
use super::session_store::insert_session;
use super::{CreateSession, CreateSubagentSession, RegistryError, RegistryService};
use crate::{IdempotentCommand, execute};

impl RegistryService {
    /// Create a session: reconcile, take the writer lock, then run the create
    /// under its idempotency key. A replay inside the ten-minute window returns
    /// the stored handle without running any validation.
    pub(crate) fn session_create(
        &self,
        req: CreateSession,
    ) -> Result<SessionHandle, RegistryError> {
        self.ensure_reconciled()?;
        let _writer = self.lock_writer();
        let Some(raw) = req.idempotency_key.clone() else {
            return self.session_create_inner(req);
        };
        let key = IdempotencyKey::parse(raw)?;
        let now = self.now();
        let params = serde_json::to_value(&req).map_err(|error| {
            RegistryError::Storage(StorageError::Serialization {
                detail: error.to_string(),
            })
        })?;
        let command = IdempotentCommand {
            agent_id: req.agent_id.clone(),
            key: &key,
            method: "session.create",
            params: &params,
        };
        let value = execute(&self.idempotency, now, &command, || {
            self.session_create_inner(req)
                .and_then(|handle| {
                    serde_json::to_value(handle).map_err(|error| {
                        RegistryError::Storage(StorageError::Serialization {
                            detail: error.to_string(),
                        })
                    })
                })
                .map_err(Into::into)
        })?;
        serde_json::from_value(value).map_err(|error| {
            RegistryError::Domain(DomainError::new(
                ErrorCode::InternalError,
                error.to_string(),
            ))
        })
    }

    /// The lock-free create core. Task 8 wraps this with idempotency under one
    /// writer lock, so it must not take the lock itself.
    pub(crate) fn session_create_inner(
        &self,
        req: CreateSession,
    ) -> Result<SessionHandle, RegistryError> {
        self.agent_get(req.agent_id.clone())?;
        let created_now = self.now();
        let (workspace_id, generation, cwd) = self.resolve_session_target(&req, created_now)?;
        let resolved = self.resolve_workspace_generation(workspace_id.clone(), generation)?;
        let cwd = match cwd {
            Some(cwd) => cwd,
            None => resolved.primary_root().map(PathBuf::from).ok_or_else(|| {
                RegistryError::Validation {
                    field: "cwd",
                    detail: "workspace_generation_has_no_roots".into(),
                }
            })?,
        };
        if !resolved
            .roots
            .iter()
            .any(|root| path_within(&root.path, &cwd))
        {
            return Err(RegistryError::Validation {
                field: "cwd",
                detail: "cwd_outside_workspace".into(),
            });
        }
        let cwd = cwd.to_string_lossy().into_owned();

        let want = match (req.preset_id, req.preset_generation) {
            (None, Some(_)) => {
                return Err(RegistryError::Validation {
                    field: "preset_generation",
                    detail: "preset_id is required".into(),
                });
            }
            (None, None) => None,
            (Some(id), Some(generation)) => Some(PresetRef {
                preset_id: id,
                generation,
            }),
            (Some(id), None) => {
                let generation =
                    self.active_generation(id)?
                        .ok_or_else(|| RegistryError::NotFound {
                            what: "preset",
                            id: id.to_string(),
                        })?;
                Some(PresetRef {
                    preset_id: id,
                    generation,
                })
            }
        };

        let resolved = self.preset_resolve(req.agent_id.clone(), want)?;

        let requested =
            self.preset_capabilities(resolved.preset.preset_id, resolved.preset.generation)?;
        let missing: Vec<Capability> = requested
            .into_iter()
            .filter(|capability| !self.grant.contains(capability))
            .collect();
        if !missing.is_empty() {
            return Err(RegistryError::CapabilityExceeded {
                preset_id: resolved.preset.preset_id,
                missing,
            });
        }

        // The snapshot is part of the create, not the read: capture the policy
        // the preset asks for now, under the same writer lock, before the
        // header and row are written. A failure here leaves nothing behind.
        let sandbox = self.preset_sandbox_snapshot(resolved.preset.clone())?;
        let sandbox_json = sandbox.as_ref().map(encode_session_sandbox).transpose()?;

        let id = SessionId::new();
        let created_at = self.now();
        let origin = req.origin.clone();
        let security_profile = req.security_profile.clone();
        let header = SessionHeader {
            id,
            format_version: 2,
            created_at,
            cwd: Some(cwd),
            parent_session_id: req.parent_session_id,
            delegation_depth: req.delegation_depth,
            origin: req.origin,
            agent_id: Some(req.agent_id.clone()),
            workspace_id: Some(workspace_id.clone()),
            workspace_generation: Some(generation),
            preset_id: Some(resolved.preset.preset_id),
            preset_generation: Some(resolved.preset.generation),
            security_profile: security_profile.clone(),
        };
        let event = Event::new(
            EventId::new(),
            id,
            1,
            SessionEvent::Header(header),
            None,
            None,
            created_at,
        )
        .map_err(|error| RegistryError::Validation {
            field: "header",
            detail: error.message,
        })?;
        self.store.append(event).map_err(RegistryError::Storage)?;

        let prompt_hash = resolved.prompt_hash.clone();
        let session = Session {
            id,
            agent_id: req.agent_id,
            workspace_id: workspace_id.clone(),
            workspace_generation: generation,
            client_id: req.client_id,
            preset_id: resolved.preset.preset_id,
            preset_generation: resolved.preset.generation,
            preset_prompt_hash: prompt_hash.as_str().to_string(),
            format_version: 2,
            parent_session_id: req.parent_session_id,
            origin: Some(origin),
            status: SessionStatus::Active,
            last_seq: 0,
            created_at,
            last_active_at: created_at,
            security_profile: security_profile.clone(),
        };
        let row = self
            .index
            .with_connection(|conn| insert_session(conn, &session, sandbox_json.as_deref()));
        if let Err(error) = row {
            tracing::warn!(%error, "session row write failed; the header event is authoritative");
        }

        Ok(SessionHandle {
            session_id: session.id,
            workspace_id,
            preset_id: session.preset_id,
            preset_generation: session.preset_generation,
            preset_prompt_hash: prompt_hash,
            workspace_generation: session.workspace_generation,
            last_seq: 0,
            security_profile,
        })
    }

    /// Create a delegation's child session (spec 87.2 §3.3): the parent must
    /// exist and be active, and the child records depth 1 with origin
    /// `"subagent"`. The public create surface is untouched.
    pub(crate) fn subagent_session_create(
        &self,
        req: CreateSubagentSession,
    ) -> Result<SessionHandle, RegistryError> {
        let parent =
            self.session_row(req.parent_session_id)?
                .ok_or_else(|| RegistryError::NotFound {
                    what: "session",
                    id: req.parent_session_id.to_string(),
                })?;
        if parent.status != SessionStatus::Active {
            return Err(RegistryError::Conflict {
                reason: "parent_archived",
                detail: parent.id.to_string(),
            });
        }
        self.session_create(CreateSession {
            agent_id: req.agent_id,
            workspace_id: Some(req.workspace_id),
            cwd: req.cwd,
            workspace_generation: Some(req.workspace_generation),
            client_id: req.client_id,
            preset_id: Some(req.preset_id),
            preset_generation: None,
            idempotency_key: None,
            parent_session_id: Some(req.parent_session_id),
            delegation_depth: 1,
            origin: "subagent".to_owned(),
            security_profile: None,
        })
    }

    /// Resolve `(workspace_id, generation, cwd)` for a create request.
    ///
    /// A listed id uses its own generation and defaults to the list entry's
    /// primary root when `cwd` is omitted; an unlisted id resolves its alias
    /// and generation and returns `None` for an omitted `cwd`, so the caller
    /// can take the generation's primary root; a bare `cwd` resolves an
    /// identity and writes an ephemeral generation only when one is needed.
    fn resolve_session_target(
        &self,
        req: &CreateSession,
        created_at: rsia_protocol::Timestamp,
    ) -> Result<(WorkspaceId, u64, Option<PathBuf>), RegistryError> {
        match (req.workspace_id.clone(), req.cwd.as_deref()) {
            (None, None) => Err(RegistryError::Validation {
                field: "workspace_id",
                detail: "workspace_id or cwd is required".into(),
            }),
            (Some(id), cwd) => {
                let file = self.load_workspace_list()?;
                let cwd = cwd.map(canonical_cwd).transpose()?;
                if let Some(entry) = file.find(&id) {
                    let generation = req
                        .workspace_generation
                        .unwrap_or(self.latest_generation(id.clone())?.unwrap_or(1));
                    let cwd = cwd.unwrap_or_else(|| PathBuf::from(&entry.path));
                    return Ok((id, generation, Some(cwd)));
                }
                let generation = match req.workspace_generation {
                    Some(generation) => generation,
                    None => self.latest_generation(id.clone())?.ok_or_else(|| {
                        RegistryError::NotFound {
                            what: "workspace_generation",
                            id: id.to_string(),
                        }
                    })?,
                };
                Ok((id, generation, cwd))
            }
            (None, Some(cwd)) => {
                let cwd = canonical_cwd(cwd)?;
                match self.resolve_identity(&cwd, Some(req.agent_id.clone()))? {
                    WorkspaceIdentity::Listed(workspace) => {
                        let generation = req.workspace_generation.unwrap_or(workspace.generation);
                        Ok((workspace.id, generation, Some(cwd)))
                    }
                    WorkspaceIdentity::Ephemeral(ephemeral) => {
                        let id = ephemeral.id.clone();
                        let generation =
                            self.ensure_generation_for(id.clone(), &ephemeral.roots, created_at)?;
                        Ok((id, generation, Some(ephemeral.canonical_cwd)))
                    }
                }
            }
        }
    }
}
