//! The registry: the published deployment `[agents.<id>]` tables and
//! `workspaces/workspace_list.json` as the source of truth, with SQLite rows
//! as a query projection.
//!
//! Writes are serialized behind one mutex. The agent projection runs in one
//! transaction; workspace writes save the file atomically before their rows.

mod agent;
mod binding;
mod error;
mod frontmatter;
mod generation;
mod identity;
mod keys;
mod migration;
mod page;
mod paths;
mod port;
mod preset;
mod reconcile;
mod recover;
mod sandbox;
mod session;
mod session_create;
mod session_store;
mod trust;
mod workspace;
mod workspace_list;
mod workspace_store;

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::Connection;
use serde::{Deserialize, Serialize};

use rsia_core::Capability;
use rsia_core::StorageError;
use rsia_core::config::AgentConfig;
use rsia_core::domain::{
    Agent, ResolvedWorkspace, Session, SessionBinding, Workspace, WorkspaceHandle,
};
use rsia_core::sandbox::SandboxConfig;
use rsia_protocol::{
    AgentId, BlobRef, ClientId, Cursor, Page, PresetId, PresetRef, PresetSummary, PresetView,
    ResolvedPresetView, SessionHandle, SessionId, SessionSummary, Timestamp, WorkspaceId,
    WorkspaceTrust,
};

use crate::{DataPaths, JsonlEventStore, SqliteIdempotencyStore, SqliteIndex};

pub use error::RegistryError;
pub use generation::direct_workspace_definition_matches;
pub use generation::ensure_direct_workspace_generation;

/// Flatten a `rusqlite` failure so `RegistryError` stays `Clone + PartialEq`.
pub(crate) fn db(error: rusqlite::Error) -> RegistryError {
    RegistryError::Storage(StorageError::Database {
        detail: error.to_string(),
    })
}
#[allow(unused_imports)]
pub(crate) use keys::has_active_turn;
pub use page::{MAX_LIMIT, decode_cursor, encode_cursor, page_bounds};
pub use paths::path_within;
pub use preset::{
    BUILTIN_MINIMAL_ID, BUILTIN_STANDARD_ID, EMPTY_SHA256, active_preset_generation,
    builtin_preset_id, builtin_preset_ids, minimal_preset_id,
};
pub use rsia_core::config::name_key;
pub use sandbox::{PresetFileSandboxSource, SandboxSnapshotSource};

/// The registry port (spec 26 §3).
pub trait Registry: Send + Sync {
    // Agent
    /// Replace the `agents` rows with the published `[agents.<id>]` tables.
    fn project_agents(&self, agents: &BTreeMap<AgentId, AgentConfig>) -> Result<(), RegistryError>;
    fn get_agent(&self, id: AgentId) -> Result<Agent, RegistryError>;
    fn list_agents(&self, cursor: Option<Cursor>, limit: u16)
    -> Result<Page<Agent>, RegistryError>;

    // Workspace
    fn register_workspace(&self, req: RegisterWorkspace) -> Result<Workspace, RegistryError>;
    fn update_workspace(&self, _req: UpdateWorkspace) -> Result<Workspace, RegistryError> {
        Err(RegistryError::Storage(rsia_core::StorageError::Database {
            detail: "workspace update unavailable".into(),
        }))
    }
    fn get_workspace(&self, id: WorkspaceId) -> Result<Workspace, RegistryError>;
    fn resolve_workspace_identity(
        &self,
        cwd: &std::path::Path,
    ) -> Result<rsia_core::domain::WorkspaceIdentity, RegistryError>;
    fn get_workspace_trust(
        &self,
        id: &WorkspaceId,
    ) -> Result<Option<rsia_protocol::WorkspaceTrust>, RegistryError>;
    fn set_workspace_trust(
        &self,
        id: &WorkspaceId,
        trust: rsia_protocol::WorkspaceTrust,
    ) -> Result<Option<rsia_protocol::WorkspaceTrust>, RegistryError>;
    /// Whether `id` is an entry in `workspace_list.json` right now.
    fn is_workspace_listed(&self, id: WorkspaceId) -> Result<bool, RegistryError>;
    fn resolve_workspace(&self, handle: &WorkspaceHandle) -> Result<Workspace, RegistryError>;
    fn list_workspaces(
        &self,
        cursor: Option<Cursor>,
        limit: u16,
    ) -> Result<WorkspacePage, RegistryError>;
    fn rename_workspace(&self, id: WorkspaceId, name: String) -> Result<Workspace, RegistryError>;
    fn remove_workspace(&self, id: WorkspaceId) -> Result<WorkspaceRemoved, RegistryError>;
    fn reorder_workspaces(&self, req: ReorderWorkspaces) -> Result<WorkspacePage, RegistryError>;
    fn resolve_workspace_generation(
        &self,
        workspace: WorkspaceId,
        generation: u64,
    ) -> Result<ResolvedWorkspace, RegistryError>;

    // Preset
    fn get_preset(&self, preset: PresetRef) -> Result<PresetView, RegistryError>;
    /// The prompt hash of one preset generation, ignoring its status, so a
    /// pinned old generation stays readable (spec 27.2 §3.1 rule 5).
    fn prompt_hash(&self, preset: PresetRef) -> Result<BlobRef, RegistryError>;
    fn list_presets(
        &self,
        agent: AgentId,
        cursor: Option<Cursor>,
        limit: u16,
    ) -> Result<Page<PresetSummary>, RegistryError>;
    fn resolve_preset(
        &self,
        agent: AgentId,
        want: Option<PresetRef>,
    ) -> Result<ResolvedPresetView, RegistryError>;

    /// The capabilities a pinned preset generation grants for tool visibility.
    /// An empty request inherits the deployment grant (spec 27).
    fn tool_capabilities(&self, preset: PresetRef) -> Result<Vec<Capability>, RegistryError>;

    /// Install the source a created session uses to snapshot its sandbox
    /// policy (spec 146).
    ///
    /// Required rather than defaulted: a decorator that silently omits the
    /// forward would run every session under the process default and never
    /// snapshot.
    fn install_sandbox_source(&self, source: Arc<dyn SandboxSnapshotSource>);
    /// Whether a sandbox snapshot source is installed.
    fn has_sandbox_source(&self) -> bool;
    /// The policy a session was created with, or `None` when the row carries
    /// no snapshot.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` when no session row exists, and `Storage` when the
    /// stored snapshot no longer parses.
    fn session_sandbox(&self, id: SessionId) -> Result<Option<SandboxConfig>, RegistryError>;
    /// The policy a session was created with, falling back to `default` when
    /// the row carries no snapshot.
    ///
    /// # Errors
    ///
    /// Returns the same failures as [`Registry::session_sandbox`].
    fn session_sandbox_or(
        &self,
        id: SessionId,
        default: &SandboxConfig,
    ) -> Result<SandboxConfig, RegistryError> {
        Ok(self.session_sandbox(id)?.unwrap_or_else(|| default.clone()))
    }

    // Session
    fn create_session(&self, req: CreateSession) -> Result<SessionHandle, RegistryError>;
    /// Create a temporary child session for a delegation. The wire
    /// `session.create` surface is unchanged (spec 87.2 §6).
    fn create_subagent_session(
        &self,
        req: CreateSubagentSession,
    ) -> Result<SessionHandle, RegistryError>;
    /// Every active session with a parent, in creation order (spec 87.2 §3.7).
    fn active_child_sessions(&self) -> Result<Vec<SessionId>, RegistryError>;
    fn list_sessions(
        &self,
        agent: AgentId,
        include_archived: bool,
        cursor: Option<Cursor>,
        limit: u16,
    ) -> Result<Page<SessionSummary>, RegistryError>;
    fn archive_session(&self, id: SessionId) -> Result<SessionSummary, RegistryError>;
    fn restore_session(&self, id: SessionId) -> Result<SessionSummary, RegistryError>;
    fn session_binding(&self, id: SessionId) -> Result<SessionBinding, RegistryError>;
    /// The cwd pinned in the session header, or `None` for an old session
    /// (workspace-list design §4.5).
    fn session_cwd(&self, id: SessionId) -> Result<Option<String>, RegistryError>;
    /// One session row, or `NotFound` when no row exists. Read-only and
    /// generation-free; `session_binding` remains the resolving read.
    fn get_session(&self, id: SessionId) -> Result<Session, RegistryError>;

    // Reconcile workspace and session rows from the domain files.
    fn reconcile(&self) -> Result<ReconcileReport, RegistryError>;
}

/// `workspace.add` (pure display bookmark).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterWorkspace {
    /// Absolute. An external path must exist and be a directory. The one
    /// data-root exception, `<root>/workspaces/<id>`, may be missing: the
    /// registry creates it with mode `0700`.
    pub path: PathBuf,
    /// Omitted means the leaf of the primary root.
    pub name: Option<String>,
}

/// Test compatibility for changing a workspace generation definition.
#[derive(Debug, Clone)]
pub struct UpdateWorkspace {
    pub id: WorkspaceId,
    pub expected_generation: Option<u64>,
    pub name: Option<String>,
    pub roots: Option<Vec<rsia_core::domain::WorkspaceRoot>>,
    pub default_agent_id: Option<Option<AgentId>>,
    pub trust: Option<WorkspaceTrust>,
}

/// `workspace.remove`: the entry that left the list (design §4.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceRemoved {
    pub workspace_id: WorkspaceId,
    pub path: PathBuf,
}

/// `workspace.reorder` (design §3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReorderWorkspaces {
    /// Every listed id, in the new order, exactly once.
    pub workspace_ids: Vec<WorkspaceId>,
    pub expected_revision: u64,
}

/// One page of the list plus the revision it was read at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspacePage {
    pub revision: u64,
    pub page: Page<Workspace>,
}

/// `create_session`'s input. Feature 27 owns the field semantics and the
/// capability check; feature 26 owns the persistence path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateSession {
    pub agent_id: AgentId,
    pub workspace_id: Option<WorkspaceId>,
    pub cwd: Option<String>,
    pub workspace_generation: Option<u64>,
    pub client_id: ClientId,
    pub preset_id: Option<PresetId>,
    pub preset_generation: Option<u64>,
    pub idempotency_key: Option<String>,
    /// Set only by the internal child-session path (spec 87.2 §3.3).
    #[serde(default)]
    pub parent_session_id: Option<SessionId>,
    /// `1` for a child, `0` otherwise.
    #[serde(default)]
    pub delegation_depth: u8,
    /// The header origin; the public path writes `"registry"`.
    #[serde(default = "default_origin")]
    pub origin: String,
    /// The requested security profile, validated by `session.create`.
    #[serde(default)]
    pub security_profile: Option<String>,
}

fn default_origin() -> String {
    "registry".to_owned()
}

/// The internal child-session create request (spec 87.2 §3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateSubagentSession {
    pub parent_session_id: SessionId,
    pub agent_id: AgentId,
    pub workspace_id: WorkspaceId,
    pub workspace_generation: u64,
    pub cwd: Option<String>,
    pub client_id: ClientId,
    pub preset_id: PresetId,
}

/// What one reconciliation pass repaired or reported (spec 26 §3.1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReconcileReport {
    /// Listed entries projected into the `workspaces` rows.
    pub workspaces_upserted: u32,
    /// Session directories with no `sessions` row.
    pub unbound_sessions: Vec<SessionId>,
}

/// The time source, injectable so archive and `created_at` are deterministic.
pub trait Clock: Send + Sync {
    fn now(&self) -> Timestamp;
}

/// The process clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_millis() as i64)
            .unwrap_or_default();
        Timestamp::from_millis(millis)
    }
}

/// The one registry implementation. Every mutating method holds `writer`.
pub struct RegistryService {
    pub(crate) paths: DataPaths,
    /// `paths.root` after `realpath`, so a reserved-root check cannot be
    /// bypassed by a symlinked `RSIA_HOME`.
    pub(crate) reserved_root: PathBuf,
    pub(crate) index: Arc<SqliteIndex>,
    pub(crate) idempotency: SqliteIdempotencyStore,
    pub(crate) store: JsonlEventStore,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) grant: Vec<Capability>,
    /// The file-backed preset source, if one was installed.
    pub(crate) sandbox_source: RwLock<Option<Arc<dyn SandboxSnapshotSource>>>,
    pub(crate) writer: Mutex<()>,
    pub(crate) reconciled: AtomicBool,
}

impl std::fmt::Debug for RegistryService {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RegistryService")
            .field("paths", &self.paths.root)
            .finish_non_exhaustive()
    }
}

impl RegistryService {
    /// Open the registry at `paths` with the system clock.
    pub fn open(paths: DataPaths) -> Result<Self, StorageError> {
        Self::open_with_clock(paths, Arc::new(SystemClock))
    }

    /// Open the registry with an injected clock.
    pub fn open_with_clock(paths: DataPaths, clock: Arc<dyn Clock>) -> Result<Self, StorageError> {
        Self::open_with_grant(paths, clock, Capability::ALL.to_vec())
    }

    /// Open the registry with an injected clock and a capability grant. The
    /// grant bounds every session's requested capabilities (feature 27).
    pub fn open_with_grant(
        paths: DataPaths,
        clock: Arc<dyn Clock>,
        grant: Vec<Capability>,
    ) -> Result<Self, StorageError> {
        fs::create_dir_all(&paths.root).map_err(|error| StorageError::Io {
            path: paths.root.clone(),
            detail: error.to_string(),
        })?;
        let reserved_root = fs::canonicalize(&paths.root).unwrap_or_else(|_| paths.root.clone());
        let index = Arc::new(SqliteIndex::open(&paths.db)?);
        let idempotency = SqliteIdempotencyStore::new(Arc::clone(&index));
        let store = JsonlEventStore::open(&paths.sessions);
        let service = Self {
            paths,
            reserved_root,
            index,
            idempotency,
            store,
            clock,
            grant,
            sandbox_source: RwLock::new(None),
            writer: Mutex::new(()),
            reconciled: AtomicBool::new(false),
        };
        service.purge_invalid_agent_rows()?;
        Ok(service)
    }

    /// The layout this registry writes under.
    pub fn paths(&self) -> &DataPaths {
        &self.paths
    }

    /// The SQLite projection handle, for tests and feature 27.
    pub fn index(&self) -> &SqliteIndex {
        &self.index
    }

    /// Run `f` against the locked connection. The closure must not re-enter
    /// any `SqliteIndex` method.
    pub fn with_connection<T>(&self, f: impl FnOnce(&Connection) -> T) -> T {
        self.index.with_connection(f)
    }

    /// The session event store.
    pub fn store(&self) -> &JsonlEventStore {
        &self.store
    }

    /// The injected clock's current time.
    pub fn now(&self) -> Timestamp {
        self.clock.now()
    }

    /// Mark reconciliation as done before scanning, so concurrent first reads
    /// do not scan twice.
    pub(crate) fn mark_reconciled(&self) {
        self.reconciled.store(true, Ordering::SeqCst);
    }
}

impl RegistryService {
    /// Whether `table` has a row with `id`.
    #[allow(dead_code)]
    pub(crate) fn row_exists(&self, table: &str, id: &str) -> Result<bool, RegistryError> {
        let sql = format!("SELECT count(*) FROM {table} WHERE id = ?1");
        let count = self
            .index
            .with_connection(|conn| conn.query_row(&sql, [id], |row| row.get::<_, i64>(0)))
            .map_err(db)?;
        Ok(count > 0)
    }

    /// Take the single writer, recovering from a panicked holder so one bad
    /// caller cannot wedge the registry forever.
    pub(crate) fn lock_writer(&self) -> std::sync::MutexGuard<'_, ()> {
        self.writer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}
