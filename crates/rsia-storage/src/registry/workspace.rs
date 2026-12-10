//! Workspace CRUD over `workspace_list.json` (workspace-list design §3.3,
//! §4.3, §4.4).
//!
//! Every mutation loads the file, applies the change, bumps `revision`, saves
//! atomically, and then rebuilds the SQLite projection. A projection failure is
//! logged because the file is already authoritative and reconcile rebuilds the
//! rows from it.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use rsia_core::StorageError;
use rsia_core::domain::{Workspace, WorkspaceHandle, WorkspaceRoot};
use rsia_protocol::{Cursor, Page, RootMode, WorkspaceEntry, WorkspaceId};

use crate::paths::fs::create_dir_all_private;

use super::name_key;
use super::page::{decode_cursor, encode_cursor, page_bounds};
use super::paths::{git_root, normalize_root, path_leaf, roots_overlap};
use super::workspace_list::{records_from_roots, workspace_from_entry};
use super::workspace_store::hydrate;
use super::{
    RegisterWorkspace, RegistryError, RegistryService, ReorderWorkspaces, UpdateWorkspace,
    WorkspacePage, WorkspaceRemoved,
};

/// How many `-2`..`-99` suffixes a default name may try.
const NAME_ATTEMPTS: u32 = 99;

/// The cursor prefix that binds a workspace page to list order.
const CURSOR_PREFIX: &str = "workspace-order";

/// Flatten an I/O failure so `RegistryError` keeps one path and one detail.
fn storage_io(path: &Path, error: impl std::fmt::Display) -> RegistryError {
    RegistryError::Storage(StorageError::Io {
        path: path.to_path_buf(),
        detail: error.to_string(),
    })
}

/// The one roots-change error an internal workspace returns.
fn internal_single_root_error() -> RegistryError {
    RegistryError::Validation {
        field: "roots",
        detail: "internal_workspace_single_root".into(),
    }
}

impl RegistryService {
    /// Whether `workspace` is internal: its primary root is exactly
    /// `<reserved_root>/workspaces/<workspace id>`.
    fn is_internal_workspace(&self, workspace: &Workspace) -> bool {
        matches!(
            rsia_core::permissions::internal_workspace_id(
                &workspace.primary_root,
                &self.reserved_root
            ),
            Some(id) if id == workspace.id
        )
    }

    /// `Some((id, canonical root))` when `path` is the one data-root path a
    /// workspace may use as a root.
    ///
    /// A path that names the internal shape but resolves elsewhere (a symlink,
    /// or a symlinked `workspaces/`) is `PathEscaped`. The parent directory is
    /// created so a first registration can canonicalize it.
    fn internal_workspace_candidate(
        &self,
        path: &Path,
    ) -> Result<Option<(WorkspaceId, PathBuf)>, RegistryError> {
        if !path.is_absolute() {
            return Ok(None);
        }
        let Some(parent) = path.parent() else {
            return Ok(None);
        };
        let workspaces = self.reserved_root.join("workspaces");
        if parent != self.paths.workspaces && parent != workspaces {
            return Ok(None);
        }
        // The two spellings are load-bearing: `reserved_root` is the realpath
        // while `paths.root` may use `/tmp` where the realpath is
        // `/private/tmp`. Callers use either form.
        let Some(leaf) = path.file_name().and_then(|name| name.to_str()) else {
            return Err(RegistryError::PathEscaped {
                path: path.to_path_buf(),
                reason: "reserved_root",
            });
        };
        let Some(id) = WorkspaceId::parse_user(leaf).ok() else {
            return Err(RegistryError::PathEscaped {
                path: path.to_path_buf(),
                reason: "reserved_root",
            });
        };
        create_dir_all_private(&self.paths.workspaces)
            .map_err(|error| storage_io(&self.paths.workspaces, error))?;
        let parent = fs::canonicalize(parent).map_err(|error| storage_io(parent, error))?;
        if parent != workspaces {
            return Err(RegistryError::PathEscaped {
                path: path.to_path_buf(),
                reason: "reserved_root",
            });
        }
        let root = parent.join(id.as_str());
        match fs::canonicalize(path) {
            Ok(canonical) if canonical != root => {
                return Err(RegistryError::PathEscaped {
                    path: path.to_path_buf(),
                    reason: "reserved_root",
                });
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(storage_io(path, error)),
        }
        Ok(Some((id, root)))
    }

    /// Create the root when it is missing, or refuse a non-empty directory.
    ///
    /// An existing empty directory is accepted unchanged. The mode is `0700`
    /// only for a directory this call creates.
    fn prepare_internal_dir(&self, root: &Path) -> Result<(), RegistryError> {
        match fs::metadata(root) {
            Ok(metadata) if metadata.is_dir() => {
                let mut entries = fs::read_dir(root).map_err(|error| storage_io(root, error))?;
                if entries.next().is_some() {
                    return Err(RegistryError::Conflict {
                        reason: "workspace_dir_not_empty",
                        detail: root.display().to_string(),
                    });
                }
            }
            Ok(_) => {
                return Err(RegistryError::Validation {
                    field: "path",
                    detail: "path_not_dir".into(),
                });
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                create_dir_all_private(root).map_err(|error| storage_io(root, error))?;
            }
            Err(error) => return Err(storage_io(root, error)),
        }
        Ok(())
    }

    /// Register a root, or attach an auxiliary root with `to`.
    pub(crate) fn workspace_register(
        &self,
        req: RegisterWorkspace,
    ) -> Result<Workspace, RegistryError> {
        self.ensure_reconciled()?;
        let _writer = self.lock_writer();
        if req.to.is_some() && req.id.is_some() {
            return Err(RegistryError::InvalidParams {
                field: "id",
                detail: "id_and_to_are_exclusive".into(),
            });
        }
        if let Some(target) = &req.to {
            return self.workspace_add_root(target.clone(), &req);
        }

        let requested_id = req
            .id
            .as_deref()
            .map(WorkspaceId::parse_user)
            .transpose()
            .map_err(RegistryError::Domain)?;
        let internal = self.internal_workspace_candidate(&req.path)?;
        if let Some((path_id, _)) = &internal
            && requested_id.as_ref().is_some_and(|id| id != path_id)
        {
            return Err(RegistryError::PathEscaped {
                path: req.path.clone(),
                reason: "reserved_root",
            });
        }
        let primary_root = match &internal {
            Some((_, root)) => root.clone(),
            None => {
                let path = normalize_root(&req.path)?;
                if path.starts_with(&self.reserved_root) {
                    return Err(RegistryError::PathEscaped {
                        path,
                        reason: "reserved_root",
                    });
                }
                git_root(&path).unwrap_or(path)
            }
        };
        let primary_text = text(&primary_root);
        let mut file = self.load_workspace_list()?;
        if let Some(existing) = file
            .workspaces
            .iter()
            .find(|entry| entry.primary_root == primary_text)
        {
            if requested_id
                .as_ref()
                .is_some_and(|id| id != &existing.workspace_id)
            {
                return Err(RegistryError::Conflict {
                    reason: "id_taken",
                    detail: existing.workspace_id.to_string(),
                });
            }
            return Ok(hydrate(workspace_from_entry(existing)));
        }
        let id = match requested_id {
            Some(id) => id,
            None => default_workspace_id(&primary_root)?,
        };
        if file.find(&id).is_some() {
            return Err(RegistryError::Conflict {
                reason: "id_taken",
                detail: id.to_string(),
            });
        }
        self.check_root_available(&file, &primary_root, None)?;

        let name = match req.name {
            Some(name) => {
                if name_taken(&file, &name_key(&name), None) {
                    return Err(RegistryError::Conflict {
                        reason: "name_taken",
                        detail: name,
                    });
                }
                name
            }
            None => available_name(&file, &path_leaf(&primary_root))?,
        };

        let created_at = self.now();
        if let Some((_, root)) = &internal {
            self.prepare_internal_dir(root)?;
        }
        let roots = vec![WorkspaceRoot {
            path: primary_root.clone(),
            mode: req.mode.unwrap_or(RootMode::Rw),
            primary: true,
        }];
        let generation = self.ensure_generation_for(id.clone(), &roots, created_at)?;
        let workspace = Workspace {
            id,
            name,
            primary_root: primary_root.clone(),
            roots,
            default_agent_id: None,
            generation,
            trust: req.trust.unwrap_or_default(),
            created_at,
            missing: false,
        };
        file.workspaces.push(entry_from_workspace(&workspace));
        file.revision = file.next_revision();
        self.save_workspace_list(&file)?;
        self.project_logged(&file);
        Ok(hydrate(workspace))
    }

    /// Read one listed workspace and compute `missing` from the filesystem.
    pub(crate) fn workspace_get(&self, id: WorkspaceId) -> Result<Workspace, RegistryError> {
        self.ensure_reconciled()?;
        let file = self.load_workspace_list()?;
        file.find(&id)
            .map(|entry| hydrate(workspace_from_entry(entry)))
            .ok_or_else(|| RegistryError::NotFound {
                what: "workspace",
                id: id.to_string(),
            })
    }

    /// Resolve a handle by id, then name key, then canonical root.
    pub(crate) fn workspace_resolve(
        &self,
        handle: &WorkspaceHandle,
    ) -> Result<Workspace, RegistryError> {
        self.ensure_reconciled()?;
        let file = self.load_workspace_list()?;
        match handle {
            WorkspaceHandle::Id(id) => file
                .find(id)
                .map(|entry| hydrate(workspace_from_entry(entry)))
                .ok_or_else(|| RegistryError::NotFound {
                    what: "workspace",
                    id: id.to_string(),
                }),
            WorkspaceHandle::Name(name) => {
                let key = name_key(name);
                let matches: Vec<_> = file
                    .workspaces
                    .iter()
                    .filter(|entry| name_key(&entry.name) == key)
                    .collect();
                let latest = matches
                    .iter()
                    .max_by_key(|entry| entry.created_at)
                    .ok_or_else(|| RegistryError::NotFound {
                        what: "workspace",
                        id: name.clone(),
                    })?;
                if matches.len() > 1 {
                    tracing::warn!(
                        name = %name,
                        matches = matches.len(),
                        selected = %latest.workspace_id,
                        "workspace name is not unique; using the most recently created"
                    );
                }
                Ok(hydrate(workspace_from_entry(latest)))
            }
            WorkspaceHandle::Path(path) => {
                let root = normalize_root(path)?;
                let mut matches = file.workspaces.iter().filter(|entry| {
                    entry
                        .roots
                        .iter()
                        .any(|entry| Path::new(&entry.path) == root)
                });
                let first = matches.next().ok_or_else(|| RegistryError::NotFound {
                    what: "workspace",
                    id: path.display().to_string(),
                })?;
                if matches.next().is_some() {
                    return Err(RegistryError::Conflict {
                        reason: "ambiguous_handle",
                        detail: path.display().to_string(),
                    });
                }
                Ok(hydrate(workspace_from_entry(first)))
            }
        }
    }

    /// List workspaces in `workspace_order` order.
    pub(crate) fn workspace_list(
        &self,
        cursor: Option<Cursor>,
        limit: u16,
    ) -> Result<WorkspacePage, RegistryError> {
        self.ensure_reconciled()?;
        let limit = page_bounds(limit)?;
        let file = self.load_workspace_list()?;
        let after = match &cursor {
            Some(cursor) => Some(parse_cursor(cursor)?),
            None => None,
        };
        let start = after.map_or(0, |position| position.saturating_add(1) as usize);
        let mut page: Vec<(usize, &WorkspaceEntry)> = file
            .workspaces
            .iter()
            .enumerate()
            .skip(start)
            .take(limit + 1)
            .collect();
        let has_more = page.len() > limit;
        page.truncate(limit);
        let next_cursor = has_more
            .then(|| page.last())
            .flatten()
            .map(|(position, entry)| {
                encode_cursor(CURSOR_PREFIX, &format!("{position}|{}", entry.workspace_id))
            });
        Ok(WorkspacePage {
            revision: file.revision,
            page: Page {
                items: page
                    .into_iter()
                    .map(|(_, entry)| hydrate(workspace_from_entry(entry)))
                    .collect(),
                next_cursor,
                has_more,
            },
        })
    }

    /// Apply an update. Only a roots change bumps the generation.
    pub(crate) fn workspace_update(
        &self,
        req: UpdateWorkspace,
    ) -> Result<Workspace, RegistryError> {
        self.ensure_reconciled()?;
        let _writer = self.lock_writer();
        let mut file = self.load_workspace_list()?;
        let index = file
            .workspaces
            .iter()
            .position(|entry| entry.workspace_id == req.id)
            .ok_or_else(|| RegistryError::NotFound {
                what: "workspace",
                id: req.id.to_string(),
            })?;
        if let Some(expected) = req.expected_generation
            && expected != file.workspaces[index].generation
        {
            return Err(RegistryError::VersionConflict {
                expected,
                actual: file.workspaces[index].generation,
            });
        }

        let mut workspace = workspace_from_entry(&file.workspaces[index]);
        if req.roots.is_some() && self.is_internal_workspace(&workspace) {
            return Err(internal_single_root_error());
        }
        if let Some(name) = req.name {
            if name_taken(&file, &name_key(&name), Some(workspace.id.clone())) {
                return Err(RegistryError::Conflict {
                    reason: "name_taken",
                    detail: name,
                });
            }
            workspace.name = name;
        }

        if let Some(roots) = req.roots {
            let normalized =
                self.validate_roots(&file, workspace.id.clone(), &workspace.primary_root, &roots)?;
            if normalized != workspace.roots {
                workspace.roots = normalized;
                workspace.generation =
                    self.ensure_generation_for(workspace.id.clone(), &workspace.roots, self.now())?;
            }
        }

        if let Some(default) = req.default_agent_id {
            if let Some(agent) = &default
                && !self.agent_exists(agent.clone())?
            {
                return Err(RegistryError::NotFound {
                    what: "agent",
                    id: agent.to_string(),
                });
            }
            workspace.default_agent_id = default;
        }

        if let Some(trust) = req.trust {
            workspace.trust = trust;
        }

        let entry = entry_from_workspace(&workspace);
        if entry != file.workspaces[index] {
            file.workspaces[index] = entry;
            file.revision = file.next_revision();
            self.save_workspace_list(&file)?;
            self.project_logged(&file);
        }
        Ok(hydrate(workspace))
    }

    /// Remove only the list entry. Generations, sessions, and data stay.
    pub(crate) fn workspace_remove(
        &self,
        id: WorkspaceId,
    ) -> Result<WorkspaceRemoved, RegistryError> {
        self.ensure_reconciled()?;
        let _writer = self.lock_writer();
        let mut file = self.load_workspace_list()?;
        let index = file
            .workspaces
            .iter()
            .position(|entry| entry.workspace_id == id)
            .ok_or_else(|| RegistryError::NotFound {
                what: "workspace",
                id: id.to_string(),
            })?;
        let entry = file.workspaces.remove(index);
        file.revision = file.next_revision();
        self.save_workspace_list(&file)?;
        self.project_logged(&file);
        Ok(WorkspaceRemoved {
            workspace_id: id,
            path: PathBuf::from(entry.primary_root),
        })
    }

    /// Replace the list order. The id set and revision must both match.
    pub(crate) fn workspace_reorder(
        &self,
        req: ReorderWorkspaces,
    ) -> Result<WorkspacePage, RegistryError> {
        self.ensure_reconciled()?;
        let _writer = self.lock_writer();
        let mut file = self.load_workspace_list()?;
        if req.expected_revision != file.revision {
            return Err(RegistryError::VersionConflict {
                expected: req.expected_revision,
                actual: file.revision,
            });
        }
        let mut seen = HashSet::with_capacity(req.workspace_ids.len());
        if req
            .workspace_ids
            .iter()
            .any(|id| !seen.insert(id.clone()) || file.find(id).is_none())
            || req.workspace_ids.len() != file.workspaces.len()
        {
            return Err(RegistryError::Validation {
                field: "workspace_ids",
                detail: "workspace_set_mismatch".into(),
            });
        }

        let mut by_id: HashMap<WorkspaceId, WorkspaceEntry> = file
            .workspaces
            .drain(..)
            .map(|entry| (entry.workspace_id.clone(), entry))
            .collect();
        file.workspaces = req
            .workspace_ids
            .iter()
            .map(|id| {
                by_id
                    .remove(id)
                    .expect("set equality was checked before rebuilding the order")
            })
            .collect();
        file.revision = file.next_revision();
        self.save_workspace_list(&file)?;
        self.project_logged(&file);

        let items = file
            .workspaces
            .iter()
            .map(|entry| hydrate(workspace_from_entry(entry)))
            .collect();
        Ok(WorkspacePage {
            revision: file.revision,
            page: Page {
                items,
                next_cursor: None,
                has_more: false,
            },
        })
    }

    // --- helpers -----------------------------------------------------------

    fn project_logged(&self, file: &rsia_protocol::WorkspaceListFile) {
        if let Err(error) = self.project_workspace_list(file) {
            tracing::warn!(%error, "workspace projection failed; the list file is authoritative");
        }
    }

    fn workspace_add_root(
        &self,
        target: WorkspaceId,
        req: &RegisterWorkspace,
    ) -> Result<Workspace, RegistryError> {
        let mut file = self.load_workspace_list()?;
        let index = file
            .workspaces
            .iter()
            .position(|entry| entry.workspace_id == target)
            .ok_or_else(|| RegistryError::NotFound {
                what: "workspace",
                id: target.to_string(),
            })?;
        let mut workspace = workspace_from_entry(&file.workspaces[index]);
        if self.is_internal_workspace(&workspace) {
            return Err(internal_single_root_error());
        }
        let root = normalize_root(&req.path)?;
        if rsia_core::permissions::is_internal_workspace_root(&root, &self.reserved_root) {
            return Err(internal_single_root_error());
        }
        if root.starts_with(&self.reserved_root) {
            return Err(RegistryError::PathEscaped {
                path: root,
                reason: "reserved_root",
            });
        }
        if workspace.roots.iter().any(|entry| entry.path == root) {
            return Ok(hydrate(workspace));
        }
        self.check_root_available(&file, &root, Some(target))?;
        workspace.roots.push(WorkspaceRoot {
            path: root,
            mode: req.mode.unwrap_or(RootMode::Rw),
            primary: false,
        });
        workspace.generation =
            self.ensure_generation_for(workspace.id.clone(), &workspace.roots, self.now())?;
        file.workspaces[index] = entry_from_workspace(&workspace);
        file.revision = file.next_revision();
        self.save_workspace_list(&file)?;
        self.project_logged(&file);
        Ok(hydrate(workspace))
    }

    fn validate_roots(
        &self,
        file: &rsia_protocol::WorkspaceListFile,
        target: WorkspaceId,
        primary_root: &Path,
        roots: &[WorkspaceRoot],
    ) -> Result<Vec<WorkspaceRoot>, RegistryError> {
        let mut normalized: Vec<WorkspaceRoot> = Vec::with_capacity(roots.len());
        for root in roots {
            let path = normalize_root(&root.path)?;
            if rsia_core::permissions::is_internal_workspace_root(&path, &self.reserved_root) {
                return Err(internal_single_root_error());
            }
            if path.starts_with(&self.reserved_root) {
                return Err(RegistryError::PathEscaped {
                    path,
                    reason: "reserved_root",
                });
            }
            let entry = WorkspaceRoot {
                path,
                mode: root.mode,
                primary: root.primary,
            };
            if !normalized
                .iter()
                .any(|existing| existing.path == entry.path)
            {
                normalized.push(entry);
            }
        }
        if normalized.iter().filter(|root| root.primary).count() != 1 {
            return Err(RegistryError::Validation {
                field: "roots",
                detail: "primary_root_missing".into(),
            });
        }
        let primary = normalized
            .iter()
            .find(|root| root.primary)
            .expect("exactly one primary root was checked above");
        if primary.path != primary_root {
            return Err(RegistryError::Validation {
                field: "roots",
                detail: "primary_root_changed".into(),
            });
        }
        for (index, root) in normalized.iter().enumerate() {
            for other in &normalized[index + 1..] {
                if roots_overlap(&root.path, &other.path) {
                    return Err(RegistryError::Conflict {
                        reason: "root_overlap",
                        detail: root.path.display().to_string(),
                    });
                }
            }
            self.check_root_available(file, &root.path, Some(target.clone()))?;
        }
        Ok(normalized)
    }

    /// Refuse a root that overlaps any listed workspace, except `target`.
    pub(crate) fn check_root_available(
        &self,
        file: &rsia_protocol::WorkspaceListFile,
        root: &Path,
        except: Option<WorkspaceId>,
    ) -> Result<(), RegistryError> {
        for workspace in &file.workspaces {
            if Some(&workspace.workspace_id) == except.as_ref() {
                continue;
            }
            if workspace
                .roots
                .iter()
                .any(|entry| roots_overlap(root, Path::new(&entry.path)))
            {
                return Err(RegistryError::Conflict {
                    reason: "root_overlap",
                    detail: root.display().to_string(),
                });
            }
        }
        Ok(())
    }
}

/// The list entry form of a workspace.
pub(crate) fn entry_from_workspace(workspace: &Workspace) -> WorkspaceEntry {
    WorkspaceEntry {
        workspace_id: workspace.id.clone(),
        name: workspace.name.clone(),
        primary_root: text(&workspace.primary_root),
        roots: records_from_roots(&workspace.roots),
        default_agent_id: workspace.default_agent_id.clone(),
        generation: workspace.generation,
        trust: workspace.trust,
        created_at: workspace.created_at,
    }
}

fn text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn name_taken(
    file: &rsia_protocol::WorkspaceListFile,
    key: &str,
    except: Option<WorkspaceId>,
) -> bool {
    file.workspaces
        .iter()
        .any(|entry| Some(&entry.workspace_id) != except.as_ref() && name_key(&entry.name) == key)
}

pub(crate) fn available_name(
    file: &rsia_protocol::WorkspaceListFile,
    base: &str,
) -> Result<String, RegistryError> {
    if !name_taken(file, &name_key(base), None) {
        return Ok(base.to_string());
    }
    for suffix in 2..=NAME_ATTEMPTS {
        let candidate = format!("{base}-{suffix}");
        if !name_taken(file, &name_key(&candidate), None) {
            return Ok(candidate);
        }
    }
    Err(RegistryError::Conflict {
        reason: "name_taken",
        detail: base.to_string(),
    })
}

/// The id a new workspace gets when the caller did not pass one.
fn default_workspace_id(primary_root: &Path) -> Result<WorkspaceId, RegistryError> {
    let leaf = path_leaf(primary_root);
    let candidate = WorkspaceId::suggest(&leaf).ok_or_else(|| RegistryError::Validation {
        field: "id",
        detail: "cannot derive an id from the directory name; pass --id <id>".into(),
    })?;
    WorkspaceId::parse_user(&candidate).map_err(RegistryError::Domain)
}

fn parse_cursor(cursor: &Cursor) -> Result<i64, RegistryError> {
    let payload = decode_cursor(cursor, CURSOR_PREFIX)?;
    payload
        .split_once('|')
        .and_then(|(position, _)| position.parse::<i64>().ok())
        .ok_or_else(|| RegistryError::CursorInvalid {
            detail: "workspace cursor is not <position>|<id>".into(),
        })
}
