//! Rebuild `workspace_list.json` from session headers when the file is absent
//! (spec 227 §4.3-§4.5). Writes the list and, for header-derived entries, a
//! generation definition; session logs are read-only.

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};

use rsia_core::domain::{Workspace, WorkspaceRoot};
use rsia_protocol::{RootMode, Timestamp, WorkspaceId, WorkspaceListFile, WorkspaceTrust};

use super::generation::WorkspaceGenerationFile;
use super::paths::path_leaf;
use super::workspace::{available_name, entry_from_workspace};
use super::{RegistryError, RegistryService};
use crate::session_import::log::read_header;

/// One recovered candidate before it becomes a list entry.
struct Candidate {
    workspace_id: WorkspaceId,
    roots: Vec<WorkspaceRoot>,
    primary_root: PathBuf,
    created_at: Timestamp,
    /// `Some` only when a generation definition supplied the entry.
    generation: Option<u64>,
}

struct CwdObservation {
    count: u32,
    first_seen: Timestamp,
}

#[derive(Default)]
struct Group {
    created_at: Option<Timestamp>,
    cwds: HashMap<PathBuf, CwdObservation>,
}

impl Group {
    fn observe(&mut self, cwd: Option<PathBuf>, at: Timestamp) {
        self.created_at = Some(self.created_at.map_or(at, |current| current.min(at)));
        if let Some(cwd) = cwd {
            let seen = self.cwds.entry(cwd).or_insert(CwdObservation {
                count: 0,
                first_seen: at,
            });
            seen.count += 1;
            seen.first_seen = seen.first_seen.min(at);
        }
    }

    /// Most frequent cwd; ties go to the earliest observation, then the
    /// lexicographically smallest path so the result is reproducible.
    fn best_cwd(&self) -> Option<PathBuf> {
        self.cwds
            .iter()
            .max_by(|left, right| {
                left.1
                    .count
                    .cmp(&right.1.count)
                    .then_with(|| right.1.first_seen.cmp(&left.1.first_seen))
                    .then_with(|| right.0.cmp(left.0))
            })
            .map(|(path, _)| path.to_path_buf())
    }
}

impl Candidate {
    fn from_definition(definition: WorkspaceGenerationFile) -> Option<Self> {
        let mut primaries = definition.roots.iter().filter(|root| root.primary);
        let primary = primaries.next()?;
        if primaries.next().is_some() {
            return None;
        }
        if !is_absolute_without_parent(&primary.path) {
            return None;
        }
        let primary_root = primary.path.clone();
        Some(Self {
            workspace_id: definition.workspace_id,
            roots: definition.roots,
            primary_root,
            created_at: definition.created_at,
            generation: Some(definition.generation),
        })
    }

    fn from_headers(workspace_id: WorkspaceId, group: &Group) -> Option<Self> {
        let primary_root = group.best_cwd()?;
        let created_at = group.created_at?;
        Some(Self {
            workspace_id,
            roots: vec![WorkspaceRoot {
                path: primary_root.clone(),
                mode: RootMode::Rw,
                primary: true,
            }],
            primary_root,
            created_at,
            generation: None,
        })
    }
}

fn is_absolute_without_parent(path: &Path) -> bool {
    if !path.is_absolute() || path.components().any(|c| c == Component::ParentDir) {
        return false;
    }
    // A filesystem root legitimately ends in a separator; every other path
    // must not, matching `WorkspaceListFile::validate`.
    if path.parent().is_none() {
        return true;
    }
    let text = path.as_os_str().to_string_lossy();
    !(text.ends_with('/') || text.ends_with('\\'))
}

/// A header cwd the list can hold: absolute, no `..`, canonical when it exists.
fn usable_cwd(text: &str) -> Option<PathBuf> {
    let path = PathBuf::from(text);
    if !is_absolute_without_parent(&path) {
        return None;
    }
    Some(std::fs::canonicalize(&path).unwrap_or(path))
}

impl RegistryService {
    /// Write a reconstructed list when `workspace_list.json` is absent.
    ///
    /// An empty array and a corrupt file are left alone; only a missing file
    /// is rebuilt. The caller holds the writer lock.
    pub(crate) fn recover_missing_workspace_list(
        &self,
    ) -> Result<WorkspaceListFile, RegistryError> {
        if let Some(file) = self.load_workspace_list_if_present()? {
            return Ok(file);
        }
        let file = self.rebuild_workspace_list()?;
        self.save_workspace_list(&file)?;
        Ok(file)
    }

    fn rebuild_workspace_list(&self) -> Result<WorkspaceListFile, RegistryError> {
        let sessions = self
            .store
            .sessions_on_disk()
            .map_err(RegistryError::Storage)?;
        let mut groups: HashMap<WorkspaceId, Group> = HashMap::new();
        let mut cwd_cache: HashMap<String, Option<PathBuf>> = HashMap::new();
        let mut skipped = 0usize;

        for session in sessions {
            match read_header(&self.store, session) {
                Ok(Some(header)) => match header.workspace_id.clone() {
                    Some(id) if !id.is_ephemeral() => {
                        let cwd = header.cwd.as_deref().and_then(|text| {
                            cwd_cache
                                .entry(text.to_owned())
                                .or_insert_with(|| usable_cwd(text))
                                .clone()
                        });
                        groups
                            .entry(id)
                            .or_default()
                            .observe(cwd, header.created_at);
                    }
                    _ => skipped += 1,
                },
                Ok(None) => skipped += 1,
                Err(error) => {
                    tracing::warn!(
                        %error,
                        %session,
                        "workspace list recovery skipped an unreadable header"
                    );
                    skipped += 1;
                }
            }
        }

        let mut candidates: Vec<Candidate> = groups
            .into_iter()
            .filter_map(|(id, group)| {
                let definition = match self.latest_definition(id.clone()) {
                    Ok(definition) => definition,
                    Err(error) => {
                        tracing::warn!(
                            %error,
                            workspace = %id,
                            "workspace definition unreadable during recovery"
                        );
                        None
                    }
                };
                let candidate = definition
                    .and_then(Candidate::from_definition)
                    .or_else(|| Candidate::from_headers(id, &group));
                if candidate.is_none() {
                    skipped += 1;
                }
                candidate
            })
            .collect();
        candidates.sort_by(|left, right| {
            left.created_at
                .cmp(&right.created_at)
                .then_with(|| left.workspace_id.as_str().cmp(right.workspace_id.as_str()))
        });

        let mut file = WorkspaceListFile::default();
        for candidate in candidates {
            if candidate
                .roots
                .iter()
                .any(|root| self.check_root_available(&file, &root.path, None).is_err())
            {
                tracing::warn!(
                    workspace = %candidate.workspace_id,
                    "workspace list recovery dropped an overlapping workspace"
                );
                skipped += 1;
                continue;
            }
            let Candidate {
                workspace_id,
                roots,
                primary_root,
                created_at,
                generation,
            } = candidate;
            let base = path_leaf(&primary_root);
            let Ok(name) = available_name(&file, &base) else {
                tracing::warn!(
                    workspace = %workspace_id,
                    %base,
                    "workspace list recovery could not derive a unique name"
                );
                skipped += 1;
                continue;
            };
            let generation = match generation {
                Some(generation) => generation,
                None => self.ensure_generation_for(workspace_id.clone(), &roots, created_at)?,
            };
            let workspace = Workspace {
                id: workspace_id,
                name,
                primary_root,
                roots,
                default_agent_id: None,
                generation,
                // A rebuilt entry has no trust basis, so it fails closed.
                trust: WorkspaceTrust::Untrusted,
                created_at,
                missing: false,
            };
            file.workspaces.push(entry_from_workspace(&workspace));
            if let Err(error) = file.validate() {
                file.workspaces.pop();
                tracing::warn!(%error, "workspace list recovery dropped an invalid entry");
                skipped += 1;
                continue;
            }
        }

        // An empty reconstruction keeps revision 0, exactly like the old
        // "absent means an empty document" write. A non-empty reconstruction
        // is a real first write and bumps once.
        if !file.workspaces.is_empty() {
            file.revision = file.next_revision();
        }
        tracing::info!(
            "workspace_list.recovered entries={} skipped={}",
            file.workspaces.len(),
            skipped
        );
        Ok(file)
    }
}
