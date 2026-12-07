//! Rebuild `workspace_list.json` from session headers when the file is absent
//! (spec 227 §4). A generation definition is preferred when one parses; this
//! module never writes a session log.

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};

use rsia_core::domain::WorkspaceRoot;
use rsia_protocol::{RootMode, Timestamp, WorkspaceEntry, WorkspaceId, WorkspaceListFile};

use super::generation::WorkspaceGenerationFile;
use super::paths::{path_leaf, roots_overlap};
use super::workspace::available_name;
use super::workspace_list::records_from_roots;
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

#[derive(Default)]
struct Group {
    created_at: Option<Timestamp>,
    /// cwd -> (occurrences, earliest header time)
    cwds: HashMap<PathBuf, (u32, Timestamp)>,
}

impl Group {
    fn observe(&mut self, cwd: Option<PathBuf>, at: Timestamp) {
        self.created_at = Some(self.created_at.map_or(at, |current| current.min(at)));
        if let Some(cwd) = cwd {
            let seen = self.cwds.entry(cwd).or_insert((0, at));
            seen.0 += 1;
            seen.1 = seen.1.min(at);
        }
    }

    /// Most frequent cwd; ties go to the earliest observation, then the
    /// lexicographically smallest path so the result is reproducible.
    fn best_cwd(&self) -> Option<PathBuf> {
        self.cwds
            .iter()
            .max_by(|left, right| {
                left.1
                    .0
                    .cmp(&right.1.0)
                    .then_with(|| right.1.1.cmp(&left.1.1))
                    .then_with(|| right.0.cmp(left.0))
            })
            .map(|(path, _)| path.to_path_buf())
    }
}

impl Candidate {
    fn from_definition(definition: WorkspaceGenerationFile) -> Option<Self> {
        if definition.roots.iter().filter(|root| root.primary).count() != 1 {
            return None;
        }
        let primary_index = definition.roots.iter().position(|root| root.primary)?;
        if !is_usable_absolute(&definition.roots[primary_index].path) {
            return None;
        }
        let primary_root = definition.roots[primary_index].path.clone();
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

fn is_usable_absolute(path: &Path) -> bool {
    path.is_absolute() && !path.components().any(|c| c == Component::ParentDir)
}

/// A header cwd the list can hold: absolute, no `..`, canonical when it exists.
fn usable_cwd(text: &str) -> Option<PathBuf> {
    let path = PathBuf::from(text);
    if !is_usable_absolute(&path) {
        return None;
    }
    Some(std::fs::canonicalize(&path).unwrap_or(path))
}

impl RegistryService {
    /// Write a reconstructed list when `workspace_list.json` is absent.
    ///
    /// An empty array and a corrupt file are left alone; only a missing file
    /// is rebuilt. The caller holds the writer lock.
    pub(crate) fn recover_missing_workspace_list(&self) -> Result<(), RegistryError> {
        if self.load_workspace_list_if_present()?.is_some() {
            return Ok(());
        }
        let file = self.rebuild_workspace_list()?;
        self.save_workspace_list(&file)
    }

    fn rebuild_workspace_list(&self) -> Result<WorkspaceListFile, RegistryError> {
        let sessions = self
            .store
            .sessions_on_disk()
            .map_err(RegistryError::Storage)?;
        let mut groups: HashMap<WorkspaceId, Group> = HashMap::new();
        let mut skipped = 0usize;

        for session in sessions {
            match read_header(&self.store, session) {
                Ok(Some(header)) => match header.workspace_id.clone() {
                    Some(id) if !id.is_ephemeral() => {
                        groups.entry(id).or_default().observe(
                            header.cwd.as_deref().and_then(usable_cwd),
                            header.created_at,
                        );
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

        let group_count = groups.len();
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
                definition
                    .and_then(Candidate::from_definition)
                    .or_else(|| Candidate::from_headers(id, &group))
            })
            .collect();
        skipped += group_count - candidates.len();
        candidates.sort_by(|left, right| {
            left.created_at
                .cmp(&right.created_at)
                .then_with(|| left.workspace_id.as_str().cmp(right.workspace_id.as_str()))
        });

        let mut file = WorkspaceListFile::default();
        let mut accepted_roots: Vec<PathBuf> = Vec::new();
        for candidate in candidates {
            if candidate.roots.iter().any(|root| {
                accepted_roots
                    .iter()
                    .any(|accepted| roots_overlap(&root.path, accepted))
            }) {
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
            let generation = match generation {
                Some(generation) => generation,
                None => self.ensure_generation_for(workspace_id.clone(), &roots, created_at)?,
            };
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
            file.workspaces.push(WorkspaceEntry {
                workspace_id,
                name,
                primary_root: primary_root.to_string_lossy().into_owned(),
                roots: records_from_roots(&roots),
                default_agent_id: None,
                generation,
                created_at,
            });
            if let Err(error) = file.validate() {
                file.workspaces.pop();
                tracing::warn!(%error, "workspace list recovery dropped an invalid entry");
                skipped += 1;
                continue;
            }
            accepted_roots.extend(roots.into_iter().map(|root| root.path));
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
