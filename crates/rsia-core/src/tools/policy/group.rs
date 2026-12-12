//! The frozen tool scope of a group turn (spec 110.2 §3.3).
//!
//! A group Session freezes its posture when it is created. This module turns
//! that frozen posture plus the preset's capabilities into the one scope the
//! turn may run with. The constructors only ever narrow: `read_only` keeps at
//! most `fs.read`/`fs.list`, and `none` keeps nothing. There is no runtime
//! downgrade path, because a downgrade would silently widen a posture the owner
//! never approved.

use std::path::{Path, PathBuf};

use rsia_extension::{Capability, ToolId};
use rsia_protocol::{GroupToolProfile, RootMode};

use crate::domain::WorkspaceRoot;
use crate::memory::MEMORY_WRITE_ID;
use crate::tools::fs::{FS_LIST_ID, FS_READ_ID};
use crate::tools::git::GIT_PUSH_ID;

/// The conversation-search tool a group turn never exposes.
pub const SESSION_SEARCH_ID: &str = "session.search";

/// The tool ids every non-`none` group turn excludes.
const EXCLUDED_IDS: [&str; 3] = [SESSION_SEARCH_ID, MEMORY_WRITE_ID, GIT_PUSH_ID];

/// Why a scope is not a subset of the preset it was built from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupScopeError {
    /// The narrowed capability or allowed id that the preset does not grant.
    pub field: &'static str,
    /// A diagnostic value; never an absolute path.
    pub value: String,
}

impl std::fmt::Display for GroupScopeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{} {} is outside the preset",
            self.field, self.value
        )
    }
}

impl std::error::Error for GroupScopeError {}

/// The frozen tool posture of one group turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupToolScope {
    /// The posture the turn runs under.
    pub profile: GroupToolProfile,
    /// The capabilities the turn may use.
    pub capabilities: Vec<Capability>,
    /// When present, the only tool ids the turn may expose.
    pub allowed_tools: Option<Vec<ToolId>>,
    /// Tool ids removed from the visible set, the name index, and the pool.
    pub excluded_tools: Vec<ToolId>,
    /// The roots the turn's tools may reach.
    pub roots: Vec<WorkspaceRoot>,
    /// The turn's working directory, when the posture pins one.
    pub cwd: Option<PathBuf>,
}

impl GroupToolScope {
    /// The `inherit` posture: the preset's capabilities minus the two ids a
    /// group conversation never gets.
    #[must_use]
    pub fn inherit(preset: &[Capability], roots: Vec<WorkspaceRoot>) -> Self {
        Self {
            profile: GroupToolProfile::Inherit,
            capabilities: dedup_capabilities(preset),
            allowed_tools: None,
            excluded_tools: excluded_ids(),
            roots,
            cwd: None,
        }
    }

    /// The `read_only` posture: `fs_read` only, and `fs.read`/`fs.list` only.
    ///
    /// `shared` is the canonical shared directory. When it is present it is the
    /// only root and the working directory; otherwise the workspace roots keep
    /// their paths as read-only roots.
    #[must_use]
    pub fn read_only(
        preset: &[Capability],
        roots: Vec<WorkspaceRoot>,
        shared: Option<PathBuf>,
    ) -> Self {
        let has_fs_read = preset.contains(&Capability::FsRead);
        let capabilities = if has_fs_read {
            vec![Capability::FsRead]
        } else {
            Vec::new()
        };
        let allowed_tools = if has_fs_read {
            Some(static_tool_ids(&[FS_READ_ID, FS_LIST_ID]))
        } else {
            Some(Vec::new())
        };
        let (roots, cwd) = match shared {
            Some(path) => (
                vec![WorkspaceRoot {
                    path: path.clone(),
                    mode: RootMode::Ro,
                    primary: true,
                }],
                Some(path),
            ),
            None => (
                roots
                    .into_iter()
                    .map(|mut root| {
                        root.mode = RootMode::Ro;
                        root
                    })
                    .collect(),
                None,
            ),
        };
        Self {
            profile: GroupToolProfile::ReadOnly,
            capabilities,
            allowed_tools,
            excluded_tools: excluded_ids(),
            roots,
            cwd,
        }
    }

    /// The `none` posture: no capabilities and no tools.
    ///
    /// The roots are kept for bookkeeping and for a fail-closed fallback, but
    /// they are inert: no tool can reach them because the allow-list is empty.
    /// Keeping the workspace roots (including `Rw` ones) is therefore
    /// equivalent to keeping no roots at all.
    #[must_use]
    pub fn none(roots: Vec<WorkspaceRoot>) -> Self {
        Self {
            profile: GroupToolProfile::None,
            capabilities: Vec::new(),
            allowed_tools: Some(Vec::new()),
            excluded_tools: Vec::new(),
            roots,
            cwd: None,
        }
    }

    /// Whether the scope only narrows the preset it was built from.
    ///
    /// Every capability must be granted by `preset_capabilities`, and every
    /// allowed id must be visible in `preset_visible_ids`. The caller runs this
    /// after the view selected the turn's tools; a failure is an internal
    /// error, never a reason to widen or downgrade at runtime.
    ///
    /// # Errors
    ///
    /// Returns [`GroupScopeError`] naming the first capability or tool id that
    /// the preset does not grant.
    pub fn assert_subset(
        &self,
        preset_capabilities: &[Capability],
        preset_visible_ids: &[ToolId],
    ) -> Result<(), GroupScopeError> {
        for capability in &self.capabilities {
            if !preset_capabilities.contains(capability) {
                return Err(GroupScopeError {
                    field: "capability",
                    value: capability.as_str().to_string(),
                });
            }
        }
        if let Some(allowed) = &self.allowed_tools {
            for id in allowed {
                if !preset_visible_ids.iter().any(|visible| visible == id) {
                    return Err(GroupScopeError {
                        field: "allowed_tool",
                        value: id.as_str().to_string(),
                    });
                }
            }
        }
        Ok(())
    }

    /// This scope with its allow-list intersected with `preset_visible_ids`.
    ///
    /// An `inherit` scope has no allow-list and is returned unchanged. A
    /// `read_only` scope whose allow-list loses an id exposes only the
    /// remainder, and one that loses every id exposes no tools. The preset is
    /// never widened.
    #[must_use]
    pub fn intersect_visible(&self, preset_visible_ids: &[ToolId]) -> Self {
        let Some(allowed) = &self.allowed_tools else {
            return self.clone();
        };
        let mut scope = self.clone();
        scope.allowed_tools = Some(
            allowed
                .iter()
                .filter(|id| preset_visible_ids.iter().any(|visible| visible == *id))
                .cloned()
                .collect(),
        );
        scope
    }

    /// The frozen facts the hashes record.
    ///
    /// `primary_root` turns every root and the cwd into an installation
    /// independent logical name: `(shared)` for the shared directory,
    /// `(primary)` for the primary root, the primary-relative path for a root
    /// beneath it, and `(root:N)` for a root outside it. No absolute path ever
    /// enters a hash.
    #[must_use]
    pub fn record(
        &self,
        primary_root: Option<&Path>,
    ) -> crate::context::turn_context::GroupScopeRecord {
        let primary = primary_root;
        let mut capabilities: Vec<Capability> = self.capabilities.clone();
        capabilities.sort_by_key(|capability| capability.as_str());
        crate::context::turn_context::GroupScopeRecord {
            profile: self.profile,
            capabilities,
            allowed_tools: self.allowed_tools.clone(),
            excluded_tools: self.excluded_tools.clone(),
            roots: self
                .roots
                .iter()
                .enumerate()
                .map(|(index, root)| {
                    format!(
                        "{}:{}",
                        root_mode(root.mode),
                        logical_path(&root.path, primary, self.cwd.as_deref(), index)
                    )
                })
                .collect(),
            cwd: self
                .cwd
                .as_ref()
                .map(|path| logical_path(path, primary, self.cwd.as_deref(), 0)),
        }
    }
}

/// The short wire spelling of a root mode.
fn root_mode(mode: RootMode) -> &'static str {
    match mode {
        RootMode::Ro => "ro",
        RootMode::Rw => "rw",
    }
}

/// The installation-independent name of `path`.
fn logical_path(
    path: &Path,
    primary: Option<&Path>,
    shared: Option<&Path>,
    index: usize,
) -> String {
    if shared.is_some_and(|shared| shared == path) {
        return "(shared)".to_string();
    }
    if let Some(primary) = primary
        && let Ok(relative) = path.strip_prefix(primary)
    {
        if relative.as_os_str().is_empty() {
            return "(primary)".to_string();
        }
        return relative.to_string_lossy().into_owned();
    }
    format!("(root:{index})")
}

/// The static tool ids every group turn excludes.
fn excluded_ids() -> Vec<ToolId> {
    static_tool_ids(&EXCLUDED_IDS)
}

/// Builds [`ToolId`] values from static literals.
fn static_tool_ids(ids: &[&str]) -> Vec<ToolId> {
    ids.iter()
        .map(|id| ToolId::new(*id).expect("the static group tool ids are valid"))
        .collect()
}

/// The preset's capabilities without duplicates, keeping its order.
fn dedup_capabilities(preset: &[Capability]) -> Vec<Capability> {
    let mut capabilities: Vec<Capability> = Vec::with_capacity(preset.len());
    for capability in preset {
        if !capabilities.contains(capability) {
            capabilities.push(*capability);
        }
    }
    capabilities
}
