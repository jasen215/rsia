//! One turn's workspace-bounded execution posture (spec 276 §3.1).
//!
//! See [`WorkspaceBoundExecution`] for the conditions under which the daemon
//! constructs this posture.

use std::path::{Path, PathBuf};

use super::policy_paths::PolicyPathSet;

/// One turn's workspace-bounded execution posture (spec 276 §3.1).
///
/// Created by the daemon only when a local-operator `workspace-write` turn
/// runs under `workspace-write` and the Process backend enforces the
/// file boundary. The writable roots and their fingerprint stay on
/// `CommandPolicy.writable`, the single snapshot p274 froze.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceBoundExecution {
    /// The frozen protected-path set for this turn.
    pub protected: PolicyPathSet,
    /// Workspace generation recorded with the bounded execution posture.
    pub workspace_generation: u64,
}

impl WorkspaceBoundExecution {
    /// Whether `path` may never be auto-written or auto-deleted under this
    /// posture inside `write_roots`.
    #[must_use]
    pub fn protects(&self, path: &Path, write_roots: &[PathBuf]) -> bool {
        self.protected.protects(path, write_roots)
    }

    /// Whether an already-canonicalized `target` is protected under this
    /// posture given already-canonicalized `canonical_write_roots`.
    #[must_use]
    pub(crate) fn protects_canonical(
        &self,
        target: &Path,
        canonical_write_roots: &[PathBuf],
    ) -> bool {
        self.protected
            .protects_canonical(target, canonical_write_roots)
    }

    /// Whether an already-canonicalized write `target` is protected under
    /// this posture (spec 337: git data entries are writable; the git floor
    /// and the git node are not).
    #[must_use]
    pub(crate) fn protects_write_canonical(
        &self,
        target: &Path,
        canonical_write_roots: &[PathBuf],
    ) -> bool {
        self.protected
            .protects_write_canonical(target, canonical_write_roots)
    }
}
