//! The per-turn spill directory guard (spec 52.3 §3.2).
//!
//! The daemon owns the directory: it prepares `<data_root>/tmp/spill/<turn>/`
//! as an owner-only directory when the turn's tooling is built and removes it
//! when that tooling drops. A failure to prepare leaves the turn without a
//! spill directory; the turn still runs.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rsia_core::tools::shell::SpillFailure;
use rsia_core::tools::shell::spill;
use rsia_protocol::TurnId;

use crate::log::DaemonLog;

/// Owns one turn's spill directory and removes it on drop.
pub(super) struct SpillTurnDir {
    path: PathBuf,
    turn: TurnId,
    log: Arc<DaemonLog>,
}

impl SpillTurnDir {
    /// Prepares the turn's private spill directory, or returns `None`.
    pub(super) fn prepare(data_root: &Path, turn: TurnId, log: Arc<DaemonLog>) -> Option<Self> {
        let prepared = std::fs::canonicalize(data_root)
            .map(|root| spill::turn_spill_dir(&root, turn))
            .map_err(|_| SpillFailure::PrivateDir)
            .and_then(|path| {
                spill::prepare_turn_dir(&path)?;
                Ok(path)
            });
        match prepared {
            Ok(path) => Some(Self { path, turn, log }),
            Err(kind) => {
                log.warn(&format!(
                    "spill.dir_unavailable turn={turn} kind={}",
                    kind.as_str()
                ));
                None
            }
        }
    }

    /// The turn spill directory.
    pub(super) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for SpillTurnDir {
    fn drop(&mut self) {
        if let Err(error) = spill::remove_turn_dir(&self.path) {
            self.log.warn(&format!(
                "spill.turn_cleanup_failed turn={} path={} error={error}",
                self.turn,
                self.path.display()
            ));
        }
    }
}
