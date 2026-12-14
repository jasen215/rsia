//! The daemon-side policy baseline (spec 268 §8).
//!
//! Host execution removes filesystem isolation, so the shell path cannot
//! assume the files that decide authorization are unchanged. The daemon
//! fingerprints them when a turn starts and checks again before a model call
//! runs. This is a change detector, not an OS boundary.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use rsia_core::tools::shell::{
    PolicyFingerprint, PolicyIntegrity, PolicyIntegrityState, PolicyPathSet, changed_fingerprints,
};

/// One baseline per data root per process.
///
/// Freezing walks the policy roots and hashes each file, so a per-call freeze
/// would make every shell invocation pay for the whole data root. The daemon
/// keeps the first baseline and checks against it; an operator who repairs a
/// changed file restarts the daemon to take a new baseline.
static BASELINES: OnceLock<Mutex<HashMap<PathBuf, Arc<DaemonPolicyIntegrity>>>> = OnceLock::new();

/// The paths and baseline one turn checks.
pub struct DaemonPolicyIntegrity {
    paths: PolicyPathSet,
    baseline: Mutex<Vec<PolicyFingerprint>>,
    unavailable: Option<String>,
}

impl DaemonPolicyIntegrity {
    /// Freezes the current fingerprints of `paths`.
    ///
    /// # Errors
    ///
    /// Returns the filesystem error when a policy root cannot be read.
    pub fn freeze(paths: PolicyPathSet) -> std::io::Result<Self> {
        let baseline = paths.fingerprints()?;
        Ok(Self {
            paths,
            baseline: Mutex::new(baseline),
            unavailable: None,
        })
    }

    /// Returns the process-wide baseline for `data_root`, freezing it once.
    #[must_use]
    pub fn shared(data_root: &Path, home: &Path) -> Arc<Self> {
        let baselines = BASELINES.get_or_init(|| Mutex::new(HashMap::new()));
        let mut guard = baselines
            .lock()
            .expect("the baseline cache is not poisoned");
        if let Some(existing) = guard.get(data_root) {
            return Arc::clone(existing);
        }
        let paths = PolicyPathSet::baseline_from_environment(data_root, home);
        let integrity = match Self::freeze(paths) {
            Ok(integrity) => Arc::new(integrity),
            Err(error) => Arc::new(Self::unavailable(error.to_string())),
        };
        guard.insert(data_root.to_path_buf(), Arc::clone(&integrity));
        integrity
    }

    /// A checker that reports its baseline as unavailable.
    #[must_use]
    pub fn unavailable(reason: String) -> Self {
        Self {
            paths: PolicyPathSet::default(),
            baseline: Mutex::new(Vec::new()),
            unavailable: Some(reason),
        }
    }
}

impl PolicyIntegrity for DaemonPolicyIntegrity {
    fn check(&self) -> PolicyIntegrityState {
        if let Some(reason) = &self.unavailable {
            return PolicyIntegrityState::Unavailable(reason.clone());
        }
        let baseline = {
            let baseline = self
                .baseline
                .lock()
                .expect("the policy baseline lock is not poisoned");
            baseline.clone()
        };
        let current = match self.paths.fingerprints_reusing(&baseline) {
            Ok(current) => current,
            Err(error) => return PolicyIntegrityState::Unavailable(error.to_string()),
        };
        let changed = changed_fingerprints(&baseline, current);
        if changed.is_empty() {
            PolicyIntegrityState::Unchanged
        } else {
            PolicyIntegrityState::Changed(changed)
        }
    }
}
