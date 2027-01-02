//! The daemon-side policy baseline and accepted-baseline anchor
//! (spec 268 §8, spec 315.4 §3.1, spec 325 §3).
//!
//! Host execution removes filesystem isolation, so the shell path cannot
//! assume the files that decide authorization are unchanged. Each data root
//! keeps one baseline: the policy-file fingerprints and the accepted-baseline
//! anchor record (spec 268 §8, spec 315.4 §3.1, spec 325 §3.1). A check
//! re-verifies the policy store placement and identities before it compares
//! digests; anything it cannot prove fails closed. This is a change detector,
//! not an OS boundary.
//!
//! A data root has one checker and one mutable state (spec 325 §3.3.4). An
//! operator confirmation rebuilds that state under the same lock a check takes,
//! so no check sees a half-rebuilt baseline.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::UNIX_EPOCH;

use rsia_core::sandbox::writable::EffectiveWritableRoots;
use rsia_core::security::integrity::{
    AnchorComparison, AnchorFile, AnchorRead, AnchorRecord, IntegrityInputs, PlacementError,
    SOURCE_AUTHORITATIVE_WRITE, SOURCE_BOOTSTRAP, SOURCE_CONFIRM, VerifiedInput,
    anchor_file_for_path, compare_anchor, optional_rule_files, read_anchor, record_path,
    revalidate, verify_optional, verify_placement, walked_record_path,
};
use rsia_core::tools::shell::{
    PolicyFingerprint, PolicyIntegrity, PolicyIntegrityState, PolicyPathSet, changed_fingerprints,
    legacy_changed_fingerprints,
};
use rsia_storage::RuleFileWrite;
use rsia_storage::paths::PlatformFs;

use crate::log::{DaemonLog, unix_millis};

/// The result of one operator reconfirmation (spec 325 §3.4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BaselineConfirm {
    /// How many files the accepted record holds.
    pub files: u64,
    /// The generation the accepted record carries.
    pub generation: u64,
}

/// One baseline per data root per process.
///
/// Freezing walks the policy roots and hashes the accepted inputs, so a
/// per-call freeze would make every shell invocation pay for the whole data
/// root. The daemon keeps the first baseline and checks against it; an operator
/// who repairs a changed file or removes the anchor restarts the daemon.
static BASELINES: OnceLock<Mutex<HashMap<PathBuf, Arc<DaemonPolicyIntegrity>>>> = OnceLock::new();

/// What a tracked path contributes to the check (spec 315.4 §3.1).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    /// Digested in the anchor record; a moved identity re-hashes it.
    Digest,
    /// Form and identity only: placement inside a writable root is not
    /// refused (spec 343 §3.1); a moved identity fails closed.
    Identity,
    /// Daemon-maintained or optional: a moved identity is refreshed.
    Mutable,
}

/// One path the check tracks, with the digest it contributes to the anchor.
struct Tracked {
    verified: VerifiedInput,
    role: Role,
    /// The digest of a digested input; `None` for the other roles.
    digest: Option<AnchorFile>,
}

/// The frozen anchor view of one data root.
#[derive(Default)]
struct AnchorState {
    record: Option<AnchorRecord>,
    tracked: Vec<Tracked>,
}

/// The one mutable state a data root's checker keeps (spec 325 §3.3.4).
#[derive(Default)]
struct CheckerState {
    /// The accepted policy-file baseline.
    baseline: Vec<PolicyFingerprint>,
    /// Why the baseline cannot be used. The open state reports it as
    /// unavailable; the closed state folds it into an empty change
    /// (spec 325 §3.6.2).
    unavailable: Option<String>,
    /// The inputs the anchor state was built from.
    inputs: Option<IntegrityInputs>,
    /// The anchor record and the tracked paths.
    anchor: AnchorState,
    /// The closed state's frozen set (spec 325 §3.6.2). The open state resolves
    /// the roots on every check, so it keeps no set.
    frozen_paths: Option<PolicyPathSet>,
}

/// The paths and baseline one turn checks.
pub struct DaemonPolicyIntegrity {
    data_root: PathBuf,
    home: PathBuf,
    /// The daemon binary the identity check holds; `None` when it could not be
    /// located, which a confirmation resolves again.
    binary: Option<PathBuf>,
    /// Whether the open baseline state is in force (spec 325 §3.6).
    reconfirm: bool,
    /// The log the placement disclosure goes to (spec 343 §3.3.1).
    log: Arc<DaemonLog>,
    /// Whether the one placement disclosure line was already written.
    binary_allowance_logged: AtomicBool,
    state: Mutex<CheckerState>,
}

impl DaemonPolicyIntegrity {
    /// Returns the process-wide baseline for `data_root`, freezing it once.
    ///
    /// The first call for a data root reads the accepted-baseline anchor. A
    /// missing anchor is a first run: the current inputs are frozen, the record
    /// is written and one `policy.baseline.bootstrap` line is logged
    /// (spec 315.4 §3.1, 325.1 §3.3.5).
    ///
    /// `reconfirm` selects the baseline state (spec 325 §3.6): `true` keeps the
    /// open state where a content change fails closed until the operator
    /// confirms a new baseline, `false` keeps the earlier judgement of the
    /// 315.4 baseline.
    #[must_use]
    pub fn shared(
        data_root: &Path,
        home: &Path,
        log: &Arc<DaemonLog>,
        reconfirm: bool,
    ) -> Arc<Self> {
        Self::shared_with_binary(data_root, home, log, reconfirm, || {
            std::env::current_exe()
                .map_err(|error| format!("the daemon binary could not be located: {error}"))
        })
    }

    /// The shared checker over a lazily resolved binary path.
    ///
    /// The binary is only located on a cache miss, so a steady-state call pays
    /// one map lookup and no syscall.
    pub(crate) fn shared_with_binary(
        data_root: &Path,
        home: &Path,
        log: &Arc<DaemonLog>,
        reconfirm: bool,
        binary: impl FnOnce() -> Result<PathBuf, String>,
    ) -> Arc<Self> {
        let baselines = BASELINES.get_or_init(|| Mutex::new(HashMap::new()));
        let mut guard = baselines
            .lock()
            .expect("the baseline cache is not poisoned");
        if let Some(existing) = guard.get(data_root) {
            return Arc::clone(existing);
        }
        let integrity = Arc::new(Self::build(data_root, home, log, reconfirm, binary));
        guard.insert(data_root.to_path_buf(), Arc::clone(&integrity));
        integrity
    }

    /// Builds a checker without touching the process-wide cache.
    ///
    /// Tests use it to model a daemon restart against the same data root.
    #[cfg(test)]
    fn open_for_test(
        data_root: &Path,
        home: &Path,
        log: &Arc<DaemonLog>,
        binary: PathBuf,
        reconfirm: bool,
    ) -> Self {
        Self::build(data_root, home, log, reconfirm, || Ok(binary))
    }

    fn build(
        data_root: &Path,
        home: &Path,
        log: &Arc<DaemonLog>,
        reconfirm: bool,
        binary: impl FnOnce() -> Result<PathBuf, String>,
    ) -> Self {
        let binary = binary();
        let state = match &binary {
            Ok(path) => match Self::try_build(data_root, home, log, reconfirm, path.clone()) {
                Ok(state) => state,
                Err(reason) => unavailable_state(log, reason),
            },
            Err(reason) => unavailable_state(log, reason.clone()),
        };
        Self {
            data_root: data_root.to_path_buf(),
            home: home.to_path_buf(),
            binary: binary.ok(),
            reconfirm,
            log: Arc::clone(log),
            binary_allowance_logged: AtomicBool::new(false),
            state: Mutex::new(state),
        }
    }

    fn try_build(
        data_root: &Path,
        home: &Path,
        log: &Arc<DaemonLog>,
        reconfirm: bool,
        binary: PathBuf,
    ) -> Result<CheckerState, String> {
        let paths = baseline_set(data_root, home, reconfirm);
        let inputs = IntegrityInputs::for_daemon(data_root, binary);
        let mut tracked = track_required(&inputs)?;
        let (record, bootstrapped) = match read_anchor(&inputs.anchor) {
            AnchorRead::Absent => {
                // A first run freezes what is on disk and records it. The open
                // state records the whole accepted set, so a later start
                // compares against it (spec 325.1 §3.1.1, §3.3.5).
                let baseline = paths.fingerprints().map_err(|error| error.to_string())?;
                let mut files: Vec<AnchorFile> = tracked
                    .iter()
                    .filter_map(|entry| entry.digest.clone())
                    .collect();
                if reconfirm {
                    files.extend(baseline.iter().map(baseline_file));
                }
                let record = AnchorRecord::new(0, now_millis(), SOURCE_BOOTSTRAP, files);
                match write_anchor(&inputs.anchor, &record) {
                    Ok(()) => log.line(&format!(
                        "policy.baseline.bootstrap generation={} files={}",
                        record.generation,
                        record.files.len()
                    )),
                    Err(error) => log.warn(&format!(
                        "policy.baseline.bootstrap could not be recorded: {error}"
                    )),
                }
                (record, Some(baseline))
            }
            AnchorRead::Present(record) => (record, None),
            AnchorRead::Unusable(reason) => return Err(reason),
        };
        tracked.extend(track_optional(&inputs, data_root)?);
        // The open state compares against what the record accepted, so a
        // restart reports a change instead of freezing the files it finds
        // (spec 325.1 §3.3.3). The closed state keeps the 315.4 freeze.
        let baseline = match bootstrapped {
            Some(baseline) => baseline,
            None if reconfirm => recorded_baseline(&record, &tracked),
            None => paths.fingerprints().map_err(|error| error.to_string())?,
        };
        Ok(CheckerState {
            baseline,
            unavailable: None,
            inputs: Some(inputs),
            anchor: AnchorState {
                record: Some(record),
                tracked,
            },
            frozen_paths: if reconfirm { None } else { Some(paths) },
        })
    }

    /// Re-checks the tracked paths and refreshes a moved digest.
    fn refresh(
        &self,
        state: &mut CheckerState,
        index: usize,
        writable_roots: &[PathBuf],
    ) -> Result<(), String> {
        let path = state.anchor.tracked[index].verified.path.clone();
        // `verify_placement` returns one entry per input path.
        let mut fresh = verify_placement(&[path.as_path()], writable_roots)
            .map_err(|error| error.to_string())?;
        let verified = fresh
            .pop()
            .ok_or_else(|| format!("{} could not be verified", path.display()))?;
        state.anchor.tracked[index].verified = verified;
        if state.anchor.tracked[index].role == Role::Digest {
            let digest = anchor_file_for_path(&path).map_err(|error| error.to_string())?;
            state.anchor.tracked[index].digest = Some(digest);
        }
        Ok(())
    }

    /// Rebuilds the accepted baseline and record from what is on disk
    /// (spec 325 §3.4).
    ///
    /// The rebuild holds the state lock a check takes, so a concurrent check
    /// sees either the old state or the new one. Any failure before the state
    /// is replaced leaves the old state and the record untouched.
    ///
    /// # Errors
    ///
    /// Returns the reason a confirmation is unavailable when the switch is
    /// off, the binary cannot be located, the baseline cannot be read, or a
    /// placement check refuses an input.
    pub(crate) fn confirm(&self, log: &Arc<DaemonLog>) -> Result<BaselineConfirm, String> {
        if !self.reconfirm {
            return Err("policy baseline reconfirmation is disabled".to_owned());
        }
        let binary = match &self.binary {
            Some(binary) => binary.clone(),
            None => std::env::current_exe()
                .map_err(|error| format!("the daemon binary could not be located: {error}"))?,
        };
        let mut state = self
            .state
            .lock()
            .expect("the baseline state is not poisoned");
        let paths = PolicyPathSet::baseline_from_environment(&self.data_root, &self.home);
        let baseline = paths.fingerprints().map_err(|error| error.to_string())?;
        let inputs = IntegrityInputs::for_daemon(&self.data_root, binary);
        let mut tracked = track_required(&inputs)?;
        let previous = match read_anchor(&inputs.anchor) {
            AnchorRead::Present(record) => Some(record),
            AnchorRead::Absent => None,
            AnchorRead::Unusable(reason) => {
                log.warn(&format!(
                    "policy.baseline.confirm replaces an unusable record: {reason}"
                ));
                None
            }
        };
        let generation = previous.as_ref().map_or(0, |record| record.generation);
        tracked.extend(track_optional(&inputs, &self.data_root)?);
        let mut files: Vec<AnchorFile> = tracked
            .iter()
            .filter_map(|entry| entry.digest.clone())
            .collect();
        files.extend(baseline.iter().map(baseline_file));
        let record = accept_record(
            &inputs.anchor,
            previous.as_ref(),
            &files,
            SOURCE_CONFIRM,
            generation + 1,
            log,
        );
        let outcome = BaselineConfirm {
            files: record.files.len() as u64,
            generation: record.generation,
        };
        log.line(&format!(
            "policy.baseline.confirm generation={} files={}",
            outcome.generation, outcome.files
        ));
        *state = CheckerState {
            baseline,
            unavailable: None,
            inputs: Some(inputs),
            anchor: AnchorState {
                record: Some(record),
                tracked,
            },
            frozen_paths: None,
        };
        Ok(outcome)
    }

    /// Accepts a daemon-side `config.toml` write into the anchor
    /// (spec 315.4 §3.1, 325.1 §3.3.2).
    fn accept_current(&self, log: &DaemonLog) {
        let mut state = self
            .state
            .lock()
            .expect("the baseline state is not poisoned");
        let Some(inputs) = state.inputs.clone() else {
            return;
        };
        let previous = state.anchor.record.clone();
        let generation = previous.as_ref().map_or(0, |record| record.generation);
        let record = if self.reconfirm {
            let Some(touched) = touched_config(&inputs, log) else {
                return;
            };
            accept_record(
                &inputs.anchor,
                previous.as_ref(),
                &touched,
                SOURCE_AUTHORITATIVE_WRITE,
                generation + 1,
                log,
            )
        } else {
            let Some(record) = legacy_accept_record(&inputs, previous.as_ref(), generation, log)
            else {
                return;
            };
            record
        };
        for index in 0..state.anchor.tracked.len() {
            if state.anchor.tracked[index].role == Role::Identity {
                continue;
            }
            if let Err(error) = self.refresh(&mut state, index, &[]) {
                log.warn(&format!(
                    "the policy baseline anchor could not be refreshed: {error}"
                ));
            }
        }
        if let Ok(mut anchor) = verify_placement(&[inputs.anchor.as_path()], &[])
            && let Some(verified) = anchor.pop()
        {
            match state
                .anchor
                .tracked
                .iter_mut()
                .find(|entry| entry.verified.path == verified.path)
            {
                Some(entry) => entry.verified = verified,
                None => state.anchor.tracked.push(Tracked {
                    verified,
                    role: Role::Mutable,
                    digest: None,
                }),
            }
        }
        state.anchor.record = Some(record);
    }

    /// Accepts the bytes an authoritative rule-file write published into the
    /// baseline and the record (spec 325 §3.3.2).
    ///
    /// The closed state does not accept a rule write: the switch is off, so the
    /// baseline keeps judging the file as it did (spec 325 §3.6.2).
    fn accept_written(&self, written: &RuleFileWrite, log: &DaemonLog) {
        if !self.reconfirm {
            return;
        }
        let mut state = self
            .state
            .lock()
            .expect("the baseline state is not poisoned");
        let Some(inputs) = state.inputs.clone() else {
            return;
        };
        let Some(previous) = state.anchor.record.clone() else {
            return;
        };
        let touched = AnchorFile {
            path: record_path(&written.path),
            size: written.size,
            digest: written.digest.clone(),
        };
        let record = accept_record(
            &inputs.anchor,
            Some(&previous),
            std::slice::from_ref(&touched),
            SOURCE_AUTHORITATIVE_WRITE,
            previous.generation + 1,
            log,
        );
        let fingerprint = PolicyFingerprint {
            path: written.path.clone(),
            digest: written.digest.clone(),
            size: written.size,
            modified_ms: 0,
        };
        match state
            .baseline
            .iter_mut()
            .find(|entry| record_path(&entry.path) == touched.path)
        {
            Some(entry) => *entry = fingerprint,
            None => state.baseline.push(fingerprint),
        }
        state
            .baseline
            .sort_by(|left, right| left.path.cmp(&right.path));
        state.anchor.record = Some(record);
    }
}

impl PolicyIntegrity for DaemonPolicyIntegrity {
    fn check(&self, writable_roots: &[PathBuf]) -> PolicyIntegrityState {
        let mut state = self
            .state
            .lock()
            .expect("the baseline state is not poisoned");
        if let Some(reason) = &state.unavailable {
            if self.reconfirm {
                return PolicyIntegrityState::Unavailable(reason.clone());
            }
            // The closed state keeps the 315.4 reading of an unusable baseline:
            // an empty change list, not a separate state (spec 325 §3.6.2).
            return PolicyIntegrityState::Changed(Vec::new());
        }
        let mut changed: Vec<PolicyFingerprint> = Vec::new();
        for index in 0..state.anchor.tracked.len() {
            // The daemon binary is not an authorization input: its bytes
            // never decide a running authorization, so placement inside a
            // writable root is not refused for it (spec 343 §3.1). Form and
            // identity still are, through the empty-root path.
            let roots: &[PathBuf] = if state.anchor.tracked[index].role == Role::Identity {
                &[]
            } else {
                writable_roots
            };
            match revalidate(&state.anchor.tracked[index].verified, roots) {
                Ok(()) => {}
                Err(PlacementError::IdentityChanged(_)) => {
                    if state.anchor.tracked[index].role == Role::Identity {
                        // The binary moved: fail closed until the operator
                        // accepts a new anchor (spec 315.4 §3.1).
                        let path = state.anchor.tracked[index].verified.path.clone();
                        changed.push(fingerprint_of(&path, String::new()));
                    } else if let Err(reason) = self.refresh(&mut state, index, writable_roots) {
                        return PolicyIntegrityState::Unavailable(reason);
                    }
                }
                Err(error) => return PolicyIntegrityState::Unavailable(error.to_string()),
            }
        }
        if let Some(record) = &state.anchor.record {
            let tracked_paths = tracked_digest_paths(&state.anchor.tracked);
            let current: Vec<AnchorFile> = state
                .anchor
                .tracked
                .iter()
                .filter_map(|entry| entry.digest.clone())
                .collect();
            // This build compares only the tracked entries (`config.toml`). The
            // baseline entries a confirmed record also carries become the
            // start-up baseline (spec 325.1 §3.3.3).
            let mut compared = record.clone();
            compared
                .files
                .retain(|file| tracked_paths.contains(file.path.as_str()));
            if let AnchorComparison::Mismatch(paths) = compare_anchor(&compared, &current) {
                for path in paths {
                    changed.push(fingerprint_for(&state.anchor.tracked, &path));
                }
            }
        }
        let current = if let Some(paths) = &state.frozen_paths {
            // The closed state froze its set once (spec 325 §3.6.2).
            paths.fingerprints_reusing(&state.baseline)
        } else {
            PolicyPathSet::baseline_from_environment(&self.data_root, &self.home).fingerprints()
        };
        let current = match current {
            Ok(current) => current,
            Err(error) => return PolicyIntegrityState::Unavailable(error.to_string()),
        };
        if self.reconfirm {
            changed.extend(changed_fingerprints(&state.baseline, current));
        } else {
            changed.extend(legacy_changed_fingerprints(&state.baseline, current));
        }
        changed.sort_by(|left, right| left.path.cmp(&right.path));
        changed.dedup_by(|left, right| left.path == right.path);
        if changed.is_empty() {
            self.disclose_binary_allowance(writable_roots);
            PolicyIntegrityState::Unchanged
        } else {
            PolicyIntegrityState::Changed(changed)
        }
    }

    fn baseline_generation(&self) -> Option<u64> {
        let state = self.state.lock().ok()?;
        state.anchor.record.as_ref().map(|record| record.generation)
    }
}

impl DaemonPolicyIntegrity {
    /// Writes the one placement disclosure line when the daemon binary lies in
    /// a writable root of this call (spec 343 §3.3.1).
    fn disclose_binary_allowance(&self, writable_roots: &[PathBuf]) {
        let Some(binary) = &self.binary else {
            return;
        };
        // The line is written once per instance, so a published flag skips the
        // containment check on every later call.
        if self.binary_allowance_logged.load(Ordering::Relaxed) {
            return;
        }
        let Ok(binary) = std::fs::canonicalize(binary) else {
            return;
        };
        if !binary_in_writable_roots(&binary, writable_roots) {
            return;
        }
        if self.binary_allowance_logged.swap(true, Ordering::SeqCst) {
            return;
        }
        self.log.line(&format!(
            "policy.binary_in_writable_root binary={}",
            binary.display()
        ));
    }
}

/// Whether the canonical `binary` lies inside one of `writable_roots`
/// (spec 343 §3.3.1).
///
/// A root is canonicalized before the comparison because a caller may hand a
/// logical spelling; a root that cannot be canonicalized is compared verbatim.
fn binary_in_writable_roots(binary: &Path, writable_roots: &[PathBuf]) -> bool {
    writable_roots.iter().any(|root| {
        let root = std::fs::canonicalize(root).unwrap_or_else(|_| root.clone());
        binary.starts_with(&root)
    })
}

/// The canonical daemon binary when it lies inside one of the turn's writable
/// roots (spec 343 §3.2).
///
/// `writable` is the snapshot the shell also mounts, so the audit field and the
/// mount set describe the same roots. External mounts granted per call and
/// one-shot add-dirs are excluded (spec 343 §3.3.2). The caller adds the extra
/// protected file whether or not the workspace-bounded posture survives: the
/// audit field reports the layout, while the write protection and the sandbox
/// mask only take effect through a posture.
pub(crate) fn daemon_binary_in_writable_root(
    writable: &EffectiveWritableRoots,
    binary: Option<&Path>,
) -> Option<PathBuf> {
    let binary = std::fs::canonicalize(binary?).ok()?;
    let roots = writable.write_roots();
    binary_in_writable_roots(&binary, &roots).then_some(binary)
}

/// Accepts a daemon-side `config.toml` write into the anchor.
///
/// When a checker for `data_root` already exists its view is refreshed;
/// otherwise the record on disk is rewritten when one exists, so the next
/// start does not read the daemon's own write as tampering
/// (spec 315.4 §3.1, spec 325 §3.3.2).
///
/// `reconfirm` selects the record shape a write with no cached checker
/// produces; a cached checker already carries its own switch.
pub(crate) fn accept_config_write(data_root: &Path, log: &Arc<DaemonLog>, reconfirm: bool) {
    let baselines = BASELINES.get_or_init(|| Mutex::new(HashMap::new()));
    let guard = baselines
        .lock()
        .expect("the baseline cache is not poisoned");
    if let Some(integrity) = guard.get(data_root).cloned() {
        drop(guard);
        integrity.accept_current(log);
        return;
    }
    // No checker is cached, so this write is the only holder of the record.
    // The cache lock stays held across the read-merge-write: a builder or a
    // second uncached writer waits for it, so neither overwrites the other's
    // entries (spec 325.1 §3.1.2).
    let Ok(binary) = std::env::current_exe() else {
        return;
    };
    let inputs = IntegrityInputs::for_daemon(data_root, binary);
    let AnchorRead::Present(record) = read_anchor(&inputs.anchor) else {
        return;
    };
    if reconfirm {
        let Some(touched) = touched_config(&inputs, log) else {
            return;
        };
        accept_record(
            &inputs.anchor,
            Some(&record),
            &touched,
            SOURCE_AUTHORITATIVE_WRITE,
            record.generation + 1,
            log,
        );
    } else {
        legacy_accept_record(&inputs, Some(&record), record.generation, log);
    }
}

/// Accepts the bytes an authoritative rule-file write published.
///
/// The write already holds the same lock a check takes, so the accepted
/// baseline and the record advance together (spec 325 §3.3.2).
pub(crate) fn accept_rule_write(
    data_root: &Path,
    home: &Path,
    log: &Arc<DaemonLog>,
    written: &RuleFileWrite,
) {
    DaemonPolicyIntegrity::shared(data_root, home, log, true).accept_written(written, log);
}

/// Replaces the record entries for `touched` paths and writes the record.
///
/// The record is returned even when the write fails: the acceptance holds in
/// memory and the next acceptance catches the record up (325.1 §3.1.3). The
/// fields this build does not know are carried over from `previous`
/// (325.1 §3.1.5).
fn accept_record(
    anchor: &Path,
    previous: Option<&AnchorRecord>,
    touched: &[AnchorFile],
    source: &str,
    generation: u64,
    log: &DaemonLog,
) -> AnchorRecord {
    let carried: &[AnchorFile] = previous.map_or(&[], |record| record.files.as_slice());
    let mut files: Vec<AnchorFile> = carried
        .iter()
        .filter(|file| !touched.iter().any(|entry| entry.path == file.path))
        .cloned()
        .collect();
    files.extend(touched.iter().cloned());
    let mut record = AnchorRecord::new(generation, now_millis(), source, files);
    record.files.dedup_by(|left, right| left.path == right.path);
    if let Some(previous) = previous {
        record.keep_unknown_fields_from(previous);
    }
    if let Err(error) = write_anchor(anchor, &record) {
        log.warn(&format!(
            "the policy baseline anchor could not be recorded: {error}"
        ));
    }
    record
}

/// Rebuilds the record from the recorded paths only, keeping the generation
/// (spec 315.4 §3.1, the closed state of spec 325 §3.6.2).
fn legacy_accept_record(
    inputs: &IntegrityInputs,
    previous: Option<&AnchorRecord>,
    generation: u64,
    log: &DaemonLog,
) -> Option<AnchorRecord> {
    let mut files = Vec::new();
    for path in inputs.recorded_paths() {
        match anchor_file_for_path(path) {
            Ok(file) => files.push(file),
            Err(error) => {
                log.warn(&format!(
                    "the policy baseline anchor could not be refreshed: {error}"
                ));
                return None;
            }
        }
    }
    Some(accept_record(
        &inputs.anchor,
        previous,
        &files,
        SOURCE_AUTHORITATIVE_WRITE,
        generation,
        log,
    ))
}

/// The digest entry of `config.toml`, or `None` when it cannot be read back.
fn touched_config(inputs: &IntegrityInputs, log: &DaemonLog) -> Option<Vec<AnchorFile>> {
    match anchor_file_for_path(&inputs.config) {
        Ok(file) => Some(vec![file]),
        Err(error) => {
            log.warn(&format!(
                "the policy baseline anchor could not be refreshed: {error}"
            ));
            None
        }
    }
}

/// The record paths the tracked anchor view owns: the digested inputs
/// (`config.toml`). Every other recorded path is a policy-baseline entry
/// (spec 325.1 §3.1.1).
fn tracked_digest_paths(tracked: &[Tracked]) -> BTreeSet<&str> {
    tracked
        .iter()
        .filter(|entry| entry.role == Role::Digest)
        .filter_map(|entry| entry.digest.as_ref().map(|file| file.path.as_str()))
        .collect()
}

/// The start-up baseline the accepted record carries (spec 325.1 §3.3.3).
///
/// `config.toml` stays in the tracked anchor view, so every other recorded
/// path is a baseline entry the operator accepted. Those entries become the
/// 268 baseline; a recorded path the disk no longer has is reported as a
/// removal, so a deleted credential file still fails closed.
fn recorded_baseline(record: &AnchorRecord, tracked: &[Tracked]) -> Vec<PolicyFingerprint> {
    let tracked_paths = tracked_digest_paths(tracked);
    let mut baseline: Vec<PolicyFingerprint> = record
        .files
        .iter()
        .filter(|file| !tracked_paths.contains(file.path.as_str()))
        .map(|file| PolicyFingerprint {
            path: PathBuf::from(&file.path),
            digest: file.digest.clone(),
            size: file.size,
            modified_ms: 0,
        })
        .collect();
    baseline.sort_by(|left, right| left.path.cmp(&right.path));
    baseline
}

/// The record entry for one baseline fingerprint (spec 325.1 §3.1.1).
///
/// The path keeps the walk's spelling: resolving it would turn a symlinked
/// credential file into its target and a later walk would not name it the same.
fn baseline_file(fingerprint: &PolicyFingerprint) -> AnchorFile {
    AnchorFile {
        path: walked_record_path(&fingerprint.path),
        size: fingerprint.size,
        digest: fingerprint.digest.clone(),
    }
}

/// The policy-file set a data root's baseline covers (spec 325 §3.1.5,
/// §3.6.2).
fn baseline_set(data_root: &Path, home: &Path, reconfirm: bool) -> PolicyPathSet {
    if reconfirm {
        PolicyPathSet::baseline_from_environment(data_root, home)
    } else {
        PolicyPathSet::legacy_baseline_from_environment(data_root, home)
    }
}

/// Verifies the required inputs and records what each one contributes.
fn track_required(inputs: &IntegrityInputs) -> Result<Vec<Tracked>, String> {
    let verified_tracked =
        verify_placement(&inputs.tracked_paths(), &[]).map_err(|error| error.to_string())?;
    let mut tracked: Vec<Tracked> = Vec::new();
    for verified in verified_tracked {
        let role = if verified.path == inputs.config {
            Role::Digest
        } else {
            Role::Identity
        };
        let digest = if role == Role::Digest {
            Some(anchor_file_for_path(&verified.path).map_err(|error| error.to_string())?)
        } else {
            None
        };
        tracked.push(Tracked {
            verified,
            role,
            digest,
        });
    }
    Ok(tracked)
}

/// Verifies the optional rule files and the anchor record's own placement.
fn track_optional(inputs: &IntegrityInputs, data_root: &Path) -> Result<Vec<Tracked>, String> {
    let optional =
        verify_optional(&optional_rule_files(data_root), &[]).map_err(|error| error.to_string())?;
    let mut tracked: Vec<Tracked> = optional
        .into_iter()
        .map(|verified| Tracked {
            verified,
            role: Role::Mutable,
            digest: None,
        })
        .collect();
    match verify_placement(&[inputs.anchor.as_path()], &[]) {
        Ok(mut anchor) => {
            if let Some(verified) = anchor.pop() {
                tracked.push(Tracked {
                    verified,
                    role: Role::Mutable,
                    digest: None,
                });
            }
        }
        // A bootstrap whose record could not be written leaves no anchor to
        // track; this freeze still holds (325.1 §3.1.3).
        Err(PlacementError::Missing(_)) => {}
        Err(error) => return Err(error.to_string()),
    }
    Ok(tracked)
}

/// A state whose baseline cannot be used, with the one warning build logs.
fn unavailable_state(log: &Arc<DaemonLog>, reason: String) -> CheckerState {
    log.warn(&format!(
        "policy store integrity check is unavailable: {reason}"
    ));
    CheckerState {
        unavailable: Some(reason),
        ..CheckerState::default()
    }
}

/// The fingerprint for one changed path, with the digest the check holds.
fn fingerprint_of(path: &Path, digest: String) -> PolicyFingerprint {
    let metadata = std::fs::metadata(path).ok();
    let size = metadata.as_ref().map_or(0, std::fs::Metadata::len);
    let modified_ms = metadata
        .and_then(|metadata| metadata.modified().ok())
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |duration| duration.as_millis());
    PolicyFingerprint {
        path: path.to_path_buf(),
        digest,
        size,
        modified_ms,
    }
}

fn fingerprint_for(tracked: &[Tracked], path: &str) -> PolicyFingerprint {
    let digest = tracked
        .iter()
        .find(|entry| entry.digest.as_ref().is_some_and(|file| file.path == path))
        .and_then(|entry| entry.digest.as_ref())
        .map(|file| file.digest.clone())
        .unwrap_or_default();
    fingerprint_of(Path::new(path), digest)
}

fn write_anchor(path: &Path, record: &AnchorRecord) -> Result<(), String> {
    let mut bytes = serde_json::to_vec_pretty(record).map_err(|error| error.to_string())?;
    bytes.push(b'\n');
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    PlatformFs::write_atomic(path, &bytes).map_err(|error| error.to_string())
}

fn now_millis() -> u64 {
    u64::try_from(unix_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log::LogLevel;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct Fixture {
        _root: tempfile::TempDir,
        data_root: PathBuf,
        home: PathBuf,
        log: Arc<DaemonLog>,
        log_path: PathBuf,
        config: PathBuf,
        binary: PathBuf,
    }

    /// Whether this process ignores the directory mode bits: uid 0, which
    /// includes the Linux `unshare -rn` network wrapper, where the runner is
    /// mapped to uid 0 inside the new user namespace and holds
    /// CAP_DAC_OVERRIDE. A mode-0o500 state directory is still writable there,
    /// so the two tests that inject a write failure that way have nothing to
    /// observe and return early, as `crates/rsia-storage/tests/rsia_storage_suite/daemon_lock.rs`
    /// does.
    #[cfg(unix)]
    fn running_as_root() -> bool {
        rustix::process::geteuid().as_raw() == 0
    }

    fn fixture() -> Fixture {
        let root = tempfile::tempdir().expect("a temp directory");
        let data_root = root.path().join("data");
        let home = root.path().join("home");
        std::fs::create_dir_all(data_root.join("state")).expect("the data root");
        std::fs::create_dir_all(&home).expect("the home");
        let config = data_root.join("config.toml");
        std::fs::write(&config, "schema = 1\n").expect("config.toml");
        let binary = root.path().join("rsia-daemon");
        std::fs::write(&binary, b"binary").expect("the daemon binary");
        let logs = data_root.join("logs");
        let log = Arc::new(DaemonLog::open_with_level(&logs, LogLevel::Info).expect("the log"));
        let log_path = logs.join("daemon.log");
        Fixture {
            _root: root,
            data_root,
            home,
            log,
            log_path,
            config,
            binary,
        }
    }

    impl Fixture {
        fn checker(&self) -> Arc<DaemonPolicyIntegrity> {
            self.checker_with(true)
        }

        fn checker_with(&self, reconfirm: bool) -> Arc<DaemonPolicyIntegrity> {
            DaemonPolicyIntegrity::shared_with_binary(
                &self.data_root,
                &self.home,
                &self.log,
                reconfirm,
                || Ok(self.binary.clone()),
            )
        }

        /// Writes one credential file under the home directory.
        fn credential(&self, relative: &str) -> PathBuf {
            let path = self.home.join(relative);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).expect("the credential directory");
            }
            std::fs::write(&path, "credential").expect("the credential");
            path
        }

        /// Writes `data_root/permissions.toml`.
        fn rule_file(&self) -> PathBuf {
            let path = self.data_root.join("permissions.toml");
            std::fs::write(
                &path,
                "schema = \"rsia.permissions.v1\"\nrevision = 1\nrules = []\n",
            )
            .expect("the rule file");
            path
        }

        fn workspace(&self) -> PathBuf {
            self._root.path().join("workspace")
        }

        /// Places the daemon binary under `workspace/target/debug`.
        fn place_binary_in(&mut self, workspace: &Path) {
            let debug = workspace.join("target/debug");
            std::fs::create_dir_all(&debug).expect("debug dir");
            let binary = debug.join("rsia-daemon");
            std::fs::write(&binary, b"body-marker-343").expect("the daemon binary");
            self.binary = binary;
        }

        fn anchor(&self) -> PathBuf {
            rsia_core::security::integrity::anchor_path(&self.data_root)
        }

        /// A checker over the same data root that did not come from the cache,
        /// which is what a daemon restart builds.
        fn restart(&self, reconfirm: bool) -> DaemonPolicyIntegrity {
            DaemonPolicyIntegrity::open_for_test(
                &self.data_root,
                &self.home,
                &self.log,
                self.binary.clone(),
                reconfirm,
            )
        }

        fn log_text(&self) -> String {
            self.log.flush();
            std::fs::read_to_string(&self.log_path).unwrap_or_default()
        }
    }

    fn paths_of(state: &PolicyIntegrityState) -> Vec<String> {
        match state {
            PolicyIntegrityState::Changed(paths) => paths
                .iter()
                .map(|path| path.path.to_string_lossy().into_owned())
                .collect(),
            other => panic!("expected Changed, got {other:?}"),
        }
    }

    /// The path one check reports for a file: the walk yields canonical paths.
    fn canonical(path: &Path) -> String {
        std::fs::canonicalize(path)
            .unwrap_or_else(|_| path.to_path_buf())
            .to_string_lossy()
            .into_owned()
    }

    /// The report a rule-file write publishes for the bytes at `path`.
    fn write_of(path: &Path) -> RuleFileWrite {
        let bytes = std::fs::read(path).expect("the written file");
        RuleFileWrite {
            path: std::fs::canonicalize(path).expect("the canonical path"),
            size: bytes.len() as u64,
            digest: rsia_core::security::integrity::hex_digest(&bytes),
        }
    }

    /// Writes a record straight to the anchor path, as an older build would.
    fn write_record(path: &Path, record: &AnchorRecord) {
        std::fs::write(path, serde_json::to_vec_pretty(record).expect("encode"))
            .expect("write the record");
    }

    /// The record's path strings, sorted.
    fn record_paths(record: &AnchorRecord) -> Vec<String> {
        let mut paths: Vec<String> = record.files.iter().map(|file| file.path.clone()).collect();
        paths.sort();
        paths
    }

    #[test]
    fn r01_a_rewritten_config_fails_the_next_check() {
        let fixture = fixture();
        let checker = fixture.checker();
        assert_eq!(checker.check(&[]), PolicyIntegrityState::Unchanged);
        std::fs::write(&fixture.config, "schema = 1\n# rewritten\n").expect("rewrite");
        let changed = paths_of(&checker.check(&[]));
        assert!(
            changed.iter().any(|path| path.ends_with("config.toml")),
            "{changed:?}"
        );
    }

    #[test]
    fn r02_rewriting_the_same_bytes_stays_unchanged() {
        let fixture = fixture();
        let checker = fixture.checker();
        let content = std::fs::read(&fixture.config).expect("read");
        std::thread::sleep(std::time::Duration::from_millis(10));
        std::fs::write(&fixture.config, &content).expect("rewrite the same bytes");
        assert_eq!(checker.check(&[]), PolicyIntegrityState::Unchanged);
    }

    #[test]
    fn r03_an_unusable_anchor_is_refused_and_left_alone() {
        let fixture = fixture();
        std::fs::write(fixture.anchor(), "not json").expect("a broken record");
        let checker = fixture.checker();
        assert!(matches!(
            checker.check(&[]),
            PolicyIntegrityState::Unavailable(_)
        ));
        assert_eq!(
            std::fs::read_to_string(fixture.anchor()).expect("the anchor still reads"),
            "not json"
        );
    }

    #[test]
    fn r04_a_writable_root_covering_the_data_root_is_refused() {
        let fixture = fixture();
        let checker = fixture.checker();
        assert!(matches!(
            checker.check(std::slice::from_ref(&fixture.data_root)),
            PolicyIntegrityState::Unavailable(_)
        ));
    }

    #[test]
    fn r05_restoring_the_config_returns_to_unchanged_without_touching_the_anchor() {
        let fixture = fixture();
        let checker = fixture.checker();
        let anchor_before = std::fs::read(fixture.anchor()).expect("the anchor");
        let original = std::fs::read(&fixture.config).expect("the config");
        std::fs::write(&fixture.config, "schema = 1\n# edited\n").expect("edit");
        assert!(matches!(
            checker.check(&[]),
            PolicyIntegrityState::Changed(_)
        ));
        std::fs::write(&fixture.config, &original).expect("restore");
        assert_eq!(checker.check(&[]), PolicyIntegrityState::Unchanged);
        assert_eq!(
            std::fs::read(fixture.anchor()).expect("the anchor"),
            anchor_before
        );
    }

    #[test]
    fn r06_a_missing_anchor_bootstraps_with_a_record_and_one_audit_line() {
        let fixture = fixture();
        let _checker = fixture.checker();
        let AnchorRead::Present(record) = read_anchor(&fixture.anchor()) else {
            panic!("the anchor record is written");
        };
        assert_eq!(
            record.schema,
            rsia_core::security::integrity::ANCHOR_SCHEMA_V1
        );
        assert_eq!(record.generation, 0);
        assert_eq!(record.source, SOURCE_BOOTSTRAP);
        assert_eq!(record.files.len(), 1, "only config.toml is digested");
        assert!(
            fixture
                .log_text()
                .contains("policy.baseline.bootstrap generation=0 files=1"),
            "{}",
            fixture.log_text()
        );
    }

    #[test]
    fn r07_the_bootstrap_line_is_written_once_per_process() {
        let fixture = fixture();
        let _first = fixture.checker();
        let _second = fixture.checker();
        let text = fixture.log_text();
        assert_eq!(
            text.matches("policy.baseline.bootstrap").count(),
            1,
            "{text}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn r08_a_read_only_state_directory_does_not_break_the_freeze() {
        use std::os::unix::fs::PermissionsExt;
        if running_as_root() {
            return;
        }
        let fixture = fixture();
        let state = fixture.data_root.join("state");
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o500))
            .expect("make state read-only");
        let checker = fixture.checker();
        let observed = checker.check(&[]);
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700))
            .expect("restore state permissions");
        assert_eq!(observed, PolicyIntegrityState::Unchanged);
        assert!(
            fixture
                .log_text()
                .contains("policy.baseline.bootstrap could not be recorded"),
            "{}",
            fixture.log_text()
        );
    }

    #[test]
    fn r09_appending_logs_and_state_keeps_the_check_unchanged() {
        let fixture = fixture();
        let checker = fixture.checker();
        fixture.log.line("one more audit line");
        std::fs::write(fixture.data_root.join("state").join("other.json"), "{}")
            .expect("another state file");
        std::fs::create_dir_all(fixture.data_root.join("sessions")).expect("sessions");
        std::fs::write(
            fixture
                .data_root
                .join("sessions")
                .join("events-000001.jsonl"),
            "{}\n",
        )
        .expect("an event segment");
        assert_eq!(checker.check(&[]), PolicyIntegrityState::Unchanged);
    }

    #[test]
    fn r10_rewriting_the_anchor_itself_does_not_trigger_changed() {
        let fixture = fixture();
        let checker = fixture.checker();
        let AnchorRead::Present(mut record) = read_anchor(&fixture.anchor()) else {
            panic!("the anchor record is written");
        };
        record.accepted_at += 1;
        let mut bytes = serde_json::to_vec_pretty(&record).expect("encode");
        bytes.push(b'\n');
        std::fs::write(fixture.anchor(), bytes).expect("rewrite the anchor");
        assert_eq!(checker.check(&[]), PolicyIntegrityState::Unchanged);
    }

    #[test]
    fn r11_a_moved_binary_fails_closed_until_the_anchor_is_accepted() {
        let fixture = fixture();
        let checker = fixture.checker();
        assert_eq!(checker.check(&[]), PolicyIntegrityState::Unchanged);
        std::fs::write(&fixture.binary, b"another build").expect("replace the binary");
        let changed = paths_of(&checker.check(&[]));
        assert!(
            changed.iter().any(|path| path.ends_with("rsia-daemon")),
            "{changed:?}"
        );
        assert!(
            matches!(checker.check(&[]), PolicyIntegrityState::Changed(_)),
            "the refusal holds until the anchor is replaced"
        );
    }

    #[test]
    fn c01_a_daemon_config_write_is_accepted_into_the_anchor() {
        let fixture = fixture();
        let checker = fixture.checker();
        std::fs::write(&fixture.config, "schema = 1\n# applied\n").expect("apply a config");
        assert!(matches!(
            checker.check(&[]),
            PolicyIntegrityState::Changed(_)
        ));
        accept_config_write(&fixture.data_root, &fixture.log, true);
        assert_eq!(checker.check(&[]), PolicyIntegrityState::Unchanged);
        let AnchorRead::Present(record) = read_anchor(&fixture.anchor()) else {
            panic!("the anchor record exists");
        };
        assert_eq!(record.source, SOURCE_AUTHORITATIVE_WRITE);
        assert_eq!(record.generation, 1);
    }

    #[cfg(unix)]
    #[test]
    fn c02_a_failed_anchor_write_does_not_fail_the_accept() {
        use std::os::unix::fs::PermissionsExt;
        if running_as_root() {
            return;
        }
        let fixture = fixture();
        let checker = fixture.checker();
        let state = fixture.data_root.join("state");
        std::fs::write(&fixture.config, "schema = 1\n# applied\n").expect("apply a config");
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o500))
            .expect("make state read-only");
        accept_config_write(&fixture.data_root, &fixture.log, true);
        let observed = checker.check(&[]);
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700))
            .expect("restore state permissions");
        assert_eq!(observed, PolicyIntegrityState::Unchanged);
        assert!(
            fixture
                .log_text()
                .contains("the policy baseline anchor could not be recorded"),
            "{}",
            fixture.log_text()
        );
    }

    #[test]
    fn c03_an_absent_anchor_is_not_created_by_a_config_write() {
        let fixture = fixture();
        std::fs::write(&fixture.config, "schema = 1\n# applied\n").expect("apply a config");
        accept_config_write(&fixture.data_root, &fixture.log, true);
        assert!(!fixture.anchor().exists(), "the first run owns the record");
    }

    #[test]
    fn q01_a_content_change_is_reported_and_an_mtime_only_rewrite_is_not() {
        let fixture = fixture();
        let credential = fixture.credential(".ssh/id_ed25519");
        let checker = fixture.checker();
        assert_eq!(checker.check(&[]), PolicyIntegrityState::Unchanged);
        let bytes = std::fs::read(&credential).expect("the credential");
        std::thread::sleep(std::time::Duration::from_millis(10));
        std::fs::write(&credential, &bytes).expect("rewrite the same bytes");
        assert_eq!(checker.check(&[]), PolicyIntegrityState::Unchanged);
        std::fs::write(&credential, b"another credential").expect("change the content");
        assert_eq!(paths_of(&checker.check(&[])), vec![canonical(&credential)]);
    }

    #[test]
    fn q02_an_unusable_anchor_is_unavailable_until_confirm() {
        let fixture = fixture();
        std::fs::write(fixture.anchor(), "not json").expect("a broken record");
        let checker = fixture.checker();
        assert!(matches!(
            checker.check(&[]),
            PolicyIntegrityState::Unavailable(_)
        ));
        let outcome = checker.confirm(&fixture.log).expect("a confirmation");
        assert!(outcome.files >= 1, "{outcome:?}");
        assert_eq!(outcome.generation, 1);
        assert_eq!(checker.check(&[]), PolicyIntegrityState::Unchanged);
        let AnchorRead::Present(record) = read_anchor(&fixture.anchor()) else {
            panic!("the confirmed record");
        };
        assert_eq!(record.source, SOURCE_CONFIRM);
        assert_eq!(record.generation, 1);
    }

    #[test]
    fn q03_confirm_rebuilds_the_state_advances_generation_and_writes_the_complete_set() {
        let fixture = fixture();
        let credential = fixture.credential(".ssh/id_ed25519");
        let checker = fixture.checker();
        let AnchorRead::Present(record) = read_anchor(&fixture.anchor()) else {
            panic!("the bootstrap record");
        };
        assert_eq!(record.generation, 0);
        assert_eq!(
            record.files.len(),
            2,
            "the bootstrap digests config.toml and the credential"
        );
        std::fs::write(&credential, b"a new credential").expect("change the credential");
        let rules = fixture.rule_file();
        let changed = paths_of(&checker.check(&[]));
        assert!(changed.contains(&canonical(&credential)), "{changed:?}");
        assert!(changed.contains(&canonical(&rules)), "{changed:?}");
        let outcome = checker.confirm(&fixture.log).expect("a confirmation");
        assert_eq!(outcome.generation, 1);
        assert_eq!(checker.check(&[]), PolicyIntegrityState::Unchanged);
        let AnchorRead::Present(record) = read_anchor(&fixture.anchor()) else {
            panic!("the confirmed record");
        };
        assert_eq!(record.source, SOURCE_CONFIRM);
        assert_eq!(record.generation, 1);
        assert_eq!(outcome.files, record.files.len() as u64);
        let paths: Vec<&str> = record.files.iter().map(|file| file.path.as_str()).collect();
        assert!(
            paths.iter().any(|path| path.ends_with("config.toml")),
            "{paths:?}"
        );
        let credential_path = record_path(&credential);
        let rule_path = record_path(&rules);
        assert!(paths.contains(&credential_path.as_str()), "{paths:?}");
        assert!(paths.contains(&rule_path.as_str()), "{paths:?}");
        let mut sorted = paths.clone();
        sorted.sort_unstable();
        assert_eq!(paths, sorted, "the record is sorted by path");
        let entry = serde_json::to_value(&record.files[0]).expect("encode");
        let keys: Vec<&str> = entry
            .as_object()
            .expect("a record entry is an object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys, vec!["digest", "path", "size"]);
        assert!(
            fixture.log_text().contains(&format!(
                "policy.baseline.confirm generation=1 files={}",
                outcome.files
            )),
            "{}",
            fixture.log_text()
        );
    }

    #[test]
    fn q04_confirm_overwrites_an_unusable_record_and_logs_one_line() {
        let fixture = fixture();
        std::fs::write(fixture.anchor(), "not json").expect("a broken record");
        let checker = fixture.checker();
        assert!(matches!(
            checker.check(&[]),
            PolicyIntegrityState::Unavailable(_)
        ));
        let outcome = checker.confirm(&fixture.log).expect("a confirmation");
        assert_eq!(outcome.generation, 1);
        let AnchorRead::Present(record) = read_anchor(&fixture.anchor()) else {
            panic!("the confirmed record");
        };
        assert_eq!(record.source, SOURCE_CONFIRM);
        let text = fixture.log_text();
        assert_eq!(
            text.matches("policy.baseline.confirm generation=").count(),
            1,
            "{text}"
        );
        assert!(!text.contains("policy.baseline.bootstrap"), "{text}");
    }

    #[test]
    fn q05_a_failed_confirm_leaves_the_state_and_record_alone() {
        let fixture = fixture();
        let checker = fixture.checker();
        let _ = checker.confirm(&fixture.log).expect("a first confirmation");
        assert_eq!(checker.check(&[]), PolicyIntegrityState::Unchanged);
        let before = std::fs::read(fixture.anchor()).expect("the record");
        std::fs::remove_file(&fixture.config).expect("remove config.toml");
        let error = checker
            .confirm(&fixture.log)
            .expect_err("a confirmation without config.toml");
        assert!(error.contains("config.toml"), "{error}");
        assert!(matches!(
            checker.check(&[]),
            PolicyIntegrityState::Unavailable(_)
        ));
        assert_eq!(std::fs::read(fixture.anchor()).expect("the record"), before);
    }

    #[test]
    fn q06_a_baseline_root_created_after_the_freeze_is_reported_then_confirmed() {
        let fixture = fixture();
        let checker = fixture.checker();
        assert_eq!(checker.check(&[]), PolicyIntegrityState::Unchanged);
        let kube = fixture.credential(".kube/config");
        let rules = fixture.rule_file();
        let mut expected = vec![canonical(&kube), canonical(&rules)];
        expected.sort();
        assert_eq!(paths_of(&checker.check(&[])), expected);
        let _ = checker.confirm(&fixture.log).expect("a confirmation");
        assert_eq!(checker.check(&[]), PolicyIntegrityState::Unchanged);
        assert_eq!(checker.check(&[]), PolicyIntegrityState::Unchanged);
    }

    #[test]
    fn q07_two_concurrent_confirms_both_succeed_with_no_partial_state() {
        let fixture = fixture();
        let credential = fixture.credential(".ssh/id_ed25519");
        let checker = fixture.checker();
        std::fs::write(&credential, b"a changed credential").expect("change the credential");
        let stop = Arc::new(AtomicBool::new(false));
        let observed = Arc::new(Mutex::new(Vec::new()));
        let watcher = {
            let checker = Arc::clone(&checker);
            let stop = Arc::clone(&stop);
            let observed = Arc::clone(&observed);
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let state = checker.check(&[]);
                    let viewed = match &state {
                        PolicyIntegrityState::Unchanged => Vec::new(),
                        PolicyIntegrityState::Changed(paths) => paths
                            .iter()
                            .map(|path| path.path.to_string_lossy().into_owned())
                            .collect(),
                        PolicyIntegrityState::Unavailable(reason) => {
                            panic!("a check saw an unavailable baseline: {reason}");
                        }
                    };
                    observed.lock().expect("the observation lock").push(viewed);
                }
            })
        };
        let mut generations: Vec<u64> = std::thread::scope(|scope| {
            let first = scope.spawn(|| {
                checker
                    .confirm(&fixture.log)
                    .map(|outcome| outcome.generation)
            });
            let second = scope.spawn(|| {
                checker
                    .confirm(&fixture.log)
                    .map(|outcome| outcome.generation)
            });
            vec![
                first.join().expect("the first confirm thread"),
                second.join().expect("the second confirm thread"),
            ]
        })
        .into_iter()
        .map(|outcome| outcome.expect("a confirmation"))
        .collect();
        stop.store(true, Ordering::Relaxed);
        watcher.join().expect("the watcher thread");
        generations.sort_unstable();
        assert_eq!(generations, vec![1, 2]);
        let AnchorRead::Present(record) = read_anchor(&fixture.anchor()) else {
            panic!("the confirmed record");
        };
        assert_eq!(record.generation, 2);
        let credential_path = record_path(&credential);
        assert!(
            record.files.iter().any(|file| file.path == credential_path),
            "{record:?}"
        );
        assert_eq!(checker.check(&[]), PolicyIntegrityState::Unchanged);
        for seen in observed.lock().expect("the observation lock").iter() {
            assert!(
                seen.is_empty() || *seen == vec![canonical(&credential)],
                "{seen:?}"
            );
        }
    }

    #[test]
    fn q08_an_authoritative_config_write_advances_the_generation_once() {
        let fixture = fixture();
        let checker = fixture.checker();
        std::fs::write(&fixture.config, "schema = 1\n# applied\n").expect("apply a config");
        assert!(matches!(
            checker.check(&[]),
            PolicyIntegrityState::Changed(_)
        ));
        accept_config_write(&fixture.data_root, &fixture.log, true);
        assert_eq!(checker.check(&[]), PolicyIntegrityState::Unchanged);
        let AnchorRead::Present(record) = read_anchor(&fixture.anchor()) else {
            panic!("the record");
        };
        assert_eq!(record.source, SOURCE_AUTHORITATIVE_WRITE);
        assert_eq!(record.generation, 1);
        assert_eq!(record.files.len(), 1, "the accept touches config.toml only");
        std::fs::write(&fixture.config, "schema = 1\n# applied twice\n").expect("apply again");
        accept_config_write(&fixture.data_root, &fixture.log, true);
        let AnchorRead::Present(record) = read_anchor(&fixture.anchor()) else {
            panic!("the record");
        };
        assert_eq!(record.generation, 2);
    }

    #[test]
    fn q09_an_authoritative_rule_write_replaces_only_the_touched_entry() {
        let fixture = fixture();
        let rules = fixture.rule_file();
        let checker = fixture.checker();
        assert_eq!(checker.check(&[]), PolicyIntegrityState::Unchanged);
        let AnchorRead::Present(before) = read_anchor(&fixture.anchor()) else {
            panic!("the bootstrap record");
        };
        let config_entry = before
            .files
            .iter()
            .find(|file| file.path.ends_with("config.toml"))
            .cloned()
            .expect("the config entry");
        std::fs::write(
            &rules,
            "schema = \"rsia.permissions.v1\"\nrevision = 2\nrules = []\n",
        )
        .expect("rewrite the rule file");
        assert!(matches!(
            checker.check(&[]),
            PolicyIntegrityState::Changed(_)
        ));
        let written = write_of(&rules);
        accept_rule_write(&fixture.data_root, &fixture.home, &fixture.log, &written);
        assert_eq!(checker.check(&[]), PolicyIntegrityState::Unchanged);
        let AnchorRead::Present(record) = read_anchor(&fixture.anchor()) else {
            panic!("the accepted record");
        };
        assert_eq!(record.generation, 1);
        assert_eq!(record.source, SOURCE_AUTHORITATIVE_WRITE);
        assert!(
            record.files.contains(&config_entry),
            "the config entry is untouched: {record:?}"
        );
        let rule_path = record_path(&rules);
        let entry = record
            .files
            .iter()
            .find(|file| file.path == rule_path)
            .expect("the touched entry");
        assert_eq!(entry.digest, written.digest);
        assert_eq!(entry.size, written.size);
        let absent = fixture.data_root.join("absent.toml");
        let report = RuleFileWrite {
            path: absent.clone(),
            size: 0,
            digest: "deadbeef".to_owned(),
        };
        accept_rule_write(&fixture.data_root, &fixture.home, &fixture.log, &report);
        let AnchorRead::Present(record) = read_anchor(&fixture.anchor()) else {
            panic!("the accepted record");
        };
        assert_eq!(record.generation, 2);
        assert!(
            record
                .files
                .iter()
                .any(|file| file.path == record_path(&absent)),
            "{record:?}"
        );
        assert_eq!(
            record
                .files
                .iter()
                .filter(|file| file.path == config_entry.path)
                .count(),
            1,
            "{record:?}"
        );
        assert!(record.files.contains(&entry.clone()), "{record:?}");
    }

    #[test]
    fn q10_switch_off_keeps_the_legacy_judgement_and_collapses_unavailable() {
        let fixture = fixture();
        let gitconfig = fixture.credential(".gitconfig");
        let known_hosts = fixture.credential(".ssh/known_hosts");
        let checker = fixture.checker_with(false);
        assert_eq!(checker.check(&[]), PolicyIntegrityState::Unchanged);
        let AnchorRead::Present(record) = read_anchor(&fixture.anchor()) else {
            panic!("the bootstrap record");
        };
        assert_eq!(record.files.len(), 1);
        assert_eq!(record.generation, 0);
        std::fs::write(&fixture.config, "schema = 1\n# applied\n").expect("apply a config");
        accept_config_write(&fixture.data_root, &fixture.log, false);
        assert_eq!(checker.check(&[]), PolicyIntegrityState::Unchanged);
        let AnchorRead::Present(record) = read_anchor(&fixture.anchor()) else {
            panic!("the record");
        };
        assert_eq!(record.generation, 0);
        let bytes = std::fs::read(&gitconfig).expect("the git config");
        std::thread::sleep(std::time::Duration::from_millis(10));
        std::fs::write(&gitconfig, &bytes).expect("rewrite the git config");
        assert_eq!(paths_of(&checker.check(&[])), vec![canonical(&gitconfig)]);
        std::fs::write(&known_hosts, b"another host").expect("change known_hosts");
        assert!(
            paths_of(&checker.check(&[])).contains(&canonical(&known_hosts)),
            "the legacy set covers known_hosts"
        );
        assert!(checker.confirm(&fixture.log).is_err());
        let broken = self::fixture();
        std::fs::write(broken.anchor(), "not json").expect("a broken record");
        let closed = broken.checker_with(false);
        assert_eq!(closed.check(&[]), PolicyIntegrityState::Changed(Vec::new()));
        assert!(closed.confirm(&broken.log).is_err());
    }

    #[test]
    fn b01_a_binary_inside_a_writable_root_passes_the_check() {
        let mut fixture = fixture();
        let workspace = fixture.workspace();
        fixture.place_binary_in(&workspace);
        let checker = fixture.checker();
        assert_eq!(
            checker.check(std::slice::from_ref(&workspace)),
            PolicyIntegrityState::Unchanged
        );
        let text = fixture.log_text();
        let canonical = std::fs::canonicalize(&fixture.binary).expect("canonical binary");
        assert_eq!(
            text.matches("policy.binary_in_writable_root").count(),
            1,
            "{text}"
        );
        assert!(
            text.contains(&format!(
                "policy.binary_in_writable_root binary={}",
                canonical.display()
            )),
            "{text}"
        );
        assert!(
            !text.contains("body-marker-343"),
            "the disclosure carries no file body: {text}"
        );
    }

    #[test]
    fn b02_the_binary_allowance_line_is_written_once_per_baseline() {
        let mut fixture = fixture();
        let workspace = fixture.workspace();
        fixture.place_binary_in(&workspace);
        let checker = fixture.checker();
        assert_eq!(
            checker.check(std::slice::from_ref(&workspace)),
            PolicyIntegrityState::Unchanged
        );
        assert_eq!(
            checker.check(std::slice::from_ref(&workspace)),
            PolicyIntegrityState::Unchanged
        );
        let text = fixture.log_text();
        assert_eq!(
            text.matches("policy.binary_in_writable_root").count(),
            1,
            "{text}"
        );
    }

    #[test]
    fn b03_a_writable_root_elsewhere_changes_nothing() {
        let fixture = fixture();
        let other = fixture._root.path().join("other");
        std::fs::create_dir_all(&other).expect("other dir");
        let checker = fixture.checker();
        assert_eq!(
            checker.check(std::slice::from_ref(&other)),
            PolicyIntegrityState::Unchanged
        );
        assert!(
            !fixture
                .log_text()
                .contains("policy.binary_in_writable_root"),
            "{}",
            fixture.log_text()
        );
    }

    #[test]
    fn b04_a_config_inside_a_writable_root_still_fails_closed() {
        let fixture = fixture();
        let root = fixture._root.path().to_path_buf();
        let checker = fixture.checker();
        assert!(
            matches!(
                checker.check(std::slice::from_ref(&root)),
                PolicyIntegrityState::Unavailable(_)
            ),
            "config.toml inside the writable root still refuses the call"
        );
        assert!(
            !fixture
                .log_text()
                .contains("policy.binary_in_writable_root")
        );
    }

    #[test]
    fn b05_a_rebuilt_binary_inside_a_writable_root_fails_closed() {
        let mut fixture = fixture();
        let workspace = fixture.workspace();
        fixture.place_binary_in(&workspace);
        let checker = fixture.checker();
        assert_eq!(
            checker.check(std::slice::from_ref(&workspace)),
            PolicyIntegrityState::Unchanged
        );
        std::fs::write(&fixture.binary, b"another build").expect("replace the binary");
        let changed = paths_of(&checker.check(std::slice::from_ref(&workspace)));
        assert!(
            changed.iter().any(|path| path.ends_with("rsia-daemon")),
            "{changed:?}"
        );
    }

    #[test]
    fn b06_a_restart_after_a_rebuild_accepts_the_new_binary_and_keeps_the_anchor() {
        let mut fixture = fixture();
        let workspace = fixture.workspace();
        fixture.place_binary_in(&workspace);
        let checker = fixture.checker();
        assert_eq!(
            checker.check(std::slice::from_ref(&workspace)),
            PolicyIntegrityState::Unchanged
        );
        let anchor_before = std::fs::read(fixture.anchor()).expect("the anchor");
        std::fs::write(&fixture.binary, b"another build").expect("replace the binary");
        assert!(matches!(
            checker.check(std::slice::from_ref(&workspace)),
            PolicyIntegrityState::Changed(_)
        ));
        let restarted = DaemonPolicyIntegrity::open_for_test(
            &fixture.data_root,
            &fixture.home,
            &fixture.log,
            fixture.binary.clone(),
            true,
        );
        assert_eq!(
            restarted.check(std::slice::from_ref(&workspace)),
            PolicyIntegrityState::Unchanged
        );
        assert_eq!(
            std::fs::read(fixture.anchor()).expect("the anchor"),
            anchor_before,
            "an affected call leaves the anchor record byte for byte"
        );
        let AnchorRead::Present(record) = read_anchor(&fixture.anchor()) else {
            panic!("the anchor record exists");
        };
        assert_eq!(record.files.len(), 1, "only config.toml is digested");
    }

    #[cfg(unix)]
    #[test]
    fn b07_a_symlinked_binary_inside_a_writable_root_is_refused() {
        let mut fixture = fixture();
        let workspace = fixture.workspace();
        let debug = workspace.join("target/debug");
        std::fs::create_dir_all(&debug).expect("debug dir");
        let real = debug.join("rsia-daemon.real");
        std::fs::write(&real, b"body-marker-343").expect("real binary");
        let link = debug.join("rsia-daemon");
        std::os::unix::fs::symlink(&real, &link).expect("a symlink");
        fixture.binary = link;
        let checker = fixture.checker();
        assert!(matches!(
            checker.check(std::slice::from_ref(&workspace)),
            PolicyIntegrityState::Unavailable(_)
        ));
        assert!(
            !fixture
                .log_text()
                .contains("policy.binary_in_writable_root")
        );
    }

    #[test]
    fn b08_a_missing_binary_inside_a_writable_root_is_refused() {
        let mut fixture = fixture();
        let workspace = fixture.workspace();
        std::fs::create_dir_all(&workspace).expect("workspace");
        fixture.binary = workspace.join("target/debug/rsia-daemon");
        let checker = fixture.checker();
        assert!(matches!(
            checker.check(std::slice::from_ref(&workspace)),
            PolicyIntegrityState::Unavailable(_)
        ));
    }

    #[test]
    fn b09_a_hard_link_alias_binary_inside_a_writable_root_is_refused() {
        let mut fixture = fixture();
        let workspace = fixture.workspace();
        fixture.place_binary_in(&workspace);
        let alias = workspace.join("target/debug/alias");
        std::fs::hard_link(&fixture.binary, &alias).expect("a hard link alias");
        let checker = fixture.checker();
        assert!(matches!(
            checker.check(std::slice::from_ref(&workspace)),
            PolicyIntegrityState::Unavailable(_)
        ));
        assert!(
            !fixture
                .log_text()
                .contains("policy.binary_in_writable_root")
        );
    }

    #[test]
    fn the_daemon_binary_needs_a_writable_root_that_contains_it() {
        use super::daemon_binary_in_writable_root;
        use rsia_core::domain::WorkspaceRoot;
        use rsia_protocol::{RootMode, SandboxMode};

        let temp = tempfile::tempdir().expect("temp");
        let workspace = temp.path().join("workspace");
        let debug = workspace.join("target/debug");
        std::fs::create_dir_all(&debug).expect("debug dir");
        let binary = debug.join("rsia");
        std::fs::write(&binary, b"binary").expect("binary");
        let outside = temp.path().join("outside");
        std::fs::create_dir_all(&outside).expect("outside dir");
        let outside_binary = outside.join("rsia");
        std::fs::write(&outside_binary, b"binary").expect("outside binary");
        let roots = vec![WorkspaceRoot {
            path: workspace.clone(),
            mode: RootMode::Rw,
            primary: true,
        }];

        let canonical = std::fs::canonicalize(&binary).expect("canonical binary");
        let writable = |mode| EffectiveWritableRoots::resolve(&roots, mode, &[], &[], None);
        assert_eq!(
            daemon_binary_in_writable_root(&writable(SandboxMode::WorkspaceWrite), Some(&binary)),
            Some(canonical)
        );
        assert_eq!(
            daemon_binary_in_writable_root(&writable(SandboxMode::WorkspaceWrite), None),
            None
        );
        assert_eq!(
            daemon_binary_in_writable_root(
                &writable(SandboxMode::WorkspaceWrite),
                Some(&outside_binary)
            ),
            None
        );
        assert_eq!(
            daemon_binary_in_writable_root(&writable(SandboxMode::ReadOnly), Some(&binary)),
            None
        );
    }

    #[test]
    fn s01_a_bootstrapped_record_holds_the_complete_accepted_set() {
        let fixture = fixture();
        let credential = fixture.credential(".ssh/id_ed25519");
        let rules = fixture.rule_file();
        let _checker = fixture.checker();
        let AnchorRead::Present(record) = read_anchor(&fixture.anchor()) else {
            panic!("the bootstrap record");
        };
        assert_eq!(record.source, SOURCE_BOOTSTRAP);
        assert_eq!(record.generation, 0);
        let mut expected = vec![
            canonical(&fixture.config),
            canonical(&credential),
            canonical(&rules),
        ];
        expected.sort();
        assert_eq!(record_paths(&record), expected);
        let value = serde_json::to_value(&record).expect("encode");
        for file in value["files"].as_array().expect("the files array") {
            let mut keys: Vec<&str> = file
                .as_object()
                .expect("a record entry")
                .keys()
                .map(String::as_str)
                .collect();
            keys.sort_unstable();
            assert_eq!(keys, vec!["digest", "path", "size"], "{file}");
        }
        assert!(
            fixture
                .log_text()
                .contains("policy.baseline.bootstrap generation=0 files=3"),
            "{}",
            fixture.log_text()
        );
    }

    #[test]
    fn s02_a_restart_after_bootstrap_is_unchanged() {
        let fixture = fixture();
        let _credential = fixture.credential(".ssh/id_ed25519");
        let _rules = fixture.rule_file();
        let _first = fixture.checker();
        let anchor_before = std::fs::read(fixture.anchor()).expect("the anchor");
        let restarted = fixture.restart(true);
        assert_eq!(restarted.check(&[]), PolicyIntegrityState::Unchanged);
        assert_eq!(
            std::fs::read(fixture.anchor()).expect("the anchor"),
            anchor_before,
            "a matching restart leaves the record byte for byte"
        );
    }

    #[test]
    fn s03_a_credential_edit_before_restart_is_changed_on_the_first_check() {
        let fixture = fixture();
        let credential = fixture.credential(".ssh/id_ed25519");
        let _first = fixture.checker();
        std::fs::write(&credential, b"another credential").expect("change the credential");
        let restarted = fixture.restart(true);
        assert_eq!(
            paths_of(&restarted.check(&[])),
            vec![canonical(&credential)]
        );
    }

    #[test]
    fn s04_a_rule_file_edit_is_changed_after_restart() {
        let fixture = fixture();
        let _credential = fixture.credential(".ssh/id_ed25519");
        let rules = fixture.rule_file();
        let project_rule = fixture
            .data_root
            .join("workspaces")
            .join("alpha")
            .join("PERMISSIONS.toml");
        std::fs::create_dir_all(project_rule.parent().expect("the workspace directory"))
            .expect("the workspace directory");
        std::fs::write(&project_rule, "rules = []\n").expect("the project rule file");
        let _first = fixture.checker();
        let AnchorRead::Present(record) = read_anchor(&fixture.anchor()) else {
            panic!("the bootstrap record");
        };
        assert!(
            record_paths(&record).contains(&canonical(&project_rule)),
            "a project rule file is part of the accepted set"
        );
        std::fs::write(&rules, "rules = []\n").expect("edit the rule file");
        let restarted = fixture.restart(true);
        assert_eq!(paths_of(&restarted.check(&[])), vec![canonical(&rules)]);
    }

    #[test]
    fn s05_an_unusable_record_stays_unavailable_after_restart() {
        let cases = [
            "not json".to_owned(),
            serde_json::json!({ "files": [] }).to_string(),
            serde_json::json!({ "schema": 1 }).to_string(),
            serde_json::json!({ "schema": 2, "files": [] }).to_string(),
        ];
        for text in cases {
            let fixture = fixture();
            std::fs::write(fixture.anchor(), &text).expect("a broken record");
            let restarted = fixture.restart(true);
            assert!(
                matches!(restarted.check(&[]), PolicyIntegrityState::Unavailable(_)),
                "{text}"
            );
            assert_eq!(
                std::fs::read_to_string(fixture.anchor()).expect("the record still reads"),
                text
            );
            assert!(
                !fixture.log_text().contains("policy.baseline.bootstrap"),
                "{}",
                fixture.log_text()
            );
        }
    }

    #[test]
    fn s06_a_removed_record_returns_to_first_run() {
        let fixture = fixture();
        let _first = fixture.checker();
        std::fs::remove_file(fixture.anchor()).expect("remove the record");
        let _restarted = fixture.restart(true);
        assert_eq!(
            fixture
                .log_text()
                .matches("policy.baseline.bootstrap")
                .count(),
            2,
            "{}",
            fixture.log_text()
        );
        let AnchorRead::Present(record) = read_anchor(&fixture.anchor()) else {
            panic!("the record is written again");
        };
        assert_eq!(record.source, SOURCE_BOOTSTRAP);
        assert_eq!(record.generation, 0);
    }

    #[cfg(unix)]
    #[test]
    fn s07_a_failed_bootstrap_write_still_freezes_and_logs() {
        use std::os::unix::fs::PermissionsExt;
        if running_as_root() {
            return;
        }
        let fixture = fixture();
        let state = fixture.data_root.join("state");
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o500))
            .expect("make state read-only");
        let checker = fixture.checker();
        let observed = checker.check(&[]);
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700))
            .expect("restore state permissions");
        assert_eq!(observed, PolicyIntegrityState::Unchanged);
        assert!(
            fixture
                .log_text()
                .contains("policy.baseline.bootstrap could not be recorded"),
            "{}",
            fixture.log_text()
        );
        let _restarted = fixture.restart(true);
        assert!(
            matches!(read_anchor(&fixture.anchor()), AnchorRead::Present(_)),
            "a later start records the set"
        );
    }

    #[cfg(unix)]
    #[test]
    fn s10_an_unreadable_baseline_path_keeps_its_old_entry_and_fails_a_confirm() {
        use std::os::unix::fs::PermissionsExt;
        if running_as_root() {
            return;
        }
        let fixture = fixture();
        let credential = fixture.credential(".ssh/id_ed25519");
        let checker = fixture.checker();
        let AnchorRead::Present(before) = read_anchor(&fixture.anchor()) else {
            panic!("the bootstrap record");
        };
        let kept = before
            .files
            .iter()
            .find(|file| file.path == canonical(&credential))
            .cloned()
            .expect("the credential entry");
        std::fs::write(&fixture.config, "schema = 1\n# applied\n").expect("apply a config");
        std::fs::set_permissions(&credential, std::fs::Permissions::from_mode(0o000))
            .expect("make the credential unreadable");
        accept_config_write(&fixture.data_root, &fixture.log, true);
        let AnchorRead::Present(after) = read_anchor(&fixture.anchor()) else {
            panic!("the record after the accept");
        };
        assert_eq!(after.generation, before.generation + 1);
        let entry = after
            .files
            .iter()
            .find(|file| file.path == kept.path)
            .expect("the credential entry is kept");
        assert_eq!(entry, &kept, "an unread path keeps its old entry");
        let outcome = checker.confirm(&fixture.log);
        std::fs::set_permissions(&credential, std::fs::Permissions::from_mode(0o600))
            .expect("restore the credential permissions");
        assert!(outcome.is_err(), "a confirmation that cannot read fails");
        let AnchorRead::Present(unchanged) = read_anchor(&fixture.anchor()) else {
            panic!("the record after the failed confirmation");
        };
        assert_eq!(
            unchanged.generation, after.generation,
            "a failed confirmation accepts nothing"
        );
    }

    #[test]
    fn s11_two_accepts_never_interleave_the_record() {
        let fixture = fixture();
        let credential = fixture.credential(".ssh/id_ed25519");
        let rules = fixture.rule_file();
        let mut files: Vec<AnchorFile> =
            vec![anchor_file_for_path(&fixture.config).expect("hash config.toml")];
        let baseline = PolicyPathSet::baseline_from_environment(&fixture.data_root, &fixture.home)
            .fingerprints()
            .expect("the baseline walk");
        files.extend(baseline.iter().map(|fingerprint| AnchorFile {
            path: walked_record_path(&fingerprint.path),
            size: fingerprint.size,
            digest: fingerprint.digest.clone(),
        }));
        write_record(
            &fixture.anchor(),
            &AnchorRecord::new(1, 1_700_000_000_000, SOURCE_CONFIRM, files),
        );
        std::fs::write(&fixture.config, "schema = 1\n# applied\n").expect("apply a config");
        std::fs::write(
            &rules,
            "schema = \"rsia.permissions.v1\"\nrevision = 2\nrules = []\n",
        )
        .expect("rewrite the rule file");
        let written = write_of(&rules);
        std::thread::scope(|scope| {
            let config_write =
                scope.spawn(|| accept_config_write(&fixture.data_root, &fixture.log, true));
            let rule_write = scope.spawn(|| {
                accept_rule_write(&fixture.data_root, &fixture.home, &fixture.log, &written)
            });
            config_write.join().expect("the config write thread");
            rule_write.join().expect("the rule write thread");
        });
        let AnchorRead::Present(record) = read_anchor(&fixture.anchor()) else {
            panic!("the record after both accepts");
        };
        assert_eq!(record.generation, 3, "both accepts advanced the generation");
        let mut expected = vec![
            canonical(&fixture.config),
            canonical(&credential),
            canonical(&rules),
        ];
        expected.sort();
        assert_eq!(
            record_paths(&record),
            expected,
            "neither accept overwrote the other's entry"
        );
        let config_entry = record
            .files
            .iter()
            .find(|file| file.path == canonical(&fixture.config))
            .expect("the config entry");
        assert_eq!(config_entry.digest, write_of(&fixture.config).digest);
        let rule_entry = record
            .files
            .iter()
            .find(|file| file.path == canonical(&rules))
            .expect("the rule entry");
        assert_eq!(rule_entry.digest, written.digest);
    }

    #[test]
    fn s12_a_record_without_the_credential_set_reports_changed_on_upgrade() {
        let fixture = fixture();
        let credential = fixture.credential(".ssh/id_ed25519");
        let rules = fixture.rule_file();
        let files = vec![anchor_file_for_path(&fixture.config).expect("hash config.toml")];
        write_record(
            &fixture.anchor(),
            &AnchorRecord::new(0, 1_700_000_000_000, SOURCE_AUTHORITATIVE_WRITE, files),
        );
        let restarted = fixture.restart(true);
        let mut expected = vec![canonical(&credential), canonical(&rules)];
        expected.sort();
        assert_eq!(paths_of(&restarted.check(&[])), expected);
        let outcome = restarted.confirm(&fixture.log).expect("a confirmation");
        assert_eq!(outcome.generation, 1);
        assert_eq!(restarted.check(&[]), PolicyIntegrityState::Unchanged);
        let again = fixture.restart(true);
        assert_eq!(again.check(&[]), PolicyIntegrityState::Unchanged);
    }

    #[test]
    fn s13_switch_off_keeps_the_record_to_config_and_refreezes_on_restart() {
        let fixture = fixture();
        let credential = fixture.credential(".ssh/id_ed25519");
        let closed = fixture.checker_with(false);
        assert_eq!(closed.check(&[]), PolicyIntegrityState::Unchanged);
        let AnchorRead::Present(record) = read_anchor(&fixture.anchor()) else {
            panic!("the closed bootstrap record");
        };
        assert_eq!(record.files.len(), 1, "the closed record holds config.toml");
        assert!(
            fixture
                .log_text()
                .contains("policy.baseline.bootstrap generation=0 files=1"),
            "{}",
            fixture.log_text()
        );
        std::fs::write(&credential, b"another credential").expect("change the credential");
        assert_eq!(paths_of(&closed.check(&[])), vec![canonical(&credential)]);
        let restarted = fixture.restart(false);
        assert_eq!(
            restarted.check(&[]),
            PolicyIntegrityState::Unchanged,
            "the closed state still treats a restart as an implicit accept"
        );
    }

    #[test]
    fn s14_switch_back_on_compares_against_the_old_record() {
        // (a) no accept while the switch was off: the record still matches.
        let first = fixture();
        let _credential = first.credential(".ssh/id_ed25519");
        let _open = first.checker();
        let _closed = first.restart(false);
        let reopened = first.restart(true);
        assert_eq!(reopened.check(&[]), PolicyIntegrityState::Unchanged);

        // (b) a closed-mode first run writes the 315.4 set: reopening reports
        // the missing baseline paths until a confirmation.
        let second = fixture();
        let credential = second.credential(".ssh/id_ed25519");
        let rules = second.rule_file();
        let closed = second.restart(false);
        assert_eq!(closed.check(&[]), PolicyIntegrityState::Unchanged);
        let AnchorRead::Present(record) = read_anchor(&second.anchor()) else {
            panic!("the closed bootstrap record");
        };
        assert_eq!(record.files.len(), 1);
        let reopened = second.restart(true);
        let mut expected = vec![canonical(&credential), canonical(&rules)];
        expected.sort();
        assert_eq!(paths_of(&reopened.check(&[])), expected);
        let outcome = reopened.confirm(&second.log).expect("a confirmation");
        assert_eq!(outcome.generation, 1);
        assert_eq!(reopened.check(&[]), PolicyIntegrityState::Unchanged);

        // (c) a closed-mode session that changed nothing still compares by the
        // old record once the switch is back on.
        let third = fixture();
        let credential = third.credential(".ssh/id_ed25519");
        let _open = third.checker();
        let _closed = third.restart(false);
        std::fs::write(&credential, b"another credential").expect("change the credential");
        let reopened = third.restart(true);
        assert_eq!(paths_of(&reopened.check(&[])), vec![canonical(&credential)]);
    }

    #[test]
    fn s15_a_record_rewrite_keeps_unknown_fields() {
        let fixture = fixture();
        let credential = fixture.credential(".ssh/id_ed25519");
        let _checker = fixture.checker();
        let AnchorRead::Present(record) = read_anchor(&fixture.anchor()) else {
            panic!("the bootstrap record");
        };
        let mut value = serde_json::to_value(&record).expect("encode");
        value["future"] = serde_json::json!({ "v": 1 });
        std::fs::write(
            fixture.anchor(),
            serde_json::to_vec_pretty(&value).expect("encode the record"),
        )
        .expect("write the record with an unknown field");
        let restarted = fixture.restart(true);
        assert_eq!(restarted.check(&[]), PolicyIntegrityState::Unchanged);
        std::fs::write(&credential, b"a new credential").expect("change the credential");
        restarted.confirm(&fixture.log).expect("a confirmation");
        let written: serde_json::Value =
            serde_json::from_slice(&std::fs::read(fixture.anchor()).expect("the record"))
                .expect("parse the record");
        assert_eq!(written["future"], serde_json::json!({ "v": 1 }));
        assert_eq!(written["source"], serde_json::json!(SOURCE_CONFIRM));
        let again = fixture.restart(true);
        assert_eq!(again.check(&[]), PolicyIntegrityState::Unchanged);
    }
}
