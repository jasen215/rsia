//! The daemon-side policy baseline and accepted-baseline anchor
//! (spec 268 §8, spec 315.4 §3.1).
//!
//! Host execution removes filesystem isolation, so the shell path cannot
//! assume the files that decide authorization are unchanged. Each data root
//! keeps one baseline: the rule-file fingerprints it froze (spec 268 §8) and
//! the accepted-baseline anchor record (spec 315.4 §3.1). A check re-verifies
//! the policy store placement and identities before it compares digests;
//! anything it cannot prove fails closed. This is a change detector, not an OS
//! boundary.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::UNIX_EPOCH;

use rsia_core::security::integrity::{
    AnchorComparison, AnchorFile, AnchorRead, AnchorRecord, IntegrityInputs, PlacementError,
    SOURCE_AUTHORITATIVE_WRITE, SOURCE_BOOTSTRAP, VerifiedInput, anchor_file_for_path,
    compare_anchor, optional_rule_files, read_anchor, revalidate, verify_optional,
    verify_placement,
};
use rsia_core::tools::shell::{
    PolicyFingerprint, PolicyIntegrity, PolicyIntegrityState, PolicyPathSet, changed_fingerprints,
};
use rsia_storage::paths::PlatformFs;

use crate::log::{DaemonLog, unix_millis};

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
    /// Checked by placement and identity only; a moved identity fails closed.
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

/// The paths and baseline one turn checks.
pub struct DaemonPolicyIntegrity {
    paths: PolicyPathSet,
    baseline: Mutex<Vec<PolicyFingerprint>>,
    unavailable: Option<String>,
    inputs: Option<IntegrityInputs>,
    anchor: Mutex<AnchorState>,
}

impl DaemonPolicyIntegrity {
    /// Returns the process-wide baseline for `data_root`, freezing it once.
    ///
    /// The first call for a data root reads the accepted-baseline anchor. A
    /// missing anchor is a first run: the current inputs are frozen, the record
    /// is written and one `policy.baseline.bootstrap` line is logged
    /// (spec 315.4 §3.1, 325.1 §3.3.5).
    #[must_use]
    pub fn shared(data_root: &Path, home: &Path, log: &DaemonLog) -> Arc<Self> {
        Self::shared_with_binary(data_root, home, log, || {
            std::env::current_exe()
                .map_err(|error| format!("the daemon binary could not be located: {error}"))
        })
    }

    /// The shared checker over a lazily resolved binary path.
    ///
    /// The binary is only located on a cache miss, so a steady-state call pays
    /// one map lookup and no syscall.
    fn shared_with_binary(
        data_root: &Path,
        home: &Path,
        log: &DaemonLog,
        binary: impl FnOnce() -> Result<PathBuf, String>,
    ) -> Arc<Self> {
        let baselines = BASELINES.get_or_init(|| Mutex::new(HashMap::new()));
        let mut guard = baselines
            .lock()
            .expect("the baseline cache is not poisoned");
        if let Some(existing) = guard.get(data_root) {
            return Arc::clone(existing);
        }
        let integrity = Arc::new(Self::build(data_root, home, log, binary));
        guard.insert(data_root.to_path_buf(), Arc::clone(&integrity));
        integrity
    }

    /// A checker that reports its baseline as unavailable.
    fn unavailable(reason: String) -> Self {
        Self {
            paths: PolicyPathSet::default(),
            baseline: Mutex::new(Vec::new()),
            unavailable: Some(reason),
            inputs: None,
            anchor: Mutex::new(AnchorState::default()),
        }
    }

    fn build(
        data_root: &Path,
        home: &Path,
        log: &DaemonLog,
        binary: impl FnOnce() -> Result<PathBuf, String>,
    ) -> Self {
        match Self::try_build(data_root, home, log, binary) {
            Ok(integrity) => integrity,
            Err(reason) => {
                log.warn(&format!(
                    "policy store integrity check is unavailable: {reason}"
                ));
                Self::unavailable(reason)
            }
        }
    }

    fn try_build(
        data_root: &Path,
        home: &Path,
        log: &DaemonLog,
        binary: impl FnOnce() -> Result<PathBuf, String>,
    ) -> Result<Self, String> {
        let paths = PolicyPathSet::baseline_from_environment(data_root, home);
        let baseline = match paths.fingerprints() {
            Ok(baseline) => baseline,
            Err(error) => return Err(error.to_string()),
        };
        let binary = binary()?;
        let inputs = IntegrityInputs::for_daemon(data_root, binary);
        let tracked_paths = inputs.tracked_paths();
        let verified_tracked = match verify_placement(&tracked_paths, &[]) {
            Ok(verified) => verified,
            Err(error) => return Err(error.to_string()),
        };
        let mut tracked: Vec<Tracked> = Vec::new();
        for verified in verified_tracked {
            let role = if verified.path == inputs.config {
                Role::Digest
            } else {
                Role::Identity
            };
            let digest = if role == Role::Digest {
                match anchor_file_for_path(&verified.path) {
                    Ok(file) => Some(file),
                    Err(error) => return Err(error.to_string()),
                }
            } else {
                None
            };
            tracked.push(Tracked {
                verified,
                role,
                digest,
            });
        }
        let record = match read_anchor(&inputs.anchor) {
            AnchorRead::Absent => {
                let files: Vec<AnchorFile> = tracked
                    .iter()
                    .filter_map(|entry| entry.digest.clone())
                    .collect();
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
                record
            }
            AnchorRead::Present(record) => record,
            AnchorRead::Unusable(reason) => return Err(reason),
        };
        let optional = match verify_optional(&optional_rule_files(data_root), &[]) {
            Ok(optional) => optional,
            Err(error) => return Err(error.to_string()),
        };
        for verified in optional {
            tracked.push(Tracked {
                verified,
                role: Role::Mutable,
                digest: None,
            });
        }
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
        Ok(Self {
            paths,
            baseline: Mutex::new(baseline),
            unavailable: None,
            inputs: Some(inputs),
            anchor: Mutex::new(AnchorState {
                record: Some(record),
                tracked,
            }),
        })
    }

    /// Re-checks the tracked paths and refreshes a moved digest.
    fn refresh(
        &self,
        state: &mut AnchorState,
        index: usize,
        writable_roots: &[PathBuf],
    ) -> Result<(), String> {
        let path = state.tracked[index].verified.path.clone();
        // `verify_placement` returns one entry per input path.
        let mut fresh = verify_placement(&[path.as_path()], writable_roots)
            .map_err(|error| error.to_string())?;
        let verified = fresh
            .pop()
            .ok_or_else(|| format!("{} could not be verified", path.display()))?;
        state.tracked[index].verified = verified;
        if state.tracked[index].role == Role::Digest {
            let digest = anchor_file_for_path(&path).map_err(|error| error.to_string())?;
            state.tracked[index].digest = Some(digest);
        }
        Ok(())
    }

    /// Accepts a daemon-side `config.toml` write into the anchor
    /// (spec 315.4 §3.1, 325.1 §3.3.2).
    fn accept_current(&self, log: &DaemonLog) {
        let Some(inputs) = &self.inputs else {
            return;
        };
        let mut state = self
            .anchor
            .lock()
            .expect("the anchor state is not poisoned");
        let generation = state.record.as_ref().map_or(0, |record| record.generation);
        let Some(record) = accept_record(inputs, generation, log) else {
            return;
        };
        for index in 0..state.tracked.len() {
            if state.tracked[index].role == Role::Identity {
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
                .tracked
                .iter_mut()
                .find(|entry| entry.verified.path == verified.path)
            {
                Some(entry) => entry.verified = verified,
                None => state.tracked.push(Tracked {
                    verified,
                    role: Role::Mutable,
                    digest: None,
                }),
            }
        }
        state.record = Some(record);
    }
}

impl PolicyIntegrity for DaemonPolicyIntegrity {
    fn check(&self, writable_roots: &[PathBuf]) -> PolicyIntegrityState {
        if let Some(reason) = &self.unavailable {
            return PolicyIntegrityState::Unavailable(reason.clone());
        }
        let mut changed: Vec<PolicyFingerprint> = Vec::new();
        {
            let mut state = self
                .anchor
                .lock()
                .expect("the anchor state is not poisoned");
            for index in 0..state.tracked.len() {
                match revalidate(&state.tracked[index].verified, writable_roots) {
                    Ok(()) => {}
                    Err(PlacementError::IdentityChanged(_)) => {
                        if state.tracked[index].role == Role::Identity {
                            // The binary moved: fail closed until the operator
                            // accepts a new anchor (spec 315.4 §3.1).
                            let path = state.tracked[index].verified.path.clone();
                            changed.push(fingerprint_of(&path, String::new()));
                        } else if let Err(reason) = self.refresh(&mut state, index, writable_roots)
                        {
                            return PolicyIntegrityState::Unavailable(reason);
                        }
                    }
                    Err(error) => return PolicyIntegrityState::Unavailable(error.to_string()),
                }
            }
            if let Some(record) = &state.record {
                let current: Vec<AnchorFile> = state
                    .tracked
                    .iter()
                    .filter_map(|entry| entry.digest.clone())
                    .collect();
                if let AnchorComparison::Mismatch(paths) = compare_anchor(record, &current) {
                    for path in paths {
                        changed.push(fingerprint_for(&state.tracked, &path));
                    }
                }
            }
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
        changed.extend(changed_fingerprints(&baseline, current));
        changed.sort_by(|left, right| left.path.cmp(&right.path));
        changed.dedup_by(|left, right| left.path == right.path);
        if changed.is_empty() {
            PolicyIntegrityState::Unchanged
        } else {
            PolicyIntegrityState::Changed(changed)
        }
    }
}

/// Accepts a daemon-side `config.toml` write into the anchor.
///
/// When a checker for `data_root` already exists its view is refreshed;
/// otherwise the record on disk is rewritten when one exists, so the next
/// start does not read the daemon's own write as tampering
/// (spec 315.4 §3.1).
pub(crate) fn accept_config_write(data_root: &Path, log: &DaemonLog) {
    let baselines = BASELINES.get_or_init(|| Mutex::new(HashMap::new()));
    let cached = baselines
        .lock()
        .ok()
        .and_then(|guard| guard.get(data_root).cloned());
    if let Some(integrity) = cached {
        integrity.accept_current(log);
        return;
    }
    let Ok(binary) = std::env::current_exe() else {
        return;
    };
    let inputs = IntegrityInputs::for_daemon(data_root, binary);
    let AnchorRead::Present(record) = read_anchor(&inputs.anchor) else {
        return;
    };
    accept_record(&inputs, record.generation, log);
}

/// Rebuilds the anchor record from the current inputs and writes it.
///
/// Returns the accepted record even when the write fails: the acceptance holds
/// in memory and the next acceptance catches the record up (325.1 §3.1.3).
fn accept_record(
    inputs: &IntegrityInputs,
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
    let record = AnchorRecord::new(generation, now_millis(), SOURCE_AUTHORITATIVE_WRITE, files);
    if let Err(error) = write_anchor(&inputs.anchor, &record) {
        log.warn(&format!(
            "the policy baseline anchor could not be recorded: {error}"
        ));
    }
    Some(record)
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

    struct Fixture {
        _root: tempfile::TempDir,
        data_root: PathBuf,
        home: PathBuf,
        log: DaemonLog,
        log_path: PathBuf,
        config: PathBuf,
        binary: PathBuf,
    }

    /// Whether this process ignores the directory mode bits: uid 0, which
    /// includes the Linux `unshare -rn` network wrapper, where the runner is
    /// mapped to uid 0 inside the new user namespace and holds
    /// CAP_DAC_OVERRIDE. A mode-0o500 state directory is still writable there,
    /// so the two tests that inject a write failure that way have nothing to
    /// observe and return early, as `crates/rsia-storage/tests/daemon_lock.rs`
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
        let log = DaemonLog::open_with_level(&logs, LogLevel::Info).expect("the log");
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
            DaemonPolicyIntegrity::shared_with_binary(
                &self.data_root,
                &self.home,
                &self.log,
                || Ok(self.binary.clone()),
            )
        }

        fn anchor(&self) -> PathBuf {
            rsia_core::security::integrity::anchor_path(&self.data_root)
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
        accept_config_write(&fixture.data_root, &fixture.log);
        assert_eq!(checker.check(&[]), PolicyIntegrityState::Unchanged);
        let AnchorRead::Present(record) = read_anchor(&fixture.anchor()) else {
            panic!("the anchor record exists");
        };
        assert_eq!(record.source, SOURCE_AUTHORITATIVE_WRITE);
        assert_eq!(record.generation, 0);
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
        accept_config_write(&fixture.data_root, &fixture.log);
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
        accept_config_write(&fixture.data_root, &fixture.log);
        assert!(!fixture.anchor().exists(), "the first run owns the record");
    }
}
