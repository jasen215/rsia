//! Process identity and the registry used to reap orphaned host processes.
//!
//! A pid alone is not an identity: the kernel may reuse it after the original
//! process exits. Every recorded process carries a start time read from the
//! platform, and a reaper must match both before it sends a signal.
//!
//! The registry is best effort by contract. A failed write never blocks a
//! spawn; the consequence is an orphan that a later reaper cannot identify.

use std::fs;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::lifecycle;
use crate::tools::shell::types::{ExecutionBackend, NetworkBoundary};
use rsia_protocol::SandboxMode;

/// How long a reap waits between the TERM and KILL rounds.
const REAP_GRACE: Duration = Duration::from_secs(2);
/// How long a reap waits for the group to disappear after KILL.
const REAP_CONFIRM: Duration = Duration::from_secs(5);

/// The daemon's effective uid and gid, when the platform exposes them.
#[must_use]
pub fn current_uid_gid() -> (Option<u32>, Option<u32>) {
    #[cfg(unix)]
    {
        (
            Some(rustix::process::geteuid().as_raw()),
            Some(rustix::process::getegid().as_raw()),
        )
    }
    #[cfg(not(unix))]
    {
        (None, None)
    }
}

/// One process identity: the pid and the platform start time that makes it
/// unique across pid reuse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessIdentity {
    /// The process id at spawn time.
    pub pid: u32,
    /// A platform-specific start time marker. Empty means the platform could
    /// not read one, and the identity must not be used to kill.
    pub start_time: String,
}

impl ProcessIdentity {
    /// Capture the identity of a live process, if the platform exposes one.
    #[must_use]
    pub fn capture(pid: u32) -> Option<Self> {
        let start_time = start_time(pid)?;
        Some(Self { pid, start_time })
    }

    /// Whether this pid still belongs to the process this identity recorded.
    ///
    /// A missing start time is never a match: without it a kill could hit a
    /// reused pid.
    #[must_use]
    pub fn matches(&self) -> bool {
        if self.start_time.is_empty() {
            return false;
        }
        start_time(self.pid).is_some_and(|current| current == self.start_time)
    }
}

/// What one reap attempt did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReapOutcome {
    /// The identity still matched and the process group was signalled.
    Reaped,
    /// The pid now belongs to another process; nothing was signalled.
    IdentityChanged,
    /// The platform could not confirm the identity; nothing was signalled.
    Unverified,
}

/// What one startup or estop reap attempt did in total.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReapReport {
    /// Identities that matched and were signalled.
    pub reaped: usize,
    /// Identities whose pid had been reused; nothing was signalled.
    pub skipped: usize,
    /// Identities the platform could not verify; they stay recorded.
    pub unverified: usize,
    /// The registry could not be read, so no record was examined.
    pub error: Option<String>,
}

impl ReapReport {
    /// Whether the reap completed without an unreadable registry.
    #[must_use]
    pub fn complete(&self) -> bool {
        self.error.is_none()
    }
}

/// The persisted list of host processes this daemon started.
#[derive(Debug)]
pub struct IdentityRegistry {
    path: PathBuf,
    guard: Mutex<()>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct RegistryFile {
    #[serde(default)]
    processes: Vec<ProcessIdentity>,
    /// Persist sessions that outlive the daemon (spec 52.10 §3 rule 7).
    ///
    /// The first array stays the daemon's orphan-reap list; a persist record
    /// is never reaped by `reap_recorded` and is scanned only by the startup
    /// recovery path and estop (spec 52.10 §3 rule 5).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    persist: Vec<PersistRecord>,
}

/// The start-boundary snapshot a persist record carries (spec 52.10 §3 rules
/// 7 and 9, spec 52.14 §3 rule 2).
///
/// It holds the boundary fields the posture guard compares and nothing that
/// changes per turn (the private temp root, the temp roots) or sits outside
/// the guard (command rules, `read_allow`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistPosture {
    /// The sandbox mode grade at start.
    pub sandbox_mode: SandboxMode,
    /// The execution backend at start.
    pub execution: ExecutionBackend,
    /// Whether the file boundary was enforced at start.
    pub files: bool,
    /// How far network egress was bounded at start.
    pub network: NetworkBoundary,
    /// The read roots at start.
    pub read_roots: Vec<PathBuf>,
    /// The writable roots at start (`writable.write_roots()`).
    pub write_roots: Vec<PathBuf>,
    /// The write-mask roots at start.
    pub read_only_roots: Vec<PathBuf>,
}

/// One persist session record (spec 52.10 §3 rule 7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistRecord {
    /// The process session id.
    pub session_id: String,
    /// The owner Session that declared the session.
    pub owner: String,
    /// The child process id.
    pub pid: u32,
    /// The platform start time that makes `pid` unique.
    pub start_time: String,
    /// The launch command, truncated for display.
    pub command_summary: String,
    /// The working directory the command runs in.
    pub cwd: PathBuf,
    /// Wall-clock start time in milliseconds since the Unix epoch.
    pub started_at_ms: u64,
    /// The wall-clock residency or retention deadline in milliseconds.
    pub expires_at_ms: u64,
    /// The session's residency TTL in milliseconds (spec 52.10 §3 rules 3 and
    /// 7).
    #[serde(default)]
    pub ttl_ms: u64,
    /// Whether this is a persist session; always `true`.
    pub persist: bool,
    /// The start-boundary snapshot the posture guard judges against.
    pub posture: PersistPosture,
    /// The merged stdout and stderr file.
    pub output_path: PathBuf,
    /// The companion exit-code file.
    pub exit_path: PathBuf,
    /// The default read cursor watermark in bytes.
    pub watermark: u64,
}

impl IdentityRegistry {
    /// A registry backed by `path`.
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            guard: Mutex::new(()),
        }
    }

    /// The registry below one data root.
    #[must_use]
    pub fn for_data_root(data_root: &Path) -> Self {
        Self::new(data_root.join("run/host_processes.json"))
    }

    /// The registry path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Record one identity. Failures are returned for the caller to log.
    ///
    /// # Errors
    ///
    /// Returns the I/O or serialization error that prevented the write.
    pub fn record(&self, identity: &ProcessIdentity) -> io::Result<()> {
        let _guard = self.lock();
        let mut file = self.read()?;
        if !file
            .processes
            .iter()
            .any(|entry| entry.pid == identity.pid && entry.start_time == identity.start_time)
        {
            file.processes.push(identity.clone());
        }
        self.write(&file)
    }

    /// Forget one identity.
    ///
    /// # Errors
    ///
    /// Returns the I/O error that prevented the write.
    pub fn remove(&self, identity: &ProcessIdentity) -> io::Result<()> {
        let _guard = self.lock();
        let mut file = self.read()?;
        let before = file.processes.len();
        file.processes
            .retain(|entry| entry.pid != identity.pid || entry.start_time != identity.start_time);
        if file.processes.len() == before {
            return Ok(());
        }
        self.write(&file)
    }

    /// Every recorded identity.
    ///
    /// # Errors
    ///
    /// Returns the I/O or decode error that prevented the read.
    pub fn live(&self) -> io::Result<Vec<ProcessIdentity>> {
        let _guard = self.lock();
        Ok(self.read()?.processes)
    }

    /// Record one persist session, replacing a record with the same session id
    /// (spec 52.10 §3 rule 7).
    ///
    /// # Errors
    ///
    /// Returns the I/O or serialization error that prevented the write.
    pub fn record_persist(&self, record: &PersistRecord) -> io::Result<()> {
        let _guard = self.lock();
        let mut file = self.read()?;
        if let Some(existing) = file
            .persist
            .iter_mut()
            .find(|entry| entry.session_id == record.session_id)
        {
            *existing = record.clone();
        } else {
            file.persist.push(record.clone());
        }
        self.write(&file)
    }

    /// Every recorded persist session (spec 52.10 §3 rule 7).
    ///
    /// # Errors
    ///
    /// Returns the I/O or decode error that prevented the read.
    pub fn persist_records(&self) -> io::Result<Vec<PersistRecord>> {
        let _guard = self.lock();
        Ok(self.read()?.persist)
    }

    /// Update one persist record in place (spec 52.10 §3 rule 7).
    ///
    /// Returns whether a record with `session_id` existed.
    ///
    /// # Errors
    ///
    /// Returns the I/O or serialization error that prevented the write.
    pub fn update_persist(
        &self,
        session_id: &str,
        update: impl FnOnce(&mut PersistRecord),
    ) -> io::Result<bool> {
        let _guard = self.lock();
        let mut file = self.read()?;
        let Some(record) = file
            .persist
            .iter_mut()
            .find(|entry| entry.session_id == session_id)
        else {
            return Ok(false);
        };
        let before = record.clone();
        update(record);
        if *record == before {
            return Ok(true);
        }
        self.write(&file)?;
        Ok(true)
    }

    /// Forget one persist session record (spec 52.10 §3 rule 7).
    ///
    /// # Errors
    ///
    /// Returns the I/O error that prevented the write.
    pub fn remove_persist(&self, session_id: &str) -> io::Result<()> {
        let _guard = self.lock();
        let mut file = self.read()?;
        let before = file.persist.len();
        file.persist.retain(|entry| entry.session_id != session_id);
        if file.persist.len() == before {
            return Ok(());
        }
        self.write(&file)
    }

    /// Reap one recorded identity.
    ///
    /// A matching identity is signalled as a process group. A mismatch is
    /// removed without a signal. The platform's inability to confirm the
    /// identity leaves the record in place and reports [`ReapOutcome::Unverified`].
    pub fn reap(&self, identity: &ProcessIdentity) -> ReapOutcome {
        if identity.start_time.is_empty() {
            return ReapOutcome::Unverified;
        }
        if !identity.matches() {
            let _ = self.remove(identity);
            return ReapOutcome::IdentityChanged;
        }
        let report = lifecycle::terminate_group(identity.pid, REAP_GRACE, REAP_CONFIRM);
        let _ = self.remove(identity);
        if report.confirmed_exit {
            ReapOutcome::Reaped
        } else {
            ReapOutcome::Unverified
        }
    }

    /// Reap every recorded identity, returning one outcome per record.
    ///
    /// # Errors
    ///
    /// Returns the I/O or decode error that prevented reading the registry.
    pub fn reap_all(&self) -> io::Result<Vec<ReapOutcome>> {
        let live = self.live()?;
        Ok(live.iter().map(|identity| self.reap(identity)).collect())
    }

    /// Reap every recorded identity and summarize the outcome.
    #[must_use]
    pub fn reap_recorded(&self) -> ReapReport {
        let outcomes = match self.reap_all() {
            Ok(outcomes) => outcomes,
            Err(error) => {
                return ReapReport {
                    error: Some(error.to_string()),
                    ..ReapReport::default()
                };
            }
        };
        let mut report = ReapReport::default();
        for outcome in outcomes {
            match outcome {
                ReapOutcome::Reaped => report.reaped += 1,
                ReapOutcome::IdentityChanged => report.skipped += 1,
                ReapOutcome::Unverified => report.unverified += 1,
            }
        }
        report
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.guard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn read(&self) -> io::Result<RegistryFile> {
        match fs::read(&self.path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(RegistryFile::default()),
            Err(error) => Err(error),
        }
    }

    fn write(&self, file: &RegistryFile) -> io::Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }
        let tmp = self
            .path
            .with_extension(format!("{}.tmp", std::process::id()));
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut handle = options.open(&tmp)?;
        let bytes = serde_json::to_vec(file)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        handle.write_all(&bytes)?;
        handle.sync_all()?;
        match fs::rename(&tmp, &self.path) {
            Ok(()) => Ok(()),
            Err(error) => {
                let _ = fs::remove_file(&tmp);
                Err(error)
            }
        }
    }
}

/// Whether this platform can read a process start time (spec 52.10 §3 rule 7).
///
/// Only Linux and macOS implement it; a persist declaration refuses on any
/// platform where the probe fails.
#[must_use]
pub fn process_start_time_supported() -> bool {
    start_time(std::process::id()).is_some()
}

/// Linux reads field 22 of `/proc/<pid>/stat`; other platforms return `None`.
#[cfg(target_os = "linux")]
fn start_time(pid: u32) -> Option<String> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let tail = stat.rsplit_once(')')?.1;
    let fields: Vec<&str> = tail.split_whitespace().collect();
    // After the command name, the first field is state (field 3), so the
    // process start time (field 22) is at index 19.
    fields.get(19).map(|value| (*value).to_owned())
}

/// macOS reads `pbi_start_tvsec` and `pbi_start_tvusec`.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)] // proc_pidinfo writes into a caller-owned MaybeUninit buffer.
fn start_time(pid: u32) -> Option<String> {
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::uninit();
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: `info` is writable for `size` bytes and the pid comes from the
    // caller. proc_pidinfo does not retain the pointer.
    let written = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if written != size {
        return None;
    }
    // SAFETY: proc_pidinfo reported that it filled the whole structure.
    let info = unsafe { info.assume_init() };
    Some(format!(
        "{}.{:06}",
        info.pbi_start_tvsec, info.pbi_start_tvusec
    ))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn start_time(_pid: u32) -> Option<String> {
    None
}
