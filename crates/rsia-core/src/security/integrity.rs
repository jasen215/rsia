//! Policy store inputs and their placement checks (spec 315.4 §3.1).
//!
//! The policy store decides authorization, so an agent that can write it can
//! grant itself anything. This module names the inputs and refuses to verify a
//! path that is missing, a symlink, a hard-link alias, or inside a writable
//! root, and it captures the identity a later check revalidates. It does not
//! claim OS isolation.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The anchor record's directory under the data root (spec 315.4 §3.1).
const ANCHOR_DIR: &str = "state";
/// The anchor record file name (spec 315.4 §3.1, 325.1 §3.1.1).
pub const ANCHOR_FILE: &str = "policy-baseline.json";
/// The only anchor schema this build reads (325.1 §3.1.1).
pub const ANCHOR_SCHEMA_V1: u32 = 1;
/// The record's `source` for a first-run freeze (325.1 §3.3.5).
pub const SOURCE_BOOTSTRAP: &str = "bootstrap";
/// The record's `source` for a daemon authoritative config write.
pub const SOURCE_AUTHORITATIVE_WRITE: &str = "authoritative_write";
/// The record's `source` for an operator reconfirmation (spec 325 §3.4.4).
pub const SOURCE_CONFIRM: &str = "confirm";

/// The required policy store inputs (spec 315.4 §3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrityInputs {
    /// `data_root/config.toml`.
    pub config: PathBuf,
    /// The daemon binary.
    pub binary: PathBuf,
    /// `data_root/state/policy-baseline.json`.
    pub anchor: PathBuf,
}

impl IntegrityInputs {
    /// The inputs of a daemon whose data root is `data_root`.
    #[must_use]
    pub fn for_daemon(data_root: &Path, binary: PathBuf) -> Self {
        Self {
            config: data_root.join("config.toml"),
            binary,
            anchor: anchor_path(data_root),
        }
    }

    /// The paths the anchor record holds digests for (spec 315.4 §3.1).
    ///
    /// Only the configuration is digested. The daemon binary is checked by
    /// placement and identity instead: hashing a debug-sized binary on every
    /// data root would make a fresh start pay for tens of megabytes of reads,
    /// and a moved identity already fails closed.
    #[must_use]
    pub fn recorded_paths(&self) -> [&Path; 1] {
        [self.config.as_path()]
    }

    /// The paths checked by placement, identity and the anchor digest.
    #[must_use]
    pub fn tracked_paths(&self) -> [&Path; 2] {
        [self.config.as_path(), self.binary.as_path()]
    }
}

/// The anchor record path under `data_root` (spec 315.4 §3.1).
#[must_use]
pub fn anchor_path(data_root: &Path) -> PathBuf {
    data_root.join(ANCHOR_DIR).join(ANCHOR_FILE)
}

/// The optional rule files below `data_root` (spec 315.4 §3.1).
///
/// These may legitimately be absent; when they exist they carry authorization
/// and are checked like the required inputs. Only the first workspace level is
/// enumerated, so the walk stays proportional to the workspace count. The
/// fingerprint baseline (`PolicyPathSet::baseline_from_environment`) walks the
/// same tree recursively; this set tracks identities, that one tracks digests.
#[must_use]
pub fn optional_rule_files(data_root: &Path) -> Vec<PathBuf> {
    let mut paths = vec![data_root.join("permissions.toml")];
    let workspaces = data_root.join("workspaces");
    let Ok(entries) = std::fs::read_dir(&workspaces) else {
        return paths;
    };
    let mut directories: Vec<PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.is_dir())
        .collect();
    directories.sort();
    for directory in directories {
        paths.push(directory.join("PERMISSIONS.toml"));
        paths.push(directory.join("WORKSPACE.md"));
    }
    paths
}

/// What a checked path is, as the kernel reports it now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathIdentity {
    /// Device number.
    pub dev: u64,
    /// Inode number.
    pub ino: u64,
    /// Hard-link count.
    pub nlink: u64,
    /// Size in bytes.
    pub size: u64,
    /// Last modification time in nanoseconds since the Unix epoch.
    pub modified_ns: u128,
    /// Last status-change time in nanoseconds since the Unix epoch.
    pub ctime_ns: u128,
}

impl PathIdentity {
    /// Captures the identity fields, or `None` where the platform has none
    /// (the caller then fails closed, spec 315.4 §3.1).
    #[must_use]
    pub fn capture(metadata: &std::fs::Metadata) -> Option<Self> {
        imp::capture(metadata)
    }
}

/// A path that passed the placement check, with the identity to revalidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedInput {
    /// The path as it was checked.
    pub path: PathBuf,
    /// Its identity at the check.
    pub identity: PathIdentity,
}

/// Why a policy store input was refused (spec 315.4 §3.1).
///
/// Every variant means the same thing to a caller: stop new authorization and
/// ask the operator to look. The message never carries file contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlacementError {
    /// The path does not exist.
    Missing(PathBuf),
    /// The path is a symbolic link.
    Symlink(PathBuf),
    /// The path is neither a regular file nor a directory.
    NotRegular(PathBuf),
    /// A regular file has more than one hard link.
    HardLinkAlias {
        /// The path.
        path: PathBuf,
        /// The link count the kernel reported.
        nlink: u64,
    },
    /// The resolved path sits inside a writable root.
    WithinWritableRoot {
        /// The path.
        path: PathBuf,
        /// The writable root that contains it.
        root: PathBuf,
    },
    /// The path identity moved between two checks.
    IdentityChanged(PathBuf),
    /// The platform cannot report path identity, so the check cannot prove
    /// anything.
    Unsupported,
    /// The filesystem refused the inspection.
    Io {
        /// The path.
        path: PathBuf,
        /// The stable error kind.
        detail: String,
    },
}

impl std::fmt::Display for PlacementError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing(path) => write!(formatter, "{} is missing", path.display()),
            Self::Symlink(path) => write!(formatter, "{} is a symbolic link", path.display()),
            Self::NotRegular(path) => {
                write!(
                    formatter,
                    "{} is neither a regular file nor a directory",
                    path.display()
                )
            }
            Self::HardLinkAlias { path, nlink } => {
                write!(formatter, "{} has {nlink} hard links", path.display())
            }
            Self::WithinWritableRoot { path, root } => {
                write!(
                    formatter,
                    "{} resolves inside writable root {}",
                    path.display(),
                    root.display()
                )
            }
            Self::IdentityChanged(path) => {
                write!(formatter, "{} changed between checks", path.display())
            }
            Self::Unsupported => write!(
                formatter,
                "path identity is not verifiable on this platform"
            ),
            Self::Io { path, detail } => {
                write!(
                    formatter,
                    "{} could not be inspected: {detail}",
                    path.display()
                )
            }
        }
    }
}

impl std::error::Error for PlacementError {}

/// Checks every path and returns the identity to revalidate later.
///
/// The order is fixed: the path must exist and not be a symlink, a regular
/// file must have one link, and the resolved path must sit outside every
/// writable root (spec 315.4 §3.1).
///
/// # Errors
///
/// Returns the first [`PlacementError`]; a caller that cannot prove the input
/// is inside the place it expects must fail closed.
pub fn verify_placement(
    paths: &[&Path],
    writable_roots: &[PathBuf],
) -> Result<Vec<VerifiedInput>, PlacementError> {
    verify(paths, writable_roots, false)
}

/// Checks the paths that exist and skips the ones that do not.
///
/// # Errors
///
/// Returns a [`PlacementError`] for a path that exists and fails the check.
pub fn verify_optional(
    paths: &[PathBuf],
    writable_roots: &[PathBuf],
) -> Result<Vec<VerifiedInput>, PlacementError> {
    let borrowed: Vec<&Path> = paths.iter().map(PathBuf::as_path).collect();
    verify(&borrowed, writable_roots, true)
}

/// The shared placement walk; `skip_missing` turns a path that does not exist
/// into a skip instead of a failure.
fn verify(
    paths: &[&Path],
    writable_roots: &[PathBuf],
    skip_missing: bool,
) -> Result<Vec<VerifiedInput>, PlacementError> {
    let roots = resolved_roots(writable_roots);
    let mut verified = Vec::with_capacity(paths.len());
    for path in paths {
        match inspect(path, &roots) {
            Ok(input) => verified.push(input),
            Err(PlacementError::Missing(_)) if skip_missing => {}
            Err(error) => return Err(error),
        }
    }
    Ok(verified)
}

/// Re-checks one verified path and refuses a moved identity.
///
/// # Errors
///
/// Returns the placement failure, or [`PlacementError::IdentityChanged`] when
/// the path is no longer the file that was verified.
pub fn revalidate(
    verified: &VerifiedInput,
    writable_roots: &[PathBuf],
) -> Result<(), PlacementError> {
    let roots = resolved_roots(writable_roots);
    let fresh = inspect(&verified.path, &roots)?;
    if fresh.identity != verified.identity {
        return Err(PlacementError::IdentityChanged(verified.path.clone()));
    }
    Ok(())
}

/// The writable roots, resolved once per check.
fn resolved_roots(writable_roots: &[PathBuf]) -> Vec<PathBuf> {
    writable_roots
        .iter()
        .map(|root| std::fs::canonicalize(root).unwrap_or_else(|_| root.clone()))
        .collect()
}

fn inspect(path: &Path, resolved_roots: &[PathBuf]) -> Result<VerifiedInput, PlacementError> {
    let metadata = std::fs::symlink_metadata(path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            PlacementError::Missing(path.to_path_buf())
        } else {
            PlacementError::Io {
                path: path.to_path_buf(),
                detail: error.kind().to_string(),
            }
        }
    })?;
    if metadata.file_type().is_symlink() {
        return Err(PlacementError::Symlink(path.to_path_buf()));
    }
    if !metadata.is_file() && !metadata.is_dir() {
        return Err(PlacementError::NotRegular(path.to_path_buf()));
    }
    let identity = PathIdentity::capture(&metadata).ok_or(PlacementError::Unsupported)?;
    if metadata.is_file() && identity.nlink != 1 {
        return Err(PlacementError::HardLinkAlias {
            path: path.to_path_buf(),
            nlink: identity.nlink,
        });
    }
    let canonical = std::fs::canonicalize(path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            PlacementError::Missing(path.to_path_buf())
        } else {
            PlacementError::Io {
                path: path.to_path_buf(),
                detail: error.kind().to_string(),
            }
        }
    })?;
    for root in resolved_roots {
        if canonical.starts_with(root) {
            return Err(PlacementError::WithinWritableRoot {
                path: canonical,
                root: root.clone(),
            });
        }
    }
    Ok(VerifiedInput {
        path: path.to_path_buf(),
        identity,
    })
}

/// One accepted file in the anchor record (325.1 §3.1.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorFile {
    /// Canonical absolute path, `/` separated.
    pub path: String,
    /// Size in bytes.
    pub size: u64,
    /// Lowercase hex SHA-256 of the file bytes.
    pub digest: String,
}

/// The accepted-baseline anchor record (spec 315.4 §3.1, 325.1 §3.1.1).
///
/// `schema` and `files` are required; the other fields only serve diagnostics
/// and are defaulted so an older record keeps reading. Fields a newer build
/// wrote are kept on rewrite (spec 325.1 §3.1.5), so a rolled-back build does
/// not erase them; an empty set adds no keys to the encoding.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnchorRecord {
    /// Record schema; only [`ANCHOR_SCHEMA_V1`] is read.
    pub schema: u32,
    /// The accepted baseline generation, for diagnostics.
    #[serde(default)]
    pub generation: u64,
    /// When the baseline was accepted, Unix milliseconds.
    #[serde(default)]
    pub accepted_at: u64,
    /// Which path accepted it: `bootstrap`, `authoritative_write` or `confirm`.
    #[serde(default)]
    pub source: String,
    /// The complete accepted file set, sorted by path.
    pub files: Vec<AnchorFile>,
    /// Fields this build does not know, written back unchanged.
    #[serde(flatten)]
    extra: BTreeMap<String, serde_json::Value>,
}

impl AnchorRecord {
    /// Builds a record whose files are sorted by path.
    #[must_use]
    pub fn new(
        generation: u64,
        accepted_at: u64,
        source: &str,
        mut files: Vec<AnchorFile>,
    ) -> Self {
        files.sort_by(|left, right| left.path.cmp(&right.path));
        Self {
            schema: ANCHOR_SCHEMA_V1,
            generation,
            accepted_at,
            source: source.to_owned(),
            files,
            extra: BTreeMap::new(),
        }
    }

    /// Copies the fields this build does not know from the record being
    /// replaced (spec 325.1 §3.1.5).
    ///
    /// A rewrite is a read-modify-write: a rolled-back build must not erase
    /// the fields a newer build wrote, so an acceptance carries them over.
    pub fn keep_unknown_fields_from(&mut self, previous: &Self) {
        self.extra = previous.extra.clone();
    }
}

/// What reading the anchor record found (spec 315.4 §3.1, 325.1 §3.3.4).
#[derive(Debug, Clone, PartialEq)]
pub enum AnchorRead {
    /// The record does not exist: a first run.
    Absent,
    /// The record parsed and its schema is known.
    Present(AnchorRecord),
    /// The record exists but cannot be used: fail closed.
    Unusable(String),
}

/// How the accepted set compares with the current inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorComparison {
    /// Every recorded file is present with the same size and digest.
    Match,
    /// These paths were added, removed or changed, sorted.
    Mismatch(Vec<String>),
}

/// Reads the anchor record at `path`.
///
/// Only a missing file is [`AnchorRead::Absent`]; an unreadable, malformed or
/// unknown-schema record is [`AnchorRead::Unusable`], never a first run
/// (325.1 §3.3.4, spec 315.4 §3.1).
#[must_use]
pub fn read_anchor(path: &Path) -> AnchorRead {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return AnchorRead::Absent,
        Err(error) => {
            return AnchorRead::Unusable(format!(
                "the anchor record could not be read: {}",
                error.kind()
            ));
        }
    };
    let mut record: AnchorRecord = match serde_json::from_slice(&bytes) {
        Ok(record) => record,
        Err(error) => {
            return AnchorRead::Unusable(format!("the anchor record is malformed: {error}"));
        }
    };
    if record.schema != ANCHOR_SCHEMA_V1 {
        return AnchorRead::Unusable(format!(
            "the anchor record schema {} is not supported",
            record.schema
        ));
    }
    record
        .files
        .sort_by(|left, right| left.path.cmp(&right.path));
    AnchorRead::Present(record)
}

/// Hashes `path` into one accepted-file entry.
///
/// # Errors
///
/// Returns a [`PlacementError`] when the path cannot be resolved or read.
pub fn anchor_file_for_path(path: &Path) -> Result<AnchorFile, PlacementError> {
    let canonical =
        std::fs::canonicalize(path).map_err(|_| PlacementError::Missing(path.to_path_buf()))?;
    let bytes = std::fs::read(&canonical).map_err(|error| PlacementError::Io {
        path: path.to_path_buf(),
        detail: error.kind().to_string(),
    })?;
    Ok(AnchorFile {
        path: unify(&canonical),
        size: bytes.len() as u64,
        digest: hex_digest(&bytes),
    })
}

/// Compares the accepted set with the current inputs.
///
/// Only `(path, size, digest)` takes part; the reported paths are sorted and
/// carry no contents (spec 315.4 §3.1, 325.1 §3.1.4).
#[must_use]
pub fn compare_anchor(record: &AnchorRecord, current: &[AnchorFile]) -> AnchorComparison {
    let mut expected: Vec<&AnchorFile> = record.files.iter().collect();
    expected.sort_by(|left, right| left.path.cmp(&right.path));
    let mut actual: Vec<&AnchorFile> = current.iter().collect();
    actual.sort_by(|left, right| left.path.cmp(&right.path));
    let mut paths = Vec::new();
    let mut left = expected.into_iter().peekable();
    let mut right = actual.into_iter().peekable();
    while let (Some(want), Some(have)) = (left.peek(), right.peek()) {
        match want.path.cmp(&have.path) {
            std::cmp::Ordering::Less => {
                paths.push(want.path.clone());
                left.next();
            }
            std::cmp::Ordering::Greater => {
                paths.push(have.path.clone());
                right.next();
            }
            std::cmp::Ordering::Equal => {
                if want.size != have.size || want.digest != have.digest {
                    paths.push(want.path.clone());
                }
                left.next();
                right.next();
            }
        }
    }
    for want in left {
        paths.push(want.path.clone());
    }
    for have in right {
        paths.push(have.path.clone());
    }
    paths.sort();
    paths.dedup();
    if paths.is_empty() {
        AnchorComparison::Match
    } else {
        AnchorComparison::Mismatch(paths)
    }
}

/// Lowercase hex SHA-256 of `bytes`.
#[must_use]
pub fn hex_digest(bytes: &[u8]) -> String {
    crate::surface::sha256_hex_parts(&[bytes])
}

/// The anchor record's form of `path`: the canonical absolute path with `/`
/// separators (spec 325 §3.3.2).
///
/// The record holds no other path form, so a caller naming a path in a record
/// entry (an accepted rule-file write, a baseline fingerprint) uses this
/// function and compares like with like. A path that no longer resolves keeps
/// the form it was given.
#[must_use]
pub fn record_path(path: &Path) -> String {
    let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    unify(&canonical)
}

/// The anchor record's form of a path the policy-baseline walk produced
/// (spec 325.1 §3.1.1).
///
/// The walk starts at a canonical root and joins entry names, so the path is
/// absolute already. It is not resolved again: a credential file that is a
/// symbolic link keeps the spelling its own walk reports, so the start-up
/// baseline taken from the record names it the same way as a later walk.
#[must_use]
pub fn walked_record_path(path: &Path) -> String {
    unify(path)
}

fn unify(path: &Path) -> String {
    let text = path.to_string_lossy();
    if text.contains('\\') {
        text.replace('\\', "/")
    } else {
        text.into_owned()
    }
}

#[cfg(unix)]
mod imp {
    use std::os::unix::fs::MetadataExt;

    use super::PathIdentity;

    pub(super) fn capture(metadata: &std::fs::Metadata) -> Option<PathIdentity> {
        Some(PathIdentity {
            dev: metadata.dev(),
            ino: metadata.ino(),
            nlink: metadata.nlink(),
            size: metadata.len(),
            modified_ns: nanos(metadata.mtime(), metadata.mtime_nsec()),
            ctime_ns: nanos(metadata.ctime(), metadata.ctime_nsec()),
        })
    }

    fn nanos(seconds: i64, fraction: i64) -> u128 {
        let seconds = u128::try_from(seconds).unwrap_or(0);
        let fraction = u128::try_from(fraction).unwrap_or(0);
        seconds
            .saturating_mul(1_000_000_000)
            .saturating_add(fraction)
    }
}

#[cfg(not(unix))]
mod imp {
    use super::PathIdentity;

    pub(super) fn capture(_metadata: &std::fs::Metadata) -> Option<PathIdentity> {
        None
    }
}
