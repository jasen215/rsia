//! The content-addressed blob store under `blobs/<hash[0..2]>/<hash>`.
//!
//! The store shares its directory with the turn-context payload bodies (spec 5
//! §7). A write is atomic, a read is a verification read, and a missing or
//! mismatched body is a typed failure rather than an empty vector.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use rsia_core::StorageError;
use rsia_core::context::blob_of;
use rsia_protocol::BlobRef;

use crate::paths::fs::create_dir_all_private;
use crate::paths::{DataPaths, LayoutError, PlatformFs};

/// The content-addressed path of one blob.
#[must_use]
pub fn blob_path(paths: &DataPaths, hash: &BlobRef) -> PathBuf {
    let hex = hash.as_str();
    paths.blobs.join(&hex[..2]).join(hex)
}

/// A blob store over one data root.
#[derive(Debug, Clone)]
pub struct BlobStore {
    paths: DataPaths,
}

impl BlobStore {
    /// A store over resolved data paths.
    #[must_use]
    pub fn new(paths: DataPaths) -> Self {
        Self { paths }
    }

    /// Store `bytes` and return their SHA-256 reference.
    ///
    /// An existing blob whose digest still matches is never rewritten, so the
    /// same content always occupies one file.
    ///
    /// # Errors
    ///
    /// Returns an I/O failure when the directory or file cannot be written.
    pub fn put(&self, bytes: &[u8]) -> Result<BlobRef, StorageError> {
        let hash = blob_of(bytes);
        let path = blob_path(&self.paths, &hash);
        if fs::read(&path).is_ok_and(|current| blob_of(&current) == hash) {
            return Ok(hash);
        }
        let parent = path.parent().ok_or_else(|| StorageError::Io {
            path: path.clone(),
            detail: "blob path has no parent directory".into(),
        })?;
        create_dir_all_private(parent).map_err(layout_error)?;
        PlatformFs::write_atomic(&path, bytes).map_err(layout_error)?;
        Ok(hash)
    }

    /// Read one blob and verify it against its reference.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::BlobNotFound`] when no file exists and
    /// [`StorageError::BlobCorrupt`] when the bytes hash to something else.
    pub fn get(&self, hash: &BlobRef) -> Result<Vec<u8>, StorageError> {
        let path = blob_path(&self.paths, hash);
        match fs::read(&path) {
            Ok(bytes) if blob_of(&bytes) == *hash => Ok(bytes),
            Ok(_) => Err(StorageError::BlobCorrupt { blob: hash.clone() }),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                Err(StorageError::BlobNotFound { blob: hash.clone() })
            }
            Err(error) => Err(io_error(&path, error)),
        }
    }

    /// The byte length of one blob.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::BlobNotFound`] when the file does not exist.
    pub fn size(&self, hash: &BlobRef) -> Result<u64, StorageError> {
        let path = blob_path(&self.paths, hash);
        match fs::metadata(&path) {
            Ok(metadata) => Ok(metadata.len()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                Err(StorageError::BlobNotFound { blob: hash.clone() })
            }
            Err(error) => Err(io_error(&path, error)),
        }
    }

    /// Every blob currently on disk, sorted.
    ///
    /// Files whose names are not blob references are ignored, so a stray file
    /// never becomes a sweep target.
    ///
    /// # Errors
    ///
    /// Returns an I/O failure when the tree cannot be read.
    pub fn hashes(&self) -> Result<Vec<BlobRef>, StorageError> {
        let entries = match fs::read_dir(&self.paths.blobs) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(io_error(&self.paths.blobs, error)),
        };
        let mut hashes = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|error| io_error(&self.paths.blobs, error))?;
            let bucket = entry.path();
            if !bucket.is_dir() {
                continue;
            }
            let Some(bucket_name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if bucket_name.len() != 2 {
                continue;
            }
            let files = match fs::read_dir(&bucket) {
                Ok(files) => files,
                Err(error) => return Err(io_error(&bucket, error)),
            };
            for file in files {
                let file = file.map_err(|error| io_error(&bucket, error))?;
                if !file.path().is_file() {
                    continue;
                }
                let Some(name) = file.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                if let Ok(hash) = BlobRef::parse(&name) {
                    hashes.push(hash);
                }
            }
        }
        hashes.sort();
        Ok(hashes)
    }

    /// Remove one blob. A missing blob is not an error.
    ///
    /// # Errors
    ///
    /// Returns an I/O failure other than a missing file.
    pub fn delete(&self, hash: &BlobRef) -> Result<bool, StorageError> {
        let path = blob_path(&self.paths, hash);
        match fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(io_error(&path, error)),
        }
    }
}

/// The result of one offline sweep.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct GcReport {
    /// Blobs deleted, or that would be deleted in a dry run.
    pub removed: usize,
    /// Blobs the reference set keeps.
    pub kept: usize,
    /// Bytes reclaimed, computed the same way in a dry run.
    pub bytes_freed: u64,
    /// Whether nothing was deleted.
    pub dry_run: bool,
}

/// Collect every blob reference reachable from `value`.
///
/// Any string that parses as a blob reference counts, at any depth. The sweep
/// therefore keeps a blob named in an event, a payload manifest, or a snapshot
/// manifest without understanding any of those formats.
pub fn collect_blob_refs(value: &serde_json::Value, out: &mut std::collections::BTreeSet<BlobRef>) {
    match value {
        serde_json::Value::String(text) => {
            if let Ok(blob) = BlobRef::parse(text) {
                out.insert(blob);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_blob_refs(item, out);
            }
        }
        serde_json::Value::Object(map) => {
            for item in map.values() {
                collect_blob_refs(item, out);
            }
        }
        _ => {}
    }
}

/// Every blob the daemon's durable state still names.
///
/// Reads the session event logs, the turn-context payload manifests, and every
/// JSON manifest under `snapshots/`. A missing directory is an empty source.
///
/// # Errors
///
/// Returns the storage failure when a log or manifest cannot be read.
pub fn collect_referenced_blobs(
    paths: &DataPaths,
) -> Result<std::collections::BTreeSet<BlobRef>, StorageError> {
    let mut out = std::collections::BTreeSet::new();
    let events = crate::JsonlEventStore::open(paths.sessions.clone());
    for session in events.sessions_on_disk()? {
        events.replay_each(session, |event| {
            let value = serde_json::to_value(event).expect("a stored event always serializes back");
            collect_blob_refs(&value, &mut out);
        })?;
    }
    collect_json_dir(&paths.sessions, &mut out, true)?;
    collect_json_dir(&paths.snapshots, &mut out, false)?;
    Ok(out)
}

/// Delete every stored blob the reference set does not contain.
///
/// # Errors
///
/// Returns the storage failure when the directory cannot be listed or a file
/// cannot be removed.
pub fn sweep_blobs(
    paths: &DataPaths,
    referenced: &std::collections::BTreeSet<BlobRef>,
    dry_run: bool,
) -> Result<GcReport, StorageError> {
    let store = BlobStore::new(paths.clone());
    let mut report = GcReport {
        removed: 0,
        kept: 0,
        bytes_freed: 0,
        dry_run,
    };
    for blob in store.hashes()? {
        if referenced.contains(&blob) {
            report.kept += 1;
            continue;
        }
        report.removed += 1;
        report.bytes_freed = report
            .bytes_freed
            .saturating_add(store.size(&blob).unwrap_or(0));
        if !dry_run {
            store.delete(&blob)?;
        }
    }
    Ok(report)
}

fn collect_json_dir(
    root: &Path,
    out: &mut std::collections::BTreeSet<BlobRef>,
    only_turn_contexts: bool,
) -> Result<(), StorageError> {
    let entries = match fs::read_dir(root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(io_error(root, error)),
    };
    let is_turn_contexts = root.file_name().is_some_and(|name| name == "turn_contexts");
    for entry in entries {
        let entry = entry.map_err(|error| io_error(root, error))?;
        let path = entry.path();
        if path.is_dir() {
            if !only_turn_contexts || !is_turn_contexts {
                collect_json_dir(&path, out, only_turn_contexts)?;
            }
            continue;
        }
        if path.extension().is_some_and(|ext| ext == "json")
            && (!only_turn_contexts || is_turn_contexts)
        {
            read_manifest(&path, out)?;
        }
    }
    Ok(())
}

fn read_manifest(
    path: &Path,
    out: &mut std::collections::BTreeSet<BlobRef>,
) -> Result<(), StorageError> {
    let bytes = fs::read(path).map_err(|error| io_error(path, error))?;
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| StorageError::CorruptLine {
            path: path.to_path_buf(),
            line: 1,
        })?;
    collect_blob_refs(&value, out);
    Ok(())
}

fn io_error(path: &Path, error: io::Error) -> StorageError {
    match error.kind() {
        io::ErrorKind::PermissionDenied => StorageError::PermissionDenied {
            path: path.to_path_buf(),
        },
        _ => StorageError::Io {
            path: path.to_path_buf(),
            detail: error.to_string(),
        },
    }
}

fn layout_error(error: LayoutError) -> StorageError {
    match error {
        LayoutError::PermissionDenied { path } => StorageError::PermissionDenied { path },
        LayoutError::Io { path, detail } => StorageError::Io { path, detail },
        other => StorageError::Io {
            path: PathBuf::new(),
            detail: other.to_string(),
        },
    }
}
