//! Streaming hash and whole-file read of one edit target (spec 50 §3.3).

use std::fs::{File, Metadata};
use std::io::{self, Read};
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::tools::fs::error::FsError;
use crate::tools::fs::platform::FileStamp;
use crate::tools::fs::types::WRITE_HASH_BUFFER_BYTES;

/// One stable whole-file read: the bytes, their SHA-256, and the stamp that
/// was observed both before and after the read.
#[derive(Debug)]
pub struct WholeFile {
    /// Every byte of the file.
    pub bytes: Vec<u8>,
    /// The whole-file SHA-256 as 64 lowercase hex digits.
    pub hash: String,
    /// The stamp shared by the pre-read and post-read metadata snapshots.
    pub stamp: FileStamp,
}

/// Deterministic seams in the whole-file read, used only by unit tests.
#[doc(hidden)]
pub struct WholeHooks<'a> {
    /// Runs after the file is opened and its initial stamp is recorded, on
    /// every attempt.
    #[doc(hidden)]
    pub after_open: &'a dyn Fn(),
}

/// Reads and hashes the whole file at `path`, with no diagnostic hooks.
///
/// # Errors
///
/// Returns [`FsError::InvalidParams`] when the target is not a regular file or
/// exceeds `max_bytes`, [`FsError::StaleRead`] when the file changed during
/// both the read and its one retry, and the normalized I/O failure otherwise.
pub fn read_whole_file_hashed(path: &Path, max_bytes: u64) -> Result<WholeFile, FsError> {
    read_whole_file_hashed_with_hooks(path, max_bytes, &WholeHooks { after_open: &noop })
}

/// Reads and hashes the whole file at `path`, calling `hooks` at the
/// deterministic seams.
///
/// This is the real implementation; [`read_whole_file_hashed`] is its no-op
/// wrapper.
///
/// # Errors
///
/// Same as [`read_whole_file_hashed`].
#[doc(hidden)]
pub fn read_whole_file_hashed_with_hooks(
    path: &Path,
    max_bytes: u64,
    hooks: &WholeHooks<'_>,
) -> Result<WholeFile, FsError> {
    match read_attempt(path, max_bytes, hooks) {
        Ok(whole) => Ok(whole),
        Err(Failure::Fatal(error)) => Err(error),
        Err(Failure::Unstable) => match read_attempt(path, max_bytes, hooks) {
            Ok(whole) => Ok(whole),
            Err(Failure::Fatal(error)) => Err(error),
            Err(Failure::Unstable) => Err(FsError::StaleRead {
                path: path.display().to_string(),
                current_hash: None,
            }),
        },
    }
}

/// The lowercase hex SHA-256 of `bytes`.
#[must_use]
pub fn hash_bytes(bytes: &[u8]) -> String {
    crate::surface::sha256_hex_parts(&[bytes])
}

/// The line count rule shared with the read engine: LF bytes plus one when the
/// input is non-empty and does not end in LF.
#[must_use]
pub fn line_count(bytes: &[u8]) -> u32 {
    let newlines = bytes.iter().filter(|&&byte| byte == b'\n').count();
    let trailing = usize::from(bytes.last().is_some_and(|&byte| byte != b'\n'));
    u32::try_from(newlines + trailing).unwrap_or(u32::MAX)
}

/// Why one whole-file read attempt did not produce a [`WholeFile`].
enum Failure {
    /// A failure that a retry cannot fix.
    Fatal(FsError),
    /// The file changed during the read; one retry is allowed.
    Unstable,
}

fn read_attempt(path: &Path, max_bytes: u64, hooks: &WholeHooks<'_>) -> Result<WholeFile, Failure> {
    let metadata =
        std::fs::symlink_metadata(path).map_err(|error| Failure::Fatal(io_failure(path, error)))?;
    if !metadata.file_type().is_file() {
        return Err(Failure::Fatal(non_regular()));
    }
    check_ceiling(&metadata, max_bytes)?;

    let mut file = File::open(path).map_err(|error| Failure::Fatal(io_failure(path, error)))?;
    let handle_metadata = file
        .metadata()
        .map_err(|error| Failure::Fatal(io_failure(path, error)))?;
    if !handle_metadata.file_type().is_file() {
        return Err(Failure::Fatal(non_regular()));
    }
    check_ceiling(&handle_metadata, max_bytes)?;

    let stamp =
        FileStamp::from_file(&file).map_err(|error| Failure::Fatal(io_failure(path, error)))?;
    (hooks.after_open)();

    let (bytes, hash) = read_all(path, &mut file, max_bytes)?;
    if FileStamp::from_file(&file).map_err(|error| Failure::Fatal(io_failure(path, error)))?
        != stamp
    {
        return Err(Failure::Unstable);
    }

    Ok(WholeFile { bytes, hash, stamp })
}

/// Streams the open handle into memory, hashing each chunk as it arrives.
fn read_all(path: &Path, file: &mut File, max_bytes: u64) -> Result<(Vec<u8>, String), Failure> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; WRITE_HASH_BUFFER_BYTES];
    let mut bytes = Vec::new();
    loop {
        let read = match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(Failure::Fatal(io_failure(path, error))),
        };
        let chunk = &buffer[..read];
        hasher.update(chunk);
        bytes.extend_from_slice(chunk);
        if bytes.len() as u64 > max_bytes {
            return Err(Failure::Fatal(too_large(max_bytes)));
        }
    }
    Ok((bytes, crate::surface::hex_lower(&hasher.finalize())))
}

fn check_ceiling(metadata: &Metadata, max_bytes: u64) -> Result<(), Failure> {
    if metadata.len() > max_bytes {
        return Err(Failure::Fatal(too_large(max_bytes)));
    }
    Ok(())
}

fn too_large(max_bytes: u64) -> FsError {
    FsError::invalid_params_with_details(
        "path",
        "file exceeds the edit ceiling",
        serde_json::json!({ "max_bytes": max_bytes }),
    )
}

fn non_regular() -> FsError {
    FsError::invalid_params("path", "must be a regular file")
}

fn io_failure(path: &Path, error: io::Error) -> FsError {
    let path = path.display().to_string();
    match error.kind() {
        io::ErrorKind::NotFound => FsError::NotFound { path },
        io::ErrorKind::StorageFull => FsError::StorageFull { path },
        io::ErrorKind::PermissionDenied => FsError::Forbidden { path },
        _ => FsError::Io {
            path,
            detail: error.to_string(),
        },
    }
}

fn noop() {}
