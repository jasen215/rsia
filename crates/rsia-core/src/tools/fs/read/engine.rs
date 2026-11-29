//! The open, scan, and stability machinery behind [`super::read_file`].

use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::path::Path;

use rsia_extension::{CancelToken, CaptureEdge, CaptureFacts, DigestScope, SelectionFacts};
use sha2::{Digest, Sha256};

use crate::tools::fs::error::FsError;
use crate::tools::fs::platform::{FileIdentity, FileStamp};
use crate::tools::fs::sniff::{is_binary_name, media_type_for_path};
use crate::tools::fs::types::{BINARY_SNIFF_BYTES, HASH_BUFFER_BYTES};

use super::{BinaryInfo, ReadHooks, ReadOutcome, ReadRequest};

/// Why one read attempt did not produce an outcome.
pub(super) enum Failure {
    /// A failure that a retry cannot fix.
    Fatal(FsError),
    /// The file changed during the read; one retry is allowed.
    Unstable,
}

pub(super) type Attempt<T> = Result<T, Failure>;

pub(super) fn read_attempt(
    request: &ReadRequest,
    cancel: &CancelToken,
    hooks: &ReadHooks<'_>,
) -> Attempt<ReadOutcome> {
    let OpenedFile { file, stamp } = OpenedFile::open(&request.path, hooks.after_identity)?;
    read_open_handle(file, stamp, request, cancel, hooks)
}

/// Scans one already-open, identity-checked handle and requires the post-read
/// stamp to equal the stamp taken at open.
///
/// Both the path-based and the capability-rooted entry points share this, so
/// the scan and stability rules cannot drift apart.
pub(super) fn read_open_handle(
    mut file: File,
    stamp: FileStamp,
    request: &ReadRequest,
    cancel: &CancelToken,
    hooks: &ReadHooks<'_>,
) -> Attempt<ReadOutcome> {
    let scan = scan_file(&mut file, request, cancel, hooks)?;
    if FileStamp::from_file(&file)
        .map_err(|error| Failure::Fatal(io_failure(&request.path, error)))?
        != stamp
    {
        return Err(Failure::Unstable);
    }
    build_outcome(request, scan)
}

pub(super) fn digest_attempt(path: &Path) -> Attempt<String> {
    let OpenedFile { mut file, stamp } = OpenedFile::open(path, &noop_identity)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; HASH_BUFFER_BYTES];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => hasher.update(&buffer[..read]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(Failure::Fatal(io_failure(path, error))),
        }
    }
    if FileStamp::from_file(&file).map_err(|error| Failure::Fatal(io_failure(path, error)))?
        != stamp
    {
        return Err(Failure::Unstable);
    }
    Ok(hex(&hasher.finalize()))
}

/// A checked file handle and the stamp recorded before reading.
struct OpenedFile {
    file: File,
    stamp: FileStamp,
}

impl OpenedFile {
    /// Opens `path` after rejecting a non-regular target and checks identity.
    fn open(path: &Path, after_identity: &dyn Fn()) -> Attempt<Self> {
        let metadata = std::fs::symlink_metadata(path)
            .map_err(|error| Failure::Fatal(io_failure(path, error)))?;
        if !metadata.file_type().is_file() {
            return Err(Failure::Fatal(non_regular()));
        }

        let identity =
            FileIdentity::from_path(path).map_err(|error| identity_failure(path, error))?;
        after_identity();

        let file = match open_options().open(path) {
            Ok(file) => file,
            Err(error) => {
                if swapped_to_symlink(path) {
                    return Err(Failure::Fatal(FsError::PathEscaped {
                        path: path.display().to_string(),
                    }));
                }
                return Err(Failure::Fatal(io_failure(path, error)));
            }
        };
        let handle_metadata = file
            .metadata()
            .map_err(|error| Failure::Fatal(io_failure(path, error)))?;
        if !handle_metadata.file_type().is_file() {
            return Err(Failure::Fatal(non_regular()));
        }
        let handle_identity = FileIdentity::from_file(&file)
            .map_err(|error| Failure::Fatal(io_failure(path, error)))?;
        if handle_identity != identity {
            return Err(Failure::Fatal(FsError::PathEscaped {
                path: path.display().to_string(),
            }));
        }

        let stamp =
            FileStamp::from_file(&file).map_err(|error| Failure::Fatal(io_failure(path, error)))?;
        Ok(Self { file, stamp })
    }
}

/// What one pass over the file observed.
struct ScanResult {
    content_hash: String,
    lines: u64,
    last_byte: Option<u8>,
    nul_in_sniff: bool,
    window_start: Option<u64>,
    window_end: Option<u64>,
    file_bytes: u64,
    raw: Vec<u8>,
}

fn scan_file(
    file: &mut File,
    request: &ReadRequest,
    cancel: &CancelToken,
    hooks: &ReadHooks<'_>,
) -> Attempt<ScanResult> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; HASH_BUFFER_BYTES];
    let mut raw = Vec::with_capacity(request.max_capture_bytes);
    let mut lines = 0u64;
    let mut last_byte = None;
    let mut nul_in_sniff = false;
    let mut file_bytes = 0u64;
    let mut tracker = WindowTracker::new(
        u64::from(request.start_line.unwrap_or(1)),
        request.end_line.map(u64::from),
    );

    loop {
        if cancel.is_cancelled() {
            return Err(Failure::Fatal(FsError::Cancelled));
        }
        let read = match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(Failure::Fatal(io_failure(&request.path, error))),
        };
        let chunk = &buffer[..read];
        hasher.update(chunk);
        for (index, &byte) in chunk.iter().enumerate() {
            let position = file_bytes + index as u64;
            tracker.observe(position, byte, &mut lines);
            if position < BINARY_SNIFF_BYTES as u64 && byte == 0 {
                nul_in_sniff = true;
            }
            last_byte = Some(byte);
            if tracker.captures(position) && raw.len() < request.max_capture_bytes {
                raw.push(byte);
            }
        }
        file_bytes += read as u64;
        (hooks.after_chunk)(file_bytes);
    }
    (hooks.after_chunk)(file_bytes);

    Ok(ScanResult {
        content_hash: hex(&hasher.finalize()),
        lines,
        last_byte,
        nul_in_sniff,
        window_start: tracker.window_start,
        window_end: tracker.window_end,
        file_bytes,
        raw,
    })
}

/// Tracks the byte window selected by a 1-based line range.
struct WindowTracker {
    start_line: u64,
    end_line: Option<u64>,
    line: u64,
    window_start: Option<u64>,
    window_end: Option<u64>,
}

impl WindowTracker {
    fn new(start_line: u64, end_line: Option<u64>) -> Self {
        Self {
            start_line,
            end_line,
            line: 1,
            window_start: (start_line <= 1).then_some(0),
            window_end: None,
        }
    }

    /// Observes one byte at `position`, counting lines and fixing the window.
    fn observe(&mut self, position: u64, byte: u8, lines: &mut u64) {
        if self.window_start.is_none() && self.line == self.start_line {
            self.window_start = Some(position);
        }
        if byte == b'\n' {
            *lines += 1;
            if self.window_end.is_none() && self.end_line == Some(self.line) {
                self.window_end = Some(position + 1);
            }
            self.line += 1;
        }
    }

    /// Whether `position` falls inside the selected window.
    fn captures(&self, position: u64) -> bool {
        self.window_start.is_some_and(|start| {
            position >= start && self.window_end.is_none_or(|end| position < end)
        })
    }
}

fn build_outcome(request: &ReadRequest, scan: ScanResult) -> Attempt<ReadOutcome> {
    let lines = scan.lines + u64::from(scan.last_byte.is_some_and(|byte| byte != b'\n'));
    let total_lines = u32::try_from(lines).map_err(|_| Failure::Fatal(size_overflow()))?;
    let requested_start = u64::from(request.start_line.unwrap_or(1));
    let explicit = request.range_requested;

    if explicit && requested_start > lines {
        return Err(Failure::Fatal(FsError::invalid_params_with_details(
            "start_line",
            "beyond the end of the file",
            serde_json::json!({ "total_lines": total_lines }),
        )));
    }

    let requested_end = u64::from(request.end_line.unwrap_or(total_lines));
    let end = requested_end.min(lines);
    let whole = requested_start <= 1 && end >= lines;
    let selection = (!whole).then(|| SelectionFacts {
        start_line: u32::try_from(requested_start).unwrap_or(u32::MAX),
        end_line: u32::try_from(end).unwrap_or(u32::MAX),
        total_lines,
        file_bytes: scan.file_bytes,
    });

    let binary = is_binary_name(&request.path) || scan.nul_in_sniff;
    let mut raw = scan.raw;
    let binary_info = if binary {
        if explicit {
            return Err(Failure::Fatal(FsError::invalid_params(
                "start_line",
                "a binary file cannot be read by line range",
            )));
        }
        raw.clear();
        Some(BinaryInfo {
            media_type: media_type_for_path(&request.path),
        })
    } else {
        None
    };

    let bytes_seen = match selection {
        Some(_) => {
            let start = scan.window_start.unwrap_or(0);
            let end = scan.window_end.unwrap_or(scan.file_bytes);
            end.saturating_sub(start)
        }
        None => scan.file_bytes,
    };
    let edge = if raw.len() as u64 == bytes_seen {
        CaptureEdge::Whole
    } else {
        CaptureEdge::Head
    };
    let capture = CaptureFacts {
        bytes_seen: usize::try_from(bytes_seen).map_err(|_| Failure::Fatal(size_overflow()))?,
        bytes_seen_exact: true,
        capture_truncated: edge == CaptureEdge::Head,
        edge,
        digest: scan.content_hash.clone(),
        digest_partial: false,
        digest_scope: if selection.is_some() {
            DigestScope::WholeFile
        } else {
            DigestScope::CapturedStream
        },
        selection,
    };

    Ok(ReadOutcome {
        raw,
        content_hash: scan.content_hash,
        total_lines,
        file_bytes: scan.file_bytes,
        selection,
        capture,
        binary: binary_info,
    })
}

/// The normalized failure for a twice-unstable read.
pub(super) fn unstable(path: &Path) -> FsError {
    FsError::ReadUnstable {
        path: path.display().to_string(),
    }
}

fn noop_identity() {}

pub(super) fn non_regular() -> FsError {
    FsError::invalid_params("path", "must be a regular file")
}

fn size_overflow() -> FsError {
    FsError::Internal {
        detail: "line count or capture size exceeds the platform limit".to_owned(),
    }
}

fn identity_failure(path: &Path, error: io::Error) -> Failure {
    if error.kind() == io::ErrorKind::InvalidInput {
        Failure::Fatal(FsError::PathEscaped {
            path: path.display().to_string(),
        })
    } else {
        Failure::Fatal(io_failure(path, error))
    }
}

/// Whether the path was swapped for a symlink before the open ran.
fn swapped_to_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_symlink())
}

fn io_failure(path: &Path, error: io::Error) -> FsError {
    let text = path.display().to_string();
    match error.kind() {
        io::ErrorKind::NotFound => FsError::NotFound { path: text },
        io::ErrorKind::PermissionDenied => FsError::Forbidden { path: text },
        _ => FsError::Io {
            path: text,
            detail: error.to_string(),
        },
    }
}

pub(super) fn hex(bytes: &[u8]) -> String {
    crate::surface::hex_lower(bytes)
}

#[cfg(unix)]
fn open_options() -> OpenOptions {
    use std::os::unix::fs::OpenOptionsExt;

    let mut options = OpenOptions::new();
    options.read(true).custom_flags(OPEN_FLAGS);
    options
}

#[cfg(not(unix))]
fn open_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.read(true);
    options
}

#[cfg(all(unix, any(target_os = "linux", target_os = "android")))]
const OPEN_FLAGS: i32 = 0o4000 | 0o400000; // O_NONBLOCK | O_NOFOLLOW
#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
const OPEN_FLAGS: i32 = 0x0004 | 0x0100; // O_NONBLOCK | O_NOFOLLOW
