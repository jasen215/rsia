//! Directory traversal for `fs.list` (spec 49 §3.7).
//!
//! The traversal is depth-first and pre-order, emits one line per entry, and
//! stops at the first entry or byte ceiling it would cross. Every directory is
//! opened as a capability handle beneath the listing root, and every entry is
//! inspected through the handle that listed it: the traversal never builds an
//! entry path and never reopens one by name, so a directory swapped for a
//! symlink cannot pull outside content into the listing.

use std::ffi::OsStr;
use std::io;
use std::path::PathBuf;

use cap_std::ambient_authority;
use cap_std::fs::{Dir, FileType};
use rsia_extension::tool::output::{CaptureEdge, CaptureFacts, DigestScope};

use super::error::FsError;
use super::types::{LIST_ENTRY_LIMIT, MAX_LIST_DEPTH};

/// Names dropped at every depth, regardless of `include_hidden`.
const IGNORED: [&str; 3] = [".git", "node_modules", ".rsia"];

/// One `fs.list` request after path resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListRequest {
    /// The directory to list, already canonical and inside a workspace root.
    pub root: PathBuf,
    /// How many levels below `root` to include; 1 lists direct children.
    pub depth: u8,
    /// Whether dot names are listed.
    pub include_hidden: bool,
    /// Capture ceiling in bytes.
    pub max_capture_bytes: usize,
}

/// The serialized list text and the capture facts describing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListOutput {
    /// The tab-separated listing, one line per entry plus an optional summary.
    pub text: String,
    /// What the traversal observed, for output processing.
    pub capture: CaptureFacts,
}

/// One directory entry kept for sorting and emission.
struct Entry {
    name: String,
    file_type: FileType,
}

/// Lists `request.root` to `request.depth` and serializes every kept entry.
///
/// # Errors
///
/// Returns [`FsError::InvalidParams`] for a depth or capture ceiling out of
/// range or a root that is not a directory, [`FsError::NotFound`] for a
/// missing root, [`FsError::Forbidden`] when the root cannot be read, and
/// [`FsError::Io`] for any other filesystem failure outside a subdirectory.
pub fn list_directory(request: &ListRequest) -> Result<ListOutput, FsError> {
    validate_range(request)?;
    // Classify the root before opening it: a regular file, FIFO, or socket
    // must be `InvalidParams` on every platform, not an open error whose kind
    // differs by platform. The traversal itself never uses this path.
    let metadata =
        std::fs::metadata(&request.root).map_err(|error| root_failure(&request.root, &error))?;
    if !metadata.is_dir() {
        return Err(FsError::invalid_params("path", "must be a directory"));
    }
    let root = Dir::open_ambient_dir(&request.root, ambient_authority())
        .map_err(|error| root_failure(&request.root, &error))?;
    let mut builder = Builder {
        root: &request.root,
        depth: request.depth,
        include_hidden: request.include_hidden,
        max_capture_bytes: request.max_capture_bytes,
        text: String::new(),
        entries: 0,
        skipped_non_utf8: 0,
        unreadable: 0,
        truncated: false,
    };
    builder.walk(&root, 0, "", true)?;
    Ok(builder.finish())
}

/// Validates the request's numeric ranges.
fn validate_range(request: &ListRequest) -> Result<(), FsError> {
    if !(1..=MAX_LIST_DEPTH).contains(&request.depth) {
        return Err(FsError::invalid_params(
            "depth",
            format!("must be between 1 and {MAX_LIST_DEPTH}"),
        ));
    }
    if request.max_capture_bytes < 1 {
        return Err(FsError::invalid_params(
            "max_capture_bytes",
            "must be 1 or greater",
        ));
    }
    Ok(())
}

/// The traversal state that accumulates lines and counters.
struct Builder<'a> {
    root: &'a PathBuf,
    depth: u8,
    include_hidden: bool,
    max_capture_bytes: usize,
    text: String,
    entries: usize,
    skipped_non_utf8: usize,
    unreadable: usize,
    truncated: bool,
}

impl Builder<'_> {
    /// Reads one directory handle, emits its kept entries, and descends as
    /// allowed.
    fn walk(
        &mut self,
        dir: &Dir,
        dir_depth: u8,
        prefix: &str,
        is_root: bool,
    ) -> Result<(), FsError> {
        let entries = match self.read_entries(dir, prefix, is_root)? {
            Some(entries) => entries,
            None => return Ok(()),
        };
        for entry in &entries {
            if self.truncated {
                return Ok(());
            }
            let relative = joined(prefix, &entry.name);
            let line = self.line_for(dir, &relative, entry)?;
            if !self.push(&line) {
                return Ok(());
            }
            if entry.file_type.is_dir() && dir_depth + 1 < self.depth {
                match dir.open_dir(&entry.name) {
                    Ok(child) => self.walk(&child, dir_depth + 1, &relative, false)?,
                    Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                        self.unreadable += 1;
                    }
                    Err(error) => return Err(io_failure(&self.label(&relative), &error)),
                }
            }
        }
        Ok(())
    }

    /// The display label of one directory: the root when the prefix is empty.
    fn label(&self, prefix: &str) -> String {
        if prefix.is_empty() {
            self.root.display().to_string()
        } else {
            prefix.to_owned()
        }
    }

    /// Reads and filters the entries of one directory handle.
    ///
    /// A non-root permission failure increments `unreadable` and yields `None`.
    fn read_entries(
        &mut self,
        dir: &Dir,
        prefix: &str,
        is_root: bool,
    ) -> Result<Option<Vec<Entry>>, FsError> {
        let read_dir = match dir.read_dir(".") {
            Ok(read_dir) => read_dir,
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                if is_root {
                    return Err(FsError::Forbidden {
                        path: self.root.display().to_string(),
                    });
                }
                self.unreadable += 1;
                return Ok(None);
            }
            Err(error) => return Err(io_failure(&self.label(prefix), &error)),
        };
        let label = self.label(prefix);
        let mut entries = Vec::new();
        for item in read_dir {
            let item = item.map_err(|error| io_failure(&label, &error))?;
            let name = item.file_name();
            let Some(name) = utf8_name(&name) else {
                self.skipped_non_utf8 += 1;
                continue;
            };
            if IGNORED.contains(&name) || (!self.include_hidden && name.starts_with('.')) {
                continue;
            }
            let file_type = item
                .file_type()
                .map_err(|error| io_failure(&label, &error))?;
            entries.push(Entry {
                name: name.to_owned(),
                file_type,
            });
        }
        entries.sort_by(|left, right| {
            right
                .file_type
                .is_dir()
                .cmp(&left.file_type.is_dir())
                .then_with(|| left.name.as_bytes().cmp(right.name.as_bytes()))
        });
        Ok(Some(entries))
    }

    /// Builds the output line for one entry from its parent handle.
    fn line_for(&self, dir: &Dir, relative: &str, entry: &Entry) -> Result<String, FsError> {
        if entry.file_type.is_dir() {
            return Ok(format!("dir\t{relative}/\n"));
        }
        if entry.file_type.is_file() {
            let size = dir
                .metadata(&entry.name)
                .map_err(|error| io_failure(relative, &error))?
                .len();
            return Ok(format!("file\t{relative}\t{size}\n"));
        }
        if entry.file_type.is_symlink() {
            return Ok(format!("symlink\t{relative}\n"));
        }
        Ok(format!("other\t{relative}\n"))
    }

    /// Appends a complete line unless a ceiling would be crossed.
    ///
    /// Returns false when the line is refused, which stops the traversal.
    fn push(&mut self, line: &str) -> bool {
        if self.entries == LIST_ENTRY_LIMIT || self.text.len() + line.len() > self.max_capture_bytes
        {
            self.truncated = true;
            return false;
        }
        self.text.push_str(line);
        self.entries += 1;
        true
    }

    /// Appends the optional summary and builds the capture facts.
    fn finish(self) -> ListOutput {
        let mut text = self.text;
        if !self.truncated && self.skipped_non_utf8 + self.unreadable > 0 {
            let line = format!(
                "# skipped_non_utf8={} unreadable={}\n",
                self.skipped_non_utf8, self.unreadable
            );
            if text.len() + line.len() <= self.max_capture_bytes {
                text.push_str(&line);
            }
        }
        let capture = CaptureFacts {
            bytes_seen: text.len(),
            bytes_seen_exact: !self.truncated,
            capture_truncated: self.truncated,
            edge: if self.truncated {
                CaptureEdge::Head
            } else {
                CaptureEdge::Whole
            },
            digest: sha256_hex(text.as_bytes()),
            digest_partial: self.truncated,
            digest_scope: DigestScope::CapturedStream,
            selection: None,
        };
        ListOutput { text, capture }
    }
}

/// Joins a relative directory prefix and a name with `/`.
fn joined(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}/{name}")
    }
}

/// Returns `name` as UTF-8, or `None` when its bytes are not valid UTF-8.
///
/// A `None` name is skipped and counted as `skipped_non_utf8` by the
/// traversal.
fn utf8_name(name: &OsStr) -> Option<&str> {
    name.to_str()
}

/// Maps a failure to open the listing root or read its metadata.
fn root_failure(path: &std::path::Path, error: &io::Error) -> FsError {
    let text = path.display().to_string();
    match error.kind() {
        io::ErrorKind::NotFound => FsError::NotFound { path: text },
        io::ErrorKind::PermissionDenied => FsError::Forbidden { path: text },
        io::ErrorKind::NotADirectory => FsError::invalid_params("path", "must be a directory"),
        _ => FsError::Io {
            path: text,
            detail: error.to_string(),
        },
    }
}

/// Maps a filesystem failure on a listed entry or subdirectory.
fn io_failure(path: &str, error: &io::Error) -> FsError {
    FsError::Io {
        path: path.to_owned(),
        detail: error.to_string(),
    }
}

/// The lowercase hex SHA-256 of `bytes`.
fn sha256_hex(bytes: &[u8]) -> String {
    crate::surface::sha256_hex_parts(&[bytes])
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use super::utf8_name;

    #[test]
    fn a_normal_name_classifies_as_utf8() {
        assert_eq!(utf8_name(OsStr::new("ok")), Some("ok"));
    }

    #[test]
    #[cfg(unix)]
    fn an_invalid_utf8_name_classifies_as_none() {
        use std::os::unix::ffi::OsStrExt;

        assert_eq!(utf8_name(OsStr::from_bytes(b"bad\xff")), None);
    }

    #[test]
    #[cfg(unix)]
    fn a_swapped_subdirectory_symlink_never_lists_outside_entries() {
        use std::fs;

        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("sub")).unwrap();
        fs::write(root.path().join("sub/file"), b"inside").unwrap();
        fs::write(outside.path().join("file"), b"outside").unwrap();

        // The swap happens before the traversal, so it is deterministic.
        fs::remove_dir_all(root.path().join("sub")).unwrap();
        std::os::unix::fs::symlink(outside.path(), root.path().join("sub")).unwrap();

        let request = super::ListRequest {
            root: root.path().to_path_buf(),
            depth: 2,
            include_hidden: false,
            max_capture_bytes: 256 * 1024,
        };
        let out = super::list_directory(&request).unwrap();
        assert!(out.text.contains("symlink\tsub\n"), "{}", out.text);
        assert!(!out.text.contains("outside"), "{}", out.text);
        assert!(!out.text.contains("sub/file"), "{}", out.text);
    }
}
