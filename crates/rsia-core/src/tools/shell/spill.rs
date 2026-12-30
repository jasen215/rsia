//! Per-turn spill file creation and cleanup for `shell.exec` (spec 52.3 §3.2).
//!
//! A spilled file holds the full redacted output of one truncated call. It
//! lives in `<data_root>/tmp/spill/<turn>/`, only the daemon owns the
//! directory, and the file is created exclusively so a planted symlink cannot
//! redirect the write.

use std::path::{Path, PathBuf};

use rsia_protocol::TurnId;

use super::audit::SpillFailure;
use super::types::OutputSpill;
use crate::sandbox::backend::{create_private_dir, open_private_file};

/// The fixed model-facing prefix of the spill status line.
pub const SPILL_STATUS_PREFIX: &str = "Output truncated; full output saved to ";
/// The fixed model-facing suffix of the spill status line.
pub const SPILL_STATUS_SUFFIX: &str = " (read it with fs.read; do not re-run the command)";

/// The fixed model-facing line naming a saved spill file (spec 52.3 §3.4).
///
/// The model-visible renderer calls this once the 46.2 shape lands (spec 52.3
/// D31).
#[must_use]
pub fn status_line(path: &str) -> String {
    format!("{SPILL_STATUS_PREFIX}{path}{SPILL_STATUS_SUFFIX}")
}

/// The directory every turn's spill directory sits below.
#[must_use]
pub fn spill_base(data_root: &Path) -> PathBuf {
    data_root.join("tmp").join("spill")
}

/// The spill directory of one turn.
#[must_use]
pub fn turn_spill_dir(data_root: &Path, turn: TurnId) -> PathBuf {
    spill_base(data_root).join(turn.to_string())
}

/// Creates the spill base and the turn directory with owner-only modes.
pub fn prepare_turn_dir(dir: &Path) -> Result<(), SpillFailure> {
    let Some(base) = dir.parent() else {
        return Err(SpillFailure::PrivateDir);
    };
    if dir.file_name().is_none() {
        return Err(SpillFailure::PrivateDir);
    }
    create_private_dir(base).map_err(|_| SpillFailure::PrivateDir)?;
    create_private_dir(dir).map_err(|_| SpillFailure::PrivateDir)?;
    if validate_turn_dir(dir) {
        Ok(())
    } else {
        Err(SpillFailure::PrivateDir)
    }
}

/// Whether `dir` is a real directory owned by this user with no group or
/// other permissions.
#[must_use]
pub fn validate_turn_dir(dir: &Path) -> bool {
    is_private_dir(dir)
}

/// The real-directory, owner, and mode check shared with `PathDenySet`.
///
/// The daemon creates turn directories as `0700`. An owner-only mode such as
/// `0500` is also private: it must pass here so a write into it reports
/// [`SpillFailure::Write`] rather than [`SpillFailure::PrivateDir`].
pub(crate) fn is_private_dir(dir: &Path) -> bool {
    let Ok(metadata) = std::fs::symlink_metadata(dir) else {
        return false;
    };
    if !metadata.file_type().is_dir() {
        return false;
    }
    let Ok(real) = std::fs::canonicalize(dir) else {
        return false;
    };
    if real != dir {
        return false;
    }
    is_private_metadata(&metadata)
}

/// [`is_private_dir`] for a path whose ancestors may be symlinks.
///
/// `/var` is a symlink to `/private/var` on macOS, so a directory under the
/// platform temp root is never canonical even when it is a real owner-only
/// directory. The last component must still be a real directory, so a planted
/// symlink is refused.
#[must_use]
pub(crate) fn is_private_dir_through_ancestors(dir: &Path) -> bool {
    let Ok(metadata) = std::fs::symlink_metadata(dir) else {
        return false;
    };
    if !metadata.file_type().is_dir() {
        return false;
    }
    let (Some(parent), Some(name)) = (dir.parent(), dir.file_name()) else {
        return false;
    };
    let Ok(real_parent) = std::fs::canonicalize(parent) else {
        return false;
    };
    is_private_dir(&real_parent.join(name))
}

/// Whether an already-lstat'ed directory has this user as owner and no group
/// or other permissions.
pub(crate) fn is_private_metadata(metadata: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        metadata.uid() == rustix::process::geteuid().as_raw() && metadata.mode() & 0o077 == 0
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        false
    }
}

/// Writes `text` into `spill_dir` under a fresh random name.
///
/// A missing directory (including a call without a turn) is
/// [`SpillFailure::NoTurn`], a directory that is not private is
/// [`SpillFailure::PrivateDir`], and a creation or write failure is
/// [`SpillFailure::Write`]. A failed write removes its partial file.
pub fn write_capture(spill_dir: Option<&Path>, text: &str) -> Result<OutputSpill, SpillFailure> {
    let Some(dir) = spill_dir else {
        return Err(SpillFailure::NoTurn);
    };
    if !validate_turn_dir(dir) {
        return Err(SpillFailure::PrivateDir);
    }
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| SpillFailure::Write)?;
    let mut name = crate::surface::hex_lower(&bytes);
    name.push_str(".log");
    write_named(dir, &name, text)
}

/// Creates `name` exclusively inside `dir` and writes `text` into it.
fn write_named(dir: &Path, name: &str, text: &str) -> Result<OutputSpill, SpillFailure> {
    let path = dir.join(name);
    let mut file = open_private_file(&path, true).map_err(|_| SpillFailure::Write)?;
    finish_write(&path, &mut file, text)?;
    Ok(OutputSpill {
        path: path.to_string_lossy().into_owned(),
        bytes: text.len() as u64,
    })
}

/// Writes `text` through `writer`, removing `path` if the write fails.
fn finish_write<W: std::io::Write>(
    path: &Path,
    writer: &mut W,
    text: &str,
) -> Result<(), SpillFailure> {
    if writer
        .write_all(text.as_bytes())
        .and_then(|()| writer.flush())
        .is_err()
    {
        let _ = std::fs::remove_file(path);
        return Err(SpillFailure::Write);
    }
    Ok(())
}

/// Removes one turn's spill directory; a missing directory is not an error.
pub fn remove_turn_dir(dir: &Path) -> std::io::Result<()> {
    match std::fs::remove_dir_all(dir) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Removes every residual entry below `base` without following symlinks.
///
/// Returns the number of entries removed; a missing base returns `Ok(0)`.
pub fn clear_base(base: &Path) -> std::io::Result<usize> {
    let entries = match std::fs::read_dir(base) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error),
    };
    let mut removed = 0;
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let metadata = std::fs::symlink_metadata(&path)?;
        if metadata.file_type().is_dir() {
            std::fs::remove_dir_all(&path)?;
        } else {
            std::fs::remove_file(&path)?;
        }
        removed += 1;
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_spill_file_is_created_exclusively_and_does_not_follow_a_symlink() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(temp.path()).expect("canonical");
        let dir = root.join("turn");
        std::fs::create_dir_all(&dir).expect("dir");
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        }

        let outside = root.join("outside.txt");
        std::fs::write(&outside, b"keep").expect("outside");
        std::os::unix::fs::symlink(&outside, dir.join("link.log")).expect("symlink");
        assert_eq!(write_named(&dir, "link.log", "x"), Err(SpillFailure::Write));
        assert_eq!(std::fs::read(&outside).expect("outside"), b"keep");

        let existing = dir.join("existing.log");
        std::fs::write(&existing, b"keep").expect("existing");
        assert_eq!(
            write_named(&dir, "existing.log", "x"),
            Err(SpillFailure::Write)
        );
        assert_eq!(std::fs::read(&existing).expect("existing"), b"keep");

        std::fs::create_dir(dir.join("folder.log")).expect("dir of that name");
        assert_eq!(
            write_named(&dir, "folder.log", "x"),
            Err(SpillFailure::Write)
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_write_removes_its_partial_file() {
        struct Failing;
        impl std::io::Write for Failing {
            fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("simulated write failure"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let temp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(temp.path()).expect("canonical");
        let dir = root.join("turn");
        std::fs::create_dir_all(&dir).expect("dir");
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        }
        let partial = dir.join("partial.log");
        std::fs::write(&partial, b"partial").expect("partial");
        let mut failing = Failing;
        assert_eq!(
            finish_write(&partial, &mut failing, "x"),
            Err(SpillFailure::Write)
        );
        assert!(!partial.exists(), "the partial file is removed");
        assert_eq!(std::fs::read_dir(&dir).expect("read dir").count(), 0);

        let mut file = std::fs::File::create(dir.join("ok.log")).expect("create");
        finish_write(&dir.join("ok.log"), &mut file, "ok").expect("writes");
    }
}
