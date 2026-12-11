//! The service PATH snapshot (spec 243).
//!
//! The daemon runs from a service manager, so it inherits a PATH that may hold
//! relative entries, the shell's cwd, or duplicates. This module reduces the
//! inherited value to an absolute, ordered, de-duplicated list before it is
//! written into a unit file.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

/// The largest joined PATH the unit file carries.
const PATH_LIMIT_BYTES: usize = 16 * 1024;

/// The PATH a macOS service host falls back to when nothing survives.
const MACOS_FALLBACK: &str = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";

/// The PATH a Linux service host falls back to when nothing survives.
const LINUX_FALLBACK: &str = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";

/// Clean the inherited PATH for a service unit file (spec 243).
///
/// Absolute entries survive in their original order, without duplicates.
/// Empty, relative, non-UTF-8, control-character, and cwd-derived entries are
/// dropped. The joined value stops at the first entry that would push it past
/// [`PATH_LIMIT_BYTES`], and an empty result becomes the platform fallback.
pub(super) fn service_path(raw: Option<&OsStr>, cwd: Option<&Path>, home: &Path) -> String {
    let (value, truncated) = snapshot(raw, cwd, home);
    if truncated {
        eprintln!("warning: truncating service PATH at {PATH_LIMIT_BYTES} bytes");
    }
    value
}

/// Reduce `raw` to the surviving entries, reporting a 16 KiB truncation.
fn snapshot(raw: Option<&OsStr>, cwd: Option<&Path>, home: &Path) -> (String, bool) {
    let cwd_forms = cwd_forms(cwd, home);
    let mut kept: Vec<PathBuf> = Vec::new();
    let mut truncated = false;
    let mut total = 0usize;
    for entry in raw.into_iter().flat_map(std::env::split_paths) {
        if entry.as_os_str().is_empty() || !entry.is_absolute() {
            continue;
        }
        let Some(text) = entry.to_str() else {
            continue;
        };
        if text.chars().any(char::is_control) {
            continue;
        }
        if cwd_forms
            .iter()
            .any(|form| entry == *form || entry.starts_with(form))
        {
            continue;
        }
        if kept.contains(&entry) {
            continue;
        }
        let separator = usize::from(!kept.is_empty());
        if total + separator + text.len() > PATH_LIMIT_BYTES {
            truncated = true;
            break;
        }
        total += separator + text.len();
        kept.push(entry);
    }
    if kept.is_empty() {
        return (fallback().to_string(), truncated);
    }
    let joined = kept
        .iter()
        .map(|entry| entry.to_string_lossy())
        .collect::<Vec<_>>()
        .join(":");
    (joined, truncated)
}

/// The entry forms derived from the shell's cwd, skipping a cwd at `home`.
fn cwd_forms(cwd: Option<&Path>, home: &Path) -> Vec<PathBuf> {
    // A filesystem root is not a project directory: every absolute entry starts
    // with it, so treating it as cwd-derived would drop the whole PATH.
    let Some(cwd) = cwd.filter(|cwd| *cwd != home && cwd.parent().is_some()) else {
        return Vec::new();
    };
    let mut forms = vec![cwd.to_path_buf()];
    if let Ok(real) = std::fs::canonicalize(cwd)
        && real != cwd
    {
        forms.push(real);
    }
    forms
}

/// The PATH used when no entry survives.
fn fallback() -> &'static str {
    if cfg!(target_os = "macos") {
        MACOS_FALLBACK
    } else {
        LINUX_FALLBACK
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::path::Path;

    use super::{PATH_LIMIT_BYTES, fallback, snapshot};

    #[test]
    fn absolute_entries_are_kept_in_order_without_duplicates() {
        let (value, truncated) = snapshot(
            Some(OsStr::new("/usr/bin:/bin:/usr/bin")),
            None,
            Path::new("/home/u"),
        );
        assert_eq!(value, "/usr/bin:/bin");
        assert!(!truncated);
    }

    #[test]
    fn empty_relative_and_control_character_entries_are_dropped() {
        let (value, _) = snapshot(
            Some(OsStr::new(":relative:/usr/bin:/tmp/a\nb:/bin")),
            None,
            Path::new("/home/u"),
        );
        assert_eq!(value, "/usr/bin:/bin");
    }

    #[test]
    fn cwd_derived_entries_are_dropped_only_when_cwd_is_not_home() {
        let home = Path::new("/home/u");
        let (outside, _) = snapshot(
            Some(OsStr::new("/work/p:/work/p/tools:/usr/bin")),
            Some(Path::new("/work/p")),
            home,
        );
        assert_eq!(outside, "/usr/bin");
        let (inside, _) = snapshot(
            Some(OsStr::new("/home/u:/home/u/bin:/usr/bin")),
            Some(home),
            home,
        );
        assert_eq!(inside, "/home/u:/home/u/bin:/usr/bin");
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_cwd_drops_its_real_path_entry() {
        let root = tempfile::tempdir().unwrap();
        let real = root.path().join("real");
        std::fs::create_dir_all(&real).unwrap();
        // macOS maps /var to /private/var, so compare against the canonical
        // real path rather than the platform's spelling of the temp root.
        let real = std::fs::canonicalize(&real).unwrap();
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let path = format!("{}:/usr/bin", real.display());
        let (value, _) = snapshot(Some(OsStr::new(&path)), Some(&link), Path::new("/home/u"));
        assert_eq!(value, "/usr/bin");
    }

    #[test]
    fn a_filesystem_root_cwd_keeps_the_path() {
        let (value, _) = snapshot(
            Some(OsStr::new("/usr/bin:/bin")),
            Some(Path::new("/")),
            Path::new("/home/u"),
        );
        assert_eq!(value, "/usr/bin:/bin");
    }

    #[test]
    fn the_fallback_applies_only_when_the_snapshot_is_empty() {
        let home = Path::new("/home/u");
        let (empty, _) = snapshot(Some(OsStr::new(":relative")), None, home);
        assert_eq!(empty, fallback());
        let (kept, _) = snapshot(Some(OsStr::new("/custom/bin")), None, home);
        assert_eq!(kept, "/custom/bin");
    }

    #[test]
    fn the_limit_keeps_the_fitting_prefix_and_reports_truncation() {
        let big = format!("/{}", "a".repeat(PATH_LIMIT_BYTES));
        let path = format!("/usr/bin:{big}:/bin");
        let (value, truncated) = snapshot(Some(OsStr::new(&path)), None, Path::new("/home/u"));
        assert_eq!(value, "/usr/bin");
        assert!(truncated);
    }

    #[test]
    fn a_first_entry_over_the_limit_yields_the_fallback() {
        let big = format!("/{}", "a".repeat(PATH_LIMIT_BYTES));
        let (value, truncated) = snapshot(Some(OsStr::new(&big)), None, Path::new("/home/u"));
        assert_eq!(value, fallback());
        assert!(truncated);
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_entries_are_dropped() {
        use std::os::unix::ffi::OsStrExt as _;
        let raw = OsStr::from_bytes(b"/usr/bin:/tmp/\xff");
        let (value, _) = snapshot(Some(raw), None, Path::new("/home/u"));
        assert_eq!(value, "/usr/bin");
    }
}
