//! A best-effort `git check-ignore` hint for a destructive approval card
//! (spec 45.7 §3.5). It never decides the safe set; a missing git or a
//! non-repository yields `false`.

use std::path::Path;
use std::process::{Command, Stdio};

/// Whether `target` is ignored by the repository containing `cwd`.
///
/// This is reference information for the approval card only: `.gitignore`
/// means "not versioned", not "safe to delete" (`.env` and `*.db` are commonly
/// ignored), so it must never widen an exemption.
#[must_use]
pub fn gitignored(cwd: &Path, target: &Path) -> bool {
    Command::new("git")
        .arg("-C")
        .arg(cwd)
        .arg("check-ignore")
        .arg("-q")
        .arg("--")
        .arg(target)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}
