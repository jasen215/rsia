//! Shared setup USER.md creation. Personal SOUL.md/USER.md drafts belong to the daemon.
//!
//! The daemon authors configuration and personal assets through `agent.create`.
//! Setup retains this create-only USER.md writer: existing bytes are never replaced.

use std::io::Write as _;
use std::path::Path;

use crate::commands::CliError;
use crate::commands::init_content::user_md;

/// Write `<root>/USER.md` from the shared template unless it already exists.
///
/// Returns `Ok(true)` when this call created the file and `Ok(false)` when it
/// kept an existing one. The file is private to the user (`0600`) on unix.
pub(crate) fn ensure_user_md(root: &Path) -> Result<bool, CliError> {
    let path = root.join("USER.md");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(&path) {
        Ok(mut file) => {
            file.write_all(user_md().as_bytes()).map_err(|error| {
                CliError::Io(format!("cannot write {}: {error}", path.display()))
            })?;
            file.sync_all().map_err(|error| {
                CliError::Io(format!("cannot write {}: {error}", path.display()))
            })?;
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(error) => Err(CliError::Io(format!(
            "cannot create {}: {error}",
            path.display()
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_md_uses_shared_template_and_keeps_existing_bytes() {
        let root = tempfile::tempdir().expect("root");
        assert!(ensure_user_md(root.path()).expect("create"));
        assert_eq!(
            std::fs::read_to_string(root.path().join("USER.md")).expect("read"),
            user_md()
        );
        std::fs::write(root.path().join("USER.md"), b"keep\r\n").expect("user draft");
        assert!(!ensure_user_md(root.path()).expect("keep"));
        assert_eq!(
            std::fs::read(root.path().join("USER.md")).expect("read"),
            b"keep\r\n"
        );
    }
}
