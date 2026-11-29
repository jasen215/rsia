//! The hand-written files a personal Agent starts with (spec 143.2 §3.4).
//!
//! Both files are create-only: a second `rsia agent create --personal` must
//! keep whatever the user wrote. That is why the opens use
//! `create_new` (O_EXCL) rather than a temp file plus rename, which would
//! replace a file a concurrent run had just created.

use std::io::Write as _;
use std::path::Path;

use crate::commands::CliError;
use crate::commands::init_content::user_md;

/// The `SOUL.md` body written once into `R/workspaces/<id>/`.
///
/// The draft opens by naming the Agent (spec 143.2 §3.2): `name` is the
/// display name, which falls back to `id` when `agent create --personal` ran
/// without `--name`. The shape stays the spec's one replaceable paragraph;
/// the user rewrites it afterwards.
pub fn soul_draft(name: &str, id: &str) -> String {
    let identity = if name == id {
        format!("`{id}`")
    } else {
        format!("{name} (agent id: `{id}`)")
    };
    format!(
        "# Soul\n\nYou are {identity}. Describe in your own words who this agent \
         is, how it speaks, and what it will not do. Replace this paragraph with \
         that description.\n"
    )
}

/// Create `path` with `contents` unless it already exists.
///
/// Returns `Ok(true)` when this call created the file and `Ok(false)` when it
/// kept an existing one. The file is private to the user (`0600`) on unix.
pub(crate) fn ensure_private_file(path: &Path, contents: &str) -> Result<bool, CliError> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(mut file) => {
            file.write_all(contents.as_bytes()).map_err(|error| {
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

/// Write `<root>/USER.md` from the shared template unless it already exists.
///
/// Returns `Ok(true)` when this call created the file.
pub(crate) fn ensure_user_md(root: &Path) -> Result<bool, CliError> {
    ensure_private_file(&root.join("USER.md"), user_md())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_soul_draft_names_the_agent_in_one_paragraph() {
        let draft = soul_draft("Article", "article");
        assert!(
            draft.starts_with("# Soul\n\nYou are Article (agent id: `article`). Describe"),
            "{draft}"
        );
        assert_eq!(draft.matches("\n\n").count(), 1);
        assert!(draft.ends_with("Replace this paragraph with that description.\n"));
    }

    #[test]
    fn the_soul_draft_falls_back_to_the_id_as_the_name() {
        let draft = soul_draft("article", "article");
        assert_eq!(
            draft,
            "# Soul\n\nYou are `article`. Describe in your own words who this agent \
             is, how it speaks, and what it will not do. Replace this paragraph with \
             that description.\n"
        );
    }

    #[test]
    fn a_private_file_is_created_once() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("SOUL.md");
        let draft = soul_draft("article", "article");
        assert!(ensure_private_file(&path, &draft).expect("create"));
        assert_eq!(std::fs::read(&path).expect("read"), draft.as_bytes());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::write(&path, "mine\n").expect("replace");
        assert!(!ensure_private_file(&path, &draft).expect("keep"));
        assert_eq!(std::fs::read_to_string(&path).expect("read"), "mine\n");
    }

    #[test]
    fn user_md_is_created_once_with_the_shared_template() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(ensure_user_md(dir.path()).expect("create"));
        assert_eq!(
            std::fs::read_to_string(dir.path().join("USER.md")).expect("read"),
            crate::commands::init_content::user_md()
        );
        assert!(!ensure_user_md(dir.path()).expect("keep"));
    }
}
