//! Create-only personal drafts; shared USER.md is best-effort at the call site.
use std::{io::Write, path::Path};
pub(crate) fn soul_draft(name: &str, id: &str) -> String {
    let identity = if name == id {
        format!("`{id}`")
    } else {
        format!("{name} (agent id: `{id}`)")
    };
    format!(
        "# Soul\n\nYou are {identity}. Describe in your own words who this agent is, how it speaks, and what it will not do. Replace this paragraph with that description.\n"
    )
}
pub(crate) fn ensure_private_file(path: &Path, contents: &str) -> Result<bool, std::io::Error> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(mut file) => {
            file.write_all(contents.as_bytes())?;
            file.sync_all()?;
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(error) => Err(error),
    }
}
pub(crate) fn ensure_user_md(root: &Path) -> Result<bool, std::io::Error> {
    ensure_private_file(&root.join("USER.md"), "# User\n")
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn the_soul_draft_names_the_agent_in_one_paragraph() {
        let draft = soul_draft("Article", "article");
        assert!(draft.starts_with("# Soul\n\nYou are Article (agent id: `article`). Describe"));
        assert_eq!(draft.matches("\n\n").count(), 1);
        assert!(draft.ends_with("Replace this paragraph with that description.\n"));
    }
    #[test]
    fn the_soul_draft_falls_back_to_the_id_as_the_name() {
        assert_eq!(
            soul_draft("article", "article"),
            "# Soul\n\nYou are `article`. Describe in your own words who this agent is, how it speaks, and what it will not do. Replace this paragraph with that description.\n"
        );
    }
    #[test]
    fn a_private_file_is_created_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("SOUL.md");
        let draft = soul_draft("article", "article");
        assert!(ensure_private_file(&path, &draft).unwrap());
        assert_eq!(std::fs::read(&path).unwrap(), draft.as_bytes());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        std::fs::write(&path, "mine\n").unwrap();
        assert!(!ensure_private_file(&path, &draft).unwrap());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "mine\n");
    }
    #[test]
    fn user_md_is_created_once_with_the_shared_template() {
        let dir = tempfile::tempdir().unwrap();
        assert!(ensure_user_md(dir.path()).unwrap());
        assert_eq!(
            std::fs::read_to_string(dir.path().join("USER.md")).unwrap(),
            "# User\n"
        );
        assert!(!ensure_user_md(dir.path()).unwrap());
    }
}
