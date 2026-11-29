//! Directory and git-branch labels for the status bar.

use std::path::Path;

/// The current directory name and its git branch, when both are discoverable.
///
/// The branch comes from `.git/HEAD` (or the worktree's `gitdir` indirection),
/// so no subprocess is spawned from the UI.
pub(crate) fn label(cwd: &Path) -> (String, Option<String>) {
    let directory = cwd
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| cwd.to_string_lossy().into_owned());
    (directory, branch(cwd))
}

fn branch(cwd: &Path) -> Option<String> {
    for directory in cwd.ancestors() {
        let git = directory.join(".git");
        if git.is_dir() {
            return parse_head(&git.join("HEAD"));
        }
        if git.is_file() {
            let pointer = std::fs::read_to_string(&git).ok()?;
            let path = pointer.trim().strip_prefix("gitdir:")?.trim();
            let path = Path::new(path);
            let path = if path.is_absolute() {
                path.to_path_buf()
            } else {
                directory.join(path)
            };
            return parse_head(&path.join("HEAD"));
        }
    }
    None
}

fn parse_head(head: &Path) -> Option<String> {
    let text = std::fs::read_to_string(head).ok()?;
    let text = text.trim();
    if let Some(reference) = text.strip_prefix("ref:") {
        let reference = reference.trim();
        return reference
            .strip_prefix("refs/heads/")
            .map(str::to_string)
            .or_else(|| Some(reference.trim_start_matches("refs/tags/").to_string()));
    }
    // Detached HEAD: short commit.
    Some(text.chars().take(7).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn label_reads_the_leaf_directory_and_branch() {
        let root = std::env::temp_dir().join(format!(
            "rsia-label-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        let workspace = root.join("rsia");
        std::fs::create_dir_all(workspace.join(".git")).expect("temp git dir");
        std::fs::write(workspace.join(".git/HEAD"), "ref: refs/heads/main\n").expect("HEAD");
        let (directory, branch) = label(&workspace);
        assert_eq!(directory, "rsia");
        assert_eq!(branch.as_deref(), Some("main"));
        let _ = std::fs::remove_dir_all(root);
    }
}
