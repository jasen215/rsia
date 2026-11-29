//! Git checkout discovery shared by workspace registration and the write lease
//! (spec 51.2 §3.1).

use std::path::{Path, PathBuf};

/// The canonical git checkout root that contains `canonical_target`, or `None`
/// when the target is outside every checkout.
///
/// `canonical_target` must be an absolute, canonical path: callers pass
/// [`WriteTarget::canonical`](crate::tools::fs::WriteTarget::canonical) or a
/// canonical registry path. Ancestors are walked with filesystem checks only.
pub fn checkout_root(canonical_target: &Path) -> Option<PathBuf> {
    if !canonical_target.is_absolute() {
        return None;
    }
    for dir in canonical_target.ancestors() {
        let dot_git = dir.join(".git");
        // A `.git` regular file is a linked worktree or submodule checkout; a
        // `.git` directory only counts when it also carries `HEAD`. I/O
        // uncertainty (permission denied, races) reads as "not here" and the
        // search continues upward.
        let is_checkout = dot_git.is_file() || (dot_git.is_dir() && dot_git.join("HEAD").exists());
        if is_checkout {
            tracing::debug!(checkout_root = %dir.display(), "resolved git checkout root");
            return Some(dir.to_path_buf());
        }
    }
    None
}

/// The lease's stored string form of the checkout key: lossy UTF-8 of
/// [`checkout_root`], or `None` when the target is outside every checkout.
pub(crate) fn checkout_key(canonical_target: &Path) -> Option<String> {
    checkout_root(canonical_target).map(|root| root.to_string_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use tempfile::TempDir;

    use super::checkout_root;

    fn canonical(path: &Path) -> PathBuf {
        fs::canonicalize(path).expect("canonical")
    }

    fn tmpdir() -> TempDir {
        tempfile::tempdir().expect("tempdir")
    }

    fn canonical_tmp(tmp: &TempDir) -> PathBuf {
        canonical(tmp.path())
    }

    fn write_head(repo: &Path) {
        fs::create_dir_all(repo.join(".git")).expect(".git");
        fs::write(repo.join(".git").join("HEAD"), "ref: refs/heads/main\n").expect("HEAD");
    }

    #[test]
    fn a_main_checkout_is_the_directory_holding_the_git_directory() {
        let tmp = tmpdir();
        let repo = canonical_tmp(&tmp).join("repo");
        write_head(&repo);
        fs::create_dir_all(repo.join("src")).expect("src");
        fs::write(repo.join("src").join("lib.rs"), "").expect("lib");
        assert_eq!(
            checkout_root(&repo.join("src").join("lib.rs")),
            Some(canonical(&repo))
        );
    }

    #[test]
    fn a_linked_worktree_is_the_directory_holding_the_git_file() {
        let tmp = tmpdir();
        let repo = canonical_tmp(&tmp).join("repo");
        write_head(&repo);
        let worktree = repo.join(".worktrees").join("x");
        fs::create_dir_all(worktree.join("src")).expect("src");
        fs::write(worktree.join(".git"), "gitdir: ../.git/worktrees/x\n").expect(".git file");
        fs::write(worktree.join("src").join("lib.rs"), "").expect("lib");
        assert_eq!(
            checkout_root(&worktree.join("src").join("lib.rs")),
            Some(canonical(&worktree))
        );
    }

    #[test]
    fn a_nested_repository_wins_over_its_parent() {
        let tmp = tmpdir();
        let repo = canonical_tmp(&tmp).join("repo");
        write_head(&repo);
        let dep = repo.join("vendor").join("dep");
        write_head(&dep);
        fs::write(dep.join("a.rs"), "").expect("a.rs");
        assert_eq!(checkout_root(&dep.join("a.rs")), Some(canonical(&dep)));
    }

    #[test]
    fn a_git_directory_without_head_is_not_a_checkout() {
        let tmp = tmpdir();
        let outer = canonical_tmp(&tmp).join("outer");
        fs::create_dir_all(outer.join(".git")).expect(".git");
        fs::create_dir_all(outer.join("src")).expect("src");
        fs::write(outer.join("src").join("lib.rs"), "").expect("lib");
        assert_eq!(checkout_root(&outer.join("src").join("lib.rs")), None);
    }

    #[test]
    fn a_relative_path_has_no_checkout() {
        assert_eq!(checkout_root(Path::new("src/lib.rs")), None);
    }

    #[test]
    fn a_path_outside_every_repository_has_no_checkout() {
        let tmp = tmpdir();
        let target = canonical_tmp(&tmp).join("a.rs");
        fs::write(&target, "").expect("a.rs");
        assert_eq!(checkout_root(&target), None);
    }

    #[test]
    fn a_target_that_does_not_exist_derives_from_its_parent() {
        let tmp = tmpdir();
        let repo = canonical_tmp(&tmp).join("repo");
        write_head(&repo);
        fs::create_dir_all(repo.join("src")).expect("src");
        assert_eq!(
            checkout_root(&repo.join("src").join("new.rs")),
            Some(canonical(&repo))
        );
    }
}
