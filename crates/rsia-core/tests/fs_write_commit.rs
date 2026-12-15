#![allow(dead_code, unused_imports)]
//! The atomic commit protocol shared by `fs.write` and `fs.edit`
//! (spec 50 §3.4).

use std::fs;
use std::path::{Path, PathBuf};

use rsia_core::domain::WorkspaceRoot;
use rsia_core::tools::fs::{
    CommitHooks, CommitRequest, FileStamp, FsError, FsRoots, WriteOperation, WriteTarget, commit,
};
use rsia_protocol::RootMode;

/// `(tempdir, roots)` with an existing, empty `ws` root.
fn setup() -> (tempfile::TempDir, FsRoots) {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join("ws")).unwrap();
    let roots = FsRoots::new(vec![WorkspaceRoot {
        path: tmp.path().join("ws"),
        mode: RootMode::Rw,
        primary: true,
    }]);
    (tmp, roots)
}

fn target_for(roots: &FsRoots, ws: &Path, name: &str) -> WriteTarget {
    roots.resolve_write(ws, name).unwrap()
}

/// One optional commit callback.
type Hook = Box<dyn Fn(&Path) + Send + Sync>;

/// A hook set built from optional callbacks.
#[derive(Default)]
struct Hooks {
    before_temp_create: Option<Hook>,
    after_temp_written: Option<Hook>,
    before_rename: Option<Hook>,
}

impl Hooks {
    fn before_temp_create(mut self, hook: impl Fn(&Path) + Send + Sync + 'static) -> Self {
        self.before_temp_create = Some(Box::new(hook));
        self
    }

    fn after_temp_written(mut self, hook: impl Fn(&Path) + Send + Sync + 'static) -> Self {
        self.after_temp_written = Some(Box::new(hook));
        self
    }

    fn before_rename(mut self, hook: impl Fn(&Path) + Send + Sync + 'static) -> Self {
        self.before_rename = Some(Box::new(hook));
        self
    }
}

impl CommitHooks for Hooks {
    fn before_temp_create(&self, target: &Path) {
        if let Some(hook) = &self.before_temp_create {
            hook(target);
        }
    }

    fn after_temp_written(&self, target: &Path) {
        if let Some(hook) = &self.after_temp_written {
            hook(target);
        }
    }

    fn before_rename(&self, target: &Path) {
        if let Some(hook) = &self.before_rename {
            hook(target);
        }
    }
}

/// Every entry of `dir` whose name looks like a commit temp file.
fn temp_entries(dir: &Path) -> Vec<PathBuf> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.contains(".rsia-") && name.ends_with(".tmp"))
        })
        .collect();
    entries.sort();
    entries
}

#[test]
fn a_new_file_is_created_and_written() {
    let (tmp, roots) = setup();
    let ws = tmp.path().join("ws");
    let target = target_for(&roots, &ws, "new.txt");
    assert!(!target.exists);

    let outcome = commit(
        CommitRequest {
            target: &target,
            bytes: b"hello",
            new_hash: "hash-hello",
            current_hash: None,
            stamp: None,
        },
        &rsia_core::tools::fs::NoCommitHooks,
    )
    .unwrap();

    assert_eq!(outcome.operation, WriteOperation::Create);
    assert_eq!(outcome.bytes_written, 5);
    assert_eq!(fs::read(&target.canonical).unwrap(), b"hello");
}

#[test]
#[cfg(unix)]
fn an_update_replaces_content_and_preserves_the_mode() {
    use std::os::unix::fs::PermissionsExt;
    let (tmp, roots) = setup();
    let ws = tmp.path().join("ws");
    fs::write(ws.join("a.sh"), b"old").unwrap();
    fs::set_permissions(ws.join("a.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    let target = target_for(&roots, &ws, "a.sh");
    let stamp = FileStamp::from_path(&target.canonical).unwrap();

    let outcome = commit(
        CommitRequest {
            target: &target,
            bytes: b"new",
            new_hash: "hash-new",
            current_hash: Some("hash-old"),
            stamp: Some(stamp),
        },
        &rsia_core::tools::fs::NoCommitHooks,
    )
    .unwrap();

    assert_eq!(outcome.operation, WriteOperation::Update);
    assert_eq!(outcome.bytes_written, 3);
    assert_eq!(fs::read(&target.canonical).unwrap(), b"new");
    let mode = fs::metadata(&target.canonical)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o755);
}

#[test]
#[cfg(unix)]
fn an_update_restores_a_mode_the_umask_would_strip() {
    use std::os::unix::fs::PermissionsExt;
    let (tmp, roots) = setup();
    let ws = tmp.path().join("ws");
    // Discover the ambient umask's effect: a plain create asks for 0o666, so
    // any bit missing here is one the umask strips.
    let control = ws.join("control.txt");
    fs::write(&control, b"x").unwrap();
    let umask_stripped = fs::metadata(&control).unwrap().permissions().mode() & 0o777;
    if umask_stripped == 0o666 {
        // A 0o000 umask leaves nothing to strip, so the original bug cannot
        // manifest here. Skip rather than assert a vacuous fact.
        eprintln!("skipping: the ambient umask strips nothing from 0o666");
        return;
    }

    let target_path = ws.join("script.sh");
    fs::write(&target_path, b"old").unwrap();
    fs::set_permissions(&target_path, fs::Permissions::from_mode(0o666)).unwrap();
    let target = target_for(&roots, &ws, "script.sh");
    let stamp = FileStamp::from_path(&target.canonical).unwrap();

    let outcome = commit(
        CommitRequest {
            target: &target,
            bytes: b"new",
            new_hash: "hash-new",
            current_hash: Some("hash-old"),
            stamp: Some(stamp),
        },
        &rsia_core::tools::fs::NoCommitHooks,
    )
    .unwrap();

    assert_eq!(outcome.operation, WriteOperation::Update);
    let mode = fs::metadata(&target.canonical)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o666);
}

#[test]
fn identical_current_and_new_hash_returns_unchanged_without_a_temp() {
    let (tmp, roots) = setup();
    let ws = tmp.path().join("ws");
    fs::write(ws.join("same.txt"), b"same").unwrap();
    let target = target_for(&roots, &ws, "same.txt");
    let stamp = FileStamp::from_path(&target.canonical).unwrap();
    let called = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = std::sync::Arc::clone(&called);
    let hooks = Hooks::default().before_temp_create(move |_| {
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
    });

    let outcome = commit(
        CommitRequest {
            target: &target,
            bytes: b"same",
            new_hash: "identical",
            current_hash: Some("identical"),
            stamp: Some(stamp),
        },
        &hooks,
    )
    .unwrap();

    assert_eq!(outcome.operation, WriteOperation::Unchanged);
    assert_eq!(outcome.bytes_written, 0);
    assert!(!called.load(std::sync::atomic::Ordering::SeqCst));
    assert!(temp_entries(&target.parent).is_empty());
}

#[test]
fn the_old_content_stays_visible_until_the_rename() {
    let (tmp, roots) = setup();
    let ws = tmp.path().join("ws");
    fs::write(ws.join("a.txt"), b"old").unwrap();
    let target = target_for(&roots, &ws, "a.txt");
    let stamp = FileStamp::from_path(&target.canonical).unwrap();
    let canonical = target.canonical.clone();
    let canonical_for_hook = canonical.clone();
    let hooks = Hooks::default().after_temp_written(move |_| {
        assert_eq!(fs::read(&canonical_for_hook).unwrap(), b"old");
    });

    commit(
        CommitRequest {
            target: &target,
            bytes: b"new-content",
            new_hash: "hash-new",
            current_hash: Some("hash-old"),
            stamp: Some(stamp),
        },
        &hooks,
    )
    .unwrap();

    assert_eq!(fs::read(&canonical).unwrap(), b"new-content");
}

#[test]
fn a_target_changed_after_the_stamp_is_stale_read_and_the_temp_is_removed() {
    let (tmp, roots) = setup();
    let ws = tmp.path().join("ws");
    fs::write(ws.join("a.txt"), b"old").unwrap();
    let target = target_for(&roots, &ws, "a.txt");
    let stamp = FileStamp::from_path(&target.canonical).unwrap();
    let canonical = target.canonical.clone();
    let canonical_for_hook = canonical.clone();
    let hooks = Hooks::default().after_temp_written(move |_| {
        fs::write(&canonical_for_hook, b"external rewrite").unwrap();
    });

    let err = commit(
        CommitRequest {
            target: &target,
            bytes: b"new",
            new_hash: "hash-new",
            current_hash: Some("hash-old"),
            stamp: Some(stamp),
        },
        &hooks,
    )
    .unwrap_err();

    assert!(matches!(err, FsError::StaleRead { .. }), "{err:?}");
    assert_eq!(fs::read(&canonical).unwrap(), b"external rewrite");
    assert!(temp_entries(&target.parent).is_empty());
}

#[test]
fn a_target_created_after_a_missing_stamp_is_stale_read() {
    let (tmp, roots) = setup();
    let ws = tmp.path().join("ws");
    let target = target_for(&roots, &ws, "new.txt");
    let canonical = target.canonical.clone();
    let canonical_for_hook = canonical.clone();
    let hooks = Hooks::default().after_temp_written(move |_| {
        fs::write(&canonical_for_hook, b"created elsewhere").unwrap();
    });

    let err = commit(
        CommitRequest {
            target: &target,
            bytes: b"new",
            new_hash: "hash-new",
            current_hash: None,
            stamp: None,
        },
        &hooks,
    )
    .unwrap_err();

    assert!(matches!(err, FsError::StaleRead { .. }), "{err:?}");
    assert_eq!(fs::read(&canonical).unwrap(), b"created elsewhere");
    assert!(temp_entries(&target.parent).is_empty());
}

#[test]
fn a_hard_link_keeps_the_old_inode() {
    let (tmp, roots) = setup();
    let ws = tmp.path().join("ws");
    fs::write(ws.join("a.txt"), b"old").unwrap();
    fs::hard_link(ws.join("a.txt"), ws.join("b.txt")).unwrap();
    let target = target_for(&roots, &ws, "a.txt");
    let stamp = FileStamp::from_path(&target.canonical).unwrap();

    commit(
        CommitRequest {
            target: &target,
            bytes: b"new",
            new_hash: "hash-new",
            current_hash: Some("hash-old"),
            stamp: Some(stamp),
        },
        &rsia_core::tools::fs::NoCommitHooks,
    )
    .unwrap();

    assert_eq!(fs::read(ws.join("a.txt")).unwrap(), b"new");
    assert_eq!(fs::read(ws.join("b.txt")).unwrap(), b"old");
}

#[test]
fn the_temp_name_uses_the_file_name_and_sixteen_hex_digits() {
    let (tmp, roots) = setup();
    let ws = tmp.path().join("ws");
    fs::write(ws.join("note.txt"), b"old").unwrap();
    let target = target_for(&roots, &ws, "note.txt");
    let stamp = FileStamp::from_path(&target.canonical).unwrap();
    let parent = target.parent.clone();
    let hooks = Hooks::default().after_temp_written(move |_| {
        let entries = temp_entries(&parent);
        assert_eq!(entries.len(), 1, "{entries:?}");
        let name = entries[0].file_name().unwrap().to_str().unwrap();
        assert!(
            regex::Regex::new(r"^note\.txt\.rsia-[0-9a-f]{16}\.tmp$")
                .unwrap()
                .is_match(name),
            "{name}"
        );
    });

    commit(
        CommitRequest {
            target: &target,
            bytes: b"new",
            new_hash: "hash-new",
            current_hash: Some("hash-old"),
            stamp: Some(stamp),
        },
        &hooks,
    )
    .unwrap();

    assert!(temp_entries(&target.parent).is_empty());
}

#[test]
#[cfg(unix)]
fn a_parent_swapped_after_resolution_is_path_escaped_and_removes_the_temp() {
    use std::os::unix::fs::symlink;
    let (tmp, roots) = setup();
    let ws = tmp.path().join("ws");
    fs::write(ws.join("a.txt"), b"old").unwrap();
    let outside = tmp.path().join("outside");
    fs::create_dir(&outside).unwrap();
    let target = target_for(&roots, &ws, "a.txt");
    let stamp = FileStamp::from_path(&target.canonical).unwrap();
    let parent = target.parent.clone();
    let aside = tmp.path().join("parent.old");
    let outside_for_hook = outside.clone();
    let parent_for_hook = parent.clone();
    let aside_for_hook = aside.clone();
    let hooks = Hooks::default().before_temp_create(move |_| {
        fs::rename(&parent_for_hook, &aside_for_hook).unwrap();
        symlink(&outside_for_hook, &parent).unwrap();
    });

    let err = commit(
        CommitRequest {
            target: &target,
            bytes: b"new",
            new_hash: "hash-new",
            current_hash: Some("hash-old"),
            stamp: Some(stamp),
        },
        &hooks,
    )
    .unwrap_err();

    assert!(matches!(err, FsError::PathEscaped { .. }), "{err:?}");
    assert!(temp_entries(&aside).is_empty());
    assert!(temp_entries(&outside).is_empty());
    assert!(fs::read_dir(&outside).unwrap().next().is_none());
    assert_eq!(fs::read(aside.join("a.txt")).unwrap(), b"old");
}

#[cfg(unix)]
fn running_as_root() -> bool {
    std::process::Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .and_then(|stdout| stdout.trim().parse::<u32>().ok())
        == Some(0)
}

#[test]
#[cfg(unix)]
fn a_rename_failure_removes_the_temp_and_keeps_the_old_file() {
    use std::os::unix::fs::PermissionsExt;
    // A privileged process ignores the directory mode; nothing to observe.
    if running_as_root() {
        return;
    }
    let (tmp, roots) = setup();
    let ws = tmp.path().join("ws");
    fs::write(ws.join("a.txt"), b"old").unwrap();
    let target = target_for(&roots, &ws, "a.txt");
    let stamp = FileStamp::from_path(&target.canonical).unwrap();
    let parent = target.parent.clone();
    let aside = tmp.path().join("aside");
    let parent_for_temp = parent.clone();
    let parent_for_rename = parent.clone();
    let aside_for_hook = aside.clone();
    let hooks = Hooks::default()
        .after_temp_written(move |_| {
            fs::set_permissions(&parent_for_temp, fs::Permissions::from_mode(0o555)).unwrap();
        })
        .before_rename(move |_| {
            // The parent directory is unwritable while the rename is prepared.
            // Restoring the mode first lets the commit reclaim the temp, and
            // replacing the parent with a regular file makes the rename fail
            // with ENOTDIR while the old file stays intact in `aside`.
            fs::set_permissions(&parent_for_rename, fs::Permissions::from_mode(0o755)).unwrap();
            fs::rename(&parent_for_rename, &aside_for_hook).unwrap();
            fs::write(&parent_for_rename, b"not a directory").unwrap();
        });

    let err = commit(
        CommitRequest {
            target: &target,
            bytes: b"new",
            new_hash: "hash-new",
            current_hash: Some("hash-old"),
            stamp: Some(stamp),
        },
        &hooks,
    )
    .unwrap_err();

    assert!(
        matches!(err, FsError::WriteFailed { ref phase, .. } if phase == "rename"),
        "{err:?}"
    );
    assert_eq!(fs::read(aside.join("a.txt")).unwrap(), b"old");
    assert!(
        temp_entries(&aside).is_empty(),
        "{:?}",
        temp_entries(&aside)
    );
}

#[test]
fn no_temp_file_remains_after_a_successful_commit() {
    let (tmp, roots) = setup();
    let ws = tmp.path().join("ws");
    fs::write(ws.join("a.txt"), b"old").unwrap();
    let target = target_for(&roots, &ws, "a.txt");
    let stamp = FileStamp::from_path(&target.canonical).unwrap();

    commit(
        CommitRequest {
            target: &target,
            bytes: b"new",
            new_hash: "hash-new",
            current_hash: Some("hash-old"),
            stamp: Some(stamp),
        },
        &rsia_core::tools::fs::NoCommitHooks,
    )
    .unwrap();

    assert!(temp_entries(&target.parent).is_empty());
    assert_eq!(fs::read(&target.canonical).unwrap(), b"new");
}
