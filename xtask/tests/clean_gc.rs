//! End-to-end tests for `xtask clean-gc`: the real binary runs against a
//! synthetic target tree, so exit codes and output lines are pinned.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

/// A synthetic target tree: one live unit (hash `0123456789abcdef`) with its
/// three artifacts, one dead unit (hash `1111111111111111`) with two, and one
/// unattributable file that `clean-gc` must leave alone.
fn make_target() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("debug");
    fs::create_dir_all(root.join(".fingerprint/lib-0123456789abcdef")).unwrap();
    fs::create_dir_all(root.join(".fingerprint/cli-fedcba9876543210")).unwrap();
    let deps = root.join("deps");
    fs::create_dir_all(&deps).unwrap();
    fs::write(deps.join("liblive-0123456789abcdef.rlib"), b"0123456789").unwrap();
    fs::write(deps.join("liblive-0123456789abcdef.rmeta"), b"0123456789").unwrap();
    fs::write(deps.join("liblive-0123456789abcdef.d"), b"0123456789").unwrap();
    fs::write(deps.join("libdead-1111111111111111.rlib"), b"0123456789").unwrap();
    fs::write(deps.join("libdead-1111111111111111.d"), b"0123456789").unwrap();
    fs::write(
        deps.join("liblive-0123456789abcdef.extra.0abc.rcgu.o"),
        b"0123456789",
    )
    .unwrap();
    fs::write(deps.join("libplain.rlib"), b"0123456789").unwrap();
    (tmp, deps)
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(args)
        .output()
        .expect("xtask binary runs")
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn dry_run_lists_orphans_and_removes_nothing() {
    let (tmp, deps) = make_target();
    let o = run(&[
        "clean-gc",
        "--dry-run",
        "--target-dir",
        tmp.path().to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(
        stdout(&o),
        format!(
            "clean-gc (dry run): would remove 3 files, 30 bytes from {}\n",
            deps.display()
        )
    );
    assert!(deps.join("libdead-1111111111111111.rlib").exists());
}

#[test]
fn apply_removes_orphans_and_keeps_live_artifacts() {
    let (tmp, deps) = make_target();
    let o = run(&["clean-gc", "--target-dir", tmp.path().to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(
        stdout(&o),
        format!(
            "clean-gc: removed 3 files, 30 bytes from {}\n",
            deps.display()
        )
    );
    assert!(!deps.join("libdead-1111111111111111.rlib").exists());
    assert!(!deps.join("libdead-1111111111111111.d").exists());
    assert!(
        !deps
            .join("liblive-0123456789abcdef.extra.0abc.rcgu.o")
            .exists()
    );
    assert!(deps.join("liblive-0123456789abcdef.rlib").exists());
    assert!(deps.join("libplain.rlib").exists());
}
