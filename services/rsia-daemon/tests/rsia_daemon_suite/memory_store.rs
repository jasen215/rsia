#![allow(dead_code, unused_imports)]
//! `workspaces/<id>/MEMORY.md` reads, atomic writes, and the per-workspace
//! lock (spec 128 §3.1, §4.3, §5, spec 34.2).

#![cfg(unix)]

use std::path::PathBuf;
use std::sync::Arc;

use rsia_core::memory::{MemoryRejectReason, MemoryWriteArgs};
use rsia_daemon::MemoryStore;
use rsia_protocol::WorkspaceId;
use rsia_storage::paths::PlatformFs;

struct Fixture {
    _root: tempfile::TempDir,
    store: Arc<MemoryStore>,
    workspaces: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::Builder::new()
            .prefix("rsia-memory-")
            .tempdir_in("/tmp")
            .expect("temp root");
        let workspaces = root.path().join("workspaces");
        let store = Arc::new(MemoryStore::new(workspaces.clone()));
        Self {
            _root: root,
            store,
            workspaces,
        }
    }

    fn path(&self, workspace: WorkspaceId) -> PathBuf {
        self.workspaces
            .join(workspace.to_string())
            .join("MEMORY.md")
    }
}

fn add(content: &str) -> MemoryWriteArgs {
    serde_json::from_value(serde_json::json!({"action": "add", "content": content}))
        .expect("valid arguments")
}

fn remove(old: &str) -> MemoryWriteArgs {
    serde_json::from_value(serde_json::json!({"action": "remove", "old": old}))
        .expect("valid arguments")
}

fn replace(old: &str, content: &str) -> MemoryWriteArgs {
    serde_json::from_value(serde_json::json!({"action": "replace", "old": old, "content": content}))
        .expect("valid arguments")
}

#[test]
fn memory_lives_under_the_workspace_directory() {
    let fixture = Fixture::new();
    let ws = WorkspaceId::parse("article").unwrap();
    fixture
        .store
        .write(ws.clone(), &add("alpha"), 1_000)
        .unwrap();
    let path = fixture.path(ws.clone());
    assert!(path.is_file());
    assert_eq!(path, fixture.workspaces.join("article").join("MEMORY.md"));
    assert!(!fixture.workspaces.parent().unwrap().join("agents").exists());
}

#[test]
fn a_missing_file_loads_as_empty_and_is_not_created() {
    let fixture = Fixture::new();
    let workspace = WorkspaceId::parse("article").unwrap();
    let snapshot = fixture
        .store
        .load(workspace.clone())
        .expect("a missing file is empty");
    assert!(snapshot.is_empty());
    assert!(
        !fixture.workspaces.exists(),
        "load never creates the workspaces dir"
    );
}

#[test]
fn a_write_creates_the_file_under_the_workspace_directory_with_private_modes() {
    let fixture = Fixture::new();
    let workspace = WorkspaceId::parse("article").unwrap();
    fixture
        .store
        .write(workspace.clone(), &add("alpha"), 1_000)
        .expect("write");

    let path = fixture.path(workspace.clone());
    assert!(path.is_file());
    assert_eq!(PlatformFs::mode(&fixture.workspaces).unwrap(), 0o700);
    assert_eq!(
        PlatformFs::mode(path.parent().unwrap()).unwrap(),
        0o700,
        "the workspace directory is private"
    );
    assert_eq!(PlatformFs::mode(&path).unwrap(), 0o600);
    assert!(
        !path.parent().unwrap().join("memory").exists(),
        "v0.1 never creates memory/ (AC-17)"
    );
}

#[test]
fn a_write_then_load_round_trips_with_one_trailing_newline() {
    let fixture = Fixture::new();
    let workspace = WorkspaceId::parse("article").unwrap();
    fixture
        .store
        .write(workspace.clone(), &add("alpha"), 1_000)
        .expect("write");
    let output = fixture
        .store
        .write(workspace.clone(), &add("beta"), 1_000)
        .expect("write");
    assert_eq!(output.entry_count, 2);
    assert!(output.changed);

    let text = std::fs::read_to_string(fixture.path(workspace.clone())).unwrap();
    assert_eq!(text, "alpha\nbeta\n");
    let snapshot = fixture.store.load(workspace.clone()).expect("load");
    assert_eq!(snapshot.entries, ["alpha", "beta"]);
}

#[test]
fn a_second_identical_add_does_not_rewrite_the_file() {
    let fixture = Fixture::new();
    let workspace = WorkspaceId::parse("article").unwrap();
    let dir = fixture.workspaces.join(workspace.to_string());
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("MEMORY.md"), b"alpha").unwrap();

    let output = fixture
        .store
        .write(workspace.clone(), &add("  alpha  "), 1_000)
        .expect("the duplicate is accepted");
    assert!(!output.changed);
    assert_eq!(output.entries, ["alpha"]);
    assert_eq!(
        std::fs::read(fixture.path(workspace.clone())).unwrap(),
        b"alpha",
        "a no-op leaves the bytes untouched"
    );
}

#[test]
fn remove_and_replace_rewrite_the_file() {
    let fixture = Fixture::new();
    let workspace = WorkspaceId::parse("article").unwrap();
    fixture
        .store
        .write(workspace.clone(), &add("alpha"), 1_000)
        .expect("write");
    fixture
        .store
        .write(workspace.clone(), &add("beta"), 1_000)
        .expect("write");

    let output = fixture
        .store
        .write(workspace.clone(), &replace("alpha", "gamma"), 1_000)
        .expect("replace");
    assert_eq!(output.entries, ["gamma", "beta"]);
    let output = fixture
        .store
        .write(workspace.clone(), &remove("gamma"), 1_000)
        .expect("remove");
    assert_eq!(output.entries, ["beta"]);
    assert_eq!(
        std::fs::read_to_string(fixture.path(workspace.clone())).unwrap(),
        "beta\n"
    );
}

#[test]
fn a_non_utf8_file_is_rejected_and_left_untouched() {
    let fixture = Fixture::new();
    let workspace = WorkspaceId::parse("article").unwrap();
    let dir = fixture.workspaces.join(workspace.to_string());
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("MEMORY.md"), b"\xff\xfe").unwrap();

    let error = fixture
        .store
        .write(workspace.clone(), &add("alpha"), 1_000)
        .expect_err("a non-UTF-8 file is refused");
    assert_eq!(error.reason, MemoryRejectReason::Io);
    assert!(error.message.is_some());
    assert_eq!(
        std::fs::read(fixture.path(workspace.clone())).unwrap(),
        b"\xff\xfe"
    );
    assert!(fixture.store.load(workspace.clone()).is_err());
}

#[test]
fn a_file_over_64_kib_is_rejected() {
    let fixture = Fixture::new();
    let workspace = WorkspaceId::parse("article").unwrap();
    let dir = fixture.workspaces.join(workspace.to_string());
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("MEMORY.md"), "a".repeat(65 * 1024)).unwrap();

    let error = fixture
        .store
        .write(workspace.clone(), &add("alpha"), 1_000)
        .expect_err("an oversized file is refused");
    assert_eq!(error.reason, MemoryRejectReason::Io);
    assert!(fixture.store.load(workspace.clone()).is_err());
}

#[test]
fn concurrent_adds_keep_both_entries() {
    let fixture = Fixture::new();
    let workspace = WorkspaceId::parse("article").unwrap();
    let first = Arc::clone(&fixture.store);
    let second = Arc::clone(&fixture.store);
    let workspace_one = workspace.clone();
    let workspace_two = workspace.clone();
    let one = std::thread::spawn(move || first.write(workspace_one, &add("alpha"), 1_000));
    let two = std::thread::spawn(move || second.write(workspace_two, &add("beta"), 1_000));
    one.join().unwrap().expect("the first add lands");
    two.join().unwrap().expect("the second add lands");

    let mut entries = fixture
        .store
        .load(workspace.clone())
        .unwrap()
        .entries
        .clone();
    entries.sort();
    assert_eq!(entries, ["alpha", "beta"]);
}

#[test]
fn a_directory_in_place_of_the_file_reports_io_and_leaves_no_temp_file() {
    let fixture = Fixture::new();
    let workspace = WorkspaceId::parse("article").unwrap();
    let dir = fixture.workspaces.join(workspace.to_string());
    std::fs::create_dir_all(dir.join("MEMORY.md")).unwrap();

    let error = fixture
        .store
        .write(workspace.clone(), &add("alpha"), 1_000)
        .expect_err("the rename cannot replace a directory");
    assert_eq!(error.reason, MemoryRejectReason::Io);
    assert!(dir.join("MEMORY.md").is_dir(), "the old path is intact");

    let leftovers: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".tmp."))
        .collect();
    assert!(leftovers.is_empty(), "temp files left: {leftovers:?}");
}

#[test]
fn load_keeps_a_line_over_240_scalars() {
    let fixture = Fixture::new();
    let workspace = WorkspaceId::parse("article").unwrap();
    let dir = fixture.workspaces.join(workspace.to_string());
    std::fs::create_dir_all(&dir).unwrap();
    let long = "x".repeat(300);
    std::fs::write(dir.join("MEMORY.md"), format!("{long}\n")).unwrap();

    let snapshot = fixture.store.load(workspace.clone()).unwrap();
    assert_eq!(snapshot.entries.len(), 1);
    assert_eq!(snapshot.entries[0].chars().count(), 300);
}
