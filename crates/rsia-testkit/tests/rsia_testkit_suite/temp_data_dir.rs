//! TempDataDir acceptance tests.

use rsia_testkit::TempDataDir;

#[test]
fn new_creates_a_directory() {
    let dir = TempDataDir::new("rsia-testkit-");
    assert!(dir.root().is_dir());
}

#[test]
fn close_removes_the_directory() {
    let dir = TempDataDir::new("rsia-testkit-");
    let root = dir.root().to_path_buf();
    dir.close().expect("close");
    assert!(!root.exists());
}

#[test]
fn drop_removes_the_directory() {
    let root = {
        let dir = TempDataDir::new("rsia-testkit-");
        dir.root().to_path_buf()
    };
    assert!(!root.exists());
}

#[test]
fn persist_keeps_the_directory() {
    let dir = TempDataDir::new("rsia-testkit-");
    let root = dir.persist();
    assert!(root.is_dir());
    std::fs::remove_dir_all(root).expect("cleanup");
}
