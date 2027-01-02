#![allow(dead_code, unused_imports)]
use crate::support;
use rsia_storage::registry::{Registry, RegistryService};

fn service() -> (tempfile::TempDir, RegistryService) {
    let dir = support::temp_dir();
    let service = RegistryService::open(support::paths_in(dir.path())).unwrap();
    (dir, service)
}

#[test]
fn path_identity_is_stable_without_a_display_list() {
    let (_dir, r) = service();
    let project = support::temp_dir();
    let first = r.resolve_workspace_identity(project.path()).unwrap();
    let second = r.resolve_workspace_identity(project.path()).unwrap();
    assert_eq!(first, second);
    assert_eq!(first.generation, 1);
    assert_eq!(
        first.primary_root,
        std::fs::canonicalize(project.path()).unwrap()
    );
    assert!(!r.paths().workspace_list().exists());
}

#[test]
fn a_corrupt_display_does_not_block_path_identity() {
    let (_dir, r) = service();
    let project = support::temp_dir();
    std::fs::create_dir_all(r.paths().workspace_list().parent().unwrap()).unwrap();
    std::fs::write(r.paths().workspace_list(), "{broken").unwrap();
    assert!(r.resolve_workspace_identity(project.path()).is_ok());
}
