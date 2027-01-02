#![allow(dead_code, unused_imports)]
//! The internal workspace root rule (spec 26.1 §3 rule 1).

use std::path::Path;

use rsia_cli::workspace::internal_root;
use rsia_protocol::WorkspaceId;

#[test]
fn the_internal_root_is_the_id_under_workspaces() {
    let id = WorkspaceId::parse("article").expect("id");
    assert_eq!(
        internal_root(Path::new("/data"), &id),
        Path::new("/data/workspaces/article")
    );
}

#[test]
fn the_internal_root_never_canonicalizes() {
    let id = WorkspaceId::parse("article").expect("id");
    assert_eq!(
        internal_root(Path::new("/data/../data"), &id),
        Path::new("/data/../data/workspaces/article")
    );
}
