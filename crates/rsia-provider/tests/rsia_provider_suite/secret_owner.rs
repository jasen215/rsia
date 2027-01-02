#![allow(dead_code, unused_imports)]
use std::path::Path;

use rsia_provider::secret::foreign_root_owner;

#[test]
fn a_root_owned_by_the_caller_needs_no_explanation() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    assert_eq!(foreign_root_owner(dir.path()), None);
}

#[test]
fn an_absent_root_needs_no_explanation() {
    assert_eq!(
        foreign_root_owner(Path::new("/nonexistent/rsia-root")),
        None
    );
}
