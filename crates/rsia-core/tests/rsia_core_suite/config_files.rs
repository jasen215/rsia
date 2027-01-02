#![allow(dead_code, unused_imports)]
//! USER.md is prose (spec 28 §3.6, 28.2 §1.1).

use rsia_core::config::*;

#[test]
fn user_is_read_as_prose_with_a_yaml_block() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("USER.md"),
        "---\nschema: rsia.user/v1\n---\nhello\n",
    )
    .unwrap();
    assert_eq!(read_user(dir.path()).unwrap().unwrap(), "hello\n");
}

#[test]
fn user_is_read_as_whole_prose_without_a_block() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("USER.md"), "just user\n").unwrap();
    assert_eq!(read_user(dir.path()).unwrap().unwrap(), "just user\n");
}

#[test]
fn a_missing_prose_file_is_none() {
    let dir = tempfile::tempdir().unwrap();
    assert!(read_user(dir.path()).unwrap().is_none());
}

#[test]
fn agents_md_front_matter_is_never_parsed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("AGENTS.md");
    std::fs::write(&path, "---\nschema: not-a-config\nfoo: [\n---\nprose\n").unwrap();
    assert_eq!(read_prose(&path).unwrap().unwrap(), "prose\n");
}

#[test]
fn prose_without_a_block_is_returned_whole() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("AGENTS.md");
    std::fs::write(&path, "just prose\n").unwrap();
    assert_eq!(read_prose(&path).unwrap().unwrap(), "just prose\n");
}
