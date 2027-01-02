#![allow(dead_code, unused_imports)]
//! The frozen group tool scope (spec 110.2 §3.3).
//!
//! These tests pin the constructors: they only narrow, they remove exactly the
//! two group-excluded ids, and a `read_only` scope pins the shared directory as
//! its only root.

use std::path::PathBuf;

use rsia_core::domain::WorkspaceRoot;
use rsia_core::tools::policy::{GroupToolScope, SESSION_SEARCH_ID};
use rsia_extension::{Capability, ToolId};
use rsia_protocol::{GroupToolProfile, RootMode};

fn root(path: &str) -> WorkspaceRoot {
    WorkspaceRoot {
        path: PathBuf::from(path),
        mode: RootMode::Rw,
        primary: path == "/work",
    }
}

fn tool(id: &str) -> ToolId {
    ToolId::new(id).expect("a test tool id")
}

fn visible_ids() -> Vec<ToolId> {
    [
        "fs.read",
        "fs.list",
        "fs.write",
        "fs.edit",
        "shell.exec",
        "skill.manage",
        "memory.write",
        "todo.write",
        "git.fetch",
        "git.push",
    ]
    .into_iter()
    .map(tool)
    .collect()
}

#[test]
fn inherit_removes_the_three_group_excluded_ids() {
    let preset = vec![Capability::FsRead, Capability::FsWrite];
    let roots = vec![root("/work")];
    let scope = GroupToolScope::inherit(&preset, roots.clone());

    assert_eq!(scope.profile, GroupToolProfile::Inherit);
    assert_eq!(scope.capabilities, preset);
    assert!(scope.allowed_tools.is_none());
    assert_eq!(scope.roots, roots);
    assert_eq!(scope.cwd, None);
    assert_eq!(
        scope
            .excluded_tools
            .iter()
            .map(ToolId::as_str)
            .collect::<Vec<_>>(),
        [SESSION_SEARCH_ID, "memory.write", "git.push"]
    );

    let mut remaining: Vec<String> = visible_ids()
        .into_iter()
        .filter(|id| !scope.excluded_tools.contains(id))
        .map(|id| id.as_str().to_string())
        .collect();
    remaining.retain(|id| id != "session.search");
    assert_eq!(
        remaining,
        [
            "fs.read",
            "fs.list",
            "fs.write",
            "fs.edit",
            "shell.exec",
            "skill.manage",
            "todo.write",
            "git.fetch",
        ]
    );

    scope
        .assert_subset(&preset, &visible_ids())
        .expect("an inherit scope is a subset of its preset");
}

#[test]
fn read_only_without_fs_read_degrades_to_zero() {
    let preset = vec![Capability::FsWrite];
    let scope = GroupToolScope::read_only(&preset, vec![root("/work")], None);

    assert_eq!(scope.profile, GroupToolProfile::ReadOnly);
    assert!(scope.capabilities.is_empty());
    assert_eq!(scope.allowed_tools, Some(Vec::new()));
    scope
        .assert_subset(&preset, &visible_ids())
        .expect("an empty scope is a subset of any preset");
}

#[test]
fn read_only_pins_the_shared_root_as_the_only_root() {
    let shared = PathBuf::from("/work/shared");
    let scope = GroupToolScope::read_only(
        &[Capability::FsRead, Capability::FsWrite],
        vec![root("/work")],
        Some(shared.clone()),
    );

    assert_eq!(scope.capabilities, vec![Capability::FsRead]);
    assert_eq!(
        scope
            .allowed_tools
            .as_ref()
            .expect("read_only has an allow-list")
            .iter()
            .map(ToolId::as_str)
            .collect::<Vec<_>>(),
        ["fs.read", "fs.list"]
    );
    assert_eq!(
        scope.roots,
        vec![WorkspaceRoot {
            path: shared.clone(),
            mode: RootMode::Ro,
            primary: true,
        }]
    );
    assert_eq!(scope.cwd, Some(shared));
    scope
        .assert_subset(&[Capability::FsRead, Capability::FsWrite], &visible_ids())
        .expect("fs.read and fs.list are in the preset");
}

#[test]
fn read_only_without_a_shared_root_keeps_the_workspace_roots_read_only() {
    let scope = GroupToolScope::read_only(
        &[Capability::FsRead],
        vec![root("/work"), root("/extra")],
        None,
    );
    assert!(scope.roots.iter().all(|root| root.mode == RootMode::Ro));
    assert_eq!(scope.roots.len(), 2);
    assert_eq!(scope.cwd, None);
}

#[test]
fn none_keeps_no_capabilities_and_no_tools() {
    let roots = vec![root("/work")];
    let scope = GroupToolScope::none(roots.clone());
    assert_eq!(scope.profile, GroupToolProfile::None);
    assert!(scope.capabilities.is_empty());
    assert_eq!(scope.allowed_tools, Some(Vec::new()));
    assert_eq!(scope.roots, roots);
    assert_eq!(scope.cwd, None);
}

#[test]
fn an_allow_list_outside_the_preset_fails_the_subset_proof() {
    let scope = GroupToolScope::read_only(
        &[Capability::FsRead],
        vec![root("/work")],
        Some(PathBuf::from("/work/shared")),
    );
    let error = scope
        .assert_subset(&[Capability::FsRead], &[tool("fs.read")])
        .expect_err("fs.list is not visible");
    assert_eq!(error.field, "allowed_tool");
}

#[test]
fn a_capability_outside_the_preset_fails_the_subset_proof() {
    let scope = GroupToolScope::inherit(&[Capability::FsRead], vec![root("/work")]);
    let error = scope
        .assert_subset(&[Capability::FsWrite], &visible_ids())
        .expect_err("fs_read is not granted");
    assert_eq!(error.field, "capability");
}

#[test]
fn the_scope_record_uses_logical_paths_not_absolute_ones() {
    let primary = PathBuf::from("/work");
    let shared = PathBuf::from("/work/shared");
    let scope = GroupToolScope::read_only(
        &[Capability::FsRead, Capability::FsWrite],
        vec![root("/work")],
        Some(shared.clone()),
    );
    let record = scope.record(Some(&primary));

    assert_eq!(record.roots, vec!["ro:(shared)".to_string()]);
    assert_eq!(record.cwd.as_deref(), Some("(shared)"));
    assert!(
        record
            .roots
            .iter()
            .chain(record.cwd.iter())
            .all(|path| !path.starts_with('/')),
        "no absolute path enters the hash record"
    );

    let inherit = GroupToolScope::inherit(
        &[Capability::FsWrite, Capability::FsRead],
        vec![root("/work")],
    );
    let record = inherit.record(Some(&primary));
    assert_eq!(record.roots, vec!["rw:(primary)".to_string()]);
    assert_eq!(
        record
            .capabilities
            .iter()
            .map(|capability| capability.as_str())
            .collect::<Vec<_>>(),
        ["fs_read", "fs_write"]
    );
}

#[test]
fn the_read_only_allow_list_intersects_the_preset_visible_ids() {
    let scope = GroupToolScope::read_only(
        &[Capability::FsRead],
        vec![root("/work")],
        Some(PathBuf::from("/work/shared")),
    );
    let narrowed = scope.intersect_visible(&[tool("fs.read")]);
    assert_eq!(
        narrowed
            .allowed_tools
            .as_ref()
            .expect("an allow-list")
            .iter()
            .map(ToolId::as_str)
            .collect::<Vec<_>>(),
        ["fs.read"]
    );
    narrowed
        .assert_subset(&[Capability::FsRead], &[tool("fs.read")])
        .expect("the intersection is a subset");

    let empty = scope.intersect_visible(&[]);
    assert_eq!(empty.allowed_tools, Some(Vec::new()));
    empty
        .assert_subset(&[Capability::FsRead], &[])
        .expect("an empty allow-list is a subset");
}
