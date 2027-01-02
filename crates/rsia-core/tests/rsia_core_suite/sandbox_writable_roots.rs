#![allow(dead_code, unused_imports)]
//! The effective writable-root snapshot (spec 274).

use std::path::{Path, PathBuf};

use rsia_core::domain::WorkspaceRoot;
use rsia_core::permissions::ExternalRoot;
use rsia_core::sandbox::writable::{
    EffectiveWritableRoots, PrivateTempRoot, TempChildPath, exec_base,
};
use rsia_core::sandbox::{
    DenyKind, MapEnv, PathAccess, ProbeError, RuleSet, SandboxBackend, SandboxConfig, SandboxPaths,
};
use rsia_protocol::{PermissionRuleId, RootMode, SandboxMode, ToolCallId};

fn dir(root: &Path, name: &str) -> PathBuf {
    let path = root.join(name);
    std::fs::create_dir_all(&path).unwrap();
    std::fs::canonicalize(path).unwrap()
}

fn workspace_root(path: PathBuf, mode: RootMode) -> WorkspaceRoot {
    WorkspaceRoot {
        path,
        mode,
        primary: true,
    }
}

fn external(path: &Path, mode: RootMode) -> ExternalRoot {
    ExternalRoot {
        path: path.to_path_buf(),
        mode,
        rule_id: PermissionRuleId::new(),
    }
}

fn paths(root: &Path) -> SandboxPaths {
    SandboxPaths {
        data_root: root.join("data"),
        socket: root.join("data/run/daemon.sock"),
    }
}

#[test]
fn workspace_extra_and_external_rw_are_the_only_static_sources() {
    let root = tempfile::tempdir().unwrap();
    let rw = dir(root.path(), "rw");
    let ro = dir(root.path(), "ro");
    let extra = dir(root.path(), "extra");
    let outside = dir(root.path(), "outside");
    let outside_ro = dir(root.path(), "outside-ro");
    let temp = PrivateTempRoot::for_backend(SandboxBackend::Bubblewrap, &root.path().join("data"));
    let snapshot = EffectiveWritableRoots::resolve(
        &[
            workspace_root(rw.clone(), RootMode::Rw),
            workspace_root(ro.clone(), RootMode::Ro),
        ],
        SandboxMode::WorkspaceWrite,
        std::slice::from_ref(&extra),
        &[
            external(&outside, RootMode::Rw),
            external(&outside_ro, RootMode::Ro),
        ],
        temp,
    );

    assert_eq!(snapshot.workspace, vec![rw]);
    assert_eq!(snapshot.extra, vec![extra]);
    assert_eq!(
        snapshot.external,
        vec![std::fs::canonicalize(&outside).unwrap()]
    );
    assert!(!snapshot.write_roots().contains(&ro));
    assert!(!snapshot.write_roots().contains(&outside_ro));
    assert!(snapshot.private_temp.is_some());
}

#[test]
fn read_only_drops_every_write_root_and_the_private_temp() {
    let root = tempfile::tempdir().unwrap();
    let rw = dir(root.path(), "rw");
    let extra = dir(root.path(), "extra");
    let outside = dir(root.path(), "outside");
    let temp = PrivateTempRoot::for_backend(SandboxBackend::Bubblewrap, &root.path().join("data"));
    let snapshot = EffectiveWritableRoots::resolve(
        &[workspace_root(rw, RootMode::Rw)],
        SandboxMode::ReadOnly,
        std::slice::from_ref(&extra),
        &[external(&outside, RootMode::Rw)],
        temp,
    );

    assert!(snapshot.write_roots().is_empty());
    assert!(snapshot.private_temp.is_none());
    assert!(snapshot.is_empty());
}

#[test]
fn an_external_ro_root_is_read_only_and_never_a_write_root() {
    let root = tempfile::tempdir().unwrap();
    let workspace = dir(root.path(), "ws");
    let outside = dir(root.path(), "outside");
    let config = SandboxConfig::default();
    let env = MapEnv::from_pairs(root.path().join("home"), Vec::new());
    let set = RuleSet::build_with_external(
        &config,
        &[workspace_root(workspace.clone(), RootMode::Rw)],
        &[external(&outside, RootMode::Ro)],
        SandboxMode::WorkspaceWrite,
        &paths(root.path()),
        &env,
        None,
    )
    .unwrap();

    assert!(set.read.contains(&outside));
    assert!(!set.write.contains(&outside));
}

#[test]
fn the_ruleset_and_the_resolver_agree_on_static_write_roots() {
    let root = tempfile::tempdir().unwrap();
    let workspace = dir(root.path(), "ws");
    let extra = dir(root.path(), "extra");
    let outside = dir(root.path(), "outside");
    let config = SandboxConfig {
        extra_write_paths: vec![extra.clone()],
        ..SandboxConfig::default()
    };
    let roots = [workspace_root(workspace.clone(), RootMode::Rw)];
    let mounts = [external(&outside, RootMode::Rw)];
    let env = MapEnv::from_pairs(root.path().join("home"), Vec::new());
    let set = RuleSet::build_with_external(
        &config,
        &roots,
        &mounts,
        SandboxMode::WorkspaceWrite,
        &paths(root.path()),
        &env,
        None,
    )
    .unwrap();
    let snapshot = EffectiveWritableRoots::resolve(
        &roots,
        SandboxMode::WorkspaceWrite,
        &config.extra_write_paths,
        &mounts,
        None,
    );

    let mut expected = snapshot.write_roots();
    let mut actual = set.write.clone();
    expected.sort();
    actual.sort();
    assert_eq!(actual, expected);
    assert_eq!(set.temp_root, exec_base(&root.path().join("data")));
}

#[test]
fn deny_wins_over_workspace_extra_and_external_roots() {
    let root = tempfile::tempdir().unwrap();
    let home = dir(root.path(), "home");
    let ssh = home.join(".ssh");
    std::fs::create_dir_all(&ssh).unwrap();
    let config = SandboxConfig {
        extra_write_paths: vec![ssh.clone()],
        ..SandboxConfig::default()
    };
    let env = MapEnv::from_pairs(home.clone(), Vec::new());
    let set = RuleSet::build_with_external(
        &config,
        &[workspace_root(home.clone(), RootMode::Rw)],
        &[external(&home, RootMode::Rw)],
        SandboxMode::WorkspaceWrite,
        &paths(root.path()),
        &env,
        None,
    )
    .unwrap();

    assert_eq!(
        set.access(&ssh.join("id_ed25519")),
        rsia_core::sandbox::PathAccess::Denied
    );
}

#[test]
fn the_fingerprint_changes_with_every_writable_source() {
    let root = tempfile::tempdir().unwrap();
    let ws = dir(root.path(), "ws");
    let ws2 = dir(root.path(), "ws2");
    let extra = dir(root.path(), "extra");
    let outside = dir(root.path(), "outside");
    let data = root.path().join("data");
    let temp = PrivateTempRoot::for_backend(SandboxBackend::Seatbelt, &data);

    let base = EffectiveWritableRoots::resolve(
        &[workspace_root(ws.clone(), RootMode::Rw)],
        SandboxMode::WorkspaceWrite,
        &[],
        &[],
        None,
    );
    let other_workspace = EffectiveWritableRoots::resolve(
        &[workspace_root(ws2, RootMode::Rw)],
        SandboxMode::WorkspaceWrite,
        &[],
        &[],
        None,
    );
    let with_extra = EffectiveWritableRoots::resolve(
        &[workspace_root(ws.clone(), RootMode::Rw)],
        SandboxMode::WorkspaceWrite,
        std::slice::from_ref(&extra),
        &[],
        None,
    );
    let with_external = EffectiveWritableRoots::resolve(
        &[workspace_root(ws.clone(), RootMode::Rw)],
        SandboxMode::WorkspaceWrite,
        &[],
        &[external(&outside, RootMode::Rw)],
        None,
    );
    let with_temp = EffectiveWritableRoots::resolve(
        &[workspace_root(ws, RootMode::Rw)],
        SandboxMode::WorkspaceWrite,
        &[],
        &[],
        temp,
    );
    let read_only = EffectiveWritableRoots::resolve(
        &[workspace_root(dir(root.path(), "ws3"), RootMode::Rw)],
        SandboxMode::ReadOnly,
        &[],
        &[],
        None,
    );

    let fingerprints = [
        &base.fingerprint,
        &other_workspace.fingerprint,
        &with_extra.fingerprint,
        &with_external.fingerprint,
        &with_temp.fingerprint,
        &read_only.fingerprint,
    ];
    for (left, a) in fingerprints.iter().enumerate() {
        for b in fingerprints.iter().skip(left + 1) {
            assert_ne!(a, b, "every writable source changes the digest");
        }
    }
}

#[test]
fn private_temp_is_backend_specific_and_shared_per_call_component() {
    let data = PathBuf::from("/data");
    let bubblewrap = PrivateTempRoot::for_backend(SandboxBackend::Bubblewrap, &data).unwrap();
    assert_eq!(bubblewrap.host_base, PathBuf::from("/data/tmp/exec"));
    assert_eq!(bubblewrap.child, TempChildPath::Fixed("/tmp/rsia-exec"));

    let seatbelt = PrivateTempRoot::for_backend(SandboxBackend::Seatbelt, &data).unwrap();
    assert_eq!(seatbelt.child, TempChildPath::PerCallHost);

    assert!(PrivateTempRoot::for_backend(SandboxBackend::None, &data).is_none());

    let id = ToolCallId::new();
    assert_eq!(bubblewrap.host_for(Some(&id)), seatbelt.host_for(Some(&id)));
    assert_eq!(
        bubblewrap.host_for(Some(&id)),
        PathBuf::from("/data/tmp/exec").join(id.to_string())
    );
}

#[test]
fn ruleset_materializes_the_supplied_snapshot_without_recomputing() {
    let root = tempfile::tempdir().unwrap();
    let ws_a = dir(root.path(), "ws-a");
    let extra_a = dir(root.path(), "extra-a");
    let ext_a = dir(root.path(), "ext-a");

    let ws_b = dir(root.path(), "ws-b");
    let extra_b = dir(root.path(), "extra-b");
    let ext_b = dir(root.path(), "ext-b");

    let env = MapEnv::from_pairs(root.path().join("home"), Vec::new());
    let sandbox_paths = paths(root.path());

    let config_a = SandboxConfig {
        extra_write_paths: vec![extra_a.clone()],
        ..SandboxConfig::default()
    };
    let roots_a = [workspace_root(ws_a.clone(), RootMode::Rw)];
    let external_a = [external(&ext_a, RootMode::Rw)];
    let snapshot_a = EffectiveWritableRoots::resolve(
        &roots_a,
        SandboxMode::WorkspaceWrite,
        &config_a.extra_write_paths,
        &external_a,
        None,
    );
    let set_a = RuleSet::build_with_writable(
        &config_a,
        &roots_a,
        &external_a,
        SandboxMode::WorkspaceWrite,
        &sandbox_paths,
        &env,
        None,
        &snapshot_a,
    )
    .unwrap();
    assert_eq!(set_a.write, snapshot_a.write_roots());

    let config_b = SandboxConfig {
        extra_write_paths: vec![extra_b.clone()],
        ..SandboxConfig::default()
    };
    let roots_b = [workspace_root(ws_b.clone(), RootMode::Rw)];
    let external_b = [external(&ext_b, RootMode::Rw)];
    let snapshot_b = EffectiveWritableRoots::resolve(
        &roots_b,
        SandboxMode::WorkspaceWrite,
        &config_b.extra_write_paths,
        &external_b,
        None,
    );
    let set_b = RuleSet::build_with_writable(
        &config_b,
        &roots_b,
        &external_b,
        SandboxMode::WorkspaceWrite,
        &sandbox_paths,
        &env,
        None,
        &snapshot_b,
    )
    .unwrap();
    assert_eq!(set_b.write, snapshot_b.write_roots());
    assert_ne!(set_a.write, set_b.write);

    // Order-independent, duplicate-preserving validation.
    let ws_a2 = dir(root.path(), "ws-a2");
    let roots_pair = [
        workspace_root(ws_a.clone(), RootMode::Rw),
        workspace_root(ws_a2.clone(), RootMode::Rw),
    ];
    let config_pair = SandboxConfig {
        extra_write_paths: vec![extra_a.clone(), extra_b.clone()],
        ..SandboxConfig::default()
    };
    let snapshot_pair = EffectiveWritableRoots::resolve(
        &roots_pair,
        SandboxMode::WorkspaceWrite,
        &config_pair.extra_write_paths,
        &[],
        None,
    );
    let reordered_roots = [
        workspace_root(ws_a2.clone(), RootMode::Rw),
        workspace_root(ws_a.clone(), RootMode::Rw),
    ];
    let reordered_config = SandboxConfig {
        extra_write_paths: vec![extra_b.clone(), extra_a.clone()],
        ..SandboxConfig::default()
    };
    let reordered_set = RuleSet::build_with_writable(
        &reordered_config,
        &reordered_roots,
        &[],
        SandboxMode::WorkspaceWrite,
        &sandbox_paths,
        &env,
        None,
        &snapshot_pair,
    )
    .unwrap();
    assert_eq!(reordered_set.write, snapshot_pair.write_roots());

    // Duplicate-preserving comparison rejects mismatched multiplicity.
    let dup_config = SandboxConfig {
        extra_write_paths: vec![extra_a.clone(), extra_a.clone()],
        ..SandboxConfig::default()
    };
    let dup_snapshot = EffectiveWritableRoots::resolve(
        &[workspace_root(ws_a.clone(), RootMode::Rw)],
        SandboxMode::WorkspaceWrite,
        &dup_config.extra_write_paths,
        &[],
        None,
    );
    let single_extra_err = RuleSet::build_with_writable(
        &SandboxConfig {
            extra_write_paths: vec![extra_a.clone()],
            ..SandboxConfig::default()
        },
        &[workspace_root(ws_a.clone(), RootMode::Rw)],
        &[],
        SandboxMode::WorkspaceWrite,
        &sandbox_paths,
        &env,
        None,
        &dup_snapshot,
    )
    .unwrap_err();
    assert!(matches!(
        single_extra_err,
        ProbeError::ConfigInvalid { ref field, .. } if field == "sandbox.writable"
    ));

    // Delete workspace after snapshot resolution: explicit snapshot build
    // rejects the stale workspace with ConfigInvalid { field: "sandbox.roots" }.
    std::fs::remove_dir_all(&ws_a).unwrap();
    let stale_err = RuleSet::build_with_writable(
        &config_a,
        &roots_a,
        &external_a,
        SandboxMode::WorkspaceWrite,
        &sandbox_paths,
        &env,
        None,
        &snapshot_a,
    )
    .unwrap_err();
    assert!(matches!(
        stale_err,
        ProbeError::ConfigInvalid { ref field, .. } if field == "sandbox.roots"
    ));

    // Delete extra_write_path after snapshot resolution: rejected with
    // ConfigInvalid { field: "sandbox.extra_write_paths" }.
    std::fs::remove_dir_all(&extra_a).unwrap();
    let stale_extra_err = RuleSet::build_with_writable(
        &SandboxConfig {
            extra_write_paths: vec![extra_a.clone()],
            ..SandboxConfig::default()
        },
        &[workspace_root(ws_b.clone(), RootMode::Rw)],
        &[],
        SandboxMode::WorkspaceWrite,
        &sandbox_paths,
        &env,
        None,
        &EffectiveWritableRoots::resolve(
            &[workspace_root(ws_b.clone(), RootMode::Rw)],
            SandboxMode::WorkspaceWrite,
            &[],
            &[],
            None,
        ),
    )
    .unwrap_err();
    assert!(matches!(
        stale_extra_err,
        ProbeError::ConfigInvalid { ref field, .. } if field == "sandbox.extra_write_paths"
    ));

    assert_eq!(
        rsia_core::sandbox::writable::write_roots(
            &roots_b,
            &config_b.extra_write_paths,
            &external_b,
            SandboxMode::WorkspaceWrite,
        ),
        snapshot_b.write_roots()
    );
}

#[test]
fn snapshot_validation_keeps_ro_and_deny_boundaries() {
    let root = tempfile::tempdir().unwrap();
    let home = dir(root.path(), "home");
    let ssh = dir(&home, ".ssh");
    let ws = dir(root.path(), "ws");
    let ws_ro = dir(root.path(), "ws-ro");
    let ext_rw = dir(root.path(), "ext-rw");
    let ext_ro = dir(root.path(), "ext-ro");
    let ext_missing = root.path().join("ext-missing");
    let ext_symlink = root.path().join("ext-symlink");
    std::os::unix::fs::symlink(&ext_rw, &ext_symlink).unwrap();

    let env = MapEnv::from_pairs(home.clone(), Vec::new());
    let sandbox_paths = paths(root.path());
    let config = SandboxConfig {
        extra_write_paths: vec![ssh.clone()],
        ..SandboxConfig::default()
    };
    let roots = [
        workspace_root(ws.clone(), RootMode::Rw),
        workspace_root(ws_ro.clone(), RootMode::Ro),
        workspace_root(home.clone(), RootMode::Rw),
    ];
    let mounts = [
        external(&ext_rw, RootMode::Rw),
        external(&ext_ro, RootMode::Ro),
        external(&home, RootMode::Rw),
        external(&ext_missing, RootMode::Rw),
        external(&ext_symlink, RootMode::Rw),
    ];
    let snapshot = EffectiveWritableRoots::resolve(
        &roots,
        SandboxMode::WorkspaceWrite,
        &config.extra_write_paths,
        &mounts,
        None,
    );
    let set = RuleSet::build_with_writable(
        &config,
        &roots,
        &mounts,
        SandboxMode::WorkspaceWrite,
        &sandbox_paths,
        &env,
        None,
        &snapshot,
    )
    .unwrap();

    assert_eq!(set.write, snapshot.write_roots());
    assert!(set.read.contains(&ext_ro));
    assert!(!set.write.contains(&ext_ro));
    assert!(set.read.contains(&ext_rw));
    assert!(set.write.contains(&ext_rw));
    assert!(!set.read.contains(&ext_missing));
    assert!(!set.write.contains(&ext_missing));
    assert!(!set.read.contains(&ext_symlink));
    assert!(!set.write.contains(&ext_symlink));
    assert_eq!(set.access(&ssh), PathAccess::Denied);
    assert_eq!(set.access(&ssh.join("id_ed25519")), PathAccess::Denied);
    assert!(
        set.deny
            .iter()
            .any(|entry| entry.path == ssh && entry.kind == DenyKind::Dir)
    );

    // Mode mismatch is rejected.
    let mode_err = RuleSet::build_with_writable(
        &config,
        &roots,
        &mounts,
        SandboxMode::ReadOnly,
        &sandbox_paths,
        &env,
        None,
        &snapshot,
    )
    .unwrap_err();
    assert!(matches!(
        mode_err,
        ProbeError::ConfigInvalid { ref field, .. } if field == "sandbox.writable"
    ));

    // Workspace mismatch is rejected.
    let other_ws = dir(root.path(), "other-ws");
    let ws_err = RuleSet::build_with_writable(
        &config,
        &[workspace_root(other_ws, RootMode::Rw)],
        &mounts,
        SandboxMode::WorkspaceWrite,
        &sandbox_paths,
        &env,
        None,
        &snapshot,
    )
    .unwrap_err();
    assert!(matches!(
        ws_err,
        ProbeError::ConfigInvalid { ref field, .. } if field == "sandbox.writable"
    ));

    // Extra mismatch is rejected.
    let extra_err = RuleSet::build_with_writable(
        &SandboxConfig::default(),
        &roots,
        &mounts,
        SandboxMode::WorkspaceWrite,
        &sandbox_paths,
        &env,
        None,
        &snapshot,
    )
    .unwrap_err();
    assert!(matches!(
        extra_err,
        ProbeError::ConfigInvalid { ref field, .. } if field == "sandbox.writable"
    ));

    // External mismatch is rejected.
    let ext_err = RuleSet::build_with_writable(
        &config,
        &roots,
        &[],
        SandboxMode::WorkspaceWrite,
        &sandbox_paths,
        &env,
        None,
        &snapshot,
    )
    .unwrap_err();
    assert!(matches!(
        ext_err,
        ProbeError::ConfigInvalid { ref field, .. } if field == "sandbox.writable"
    ));

    // Missing workspace keeps existing ProbeError::ConfigInvalid { field: "sandbox.roots", .. }.
    let empty_ro_snapshot =
        EffectiveWritableRoots::resolve(&[], SandboxMode::ReadOnly, &[], &[], None);
    let missing_ws_err = RuleSet::build_with_writable(
        &SandboxConfig::default(),
        &[workspace_root(root.path().join("missing-ws"), RootMode::Rw)],
        &[],
        SandboxMode::ReadOnly,
        &sandbox_paths,
        &env,
        None,
        &empty_ro_snapshot,
    )
    .unwrap_err();
    assert!(matches!(
        missing_ws_err,
        ProbeError::ConfigInvalid { ref field, .. } if field == "sandbox.roots"
    ));

    // Missing extra_write_paths in ReadOnly keeps existing validation.
    let missing_extra_config = SandboxConfig {
        extra_write_paths: vec![root.path().join("missing-extra")],
        ..SandboxConfig::default()
    };
    let missing_extra_err = RuleSet::build_with_writable(
        &missing_extra_config,
        &[],
        &[],
        SandboxMode::ReadOnly,
        &sandbox_paths,
        &env,
        None,
        &empty_ro_snapshot,
    )
    .unwrap_err();
    assert!(matches!(
        missing_extra_err,
        ProbeError::ConfigInvalid { ref field, .. } if field == "sandbox.extra_write_paths"
    ));

    // Mismatched private_temp host_base is rejected.
    let other_temp =
        PrivateTempRoot::for_backend(SandboxBackend::Bubblewrap, &root.path().join("other-data"));
    let mismatched_temp_snapshot = EffectiveWritableRoots::resolve(
        &roots,
        SandboxMode::WorkspaceWrite,
        &config.extra_write_paths,
        &mounts,
        other_temp,
    );
    let temp_err = RuleSet::build_with_writable(
        &config,
        &roots,
        &mounts,
        SandboxMode::WorkspaceWrite,
        &sandbox_paths,
        &env,
        None,
        &mismatched_temp_snapshot,
    )
    .unwrap_err();
    assert!(matches!(
        temp_err,
        ProbeError::ConfigInvalid { ref field, .. } if field == "sandbox.writable"
    ));

    // Mismatched fingerprint is rejected.
    let mut tampered_snapshot = EffectiveWritableRoots::resolve(
        &roots,
        SandboxMode::WorkspaceWrite,
        &config.extra_write_paths,
        &mounts,
        None,
    );
    tampered_snapshot.fingerprint = "deadbeef".to_owned();
    let fp_err = RuleSet::build_with_writable(
        &config,
        &roots,
        &mounts,
        SandboxMode::WorkspaceWrite,
        &sandbox_paths,
        &env,
        None,
        &tampered_snapshot,
    )
    .unwrap_err();
    assert!(matches!(
        fp_err,
        ProbeError::ConfigInvalid { ref field, .. } if field == "sandbox.writable"
    ));

    // ReadOnly snapshot carrying private_temp is rejected.
    let mut ro_with_temp =
        EffectiveWritableRoots::resolve(&[], SandboxMode::ReadOnly, &[], &[], None);
    ro_with_temp.private_temp =
        PrivateTempRoot::for_backend(SandboxBackend::Bubblewrap, &sandbox_paths.data_root);
    let ro_temp_err = RuleSet::build_with_writable(
        &SandboxConfig::default(),
        &[],
        &[],
        SandboxMode::ReadOnly,
        &sandbox_paths,
        &env,
        None,
        &ro_with_temp,
    )
    .unwrap_err();
    assert!(matches!(
        ro_temp_err,
        ProbeError::ConfigInvalid { ref field, .. } if field == "sandbox.writable"
    ));
}
