#![allow(dead_code, unused_imports)]
//! The effective writable-root snapshot (spec 274).

use std::path::{Path, PathBuf};

use rsia_core::domain::WorkspaceRoot;
use rsia_core::permissions::ExternalRoot;
use rsia_core::sandbox::writable::{
    EffectiveWritableRoots, PrivateTempRoot, TempChildPath, exec_base,
};
use rsia_core::sandbox::{MapEnv, RuleSet, SandboxBackend, SandboxConfig, SandboxPaths};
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
