#![allow(dead_code, unused_imports)]
use std::path::PathBuf;

use rsia_core::domain::WorkspaceRoot;
use rsia_core::sandbox::{
    DenyKind, EnvView, NetworkEgress, PathAccess, ProbeCanaries, RuleSet, SandboxConfig,
    SandboxPaths,
};
use rsia_extension::GitAuthor;
use rsia_protocol::{RootMode, SandboxMode};

struct FakeEnv {
    home: PathBuf,
    path: Vec<PathBuf>,
    vars: Vec<(String, PathBuf)>,
}

impl EnvView for FakeEnv {
    fn var_os(&self, name: &str) -> Option<std::ffi::OsString> {
        self.vars
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.clone().into())
    }

    fn home(&self) -> Option<PathBuf> {
        Some(self.home.clone())
    }

    fn path_entries(&self) -> Vec<PathBuf> {
        self.path.clone()
    }
}

fn fixture() -> (tempfile::TempDir, PathBuf, PathBuf, FakeEnv) {
    let root = tempfile::tempdir().unwrap();
    let rw = root.path().join("rw");
    let ro = root.path().join("ro");
    std::fs::create_dir_all(&rw).unwrap();
    std::fs::create_dir_all(&ro).unwrap();
    let home = root.path().join("home");
    std::fs::create_dir_all(home.join(".ssh")).unwrap();
    let env = FakeEnv {
        home: home.clone(),
        path: vec![],
        vars: vec![],
    };
    (root, rw, ro, env)
}

#[test]
fn roots_follow_the_mode_and_the_spec_mapping() {
    let (root, rw, ro, env) = fixture();
    let roots = vec![
        WorkspaceRoot {
            path: rw.clone(),
            mode: RootMode::Rw,
            primary: true,
        },
        WorkspaceRoot {
            path: ro.clone(),
            mode: RootMode::Ro,
            primary: false,
        },
    ];
    let paths = SandboxPaths {
        data_root: root.path().join("data"),
        socket: root.path().join("data/run/daemon.sock"),
    };
    let config = SandboxConfig::default();
    let set = RuleSet::build(&config, &roots, SandboxMode::WorkspaceWrite, &paths, &env).unwrap();
    assert!(set.write.contains(&std::fs::canonicalize(&rw).unwrap()));
    assert!(!set.write.contains(&std::fs::canonicalize(&ro).unwrap()));
    assert!(set.read.contains(&std::fs::canonicalize(&ro).unwrap()));
    assert_eq!(set.temp_root, paths.data_root.join("tmp/exec"));
}

#[test]
fn read_only_mode_removes_every_write_root() {
    let (root, rw, _ro, env) = fixture();
    let roots = vec![WorkspaceRoot {
        path: rw,
        mode: RootMode::Rw,
        primary: true,
    }];
    let paths = SandboxPaths {
        data_root: root.path().join("data"),
        socket: root.path().join("s.sock"),
    };
    let set = RuleSet::build(
        &SandboxConfig::default(),
        &roots,
        SandboxMode::ReadOnly,
        &paths,
        &env,
    )
    .unwrap();
    assert!(set.write.is_empty());
    assert!(set.read.iter().any(|path| path.ends_with("rw")));
}

#[test]
fn a_missing_write_root_is_a_config_error() {
    let (root, _, _, env) = fixture();
    let missing = root.path().join("missing");
    let roots = vec![WorkspaceRoot {
        path: missing,
        mode: RootMode::Rw,
        primary: true,
    }];
    let paths = SandboxPaths {
        data_root: root.path().join("data"),
        socket: root.path().join("s.sock"),
    };
    let error = RuleSet::build(
        &SandboxConfig::default(),
        &roots,
        SandboxMode::WorkspaceWrite,
        &paths,
        &env,
    )
    .unwrap_err();
    assert!(matches!(
        error,
        rsia_core::sandbox::ProbeError::ConfigInvalid { .. }
    ));
}

#[test]
fn the_deny_set_covers_credentials_daemon_state_and_the_socket() {
    let (root, rw, _, env) = fixture();
    let roots = vec![WorkspaceRoot {
        path: rw,
        mode: RootMode::Rw,
        primary: true,
    }];
    let paths = SandboxPaths {
        data_root: root.path().join("data"),
        socket: root.path().join("data/run/daemon.sock"),
    };
    for dir in ["secrets", "sessions", "logs", "run"] {
        std::fs::create_dir_all(paths.data_root.join(dir)).unwrap();
    }
    std::fs::write(&paths.socket, b"").unwrap();
    let set = RuleSet::build(
        &SandboxConfig::default(),
        &roots,
        SandboxMode::WorkspaceWrite,
        &paths,
        &env,
    )
    .unwrap();
    let denied: Vec<&PathBuf> = set.deny.iter().map(|entry| &entry.path).collect();
    assert!(denied.iter().any(|path| path.ends_with(".ssh")));
    assert!(denied.iter().any(|path| path.ends_with("secrets")));
    assert!(denied.iter().any(|path| path.ends_with("daemon.sock")));
    assert!(denied.iter().any(|path| path.ends_with("sessions")));
    assert!(denied.iter().any(|path| path.ends_with("logs")));
    assert!(matches!(
        set.deny
            .iter()
            .find(|entry| entry.path.ends_with(".ssh"))
            .map(|entry| entry.kind),
        Some(DenyKind::Dir)
    ));
}

/// A `~/.config/gh` tree holding a login token beside a plain config.
fn gh_login_dir(env: &FakeEnv) -> PathBuf {
    let gh = env.home.join(".config/gh");
    std::fs::create_dir_all(&gh).unwrap();
    std::fs::write(gh.join("hosts.yml"), b"github.com:\n").unwrap();
    std::fs::write(gh.join("config.yml"), b"git_protocol: ssh\n").unwrap();
    std::fs::canonicalize(&gh).unwrap()
}

#[test]
fn extra_read_cannot_reopen_the_deny_set() {
    let (root, rw, _, env) = fixture();
    let (gh, ssh) = (
        gh_login_dir(&env),
        std::fs::canonicalize(env.home.join(".ssh")).unwrap(),
    );
    let config = SandboxConfig {
        network_egress: NetworkEgress::Deny,
        extra_read_paths: vec![ssh.clone(), gh.clone()],
        ..SandboxConfig::default()
    };
    let roots = vec![WorkspaceRoot {
        path: rw,
        mode: RootMode::Rw,
        primary: true,
    }];
    let paths = SandboxPaths {
        data_root: root.path().join("data"),
        socket: root.path().join("data/run/daemon.sock"),
    };
    let set = RuleSet::build(&config, &roots, SandboxMode::WorkspaceWrite, &paths, &env).unwrap();
    assert_eq!(set.access(&ssh.join("id_rsa")), PathAccess::Denied);
    assert_eq!(set.access(&gh.join("hosts.yml")), PathAccess::Denied);
    // The sibling config is not a credential, so the grant still reaches it.
    assert_eq!(set.access(&gh.join("config.yml")), PathAccess::Read);
}

#[test]
fn an_external_rule_cannot_reopen_a_login_token_path() {
    let (root, rw, _, env) = fixture();
    let gh = gh_login_dir(&env);
    // This is the allow shape spec 233 measured on the host: a `scope =
    // project` read rule on `.config/gh`, which becomes an external root.
    let external = vec![rsia_core::permissions::ExternalRoot {
        path: gh.clone(),
        mode: RootMode::Ro,
        rule_id: rsia_protocol::PermissionRuleId::new(),
    }];
    let roots = vec![WorkspaceRoot {
        path: rw,
        mode: RootMode::Rw,
        primary: true,
    }];
    let set = RuleSet::build_with_external(
        &SandboxConfig::default(),
        &roots,
        &external,
        SandboxMode::WorkspaceWrite,
        &paths_for(&root),
        &env,
        None,
    )
    .unwrap();
    assert_eq!(set.access(&gh.join("hosts.yml")), PathAccess::Denied);
    assert_eq!(set.access(&gh.join("config.yml")), PathAccess::Read);
}

#[test]
fn sanitize_drops_the_frozen_secret_and_runtime_variables() {
    let tmp = PathBuf::from("/sandbox/tmp");
    let input = vec![
        ("PATH".to_owned(), "/usr/bin".to_owned()),
        ("SSH_AUTH_SOCK".to_owned(), "/tmp/agent".to_owned()),
        (
            "DOCKER_HOST".to_owned(),
            "unix:///var/run/docker.sock".to_owned(),
        ),
        ("LD_PRELOAD".to_owned(), "/evil.so".to_owned()),
        ("DYLD_INSERT_LIBRARIES".to_owned(), "/evil.dylib".to_owned()),
        ("RSIA_HOME".to_owned(), "/home/u/.rsia".to_owned()),
        ("XDG_RUNTIME_DIR".to_owned(), "/run/user/1".to_owned()),
    ];
    let output = rsia_core::sandbox::env::sanitize(&input, &tmp, None);
    let keys: Vec<&str> = output
        .iter()
        .map(|(key, _)| key.as_str())
        .filter(|key| !key.starts_with("GIT_"))
        .collect();
    assert_eq!(
        keys,
        vec![
            "PATH",
            "HOME",
            "TMPDIR",
            "TMP",
            "TEMP",
            "XDG_CACHE_HOME",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME"
        ]
    );
    assert_eq!(env_value(&output, "HOME"), Some("/sandbox/tmp"));
    for key in ["TMPDIR", "TMP", "TEMP"] {
        assert_eq!(env_value(&output, key), Some("/sandbox/tmp"), "{key}");
    }
}

#[test]
fn a_sanitized_key_in_the_passthrough_list_is_an_error() {
    let error = rsia_core::sandbox::env::validate_passthrough(&[
        "PATH".to_owned(),
        "SSH_AUTH_SOCK".to_owned(),
    ])
    .unwrap_err();
    assert_eq!(error.key, "SSH_AUTH_SOCK");
}

#[test]
fn version_manager_roots_are_discovered_from_known_roots_and_path() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    for relative in [".pyenv", ".nvm", ".asdf", ".cargo"] {
        std::fs::create_dir_all(home.join(relative)).unwrap();
    }
    let mise = root.path().join("mise");
    std::fs::create_dir_all(&mise).unwrap();
    let node_prefix = home.join(".local/share/mise/installs/node/20");
    std::fs::create_dir_all(node_prefix.join("bin")).unwrap();
    std::fs::create_dir_all(node_prefix.join("lib")).unwrap();
    let env = FakeEnv {
        home: home.clone(),
        path: vec![mise.join("installs/node/20/bin"), node_prefix.join("bin")],
        vars: vec![("MISE_DATA_DIR".to_owned(), mise.clone())],
    };
    let roots = rsia_core::sandbox::roots::version_manager_roots(&env);
    assert!(roots.contains(&home.join(".pyenv")));
    assert!(roots.contains(&home.join(".nvm")));
    assert!(roots.contains(&home.join(".asdf")));
    assert!(roots.contains(&home.join(".cargo")));
    assert!(roots.contains(&mise));
    assert!(
        roots.contains(&node_prefix),
        "a version-manager bin entry grants its install prefix, not just bin"
    );
}

#[test]
fn a_plain_home_bin_entry_is_not_promoted_to_home() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let bin = home.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let env = FakeEnv {
        home: home.clone(),
        path: vec![bin.clone()],
        vars: vec![],
    };
    let roots = rsia_core::sandbox::roots::version_manager_roots(&env);
    assert!(!roots.contains(&home), "$HOME/bin must not expose $HOME");
    assert!(!roots.contains(&bin), "a plain bin is not a version root");
}

#[test]
fn a_pyenv_bin_entry_is_promoted_to_its_version_root() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let version = home.join(".pyenv/versions/3.12");
    let bin = version.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let env = FakeEnv {
        home: home.clone(),
        path: vec![bin.clone()],
        vars: vec![],
    };
    let roots = rsia_core::sandbox::roots::version_manager_roots(&env);
    assert!(roots.contains(&version));
    assert!(!roots.contains(&bin), "the prefix, not bin, is the root");
}

#[test]
fn a_home_name_containing_a_marker_does_not_promote_home_bin() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("mise-home");
    let bin = home.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let env = FakeEnv {
        home: home.clone(),
        path: vec![bin],
        vars: vec![],
    };
    let roots = rsia_core::sandbox::roots::version_manager_roots(&env);
    assert!(
        !roots.contains(&home),
        "a marker in the home path is not a marker component below it"
    );
}

#[cfg(unix)]
#[test]
fn a_symlinked_deny_path_is_canonical_and_covers_its_target() {
    let root = tempfile::tempdir().unwrap();
    let real = root.path().join("real-ssh");
    std::fs::create_dir_all(real.join("keys")).unwrap();
    std::fs::write(real.join("keys/id_rsa"), b"").unwrap();
    let home = root.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    std::os::unix::fs::symlink(&real, home.join(".ssh")).unwrap();
    let rw = root.path().join("rw");
    std::fs::create_dir_all(&rw).unwrap();

    let env = FakeEnv {
        home,
        path: vec![],
        vars: vec![],
    };
    let roots = vec![WorkspaceRoot {
        path: rw,
        mode: RootMode::Rw,
        primary: true,
    }];
    let paths = SandboxPaths {
        data_root: root.path().join("data"),
        socket: root.path().join("s.sock"),
    };
    let config = SandboxConfig {
        network_egress: NetworkEgress::Deny,
        extra_read_paths: vec![env.home.join(".ssh")],
        ..SandboxConfig::default()
    };
    let set = RuleSet::build(&config, &roots, SandboxMode::WorkspaceWrite, &paths, &env).unwrap();

    let canonical_real = std::fs::canonicalize(&real).unwrap();
    let target = std::fs::canonicalize(real.join("keys/id_rsa")).unwrap();
    let entry = set
        .deny
        .iter()
        .find(|entry| entry.path == canonical_real)
        .expect("the symlinked credential directory is denied at its target");
    assert_eq!(entry.kind, DenyKind::Dir);
    assert_eq!(set.access(&target), PathAccess::Denied);
    assert_eq!(
        set.access(&env.home.join(".ssh").join("keys/id_rsa")),
        PathAccess::Denied
    );
}

#[test]
fn probe_canaries_add_the_allowed_read_and_the_denied_file() {
    let (root, rw, _, env) = fixture();
    let dir = root.path().join("data/tmp/probe/nonce");
    std::fs::create_dir_all(&dir).unwrap();
    for name in ["allowed", "denied"] {
        std::fs::write(dir.join(name), b"").unwrap();
    }
    let roots = vec![WorkspaceRoot {
        path: rw,
        mode: RootMode::Rw,
        primary: true,
    }];
    let paths = SandboxPaths {
        data_root: root.path().join("data"),
        socket: root.path().join("s.sock"),
    };
    let set = RuleSet::build(
        &SandboxConfig::default(),
        &roots,
        SandboxMode::WorkspaceWrite,
        &paths,
        &env,
    )
    .unwrap();
    let canaries = ProbeCanaries {
        allowed: dir.join("allowed"),
        denied: dir.join("denied"),
    };
    let probed = set.with_probe_canaries(&canaries);
    assert_eq!(
        probed.access(&std::fs::canonicalize(canaries.allowed).unwrap()),
        PathAccess::Read
    );
    assert_eq!(
        probed.access(&std::fs::canonicalize(canaries.denied).unwrap()),
        PathAccess::Denied
    );
}

#[test]
fn deny_overrides_a_writable_root() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("ws");
    let data_root = workspace.join("data");
    std::fs::create_dir_all(data_root.join("secrets")).unwrap();
    std::fs::write(data_root.join("secrets/token"), b"secret").unwrap();
    let ordinary = workspace.join("ordinary.txt");
    std::fs::write(&ordinary, b"ordinary").unwrap();
    let env = FakeEnv {
        home: root.path().join("home"),
        path: vec![],
        vars: vec![],
    };
    let roots = vec![WorkspaceRoot {
        path: workspace.clone(),
        mode: RootMode::Rw,
        primary: true,
    }];
    let paths = SandboxPaths {
        data_root: data_root.clone(),
        socket: data_root.join("s.sock"),
    };
    let set = RuleSet::build(
        &SandboxConfig::default(),
        &roots,
        SandboxMode::WorkspaceWrite,
        &paths,
        &env,
    )
    .unwrap();
    assert_eq!(
        set.access(&std::fs::canonicalize(data_root.join("secrets/token")).unwrap()),
        PathAccess::Denied
    );
    assert_eq!(
        set.access(&std::fs::canonicalize(&ordinary).unwrap()),
        PathAccess::Write
    );
}

#[test]
fn extra_write_paths_cannot_reopen_the_deny_set_in_read_only() {
    let (root, rw, _, env) = fixture();
    let ssh = std::fs::canonicalize(env.home.join(".ssh")).unwrap();
    let config = SandboxConfig {
        network_egress: NetworkEgress::Deny,
        extra_write_paths: vec![ssh.clone()],
        ..SandboxConfig::default()
    };
    let roots = vec![WorkspaceRoot {
        path: rw,
        mode: RootMode::Rw,
        primary: true,
    }];
    let paths = SandboxPaths {
        data_root: root.path().join("data"),
        socket: root.path().join("s.sock"),
    };
    let set = RuleSet::build(&config, &roots, SandboxMode::ReadOnly, &paths, &env).unwrap();
    assert!(set.write.is_empty());
    assert_eq!(set.access(&ssh.join("id_rsa")), PathAccess::Denied);
}

#[test]
fn sanitize_drops_every_credential_and_runtime_hook() {
    let tmp = PathBuf::from("/sandbox/tmp");
    let sanitized = [
        "DBUS_SESSION_BUS_ADDRESS",
        "GIT_ASKPASS",
        "LD_LIBRARY_PATH",
        "SSH_AUTH_SOCK",
        "DOCKER_HOST",
    ];
    let mut input = vec![("PATH".to_owned(), "/usr/bin".to_owned())];
    input.extend(
        sanitized
            .iter()
            .map(|key| ((*key).to_owned(), "/hostile".to_owned())),
    );
    let output = rsia_core::sandbox::env::sanitize(&input, &tmp, None);
    for key in sanitized {
        assert!(!output.iter().any(|(name, _)| name == key));
        let error = rsia_core::sandbox::env::validate_passthrough(&[key.to_owned()]).unwrap_err();
        assert_eq!(error.key, key);
    }
}

#[test]
fn the_sanitized_keys_stay_sanitized() {
    let tmp = PathBuf::from("/sandbox/tmp");
    let input = vec![
        ("SSH_AUTH_SOCK".to_owned(), "/tmp/agent.sock".to_owned()),
        (
            "DOCKER_HOST".to_owned(),
            "unix:///var/run/docker.sock".to_owned(),
        ),
        ("PATH".to_owned(), "/usr/bin".to_owned()),
    ];
    let output = rsia_core::sandbox::env::sanitize(&input, &tmp, None);
    assert!(!output.iter().any(|(key, _)| key == "SSH_AUTH_SOCK"));
    assert!(!output.iter().any(|(key, _)| key == "DOCKER_HOST"));
    assert!(output.iter().any(|(key, _)| key == "PATH"));
}

#[test]
fn the_most_specific_root_decides_access() {
    let (root, rw, _, env) = fixture();
    let secret = rw.join("secret");
    std::fs::create_dir_all(secret.join("x")).unwrap();
    std::fs::write(rw.join("x"), b"x").unwrap();
    let roots = vec![WorkspaceRoot {
        path: rw.clone(),
        mode: RootMode::Rw,
        primary: true,
    }];
    let external = vec![rsia_core::permissions::ExternalRoot {
        path: std::fs::canonicalize(&secret).unwrap(),
        mode: RootMode::Ro,
        rule_id: rsia_protocol::PermissionRuleId::new(),
    }];
    let paths = SandboxPaths {
        data_root: root.path().join("data"),
        socket: root.path().join("s.sock"),
    };
    let set = RuleSet::build_with_external(
        &SandboxConfig::default(),
        &roots,
        &external,
        SandboxMode::WorkspaceWrite,
        &paths,
        &env,
        None,
    )
    .unwrap();
    assert_eq!(
        set.access(&std::fs::canonicalize(secret.join("x")).unwrap()),
        PathAccess::Read
    );
    assert_eq!(
        set.access(&std::fs::canonicalize(rw.join("x")).unwrap()),
        PathAccess::Write
    );
    assert!(set.is_writable(&std::fs::canonicalize(&rw).unwrap(), &set.write));
    assert!(!set.is_writable(&std::fs::canonicalize(&secret).unwrap(), &set.write));
}

#[test]
fn a_proxy_endpoint_injects_every_proxy_variable_and_empty_no_proxy() {
    let endpoint = rsia_extension::ProxyEndpoint::new("127.0.0.1".parse().unwrap(), 41000);
    let output = rsia_core::sandbox::env::sanitize(
        &[],
        std::path::Path::new("/tmp/rsia-exec"),
        Some(endpoint),
    );
    let proxy_keys = [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "WS_PROXY",
        "WSS_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "ws_proxy",
        "wss_proxy",
        "NO_PROXY",
        "no_proxy",
    ];
    let names: Vec<&str> = output
        .iter()
        .map(|(key, _)| key.as_str())
        .filter(|key| proxy_keys.contains(key))
        .collect();
    assert_eq!(names, proxy_keys.to_vec());
    for key in &proxy_keys[..10] {
        assert_eq!(
            env_value(&output, key),
            Some("http://127.0.0.1:41000"),
            "{key}"
        );
    }
    assert_eq!(env_value(&output, "NO_PROXY"), Some(""));
    assert_eq!(env_value(&output, "no_proxy"), Some(""));
}

#[test]
fn without_an_endpoint_no_proxy_variable_is_injected() {
    let output =
        rsia_core::sandbox::env::sanitize(&[], std::path::Path::new("/tmp/rsia-exec"), None);
    assert!(!output.iter().any(|(key, _)| key.contains("PROXY")));
}

#[test]
fn an_inherited_proxy_variable_cannot_survive_sanitize() {
    let input = vec![("HTTP_PROXY".to_owned(), "http://evil.example:1".to_owned())];
    let output =
        rsia_core::sandbox::env::sanitize(&input, std::path::Path::new("/tmp/rsia-exec"), None);
    assert!(!output.iter().any(|(key, _)| key == "HTTP_PROXY"));
}

#[test]
fn a_nested_read_root_under_a_write_root_is_not_reported_writable() {
    let (root, rw, _, env) = fixture();
    let secret = rw.join("secret");
    std::fs::create_dir_all(&secret).unwrap();
    let roots = vec![WorkspaceRoot {
        path: rw.clone(),
        mode: RootMode::Rw,
        primary: true,
    }];
    let external = vec![rsia_core::permissions::ExternalRoot {
        path: std::fs::canonicalize(&secret).unwrap(),
        mode: RootMode::Ro,
        rule_id: rsia_protocol::PermissionRuleId::new(),
    }];
    let paths = SandboxPaths {
        data_root: root.path().join("data"),
        socket: root.path().join("s.sock"),
    };
    let ruleset = RuleSet::build_with_external(
        &SandboxConfig::default(),
        &roots,
        &external,
        SandboxMode::WorkspaceWrite,
        &paths,
        &env,
        None,
    )
    .unwrap();
    assert!(!ruleset.is_writable(&std::fs::canonicalize(&secret).unwrap(), &ruleset.write));
}

fn paths_for(root: &tempfile::TempDir) -> SandboxPaths {
    SandboxPaths {
        data_root: root.path().join("data"),
        socket: root.path().join("s.sock"),
    }
}

#[test]
fn a_missing_external_root_is_skipped_instead_of_failing_the_ruleset() {
    let (root, rw, _, env) = fixture();
    let missing = root.path().join("gone").join("dataset");
    let external = vec![rsia_core::permissions::ExternalRoot {
        path: missing.clone(),
        mode: RootMode::Ro,
        rule_id: rsia_protocol::PermissionRuleId::new(),
    }];
    let roots = vec![WorkspaceRoot {
        path: rw.clone(),
        mode: RootMode::Rw,
        primary: true,
    }];
    let ruleset = RuleSet::build_with_external(
        &SandboxConfig::default(),
        &roots,
        &external,
        SandboxMode::WorkspaceWrite,
        &paths_for(&root),
        &env,
        None,
    )
    .expect("one stale external root must not fail every shell call");
    assert!(
        !ruleset.read.iter().any(|path| path == &missing),
        "the missing root grants no mount"
    );
    let rw_canonical = std::fs::canonicalize(&rw).expect("rw exists");
    assert!(ruleset.read.iter().any(|path| path == &rw_canonical));
}

#[cfg(unix)]
#[test]
fn a_symlink_at_the_stored_external_path_is_skipped() {
    use std::os::unix::fs::symlink;

    let (root, rw, _, env) = fixture();
    let target = root.path().join("target");
    std::fs::create_dir_all(&target).unwrap();
    let stored = root.path().join("stored");
    symlink(&target, &stored).unwrap();
    let external = vec![rsia_core::permissions::ExternalRoot {
        path: stored.clone(),
        mode: RootMode::Rw,
        rule_id: rsia_protocol::PermissionRuleId::new(),
    }];
    let roots = vec![WorkspaceRoot {
        path: rw.clone(),
        mode: RootMode::Rw,
        primary: true,
    }];
    let ruleset = RuleSet::build_with_external(
        &SandboxConfig::default(),
        &roots,
        &external,
        SandboxMode::WorkspaceWrite,
        &paths_for(&root),
        &env,
        None,
    )
    .expect("a symlinked external root is skipped, not fatal");
    assert!(!ruleset.read.iter().any(|path| path == &stored));
    assert!(!ruleset.write.iter().any(|path| path == &stored));
    assert!(
        !ruleset.read.iter().any(|path| path == &target),
        "the symlink target must not be mounted through the stored path"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn an_escalated_tmp_root_folds_to_the_physical_path() {
    let (root, rw, _, env) = fixture();
    let roots = vec![WorkspaceRoot {
        path: rw,
        mode: RootMode::Rw,
        primary: true,
    }];
    for (spelled, physical) in [("/tmp", "/private/tmp"), ("/var/tmp", "/private/var/tmp")] {
        let external = vec![rsia_core::permissions::ExternalRoot {
            path: PathBuf::from(spelled),
            mode: RootMode::Rw,
            rule_id: rsia_protocol::PermissionRuleId::new(),
        }];
        let ruleset = RuleSet::build_with_external(
            &SandboxConfig::default(),
            &roots,
            &external,
            SandboxMode::WorkspaceWrite,
            &paths_for(&root),
            &env,
            None,
        )
        .unwrap();
        assert!(
            ruleset.write.contains(&PathBuf::from(physical)),
            "{spelled} must fold to {physical}: {:?}",
            ruleset.write
        );
        assert!(!ruleset.write.contains(&PathBuf::from(spelled)));
        assert!(ruleset.read.contains(&PathBuf::from(physical)));
    }
}

#[test]
fn an_extra_read_path_that_is_a_symlink_keeps_the_link_and_its_target() {
    let (root, rw, _, env) = fixture();
    let target = root.path().join("toolchain");
    std::fs::create_dir_all(&target).unwrap();
    let link = root.path().join("select_link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let roots = vec![WorkspaceRoot {
        path: rw,
        mode: RootMode::Rw,
        primary: true,
    }];
    let paths = SandboxPaths {
        data_root: root.path().join("data"),
        socket: root.path().join("data/run/daemon.sock"),
    };
    let config = SandboxConfig {
        network_egress: NetworkEgress::Deny,
        extra_read_paths: vec![link.clone()],
        ..SandboxConfig::default()
    };
    let set = RuleSet::build(&config, &roots, SandboxMode::WorkspaceWrite, &paths, &env).unwrap();
    let link_node = std::fs::canonicalize(link.parent().unwrap())
        .unwrap()
        .join(link.file_name().unwrap());
    assert!(
        set.read.contains(&link_node),
        "the link node itself must stay readable so `readlink` works"
    );
    assert!(set.read.contains(&std::fs::canonicalize(&target).unwrap()));
}

#[test]
fn a_host_upstream_credential_never_reaches_the_sandbox_environment() {
    use rsia_extension::ProxyEndpoint;

    let input = vec![
        (
            "HTTPS_PROXY".to_owned(),
            "http://user:secret@proxy.corp:3128".to_owned(),
        ),
        (
            "ALL_PROXY".to_owned(),
            "http://user:secret@proxy.corp:3128".to_owned(),
        ),
    ];
    let endpoint = ProxyEndpoint::new(std::net::IpAddr::from([127, 0, 0, 1]), 4555);
    let tmp = std::env::temp_dir().join("rsia-upstream-env-test");
    let output = rsia_core::sandbox::env::sanitize(&input, &tmp, Some(endpoint));

    assert!(
        output
            .iter()
            .all(|(_, value)| !value.contains("secret") && !value.contains("proxy.corp"))
    );
    assert_eq!(
        env_value(&output, "HTTPS_PROXY"),
        Some("http://127.0.0.1:4555")
    );
    assert_eq!(env_value(&output, "NO_PROXY"), Some(""));
}

#[test]
fn the_tmpdir_redirect_survives_scratch() {
    let redirects =
        rsia_core::sandbox::env::sanitize(&[], std::path::Path::new("/data/tmp/exec/1"), None);
    let tmpdir = env_value(&redirects, "TMPDIR");
    assert_eq!(tmpdir, Some("/data/tmp/exec/1"));
}

#[test]
fn cargo_credential_files_are_denied() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let cargo = home.join(".cargo");
    std::fs::create_dir_all(cargo.join("registry")).unwrap();
    std::fs::create_dir_all(cargo.join("git")).unwrap();
    std::fs::create_dir_all(cargo.join("bin")).unwrap();
    std::fs::write(cargo.join("credentials"), b"token").unwrap();
    std::fs::write(cargo.join("credentials.toml"), b"token").unwrap();
    std::fs::write(cargo.join("config.toml"), b"[net]\n").unwrap();
    std::fs::write(cargo.join("bin/cargo"), b"#!/bin/sh\n").unwrap();

    let env = FakeEnv {
        home: home.clone(),
        path: vec![],
        vars: vec![],
    };
    let rw = root.path().join("rw");
    std::fs::create_dir_all(&rw).unwrap();
    let roots = vec![WorkspaceRoot {
        path: rw,
        mode: RootMode::Rw,
        primary: true,
    }];
    let paths = SandboxPaths {
        data_root: root.path().join("data"),
        socket: root.path().join("s.sock"),
    };
    let set = RuleSet::build(
        &SandboxConfig::default(),
        &roots,
        SandboxMode::WorkspaceWrite,
        &paths,
        &env,
    )
    .unwrap();

    for relative in [".cargo/credentials", ".cargo/credentials.toml"] {
        let path = std::fs::canonicalize(home.join(relative)).unwrap();
        assert_eq!(set.access(&path), PathAccess::Denied, "{relative}");
        let entry = set
            .deny
            .iter()
            .find(|entry| entry.path == path)
            .expect("a deny entry for the credential file");
        assert_eq!(entry.kind, DenyKind::File, "{relative}");
    }
}

#[test]
fn cargo_program_files_stay_readable() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let cargo = home.join(".cargo");
    std::fs::create_dir_all(cargo.join("registry")).unwrap();
    std::fs::create_dir_all(cargo.join("git")).unwrap();
    std::fs::create_dir_all(cargo.join("bin")).unwrap();
    std::fs::write(cargo.join("config.toml"), b"[net]\n").unwrap();
    std::fs::write(cargo.join("bin/cargo"), b"#!/bin/sh\n").unwrap();

    let env = FakeEnv {
        home: home.clone(),
        path: vec![],
        vars: vec![],
    };
    let rw = root.path().join("rw");
    std::fs::create_dir_all(&rw).unwrap();
    let roots = vec![WorkspaceRoot {
        path: rw,
        mode: RootMode::Rw,
        primary: true,
    }];
    let paths = SandboxPaths {
        data_root: root.path().join("data"),
        socket: root.path().join("s.sock"),
    };
    let set = RuleSet::build(
        &SandboxConfig::default(),
        &roots,
        SandboxMode::WorkspaceWrite,
        &paths,
        &env,
    )
    .unwrap();

    for relative in ["bin/cargo", "registry", "git", "config.toml"] {
        let path = std::fs::canonicalize(cargo.join(relative)).unwrap();
        assert_eq!(set.access(&path), PathAccess::Read, "{relative}");
    }
}

#[test]
fn an_explicit_cargo_home_outside_home_is_denied_at_its_credentials() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let cargo_home = root.path().join("tools/cargo");
    std::fs::create_dir_all(&cargo_home).unwrap();
    std::fs::write(cargo_home.join("credentials"), b"token").unwrap();
    std::fs::write(cargo_home.join("credentials.toml"), b"token").unwrap();

    let env = FakeEnv {
        home: home.clone(),
        path: vec![],
        vars: vec![("CARGO_HOME".to_owned(), cargo_home.clone())],
    };
    let rw = root.path().join("rw");
    std::fs::create_dir_all(&rw).unwrap();
    let roots = vec![WorkspaceRoot {
        path: rw,
        mode: RootMode::Rw,
        primary: true,
    }];
    let paths = SandboxPaths {
        data_root: root.path().join("data"),
        socket: root.path().join("s.sock"),
    };
    let set = RuleSet::build(
        &SandboxConfig::default(),
        &roots,
        SandboxMode::WorkspaceWrite,
        &paths,
        &env,
    )
    .unwrap();

    for name in ["credentials", "credentials.toml"] {
        let path = std::fs::canonicalize(cargo_home.join(name)).unwrap();
        assert_eq!(set.access(&path), PathAccess::Denied, "{name}");
    }
    assert_eq!(
        set.access(&std::fs::canonicalize(&cargo_home).unwrap()),
        PathAccess::Read,
        "the toolchain root itself stays readable"
    );
}

#[cfg(unix)]
#[test]
fn a_symlinked_cargo_credential_is_denied_at_its_target() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let cargo = home.join(".cargo");
    std::fs::create_dir_all(&cargo).unwrap();
    let real = root.path().join("real-token.toml");
    std::fs::write(&real, b"token").unwrap();
    std::os::unix::fs::symlink(&real, cargo.join("credentials.toml")).unwrap();
    std::os::unix::fs::symlink(root.path().join("missing"), cargo.join("credentials")).unwrap();

    let env = FakeEnv {
        home: home.clone(),
        path: vec![],
        vars: vec![],
    };
    let rw = root.path().join("rw");
    std::fs::create_dir_all(&rw).unwrap();
    let roots = vec![WorkspaceRoot {
        path: rw,
        mode: RootMode::Rw,
        primary: true,
    }];
    let paths = SandboxPaths {
        data_root: root.path().join("data"),
        socket: root.path().join("s.sock"),
    };
    let set = RuleSet::build(
        &SandboxConfig::default(),
        &roots,
        SandboxMode::WorkspaceWrite,
        &paths,
        &env,
    )
    .unwrap();

    assert_eq!(
        set.access(&std::fs::canonicalize(&real).unwrap()),
        PathAccess::Denied
    );
    assert!(
        !set.deny.iter().any(|entry| {
            entry
                .path
                .file_name()
                .is_some_and(|name| name == std::ffi::OsStr::new("credentials"))
        }),
        "a dangling credential link produces no deny entry"
    );
}

fn env_value<'a>(output: &'a [(String, String)], key: &str) -> Option<&'a str> {
    output
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.as_str())
}

#[test]
fn the_git_block_is_fixed_and_complete() {
    let output = rsia_core::sandbox::env::sanitize(
        &[
            (
                "GIT_CONFIG_GLOBAL".to_owned(),
                "/host/.gitconfig".to_owned(),
            ),
            ("GIT_AUTHOR_NAME".to_owned(), "Host User".to_owned()),
            ("GH_TOKEN".to_owned(), "secret".to_owned()),
            ("GITHUB_TOKEN".to_owned(), "secret".to_owned()),
        ],
        std::path::Path::new("/tmp/rsia-exec"),
        None,
    );

    // Restated here rather than read from production constants: this is the
    // golden contract, so a change to the block must be visible in the diff.
    let expected: &[(&str, &str)] = &[
        ("GIT_CONFIG_NOSYSTEM", "1"),
        ("GIT_TERMINAL_PROMPT", "0"),
        ("GIT_CONFIG_COUNT", "8"),
        ("GIT_CONFIG_KEY_0", "credential.helper"),
        ("GIT_CONFIG_VALUE_0", ""),
        ("GIT_CONFIG_KEY_1", "core.fsmonitor"),
        ("GIT_CONFIG_VALUE_1", "false"),
        ("GIT_CONFIG_KEY_2", "core.hooksPath"),
        ("GIT_CONFIG_VALUE_2", "/dev/null"),
        ("GIT_CONFIG_KEY_3", "core.sshCommand"),
        ("GIT_CONFIG_VALUE_3", "false"),
        ("GIT_CONFIG_KEY_4", "core.editor"),
        ("GIT_CONFIG_VALUE_4", "true"),
        ("GIT_CONFIG_KEY_5", "sequence.editor"),
        ("GIT_CONFIG_VALUE_5", "true"),
        ("GIT_CONFIG_KEY_6", "commit.gpgsign"),
        ("GIT_CONFIG_VALUE_6", "false"),
        ("GIT_CONFIG_KEY_7", "tag.gpgsign"),
        ("GIT_CONFIG_VALUE_7", "false"),
    ];

    let git: Vec<&str> = output
        .iter()
        .filter(|(key, _)| key.starts_with("GIT_"))
        .map(|(key, _)| key.as_str())
        .collect();
    assert_eq!(git.len(), expected.len(), "{git:?}");
    for (key, value) in expected {
        assert_eq!(env_value(&output, key), Some(*value), "{key}");
    }
    for key in &git {
        assert!(
            expected.iter().any(|(name, _)| name == key),
            "unexpected git variable {key}"
        );
    }
    for forbidden in [
        "GIT_AUTHOR_NAME",
        "GIT_COMMITTER_NAME",
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "GIT_CONFIG_GLOBAL",
    ] {
        assert_eq!(env_value(&output, forbidden), None, "{forbidden}");
    }
    for forbidden in ["user.name", "user.email"] {
        assert!(
            !output.iter().any(|(key, _)| key == forbidden),
            "{forbidden}"
        );
    }
}

#[test]
fn the_git_block_is_unchanged_and_the_agent_identity_adds_four_variables() {
    let author = GitAuthor {
        name: "Scout".to_owned(),
        email: "scout@rsia.invalid".to_owned(),
    };
    let without =
        rsia_core::sandbox::env::sanitize(&[], std::path::Path::new("/tmp/rsia-exec"), None);
    assert_eq!(env_value(&without, "GIT_CONFIG_COUNT"), Some("8"));
    assert_eq!(env_value(&without, "GIT_AUTHOR_NAME"), None);

    let with = rsia_core::sandbox::env::sanitize_with_author(
        &[],
        std::path::Path::new("/tmp/rsia-exec"),
        None,
        Some(&author),
        None,
        None,
    );
    assert_eq!(env_value(&with, "GIT_CONFIG_COUNT"), Some("8"));
    assert_eq!(env_value(&with, "GIT_AUTHOR_NAME"), Some("Scout"));
    assert_eq!(
        env_value(&with, "GIT_AUTHOR_EMAIL"),
        Some("scout@rsia.invalid")
    );
    assert_eq!(env_value(&with, "GIT_COMMITTER_NAME"), Some("Scout"));
    assert_eq!(
        env_value(&with, "GIT_COMMITTER_EMAIL"),
        Some("scout@rsia.invalid")
    );
    let identity: Vec<&str> = with
        .iter()
        .filter(|(key, _)| key.starts_with("GIT_AUTHOR_") || key.starts_with("GIT_COMMITTER_"))
        .map(|(key, _)| key.as_str())
        .collect();
    assert_eq!(identity.len(), 4, "{identity:?}");
}

#[test]
fn the_git_block_appends_the_credential_client_at_the_tail() {
    let helper = rsia_core::sandbox::credential::helper_value(std::path::Path::new("/opt/rsia"));
    let output = rsia_core::sandbox::env::sanitize_with_author(
        &[],
        std::path::Path::new("/tmp/rsia-exec"),
        None,
        None,
        Some(&helper),
        None,
    );
    assert_eq!(env_value(&output, "GIT_CONFIG_COUNT"), Some("9"));
    assert_eq!(
        env_value(&output, "GIT_CONFIG_KEY_0"),
        Some("credential.helper")
    );
    assert_eq!(env_value(&output, "GIT_CONFIG_VALUE_0"), Some(""));
    assert_eq!(
        env_value(&output, "GIT_CONFIG_KEY_8"),
        Some("credential.helper")
    );
    assert_eq!(
        env_value(&output, "GIT_CONFIG_VALUE_8"),
        Some("!f() { exec '/opt/rsia' __cred-client \"$@\"; }; f")
    );
}

#[test]
fn a_client_path_with_spaces_and_quotes_stays_one_word() {
    let helper = rsia_core::sandbox::credential::helper_value(std::path::Path::new(
        "/opt/my tools/o'brien/rsia",
    ));
    let output = rsia_core::sandbox::env::sanitize_with_author(
        &[],
        std::path::Path::new("/tmp/rsia-exec"),
        None,
        None,
        Some(&helper),
        None,
    );
    assert_eq!(
        env_value(&output, "GIT_CONFIG_VALUE_8"),
        Some("!f() { exec '/opt/my tools/o'\\''brien/rsia' __cred-client \"$@\"; }; f")
    );
}

#[test]
fn without_a_client_the_git_block_is_unchanged() {
    let output =
        rsia_core::sandbox::env::sanitize(&[], std::path::Path::new("/tmp/rsia-exec"), None);
    assert_eq!(env_value(&output, "GIT_CONFIG_COUNT"), Some("8"));
    assert_eq!(env_value(&output, "GIT_CONFIG_KEY_8"), None);
}

fn ssh_env(command: &str) -> rsia_core::sandbox::env::SshEnv<'_> {
    rsia_core::sandbox::env::SshEnv {
        command,
        auth_sock: "/tmp/rsia-exec/.a",
        bin_dir: "/tmp/rsia-exec/.rsia/bin",
    }
}

#[test]
fn the_git_block_uses_the_ssh_command_when_enabled() {
    let command = rsia_core::sandbox::ssh_agent::command(
        std::path::Path::new("/opt/rsia"),
        std::path::Path::new("/usr/bin/ssh"),
    )
    .unwrap();
    let output = rsia_core::sandbox::env::sanitize_with_author(
        &[("SSH_AUTH_SOCK".to_owned(), "/host/agent.sock".to_owned())],
        std::path::Path::new("/tmp/rsia-exec"),
        None,
        None,
        None,
        Some(ssh_env(&command)),
    );
    assert_eq!(env_value(&output, "GIT_CONFIG_COUNT"), Some("8"));
    assert_eq!(
        env_value(&output, "GIT_CONFIG_VALUE_3"),
        Some(command.as_str())
    );
    assert_eq!(
        env_value(&output, "SSH_AUTH_SOCK"),
        Some("/tmp/rsia-exec/.a")
    );
}

#[test]
fn without_ssh_the_git_block_disables_the_ssh_command() {
    let output = rsia_core::sandbox::env::sanitize(
        &[("SSH_AUTH_SOCK".to_owned(), "/host/agent.sock".to_owned())],
        std::path::Path::new("/tmp/rsia-exec"),
        None,
    );
    assert_eq!(env_value(&output, "GIT_CONFIG_VALUE_3"), Some("false"));
    assert_eq!(env_value(&output, "SSH_AUTH_SOCK"), None);
}

#[test]
fn the_credential_client_and_ssh_share_the_block() {
    let helper = rsia_core::sandbox::credential::helper_value(std::path::Path::new("/opt/rsia"));
    let command = rsia_core::sandbox::ssh_agent::command(
        std::path::Path::new("/opt/rsia"),
        std::path::Path::new("/usr/bin/ssh"),
    )
    .unwrap();
    let output = rsia_core::sandbox::env::sanitize_with_author(
        &[],
        std::path::Path::new("/tmp/rsia-exec"),
        None,
        None,
        Some(&helper),
        Some(ssh_env(&command)),
    );
    assert_eq!(env_value(&output, "GIT_CONFIG_COUNT"), Some("9"));
    assert_eq!(
        env_value(&output, "GIT_CONFIG_KEY_3"),
        Some("core.sshCommand")
    );
    assert_eq!(
        env_value(&output, "GIT_CONFIG_VALUE_3"),
        Some(command.as_str())
    );
    assert_eq!(
        env_value(&output, "GIT_CONFIG_KEY_8"),
        Some("credential.helper")
    );
    assert_eq!(
        env_value(&output, "SSH_AUTH_SOCK"),
        Some("/tmp/rsia-exec/.a")
    );
}

#[test]
fn the_ssh_wrapper_directory_leads_the_child_path() {
    let output = rsia_core::sandbox::env::sanitize_with_author(
        &[("PATH".to_owned(), "/usr/bin:/bin".to_owned())],
        std::path::Path::new("/tmp/rsia-exec"),
        None,
        None,
        None,
        Some(ssh_env("ssh -F /dev/null")),
    );
    assert_eq!(
        env_value(&output, "PATH"),
        Some("/tmp/rsia-exec/.rsia/bin:/usr/bin:/bin")
    );
}

#[test]
fn without_ssh_the_child_path_is_unchanged() {
    let output = rsia_core::sandbox::env::sanitize(
        &[("PATH".to_owned(), "/usr/bin:/bin".to_owned())],
        std::path::Path::new("/tmp/rsia-exec"),
        None,
    );
    assert_eq!(env_value(&output, "PATH"), Some("/usr/bin:/bin"));
}

#[test]
fn an_absent_path_is_created_from_the_ssh_wrapper_directory() {
    let output = rsia_core::sandbox::env::sanitize_with_author(
        &[],
        std::path::Path::new("/tmp/rsia-exec"),
        None,
        None,
        None,
        Some(ssh_env("ssh -F /dev/null")),
    );
    assert_eq!(env_value(&output, "PATH"), Some("/tmp/rsia-exec/.rsia/bin"));
}

#[test]
fn an_inherited_git_variable_cannot_survive_sanitize() {
    let hostile = [
        ("GIT_DIR", "/host/.git"),
        ("GIT_WORK_TREE", "/host/work"),
        ("GIT_CONFIG_GLOBAL", "/host/.gitconfig"),
        ("GIT_CONFIG_PARAMETERS", "'core.fsmonitor=/host/evil'"),
        ("GIT_AUTHOR_NAME", "Host User"),
    ];
    let mut input = vec![
        ("PATH".to_owned(), "/usr/bin".to_owned()),
        ("GIT_CONFIG_COUNT".to_owned(), "1".to_owned()),
    ];
    input.extend(
        hostile
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned())),
    );

    let output =
        rsia_core::sandbox::env::sanitize(&input, std::path::Path::new("/tmp/rsia-exec"), None);

    for (key, _) in hostile {
        assert_eq!(env_value(&output, key), None, "{key}");
        assert!(rsia_core::sandbox::env::is_sanitized(key), "{key}");
        assert!(
            rsia_core::sandbox::env::validate_passthrough(&[key.to_owned()]).is_err(),
            "{key}"
        );
    }
    assert!(rsia_core::sandbox::env::is_sanitized("GIT_CONFIG_COUNT"));
    assert!(
        rsia_core::sandbox::env::validate_passthrough(&["GIT_CONFIG_COUNT".to_owned()]).is_err()
    );
    assert_eq!(env_value(&output, "GIT_CONFIG_COUNT"), Some("8"));
}

#[test]
fn a_tool_path_joins_the_read_set_and_is_recorded() {
    let (root, rw, _, env) = fixture();
    let tool = root.path().join("rsia");
    std::fs::write(&tool, b"#!/bin/sh\n").unwrap();
    let roots = vec![WorkspaceRoot {
        path: rw,
        mode: RootMode::Rw,
        primary: true,
    }];
    let set = RuleSet::build_with_external(
        &SandboxConfig::default(),
        &roots,
        &[],
        SandboxMode::WorkspaceWrite,
        &paths_for(&root),
        &env,
        Some(&tool),
    )
    .unwrap();
    let canonical = std::fs::canonicalize(&tool).unwrap();
    assert_eq!(set.tool.as_deref(), Some(canonical.as_path()));
    assert!(set.read.contains(&canonical));
    assert_eq!(set.access(&canonical), PathAccess::Read);
}

#[test]
fn a_missing_tool_path_leaves_the_tool_unset() {
    let (root, rw, _, env) = fixture();
    let roots = vec![WorkspaceRoot {
        path: rw,
        mode: RootMode::Rw,
        primary: true,
    }];
    let set = RuleSet::build_with_external(
        &SandboxConfig::default(),
        &roots,
        &[],
        SandboxMode::WorkspaceWrite,
        &paths_for(&root),
        &env,
        Some(&root.path().join("missing-rsia")),
    )
    .unwrap();
    assert!(set.tool.is_none());
    assert!(!set.read.iter().any(|path| path.ends_with("missing-rsia")));
}

#[test]
fn stale_rw_external_roots_grant_nothing_in_legacy_or_explicit_snapshots() {
    use rsia_core::permissions::ExternalRoot;
    use rsia_core::sandbox::writable::EffectiveWritableRoots;
    use rsia_protocol::PermissionRuleId;

    let (root, rw, ro, env) = fixture();
    let redirected = root.path().join("redirected");
    std::fs::create_dir(&redirected).unwrap();
    let stale = [root.path().join("gone"), root.path().join("stale-link")];
    std::os::unix::fs::symlink(&redirected, &stale[1]).unwrap();
    for path in &stale {
        let external = vec![
            ExternalRoot {
                path: path.clone(),
                mode: RootMode::Rw,
                rule_id: PermissionRuleId::new(),
            },
            ExternalRoot {
                path: std::fs::canonicalize(&ro).unwrap(),
                mode: RootMode::Ro,
                rule_id: PermissionRuleId::new(),
            },
        ];
        let workspace = vec![WorkspaceRoot {
            path: rw.clone(),
            mode: RootMode::Rw,
            primary: true,
        }];
        let paths = paths_for(&root);
        let config = SandboxConfig::default();
        let writable = EffectiveWritableRoots::resolve(
            &workspace,
            SandboxMode::WorkspaceWrite,
            &[],
            &external,
            None,
        );
        assert_eq!(writable.external, Vec::<PathBuf>::new());
        let explicit = RuleSet::build_with_writable(
            &config,
            &workspace,
            &external,
            SandboxMode::WorkspaceWrite,
            &paths,
            &env,
            None,
            &writable,
        )
        .expect("an unusable external root must not invalidate the invocation");
        let legacy = RuleSet::build_with_external(
            &config,
            &workspace,
            &external,
            SandboxMode::WorkspaceWrite,
            &paths,
            &env,
            None,
        )
        .expect("legacy stale rules must still grant nothing without rejecting the whole ruleset");
        assert_eq!(explicit.write, writable.write_roots());
        assert_eq!(legacy.write, explicit.write);
        assert!(explicit.read.contains(&std::fs::canonicalize(&ro).unwrap()));
        assert!(!explicit.write.contains(&redirected));
    }
}

#[test]
fn a_rw_source_missing_from_the_frozen_snapshot_is_rejected() {
    use rsia_core::permissions::ExternalRoot;
    use rsia_core::sandbox::writable::EffectiveWritableRoots;
    use rsia_protocol::PermissionRuleId;
    let (root, rw, _, env) = fixture();
    let usable = root.path().join("usable");
    std::fs::create_dir(&usable).unwrap();
    let workspace = vec![WorkspaceRoot {
        path: rw,
        mode: RootMode::Rw,
        primary: true,
    }];
    let source = |mode| {
        vec![ExternalRoot {
            path: usable.clone(),
            mode,
            rule_id: PermissionRuleId::new(),
        }]
    };
    let paths = paths_for(&root);
    let config = SandboxConfig::default();
    let wrong = EffectiveWritableRoots::resolve(
        &workspace,
        SandboxMode::WorkspaceWrite,
        &[],
        &source(RootMode::Ro),
        None,
    );
    let result = RuleSet::build_with_writable(
        &config,
        &workspace,
        &source(RootMode::Rw),
        SandboxMode::WorkspaceWrite,
        &paths,
        &env,
        None,
        &wrong,
    );
    assert!(
        result.is_err(),
        "a valid fingerprint must not hide a missing Rw source in the caller's supplied snapshot"
    );
}

#[test]
fn sandbox_and_path_guard_share_data_deny_entries() {
    let (root, rw, _, env) = fixture();
    let data = root.path().join("data");
    let skill_a = data.join("skills").join("a");
    let secrets = data.join("secrets");
    let db = data.join("db");
    let lock = data.join("lock");
    for dir in [&skill_a, &secrets] {
        std::fs::create_dir_all(dir).unwrap();
    }
    for name in rsia_core::permissions::DATA_DENY_DIRS {
        std::fs::create_dir_all(data.join(name)).unwrap();
    }
    for name in rsia_core::permissions::DATA_DENY_FILES {
        std::fs::write(data.join(name), b"").unwrap();
    }
    for file in [&db, &lock] {
        std::fs::write(file, b"").unwrap();
    }
    let skill_md = skill_a.join("SKILL.md");
    let secret_tok = secrets.join("tok");
    std::fs::write(&skill_md, b"# a\n").unwrap();
    std::fs::write(&secret_tok, b"secret\n").unwrap();

    let canonical_data = std::fs::canonicalize(&data).unwrap();
    let canonical_skill_a = std::fs::canonicalize(&skill_a).unwrap();
    let canonical_skill_md = std::fs::canonicalize(&skill_md).unwrap();
    let canonical_secret_tok = std::fs::canonicalize(&secret_tok).unwrap();

    let external = vec![rsia_core::permissions::ExternalRoot {
        path: canonical_skill_a.clone(),
        mode: RootMode::Ro,
        rule_id: rsia_protocol::PermissionRuleId::new(),
    }];
    let roots = vec![WorkspaceRoot {
        path: rw,
        mode: RootMode::Rw,
        primary: true,
    }];
    let paths = paths_for(&root);
    let set = RuleSet::build_with_external(
        &SandboxConfig::default(),
        &roots,
        &external,
        SandboxMode::WorkspaceWrite,
        &paths,
        &env,
        None,
    )
    .unwrap();
    assert_eq!(set.access(&canonical_skill_md), PathAccess::Read);
    assert_eq!(set.access(&canonical_secret_tok), PathAccess::Denied);
    for name in rsia_core::permissions::DATA_DENY_DIRS {
        let path = canonical_data.join(name);
        assert_eq!(set.access(&path), PathAccess::Denied, "directory {name}");
    }
    for name in rsia_core::permissions::DATA_DENY_FILES {
        let path = canonical_data.join(name);
        assert_eq!(set.access(&path), PathAccess::Denied, "file {name}");
    }
    assert!(!set.read.contains(&canonical_data.join("skills")));
    assert_eq!(
        rsia_core::permissions::DATA_DENY_DIRS,
        &[
            "secrets",
            "sessions",
            "logs",
            "state",
            "blobs",
            "snapshots",
            "backups",
            "quarantine",
            "lab",
            "run",
        ]
    );
    assert_eq!(rsia_core::permissions::DATA_DENY_FILES, &["db", "lock"]);
}

#[test]
fn workspace_roots_are_recorded_and_stay_inside_read() {
    let (root, rw, ro, env) = fixture();
    let roots = vec![
        WorkspaceRoot {
            path: rw.clone(),
            mode: RootMode::Rw,
            primary: true,
        },
        WorkspaceRoot {
            path: ro.clone(),
            mode: RootMode::Ro,
            primary: false,
        },
    ];
    let paths = SandboxPaths {
        data_root: root.path().join("data"),
        socket: root.path().join("s.sock"),
    };
    let set = RuleSet::build(
        &SandboxConfig::default(),
        &roots,
        SandboxMode::WorkspaceWrite,
        &paths,
        &env,
    )
    .unwrap();
    let rw = std::fs::canonicalize(&rw).unwrap();
    let ro = std::fs::canonicalize(&ro).unwrap();
    assert_eq!(set.workspace_roots, vec![rw.clone(), ro.clone()]);
    for workspace in &set.workspace_roots {
        assert!(
            set.read.contains(workspace),
            "workspace root {workspace:?} must be in read"
        );
    }
    assert!(!set.write.contains(&ro));
}

#[test]
fn ruleset_carries_the_config_read_scope() {
    let (root, rw, _, env) = fixture();
    let roots = vec![WorkspaceRoot {
        path: rw,
        mode: RootMode::Rw,
        primary: true,
    }];
    let paths = paths_for(&root);
    let full = SandboxConfig {
        read_scope: rsia_protocol::security::ReadScope::FullDisk,
        ..SandboxConfig::default()
    };
    assert_eq!(
        RuleSet::build(&full, &roots, SandboxMode::WorkspaceWrite, &paths, &env)
            .unwrap()
            .read_scope,
        rsia_protocol::security::ReadScope::FullDisk
    );
    assert_eq!(
        RuleSet::build(
            &SandboxConfig::default(),
            &roots,
            SandboxMode::WorkspaceWrite,
            &paths,
            &env
        )
        .unwrap()
        .read_scope,
        rsia_protocol::security::ReadScope::Scoped
    );
    assert_eq!(
        RuleSet::build_with_external(
            &full,
            &roots,
            &[],
            SandboxMode::WorkspaceWrite,
            &paths,
            &env,
            None
        )
        .unwrap()
        .read_scope,
        rsia_protocol::security::ReadScope::FullDisk
    );
}

#[test]
fn ruleset_access_and_deny_sets_are_unchanged_by_full_disk() {
    let (root, rw, _, env) = fixture();
    let home = env.home.clone();
    let data = root.path().join("data");
    std::fs::create_dir_all(&home).unwrap();
    for file in [
        ".ssh/id_ed25519",
        ".aws/credentials",
        ".netrc",
        ".cargo/credentials.toml",
    ] {
        let path = home.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"secret").unwrap();
    }
    std::fs::create_dir_all(data.join("secrets")).unwrap();
    let roots = vec![WorkspaceRoot {
        path: rw,
        mode: RootMode::Rw,
        primary: true,
    }];
    let paths = paths_for(&root);
    let scoped = RuleSet::build(
        &SandboxConfig::default(),
        &roots,
        SandboxMode::WorkspaceWrite,
        &paths,
        &env,
    )
    .unwrap();
    let full = SandboxConfig {
        read_scope: rsia_protocol::security::ReadScope::FullDisk,
        ..SandboxConfig::default()
    };
    let full = RuleSet::build(&full, &roots, SandboxMode::WorkspaceWrite, &paths, &env).unwrap();
    assert_eq!(scoped.read, full.read);
    assert_eq!(scoped.write, full.write);
    assert_eq!(scoped.deny, full.deny);
    for path in [
        std::fs::canonicalize(home.join(".ssh/id_ed25519")).unwrap(),
        std::fs::canonicalize(home.join(".aws/credentials")).unwrap(),
        std::fs::canonicalize(home.join(".netrc")).unwrap(),
        std::fs::canonicalize(home.join(".cargo/credentials.toml")).unwrap(),
        std::fs::canonicalize(data.join("secrets")).unwrap(),
    ] {
        assert_eq!(full.access(&path), PathAccess::Denied, "{path:?}");
    }
}

#[test]
fn probe_canaries_preserve_the_read_scope() {
    let (root, rw, _, env) = fixture();
    let dir = root.path().join("data/tmp/probe/nonce");
    std::fs::create_dir_all(&dir).unwrap();
    for name in ["allowed", "denied"] {
        std::fs::write(dir.join(name), b"").unwrap();
    }
    let roots = vec![WorkspaceRoot {
        path: rw,
        mode: RootMode::Rw,
        primary: true,
    }];
    let paths = paths_for(&root);
    let full = SandboxConfig {
        read_scope: rsia_protocol::security::ReadScope::FullDisk,
        ..SandboxConfig::default()
    };
    let set = RuleSet::build(&full, &roots, SandboxMode::WorkspaceWrite, &paths, &env).unwrap();
    let canaries = ProbeCanaries {
        allowed: dir.join("allowed"),
        denied: dir.join("denied"),
    };
    assert_eq!(
        set.with_probe_canaries(&canaries).read_scope,
        rsia_protocol::security::ReadScope::FullDisk
    );
}

#[test]
fn host_dir_is_writable_accepts_a_writable_directory() {
    let temp = tempfile::tempdir().unwrap();
    assert!(rsia_core::sandbox::ruleset::host_dir_is_writable(
        temp.path()
    ));
}

#[cfg(unix)]
struct ReadOnlyDir {
    path: PathBuf,
}

#[cfg(unix)]
impl ReadOnlyDir {
    fn new(path: &std::path::Path) -> Self {
        use std::os::unix::fs::PermissionsExt as _;
        let mut permissions = std::fs::metadata(path).unwrap().permissions();
        permissions.set_mode(0o555);
        std::fs::set_permissions(path, permissions).unwrap();
        Self {
            path: path.to_path_buf(),
        }
    }
}

#[cfg(unix)]
impl Drop for ReadOnlyDir {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt as _;
        if let Ok(metadata) = std::fs::metadata(&self.path) {
            let mut permissions = metadata.permissions();
            permissions.set_mode(0o755);
            let _ = std::fs::set_permissions(&self.path, permissions);
        }
    }
}

#[cfg(unix)]
fn is_root() -> bool {
    rustix::process::geteuid().as_raw() == 0
}

#[cfg(unix)]
#[test]
fn host_dir_is_writable_rejects_missing_files_and_read_only_directories() {
    use std::os::unix::fs::PermissionsExt as _;
    let temp = tempfile::tempdir().unwrap();
    let missing = temp.path().join("missing");
    assert!(!rsia_core::sandbox::ruleset::host_dir_is_writable(&missing));
    let file = temp.path().join("file");
    std::fs::write(&file, b"plain").unwrap();
    assert!(!rsia_core::sandbox::ruleset::host_dir_is_writable(&file));
    if is_root() {
        return;
    }
    let ro = tempfile::tempdir().unwrap();
    {
        let _guard = ReadOnlyDir::new(ro.path());
        assert!(
            std::fs::metadata(ro.path()).unwrap().permissions().mode() & 0o222 == 0,
            "the guard must remove write bits"
        );
        assert!(!rsia_core::sandbox::ruleset::host_dir_is_writable(
            ro.path()
        ));
    }
    assert!(rsia_core::sandbox::ruleset::host_dir_is_writable(ro.path()));
}

#[cfg(unix)]
#[test]
fn a_read_only_extra_write_path_fails_with_config_invalid() {
    use rsia_core::sandbox::ruleset::ProbeError;

    let (root, rw, _ro, env) = fixture();
    let extra = root.path().join("extra");
    std::fs::create_dir_all(&extra).unwrap();
    let extra = std::fs::canonicalize(&extra).unwrap();
    let guard = ReadOnlyDir::new(&extra);
    if is_root() {
        // Root bypasses the mode bits, so the preflight cannot fail here.
        drop(guard);
        return;
    }
    let config = SandboxConfig {
        network_egress: NetworkEgress::Deny,
        extra_write_paths: vec![extra.clone()],
        ..SandboxConfig::default()
    };
    let roots = vec![WorkspaceRoot {
        path: rw,
        mode: RootMode::Rw,
        primary: true,
    }];
    let paths = paths_for(&root);
    let result = RuleSet::build(&config, &roots, SandboxMode::WorkspaceWrite, &paths, &env);
    match result {
        Err(ProbeError::ConfigInvalid { field, message }) => {
            assert_eq!(field, "sandbox.extra_write_paths");
            assert!(message.contains(&extra.display().to_string()), "{message}");
            assert!(message.contains("not writable on host"), "{message}");
        }
        other => panic!("expected ConfigInvalid, got {other:?}"),
    }
    drop(guard);
}

#[cfg(unix)]
#[test]
fn a_writable_extra_write_path_still_joins_the_write_roots() {
    let (root, rw, _ro, env) = fixture();
    let extra = root.path().join("extra");
    std::fs::create_dir_all(&extra).unwrap();
    let extra = std::fs::canonicalize(&extra).unwrap();
    let config = SandboxConfig {
        network_egress: NetworkEgress::Deny,
        extra_write_paths: vec![extra.clone()],
        ..SandboxConfig::default()
    };
    let roots = vec![WorkspaceRoot {
        path: rw,
        mode: RootMode::Rw,
        primary: true,
    }];
    let set = RuleSet::build(
        &config,
        &roots,
        SandboxMode::WorkspaceWrite,
        &paths_for(&root),
        &env,
    )
    .unwrap();
    assert!(set.write.contains(&extra));
    assert_eq!(set.access(&extra), PathAccess::Write);
}

#[cfg(unix)]
#[test]
fn read_only_mode_skips_the_host_writability_check() {
    let (root, rw, _ro, env) = fixture();
    let extra = root.path().join("extra");
    std::fs::create_dir_all(&extra).unwrap();
    let extra = std::fs::canonicalize(&extra).unwrap();
    let _guard = ReadOnlyDir::new(&extra);
    let config = SandboxConfig {
        network_egress: NetworkEgress::Deny,
        extra_write_paths: vec![extra],
        ..SandboxConfig::default()
    };
    let roots = vec![WorkspaceRoot {
        path: rw,
        mode: RootMode::Rw,
        primary: true,
    }];
    let set = RuleSet::build(
        &config,
        &roots,
        SandboxMode::ReadOnly,
        &paths_for(&root),
        &env,
    )
    .unwrap();
    assert!(set.write.is_empty());
}

#[cfg(unix)]
#[test]
fn an_approved_external_rw_root_is_not_preflighted() {
    use rsia_core::permissions::ExternalRoot;

    let (root, rw, _ro, env) = fixture();
    let external = root.path().join("external");
    std::fs::create_dir_all(&external).unwrap();
    let external = std::fs::canonicalize(&external).unwrap();
    let _guard = ReadOnlyDir::new(&external);
    let config = SandboxConfig::default();
    let roots = vec![WorkspaceRoot {
        path: rw,
        mode: RootMode::Rw,
        primary: true,
    }];
    let external_roots = vec![ExternalRoot {
        path: external.clone(),
        mode: RootMode::Rw,
        rule_id: rsia_protocol::PermissionRuleId::new(),
    }];
    let set = RuleSet::build_with_external(
        &config,
        &roots,
        &external_roots,
        SandboxMode::WorkspaceWrite,
        &paths_for(&root),
        &env,
        None,
    )
    .unwrap();
    assert!(set.write.contains(&external));
}
