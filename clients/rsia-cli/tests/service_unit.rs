#![allow(dead_code, unused_imports)]
//! Unit rendering, unit paths, and log entry points (spec 42 §3).

#![cfg(unix)]

use std::path::Path;

use rsia_cli::commands::service::{
    ServiceManager, ServicePaths, ServiceSpec, UnitScope, launchd_plist, system_unit_path,
    systemd_unit,
};

fn spec(manager: ServiceManager, root: &str) -> ServiceSpec {
    ServiceSpec {
        manager,
        binary: "/opt/rsia/rsia".into(),
        root: root.into(),
        path: "/usr/bin:/bin".into(),
    }
}

fn paths(home: &str) -> ServicePaths {
    ServicePaths {
        home: home.into(),
        xdg_config_home: None,
        uid: 501,
    }
}

#[test]
fn the_launchd_plist_runs_the_cli_in_the_foreground() {
    let text = launchd_plist(&spec(ServiceManager::Launchd, "/Users/u/.rsia"));
    for needle in [
        "<string>/opt/rsia/rsia</string>",
        "<string>daemon</string>",
        "<string>run</string>",
        "<string>--foreground</string>",
    ] {
        assert!(text.contains(needle), "missing {needle} in {text}");
    }
}

#[test]
fn the_plist_sets_rsia_home_and_only_a_stderr_path() {
    let text = launchd_plist(&spec(ServiceManager::Launchd, "/Users/u/.rsia"));
    assert!(text.contains("<key>RSIA_HOME</key>"), "{text}");
    assert!(text.contains("<string>/Users/u/.rsia</string>"), "{text}");
    assert!(text.contains("<key>StandardErrorPath</key>"), "{text}");
    assert!(
        text.contains("<string>/Users/u/.rsia/logs/daemon.err</string>"),
        "{text}"
    );
    assert!(!text.contains("StandardOutPath"), "{text}");
}

#[test]
fn the_plist_escapes_xml_metacharacters() {
    let text = launchd_plist(&spec(ServiceManager::Launchd, "/tmp/a&b<c>\"d"));
    assert!(text.contains("&amp;"), "{text}");
    assert!(text.contains("&lt;"), "{text}");
    assert!(!text.contains("/tmp/a&b"), "{text}");
}

#[test]
fn the_plist_writes_rsia_home_then_path() {
    let spec = spec(ServiceManager::Launchd, "/Users/u/.rsia");
    let text = launchd_plist(&spec);
    let home = text.find("<key>RSIA_HOME</key>").expect("RSIA_HOME");
    let path = text.find("<key>PATH</key>").expect("PATH");
    assert!(home < path, "{text}");
    assert!(text.contains("<string>/usr/bin:/bin</string>"), "{text}");
}

#[test]
fn the_plist_does_not_write_toolchain_home_vars() {
    let text = launchd_plist(&spec(ServiceManager::Launchd, "/Users/u/.rsia"));
    for key in [
        "RUSTUP_HOME",
        "CARGO_HOME",
        "MISE_DATA_DIR",
        "ASDF_DATA_DIR",
        "PYENV_ROOT",
        "NVM_DIR",
        "RBENV_ROOT",
        "GOENV_ROOT",
    ] {
        assert!(!text.contains(key), "{key} leaked: {text}");
    }
}

#[test]
fn the_plist_escapes_path_metacharacters() {
    let mut spec = spec(ServiceManager::Launchd, "/Users/u/.rsia");
    spec.path = "/tmp/a&b<c>\"d".into();
    let text = launchd_plist(&spec);
    assert!(
        text.contains("<string>/tmp/a&amp;b&lt;c&gt;&quot;d</string>"),
        "{text}"
    );
}

#[test]
fn the_systemd_unit_writes_rsia_home_then_path() {
    let spec = spec(ServiceManager::Systemd, "/home/u/.rsia");
    let text = systemd_unit(&spec, UnitScope::User);
    let home = text.find("Environment=\"RSIA_HOME=").expect("RSIA_HOME");
    let path = text.find("Environment=\"PATH=").expect("PATH");
    assert!(home < path, "{text}");
    assert!(
        text.contains("Environment=\"PATH=/usr/bin:/bin\""),
        "{text}"
    );
}

#[test]
fn the_systemd_path_value_is_quoted() {
    let mut spec = spec(ServiceManager::Systemd, "/home/u/.rsia");
    spec.path = "/tmp/a b%c".into();
    let text = systemd_unit(&spec, UnitScope::User);
    assert!(text.contains("Environment=\"PATH=/tmp/a b%%c\""), "{text}");
}

#[test]
fn the_root_declaration_matches_the_rendered_unit() {
    let spec = spec(ServiceManager::Launchd, "/tmp/a&b");
    let text = launchd_plist(&spec);
    assert!(text.contains(&spec.root_declaration()), "{text}");
    assert!(spec.declares_root(&text));
}

#[test]
fn extra_deployment_text_still_matches() {
    let spec = spec(ServiceManager::Launchd, "/tmp/rsia");
    let text = format!("{}\n<!-- deployment note -->\n", launchd_plist(&spec));
    assert!(spec.declares_root(&text));
}

#[test]
fn another_root_does_not_match() {
    let current = spec(ServiceManager::Launchd, "/tmp/rsia");
    assert!(!current.declares_root(&launchd_plist(&spec(ServiceManager::Launchd, "/tmp/other"))));
}

#[test]
fn a_systemd_root_with_spaces_and_quotes_matches() {
    let spec = spec(ServiceManager::Systemd, "/tmp/rsia \"home\" 100%");
    let text = systemd_unit(&spec, UnitScope::User);
    assert!(text.contains(&spec.root_declaration()), "{text}");
    assert!(spec.declares_root(&text));
}

#[test]
fn the_systemd_unit_runs_the_cli_in_the_foreground() {
    let text = systemd_unit(
        &spec(ServiceManager::Systemd, "/home/u/.rsia"),
        UnitScope::User,
    );
    assert!(
        text.contains("ExecStart=\"/opt/rsia/rsia\" daemon run --foreground"),
        "{text}"
    );
    assert!(
        text.contains("Environment=\"RSIA_HOME=/home/u/.rsia\""),
        "{text}"
    );
    assert!(text.contains("Restart=on-failure"), "{text}");
    assert!(text.contains("StandardError=journal"), "{text}");
    assert!(text.contains("WantedBy=default.target"), "{text}");
}

#[test]
fn the_systemd_unit_quotes_paths_with_spaces() {
    let text = systemd_unit(
        &spec(ServiceManager::Systemd, "/tmp/rsia home"),
        UnitScope::User,
    );
    assert!(
        text.contains("Environment=\"RSIA_HOME=/tmp/rsia home\""),
        "{text}"
    );
}

#[test]
fn the_systemd_system_unit_wants_multi_user_target() {
    let text = systemd_unit(
        &spec(ServiceManager::Systemd, "/srv/rsia"),
        UnitScope::System,
    );
    assert!(text.contains("WantedBy=multi-user.target"), "{text}");
}

#[test]
fn the_user_unit_paths_follow_the_platform_conventions() {
    assert_eq!(
        spec(ServiceManager::Launchd, "/r").unit_path(&paths("/Users/u")),
        Path::new("/Users/u/Library/LaunchAgents/com.rsia.daemon.plist")
    );
    assert_eq!(
        spec(ServiceManager::Systemd, "/r").unit_path(&paths("/home/u")),
        Path::new("/home/u/.config/systemd/user/rsia.service")
    );
    let xdg = ServicePaths {
        xdg_config_home: Some("/cfg".into()),
        ..paths("/home/u")
    };
    assert_eq!(
        spec(ServiceManager::Systemd, "/r").unit_path(&xdg),
        Path::new("/cfg/systemd/user/rsia.service")
    );
}

#[test]
fn the_logs_and_stderr_paths_sit_under_the_root() {
    let spec = spec(ServiceManager::Launchd, "/var/rsia");
    assert_eq!(spec.logs_dir(), Path::new("/var/rsia/logs"));
    assert_eq!(spec.stderr_path(), Path::new("/var/rsia/logs/daemon.err"));
}

#[test]
fn the_system_unit_paths_are_the_manual_locations() {
    assert_eq!(
        system_unit_path(ServiceManager::Launchd),
        Path::new("/Library/LaunchDaemons/com.rsia.daemon.plist")
    );
    assert_eq!(
        system_unit_path(ServiceManager::Systemd),
        Path::new("/etc/systemd/system/rsia.service")
    );
}

#[test]
fn detect_names_the_manager_for_this_target() {
    let expected = if cfg!(target_os = "macos") {
        Some(ServiceManager::Launchd)
    } else if cfg!(target_os = "linux") {
        Some(ServiceManager::Systemd)
    } else {
        None
    };
    assert_eq!(ServiceManager::detect(), expected);
}
