#![allow(dead_code, unused_imports)]
//! `rsia service install|uninstall|start|stop` at the binary level (spec 42).

#![cfg(unix)]

use crate::support;

use std::path::{Path, PathBuf};
use std::process::Command;

use support::service::{fake_manager, manager_name, temp_home};

const BIN: &str = env!("CARGO_BIN_EXE_rsia");

fn unit_path(home: &Path) -> PathBuf {
    if cfg!(target_os = "macos") {
        home.join("Library/LaunchAgents/com.rsia.daemon.plist")
    } else {
        home.join(".config/systemd/user/rsia.service")
    }
}

#[test]
fn service_install_reports_the_manager_error_and_the_log_paths() {
    let home = temp_home();
    let root = tempfile::tempdir().unwrap();
    let bin = home.path().join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let log = home.path().join("manager.log");
    fake_manager(&bin, manager_name(), &log);

    let output = Command::new(BIN)
        .args(["service", "install", "--root"])
        .arg(root.path())
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path().join(".config"))
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .output()
        .unwrap();

    assert_eq!(
        output.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("manager says no"), "{stderr}");
    assert!(
        stderr.contains(&root.path().join("logs").display().to_string()),
        "{stderr}"
    );
    let unit = std::fs::read_to_string(unit_path(home.path())).unwrap();
    assert!(unit.contains("RSIA_HOME"), "{unit}");
    assert!(unit.contains(&root.path().display().to_string()), "{unit}");
    let calls = std::fs::read_to_string(&log).unwrap();
    if cfg!(target_os = "macos") {
        assert!(calls.contains("bootout"), "{calls}");
        assert!(calls.contains("bootstrap"), "{calls}");
    } else {
        assert!(calls.contains("daemon-reload"), "{calls}");
    }
}

#[test]
fn service_install_snapshots_path_and_does_not_read_a_shell_rc() {
    let home = temp_home();
    let marker = home.path().join("rc-ran");
    for rc in [".zshrc", ".bashrc", ".zprofile"] {
        std::fs::write(
            home.path().join(rc),
            format!("touch '{}'\n", marker.display()),
        )
        .unwrap();
    }
    let root = tempfile::tempdir().unwrap();
    let bin = home.path().join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let log = home.path().join("manager.log");
    fake_manager(&bin, manager_name(), &log);

    let output = Command::new(BIN)
        .args(["service", "install", "--root"])
        .arg(root.path())
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path().join(".config"))
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    let unit = std::fs::read_to_string(unit_path(home.path())).unwrap();
    assert!(
        unit.contains(&format!("{}:/usr/bin:/bin", bin.display())),
        "{unit}"
    );
    assert!(!marker.exists(), "a shell rc must not run during install");
}

#[test]
fn a_different_unit_is_not_overwritten_without_force_or_a_tty() {
    let home = temp_home();
    let root = tempfile::tempdir().unwrap();
    let path = unit_path(home.path());
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, "other").unwrap();

    // `Command::output` leaves stdin closed, so this is the non-TTY path.
    let output = Command::new(BIN)
        .args(["service", "install", "--root"])
        .arg(root.path())
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path().join(".config"))
        .output()
        .unwrap();

    assert_eq!(
        output.status.code(),
        Some(6),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("--force"));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "other");
}

#[test]
fn service_uninstall_twice_succeeds_and_keeps_data() {
    let home = temp_home();
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("logs")).unwrap();
    std::fs::write(root.path().join("config.toml"), "x").unwrap();

    for _ in 0..2 {
        let output = Command::new(BIN)
            .args(["service", "uninstall", "--root"])
            .arg(root.path())
            .env("HOME", home.path())
            .env("XDG_CONFIG_HOME", home.path().join(".config"))
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    assert!(root.path().join("config.toml").exists());
}

#[test]
fn service_install_system_prints_manual_steps_and_writes_nothing() {
    let home = temp_home();
    let output = Command::new(BIN)
        .args(["service", "install", "--system"])
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path().join(".config"))
        .output()
        .unwrap();

    assert_eq!(
        output.status.code(),
        Some(2),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let expected = if cfg!(target_os = "macos") {
        "/Library/LaunchDaemons/com.rsia.daemon.plist"
    } else {
        "/etc/systemd/system/rsia.service"
    };
    assert!(stdout.contains(expected), "{stdout}");
    assert!(
        !home.path().join("Library/LaunchAgents").exists(),
        "no user unit written"
    );
    assert!(
        !home.path().join(".config/systemd").exists(),
        "no user unit written"
    );
}
