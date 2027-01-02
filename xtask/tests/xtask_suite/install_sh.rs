//! `install.sh` installs only the bundled prebuilt `rsia` executable: no
//! service, no `RSIA_HOME`, no data directory, no network, no source build,
//! and no second binary (spec 74 §3 rules 6-7, spec 185, AC-5).

#![cfg(unix)]

use std::path::Path;
use std::process::Command;

const INSTALL_SH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../install.sh");

/// A staged package directory: one fake prebuilt binary plus the committed
/// `install.sh`, copied so the runs exercise the script as shipped.
fn stage() -> (tempfile::TempDir, std::path::PathBuf) {
    let guard = tempfile::tempdir().unwrap();
    let package = guard.path().join("pkg");
    std::fs::create_dir_all(&package).unwrap();
    let bin = package.join("rsia");
    std::fs::write(&bin, "#!/bin/sh\necho rsia fake\n").unwrap();
    make_executable(&bin);
    std::fs::copy(INSTALL_SH, package.join("install.sh")).unwrap();
    (guard, package)
}

fn make_executable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn run_install(package: &Path, prefix: &Path) -> std::process::Output {
    Command::new("sh")
        .arg(package.join("install.sh"))
        .env("PREFIX", prefix)
        .current_dir("/")
        .output()
        .unwrap()
}

#[test]
fn install_copies_only_rsia_into_prefix() {
    let (guard, package) = stage();
    let prefix = guard.path().join("prefix");
    let output = run_install(&package, &prefix);
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let entries: Vec<String> = std::fs::read_dir(prefix.join("bin"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, ["rsia"]);
    use std::os::unix::fs::PermissionsExt;
    assert!(
        prefix
            .join("bin/rsia")
            .metadata()
            .unwrap()
            .permissions()
            .mode()
            & 0o111
            != 0,
        "installed rsia is not executable"
    );
}

#[test]
fn a_package_with_a_stale_daemon_still_installs_only_rsia() {
    let (guard, package) = stage();
    let stale = package.join("rsia-daemon");
    std::fs::write(&stale, "#!/bin/sh\necho stale\n").unwrap();
    make_executable(&stale);
    let prefix = guard.path().join("prefix");
    let output = run_install(&package, &prefix);
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!prefix.join("bin/rsia-daemon").exists());
}

#[test]
fn a_package_without_rsia_fails() {
    let (guard, package) = stage();
    std::fs::remove_file(package.join("rsia")).unwrap();
    let prefix = guard.path().join("prefix");
    let output = run_install(&package, &prefix);
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("missing rsia in the package"));
}

#[test]
fn a_version_that_is_not_rsia_fails() {
    let (guard, package) = stage();
    let bin = package.join("rsia");
    std::fs::write(&bin, "#!/bin/sh\necho not-rsia 0.1.0\n").unwrap();
    make_executable(&bin);
    let prefix = guard.path().join("prefix");
    let output = run_install(&package, &prefix);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("unexpected version output"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn install_script_never_touches_services_or_the_data_root() {
    let script = std::fs::read_to_string(INSTALL_SH).unwrap();
    for forbidden in ["RSIA_HOME", "launchctl", "systemctl", "curl", "cargo"] {
        assert!(!script.contains(forbidden), "forbidden: {forbidden}");
    }
}
