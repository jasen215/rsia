//! `install.sh` installs only the bundled prebuilt binaries: no service, no
//! `RSIA_HOME`, no data directory, no network, no source build
//! (spec 74 §3 rules 6-7, AC-6).

#![cfg(unix)]

use std::path::Path;
use std::process::Command;

const INSTALL_SH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../install.sh");

/// A staged package directory: two fake prebuilt binaries plus the committed
/// `install.sh`, copied so the runs exercise the script as shipped.
fn stage() -> (tempfile::TempDir, std::path::PathBuf) {
    let guard = tempfile::tempdir().unwrap();
    let package = guard.path().join("pkg");
    std::fs::create_dir_all(&package).unwrap();
    for name in ["rsia", "rsia-daemon"] {
        let bin = package.join(name);
        std::fs::write(&bin, "#!/bin/sh\necho fake\n").unwrap();
        make_executable(&bin);
    }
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
fn install_copies_both_binaries_into_prefix_from_any_cwd() {
    let (guard, package) = stage();
    let prefix = guard.path().join("prefix");
    let output = run_install(&package, &prefix);
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    for name in ["rsia", "rsia-daemon"] {
        let bin = prefix.join("bin").join(name);
        assert!(bin.exists(), "{} missing", bin.display());
        use std::os::unix::fs::PermissionsExt;
        assert!(
            bin.metadata().unwrap().permissions().mode() & 0o111 != 0,
            "{} is not executable",
            bin.display()
        );
    }
}

#[test]
fn install_script_never_touches_services_or_the_data_root() {
    let script = std::fs::read_to_string(INSTALL_SH).unwrap();
    for forbidden in ["RSIA_HOME", "launchctl", "systemctl", "curl", "cargo"] {
        assert!(!script.contains(forbidden), "forbidden: {forbidden}");
    }
}

#[test]
fn a_package_without_both_binaries_fails() {
    let (guard, package) = stage();
    std::fs::remove_file(package.join("rsia-daemon")).unwrap();
    let prefix = guard.path().join("prefix");
    let output = run_install(&package, &prefix);
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("missing"), "{stderr}");
}
