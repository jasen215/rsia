//! Service-manager fixtures shared by CLI integration tests.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

/// The service-manager program for this host.
pub fn manager_name() -> &'static str {
    if cfg!(target_os = "macos") {
        "launchctl"
    } else {
        "systemctl"
    }
}

/// A temporary `HOME` with a `.config` directory.
pub fn temp_home() -> tempfile::TempDir {
    let home = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(home.path().join(".config")).unwrap();
    home
}

/// Write a fake manager that logs its argv, prints an error, and exits 1.
pub fn fake_manager(dir: &Path, name: &str, log: &Path) {
    let path = dir.join(name);
    std::fs::write(
        &path,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" >> '{}'\necho 'manager says no' >&2\nexit 1\n",
            log.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
}
