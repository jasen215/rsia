//! The host roots a sandboxed child may need to read (spec 53 §4.3).
//!
//! Version-manager and system roots are always read-only. Their caches are
//! never writable: the child's home and XDG locations point into the sandbox
//! temp directory instead, so a tool cannot write a host cache it happens to
//! find.
//!
//! Both discovery functions return only directories that exist. The ruleset
//! builder treats a missing entry as absent, never as an error: an uninstalled
//! manager simply contributes no root.

use std::path::{Path, PathBuf};

use super::env::EnvView;

/// Every toolchain that can be told where it lives, as (its variable, the
/// home-relative directory it defaults to).
///
/// One table decides both things: which paths become read-only roots
/// ([`version_manager_roots`]) and which names reach the child
/// (`sandbox::env::sanitize`). There is no second list.
pub const TOOLCHAIN_HOME_VARS: &[(&str, &str)] = &[
    ("RUSTUP_HOME", ".rustup"),
    ("CARGO_HOME", ".cargo"),
    ("MISE_DATA_DIR", ".mise"),
    ("ASDF_DATA_DIR", ".asdf"),
    ("PYENV_ROOT", ".pyenv"),
    ("NVM_DIR", ".nvm"),
    ("RBENV_ROOT", ".rbenv"),
    ("GOENV_ROOT", ".goenv"),
];

/// Fixed install roots shared by both platforms.
const FIXED_ROOTS: &[&str] = &["/nix/store", "/opt/homebrew", "/usr/local"];

/// Home-relative roots checked after the fixed system roots.
///
/// Every entry here is a toolchain that has no variable of its own; the ones
/// that do are covered by [`TOOLCHAIN_HOME_VARS`] instead.
const HOME_TOOLCHAINS: &[&str] = &["go", "Library/Java", ".sdkman", ".conda", ".local/share/uv"];

/// Markers that identify a toolchain directory inside `PATH`.
///
/// Derived from [`TOOLCHAIN_HOME_VARS`] so a new manager needs only the table
/// edit. `rustup` and `cargo` are excluded: their roots are always named, so a
/// `PATH` entry never has to grant them.
fn is_path_marker(component: &str) -> bool {
    let component = component.strip_prefix('.').unwrap_or(component);
    TOOLCHAIN_HOME_VARS.iter().any(|(variable, relative)| {
        !matches!(*variable, "RUSTUP_HOME" | "CARGO_HOME")
            && Path::new(relative)
                .file_name()
                .and_then(|marker| marker.to_str())
                .map(|marker| marker.strip_prefix('.').unwrap_or(marker))
                .is_some_and(|marker| marker == component)
    })
}

/// The toolchain roots that exist, each named by its own variable.
///
/// For every pair, an absolute value of the variable wins when it names an
/// existing directory; otherwise `$HOME/<relative>` is used when it exists.
/// A relative value is treated as absent: the child's working directory is
/// inside the workspace, so a relative root would resolve per call.
#[must_use]
pub fn toolchain_env_roots(env: &dyn EnvView) -> Vec<(String, PathBuf)> {
    let home = env.home().filter(|path| path.is_absolute());
    TOOLCHAIN_HOME_VARS
        .iter()
        .filter_map(|(name, relative)| {
            let explicit = env
                .var_os(name)
                .map(PathBuf::from)
                .filter(|path| path.is_absolute() && path.is_dir());
            let fallback = || {
                home.as_ref()
                    .map(|home| home.join(relative))
                    .filter(|path| path.is_dir())
            };
            explicit
                .or_else(fallback)
                .map(|path| ((*name).to_owned(), path))
        })
        .collect()
}

/// The read-only roots a sandboxed child needs for common toolchains.
///
/// Discovery order is the spec's: named toolchain roots (from
/// [`toolchain_env_roots`]), fixed install roots, home-relative toolchains,
/// then `PATH` entries under home that name a version manager. The result is
/// deduplicated while preserving order.
#[must_use]
pub fn version_manager_roots(env: &dyn EnvView) -> Vec<PathBuf> {
    let home = env.home().filter(|path| path.is_absolute());
    let mut roots: Vec<PathBuf> = toolchain_env_roots(env)
        .into_iter()
        .map(|(_, path)| path)
        .collect();
    roots.extend(FIXED_ROOTS.iter().map(PathBuf::from));
    if let Some(home) = home {
        roots.extend(HOME_TOOLCHAINS.iter().map(|relative| home.join(relative)));
        roots.extend(
            env.path_entries()
                .into_iter()
                .filter_map(|entry| path_version_root(&entry, &home)),
        );
    }
    roots.retain(|path| path.is_dir());
    existing_unique(roots)
}

/// The version-manager root a `PATH` entry implies, if any.
///
/// The entry must live below `home` and one of its path components, not any
/// substring of the whole path, must name a manager. A `bin` entry contributes
/// its install prefix so the interpreter can also read the sibling `lib` and
/// `share` trees. A result that is `home` itself is never granted: `$HOME/bin`
/// must not expose the home directory.
fn path_version_root(entry: &Path, home: &Path) -> Option<PathBuf> {
    let relative = entry.strip_prefix(home).ok()?;
    let names_a_manager = relative.components().any(|component| {
        let name = component.as_os_str().to_string_lossy();
        is_path_marker(&name)
    });
    if !names_a_manager {
        return None;
    }
    let root = if entry.file_name().is_some_and(|name| name == "bin") {
        entry.parent()?.to_path_buf()
    } else {
        entry.to_path_buf()
    };
    if root == home { None } else { Some(root) }
}

/// The read-only system baseline for this platform.
///
/// Missing entries are skipped, so a distribution without `/lib64` contributes
/// nothing for it.
#[must_use]
pub fn system_baseline() -> Vec<PathBuf> {
    let candidates: &[&str] = if cfg!(target_os = "macos") {
        &[
            "/System",
            "/Library",
            "/usr",
            "/bin",
            "/sbin",
            "/private/etc",
            "/private/var/db/timezone",
            "/dev/null",
            "/dev/zero",
            "/dev/random",
            "/dev/urandom",
            "/dev/ptmx",
        ]
    } else {
        &[
            "/usr",
            "/bin",
            "/sbin",
            "/lib",
            "/lib64",
            "/etc",
            "/dev/null",
            "/dev/zero",
            "/dev/random",
            "/dev/urandom",
            "/dev/ptmx",
        ]
    };
    existing_unique(candidates.iter().map(PathBuf::from).collect())
}

/// Keep only existing paths, dropping later duplicates.
fn existing_unique(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut kept: Vec<PathBuf> = Vec::with_capacity(paths.len());
    for path in paths {
        if path.exists() && !kept.contains(&path) {
            kept.push(path);
        }
    }
    kept
}
