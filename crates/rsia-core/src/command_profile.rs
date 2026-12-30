//! Built-in wrapper profiles, with no dependency beyond `std`.
//!
//! A profile answers three questions for one program: which subcommands are
//! transparent program proxies, which execute a payload, and which touch state
//! the classifier cannot model. Matching is by path, never by name alone, so a
//! copied binary cannot borrow the profile of an installed one (spec 138 §3.2).
//!
//! The lexical normalizer is intentionally local: this module may depend only
//! on `std`, while the shell and policy normalizers live in modules that
//! already import the profile table.

use std::ffi::OsStr;
use std::fs;
use std::path::{Component, Path, PathBuf};

/// How one builtin subcommand behaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WrapperKind {
    /// Strip the wrapper and the subcommand; the subcommand is the effective
    /// program.
    Passthrough,
    /// The payload is a command: never auto-allowed, never persistently
    /// grantable, and still subject to the hardline and path checks.
    ExecVehicle,
    /// Executes or transforms, but cannot be statically restored: `Confirm`
    /// every time, never auto-suggested.
    Opaque,
}

/// One built-in wrapper program.
#[derive(Debug, Clone, Copy)]
pub struct WrapperProfile {
    /// The basename, used for diagnostics and rule validation.
    pub program: &'static str,
    /// The upstream version the table was generated from.
    /// A diagnostic annotation, pinned by the drift test rather than read at
    /// runtime.
    pub version: &'static str,
    /// Allowed call paths before resolving the final symlink.
    pub bin_paths: &'static [&'static str],
    /// Prefixes the real path must fall under.
    pub real_prefixes: &'static [&'static str],
    /// Subcommands that are not program proxies.
    pub builtins: &'static [(&'static str, WrapperKind)],
}

/// The reference `rtk 1.1.0` profile (spec 138 §3.4).
pub const RTK_PROFILE: WrapperProfile = WrapperProfile {
    program: "rtk",
    version: "1.1.0",
    bin_paths: &[
        "/opt/homebrew/bin/rtk",
        "/usr/local/bin/rtk",
        "~/.cargo/bin/rtk",
    ],
    real_prefixes: &[
        "/opt/homebrew/Cellar/rtk/",
        "/usr/local/Cellar/rtk/",
        "~/.cargo/bin/",
    ],
    builtins: &[
        ("run", WrapperKind::ExecVehicle),
        ("bypass", WrapperKind::ExecVehicle),
        ("proxy", WrapperKind::ExecVehicle),
        ("err", WrapperKind::ExecVehicle),
        ("test", WrapperKind::ExecVehicle),
        ("summary", WrapperKind::ExecVehicle),
        ("read", WrapperKind::Opaque),
        ("smart", WrapperKind::Opaque),
        ("json", WrapperKind::Opaque),
        ("deps", WrapperKind::Opaque),
        ("env", WrapperKind::Opaque),
        ("log", WrapperKind::Opaque),
        ("diff", WrapperKind::Opaque),
        ("gain", WrapperKind::Opaque),
        ("discover", WrapperKind::Opaque),
        ("session", WrapperKind::Opaque),
        ("config", WrapperKind::Opaque),
        ("init", WrapperKind::Opaque),
        ("trust", WrapperKind::Opaque),
        ("untrust", WrapperKind::Opaque),
        ("verify", WrapperKind::Opaque),
        ("pipeline", WrapperKind::Opaque),
        ("methods", WrapperKind::Opaque),
        ("plugins", WrapperKind::Opaque),
        ("tasks", WrapperKind::Opaque),
        ("cc-economics", WrapperKind::Opaque),
        ("hook-audit", WrapperKind::Opaque),
        ("rewrite", WrapperKind::Opaque),
        ("hook", WrapperKind::Opaque),
        ("telemetry", WrapperKind::Opaque),
        ("llm-proxy", WrapperKind::Opaque),
        ("learn", WrapperKind::Opaque),
        ("recall", WrapperKind::Opaque),
        ("pipe", WrapperKind::Opaque),
    ],
};

/// Every profile this version knows.
pub const BUILTIN_PROFILES: &[WrapperProfile] = &[RTK_PROFILE];

/// The profile whose program basename is `program`, if any.
#[must_use]
pub fn profile_for_basename(program: &str) -> Option<&'static WrapperProfile> {
    BUILTIN_PROFILES
        .iter()
        .find(|profile| profile.program == program)
}

/// The final path component of a program token, or the token itself.
#[must_use]
pub fn basename(program: &str) -> &str {
    Path::new(program)
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or(program)
}

impl WrapperProfile {
    /// The kind of one builtin subcommand, or `None` when it is unlisted.
    #[must_use]
    pub fn builtin_kind(&self, subcommand: &str) -> Option<WrapperKind> {
        self.builtins
            .iter()
            .find(|(name, _)| *name == subcommand)
            .map(|(_, kind)| *kind)
    }

    /// Whether `candidate` is one of this profile's installation paths.
    ///
    /// Both checks must pass: the lexical path equals a `bin_paths` entry, and
    /// the real path starts with a `real_prefixes` entry. The final symlink is
    /// not followed for the lexical comparison, so `/opt/homebrew/bin/rtk`
    /// matches while `/opt/homebrew/Cellar/rtk/1.1.0/bin/rtk` does not.
    #[must_use]
    pub fn path_matches(&self, candidate: &Path, home: Option<&Path>) -> bool {
        let Some(candidate) = normalize_absolute_lexical(candidate) else {
            return false;
        };
        let lexical_match = self.bin_paths.iter().any(|bin| {
            expand_home(bin, home)
                .and_then(|path| normalize_absolute_lexical(&path))
                .is_some_and(|path| path == candidate)
        });
        if !lexical_match {
            return false;
        }
        let Ok(real) = fs::canonicalize(&candidate) else {
            return false;
        };
        self.real_prefixes
            .iter()
            .any(|prefix| expand_home(prefix, home).is_some_and(|path| real.starts_with(path)))
    }
}

/// Strips leading `NAME=value` assignment words.
#[must_use]
pub fn strip_assignment_prefix(words: &[String]) -> &[String] {
    let first_command = words
        .iter()
        .position(|word| !is_assignment(word))
        .unwrap_or(words.len());
    &words[first_command..]
}

/// Resolves `program` the way the child process would.
///
/// A program containing `/` is resolved against `cwd` (when relative). A bare
/// name is searched on `path_var`. The result must be a regular file with at
/// least one execute bit.
#[must_use]
pub fn resolve_executable(program: &str, path_var: Option<&OsStr>, cwd: &Path) -> Option<PathBuf> {
    if program.contains('/') {
        let candidate = Path::new(program);
        let candidate = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            cwd.join(candidate)
        };
        let candidate = normalize_absolute_lexical(&candidate)?;
        return is_executable_file(&candidate).then_some(candidate);
    }
    let path_var = path_var?;
    for directory in std::env::split_paths(path_var) {
        let Some(candidate) = normalize_absolute_lexical(&directory.join(program)) else {
            continue;
        };
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// Normalizes an absolute or relative path lexically: `.` and `..` are folded
/// and the result is absolute against the current directory when needed. No
/// symlink is followed.
///
/// This intentionally differs from `tools::shell::normalize_lexical`, which
/// preserves a leading `..` and does not absolutize; profile matching needs an
/// absolute candidate before it can compare against the installed paths.
#[must_use]
fn normalize_absolute_lexical(path: &Path) -> Option<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let mut parts: Vec<Component<'_>> = Vec::new();
    for component in absolute.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => parts.push(component),
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(parts.last(), Some(Component::Normal(_))) {
                    parts.pop();
                }
            }
            Component::Normal(name) => parts.push(Component::Normal(name)),
        }
    }
    let mut normalized = PathBuf::new();
    for part in parts {
        normalized.push(part.as_os_str());
    }
    Some(normalized)
}

/// Whether `word` is a `NAME=value` assignment. The prefix rule is shared with
/// the shell classifier (spec 52.13 §3.3 R3).
#[must_use]
pub fn is_assignment(word: &str) -> bool {
    let Some((name, _value)) = word.split_once('=') else {
        return false;
    };
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|first| first == '_' || first.is_ascii_alphabetic())
        && chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
}

/// Expands a leading `~/` with `home`; other paths are literal.
fn expand_home(path: &str, home: Option<&Path>) -> Option<PathBuf> {
    let Some(stripped) = path.strip_prefix("~/") else {
        return Some(PathBuf::from(path));
    };
    Some(home?.join(stripped))
}

/// Whether `path` is a regular file with any execute bit.
pub(crate) fn is_executable_file(path: &Path) -> bool {
    let Ok(metadata) = fs::metadata(path) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}
