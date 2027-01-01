//! The permission rule layer (spec 45.2).
//!
//! This module is pure: it names the rule model, matches and ranks rules, and
//! resolves one call's facts into a decision. Rule-file I/O lives in storage
//! and the gate wiring lives in `tools::policy`; neither is part of this
//! module.

use std::path::{Component, Path};

pub mod matcher;
pub mod resolve;
pub mod roots;
pub mod session_memory;
pub mod suggest;
pub mod types;
pub mod validate;

pub use matcher::{MatchSubject, best_match, best_match_iter, is_expired, is_expired_at};
pub use resolve::{ApprovalAsk, PermissionDecision, evaluate};
pub use roots::{
    EffectiveRoots, external_roots, internal_workspace_id, is_internal_workspace_root,
    session_grant_roots,
};
pub use session_memory::{
    GitNetworkSubcommand, SessionMemoryEntry, SessionMemoryKey, ShellExactSessionKey,
    ShellExactTarget, ShellGitSessionKey,
};
pub use suggest::{
    SuggestInput, payload_runner, payload_takes_argument, prefix_ends_with_payload_runner,
    render_matcher, suggest_command, suggest_command_from, suggest_command_prefix,
    suggest_known_cli, suggest_path, suggest_tool, suggestion_summary,
};

/// Home-relative paths that hold credentials.
///
/// No permission rule, stale rule, or loaded rule may cover one of these
/// paths; the sandbox denies each of them even when a read root (such as the
/// `.cargo` toolchain root) also covers it.
///
/// A directory entry covers its whole subtree, which is the right shape only
/// when the tree has no use independent of its credential: `~/.gnupg` holds
/// keys under random keygrips, and `~/.docker`'s and `~/.kube`'s config,
/// tokens, and TLS material are all credential material or useless without
/// it. `~/.config/gh` and `~/.terraform.d` hold config that is usable on its
/// own, so those stay file-level.
///
/// Every entry is joined to the user's home; a row absent there contributes
/// nothing. On Windows `.gnupg`, `.config/*` and `.terraform.d` live under
/// `%APPDATA%` instead, so those rows do not match there (spec 233 §8 item 7).
pub const CREDENTIAL_PATHS: &[&str] = &[
    ".ssh",
    ".aws",
    ".config/gcloud",
    ".netrc",
    ".git-credentials",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    ".gnupg",
    ".docker",
    ".kube",
    ".config/gh/hosts.yml",
    ".npmrc",
    ".pypirc",
    ".config/git/credentials",
    ".terraform.d/credentials.tfrc.json",
];

/// Data-root subdirectories denied in every mode. `run` is always listed, so
/// the daemon socket directory is masked even when it is empty.
pub const DATA_DENY_DIRS: &[&str] = &[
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
];

/// Data-root files denied in every mode.
pub const DATA_DENY_FILES: &[&str] = &["db", "lock"];

/// Whether `canonical` is a protected path inside `data_root`.
///
/// Pure path predicate with no filesystem I/O. Callers pass canonical paths.
/// Covers root-anchored `DATA_DENY_DIRS` subtrees and exact `DATA_DENY_FILES`
/// entries, root `config.toml` / `permissions.toml`, and registry-owned `PERMISSIONS.toml`
/// plus `generations/` subtrees inside valid internal workspaces.
#[must_use]
pub(crate) fn is_protected_data_path(canonical: &Path, data_root: &Path) -> bool {
    let Ok(relative) = canonical.strip_prefix(data_root) else {
        return false;
    };
    if relative.components().next().is_some_and(|component| {
        matches!(
            component,
            Component::Normal(part) if DATA_DENY_DIRS.iter().any(|dir| part == *dir)
        )
    }) {
        return true;
    }
    if DATA_DENY_FILES
        .iter()
        .any(|file| relative == Path::new(file))
    {
        return true;
    }
    if relative == Path::new("config.toml") || relative == Path::new("permissions.toml") {
        return true;
    }
    let mut components = relative.components();
    if let (
        Some(Component::Normal(first)),
        Some(Component::Normal(id)),
        Some(Component::Normal(third)),
    ) = (components.next(), components.next(), components.next())
        && first == "workspaces"
    {
        let ws_root = data_root.join("workspaces").join(id);
        if is_internal_workspace_root(&ws_root, data_root)
            && (third == "PERMISSIONS.toml" || third == "generations")
        {
            return true;
        }
    }
    false
}

/// Whether `target` is inside a credential path or covers one.
///
/// The comparison is lexical. Callers pass the most resolved form they have:
/// the rule caller canonicalizes both, and a stale absolute target is compared
/// as written.
#[must_use]
pub fn covers_credential_path(target: &Path, home: &Path) -> bool {
    CREDENTIAL_PATHS.iter().any(|relative| {
        let credential = home.join(relative);
        target.starts_with(&credential) || credential.starts_with(target)
    })
}

pub use types::*;
pub use validate::{
    RuleEnvironment, RuleValidationError, loaded_credential_rejection, loaded_rule_rejection,
    statically_forbidden, validate_loaded_rule, validate_rule,
};

/// The seam identifier a tool matcher names.
///
/// Re-exported so a layer that may not depend on `rsia-extension` (the storage
/// rule files) can still construct and read `PermissionMatcher::Tool`.
pub use rsia_extension::ToolId;
