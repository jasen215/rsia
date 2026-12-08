//! The permission rule layer (spec 45.2).
//!
//! This module is pure: it names the rule model, matches and ranks rules, and
//! resolves one call's facts into a decision. Rule-file I/O lives in storage
//! and the gate wiring lives in `tools::policy`; neither is part of this
//! module.

use std::path::Path;

pub mod matcher;
pub mod resolve;
pub mod roots;
pub mod suggest;
pub mod types;
pub mod validate;

pub use matcher::{MatchSubject, best_match, best_match_iter, is_expired, is_expired_at};
pub use resolve::{ApprovalAsk, PermissionDecision, evaluate};
pub use roots::{
    EffectiveRoots, external_roots, internal_workspace_id, is_internal_workspace_root,
    session_grant_roots,
};
pub use suggest::{
    SuggestInput, payload_runner, payload_takes_argument, prefix_ends_with_payload_runner,
    render_matcher, suggest_command, suggest_command_from, suggest_command_prefix, suggest_path,
    suggest_tool, suggestion_summary,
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
