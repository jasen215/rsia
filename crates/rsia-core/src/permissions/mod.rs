//! The permission rule layer (spec 45.2).
//!
//! This module is pure: it names the rule model, matches and ranks rules, and
//! resolves one call's facts into a decision. Rule-file I/O lives in storage
//! and the gate wiring lives in `tools::policy`; neither is part of this
//! module.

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
pub use types::*;
pub use validate::{
    RuleEnvironment, RuleValidationError, loaded_rule_rejection, statically_forbidden,
    validate_loaded_rule, validate_rule,
};

/// The seam identifier a tool matcher names.
///
/// Re-exported so a layer that may not depend on `rsia-extension` (the storage
/// rule files) can still construct and read `PermissionMatcher::Tool`.
pub use rsia_extension::ToolId;
