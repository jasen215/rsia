//! Security policy contract implementation: canonical form (315.1),
//! compiler and pure evaluator (315.2), the in-memory grant ledger and the
//! one-shot permit store (316.1).

pub mod compile;
pub mod evaluate;
pub mod grant;
pub mod integrity;
pub mod ledger;
pub mod permit;
pub mod publish;
pub mod request;
pub mod surface;

pub use compile::{CompileError, CompileInputs, CompiledPolicy, compile};
pub use evaluate::{EvaluationInput, RuleDecision, RuleDenyOrigin, evaluate, permit_valid};
pub use grant::grant_covers;
pub use integrity::{
    AnchorComparison, AnchorFile, AnchorRead, AnchorRecord, IntegrityInputs, PathIdentity,
    PlacementError, SOURCE_CONFIRM, VerifiedInput, anchor_file_for_path, anchor_path,
    compare_anchor, optional_rule_files, read_anchor, record_path, revalidate, verify_optional,
    verify_placement, walked_record_path,
};
pub use ledger::{
    GrantFilter, GrantLedger, GrantRejected, LedgerCommit, LedgerError, RevocationTombstone,
    RevokeOutcome, SESSION_GRANT_LIMIT,
};
pub use permit::{Consumed, PermitError, PermitStore};
pub use publish::{
    CommitGrantsError, PolicyPublication, PolicyPublish, PolicyPublishError, PublishedSnapshot,
    SecurityPublication, SnapshotError, canonical_grant,
};
pub use request::{REQUEST_SCHEMA_VERSION_V1, RequestDigestError, request_digest};
pub use surface::{
    NOT_INTEGRATED_V1_REASON, RegistryIntegrityError, v1_registration, v1_surface_reports,
    validate_v1_registry,
};

use std::borrow::Cow;

use rsia_protocol::BlobRef;
use rsia_protocol::Timestamp;
use rsia_protocol::WorkspaceRootView;
use rsia_protocol::security::{
    Action, EffectiveSecurityPolicy, EvaluatorVersion, ExecutionSurfaceId, GrantConstraints,
    GrantId, GrantScope, PolicyDigest, Principal, ResourceSelector, SecuritySubject,
};
use serde::{Deserialize, Serialize};

use crate::context::canonical::CanonicalEncoder;
use crate::context::canonical_json;
use crate::permissions::types::{
    PathAccess as RulePathAccess, PermissionEffect, PermissionMatcher, PermissionRule,
    PermissionScope, PermissionSnapshot,
};
use crate::tools::shell::types::DEFAULT_MAX_COMMAND_BYTES;

/// Current compiled-policy evaluator version (315.1 §3.1, 315.2 §3.2).
///
/// 2 since the L2 rule set entered `policy_digest` through
/// [`CanonicalPolicyInput::rule_set_digest`]; a canonical field-set change is
/// an evaluator version change (315.1 §3.1).
pub const EVALUATOR_VERSION: EvaluatorVersion = EvaluatorVersion(2);

/// Domain prefix of the policy digest.
pub const POLICY_DIGEST_PREFIX: &str = "rsia.policy/v1";
/// Domain prefix of the L2 rule-set digest (315.1 §3.5).
pub const RULE_SET_DIGEST_PREFIX: &str = "rsia.policy.rules/v1";
/// Byte cap of one path or `cwd` field.
pub const MAX_POLICY_PATH_BYTES: usize = 4096;
/// Byte cap of the canonical policy JSON.
pub const MAX_CANONICAL_POLICY_BYTES: usize = 1024 * 1024;
/// Byte cap of the canonical rule-set JSON.
pub const MAX_CANONICAL_RULES_BYTES: usize = 1024 * 1024;

pub const MAX_ACTIONS: usize = 8;
pub const MAX_WORKSPACE_ROOTS: usize = 64;
pub const MAX_DENIED_PATHS: usize = 1024;
pub const MAX_GRANTS: usize = 4096;
pub const MAX_RULES: usize = 4096;

/// The only input `policy_digest` is computed over (v1 closed field set).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalPolicyInput {
    pub evaluator_version: EvaluatorVersion,
    pub policy: EffectiveSecurityPolicy,
    pub grants: Vec<CanonicalGrant>,
    /// Digest of the L2 rule set that produced this policy's `rule_decisions`
    /// (315.1 §3.5). A rule change therefore changes `policy_digest` and
    /// advances `policy_epoch`, so equal digests mean equal decisions.
    pub rule_set_digest: BlobRef,
}

/// One Active `GrantScope::Session` grant as it enters the digest. Audit
/// fields and `subject` never enter the digest; `GrantScope::Turn` grants
/// never enter the digest. A new 316.1 `CapabilityGrant` field must land here
/// in the same change and bump `evaluator_version`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalGrant {
    pub id: GrantId,
    pub authorizer: Principal,
    pub action: Action,
    pub resource: ResourceSelector,
    pub execution_surface: ExecutionSurfaceId,
    pub constraints: GrantConstraints,
    pub scope: GrantScope,
    pub expires_at: Option<Timestamp>,
}

/// Why canonical encoding refused the input (fail closed, never truncate).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyCanonicalError {
    /// A path field is relative; callers must pass absolute paths (rule 3).
    PathNotAbsolute,
    /// A count or byte cap in rule 5 was exceeded.
    LimitExceeded { field: &'static str, limit: usize },
    /// A value could not be encoded as UTF-8 JSON.
    Unencodable,
}

/// One L2 permission rule as it enters `rule_set_digest` (315.1 §3.5).
///
/// Audit-only fields (`created_at`, `created_by`, `source_session`) are
/// excluded, matching [`CanonicalGrant`]; `id` is kept so an audit trail that
/// names `rule_id` can be resolved against the digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum CanonicalRule {
    #[serde(rename = "v1")]
    V1 {
        id: String,
        effect: CanonicalRuleEffect,
        scope: CanonicalRuleScope,
        matcher: CanonicalRuleMatcher,
        expires_at: Option<Timestamp>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum CanonicalRuleEffect {
    Allow,
    Ask,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum CanonicalRuleScope {
    Project,
    User,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum CanonicalRuleAccess {
    Read,
    Write,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum CanonicalRuleMatcher {
    Tool {
        tool_id: String,
    },
    CommandPrefix {
        argv: Vec<String>,
    },
    Path {
        path: String,
        access: CanonicalRuleAccess,
    },
}

/// The single entry point that computes `policy_digest`.
pub fn policy_digest(input: &CanonicalPolicyInput) -> Result<PolicyDigest, PolicyCanonicalError> {
    let mut normalized = input.clone();
    for root in &mut normalized.policy.resources.workspace_roots {
        root.path = normalize_path(&root.path)?;
    }
    for path in &mut normalized.policy.resources.denied_paths {
        *path = normalize_path(path)?;
    }
    for grant in &mut normalized.grants {
        if let ResourceSelector::Path { path, .. } = &mut grant.resource {
            *path = normalize_path(path)?;
        }
        grant.constraints.cwd = normalize_path(&grant.constraints.cwd)?;
    }
    let policy = &normalized.policy;
    if policy.actions.len() > MAX_ACTIONS {
        return Err(limit_exceeded("actions", MAX_ACTIONS));
    }
    if policy.resources.workspace_roots.len() > MAX_WORKSPACE_ROOTS {
        return Err(limit_exceeded("workspace_roots", MAX_WORKSPACE_ROOTS));
    }
    if policy.resources.denied_paths.len() > MAX_DENIED_PATHS {
        return Err(limit_exceeded("denied_paths", MAX_DENIED_PATHS));
    }
    if normalized.grants.len() > MAX_GRANTS {
        return Err(limit_exceeded("grants", MAX_GRANTS));
    }
    if policy
        .resources
        .workspace_roots
        .iter()
        .any(|root| exceeds_path(&root.path))
        || policy
            .resources
            .denied_paths
            .iter()
            .any(|path| exceeds_path(path))
        || normalized.grants.iter().any(grant_exceeds_path)
    {
        return Err(limit_exceeded("path", MAX_POLICY_PATH_BYTES));
    }
    for grant in &normalized.grants {
        if let ResourceSelector::Command { argv } = &grant.resource
            && argv.iter().map(String::len).sum::<usize>() > DEFAULT_MAX_COMMAND_BYTES
        {
            return Err(limit_exceeded("command_argv", DEFAULT_MAX_COMMAND_BYTES));
        }
    }
    normalized.policy.actions.sort();
    sort_workspace_roots(&mut normalized.policy.resources.workspace_roots);
    normalized.policy.resources.denied_paths.sort();
    normalized.grants.sort_by_key(|left| left.id);
    let value = serde_json::to_value(&normalized).map_err(|_| PolicyCanonicalError::Unencodable)?;
    let json = canonical_json(&value);
    if json.len() > MAX_CANONICAL_POLICY_BYTES {
        return Err(limit_exceeded("canonical_json", MAX_CANONICAL_POLICY_BYTES));
    }
    let mut encoder = CanonicalEncoder::new();
    encoder.bytes(json.as_bytes());
    Ok(encoder.finish(POLICY_DIGEST_PREFIX))
}

/// The canonical digest of the L2 rule set (315.1 §3.5).
///
/// Covers every rule that can reach `EvaluationInput.rule_decisions` — the
/// user and project rule lists — and nothing else: load diagnostics
/// (`errors`/`warnings`) and the reload `generation` are not rule content, and
/// an unreadable file already shows up as its absent rules. Rules are ordered
/// by their canonical encoding before hashing, so input order is irrelevant
/// and the digest is a pure function of rule content.
///
/// # Errors
///
/// - [`PolicyCanonicalError::PathNotAbsolute`] when a path rule is relative;
/// - [`PolicyCanonicalError::LimitExceeded`] when a count or byte cap is hit;
/// - [`PolicyCanonicalError::Unencodable`] when a path is not UTF-8.
pub fn rule_set_digest(rules: &PermissionSnapshot) -> Result<BlobRef, PolicyCanonicalError> {
    let total = rules.user.len() + rules.project.len();
    if total > MAX_RULES {
        return Err(limit_exceeded("rules", MAX_RULES));
    }
    let mut values = Vec::with_capacity(total);
    for rule in rules.user.iter().chain(rules.project.iter()) {
        let value = serde_json::to_value(canonical_rule(rule)?)
            .map_err(|_| PolicyCanonicalError::Unencodable)?;
        values.push(value);
    }
    values.sort_by_cached_key(canonical_json);
    let json = canonical_json(&serde_json::Value::Array(values));
    if json.len() > MAX_CANONICAL_RULES_BYTES {
        return Err(limit_exceeded("canonical_rules", MAX_CANONICAL_RULES_BYTES));
    }
    let mut encoder = CanonicalEncoder::new();
    encoder.bytes(json.as_bytes());
    Ok(encoder.finish(RULE_SET_DIGEST_PREFIX))
}

/// Project one persistent rule into its digest form (315.1 §3.5).
fn canonical_rule(rule: &PermissionRule) -> Result<CanonicalRule, PolicyCanonicalError> {
    let matcher = match &rule.matcher {
        PermissionMatcher::Tool { tool_id } => CanonicalRuleMatcher::Tool {
            tool_id: tool_id.as_str().to_owned(),
        },
        PermissionMatcher::CommandPrefix { argv } => {
            if argv.iter().map(String::len).sum::<usize>() > DEFAULT_MAX_COMMAND_BYTES {
                return Err(limit_exceeded("command_argv", DEFAULT_MAX_COMMAND_BYTES));
            }
            CanonicalRuleMatcher::CommandPrefix { argv: argv.clone() }
        }
        PermissionMatcher::Path { path, access } => {
            let raw = path.to_str().ok_or(PolicyCanonicalError::Unencodable)?;
            CanonicalRuleMatcher::Path {
                path: normalize_path(raw)?,
                access: match access {
                    RulePathAccess::Read => CanonicalRuleAccess::Read,
                    RulePathAccess::Write => CanonicalRuleAccess::Write,
                },
            }
        }
    };
    Ok(CanonicalRule::V1 {
        id: rule.id.to_string(),
        effect: match rule.effect {
            PermissionEffect::Allow => CanonicalRuleEffect::Allow,
            PermissionEffect::Ask => CanonicalRuleEffect::Ask,
            PermissionEffect::Deny => CanonicalRuleEffect::Deny,
        },
        scope: match rule.scope {
            PermissionScope::Project => CanonicalRuleScope::Project,
            PermissionScope::User => CanonicalRuleScope::User,
        },
        matcher,
        expires_at: rule.expires_at,
    })
}

fn exceeds_path(path: &str) -> bool {
    path.len() > MAX_POLICY_PATH_BYTES
}

fn grant_exceeds_path(grant: &CanonicalGrant) -> bool {
    exceeds_path(&grant.constraints.cwd)
        || matches!(&grant.resource, ResourceSelector::Path { path, .. } if exceeds_path(path))
}

const fn limit_exceeded(field: &'static str, limit: usize) -> PolicyCanonicalError {
    PolicyCanonicalError::LimitExceeded { field, limit }
}

/// Lexical path normalization for the control plane: always `/`, never the
/// OS-native separator of `tools::shell::normalize_lexical`, so digests and
/// `GrantConstraints.cwd` match across platforms (spec 317.1 §3.2).
///
/// # Errors
///
/// Returns [`PolicyCanonicalError::PathNotAbsolute`] when `raw` is relative.
pub fn normalize_path(raw: &str) -> Result<String, PolicyCanonicalError> {
    let unified = if raw.contains('\\') {
        Cow::Owned(raw.replace('\\', "/"))
    } else {
        Cow::Borrowed(raw)
    };
    if !unified.starts_with('/') {
        return Err(PolicyCanonicalError::PathNotAbsolute);
    }
    let mut segments: Vec<&str> = Vec::new();
    for segment in unified.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    if segments.is_empty() {
        Ok("/".to_owned())
    } else {
        Ok(format!("/{}", segments.join("/")))
    }
}

/// Canonical `workspace_roots` order shared by the digest and the compiler:
/// path, then wire mode, then `primary`.
pub(crate) fn sort_workspace_roots(roots: &mut [WorkspaceRootView]) {
    roots.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then_with(|| left.mode.as_str().cmp(right.mode.as_str()))
            .then_with(|| left.primary.cmp(&right.primary))
    });
}

/// The subject identity shared by snapshot binding and grant coverage:
/// `turn_id` is not part of it.
pub(crate) fn same_subject_identity(left: &SecuritySubject, right: &SecuritySubject) -> bool {
    left.agent_id == right.agent_id && left.session_id == right.session_id
}
