//! Security policy contract implementation: canonical form (315.1),
//! compiler and pure evaluator (315.2).

pub mod compile;
pub mod evaluate;
pub mod grant;
pub mod publish;
pub mod request;
pub mod surface;

pub use compile::{CompileError, CompileInputs, CompiledPolicy, compile};
pub use evaluate::{EvaluationInput, RuleDecision, RuleDenyOrigin, evaluate, permit_valid};
pub use grant::grant_covers;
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

use rsia_protocol::Timestamp;
use rsia_protocol::WorkspaceRootView;
use rsia_protocol::security::{
    Action, EffectiveSecurityPolicy, EvaluatorVersion, ExecutionSurfaceId, GrantConstraints,
    GrantId, GrantScope, PolicyDigest, Principal, ResourceSelector, SecuritySubject,
};
use serde::{Deserialize, Serialize};

use crate::context::canonical::CanonicalEncoder;
use crate::context::canonical_json;
use crate::tools::shell::types::DEFAULT_MAX_COMMAND_BYTES;

/// Current compiled-policy evaluator version (315.1 §3.1, 315.2 §3.2).
pub const EVALUATOR_VERSION: EvaluatorVersion = EvaluatorVersion(1);

/// Domain prefix of the policy digest.
pub const POLICY_DIGEST_PREFIX: &str = "rsia.policy/v1";
/// Byte cap of one path or `cwd` field.
pub const MAX_POLICY_PATH_BYTES: usize = 4096;
/// Byte cap of the canonical policy JSON.
pub const MAX_CANONICAL_POLICY_BYTES: usize = 1024 * 1024;

pub const MAX_ACTIONS: usize = 8;
pub const MAX_WORKSPACE_ROOTS: usize = 64;
pub const MAX_DENIED_PATHS: usize = 1024;
pub const MAX_GRANTS: usize = 4096;

/// The only input `policy_digest` is computed over (v1 closed field set).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalPolicyInput {
    pub evaluator_version: EvaluatorVersion,
    pub policy: EffectiveSecurityPolicy,
    pub grants: Vec<CanonicalGrant>,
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

/// Wire-level path normalization for the canonical form: always `/`, never the
/// OS-native separator of `tools::shell::normalize_lexical`, so digests match
/// across platforms.
pub(crate) fn normalize_path(raw: &str) -> Result<String, PolicyCanonicalError> {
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
