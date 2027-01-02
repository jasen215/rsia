//! The persistent permission rule wire surface (spec 45.2 §3-4).
//!
//! These views spell the core rule model for the `approval.rules.*` methods and
//! for the approval notifications. The core types deliberately do not
//! implement serde, so the daemon converts into these views explicitly.

use serde::{Deserialize, Serialize};

use crate::methods::common::Field;
use crate::methods::params::Params;
use crate::{ApprovalId, DomainError, ErrorCode, PermissionRuleId, SessionId, Timestamp};

/// Where a persistent rule lives (spec 45.2 §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionScope {
    Project,
    User,
}

/// What a matching rule decides (spec 45.2 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionEffect {
    Allow,
    Ask,
    Deny,
}

/// The access a path rule or an invocation target asks for (spec 45.2 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathAccess {
    Read,
    Write,
}

/// The literal matchers a rule may use, tagged by `type` on the wire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PermissionMatcherView {
    /// Exact tool id, for example `mcp__github__create_issue`.
    Tool { tool_id: String },
    /// The argv prefix after wrapper expansion.
    CommandPrefix { argv: Vec<String> },
    /// A canonical absolute path prefix. `write` implies `read`.
    Path { path: String, access: PathAccess },
}

/// One persistent rule as the wire reports it (spec 45.2 §3.8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionRuleView {
    pub id: PermissionRuleId,
    pub effect: PermissionEffect,
    pub scope: PermissionScope,
    pub matcher: PermissionMatcherView,
    pub created_at: Timestamp,
    /// `a` never sets an expiry; the CLI may.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
    /// False when the rule can no longer authorize anything, for example a
    /// path rule whose directory was deleted.
    pub active: bool,
    /// A secret-free one-line rendering of the matcher, filled by the daemon.
    pub summary: String,
}

/// A rule file that could not be loaded. The file contributes no rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleFileErrorView {
    pub path: String,
    /// `parse` | `schema` | `io` | `validation`.
    pub code: String,
    pub message: String,
}

/// `approval.rules.list`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesListParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<PermissionScope>,
    /// Restrict the listing to one approval root's session grants.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionId>,
}

impl Params for RulesListParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "scope",
            required: false,
        },
        Field {
            name: "session",
            required: false,
        },
    ];
}

/// The result of `approval.rules.list` and `approval.rules.add`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesListResult {
    pub generation: u64,
    pub rules: Vec<PermissionRuleView>,
    pub errors: Vec<RuleFileErrorView>,
    /// Live session grants for the requested root or attached workspace.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub session_grants: Vec<SessionGrantView>,
}

/// Whether a session grant is still usable (spec 316.2 §3.2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionGrantState {
    /// Usable until it expires or is revoked.
    Active,
    /// Revoked by a user or a policy change.
    Revoked,
    /// Past its expiry.
    Expired,
}

/// One live session grant as the wire reports it (spec 142 §3.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionGrantView {
    /// The synthesized id an audit line names.
    pub rule_id: PermissionRuleId,
    /// The approval root the grant is bucketed under.
    pub session_id: SessionId,
    pub matcher: PermissionMatcherView,
    /// A secret-free one-line rendering of the matcher, filled by the daemon.
    pub summary: String,
    pub created_at: Timestamp,
    /// The ledger grant id, when the daemon derives this view from a ledger
    /// grant (spec 316.2 §3.2.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<crate::GrantId>,
    /// Whether the grant is active, revoked or expired.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<SessionGrantState>,
    /// When the grant stops applying, when it has an expiry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
    /// The approval that granted it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_approval_id: Option<ApprovalId>,
    /// Why the grant was revoked, when it was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_reason: Option<String>,
    /// When the grant was revoked, when it was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<Timestamp>,
}

/// `approval.rules.add`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesAddParams {
    pub scope: PermissionScope,
    pub effect: PermissionEffect,
    pub matcher: PermissionMatcherView,
    /// A human note. Accepted for forward compatibility and dropped: no rule
    /// file field stores it, so it never reaches the audit trail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Timestamp>,
}

impl Params for RulesAddParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "scope",
            required: true,
        },
        Field {
            name: "effect",
            required: true,
        },
        Field {
            name: "matcher",
            required: true,
        },
        Field {
            name: "note",
            required: false,
        },
        Field {
            name: "expires_at",
            required: false,
        },
    ];
}

/// `approval.rules.revoke`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesRevokeParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<PermissionRuleId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<PermissionScope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub all: Option<bool>,
    /// Revoke every session grant of this approval root instead of a rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionId>,
    /// Revoke exactly this ledger grant (spec 316.2 §3.2.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<crate::GrantId>,
}

impl Params for RulesRevokeParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "rule_id",
            required: false,
        },
        Field {
            name: "scope",
            required: false,
        },
        Field {
            name: "all",
            required: false,
        },
        Field {
            name: "session",
            required: false,
        },
        Field {
            name: "grant_id",
            required: false,
        },
    ];

    fn validate(&self) -> Result<(), DomainError> {
        // A grant revoke names one grant and nothing else: a second selector
        // would leave the daemon guessing which of the two the caller meant.
        if self.grant_id.is_some() {
            if self.session.is_some()
                || self.rule_id.is_some()
                || self.scope.is_some()
                || self.all.is_some()
            {
                return Err(DomainError::new(
                    ErrorCode::Validation_,
                    "a grant revoke takes only a grant id",
                ));
            }
            return Ok(());
        }
        // A session revoke clears the whole root, so it names no rule and must
        // say `all: true` explicitly rather than relying on an implicit default.
        if self.session.is_some() {
            if self.rule_id.is_some() || self.all != Some(true) {
                return Err(DomainError::new(
                    ErrorCode::Validation_,
                    "a session revoke requires all=true and no rule id",
                ));
            }
            return Ok(());
        }
        // `{ scope }` (with or without `all: false`) means "the newest rule in
        // this scope", which is what `rsia permissions revoke last` sends. A bare
        // `{}` names neither an id nor a scope and stays ambiguous.
        if self.rule_id.is_none() && self.scope.is_none() {
            return Err(DomainError::new(
                ErrorCode::Validation_,
                "a revoke requires a rule id, or a scope with all or last",
            ));
        }
        if self.all == Some(true) && self.scope.is_none() {
            return Err(DomainError::new(
                ErrorCode::Validation_,
                "a revoke of all rules requires a scope",
            ));
        }
        Ok(())
    }
}

/// The result of `approval.rules.revoke`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesRevokeResult {
    pub revoked: u32,
}

/// The result of `approval.baseline.confirm` (spec 325 §3.4.4).
///
/// `files` is how many files the accepted record now holds and `generation` is
/// the generation it carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineConfirmResult {
    /// The number of files in the accepted record.
    pub files: u64,
    /// The generation the accepted record carries.
    pub generation: u64,
}

/// The default look-back window for `approval.rules.suggest` (spec 307 §2.1).
pub const DEFAULT_SUGGEST_DAYS: u32 = 30;
/// The default minimum approval count for a suggestion candidate.
pub const DEFAULT_SUGGEST_MIN_COUNT: u32 = 3;
/// The default candidate limit for `approval.rules.suggest`.
pub const DEFAULT_SUGGEST_LIMIT: u32 = 20;
/// The largest look-back window a caller may request.
pub const MAX_SUGGEST_DAYS: u32 = 90;
/// The largest candidate limit a caller may request.
pub const MAX_SUGGEST_LIMIT: u32 = 50;

/// `approval.rules.suggest`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesSuggestParams {
    /// Look back this many days, within `1..=MAX_SUGGEST_DAYS`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub days: Option<u32>,
    /// Only candidates approved at least this many times, at least `1`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_count: Option<u32>,
    /// Return at most this many candidates, within `0..=MAX_SUGGEST_LIMIT`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

impl RulesSuggestParams {
    /// The effective look-back window.
    #[must_use]
    pub fn days(&self) -> u32 {
        self.days.unwrap_or(DEFAULT_SUGGEST_DAYS)
    }

    /// The effective minimum approval count.
    #[must_use]
    pub fn min_count(&self) -> u32 {
        self.min_count.unwrap_or(DEFAULT_SUGGEST_MIN_COUNT)
    }

    /// The effective candidate limit.
    #[must_use]
    pub fn limit(&self) -> u32 {
        self.limit.unwrap_or(DEFAULT_SUGGEST_LIMIT)
    }
}

impl Params for RulesSuggestParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "days",
            required: false,
        },
        Field {
            name: "min_count",
            required: false,
        },
        Field {
            name: "limit",
            required: false,
        },
    ];

    fn validate(&self) -> Result<(), DomainError> {
        if self.days == Some(0) || self.days.is_some_and(|days| days > MAX_SUGGEST_DAYS) {
            return Err(DomainError::new(
                ErrorCode::Validation_,
                format!("days must be between 1 and {MAX_SUGGEST_DAYS}"),
            ));
        }
        if self.min_count == Some(0) {
            return Err(DomainError::new(
                ErrorCode::Validation_,
                "min_count must be at least 1",
            ));
        }
        if self.limit.is_some_and(|limit| limit > MAX_SUGGEST_LIMIT) {
            return Err(DomainError::new(
                ErrorCode::Validation_,
                format!("limit must be at most {MAX_SUGGEST_LIMIT}"),
            ));
        }
        Ok(())
    }
}

/// One suggested rule candidate and how often it was approved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSuggestionCandidateView {
    /// The matcher the offered rule would carry.
    pub matcher: PermissionMatcherView,
    /// The number of approvals that offered this matcher.
    pub count: u32,
    /// The latest approval event that offered this matcher.
    pub last_seen: Timestamp,
}

/// The result of `approval.rules.suggest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesSuggestResult {
    /// Candidates ranked by count and recency.
    pub candidates: Vec<RuleSuggestionCandidateView>,
}

/// One rule the approval UI can offer to persist (spec 45.2 §3.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalSuggestionView {
    /// The layer the approval would write.
    pub scope: PermissionScope,
    /// The exact matcher the rule will carry.
    pub matcher: PermissionMatcherView,
    /// A secret-free one-line summary for the approver.
    pub summary: String,
}

/// The rule counts `security.status` reports (spec 45.2 §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionsStatusView {
    pub user_rules: u32,
    pub project_rules: u32,
    pub active_rules: u32,
    pub errors: u32,
    pub generation: u64,
    /// Prompts the gate asked for since startup (spec 142 §3.8).
    #[serde(default)]
    pub approval_requests: u64,
    /// Prompts containment suppressed since startup.
    #[serde(default)]
    pub approval_suppressed_contained: u64,
    /// Live session grants across every approval root (spec 142 §3.5).
    #[serde(default)]
    pub session_grants: u32,
    /// Decisions whose verdict carried `shell.risk.wrapper_unverified`.
    #[serde(default)]
    pub wrapper_unverified: u64,
}
