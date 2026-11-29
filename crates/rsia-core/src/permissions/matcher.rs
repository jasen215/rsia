//! Literal rule matching and ranking (spec 45.2 §3.3).
//!
//! Matching is never a regex. Both the rule path and the target are canonical
//! before matching: the path guard canonicalizes every target (resolving each
//! symlink) and rule creation canonicalizes the rule path once. Neither side is
//! re-canonicalized here: a symlink retargeted after creation must not widen a
//! rule, and a not-yet-existing write target has no canonical form at all, so
//! canonicalizing it would silently drop a `Deny` rule.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rsia_extension::ToolId;
use rsia_protocol::Timestamp;

use super::types::{
    CanonicalTarget, PathAccess, PermissionEffect, PermissionMatcher, PermissionRule,
};

/// The invocation a matcher is tested against.
#[derive(Debug, Clone, Copy)]
pub struct MatchSubject<'a> {
    pub tool_id: &'a ToolId,
    /// The expanded argv for a shell call.
    pub argv: Option<&'a [String]>,
    /// Every path target the call touches.
    pub targets: &'a [CanonicalTarget],
}

impl PermissionMatcher {
    /// Whether this literal matcher covers `subject`.
    #[must_use]
    pub fn matches(&self, subject: &MatchSubject<'_>) -> bool {
        match self {
            Self::Tool { tool_id } => subject.tool_id == tool_id,
            Self::CommandPrefix { argv } => subject.argv.is_some_and(|actual| {
                actual.len() >= argv.len()
                    && argv
                        .iter()
                        .zip(actual.iter())
                        .all(|(expected, token)| expected == token)
            }),
            Self::Path { path, access } => subject
                .targets
                .iter()
                .any(|target| path_covers(path, *access, &target.path, target.access)),
        }
    }

    /// The ranking dimensions a rule contributes (spec 45.2 §3.3).
    ///
    /// The first element makes a path or command rule outrank every tool rule;
    /// the second is the path component or command token count.
    #[must_use]
    pub fn specificity(&self) -> (u8, usize) {
        match self {
            Self::Tool { .. } => (0, 0),
            Self::CommandPrefix { argv } => (1, argv.len()),
            Self::Path { path, .. } => (1, path.components().count()),
        }
    }
}

/// Whether a canonical `rule` prefix covers the canonical `target` at the
/// requested access.
///
/// `Write` implies `Read`; `Read` never authorizes a write. The target is used
/// verbatim: the caller already canonicalized it (spec 45.2 §3.3), and
/// canonicalizing a not-yet-existing write target fails, which would let a
/// `Deny` rule be bypassed by a broader `Rw` parent rule.
fn path_covers(rule: &Path, rule_access: PathAccess, target: &Path, access: PathAccess) -> bool {
    if rule_access == PathAccess::Read && access == PathAccess::Write {
        return false;
    }
    target.starts_with(rule)
}

/// The wall clock in Unix milliseconds.
///
/// Expiry is an absolute timestamp in rule data, so it is compared against the
/// clock the daemon and the audit trail also use.
#[must_use]
pub fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX)
        })
}

/// Whether `rule` has expired at `now_millis` (spec 45.2 §3.1).
///
/// An expired rule matches nothing and grants no root: it is inert until it is
/// listed or revoked, and the listing marks it inactive.
#[must_use]
pub fn is_expired_at(rule: &PermissionRule, now_millis: i64) -> bool {
    rule.expires_at
        .is_some_and(|expires| expires.as_millis() <= now_millis)
}

/// Whether `rule` has expired at the current wall clock.
#[must_use]
pub fn is_expired(rule: &PermissionRule) -> bool {
    is_expired_at(rule, now_millis())
}

/// Why one matching rule ranks above another, in ascending order of strength.
///
/// The tuple is `(specificity.0, specificity.1, created_at, effect)`, where
/// `Ask` outranks `Allow` on an otherwise equal tie. `Deny` is handled
/// separately: any matching deny wins outright.
fn rank_key(rule: &PermissionRule) -> (u8, usize, Timestamp, u8) {
    let (class, count) = rule.matcher.specificity();
    let effect = match rule.effect {
        PermissionEffect::Ask => 2,
        PermissionEffect::Allow | PermissionEffect::Deny => 1,
    };
    (class, count, rule.created_at, effect)
}

/// The winning matching rule, if any (spec 45.2 §3.3).
///
/// 1. Any matching `Deny` wins; the greatest id breaks ties deterministically.
/// 2. Otherwise the greatest `(specificity, created_at)` wins.
/// 3. On an equal specificity and timestamp, `Ask` beats `Allow`.
///
/// Scope never participates: it decides storage and revocation, not priority.
#[must_use]
pub fn best_match<'a>(
    rules: &'a [PermissionRule],
    subject: &MatchSubject<'_>,
) -> Option<&'a PermissionRule> {
    best_match_iter(rules.iter(), subject)
}

/// [`best_match`] over any iterator of borrowed rules, so the resolver can
/// merge the user and project lists without copying them.
#[must_use]
pub fn best_match_iter<'a, I>(rules: I, subject: &MatchSubject<'_>) -> Option<&'a PermissionRule>
where
    I: IntoIterator<Item = &'a PermissionRule>,
{
    let matching: Vec<&PermissionRule> = rules
        .into_iter()
        .filter(|rule| !is_expired(rule))
        .filter(|rule| rule.matcher.matches(subject))
        .collect();

    if let Some(deny) = matching
        .iter()
        .copied()
        .filter(|rule| rule.effect == PermissionEffect::Deny)
        .max_by_key(|rule| rule.id)
    {
        return Some(deny);
    }

    matching
        .into_iter()
        .filter(|rule| rule.effect != PermissionEffect::Deny)
        .max_by_key(|rule| rank_key(rule))
}
