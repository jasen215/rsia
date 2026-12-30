//! The pure rule resolver (spec 45.2 §3.3).
//!
//! `evaluate` is side-effect-free: it reads the frozen facts and the current
//! rule snapshot and returns a decision. The gate maps that decision onto its
//! own error and approval types, and `FallThrough` means "use 45's existing
//! composition" unchanged.

use std::path::{Component, Path, PathBuf};

use rsia_protocol::{ApprovalPolicy, PermissionRuleId, RootMode};

use crate::tools::fs::secret::{
    is_public_ca_bundle, is_sensitive_dir_name, is_sensitive_file_name,
};
use crate::tools::policy::{Access, ApprovalNeed, ApprovalReason, ApprovalSuggestion};

use super::matcher::{MatchSubject, best_match_iter, is_expired};
use super::suggest::suggest_path;
use super::types::{
    BoundaryReason, CanonicalTarget, ClassifiedPath, DenialKind, ExternalDefault, PathAccess,
    PermissionDefaults, PermissionEffect, PermissionFacts, PermissionMatcher, PermissionRule,
    PermissionRuleDenied, PermissionSnapshot, RiskKind, SensitiveNameKind, WorkspaceWriteDefault,
};

/// What the rule layer decided for one call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PermissionDecision {
    /// A rule or the boundary permits the call.
    Allow,
    /// An explicit `Allow` rule decided the call; the audit line names it.
    AllowRule(PermissionRuleId),
    /// A live session grant decided the call; the audit line names it
    /// (spec 142 §3.5).
    AllowSession(PermissionRuleId),
    /// The call needs a human decision.
    Ask(ApprovalAsk),
    /// A rule or the boundary refuses the call.
    Deny(PermissionRuleDenied),
    /// The rule layer has no opinion; use 45's existing composition.
    FallThrough,
}

/// The approval a rule or boundary requires.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalAsk {
    pub reason: ApprovalReason,
    /// The UI may show `a`.
    pub rememberable: bool,
    /// A persistent rule may let this call run.
    pub rule_resolvable: bool,
    /// The UI may show `s`, unless a user-scope `Ask` rule claims the call
    /// (spec 142 §3.5, AC-8b).
    pub session_grantable: bool,
    pub suggestions: Vec<ApprovalSuggestion>,
    /// The matched `Ask` rule, when a rule decided; the audit line names it.
    pub rule_id: Option<PermissionRuleId>,
}

/// Evaluate the fixed order (spec 45.2 §3.3).
///
/// 0. A sensitive name outside every workspace root is refused before any
///    rule: no allow rule, grant, or approval may open it (spec 306 §3.2.2).
/// 1. A matching `Deny` rule wins over everything.
/// 2. A write into a read-only workspace root is refused: the root mode is a
///    hard upper bound no rule can widen.
/// 3. `always_ask` or the `Always` preset asks, unless the call is exempt.
/// 4. An unlockable hook verdict (`force_write`, destructive/operator/network/
///    exec-vehicle shell risk) asks and skips allow rules.
/// 5. A matching session grant decides, unless a user-scope `Ask` matches
///    (spec 142 §3.5).
/// 6. The most specific allow/ask rule decides.
/// 7. The workspace or external boundary decides.
/// 8. Otherwise fall through to 45's composition.
#[must_use]
pub fn evaluate(
    facts: &PermissionFacts<'_>,
    snapshot: &PermissionSnapshot,
    defaults: PermissionDefaults,
) -> PermissionDecision {
    // 0. The doc order above is the contract; the check ignores the access
    //    mode and the escalation flag.
    if let Some(denied) = facts
        .paths
        .iter()
        .filter(|target| !inside_workspace(&target.canonical, facts.workspace_roots))
        .find_map(|target| sensitive_name_denied(&target.canonical))
    {
        return PermissionDecision::Deny(denied);
    }

    let targets: Vec<CanonicalTarget> = facts.paths.iter().map(target_of).collect();
    let subject = MatchSubject {
        tool_id: facts.tool_id,
        argv: facts.command,
        targets: &targets,
    };
    let rules: Vec<&PermissionRule> = snapshot
        .user
        .iter()
        .chain(snapshot.project.iter())
        .collect();

    // 1. Any matching Deny rule wins, independent of specificity and scope.
    let matched = best_match_iter(rules.iter().copied(), &subject);
    if let Some(rule) = matched.filter(|rule| rule.effect == PermissionEffect::Deny) {
        return PermissionDecision::Deny(PermissionRuleDenied {
            rule_id: Some(rule.id),
            message: format!("denied by permission rule {}", rule.id),
            kind: DenialKind::Other,
        });
    }

    // 2. A read-only workspace root is a hard upper bound: no rule may widen
    // it, so this is checked before any allow rule.
    if facts.paths.iter().any(is_read_only_workspace_write) {
        return PermissionDecision::Deny(PermissionRuleDenied {
            rule_id: None,
            message: "the target is inside a read-only workspace root".to_owned(),
            kind: DenialKind::Boundary {
                reason: BoundaryReason::ReadOnlyWorkspaceRoot,
            },
        });
    }

    // 3. `always_ask` and the `Always` preset ask before any allow rule.
    if !facts.always_exempt && (facts.always_ask || facts.approval_policy == ApprovalPolicy::Always)
    {
        return PermissionDecision::Ask(ApprovalAsk {
            reason: hook_reason(
                facts,
                "always_ask",
                "this tool is configured to always ask for approval",
            ),
            rememberable: false,
            rule_resolvable: false,
            session_grantable: false,
            suggestions: Vec::new(),
            rule_id: None,
        });
    }

    // 4. Verdicts no persistent rule may unlock ask and skip allow rules.
    let unlockable_risk = facts.risk_kinds.iter().any(|kind| {
        matches!(
            kind,
            RiskKind::Destructive | RiskKind::Operator | RiskKind::Network | RiskKind::ExecVehicle
        )
    });
    if facts.force_write || unlockable_risk {
        let (code, summary) = if facts.force_write {
            ("force_write", "the tool asks for a forced write")
        } else {
            ("shell_risk", "the shell command carries an unlockable risk")
        };
        return PermissionDecision::Ask(ApprovalAsk {
            reason: hook_reason(facts, code, summary),
            rememberable: false,
            rule_resolvable: false,
            session_grantable: false,
            suggestions: Vec::new(),
            rule_id: None,
        });
    }

    // 5. A session grant is a user action for this session only; a long-lived
    //    user-scope Ask still wins (spec 142 §3.5). Under
    //    `require_all_targets` every target must be covered (spec 305 §3.2.1).
    if let Some(rule_id) = session_grant_decision(facts, &targets, snapshot, &subject, defaults) {
        return PermissionDecision::AllowSession(rule_id);
    }

    // A user-scope `Ask` owns the call, so a session grant could never apply;
    // the approval surface must not offer `s` (spec 142 §3.5, AC-8b).
    let session_grantable = if facts.require_all_targets {
        !targets
            .iter()
            .any(|target| user_ask_matches(snapshot, &single_target_subject(facts, target)))
    } else {
        !user_ask_matches(snapshot, &subject)
    };

    // 6. The most specific matching allow or ask rule.
    if facts.require_all_targets {
        return evaluate_all_targets(
            facts,
            &targets,
            &rules,
            defaults,
            matched,
            session_grantable,
        );
    }
    if let Some(rule) = matched {
        return match rule.effect {
            PermissionEffect::Allow => PermissionDecision::AllowRule(rule.id),
            PermissionEffect::Ask => ask_from_rule(rule, facts, session_grantable),
            // A deny was returned in step 1.
            PermissionEffect::Deny => PermissionDecision::FallThrough,
        };
    }

    // 7. Workspace and external boundaries.
    boundary(facts, &rules, defaults, session_grantable)
}

/// The subject restricted to one target, for per-target matching (spec 305 §3.2.1).
fn single_target_subject<'a>(
    facts: &'a PermissionFacts<'_>,
    target: &'a CanonicalTarget,
) -> MatchSubject<'a> {
    MatchSubject {
        tool_id: facts.tool_id,
        argv: facts.command,
        targets: std::slice::from_ref(target),
    }
}

/// The rule id of the session grant that decides the call, if one does.
///
/// Without `require_all_targets` a grant matching any target decides, as
/// before. Under it every target must match some grant and no target may
/// match a user-scope `Ask`; the most specific covering grant is named.
fn session_grant_decision(
    facts: &PermissionFacts<'_>,
    targets: &[CanonicalTarget],
    snapshot: &PermissionSnapshot,
    subject: &MatchSubject<'_>,
    defaults: PermissionDefaults,
) -> Option<PermissionRuleId> {
    if !facts.require_all_targets {
        let grant = facts
            .session_grants
            .iter()
            .filter(|grant| grant.key.matcher.matches(subject))
            .max_by_key(|grant| grant.key.matcher.specificity())?;
        return (!user_ask_matches(snapshot, subject)).then_some(grant.rule_id);
    }
    let mut best: Option<&crate::permissions::SessionGrant> = None;
    for (target, path) in targets.iter().zip(facts.paths) {
        let single = single_target_subject(facts, target);
        if user_ask_matches(snapshot, &single) {
            return None;
        }
        let grant = facts
            .session_grants
            .iter()
            .filter(|grant| grant.key.matcher.matches(&single))
            .max_by_key(|grant| grant.key.matcher.specificity());
        match grant {
            Some(grant) => {
                if best.is_none_or(|current| {
                    grant.key.matcher.specificity() > current.key.matcher.specificity()
                }) {
                    best = Some(grant);
                }
            }
            // A workspace target or a full-disk read needs no session grant
            // (spec 305 AC-2), so it does not block the session decision.
            None if target_needs_no_grant(facts, path, defaults) => {}
            None => return None,
        }
    }
    best.map(|grant| grant.rule_id)
}

/// Whether a target is already authorized without any session grant.
///
/// A workspace read, a workspace write under the `auto` default, and an
/// external read under the full-disk view need no grant; anything else must
/// be covered by a session grant under `require_all_targets` (spec 305
/// §3.2.1, AC-2).
fn target_needs_no_grant(
    facts: &PermissionFacts<'_>,
    target: &ClassifiedPath,
    defaults: PermissionDefaults,
) -> bool {
    let access = access_of(target);
    match &target.class {
        super::types::PathClass::Workspace {
            mode: RootMode::Rw, ..
        } => access == PathAccess::Read || defaults.workspace_write == WorkspaceWriteDefault::Auto,
        super::types::PathClass::Workspace {
            mode: RootMode::Ro, ..
        } => access == PathAccess::Read,
        super::types::PathClass::External => facts.full_disk_read && access == PathAccess::Read,
    }
}

/// Step 6 under `require_all_targets`: every target must be allowed by a rule
/// (spec 305 §3.2.1).
///
/// A target whose best matching rule is `Ask` keeps the call asking. When every
/// target is covered by `Allow` rules the whole-subject best match names the
/// decision; otherwise the boundary decides for the remaining targets.
fn evaluate_all_targets(
    facts: &PermissionFacts<'_>,
    targets: &[CanonicalTarget],
    rules: &[&PermissionRule],
    defaults: PermissionDefaults,
    matched: Option<&PermissionRule>,
    session_grantable: bool,
) -> PermissionDecision {
    let mut ask: Option<&PermissionRule> = None;
    let mut first_allow: Option<PermissionRuleId> = None;
    let mut all_allow = !targets.is_empty();
    for target in targets {
        let single = single_target_subject(facts, target);
        match best_match_iter(rules.iter().copied(), &single) {
            Some(rule) if rule.effect == PermissionEffect::Ask => {
                ask = Some(rule);
                break;
            }
            Some(rule) if rule.effect == PermissionEffect::Allow => {
                first_allow.get_or_insert(rule.id);
            }
            _ => all_allow = false,
        }
    }
    if let Some(rule) = ask {
        return ask_from_rule(rule, facts, session_grantable);
    }
    if all_allow
        && let Some(rule_id) = matched
            .filter(|rule| rule.effect == PermissionEffect::Allow)
            .map(|rule| rule.id)
            .or(first_allow)
    {
        return PermissionDecision::AllowRule(rule_id);
    }
    boundary(facts, rules, defaults, session_grantable)
}

/// The `Ask` decision a matching `Ask` rule produces.
fn ask_from_rule(
    rule: &PermissionRule,
    facts: &PermissionFacts<'_>,
    session_grantable: bool,
) -> PermissionDecision {
    // The approver still gets the same path suggestion an external
    // ask would: `o` mounts the target for this call and `a` adds
    // the narrower rule that would have allowed it (spec 45.2
    // §3.5, §3.6).
    let suggestions = ask_rule_suggestions(rule, facts);
    let rememberable = facts.hook.meta.rememberable || !suggestions.is_empty();
    let rule_resolvable = facts.hook.meta.rule_resolvable || !suggestions.is_empty();
    PermissionDecision::Ask(ApprovalAsk {
        reason: hook_reason(facts, "permission_rule", "a permission rule asks first"),
        rememberable,
        rule_resolvable,
        session_grantable,
        suggestions,
        rule_id: Some(rule.id),
    })
}

/// Whether a user-scope `Ask` rule matches the subject.
///
/// Only the user scope participates: a project `Ask` is exactly what a session
/// grant is allowed to beat (spec 142 §3.5).
fn user_ask_matches(snapshot: &PermissionSnapshot, subject: &MatchSubject<'_>) -> bool {
    matches!(
        best_match_iter(snapshot.user.iter(), subject),
        Some(rule) if rule.effect == PermissionEffect::Ask
    )
}

fn target_of(path: &ClassifiedPath) -> CanonicalTarget {
    CanonicalTarget {
        path: path.canonical.clone(),
        access: access_of(path),
    }
}

fn access_of(path: &ClassifiedPath) -> PathAccess {
    match path.check.access {
        Access::Read => PathAccess::Read,
        Access::Write => PathAccess::Write,
    }
}

fn is_read_only_workspace_write(path: &ClassifiedPath) -> bool {
    access_of(path) == PathAccess::Write
        && matches!(
            path.class,
            super::types::PathClass::Workspace {
                mode: RootMode::Ro,
                ..
            }
        )
}

/// The hook's reason when it has one, or a synthetic reason for the layer that
/// decided.
fn hook_reason(
    facts: &PermissionFacts<'_>,
    fallback_code: &str,
    fallback_summary: &str,
) -> ApprovalReason {
    match &facts.hook.need {
        ApprovalNeed::Required { reason, .. } => reason.clone(),
        ApprovalNeed::NotRequired => ApprovalReason {
            code: fallback_code.to_owned(),
            summary: fallback_summary.to_owned(),
        },
    }
}

/// The reason a boundary ask carries.
///
/// A batched request keeps the hook's own reason, whose summary lists every
/// entry (spec 305 §3.2.8); other tools keep the generic boundary reason.
fn boundary_reason(facts: &PermissionFacts<'_>, code: &str, summary: &str) -> ApprovalReason {
    if facts.require_all_targets {
        hook_reason(facts, code, summary)
    } else {
        ApprovalReason {
            code: code.to_owned(),
            summary: summary.to_owned(),
        }
    }
}

/// The workspace and external boundary (spec 45.2 §3.3 step 6, §3.4).
fn boundary(
    facts: &PermissionFacts<'_>,
    rules: &[&PermissionRule],
    defaults: PermissionDefaults,
    session_grantable: bool,
) -> PermissionDecision {
    if facts.paths.is_empty() {
        return PermissionDecision::FallThrough;
    }

    let external_roots = external_roots(rules);
    let mut denied: Option<PermissionRuleDenied> = None;
    let mut ask: Option<ApprovalAsk> = None;

    for path in facts.paths {
        let access = access_of(path);
        match &path.class {
            super::types::PathClass::Workspace { mode, .. } => {
                if access == PathAccess::Write
                    && *mode == RootMode::Rw
                    && defaults.workspace_write == WorkspaceWriteDefault::Ask
                {
                    // `workspace_write = "ask"` still offers the path rule, so
                    // `a` can narrow it (spec 45.2 §3.11).
                    let suggestions: Vec<ApprovalSuggestion> = facts
                        .paths
                        .iter()
                        .filter(|target| access_of(target) == PathAccess::Write)
                        .filter_map(|target| suggest_path(&target.check, &target.canonical))
                        .collect();
                    let rememberable = !suggestions.is_empty();
                    // A batched request keeps the hook's own reason (spec 305
                    // §3.2.8); other tools keep the generic boundary reason.
                    let reason = boundary_reason(
                        facts,
                        "workspace_write",
                        "workspace writes are configured to ask",
                    );
                    ask = Some(ApprovalAsk {
                        reason,
                        rememberable,
                        rule_resolvable: rememberable,
                        session_grantable,
                        suggestions,
                        rule_id: None,
                    });
                }
            }
            super::types::PathClass::External => {
                match covering_root(&external_roots, &path.canonical) {
                    Some((_, RootMode::Ro)) if access == PathAccess::Write => {
                        denied = Some(PermissionRuleDenied {
                            rule_id: None,
                            message: "the target is inside a read-only external root".to_owned(),
                            kind: DenialKind::Boundary {
                                reason: BoundaryReason::ReadOnlyExternalRoot,
                            },
                        });
                    }
                    // An `Rw` root authorizes the write; a rule already
                    // returned `Allow` in step 5 when it matched.
                    Some(_) => {}
                    None => match defaults.external {
                        // The full-disk read view authorizes ordinary external
                        // reads; hard denies ran in the earlier steps.
                        ExternalDefault::Ask
                            if facts.full_disk_read && access == PathAccess::Read => {}
                        ExternalDefault::Ask => {
                            ask = Some(external_ask(facts, access, session_grantable));
                        }
                        ExternalDefault::Deny => {
                            denied = Some(PermissionRuleDenied {
                                rule_id: None,
                                message:
                                    "the target is outside the workspace and no permission rule \
                                     allows it"
                                        .to_owned(),
                                kind: DenialKind::Boundary {
                                    reason: BoundaryReason::ExternalDenied,
                                },
                            });
                        }
                    },
                }
            }
        }
    }

    if let Some(denied) = denied {
        return PermissionDecision::Deny(denied);
    }
    if let Some(ask) = ask {
        return PermissionDecision::Ask(ask);
    }
    PermissionDecision::Allow
}

/// An external path with no rule asks; its suggestions come from the hook.
fn external_ask(
    facts: &PermissionFacts<'_>,
    access: PathAccess,
    session_grantable: bool,
) -> ApprovalAsk {
    let (code, summary) = match access {
        PathAccess::Read => ("external_read", "read access outside the workspace"),
        PathAccess::Write => ("external_write", "write access outside the workspace"),
    };
    ApprovalAsk {
        reason: boundary_reason(facts, code, summary),
        rememberable: facts.hook.meta.rememberable,
        rule_resolvable: facts.hook.meta.rule_resolvable,
        session_grantable,
        suggestions: facts.hook.meta.suggestions.clone(),
        rule_id: None,
    }
}

/// The suggestions a matching `Ask` rule carries.
///
/// A path rule names the targets it covers and uses the same
/// [`suggest_path`] the external branch uses. Any other matcher carries the
/// hook's own suggestion, because a command or tool rule has no path to mount.
fn ask_rule_suggestions(
    rule: &PermissionRule,
    facts: &PermissionFacts<'_>,
) -> Vec<ApprovalSuggestion> {
    let PermissionMatcher::Path { path, access } = &rule.matcher else {
        return facts.hook.meta.suggestions.clone();
    };
    facts
        .paths
        .iter()
        .filter(|target| target.canonical.starts_with(path))
        .filter(|target| !(*access == PathAccess::Read && access_of(target) == PathAccess::Write))
        .filter_map(|target| suggest_path(&target.check, &target.canonical))
        .collect()
}

/// Every `Allow` path rule becomes an external root: `Read` is `Ro`, `Write`
/// is `Rw`, and a write rule wins on the same path.
///
/// The stored rule path is used verbatim: rule creation (Task 2) canonicalizes
/// it once, and resolving it again here would follow a symlink that replaced
/// the directory after creation, widening the boundary. A non-absolute stored
/// path is skipped rather than resolved.
fn external_roots(rules: &[&PermissionRule]) -> Vec<(PathBuf, RootMode)> {
    let mut roots: Vec<(PathBuf, RootMode)> = Vec::new();
    for rule in rules {
        if rule.effect != PermissionEffect::Allow || is_expired(rule) {
            continue;
        }
        let PermissionMatcher::Path { path, access } = &rule.matcher else {
            continue;
        };
        if !path.is_absolute() {
            continue;
        }
        let canonical = path.clone();
        let mode = match access {
            PathAccess::Read => RootMode::Ro,
            PathAccess::Write => RootMode::Rw,
        };
        match roots.iter_mut().find(|(root, _)| *root == canonical) {
            Some((_, existing)) => {
                if mode == RootMode::Rw {
                    *existing = RootMode::Rw;
                }
            }
            None => roots.push((canonical, mode)),
        }
    }
    roots
}

/// The most specific external root covering `target`.
fn covering_root(roots: &[(PathBuf, RootMode)], target: &Path) -> Option<(PathBuf, RootMode)> {
    roots
        .iter()
        .filter(|(root, _)| target.starts_with(root))
        .max_by_key(|(root, _)| root.components().count())
        .map(|(root, mode)| (root.clone(), *mode))
}

/// The refusal for a sensitive name on a canonical target outside the workspace
/// (spec 306 §3.2.2), or `None` when the path carries no sensitive name.
#[must_use]
pub(crate) fn sensitive_name_denied(path: &Path) -> Option<PermissionRuleDenied> {
    let (matched, kind) = sensitive_name_hit(path)?;
    let message = match kind {
        SensitiveNameKind::File => format!(
            "the target is outside the workspace and matches the sensitive file name `{matched}`"
        ),
        SensitiveNameKind::Dir => format!(
            "the target is outside the workspace and is under the sensitive directory `{matched}`"
        ),
    };
    Some(PermissionRuleDenied {
        rule_id: None,
        message,
        kind: DenialKind::SensitiveNameOutsideWorkspace { matched, kind },
    })
}

/// The first sensitive name on `path`: its final component as a file name, or
/// any component as a directory name.
fn sensitive_name_hit(path: &Path) -> Option<(String, SensitiveNameKind)> {
    if let Some(name) = path.file_name().and_then(|name| name.to_str())
        && is_sensitive_file_name(name)
        && !is_public_ca_bundle(path)
    {
        return Some((name.to_owned(), SensitiveNameKind::File));
    }
    path.components().find_map(|component| {
        let Component::Normal(part) = component else {
            return None;
        };
        let name = part.to_str()?;
        is_sensitive_dir_name(name).then(|| (name.to_owned(), SensitiveNameKind::Dir))
    })
}

/// Whether `path` is inside at least one canonical workspace root.
fn inside_workspace(path: &Path, roots: &[PathBuf]) -> bool {
    roots.iter().any(|root| path.starts_with(root))
}
