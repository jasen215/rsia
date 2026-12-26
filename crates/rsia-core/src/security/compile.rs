//! Policy compiler (spec 315.2 §3.1).
//!
//! `compile` is a pure function over the control plane's frozen
//! [`CompileInputs`]. It never reads storage, the network, environment
//! variables or a clock, and it never computes `policy_digest` or creates a
//! snapshot (315.1 §3.5, 315.3).

use rsia_protocol::security::{
    Action, EffectiveSecurityPolicy, PolicyIntent, PolicyNarrowingReason, ReadScope,
    ResourcePolicy, SourceTrust,
};
use rsia_protocol::{ApprovalPolicy, RootMode, SandboxMode, WorkspaceRootView, WorkspaceTrust};

use super::{normalize_path, sort_workspace_roots};

/// Control-plane frozen inputs for one compilation (315.2 §3.1).
#[derive(Debug, Clone, Copy)]
pub struct CompileInputs<'a> {
    pub source: SourceTrust,
    /// Raw intent after the control plane merged `permission_preset`. The
    /// control plane must not pre-apply the non-local downgrade or parent
    /// precedence; source tightening happens here once.
    pub requested: &'a PolicyIntent,
    /// Distinguishes an explicit `read_scope` from the default.
    pub read_scope_explicit: bool,
    /// L0 deployment/agent ceiling posture.
    pub ceiling_profile: SandboxMode,
    pub trust: &'a WorkspaceTrust,
    pub roots: &'a [WorkspaceRootView],
    /// Frozen path projection of L2 static deny rules.
    pub denied_paths: &'a [String],
    /// Read-scope ceiling after `session_sandbox_or` and full_disk
    /// preconditions.
    pub read_scope_ceiling: ReadScope,
    /// Required for `SourceTrust::Subagent`, must be absent for every other
    /// source.
    pub parent_policy: Option<&'a EffectiveSecurityPolicy>,
}

/// The compiled effective policy plus its compile-time narrowing provenance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledPolicy {
    pub effective: EffectiveSecurityPolicy,
    pub narrowed_reasons: Vec<PolicyNarrowingReason>,
}

/// Why compilation refused the inputs (fail closed, never widen).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompileError {
    /// A required input is absent (`Subagent` without `parent_policy`).
    MissingInput,
    /// Inputs contradict each other (unexpected `parent_policy`, relative or
    /// empty path).
    ConflictingInput,
}

/// Compile the frozen inputs into one effective policy (315.2 §3.1).
pub fn compile(inputs: &CompileInputs<'_>) -> Result<CompiledPolicy, CompileError> {
    match (inputs.source, inputs.parent_policy) {
        (SourceTrust::Subagent, None) => return Err(CompileError::MissingInput),
        (SourceTrust::Subagent, Some(_)) => {}
        (_, None) => {}
        (_, Some(_)) => return Err(CompileError::ConflictingInput),
    }

    let mut roots = normalize_roots(inputs.roots)?;
    let mut denied_paths = normalize_paths(inputs.denied_paths)?;
    let mut reasons = Reasons::default();

    let requested_profile = inputs.requested.profile;
    let mut profile = narrower_profile(requested_profile, inputs.ceiling_profile);
    if profile != requested_profile {
        reasons.push(PolicyNarrowingReason::Ceiling);
    }
    if inputs.source == SourceTrust::NonLocal && profile == SandboxMode::DangerFullAccess {
        profile = SandboxMode::WorkspaceWrite;
        reasons.push(PolicyNarrowingReason::Origin);
    }

    let mut actions = baseline_actions(profile);
    let mut read_scope = inputs.requested.read_scope;
    let mut approval = inputs.requested.approval;

    if let Some(parent) = inputs.parent_policy {
        let mut narrowed = false;
        let narrowed_profile = narrower_profile(profile, parent.profile);
        if narrowed_profile != profile {
            profile = narrowed_profile;
            narrowed = true;
        }
        let before_actions = actions.clone();
        actions.retain(|action| {
            parent.actions.contains(action) && profile_allows_action(profile, *action)
        });
        narrowed |= actions != before_actions;
        let parent_roots = normalize_roots(&parent.resources.workspace_roots)?;
        let before_roots = roots.clone();
        roots.retain_mut(
            |root| match parent_roots.iter().find(|item| item.path == root.path) {
                Some(parent_root) => {
                    root.mode = narrower_root_mode(root.mode, parent_root.mode);
                    true
                }
                None => false,
            },
        );
        narrowed |= roots != before_roots;
        let parent_denied = normalize_paths(&parent.resources.denied_paths)?;
        let before_denied = denied_paths.clone();
        denied_paths.extend(parent_denied);
        sort_dedup_paths(&mut denied_paths);
        narrowed |= denied_paths != before_denied;
        let narrowed_scope = narrower_read_scope(read_scope, parent.read_scope);
        if narrowed_scope != read_scope {
            read_scope = narrowed_scope;
            narrowed = true;
        }
        // `ApprovalPolicy` has no defined total order: inherit the parent's
        // value verbatim (315.2 §3.1 rule 3).
        approval = parent.approval;
        if narrowed {
            reasons.push(PolicyNarrowingReason::Origin);
        }
    }

    // Origin read-scope tightening: without an explicit choice, a non-local
    // source and a `Never` approval policy cannot imply full-disk read.
    if !inputs.read_scope_explicit
        && read_scope == ReadScope::FullDisk
        && (inputs.source == SourceTrust::NonLocal || approval == ApprovalPolicy::Never)
    {
        read_scope = ReadScope::Scoped;
        reasons.push(PolicyNarrowingReason::Origin);
    }
    // `read_scope_ceiling` fallback when full-disk preconditions are short.
    if read_scope == ReadScope::FullDisk && inputs.read_scope_ceiling == ReadScope::Scoped {
        read_scope = ReadScope::Scoped;
        reasons.push(PolicyNarrowingReason::ReadScopeFallback);
    }

    actions.sort();
    actions.dedup();

    let effective = EffectiveSecurityPolicy {
        profile,
        source: inputs.source,
        trust: *inputs.trust,
        read_scope,
        actions,
        resources: ResourcePolicy {
            workspace_roots: roots,
            denied_paths,
        },
        approval,
    };
    Ok(CompiledPolicy {
        effective,
        narrowed_reasons: reasons.into_sorted(),
    })
}

/// The fixed `profile -> actions` baseline (315.2 §3.1).
pub(crate) fn profile_allows_action(profile: SandboxMode, action: Action) -> bool {
    !matches!((profile, action), (SandboxMode::ReadOnly, Action::FsWrite))
}

fn baseline_actions(profile: SandboxMode) -> Vec<Action> {
    [Action::FsRead, Action::FsWrite, Action::ShellExec]
        .into_iter()
        .filter(|action| profile_allows_action(profile, *action))
        .collect()
}

fn narrower_profile(left: SandboxMode, right: SandboxMode) -> SandboxMode {
    if profile_rank(left) <= profile_rank(right) {
        left
    } else {
        right
    }
}

const fn profile_rank(profile: SandboxMode) -> u8 {
    match profile {
        SandboxMode::ReadOnly => 0,
        SandboxMode::WorkspaceWrite => 1,
        SandboxMode::DangerFullAccess => 2,
    }
}

fn narrower_root_mode(left: RootMode, right: RootMode) -> RootMode {
    if left == RootMode::Ro || right == RootMode::Ro {
        RootMode::Ro
    } else {
        RootMode::Rw
    }
}

fn narrower_read_scope(left: ReadScope, right: ReadScope) -> ReadScope {
    if left == ReadScope::Scoped || right == ReadScope::Scoped {
        ReadScope::Scoped
    } else {
        ReadScope::FullDisk
    }
}

fn normalize_roots(roots: &[WorkspaceRootView]) -> Result<Vec<WorkspaceRootView>, CompileError> {
    let mut out = Vec::with_capacity(roots.len());
    for root in roots {
        let path = normalize_path(&root.path).map_err(|_| CompileError::ConflictingInput)?;
        out.push(WorkspaceRootView {
            path,
            mode: root.mode,
            primary: root.primary,
        });
    }
    sort_dedup_roots(&mut out);
    Ok(out)
}

fn normalize_paths(paths: &[String]) -> Result<Vec<String>, CompileError> {
    let mut out = Vec::with_capacity(paths.len());
    for path in paths {
        out.push(normalize_path(path).map_err(|_| CompileError::ConflictingInput)?);
    }
    sort_dedup_paths(&mut out);
    Ok(out)
}

fn sort_dedup_roots(roots: &mut Vec<WorkspaceRootView>) {
    sort_workspace_roots(roots);
    roots.dedup_by(|left, right| {
        left.path == right.path && left.mode == right.mode && left.primary == right.primary
    });
}

fn sort_dedup_paths(paths: &mut Vec<String>) {
    paths.sort();
    paths.dedup();
}

/// `narrowed_reasons` deduplicated and in the fixed 315.2 §3.1 rule 8 order.
#[derive(Default)]
struct Reasons(Vec<PolicyNarrowingReason>);

impl Reasons {
    fn push(&mut self, reason: PolicyNarrowingReason) {
        if !self.0.contains(&reason) {
            self.0.push(reason);
        }
    }

    fn into_sorted(mut self) -> Vec<PolicyNarrowingReason> {
        self.0.sort_by_key(|reason| reason_rank(*reason));
        self.0
    }
}

pub(crate) const fn reason_rank(reason: PolicyNarrowingReason) -> u8 {
    match reason {
        PolicyNarrowingReason::Ceiling => 0,
        PolicyNarrowingReason::Origin => 1,
        // `Trust` and `PresetOrRule` have no triggering input in v1: the
        // control plane merges presets into `requested` before `compile` and
        // `CompileInputs` carries no dropped-input provenance (315.2 §3.1
        // rule 8 forbids deriving reasons from requested/effective diffs).
        PolicyNarrowingReason::Trust => 2,
        PolicyNarrowingReason::PresetOrRule => 3,
        PolicyNarrowingReason::ReadScopeFallback => 4,
    }
}
