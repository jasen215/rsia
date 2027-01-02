//! Property tests for the pure policy compiler (315.2 §3.1).
//!
//! Every property is a rule the spec states in prose. The generators cover the
//! input combinations that the golden tests pin one at a time, which is the
//! gap `feat/other.md` records for property-based testing.

use crate::security_property_support;

use proptest::prelude::*;
use rsia_core::security::{CompileError, compile};
use rsia_protocol::security::{
    Action, PolicyIntent, PolicyNarrowingReason, ReadScope, SourceTrust,
};
use rsia_protocol::{ApprovalPolicy, RootMode, SandboxMode, WorkspaceRootView, WorkspaceTrust};

use security_property_support::strategies::*;
use security_property_support::*;

proptest! {
    // ---------------------------------------------------------------- 315.2 §3.1

    #[test]
    fn compile_never_widens_the_requested_or_ceiling_profile(case in compile_case()) {
        let Ok(compiled) = compile(&case.inputs()) else {
            return Ok(());
        };
        prop_assert!(
            profile_rank(compiled.effective.profile) <= profile_rank(case.requested.profile),
            "compilation must never widen the requested profile"
        );
        prop_assert!(
            profile_rank(compiled.effective.profile) <= profile_rank(case.ceiling_profile),
            "compilation must never exceed the L0 ceiling"
        );
    }

    #[test]
    fn compile_never_widens_the_parent_policy(case in compile_case()) {
        let Some(parent) = case.parent.as_ref() else {
            return Ok(());
        };
        let Ok(compiled) = compile(&case.inputs()) else {
            return Ok(());
        };
        let effective = &compiled.effective;
        prop_assert!(profile_rank(effective.profile) <= profile_rank(parent.profile));
        prop_assert!(
            effective
                .actions
                .iter()
                .all(|action| parent.actions.contains(action)),
            "a subagent action set must stay inside the parent set"
        );
        prop_assert!(!wider_read_scope(effective.read_scope, parent.read_scope));
        // `ApprovalPolicy` has no total order: the parent value is inherited.
        prop_assert_eq!(effective.approval, parent.approval);

        for root in &effective.resources.workspace_roots {
            let Some(path) = normalized(&root.path) else {
                return Err(TestCaseError::fail("an effective root path must be absolute"));
            };
            let Some(parent_root) = parent
                .resources
                .workspace_roots
                .iter()
                .find(|candidate| normalized(&candidate.path).as_deref() == Some(path.as_str()))
            else {
                return Err(TestCaseError::fail("an effective root must exist in the parent"));
            };
            if root.mode == RootMode::Rw {
                prop_assert_eq!(parent_root.mode, RootMode::Rw);
            }
        }

        for denied in &parent.resources.denied_paths {
            let Some(path) = normalized(denied) else {
                continue;
            };
            prop_assert!(
                effective
                    .resources
                    .denied_paths
                    .iter()
                    .any(|item| normalized(item).as_deref() == Some(path.as_str())),
                "a parent deny path must survive compilation"
            );
        }
    }

    #[test]
    fn compiled_actions_are_sorted_deduplicated_and_fit_the_profile(case in compile_case()) {
        let Ok(compiled) = compile(&case.inputs()) else {
            return Ok(());
        };
        let actions = &compiled.effective.actions;
        prop_assert!(
            actions.windows(2).all(|pair| pair[0] < pair[1]),
            "actions must be sorted and deduplicated"
        );
        prop_assert!(
            actions
                .iter()
                .all(|action| profile_allows(compiled.effective.profile, *action))
        );
        if compiled.effective.profile == SandboxMode::ReadOnly {
            prop_assert!(!actions.contains(&Action::FsWrite));
        }
    }

    #[test]
    fn narrowing_reasons_are_ordered_and_never_spurious(case in compile_case()) {
        let Ok(compiled) = compile(&case.inputs()) else {
            return Ok(());
        };
        let reasons = &compiled.narrowed_reasons;
        prop_assert!(
            reasons
                .windows(2)
                .all(|pair| reason_rank(pair[0]) < reason_rank(pair[1])),
            "reasons must be deduplicated and in the fixed Ceiling/Origin/ReadScopeFallback order"
        );
        if reasons.contains(&PolicyNarrowingReason::Ceiling) {
            prop_assert!(
                profile_rank(case.requested.profile) > profile_rank(case.ceiling_profile),
                "a ceiling reason needs a ceiling that actually narrowed"
            );
        }
        if reasons.contains(&PolicyNarrowingReason::ReadScopeFallback) {
            prop_assert_eq!(case.requested.read_scope, ReadScope::FullDisk);
            prop_assert_eq!(case.read_scope_ceiling, ReadScope::Scoped);
            prop_assert_eq!(compiled.effective.read_scope, ReadScope::Scoped);
        }
        if reasons.is_empty() {
            let effective = &compiled.effective;
            prop_assert_eq!(effective.profile, case.requested.profile);
            prop_assert_eq!(effective.read_scope, case.requested.read_scope);
            prop_assert_eq!(
                effective.actions.clone(),
                baseline_actions(effective.profile)
            );
            if case.parent.is_none() {
                prop_assert_eq!(effective.approval, case.requested.approval);
            }
        }
    }

    #[test]
    fn compile_refuses_a_parent_that_contradicts_the_source(case in compile_case()) {
        let result = compile(&case.inputs());
        match (case.source, case.parent.is_some()) {
            (SourceTrust::Subagent, false) => {
                prop_assert!(matches!(result, Err(CompileError::MissingInput)));
            }
            (SourceTrust::Subagent, true) => {}
            (_, true) => {
                prop_assert!(matches!(result, Err(CompileError::ConflictingInput)));
            }
            (_, false) => {}
        }
    }

    #[test]
    fn compile_refuses_a_path_the_canonical_form_rejects(
        refused in refused_path(),
        others in prop::collection::vec(absolute_path(), 0..2),
        denied in prop::collection::vec(absolute_path(), 0..2),
    ) {
        let mut roots = vec![WorkspaceRootView {
            path: refused,
            mode: RootMode::Rw,
            primary: true,
        }];
        for path in others {
            roots.push(WorkspaceRootView {
                path,
                mode: RootMode::Ro,
                primary: false,
            });
        }
        let case = CompileCase {
            source: SourceTrust::LocalInteractive,
            requested: PolicyIntent {
                profile: SandboxMode::WorkspaceWrite,
                read_scope: ReadScope::FullDisk,
                approval: ApprovalPolicy::Ask,
            },
            read_scope_explicit: true,
            ceiling_profile: SandboxMode::DangerFullAccess,
            trust: WorkspaceTrust::Untrusted,
            roots,
            denied_paths: denied,
            read_scope_ceiling: ReadScope::FullDisk,
            parent: None,
        };
        prop_assert!(matches!(
            compile(&case.inputs()),
            Err(CompileError::ConflictingInput)
        ));
    }

    #[test]
    fn compile_is_deterministic(case in compile_case()) {
        prop_assert_eq!(compile(&case.inputs()), compile(&case.inputs()));
    }
}
