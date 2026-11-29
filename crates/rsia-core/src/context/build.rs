//! Segment ordering, deduplication, and final assembly (spec 34 §4).
//!
//! `build` is pure: it calls each contributor in a deterministic order, folds
//! their segments into one list, then `finalize` drops gated kinds, validates,
//! sorts, dedups, and appends the two History placeholders. No disk access and
//! no tool execution happen here; rendering and budget truncation belong to
//! later pipeline stages.

use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};

use rsia_extension::{
    BudgetClass, ContextContributor, ContextRequest, ContributorId, Segment, SegmentChannel,
    SegmentKind,
};
use rsia_protocol::{PromptMode, PromptRole};
use sha2::{Digest, Sha256};

use crate::context::error::ContextBuildError;
use crate::context::records::DedupRecord;

/// What happened while building, without failing the build.
///
/// Panics and `Err` results are recorded against the contributor's id; same-kind
/// content duplicates are recorded as [`DedupRecord`]s naming the kept and
/// dropped sources. Diagnostics never fail the build: they are reported through
/// `context.built`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ContextDiagnostics {
    /// Contributors that panicked; their output is dropped.
    pub panicked: Vec<ContributorId>,
    /// Contributors that returned `Err`; their output is dropped.
    pub unavailable: Vec<ContributorId>,
    /// Segments dropped because another same-kind segment carried the same
    /// trimmed content with a smaller `source`.
    pub deduped: Vec<DedupRecord>,
}

/// Assembles the turn context, discarding diagnostics.
///
/// # Errors
///
/// Returns [`ContextBuildError`] when a segment is mischanneled, a history
/// segment carries content, or no `BasePrompt` was produced.
pub fn build(
    req: &ContextRequest,
    contributors: &[Box<dyn ContextContributor>],
) -> Result<Vec<Segment>, ContextBuildError> {
    build_with_diagnostics(req, contributors).map(|(segments, _)| segments)
}

/// Assembles the turn context and reports what was dropped.
///
/// # Errors
///
/// Returns [`ContextBuildError`] for the same reasons as [`build`].
pub fn build_with_diagnostics(
    req: &ContextRequest,
    contributors: &[Box<dyn ContextContributor>],
) -> Result<(Vec<Segment>, ContextDiagnostics), ContextBuildError> {
    let mut order: Vec<(u16, ContributorId, usize)> = contributors
        .iter()
        .enumerate()
        .map(|(index, contributor)| (contributor.priority(), contributor.id(), index))
        .collect();
    // Call order: priority descending, id ascending. It affects only which
    // diagnostics are recorded, never the output order (spec 34 rule 1).
    order.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));

    let mut diagnostics = ContextDiagnostics::default();
    let mut collected: Vec<Segment> = Vec::new();

    for (_, _, index) in order {
        let contributor = &contributors[index];
        let outcome = catch_unwind(AssertUnwindSafe(|| contributor.contribute(req)));
        match outcome {
            Ok(Ok(mut segments)) => collected.append(&mut segments),
            Ok(Err(_)) => diagnostics.unavailable.push(contributor.id()),
            Err(_) => diagnostics.panicked.push(contributor.id()),
        }
    }

    let (segments, deduped) = finalize_inner(collected, req)?;
    diagnostics.deduped = deduped;
    Ok((segments, diagnostics))
}

/// Survivors plus the dedup losers.
type DedupOutput = (Vec<Segment>, Vec<DedupRecord>);

/// Drops gated kinds, validates, sorts, dedups, and appends History placeholders.
///
/// This is the shared tail of both `build` entry points. The deduped losers are
/// returned so `build_with_diagnostics` can record them; [`finalize`] discards
/// them.
fn finalize_inner(
    segments: Vec<Segment>,
    req: &ContextRequest,
) -> Result<DedupOutput, ContextBuildError> {
    // Request gates run before validation: a dropped segment cannot fail the
    // build (spec 34 rules 22-23, 86).
    let segments: Vec<Segment> = segments
        .into_iter()
        .filter(|s| !is_gated(s.kind, req))
        .collect();

    // Validation: every segment must sit in its own channel, and History-kind
    // segments must carry no text (spec 34 rule 10, AC-13).
    for segment in &segments {
        if segment.channel != segment.kind.channel() {
            return Err(ContextBuildError::SegmentChannelMismatch { kind: segment.kind });
        }
        if is_history_kind(segment.kind) && !segment.content.is_empty() {
            return Err(ContextBuildError::HistorySegmentNotText { kind: segment.kind });
        }
    }

    // BasePrompt is required (spec 34 rule 14, AC-4). SafetyPreamble is never
    // gated or deduped away, so its presence needs no separate check.
    if !segments.iter().any(|s| s.kind == SegmentKind::BasePrompt) {
        return Err(ContextBuildError::MissingBasePrompt);
    }

    // A subagent prompt without the protocol would silently run under the
    // parent rules. A contributor `Err` is only a diagnostic, so the assembly
    // must be validated here (spec 87.1 §3.3).
    if req.role == PromptRole::Subagent
        && !segments
            .iter()
            .any(|s| s.kind == SegmentKind::SubagentProtocol)
    {
        return Err(ContextBuildError::MissingSubagentProtocol);
    }

    let (segments, deduped) = dedup(segments);
    Ok((append_history_placeholders(segments), deduped))
}

/// Test-only shorthand for [`build`] on an already-collected segment list.
///
/// `build` uses [`finalize_inner`] directly so it can keep the dedup
/// diagnostics; this wrapper exists for the unit tests.
#[cfg(test)]
pub(crate) fn finalize(
    segments: Vec<Segment>,
    req: &ContextRequest,
) -> Result<Vec<Segment>, ContextBuildError> {
    finalize_inner(segments, req).map(|(segments, _)| segments)
}

/// Whether a kind is dropped by the request's flags and mode (spec 34 §3).
fn is_gated(kind: SegmentKind, req: &ContextRequest) -> bool {
    match kind {
        SegmentKind::SkillCatalog => !req.skill_tool_visible,
        SegmentKind::RuntimeContext => {
            !(req.include_runtime_context && req.prompt_mode == PromptMode::Composed)
        }
        SegmentKind::PolicyContext => !req.include_policy_context,
        _ => false,
    }
}

fn is_history_kind(kind: SegmentKind) -> bool {
    matches!(kind, SegmentKind::History | SegmentKind::ToolResults)
}

/// The channel rank used by the fixed sort (System, Snapshot, History).
pub(crate) fn channel_rank(channel: SegmentChannel) -> u8 {
    match channel {
        SegmentChannel::System => 0,
        SegmentChannel::Snapshot => 1,
        SegmentChannel::History => 2,
    }
}

/// The SHA-256 of a segment's trimmed content (spec 34 rule 13).
fn content_hash(content: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(content.trim().as_bytes());
    hasher.finalize().into()
}

/// Sorts by `(channel rank, kind.order(), priority, source)`, all ascending
/// (spec 34 rule 1).
fn sort_segments(segments: &mut [Segment]) {
    segments.sort_by(|a, b| {
        channel_rank(a.channel)
            .cmp(&channel_rank(b.channel))
            .then_with(|| crate::context::cmp_segment_key(a, b))
    });
}

/// Dedups same-kind segments by trimmed-content hash, keeping the smallest
/// `source` (spec 34 rule 3).
///
/// Empty content, `History`, `ToolResults`, `SafetyPreamble`, and `BasePrompt`
/// are exempt and pass through unchanged. Returns the survivors and the dedup
/// losers, each naming the kept and dropped source.
fn dedup(segments: Vec<Segment>) -> DedupOutput {
    let mut deduped: Vec<DedupRecord> = Vec::new();
    let mut winners: HashMap<(SegmentKind, [u8; 32]), Segment> = HashMap::new();
    let mut passthrough: Vec<Segment> = Vec::new();

    for segment in segments {
        let exempt = is_history_kind(segment.kind)
            || matches!(
                segment.kind,
                SegmentKind::SafetyPreamble | SegmentKind::BasePrompt
            )
            || segment.content.trim().is_empty();

        if exempt {
            passthrough.push(segment);
            continue;
        }

        let key = (segment.kind, content_hash(&segment.content));
        match winners.entry(key) {
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                if segment.source < entry.get().source {
                    let kept_source = segment.source.clone();
                    let displaced = entry.insert(segment);
                    deduped.push(DedupRecord {
                        kind: displaced.kind,
                        kept_source,
                        dropped_source: displaced.source,
                    });
                } else {
                    deduped.push(DedupRecord {
                        kind: segment.kind,
                        kept_source: entry.get().source.clone(),
                        dropped_source: segment.source,
                    });
                }
            }
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(segment);
            }
        }
    }

    let mut result = passthrough;
    result.extend(winners.into_values());
    sort_segments(&mut result);
    (result, deduped)
}

/// Drops contributor-supplied History segments and appends exactly one empty
/// `History` and one empty `ToolResults` placeholder (spec 34 rule 10, AC-12).
fn append_history_placeholders(segments: Vec<Segment>) -> Vec<Segment> {
    let mut result: Vec<Segment> = segments
        .into_iter()
        .filter(|s| !is_history_kind(s.kind))
        .collect();
    result.push(Segment::new(
        SegmentKind::History,
        "surface",
        "",
        0,
        BudgetClass::Fixed,
        false,
    ));
    result.push(Segment::new(
        SegmentKind::ToolResults,
        "surface",
        "",
        0,
        BudgetClass::Fixed,
        false,
    ));
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsia_extension::ContextError;
    use rsia_protocol::{PresetId, SessionId, TurnId, WorkspaceId};

    fn request() -> ContextRequest {
        ContextRequest::new(
            SessionId::new(),
            TurnId::new(),
            PresetId::new(),
            0,
            WorkspaceId::parse("workspace-a").unwrap(),
            "/tmp",
        )
    }

    fn seg(kind: SegmentKind, source: &str, content: &str) -> Segment {
        Segment::new(kind, source, content, 0, BudgetClass::Compressible, true)
    }

    /// A contributor that always returns one segment.
    struct StaticContributor {
        id: ContributorId,
        priority: u16,
        kind: SegmentKind,
        content: &'static str,
    }

    impl StaticContributor {
        fn new(id: &str, priority: u16, kind: SegmentKind, content: &'static str) -> Self {
            Self {
                id: ContributorId::new(id).unwrap(),
                priority,
                kind,
                content,
            }
        }
    }

    impl ContextContributor for StaticContributor {
        fn id(&self) -> ContributorId {
            self.id.clone()
        }

        fn priority(&self) -> u16 {
            self.priority
        }

        fn budget_class(&self) -> BudgetClass {
            BudgetClass::Compressible
        }

        fn contribute(&self, _req: &ContextRequest) -> Result<Vec<Segment>, ContextError> {
            Ok(vec![Segment::new(
                self.kind,
                self.id.as_str(),
                self.content,
                self.priority,
                BudgetClass::Compressible,
                true,
            )])
        }
    }

    struct PanicContributor;

    impl ContextContributor for PanicContributor {
        fn id(&self) -> ContributorId {
            ContributorId::new("panic").unwrap()
        }

        fn priority(&self) -> u16 {
            100
        }

        fn budget_class(&self) -> BudgetClass {
            BudgetClass::Compressible
        }

        fn contribute(&self, _req: &ContextRequest) -> Result<Vec<Segment>, ContextError> {
            panic!("boom")
        }
    }

    struct ErrContributor;

    impl ContextContributor for ErrContributor {
        fn id(&self) -> ContributorId {
            ContributorId::new("err").unwrap()
        }

        fn priority(&self) -> u16 {
            100
        }

        fn budget_class(&self) -> BudgetClass {
            BudgetClass::Compressible
        }

        fn contribute(&self, _req: &ContextRequest) -> Result<Vec<Segment>, ContextError> {
            Err(ContextError::InvalidRequest {
                message: "unavailable".to_owned(),
            })
        }
    }

    fn contributors(flip: usize) -> Vec<Box<dyn ContextContributor>> {
        let mut list: Vec<Box<dyn ContextContributor>> = vec![
            Box::new(StaticContributor::new(
                "safety",
                0,
                SegmentKind::SafetyPreamble,
                "safe",
            )),
            Box::new(StaticContributor::new(
                "base",
                0,
                SegmentKind::BasePrompt,
                "base",
            )),
            Box::new(StaticContributor::new(
                "agent",
                1,
                SegmentKind::AgentInstructions,
                "instr",
            )),
            Box::new(StaticContributor::new(
                "user",
                1,
                SegmentKind::UserMemory,
                "mem",
            )),
        ];
        if flip % 2 == 1 {
            list.reverse();
        }
        list
    }

    fn mixed_contributors() -> Vec<Box<dyn ContextContributor>> {
        vec![
            Box::new(StaticContributor::new(
                "safety",
                0,
                SegmentKind::SafetyPreamble,
                "safe",
            )),
            Box::new(StaticContributor::new(
                "base",
                0,
                SegmentKind::BasePrompt,
                "base",
            )),
            Box::new(PanicContributor),
            Box::new(ErrContributor),
        ]
    }

    /// Two same-kind `AgentInstructions` segments with equal content and
    /// sources `"a"`/`"b"`, so the kept one is deterministic.
    fn duplicate_contributors() -> Vec<Box<dyn ContextContributor>> {
        vec![
            Box::new(StaticContributor::new(
                "base",
                0,
                SegmentKind::BasePrompt,
                "base",
            )),
            Box::new(StaticContributor::new(
                "a",
                1,
                SegmentKind::AgentInstructions,
                "same",
            )),
            Box::new(StaticContributor::new(
                "b",
                1,
                SegmentKind::AgentInstructions,
                "same",
            )),
        ]
    }

    #[test]
    fn dedup_is_same_kind_and_skips_empty_history_and_base_prompt() {
        let out = finalize(
            vec![
                seg(SegmentKind::SafetyPreamble, "s", "safe"),
                seg(SegmentKind::BasePrompt, "b", "base"),
                seg(SegmentKind::AgentInstructions, "b", "same"),
                seg(SegmentKind::AgentInstructions, "a", "same"),
                seg(SegmentKind::UserMemory, "m", "same"),
                seg(SegmentKind::History, "h", ""),
                seg(SegmentKind::ToolResults, "t", ""),
            ],
            &request(),
        )
        .unwrap();
        assert_eq!(
            out.iter()
                .filter(|s| s.kind == SegmentKind::AgentInstructions)
                .count(),
            1
        );
        assert_eq!(
            out.iter()
                .filter(|s| s.kind == SegmentKind::UserMemory)
                .count(),
            1
        );
        assert_eq!(
            out.iter()
                .filter(|s| s.kind == SegmentKind::History)
                .count(),
            1
        );
        assert_eq!(
            out.iter()
                .filter(|s| s.kind == SegmentKind::ToolResults)
                .count(),
            1
        );
    }

    #[test]
    fn same_content_cannot_displace_base_prompt() {
        let out = finalize(
            vec![
                seg(SegmentKind::SafetyPreamble, "s", "safe"),
                seg(SegmentKind::BasePrompt, "base", "x"),
                seg(SegmentKind::AgentInstructions, "a", "x"),
            ],
            &request(),
        )
        .unwrap();
        assert!(out.iter().any(|s| s.kind == SegmentKind::BasePrompt));
    }

    #[test]
    fn registration_order_does_not_change_output() {
        let a = build(&request(), &contributors(1)).unwrap();
        let b = build(&request(), &contributors(2)).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn panicking_and_failing_contributors_are_isolated() {
        let out = build_with_diagnostics(&request(), &mixed_contributors()).unwrap();
        assert_eq!(out.1.panicked.len(), 1);
        assert_eq!(out.1.unavailable.len(), 1);
        assert!(out.0.iter().any(|s| s.kind == SegmentKind::BasePrompt));
    }

    #[test]
    fn dedup_reports_the_kept_and_dropped_sources() {
        let (_, diag) = build_with_diagnostics(&request(), &duplicate_contributors()).unwrap();
        assert_eq!(diag.deduped.len(), 1);
        assert_eq!(diag.deduped[0].kept_source, "a");
        assert_eq!(diag.deduped[0].dropped_source, "b");
    }

    #[test]
    fn channel_mismatch_and_nonempty_history_are_rejected() {
        let mut bad = seg(SegmentKind::BasePrompt, "b", "x");
        bad.channel = SegmentChannel::Snapshot;
        assert!(matches!(
            finalize(
                vec![bad, seg(SegmentKind::SafetyPreamble, "s", "s")],
                &request()
            ),
            Err(ContextBuildError::SegmentChannelMismatch { .. })
        ));
        assert!(matches!(
            finalize(
                vec![
                    seg(SegmentKind::SafetyPreamble, "s", "s"),
                    seg(SegmentKind::BasePrompt, "b", "b"),
                    seg(SegmentKind::History, "h", "x"),
                ],
                &request()
            ),
            Err(ContextBuildError::HistorySegmentNotText { .. })
        ));
    }

    #[test]
    fn missing_base_prompt_fails_the_build() {
        assert!(matches!(
            finalize(
                vec![seg(SegmentKind::SafetyPreamble, "s", "safe")],
                &request()
            ),
            Err(ContextBuildError::MissingBasePrompt)
        ));
    }

    #[test]
    fn minimal_keeps_safety_base_and_policy_but_drops_runtime() {
        let req = request().with_flags(true, true, true, PromptMode::Minimal);
        let out = finalize(
            vec![
                seg(SegmentKind::SafetyPreamble, "s", "safe"),
                seg(SegmentKind::BasePrompt, "b", "base"),
                seg(SegmentKind::RuntimeContext, "r", "runtime"),
                seg(SegmentKind::PolicyContext, "p", "policy"),
            ],
            &req,
        )
        .unwrap();
        let kinds: Vec<_> = out.iter().map(|s| s.kind).collect();
        assert!(kinds.contains(&SegmentKind::SafetyPreamble));
        assert!(kinds.contains(&SegmentKind::BasePrompt));
        assert!(kinds.contains(&SegmentKind::PolicyContext));
        assert!(!kinds.contains(&SegmentKind::RuntimeContext));
    }

    #[test]
    fn same_kind_orders_by_priority_then_source() {
        let out = finalize(
            vec![
                seg(SegmentKind::SafetyPreamble, "s", "safe"),
                seg(SegmentKind::BasePrompt, "b", "base"),
                Segment::new(
                    SegmentKind::UserMemory,
                    "b",
                    "second",
                    1,
                    BudgetClass::Compressible,
                    true,
                ),
                Segment::new(
                    SegmentKind::UserMemory,
                    "a",
                    "first",
                    1,
                    BudgetClass::Compressible,
                    true,
                ),
                Segment::new(
                    SegmentKind::UserMemory,
                    "z",
                    "last",
                    2,
                    BudgetClass::Compressible,
                    true,
                ),
            ],
            &request(),
        )
        .unwrap();
        let sources: Vec<_> = out
            .iter()
            .filter(|s| s.kind == SegmentKind::UserMemory)
            .map(|s| s.source.as_str())
            .collect();
        assert_eq!(sources, ["a", "b", "z"]);
    }
}
