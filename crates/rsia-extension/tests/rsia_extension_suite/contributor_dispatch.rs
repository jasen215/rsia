//! `ContextContributor` dispatch: one code path for trait objects and wrapper
//! enums (AC-2), a deterministic result for identical input (AC-12), and
//! channels fixed by segment kind.

use rsia_extension::{
    BudgetClass, ContextContributor, ContextError, ContextRequest, ContributorId, Segment,
    SegmentChannel, SegmentKind, dispatch_contributor,
};
use rsia_protocol::{PresetId, SessionId, TurnId, WorkspaceId};

/// Returns two fixed segments and fixed metadata, so any difference between
/// two dispatch styles is attributable to the dispatch path alone.
struct FakeContributor;

impl ContextContributor for FakeContributor {
    fn id(&self) -> ContributorId {
        ContributorId::new("fake").unwrap()
    }

    fn priority(&self) -> u16 {
        10
    }

    fn budget_class(&self) -> BudgetClass {
        BudgetClass::Compressible
    }

    fn contribute(&self, _req: &ContextRequest) -> Result<Vec<Segment>, ContextError> {
        Ok(vec![
            Segment::new(
                SegmentKind::SkillCatalog,
                "fake",
                "skill catalog",
                10,
                BudgetClass::Compressible,
                false,
            ),
            Segment::new(
                SegmentKind::History,
                "fake",
                "history",
                20,
                BudgetClass::Compressible,
                true,
            ),
        ])
    }
}

/// Test-only wrapper that delegates every method to the boxed contributor.
enum Wrapped {
    External(Box<dyn ContextContributor>),
}

impl ContextContributor for Wrapped {
    fn id(&self) -> ContributorId {
        match self {
            Self::External(inner) => inner.id(),
        }
    }

    fn priority(&self) -> u16 {
        match self {
            Self::External(inner) => inner.priority(),
        }
    }

    fn budget_class(&self) -> BudgetClass {
        match self {
            Self::External(inner) => inner.budget_class(),
        }
    }

    fn contribute(&self, req: &ContextRequest) -> Result<Vec<Segment>, ContextError> {
        match self {
            Self::External(inner) => inner.contribute(req),
        }
    }
}

fn request() -> ContextRequest {
    ContextRequest::new(
        SessionId::new(),
        TurnId::new(),
        PresetId::new(),
        1,
        WorkspaceId::parse("workspace-a").unwrap(),
        "/workspace",
    )
}

#[test]
fn trait_object_and_enum_dispatch_are_equivalent() {
    let req = request();
    let boxed: Box<dyn ContextContributor> = Box::new(FakeContributor);

    let via_trait_object = dispatch_contributor(&*boxed, &req).unwrap();
    let via_enum = dispatch_contributor(&Wrapped::External(boxed), &req).unwrap();

    // AC-2: the enum wrapper delegates to the same contributor, so metadata and
    // segments are indistinguishable.
    let wrapped = Wrapped::External(Box::new(FakeContributor));
    assert_eq!(wrapped.id(), FakeContributor.id());
    assert_eq!(wrapped.priority(), FakeContributor.priority());
    assert_eq!(wrapped.budget_class(), FakeContributor.budget_class());

    assert_eq!(via_trait_object, via_enum);
    assert_eq!(
        serde_json::to_vec(&via_trait_object).unwrap(),
        serde_json::to_vec(&via_enum).unwrap()
    );
}

#[test]
fn dispatch_of_identical_input_is_deterministic() {
    let req = request();
    let contributor = FakeContributor;

    let first = dispatch_contributor(&contributor, &req).unwrap();
    let second = dispatch_contributor(&contributor, &req).unwrap();

    // AC-12: no ordering, dedupe, or rendering happens here, so two calls with
    // the same input must be equal and byte-identical.
    assert_eq!(first, second);
    assert_eq!(
        serde_json::to_vec(&first).unwrap(),
        serde_json::to_vec(&second).unwrap()
    );
}

#[test]
fn segment_channels_follow_kind() {
    assert_eq!(SegmentKind::History.channel(), SegmentChannel::History);
    assert_eq!(SegmentKind::SkillCatalog.channel(), SegmentChannel::System);
}

#[test]
fn every_kind_maps_to_exactly_one_channel() {
    let mut system = Vec::new();
    let mut snapshot = Vec::new();
    let mut history = Vec::new();

    for kind in SegmentKind::ALL {
        match kind.channel() {
            SegmentChannel::System => system.push(kind),
            SegmentChannel::Snapshot => snapshot.push(kind),
            SegmentChannel::History => history.push(kind),
        }
    }

    // Exact sets, not just counts: a kind moved to the wrong channel fails.
    assert_eq!(
        system,
        vec![
            SegmentKind::SafetyPreamble,
            SegmentKind::BasePrompt,
            SegmentKind::AgentInstructions,
            SegmentKind::SubagentProtocol,
            SegmentKind::PresetInstructions,
            SegmentKind::SkillCatalog,
        ]
    );
    assert_eq!(
        snapshot,
        vec![
            SegmentKind::Experience,
            SegmentKind::WorkspaceMemory,
            SegmentKind::UserMemory,
            SegmentKind::ExternalKnowledge,
            SegmentKind::RuntimeContext,
            SegmentKind::ActiveTodos,
            SegmentKind::GoalRound,
            SegmentKind::PolicyContext,
            SegmentKind::CompactionSummary,
            SegmentKind::GroupBacklog,
        ]
    );
    assert_eq!(
        history,
        vec![SegmentKind::History, SegmentKind::ToolResults]
    );

    // Every kind lands in exactly one bucket and no kind is missing; the
    // channel function is total over ALL.
    let partitioned = system.len() + snapshot.len() + history.len();
    assert_eq!(partitioned, SegmentKind::ALL.len());
    assert_eq!(system.len(), 6);
    assert_eq!(snapshot.len(), 10);
    assert_eq!(history.len(), 2);
}

#[test]
fn segment_orders_are_fixed() {
    assert_eq!(SegmentKind::WorkspaceMemory.order(), 1_100);
    assert_eq!(SegmentKind::RuntimeContext.order(), 900);
    assert_eq!(SegmentKind::GoalRound.order(), 940);
    assert_eq!(SegmentKind::ActiveTodos.order(), 950);
    assert_eq!(SegmentKind::CompactionSummary.order(), 1_600);
    assert_eq!(SegmentKind::SubagentProtocol.order(), 350);
    assert_eq!(
        SegmentKind::SubagentProtocol.channel(),
        SegmentChannel::System
    );
    assert_eq!(SegmentKind::SubagentProtocol.as_str(), "subagent_protocol");
    assert_eq!(
        SegmentKind::RuntimeContext.channel(),
        SegmentChannel::Snapshot
    );
    assert_eq!(
        SegmentKind::CompactionSummary.channel(),
        SegmentChannel::Snapshot
    );
    assert_eq!(SegmentKind::GroupBacklog.order(), 1_450);
    assert_eq!(SegmentKind::ALL.len(), 18);
}

#[test]
fn segment_new_copies_channel_from_kind() {
    // One kind per channel: constructing a segment never disagrees with the
    // channel its kind declares.
    for kind in [
        SegmentKind::SafetyPreamble,
        SegmentKind::Experience,
        SegmentKind::ToolResults,
    ] {
        let segment = Segment::new(kind, "source", "content", 5, BudgetClass::Fixed, false);
        assert_eq!(segment.kind, kind);
        assert_eq!(segment.channel, kind.channel());
    }
}
