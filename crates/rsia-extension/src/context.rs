//! Context contribution requests and segments.
//!
//! A `ContextContributor` answers one request with a flat list of `Segment`s.
//! Ordering, deduplication, rendering, and budget truncation belong to the
//! context pipeline (features 34 and 35), not to the seam: dispatch only calls
//! `contribute` and returns its result unchanged.
//!
//! Each segment's channel is derived from its kind by `Segment::new`, so the
//! normal construction path cannot place content in a channel its kind does
//! not own. The struct is not closed, though: a struct literal, a derived
//! deserialization, or assigning `segment.channel` afterwards can bypass the
//! derivation. Callers that build segments by hand should prefer `new()` and
//! keep `kind` and `channel` consistent; the pipeline treats a mismatch as a
//! caller bug rather than repairing it.

use std::sync::Arc;

use rsia_protocol::{MessageId, PresetId, PromptMode, PromptRole, SessionId, TurnId, WorkspaceId};
use serde::{Deserialize, Serialize};

use crate::enums::BudgetClass;
use crate::error::ContextError;
use crate::ids::ContributorId;
use crate::snapshot::{InstructionSnapshot, MemorySnapshot, RuntimeSnapshot, SkillSnapshot};

macro_rules! segment_enum {
    (
        $(#[$meta:meta])*
        $name:ident {
            $($variant:ident => $wire:literal),+ $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $name {
            $($variant),+
        }

        impl $name {
            /// Every variant, in declaration order.
            pub const ALL: [Self; segment_enum!(@count $($variant)+)] = [$(Self::$variant),+];

            /// The `snake_case` wire name of this variant.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $wire),+
                }
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
    (@count $($variant:ident)+) => {
        <[()]>::len(&[$(segment_enum!(@unit $variant)),+])
    };
    (@unit $variant:ident) => {
        ()
    };
}

segment_enum! {
    /// What a segment contributes to the prompt.
    SegmentKind {
        SafetyPreamble => "safety_preamble",
        BasePrompt => "base_prompt",
        AgentInstructions => "agent_instructions",
        SubagentProtocol => "subagent_protocol",
        PresetInstructions => "preset_instructions",
        SkillCatalog => "skill_catalog",
        Experience => "experience",
        WorkspaceMemory => "workspace_memory",
        UserMemory => "user_memory",
        ExternalKnowledge => "external_knowledge",
        RuntimeContext => "runtime_context",
        ActiveTodos => "active_todos",
        GoalRound => "goal_round",
        PolicyContext => "policy_context",
        CompactionSummary => "compaction_summary",
        GroupBacklog => "group_backlog",
        History => "history",
        ToolResults => "tool_results",
    }
}

impl SegmentKind {
    /// The channel this kind is rendered into.
    ///
    /// The mapping is fixed by feature 34: system prompt kinds, then snapshot
    /// kinds, then conversation history kinds. It is deliberately exhaustive
    /// so a new kind must choose a channel.
    #[must_use]
    pub const fn channel(self) -> SegmentChannel {
        match self {
            Self::SafetyPreamble
            | Self::BasePrompt
            | Self::AgentInstructions
            | Self::SubagentProtocol
            | Self::PresetInstructions
            | Self::SkillCatalog => SegmentChannel::System,
            Self::Experience
            | Self::WorkspaceMemory
            | Self::UserMemory
            | Self::ExternalKnowledge
            | Self::RuntimeContext
            | Self::ActiveTodos
            | Self::GoalRound
            | Self::PolicyContext
            | Self::CompactionSummary
            | Self::GroupBacklog => SegmentChannel::Snapshot,
            Self::History | Self::ToolResults => SegmentChannel::History,
        }
    }

    /// Position in the prompt, fixed by feature 34.
    #[must_use]
    pub const fn order(self) -> u16 {
        match self {
            Self::SafetyPreamble => 100,
            Self::BasePrompt => 200,
            Self::AgentInstructions => 300,
            Self::SubagentProtocol => 350,
            Self::PresetInstructions => 400,
            Self::SkillCatalog => 500,
            Self::RuntimeContext => 900,
            Self::GoalRound => 940,
            Self::ActiveTodos => 950,
            Self::Experience => 1_000,
            Self::WorkspaceMemory => 1_100,
            Self::UserMemory => 1_300,
            Self::ExternalKnowledge => 1_400,
            Self::PolicyContext => 1_500,
            Self::CompactionSummary => 1_600,
            Self::GroupBacklog => 1_450,
            Self::History => 2_000,
            Self::ToolResults => 2_100,
        }
    }
}

/// One pending group message frozen into the turn's backlog snapshot.
///
/// The backlog is what group members said while the bot was not addressed. It
/// is context, never a user turn: the daemon freezes it at dequeue, the
/// contributor renders it into one `GroupBacklog` snapshot segment, and it is
/// never written to session history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BacklogEntry {
    /// The member's display label, as the channel reported it.
    pub sender: String,
    /// The message body.
    pub text: String,
}

/// The path facts a group prompt may show (spec 110.2 §3.3).
///
/// Task 14 renders these; the type lives here so the frozen request can carry
/// them without the daemon owning a prompt type.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupPathDisplay {
    /// The working directory the prompt shows, never a host path.
    pub cwd: String,
    /// The workspace roots the prompt shows, never host paths.
    pub roots: Vec<String>,
}

segment_enum! {
    /// Where in the assembled prompt a segment is rendered.
    SegmentChannel {
        System => "system",
        Snapshot => "snapshot",
        History => "history",
    }
}

/// One unit of context produced by a contributor.
///
/// Fields are public and the struct is not `#[non_exhaustive]`: the pipeline
/// builds segments in struct literals too. Ordering is left to the pipeline;
/// `Segment` intentionally has no `Ord` implementation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Segment {
    /// What this segment contributes.
    pub kind: SegmentKind,
    /// Where the segment renders, derived from `kind`.
    pub channel: SegmentChannel,
    /// Which contributor or sub-source produced the segment.
    pub source: String,
    /// The rendered text.
    pub content: String,
    /// Higher values are kept first when the budget is tight.
    pub priority: u16,
    /// How the budget may treat this segment.
    pub budget_class: BudgetClass,
    /// Whether the pipeline may shrink the content instead of dropping it.
    pub compressible: bool,
}

impl Segment {
    /// Builds a segment, deriving `channel` from `kind`.
    #[must_use]
    pub fn new(
        kind: SegmentKind,
        source: impl Into<String>,
        content: impl Into<String>,
        priority: u16,
        budget_class: BudgetClass,
        compressible: bool,
    ) -> Self {
        Self {
            kind,
            channel: kind.channel(),
            source: source.into(),
            content: content.into(),
            priority,
            budget_class,
            compressible,
        }
    }
}

/// How the current turn supplies its snapshot channel (p38.0 §3.4).
///
/// `Inline` is the p34/p35 behaviour and stays the default, so an existing
/// call site keeps producing byte-identical output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotInput {
    /// Render the `Snapshot` channel during the build and charge its tokens.
    Inline,
    /// The snapshot already sits in history: render nothing, charge nothing.
    MaterializedInHistory,
    /// The turn will append this text as its trailing snapshot message.
    Candidate {
        /// The text the kernel will send.
        text: String,
        /// The id of the message the kernel will append.
        message_id: MessageId,
    },
}

/// Everything a contributor needs to answer one context request.
///
/// Non-exhaustive: the kernel may add fields (locale, model window, budget)
/// without breaking extension code, which builds this type through `new`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ContextRequest {
    /// The session being served.
    pub session_id: SessionId,
    /// The turn being served.
    pub turn_id: TurnId,
    /// The active preset.
    pub preset_id: PresetId,
    /// The preset revision, so a contributor can invalidate cached output.
    pub preset_generation: u64,
    /// The workspace the session runs in.
    pub workspace_id: WorkspaceId,
    /// The current working directory.
    pub cwd: String,
    /// The frozen instruction files (feature 37).
    pub instructions: Arc<InstructionSnapshot>,
    /// The frozen skill catalog (feature 37).
    pub skills: Arc<SkillSnapshot>,
    /// The workspace memory snapshot (spec 128), frozen at turn start.
    #[serde(default)]
    pub memory: Arc<MemorySnapshot>,
    /// The user profile (`R/USER.md`), frozen at turn start.
    ///
    /// `None` when the daemon found no profile; blank text emits no segment.
    /// It is Snapshot-channel content, read once by the daemon and never by a
    /// contributor.
    #[serde(default)]
    pub user: Option<String>,
    /// Runtime facts frozen at turn start (feature 37).
    pub runtime: RuntimeSnapshot,
    /// Whether the `skill.manage` tool is visible to the model (feature 44).
    pub skill_tool_visible: bool,
    /// Whether the runtime context segment is produced (feature 86, default on).
    pub include_runtime_context: bool,
    /// Whether the policy context segment is produced (feature 86, default on).
    pub include_policy_context: bool,
    /// How the snapshot channel is supplied this turn (p38.0 §3.4).
    pub snapshot: SnapshotInput,
    /// How much of the assembled context the prompt carries.
    pub prompt_mode: PromptMode,
    /// Which prompt role the turn runs as (spec 87.1).
    #[serde(default)]
    pub role: PromptRole,
    /// The group backlog frozen at dequeue (spec 110.2 §3.3).
    ///
    /// Empty for every non-group turn.
    #[serde(default)]
    pub group_backlog: Vec<BacklogEntry>,
    /// The display paths a group prompt may show (spec 110.2 §3.3).
    ///
    /// `None` for every non-group turn. When present, the runtime context
    /// renders these instead of the real `cwd` and workspace roots, so no host
    /// path reaches a group prompt.
    #[serde(default)]
    pub group_paths: Option<GroupPathDisplay>,
}

impl ContextRequest {
    /// Builds a request from the identifiers and path the kernel knows.
    ///
    /// The snapshots start empty and the flags take their defaults; use
    /// [`Self::with_snapshots`] and [`Self::with_flags`] to set them.
    #[must_use]
    pub fn new(
        session_id: SessionId,
        turn_id: TurnId,
        preset_id: PresetId,
        preset_generation: u64,
        workspace_id: WorkspaceId,
        cwd: impl Into<String>,
    ) -> Self {
        Self {
            session_id,
            turn_id,
            preset_id,
            preset_generation,
            workspace_id,
            cwd: cwd.into(),
            instructions: Arc::new(InstructionSnapshot::default()),
            skills: Arc::new(SkillSnapshot::default()),
            memory: Arc::new(MemorySnapshot::default()),
            user: None,
            runtime: RuntimeSnapshot::default(),
            skill_tool_visible: false,
            include_runtime_context: true,
            include_policy_context: true,
            snapshot: SnapshotInput::Inline,
            prompt_mode: PromptMode::Composed,
            role: PromptRole::Parent,
            group_backlog: Vec::new(),
            group_paths: None,
        }
    }

    /// Replaces the group backlog, leaving everything else alone.
    #[must_use]
    pub fn with_group_backlog(self, group_backlog: Vec<BacklogEntry>) -> Self {
        Self {
            group_backlog,
            ..self
        }
    }

    /// Replaces the group path display, leaving everything else alone.
    #[must_use]
    pub fn with_group_paths(self, group_paths: Option<GroupPathDisplay>) -> Self {
        Self {
            group_paths,
            ..self
        }
    }

    /// Replaces the snapshot input mode, leaving everything else alone.
    #[must_use]
    pub fn with_snapshot(self, snapshot: SnapshotInput) -> Self {
        Self { snapshot, ..self }
    }

    /// Replaces the three frozen snapshots, leaving identifiers and flags alone.
    #[must_use]
    pub fn with_snapshots(
        self,
        instructions: Arc<InstructionSnapshot>,
        skills: Arc<SkillSnapshot>,
        runtime: RuntimeSnapshot,
    ) -> Self {
        Self {
            instructions,
            skills,
            runtime,
            ..self
        }
    }

    /// Sets the visibility and inclusion flags, leaving everything else alone.
    #[must_use]
    pub fn with_flags(
        self,
        skill_tool_visible: bool,
        include_runtime_context: bool,
        include_policy_context: bool,
        prompt_mode: PromptMode,
    ) -> Self {
        Self {
            skill_tool_visible,
            include_runtime_context,
            include_policy_context,
            prompt_mode,
            ..self
        }
    }

    /// Replaces the prompt role, leaving everything else alone.
    #[must_use]
    pub fn with_role(self, role: PromptRole) -> Self {
        Self { role, ..self }
    }

    /// Replaces the workspace memory snapshot, leaving everything else alone.
    #[must_use]
    pub fn with_memory(self, memory: Arc<MemorySnapshot>) -> Self {
        Self { memory, ..self }
    }

    /// Replaces the user profile, leaving everything else alone.
    #[must_use]
    pub fn with_user(self, user: Option<String>) -> Self {
        Self { user, ..self }
    }
}

/// An extension that supplies context to a turn.
///
/// Exactly four methods: identity, ordering, budget class, and the synchronous
/// contribution. The kernel owns ordering and budget policy, so a contributor
/// only describes itself and produces segments.
pub trait ContextContributor: Send + Sync {
    /// The identifier this contributor registers under.
    fn id(&self) -> ContributorId;

    /// Ties between contributors; higher values are asked first.
    fn priority(&self) -> u16;

    /// How the budget may treat this contributor's output as a whole.
    fn budget_class(&self) -> BudgetClass;

    /// Produces this turn's segments.
    ///
    /// # Errors
    ///
    /// Returns `ContextError` when the contributor cannot answer.
    fn contribute(&self, req: &ContextRequest) -> Result<Vec<Segment>, ContextError>;
}

/// Calls a contributor through a trait object.
///
/// Exists so trait-object and wrapper-enum dispatch share one code path: the
/// call sequence, error propagation, and returned order are identical.
///
/// # Errors
///
/// Propagates `ContextError` from [`ContextContributor::contribute`] unchanged.
pub fn dispatch_contributor(
    contributor: &dyn ContextContributor,
    req: &ContextRequest,
) -> Result<Vec<Segment>, ContextError> {
    contributor.contribute(req)
}
