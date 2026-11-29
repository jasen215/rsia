//! The context pipeline for the turn context (spec 34).
//!
//! `scan_instructions` is the only part of the context pipeline that reads
//! disk; `build` and rendering stay pure. Discovery runs once per turn
//! (spec 37 rule 11) and never fails the turn.

use std::cmp::Ordering;

pub mod active_todos;
pub mod attachment;
pub mod backlog;
pub mod budget;
pub mod build;
pub(crate) mod canonical;
pub use canonical::{blob_of, canonical_json, request_content_hash};
pub mod compaction;
pub use compaction::{
    CompactionError, CompactionPolicy, CompactionResult, SummarizerKind, Trigger, TriggerPoint,
    latest_summary,
};
pub mod contributors;
pub mod cost;
pub mod error;
pub mod estimate;
pub mod goal;
pub mod goal_round;
pub mod instructions;
pub mod model_limits;
pub mod prefix;
pub mod preset;
pub mod records;
pub mod render;
pub mod skill_tool;
pub mod skills;
pub mod turn_context;
pub mod wire;

pub use active_todos::{
    ITEM_TRUNCATED, MAX_ITEM_CHARS, MAX_ITEMS, TODOS_TRUNCATED, active_todos_changed,
    render_active_todos,
};
pub use attachment::{ATTACHMENT_TEXT_LIMIT, expand_text_attachments, rendered_text_attachment};
pub use backlog::{GROUP_BACKLOG_HEADER, backlog_content_token_cap, render_group_backlog};
pub use budget::{
    BudgetInput, BudgetRef, BudgetShortfall, BuiltContext, ContextBudget, ContextBudgetError,
    ContextBudgetOverrides, GROUP_BACKLOG_TOKEN_CAP, HistoryEntry, HistoryPin, HistoryPolicy,
    PinRender, build_budgeted_context,
};
pub use build::{ContextDiagnostics, build, build_with_diagnostics};
pub use contributors::{
    ActiveTodosContributor, AgentInstructionsContributor, CompactionSummaryContributor,
    GroupBacklogContributor, RuntimeContextContributor, SkillCatalogContributor,
    UserMemoryContributor, WorkspaceMemoryContributor,
};
pub use cost::*;
pub use error::ContextBuildError;
pub use estimate::estimate_tokens;
pub use goal::{
    CURRENT_TASK_EXCERPT_BYTES, GOAL_EXCERPT_BYTES, GOAL_PIN_MAX_BYTES, GoalAnchor, PIN_FRAME,
    branch_history, derive_goal, first_substantive_user_text, goal_excerpt, history_pin,
    is_substantive_user_message, message_text as goal_message_text, normalize_user_text,
    substantive_user_texts,
};
pub use goal_round::render_goal_round;
pub use instructions::{InstructionBinding, WorkspaceInstructionBinding, scan_instructions};
pub use preset::{PresetInstructionsError, validate_preset_instructions};
pub use records::{DedupRecord, TruncationReason, TruncationRecord};
pub use render::{
    COMPACTION_INTRO, SKILL_CATALOG_INTRO, SNAPSHOT_EMPTY, SNAPSHOT_INTRO, render_snapshot,
    render_system,
};
pub use skill_tool::{
    SkillAction, SkillManageArgs, SkillManageOutput, SkillSummary, execute_skill_manage,
    skill_manage_spec,
};
pub use skills::{
    SkillLimits, SkillRoots, merge_skill_snapshots, merge_skill_snapshots_with_roots,
    scan_skill_root, scan_skills, scan_skills_with_limits,
};
pub use turn_context::{
    Blob, FrozenPayload, FrozenPayloadError, FrozenPrompt, PROMPT_CONTEXT_SCHEMA,
    PayloadInstruction, PayloadSkill, ProviderConfigDigest, host_iana_time_zone,
    provider_config_digest,
};

/// Strips a leading UTF-8 BOM, if present.
pub(crate) fn strip_bom(bytes: &[u8]) -> &[u8] {
    bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes)
}

/// The shared segment key used by `build`'s full sort and `render`'s
/// single-channel sort: `(kind.order(), priority, source)`, all ascending.
pub(crate) fn cmp_segment_key(
    a: &rsia_extension::Segment,
    b: &rsia_extension::Segment,
) -> Ordering {
    a.kind
        .order()
        .cmp(&b.kind.order())
        .then(a.priority.cmp(&b.priority))
        .then(a.source.cmp(&b.source))
}
