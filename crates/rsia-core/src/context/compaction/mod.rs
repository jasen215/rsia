//! Compaction policy and the pure compaction contract types (spec 65).
//!
//! Summary generation and committing the event live in later modules; this
//! one owns the configuration, the two ratio thresholds, the result shape,
//! boundary selection, and the last-summary read.

pub mod boundary;
pub mod policy;
pub mod rules;
pub mod summary;
pub mod summary_input;

pub use boundary::{BoundaryError, BoundaryPlan, select_boundary};
pub use policy::{
    CompactionError, CompactionPolicy, CompactionResult, SummarizerKind, Trigger, TriggerPoint,
    latest_summary,
};
pub use rules::{RuleSummaryInput, rule_summary, strip_stale_todo_sections};
pub use summary::{
    INJECTION_GUARD, MODEL_HEADINGS, OMISSION_NOTICE, SUMMARY_HEADINGS, SummaryLimits,
    SummaryReject, assemble_model_summary, build_summary_instruction, goal_body,
    merge_user_messages, redact_summary, summary_hash, validate_summary,
};
pub use summary_input::{
    SummaryInput, SummaryInputError, SummaryWindow, build_summary_input, select_summary_messages,
};
