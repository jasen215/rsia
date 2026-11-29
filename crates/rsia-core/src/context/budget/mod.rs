//! Context budget configuration, allocation, and deterministic truncation
//! (spec 35).
//!
//! `types` holds the configuration, result types, and their pure validations;
//! `build` performs the four allocation steps, assembly, and hashing.
//! `truncate`, `instructions`, `catalog`, and `history` are the sub-budget
//! planners that `build` calls.

pub(crate) mod build;
pub(crate) mod catalog;
pub mod error;
pub(crate) mod history;
pub(crate) mod instructions;
pub mod truncate;
pub mod types;

pub use build::{GROUP_BACKLOG_TOKEN_CAP, build_budgeted_context};
pub use error::{BudgetShortfall, ContextBudgetError};
pub use truncate::{TRUNCATION_GUIDANCE, TruncatedText, truncate_to_tokens};
pub use types::{
    BudgetInput, BudgetRef, BuiltContext, ContextBudget, ContextBudgetOverrides, HistoryEntry,
    HistoryPin, HistoryPolicy, PinRender,
};
