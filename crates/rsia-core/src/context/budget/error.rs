//! Budget errors and the shortfall payload (spec 35 §3).
//!
//! A budget build can fail because the window has no room for input, because
//! a configuration value is invalid, or because the upstream context build
//! failed. All three fold into [`ContextBudgetError`] so the caller handles
//! one error type.

use thiserror::Error;

use crate::context::error::ContextBuildError;

/// The AppendOnly path exceeded the effective budget.
pub const APPEND_ONLY_OVERFLOW: &str = "append-only history exceeds the effective budget";

/// A configured fixed history cap is below the complete history.
pub const CONFIGURED_HISTORY_CAP: &str = "configured history cap requires trimming";

/// How far short a budget allocation fell, used by `ContextBudgetTooSmall`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetShortfall {
    /// A stable, human-readable reason the allocation could not be satisfied.
    pub reason: &'static str,
    /// The amount required to satisfy the allocation.
    pub needed: usize,
    /// The amount actually available after reserved output and slack.
    pub available: usize,
    /// The number of tools, when a tool table drove the shortfall.
    pub tool_count: Option<usize>,
    /// The serialized tool-table size in bytes, when a tool table drove it.
    pub tool_table_bytes: Option<usize>,
}

/// Why assembling the budgeted turn context failed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ContextBudgetError {
    /// The upstream context build failed; the budget was never reached.
    #[error(transparent)]
    Build(#[from] ContextBuildError),
    /// The window or configuration leaves no room to build a context.
    #[error("context budget is too small: {0:?}")]
    ContextBudgetTooSmall(BudgetShortfall),
    /// Append-only history exceeds the effective budget and may be trimmed.
    #[error("history exceeds the effective budget: {0:?}")]
    HistoryOverflow(BudgetShortfall),
    /// A configured value is outside the allowed range.
    #[error("invalid budget configuration for `{field}`: {value}")]
    ConfigInvalid {
        /// The name of the offending field.
        field: &'static str,
        /// The rejected value.
        value: usize,
    },
}

impl ContextBudgetError {
    /// Whether emergency trimming could resolve this failure.
    #[must_use]
    pub fn is_history_overflow(&self) -> bool {
        matches!(self, Self::HistoryOverflow(_))
    }
}
