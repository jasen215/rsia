//! The slash-command contract (spec 60.1).
//!
//! This crate is pure data and pure functions: it owns the descriptor shape,
//! the fixed command table, and alias resolution. It never touches a terminal,
//! a session, or the protocol; the TUI decides what each command means.

pub mod bang;
pub mod completion;
pub mod help;
pub mod parse;
pub mod skill;
pub mod table;

pub use bang::{BangInput, parse_bang};
pub use completion::{
    Completion, CompletionEdit, SkillParameter, argument_completions, argument_token,
    command_argument, completion_replacement, completions, effort_completions,
};
pub use help::{command_detail_lines, command_detail_lines_for, command_help_lines};
pub use parse::{CommandInput, ParseError, ParsedCommand, parse};
pub use skill::{is_skill_candidate, skill_invocation};
pub use table::*;
