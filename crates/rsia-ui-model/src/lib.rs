//! Shared semantic model for the terminal and Web projections of a session.
//!
//! See spec 60.0 §4 for the data contract. This crate depends only on
//! `rsia-protocol` and the workspace `tracing` layer; it contains no terminal
//! or rendering types.

pub mod facts;
pub mod map;
pub mod project;
pub mod reducer;
pub mod selectors;
pub mod tool;
pub mod types;
pub mod window;
pub mod wire;

pub use facts::{apply_facts, apply_patch};
pub use map::{ApplyReport, Mapper};
pub use reducer::{apply, apply_node, sort_nodes};
pub use selectors::{TodoCounts, context_percent, current_todo, todo_counts};
pub use types::*;
pub use window::{DEFAULT_CAP, EXPANDED_CAP, UiWindow, merge_older};
pub use wire::{UiDecodeError, from_wire};
