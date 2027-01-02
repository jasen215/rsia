//! Persistent permission rule files (spec 45.2 §3.2).
//!
//! The rule model, matching, and validation are pure and live in
//! [`rsia_core::permissions`]. This module is the only writer of the two rule
//! files: `permissions.toml` at the data root (user scope) and
//! `workspaces/<workspace_id>/PERMISSIONS.toml` (project scope).
//!
//! A file is never inside a workspace checkout, so an agent holding a write
//! capability cannot rewrite its own permissions. Writes take an advisory lock
//! on `<file>.lock`, re-read the current revision, and publish atomically.

mod file;

pub use file::{RuleEnvironmentOwned, RuleFileStore, RuleFileWrite, RuleStoreError};
