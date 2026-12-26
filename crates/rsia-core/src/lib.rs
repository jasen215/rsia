//! rsia-core: the pure domain layer.

pub mod command_profile;
pub mod config;
pub mod context;
pub mod cron;
pub mod delegation;
pub mod domain;
pub mod git;
pub mod goal;
pub mod host_ssh;
pub mod memory;
pub mod permissions;
pub mod process;
pub mod sandbox;
pub mod security;
pub mod sse;
pub mod storage;
pub mod surface;
pub mod todo;
pub mod tools;
pub mod turn;

pub use storage::{EventStore, StorageError};

/// The security capability seam (spec 27), re-exported so `rsia-storage` can
/// reach it without depending on `rsia-extension` in production.
///
/// This is distinct from `rsia_protocol::Capability`, which models client
/// capabilities (`approval`, `wasm`, ...), not tool security capabilities.
pub use rsia_extension::Capability;

/// Redaction types the storage layer needs to write structured log records
/// (spec 66). Re-exported for the same reason as [`Capability`]: `rsia-storage`
/// must not depend on `rsia-extension` in production, but the log record's
/// `redaction` field and the writer's policy are the feature 46 primitives.
pub use rsia_extension::tool::output::{
    RedactionHit, RedactionKind, RedactionMode, RedactionPolicy, SourceKind,
};
