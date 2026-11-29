//! The kernel side of the channel plane (spec 110).
//!
//! The adapter contract lives in `rsia-channel`; this module holds the
//! process state the kernel needs on top of it: the configured bot settings the
//! adapters read, the lookup the channel ingress uses to reach the adapter
//! for one bot, and the runtime that supervises them.

use rsia_core::tools::output::default_policy;
use rsia_extension::tool::output::{RedactionMode, RedactionPolicy, SourceKind};

pub mod addressing;
pub mod approval;
pub mod backlog;
pub mod commands;
pub mod draft;
pub mod events;
pub mod factory;
pub mod ingress;
pub mod labels;
pub mod members;
pub mod methods;
pub mod outbox;
pub mod pairing;
pub mod queues;
pub mod reactions;
pub mod registry;
pub mod scope;
pub mod service;
pub mod settings;
pub mod shared_dir;

/// The redaction policy every channel body crosses before it leaves the process.
///
/// The outbox and the live draft share it so a streamed card and a queued part
/// can never disagree about what is a secret.
#[must_use]
pub fn redaction_policy() -> RedactionPolicy {
    default_policy(SourceKind::Structured, RedactionMode::Sentinel)
}
