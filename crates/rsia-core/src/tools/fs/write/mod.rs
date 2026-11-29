//! The `fs.write` and `fs.edit` tools (spec 50).
//!
//! This module holds the pre-write hash and whole-file read, the read-baseline
//! gate, atomic commit, edit matching, per-file locks, the lease and event
//! ports, and the post-write baseline bookkeeping.

mod baseline;
mod bookkeeping;
mod commit;
mod edit;
mod hash;
pub mod hook;
pub mod lease;
pub mod lock;

pub use baseline::{require_write_baseline, write_baseline_record};
pub use bookkeeping::update_after_write;
pub use commit::{CommitHooks, CommitOutcome, CommitRequest, NoCommitHooks, commit};
pub use edit::{EditOutcome, apply_edit};
pub use hash::{
    WholeFile, WholeHooks, hash_bytes, line_count, read_whole_file_hashed,
    read_whole_file_hashed_with_hooks,
};
pub use hook::{FsWritePolicyHook, force_write_summary};
pub use lease::{FileChangeSink, LeaseError, SinkError, WriteLease};
pub use lock::WriteLocks;
