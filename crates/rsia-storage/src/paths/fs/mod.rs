//! Filesystem access for the data root: kind classification and the writer.
//!
//! Feature 19 refuses to start on a network mount, because SQLite and the lock
//! file are unsafe there. [`FsProbe`] answers "what filesystem backs this path"
//! from the mount table; [`PlatformFs`] is the only writer of the data root, and
//! every file it writes lands atomically through a sibling temporary file.

mod kind;
mod write;

pub use kind::{FsKind, FsProbe, SystemProbe, classify, fs_type_from_mounts};
pub use write::PlatformFs;
pub(crate) use write::{create_dir_all_private, sync_dir};

pub(in crate::paths) use kind::deepest_existing_ancestor;
