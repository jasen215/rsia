//! The `fs.read`, `fs.list`, `fs.write`, and `fs.edit` tools (specs 49 and 50).
//!
//! This module holds the wire arguments, the read record kept for spec 50's
//! write gate, the coverage merge rule, the shared atomic commit protocol, and
//! the error normalization the model sees.

pub mod coverage;
mod edit_tool;
pub mod error;
pub mod list;
pub mod list_tool;
pub mod path;
pub mod platform;
pub mod provider;
pub mod read;
pub mod read_tool;
pub mod secret;
pub mod sniff;
pub mod store;
pub mod types;
pub mod write;
mod write_tool;

pub use coverage::merge_coverage;
pub use edit_tool::{FS_EDIT_MAX_OUTPUT_BYTES, execute_fs_edit};
pub use error::FsError;
pub use list::{ListOutput, ListRequest, list_directory};
pub use list_tool::{FS_LIST_MAX_OUTPUT_BYTES, execute_fs_list};
pub use path::{FsRoots, ResolvedPath, WriteTarget};
pub use platform::{FileIdentity, FileStamp};
pub use provider::{
    FS_EDIT_ID, FS_EDIT_NAME, FS_LIST_ID, FS_LIST_NAME, FS_READ_ID, FS_READ_NAME, FS_WRITE_ID,
    FS_WRITE_NAME, FsToolProvider, fs_edit_spec, fs_list_spec, fs_read_spec, fs_tool_specs,
    fs_write_spec,
};
pub use read::{
    BinaryInfo, ReadHooks, ReadOutcome, ReadRequest, digest_current, read_file, read_file_beneath,
    read_file_with_hooks,
};
pub use read_tool::{FS_READ_MAX_OUTPUT_BYTES, execute_fs_read};
pub use sniff::{is_binary_name, media_type_for};
pub use store::{
    ExternalReadEvent, ExternalReadSink, FsToolConfig, NoopExternalReadSink, ReadRecordStore,
    ReadStoreError,
};
pub use types::{
    BINARY_SNIFF_BYTES, CoverageInput, DEFAULT_LIST_DEPTH, DEFAULT_MAX_CAPTURE_BYTES, FsEditArgs,
    FsListArgs, FsReadArgs, FsWriteArgs, HASH_BUFFER_BYTES, LIST_ENTRY_LIMIT, MAX_EDIT_FILE_BYTES,
    MAX_LIST_DEPTH, MAX_WRITE_BYTES, ReadCoverage, ReadRecord, WINDOWS_RENAME_RETRY_LIMIT,
    WRITE_HASH_BUFFER_BYTES, WriteOperation, WriteOutcome,
};
pub use write::{
    CommitHooks, CommitOutcome, CommitRequest, FileChangeSink, LeaseError, NoCommitHooks,
    SinkError, WholeFile, WholeHooks, WriteLease, WriteLocks, commit, hash_bytes, line_count,
    read_whole_file_hashed, read_whole_file_hashed_with_hooks, require_write_baseline,
    update_after_write, write_baseline_record,
};
pub use write_tool::{FS_WRITE_MAX_OUTPUT_BYTES, execute_fs_write};
