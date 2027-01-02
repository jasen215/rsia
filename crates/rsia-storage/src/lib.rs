//! Storage layer: paths, event logs, indexes, and idempotency records.

pub mod blob;
pub mod channel;
pub mod cron;
pub mod event_log;
pub mod idempotency;
pub mod idempotency_sqlite;
pub mod index;
pub mod log_record;
pub mod paths;
pub mod permissions;
pub mod read_records;
pub mod registry;
pub mod search;
pub mod session_import;
pub mod session_row;
pub mod turn_context;
pub mod turn_usage;
pub mod workspace_lease;

pub use blob::BlobStore;
pub use event_log::{
    EventIndex, JsonlEventStore, LocatedEvent, LogLocation, ReplayPage, SEGMENT_MAX_BYTES,
    SEGMENT_MAX_EVENTS, SegmentPolicy,
};
pub use idempotency::{IdempotencyStore, IdempotentCommand, MemoryIdempotencyStore, execute};
pub use idempotency_sqlite::SqliteIdempotencyStore;
pub use index::{ConfigPublicationRow, PermissionPresetRow};
pub use index::{
    MIGRATIONS, Migration, Migration0001, Migration0002, Migration0003, Migration0004,
    Migration0005, Migration0006, Migration0007, Migration0008, Migration0009, Migration0010,
    Migration0011, Migration0012, Migration0013, Migration0014, Migrator, SCHEMA_VERSION,
    SqliteIndex,
};
pub use log_record::{
    LOG_RECORDS_DIR, LOG_RETENTION_DAYS, LOG_SEGMENT_MAX_BYTES, LevelFilter, LogCounts, LogRecord,
    LogStore, log_redaction_policy,
};
pub use paths::{DataPaths, LayoutError, Overrides, Platform, PlatformEnv, resolve, resolve_with};
pub use permissions::{RuleEnvironmentOwned, RuleFileStore, RuleFileWrite, RuleStoreError};
pub use read_records::SqliteReadRecordStore;
pub use search::SqliteSessionSearch;
pub use session_import::{ImportReport, import_session_rows};
pub use session_row::{record_turn_end, session_status};
pub use turn_context::SqliteTurnContextStore;
pub use turn_usage::{
    BackfillReport, LoadedTurns, TurnUsageRecord, backfill_turn_usage, load_session_usage,
    load_turn_usage, next_turn_idx, record_turn_usage,
};
pub use workspace_lease::{
    DEFAULT_LEASE_TTL, LeaseError, LeaseId, LeaseManager, LeaseMode, SqliteLeaseManager,
    WorkspaceLease,
};
