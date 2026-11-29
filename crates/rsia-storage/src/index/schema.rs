//! The v1 SQLite schema: the 28 tables of spec 05 §5 and the six named indexes.
//!
//! Every table here is an index or metadata surface that can be rebuilt from the
//! authoritative JSONL logs; nothing authoritative is stored only in SQLite.
//!
//! Later migrations add more named indexes on top of this base: migration 0004
//! adds `idx_events_index_turn_context`, `idx_turn_contexts_session_turn`, and
//! `idx_turn_contexts_session_created`, which are not part of `V1_INDEXES`.
//! Migration 0005 adds the nullable `workspace_leases.acquired_at` column and
//! makes `idx_workspace_leases_workspace` unique.
//! Migration 0006 adds `idx_turns_session_state` and `idx_turns_session_idx`
//! for feature 59's Session-wide usage reads.
//! Migration 0007 adds the `workspace_order` projection table; the legacy
//! `workspaces` columns stay readable but are no longer read by the registry.
//! Migration 0009 adds the nullable `sessions.origin` projection and rebuilds
//! the conversation-keyed tables; migration 0010 adds the nullable
//! `sessions.sandbox_json` snapshot; migration 0011 adds the `cron_jobs` and
//! `cron_runs` tables with their three named indexes; migration 0013 rebuilds
//! `message_fts` with `session_id` and `role` unindexed, indexes only
//! `content_text`, and backfills it from `session_messages`.
//! Migration 0014 replaces the workspace index with the scoped
//! `(workspace_id, checkout_root)` unique index.

/// The 28 v1 table names, in the order spec 05 §5 lists them.
pub const V1_TABLES: &[&str] = &[
    "agents",
    "workspaces",
    "workspace_generations",
    "workspace_grants",
    "workspace_leases",
    "agent_presets",
    "preset_generations",
    "sessions",
    "turn_contexts",
    "turns",
    "session_messages",
    "message_fts",
    "events_index",
    "idempotency_keys",
    "clients",
    "attachments",
    "submissions",
    "file_reads",
    "file_change_events",
    "hook_runs",
    "rewind_points",
    "plans",
    "approvals",
    "permission_presets",
    "config_publications",
    "runtime_security_state",
    "security_incidents",
    "log_index",
];

/// The six named secondary indexes the schema must carry after all migrations.
/// `file_reads` needs none: its primary key is already `(session_id, path)`.
/// The v1 lease index was replaced by migration 0014, which created
/// `idx_workspace_leases_scope`; that is the lease index listed here.
pub const V1_INDEXES: &[&str] = &[
    "idx_sessions_last_active",
    "idx_events_index_session_seq",
    "idx_session_messages_session_seq",
    "idx_workspace_leases_scope",
    "idx_idempotency_keys_expires",
    "idx_attachments_session",
];

/// The complete v1 DDL, applied as one batch inside migration 0001.
///
/// Type mapping is fixed: identifiers, names, hashes, statuses, paths and JSON
/// columns are `TEXT`; timestamps, generations, sequences, indexes, byte
/// offsets and millisecond counts are `INTEGER`; booleans are `INTEGER` 0/1.
/// `"key"` and `"offset"` are quoted because both are SQLite keywords. No
/// `FOREIGN KEY` clauses: cross-table consistency is the application's job in
/// v1. Non-key columns are nullable so features 26-48 can write partial rows.
pub(crate) const SCHEMA_V1: &str = r#"
CREATE TABLE agents (
    id TEXT PRIMARY KEY,
    name TEXT,
    role TEXT,
    status TEXT,
    config_version INTEGER,
    default_workspace_id TEXT,
    workspace_mode TEXT,
    default_preset_id TEXT,
    allowed_preset_ids_json TEXT,
    created_at INTEGER
);
CREATE TABLE workspaces (
    id TEXT PRIMARY KEY,
    name TEXT,
    kind TEXT,
    owner_agent_id TEXT,
    default_agent_id TEXT,
    roots_json TEXT,
    status TEXT,
    generation INTEGER,
    last_seen_at INTEGER,
    created_at INTEGER
);
CREATE TABLE workspace_grants (
    id TEXT PRIMARY KEY,
    workspace_id TEXT,
    agent_id TEXT,
    mode TEXT,
    created_at INTEGER
);
CREATE TABLE workspace_leases (
    id TEXT PRIMARY KEY,
    workspace_id TEXT,
    session_id TEXT,
    mode TEXT,
    expires_at INTEGER
);
CREATE TABLE agent_presets (
    id TEXT PRIMARY KEY,
    name TEXT,
    trust TEXT,
    status TEXT,
    current_generation INTEGER,
    created_at INTEGER,
    updated_at INTEGER
);
CREATE TABLE preset_generations (
    preset_id TEXT,
    generation INTEGER,
    content_hash TEXT,
    manifest_hash TEXT,
    status TEXT,
    created_at INTEGER,
    PRIMARY KEY (preset_id, generation)
);
CREATE TABLE sessions (
    id TEXT PRIMARY KEY,
    agent_id TEXT,
    workspace_id TEXT,
    workspace_generation INTEGER,
    client_id TEXT,
    preset_id TEXT,
    preset_generation INTEGER,
    preset_prompt_hash TEXT,
    format_version INTEGER,
    parent_session_id TEXT,
    status TEXT,
    last_seq INTEGER,
    created_at INTEGER,
    last_active_at INTEGER
);
CREATE TABLE turn_contexts (
    id TEXT PRIMARY KEY,
    session_id TEXT,
    turn_id TEXT,
    model TEXT,
    provider TEXT,
    sandbox TEXT,
    approval TEXT,
    preset TEXT,
    tool_policy_hash TEXT,
    created_at INTEGER
);
CREATE TABLE turns (
    id TEXT PRIMARY KEY,
    session_id TEXT,
    idx INTEGER,
    state TEXT,
    started_at INTEGER,
    finished_at INTEGER,
    usage_json TEXT
);
CREATE TABLE session_messages (
    message_id TEXT NOT NULL PRIMARY KEY,
    session_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    role TEXT NOT NULL,
    content_json TEXT NOT NULL,
    tool_call_id TEXT,
    is_error INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);
-- Superseded by migration 0013: unindexed identity columns, content_text only.
CREATE VIRTUAL TABLE message_fts USING fts5(session_id, role, content_text);
CREATE TABLE events_index (
    event_id TEXT NOT NULL PRIMARY KEY,
    session_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    kind TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    log_path TEXT NOT NULL,
    "offset" INTEGER NOT NULL
);
CREATE TABLE idempotency_keys (
    "key" TEXT PRIMARY KEY,
    agent_id TEXT,
    method TEXT,
    result_hash TEXT,
    expires_at INTEGER
);
CREATE TABLE clients (
    id TEXT PRIMARY KEY,
    kind TEXT,
    scope TEXT,
    bound_agent_id TEXT,
    status TEXT,
    token_hash TEXT,
    created_at INTEGER,
    last_seen_at INTEGER
);
CREATE TABLE attachments (
    id TEXT PRIMARY KEY,
    client_id TEXT,
    session_id TEXT,
    surface TEXT,
    last_seq INTEGER,
    created_at INTEGER
);
CREATE TABLE submissions (
    id TEXT PRIMARY KEY,
    request_id TEXT,
    session_id TEXT,
    turn_id TEXT,
    status TEXT,
    created_at INTEGER,
    finished_at INTEGER
);
CREATE TABLE file_reads (
    session_id TEXT,
    workspace_id TEXT,
    path TEXT,
    content_hash TEXT,
    ranges_json TEXT,
    read_at INTEGER,
    PRIMARY KEY (session_id, path)
);
CREATE TABLE file_change_events (
    id TEXT PRIMARY KEY,
    workspace_id TEXT,
    path TEXT,
    old_hash TEXT,
    new_hash TEXT,
    writer_session_id TEXT,
    created_at INTEGER
);
CREATE TABLE hook_runs (
    id TEXT PRIMARY KEY,
    hook_id TEXT,
    event TEXT,
    session_id TEXT,
    status TEXT,
    elapsed_ms INTEGER,
    created_at INTEGER
);
CREATE TABLE rewind_points (
    id TEXT PRIMARY KEY,
    session_id TEXT,
    event_id TEXT,
    turn_id TEXT,
    created_at INTEGER
);
CREATE TABLE plans (
    id TEXT PRIMARY KEY,
    session_id TEXT,
    status TEXT,
    approved_at INTEGER,
    updated_at INTEGER
);
CREATE TABLE approvals (
    id TEXT PRIMARY KEY,
    session_id TEXT,
    tool_call_id TEXT,
    policy TEXT,
    status TEXT,
    approver TEXT,
    evidence TEXT,
    expires_at INTEGER
);
CREATE TABLE permission_presets (
    name TEXT PRIMARY KEY,
    sandbox TEXT,
    approval TEXT
);
CREATE TABLE config_publications (
    generation INTEGER PRIMARY KEY,
    saved_hash TEXT,
    applied_hash TEXT,
    status TEXT,
    saved_at INTEGER,
    applied_at INTEGER,
    error TEXT
);
CREATE TABLE runtime_security_state (
    "key" TEXT PRIMARY KEY,
    value_json TEXT,
    updated_at INTEGER
);
CREATE TABLE security_incidents (
    id TEXT PRIMARY KEY,
    kind TEXT,
    severity TEXT,
    session_id TEXT,
    detail_json TEXT,
    created_at INTEGER
);
CREATE TABLE log_index (
    id TEXT PRIMARY KEY,
    seq INTEGER,
    ts INTEGER,
    level TEXT,
    source TEXT,
    category TEXT,
    agent_id TEXT,
    session_id TEXT,
    event_id TEXT,
    redaction TEXT
);
CREATE INDEX idx_sessions_last_active ON sessions(last_active_at);
CREATE UNIQUE INDEX idx_events_index_session_seq ON events_index(session_id, seq);
CREATE INDEX idx_session_messages_session_seq ON session_messages(session_id, seq);
CREATE INDEX idx_workspace_leases_workspace ON workspace_leases(workspace_id);
CREATE INDEX idx_idempotency_keys_expires ON idempotency_keys(expires_at);
CREATE INDEX idx_attachments_session ON attachments(session_id);
"#;
