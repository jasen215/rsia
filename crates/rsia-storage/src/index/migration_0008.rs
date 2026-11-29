//! Migration 0008: the seven channel tables (spec 110 §3.4).
//!
//! All identifiers and timestamps use `TEXT` and Unix milliseconds. The
//! outbox part order is unique per turn: SQLite treats NULL `turn_id` values as
//! distinct, so non-Turn replies never collide with each other.

use rusqlite::Transaction;

use rsia_core::StorageError;

use super::{Migration, db_error};

/// Adds the channel tables and their indexes.
pub struct Migration0008;

const MIGRATION_0008: &str = r#"
CREATE TABLE IF NOT EXISTS channel_bindings (
    binding_id TEXT PRIMARY KEY,
    channel_id TEXT NOT NULL,
    bot_id TEXT NOT NULL,
    peer_id TEXT NOT NULL,
    status TEXT NOT NULL,
    paired_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (channel_id, bot_id, peer_id)
);

CREATE TABLE IF NOT EXISTS channel_pairing (
    channel_id TEXT NOT NULL,
    bot_id TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    peer_id TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (channel_id, bot_id, code_hash)
);

CREATE TABLE IF NOT EXISTS channel_conversations (
    channel_id TEXT NOT NULL,
    bot_id TEXT NOT NULL,
    peer_id TEXT NOT NULL,
    binding_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    last_turn_id TEXT,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (channel_id, bot_id, peer_id)
);

CREATE TABLE IF NOT EXISTS channel_inbound (
    channel_id TEXT NOT NULL,
    bot_id TEXT NOT NULL,
    external_id TEXT NOT NULL,
    peer_id TEXT NOT NULL,
    platform_message_id TEXT NOT NULL,
    session_id TEXT,
    received_at INTEGER NOT NULL,
    outcome TEXT NOT NULL,
    PRIMARY KEY (channel_id, bot_id, external_id)
);

CREATE TABLE IF NOT EXISTS channel_outbox (
    part_id TEXT PRIMARY KEY,
    channel_id TEXT NOT NULL,
    bot_id TEXT NOT NULL,
    peer_id TEXT NOT NULL,
    turn_id TEXT,
    part_no INTEGER NOT NULL,
    body TEXT NOT NULL,
    plain_body TEXT,
    format TEXT NOT NULL,
    status TEXT NOT NULL,
    lane TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at INTEGER,
    platform_message_id TEXT,
    reply_to TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS channel_state (
    channel_id TEXT NOT NULL,
    bot_id TEXT NOT NULL,
    cursor TEXT,
    health TEXT NOT NULL DEFAULT 'unknown',
    phase TEXT,
    degraded_reason TEXT,
    last_inbound_at INTEGER,
    last_outbound_at INTEGER,
    reconnect_attempts INTEGER NOT NULL DEFAULT 0,
    app_identity TEXT,
    agent_id TEXT,
    workspace_id TEXT,
    PRIMARY KEY (channel_id, bot_id)
);

CREATE TABLE IF NOT EXISTS channel_reactions (
    channel_id TEXT NOT NULL,
    bot_id TEXT NOT NULL,
    platform_message_id TEXT NOT NULL,
    reaction_id TEXT,
    emoji TEXT NOT NULL,
    turn_id TEXT,
    created_at INTEGER NOT NULL,
    removed_at INTEGER,
    PRIMARY KEY (channel_id, bot_id, platform_message_id)
);

CREATE INDEX channel_conversations_session ON channel_conversations(session_id);
CREATE INDEX channel_inbound_received ON channel_inbound(channel_id, received_at);
CREATE INDEX channel_outbox_ready
    ON channel_outbox(channel_id, bot_id, status, lane, next_attempt_at);
CREATE INDEX channel_outbox_turn ON channel_outbox(turn_id, part_no);
CREATE UNIQUE INDEX channel_outbox_part_unique
    ON channel_outbox(channel_id, bot_id, peer_id, turn_id, part_no);
CREATE INDEX channel_reactions_turn ON channel_reactions(turn_id);
"#;

impl Migration for Migration0008 {
    fn version(&self) -> u32 {
        8
    }

    fn up(&self, tx: &Transaction<'_>) -> Result<(), StorageError> {
        tx.execute_batch(MIGRATION_0008).map_err(db_error)
    }
}
