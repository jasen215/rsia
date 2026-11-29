//! Migration 0009: the conversation key (spec 110.2 §3.3).
//!
//! Rebuilds the four tables keyed by `(channel_id, bot_id, peer_id)` onto
//! `(channel_id, bot_id, target_kind, target_id, thread_id)`, adds the
//! `sessions.origin` projection, and introduces members, the pending backlog,
//! and the append-only session scopes. Every existing row is preserved
//! field-for-field: a v8 peer becomes a `direct` target with an empty thread,
//! and each direct binding gains one `owner/active` member.

use rsia_protocol::PairingId;
use rusqlite::{Transaction, params};

use rsia_core::StorageError;

use super::{Migration, db_error};

/// Adds the group tables, rebuilds the conversation-keyed tables, and adds
/// `sessions.origin`.
pub struct Migration0009;

const REBUILD_CHANNEL_TABLES: &str = r#"
CREATE TABLE channel_bindings_new (
    binding_id TEXT PRIMARY KEY,
    channel_id TEXT NOT NULL,
    bot_id TEXT NOT NULL,
    target_kind TEXT NOT NULL,
    target_id TEXT NOT NULL,
    label TEXT,
    status TEXT NOT NULL,
    memory_injection TEXT NOT NULL DEFAULT 'on',
    tool_profile TEXT NOT NULL DEFAULT 'inherit',
    shared_root TEXT,
    paired_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (channel_id, bot_id, target_kind, target_id)
);
INSERT INTO channel_bindings_new (
    binding_id, channel_id, bot_id, target_kind, target_id, label, status,
    memory_injection, tool_profile, shared_root, paired_at, updated_at
)
SELECT binding_id, channel_id, bot_id, 'direct', peer_id, NULL, status,
       'on', 'inherit', NULL, paired_at, updated_at
FROM channel_bindings;
DROP TABLE channel_bindings;
ALTER TABLE channel_bindings_new RENAME TO channel_bindings;

CREATE TABLE channel_pairing_new (
    pending_id TEXT PRIMARY KEY,
    channel_id TEXT NOT NULL,
    bot_id TEXT NOT NULL,
    target_kind TEXT NOT NULL,
    target_id TEXT NOT NULL,
    code_hash TEXT,
    requester_id TEXT NOT NULL,
    requester_label TEXT,
    label TEXT,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE TABLE channel_conversations_new (
    channel_id TEXT NOT NULL,
    bot_id TEXT NOT NULL,
    target_kind TEXT NOT NULL,
    target_id TEXT NOT NULL,
    thread_id TEXT NOT NULL DEFAULT '',
    binding_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    last_turn_id TEXT,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (channel_id, bot_id, target_kind, target_id, thread_id)
);
INSERT INTO channel_conversations_new (
    channel_id, bot_id, target_kind, target_id, thread_id, binding_id,
    session_id, last_turn_id, updated_at
)
SELECT channel_id, bot_id, 'direct', peer_id, '', binding_id, session_id,
       last_turn_id, updated_at
FROM channel_conversations;
DROP TABLE channel_conversations;
ALTER TABLE channel_conversations_new RENAME TO channel_conversations;

CREATE TABLE channel_outbox_new (
    part_id TEXT PRIMARY KEY,
    channel_id TEXT NOT NULL,
    bot_id TEXT NOT NULL,
    target_kind TEXT NOT NULL,
    target_id TEXT NOT NULL,
    thread_id TEXT NOT NULL DEFAULT '',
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
INSERT INTO channel_outbox_new (
    part_id, channel_id, bot_id, target_kind, target_id, thread_id, turn_id,
    part_no, body, plain_body, format, status, lane, attempts, next_attempt_at,
    platform_message_id, reply_to, created_at, updated_at
)
SELECT part_id, channel_id, bot_id, 'direct', peer_id, '', turn_id, part_no,
       body, plain_body, format, status, lane, attempts, next_attempt_at,
       platform_message_id, reply_to, created_at, updated_at
FROM channel_outbox;
DROP TABLE channel_outbox;
ALTER TABLE channel_outbox_new RENAME TO channel_outbox;

CREATE TABLE channel_inbound_new (
    channel_id TEXT NOT NULL,
    bot_id TEXT NOT NULL,
    external_id TEXT NOT NULL,
    sender_id TEXT NOT NULL,
    target_kind TEXT NOT NULL,
    target_id TEXT NOT NULL,
    thread_id TEXT NOT NULL DEFAULT '',
    platform_message_id TEXT NOT NULL,
    session_id TEXT,
    received_at INTEGER NOT NULL,
    outcome TEXT NOT NULL,
    PRIMARY KEY (channel_id, bot_id, external_id)
);
INSERT INTO channel_inbound_new (
    channel_id, bot_id, external_id, sender_id, target_kind, target_id,
    thread_id, platform_message_id, session_id, received_at, outcome
)
SELECT channel_id, bot_id, external_id, peer_id, 'direct', peer_id, '',
       platform_message_id, session_id, received_at, outcome
FROM channel_inbound;
DROP TABLE channel_inbound;
ALTER TABLE channel_inbound_new RENAME TO channel_inbound;

CREATE TABLE channel_members (
    binding_id TEXT NOT NULL REFERENCES channel_bindings(binding_id) ON DELETE CASCADE,
    peer_id TEXT NOT NULL,
    role TEXT NOT NULL,
    state TEXT NOT NULL,
    display TEXT,
    added_at INTEGER NOT NULL,
    PRIMARY KEY (binding_id, peer_id)
);

CREATE TABLE channel_pending_messages (
    binding_id TEXT NOT NULL REFERENCES channel_bindings(binding_id) ON DELETE CASCADE,
    thread_id TEXT NOT NULL DEFAULT '',
    platform_message_id TEXT NOT NULL,
    sender_id TEXT NOT NULL,
    sender_label TEXT NOT NULL,
    body TEXT NOT NULL,
    received_at INTEGER NOT NULL,
    PRIMARY KEY (binding_id, thread_id, platform_message_id)
);

CREATE TABLE channel_session_scopes (
    session_id TEXT PRIMARY KEY,
    binding_id TEXT NOT NULL REFERENCES channel_bindings(binding_id) ON DELETE CASCADE,
    target_kind TEXT NOT NULL,
    target_id TEXT NOT NULL,
    thread_id TEXT NOT NULL DEFAULT '',
    tool_profile TEXT NOT NULL,
    shared_root TEXT,
    frozen_at INTEGER NOT NULL
);
"#;

const BACKFILL_CHANNEL_TABLES: &str = r#"
INSERT OR IGNORE INTO channel_members (binding_id, peer_id, role, state, display, added_at)
SELECT binding_id, target_id, 'owner', 'active', label, paired_at
FROM channel_bindings
WHERE target_kind = 'direct';

INSERT OR IGNORE INTO channel_session_scopes (
    session_id, binding_id, target_kind, target_id, thread_id, tool_profile,
    shared_root, frozen_at
)
SELECT session_id, binding_id, target_kind, target_id, thread_id, 'inherit',
       NULL, updated_at
FROM channel_conversations;
"#;

const REBUILD_INDEXES: &str = r#"
DROP INDEX IF EXISTS channel_conversations_session;
DROP INDEX IF EXISTS channel_inbound_received;
DROP INDEX IF EXISTS channel_outbox_ready;
DROP INDEX IF EXISTS channel_outbox_turn;
DROP INDEX IF EXISTS channel_outbox_part_unique;

CREATE INDEX channel_conversations_session ON channel_conversations(session_id);
CREATE INDEX channel_inbound_received ON channel_inbound(channel_id, received_at);
CREATE INDEX channel_outbox_ready
    ON channel_outbox(channel_id, bot_id, status, lane, next_attempt_at);
CREATE INDEX channel_outbox_turn ON channel_outbox(turn_id, part_no);
CREATE UNIQUE INDEX channel_outbox_part_unique
    ON channel_outbox(channel_id, bot_id, target_kind, target_id, thread_id, turn_id, part_no);
CREATE INDEX channel_outbox_anchor
    ON channel_outbox(channel_id, bot_id, platform_message_id);
CREATE UNIQUE INDEX channel_pairing_code_unique
    ON channel_pairing(channel_id, bot_id, code_hash) WHERE code_hash IS NOT NULL;
CREATE UNIQUE INDEX channel_members_one_owner
    ON channel_members(binding_id) WHERE role = 'owner';
-- The three child tables reference channel_bindings(binding_id); without a
-- child-column index every hard delete and identity clear scans them.
CREATE INDEX channel_members_binding ON channel_members(binding_id);
CREATE INDEX channel_pending_messages_binding ON channel_pending_messages(binding_id);
CREATE INDEX channel_session_scopes_binding ON channel_session_scopes(binding_id);
"#;

/// One v8 pairing row, as read before the rebuilt table replaces it.
type StoredPairing = (String, String, Option<String>, String, i64, i64);

impl Migration for Migration0009 {
    fn version(&self) -> u32 {
        9
    }

    fn up(&self, tx: &Transaction<'_>) -> Result<(), StorageError> {
        tx.execute_batch("ALTER TABLE sessions ADD COLUMN origin TEXT;")
            .map_err(db_error)?;
        tx.execute_batch(REBUILD_CHANNEL_TABLES).map_err(db_error)?;

        // `pending_id` is a ULID minted here: v8 pairing rows had no primary
        // id of their own, and SQLite cannot produce a ULID.
        let pairings: Vec<StoredPairing> = {
            let mut statement = tx
                .prepare(
                    "SELECT channel_id, bot_id, code_hash, peer_id, created_at, expires_at \
                     FROM channel_pairing",
                )
                .map_err(db_error)?;
            let rows = statement
                .query_map([], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                })
                .map_err(db_error)?;
            let mut pairings = Vec::new();
            for row in rows {
                pairings.push(row.map_err(db_error)?);
            }
            pairings
        };
        for (channel_id, bot_id, code_hash, peer_id, created_at, expires_at) in pairings {
            tx.execute(
                "INSERT INTO channel_pairing_new (
                    pending_id, channel_id, bot_id, target_kind, target_id, code_hash,
                    requester_id, requester_label, label, created_at, expires_at
                 ) VALUES (?1, ?2, ?3, 'direct', ?4, ?5, ?4, NULL, NULL, ?6, ?7)",
                params![
                    PairingId::new().to_string(),
                    channel_id,
                    bot_id,
                    peer_id,
                    code_hash,
                    created_at,
                    expires_at
                ],
            )
            .map_err(db_error)?;
        }
        tx.execute_batch("DROP TABLE channel_pairing;")
            .map_err(db_error)?;
        tx.execute_batch("ALTER TABLE channel_pairing_new RENAME TO channel_pairing;")
            .map_err(db_error)?;

        tx.execute_batch(BACKFILL_CHANNEL_TABLES)
            .map_err(db_error)?;
        tx.execute_batch(REBUILD_INDEXES).map_err(db_error)
    }
}
