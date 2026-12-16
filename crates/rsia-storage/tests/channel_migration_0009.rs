#![allow(dead_code, unused_imports)]
//! Migration 0009 rebuilds the four conversation-keyed channel tables, adds the
//! `sessions.origin` projection, and backfills members and session scopes from
//! a v8 (direct-message) database.

use rsia_storage::index::{MIGRATIONS, Migrator, SCHEMA_VERSION, SqliteIndex};
use rusqlite::Connection;

const CHANNEL: &str = "feishu";
const BOT: &str = "pa";
const PEER: &str = "ou_alice";
const BINDING: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X10";
const SESSION: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X11";
const TURN: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X12";
const CODE_HASH: &str = "hash-of-a-pairing-code";
const PAIRED_AT: i64 = 1_000;
const UPDATED_AT: i64 = 2_000;
const CREATED_AT: i64 = 1_500;
const EXPIRES_AT: i64 = 601_500;
const RECEIVED_AT: i64 = 2_500;

/// Build a v8 database holding one direct conversation's worth of rows.
fn version_eight(conn: &Connection) {
    Migrator::with_migrations(conn, &MIGRATIONS[..8])
        .run()
        .unwrap();

    conn.execute(
        "INSERT INTO sessions (id, agent_id, status) VALUES (?1, 'agent', 'active')",
        [SESSION],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO channel_bindings \
         (binding_id, channel_id, bot_id, peer_id, status, paired_at, updated_at) \
         VALUES (?1, ?2, ?3, ?4, 'normal', ?5, ?6)",
        rusqlite::params![BINDING, CHANNEL, BOT, PEER, PAIRED_AT, UPDATED_AT],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO channel_pairing \
         (channel_id, bot_id, code_hash, peer_id, created_at, expires_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        rusqlite::params![CHANNEL, BOT, CODE_HASH, PEER, CREATED_AT, EXPIRES_AT],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO channel_conversations \
         (channel_id, bot_id, peer_id, binding_id, session_id, last_turn_id, updated_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        rusqlite::params![CHANNEL, BOT, PEER, BINDING, SESSION, TURN, UPDATED_AT],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO channel_inbound \
         (channel_id, bot_id, external_id, peer_id, platform_message_id, session_id, \
          received_at, outcome) \
         VALUES (?1, ?2, 'evt_1', ?3, 'om_1', ?4, ?5, 'accepted')",
        rusqlite::params![CHANNEL, BOT, PEER, SESSION, RECEIVED_AT],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO channel_outbox \
         (part_id, channel_id, bot_id, peer_id, turn_id, part_no, body, plain_body, format, \
          status, lane, attempts, next_attempt_at, platform_message_id, reply_to, created_at, \
          updated_at) \
         VALUES ('part-1', ?1, ?2, ?3, ?4, 1, 'hello', NULL, 'plain', 'delivered', 'interactive', \
                 1, NULL, 'om_1', NULL, ?5, ?6)",
        rusqlite::params![CHANNEL, BOT, PEER, TURN, RECEIVED_AT, RECEIVED_AT],
    )
    .unwrap();
}

fn upgrade(conn: &Connection) {
    Migrator::new(conn).run().unwrap();
}

#[test]
fn upgrading_a_v8_database_preserves_every_channel_row() {
    let conn = Connection::open_in_memory().unwrap();
    version_eight(&conn);
    assert_eq!(
        conn.pragma_query_value(None, "user_version", |row| row.get::<_, u32>(0))
            .unwrap(),
        8
    );

    upgrade(&conn);

    assert_eq!(
        conn.pragma_query_value(None, "user_version", |row| row.get::<_, u32>(0))
            .unwrap(),
        SCHEMA_VERSION
    );

    // The binding keeps every old field and gains the new defaults.
    let (
        target_kind,
        target_id,
        label,
        status,
        memory,
        profile,
        shared_root,
        paired_at,
        updated_at,
    ) = conn
        .query_row(
            "SELECT target_kind, target_id, label, status, memory_injection, tool_profile, \
             shared_root, paired_at, updated_at FROM channel_bindings WHERE binding_id = ?1",
            [BINDING],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, Option<String>>(6)?,
                    row.get::<_, i64>(7)?,
                    row.get::<_, i64>(8)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(target_kind, "direct");
    assert_eq!(target_id, PEER);
    assert_eq!(label, None);
    assert_eq!(status, "normal");
    assert_eq!(memory, "on");
    assert_eq!(profile, "inherit");
    assert_eq!(shared_root, None);
    assert_eq!((paired_at, updated_at), (PAIRED_AT, UPDATED_AT));

    // The pairing row becomes a pending membership with a fresh ULID.
    let (pending_id, code_hash, target_kind, target_id, requester_id, created_at, expires_at) =
        conn.query_row(
            "SELECT pending_id, code_hash, target_kind, target_id, requester_id, created_at, \
             expires_at FROM channel_pairing",
            [],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                ))
            },
        )
        .unwrap();
    assert!(ulid::Ulid::from_string(&pending_id).is_ok(), "{pending_id}");
    assert_eq!(code_hash.as_deref(), Some(CODE_HASH));
    assert_eq!(target_kind, "direct");
    assert_eq!(target_id, PEER);
    assert_eq!(requester_id, PEER);
    assert_eq!((created_at, expires_at), (CREATED_AT, EXPIRES_AT));

    // The conversation keeps its session and turn; a direct thread is empty.
    let (target_kind, target_id, thread_id, session_id, last_turn_id, updated_at) = conn
        .query_row(
            "SELECT target_kind, target_id, thread_id, session_id, last_turn_id, updated_at \
             FROM channel_conversations WHERE channel_id = ?1 AND bot_id = ?2",
            rusqlite::params![CHANNEL, BOT],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, i64>(5)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(target_kind, "direct");
    assert_eq!(target_id, PEER);
    assert_eq!(thread_id, "");
    assert_eq!(session_id, SESSION);
    assert_eq!(last_turn_id.as_deref(), Some(TURN));
    assert_eq!(updated_at, UPDATED_AT);

    // Inbound renames the peer column and gains the target columns.
    let (sender_id, target_kind, target_id, thread_id, platform_message_id, outcome) = conn
        .query_row(
            "SELECT sender_id, target_kind, target_id, thread_id, platform_message_id, outcome \
             FROM channel_inbound WHERE external_id = 'evt_1'",
            [],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(sender_id, PEER);
    assert_eq!(target_kind, "direct");
    assert_eq!(target_id, PEER);
    assert_eq!(thread_id, "");
    assert_eq!(platform_message_id, "om_1");
    assert_eq!(outcome, "accepted");

    // The outbox keeps its unique key and gains the target columns.
    let (target_kind, target_id, thread_id, body, status, platform_message_id) = conn
        .query_row(
            "SELECT target_kind, target_id, thread_id, body, status, platform_message_id \
             FROM channel_outbox WHERE part_id = 'part-1'",
            [],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, Option<String>>(5)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(target_kind, "direct");
    assert_eq!(target_id, PEER);
    assert_eq!(thread_id, "");
    assert_eq!(body, "hello");
    assert_eq!(status, "delivered");
    assert_eq!(platform_message_id.as_deref(), Some("om_1"));

    // Every direct binding becomes exactly one owner/active member.
    let (peer_id, role, state, display, added_at) = conn
        .query_row(
            "SELECT peer_id, role, state, display, added_at FROM channel_members \
             WHERE binding_id = ?1",
            [BINDING],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(peer_id, PEER);
    assert_eq!(role, "owner");
    assert_eq!(state, "active");
    assert_eq!(display, None);
    assert_eq!(added_at, PAIRED_AT);
    let members: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM channel_members WHERE binding_id = ?1",
            [BINDING],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(members, 1);

    // Every conversation freezes one scope row for its session.
    let (
        binding_id,
        target_kind,
        target_id,
        thread_id,
        tool_profile,
        shared_root,
        frozen_at,
        session,
    ) = conn
        .query_row(
            "SELECT binding_id, target_kind, target_id, thread_id, tool_profile, shared_root, \
             frozen_at, session_id FROM channel_session_scopes",
            [],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, String>(7)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(binding_id, BINDING);
    assert_eq!(target_kind, "direct");
    assert_eq!(target_id, PEER);
    assert_eq!(thread_id, "");
    assert_eq!(tool_profile, "inherit");
    assert_eq!(shared_root, None);
    assert_eq!(frozen_at, UPDATED_AT);
    assert_eq!(session, SESSION);
    let scopes: i64 = conn
        .query_row("SELECT COUNT(*) FROM channel_session_scopes", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(scopes, 1);

    // `origin` is a new projection with no default, so an old row stays NULL.
    let origin: Option<String> = conn
        .query_row(
            "SELECT origin FROM sessions WHERE id = ?1",
            [SESSION],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(origin, None);
}

#[test]
fn a_fresh_database_reaches_the_current_version() {
    let index = SqliteIndex::open_in_memory().unwrap();
    assert_eq!(index.schema_version().unwrap(), SCHEMA_VERSION);
}
