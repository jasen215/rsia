#![allow(dead_code, unused_imports)]
//! Migration 0003 adds the generation table, the capability column, and the
//! agent-scoped idempotency key (spec 27).

use crate::support;

use rsia_storage::index::SqliteIndex;

use support::index::{has_column, table_exists};

#[test]
fn migration_0003_adds_the_generation_table_and_columns() {
    let index = SqliteIndex::open_in_memory().expect("index");
    assert_eq!(
        index.schema_version().expect("version"),
        rsia_storage::SCHEMA_VERSION
    );
    assert!(table_exists(&index, "workspace_generations"));
    assert!(has_column(
        &index,
        "preset_generations",
        "requested_capabilities"
    ));
    for column in ["request_hash", "result_hash", "result_json", "method"] {
        assert!(has_column(&index, "idempotency_keys", column), "{column}");
    }
}

#[test]
fn the_idempotency_key_is_scoped_by_agent() {
    let index = SqliteIndex::open_in_memory().expect("index");
    index
        .with_connection(|conn| {
            conn.execute(
                "INSERT INTO idempotency_keys (agent_id, \"key\", method, request_hash, result_hash, result_json, expires_at) \
                 VALUES ('01JCE7Y8Z6QK4M2N8V3T5B9X1A', 'k', 'session.create', 'h', 'r', 'null', 1)",
                [],
            )?;
            conn.execute(
                "INSERT INTO idempotency_keys (agent_id, \"key\", method, request_hash, result_hash, result_json, expires_at) \
                 VALUES ('01JCE7Y8Z6QK4M2N8V3T5B9X1B', 'k', 'session.create', 'h', 'r', 'null', 1)",
                [],
            )
        })
        .expect("two agents may use one key");
}

#[test]
fn migration_0003_is_idempotent_across_opens() {
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("rsia.db");
    SqliteIndex::open(&path).expect("first");
    let index = SqliteIndex::open(&path).expect("second");
    assert_eq!(
        index.schema_version().expect("version"),
        rsia_storage::SCHEMA_VERSION
    );
}
