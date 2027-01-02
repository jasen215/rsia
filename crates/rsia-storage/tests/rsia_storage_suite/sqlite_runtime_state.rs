#![allow(dead_code, unused_imports)]
//! Coverage for reading `runtime_security_state` rows through the index.
//!
//! The daemon reads runtime security state (for example whether the emergency
//! stop is engaged) without writing SQL itself, so the index exposes a typed
//! key/value read that decodes the stored JSON.

#[test]
fn a_runtime_state_write_upserts_the_single_row() {
    let index = rsia_storage::SqliteIndex::open_in_memory().unwrap();
    index
        .set_runtime_state("estop", &serde_json::json!({"engaged": false}), 1)
        .unwrap();
    index
        .set_runtime_state("estop", &serde_json::json!({"engaged": true}), 2)
        .unwrap();
    assert_eq!(
        index.runtime_state("estop").unwrap().unwrap(),
        serde_json::json!({"engaged": true})
    );
    let rows: i64 = index.with_connection(|conn| {
        conn.query_row(
            "SELECT count(*) FROM runtime_security_state WHERE \"key\" = 'estop'",
            [],
            |row| row.get(0),
        )
        .unwrap()
    });
    assert_eq!(rows, 1);
}

#[test]
fn a_missing_runtime_state_row_is_none() {
    let index = rsia_storage::SqliteIndex::open_in_memory().unwrap();
    assert_eq!(index.runtime_state("estop").unwrap(), None);
}

#[test]
fn a_runtime_state_row_round_trips_and_invalid_json_is_a_database_error() {
    let index = rsia_storage::SqliteIndex::open_in_memory().unwrap();
    index.with_connection(|conn| {
        conn.execute(
            "INSERT INTO runtime_security_state (\"key\", value_json, updated_at) VALUES ('estop', ?1, 1)",
            ["{\"engaged\":true,\"scope\":\"global\"}"],
        )
        .unwrap();
    });
    assert_eq!(
        index.runtime_state("estop").unwrap().unwrap()["engaged"],
        true
    );
    index.with_connection(|conn| {
        conn.execute(
            "UPDATE runtime_security_state SET value_json = 'not json' WHERE \"key\" = 'estop'",
            [],
        )
        .unwrap();
    });
    assert!(matches!(
        index.runtime_state("estop"),
        Err(rsia_core::StorageError::Database { .. })
    ));
}
