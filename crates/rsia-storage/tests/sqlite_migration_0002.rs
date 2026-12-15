#![allow(dead_code, unused_imports)]
//! Migration 0002 adds the registry columns, the unique name keys, and the two
//! builtin presets (spec 26 §3.3, AC-19, plan Task 2).

use rsia_storage::index::SqliteIndex;
use rusqlite::Connection;

const STANDARD: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X20";
const MINIMAL: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X21";

fn has_column(index: &SqliteIndex, table: &str, column: &str) -> bool {
    index.with_connection(|conn| {
        let mut stmt = conn
            .prepare(&format!("PRAGMA table_info({table})"))
            .expect("pragma");
        let names: Vec<String> = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .expect("rows")
            .map(Result::unwrap)
            .collect();
        names.iter().any(|name| name == column)
    })
}

/// Count the seeded rows of both preset tables for the two builtin ids.
fn builtin_preset_rows(index: &SqliteIndex) -> (i64, i64) {
    index.with_connection(|conn| {
        let presets: i64 = conn
            .query_row(
                "SELECT count(*) FROM agent_presets WHERE id IN (?1, ?2)",
                [STANDARD, MINIMAL],
                |row| row.get(0),
            )
            .expect("count presets");
        let generations: i64 = conn
            .query_row(
                "SELECT count(*) FROM preset_generations WHERE preset_id IN (?1, ?2)",
                [STANDARD, MINIMAL],
                |row| row.get(0),
            )
            .expect("count generations");
        (presets, generations)
    })
}

#[test]
fn migration_0002_adds_columns_indexes_and_the_builtin_presets() {
    let index = SqliteIndex::open_in_memory().expect("index");
    assert_eq!(
        index.schema_version().expect("version"),
        rsia_storage::SCHEMA_VERSION
    );
    for (table, column) in [
        ("sessions", "archived_at"),
        ("preset_generations", "prompt_hash"),
        ("agents", "name_key"),
        ("workspaces", "name_key"),
    ] {
        assert!(has_column(&index, table, column), "{table}.{column}");
    }
    assert_eq!(builtin_preset_rows(&index), (2, 2));
}

#[test]
fn migration_0002_is_idempotent_across_opens() {
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("rsia.db");
    SqliteIndex::open(&path).expect("first");
    SqliteIndex::open(&path).expect("second");
    let index = SqliteIndex::open(&path).expect("third");
    assert_eq!(builtin_preset_rows(&index), (2, 2));
}

#[test]
fn the_seeded_prompt_hashes_match_the_spec() {
    let index = SqliteIndex::open_in_memory().expect("index");
    let hash = |preset: &str| {
        index.with_connection(|conn| {
            conn.query_row(
                "SELECT prompt_hash FROM preset_generations WHERE preset_id = ?1",
                [preset],
                |row| row.get::<_, String>(0),
            )
            .expect("hash")
        })
    };
    assert_eq!(
        hash(STANDARD),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        hash(MINIMAL),
        "5fab6e32f283d71510531ce850df2690b8fb77437d36bfabbe8c4ac862f19df9"
    );
}

#[test]
fn the_name_key_indexes_are_unique() {
    let index = SqliteIndex::open_in_memory().expect("index");
    let duplicate = index.with_connection(|conn: &Connection| {
        conn.execute_batch(
            "INSERT INTO agents (id, name, name_key) VALUES ('a', 'A', 'a');\
             INSERT INTO agents (id, name, name_key) VALUES ('b', 'B', 'a');",
        )
    });
    assert!(duplicate.is_err());
}
