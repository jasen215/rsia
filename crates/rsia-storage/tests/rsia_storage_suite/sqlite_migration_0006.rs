#![allow(dead_code, unused_imports)]
//! Migration 0006: the `turns` Session indexes (spec 59 §4 rule 4, §5 rule 3).

use rsia_storage::{MIGRATIONS, SCHEMA_VERSION, SqliteIndex};

#[test]
fn migration_0006_adds_the_session_indexes_and_bumps_the_version() {
    let index = SqliteIndex::open_in_memory().expect("index");
    assert_eq!(index.schema_version().unwrap(), SCHEMA_VERSION);
    // Later migrations keep bumping the version; the version must still track
    // the migration list, and 0006 is part of it.
    assert_eq!(SCHEMA_VERSION as usize, MIGRATIONS.len());
    assert!(index.schema_version().unwrap() >= 6);
    let names: Vec<String> = index.with_connection(|conn| {
        let mut statement = conn
            .prepare("SELECT name FROM sqlite_master WHERE type = 'index' ORDER BY name")
            .unwrap();
        statement
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    });
    assert!(names.iter().any(|name| name == "idx_turns_session_state"));
    assert!(names.iter().any(|name| name == "idx_turns_session_idx"));
}
