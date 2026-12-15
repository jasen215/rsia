#![allow(dead_code, unused_imports)]
use rsia_storage::{MIGRATIONS, SCHEMA_VERSION, SqliteIndex};

#[test]
fn migration_0010_adds_the_nullable_sandbox_column() {
    let index = SqliteIndex::open_in_memory().unwrap();
    assert_eq!(index.schema_version().unwrap(), SCHEMA_VERSION);
    assert_eq!(SCHEMA_VERSION as usize, MIGRATIONS.len());
    let columns: Vec<String> = index.with_connection(|conn| {
        let mut statement = conn.prepare("PRAGMA table_info(sessions)").unwrap();
        statement
            .query_map([], |row| row.get::<_, String>(1))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    });
    assert!(
        columns.iter().any(|name| name == "sandbox_json"),
        "{columns:?}"
    );
}
