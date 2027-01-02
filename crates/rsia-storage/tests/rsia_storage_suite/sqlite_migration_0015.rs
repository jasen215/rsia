#![allow(dead_code, unused_imports)]
//! Migration 0015 adds `sessions.security_profile` with the three seed names.

use rsia_storage::SCHEMA_VERSION;
use rsia_storage::index::{MIGRATIONS, Migrator};
use rusqlite::Connection;

#[test]
fn migration_0015_adds_the_nullable_profile_column() {
    assert_eq!(SCHEMA_VERSION, 16);
    let conn = Connection::open_in_memory().unwrap();
    Migrator::with_migrations(&conn, &MIGRATIONS[..14])
        .run()
        .unwrap();
    conn.execute("INSERT INTO sessions (id) VALUES ('old')", [])
        .unwrap();
    Migrator::new(&conn).run().unwrap();

    let old: Option<String> = conn
        .query_row(
            "SELECT security_profile FROM sessions WHERE id = 'old'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(old, None);

    for name in ["read-only", "workspace-write", "danger-full-access"] {
        conn.execute(
            "INSERT INTO sessions (id, security_profile) VALUES (?1, ?2)",
            rusqlite::params![format!("s-{name}"), name],
        )
        .unwrap();
    }
    assert!(
        conn.execute(
            "INSERT INTO sessions (id, security_profile) VALUES ('bad', 'root')",
            [],
        )
        .is_err(),
        "a name outside the three seeds is refused"
    );
}
