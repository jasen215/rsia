//! `SqliteIndex::session_is_active` over the `sessions` status column (spec
//! 52.10 §3 rule 5).

use rsia_protocol::SessionId;
use rsia_storage::SqliteIndex;

fn insert_status(index: &SqliteIndex, id: &SessionId, status: Option<&str>) {
    index
        .with_connection(|conn| {
            conn.execute(
                "INSERT INTO sessions (id, status) VALUES (?1, ?2)",
                rusqlite::params![id.to_string(), status],
            )
        })
        .expect("insert a session row");
}

#[test]
fn a_null_or_active_status_is_active_and_archived_is_not() {
    let index = SqliteIndex::open_in_memory().expect("index");
    let active = SessionId::new();
    let null = SessionId::new();
    let archived = SessionId::new();
    insert_status(&index, &active, Some("active"));
    insert_status(&index, &null, None);
    insert_status(&index, &archived, Some("archived"));
    assert!(index.session_is_active(active).expect("reads"));
    assert!(index.session_is_active(null).expect("reads"));
    assert!(!index.session_is_active(archived).expect("reads"));
}

#[test]
fn a_missing_row_is_not_active() {
    let index = SqliteIndex::open_in_memory().expect("index");
    assert!(!index.session_is_active(SessionId::new()).expect("reads"));
}
