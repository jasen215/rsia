#![allow(dead_code, unused_imports)]
//! Coverage for the typed `config_publications` row: the latest publication
//! read and the transactional insert.
//!
//! The daemon records every successful publication so a restart can tell which
//! generation was saved and whether it was applied. The read returns the highest
//! generation, not the most recently inserted row.

use rsia_core::StorageError;
use rsia_storage::{ConfigPublicationRow, SqliteIndex};

fn row(generation: u64) -> ConfigPublicationRow {
    ConfigPublicationRow {
        generation,
        saved_hash: "sha256:a".into(),
        applied_hash: "sha256:b".into(),
        status: "restart_required".into(),
        saved_at: 1,
        applied_at: 2,
    }
}

#[test]
fn latest_is_none_before_the_first_row() {
    let index = SqliteIndex::open_in_memory().unwrap();
    assert_eq!(index.latest_config_publication().unwrap(), None);
}

#[test]
fn insert_then_read_round_trips_every_field() {
    let index = SqliteIndex::open_in_memory().unwrap();
    let expected = row(3);
    index.insert_config_publication(&expected).unwrap();
    assert_eq!(index.latest_config_publication().unwrap(), Some(expected));
}

#[test]
fn a_duplicate_generation_is_a_database_error() {
    let index = SqliteIndex::open_in_memory().unwrap();
    index.insert_config_publication(&row(3)).unwrap();
    assert!(matches!(
        index.insert_config_publication(&row(3)),
        Err(StorageError::Database { .. })
    ));
    // The failed insert must not leave a transaction open or change the row.
    assert!(index.with_connection(|conn| conn.is_autocommit()));
    assert_eq!(index.latest_config_publication().unwrap(), Some(row(3)));
    // And the connection is still usable for the next successful insert.
    index.insert_config_publication(&row(4)).unwrap();
    assert_eq!(index.latest_config_publication().unwrap(), Some(row(4)));
}

#[test]
fn latest_reads_the_highest_generation_not_the_last_insert() {
    let index = SqliteIndex::open_in_memory().unwrap();
    index.insert_config_publication(&row(5)).unwrap();
    index.insert_config_publication(&row(3)).unwrap();
    assert_eq!(index.latest_config_publication().unwrap(), Some(row(5)));
}

#[test]
fn a_generation_that_exceeds_i64_is_a_database_error() {
    let index = SqliteIndex::open_in_memory().unwrap();
    assert!(matches!(
        index.insert_config_publication(&row(u64::MAX)),
        Err(StorageError::Database { .. })
    ));
    assert_eq!(index.latest_config_publication().unwrap(), None);
}

#[test]
fn a_successful_insert_leaves_the_error_column_null() {
    let index = SqliteIndex::open_in_memory().unwrap();
    index.insert_config_publication(&row(3)).unwrap();
    let error: Option<String> = index
        .with_connection(|conn| {
            conn.query_row(
                "SELECT error FROM config_publications WHERE generation = 3",
                [],
                |row| row.get(0),
            )
        })
        .unwrap();
    assert_eq!(error, None);
}
