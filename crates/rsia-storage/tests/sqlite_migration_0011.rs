#![allow(dead_code, unused_imports)]
//! Migration 0011: the two cron tables of spec 130 §3.2.

use rsia_storage::{SCHEMA_VERSION, SqliteIndex};

#[test]
fn migration_0011_adds_the_two_cron_tables() {
    let index = SqliteIndex::open_in_memory().unwrap();
    assert_eq!(index.schema_version().unwrap(), SCHEMA_VERSION);
    assert_eq!(SCHEMA_VERSION, 16);
    index.with_connection(|conn| {
        for table in ["cron_jobs", "cron_runs"] {
            let count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1",
                    rusqlite::params![table],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(count, 1, "{table}");
        }
        let columns: Vec<String> = conn
            .prepare("PRAGMA table_info(cron_jobs)")
            .unwrap()
            .query_map([], |row| row.get::<_, String>(1))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        for column in [
            "bot_id",
            "claimed_at",
            "rule_json",
            "next_run_at",
            "consecutive_failures",
        ] {
            assert!(
                columns.iter().any(|name| name == column),
                "{column}: {columns:?}"
            );
        }
        let unique: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM pragma_index_list('cron_runs') WHERE name='sqlite_autoindex_cron_runs_1'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(unique, 1);
        for (table, index) in [
            ("cron_jobs", "cron_jobs_due"),
            ("cron_jobs", "cron_jobs_owner"),
            ("cron_runs", "cron_runs_job"),
        ] {
            let count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM pragma_index_list(?1) WHERE name = ?2",
                    rusqlite::params![table, index],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(count, 1, "{table}.{index}");
        }
    });
}
