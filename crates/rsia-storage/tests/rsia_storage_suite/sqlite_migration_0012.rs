#![allow(dead_code, unused_imports)]
//! Migration 0012 adds the cron shell payload columns (spec 130.1 §3.1).

use rsia_storage::SCHEMA_VERSION;
use rsia_storage::index::{MIGRATIONS, Migrator};
use rusqlite::Connection;

#[test]
fn migration_0012_adds_the_four_shell_columns_with_defaults() {
    assert_eq!(SCHEMA_VERSION, 16);
    let conn = Connection::open_in_memory().unwrap();
    Migrator::new(&conn).run().unwrap();
    let columns: Vec<(String, Option<String>)> = conn
        .prepare("SELECT name, dflt_value FROM pragma_table_info('cron_jobs')")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    for column in [
        "payload_kind",
        "shell_command",
        "shell_output_format",
        "shell_timeout_seconds",
    ] {
        assert!(
            columns.iter().any(|(name, _)| name == column),
            "{column}: {columns:?}"
        );
    }
    let default = |name: &str| {
        columns
            .iter()
            .find(|(column, _)| column == name)
            .and_then(|(_, value)| value.clone())
    };
    assert_eq!(default("payload_kind").as_deref(), Some("'agent'"));
    assert_eq!(default("shell_output_format").as_deref(), Some("'wrapped'"));
    assert_eq!(default("shell_timeout_seconds").as_deref(), Some("300"));
    assert_eq!(default("shell_command"), None);
}

#[test]
fn a_row_written_before_0012_reads_back_as_an_agent_job() {
    let conn = Connection::open_in_memory().unwrap();
    Migrator::with_migrations(&conn, &MIGRATIONS[..11])
        .run()
        .unwrap();
    conn.execute(
        "INSERT INTO cron_jobs (id, owner, agent_id, title, prompt, rule_kind, rule_json, \
         next_run_at, status, delivery_kind, created_at, updated_at) \
         VALUES ('job', 'local', 'tester', 't', 'ping', 'every', \
         '{\"kind\":\"every\",\"every_seconds\":60}', 60000, 'active', 'session', 0, 0)",
        [],
    )
    .unwrap();
    Migrator::new(&conn).run().unwrap();
    let (kind, command, format, timeout, prompt): (String, Option<String>, String, i64, String) =
        conn.query_row(
            "SELECT payload_kind, shell_command, shell_output_format, shell_timeout_seconds, \
             prompt FROM cron_jobs WHERE id = 'job'",
            [],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(kind, "agent");
    assert_eq!(command, None);
    assert_eq!(format, "wrapped");
    assert_eq!(timeout, 300);
    assert_eq!(prompt, "ping");
}
