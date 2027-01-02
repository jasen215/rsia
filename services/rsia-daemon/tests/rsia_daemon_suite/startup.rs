#![allow(dead_code, unused_imports)]
//! Startup preparation: the lock, the schema, recovery, and the socket.
//!
//! Each test drives `prepare` against a real data root and asserts the failure
//! a user would see, or the on-disk result a successful startup leaves behind.

#![cfg(unix)]

// Public so fixtures a single target does not use are still part of the crate's
// reachable API and do not trip the dead-code lint.
use crate::support;

use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener as StdUnixListener;

use rsia_daemon::{
    DEFAULT_CONNECTION_IDLE_TIMEOUT, DEFAULT_MAX_CONNECTIONS, DEFAULT_SHUTDOWN_GRACE, StartupError,
    prepare,
};
use rsia_protocol::{EstopScope, SessionId};
use rsia_storage::SqliteIndex;
use support::{config, config_with, paths, temp_root};

#[tokio::test]
async fn a_second_prepare_on_the_same_root_is_exit_6_and_names_the_holder() {
    let temp = temp_root();
    let config = config(&temp, paths(&temp).socket);
    let _first = prepare(&config).await.expect("first prepare succeeds");

    let Err(error) = prepare(&config).await else {
        panic!("a second prepare must be refused while the first holds the lock");
    };
    assert_eq!(error.exit_code(), 6);
    let report = error.report().join("\n");
    assert!(report.contains("pid="), "report names the holder: {report}");
}

#[tokio::test]
async fn a_live_socket_is_exit_6_and_is_not_deleted() {
    let temp = temp_root();
    let config = config(&temp, paths(&temp).socket);
    let parent = config.paths.socket.parent().expect("socket has a parent");
    std::fs::create_dir_all(parent).expect("create the socket directory");
    let _listener =
        StdUnixListener::bind(&config.paths.socket).expect("bind the live socket fixture");

    let Err(error) = prepare(&config).await else {
        panic!("a live socket must refuse startup");
    };
    assert_eq!(error.exit_code(), 6);
    assert!(
        matches!(error, StartupError::SocketLive { .. }),
        "{error:?}"
    );
    assert!(
        config.paths.socket.exists(),
        "a live socket is never removed"
    );
}

#[tokio::test]
async fn a_regular_file_at_the_socket_path_is_exit_1_and_is_not_deleted() {
    let temp = temp_root();
    let config = config(&temp, paths(&temp).socket);
    let parent = config.paths.socket.parent().expect("socket has a parent");
    std::fs::create_dir_all(parent).expect("create the socket directory");
    std::fs::write(&config.paths.socket, b"not a socket").expect("occupy the socket path");

    let Err(error) = prepare(&config).await else {
        panic!("a non-socket occupant must refuse startup");
    };
    assert_eq!(error.exit_code(), 1);
    assert!(
        matches!(error, StartupError::SocketOccupied { .. }),
        "{error:?}"
    );
    assert_eq!(
        std::fs::read(&config.paths.socket).expect("occupant survives"),
        b"not a socket"
    );
}

#[tokio::test]
async fn a_socket_path_over_103_bytes_is_exit_2() {
    let temp = temp_root();
    let config = config(&temp, temp.path().join("x".repeat(120)));

    let Err(error) = prepare(&config).await else {
        panic!("an over-long socket path must refuse startup");
    };
    assert_eq!(error.exit_code(), 2);
    assert!(
        matches!(error, StartupError::SocketTooLong { .. }),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_newer_schema_is_exit_1_and_reports_both_versions() {
    let temp = temp_root();
    let layout = paths(&temp);
    std::fs::create_dir_all(&layout.root).expect("create the data root");
    let connection = rusqlite::Connection::open(&layout.db).expect("open a future database");
    connection
        .pragma_update(
            None,
            "user_version",
            rsia_storage::SCHEMA_VERSION as i64 + 1,
        )
        .expect("claim a newer schema");
    drop(connection);
    let config = config(&temp, layout.socket);

    let Err(error) = prepare(&config).await else {
        panic!("a newer schema must refuse startup");
    };
    assert_eq!(error.exit_code(), 1);
    const NEWER: u32 = rsia_storage::SCHEMA_VERSION + 1;
    assert!(
        matches!(
            error,
            StartupError::SchemaTooNew {
                found: NEWER,
                supported: rsia_storage::SCHEMA_VERSION
            }
        ),
        "{error:?}"
    );
    let report = error.report().join("\n");
    assert!(
        report.contains(&NEWER.to_string())
            && report.contains(&rsia_storage::SCHEMA_VERSION.to_string()),
        "{report}"
    );
}

#[tokio::test]
async fn prepare_binds_and_narrows_the_socket_before_accept() {
    let temp = temp_root();
    let config = config_with(
        &temp,
        paths(&temp).socket,
        DEFAULT_MAX_CONNECTIONS,
        DEFAULT_CONNECTION_IDLE_TIMEOUT,
        DEFAULT_SHUTDOWN_GRACE,
    );

    let prepared = prepare(&config).await.expect("prepare succeeds");
    let mode = std::fs::metadata(&prepared.socket)
        .expect("the socket exists")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "the socket is owner-only before accept");
    assert_eq!(
        prepared.ready_line(),
        format!(
            "rsia daemon ready pid={} socket={} protocol=1.0",
            std::process::id(),
            prepared.socket.display()
        )
    );
}

#[tokio::test]
async fn recovery_truncates_a_torn_tail_and_logs_each_delegated_step() {
    let temp = temp_root();
    let layout = paths(&temp);
    let session = SessionId::new();
    let directory = layout.sessions.join(session.to_string());
    std::fs::create_dir_all(&directory).expect("create the session directory");
    let segment = directory.join("events-000001.jsonl");
    // The complete line is an unknown variant, which recovery skips; only the
    // incomplete final line is the torn tail this test removes.
    let complete = "{\"event\":{\"future\":{}},\"seq\":2}\n";
    std::fs::write(&segment, format!("{complete}{{\"partial\"")).expect("write a torn tail");
    let config = config(&temp, layout.socket);

    prepare(&config).await.expect("prepare succeeds");
    assert_eq!(
        std::fs::metadata(&segment).expect("segment survives").len(),
        complete.len() as u64,
        "the incomplete final line is removed"
    );
    let log = std::fs::read_to_string(layout.logs.join("daemon.log")).expect("the log exists");
    let delegated: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("recovery step delegated step="))
        .collect();
    assert_eq!(delegated.len(), 2, "{log}");
    for step in ["transaction_isolation", "session_index_rebuild"] {
        assert!(
            delegated
                .iter()
                .any(|line| line.contains(&format!("step={step}"))),
            "missing {step}: {log}"
        );
    }
    assert!(
        log.lines()
            .any(|line| line.contains("recovery step=running_turn_failed closed=0")),
        "the real recovery step runs instead of a delegated line: {log}"
    );
}

#[tokio::test]
async fn a_corrupt_complete_line_fails_startup_with_running_turn_failed() {
    let temp = temp_root();
    let layout = paths(&temp);
    let session = SessionId::new();
    let directory = layout.sessions.join(session.to_string());
    std::fs::create_dir_all(&directory).expect("create the session directory");
    // A complete line that is not an event is corruption, not a torn tail:
    // recovery reads the log and must stop startup instead of skipping it.
    std::fs::write(directory.join("events-000001.jsonl"), b"{\"a\":1}\n")
        .expect("write a corrupt complete line");
    let config = config(&temp, layout.socket.clone());

    let Err(error) = prepare(&config).await else {
        panic!("startup must fail when the log has a corrupt complete line")
    };

    assert!(
        matches!(
            error,
            StartupError::Recovery {
                step: "running_turn_failed",
                ..
            }
        ),
        "{error:?}"
    );
    assert_eq!(error.exit_code(), 1);
    assert!(
        error.report().join("\n").contains("running_turn_failed"),
        "{error}"
    );
    assert!(
        !layout.socket.exists(),
        "no socket is bound when recovery fails"
    );
}

#[tokio::test]
async fn a_malformed_estop_row_keeps_startup_running_and_fails_closed() {
    let temp = temp_root();
    let layout = paths(&temp);
    std::fs::create_dir_all(&layout.root).expect("create the data root");
    let index = SqliteIndex::open(&layout.db).expect("create the schema");
    index.with_connection(|connection| {
        connection
            .execute(
                "INSERT INTO runtime_security_state (\"key\", value_json, updated_at) \
                 VALUES ('estop', 'not json', 1)",
                [],
            )
            .expect("store a malformed estop row");
    });
    drop(index);
    let config = config(&temp, layout.socket);

    let prepared = prepare(&config)
        .await
        .expect("an unreadable stop does not refuse startup");
    let snapshot = prepared.shared.estop.snapshot();
    assert!(snapshot.state.engaged, "an unreadable row is fail-closed");
    assert_eq!(snapshot.state.scope(), EstopScope::Global);
    assert_eq!(
        snapshot.state.reason.as_deref(),
        Some("security state unreadable")
    );
    assert!(snapshot.degraded.is_some(), "the decode failure is kept");
    prepared.log.flush();
    let log =
        std::fs::read_to_string(config.paths.logs.join("daemon.log")).expect("the log exists");
    assert!(
        log.contains("security.state_unreadable fail_closed=engaged"),
        "the operator sees why nothing runs: {log}"
    );
}

#[tokio::test]
async fn startup_marks_a_turn_context_row_that_never_reached_turn_start() {
    let temp = temp_root();
    let layout = paths(&temp);
    std::fs::create_dir_all(&layout.root).expect("create the data root");
    let index = SqliteIndex::open(&layout.db).expect("create the schema");
    let row_id = rsia_protocol::TurnContextId::new().to_string();
    let session = SessionId::new();
    index.with_connection(|connection| {
        connection
            .execute(
                "INSERT INTO turn_contexts \
                 (id, session_id, turn_id, config_generation, payload, orphan, created_at) \
                 VALUES (?1, ?2, ?3, 0, '{}', 0, 0)",
                rusqlite::params![
                    row_id,
                    session.to_string(),
                    rsia_protocol::TurnId::new().to_string()
                ],
            )
            .expect("store a turn context row with no turn.start event");
    });
    drop(index);
    let config = config(&temp, layout.socket);

    let _prepared = prepare(&config).await.expect("prepare");

    let index = SqliteIndex::open(&layout.db).expect("reopen the schema");
    let orphan: i64 = index.with_connection(|connection| {
        connection
            .query_row(
                "SELECT orphan FROM turn_contexts WHERE id = ?1",
                [row_id.as_str()],
                |row| row.get(0),
            )
            .expect("read the orphan flag")
    });
    assert_eq!(orphan, 1, "startup marks the row instead of deleting it");
}

#[tokio::test]
async fn a_lease_left_by_a_previous_instance_is_cleared_before_prepare_returns() {
    let temp = temp_root();
    let config = config(&temp, paths(&temp).socket);
    rsia_storage::paths::ensure_dirs(&config.paths).unwrap();
    {
        let index = SqliteIndex::open(&config.paths.db).unwrap();
        index
            .with_connection(|conn| {
                conn.execute(
                    "INSERT INTO workspace_leases (id, workspace_id, session_id, mode, expires_at)
                     VALUES ('old', '01JCE7Y8Z6QK4M2N8V3T5B9X10', '01JCE7Y8Z6QK4M2N8V3T5B9X11', 'write', 9999999999999)",
                    [],
                )
                .unwrap();
            });
    }
    let prepared = prepare(&config).await.expect("prepare");
    let rows: i64 = prepared.shared.index.with_connection(|conn| {
        conn.query_row("SELECT count(*) FROM workspace_leases", [], |row| {
            row.get(0)
        })
        .unwrap()
    });
    assert_eq!(rows, 0, "startup clears every row before accepting");
    prepared.log.flush();
    let log =
        std::fs::read_to_string(config.paths.logs.join("daemon.log")).expect("the log exists");
    assert!(
        log.lines()
            .any(|line| line.contains("workspace_leases cleared count=1")),
        "the clear reports its count: {log}"
    );
}

#[tokio::test]
async fn startup_backfills_missing_turn_usage_rows() {
    use rsia_protocol::{
        Budget, Event, EventId, MessageId, SessionEvent, Timestamp, TurnContextId, TurnEndReason,
        TurnId, TurnUsage,
    };
    use rsia_storage::JsonlEventStore;

    let temp = temp_root();
    let layout = paths(&temp);
    let config = config(&temp, layout.socket.clone());
    // First startup creates the directories, schema, and log.
    drop(prepare(&config).await.expect("first prepare"));

    let session = SessionId::new();
    let turn = TurnId::new();
    let context = TurnContextId::new();
    let store = JsonlEventStore::open(&layout.sessions);
    store
        .append(
            Event::new(
                EventId::new(),
                session,
                1,
                SessionEvent::TurnStart {
                    turn_id: turn,
                    input_message_id: MessageId::new(),
                },
                None,
                None,
                Timestamp::from_millis(1_000),
            )
            .unwrap()
            .with_turn_context(context),
        )
        .expect("turn.start");
    let usage = TurnUsage {
        budget: Budget {
            tokens_in: 12,
            tokens_out: 3,
            ..Budget::default()
        },
        cache_read_tokens: None,
        cache_write_tokens: None,
        reasoning_tokens: None,
        attempts: 0,
        estimated: false,
    };
    store
        .append(
            Event::new(
                EventId::new(),
                session,
                2,
                SessionEvent::TurnEnd {
                    turn_id: turn,
                    reason: TurnEndReason::Completed,
                    output_message_id: None,
                    finish_reason: None,
                    usage: Some(usage),
                    error_code: None,
                    abort_cause: None,
                },
                None,
                None,
                Timestamp::from_millis(2_000),
            )
            .unwrap()
            .with_turn_context(context),
        )
        .expect("turn.end");

    drop(prepare(&config).await.expect("second prepare backfills"));
    let index = SqliteIndex::open(&layout.db).expect("index");
    let rows: i64 = index.with_connection(|conn| {
        conn.query_row("SELECT count(*) FROM turns", [], |row| row.get(0))
            .unwrap()
    });
    assert_eq!(rows, 1);
    let log = std::fs::read_to_string(layout.logs.join("daemon.log")).expect("log");
    assert!(log.contains("usage_backfill written=1"), "{log}");

    drop(prepare(&config).await.expect("third prepare is idempotent"));
    let log = std::fs::read_to_string(layout.logs.join("daemon.log")).expect("log");
    assert!(log.contains("usage_backfill written=0"), "{log}");
}
