#![allow(dead_code, unused_imports)]
//! The startup import runs in `prepare` after recovery and before the socket
//! binds (spec 27.2 §3.2, AC-4 and AC-11).

#![cfg(unix)]

use crate::support;

use rsia_daemon::prepare;
use rsia_storage::SqliteIndex;
use support::session_seed::seed_bound_session_without_row;
use support::{config, paths, temp_root};

#[tokio::test]
async fn prepare_imports_a_missing_session_row_before_accepting() {
    let temp = temp_root();
    let layout = paths(&temp);
    let session_id = seed_bound_session_without_row(&layout);
    let config = config(&temp, layout.socket.clone());

    let prepared = prepare(&config).await.expect("prepare");

    let index = SqliteIndex::open(&layout.db).expect("index");
    assert!(
        index.session_binding(session_id).expect("read").is_some(),
        "the missing row is rebuilt"
    );
    prepared.log.flush();
    let log = std::fs::read_to_string(prepared.log.path()).expect("log");
    let import_line = log
        .lines()
        .position(|line| line.contains("step=session_row_import imported=1"))
        .expect("import summary line");
    let recovery_line = log
        .lines()
        .enumerate()
        .filter(|(_, line)| line.contains("recovery step=running_turn_failed"))
        .map(|(index, _)| index)
        .last()
        .expect("running_turn_failed step line");
    assert!(
        import_line > recovery_line,
        "the import runs after running_turn_failed"
    );
}

#[tokio::test]
async fn an_import_write_failure_stops_startup_before_the_socket() {
    let temp = temp_root();
    let layout = paths(&temp);
    let _session_id = seed_bound_session_without_row(&layout);
    let index = SqliteIndex::open(&layout.db).expect("index");
    index.with_connection(|conn| {
        conn.execute_batch(
            "CREATE TRIGGER fail_session_inserts BEFORE INSERT ON sessions \
             BEGIN SELECT RAISE(ABORT, 'session insert blocked'); END",
        )
        .expect("trigger");
    });
    let config = config(&temp, layout.socket.clone());

    let Err(error) = prepare(&config).await else {
        panic!("startup must fail when the import cannot write")
    };
    assert_eq!(error.exit_code(), 1);
    assert!(
        error.report().join("\n").contains("session_row_import"),
        "{error}"
    );
    assert!(
        !config.paths.socket.exists(),
        "no socket is bound when the import write fails"
    );
}
