#![allow(dead_code, unused_imports)]
//! Backfilling `NULL` binding columns and reporting conflicts (spec 27.2
//! §3.2 steps 7 to 9).

use crate::support;

use rsia_storage::import_session_rows;

use support::damaged_log::corrupt_log;
use support::session_import::{delete_row, fixture, fixture_with_fully_bound_row, read_row};

#[test]
fn an_archived_row_keeps_status_and_client_id() {
    let f = fixture();
    f.index.with_connection(|conn| {
        conn.execute(
            "INSERT INTO sessions (id, agent_id, preset_id, preset_generation, \
                 preset_prompt_hash, status, archived_at, client_id, last_seq) \
                 VALUES (?1, ?2, ?3, ?4, ?5, 'archived', 42, '01JCE7Y8Z6QK4M2N8V3T5B9X0A', 3)",
            rusqlite::params![
                f.session_id.to_string(),
                f.agent.to_string(),
                f.preset_id.to_string(),
                f.preset_generation as i64,
                f.expected_prompt_hash,
            ],
        )
        .expect("archived partial row");
    });
    let report = import_session_rows(&f.store, &f.index, &f.service).expect("import");
    assert_eq!(
        report.backfilled, 1,
        "the null workspace columns are filled"
    );
    let row = read_row(&f.index, f.session_id);
    assert_eq!(row.status, "archived");
    assert_eq!(row.archived_at, Some(42));
    assert_eq!(row.client_id.as_deref(), Some("01JCE7Y8Z6QK4M2N8V3T5B9X0A"));
    assert_eq!(row.workspace_generation, Some(f.workspace_generation));
}

#[test]
fn a_partial_row_backfills_only_the_null_columns() {
    let f = fixture();
    f.index.with_connection(|conn| {
        conn.execute(
            "INSERT INTO sessions (id, agent_id, workspace_id, status, last_seq, client_id) \
                 VALUES (?1, ?2, ?3, 'active', 99, 'kept')",
            rusqlite::params![
                f.session_id.to_string(),
                f.agent.to_string(),
                f.workspace.to_string(),
            ],
        )
        .expect("partial row");
    });
    let report = import_session_rows(&f.store, &f.index, &f.service).expect("import");
    assert_eq!(report.backfilled, 1);
    assert_eq!(report.imported, 0);
    let row = read_row(&f.index, f.session_id);
    assert_eq!(row.workspace_generation, Some(f.workspace_generation));
    assert_eq!(row.preset_id, Some(f.preset_id.to_string()));
    assert_eq!(
        row.preset_prompt_hash.as_deref(),
        Some(f.expected_prompt_hash.as_str())
    );
    assert_eq!(
        row.last_seq,
        Some(99),
        "a non-null last_seq is never overwritten"
    );
    assert_eq!(row.client_id.as_deref(), Some("kept"));
}

#[test]
fn a_conflicting_binding_is_reported_and_the_row_kept() {
    let f = fixture();
    f.index.with_connection(|conn| {
        conn.execute(
            "INSERT INTO sessions (id, workspace_id, workspace_generation, preset_id, \
                 preset_generation, preset_prompt_hash, status, last_seq, client_id) \
                 VALUES (?1, ?2, 7, ?3, ?4, ?5, 'active', 3, 'kept')",
            rusqlite::params![
                f.session_id.to_string(),
                f.workspace.to_string(),
                f.preset_id.to_string(),
                f.preset_generation as i64,
                f.expected_prompt_hash,
            ],
        )
        .expect("conflicting row");
    });
    let report = import_session_rows(&f.store, &f.index, &f.service).expect("import");
    assert_eq!(report.binding_conflicts, vec![f.session_id]);
    assert_eq!(report.backfilled, 0);
    assert_eq!(
        read_row(&f.index, f.session_id).workspace_generation,
        Some(7)
    );
}

#[test]
fn a_fully_bound_row_backfills_only_a_null_hash() {
    let f = fixture_with_fully_bound_row(None);
    let report = import_session_rows(&f.store, &f.index, &f.service).expect("import");
    assert_eq!(report.backfilled, 1);
    assert_eq!(report.imported, 0);
    assert_eq!(
        read_row(&f.index, f.session_id)
            .preset_prompt_hash
            .as_deref(),
        Some(f.expected_prompt_hash.as_str())
    );
}

#[test]
fn a_hash_mismatch_on_a_fully_bound_row_is_a_conflict() {
    let f = fixture_with_fully_bound_row(Some(&"ab".repeat(32)));
    let report = import_session_rows(&f.store, &f.index, &f.service).expect("import");
    assert_eq!(report.binding_conflicts, vec![f.session_id]);
    assert_eq!(report.backfilled, 0);
}

#[test]
fn a_fully_bound_row_never_reads_its_header() {
    // A complete row with a NULL hash is filled from the generation, without a
    // header read even though the log is corrupt.
    let f = fixture_with_fully_bound_row(None);
    corrupt_log(&f.store, f.session_id);
    let report = import_session_rows(&f.store, &f.index, &f.service).expect("import");
    assert!(
        report.read_errors.is_empty(),
        "a complete row is not opened"
    );
    assert_eq!(report.backfilled, 1);
    delete_row(&f.index, f.session_id);
    let report = import_session_rows(&f.store, &f.index, &f.service).expect("import");
    assert_eq!(
        report.read_errors,
        vec![f.session_id],
        "the read path exists and fails on corruption"
    );
}
