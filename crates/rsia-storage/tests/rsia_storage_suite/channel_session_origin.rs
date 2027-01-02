#![allow(dead_code, unused_imports)]
//! `sessions.origin` is a projection of `SessionHeader.origin`: the create
//! path writes it from the request and the startup import restores it from the
//! authoritative header, never from a constant or a column default.

use crate::support;

use rsia_storage::registry::Registry;
use rsia_storage::{JsonlEventStore, SqliteIndex, import_session_rows};

use support::session::fixture;
use support::session_import::{delete_row, read_row, read_row_optional};

const ORIGIN: &str = "channel-group";

#[test]
fn a_new_channel_group_session_projects_its_origin() {
    let f = fixture();
    let mut request = f.request();
    request.origin = ORIGIN.to_owned();

    let handle = f.service.create_session(request).expect("create");
    let index = SqliteIndex::open(&f.service.paths().db).expect("index");

    let row = read_row(&index, handle.session_id);
    assert_eq!(
        row.origin.as_deref(),
        Some(ORIGIN),
        "the sessions row projects the request origin"
    );

    let session = f.service.get_session(handle.session_id).expect("get");
    assert_eq!(
        session.origin.as_deref(),
        Some(ORIGIN),
        "session.get projects the request origin"
    );
}

#[test]
fn import_restores_origin_from_the_header_after_the_row_is_deleted() {
    let f = fixture();
    let store = JsonlEventStore::open(&f.service.paths().sessions);
    let index = SqliteIndex::open(&f.service.paths().db).expect("index");

    let mut request = f.request();
    request.origin = ORIGIN.to_owned();
    let handle = f.service.create_session(request).expect("create");

    delete_row(&index, handle.session_id);
    assert!(
        read_row_optional(&index, handle.session_id).is_none(),
        "the row starts missing"
    );

    let report = import_session_rows(&store, &index, &f.service).expect("import");
    assert_eq!(report.imported, 1);

    let row = read_row(&index, handle.session_id);
    assert_eq!(
        row.origin.as_deref(),
        Some(ORIGIN),
        "the import binds the header origin, not a constant and not NULL"
    );

    let session = f.service.get_session(handle.session_id).expect("get");
    assert_eq!(session.origin.as_deref(), Some(ORIGIN));
}
