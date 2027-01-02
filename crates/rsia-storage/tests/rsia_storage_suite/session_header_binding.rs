#![allow(dead_code, unused_imports)]
//! `create_session` writes the pinned binding into the header (spec 27.2
//! §3.1 rule 4, §4 rule 1).

use crate::support;

use rsia_protocol::SessionEvent;
use rsia_storage::registry::Registry;

use support::session::fixture;

#[test]
fn create_session_writes_the_binding_into_the_header() {
    let f = fixture();
    let created = f.service.create_session(f.request()).expect("create");
    let events = f
        .service
        .store()
        .read_page(created.session_id, 1, 1)
        .expect("read")
        .events;
    let SessionEvent::Header(header) = &events[0].event else {
        panic!("first event is a header");
    };
    assert!(header.validate_binding().is_ok());
    let row = f
        .service
        .index()
        .session_binding(created.session_id)
        .expect("row")
        .expect("present");
    assert_eq!(header.agent_id, row.agent_id);
    assert_eq!(header.workspace_id, row.workspace_id);
    assert_eq!(header.workspace_generation, row.workspace_generation);
    assert_eq!(header.preset_id, row.preset_id);
    assert_eq!(header.preset_generation, row.preset_generation);
    assert_eq!(header.format_version, 2);
    assert!(header.cwd.is_some(), "every new header pins a cwd");
    assert_eq!(
        row.preset_prompt_hash.as_deref(),
        Some(created.preset_prompt_hash.as_str())
    );
    assert!(
        header.preset_id.is_some(),
        "preset_prompt_hash is row-only, the header carries the pins"
    );
}
