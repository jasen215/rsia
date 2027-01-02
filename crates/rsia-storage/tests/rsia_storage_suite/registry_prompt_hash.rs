#![allow(dead_code, unused_imports)]
//! The pinned-hash read used by the startup import (spec 27.2 §3.1 rule 5):
//! a session's preset generation stays readable after it is no longer active.

use crate::support;

use rsia_protocol::PresetRef;
use rsia_storage::registry::{EMPTY_SHA256, Registry, minimal_preset_id};

use support::session::{add_preset_generation, fixture};

#[test]
fn a_pinned_generation_hash_is_readable_after_the_generation_is_not_active() {
    let f = fixture();
    let id = minimal_preset_id();
    add_preset_generation(&f, id, 2, EMPTY_SHA256);
    f.service.with_connection(|conn| {
        conn.execute(
            "UPDATE preset_generations SET status = 'revoked' \
             WHERE preset_id = ?1 AND generation = 2",
            [id.to_string()],
        )
        .expect("revoke");
    });
    let hash = f
        .service
        .prompt_hash(PresetRef {
            preset_id: id,
            generation: 2,
        })
        .expect("status-agnostic read");
    assert_eq!(hash.as_str(), EMPTY_SHA256);
}
