#![allow(dead_code, unused_imports)]
use crate::support;

use rsia_core::EventStore;
use rsia_protocol::{HitSurface, SearchMode, SearchRequest, ShadowReason};
use support::search::{cascaded_fixture, message, open_search, reset_event, seed_session};

#[test]
fn cascaded_cuts_report_the_boundary_that_hid_each_message() {
    let (fixture, session, ids) = cascaded_fixture();
    let request = SearchRequest::new(
        fixture.agent.clone(),
        SearchMode::Read {
            session_id: session,
            head_tail: None,
        },
    );
    let page = fixture.search.search(&request).unwrap();
    let by_id = |id| page.hits.iter().find(|hit| hit.message_id == id).unwrap();
    assert_eq!(by_id(ids.m1).surface, HitSurface::Shadowed);
    assert_eq!(by_id(ids.m1).shadow_reason, Some(ShadowReason::Reset));
    assert_eq!(by_id(ids.m2).shadow_reason, Some(ShadowReason::Branch));
    assert_eq!(by_id(ids.m3).surface, HitSurface::Shadowed);
    assert_eq!(by_id(ids.m3).shadow_reason, Some(ShadowReason::Compaction));
    assert_eq!(by_id(ids.m4).shadow_reason, Some(ShadowReason::Compaction));
    assert_eq!(by_id(ids.m5).surface, HitSurface::Current);
    assert_eq!(by_id(ids.m6).surface, HitSurface::Current);
}

#[test]
fn classification_matches_the_surface_projection() {
    let (fixture, session, _) = cascaded_fixture();
    let events = fixture.store.read_from(session, 1, 10_000).unwrap();
    let surface = rsia_core::surface::project(&events).unwrap();
    let current: std::collections::BTreeSet<_> =
        surface.messages.iter().map(|message| message.id).collect();
    let request = SearchRequest::new(
        fixture.agent.clone(),
        SearchMode::Read {
            session_id: session,
            head_tail: None,
        },
    );
    let page = fixture.search.search(&request).unwrap();
    for event in &events {
        let rsia_protocol::SessionEvent::Message(message) = &event.event else {
            continue;
        };
        if message.content.is_empty()
            && matches!(
                message.role,
                rsia_protocol::MessageRole::Assistant | rsia_protocol::MessageRole::System
            )
        {
            continue;
        }
        let hit = page
            .hits
            .iter()
            .find(|hit| hit.message_id == message.id)
            .expect("every non-empty message is readable");
        assert_eq!(
            hit.surface == HitSurface::Current,
            current.contains(&message.id),
            "{}",
            message.id
        );
    }
}

#[test]
fn a_torn_tail_leaves_the_complete_entries_readable() {
    let dir = support::temp_dir();
    let fixture = open_search(dir.path(), true);
    let session = seed_session(&fixture, "agent-a", "cli", "active", 3, 10);
    let before = message(session, 1, "needle", "before reset");
    let before_id = match &before.event {
        rsia_protocol::SessionEvent::Message(body) => body.id,
        _ => unreachable!("message builder makes a message"),
    };
    fixture.append(before);
    fixture.append(reset_event(session, 2));
    fixture.append(message(session, 3, "needle", "after reset"));
    support::damaged_log::append_torn_line(&fixture.store, session, "{\"id\":\"partial\"");
    let request = SearchRequest::new(
        fixture.agent.clone(),
        SearchMode::Read {
            session_id: session,
            head_tail: None,
        },
    );
    let page = fixture.search.search(&request).unwrap();
    let hit = page
        .hits
        .iter()
        .find(|hit| hit.message_id == before_id)
        .expect("the complete entry before the torn tail is readable");
    assert_eq!(hit.surface, HitSurface::Shadowed);
    assert_eq!(hit.shadow_reason, Some(ShadowReason::Reset));
}
