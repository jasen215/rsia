#![allow(dead_code, unused_imports)]
use crate::support;

use rsia_protocol::{
    ErrorCode, MAX_SNIPPET_BYTES, MessageId, SearchMode, SearchPage, SearchRequest, SessionId,
};
use support::search::{SearchFixture, message_event, open_search, seed_session};

fn scroll(
    fixture: &SearchFixture,
    session: SessionId,
    around: MessageId,
    window: u16,
) -> SearchRequest {
    SearchRequest::new(
        fixture.agent.clone(),
        SearchMode::Scroll {
            session_id: session,
            around,
            window,
        },
    )
}

/// Seed `count` messages under a fresh session and return the session and the
/// message ids in log order (index `n - 1` is seq `n`).
fn seeded(
    fixture: &SearchFixture,
    agent: &str,
    status: &str,
    count: u64,
) -> (SessionId, Vec<MessageId>) {
    let session = seed_session(fixture, agent, "cli", status, count, 10);
    let mut ids = Vec::new();
    for seq in 1..=count {
        let (event, id) = message_event(session, seq, "needle", format!("body {seq}"));
        fixture.append(event);
        ids.push(id);
    }
    (session, ids)
}

fn seqs(page: &SearchPage) -> Vec<u64> {
    page.hits.iter().map(|hit| hit.seq).collect()
}

#[test]
fn scroll_returns_the_anchor_window() {
    let dir = support::temp_dir();
    let fixture = open_search(dir.path(), true);
    let (session, ids) = seeded(&fixture, "agent-a", "active", 5);

    let request = scroll(&fixture, session, ids[2], 1);
    let page = fixture.search.search(&request).expect("scroll");

    assert_eq!(seqs(&page), vec![2, 3, 4]);
    assert_eq!(page.total, 3);
    assert_eq!(page.next_offset, None);
    assert_eq!(page.indexed_through_seq, Some(5));
    assert!(page.hits.iter().all(|hit| hit.session_id == session));
    for hit in &page.hits {
        assert_eq!(hit.score, 0.0);
        assert_eq!(hit.source, "cli");
        assert_eq!(hit.role, rsia_protocol::MessageRole::User);
        assert_eq!(hit.snippet, format!("body {}", hit.seq));
        assert!(!hit.truncated);
    }
    assert_eq!(page.hits[1].message_id, ids[2]);
}

#[test]
fn scroll_window_beyond_the_edges_saturates() {
    let dir = support::temp_dir();
    let fixture = open_search(dir.path(), true);
    let (session, ids) = seeded(&fixture, "agent-a", "active", 5);

    let request = scroll(&fixture, session, ids[0], 5);
    let page = fixture.search.search(&request).expect("scroll");

    assert_eq!(seqs(&page), vec![1, 2, 3, 4, 5]);
    assert_eq!(page.total, 5);
    assert!(page.hits.iter().all(|hit| hit.seq > 0));
}

#[test]
fn scroll_missing_anchor_is_not_found() {
    let dir = support::temp_dir();
    let fixture = open_search(dir.path(), true);
    let (session, _ids) = seeded(&fixture, "agent-a", "active", 3);

    let request = scroll(&fixture, session, MessageId::new(), 1);
    let error = fixture.search.search(&request).unwrap_err();
    assert_eq!(error.code, ErrorCode::NotFound_);
}

#[test]
fn scroll_rejects_zero_and_oversize_window() {
    let dir = support::temp_dir();
    let fixture = open_search(dir.path(), true);
    let (session, ids) = seeded(&fixture, "agent-a", "active", 3);

    for window in [0, rsia_protocol::MAX_SCROLL_WINDOW + 1] {
        let request = scroll(&fixture, session, ids[1], window);
        let error = fixture.search.search(&request).unwrap_err();
        assert_eq!(error.code, ErrorCode::Validation_, "window {window}");
    }
}

#[test]
fn scroll_still_works_for_an_archived_session() {
    let dir = support::temp_dir();
    let fixture = open_search(dir.path(), true);
    let (session, ids) = seeded(&fixture, "agent-a", "archived", 3);

    let request = scroll(&fixture, session, ids[1], 1);
    let page = fixture.search.search(&request).expect("scroll archived");

    assert_eq!(seqs(&page), vec![1, 2, 3]);
    assert_eq!(page.total, 3);
    assert_eq!(page.hits[1].message_id, ids[1]);
}

#[test]
fn scroll_rejects_another_agents_session_as_not_found() {
    let dir = support::temp_dir();
    let fixture = open_search(dir.path(), true);
    let (session, ids) = seeded(&fixture, "agent-b", "active", 3);

    let request = scroll(&fixture, session, ids[1], 1);
    let error = fixture.search.search(&request).unwrap_err();
    assert_eq!(error.code, ErrorCode::NotFound_);
}

#[test]
fn scroll_anchor_in_another_session_of_the_same_agent_is_not_found() {
    let dir = support::temp_dir();
    let fixture = open_search(dir.path(), true);
    let (session, _ids) = seeded(&fixture, "agent-a", "active", 2);
    let (_other, other_ids) = seeded(&fixture, "agent-a", "active", 2);

    let request = scroll(&fixture, session, other_ids[0], 1);
    let error = fixture.search.search(&request).unwrap_err();
    assert_eq!(error.code, ErrorCode::NotFound_);
}

#[test]
fn scroll_missing_session_is_not_found() {
    let dir = support::temp_dir();
    let fixture = open_search(dir.path(), true);

    let request = scroll(&fixture, SessionId::new(), MessageId::new(), 1);
    let error = fixture.search.search(&request).unwrap_err();
    assert_eq!(error.code, ErrorCode::NotFound_);
}

#[test]
fn scroll_marks_a_body_over_the_snippet_cap_as_truncated() {
    let dir = support::temp_dir();
    let fixture = open_search(dir.path(), true);
    let session = seed_session(&fixture, "agent-a", "cli", "active", 1, 10);
    let (event, id) = message_event(session, 1, "needle", "x".repeat(MAX_SNIPPET_BYTES + 1));
    fixture.append(event);

    let page = fixture
        .search
        .search(&scroll(&fixture, session, id, 1))
        .expect("scroll truncated");

    assert_eq!(page.hits.len(), 1);
    assert!(page.hits[0].truncated);
    assert_eq!(page.hits[0].snippet.len(), MAX_SNIPPET_BYTES);
}
