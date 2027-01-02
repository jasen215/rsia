#![allow(dead_code, unused_imports)]
use crate::support;

use rsia_protocol::{
    MessageId, MessageRole, SearchMode, SearchPage, SearchRequest, SessionId, Timestamp,
};
use support::search::{SearchFixture, message_event, open_search, seed_session};

fn browse(fixture: &SearchFixture, include_archived: bool) -> SearchRequest {
    SearchRequest::new(
        fixture.agent.clone(),
        SearchMode::Browse { include_archived },
    )
}

fn page(fixture: &SearchFixture, include_archived: bool, limit: u16, offset: u32) -> SearchPage {
    let mut request = browse(fixture, include_archived);
    request.limit = limit;
    request.offset = offset;
    fixture.search.search(&request).expect("browse")
}

/// Append `count` messages to a fresh session and return the session plus the
/// message ids in log order (index `n - 1` is seq `n`).
fn seeded(
    fixture: &SearchFixture,
    agent: &str,
    origin: &str,
    status: &str,
    count: u64,
    last_active_at: i64,
) -> (SessionId, Vec<MessageId>) {
    let session = seed_session(fixture, agent, origin, status, count, last_active_at);
    let mut ids = Vec::new();
    for seq in 1..=count {
        let (event, id) = message_event(session, seq, "cli", format!("body {seq}"));
        fixture.append(event);
        ids.push(id);
    }
    (session, ids)
}

fn hit_for(page: &SearchPage, session: SessionId) -> &rsia_protocol::SearchHit {
    page.hits
        .iter()
        .find(|hit| hit.session_id == session)
        .expect("hit for session")
}

#[test]
fn browse_lists_visible_sessions_with_their_latest_indexed_message() {
    let dir = support::temp_dir();
    let fixture = open_search(dir.path(), true);
    let (older, older_ids) = seeded(&fixture, "agent-a", "cli", "active", 2, 100);
    let (newer, newer_ids) = seeded(&fixture, "agent-a", "cli", "active", 2, 200);

    let page = page(&fixture, false, 20, 0);

    assert_eq!(page.total, 2);
    assert_eq!(page.hits.len(), 2);
    assert_eq!(page.next_offset, None);
    assert_eq!(page.indexed_through_seq, None);

    let newer_hit = hit_for(&page, newer);
    assert_eq!(newer_hit.message_id, newer_ids[1]);
    assert_eq!(newer_hit.seq, 2);
    assert_eq!(newer_hit.snippet, "body 2");
    assert_eq!(newer_hit.role, MessageRole::User);
    assert_eq!(newer_hit.score, 0.0);
    assert_eq!(newer_hit.source, "cli");
    assert!(!newer_hit.truncated);

    let older_hit = hit_for(&page, older);
    assert_eq!(older_hit.message_id, older_ids[1]);
    assert_eq!(older_hit.seq, 2);
    assert_eq!(older_hit.snippet, "body 2");
}

#[test]
fn browse_skips_sessions_without_indexed_messages_but_counts_them_in_total() {
    let dir = support::temp_dir();
    let fixture = open_search(dir.path(), true);
    let empty = seed_session(&fixture, "agent-a", "cli", "active", 0, 200);
    let (with_message, ids) = seeded(&fixture, "agent-a", "cli", "active", 1, 100);

    let page = page(&fixture, false, 20, 0);

    assert_eq!(page.total, 2);
    assert_eq!(page.hits.len(), 1);
    assert_eq!(page.hits[0].session_id, with_message);
    assert_eq!(page.hits[0].message_id, ids[0]);
    assert!(page.hits.iter().all(|hit| hit.session_id != empty));
}

#[test]
fn browse_orders_by_last_active_desc() {
    let dir = support::temp_dir();
    let fixture = open_search(dir.path(), true);
    let (oldest, _) = seeded(&fixture, "agent-a", "cli", "active", 1, 10);
    let (newest, _) = seeded(&fixture, "agent-a", "cli", "active", 1, 30);
    let (middle, _) = seeded(&fixture, "agent-a", "cli", "active", 1, 20);

    let page = page(&fixture, false, 20, 0);

    let order: Vec<SessionId> = page.hits.iter().map(|hit| hit.session_id).collect();
    assert_eq!(order, vec![newest, middle, oldest]);
}

#[test]
fn browse_archived_filter_works() {
    let dir = support::temp_dir();
    let fixture = open_search(dir.path(), true);
    let (active, active_ids) = seeded(&fixture, "agent-a", "cli", "active", 1, 100);
    let (archived, archived_ids) = seeded(&fixture, "agent-a", "cli", "archived", 1, 200);

    let default_page = page(&fixture, false, 20, 0);
    assert_eq!(default_page.total, 1);
    assert_eq!(default_page.hits.len(), 1);
    assert_eq!(default_page.hits[0].session_id, active);
    assert_eq!(default_page.hits[0].message_id, active_ids[0]);

    let all_page = page(&fixture, true, 20, 0);
    assert_eq!(all_page.total, 2);
    assert_eq!(all_page.hits.len(), 2);
    assert_eq!(all_page.hits[0].session_id, archived);
    assert_eq!(all_page.hits[0].message_id, archived_ids[0]);
}

#[test]
fn browse_paginates_over_sessions() {
    let dir = support::temp_dir();
    let fixture = open_search(dir.path(), true);
    let (first, first_ids) = seeded(&fixture, "agent-a", "cli", "active", 1, 300);
    // An empty session sits on the second session page: it advances the
    // session cursor but contributes no hit.
    let empty = seed_session(&fixture, "agent-a", "cli", "active", 0, 200);
    let (third, third_ids) = seeded(&fixture, "agent-a", "cli", "active", 1, 100);

    let one = page(&fixture, false, 1, 0);
    assert_eq!(one.total, 3);
    assert_eq!(one.hits.len(), 1);
    assert_eq!(one.hits[0].session_id, first);
    assert_eq!(one.hits[0].message_id, first_ids[0]);
    assert_eq!(one.next_offset, Some(1));

    let two = page(&fixture, false, 1, 1);
    assert_eq!(two.total, 3);
    assert!(two.hits.is_empty(), "the empty session yields no hit");
    assert_eq!(
        two.next_offset,
        Some(2),
        "next offset follows sessions, not hits"
    );

    let three = page(&fixture, false, 1, 2);
    assert_eq!(three.total, 3);
    assert_eq!(three.hits.len(), 1);
    assert_eq!(three.hits[0].session_id, third);
    assert_eq!(three.hits[0].message_id, third_ids[0]);
    assert_eq!(three.next_offset, None);

    let sessions: Vec<SessionId> = [one, two, three]
        .iter()
        .flat_map(|page| page.hits.iter().map(|hit| hit.session_id))
        .collect();
    let unique: std::collections::BTreeSet<SessionId> = sessions.iter().copied().collect();
    assert_eq!(sessions.len(), 2);
    assert_eq!(unique.len(), 2);
    assert!(sessions.contains(&first));
    assert!(sessions.contains(&third));
    assert!(!sessions.contains(&empty));
}

#[test]
fn browse_source_is_the_session_origin() {
    let dir = support::temp_dir();
    let fixture = open_search(dir.path(), true);
    let (subagent, _) = seeded(&fixture, "agent-a", "subagent", "active", 1, 100);

    let page = page(&fixture, false, 20, 0);

    assert_eq!(page.hits.len(), 1);
    assert_eq!(page.hits[0].session_id, subagent);
    assert_eq!(page.hits[0].source, "subagent");
}

#[test]
fn browse_only_lists_sessions_owned_by_the_requesting_agent() {
    let dir = support::temp_dir();
    let fixture = open_search(dir.path(), true);
    let (mine, ids) = seeded(&fixture, "agent-a", "cli", "active", 1, 100);
    seeded(&fixture, "agent-b", "cli", "active", 1, 200);

    let page = page(&fixture, false, 20, 0);

    assert_eq!(page.total, 1);
    assert_eq!(page.hits.len(), 1);
    assert_eq!(page.hits[0].session_id, mine);
    assert_eq!(page.hits[0].message_id, ids[0]);
}

#[test]
fn browse_treats_a_null_status_as_active() {
    let dir = support::temp_dir();
    let fixture = open_search(dir.path(), true);
    let session = SessionId::new();
    fixture.index.with_connection(|conn| {
        conn.execute(
            "INSERT INTO sessions \
             (id, agent_id, status, origin, last_seq, created_at, last_active_at) \
             VALUES (?1, 'agent-a', NULL, 'cli', 0, 100, 100)",
            rusqlite::params![session.to_string()],
        )
        .expect("seed null-status session");
    });
    let (event, id) = message_event(session, 1, "cli", "body 1");
    fixture.append(event);

    let page = page(&fixture, false, 20, 0);

    assert_eq!(page.total, 1);
    assert_eq!(page.hits.len(), 1);
    assert_eq!(page.hits[0].session_id, session);
    assert_eq!(page.hits[0].message_id, id);
}

#[test]
fn browse_watermark_is_none_for_cross_session_pages() {
    let dir = support::temp_dir();
    let fixture = open_search(dir.path(), true);
    let (session, _) = seeded(&fixture, "agent-a", "cli", "active", 3, 100);

    let page = page(&fixture, false, 20, 0);

    assert_eq!(page.hits[0].session_id, session);
    assert_eq!(page.indexed_through_seq, None);
    assert_eq!(
        page.hits[0].created_at,
        Timestamp::from_millis(1_793_232_000_000 + 3)
    );
}
