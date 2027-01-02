#![allow(dead_code, unused_imports)]
use crate::support;

use rsia_protocol::{ErrorCode, HitSurface, SearchMode, SearchPage, SearchRequest, ShadowReason};
use support::search::{
    SearchFixture, cascaded_fixture, message, message_event, open_search, seed_session,
};

fn discovery(query: &str, include_archived: bool) -> SearchMode {
    SearchMode::Discovery {
        query: query.into(),
        include_archived,
    }
}

fn page(fixture: &SearchFixture, query: &str, limit: u16, offset: u32) -> SearchPage {
    let mut request = SearchRequest::new(fixture.agent.clone(), discovery(query, false));
    request.limit = limit;
    request.offset = offset;
    fixture.search.search(&request).expect("discovery query")
}

#[test]
fn discovery_returns_a_matching_message() {
    let dir = support::temp_dir();
    let fixture = open_search(dir.path(), true);
    let session = seed_session(&fixture, "agent-a", "cli", "active", 1, 10);
    fixture.append(message(session, 1, "needle", "a needle in the haystack"));

    let page = page(&fixture, "needle", 20, 0);
    assert_eq!(page.total, 1);
    assert_eq!(page.hits.len(), 1);
    let hit = &page.hits[0];
    assert!(hit.score < 0.0, "raw BM25 score is negative: {}", hit.score);
    assert_eq!(hit.surface, HitSurface::Current);
    assert_eq!(hit.shadow_reason, None);
    assert_eq!(page.indexed_through_seq, None);
    assert_eq!(page.next_offset, None);
    assert!(hit.snippet.contains("needle"), "snippet: {}", hit.snippet);
}

#[test]
fn subagent_hits_sort_after_interactive_hits() {
    let dir = support::temp_dir();
    let fixture = open_search(dir.path(), true);
    let interactive = seed_session(&fixture, "agent-a", "cli", "active", 1, 10);
    let (interactive_event, interactive_id) =
        message_event(interactive, 1, "needle", "needle interactive");
    fixture.append(interactive_event);
    let subagent = seed_session(&fixture, "agent-a", "subagent", "active", 2, 10);
    let (one_event, one_id) = message_event(subagent, 1, "needle", "needle once");
    let (three_event, three_id) = message_event(subagent, 2, "needle", "needle needle needle");
    fixture.append(one_event);
    fixture.append(three_event);

    let page = page(&fixture, "needle", 20, 0);
    assert_eq!(page.total, 3);
    let ids: Vec<_> = page.hits.iter().map(|hit| hit.message_id).collect();
    assert_eq!(ids, vec![interactive_id, three_id, one_id]);

    let hit = page
        .hits
        .iter()
        .find(|hit| hit.message_id == three_id)
        .expect("three-occurrence hit");
    let raw: f64 = fixture.index.with_connection(|conn| {
        conn.query_row(
            "SELECT bm25(message_fts) FROM message_fts \
             JOIN session_messages sm ON sm.rowid = message_fts.rowid \
             WHERE sm.message_id = ?1 AND message_fts MATCH ?2",
            rusqlite::params![three_id.to_string(), "\"needle\""],
            |row| row.get(0),
        )
        .expect("raw bm25")
    });
    assert_eq!(hit.score, raw as f32);
}

#[test]
fn two_pages_join_without_duplicates_or_gaps() {
    let dir = support::temp_dir();
    let fixture = open_search(dir.path(), true);
    let session = seed_session(&fixture, "agent-a", "cli", "active", 5, 10);
    for seq in 1..=5 {
        fixture.append(message(session, seq, "needle", format!("needle {seq}")));
    }

    let first = page(&fixture, "needle", 2, 0);
    let second = page(&fixture, "needle", 2, 2);
    let third = page(&fixture, "needle", 2, 4);
    assert_eq!(first.total, 5);
    assert_eq!(first.hits.len(), 2);
    assert_eq!(second.hits.len(), 2);
    assert_eq!(third.hits.len(), 1);
    assert_eq!(first.next_offset, Some(2));
    assert_eq!(second.next_offset, Some(4));
    assert_eq!(third.next_offset, None);

    let mut ids = Vec::new();
    for page in [first, second, third] {
        ids.extend(page.hits.iter().map(|hit| hit.message_id));
    }
    let unique: std::collections::BTreeSet<_> = ids.iter().collect();
    assert_eq!(ids.len(), 5);
    assert_eq!(unique.len(), 5);
}

#[test]
fn rebuilding_twice_does_not_duplicate_a_hit() {
    let dir = support::temp_dir();
    let fixture = open_search(dir.path(), true);
    let session = seed_session(&fixture, "agent-a", "cli", "active", 1, 10);
    fixture.append(message(session, 1, "needle", "one needle"));

    fixture
        .index
        .rebuild_indexes(&fixture.store)
        .expect("rebuild");
    fixture
        .index
        .rebuild_indexes(&fixture.store)
        .expect("rebuild");

    let page = page(&fixture, "needle", 20, 0);
    assert_eq!(page.total, 1);
    assert_eq!(page.hits.len(), 1);
}

#[test]
fn equal_scores_use_a_deterministic_tie_breaker() {
    let dir = support::temp_dir();
    let fixture = open_search(dir.path(), true);
    let session = seed_session(&fixture, "agent-a", "cli", "active", 2, 10);
    let (first_event, first_id) = message_event(session, 1, "needle", "needle");
    let (second_event, second_id) = message_event(session, 2, "needle", "needle");
    fixture.append(first_event);
    fixture.append(second_event);

    let first = page(&fixture, "needle", 1, 0);
    let second = page(&fixture, "needle", 1, 1);
    assert_eq!(first.total, 2);
    assert_eq!(first.hits.len(), 1);
    assert_eq!(second.hits.len(), 1);
    assert_eq!(first.hits[0].message_id, first_id);
    assert_eq!(second.hits[0].message_id, second_id);
    assert!(first.hits[0].created_at <= second.hits[0].created_at);
    assert_ne!(first.hits[0].message_id, second.hits[0].message_id);
}

#[test]
fn a_query_with_quotes_and_operators_is_treated_as_phrases() {
    let dir = support::temp_dir();
    let fixture = open_search(dir.path(), true);
    let session = seed_session(&fixture, "agent-a", "cli", "active", 1, 10);
    fixture.append(message(session, 1, "needle", "he said \"needle\""));

    for query in ["needle", "\"needle\"", "-needle", "(needle)"] {
        let request = SearchRequest::new(fixture.agent.clone(), discovery(query, false));
        assert!(fixture.search.search(&request).is_ok(), "{query}");
    }
    for query in ["*", "-", "()"] {
        let request = SearchRequest::new(fixture.agent.clone(), discovery(query, false));
        assert_eq!(
            fixture.search.search(&request).unwrap_err().code,
            ErrorCode::Validation_,
            "{query}"
        );
    }
}

#[test]
fn an_empty_query_is_validation() {
    let dir = support::temp_dir();
    let fixture = open_search(dir.path(), true);
    let session = seed_session(&fixture, "agent-a", "cli", "active", 1, 10);
    fixture.append(message(session, 1, "needle", "needle"));

    let request = SearchRequest::new(fixture.agent.clone(), discovery("   ", false));
    assert_eq!(
        fixture.search.search(&request).unwrap_err().code,
        ErrorCode::Validation_
    );
}

#[test]
fn role_and_session_id_are_not_searchable() {
    let dir = support::temp_dir();
    let fixture = open_search(dir.path(), true);
    let session = seed_session(&fixture, "agent-a", "cli", "active", 1, 10);
    fixture.append(message(session, 1, "needle", "hay"));

    let page = page(&fixture, "user", 20, 0);
    assert_eq!(page.total, 0);
    assert!(page.hits.is_empty());
}

#[test]
fn archived_sessions_are_excluded_by_default_and_included_on_request() {
    let dir = support::temp_dir();
    let fixture = open_search(dir.path(), true);
    let active = seed_session(&fixture, "agent-a", "cli", "active", 1, 10);
    let archived = seed_session(&fixture, "agent-a", "cli", "archived", 1, 5);
    fixture.append(message(active, 1, "needle", "needle active"));
    fixture.append(message(archived, 1, "needle", "needle archived"));

    let default = page(&fixture, "needle", 20, 0);
    assert_eq!(default.total, 1);
    assert_eq!(default.hits[0].session_id, active);

    let request = SearchRequest::new(fixture.agent.clone(), discovery("needle", true));
    let all = fixture.search.search(&request).expect("include archived");
    assert_eq!(all.total, 2);
    assert_eq!(all.hits.len(), 2);
}

#[test]
fn discovery_returns_current_and_shadowed_hits() {
    let (fixture, _session, ids) = cascaded_fixture();
    let page = page(&fixture, "needle", 20, 0);
    assert_eq!(page.total, 6);
    assert_eq!(page.hits.len(), 6);

    let by_id = |id| {
        page.hits
            .iter()
            .find(|hit| hit.message_id == id)
            .expect("hit for message")
    };
    assert_eq!(by_id(ids.m1).surface, HitSurface::Shadowed);
    assert_eq!(by_id(ids.m1).shadow_reason, Some(ShadowReason::Reset));
    assert_eq!(by_id(ids.m2).surface, HitSurface::Shadowed);
    assert_eq!(by_id(ids.m2).shadow_reason, Some(ShadowReason::Branch));
    assert_eq!(by_id(ids.m3).surface, HitSurface::Shadowed);
    assert_eq!(by_id(ids.m3).shadow_reason, Some(ShadowReason::Compaction));
    assert_eq!(by_id(ids.m4).surface, HitSurface::Shadowed);
    assert_eq!(by_id(ids.m4).shadow_reason, Some(ShadowReason::Compaction));
    assert_eq!(by_id(ids.m5).surface, HitSurface::Current);
    assert_eq!(by_id(ids.m6).surface, HitSurface::Current);
}
