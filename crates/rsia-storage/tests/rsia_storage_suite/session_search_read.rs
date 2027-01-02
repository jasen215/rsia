#![allow(dead_code, unused_imports)]
use crate::support;

use rsia_protocol::{ErrorCode, SearchMode, SearchRequest};
use support::search::{message, open_search, seed_session};

#[test]
fn read_returns_head_and_tail_with_total_and_watermark() {
    let dir = support::temp_dir();
    let fixture = open_search(dir.path(), true);
    let session = seed_session(&fixture, "agent-a", "cli", "active", 5, 10);
    for seq in 1..=5 {
        fixture.append(message(session, seq, "needle", format!("m{seq}")));
    }
    let request = SearchRequest::new(
        fixture.agent.clone(),
        SearchMode::Read {
            session_id: session,
            head_tail: Some(2),
        },
    );
    let page = fixture.search.search(&request).unwrap();
    let seqs: Vec<u64> = page.hits.iter().map(|hit| hit.seq).collect();
    assert_eq!(seqs, vec![1, 2, 4, 5]);
    assert_eq!(page.total, 5);
    assert_eq!(page.indexed_through_seq, Some(5));
    assert_eq!(page.next_offset, None);
}

#[test]
fn a_message_over_32_kib_truncates_on_a_char_boundary() {
    let dir = support::temp_dir();
    let fixture = open_search(dir.path(), true);
    let session = seed_session(&fixture, "agent-a", "cli", "active", 1, 10);
    let body = format!("{}é tail", "a ".repeat(16_383) + "a");
    fixture.append(message(session, 1, "needle", body));
    let request = SearchRequest::new(
        fixture.agent.clone(),
        SearchMode::Read {
            session_id: session,
            head_tail: None,
        },
    );
    let page = fixture.search.search(&request).unwrap();
    assert!(page.hits[0].truncated);
    assert_eq!(page.hits[0].snippet.len(), 32_767);
}

#[test]
fn read_still_works_for_an_archived_session() {
    let dir = support::temp_dir();
    let fixture = open_search(dir.path(), true);
    let session = seed_session(&fixture, "agent-a", "cli", "archived", 1, 10);
    fixture.append(message(session, 1, "needle", "archived body"));
    let request = SearchRequest::new(
        fixture.agent.clone(),
        SearchMode::Read {
            session_id: session,
            head_tail: None,
        },
    );
    let page = fixture.search.search(&request).expect("read archived");
    assert_eq!(page.total, 1);
    assert_eq!(page.hits.len(), 1);
    assert_eq!(page.hits[0].seq, 1);
    assert_eq!(page.hits[0].snippet, "archived body");
}

#[test]
fn read_rejects_another_agents_session_as_not_found() {
    let dir = support::temp_dir();
    let fixture = open_search(dir.path(), true);
    let session = seed_session(&fixture, "agent-b", "cli", "active", 1, 10);
    fixture.append(message(session, 1, "needle", "secret"));
    let request = SearchRequest::new(
        fixture.agent.clone(),
        SearchMode::Read {
            session_id: session,
            head_tail: None,
        },
    );
    assert_eq!(
        fixture.search.search(&request).unwrap_err().code,
        ErrorCode::NotFound_
    );
}

#[test]
fn read_of_another_agents_unindexed_session_is_not_found_without_a_rebuild() {
    let dir = support::temp_dir();
    let fixture = open_search(dir.path(), true);
    let healthy = seed_session(&fixture, "agent-a", "cli", "active", 1, 10);
    fixture.append(message(healthy, 1, "needle", "visible"));
    let other = seed_session(&fixture, "agent-b", "cli", "active", 1, 10);
    let request = SearchRequest::new(
        fixture.agent.clone(),
        SearchMode::Read {
            session_id: other,
            head_tail: None,
        },
    );
    assert_eq!(
        fixture.search.search(&request).unwrap_err().code,
        ErrorCode::NotFound_
    );
    assert!(!fixture.index.is_rebuilding());
}

#[test]
fn a_lagging_index_reports_a_watermark_below_last_seq() {
    let dir = support::temp_dir();
    let indexed = open_search(dir.path(), true);
    let session = seed_session(&indexed, "agent-a", "cli", "active", 2, 10);
    indexed.append(message(session, 1, "needle", "one"));
    indexed.append(message(session, 2, "needle", "two"));
    let plain = support::search::store_without_index(dir.path());
    plain
        .append(message(session, 3, "needle", "three"))
        .unwrap();
    support::search::set_last_seq(&indexed.index, session, 3);
    let request = SearchRequest::new(
        indexed.agent.clone(),
        SearchMode::Read {
            session_id: session,
            head_tail: None,
        },
    );
    let page = indexed.search.search(&request).unwrap();
    assert_eq!(page.indexed_through_seq, Some(2));
    assert_eq!(page.total, 2);
    assert!(!indexed.index.is_rebuilding());
}

#[test]
fn a_missing_index_returns_index_rebuilding_then_the_same_query_succeeds() {
    let dir = support::temp_dir();
    let fixture = open_search(dir.path(), false);
    let session = seed_session(&fixture, "agent-a", "cli", "active", 1, 10);
    fixture
        .store
        .append(message(session, 1, "needle", "one"))
        .unwrap();
    let request = SearchRequest::new(
        fixture.agent.clone(),
        SearchMode::Read {
            session_id: session,
            head_tail: None,
        },
    );
    let error = fixture.search.search(&request).unwrap_err();
    assert_eq!(error.code, ErrorCode::IndexRebuilding);
    assert!(error.code.retryable());
    let page = (0..500)
        .find_map(|_| match fixture.search.search(&request) {
            Ok(page) => Some(page),
            Err(error) if error.code == ErrorCode::IndexRebuilding => {
                std::thread::sleep(std::time::Duration::from_millis(10));
                None
            }
            Err(error) => panic!("unexpected search error: {error:?}"),
        })
        .expect("rebuild completes");
    assert_eq!(page.total, 1);
}
