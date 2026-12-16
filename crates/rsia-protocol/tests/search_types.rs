#![allow(dead_code, unused_imports)]
use rsia_protocol::{
    AgentId, DEFAULT_PAGE_LIMIT, DEFAULT_SCROLL_WINDOW, ErrorCode, HitSurface, MAX_PAGE_LIMIT,
    MAX_READ_HEAD_TAIL, MAX_SCROLL_WINDOW, MessageId, MessageRole, SearchHit, SearchMode,
    SearchPage, SearchRequest, SessionId, ShadowReason, Timestamp,
};

#[test]
fn search_mode_is_internally_tagged_and_round_trips() {
    let mode = SearchMode::Browse {
        include_archived: false,
    };
    let json = serde_json::to_value(&mode).unwrap();
    assert_eq!(
        json,
        serde_json::json!({"mode": "browse", "include_archived": false})
    );
    assert_eq!(serde_json::from_value::<SearchMode>(json).unwrap(), mode);
    let defaulted = serde_json::json!({"mode": "browse"});
    assert_eq!(
        serde_json::from_value::<SearchMode>(defaulted).unwrap(),
        SearchMode::Browse {
            include_archived: false
        }
    );
    let discovery = serde_json::json!({"mode": "discovery", "query": "needle"});
    assert_eq!(
        serde_json::from_value::<SearchMode>(discovery).unwrap(),
        SearchMode::Discovery {
            query: "needle".into(),
            include_archived: false
        }
    );

    let scroll = SearchMode::scroll(SessionId::new(), MessageId::new());
    let SearchMode::Scroll { window, .. } = scroll else {
        panic!()
    };
    assert_eq!(window, DEFAULT_SCROLL_WINDOW);
}

#[test]
fn validation_rejects_empty_query_zero_window_and_oversize_head_tail() {
    let session = SessionId::new();
    let around = MessageId::new();
    assert_eq!(
        SearchMode::Discovery {
            query: "   ".into(),
            include_archived: false
        }
        .validate()
        .unwrap_err()
        .code,
        ErrorCode::Validation_
    );
    assert_eq!(
        SearchMode::Scroll {
            session_id: session,
            around,
            window: 0
        }
        .validate()
        .unwrap_err()
        .code,
        ErrorCode::Validation_
    );
    assert_eq!(
        SearchMode::Scroll {
            session_id: session,
            around,
            window: MAX_SCROLL_WINDOW + 1
        }
        .validate()
        .unwrap_err()
        .code,
        ErrorCode::Validation_
    );
    assert_eq!(
        SearchMode::Read {
            session_id: session,
            head_tail: Some(0)
        }
        .validate()
        .unwrap_err()
        .code,
        ErrorCode::Validation_
    );
    assert_eq!(
        SearchMode::Read {
            session_id: session,
            head_tail: Some(MAX_READ_HEAD_TAIL + 1)
        }
        .validate()
        .unwrap_err()
        .code,
        ErrorCode::Validation_
    );
    assert!(SearchMode::read(session).validate().is_ok());
    assert!(
        SearchMode::Read {
            session_id: session,
            head_tail: Some(MAX_READ_HEAD_TAIL)
        }
        .validate()
        .is_ok()
    );
}

#[test]
fn search_request_defaults_to_offset_zero_and_twenty() {
    let request = SearchRequest::new(
        AgentId::parse("agent-a").unwrap(),
        SearchMode::Browse {
            include_archived: false,
        },
    );
    assert_eq!(request.offset, 0);
    assert_eq!(request.limit, DEFAULT_PAGE_LIMIT);
    assert!(request.validate().is_ok());
    let bad = SearchRequest {
        limit: 0,
        ..request.clone()
    };
    assert_eq!(bad.validate().unwrap_err().code, ErrorCode::Validation_);
    let too_large = SearchRequest {
        limit: MAX_PAGE_LIMIT + 1,
        ..request.clone()
    };
    assert_eq!(
        too_large.validate().unwrap_err().code,
        ErrorCode::Validation_
    );
    let largest = SearchRequest {
        limit: MAX_PAGE_LIMIT,
        ..request
    };
    assert!(largest.validate().is_ok());
}

#[test]
fn search_page_carries_total_and_truncation() {
    let page = SearchPage {
        hits: vec![SearchHit {
            message_id: MessageId::new(),
            session_id: SessionId::new(),
            role: MessageRole::User,
            snippet: "x".into(),
            created_at: Timestamp::from_millis(1),
            source: "cli".into(),
            score: -1.0,
            seq: 1,
            surface: HitSurface::Current,
            shadow_reason: None,
            truncated: false,
        }],
        next_offset: Some(20),
        indexed_through_seq: Some(1),
        total: 1,
    };
    assert_eq!(serde_json::to_value(&page).unwrap()["total"], 1);
    assert_eq!(page.hits[0].surface, HitSurface::Current);
    let reason = serde_json::to_value(ShadowReason::Compaction).unwrap();
    assert_eq!(reason, serde_json::json!("compaction"));
    assert_eq!(
        serde_json::from_value::<ShadowReason>(reason).unwrap(),
        ShadowReason::Compaction
    );
}
