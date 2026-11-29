//! Shared builders for the SQLite index tests.

use std::path::{Path, PathBuf};

use rsia_protocol::{
    BlobRef, ContentBlock, Event, EventId, MessageId, MessageRole, MessageSource, SessionEvent,
    SessionMessage, Timestamp, ToolCallId,
};
use rsia_storage::LogLocation;
use rsia_storage::index::SqliteIndex;

use super::events::session;

pub fn db_path(dir: &Path) -> PathBuf {
    dir.join("rsia.db")
}

pub fn open_index(dir: &Path) -> SqliteIndex {
    SqliteIndex::open(db_path(dir)).expect("open index")
}

/// A message event under `session()`, with the tool/developer role rule obeyed
/// and a fixed `MessageSource { producer: "test", form: None }`.
pub fn message_event(seq: u64, role: MessageRole, content: Vec<ContentBlock>) -> Event {
    message_event_with_id(seq, MessageId::new(), role, content)
}

/// A message event under `session()` carrying a caller-chosen message id.
pub fn message_event_with_id(
    seq: u64,
    id: MessageId,
    role: MessageRole,
    content: Vec<ContentBlock>,
) -> Event {
    let tool_call_id = role.requires_tool_call_id().then(ToolCallId::new);
    let message = SessionMessage::new(
        id,
        role,
        content,
        MessageSource {
            producer: "test".into(),
            form: None,
        },
        tool_call_id,
        false,
        Timestamp::from_millis(1_793_232_000_000 + seq as i64),
    )
    .expect("message");
    Event::new(
        EventId::new(),
        session(),
        seq,
        SessionEvent::Message(message),
        None,
        None,
        Timestamp::from_millis(1_793_232_000_000 + seq as i64),
    )
    .expect("event")
}

/// A diverse set of message events: user text, assistant text plus tool call
/// plus reasoning, a tool result carrying a `tool_call_id`, an image blob, and
/// an empty developer message, all under `session()` with `seq` starting at 1.
pub fn rich_message_events() -> Vec<Event> {
    let image = ContentBlock::Image {
        mime: "image/png".into(),
        blob: BlobRef::parse(&"ab".repeat(32)).expect("blob"),
    };
    vec![
        message_event(
            1,
            MessageRole::User,
            vec![ContentBlock::Text {
                text: "hello".into(),
            }],
        ),
        message_event(
            2,
            MessageRole::Assistant,
            vec![
                ContentBlock::Text { text: "hi".into() },
                ContentBlock::ToolCall {
                    id: ToolCallId::new(),
                    name: "fetch".into(),
                    args: serde_json::json!({ "url": "https://example.com" }),
                },
                ContentBlock::Reasoning {
                    text: "thinking".into(),
                    signature: None,
                },
            ],
        ),
        message_event(
            3,
            MessageRole::Tool,
            vec![ContentBlock::Text {
                text: "result".into(),
            }],
        ),
        message_event(4, MessageRole::User, vec![image]),
        message_event(5, MessageRole::Developer, vec![]),
    ]
}

/// A synthetic location for direct `index_event` calls: path "mem", offset the
/// event's own `seq`.
pub fn location(event: &Event) -> LogLocation {
    LogLocation {
        path: PathBuf::from("mem"),
        offset: event.seq,
    }
}

/// Whether `table` exists in the index database.
pub fn table_exists(index: &SqliteIndex, table: &str) -> bool {
    index.with_connection(|conn| {
        conn.query_row(
            "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
            [table],
            |row| row.get::<_, u32>(0),
        )
        .expect("count")
            == 1
    })
}

/// Whether `table` has a column named `column`.
pub fn has_column(index: &SqliteIndex, table: &str, column: &str) -> bool {
    index.with_connection(|conn| {
        let mut stmt = conn
            .prepare(&format!("PRAGMA table_info({table})"))
            .expect("pragma");
        let names: Vec<String> = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .expect("rows")
            .map(Result::unwrap)
            .collect();
        names.iter().any(|name| name == column)
    })
}
