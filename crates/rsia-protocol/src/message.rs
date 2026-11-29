//! Message roles, content blocks, and the message source.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::ids::{MessageId, ToolCallId};
use crate::time::Timestamp;
use crate::{DomainError, ErrorCode};

/// The five message roles. A closed set: an unknown wire name is an error,
/// never a fallback (spec 16 §3 rule 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageRole {
    System,
    Developer,
    User,
    Assistant,
    Tool,
}

impl MessageRole {
    /// Every role, in spec order.
    pub const ALL: &'static [MessageRole] = &[
        MessageRole::System,
        MessageRole::Developer,
        MessageRole::User,
        MessageRole::Assistant,
        MessageRole::Tool,
    ];

    /// The stable wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            MessageRole::System => "system",
            MessageRole::Developer => "developer",
            MessageRole::User => "user",
            MessageRole::Assistant => "assistant",
            MessageRole::Tool => "tool",
        }
    }

    /// Parse a stable wire name. An unknown name is `None`.
    pub fn from_wire(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|role| role.as_str() == name)
    }

    /// Whether the role must carry a `tool_call_id` (spec 16 §3 rule 5).
    pub const fn requires_tool_call_id(self) -> bool {
        matches!(self, MessageRole::Tool)
    }

    /// Whether the role must not carry a `tool_call_id` (spec 16 §3 rule 5).
    pub const fn forbids_tool_call_id(self) -> bool {
        matches!(self, MessageRole::Developer)
    }
}

impl fmt::Display for MessageRole {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[cfg(test)]
mod role_tests {
    use super::MessageRole;

    #[test]
    fn roles_have_lowercase_wire_names() {
        for (role, wire) in [
            (MessageRole::System, "system"),
            (MessageRole::Developer, "developer"),
            (MessageRole::User, "user"),
            (MessageRole::Assistant, "assistant"),
            (MessageRole::Tool, "tool"),
        ] {
            assert_eq!(role.as_str(), wire);
            assert_eq!(role.to_string(), wire);
            assert_eq!(serde_json::to_string(&role).unwrap(), format!("\"{wire}\""));
            assert_eq!(
                serde_json::from_str::<MessageRole>(&format!("\"{wire}\"")).unwrap(),
                role
            );
        }
        assert_eq!(MessageRole::ALL.len(), 5);
    }

    #[test]
    fn wire_names_round_trip_through_from_wire() {
        for role in MessageRole::ALL {
            assert_eq!(MessageRole::from_wire(role.as_str()), Some(*role));
        }
        assert_eq!(MessageRole::from_wire("unknown"), None);
    }

    #[test]
    fn unknown_role_fails_to_deserialize() {
        for bad in [
            "\"wizard\"",
            "\"User\"",
            "\"tools\"",
            "\"\"",
            "1",
            "null",
            "{}",
        ] {
            assert!(serde_json::from_str::<MessageRole>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_tool_requires_and_only_developer_forbids_a_tool_call_id() {
        assert!(MessageRole::Tool.requires_tool_call_id());
        assert!(MessageRole::Developer.forbids_tool_call_id());
        for role in [
            MessageRole::System,
            MessageRole::User,
            MessageRole::Assistant,
        ] {
            assert!(!role.requires_tool_call_id());
            assert!(!role.forbids_tool_call_id());
        }
    }
}

/// A content-addressed blob reference: the SHA-256 of the blob bytes as 64
/// lowercase hex characters (p05 §7).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct BlobRef(String);

impl BlobRef {
    /// Parse a SHA-256 hex digest. Exactly 64 lowercase hex characters.
    pub fn parse(text: &str) -> Result<Self, DomainError> {
        let valid = text.len() == 64
            && text
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
        if valid {
            Ok(Self(text.to_string()))
        } else {
            Err(
                DomainError::new(ErrorCode::Validation_, "invalid blob hash")
                    .with_details(json!({ "field": "blob" })),
            )
        }
    }

    /// The hex digest.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for BlobRef {
    type Error = DomainError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::parse(&text)
    }
}

impl From<BlobRef> for String {
    fn from(blob: BlobRef) -> Self {
        blob.0
    }
}

/// One piece of message content, internally tagged on `"type"`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ContentBlock {
    Text {
        text: String,
    },
    Image {
        mime: String,
        blob: BlobRef,
    },
    File {
        name: String,
        mime: String,
        blob: BlobRef,
    },
    /// A reasoning block, optionally carrying the provider's opaque signature
    /// (spec 173).
    ///
    /// rsia never parses, validates, or truncates the signature; its meaning
    /// belongs to the provider (spec 173 R1). An absent signature is a legal
    /// state every consumer must tolerate (R2).
    Reasoning {
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signature: Option<String>,
    },
    ToolCall {
        id: ToolCallId,
        name: String,
        args: serde_json::Value,
    },
}

/// Why a message entered the context, per p04 §4. A closed set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextForm {
    Instructions,
    Catalog,
    Snapshot,
    Notice,
    Relay,
    Recall,
}

/// Who produced a message and, when relevant, which context form it carries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageSource {
    pub producer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub form: Option<ContextForm>,
}

/// A session message. Construction and deserialization both enforce the role
/// rule: `Tool` carries a `tool_call_id`, `Developer` does not (spec 16 §3
/// rule 5). `provider_replay` is added by feature 38.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "SessionMessageDef")]
pub struct SessionMessage {
    pub id: MessageId,
    pub role: MessageRole,
    pub content: Vec<ContentBlock>,
    pub source: MessageSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<ToolCallId>,
    pub is_error: bool,
    pub created_at: Timestamp,
}

impl SessionMessage {
    /// Build a message, rejecting an illegal role/`tool_call_id` pairing.
    pub fn new(
        id: MessageId,
        role: MessageRole,
        content: Vec<ContentBlock>,
        source: MessageSource,
        tool_call_id: Option<ToolCallId>,
        is_error: bool,
        created_at: Timestamp,
    ) -> Result<Self, DomainError> {
        let message = Self {
            id,
            role,
            content,
            source,
            tool_call_id,
            is_error,
            created_at,
        };
        message.validate()?;
        Ok(message)
    }

    /// Re-check the role rule on an existing message.
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.role.requires_tool_call_id() && self.tool_call_id.is_none() {
            return Err(DomainError::new(
                ErrorCode::Validation_,
                "tool message requires a tool_call_id",
            )
            .with_details(json!({ "field": "tool_call_id", "role": self.role.as_str() })));
        }
        if self.role.forbids_tool_call_id() && self.tool_call_id.is_some() {
            return Err(DomainError::new(
                ErrorCode::Validation_,
                "developer message must not carry a tool_call_id",
            )
            .with_details(json!({ "field": "tool_call_id", "role": self.role.as_str() })));
        }
        Ok(())
    }
}

/// The deserialization mirror. Its `TryFrom` runs `SessionMessage::new`, so a
/// stored message with an illegal pairing fails to parse.
#[derive(Deserialize)]
struct SessionMessageDef {
    id: MessageId,
    role: MessageRole,
    content: Vec<ContentBlock>,
    source: MessageSource,
    #[serde(default)]
    tool_call_id: Option<ToolCallId>,
    #[serde(default)]
    is_error: bool,
    created_at: Timestamp,
}

impl TryFrom<SessionMessageDef> for SessionMessage {
    type Error = DomainError;

    fn try_from(def: SessionMessageDef) -> Result<Self, Self::Error> {
        Self::new(
            def.id,
            def.role,
            def.content,
            def.source,
            def.tool_call_id,
            def.is_error,
            def.created_at,
        )
    }
}
