//! ULID-backed domain identifiers.
//!
//! Feature 15 only needs the three identifiers its contract references
//! (spec 16 §3). Feature 16 adds the remaining C2 identifiers with the same
//! macro and must not redefine these three.
//!
//! The identifier types are deliberately not interchangeable: passing one
//! where another is expected must fail to compile, which is what this example
//! pins (spec 16 AC-1).
//!
//! ```compile_fail
//! use rsia_protocol::{AgentId, SessionId};
//!
//! fn takes_agent(_: AgentId) {}
//! takes_agent(SessionId::new());
//! ```

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use ulid::Ulid;

use crate::{DomainError, ErrorCode};

/// The construction surface every ULID identifier shares.
///
/// This trait exists so generic code (and the table-driven tests) can build an
/// identifier without naming its concrete type. It deliberately offers no
/// conversion between identifier types (spec 16 §3 rule 3).
pub trait UlidId: Copy {
    /// The snake_case field name used in `DomainError::details`.
    const FIELD: &'static str;

    /// Parse a 26-character Crockford Base32 ULID.
    fn parse(text: &str) -> Result<Self, DomainError>;

    /// Wrap an already-valid ULID.
    fn from_ulid(value: Ulid) -> Self;

    /// The underlying ULID.
    fn to_ulid(self) -> Ulid;
}

fn invalid_ulid(field: &'static str) -> DomainError {
    DomainError::new(ErrorCode::Validation_, "invalid ulid").with_details(json!({ "field": field }))
}

/// One process-wide monotonic sequence, so every identifier type draws from
/// the same clock-and-tail order (spec 16 §4.1).
fn next_ulid() -> Ulid {
    use std::sync::{Mutex, OnceLock};

    static GENERATOR: OnceLock<Mutex<ulid::Generator>> = OnceLock::new();
    let mutex = GENERATOR.get_or_init(|| Mutex::new(ulid::Generator::new()));
    let mut generator = mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match generator.generate() {
        Ok(ulid) => ulid,
        // Only reachable if the 80 random bits overflow inside one
        // millisecond. Advance a millisecond instead of losing monotonicity.
        Err(_) => {
            let next_ms = std::time::SystemTime::now() + std::time::Duration::from_millis(1);
            generator
                .generate_from_datetime(next_ms)
                .unwrap_or_else(|_| Ulid::new())
        }
    }
}

macro_rules! ulid_id {
    ($name:ident, $field:literal) => {
        #[derive(
            Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
        )]
        #[serde(transparent)]
        pub struct $name(pub Ulid);

        impl $name {
            /// A fresh identifier from the current time.
            pub fn new() -> Self {
                Self(crate::ids::next_ulid())
            }

            /// Parse a 26-character Crockford Base32 ULID.
            pub fn parse(text: &str) -> Result<Self, DomainError> {
                Ulid::from_string(text)
                    .map(Self)
                    .map_err(|_| invalid_ulid($field))
            }

            /// The underlying ULID.
            pub fn into_inner(self) -> Ulid {
                self.0
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(f)
            }
        }

        impl UlidId for $name {
            const FIELD: &'static str = $field;

            fn parse(text: &str) -> Result<Self, DomainError> {
                Ulid::from_string(text)
                    .map(Self)
                    .map_err(|_| invalid_ulid($field))
            }

            fn from_ulid(value: Ulid) -> Self {
                Self(value)
            }

            fn to_ulid(self) -> Ulid {
                self.0
            }
        }
    };
}

ulid_id!(SessionId, "session_id");
ulid_id!(EventId, "event_id");
ulid_id!(LogId, "log_id");
ulid_id!(TraceId, "trace_id");
ulid_id!(SpanId, "span_id");
ulid_id!(MessageId, "message_id");
ulid_id!(ToolCallId, "tool_call_id");
ulid_id!(ProfileId, "profile_id");
ulid_id!(TurnId, "turn_id");
ulid_id!(TurnContextId, "turn_context_id");
ulid_id!(PresetId, "preset_id");

/// The wire name of the `standard` builtin preset.
pub const STANDARD_PRESET_NAME: &str = "standard";

/// The wire name of the `minimal` builtin preset.
pub const MINIMAL_PRESET_NAME: &str = "minimal";

/// The `PresetId` of the `standard` builtin, which is also the deployment
/// default until a user preset replaces it (spec 26 §3.2 rule 8).
pub const STANDARD_PRESET_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X20";

/// The `PresetId` of the `minimal` builtin.
pub const MINIMAL_PRESET_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X21";

impl PresetId {
    /// The `standard` builtin preset identity.
    pub fn standard() -> Self {
        Self::parse(STANDARD_PRESET_ID).expect("the builtin preset id is a valid ULID")
    }

    /// The `minimal` builtin preset identity.
    pub fn minimal() -> Self {
        Self::parse(MINIMAL_PRESET_ID).expect("the builtin preset id is a valid ULID")
    }

    /// Map a builtin preset name to its identity.
    ///
    /// The match is exact: there is no case folding, and a `PresetId` string
    /// is not a name.
    pub fn from_builtin_name(name: &str) -> Option<Self> {
        match name {
            STANDARD_PRESET_NAME => Some(Self::standard()),
            MINIMAL_PRESET_NAME => Some(Self::minimal()),
            _ => None,
        }
    }
}

ulid_id!(TodoId, "todo_id");
ulid_id!(ClientId, "client_id");
ulid_id!(ApprovalId, "approval_id");
ulid_id!(PlanId, "plan_id");
ulid_id!(HookId, "hook_id");
ulid_id!(MemoryId, "memory_id");
ulid_id!(ReceiptId, "receipt_id");
ulid_id!(CorrelationId, "correlation_id");
ulid_id!(AgentMessageId, "agent_message_id");
ulid_id!(FileChangeId, "file_change_id");
ulid_id!(AttachmentId, "attachment_id");
ulid_id!(AuditId, "audit_id");
ulid_id!(TaskId, "task_id");
ulid_id!(BindingId, "binding_id");
ulid_id!(PartId, "part_id");
ulid_id!(PairingId, "pairing_id");
ulid_id!(CronJobId, "cron_job_id");
ulid_id!(GoalId, "goal_id");
ulid_id!(UserShellRunId, "run_id");
ulid_id!(SnapshotId, "snapshot_id");
ulid_id!(RequestId, "request_id");
ulid_id!(GrantId, "grant_id");

impl ClientId {
    /// The client id written by a row rebuilt from a log header at startup
    /// (spec 27.2). Reserved: never issued to a real client and never used by
    /// binding, authorization, or attachment limits.
    pub const IMPORTED: ClientId = match Ulid::from_string("01JCE7Y8Z6QK4M2N8V3T5B9X00") {
        Ok(value) => ClientId(value),
        Err(_) => panic!("the imported client id is a valid ULID"),
    };

    /// The source identifier written by a channel-created Session.
    /// Reserved: never issued to a client and never used by binding,
    /// authorization, or attachment limits.
    pub const CHANNEL: ClientId = match Ulid::from_string("01JCE7Y8Z6QK4M2N8V3T5B9X01") {
        Ok(value) => ClientId(value),
        Err(_) => panic!("the reserved channel client id is a valid ulid"),
    };
}

/// The longest slug, in bytes.
const SLUG_MAX_BYTES: usize = 64;

fn is_slug(text: &str) -> bool {
    let Some(first) = text.bytes().next() else {
        return false;
    };
    if text.len() > SLUG_MAX_BYTES || !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    text.bytes().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
    })
}

fn reserved_word(text: &str) -> Option<&'static str> {
    match text {
        "main" => Some("main"),
        "default" => Some("default"),
        _ => None,
    }
}

/// Fold arbitrary text into a usable slug, or `None` when the result would be
/// empty, reserved, or in the ephemeral namespace.
fn suggest_slug(text: &str) -> Option<String> {
    let mut folded = String::with_capacity(text.len().min(SLUG_MAX_BYTES));
    let mut last_was_dash = false;
    for character in text.chars() {
        let mapped = if character.is_ascii_uppercase() {
            character.to_ascii_lowercase()
        } else if character.is_ascii_lowercase() || character.is_ascii_digit() || character == '_' {
            character
        } else {
            '-'
        };
        if mapped == '-' {
            if last_was_dash {
                continue;
            }
            last_was_dash = true;
        } else {
            last_was_dash = false;
        }
        folded.push(mapped);
    }
    let start = folded
        .find(|character: char| character.is_ascii_lowercase() || character.is_ascii_digit())
        .unwrap_or(folded.len());
    let mut candidate = folded[start..].to_owned();
    while candidate.ends_with('-') {
        candidate.pop();
    }
    if candidate.len() > SLUG_MAX_BYTES {
        candidate.truncate(SLUG_MAX_BYTES);
        while candidate.ends_with('-') {
            candidate.pop();
        }
    }
    if candidate.is_empty() || reserved_word(&candidate).is_some() || candidate.starts_with("e_") {
        None
    } else {
        Some(candidate)
    }
}

fn invalid_slug(field: &'static str, message: &'static str, text: &str) -> DomainError {
    let mut details = json!({
        "field": field,
        "value": text,
        "reason": "invalid_slug",
    });
    if let Some(suggestion) = suggest_slug(text) {
        details["suggestion"] = json!(suggestion);
    }
    DomainError::new(ErrorCode::Validation_, message).with_details(details)
}

fn reserved_id(
    field: &'static str,
    message: &'static str,
    text: &str,
    reserved: &'static str,
) -> DomainError {
    DomainError::new(ErrorCode::Validation_, message).with_details(json!({
        "field": field,
        "value": text,
        "reason": "reserved",
        "reserved": reserved,
    }))
}

fn parse_slug(field: &'static str, message: &'static str, text: &str) -> Result<(), DomainError> {
    if let Some(reserved) = reserved_word(text) {
        return Err(reserved_id(field, message, text, reserved));
    }
    if is_slug(text) {
        Ok(())
    } else {
        Err(invalid_slug(field, message, text))
    }
}

/// A user-given, immutable Agent identity.
///
/// The text form is a slug: `[a-z0-9][a-z0-9_-]{0,63}`. `main`, `default`,
/// and the `e_` namespace are reserved. Unlike a ULID, the value is readable
/// and is the name of its `[agents.<id>]` table in the deployment document.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AgentId(String);

impl AgentId {
    /// Validate a user-given Agent id.
    pub fn parse(text: &str) -> Result<Self, DomainError> {
        if text.starts_with("e_") {
            return Err(reserved_id(
                "agent_id",
                "invalid agent id",
                text,
                "ephemeral",
            ));
        }
        parse_slug("agent_id", "invalid agent id", text)?;
        Ok(Self(text.to_owned()))
    }

    /// The id as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// A sanitized suggestion for rejected input, when one is usable.
    #[must_use]
    pub fn suggest(text: &str) -> Option<String> {
        suggest_slug(text)
    }
}

impl fmt::Display for AgentId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Serialize for AgentId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for AgentId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// A user-given, immutable Workspace identity.
///
/// The text form is a slug: `[a-z0-9][a-z0-9_-]{0,63}`. The ephemeral form
/// `e_<16 lowercase hex>` is also readable from stored data, but only
/// [`WorkspaceId::ephemeral`] may construct it for a new workspace.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WorkspaceId(String);

impl WorkspaceId {
    /// The longest slug, in bytes.
    pub const MAX_SLUG_BYTES: usize = SLUG_MAX_BYTES;

    /// Parse a slug or a stored ephemeral id.
    pub fn parse(text: &str) -> Result<Self, DomainError> {
        if let Some(body) = text.strip_prefix("e_") {
            if body.len() == 16
                && body
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            {
                return Ok(Self(text.to_owned()));
            }
            return Err(reserved_id(
                "workspace_id",
                "invalid workspace id",
                text,
                "ephemeral",
            ));
        }
        parse_slug("workspace_id", "invalid workspace id", text)?;
        Ok(Self(text.to_owned()))
    }

    /// Parse an id a user supplied, rejecting the ephemeral namespace.
    pub fn parse_user(text: &str) -> Result<Self, DomainError> {
        if text.starts_with("e_") {
            return Err(reserved_id(
                "workspace_id",
                "invalid workspace id",
                text,
                "ephemeral",
            ));
        }
        Self::parse(text)
    }

    /// The stable id of an unlisted canonical root.
    #[must_use]
    pub fn ephemeral(canonical_root: &str) -> Self {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let digest = Sha256::digest(canonical_root.as_bytes());
        let mut text = String::with_capacity(18);
        text.push_str("e_");
        for byte in &digest[..8] {
            text.push(HEX[(byte >> 4) as usize] as char);
            text.push(HEX[(byte & 0x0f) as usize] as char);
        }
        Self(text)
    }

    /// Whether this id names an unlisted temporary workspace.
    #[must_use]
    pub fn is_ephemeral(&self) -> bool {
        self.0.starts_with("e_")
    }

    /// The id as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// A sanitized suggestion for rejected input, when one is usable.
    #[must_use]
    pub fn suggest(text: &str) -> Option<String> {
        suggest_slug(text)
    }
}

impl fmt::Display for WorkspaceId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Serialize for WorkspaceId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for WorkspaceId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

fn invalid_permission_rule_id() -> DomainError {
    DomainError::new(ErrorCode::Validation_, "invalid permission rule id")
        .with_details(json!({ "field": "permission_rule_id" }))
}

/// A user-created permission rule.
///
/// The text form is `prm_` followed by a 26-character ULID. Unlike
/// [`WorkspaceId`], a bare ULID is not accepted: a missing prefix is a
/// validation error, so a legacy identifier cannot be mistaken for a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PermissionRuleId(pub Ulid);

impl PermissionRuleId {
    /// The text prefix that distinguishes a rule id from a bare ULID.
    pub const PREFIX: &'static str = "prm_";

    /// A fresh identifier from the current time.
    pub fn new() -> Self {
        Self(crate::ids::next_ulid())
    }

    /// Parse the exact `prm_` form.
    pub fn parse(text: &str) -> Result<Self, DomainError> {
        let body = text
            .strip_prefix(Self::PREFIX)
            .ok_or_else(invalid_permission_rule_id)?;
        Ulid::from_string(body)
            .map(Self)
            .map_err(|_| invalid_permission_rule_id())
    }

    /// The underlying ULID.
    pub fn into_inner(self) -> Ulid {
        self.0
    }
}

impl Default for PermissionRuleId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for PermissionRuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(Self::PREFIX)?;
        self.0.fmt(f)
    }
}

impl std::str::FromStr for PermissionRuleId {
    type Err = DomainError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text)
    }
}

impl Serialize for PermissionRuleId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for PermissionRuleId {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::{EventId, SessionId};
    use crate::ErrorCode;

    #[test]
    fn every_id_round_trips_as_a_26_char_string() {
        assert_eq!(
            SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B")
                .unwrap()
                .to_string(),
            "01JCE7Y8Z6QK4M2N8V3T5B9X1B"
        );
        assert_eq!(
            EventId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1C")
                .unwrap()
                .to_string(),
            "01JCE7Y8Z6QK4M2N8V3T5B9X1C"
        );
    }

    #[test]
    fn invalid_ids_are_validation_errors_naming_the_field() {
        for bad in [
            "",
            "01JCE7Y8Z6QK4M2N8V3T5B9X1",
            "01JCE7Y8Z6QK4M2N8V3T5B9X1U",
            "not-a-ulid",
        ] {
            let error = SessionId::parse(bad).unwrap_err();
            assert_eq!(error.code, ErrorCode::Validation_, "{bad}");
            assert_eq!(error.details.unwrap()["field"], "session_id");
        }
    }
}

#[cfg(test)]
mod slug_id_tests {
    use super::{AgentId, WorkspaceId};
    use crate::{DomainError, ErrorCode};
    use serde_json::json;

    fn details(error: DomainError) -> serde_json::Value {
        error.details.expect("a slug id error carries details")
    }

    #[test]
    fn slug_ids_accept_the_rule_and_reject_everything_else() {
        for good in ["article", "a", "my-agent", "my_agent"] {
            assert!(AgentId::parse(good).is_ok(), "{good:?}");
            assert!(WorkspaceId::parse(good).is_ok(), "{good:?}");
        }
        let longest = "a".repeat(64);
        assert!(AgentId::parse(&longest).is_ok());
        assert!(WorkspaceId::parse(&longest).is_ok());

        for bad in ["", "_a", "-a", "Article", "my agent", "文章"] {
            for error in [
                AgentId::parse(bad).expect_err("invalid agent id"),
                WorkspaceId::parse(bad).expect_err("invalid workspace id"),
            ] {
                assert_eq!(error.code, ErrorCode::Validation_, "{bad:?}");
                assert_eq!(details(error)["reason"], "invalid_slug", "{bad:?}");
            }
        }
        let too_long = "a".repeat(65);
        assert_eq!(
            AgentId::parse(&too_long).unwrap_err().code,
            ErrorCode::Validation_
        );
        assert_eq!(
            WorkspaceId::parse(&too_long).unwrap_err().code,
            ErrorCode::Validation_
        );
    }

    #[test]
    fn invalid_ids_carry_a_sanitized_suggestion() {
        assert_eq!(
            details(AgentId::parse("Article").unwrap_err()),
            json!({
                "field": "agent_id",
                "value": "Article",
                "reason": "invalid_slug",
                "suggestion": "article"
            })
        );
        assert_eq!(
            details(AgentId::parse("my agent").unwrap_err())["suggestion"],
            "my-agent"
        );
        assert!(
            details(AgentId::parse("文章").unwrap_err())
                .get("suggestion")
                .is_none()
        );
    }

    #[test]
    fn reserved_ids_name_the_reserved_word() {
        for (error, word) in [
            (AgentId::parse("main").unwrap_err(), "main"),
            (AgentId::parse("default").unwrap_err(), "default"),
            (WorkspaceId::parse("main").unwrap_err(), "main"),
        ] {
            let value = details(error);
            assert_eq!(value["reason"], "reserved");
            assert_eq!(value["reserved"], word);
        }
        assert_eq!(
            details(WorkspaceId::parse_user("e_0123456789abcdef").unwrap_err())["reserved"],
            "ephemeral"
        );
    }

    #[test]
    fn ephemeral_workspace_ids_are_stable_and_not_user_input() {
        let id = WorkspaceId::ephemeral("/Users/me/rsia");
        assert_eq!(id.to_string(), "e_0d7e9034166c90a8");
        assert_eq!(id, WorkspaceId::ephemeral("/Users/me/rsia"));
        assert!(id.is_ephemeral());
        assert!(WorkspaceId::parse("e_0d7e9034166c90a8").is_ok());
        assert!(WorkspaceId::parse_user("e_0d7e9034166c90a8").is_err());
        assert!(AgentId::parse("e_0d7e9034166c90a8").is_err());
    }

    #[test]
    fn slug_ids_round_trip_through_json_and_display() {
        let id = AgentId::parse("article").unwrap();
        assert_eq!(id.to_string(), "article");
        assert_eq!(serde_json::to_string(&id).unwrap(), "\"article\"");
        assert_eq!(serde_json::from_str::<AgentId>("\"article\"").unwrap(), id);
        assert!(serde_json::from_str::<WorkspaceId>("\"article\"").is_ok());
        assert!(serde_json::from_str::<AgentId>("\"Article\"").is_err());
    }
}

#[cfg(test)]
mod c2_tests {
    use super::UlidId;
    use crate::ErrorCode;
    use serde::Serialize;
    use serde::de::DeserializeOwned;
    use std::fmt::Debug;

    const VALID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1A";

    fn round_trip<T>()
    where
        T: UlidId + Serialize + DeserializeOwned + Eq + Debug + std::fmt::Display,
    {
        let id = T::parse(VALID).unwrap();
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, format!("\"{VALID}\""));
        assert_eq!(serde_json::from_str::<T>(&json).unwrap(), id);
        assert_eq!(T::parse(&id.to_string()).unwrap(), id);
    }

    fn rejects<T: UlidId + Debug>() {
        for bad in [
            "",
            "01JCE7Y8Z6QK4M2N8V3T5B9X1",
            "01JCE7Y8Z6QK4M2N8V3T5B9X1AA",
            "01JCE7Y8Z6QK4M2N8V3T5B9X1I",
            "01JCE7Y8Z6QK4M2N8V3T5B9X1L",
            "01JCE7Y8Z6QK4M2N8V3T5B9X1O",
            "01JCE7Y8Z6QK4M2N8V3T5B9X1U",
            "not-a-ulid",
        ] {
            let error = T::parse(bad).unwrap_err();
            assert_eq!(error.code, ErrorCode::Validation_, "{bad}");
            assert_eq!(error.details.unwrap()["field"], T::FIELD, "{bad}");
        }
    }

    #[test]
    fn every_id_round_trips_and_rejects_malformed_text() {
        round_trip::<super::SessionId>();
        round_trip::<super::EventId>();
        round_trip::<super::MessageId>();
        round_trip::<super::ToolCallId>();
        round_trip::<super::ProfileId>();
        round_trip::<super::TurnId>();
        round_trip::<super::TurnContextId>();
        round_trip::<super::PresetId>();
        round_trip::<super::TodoId>();
        round_trip::<super::ClientId>();
        round_trip::<super::ApprovalId>();
        round_trip::<super::PlanId>();
        round_trip::<super::HookId>();
        round_trip::<super::MemoryId>();
        round_trip::<super::ReceiptId>();
        round_trip::<super::CorrelationId>();
        round_trip::<super::AgentMessageId>();
        round_trip::<super::FileChangeId>();
        round_trip::<super::AttachmentId>();
        round_trip::<super::AuditId>();
        round_trip::<super::TaskId>();
        round_trip::<super::SnapshotId>();
        round_trip::<super::RequestId>();
        round_trip::<super::GrantId>();
        rejects::<super::SessionId>();
        rejects::<super::EventId>();
        rejects::<super::MessageId>();
        rejects::<super::ToolCallId>();
        rejects::<super::ProfileId>();
        rejects::<super::TurnId>();
        rejects::<super::TurnContextId>();
        rejects::<super::PresetId>();
        rejects::<super::TodoId>();
        rejects::<super::ClientId>();
        rejects::<super::ApprovalId>();
        rejects::<super::PlanId>();
        rejects::<super::HookId>();
        rejects::<super::MemoryId>();
        rejects::<super::ReceiptId>();
        rejects::<super::CorrelationId>();
        rejects::<super::AgentMessageId>();
        rejects::<super::FileChangeId>();
        rejects::<super::AttachmentId>();
        rejects::<super::AuditId>();
        rejects::<super::TaskId>();
        rejects::<super::SnapshotId>();
        rejects::<super::RequestId>();
        rejects::<super::GrantId>();
    }

    #[test]
    fn user_shell_run_id_round_trips() {
        round_trip::<super::UserShellRunId>();
        rejects::<super::UserShellRunId>();
        assert_eq!(<super::UserShellRunId as UlidId>::FIELD, "run_id");
    }

    #[test]
    fn the_imported_client_id_is_the_reserved_ulid_and_round_trips() {
        assert_eq!(
            super::ClientId::IMPORTED.to_string(),
            "01JCE7Y8Z6QK4M2N8V3T5B9X00"
        );
        assert_eq!(
            super::ClientId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X00").unwrap(),
            super::ClientId::IMPORTED
        );
        assert_eq!(
            super::ClientId::CHANNEL.to_string(),
            "01JCE7Y8Z6QK4M2N8V3T5B9X01"
        );
        assert_ne!(super::ClientId::CHANNEL, super::ClientId::IMPORTED);
    }

    #[test]
    fn turn_context_id_is_part_of_the_c2_set() {
        round_trip::<super::TurnContextId>();
        rejects::<super::TurnContextId>();
        assert_eq!(<super::TurnContextId as UlidId>::FIELD, "turn_context_id");
    }
}

#[cfg(test)]
mod monotonic_tests {
    use super::UlidId;

    #[test]
    fn generated_ids_are_strictly_increasing() {
        let ids: Vec<super::MessageId> = (0..1000).map(|_| super::MessageId::new()).collect();
        assert!(ids.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn generation_is_monotonic_across_id_types() {
        let first = super::TurnId::new();
        let second = super::PresetId::new();
        assert!(first.to_ulid() < second.to_ulid());
    }
}

#[cfg(test)]
mod permission_rule_id_tests {
    use super::PermissionRuleId;
    use crate::ErrorCode;
    use std::str::FromStr;

    const VALID: &str = "prm_01JCE7Y8Z6QK4M2N8V3T5B9X1A";

    #[test]
    fn rule_ids_round_trip_with_the_prm_prefix() {
        let id = PermissionRuleId::parse(VALID).unwrap();
        assert_eq!(id.to_string(), VALID);
        assert_eq!(PermissionRuleId::from_str(VALID).unwrap(), id);
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, format!("\"{VALID}\""));
        assert_eq!(serde_json::from_str::<PermissionRuleId>(&json).unwrap(), id);
    }

    #[test]
    fn rule_ids_reject_a_bare_ulid_and_other_malformed_text() {
        for bad in [
            "",
            "prm_",
            "01JCE7Y8Z6QK4M2N8V3T5B9X1A",
            "prm_01JCE7Y8Z6QK4M2N8V3T5B9X1",
            "prm_01JCE7Y8Z6QK4M2N8V3T5B9X1U",
            "ws_25PAK05SW2P5BSYXJ2YMKFRQ68",
            "not-a-rule",
        ] {
            let error = PermissionRuleId::parse(bad).unwrap_err();
            assert_eq!(error.code, ErrorCode::Validation_, "{bad}");
            assert_eq!(
                error.details.unwrap()["field"],
                "permission_rule_id",
                "{bad}"
            );
            assert!(serde_json::from_str::<PermissionRuleId>(&format!("\"{bad}\"")).is_err());
        }
    }

    #[test]
    fn new_rule_ids_are_prefixed_and_distinct() {
        let a = PermissionRuleId::new();
        let b = PermissionRuleId::new();
        assert!(a.to_string().starts_with(PermissionRuleId::PREFIX));
        assert_ne!(a, b);
        assert_eq!(PermissionRuleId::parse(&a.to_string()).unwrap(), a);
    }
}
