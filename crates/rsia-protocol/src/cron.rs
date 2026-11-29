//! Cron rules, deliveries, and run vocabulary (p130 §3.3).
//!
//! The wire forms are closed: a rule is exactly one of `at`, `every`, or
//! `cron` with exactly the fields that kind names. The `after`, `daily`, and
//! `weekly` sugar exists only at the tool and CLI boundaries and is rejected
//! here by `deny_unknown_fields` plus the per-kind field check.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};

use crate::{BotId, ChannelId, SessionId};

/// A stored schedule rule: an absolute instant, a fixed interval, or a
/// five-field cron expression in one time zone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CronRule {
    /// An RFC 3339 instant with an offset.
    At { at: String },
    /// A fixed interval in whole seconds; zero is rejected.
    Every { every_seconds: u64 },
    /// A five-field expression and the IANA zone it is read in.
    Cron {
        expression: String,
        time_zone: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum CronRuleKind {
    At,
    Every,
    Cron,
}

/// The closed wire shape: extra keys are an error before any per-kind check.
///
/// A plain `Option<T>` cannot tell an absent key from an explicit `null`, so
/// [`WireField`] records presence; a null-valued key that the kind does not
/// allow is still an extra field and is rejected.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CronRuleWire {
    kind: CronRuleKind,
    #[serde(default)]
    at: WireField<String>,
    #[serde(default)]
    every_seconds: WireField<u64>,
    #[serde(default)]
    expression: WireField<String>,
    #[serde(default)]
    time_zone: WireField<String>,
}

/// A wire field that distinguishes an absent key from an explicit `null`.
#[derive(Default)]
enum WireField<T> {
    #[default]
    Absent,
    Present(Option<T>),
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for WireField<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Option::<T>::deserialize(deserializer).map(Self::Present)
    }
}

impl<T> WireField<T> {
    /// The value, treating an explicit `null` like an absent key.
    fn value(self) -> Option<T> {
        match self {
            Self::Absent | Self::Present(None) => None,
            Self::Present(Some(value)) => Some(value),
        }
    }
}

impl TryFrom<CronRuleWire> for CronRule {
    type Error = &'static str;

    fn try_from(wire: CronRuleWire) -> Result<Self, Self::Error> {
        use WireField::{Absent, Present};

        match wire.kind {
            CronRuleKind::At => {
                match (wire.at, wire.every_seconds, wire.expression, wire.time_zone) {
                    (Present(Some(at)), Absent, Absent, Absent) => Ok(CronRule::At { at }),
                    _ => Err("`at` rules carry only `at`"),
                }
            }
            CronRuleKind::Every => {
                match (wire.at, wire.every_seconds, wire.expression, wire.time_zone) {
                    (Absent, Present(Some(every_seconds)), Absent, Absent) if every_seconds > 0 => {
                        Ok(CronRule::Every { every_seconds })
                    }
                    _ => Err("`every` rules carry only a non-zero `every_seconds`"),
                }
            }
            CronRuleKind::Cron => {
                match (wire.at, wire.every_seconds, wire.expression, wire.time_zone) {
                    (Absent, Absent, Present(Some(expression)), Present(Some(time_zone))) => {
                        Ok(CronRule::Cron {
                            expression,
                            time_zone,
                        })
                    }
                    _ => Err("`cron` rules carry `expression` and `time_zone`"),
                }
            }
        }
    }
}

impl<'de> Deserialize<'de> for CronRule {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        CronRuleWire::deserialize(deserializer)?
            .try_into()
            .map_err(serde::de::Error::custom)
    }
}

impl CronRule {
    /// Whether two rules are the same schedule for the `cron.update` CAS
    /// shortcut: expressions compare after trimming, zones exactly.
    pub fn equivalent(&self, other: &Self) -> bool {
        match (self, other) {
            (CronRule::At { at: a }, CronRule::At { at: b }) => a == b,
            (CronRule::Every { every_seconds: a }, CronRule::Every { every_seconds: b }) => a == b,
            (
                CronRule::Cron {
                    expression: a,
                    time_zone: zone_a,
                },
                CronRule::Cron {
                    expression: b,
                    time_zone: zone_b,
                },
            ) => a.trim() == b.trim() && zone_a == zone_b,
            _ => false,
        }
    }
}

/// What a fired job runs: an agent turn with a prompt, or a shell command.
///
/// The wire form is closed: an `agent` payload carries only `prompt`; a
/// `shell` payload carries `command` and optionally `output_format` and
/// `timeout_seconds`. A cross-kind field is an error before any value check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CronPayload {
    /// A model turn with this prompt.
    Agent { prompt: String },
    /// A process run with this command.
    Shell {
        command: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        output_format: Option<CronShellOutputFormat>,
        #[serde(skip_serializing_if = "Option::is_none")]
        timeout_seconds: Option<u32>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum CronPayloadWireKind {
    Agent,
    Shell,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CronPayloadWire {
    kind: CronPayloadWireKind,
    #[serde(default)]
    prompt: WireField<String>,
    #[serde(default)]
    command: WireField<String>,
    #[serde(default)]
    output_format: WireField<CronShellOutputFormat>,
    #[serde(default)]
    timeout_seconds: WireField<u32>,
}

impl TryFrom<CronPayloadWire> for CronPayload {
    type Error = &'static str;

    fn try_from(wire: CronPayloadWire) -> Result<Self, Self::Error> {
        use WireField::{Absent, Present};

        match wire.kind {
            CronPayloadWireKind::Agent => {
                match (
                    wire.prompt,
                    wire.command,
                    wire.output_format,
                    wire.timeout_seconds,
                ) {
                    (Present(Some(prompt)), Absent, Absent, Absent) => {
                        Ok(CronPayload::Agent { prompt })
                    }
                    _ => Err("`agent` payloads carry only `prompt`"),
                }
            }
            CronPayloadWireKind::Shell => {
                match (
                    wire.prompt,
                    wire.command,
                    wire.output_format,
                    wire.timeout_seconds,
                ) {
                    (Absent, Present(Some(command)), output_format, timeout_seconds) => {
                        Ok(CronPayload::Shell {
                            command,
                            output_format: output_format.value(),
                            timeout_seconds: timeout_seconds.value(),
                        })
                    }
                    _ => Err("`shell` payloads carry `command` and optional output fields"),
                }
            }
        }
    }
}

impl<'de> Deserialize<'de> for CronPayload {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        CronPayloadWire::deserialize(deserializer)?
            .try_into()
            .map_err(serde::de::Error::custom)
    }
}

impl CronPayload {
    /// The payload kind, for list filters and summaries.
    #[must_use]
    pub fn kind(&self) -> CronPayloadKind {
        match self {
            Self::Agent { .. } => CronPayloadKind::Agent,
            Self::Shell { .. } => CronPayloadKind::Shell,
        }
    }

    /// The agent prompt, when this is an agent payload.
    #[must_use]
    pub fn agent_prompt(&self) -> Option<&str> {
        match self {
            Self::Agent { prompt } => Some(prompt),
            Self::Shell { .. } => None,
        }
    }

    /// The shell command and its optional overrides.
    #[must_use]
    pub fn shell(&self) -> Option<(&str, Option<CronShellOutputFormat>, Option<u32>)> {
        match self {
            Self::Shell {
                command,
                output_format,
                timeout_seconds,
            } => Some((command, *output_format, *timeout_seconds)),
            Self::Agent { .. } => None,
        }
    }
}

/// Where a fired reminder goes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CronDelivery {
    /// The session that created the job (the default).
    Session,
    /// A child session whose result returns to the parent.
    Isolated { parent_session_id: SessionId },
    /// A channel-only outbound message with no turn.
    Channel {
        channel: ChannelId,
        #[serde(skip_serializing_if = "Option::is_none")]
        bot_id: Option<BotId>,
        chat_id: String,
    },
    /// No outbound message; the run is only archived and recorded.
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum CronDeliveryKind {
    Session,
    Isolated,
    Channel,
    None,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CronDeliveryWire {
    kind: CronDeliveryKind,
    #[serde(default)]
    parent_session_id: WireField<SessionId>,
    #[serde(default)]
    channel: WireField<ChannelId>,
    #[serde(default)]
    bot_id: WireField<BotId>,
    #[serde(default)]
    chat_id: WireField<String>,
}

impl TryFrom<CronDeliveryWire> for CronDelivery {
    type Error = &'static str;

    fn try_from(wire: CronDeliveryWire) -> Result<Self, Self::Error> {
        use WireField::{Absent, Present};

        match wire.kind {
            CronDeliveryKind::Session => match (
                wire.parent_session_id,
                wire.channel,
                wire.bot_id,
                wire.chat_id,
            ) {
                (Absent, Absent, Absent, Absent) => Ok(CronDelivery::Session),
                _ => Err("`session` deliveries carry no fields"),
            },
            CronDeliveryKind::Isolated => match (
                wire.parent_session_id,
                wire.channel,
                wire.bot_id,
                wire.chat_id,
            ) {
                (Present(Some(parent_session_id)), Absent, Absent, Absent) => {
                    Ok(CronDelivery::Isolated { parent_session_id })
                }
                _ => Err("`isolated` deliveries carry only `parent_session_id`"),
            },
            CronDeliveryKind::Channel => match (
                wire.parent_session_id,
                wire.channel,
                wire.bot_id,
                wire.chat_id,
            ) {
                (Absent, Present(Some(channel)), bot_id, Present(Some(chat_id))) => {
                    Ok(CronDelivery::Channel {
                        channel,
                        bot_id: bot_id.value(),
                        chat_id,
                    })
                }
                _ => Err("`channel` deliveries carry `channel` and `chat_id`"),
            },
            CronDeliveryKind::None => match (
                wire.parent_session_id,
                wire.channel,
                wire.bot_id,
                wire.chat_id,
            ) {
                (Absent, Absent, Absent, Absent) => Ok(CronDelivery::None),
                _ => Err("`none` deliveries carry no fields"),
            },
        }
    }
}

impl<'de> Deserialize<'de> for CronDelivery {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        CronDeliveryWire::deserialize(deserializer)?
            .try_into()
            .map_err(serde::de::Error::custom)
    }
}

macro_rules! closed_vocabulary {
    ($name:ident { $($variant:ident => $wire:literal),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $name {
            $($variant),+
        }

        impl $name {
            /// Every variant, in spec order.
            pub const ALL: &'static [$name] = &[$($name::$variant),+];

            /// The frozen wire name.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $($name::$variant => $wire),+
                }
            }

            /// Parse the wire name; an unknown name is `None`.
            pub fn parse(text: &str) -> Option<Self> {
                match text {
                    $($wire => Some($name::$variant),)+
                    _ => None,
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(self.as_str())
            }
        }
    };
}

closed_vocabulary!(CronPayloadKind {
    Agent => "agent",
    Shell => "shell",
});

closed_vocabulary!(CronShellOutputFormat {
    Wrapped => "wrapped",
    Raw => "raw",
});

#[allow(
    clippy::derivable_impls,
    reason = "the closed vocabulary macro has no default-variant marker"
)]
impl Default for CronShellOutputFormat {
    fn default() -> Self {
        Self::Wrapped
    }
}

closed_vocabulary!(CronJobStatus {
    Active => "active",
    Paused => "paused",
    Completed => "completed",
    Cancelled => "cancelled",
});

closed_vocabulary!(CronExecution {
    Ok => "ok",
    Error => "error",
    Skipped => "skipped",
    Interrupted => "interrupted",
    NotRequired => "not_required",
});

closed_vocabulary!(CronDeliveryState {
    NotRequired => "not_required",
    Delivered => "delivered",
    Failed => "failed",
    Skipped => "skipped",
    Unknown => "unknown",
});

closed_vocabulary!(CronRunMode {
    Force => "force",
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_fields_are_exclusive_and_serialize_in_kind_order() {
        let rule = CronRule::Every { every_seconds: 60 };
        assert_eq!(
            serde_json::to_string(&rule).unwrap(),
            r#"{"kind":"every","every_seconds":60}"#
        );
        for bad in [
            r#"{"kind":"after","after_seconds":60}"#,
            r#"{"kind":"every","every_seconds":0}"#,
            r#"{"kind":"at","at":"x","expression":"* * * * *"}"#,
            r#"{"kind":"at","at":"x","extra":1}"#,
        ] {
            assert!(serde_json::from_str::<CronRule>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_channel_delivery_serializes_bot_id_only_when_present() {
        let without = CronDelivery::Channel {
            channel: ChannelId::parse("telegram").unwrap(),
            bot_id: None,
            chat_id: "42".into(),
        };
        assert_eq!(
            serde_json::to_string(&without).unwrap(),
            r#"{"kind":"channel","channel":"telegram","chat_id":"42"}"#
        );
    }

    #[test]
    fn payload_wire_shape_is_closed() {
        let agent: CronPayload = serde_json::from_str(r#"{"kind":"agent","prompt":"hi"}"#).unwrap();
        assert_eq!(
            agent,
            CronPayload::Agent {
                prompt: "hi".into()
            }
        );
        let shell: CronPayload =
            serde_json::from_str(r#"{"kind":"shell","command":"echo ok"}"#).unwrap();
        assert_eq!(
            shell,
            CronPayload::Shell {
                command: "echo ok".into(),
                output_format: None,
                timeout_seconds: None,
            }
        );
        let full: CronPayload = serde_json::from_str(
            r#"{"kind":"shell","command":"x","output_format":"raw","timeout_seconds":30}"#,
        )
        .unwrap();
        assert_eq!(
            serde_json::to_string(&full).unwrap(),
            r#"{"kind":"shell","command":"x","output_format":"raw","timeout_seconds":30}"#
        );
        for bad in [
            r#"{"kind":"agent","prompt":"hi","command":"x"}"#,
            r#"{"kind":"agent"}"#,
            r#"{"kind":"shell","prompt":"hi","command":"x"}"#,
            r#"{"kind":"shell","command":"x","output_format":"nope"}"#,
            r#"{"kind":"shell","command":null}"#,
            r#"{"kind":"shell","command":"x","extra":1}"#,
        ] {
            assert!(serde_json::from_str::<CronPayload>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn none_delivery_serializes_with_no_fields() {
        assert_eq!(
            serde_json::to_string(&CronDelivery::None).unwrap(),
            r#"{"kind":"none"}"#
        );
        assert!(serde_json::from_str::<CronDelivery>(r#"{"kind":"none","chat_id":"42"}"#).is_err());
    }

    #[test]
    fn vocabulary_parses_and_prints_the_frozen_names() {
        for status in CronJobStatus::ALL {
            assert_eq!(CronJobStatus::parse(status.as_str()), Some(*status));
        }
        assert_eq!(CronRunMode::Force.as_str(), "force");
        assert_eq!(CronExecution::NotRequired.as_str(), "not_required");
        assert_eq!(CronDeliveryState::Delivered.as_str(), "delivered");
        assert_eq!(CronJobStatus::parse("running"), None);
    }
}
