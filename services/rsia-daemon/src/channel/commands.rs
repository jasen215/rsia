//! The channel control commands (spec 110 §4.4 and 45.3 §3 rules 5 and 9).
//!
//! Only a whitelist of `/`-prefixed first tokens is a command; any other text,
//! including an unknown slash command, stays a normal message. Commands never
//! produce a turn, so `/stop` and `/status` keep working while a turn runs and
//! the queue is full. `/approve` and `/always` require exactly one non-empty
//! token; `/deny` takes the token first and treats any following words as the
//! denial reason (spec 304 §2.1). A bare `/approve` stays ordinary text.

use rsia_protocol::{DomainError, ErrorCode, ModelSourceView, SessionModelView};

/// One recognized channel control command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlCommand {
    /// Cancel the session's in-flight turn.
    Stop,
    /// Switch the peer's conversation to a fresh session.
    New,
    /// Report the short session id, model, activity, and outbox backlog.
    Status,
    /// List the commands.
    Help,
    /// List the model aliases, or switch the session to one alias.
    Model { alias: Option<String> },
    /// `/model` with more than one token.
    ModelUsage,
    /// Allow the approval `token` names once.
    Approve { token: String },
    /// Deny the approval `token` names, with optional free-text words after it.
    Deny {
        token: String,
        reason: Option<String>,
    },
    /// Persist the offered project rule and allow the approval `token` names.
    Always { token: String },
}

/// The reply when `/stop` cancels a running turn.
pub const STOPPED_REPLY: &str = "Stopped";

/// The reply when `/stop` finds nothing to cancel.
pub const NOT_RUNNING_REPLY: &str = "No task is running right now";

/// The reply when a non-Owner tries to answer an approval in a group.
pub const OWNER_ONLY_REPLY: &str = "Only the Owner can handle approvals in a group";

/// The reply when a non-Owner tries another Owner-only group command.
pub const GROUP_OWNER_ONLY_REPLY: &str = "Only the Owner can run this command in a group";

/// The reply when a token names no pending approval of the session.
pub const EXPIRED_REPLY: &str = "This approval has expired";

/// The reply when `/always` cannot persist the offered rule.
pub const RULE_WRITE_FAILED_REPLY: &str = "The rule was not saved; the approval was allowed once";

/// The reply when `/always` addresses an approval that offers no rule.
pub const NOT_REMEMBERABLE_REPLY: &str =
    "This one cannot be remembered; it can only be allowed once";

/// The body `/help` returns.
pub const HELP_REPLY: &str = "/stop stop the current task\n/new start a new session\n\
                              /status show the current status\n\
                              /model list aliases or switch this session's model\n\
                              /approve allow an approval once\n\
                              /deny <token> [reason] deny an approval\n\
                              /always always allow and write the project rule\n\
                              /help show this help\nSend a message to chat";

/// `/model` with more than one token.
pub const MODEL_USAGE_REPLY: &str = "Usage: /model [alias]";

/// `/model <alias>` before the conversation has a session.
pub const MODEL_NO_SESSION_REPLY: &str = "No session yet. Send a message or /new first.";

/// The shared `session.model` pinned rejection.
pub const MODEL_PINNED_REPLY: &str = "This agent pins its model; the session model cannot change.";

/// The alias resolved but its target is no longer offered.
pub const MODEL_UNAVAILABLE_REPLY: &str = "This alias is no longer available.";

/// The append or idempotency write failed.
pub const MODEL_FAILED_REPLY: &str = "Could not change the model; try again.";

/// Parse a command when the trimmed text's first token is exactly one of the
/// command words. The control commands ignore extra tokens, except `/model`,
/// which reads one token. `/approve` and `/always` require exactly one
/// non-empty token and are `None` otherwise, so the caller treats them as
/// ordinary text; `/deny` takes the token first and joins any following words
/// as the denial reason (spec 304 §2.1).
#[must_use]
pub fn parse(text: &str) -> Option<ControlCommand> {
    let mut tokens = text.split_whitespace();
    match tokens.next()? {
        "/stop" => Some(ControlCommand::Stop),
        "/new" => Some(ControlCommand::New),
        "/status" => Some(ControlCommand::Status),
        "/help" => Some(ControlCommand::Help),
        "/model" => Some(model_command(tokens)),
        "/approve" => approval_token(tokens).map(|token| ControlCommand::Approve { token }),
        "/deny" => deny_command(tokens),
        "/always" => approval_token(tokens).map(|token| ControlCommand::Always { token }),
        _ => None,
    }
}

/// `/deny <token> [reason...]`: the first token is required and the rest join
/// with single spaces; no trailing words means no reason.
fn deny_command<'a>(mut tokens: impl Iterator<Item = &'a str>) -> Option<ControlCommand> {
    let token = tokens.next()?;
    let words: Vec<&str> = tokens.collect();
    let reason = (!words.is_empty()).then(|| words.join(" "));
    Some(ControlCommand::Deny {
        token: token.to_string(),
        reason,
    })
}

/// Zero tokens list aliases, one token switches by alias, more is usage.
fn model_command<'a>(mut tokens: impl Iterator<Item = &'a str>) -> ControlCommand {
    match (tokens.next(), tokens.next()) {
        (None, _) => ControlCommand::Model { alias: None },
        (Some(alias), None) => ControlCommand::Model {
            alias: Some(alias.to_string()),
        },
        (Some(_), Some(_)) => ControlCommand::ModelUsage,
    }
}

/// The one token the `/approve` family requires, or `None` when the count is
/// not exactly one.
fn approval_token<'a>(mut tokens: impl Iterator<Item = &'a str>) -> Option<String> {
    let token = tokens.next()?;
    if tokens.next().is_some() {
        return None;
    }
    Some(token.to_string())
}

/// Whether the text's first token is exactly one of the eight command words.
///
/// This answers "is this text a command at all", so the bare `/approve` family
/// counts: [`parse`] later decides whether its token makes it executable.
#[must_use]
pub fn starts_with_command(text: &str) -> bool {
    let Some(first) = text.split_whitespace().next() else {
        return false;
    };
    matches!(
        first,
        "/stop" | "/new" | "/status" | "/help" | "/model" | "/approve" | "/deny" | "/always"
    )
}

/// One unknown alias, naming the token the user typed.
#[must_use]
pub fn unknown_alias_reply(alias: &str) -> String {
    format!("Unknown model alias {alias}. Use /model to list aliases.")
}

/// The alias list. `BTreeMap` iteration already sorts names bytewise.
#[must_use]
pub fn aliases_reply<'a>(names: impl Iterator<Item = &'a str>) -> String {
    let names: Vec<&str> = names.collect();
    if names.is_empty() {
        "Aliases -".to_string()
    } else {
        format!("Aliases {}", names.join(", "))
    }
}

/// The human spelling of a `session.model` source.
#[must_use]
pub fn model_source_label(source: ModelSourceView) -> &'static str {
    match source {
        ModelSourceView::AgentPinned => "agent pinned",
        ModelSourceView::DeploymentDefault => "deployment default",
        ModelSourceView::EnvOverride => "env override",
        ModelSourceView::SessionOverride => "session override",
    }
}

/// The success receipt for `/model <alias>`.
#[must_use]
pub fn model_switch_reply(view: &SessionModelView) -> String {
    format!(
        "Model {}/{} ({})\nApplies to the next turn.",
        view.provider_id,
        view.model,
        model_source_label(view.source)
    )
}

/// Whether `error` is the daemon's unknown-alias rejection (spec 150 §3.1
/// rule 4), the one failure the channel does not log.
#[must_use]
pub fn is_unknown_alias(error: &DomainError) -> bool {
    error.code == ErrorCode::Validation_
        && error
            .details
            .as_ref()
            .and_then(|details| details.get("field"))
            .and_then(serde_json::Value::as_str)
            == Some("alias")
}

/// The fixed reply for one failed `/model <alias>`.
#[must_use]
pub fn model_switch_failure_reply(alias: &str, error: &DomainError) -> String {
    if is_unknown_alias(error) {
        return unknown_alias_reply(alias);
    }
    if error.code == ErrorCode::Validation_ {
        if error.message.contains("pinned") {
            return MODEL_PINNED_REPLY.to_string();
        }
        return MODEL_UNAVAILABLE_REPLY.to_string();
    }
    MODEL_FAILED_REPLY.to_string()
}

/// The `/new` reply: the confirmation line, plus the model line when the next
/// turn's `(provider_id, model)` pair is known (spec 110.9 §2.3).
#[must_use]
pub fn new_session_reply(short: &str, pair: Option<(&str, &str)>) -> String {
    match pair {
        None => format!("Switched to a new session {short}"),
        Some((provider_id, model)) => {
            format!("Switched to a new session {short}\nModel: {provider_id}/{model}")
        }
    }
}

/// The first eight characters of a session id, the form `/status` and `/new`
/// show to a peer.
#[must_use]
pub fn short_session(session: rsia_protocol::SessionId) -> String {
    session.to_string().chars().take(8).collect()
}

#[cfg(test)]
mod tests {
    use rsia_protocol::{DomainError, ErrorCode, ModelSourceView, SessionModelView};
    use serde_json::json;

    use super::{
        ControlCommand, HELP_REPLY, MODEL_FAILED_REPLY, MODEL_PINNED_REPLY,
        MODEL_UNAVAILABLE_REPLY, aliases_reply, model_source_label, model_switch_failure_reply,
        model_switch_reply, new_session_reply, parse, short_session, starts_with_command,
        unknown_alias_reply,
    };

    #[test]
    fn each_command_parses() {
        assert_eq!(parse("/stop"), Some(ControlCommand::Stop));
        assert_eq!(parse("/new"), Some(ControlCommand::New));
        assert_eq!(parse("/status"), Some(ControlCommand::Status));
        assert_eq!(parse("/help"), Some(ControlCommand::Help));
        assert_eq!(parse("/model"), Some(ControlCommand::Model { alias: None }));
        assert_eq!(
            parse("/model fast"),
            Some(ControlCommand::Model {
                alias: Some("fast".into())
            })
        );
    }

    #[test]
    fn model_with_extra_tokens_is_usage() {
        assert_eq!(parse("/model a b"), Some(ControlCommand::ModelUsage));
        assert_eq!(parse("/model  a  b  c "), Some(ControlCommand::ModelUsage));
    }

    #[test]
    fn whitespace_and_extra_tokens_are_tolerated() {
        assert_eq!(parse("  /stop  now\n"), Some(ControlCommand::Stop));
    }

    #[test]
    fn an_unknown_slash_is_not_a_command() {
        assert_eq!(parse("/deploy"), None);
        assert_eq!(parse("/stopx"), None);
        assert_eq!(parse("hello"), None);
        assert_eq!(parse("/"), None);
    }

    #[test]
    fn each_approval_command_parses_with_its_token() {
        assert_eq!(
            parse("/approve a1b2"),
            Some(ControlCommand::Approve {
                token: "a1b2".into()
            })
        );
        assert_eq!(
            parse("/deny a1b2 "),
            Some(ControlCommand::Deny {
                token: "a1b2".into(),
                reason: None,
            })
        );
        assert_eq!(
            parse("/always a1b2"),
            Some(ControlCommand::Always {
                token: "a1b2".into()
            })
        );
        assert_eq!(parse("/approve"), None);
        assert_eq!(parse("/approve a b"), None, "exactly one token");
    }

    #[test]
    fn deny_parses_a_token_and_an_optional_joined_reason() {
        assert_eq!(
            parse("/deny a1b2"),
            Some(ControlCommand::Deny {
                token: "a1b2".into(),
                reason: None,
            })
        );
        assert_eq!(
            parse("/deny a1b2 do not delete this directory"),
            Some(ControlCommand::Deny {
                token: "a1b2".into(),
                reason: Some("do not delete this directory".into()),
            })
        );
        assert_eq!(
            parse("/deny a1b2 one two"),
            Some(ControlCommand::Deny {
                token: "a1b2".into(),
                reason: Some("one two".into()),
            })
        );
        assert_eq!(
            parse("/deny   a1b2   "),
            Some(ControlCommand::Deny {
                token: "a1b2".into(),
                reason: None,
            })
        );
        assert_eq!(parse("/deny"), None);
    }

    #[test]
    fn approve_and_always_still_need_exactly_one_token() {
        assert_eq!(parse("/approve a1b2 extra"), None);
        assert_eq!(parse("/always a1b2 extra"), None);
        assert_eq!(parse("/approve"), None);
        assert!(starts_with_command("/deny x y"));
    }

    #[test]
    fn help_documents_the_deny_reason_form() {
        assert!(
            HELP_REPLY.contains("/deny <token> [reason]"),
            "{HELP_REPLY}"
        );
    }

    #[test]
    fn a_short_session_is_eight_characters() {
        let id = rsia_protocol::SessionId::new();
        assert_eq!(short_session(id).chars().count(), 8);
    }

    #[test]
    fn a_reply_without_a_model_is_the_single_unchanged_line() {
        assert_eq!(
            new_session_reply("01M85TF0", None),
            "Switched to a new session 01M85TF0"
        );
    }

    #[test]
    fn a_reply_with_a_model_adds_exactly_one_model_line() {
        assert_eq!(
            new_session_reply("01M85TF0", Some(("test", "test-model"))),
            "Switched to a new session 01M85TF0\nModel: test/test-model"
        );
    }

    #[test]
    fn a_model_id_containing_a_slash_is_not_rewritten() {
        assert_eq!(
            new_session_reply("01M85TF0", Some(("openrouter", "vendor/model"))),
            "Switched to a new session 01M85TF0\nModel: openrouter/vendor/model"
        );
    }

    #[test]
    fn a_long_pair_is_not_truncated() {
        let provider = "p".repeat(200);
        let model = "m".repeat(300);
        let reply = new_session_reply("01M85TF0", Some((&provider, &model)));
        assert!(
            reply.ends_with(&format!("Model: {provider}/{model}")),
            "the full pair is written"
        );
    }

    #[test]
    fn every_command_word_starts_a_command_including_a_bare_approval() {
        for word in [
            "/stop", "/new", "/status", "/help", "/model", "/approve", "/deny", "/always",
        ] {
            assert!(starts_with_command(word), "{word}");
            assert!(starts_with_command(&format!(" {word} x")), "{word} x");
        }
        assert!(starts_with_command("/approve"), "a bare /approve addresses");
        assert!(!starts_with_command("/stopx"));
        assert!(!starts_with_command("/modelx"));
        assert!(!starts_with_command("/deploy now"));
        assert!(!starts_with_command(""));
    }

    #[test]
    fn the_alias_list_joins_the_names_or_prints_a_dash() {
        assert_eq!(
            aliases_reply(["slow", "fast"].into_iter()),
            "Aliases slow, fast"
        );
        assert_eq!(aliases_reply(["fast"].into_iter()), "Aliases fast");
        assert_eq!(aliases_reply(std::iter::empty()), "Aliases -");
    }

    #[test]
    fn an_unknown_alias_names_the_token() {
        assert_eq!(
            unknown_alias_reply("nope"),
            "Unknown model alias nope. Use /model to list aliases."
        );
    }

    #[test]
    fn a_switch_receipt_names_the_pair_and_the_source() {
        assert_eq!(
            model_switch_reply(&SessionModelView {
                provider_id: "test".into(),
                model: "m2".into(),
                source: ModelSourceView::SessionOverride,
            }),
            "Model test/m2 (session override)\nApplies to the next turn."
        );
        assert_eq!(
            model_switch_reply(&SessionModelView {
                provider_id: "test".into(),
                model: "m1".into(),
                source: ModelSourceView::DeploymentDefault,
            }),
            "Model test/m1 (deployment default)\nApplies to the next turn."
        );
    }

    #[test]
    fn every_source_has_a_label() {
        assert_eq!(
            model_source_label(ModelSourceView::AgentPinned),
            "agent pinned"
        );
        assert_eq!(
            model_source_label(ModelSourceView::DeploymentDefault),
            "deployment default"
        );
        assert_eq!(
            model_source_label(ModelSourceView::EnvOverride),
            "env override"
        );
        assert_eq!(
            model_source_label(ModelSourceView::SessionOverride),
            "session override"
        );
    }

    #[test]
    fn a_failure_reply_is_chosen_from_the_error() {
        let unknown = DomainError::new(ErrorCode::Validation_, "unknown model alias nope")
            .with_details(json!({ "field": "alias" }));
        assert_eq!(
            model_switch_failure_reply("nope", &unknown),
            "Unknown model alias nope. Use /model to list aliases."
        );

        let pinned = DomainError::new(
            ErrorCode::Validation_,
            "model is pinned by the agent binding",
        )
        .with_details(json!({ "field": "model" }));
        assert_eq!(
            model_switch_failure_reply("fast", &pinned),
            MODEL_PINNED_REPLY
        );

        let unavailable = DomainError::new(
            ErrorCode::Validation_,
            "model m2 is not offered by provider test",
        )
        .with_details(json!({ "field": "model" }));
        assert_eq!(
            model_switch_failure_reply("fast", &unavailable),
            MODEL_UNAVAILABLE_REPLY
        );

        let failed = DomainError::new(ErrorCode::InternalError, "session log append failed");
        assert_eq!(
            model_switch_failure_reply("fast", &failed),
            MODEL_FAILED_REPLY
        );
    }
}
