//! The `shell.session` policy and pre-execution hooks (spec 52.1 §3 rule 2,
//! D8–D11; spec 52.5 §3 rules 3–9).
//!
//! `write` is the only action that needs approval (rule 2: a write is a fresh
//! operation on a target, so it asks every time); `read`, `wait`, `kill`,
//! `close`, and `list` act on this turn's own process sessions and ask
//! nothing. The precondition refuses a malformed argument object before
//! approval is consulted, and for a key or paste write it also reads the
//! session surface (pty flag and mode bits), checks the bracketed paste
//! prerequisite, and freezes the exact bytes the provider will write after
//! approval, so a mode flip during the approval wait cannot change them.

use std::sync::Arc;

use rsia_extension::tool::output::{RedactionMode, SourceKind};
use rsia_extension::{ToolCall, ToolSpec};

use crate::context::turn_context::TurnContext;
use crate::permissions::EffectiveRoots;
use crate::tools::output::default_policy;
use crate::tools::policy::PreExecutionPolicy;
use crate::tools::policy::display::truncate as truncate_display;
use crate::tools::policy::error::PolicyError;
use crate::tools::policy::hook::{HookFacts, OverlapAdmission, ToolPolicyHook};
use crate::tools::policy::types::{
    ApprovalContext, ApprovalNeed, ApprovalReason, ApprovalRequestMeta,
};

use super::error::SessionError;
use super::keys;
use super::registry::{FrozenWrite, truncate_summary};
use super::scope::SessionManager;
use super::spec::{SHELL_SESSION_ID, SessionAction, ShellSessionArgs, ValidatedAction};

/// The +redaction policy used for the approval summary and the audit row.
fn redaction() -> rsia_extension::tool::output::RedactionPolicy {
    default_policy(SourceKind::Terminal, RedactionMode::Sentinel)
}

/// Redacts, folds to one line, and caps `text` for the approval card (spec
/// 52.1 D11).
#[must_use]
pub(crate) fn display_text(text: &str) -> String {
    let redacted = crate::tools::output::redact(text, &redaction())
        .map(|redacted| redacted.text)
        .unwrap_or_else(|_| "[unavailable]".to_owned());
    let folded: String = redacted
        .chars()
        .filter_map(|ch| match ch {
            '\n' | '\r' | '\t' => Some(' '),
            ch if ch.is_control() => None,
            ch => Some(ch),
        })
        .collect();
    truncate_display(&folded)
}

/// Builds the one-line approval summary for a write (spec 52.1 D11, spec
/// 52.5 §3 rule 8).
#[must_use]
pub(crate) fn write_approval_summary(
    session_id: &str,
    command_summary: &str,
    text: &str,
    keys: &[String],
    paste: bool,
) -> String {
    let command = truncate_summary(command_summary);
    let keys_text = if keys.is_empty() {
        "-".to_owned()
    } else {
        keys.join(",")
    };
    format!(
        "shell session write session={session_id} command={command} text={} keys={keys_text} paste={paste}",
        display_text(text)
    )
}

/// Requires approval for `shell.session` `write` and nothing else.
#[derive(Default)]
pub struct ShellSessionPolicyHook {
    sessions: Option<Arc<SessionManager>>,
}

impl ShellSessionPolicyHook {
    /// Builds the hook over the turn's session manager.
    #[must_use]
    pub fn with_sessions(sessions: Arc<SessionManager>) -> Self {
        Self {
            sessions: Some(sessions),
        }
    }

    /// The launch command summary of one session, for the approval card.
    fn command_summary(&self, session_id: &str) -> String {
        self.sessions
            .as_ref()
            .and_then(|sessions| sessions.command_summary(session_id))
            .unwrap_or_else(|| "unknown".to_owned())
    }

    /// Whether this call is a `write` action.
    fn is_write(call: &ToolCall) -> bool {
        call.tool_id.as_str() == SHELL_SESSION_ID
            && call.args.get("action").and_then(serde_json::Value::as_str)
                == Some(SessionAction::Write.as_str())
    }
}

impl ToolPolicyHook for ShellSessionPolicyHook {
    fn approval_need(&self, call: &ToolCall, ctx: &TurnContext) -> ApprovalNeed {
        self.approval_context(call, ctx).need
    }

    fn approval_context(&self, call: &ToolCall, _ctx: &TurnContext) -> ApprovalContext {
        self.approval_context_for(call)
    }

    fn hook_facts(&self, call: &ToolCall, ctx: &TurnContext, _roots: &EffectiveRoots) -> HookFacts {
        HookFacts {
            context: self.approval_context(call, ctx),
            paths: Vec::new(),
            containment: None,
            rule_ids: Vec::new(),
            overlap: OverlapAdmission::default(),
        }
    }
}

impl ShellSessionPolicyHook {
    /// The approval context for one call, without a turn context.
    #[must_use]
    pub fn approval_context_for(&self, call: &ToolCall) -> ApprovalContext {
        if !Self::is_write(call) {
            return ApprovalContext::not_required();
        }
        let Ok(args) = serde_json::from_value::<ShellSessionArgs>(call.args.clone()) else {
            return ApprovalContext::not_required();
        };
        let Ok(ValidatedAction::Write {
            session_id,
            text,
            keys,
            paste,
            ..
        }) = args.validate()
        else {
            return ApprovalContext::not_required();
        };
        if self
            .sessions
            .as_ref()
            .is_some_and(|sessions| sessions.is_persist(&session_id))
        {
            return ApprovalContext::not_required();
        }
        let summary = write_approval_summary(
            &session_id,
            &self.command_summary(&session_id),
            text.as_deref().unwrap_or(""),
            &keys,
            paste,
        );
        let Ok(reason) = ApprovalReason::new("shell_session_write", summary) else {
            return ApprovalContext::not_required();
        };
        ApprovalContext {
            need: ApprovalNeed::Required {
                reason,
                rememberable: true,
            },
            meta: ApprovalRequestMeta {
                // No persistent rule is suggested and the card offers no
                // "remember" key, but the verdict stays cacheable so an
                // identical write hits the approval cache (spec 52.1 rule 2,
                // spec 52.5 §3 rule 8).
                rememberable: true,
                rule_resolvable: true,
                suggestions: Vec::new(),
                session_rememberable: false,
            },
            command: None,
            command_display: None,
        }
    }
}

/// Refuses a malformed or impossible `shell.session` call before approval.
#[derive(Default)]
pub struct ShellSessionPreExecution {
    sessions: Option<Arc<SessionManager>>,
}

impl ShellSessionPreExecution {
    /// Builds the precondition over the turn's session manager, so key and
    /// paste writes can read the session surface before approval (spec 52.5
    /// §4).
    #[must_use]
    pub fn with_sessions(sessions: Arc<SessionManager>) -> Self {
        Self {
            sessions: Some(sessions),
        }
    }

    /// Maps a session failure onto the policy error that keeps its code,
    /// message, and details.
    fn policy_error(error: SessionError) -> PolicyError {
        PolicyError::pre_execution(error.code(), error.message(), error.details())
    }

    /// Validates a key or paste write against the session surface and freezes
    /// its bytes (spec 52.5 §4 steps 2–4).
    fn check_key_write(
        &self,
        call_id: &rsia_protocol::ToolCallId,
        session_id: &str,
        text: Option<&str>,
        keys: &[String],
        paste: bool,
        submit: bool,
    ) -> Result<(), PolicyError> {
        let Some(sessions) = self.sessions.as_ref() else {
            return Ok(());
        };
        if sessions.is_persist(session_id) {
            return Ok(());
        }
        let surface = sessions
            .write_surface(session_id)
            .map_err(Self::policy_error)?;
        let payload = keys::encode_write_request(surface, text, keys, paste, submit)
            .map_err(Self::policy_error)?;
        sessions.freeze_write(
            call_id,
            FrozenWrite {
                session_id: session_id.to_owned(),
                bytes: payload,
            },
        );
        Ok(())
    }
}

impl ShellSessionPreExecution {
    /// Checks one call without a turn context: the context-free part of
    /// [`PreExecutionPolicy::check`], callable from tests and the gate alike.
    ///
    /// # Errors
    ///
    /// Returns the policy error of a malformed or impossible call.
    pub fn check_call(&self, call: &ToolCall) -> Result<(), PolicyError> {
        if call.tool_id.as_str() != SHELL_SESSION_ID {
            return Ok(());
        }
        let Ok(args) = serde_json::from_value::<ShellSessionArgs>(call.args.clone()) else {
            // The provider reports the same serde failure with its message;
            // the gate only needs the field to refuse without prompting.
            return Err(PolicyError::InvalidParams {
                field: "args".to_owned(),
            });
        };
        let action = args.validate().map_err(Self::policy_error)?;
        if let ValidatedAction::Write {
            session_id,
            text,
            keys,
            paste,
            submit,
        } = action
            && (!keys.is_empty() || paste)
        {
            self.check_key_write(&call.id, &session_id, text.as_deref(), &keys, paste, submit)?;
        }
        Ok(())
    }
}

impl PreExecutionPolicy for ShellSessionPreExecution {
    fn check(
        &self,
        call: &ToolCall,
        _spec: &ToolSpec,
        _ctx: &TurnContext,
    ) -> Result<(), PolicyError> {
        self.check_call(call)
    }
}
