//! The approval gate: policy, allow-list, and `approval.respond` (spec 41 §3).

use std::collections::BTreeSet;
use std::sync::Arc;

use rsia_client::ResumeClient;
use rsia_protocol::{ApprovalDecision, ApprovalDisplayView};
use serde_json::{Map, Value, json};
use tokio::sync::mpsc;

use crate::cli::ApprovalPolicy;

use super::CliError;

/// The `Ask` prompt line; `n <reason>` denies with a free-text reason.
const ASK_PROMPT: &str = "allow? [y/N] (n <reason>) ";

/// A shared line source for `Ask` prompts. The chat loop owns its input and
/// hands this receiver to the gate so one reader serves both the loop and the
/// approval prompt (no raw stdin while the reader owns stdin).
pub type Prompt = Arc<tokio::sync::Mutex<mpsc::Receiver<String>>>;

/// Decides `approval.requested` frames and answers them.
pub struct ApprovalGate {
    /// The active policy from `--approval`.
    pub policy: ApprovalPolicy,
    /// Tool ids the user pre-approved with `--allow-tool`.
    pub allow: BTreeSet<String>,
    /// The shared line channel for `Ask` prompts, when the caller owns the
    /// input (chat). `None` reads stdin directly (ask/attach).
    pub prompt: Option<Prompt>,
}

impl ApprovalGate {
    /// The decision for one `approval.requested` payload, plus the optional
    /// denial reason the user attached.
    ///
    /// `Allow` policy approves everything; `Deny` approves only an allowed
    /// `tool_id`; `Ask` prints the summary to stderr and reads one line from
    /// the prompt channel (chat) or stdin (ask/attach); `y`/`yes` allows and
    /// `n`/`no <reason>` denies with the remaining words as the reason.
    pub async fn decide(&self, payload: &Value) -> (ApprovalDecision, Option<String>) {
        match self.policy {
            ApprovalPolicy::Allow => (ApprovalDecision::Allow, None),
            ApprovalPolicy::Deny => {
                let tool_id = payload.get("tool_id").and_then(Value::as_str).unwrap_or("");
                if self.allow.contains(tool_id) {
                    (ApprovalDecision::Allow, None)
                } else {
                    (ApprovalDecision::Deny, None)
                }
            }
            ApprovalPolicy::Ask => {
                eprintln!("{}", prompt_text(payload));
                eprint!("{ASK_PROMPT}");
                let _ = std::io::Write::flush(&mut std::io::stderr());
                let Some(line) = self.read_answer().await else {
                    return (ApprovalDecision::Deny, None);
                };
                parse_answer(&line)
            }
        }
    }

    /// Read one answer line: from the shared prompt channel when present, else
    /// a blocking stdin read offloaded to a blocking thread (ask/attach).
    async fn read_answer(&self) -> Option<String> {
        match &self.prompt {
            Some(prompt) => prompt.lock().await.recv().await,
            None => tokio::task::spawn_blocking(read_line_from_stdin)
                .await
                .ok()
                .flatten(),
        }
    }

    /// Send the decision as `approval.respond` immediately, never waiting for a
    /// feature-45 timeout.
    ///
    /// # Errors
    ///
    /// [`CliError`] from the client when the reply cannot be sent.
    pub async fn respond(
        &self,
        client: &mut ResumeClient,
        payload: &Value,
    ) -> Result<(), CliError> {
        let (decision, reason) = self.decide(payload).await;
        let approval_id = payload.get("approval_id").cloned().unwrap_or(Value::Null);
        let params = respond_params(approval_id, decision, reason.as_deref());
        // A key names one command (feature 15); retries reuse the stored
        // request, so a fresh key per answer is enough.
        let key = super::mint_idempotency_key()?;
        client
            .request("approval.respond", Value::Object(params), Some(key))
            .await
            .map(|_| ())
            .map_err(CliError::from_client)
    }
}

/// Parses one `Ask` answer line: `y`/`yes` allows; `n`/`no` followed by
/// whitespace denies with the rest as the reason; anything else denies plain.
fn parse_answer(line: &str) -> (ApprovalDecision, Option<String>) {
    let trimmed = line.trim();
    if trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes") {
        return (ApprovalDecision::Allow, None);
    }
    if let Some((head, rest)) = trimmed.split_once(char::is_whitespace)
        && (head.eq_ignore_ascii_case("n") || head.eq_ignore_ascii_case("no"))
    {
        let reason = rest.trim();
        if !reason.is_empty() {
            return (ApprovalDecision::Deny, Some(reason.to_owned()));
        }
    }
    (ApprovalDecision::Deny, None)
}

/// The `approval.respond` params; `reason` is serialized only on a deny.
fn respond_params(
    approval_id: Value,
    decision: ApprovalDecision,
    reason: Option<&str>,
) -> Map<String, Value> {
    let mut params = Map::new();
    params.insert("approval_id".into(), approval_id);
    params.insert("decision".into(), json!(decision));
    if decision == ApprovalDecision::Deny
        && let Some(reason) = reason
    {
        params.insert("reason".into(), json!(reason));
    }
    params
}

/// The line the CLI shows before reading an answer (spec 45.4 §4).
///
/// Prefers the structured display's `line()`, falls back to the free-form
/// `summary`, and finally to a generic prompt when both are absent.
#[must_use]
pub fn prompt_text(payload: &Value) -> String {
    let summary = payload
        .get("summary")
        .and_then(Value::as_str)
        .unwrap_or("approve this tool use?");
    payload
        .get("display")
        .and_then(|value| serde_json::from_value::<ApprovalDisplayView>(value.clone()).ok())
        .map_or_else(
            || summary.to_string(),
            |display| match display.private_network_warning() {
                Some(warning) => format!("{}\n{warning}", display.line()),
                None => display.line(),
            },
        )
}

/// Read one line from stdin synchronously, for `spawn_blocking`.
fn read_line_from_stdin() -> Option<String> {
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_err() {
        return None;
    }
    Some(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_answer_recognizes_yes_and_no_forms() {
        for line in ["y", "Y", "yes", "  YES \n"] {
            assert_eq!(
                parse_answer(line),
                (ApprovalDecision::Allow, None),
                "{line}"
            );
        }
        for line in ["", "  ", "maybe", "nope", "n", "no", "n   "] {
            assert_eq!(parse_answer(line), (ApprovalDecision::Deny, None), "{line}");
        }
        assert_eq!(
            parse_answer("n do not delete the whole directory"),
            (
                ApprovalDecision::Deny,
                Some("do not delete the whole directory".to_owned())
            )
        );
        assert_eq!(
            parse_answer("NO  use the local script "),
            (
                ApprovalDecision::Deny,
                Some("use the local script".to_owned())
            )
        );
        assert_eq!(
            parse_answer("n\tonly delete dist"),
            (ApprovalDecision::Deny, Some("only delete dist".to_owned()))
        );
    }

    #[tokio::test]
    async fn decide_reads_the_reason_from_the_ask_prompt() {
        let (tx, rx) = mpsc::channel(4);
        let gate = ApprovalGate {
            policy: ApprovalPolicy::Ask,
            allow: BTreeSet::new(),
            prompt: Some(Arc::new(tokio::sync::Mutex::new(rx))),
        };
        let payload = json!({"summary": "write /a"});

        tx.send("n only delete dist".to_owned())
            .await
            .expect("queue");
        assert_eq!(
            gate.decide(&payload).await,
            (ApprovalDecision::Deny, Some("only delete dist".to_owned()))
        );

        tx.send("y".to_owned()).await.expect("queue");
        assert_eq!(gate.decide(&payload).await, (ApprovalDecision::Allow, None));

        drop(tx);
        assert_eq!(gate.decide(&payload).await, (ApprovalDecision::Deny, None));
    }

    #[test]
    fn respond_params_serialize_reason_only_on_deny() {
        let deny = respond_params(
            json!("a1"),
            ApprovalDecision::Deny,
            Some("only delete dist"),
        );
        assert_eq!(deny.get("reason"), Some(&json!("only delete dist")));
        assert_eq!(deny.get("decision"), Some(&json!(ApprovalDecision::Deny)));

        let plain = respond_params(json!("a1"), ApprovalDecision::Deny, None);
        assert!(!plain.contains_key("reason"));

        let allow = respond_params(json!("a1"), ApprovalDecision::Allow, Some("x"));
        assert!(!allow.contains_key("reason"));
    }

    #[test]
    fn the_ask_prompt_mentions_the_reason_form() {
        assert_eq!(ASK_PROMPT, "allow? [y/N] (n <reason>) ");
    }
}
