//! The approval gate: policy, allow-list, and `approval.respond` (spec 41 §3).

use std::collections::BTreeSet;
use std::sync::Arc;

use rsia_client::ResumeClient;
use rsia_protocol::{ApprovalDecision, ApprovalDisplayView};
use serde_json::{Map, Value, json};
use tokio::sync::mpsc;

use crate::cli::ApprovalPolicy;

use super::CliError;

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
    /// The decision for one `approval.requested` payload.
    ///
    /// `Allow` policy approves everything; `Deny` approves only an allowed
    /// `tool_id`; `Ask` prints the summary to stderr and reads one line from
    /// the prompt channel (chat) or stdin (ask/attach), treating `y`/`yes` as
    /// allow.
    pub async fn decide(&self, payload: &Value) -> ApprovalDecision {
        match self.policy {
            ApprovalPolicy::Allow => ApprovalDecision::Allow,
            ApprovalPolicy::Deny => {
                let tool_id = payload.get("tool_id").and_then(Value::as_str).unwrap_or("");
                if self.allow.contains(tool_id) {
                    ApprovalDecision::Allow
                } else {
                    ApprovalDecision::Deny
                }
            }
            ApprovalPolicy::Ask => {
                eprintln!("{}", prompt_text(payload));
                eprint!("allow? [y/N] ");
                let _ = std::io::Write::flush(&mut std::io::stderr());
                let Some(line) = self.read_answer().await else {
                    return ApprovalDecision::Deny;
                };
                let answer = line.trim();
                if answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes") {
                    ApprovalDecision::Allow
                } else {
                    ApprovalDecision::Deny
                }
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
        let decision = self.decide(payload).await;
        let approval_id = payload.get("approval_id").cloned().unwrap_or(Value::Null);
        let mut params = Map::new();
        params.insert("approval_id".into(), approval_id);
        params.insert("decision".into(), json!(decision));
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
