//! Rendering for `rsia init --check` (spec 134 §3.4).
//!
//! The check path prints one line per planned step and never writes. Exit 2
//! means "not ready"; it is not a failure envelope, so `--json` always carries
//! a success envelope whose `result` is `partial`.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde_json::{Value, json};

use crate::cli::{OutputFlags, OutputMode};
use crate::commands::{print_lines, success_envelope, write_json};

use super::plan::{SetupPlan, SetupStep, StepId, StepStatus, ValueSource};

/// Whether the run reached a state where `rsia ask` can run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Every required step is satisfied.
    Ready,
    /// At least one required step still needs attention.
    Partial,
}

/// The Secret line of the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretLine {
    /// The reference resolved.
    Present,
    /// Presence could not be confirmed.
    Unverified,
    /// The deployment needs no secret.
    Skipped,
}

/// Whether the two default bindings agree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindingsLine {
    /// The Workspace default Agent is the selected Agent.
    Consistent,
    /// The two values differ; the run kept them.
    Mismatch,
}

/// Everything one executed run produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunReport {
    /// The data root the run applied to.
    pub root: PathBuf,
    /// Whether the daemon answered.
    pub daemon: bool,
    /// The saved and applied generations, when the daemon reports them.
    pub config: Option<(String, String)>,
    /// The provider entry id.
    pub provider: Option<String>,
    /// The default model.
    pub model: Option<String>,
    /// The Secret step's verdict.
    pub secret: SecretLine,
    /// The builtin Preset id.
    pub preset: Option<String>,
    /// The registered Workspace handle.
    pub workspace: Option<String>,
    /// The Agent identity.
    pub agent: Option<String>,
    /// Whether the default bindings agree.
    pub bindings: BindingsLine,
    /// The final result.
    pub result: Outcome,
    /// The commands that finish the remaining work.
    pub next: Vec<String>,
}

impl Outcome {
    /// The pinned wire name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Partial => "partial",
        }
    }
}

impl SecretLine {
    /// The pinned wire name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Present => "present",
            Self::Unverified => "unverified",
            Self::Skipped => "skipped",
        }
    }
}

impl BindingsLine {
    /// The pinned wire name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Consistent => "consistent",
            Self::Mismatch => "mismatch",
        }
    }
}

/// Render one executed run and return the exit code (always 0).
///
/// `--json` prints the success envelope; `--quiet` suppresses only the text
/// lines. A `partial` result is not a failure.
#[must_use]
pub fn render_result(report: &RunReport, output: OutputFlags) -> u8 {
    if output.mode == OutputMode::Json {
        write_json(&success_envelope(result_json(report)));
    } else if !output.quiet {
        print_lines(&result_lines(report));
    }
    0
}

/// The `--json` success-envelope `data` object.
#[must_use]
pub fn result_json(report: &RunReport) -> Value {
    json!({
        "result": report.result.as_str(),
        "root": report.root.display().to_string(),
        "daemon": if report.daemon { "ok" } else { "missing" },
        "config": report
            .config
            .as_ref()
            .map(|(saved, applied)| json!({"saved": saved, "applied": applied})),
        "provider": report.provider,
        "model": report.model,
        "secret": report.secret.as_str(),
        "preset": report.preset,
        "workspace": report.workspace,
        "agent": report.agent,
        "bindings": report.bindings.as_str(),
        "next": report.next,
    })
}

/// The pinned text lines, in order.
fn result_lines(report: &RunReport) -> Vec<String> {
    let config = match &report.config {
        Some((saved, applied)) => format!("config saved {saved} applied {applied}"),
        None => "config saved - applied -".to_owned(),
    };
    let mut lines = vec![
        format!("root {}", report.root.display()),
        format!("daemon {}", if report.daemon { "ok" } else { "missing" }),
        config,
        format!(
            "provider {} model {}",
            report.provider.as_deref().unwrap_or("-"),
            report.model.as_deref().unwrap_or("-"),
        ),
        format!("secret {}", report.secret.as_str()),
        format!("preset {}", report.preset.as_deref().unwrap_or("-")),
        format!("workspace {}", report.workspace.as_deref().unwrap_or("-")),
        format!("agent {}", report.agent.as_deref().unwrap_or("-")),
        format!("bindings {}", report.bindings.as_str()),
        format!("result {}", report.result.as_str()),
    ];
    if report.next.is_empty() {
        lines.push("next none".to_owned());
    } else {
        lines.extend(report.next.iter().map(|command| format!("next {command}")));
    }
    lines
}

/// Render the check report and return the exit code.
///
/// `--json` always prints the envelope; `--quiet` suppresses only the text
/// lines. Exit 2 when any required step is not `Satisfied`, else 0.
#[must_use]
pub fn render_check(
    plan: &SetupPlan,
    values: &BTreeMap<StepId, String>,
    output: OutputFlags,
) -> u8 {
    if output.mode == OutputMode::Json {
        write_json(&success_envelope(check_json(plan, values)));
    } else if !output.quiet {
        let lines: Vec<String> = plan
            .steps
            .iter()
            .map(|step| check_line(step, values))
            .collect();
        print_lines(&lines);
    }
    if ready(plan) { 0 } else { 2 }
}

/// The `--check` success-envelope `data` object.
#[must_use]
pub fn check_json(plan: &SetupPlan, values: &BTreeMap<StepId, String>) -> Value {
    let steps: Vec<Value> = plan
        .steps
        .iter()
        .map(|step| {
            json!({
                "id": id_name(step.id),
                "required": step.required,
                "status": status_name(&step.status),
                "source": source_name(step.source),
                "value": value_of(step.id, values),
            })
        })
        .collect();
    json!({
        "root": plan.root.display().to_string(),
        "steps": steps,
        "result": if ready(plan) { "ready" } else { "partial" },
    })
}

/// Every required step is satisfied.
fn ready(plan: &SetupPlan) -> bool {
    plan.steps
        .iter()
        .filter(|step| step.required)
        .all(|step| step.status == StepStatus::Satisfied)
}

/// One pinned text line.
fn check_line(step: &SetupStep, values: &BTreeMap<StepId, String>) -> String {
    let mut line = format!(
        "{} {} required={} source={} value={}",
        id_name(step.id),
        status_name(&step.status),
        step.required,
        source_name(step.source),
        value_of(step.id, values),
    );
    match &step.status {
        StepStatus::Invalid(reason) => {
            line.push_str(&format!(" reason={reason}"));
        }
        StepStatus::Unverified => line.push_str(" reason=unverified"),
        StepStatus::Satisfied | StepStatus::Missing | StepStatus::Skipped => {}
    }
    line
}

fn value_of(id: StepId, values: &BTreeMap<StepId, String>) -> String {
    values.get(&id).cloned().unwrap_or_else(|| "-".to_owned())
}

fn id_name(id: StepId) -> &'static str {
    match id {
        StepId::Root => "root",
        StepId::Daemon => "daemon",
        StepId::Provider => "provider",
        StepId::Model => "model",
        StepId::Secret => "secret",
        StepId::Workspace => "workspace",
        StepId::Agent => "agent",
        StepId::Bindings => "bindings",
        StepId::Verify => "verify",
    }
}

fn status_name(status: &StepStatus) -> &'static str {
    match status {
        StepStatus::Satisfied => "satisfied",
        StepStatus::Missing => "missing",
        StepStatus::Invalid(_) => "invalid",
        StepStatus::Skipped => "skipped",
        StepStatus::Unverified => "unverified",
    }
}

fn source_name(source: ValueSource) -> &'static str {
    match source {
        ValueSource::Flag => "flag",
        ValueSource::Existing => "existing",
        ValueSource::Default => "default",
        ValueSource::Prompt => "prompt",
        ValueSource::Env => "env",
        ValueSource::Keychain => "keychain",
        ValueSource::File => "file",
    }
}
