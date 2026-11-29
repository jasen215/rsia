//! The delegated-task envelope: the arguments `task.delegate` accepts and the
//! prompt fragment the child session sees (spec 87.2 §3.2).

use std::path::Path;

use rsia_protocol::PresetId;
use serde::{Deserialize, Serialize};

use super::result::DelegationError;

/// The token and wall-clock usage a child reports in its result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TaskBudget {
    pub tokens: u64,
    pub wall_time_ms: u64,
}

/// One unit of context handed to the child.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TaskInput {
    /// A workspace-relative path the child may read.
    Path {
        #[serde(rename = "ref")]
        reference: String,
    },
    /// Inline text.
    Text { text: String },
}

/// The raw `task.delegate` tool arguments.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct TaskDelegateArgs {
    pub objective: String,
    #[serde(default)]
    pub inputs: Vec<TaskInput>,
    #[serde(default)]
    pub constraints: Vec<String>,
    pub acceptance: Vec<String>,
    #[serde(default)]
    pub preset_id: Option<PresetId>,
}

/// A validated task envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskEnvelope {
    pub objective: String,
    pub inputs: Vec<TaskInput>,
    pub constraints: Vec<String>,
    pub acceptance: Vec<String>,
    pub remaining_depth: u8,
}

impl TaskEnvelope {
    /// Validate and normalize raw delegation arguments.
    ///
    /// # Errors
    ///
    /// Returns `DelegationErrorCode::Validation` when the objective or
    /// acceptance list is empty, a path is empty or absolute, or a text input
    /// is empty.
    pub fn from_args(args: TaskDelegateArgs) -> Result<Self, DelegationError> {
        let objective = args.objective.trim().to_owned();
        if objective.is_empty() {
            return Err(DelegationError::validation(
                "the task objective must not be empty",
            ));
        }

        let mut inputs = Vec::with_capacity(args.inputs.len());
        for input in args.inputs {
            match input {
                TaskInput::Path { reference } => {
                    let reference = reference.trim().to_owned();
                    if reference.is_empty() {
                        return Err(DelegationError::validation(
                            "a path input must not be empty",
                        ));
                    }
                    if Path::new(&reference).is_absolute() {
                        return Err(DelegationError::validation(
                            "a path input must be workspace-relative",
                        ));
                    }
                    inputs.push(TaskInput::Path { reference });
                }
                TaskInput::Text { text } => {
                    let text = text.trim().to_owned();
                    if text.is_empty() {
                        return Err(DelegationError::validation(
                            "a text input must not be empty",
                        ));
                    }
                    inputs.push(TaskInput::Text { text });
                }
            }
        }

        let constraints: Vec<String> = args
            .constraints
            .into_iter()
            .map(|constraint| constraint.trim().to_owned())
            .filter(|constraint| !constraint.is_empty())
            .collect();

        let acceptance: Vec<String> = args
            .acceptance
            .into_iter()
            .map(|criterion| criterion.trim().to_owned())
            .filter(|criterion| !criterion.is_empty())
            .collect();
        if acceptance.is_empty() {
            return Err(DelegationError::validation(
                "the task must list at least one acceptance criterion",
            ));
        }

        Ok(Self {
            objective,
            inputs,
            constraints,
            acceptance,
            remaining_depth: 0,
        })
    }

    /// Render the child-facing prompt fragment.
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = String::from("# Delegated task\n\n## Objective\n");
        out.push_str(&self.objective);
        out.push('\n');

        if !self.inputs.is_empty() {
            out.push_str("\n## Inputs\n");
            for input in &self.inputs {
                out.push_str("- ");
                match input {
                    TaskInput::Path { reference } => out.push_str(reference),
                    TaskInput::Text { text } => out.push_str(text),
                }
                out.push('\n');
            }
        }

        if !self.constraints.is_empty() {
            out.push_str("\n## Constraints\n");
            for constraint in &self.constraints {
                out.push_str("- ");
                out.push_str(constraint);
                out.push('\n');
            }
        }

        out.push_str("\n## Acceptance criteria\n");
        for criterion in &self.acceptance {
            out.push_str("- ");
            out.push_str(criterion);
            out.push('\n');
        }

        out.push_str("\n## Delegation\n- Allowed: no\n- Remaining depth: ");
        out.push_str(&self.remaining_depth.to_string());
        out.push('\n');

        out.push_str("\n## Return\n- Call task.complete with a ResultEnvelope.");
        out
    }
}
