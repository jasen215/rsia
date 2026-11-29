//! `rsia goal show|clear` (spec 144 §3.8).
//!
//! `show` reads one goal snapshot with `session.goal.get` and prints a short
//! summary; `null` prints `no goal`. `clear` sends one `session.goal.clear`
//! command and prints the acknowledgement. Neither verb reads before writing,
//! and neither retries: the clear command is idempotent on the daemon.

use rsia_protocol::{Ack, Goal, SessionIdParams};
use serde::Serialize;
use serde_json::Value;

use crate::cli::{GoalCommand, OutputMode};

use super::client::request as call;
use super::{CliError, failure_envelope, print_lines, success_envelope, write_json};

/// The longest objective excerpt a human `show` prints.
const OBJECTIVE_LIMIT: usize = 80;

/// `rsia goal ...`: run one goal request and return the exit code.
pub async fn run(command: GoalCommand) -> u8 {
    let json = command.connection().output.mode == OutputMode::Json;
    match execute(&command).await {
        Ok(rendered) => {
            if json {
                write_json(&success_envelope(rendered.data));
            } else {
                print_lines(&rendered.lines);
            }
            0
        }
        Err(error) => {
            if json {
                write_json(&failure_envelope(&error));
            }
            eprintln!("{error}");
            error.exit_code()
        }
    }
}

/// What the command prints: human rows and the same data for `--json`.
struct Rendered {
    lines: Vec<String>,
    data: Value,
}

async fn execute(command: &GoalCommand) -> Result<Rendered, CliError> {
    let connection = command.connection();
    match command {
        GoalCommand::Show { session, .. } => {
            let params = SessionIdParams {
                session_id: *session,
            };
            let goal: Option<Goal> =
                call(connection, "session.goal.get", to_value(&params)?).await?;
            match &goal {
                Some(goal) => Ok(Rendered {
                    lines: goal_lines(goal),
                    data: to_value(goal)?,
                }),
                None => Ok(Rendered {
                    lines: vec!["no goal".to_string()],
                    data: Value::Null,
                }),
            }
        }
        GoalCommand::Clear { session, .. } => {
            let params = SessionIdParams {
                session_id: *session,
            };
            let ack: Ack = call(connection, "session.goal.clear", to_value(&params)?).await?;
            Ok(Rendered {
                lines: vec!["goal cleared".to_string()],
                data: to_value(&ack)?,
            })
        }
    }
}

/// The human rows `show` prints for one goal.
fn goal_lines(goal: &Goal) -> Vec<String> {
    let objective = goal.objective.lines().next().unwrap_or_default();
    let objective: String = objective.chars().take(OBJECTIVE_LIMIT).collect();
    let budget = goal
        .token_budget
        .map_or_else(|| "none".to_string(), |budget| budget.to_string());
    let mut lines = vec![
        format!("status {}", goal.status.as_str()),
        format!("objective {objective}"),
        format!("rounds {}/{}", goal.rounds_started, goal.max_rounds),
        format!("tokens {}/{}", goal.tokens_used, budget),
    ];
    if let Some(reason) = &goal.blocked_reason {
        lines.push(format!("blocked {}", one_line(reason)));
    }
    if let Some(evidence) = &goal.completion_evidence {
        lines.push(format!("evidence {}", one_line(evidence)));
    }
    lines
}

/// Escape the line breaks that would split a `field value` line.
fn one_line(text: &str) -> String {
    text.replace('\r', "\\r").replace('\n', "\\n")
}

fn to_value<T: Serialize>(value: &T) -> Result<Value, CliError> {
    serde_json::to_value(value).map_err(|error| CliError::Io(error.to_string()))
}
