//! `rsia cron`: list, create, inspect, and drive scheduled reminders
//! (spec 130 §2, §3.1).
//!
//! Queries (`list`, `show`, `runs`, `status`) decode one page or view and print
//! documented lines. Commands (`add`, `edit`, `pause`, `resume`, `remove`,
//! `run`) send one request, except two cases the protocol forces: `add
//! --paused` creates and then updates `status`, and `pause`/`resume` read the
//! current revision before a compare-and-swap `cron.update`. Neither retries a
//! version conflict: the CLI is not an orchestrator.
//!
//! `show` prints the prompt; `list` and `runs` never echo it.

use crate::cli::cron::rfc3339;
use rsia_protocol::{
    Ack, CronCreateParams, CronDeleteParams, CronDelivery, CronDeliveryState, CronExecution,
    CronGetParams, CronJobId, CronJobStatus, CronListParams, CronPayload, CronRule, CronRunMode,
    CronRunParams, CronRunView, CronRunsParams, CronStatusView, CronSummary, CronUpdateParams,
    CronUpdateResult, CronView, Cursor, Page, Timestamp,
};
use serde::Serialize;
use serde_json::{Value, json};

use crate::cli::{CronAddOptions, CronCommand, CronEditOptions, GlobalArgs, OutputMode};

use super::client::request as call;
use super::{CliError, failure_envelope, print_lines, success_envelope, write_json};

/// `rsia cron ...`: run one cron request and return the exit code.
pub async fn run(command: CronCommand, connection: GlobalArgs) -> u8 {
    let json = connection.output.mode == OutputMode::Json;
    match execute(&command, &connection).await {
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

async fn execute(command: &CronCommand, connection: &GlobalArgs) -> Result<Rendered, CliError> {
    match command {
        CronCommand::List {
            status,
            payload_kind,
            session_id,
            limit,
            cursor,
        } => {
            let params = CronListParams {
                status: *status,
                payload_kind: *payload_kind,
                session_id: *session_id,
                cursor: cursor.clone().map(Cursor::new),
                limit: Some(*limit),
            };
            let page: Page<CronSummary> = call(connection, "cron.list", to_value(&params)?).await?;
            let mut lines: Vec<String> = page.items.iter().map(summary_line).collect();
            if page.has_more
                && let Some(cursor) = &page.next_cursor
            {
                lines.push(format!("more {cursor}"));
            }
            Ok(Rendered {
                lines,
                data: to_value(&page)?,
            })
        }
        CronCommand::Add(options) => add(connection, options).await,
        CronCommand::Show { id } => {
            let view: CronView = call(
                connection,
                "cron.get",
                to_value(&CronGetParams { id: *id })?,
            )
            .await?;
            Ok(Rendered {
                lines: view_lines(&view),
                data: to_value(&view)?,
            })
        }
        CronCommand::Edit(options) => edit(connection, options).await,
        CronCommand::Pause { id } => set_status(connection, *id, CronJobStatus::Paused).await,
        CronCommand::Resume { id } => set_status(connection, *id, CronJobStatus::Active).await,
        CronCommand::Remove { id } => {
            let ack: Ack = call(
                connection,
                "cron.delete",
                to_value(&CronDeleteParams { id: *id })?,
            )
            .await?;
            Ok(Rendered {
                lines: vec![format!("deleted {id}")],
                data: to_value(&ack)?,
            })
        }
        CronCommand::Run { id } => {
            let params = CronRunParams {
                id: *id,
                mode: CronRunMode::Force,
            };
            let run: CronRunView = call(connection, "cron.run", to_value(&params)?).await?;
            Ok(Rendered {
                lines: vec![
                    format!("id {}", run.id),
                    format!("scheduled_at {}", instant(run.scheduled_at)),
                    format!("execution {}", execution(run.execution)),
                    format!("delivery {}", delivery_state(run.delivery)),
                ],
                data: to_value(&run)?,
            })
        }
        CronCommand::Runs { id, limit, cursor } => {
            let params = CronRunsParams {
                id: *id,
                cursor: cursor.clone().map(Cursor::new),
                limit: *limit,
            };
            let page: Page<CronRunView> = call(connection, "cron.runs", to_value(&params)?).await?;
            let mut lines: Vec<String> = page.items.iter().map(run_line).collect();
            if page.has_more
                && let Some(cursor) = &page.next_cursor
            {
                lines.push(format!("more {cursor}"));
            }
            Ok(Rendered {
                lines,
                data: to_value(&page)?,
            })
        }
        CronCommand::Status => {
            let view: CronStatusView = call(connection, "cron.status", json!({})).await?;
            let tick = view
                .last_tick_at
                .map_or_else(|| "never".to_owned(), instant);
            let lines = vec![
                format!(
                    "enabled={} ticker={} due={} running={} paused={} \
                     ok/error/skipped(24h)={}/{}/{} delivered/failed(24h)={}/{} bad_rows={}",
                    view.enabled,
                    if view.ticker_alive { "alive" } else { "stale" },
                    view.due,
                    view.running,
                    view.paused,
                    view.ok_24h,
                    view.error_24h,
                    view.skipped_24h,
                    view.delivered_24h,
                    view.delivery_failed_24h,
                    view.bad_rows.len(),
                ),
                format!("last_tick {tick}"),
            ];
            Ok(Rendered {
                lines,
                data: to_value(&view)?,
            })
        }
    }
}

/// `cron add`: one create, plus a status update when `--paused` was given.
async fn add(connection: &GlobalArgs, options: &CronAddOptions) -> Result<Rendered, CliError> {
    let params = CronCreateParams {
        title: options.title.clone(),
        payload: options.payload.clone(),
        rule: options.rule.clone(),
        delivery: Some(options.delivery.clone()),
        session_id: Some(options.session_id),
    };
    let view: CronView = call(connection, "cron.create", to_value(&params)?).await?;
    let mut lines = vec![
        format!("id {}", view.id),
        format!("revision {}", view.revision),
    ];
    let mut data = to_value(&view)?;
    if options.paused {
        let update = CronUpdateParams {
            id: view.id,
            expected_revision: view.revision,
            title: None,
            payload: None,
            rule: None,
            delivery: None,
            status: Some(CronJobStatus::Paused),
        };
        // The job exists even when the second request fails, so the failure
        // names the created job instead of hiding it behind a bare error.
        let updated: CronUpdateResult =
            call(connection, "cron.update", to_value(&update)?)
                .await
                .map_err(|error| pause_failure(error, view.id, view.revision))?;
        lines[1] = format!("revision {}", updated.cron.revision);
        data = to_value(&updated.cron)?;
    }
    Ok(Rendered { lines, data })
}

/// Prefix a failed pause with the job that now exists, keeping a server code.
///
/// The job was created, so the error must name it. A [`CliError::Server`]
/// keeps its code and exit status; every other variant becomes an I/O error
/// with the same prefix.
fn pause_failure(error: CliError, id: CronJobId, revision: u32) -> CliError {
    let prefix = format!("created job {id} revision {revision}, but pausing it failed: ");
    match error {
        CliError::Server { mut data } => {
            data.message = format!("{prefix}{}", data.message);
            CliError::Server { data }
        }
        other => CliError::Io(format!("{prefix}{other}")),
    }
}

/// `cron edit`: one compare-and-swap update over the given fields.
async fn edit(connection: &GlobalArgs, options: &CronEditOptions) -> Result<Rendered, CliError> {
    let params = CronUpdateParams {
        id: options.id,
        expected_revision: options.revision,
        title: options.title.clone(),
        payload: options.payload.clone(),
        rule: options.rule.clone(),
        delivery: None,
        status: None,
    };
    let result: CronUpdateResult = call(connection, "cron.update", to_value(&params)?).await?;
    Ok(Rendered {
        lines: vec![
            format!("updated {}", result.updated),
            format!("revision {}", result.cron.revision),
        ],
        data: to_value(&result)?,
    })
}

/// `cron pause` / `cron resume`: read the revision, then swap the status.
///
/// A `version_conflict` is reported as-is, without a retry.
async fn set_status(
    connection: &GlobalArgs,
    id: CronJobId,
    status: CronJobStatus,
) -> Result<Rendered, CliError> {
    let current: CronView = call(connection, "cron.get", to_value(&CronGetParams { id })?).await?;
    let params = CronUpdateParams {
        id,
        expected_revision: current.revision,
        title: None,
        payload: None,
        rule: None,
        delivery: None,
        status: Some(status),
    };
    let result: CronUpdateResult = call(connection, "cron.update", to_value(&params)?).await?;
    Ok(Rendered {
        lines: vec![
            format!("id {}", result.cron.id),
            format!("revision {}", result.cron.revision),
        ],
        data: to_value(&result)?,
    })
}

/// One `cron list` row: the id, status, next instant, and title. No prompt.
fn summary_line(summary: &CronSummary) -> String {
    format!(
        "{}  {}  {}  {}  {}",
        summary.id,
        summary.payload_kind,
        summary.status,
        instant(summary.next_run_at),
        one_line(&summary.title)
    )
}

/// The full `cron show` view, including the payload.
fn view_lines(view: &CronView) -> Vec<String> {
    let mut lines = vec![
        format!("id {}", view.id),
        format!("title {}", one_line(&view.title)),
        format!("status {}", view.status),
        format!("rule {}", rule(&view.rule)),
        format!("delivery {}", delivery(&view.delivery)),
        format!("session {}", view.session_id),
        format!("next_run_at {}", instant(view.next_run_at)),
        format!("last_run_at {}", optional_instant(view.last_run_at)),
        format!("last_error {}", optional_line(view.last_error.as_deref())),
        format!("consecutive_failures {}", view.consecutive_failures),
        format!("revision {}", view.revision),
        format!("created_at {}", instant(view.created_at)),
        format!("updated_at {}", instant(view.updated_at)),
    ];
    match &view.payload {
        CronPayload::Agent { prompt } => {
            lines.push(format!("prompt {}", one_line(prompt)));
        }
        CronPayload::Shell {
            command,
            output_format,
            timeout_seconds,
        } => {
            lines.push(format!("command {}", one_line(command)));
            lines.push(format!(
                "output_format {}",
                output_format.unwrap_or_default()
            ));
            lines.push(format!(
                "timeout_seconds {}",
                timeout_seconds.unwrap_or(300)
            ));
        }
    }
    lines
}

/// One `cron runs` row: when it was due, how it ended, and the error.
fn run_line(run: &CronRunView) -> String {
    format!(
        "{}  {}  {}  {}",
        instant(run.scheduled_at),
        execution(run.execution),
        delivery_state(run.delivery),
        optional_line(run.error.as_deref())
    )
}

/// The text of a rule in its kernel shape.
fn rule(rule: &CronRule) -> String {
    match rule {
        CronRule::At { at } => format!("at {at}"),
        CronRule::Every { every_seconds } => format!("every {every_seconds}s"),
        CronRule::Cron {
            expression,
            time_zone,
        } => format!("cron {expression} ({time_zone})"),
    }
}

/// The text of a delivery, without the prompt.
fn delivery(delivery: &CronDelivery) -> String {
    match delivery {
        CronDelivery::Session => "session".to_owned(),
        CronDelivery::Isolated { parent_session_id } => {
            format!("isolated {parent_session_id}")
        }
        CronDelivery::Channel {
            channel,
            bot_id,
            chat_id,
        } => match bot_id {
            Some(bot_id) => format!("channel {channel} bot {bot_id} chat {chat_id}"),
            None => format!("channel {channel} chat {chat_id}"),
        },
        CronDelivery::None => "none".to_owned(),
    }
}

/// An RFC 3339 instant, or the raw millisecond value when it is unrepresentable.
fn instant(at: Timestamp) -> String {
    rfc3339(at.as_millis()).unwrap_or_else(|| at.as_millis().to_string())
}

/// An RFC 3339 instant, or `-` when absent.
fn optional_instant(at: Option<Timestamp>) -> String {
    at.map_or_else(|| "-".to_owned(), instant)
}

/// A one-line value, or `-` when absent.
fn optional_line(text: Option<&str>) -> String {
    text.map_or_else(|| "-".to_owned(), one_line)
}

/// Escape the line breaks that would split a `field value` line.
fn one_line(text: &str) -> String {
    text.replace('\r', "\\r").replace('\n', "\\n")
}

/// A run execution state, or `-` while the run is unfinished.
fn execution(state: Option<CronExecution>) -> String {
    state.map_or_else(|| "-".to_owned(), |state| state.as_str().to_owned())
}

/// A run delivery state, or `-` while the run is unfinished.
fn delivery_state(state: Option<CronDeliveryState>) -> String {
    state.map_or_else(|| "-".to_owned(), |state| state.as_str().to_owned())
}

fn to_value<T: Serialize>(value: &T) -> Result<Value, CliError> {
    serde_json::to_value(value).map_err(|error| CliError::Io(error.to_string()))
}
