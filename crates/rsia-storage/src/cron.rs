//! The cron repository: the `cron_jobs` and `cron_runs` tables of migration
//! 0011 (spec 130 §3.2).
//!
//! This module is the only place that knows the column layout, the stable enum
//! spellings, and the claim/finish transition rules. Every identifier is
//! `TEXT`, every timestamp is Unix milliseconds, and `rule_json` stores the
//! validated rule verbatim. A stored `rule_json` that no longer parses is not
//! an error here: the row maps to `rule: None` so the scheduler can quarantine
//! it instead of failing the whole query.
//!
//! Two invariants live in SQL rather than in the caller:
//! `UNIQUE(job_id, scheduled_at)` is the single authority that one occurrence
//! fires at most once, and every claim transition runs under `BEGIN
//! IMMEDIATE` so two ticks cannot both win.

use rusqlite::types::Value;
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params, params_from_iter};

use rsia_core::StorageError;
use rsia_protocol::{
    AgentId, BotId, ChannelId, CronDelivery, CronDeliveryState, CronExecution, CronJobId,
    CronJobStatus, CronPayload, CronPayloadKind, CronRule, CronShellOutputFormat, MessageId,
    SessionId, Timestamp, TurnId, WorkspaceId,
};

use crate::SqliteIndex;
use crate::index::db_error;

/// The window `cron_status_counts` reports over: the last twenty-four hours.
const STATUS_WINDOW_MS: i64 = 24 * 60 * 60 * 1000;

/// One row of the `cron_jobs` table.
///
/// `rule` is `rule_json` decoded at read time. A row whose `rule_json` no
/// longer parses maps to `rule: None` and keeps `rule_json`/`tz` so the
/// scheduler and status surfaces can report it as a bad row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronJobRow {
    /// The job's ULID.
    pub id: CronJobId,
    /// The creating principal.
    pub owner: String,
    /// The Agent inherited from the creating Session.
    pub agent_id: AgentId,
    /// The workspace in effect at creation.
    pub workspace_id: Option<WorkspaceId>,
    /// Trimmed title, 1..=120 characters.
    pub title: String,
    /// The reminder text delivered as a user message; empty for a shell job.
    pub prompt: String,
    /// The stored payload kind, or `None` when the column is unreadable.
    pub payload_kind: Option<CronPayloadKind>,
    /// The decoded payload, or `None` when the columns disagree.
    pub payload: Option<CronPayload>,
    /// The shell command, only for a shell payload.
    pub shell_command: Option<String>,
    /// The shell output format the row stores.
    pub shell_output_format: CronShellOutputFormat,
    /// The shell timeout in seconds.
    pub shell_timeout_seconds: u32,
    /// The validated rule, serialized verbatim.
    pub rule_json: String,
    /// The decoded rule, or `None` when `rule_json` does not parse.
    pub rule: Option<CronRule>,
    /// The IANA zone, only for `cron` rules.
    pub tz: Option<String>,
    /// The next UTC occurrence, epoch milliseconds.
    pub next_run_at: Timestamp,
    /// `active`, `paused`, `completed`, or `cancelled`.
    pub status: CronJobStatus,
    /// Where a fire is delivered.
    pub delivery: CronDelivery,
    /// The Session that created the job.
    pub session_id: SessionId,
    /// When the job was created.
    pub created_at: Timestamp,
    /// When the job was last written.
    pub updated_at: Timestamp,
    /// The management-write revision, used as the CAS token.
    pub revision: u32,
    /// The current failure streak.
    pub consecutive_failures: u32,
    /// How many non-skipped runs have completed.
    pub run_count: u32,
    /// The last non-skipped occurrence.
    pub last_run_at: Option<Timestamp>,
    /// The last failure detail, cleared by a successful run.
    pub last_error: Option<String>,
    /// The in-flight claim marker; `None` when the job is free.
    pub claimed_at: Option<Timestamp>,
}

/// One row of the `cron_runs` table: a single occurrence's ledger entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronRunRow {
    /// The autoincrementing run id.
    pub id: i64,
    /// The job this occurrence belongs to.
    pub job_id: CronJobId,
    /// The occurrence's UTC instant.
    pub scheduled_at: Timestamp,
    /// When the occurrence was claimed.
    pub claimed_at: Timestamp,
    /// When the run settled, or `None` while in flight.
    pub finished_at: Option<Timestamp>,
    /// The execution-axis outcome.
    pub execution: Option<CronExecution>,
    /// The delivery-axis outcome.
    pub delivery: Option<CronDeliveryState>,
    /// The turn started for this run.
    pub turn_id: Option<TurnId>,
    /// The message the delivery produced.
    pub message_id: Option<MessageId>,
    /// The failure detail, if any.
    pub error: Option<String>,
    /// A bounded excerpt of the output.
    pub output_excerpt: Option<String>,
}

/// The optional filters of `cron_jobs`.
#[derive(Debug, Clone, Copy, Default)]
pub struct CronJobFilter<'a> {
    /// Only jobs created by this principal.
    pub owner: Option<&'a str>,
    /// Only jobs created by this Session.
    pub session_id: Option<SessionId>,
    /// Only jobs in this status.
    pub status: Option<CronJobStatus>,
    /// Only jobs of this payload kind.
    pub payload_kind: Option<CronPayloadKind>,
}

/// What a successful claim does to the job's schedule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CronAdvance {
    /// A periodic job moves to its next occurrence.
    Next(Timestamp),
    /// A one-shot job is finished by this fire.
    Complete,
}

/// The outcome of a claim attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CronClaim {
    /// This caller owns the occurrence; the run row is new.
    Claimed(CronRunRow),
    /// The occurrence already has a run row or the job is currently claimed.
    AlreadyClaimed,
    /// The job is not active, not due at `scheduled_at`, or otherwise skipped.
    NotDue,
    /// No job has this id.
    NotFound,
}

/// The outcome of a CAS write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CronUpdate {
    /// The row was written; this is the new row.
    Updated(CronJobRow),
    /// The row was already current. Only the service produces this variant;
    /// the repository itself always writes or conflicts.
    Unchanged(CronJobRow),
    /// The revision moved, the job is claimed, or the row is gone.
    Conflict,
}

/// How a managed write treats the job's next occurrence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CronScheduleUpdate {
    /// Leave `next_run_at` as the current row holds it, so a settlement that
    /// landed after the caller's read is not undone.
    Keep,
    /// Replace `next_run_at` with this recomputed occurrence.
    Set(Timestamp),
}

/// The settlement of one run, plus the job fields it overwrites.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronFinish {
    /// The execution-axis outcome.
    pub execution: Option<CronExecution>,
    /// The delivery-axis outcome.
    pub delivery: Option<CronDeliveryState>,
    /// The turn started for this run.
    pub turn_id: Option<TurnId>,
    /// The message the delivery produced.
    pub message_id: Option<MessageId>,
    /// The failure detail.
    pub error: Option<String>,
    /// A bounded excerpt of the output.
    pub output_excerpt: Option<String>,
    /// The job's next occurrence, when the settlement recomputes it.
    pub next_run_at: Option<Timestamp>,
    /// The job's new status, when the settlement changes it.
    pub status: Option<CronJobStatus>,
    /// Whether this settlement counts as a failure.
    pub failure: bool,
    /// The settlement instant.
    pub now: Timestamp,
}

/// The execution and delivery counters `cron.status` reports over 24 hours.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CronStatusCounts {
    /// Runs that finished `ok`.
    pub ok: u32,
    /// Runs that finished `error`.
    pub error: u32,
    /// Runs that finished `skipped`.
    pub skipped: u32,
    /// Runs whose delivery finished `delivered`.
    pub delivered: u32,
    /// Runs whose delivery finished `failed`.
    pub delivery_failed: u32,
}

const JOB_COLUMNS: &str = "id, owner, agent_id, workspace_id, title, prompt, rule_kind, \
     rule_json, tz, next_run_at, status, delivery_kind, session_id, channel, bot_id, chat_id, \
     created_at, updated_at, revision, consecutive_failures, run_count, last_run_at, last_error, \
     claimed_at, payload_kind, shell_command, shell_output_format, shell_timeout_seconds";

const RUN_COLUMNS: &str = "id, job_id, scheduled_at, claimed_at, finished_at, execution, \
     delivery, turn_id, message_id, error, output_excerpt";

/// The raw `cron_jobs` tuple, before identifier and vocabulary decoding.
struct RawJob {
    id: String,
    owner: String,
    agent_id: String,
    workspace_id: Option<String>,
    title: String,
    prompt: String,
    _rule_kind: String,
    rule_json: String,
    tz: Option<String>,
    next_run_at: i64,
    status: String,
    delivery_kind: String,
    session_id: Option<String>,
    channel: Option<String>,
    bot_id: Option<String>,
    chat_id: Option<String>,
    created_at: i64,
    updated_at: i64,
    revision: i64,
    consecutive_failures: i64,
    run_count: i64,
    last_run_at: Option<i64>,
    last_error: Option<String>,
    claimed_at: Option<i64>,
    payload_kind: Option<String>,
    shell_command: Option<String>,
    shell_output_format: String,
    shell_timeout_seconds: i64,
}

/// The raw `cron_runs` tuple, before identifier and vocabulary decoding.
struct RawRun {
    id: i64,
    job_id: String,
    scheduled_at: i64,
    claimed_at: i64,
    finished_at: Option<i64>,
    execution: Option<String>,
    delivery: Option<String>,
    turn_id: Option<String>,
    message_id: Option<String>,
    error: Option<String>,
    output_excerpt: Option<String>,
}

fn raw_job(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawJob> {
    Ok(RawJob {
        id: row.get(0)?,
        owner: row.get(1)?,
        agent_id: row.get(2)?,
        workspace_id: row.get(3)?,
        title: row.get(4)?,
        prompt: row.get(5)?,
        _rule_kind: row.get(6)?,
        rule_json: row.get(7)?,
        tz: row.get(8)?,
        next_run_at: row.get(9)?,
        status: row.get(10)?,
        delivery_kind: row.get(11)?,
        session_id: row.get(12)?,
        channel: row.get(13)?,
        bot_id: row.get(14)?,
        chat_id: row.get(15)?,
        created_at: row.get(16)?,
        updated_at: row.get(17)?,
        revision: row.get(18)?,
        consecutive_failures: row.get(19)?,
        run_count: row.get(20)?,
        last_run_at: row.get(21)?,
        last_error: row.get(22)?,
        claimed_at: row.get(23)?,
        payload_kind: row.get(24)?,
        shell_command: row.get(25)?,
        shell_output_format: row.get(26)?,
        shell_timeout_seconds: row.get(27)?,
    })
}

fn raw_run(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawRun> {
    Ok(RawRun {
        id: row.get(0)?,
        job_id: row.get(1)?,
        scheduled_at: row.get(2)?,
        claimed_at: row.get(3)?,
        finished_at: row.get(4)?,
        execution: row.get(5)?,
        delivery: row.get(6)?,
        turn_id: row.get(7)?,
        message_id: row.get(8)?,
        error: row.get(9)?,
        output_excerpt: row.get(10)?,
    })
}

fn decode_job(raw: RawJob) -> Result<CronJobRow, StorageError> {
    let id = CronJobId::parse(&raw.id).map_err(|error| id_error("cron_jobs.id", error))?;
    let agent_id =
        AgentId::parse(&raw.agent_id).map_err(|error| id_error("cron_jobs.agent_id", error))?;
    let workspace_id = raw
        .workspace_id
        .as_deref()
        .map(|text| {
            WorkspaceId::parse(text).map_err(|error| id_error("cron_jobs.workspace_id", error))
        })
        .transpose()?;
    let session_id = raw
        .session_id
        .as_deref()
        .ok_or_else(|| StorageError::Database {
            detail: format!("cron_jobs.session_id is NULL for {id}"),
        })?;
    let session_id =
        SessionId::parse(session_id).map_err(|error| id_error("cron_jobs.session_id", error))?;
    let status = CronJobStatus::parse(&raw.status)
        .ok_or_else(|| unknown_enum("cron_jobs.status", &raw.status))?;
    // A stored rule that no longer parses is a bad row, not a query failure:
    // the caller quarantines it using `rule_json` and `tz`.
    let rule: Option<CronRule> = serde_json::from_str(&raw.rule_json).ok();
    let payload_kind = raw.payload_kind.as_deref().and_then(CronPayloadKind::parse);
    let format = CronShellOutputFormat::parse(&raw.shell_output_format);
    let timeout = int_to_u32("cron_jobs.shell_timeout_seconds", raw.shell_timeout_seconds)?;
    let payload = format.and_then(|format| {
        payload_from_columns(
            payload_kind,
            &raw.prompt,
            raw.shell_command.as_deref(),
            format,
            timeout,
        )
    });
    Ok(CronJobRow {
        id,
        owner: raw.owner,
        agent_id,
        workspace_id,
        title: raw.title,
        prompt: raw.prompt,
        payload_kind,
        payload,
        shell_command: raw.shell_command,
        shell_output_format: format.unwrap_or_default(),
        shell_timeout_seconds: timeout,
        rule_json: raw.rule_json,
        rule,
        tz: raw.tz,
        next_run_at: Timestamp::from_millis(raw.next_run_at),
        status,
        delivery: decode_delivery(
            &raw.delivery_kind,
            &raw.session_id,
            &raw.channel,
            &raw.bot_id,
            &raw.chat_id,
        )?,
        session_id,
        created_at: Timestamp::from_millis(raw.created_at),
        updated_at: Timestamp::from_millis(raw.updated_at),
        revision: int_to_u32("cron_jobs.revision", raw.revision)?,
        consecutive_failures: int_to_u32(
            "cron_jobs.consecutive_failures",
            raw.consecutive_failures,
        )?,
        run_count: int_to_u32("cron_jobs.run_count", raw.run_count)?,
        last_run_at: raw.last_run_at.map(Timestamp::from_millis),
        last_error: raw.last_error,
        claimed_at: raw.claimed_at.map(Timestamp::from_millis),
    })
}

fn decode_run(raw: RawRun) -> Result<CronRunRow, StorageError> {
    let job_id =
        CronJobId::parse(&raw.job_id).map_err(|error| id_error("cron_runs.job_id", error))?;
    let execution = raw
        .execution
        .as_deref()
        .map(|text| {
            CronExecution::parse(text).ok_or_else(|| unknown_enum("cron_runs.execution", text))
        })
        .transpose()?;
    let delivery = raw
        .delivery
        .as_deref()
        .map(|text| {
            CronDeliveryState::parse(text).ok_or_else(|| unknown_enum("cron_runs.delivery", text))
        })
        .transpose()?;
    let turn_id = raw
        .turn_id
        .as_deref()
        .map(|text| TurnId::parse(text).map_err(|error| id_error("cron_runs.turn_id", error)))
        .transpose()?;
    let message_id = raw
        .message_id
        .as_deref()
        .map(|text| MessageId::parse(text).map_err(|error| id_error("cron_runs.message_id", error)))
        .transpose()?;
    Ok(CronRunRow {
        id: raw.id,
        job_id,
        scheduled_at: Timestamp::from_millis(raw.scheduled_at),
        claimed_at: Timestamp::from_millis(raw.claimed_at),
        finished_at: raw.finished_at.map(Timestamp::from_millis),
        execution,
        delivery,
        turn_id,
        message_id,
        error: raw.error,
        output_excerpt: raw.output_excerpt,
    })
}

/// Decode the payload columns into the closed payload union.
///
/// A row whose columns disagree is a bad row: `payload` is `None` while the
/// raw columns stay readable. The bounds mirror the service's validation.
fn payload_from_columns(
    kind: Option<CronPayloadKind>,
    prompt: &str,
    shell_command: Option<&str>,
    output_format: CronShellOutputFormat,
    timeout_seconds: u32,
) -> Option<CronPayload> {
    match kind? {
        CronPayloadKind::Agent => {
            let valid = shell_command.is_none() && (1..=8_192).contains(&prompt.len());
            valid.then(|| CronPayload::Agent {
                prompt: prompt.to_owned(),
            })
        }
        CronPayloadKind::Shell => {
            let command = shell_command?;
            let valid = (1..=8_192).contains(&command.len())
                && prompt.is_empty()
                && (30..=3_600).contains(&timeout_seconds);
            valid.then(|| CronPayload::Shell {
                command: command.to_owned(),
                output_format: Some(output_format),
                timeout_seconds: Some(timeout_seconds),
            })
        }
    }
}

/// The four `cron_jobs` payload columns for this row.
///
/// The decoded payload is authoritative when present; otherwise the explicit
/// fields are written, which is how a caller rewrites a row it read back with
/// `payload: None`.
fn payload_columns(
    job: &CronJobRow,
) -> Result<(&'static str, Option<&str>, &'static str, u32), StorageError> {
    let (kind, command, format, timeout) = match &job.payload {
        Some(CronPayload::Agent { .. }) => ("agent", None, CronShellOutputFormat::Wrapped, 300),
        Some(CronPayload::Shell {
            command,
            output_format,
            timeout_seconds,
        }) => (
            "shell",
            Some(command.as_str()),
            output_format.unwrap_or_default(),
            timeout_seconds.unwrap_or(300),
        ),
        None => {
            let kind = job.payload_kind.ok_or_else(|| StorageError::Database {
                detail: format!(
                    "cron job {}: neither payload nor payload_kind is set",
                    job.id
                ),
            })?;
            (
                kind.as_str(),
                job.shell_command.as_deref(),
                job.shell_output_format,
                job.shell_timeout_seconds,
            )
        }
    };
    Ok((kind, command, format.as_str(), timeout))
}

fn decode_delivery(
    kind: &str,
    session_id: &Option<String>,
    channel: &Option<String>,
    bot_id: &Option<String>,
    chat_id: &Option<String>,
) -> Result<CronDelivery, StorageError> {
    match kind {
        "session" => Ok(CronDelivery::Session),
        "isolated" => {
            let parent = session_id
                .as_deref()
                .ok_or_else(|| StorageError::Database {
                    detail: "cron_jobs.session_id is NULL for an isolated delivery".into(),
                })?;
            let parent_session_id = SessionId::parse(parent)
                .map_err(|error| id_error("cron_jobs.session_id", error))?;
            Ok(CronDelivery::Isolated { parent_session_id })
        }
        "channel" => {
            let channel = channel.as_deref().ok_or_else(|| StorageError::Database {
                detail: "cron_jobs.channel is NULL for a channel delivery".into(),
            })?;
            let chat_id = chat_id.clone().ok_or_else(|| StorageError::Database {
                detail: "cron_jobs.chat_id is NULL for a channel delivery".into(),
            })?;
            let bot_id = bot_id
                .as_deref()
                .map(|text| BotId::parse(text).map_err(|error| id_error("cron_jobs.bot_id", error)))
                .transpose()?;
            Ok(CronDelivery::Channel {
                channel: ChannelId::parse(channel)
                    .map_err(|error| id_error("cron_jobs.channel", error))?,
                bot_id,
                chat_id,
            })
        }
        "none" => Ok(CronDelivery::None),
        other => Err(unknown_enum("cron_jobs.delivery_kind", other)),
    }
}

/// The stored `delivery_kind`, `channel`, `bot_id`, and `chat_id` of one
/// delivery. `session` and `isolated` store no target columns; an isolated
/// delivery's parent is the job's creating session, which is the
/// `cron_jobs.session_id` column.
fn delivery_columns(
    delivery: &CronDelivery,
) -> (&'static str, Option<&str>, Option<&str>, Option<&str>) {
    match delivery {
        CronDelivery::Session => ("session", None, None, None),
        CronDelivery::Isolated { .. } => ("isolated", None, None, None),
        CronDelivery::Channel {
            channel,
            bot_id,
            chat_id,
        } => (
            "channel",
            Some(channel.as_str()),
            bot_id.as_ref().map(BotId::as_str),
            Some(chat_id.as_str()),
        ),
        CronDelivery::None => ("none", None, None, None),
    }
}

fn rule_kind(rule: &CronRule) -> &'static str {
    match rule {
        CronRule::At { .. } => "at",
        CronRule::Every { .. } => "every",
        CronRule::Cron { .. } => "cron",
    }
}

/// The `rule_kind` to store: from the decoded rule when present, otherwise
/// from the raw JSON's `kind` key.
fn stored_rule_kind(job: &CronJobRow) -> Result<&'static str, StorageError> {
    if let Some(rule) = &job.rule {
        return Ok(rule_kind(rule));
    }
    let value: serde_json::Value =
        serde_json::from_str(&job.rule_json).map_err(|error| StorageError::Database {
            detail: format!("cron_jobs.rule_json for {}: {error}", job.id),
        })?;
    match value.get("kind").and_then(serde_json::Value::as_str) {
        Some("at") => Ok("at"),
        Some("every") => Ok("every"),
        Some("cron") => Ok("cron"),
        other => Err(StorageError::Database {
            detail: format!("cron_jobs.rule_json kind {other:?} for {}", job.id),
        }),
    }
}

/// The zone to store: a `cron` rule's zone, otherwise `None`.
///
/// The rule is the authority so a `cron` -> `every` update clears the stale
/// zone. `job.tz` is only trusted when the rule could not be decoded (a
/// corrupt row being rewritten).
fn stored_tz(job: &CronJobRow) -> Option<String> {
    match &job.rule {
        Some(CronRule::Cron { time_zone, .. }) => Some(time_zone.clone()),
        Some(_) => None,
        None => job.tz.clone(),
    }
}

/// Reject an isolated delivery whose parent is not the creating Session.
///
/// The DDL has no separate parent column: the parent is stored in
/// `cron_jobs.session_id`, so a mismatch would read back changed. The service
/// already requires equality; the repository refuses it rather than silently
/// normalizing.
fn validate_delivery(job: &CronJobRow) -> Result<(), StorageError> {
    if let CronDelivery::Isolated { parent_session_id } = &job.delivery
        && *parent_session_id != job.session_id
    {
        return Err(StorageError::Database {
            detail: format!(
                "cron job {}: isolated delivery parent {} is not the creating session {}",
                job.id, parent_session_id, job.session_id
            ),
        });
    }
    Ok(())
}

fn id_error(field: &'static str, error: rsia_protocol::DomainError) -> StorageError {
    StorageError::Database {
        detail: format!("invalid {field}: {error}"),
    }
}

fn unknown_enum(field: &'static str, value: &str) -> StorageError {
    StorageError::Database {
        detail: format!("unknown {field} value {value:?}"),
    }
}

fn int_to_u32(field: &'static str, value: i64) -> Result<u32, StorageError> {
    u32::try_from(value).map_err(|_| StorageError::Database {
        detail: format!("out of range {field} value {value}"),
    })
}

fn count_to_u32(value: i64) -> Result<u32, StorageError> {
    int_to_u32("cron count", value)
}

fn is_unique_violation(error: &rusqlite::Error) -> bool {
    match error {
        rusqlite::Error::SqliteFailure(failure, _) => {
            failure.code == rusqlite::ErrorCode::ConstraintViolation
                && failure.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE
        }
        _ => false,
    }
}

const INSERT_JOB: &str = "INSERT INTO cron_jobs \
     (id, owner, agent_id, workspace_id, title, prompt, rule_kind, rule_json, tz, next_run_at, \
      status, delivery_kind, session_id, channel, bot_id, chat_id, created_at, updated_at, \
      revision, consecutive_failures, run_count, last_run_at, last_error, claimed_at, \
      payload_kind, shell_command, shell_output_format, shell_timeout_seconds) \
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, \
      ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28)";

const UPDATE_JOB: &str = "UPDATE cron_jobs SET \
     owner = ?2, agent_id = ?3, workspace_id = ?4, title = ?5, prompt = ?6, rule_kind = ?7, \
     rule_json = ?8, tz = ?9, next_run_at = ?10, status = ?11, delivery_kind = ?12, \
     session_id = ?13, channel = ?14, bot_id = ?15, chat_id = ?16, updated_at = ?17, \
     revision = ?18, consecutive_failures = ?19, run_count = ?20, last_run_at = ?21, \
     last_error = ?22, payload_kind = ?24, shell_command = ?25, shell_output_format = ?26, \
     shell_timeout_seconds = ?27 \
     WHERE id = ?1 AND revision = ?23 AND claimed_at IS NULL";

const UPDATE_MANAGED_JOB: &str = "UPDATE cron_jobs SET \
     title = ?2, prompt = ?3, rule_kind = ?4, rule_json = ?5, tz = ?6, next_run_at = ?7, \
     status = ?8, delivery_kind = ?9, session_id = ?10, channel = ?11, bot_id = ?12, \
     chat_id = ?13, updated_at = ?14, revision = ?15, consecutive_failures = ?16, \
     run_count = ?17, last_run_at = ?18, last_error = ?19, payload_kind = ?21, \
     shell_command = ?22, shell_output_format = ?23, shell_timeout_seconds = ?24 \
     WHERE id = ?1 AND revision = ?20 AND claimed_at IS NULL";

impl SqliteIndex {
    /// Insert one job. A duplicate id is a database error.
    pub fn cron_insert_job(&self, job: &CronJobRow) -> Result<(), StorageError> {
        validate_delivery(job)?;
        let (payload_kind, shell_command, shell_output_format, shell_timeout_seconds) =
            payload_columns(job)?;
        let conn = self.lock();
        let (kind, channel, bot_id, chat_id) = delivery_columns(&job.delivery);
        conn.execute(
            INSERT_JOB,
            params![
                job.id.to_string(),
                job.owner,
                job.agent_id.as_str(),
                job.workspace_id.as_ref().map(WorkspaceId::as_str),
                job.title,
                job.prompt,
                stored_rule_kind(job)?,
                job.rule_json,
                stored_tz(job),
                job.next_run_at.as_millis(),
                job.status.as_str(),
                kind,
                job.session_id.to_string(),
                channel,
                bot_id,
                chat_id,
                job.created_at.as_millis(),
                job.updated_at.as_millis(),
                i64::from(job.revision),
                i64::from(job.consecutive_failures),
                i64::from(job.run_count),
                job.last_run_at.map(Timestamp::as_millis),
                job.last_error,
                job.claimed_at.map(Timestamp::as_millis),
                payload_kind,
                shell_command,
                shell_output_format,
                shell_timeout_seconds,
            ],
        )
        .map_err(db_error)?;
        Ok(())
    }

    /// One job by id, or `None`.
    pub fn cron_job(&self, id: CronJobId) -> Result<Option<CronJobRow>, StorageError> {
        let conn = self.lock();
        conn.query_row(
            &format!("SELECT {JOB_COLUMNS} FROM cron_jobs WHERE id = ?1"),
            params![id.to_string()],
            raw_job,
        )
        .optional()
        .map_err(db_error)?
        .map(decode_job)
        .transpose()
    }

    /// One page of jobs, newest creation first.
    ///
    /// `after` is the `(created_at, id)` of the previous page's last row.
    pub fn cron_jobs(
        &self,
        filter: &CronJobFilter<'_>,
        after: Option<(Timestamp, CronJobId)>,
        limit: u32,
    ) -> Result<Vec<CronJobRow>, StorageError> {
        let mut sql = format!("SELECT {JOB_COLUMNS} FROM cron_jobs");
        let mut clauses: Vec<&str> = Vec::new();
        let mut values: Vec<Value> = Vec::new();
        if let Some(owner) = filter.owner {
            clauses.push("owner = ?");
            values.push(Value::Text(owner.to_owned()));
        }
        if let Some(session_id) = filter.session_id {
            clauses.push("session_id = ?");
            values.push(Value::Text(session_id.to_string()));
        }
        if let Some(status) = filter.status {
            clauses.push("status = ?");
            values.push(Value::Text(status.as_str().to_owned()));
        }
        if let Some(payload_kind) = filter.payload_kind {
            clauses.push("payload_kind = ?");
            values.push(Value::Text(payload_kind.as_str().to_owned()));
        }
        if let Some((created_at, id)) = after {
            clauses.push("(created_at < ? OR (created_at = ? AND id < ?))");
            values.push(Value::Integer(created_at.as_millis()));
            values.push(Value::Integer(created_at.as_millis()));
            values.push(Value::Text(id.to_string()));
        }
        if !clauses.is_empty() {
            sql.push_str(" WHERE ");
            sql.push_str(&clauses.join(" AND "));
        }
        sql.push_str(" ORDER BY created_at DESC, id DESC LIMIT ?");
        values.push(Value::Integer(i64::from(limit)));

        let conn = self.lock();
        let mut statement = conn.prepare(&sql).map_err(db_error)?;
        let rows = statement
            .query_map(params_from_iter(values), raw_job)
            .map_err(db_error)?;
        rows.map(|row| decode_job(row.map_err(db_error)?)).collect()
    }

    /// Write `job` when its stored revision equals `expected_revision` and no
    /// claim is live.
    ///
    /// Zero affected rows is [`CronUpdate::Conflict`]: the row moved, it is
    /// claimed, or it is gone. The caller supplies `updated_at` and the rest of
    /// the row; the revision written is always `expected_revision + 1`, so the
    /// stored revision becomes the next CAS token even when the caller's copy
    /// still carries the old value.
    pub fn cron_update_job(
        &self,
        job: &CronJobRow,
        expected_revision: u32,
    ) -> Result<CronUpdate, StorageError> {
        validate_delivery(job)?;
        let (payload_kind, shell_command, shell_output_format, shell_timeout_seconds) =
            payload_columns(job)?;
        let conn = self.lock();
        let tx =
            Transaction::new_unchecked(&conn, TransactionBehavior::Immediate).map_err(db_error)?;
        let (kind, channel, bot_id, chat_id) = delivery_columns(&job.delivery);
        let next_revision = i64::from(expected_revision) + 1;
        let changed = tx
            .execute(
                UPDATE_JOB,
                params![
                    job.id.to_string(),
                    job.owner,
                    job.agent_id.as_str(),
                    job.workspace_id.as_ref().map(WorkspaceId::as_str),
                    job.title,
                    job.prompt,
                    stored_rule_kind(job)?,
                    job.rule_json,
                    stored_tz(job),
                    job.next_run_at.as_millis(),
                    job.status.as_str(),
                    kind,
                    job.session_id.to_string(),
                    channel,
                    bot_id,
                    chat_id,
                    job.updated_at.as_millis(),
                    next_revision,
                    i64::from(job.consecutive_failures),
                    i64::from(job.run_count),
                    job.last_run_at.map(Timestamp::as_millis),
                    job.last_error,
                    i64::from(expected_revision),
                    payload_kind,
                    shell_command,
                    shell_output_format,
                    shell_timeout_seconds,
                ],
            )
            .map_err(db_error)?;
        if changed == 0 {
            return Ok(CronUpdate::Conflict);
        }
        let row = tx
            .query_row(
                &format!("SELECT {JOB_COLUMNS} FROM cron_jobs WHERE id = ?1"),
                params![job.id.to_string()],
                raw_job,
            )
            .map_err(db_error)?;
        let updated = decode_job(row)?;
        tx.commit().map_err(db_error)?;
        Ok(CronUpdate::Updated(updated))
    }

    /// Write the management fields of `job` without overwriting run state.
    ///
    /// `cron_finish` deliberately does not bump `revision`, so a plain
    /// read-modify-`cron_update_job` can resurrect `run_count`,
    /// `last_run_at`, `next_run_at`, or the failure fields written by a
    /// settlement that landed after the read. This path re-reads the current
    /// row under `BEGIN IMMEDIATE` and always takes `run_count` and
    /// `last_run_at` from it; `next_run_at` follows `schedule`;
    /// `consecutive_failures` and `last_error` follow `job` only when
    /// `reset_failures` is set.
    ///
    /// A missing row, a stale revision, or a live claim is
    /// [`CronUpdate::Conflict`].
    pub fn cron_update_managed(
        &self,
        job: &CronJobRow,
        expected_revision: u32,
        schedule: CronScheduleUpdate,
        reset_failures: bool,
    ) -> Result<CronUpdate, StorageError> {
        validate_delivery(job)?;
        let (payload_kind, shell_command, shell_output_format, shell_timeout_seconds) =
            payload_columns(job)?;
        let conn = self.lock();
        let tx =
            Transaction::new_unchecked(&conn, TransactionBehavior::Immediate).map_err(db_error)?;
        let Some(current_raw) = tx
            .query_row(
                &format!("SELECT {JOB_COLUMNS} FROM cron_jobs WHERE id = ?1"),
                params![job.id.to_string()],
                raw_job,
            )
            .optional()
            .map_err(db_error)?
        else {
            return Ok(CronUpdate::Conflict);
        };
        let current = decode_job(current_raw)?;
        if current.revision != expected_revision || current.claimed_at.is_some() {
            return Ok(CronUpdate::Conflict);
        }

        let next_run_at = match schedule {
            CronScheduleUpdate::Keep => current.next_run_at,
            CronScheduleUpdate::Set(next) => next,
        };
        let (consecutive_failures, last_error) = if reset_failures {
            (job.consecutive_failures, job.last_error.clone())
        } else {
            (current.consecutive_failures, current.last_error.clone())
        };
        let (kind, channel, bot_id, chat_id) = delivery_columns(&job.delivery);
        let next_revision = i64::from(expected_revision) + 1;
        let changed = tx
            .execute(
                UPDATE_MANAGED_JOB,
                params![
                    job.id.to_string(),
                    job.title,
                    job.prompt,
                    stored_rule_kind(job)?,
                    job.rule_json,
                    stored_tz(job),
                    next_run_at.as_millis(),
                    job.status.as_str(),
                    kind,
                    job.session_id.to_string(),
                    channel,
                    bot_id,
                    chat_id,
                    job.updated_at.as_millis(),
                    next_revision,
                    i64::from(consecutive_failures),
                    i64::from(current.run_count),
                    current.last_run_at.map(Timestamp::as_millis),
                    last_error,
                    i64::from(expected_revision),
                    payload_kind,
                    shell_command,
                    shell_output_format,
                    shell_timeout_seconds,
                ],
            )
            .map_err(db_error)?;
        if changed == 0 {
            return Ok(CronUpdate::Conflict);
        }
        let row = tx
            .query_row(
                &format!("SELECT {JOB_COLUMNS} FROM cron_jobs WHERE id = ?1"),
                params![job.id.to_string()],
                raw_job,
            )
            .map_err(db_error)?;
        let updated = decode_job(row)?;
        tx.commit().map_err(db_error)?;
        Ok(CronUpdate::Updated(updated))
    }

    /// Delete one job and, by cascade, its runs. Returns whether a row existed.
    pub fn cron_delete_job(&self, id: CronJobId) -> Result<bool, StorageError> {
        let conn = self.lock();
        let deleted = conn
            .execute(
                "DELETE FROM cron_jobs WHERE id = ?1",
                params![id.to_string()],
            )
            .map_err(db_error)?;
        Ok(deleted > 0)
    }

    /// The active, unclaimed jobs whose `next_run_at` is at or before `now`,
    /// earliest first.
    pub fn cron_due_jobs(
        &self,
        now: Timestamp,
        limit: u32,
    ) -> Result<Vec<CronJobRow>, StorageError> {
        let conn = self.lock();
        let mut statement = conn
            .prepare(&format!(
                "SELECT {JOB_COLUMNS} FROM cron_jobs \
                 WHERE status = 'active' AND claimed_at IS NULL AND next_run_at <= ?1 \
                 ORDER BY next_run_at, id LIMIT ?2"
            ))
            .map_err(db_error)?;
        let rows = statement
            .query_map(params![now.as_millis(), i64::from(limit)], raw_job)
            .map_err(db_error)?;
        rows.map(|row| decode_job(row.map_err(db_error)?)).collect()
    }

    /// Claim one occurrence for this process.
    ///
    /// Under `BEGIN IMMEDIATE`: the job must be `active`, its `next_run_at`
    /// must equal `scheduled_at`, and it must be unclaimed; otherwise the
    /// answer is [`CronClaim::NotDue`]. Inserting the run row is the authority
    /// (`UNIQUE(job_id, scheduled_at)`), and losing that race is
    /// [`CronClaim::AlreadyClaimed`]. The winning claim then advances the
    /// schedule (`Next`) or completes a one-shot job (`Complete`) and records
    /// `claimed_at = now`, all in the same transaction.
    pub fn cron_claim(
        &self,
        id: CronJobId,
        scheduled_at: Timestamp,
        advance: CronAdvance,
        now: Timestamp,
    ) -> Result<CronClaim, StorageError> {
        self.claim_where(id, scheduled_at, advance, now, |job| {
            job.next_run_at == scheduled_at
        })
    }

    /// Claim a catch-up occurrence whose scheduled instant may be later than
    /// the stored `next_run_at`.
    ///
    /// This is [`Self::cron_claim`] for the startup path: the row must still be
    /// `active` and unclaimed, but it only has to have advanced no further than
    /// `scheduled_at` (`next_run_at <= scheduled_at`). The inserted run still
    /// records `scheduled_at` and the unique key makes it the authority, so a
    /// repeated catch-up is [`CronClaim::AlreadyClaimed`] rather than a second
    /// run.
    pub fn cron_claim_catch_up(
        &self,
        id: CronJobId,
        scheduled_at: Timestamp,
        advance: CronAdvance,
        now: Timestamp,
    ) -> Result<CronClaim, StorageError> {
        self.claim_where(id, scheduled_at, advance, now, |job| {
            job.next_run_at <= scheduled_at
        })
    }

    fn claim_where(
        &self,
        id: CronJobId,
        scheduled_at: Timestamp,
        advance: CronAdvance,
        now: Timestamp,
        due: impl FnOnce(&CronJobRow) -> bool,
    ) -> Result<CronClaim, StorageError> {
        let conn = self.lock();
        let tx =
            Transaction::new_unchecked(&conn, TransactionBehavior::Immediate).map_err(db_error)?;
        let raw = tx
            .query_row(
                &format!("SELECT {JOB_COLUMNS} FROM cron_jobs WHERE id = ?1"),
                params![id.to_string()],
                raw_job,
            )
            .optional()
            .map_err(db_error)?;
        let Some(raw) = raw else {
            return Ok(CronClaim::NotFound);
        };
        let job = decode_job(raw)?;
        if job.status != CronJobStatus::Active || !due(&job) || job.claimed_at.is_some() {
            return Ok(CronClaim::NotDue);
        }
        let inserted = tx.execute(
            "INSERT INTO cron_runs (job_id, scheduled_at, claimed_at) VALUES (?1, ?2, ?3)",
            params![id.to_string(), scheduled_at.as_millis(), now.as_millis()],
        );
        match inserted {
            Err(error) if is_unique_violation(&error) => return Ok(CronClaim::AlreadyClaimed),
            Err(error) => return Err(db_error(error)),
            Ok(_) => {}
        }
        let run_id = tx.last_insert_rowid();
        match advance {
            CronAdvance::Next(next) => {
                tx.execute(
                    "UPDATE cron_jobs SET claimed_at = ?2, next_run_at = ?3 WHERE id = ?1",
                    params![id.to_string(), now.as_millis(), next.as_millis()],
                )
                .map_err(db_error)?;
            }
            CronAdvance::Complete => {
                tx.execute(
                    "UPDATE cron_jobs SET claimed_at = ?2, status = 'completed' WHERE id = ?1",
                    params![id.to_string(), now.as_millis()],
                )
                .map_err(db_error)?;
            }
        }
        tx.commit().map_err(db_error)?;
        Ok(CronClaim::Claimed(CronRunRow {
            id: run_id,
            job_id: id,
            scheduled_at,
            claimed_at: now,
            finished_at: None,
            execution: None,
            delivery: None,
            turn_id: None,
            message_id: None,
            error: None,
            output_excerpt: None,
        }))
    }

    /// Claim one occurrence for an operator force-run.
    ///
    /// Unlike [`Self::cron_claim`], a force-run ignores status and
    /// `next_run_at` and leaves both untouched: it only requires the job to
    /// exist and to be unclaimed. A claimed job or an occurrence that already
    /// has a run row is [`CronClaim::AlreadyClaimed`].
    pub fn cron_force_claim(
        &self,
        id: CronJobId,
        scheduled_at: Timestamp,
        now: Timestamp,
    ) -> Result<CronClaim, StorageError> {
        let conn = self.lock();
        let tx =
            Transaction::new_unchecked(&conn, TransactionBehavior::Immediate).map_err(db_error)?;
        let raw = tx
            .query_row(
                &format!("SELECT {JOB_COLUMNS} FROM cron_jobs WHERE id = ?1"),
                params![id.to_string()],
                raw_job,
            )
            .optional()
            .map_err(db_error)?;
        let Some(raw) = raw else {
            return Ok(CronClaim::NotFound);
        };
        let job = decode_job(raw)?;
        if job.claimed_at.is_some() {
            return Ok(CronClaim::AlreadyClaimed);
        }
        let inserted = tx.execute(
            "INSERT INTO cron_runs (job_id, scheduled_at, claimed_at) VALUES (?1, ?2, ?3)",
            params![id.to_string(), scheduled_at.as_millis(), now.as_millis()],
        );
        match inserted {
            Err(error) if is_unique_violation(&error) => return Ok(CronClaim::AlreadyClaimed),
            Err(error) => return Err(db_error(error)),
            Ok(_) => {}
        }
        let run_id = tx.last_insert_rowid();
        tx.execute(
            "UPDATE cron_jobs SET claimed_at = ?2 WHERE id = ?1",
            params![id.to_string(), now.as_millis()],
        )
        .map_err(db_error)?;
        tx.commit().map_err(db_error)?;
        Ok(CronClaim::Claimed(CronRunRow {
            id: run_id,
            job_id: id,
            scheduled_at,
            claimed_at: now,
            finished_at: None,
            execution: None,
            delivery: None,
            turn_id: None,
            message_id: None,
            error: None,
            output_excerpt: None,
        }))
    }

    /// Record the delivery outcome of a run as soon as it is known.
    pub fn cron_set_delivery(
        &self,
        run_id: i64,
        delivery: CronDeliveryState,
        turn_id: Option<TurnId>,
        message_id: Option<MessageId>,
    ) -> Result<(), StorageError> {
        let conn = self.lock();
        conn.execute(
            "UPDATE cron_runs SET delivery = ?2, turn_id = ?3, message_id = ?4 \
             WHERE id = ?1 AND finished_at IS NULL",
            params![
                run_id,
                delivery.as_str(),
                turn_id.map(|id| id.to_string()),
                message_id.map(|id| id.to_string()),
            ],
        )
        .map_err(db_error)?;
        Ok(())
    }

    /// The bad-row scan's change signature: the job count and the newest
    /// `updated_at`. Equal signatures mean no job row changed between scans.
    ///
    /// # Errors
    ///
    /// Returns a [`StorageError`] when the aggregate query fails.
    pub fn cron_jobs_signature(&self) -> Result<(u64, i64), StorageError> {
        let conn = self.lock();
        let (count, updated): (i64, Option<i64>) = conn
            .query_row(
                "SELECT COUNT(*), MAX(updated_at) FROM cron_jobs",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(db_error)?;
        Ok((u64::try_from(count).unwrap_or(0), updated.unwrap_or(0)))
    }

    /// Settle one run and the job fields it overwrites.
    ///
    /// Idempotent by the run's `finished_at`: a second settlement returns the
    /// current job and changes nothing. A non-skipped execution increments
    /// `run_count` and moves `last_run_at` to the occurrence; a skipped one
    /// records only the run row. `failure` increments `consecutive_failures`
    /// and stores `last_error`; `Ok` clears both; a skipped run changes
    /// neither. The job's claim is always released.
    pub fn cron_finish(
        &self,
        run_id: i64,
        finish: &CronFinish,
    ) -> Result<CronJobRow, StorageError> {
        let conn = self.lock();
        let tx =
            Transaction::new_unchecked(&conn, TransactionBehavior::Immediate).map_err(db_error)?;
        let run_raw = tx
            .query_row(
                &format!("SELECT {RUN_COLUMNS} FROM cron_runs WHERE id = ?1"),
                params![run_id],
                raw_run,
            )
            .optional()
            .map_err(db_error)?
            .ok_or_else(|| StorageError::Database {
                detail: format!("unknown cron run {run_id}"),
            })?;
        let run = decode_run(run_raw)?;
        let job_raw = tx
            .query_row(
                &format!("SELECT {JOB_COLUMNS} FROM cron_jobs WHERE id = ?1"),
                params![run.job_id.to_string()],
                raw_job,
            )
            .optional()
            .map_err(db_error)?
            .ok_or_else(|| StorageError::Database {
                detail: format!("cron run {run_id} has no job {}", run.job_id),
            })?;
        let mut job = decode_job(job_raw)?;
        if run.finished_at.is_some() {
            return Ok(job);
        }
        tx.execute(
            "UPDATE cron_runs SET finished_at = ?2, execution = ?3, delivery = ?4, turn_id = ?5, \
             message_id = ?6, error = ?7, output_excerpt = ?8 WHERE id = ?1",
            params![
                run_id,
                finish.now.as_millis(),
                finish.execution.map(CronExecution::as_str),
                finish.delivery.map(CronDeliveryState::as_str),
                finish.turn_id.map(|id| id.to_string()),
                finish.message_id.map(|id| id.to_string()),
                finish.error,
                finish.output_excerpt,
            ],
        )
        .map_err(db_error)?;

        if finish.execution != Some(CronExecution::Skipped) {
            job.run_count = job.run_count.saturating_add(1);
            job.last_run_at = Some(run.scheduled_at);
        }
        if finish.failure {
            job.consecutive_failures = job.consecutive_failures.saturating_add(1);
            job.last_error = finish.error.clone();
        } else if matches!(
            finish.execution,
            Some(CronExecution::Ok | CronExecution::NotRequired)
        ) {
            job.consecutive_failures = 0;
            job.last_error = None;
        }
        if let Some(next) = finish.next_run_at {
            job.next_run_at = next;
        }
        if let Some(status) = finish.status {
            job.status = status;
        }
        job.claimed_at = None;

        tx.execute(
            "UPDATE cron_jobs SET run_count = ?2, last_run_at = ?3, consecutive_failures = ?4, \
             last_error = ?5, next_run_at = ?6, status = ?7, claimed_at = NULL WHERE id = ?1",
            params![
                job.id.to_string(),
                i64::from(job.run_count),
                job.last_run_at.map(Timestamp::as_millis),
                i64::from(job.consecutive_failures),
                job.last_error,
                job.next_run_at.as_millis(),
                job.status.as_str(),
            ],
        )
        .map_err(db_error)?;
        tx.commit().map_err(db_error)?;
        Ok(job)
    }

    /// One run by id, or `None`.
    pub fn cron_run(&self, run_id: i64) -> Result<Option<CronRunRow>, StorageError> {
        let conn = self.lock();
        conn.query_row(
            &format!("SELECT {RUN_COLUMNS} FROM cron_runs WHERE id = ?1"),
            params![run_id],
            raw_run,
        )
        .optional()
        .map_err(db_error)?
        .map(decode_run)
        .transpose()
    }

    /// One page of a job's runs, newest occurrence first.
    ///
    /// `after` is the previous page's last run id; its `scheduled_at` is read
    /// back so the `(scheduled_at, id)` cursor stays exact even when a late
    /// run lands out of id order.
    pub fn cron_runs(
        &self,
        job_id: CronJobId,
        after: Option<i64>,
        limit: u32,
    ) -> Result<Vec<CronRunRow>, StorageError> {
        let conn = self.lock();
        let cursor = match after {
            None => None,
            Some(run_id) => Some(
                conn.query_row(
                    "SELECT scheduled_at FROM cron_runs WHERE id = ?1 AND job_id = ?2",
                    params![run_id, job_id.to_string()],
                    |row| row.get::<_, i64>(0),
                )
                .optional()
                .map_err(db_error)?,
            ),
        };
        let (sql, values): (String, Vec<Value>) = match cursor {
            Some(Some(scheduled_at)) => (
                format!(
                    "SELECT {RUN_COLUMNS} FROM cron_runs WHERE job_id = ?1 \
                     AND (scheduled_at < ?2 OR (scheduled_at = ?2 AND id < ?3)) \
                     ORDER BY scheduled_at DESC, id DESC LIMIT ?4"
                ),
                vec![
                    Value::Text(job_id.to_string()),
                    Value::Integer(scheduled_at),
                    Value::Integer(after.unwrap_or_default()),
                    Value::Integer(i64::from(limit)),
                ],
            ),
            Some(None) => return Ok(Vec::new()),
            None => (
                format!(
                    "SELECT {RUN_COLUMNS} FROM cron_runs WHERE job_id = ?1 \
                     ORDER BY scheduled_at DESC, id DESC LIMIT ?2"
                ),
                vec![
                    Value::Text(job_id.to_string()),
                    Value::Integer(i64::from(limit)),
                ],
            ),
        };
        let mut statement = conn.prepare(&sql).map_err(db_error)?;
        let rows = statement
            .query_map(params_from_iter(values), raw_run)
            .map_err(db_error)?;
        rows.map(|row| decode_run(row.map_err(db_error)?)).collect()
    }

    /// Retire runs whose claim outlived `claim_ttl_ms`.
    ///
    /// Each unfinished run with `claimed_at < now - claim_ttl_ms` is marked
    /// `interrupted` / `unknown` and finished at `now`; its job's claim is
    /// released. The recovered rows are returned.
    pub fn cron_recover_expired(
        &self,
        now: Timestamp,
        claim_ttl_ms: i64,
    ) -> Result<Vec<CronRunRow>, StorageError> {
        let threshold = now.as_millis() - claim_ttl_ms;
        let conn = self.lock();
        let tx =
            Transaction::new_unchecked(&conn, TransactionBehavior::Immediate).map_err(db_error)?;
        let recovered: Vec<CronRunRow> = {
            let mut statement = tx
                .prepare(&format!(
                    "SELECT {RUN_COLUMNS} FROM cron_runs \
                     WHERE finished_at IS NULL AND claimed_at < ?1"
                ))
                .map_err(db_error)?;
            let rows = statement
                .query_map(params![threshold], raw_run)
                .map_err(db_error)?;
            let mut decoded = Vec::new();
            for row in rows {
                decoded.push(decode_run(row.map_err(db_error)?)?);
            }
            decoded
        };
        for run in &recovered {
            tx.execute(
                "UPDATE cron_runs SET finished_at = ?2, execution = 'interrupted', \
                 delivery = COALESCE(delivery, 'unknown') WHERE id = ?1",
                params![run.id, now.as_millis()],
            )
            .map_err(db_error)?;
            tx.execute(
                "UPDATE cron_jobs SET claimed_at = NULL WHERE id = ?1",
                params![run.job_id.to_string()],
            )
            .map_err(db_error)?;
        }
        tx.commit().map_err(db_error)?;
        Ok(recovered
            .into_iter()
            .map(|mut run| {
                run.finished_at = Some(now);
                run.execution = Some(CronExecution::Interrupted);
                run.delivery = run.delivery.or(Some(CronDeliveryState::Unknown));
                run
            })
            .collect())
    }

    /// Mark one live run interrupted, clear its job's claim, and return the
    /// refreshed job. Already-finished runs are a no-op.
    ///
    /// # Errors
    ///
    /// Returns the database error unchanged.
    pub fn cron_abandon_run(
        &self,
        run_id: i64,
        now: Timestamp,
    ) -> Result<Option<CronJobRow>, StorageError> {
        let conn = self.lock();
        let tx =
            Transaction::new_unchecked(&conn, TransactionBehavior::Immediate).map_err(db_error)?;
        let run = tx
            .query_row(
                &format!("SELECT {RUN_COLUMNS} FROM cron_runs WHERE id = ?1"),
                params![run_id],
                raw_run,
            )
            .optional()
            .map_err(db_error)?;
        let Some(raw) = run else {
            tx.commit().map_err(db_error)?;
            return Ok(None);
        };
        let run = decode_run(raw)?;
        let mut job = tx
            .query_row(
                &format!("SELECT {JOB_COLUMNS} FROM cron_jobs WHERE id = ?1"),
                params![run.job_id.to_string()],
                raw_job,
            )
            .optional()
            .map_err(db_error)?
            .map(decode_job)
            .transpose()?;
        if run.finished_at.is_none() {
            tx.execute(
                "UPDATE cron_runs SET finished_at = ?2, execution = 'interrupted', \
                 delivery = COALESCE(delivery, 'unknown') WHERE id = ?1",
                params![run_id, now.as_millis()],
            )
            .map_err(db_error)?;
            tx.execute(
                "UPDATE cron_jobs SET claimed_at = NULL WHERE id = ?1",
                params![run.job_id.to_string()],
            )
            .map_err(db_error)?;
            if let Some(job) = job.as_mut() {
                job.claimed_at = None;
            }
        }
        tx.commit().map_err(db_error)?;
        Ok(job)
    }

    /// Keep only the newest `keep` runs of `job_id`, ordered by `scheduled_at`
    /// descending. Returns how many rows were deleted.
    pub fn cron_retain_runs(&self, job_id: CronJobId, keep: u32) -> Result<u64, StorageError> {
        let conn = self.lock();
        let deleted = conn
            .execute(
                "DELETE FROM cron_runs WHERE id IN (\
                     SELECT id FROM cron_runs WHERE job_id = ?1 \
                     ORDER BY scheduled_at DESC, id DESC LIMIT -1 OFFSET ?2)",
                params![job_id.to_string(), i64::from(keep)],
            )
            .map_err(db_error)?;
        u64::try_from(deleted).map_err(|_| StorageError::Database {
            detail: format!("negative deleted count {deleted}"),
        })
    }

    /// How many unfinished runs have outlived `claim_ttl_ms`.
    pub fn cron_expired_claim_count(
        &self,
        now: Timestamp,
        claim_ttl_ms: i64,
    ) -> Result<u32, StorageError> {
        let threshold = now.as_millis() - claim_ttl_ms;
        let conn = self.lock();
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM cron_runs WHERE finished_at IS NULL AND claimed_at < ?1",
                params![threshold],
                |row| row.get(0),
            )
            .map_err(db_error)?;
        count_to_u32(count)
    }

    /// How many active, unclaimed jobs are due at or before `now`.
    pub fn cron_due_count(&self, now: Timestamp) -> Result<u32, StorageError> {
        let conn = self.lock();
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM cron_jobs \
                 WHERE status = 'active' AND claimed_at IS NULL AND next_run_at <= ?1",
                params![now.as_millis()],
                |row| row.get(0),
            )
            .map_err(db_error)?;
        count_to_u32(count)
    }

    /// How many runs are unfinished.
    pub fn cron_running_count(&self) -> Result<u32, StorageError> {
        let conn = self.lock();
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM cron_runs WHERE finished_at IS NULL",
                [],
                |row| row.get(0),
            )
            .map_err(db_error)?;
        count_to_u32(count)
    }

    /// How many jobs currently hold a claim.
    pub fn cron_claimed_count(&self) -> Result<u32, StorageError> {
        let conn = self.lock();
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM cron_jobs WHERE claimed_at IS NOT NULL",
                [],
                |row| row.get(0),
            )
            .map_err(db_error)?;
        count_to_u32(count)
    }

    /// How many jobs are paused.
    pub fn cron_paused_count(&self) -> Result<u32, StorageError> {
        let conn = self.lock();
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM cron_jobs WHERE status = 'paused'",
                [],
                |row| row.get(0),
            )
            .map_err(db_error)?;
        count_to_u32(count)
    }

    /// The execution and delivery counters over the last twenty-four hours
    /// before `now`. A run outside the window counts nowhere.
    pub fn cron_status_counts(&self, now: Timestamp) -> Result<CronStatusCounts, StorageError> {
        let since = now.as_millis() - STATUS_WINDOW_MS;
        let conn = self.lock();
        let (ok, error, skipped, delivered, delivery_failed) = conn
            .query_row(
                "SELECT \
                   COALESCE(SUM(CASE WHEN execution = 'ok' THEN 1 ELSE 0 END), 0), \
                   COALESCE(SUM(CASE WHEN execution = 'error' THEN 1 ELSE 0 END), 0), \
                   COALESCE(SUM(CASE WHEN execution = 'skipped' THEN 1 ELSE 0 END), 0), \
                   COALESCE(SUM(CASE WHEN delivery = 'delivered' THEN 1 ELSE 0 END), 0), \
                   COALESCE(SUM(CASE WHEN delivery = 'failed' THEN 1 ELSE 0 END), 0) \
                 FROM cron_runs WHERE finished_at >= ?1",
                params![since],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, i64>(4)?,
                    ))
                },
            )
            .map_err(db_error)?;
        Ok(CronStatusCounts {
            ok: count_to_u32(ok)?,
            error: count_to_u32(error)?,
            skipped: count_to_u32(skipped)?,
            delivered: count_to_u32(delivered)?,
            delivery_failed: count_to_u32(delivery_failed)?,
        })
    }
}
