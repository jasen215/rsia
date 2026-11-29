//! Parsing for `rsia cron ...` (spec 130 §2, §3.1).
//!
//! The parser sees only cron words: [`super::entry`] routes every shared flag
//! to the connection first. [`resolve`] reads it only for the `--ndjson` guard
//! and the `cron add` default time zone; the word parser never needs it.
//!
//! The rule flags are sugar over the three kernel forms the protocol stores.
//! `--at` and `--cron` pass their text through, while `--in`, `--daily`, and
//! `--weekly` are lowered to those forms here. The CLI sits outside the core
//! boundary (it may not depend on `rsia-core`), so these helpers mirror
//! `rsia_core::cron`; the kernel validates the lowered rule again on the
//! daemon. [`parse_cron`] never reads the clock: the caller passes `now`, so
//! the tests are deterministic.

use jiff::Timestamp as JiffTimestamp;
use rsia_protocol::{
    BotId, ChannelId, CronDelivery, CronJobId, CronJobStatus, CronPayload, CronPayloadKind,
    CronRule, CronShellOutputFormat, SessionId, Timestamp,
};

use super::GlobalArgs;
use super::UsageError;

/// The smallest `--every` interval the kernel accepts.
const MIN_EVERY_SECONDS: u64 = 60;

/// The CRON.md five-field limit: the CLI refuses a page larger than this.
const MAX_PAGE_LIMIT: u32 = 100;

/// The default page size, matching the service.
const DEFAULT_PAGE_LIMIT: u32 = 50;

/// The day names accepted by `--weekly`.
const DAY_NAMES: &[&str] = &["sun", "mon", "tue", "wed", "thu", "fri", "sat"];

/// The largest accepted `--in` window, one year (the kernel's sugar limit).
const MAX_AFTER_SECONDS: u64 = 31_536_000;

/// Everything `cron add` needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronAddOptions {
    /// The job title.
    pub title: String,
    /// The agent prompt or the shell command.
    pub payload: CronPayload,
    /// The session that owns the job and receives a `session` delivery.
    pub session_id: SessionId,
    /// The lowered kernel rule.
    pub rule: CronRule,
    /// Where a fired reminder goes.
    pub delivery: CronDelivery,
    /// Whether the job is created and then paused with a second request.
    pub paused: bool,
}

/// Everything `cron edit` needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronEditOptions {
    /// The job to change.
    pub id: CronJobId,
    /// The revision the client last saw.
    pub revision: u32,
    /// A new title, when given.
    pub title: Option<String>,
    /// A new prompt or command, when given.
    pub payload: Option<CronPayload>,
    /// A new rule, when given.
    pub rule: Option<CronRule>,
}

/// One `cron` subcommand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CronCommand {
    /// `cron list [--status <s>] [--kind <k>] [--session <id>] [--limit <n>] [--cursor <c>]`.
    List {
        /// Restrict the list to one status.
        status: Option<CronJobStatus>,
        /// Restrict the list to one payload kind.
        payload_kind: Option<CronPayloadKind>,
        /// Restrict the list to one owning session.
        session_id: Option<SessionId>,
        /// The page size.
        limit: u32,
        /// Resume after one job.
        cursor: Option<String>,
    },
    /// `cron add --title <t> --prompt <p> --session <id> <rule> [delivery] [--paused]`.
    Add(CronAddOptions),
    /// `cron show <id>`.
    Show {
        /// The job to read.
        id: CronJobId,
    },
    /// `cron edit <id> --revision <n> [--title] [--prompt] [rule]`.
    Edit(CronEditOptions),
    /// `cron pause <id>`.
    Pause {
        /// The job to pause.
        id: CronJobId,
    },
    /// `cron resume <id>`.
    Resume {
        /// The job to resume.
        id: CronJobId,
    },
    /// `cron remove <id>`.
    Remove {
        /// The job to delete.
        id: CronJobId,
    },
    /// `cron run <id>`.
    Run {
        /// The job to force.
        id: CronJobId,
    },
    /// `cron runs <id> [--limit <n>] [--cursor <c>]`.
    Runs {
        /// The job whose runs are listed.
        id: CronJobId,
        /// The page size, when given.
        limit: Option<u32>,
        /// Resume after one run.
        cursor: Option<String>,
    },
    /// `cron status`.
    Status,
}

/// Parse the words after `cron`.
///
/// # Errors
///
/// Returns [`UsageError`] for a missing or unknown subcommand, a missing
/// positional or flag value, an invalid id or number, and every rule-flag
/// combination the surface refuses.
pub fn parse_cron(words: &[&str], now: Timestamp) -> Result<CronCommand, UsageError> {
    parse_cron_with_default(words, now, None)
}

/// Parse the words after `cron`, injecting `create_default_time_zone` on `add`.
///
/// The default only fills a *missing* `--tz` for `cron add`; an explicit zone
/// (including an empty one) still owns the outcome, and `edit` never receives
/// it.
///
/// # Errors
///
/// Returns every [`parse_cron`] error, plus `--tz` refusals when neither an
/// explicit zone nor a usable default is available.
pub fn parse_cron_with_default(
    words: &[&str],
    now: Timestamp,
    create_default_time_zone: Option<&str>,
) -> Result<CronCommand, UsageError> {
    let Some((subcommand, rest)) = words.split_first() else {
        return Err(usage());
    };
    match *subcommand {
        "list" => parse_list(rest),
        "add" => parse_add(rest, now, create_default_time_zone),
        "show" => parse_id_only(rest, "show").map(|id| CronCommand::Show { id }),
        "edit" => parse_edit(rest, now),
        "pause" => parse_id_only(rest, "pause").map(|id| CronCommand::Pause { id }),
        "resume" => parse_id_only(rest, "resume").map(|id| CronCommand::Resume { id }),
        "remove" => parse_id_only(rest, "remove").map(|id| CronCommand::Remove { id }),
        "run" => parse_id_only(rest, "run").map(|id| CronCommand::Run { id }),
        "runs" => parse_runs(rest),
        "status" => match rest.first() {
            Some(_) => Err(usage()),
            None => Ok(CronCommand::Status),
        },
        // Never echo an arbitrary token: it may be a pasted credential.
        _ => Err(usage()),
    }
}

/// Lower the rule flags to one kernel [`CronRule`].
///
/// Exactly one of `--at`, `--in`, `--every`, `--daily`, `--weekly`, and
/// `--cron` is required. `--daily`, `--weekly`, and `--cron` also require
/// `--tz`.
///
/// # Errors
///
/// Returns [`UsageError`] for a zero or multiple sources, a bad duration or
/// wall-clock time, an unknown day name, and a missing time zone.
pub fn parse_rule(words: &[&str], now: Timestamp) -> Result<CronRule, UsageError> {
    parse_rule_with_default(words, now, None)
}

/// Lower the rule flags to one kernel [`CronRule`], with a fallback zone.
///
/// Behaves like [`parse_rule`], except that `default_time_zone` fills a
/// missing `--tz`. An explicit `--tz` always wins, including an empty one,
/// which is still refused.
///
/// # Errors
///
/// Returns every [`parse_rule`] error, plus a missing-time-zone error when
/// neither `--tz` nor a default is present.
pub fn parse_rule_with_default(
    words: &[&str],
    now: Timestamp,
    default_time_zone: Option<&str>,
) -> Result<CronRule, UsageError> {
    let mut at = None;
    let mut after = None;
    let mut every = None;
    let mut daily = None;
    let mut weekly = None;
    let mut expression = None;
    let mut time_zone = None;
    let mut index = 0;
    while index < words.len() {
        match words[index] {
            "--at" => {
                let value = value(words, &mut index, "--at")?;
                set_once(&mut at, value.trim().to_owned(), "--at")?;
            }
            "--in" => {
                let value = value(words, &mut index, "--in")?;
                set_once(&mut after, parse_duration(value, "--in")?, "--in")?;
            }
            "--every" => {
                let value = value(words, &mut index, "--every")?;
                set_once(&mut every, parse_duration(value, "--every")?, "--every")?;
            }
            "--daily" => {
                let value = value(words, &mut index, "--daily")?;
                set_once(&mut daily, value.to_owned(), "--daily")?;
            }
            "--weekly" => {
                let days = value(words, &mut index, "--weekly")?;
                let time = current(words, &mut index, "--weekly")?;
                set_once(&mut weekly, (days.to_owned(), time.to_owned()), "--weekly")?;
            }
            "--cron" => {
                let value = value(words, &mut index, "--cron")?;
                set_once(&mut expression, value.trim().to_owned(), "--cron")?;
            }
            "--tz" => {
                let value = value(words, &mut index, "--tz")?;
                set_once(&mut time_zone, value.trim().to_owned(), "--tz")?;
            }
            _ => return Err(rule_usage()),
        }
    }

    let sources = usize::from(at.is_some())
        + usize::from(after.is_some())
        + usize::from(every.is_some())
        + usize::from(daily.is_some())
        + usize::from(weekly.is_some())
        + usize::from(expression.is_some());
    if sources != 1 {
        return Err(rule_usage());
    }
    if time_zone.is_some() && daily.is_none() && weekly.is_none() && expression.is_none() {
        return Err(UsageError::new(
            "--tz belongs to --daily, --weekly, or --cron",
        ));
    }

    if let Some(at) = at {
        if at.is_empty() {
            return Err(rule_usage());
        }
        return Ok(CronRule::At { at });
    }
    if let Some(seconds) = after {
        return sugar_after(now, seconds);
    }
    if let Some(every_seconds) = every {
        if every_seconds < MIN_EVERY_SECONDS {
            return Err(UsageError::new(format!(
                "--every must be at least {MIN_EVERY_SECONDS}s"
            )));
        }
        return Ok(CronRule::Every { every_seconds });
    }
    let time_zone = match time_zone {
        Some(zone) => zone,
        None => match default_time_zone {
            Some(zone) => zone.to_owned(),
            None => {
                return Err(UsageError::new(
                    "--daily, --weekly, and --cron require --tz <zone>",
                ));
            }
        },
    };
    if time_zone.is_empty() {
        return Err(UsageError::new("--tz must not be empty"));
    }
    if let Some(time) = daily {
        let expression =
            daily_expression(&time).map_err(|error| UsageError::new(error.to_string()))?;
        return Ok(CronRule::Cron {
            expression,
            time_zone,
        });
    }
    if let Some((days, time)) = weekly {
        for day in days.split(',') {
            if !DAY_NAMES
                .iter()
                .any(|name| name.eq_ignore_ascii_case(day.trim()))
            {
                return Err(UsageError::new(
                    "--weekly days are comma-separated `mon`..`sun` names",
                ));
            }
        }
        let expression =
            weekly_expression(&days, &time).map_err(|error| UsageError::new(error.to_string()))?;
        return Ok(CronRule::Cron {
            expression,
            time_zone,
        });
    }
    let Some(expression) = expression else {
        return Err(rule_usage());
    };
    if expression.is_empty() {
        return Err(rule_usage());
    }
    Ok(CronRule::Cron {
        expression,
        time_zone,
    })
}

/// Parse `list [--status <s>] [--session <id>] [--limit <n>] [--cursor <c>]`.
fn parse_list(words: &[&str]) -> Result<CronCommand, UsageError> {
    let mut status = None;
    let mut payload_kind = None;
    let mut session_id = None;
    let mut limit = None;
    let mut cursor = None;
    let mut index = 0;
    while index < words.len() {
        match words[index] {
            "--status" => {
                let text = value(words, &mut index, "--status")?;
                let parsed = CronJobStatus::parse(text).ok_or_else(|| {
                    UsageError::new("--status is active, paused, completed, or cancelled")
                })?;
                set_once(&mut status, parsed, "--status")?;
            }
            "--session" => {
                let text = value(words, &mut index, "--session")?;
                set_once(&mut session_id, parse_session(text)?, "--session")?;
            }
            "--kind" => {
                let text = value(words, &mut index, "--kind")?;
                let parsed = CronPayloadKind::parse(text)
                    .ok_or_else(|| UsageError::new("--kind is agent or shell"))?;
                set_once(&mut payload_kind, parsed, "--kind")?;
            }
            "--limit" => {
                let text = value(words, &mut index, "--limit")?;
                set_once(&mut limit, parse_limit(text)?, "--limit")?;
            }
            "--cursor" => {
                let text = value(words, &mut index, "--cursor")?;
                set_once(&mut cursor, text.to_owned(), "--cursor")?;
            }
            _ => return Err(usage()),
        }
    }
    Ok(CronCommand::List {
        status,
        payload_kind,
        session_id,
        limit: limit.unwrap_or(DEFAULT_PAGE_LIMIT),
        cursor,
    })
}

/// Parse `add --title <t> --prompt|--command <v> --session <id> <rule> [delivery]`.
fn parse_add(
    words: &[&str],
    now: Timestamp,
    default_time_zone: Option<&str>,
) -> Result<CronCommand, UsageError> {
    let mut title = None;
    let mut prompt = None;
    let mut command = None;
    let mut output_format = None;
    let mut timeout_seconds = None;
    let mut kind = None;
    let mut session_id = None;
    let mut paused = false;
    let mut isolated = false;
    let mut none = false;
    let mut channel = None;
    let mut chat = None;
    let mut bot = None;
    let mut rule_words: Vec<&str> = Vec::new();
    let mut index = 0;
    while index < words.len() {
        if is_rule_flag(words[index]) {
            copy_rule_flag(words, &mut index, &mut rule_words)?;
            continue;
        }
        match words[index] {
            "--title" => {
                let text = value(words, &mut index, "--title")?;
                set_once(&mut title, text.to_owned(), "--title")?;
            }
            "--prompt" => {
                let text = value(words, &mut index, "--prompt")?;
                set_once(&mut prompt, text.to_owned(), "--prompt")?;
            }
            "--command" => {
                let text = value(words, &mut index, "--command")?;
                set_once(&mut command, text.to_owned(), "--command")?;
            }
            "--output-format" => {
                let text = value(words, &mut index, "--output-format")?;
                set_once(
                    &mut output_format,
                    parse_output_format(text)?,
                    "--output-format",
                )?;
            }
            "--timeout-seconds" => {
                let text = value(words, &mut index, "--timeout-seconds")?;
                set_once(
                    &mut timeout_seconds,
                    parse_timeout(text)?,
                    "--timeout-seconds",
                )?;
            }
            "--kind" => {
                let text = value(words, &mut index, "--kind")?;
                let parsed = CronPayloadKind::parse(text)
                    .ok_or_else(|| UsageError::new("--kind is agent or shell"))?;
                set_once(&mut kind, parsed, "--kind")?;
            }
            "--session" => {
                let text = value(words, &mut index, "--session")?;
                set_once(&mut session_id, parse_session(text)?, "--session")?;
            }
            "--paused" => {
                index += 1;
                paused = true;
            }
            "--isolated" => {
                index += 1;
                isolated = true;
            }
            "--none" => {
                index += 1;
                none = true;
            }
            "--channel" => {
                let text = value(words, &mut index, "--channel")?;
                let parsed = ChannelId::parse(text)
                    .map_err(|_| UsageError::new("--channel is not a valid channel id"))?;
                set_once(&mut channel, parsed, "--channel")?;
            }
            "--chat" => {
                let text = value(words, &mut index, "--chat")?;
                set_once(&mut chat, text.to_owned(), "--chat")?;
            }
            "--bot" => {
                let text = value(words, &mut index, "--bot")?;
                let parsed = BotId::parse(text)
                    .map_err(|_| UsageError::new("--bot is not a valid bot id"))?;
                set_once(&mut bot, parsed, "--bot")?;
            }
            _ => return Err(add_usage()),
        }
    }
    let title = title.ok_or_else(|| UsageError::new("cron add requires --title"))?;
    let session_id = session_id.ok_or_else(|| UsageError::new("cron add requires --session"))?;
    let payload = parse_payload(prompt, command, output_format, timeout_seconds)?
        .ok_or_else(|| UsageError::new("cron add requires --prompt or --command"))?;
    check_kind(kind, &payload)?;
    let rule = parse_rule_with_default(&rule_words, now, default_time_zone)?;
    let delivery = parse_delivery(
        session_id,
        isolated,
        channel,
        chat,
        bot,
        none,
        payload.kind(),
    )?;
    Ok(CronCommand::Add(CronAddOptions {
        title,
        payload,
        session_id,
        rule,
        delivery,
        paused,
    }))
}

/// Parse `edit <id> --revision <n> [--title] [--prompt|--command] <rule>`.
fn parse_edit(words: &[&str], now: Timestamp) -> Result<CronCommand, UsageError> {
    let mut id = None;
    let mut revision = None;
    let mut title = None;
    let mut prompt = None;
    let mut command = None;
    let mut output_format = None;
    let mut timeout_seconds = None;
    let mut kind = None;
    let mut rule_words: Vec<&str> = Vec::new();
    let mut index = 0;
    while index < words.len() {
        if is_rule_flag(words[index]) {
            copy_rule_flag(words, &mut index, &mut rule_words)?;
            continue;
        }
        match words[index] {
            "--revision" => {
                let text = value(words, &mut index, "--revision")?;
                let parsed = text
                    .parse::<u32>()
                    .map_err(|_| UsageError::new("--revision is not a number"))?;
                set_once(&mut revision, parsed, "--revision")?;
            }
            "--title" => {
                let text = value(words, &mut index, "--title")?;
                set_once(&mut title, text.to_owned(), "--title")?;
            }
            "--prompt" => {
                let text = value(words, &mut index, "--prompt")?;
                set_once(&mut prompt, text.to_owned(), "--prompt")?;
            }
            "--command" => {
                let text = value(words, &mut index, "--command")?;
                set_once(&mut command, text.to_owned(), "--command")?;
            }
            "--output-format" => {
                let text = value(words, &mut index, "--output-format")?;
                set_once(
                    &mut output_format,
                    parse_output_format(text)?,
                    "--output-format",
                )?;
            }
            "--timeout-seconds" => {
                let text = value(words, &mut index, "--timeout-seconds")?;
                set_once(
                    &mut timeout_seconds,
                    parse_timeout(text)?,
                    "--timeout-seconds",
                )?;
            }
            "--kind" => {
                let text = value(words, &mut index, "--kind")?;
                let parsed = CronPayloadKind::parse(text)
                    .ok_or_else(|| UsageError::new("--kind is agent or shell"))?;
                set_once(&mut kind, parsed, "--kind")?;
            }
            word if id.is_none() && !word.starts_with("--") => {
                id = Some(parse_job_id(word, "cron edit")?);
                index += 1;
            }
            _ => return Err(edit_usage()),
        }
    }
    let id = id.ok_or_else(|| UsageError::new("cron edit requires a job id"))?;
    let revision = revision.ok_or_else(|| UsageError::new("cron edit requires --revision"))?;
    let payload = parse_payload(prompt, command, output_format, timeout_seconds)?;
    if let Some(payload) = payload.as_ref() {
        check_kind(kind, payload)?;
    } else if kind.is_some() {
        return Err(UsageError::new("--kind requires --prompt or --command"));
    }
    let rule = if rule_words.is_empty() {
        None
    } else {
        Some(parse_rule(&rule_words, now)?)
    };
    Ok(CronCommand::Edit(CronEditOptions {
        id,
        revision,
        title,
        payload,
        rule,
    }))
}

/// Build one payload from the prompt/command flags.
fn parse_payload(
    prompt: Option<String>,
    command: Option<String>,
    output_format: Option<CronShellOutputFormat>,
    timeout_seconds: Option<u32>,
) -> Result<Option<CronPayload>, UsageError> {
    match (prompt, command) {
        (Some(_), Some(_)) => Err(UsageError::new("--prompt and --command are exclusive")),
        (None, None) => {
            if output_format.is_some() || timeout_seconds.is_some() {
                Err(UsageError::new(
                    "--output-format and --timeout-seconds require --command",
                ))
            } else {
                Ok(None)
            }
        }
        (Some(prompt), None) => {
            if output_format.is_some() || timeout_seconds.is_some() {
                return Err(UsageError::new(
                    "--output-format and --timeout-seconds require --command",
                ));
            }
            Ok(Some(CronPayload::Agent { prompt }))
        }
        (None, Some(command)) => Ok(Some(CronPayload::Shell {
            command,
            output_format,
            timeout_seconds,
        })),
    }
}

fn parse_output_format(text: &str) -> Result<CronShellOutputFormat, UsageError> {
    CronShellOutputFormat::parse(text)
        .ok_or_else(|| UsageError::new("--output-format is wrapped or raw"))
}

fn parse_timeout(text: &str) -> Result<u32, UsageError> {
    let seconds: u32 = text
        .parse()
        .map_err(|_| UsageError::new("--timeout-seconds is not a number"))?;
    if !(30..=3_600).contains(&seconds) {
        return Err(UsageError::new(
            "--timeout-seconds must be between 30 and 3600",
        ));
    }
    Ok(seconds)
}

fn check_kind(kind: Option<CronPayloadKind>, payload: &CronPayload) -> Result<(), UsageError> {
    if let Some(kind) = kind
        && kind != payload.kind()
    {
        return Err(UsageError::new("--kind does not match the payload flags"));
    }
    Ok(())
}

/// Parse `<id>` with no other words.
fn parse_id_only(words: &[&str], subcommand: &str) -> Result<CronJobId, UsageError> {
    match words {
        [id] => parse_job_id(id, &format!("cron {subcommand}")),
        _ => Err(UsageError::new(format!(
            "usage: rsia cron {subcommand} <job_id>"
        ))),
    }
}

/// Parse `runs <id> [--limit <n>] [--cursor <c>]`.
fn parse_runs(words: &[&str]) -> Result<CronCommand, UsageError> {
    let mut id = None;
    let mut limit = None;
    let mut cursor = None;
    let mut index = 0;
    while index < words.len() {
        match words[index] {
            "--limit" => {
                let text = value(words, &mut index, "--limit")?;
                set_once(&mut limit, parse_limit(text)?, "--limit")?;
            }
            "--cursor" => {
                let text = value(words, &mut index, "--cursor")?;
                set_once(&mut cursor, text.to_owned(), "--cursor")?;
            }
            word if id.is_none() && !word.starts_with("--") => {
                id = Some(parse_job_id(word, "cron runs")?);
                index += 1;
            }
            _ => {
                return Err(UsageError::new(
                    "usage: rsia cron runs <job_id> [--limit] [--cursor]",
                ));
            }
        }
    }
    let id = id.ok_or_else(|| UsageError::new("usage: rsia cron runs <job_id>"))?;
    Ok(CronCommand::Runs { id, limit, cursor })
}

/// Build the delivery from the exclusive flags, defaulting to `session`.
fn parse_delivery(
    session_id: SessionId,
    isolated: bool,
    channel: Option<ChannelId>,
    chat: Option<String>,
    bot: Option<BotId>,
    none: bool,
    kind: CronPayloadKind,
) -> Result<CronDelivery, UsageError> {
    if none {
        if kind != CronPayloadKind::Shell {
            return Err(UsageError::new("--none is only for a shell job"));
        }
        if isolated || channel.is_some() || chat.is_some() || bot.is_some() {
            return Err(UsageError::new(
                "--none cannot be combined with another delivery flag",
            ));
        }
        return Ok(CronDelivery::None);
    }
    if kind == CronPayloadKind::Shell && isolated {
        return Err(UsageError::new("--isolated is only for an agent job"));
    }
    match (isolated, channel, chat, bot) {
        (false, None, None, None) => Ok(if kind == CronPayloadKind::Shell {
            CronDelivery::None
        } else {
            CronDelivery::Session
        }),
        (true, None, None, None) => Ok(CronDelivery::Isolated {
            parent_session_id: session_id,
        }),
        (false, Some(channel), Some(chat_id), bot_id) => Ok(CronDelivery::Channel {
            channel,
            bot_id,
            chat_id,
        }),
        (false, Some(_), None, _) => Err(UsageError::new("--channel requires --chat")),
        (false, None, Some(_), _) => Err(UsageError::new("--chat requires --channel")),
        (false, None, None, Some(_)) => Err(UsageError::new("--bot requires --channel")),
        (true, None, _, Some(_)) => Err(UsageError::new(
            "--bot requires --channel and cannot be combined with --isolated",
        )),
        (true, _, _, _) => Err(UsageError::new(
            "--isolated cannot be combined with --channel",
        )),
    }
}

/// Copy one rule flag and its value(s) into `rule_words`.
fn copy_rule_flag<'a>(
    words: &[&'a str],
    index: &mut usize,
    rule_words: &mut Vec<&'a str>,
) -> Result<(), UsageError> {
    let flag = words[*index];
    rule_words.push(flag);
    *index += 1;
    let first = current(words, index, flag)?;
    rule_words.push(first);
    if flag == "--weekly" {
        let time = current(words, index, flag)?;
        rule_words.push(time);
    }
    Ok(())
}

/// Whether `word` is one of the rule flags [`parse_rule`] consumes.
fn is_rule_flag(word: &str) -> bool {
    matches!(
        word,
        "--at" | "--in" | "--every" | "--daily" | "--weekly" | "--cron" | "--tz"
    )
}

/// Take the next word as the value of `flag`.
fn value<'a>(words: &[&'a str], index: &mut usize, flag: &str) -> Result<&'a str, UsageError> {
    let value = words
        .get(*index + 1)
        .copied()
        .ok_or_else(|| UsageError::new(format!("{flag} requires a value")))?;
    *index += 2;
    Ok(value)
}

/// Take the word at `index` as a value and advance past it.
fn current<'a>(words: &[&'a str], index: &mut usize, flag: &str) -> Result<&'a str, UsageError> {
    let value = words
        .get(*index)
        .copied()
        .ok_or_else(|| UsageError::new(format!("{flag} requires a value")))?;
    *index += 1;
    Ok(value)
}

/// Set a flag's value once, rejecting a repeat.
fn set_once<T>(slot: &mut Option<T>, value: T, flag: &str) -> Result<(), UsageError> {
    if slot.is_some() {
        return Err(UsageError::new(format!("{flag} may appear only once")));
    }
    *slot = Some(value);
    Ok(())
}

/// Parse a job id, naming the positional a script can look up.
fn parse_job_id(text: &str, context: &str) -> Result<CronJobId, UsageError> {
    CronJobId::parse(text)
        .map_err(|_| UsageError::new(format!("{context}: {text} is not a job id")))
}

/// Parse a session id.
fn parse_session(text: &str) -> Result<SessionId, UsageError> {
    SessionId::parse(text).map_err(|_| UsageError::new("--session is not a valid session id"))
}

/// Parse a page size within the protocol window.
fn parse_limit(text: &str) -> Result<u32, UsageError> {
    let limit = text
        .parse::<u32>()
        .map_err(|_| UsageError::new("--limit must be a number"))?;
    if !(1..=MAX_PAGE_LIMIT).contains(&limit) {
        return Err(UsageError::new(format!(
            "--limit must be between 1 and {MAX_PAGE_LIMIT}"
        )));
    }
    Ok(limit)
}

/// Parse `30s`, `15m`, `2h`, `1d`, or a bare number of seconds.
///
/// One unit only: a compound like `1h30m`, a sign, or a fraction is an error.
fn parse_duration(text: &str, flag: &str) -> Result<u64, UsageError> {
    let bad = || {
        UsageError::new(format!(
            "{flag} takes one unit: 30s, 15m, 2h, 1d, or a bare number of seconds"
        ))
    };
    let (digits, multiplier) = match text.as_bytes().last() {
        Some(b's') => (&text[..text.len() - 1], 1_u64),
        Some(b'm') => (&text[..text.len() - 1], 60),
        Some(b'h') => (&text[..text.len() - 1], 3_600),
        Some(b'd') => (&text[..text.len() - 1], 86_400),
        _ => (text, 1),
    };
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(bad());
    }
    let amount = digits.parse::<u64>().map_err(|_| bad())?;
    let seconds = amount
        .checked_mul(multiplier)
        .ok_or_else(|| UsageError::new(format!("{flag} is too large")))?;
    if seconds == 0 {
        return Err(bad());
    }
    Ok(seconds)
}

/// The shared usage line for the whole `cron` topic.
fn usage() -> UsageError {
    UsageError::new("usage: rsia cron <list|add|show|edit|pause|resume|remove|run|runs|status> ...")
}

/// Resolve a declared `cron` subtree into its semantic command.
pub(crate) fn resolve(
    args: super::tree::CronArgs,
    connection: &GlobalArgs,
) -> Result<CronCommand, UsageError> {
    super::entry::reject_ndjson(connection)?;
    let Some(subcommand) = args.command else {
        return Err(usage());
    };
    let words = cron_words(subcommand);
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let default = if words.first() == Some(&"add") {
        match (&connection.socket, &connection.root) {
            // An explicit socket may point at a different deployment than the
            // default data root; do not inject a value from the wrong config.
            (Some(_), None) => None,
            _ => connection
                .data_root()
                .ok()
                .and_then(|root| crate::commands::config::cron_default_time_zone(&root)),
        }
    } else {
        // Only `cron add` defaults a zone; every other subcommand leaves
        // `config.toml` unread.
        None
    };
    parse_cron_with_default(&words, process_now(), default.as_deref())
}

/// Replay a parsed `cron` subtree into the pure parser's word list.
///
/// The tree owns the surface and `clap` owns flag recognition; the pure parser
/// keeps the semantic refusals (sugar lowering, exclusive delivery, id and
/// limit checks) and their wording.
fn cron_words(tree: super::tree::CronTree) -> Vec<String> {
    fn push(words: &mut Vec<String>, flag: &str, values: &[String]) {
        for value in values {
            words.push(flag.to_string());
            words.push(value.clone());
        }
    }
    fn push_rule(words: &mut Vec<String>, rule: super::tree::CronRuleArgs) {
        push(words, "--at", &rule.at);
        push(words, "--in", &rule.after);
        push(words, "--every", &rule.every);
        push(words, "--daily", &rule.daily);
        for pair in rule.weekly.chunks(2) {
            words.push("--weekly".to_string());
            words.extend(pair.iter().cloned());
        }
        push(words, "--cron", &rule.cron);
        push(words, "--tz", &rule.tz);
    }

    let mut words = Vec::new();
    match tree {
        super::tree::CronTree::List(args) => {
            words.push("list".to_string());
            push(&mut words, "--status", &args.status);
            push(&mut words, "--session", &args.session);
            push(&mut words, "--limit", &args.limit);
            push(&mut words, "--cursor", &args.cursor);
        }
        super::tree::CronTree::Add(args) => {
            words.push("add".to_string());
            push(&mut words, "--title", &args.title);
            push(&mut words, "--prompt", &args.prompt);
            push(&mut words, "--session", &args.session);
            push_rule(&mut words, args.rule);
            if args.isolated > 0 {
                words.push("--isolated".to_string());
            }
            push(&mut words, "--channel", &args.channel);
            push(&mut words, "--chat", &args.chat);
            push(&mut words, "--bot", &args.bot);
            if args.paused > 0 {
                words.push("--paused".to_string());
            }
        }
        super::tree::CronTree::Edit(args) => {
            words.push("edit".to_string());
            words.extend(args.words);
            push(&mut words, "--revision", &args.revision);
            push(&mut words, "--title", &args.title);
            push(&mut words, "--prompt", &args.prompt);
            push_rule(&mut words, args.rule);
        }
        super::tree::CronTree::Show(args) => {
            words.push("show".to_string());
            words.extend(args.words);
        }
        super::tree::CronTree::Pause(args) => {
            words.push("pause".to_string());
            words.extend(args.words);
        }
        super::tree::CronTree::Resume(args) => {
            words.push("resume".to_string());
            words.extend(args.words);
        }
        super::tree::CronTree::Remove(args) => {
            words.push("remove".to_string());
            words.extend(args.words);
        }
        super::tree::CronTree::Run(args) => {
            words.push("run".to_string());
            words.extend(args.words);
        }
        super::tree::CronTree::Runs(args) => {
            words.push("runs".to_string());
            words.extend(args.words);
            push(&mut words, "--limit", &args.limit);
            push(&mut words, "--cursor", &args.cursor);
        }
        super::tree::CronTree::Status(_) => words.push("status".to_string()),
    }
    words
}

/// The process clock as protocol milliseconds.
fn process_now() -> Timestamp {
    let millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_millis()).ok())
        .unwrap_or_default();
    Timestamp::from_millis(millis)
}

/// The usage line for a malformed rule source.
fn rule_usage() -> UsageError {
    UsageError::new("exactly one of --at, --in, --every, --daily, --weekly, or --cron is required")
}

/// The usage line for `cron add`.
fn add_usage() -> UsageError {
    UsageError::new(
        "usage: rsia cron add --title <t> --prompt <p> --session <id> \
         <--at|--in|--every|--daily|--weekly|--cron> [--isolated|--channel <c> --chat <id>] [--paused]",
    )
}

/// The usage line for `cron edit`.
fn edit_usage() -> UsageError {
    UsageError::new(
        "usage: rsia cron edit <job_id> --revision <n> [--title <t>] [--prompt <p>] \
         [<--at|--in|--every|--daily|--weekly|--cron>]",
    )
}

/// Lower `--in` to an absolute instant, mirroring the kernel's `sugar_after`.
fn sugar_after(now: Timestamp, seconds: u64) -> Result<CronRule, UsageError> {
    if !(1..=MAX_AFTER_SECONDS).contains(&seconds) {
        return Err(UsageError::new(format!(
            "--in after_seconds: must be between 1 and {MAX_AFTER_SECONDS}"
        )));
    }
    let millis = i64::try_from(seconds)
        .ok()
        .and_then(|seconds| seconds.checked_mul(1_000))
        .and_then(|millis| now.as_millis().checked_add(millis))
        .ok_or_else(|| UsageError::new("--in after_seconds: is too far in the future"))?;
    let at = JiffTimestamp::from_millisecond(millis)
        .map_err(|_| UsageError::new("--in after_seconds: is not a representable instant"))?
        .to_string();
    Ok(CronRule::At { at })
}

/// Format Unix milliseconds as RFC 3339 UTC, or `None` when unrepresentable.
pub(crate) fn rfc3339(millis: i64) -> Option<String> {
    JiffTimestamp::from_millisecond(millis)
        .ok()
        .map(|instant| instant.to_string())
}

/// Lower one wall-clock time to `M H * * *`.
fn daily_expression(time: &str) -> Result<String, UsageError> {
    let (hour, minute) = parse_wall_clock(time)?;
    Ok(format!("{minute} {hour} * * *"))
}

/// Lower a day list and wall-clock time to `M H * * D`.
fn weekly_expression(days: &str, time: &str) -> Result<String, UsageError> {
    let (hour, minute) = parse_wall_clock(time)?;
    let mut ordinals = Vec::new();
    for day in days.split(',') {
        let day = day.trim().to_ascii_lowercase();
        let ordinal = match day.as_str() {
            "sun" => 0,
            "mon" => 1,
            "tue" => 2,
            "wed" => 3,
            "thu" => 4,
            "fri" => 5,
            "sat" => 6,
            "" => {
                return Err(UsageError::new(
                    "day_of_week: has an empty day; expected `mon`..`sun` or `0`..`6`",
                ));
            }
            other => other.parse::<u8>().map_err(|_| {
                UsageError::new(format!(
                    "day_of_week: `{other}` is not `mon`..`sun` or `0`..`6`"
                ))
            })?,
        };
        if ordinal > 6 {
            return Err(UsageError::new(format!(
                "day_of_week: `{ordinal}` is out of range 0..=6"
            )));
        }
        ordinals.push(ordinal);
    }
    ordinals.sort_unstable();
    ordinals.dedup();
    let days = ordinals
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join(",");
    Ok(format!("{minute} {hour} * * {days}"))
}

/// Parse `HH:mm` or `HH:mm:ss` into an hour and a minute.
fn parse_wall_clock(time: &str) -> Result<(u8, u8), UsageError> {
    let bad = || {
        UsageError::new(format!(
            "time: `{time}` is not an `HH:mm` or `HH:mm:ss` wall-clock time"
        ))
    };
    let parts: Vec<&str> = time.trim().split(':').collect();
    if !(2..=3).contains(&parts.len()) || parts.iter().any(|part| part.len() > 2) {
        return Err(bad());
    }
    let mut numbers = parts.iter().map(|part| {
        if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(bad());
        }
        part.parse::<u8>().map_err(|_| bad())
    });
    let hour = numbers.next().ok_or_else(bad)??;
    let minute = numbers.next().ok_or_else(bad)??;
    let second = numbers.next().transpose()?.unwrap_or(0);
    if hour > 23 || minute > 59 || second != 0 {
        return Err(bad());
    }
    Ok((hour, minute))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SESSION: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1B";

    fn now() -> Timestamp {
        Timestamp::from_millis(1_793_232_000_000)
    }

    fn session() -> SessionId {
        SessionId::parse(SESSION).unwrap()
    }

    fn add(extra: &[&str]) -> Result<CronCommand, UsageError> {
        let mut words = vec![
            "--title",
            "Reminder",
            "--prompt",
            "drink water",
            "--session",
            SESSION,
        ];
        words.extend_from_slice(extra);
        let words: Vec<&str> = words;
        parse_cron(
            &{
                let mut full = vec!["add"];
                full.extend_from_slice(&words);
                full
            },
            now(),
        )
    }

    fn add_words(words: &[&str]) -> Result<CronCommand, UsageError> {
        let mut full = vec!["add"];
        full.extend_from_slice(words);
        parse_cron(&full, now())
    }

    #[test]
    fn a_command_builds_a_shell_payload_and_defaults_to_no_delivery() {
        assert_eq!(
            add_words(&[
                "--title",
                "Disk",
                "--command",
                "df -h",
                "--session",
                SESSION,
                "--every",
                "60s",
            ]),
            Ok(CronCommand::Add(CronAddOptions {
                title: "Disk".into(),
                payload: CronPayload::Shell {
                    command: "df -h".into(),
                    output_format: None,
                    timeout_seconds: None,
                },
                session_id: session(),
                rule: CronRule::Every { every_seconds: 60 },
                delivery: CronDelivery::None,
                paused: false,
            }))
        );
    }

    #[test]
    fn shell_and_agent_flags_are_exclusive() {
        let base = ["--title", "Disk", "--session", SESSION, "--every", "60s"];
        let with = |extra: &[&str]| {
            let mut words = base.to_vec();
            words.extend_from_slice(extra);
            add_words(&words)
        };
        assert!(
            with(&[
                "--command",
                "df -h",
                "--channel",
                "telegram",
                "--chat",
                "42"
            ])
            .is_ok()
        );
        assert!(with(&["--command", "df -h", "--isolated"]).is_err());
        assert!(with(&["--prompt", "p", "--none"]).is_err());
        assert!(with(&["--command", "df -h", "--prompt", "p"]).is_err());
    }

    #[test]
    fn shell_output_flags_require_a_command() {
        let error = add_words(&[
            "--title",
            "Disk",
            "--prompt",
            "p",
            "--session",
            SESSION,
            "--every",
            "60s",
            "--timeout-seconds",
            "30",
        ])
        .unwrap_err();
        assert!(error.to_string().contains("--command"), "{error}");
        assert!(
            add_words(&[
                "--title",
                "Disk",
                "--command",
                "df -h",
                "--session",
                SESSION,
                "--every",
                "60s",
                "--timeout-seconds",
                "30",
                "--output-format",
                "raw",
            ])
            .is_ok()
        );
    }

    #[test]
    fn the_kind_filter_is_parsed() {
        assert_eq!(
            parse_cron(&["list", "--kind", "shell"], now()),
            Ok(CronCommand::List {
                status: None,
                payload_kind: Some(CronPayloadKind::Shell),
                session_id: None,
                limit: DEFAULT_PAGE_LIMIT,
                cursor: None,
            })
        );
        assert!(parse_cron(&["list", "--kind", "robot"], now()).is_err());
    }

    #[test]
    fn rule_flags_degrade_to_kernel_forms() {
        let now = now();
        assert_eq!(
            parse_rule(&["--in", "2h"], now),
            Ok(CronRule::At {
                at: "2026-10-29T02:00:00Z".into()
            })
        );
        assert_eq!(
            parse_rule(&["--every", "90s"], now),
            Ok(CronRule::Every { every_seconds: 90 })
        );
        assert_eq!(
            parse_rule(&["--daily", "09:00:00", "--tz", "Asia/Shanghai"], now),
            Ok(CronRule::Cron {
                expression: "0 9 * * *".into(),
                time_zone: "Asia/Shanghai".into()
            })
        );
        assert_eq!(
            parse_rule(
                &["--weekly", "mon,wed", "09:00:00", "--tz", "Asia/Shanghai"],
                now
            ),
            Ok(CronRule::Cron {
                expression: "0 9 * * 1,3".into(),
                time_zone: "Asia/Shanghai".into()
            })
        );
        assert!(parse_rule(&["--cron", "0 9 * * *"], now).is_err());
        assert_eq!(
            parse_rule(&["--cron", " 0 9 * * * ", "--tz", "UTC"], now),
            Ok(CronRule::Cron {
                expression: "0 9 * * *".into(),
                time_zone: "UTC".into()
            })
        );
    }

    #[test]
    fn exactly_one_rule_source_is_required() {
        let now = now();
        assert!(parse_rule(&[], now).is_err());
        assert!(parse_rule(&["--in", "1h", "--every", "60s"], now).is_err());
        assert!(parse_rule(&["--every", "59s"], now).is_err());
        assert!(parse_rule(&["--in", "1h30m"], now).is_err());
        assert!(parse_rule(&["--daily", "25:00:00", "--tz", "UTC"], now).is_err());
        assert!(parse_rule(&["--daily", "09:00:00"], now).is_err());
        assert!(parse_rule(&["--weekly", "funday", "09:00:00", "--tz", "UTC"], now).is_err());
        assert!(parse_rule(&["--in", "0"], now).is_err());
        assert!(parse_rule(&["--every", "1h30m"], now).is_err());
        assert!(parse_rule(&["--in", "1.5h"], now).is_err());
        assert!(parse_rule(&["--at", "  "], now).is_err());
    }

    #[test]
    fn delivery_flags_are_exclusive() {
        assert_eq!(
            add(&["--every", "60s"]),
            Ok(CronCommand::Add(CronAddOptions {
                title: "Reminder".into(),
                payload: CronPayload::Agent {
                    prompt: "drink water".into()
                },
                session_id: session(),
                rule: CronRule::Every { every_seconds: 60 },
                delivery: CronDelivery::Session,
                paused: false,
            }))
        );
        assert_eq!(
            add(&["--every", "60s", "--isolated"]),
            Ok(CronCommand::Add(CronAddOptions {
                title: "Reminder".into(),
                payload: CronPayload::Agent {
                    prompt: "drink water".into()
                },
                session_id: session(),
                rule: CronRule::Every { every_seconds: 60 },
                delivery: CronDelivery::Isolated {
                    parent_session_id: session()
                },
                paused: false,
            }))
        );
        assert!(matches!(
            add(&["--every", "60s", "--channel", "telegram", "--chat", "42"]),
            Ok(CronCommand::Add(CronAddOptions {
                delivery: CronDelivery::Channel { .. },
                ..
            }))
        ));
        assert!(
            add(&[
                "--every",
                "60s",
                "--isolated",
                "--channel",
                "telegram",
                "--chat",
                "42"
            ])
            .is_err()
        );
        assert!(add(&["--every", "60s", "--chat", "42"]).is_err());
        assert!(add(&["--every", "60s", "--channel", "telegram"]).is_err());
        assert!(add(&["--every", "60s", "--bot", "pa"]).is_err());
        let error = add(&["--every", "60s", "--isolated", "--bot", "pa"]).unwrap_err();
        assert!(error.to_string().contains("--bot"), "{error}");
    }

    #[test]
    fn add_requires_title_prompt_and_session() {
        let now = now();
        let base = ["add", "--every", "60s"];
        assert!(parse_cron(&base, now).is_err());
        assert!(
            parse_cron(
                &[
                    "add",
                    "--prompt",
                    "p",
                    "--session",
                    SESSION,
                    "--every",
                    "60s"
                ],
                now
            )
            .is_err()
        );
        assert!(
            parse_cron(
                &[
                    "add",
                    "--title",
                    "t",
                    "--session",
                    SESSION,
                    "--every",
                    "60s"
                ],
                now
            )
            .is_err()
        );
        assert!(
            parse_cron(
                &["add", "--title", "t", "--prompt", "p", "--every", "60s"],
                now
            )
            .is_err()
        );
        assert!(
            parse_cron(
                &[
                    "add",
                    "--title",
                    "t",
                    "--prompt",
                    "p",
                    "--session",
                    "not-a-session",
                    "--every",
                    "60s"
                ],
                now
            )
            .is_err()
        );
    }

    #[test]
    fn weekly_days_are_normalised() {
        let now = now();
        assert_eq!(
            parse_rule(&["--weekly", "wed,mon,wed", "09:00:00", "--tz", "UTC"], now),
            Ok(CronRule::Cron {
                expression: "0 9 * * 1,3".into(),
                time_zone: "UTC".into()
            })
        );
        assert_eq!(
            parse_rule(&["--weekly", "sun", "09:00:00", "--tz", "UTC"], now),
            Ok(CronRule::Cron {
                expression: "0 9 * * 0".into(),
                time_zone: "UTC".into()
            })
        );
        assert!(parse_rule(&["--weekly", "7", "09:00:00", "--tz", "UTC"], now).is_err());
    }

    #[test]
    fn every_and_in_accept_bare_seconds() {
        let now = now();
        assert_eq!(
            parse_rule(&["--every", "60"], now),
            Ok(CronRule::Every { every_seconds: 60 })
        );
        assert_eq!(
            parse_rule(&["--in", "600"], now),
            Ok(CronRule::At {
                at: "2026-10-29T00:10:00Z".into()
            })
        );
    }

    #[test]
    fn edit_requires_a_revision() {
        let now = now();
        let id = "01JCE7Y8Z6QK4M2N8V3T5B9X1B";
        assert!(parse_cron(&["edit", id, "--title", "t"], now).is_err());
        assert!(matches!(
            parse_cron(&["edit", id, "--revision", "3", "--title", "t"], now),
            Ok(CronCommand::Edit(CronEditOptions { revision: 3, .. }))
        ));
        assert!(parse_cron(&["edit", "--revision", "3"], now).is_err());
        assert!(parse_cron(&["edit", id, "--revision", "x"], now).is_err());
        assert!(parse_cron(&["edit", id, "--revision", "1", "--every", "30s"], now).is_err());
    }

    #[test]
    fn at_accepts_an_offset_instant() {
        assert_eq!(
            parse_rule(&["--at", "2026-10-29T09:00:00+08:00"], now()),
            Ok(CronRule::At {
                at: "2026-10-29T09:00:00+08:00".into()
            })
        );
    }

    #[test]
    fn duplicate_and_misplaced_flags_are_usage_errors() {
        let now = now();
        assert!(
            parse_cron(&["list", "--limit", "1", "--limit", "2"], now).is_err(),
            "a repeated --limit is refused"
        );
        assert!(
            parse_cron(
                &[
                    "runs",
                    "01JCE7Y8Z6QK4M2N8V3T5B9X1B",
                    "--limit",
                    "1",
                    "--limit",
                    "2"
                ],
                now
            )
            .is_err()
        );
        assert!(
            parse_rule(&["--at", "2026-10-29T00:00:00Z", "--tz", "UTC"], now).is_err(),
            "--tz belongs to the cron forms"
        );
        let error = parse_rule(&["--in", "31536001"], now).unwrap_err();
        assert!(error.to_string().starts_with("--in "), "{error}");
        let error = parse_cron(&["edit", "not-an-id", "--revision", "1"], now).unwrap_err();
        assert!(error.to_string().starts_with("cron edit:"), "{error}");
        let error = parse_cron(&["show", "not-an-id"], now).unwrap_err();
        assert!(error.to_string().starts_with("cron show:"), "{error}");
    }

    #[test]
    fn the_create_entry_injects_the_default_but_edit_does_not() {
        let default = Some("Asia/Shanghai");
        let added = parse_cron_with_default(
            &[
                "add",
                "--title",
                "daily",
                "--prompt",
                "ping",
                "--session",
                SESSION,
                "--daily",
                "09:00",
            ],
            now(),
            default,
        )
        .expect("the default fills the missing --tz");
        match added {
            CronCommand::Add(options) => assert_eq!(
                options.rule,
                CronRule::Cron {
                    expression: "0 9 * * *".into(),
                    time_zone: "Asia/Shanghai".into(),
                }
            ),
            other => panic!("expected add, got {other:?}"),
        }

        let explicit = parse_cron_with_default(
            &[
                "add",
                "--title",
                "daily",
                "--prompt",
                "ping",
                "--session",
                SESSION,
                "--daily",
                "09:00",
                "--tz",
                "America/New_York",
            ],
            now(),
            default,
        )
        .expect("explicit --tz wins");
        match explicit {
            CronCommand::Add(options) => assert_eq!(
                options.rule,
                CronRule::Cron {
                    expression: "0 9 * * *".into(),
                    time_zone: "America/New_York".into(),
                }
            ),
            other => panic!("expected add, got {other:?}"),
        }

        let edit = parse_cron_with_default(
            &["edit", SESSION, "--revision", "1", "--daily", "09:00"],
            now(),
            default,
        );
        assert!(edit.is_err(), "edit must never inject the default");
        assert!(edit.unwrap_err().to_string().contains("--tz"));
    }

    #[test]
    fn an_explicit_empty_zone_is_not_treated_as_missing() {
        let error = parse_cron_with_default(
            &[
                "add",
                "--title",
                "daily",
                "--prompt",
                "ping",
                "--session",
                SESSION,
                "--daily",
                "09:00",
                "--tz",
                "",
            ],
            now(),
            Some("Asia/Shanghai"),
        )
        .expect_err("an explicit empty zone is rejected");
        assert!(error.to_string().contains("--tz must not be empty"));
    }
}
