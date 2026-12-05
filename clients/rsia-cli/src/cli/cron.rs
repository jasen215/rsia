//! Parsing for `rsia cron ...` (spec 130 §2, §3.1).
//!
//! [`super::tree`] owns flag recognition and help; [`resolve`] lowers the
//! declared fields to [`CronCommand`]. The rule flags are sugar over the three
//! kernel forms: `--at` and `--cron` pass through, while `--in`, `--daily`,
//! and `--weekly` are lowered here. [`rule_from_tree`] never reads the clock:
//! the caller passes `now`, so every test is deterministic.

use jiff::Timestamp as JiffTimestamp;
use rsia_protocol::{
    BotId, ChannelId, CronDelivery, CronJobId, CronJobStatus, CronPayload, CronPayloadKind,
    CronRule, CronShellOutputFormat, SessionId, Timestamp,
};

use super::GlobalArgs;
use super::UsageError;
use super::tree::{
    CronAddArgs, CronArgs, CronEditArgs, CronIdArgs, CronListArgs, CronRuleArgs, CronRunsArgs,
    CronStatusArgs, CronTree,
};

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
    /// `cron add --title <t> <--prompt <p>|--command <c>> --session <id> <rule>
    /// [--output-format <f>] [--timeout-seconds <n>] [--kind <k>] [delivery]
    /// [--none] [--paused]`.
    Add(CronAddOptions),
    /// `cron show <id>`.
    Show {
        /// The job to read.
        id: CronJobId,
    },
    /// `cron edit <id> --revision <n> [--title] [--prompt|--command]
    /// [--output-format] [--timeout-seconds] [--kind] [rule]`.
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

/// Take the only value of a repeatable flag, rejecting a repeat.
///
/// The cron surface keeps its own `may appear only once` wording (D3), so this
/// deliberately does not reuse `global::one`.
fn one<T: Clone>(values: impl AsRef<[T]>, flag: &str) -> Result<Option<T>, UsageError> {
    let values = values.as_ref();
    if values.len() > 1 {
        return Err(UsageError::new(format!("{flag} may appear only once")));
    }
    Ok(values.first().cloned())
}

/// Take the required value of a repeatable flag.
fn required<T: Clone>(values: impl AsRef<[T]>, flag: &str, message: &str) -> Result<T, UsageError> {
    one(values, flag)?.ok_or_else(|| UsageError::new(message))
}

/// Lower the declared rule fields to one kernel [`CronRule`].
///
/// Exactly one of `--at`, `--in`, `--every`, `--daily`, `--weekly`, and
/// `--cron` is required. `--daily`, `--weekly`, and `--cron` also require
/// `--tz`, unless the caller supplies a default.
///
/// # Errors
///
/// Returns [`UsageError`] for a zero or multiple sources, a bad duration or
/// wall-clock time, an unknown day name, and a missing time zone.
fn rule_from_tree(
    args: CronRuleArgs,
    now: Timestamp,
    default_time_zone: Option<&str>,
) -> Result<CronRule, UsageError> {
    let CronRuleArgs {
        at,
        after,
        every,
        daily,
        weekly,
        cron,
        tz,
    } = args;
    let at = one(&at, "--at")?.map(|text| text.trim().to_owned());
    let after = match one(&after, "--in")? {
        Some(text) => Some(parse_duration(&text, "--in")?),
        None => None,
    };
    let every = match one(&every, "--every")? {
        Some(text) => Some(parse_duration(&text, "--every")?),
        None => None,
    };
    let daily = one(&daily, "--daily")?;
    let weekly = match weekly.as_slice() {
        [] => None,
        [days, time] => Some((days.as_str(), time.as_str())),
        _ => return Err(UsageError::new("--weekly may appear only once")),
    };
    let expression = one(&cron, "--cron")?.map(|text| text.trim().to_owned());
    let time_zone = one(&tz, "--tz")?.map(|text| text.trim().to_owned());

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
            weekly_expression(days, time).map_err(|error| UsageError::new(error.to_string()))?;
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

/// Lower the declared `cron list` fields to the semantic command.
fn list_from_tree(args: CronListArgs) -> Result<CronCommand, UsageError> {
    let CronListArgs {
        status,
        kind,
        session,
        limit,
        cursor,
    } = args;
    let status = match one(&status, "--status")? {
        Some(text) => Some(CronJobStatus::parse(&text).ok_or_else(|| {
            UsageError::new("--status is active, paused, completed, or cancelled")
        })?),
        None => None,
    };
    let payload_kind = match one(&kind, "--kind")? {
        Some(text) => Some(
            CronPayloadKind::parse(&text)
                .ok_or_else(|| UsageError::new("--kind is agent or shell"))?,
        ),
        None => None,
    };
    let session_id = match one(&session, "--session")? {
        Some(text) => Some(parse_session(&text)?),
        None => None,
    };
    let limit = match one(&limit, "--limit")? {
        Some(text) => parse_limit(&text)?,
        None => DEFAULT_PAGE_LIMIT,
    };
    let cursor = one(&cursor, "--cursor")?;
    Ok(CronCommand::List {
        status,
        payload_kind,
        session_id,
        limit,
        cursor,
    })
}

/// Lower the declared `cron add` fields to the semantic command.
fn add_from_tree(
    args: CronAddArgs,
    now: Timestamp,
    default_time_zone: Option<&str>,
) -> Result<CronCommand, UsageError> {
    let CronAddArgs {
        title,
        prompt,
        command,
        output_format,
        timeout_seconds,
        kind,
        session,
        rule,
        isolated,
        channel,
        chat,
        bot,
        none,
        paused,
    } = args;
    let title = required(&title, "--title", "cron add requires --title")?;
    let session_id = required(&session, "--session", "cron add requires --session")?;
    let session_id = parse_session(&session_id)?;
    let prompt = one(&prompt, "--prompt")?;
    let command = one(&command, "--command")?;
    let (output_format, timeout_seconds, kind) =
        parse_payload_flags(output_format, timeout_seconds, kind)?;
    let channel = match one(&channel, "--channel")? {
        Some(text) => Some(
            ChannelId::parse(&text)
                .map_err(|_| UsageError::new("--channel is not a valid channel id"))?,
        ),
        None => None,
    };
    let chat = one(&chat, "--chat")?;
    let bot = match one(&bot, "--bot")? {
        Some(text) => {
            Some(BotId::parse(&text).map_err(|_| UsageError::new("--bot is not a valid bot id"))?)
        }
        None => None,
    };
    let payload = parse_payload(prompt, command, output_format, timeout_seconds)?
        .ok_or_else(|| UsageError::new("cron add requires --prompt or --command"))?;
    check_kind(kind, &payload)?;
    let rule = rule_from_tree(rule, now, default_time_zone)?;
    let delivery = parse_delivery(
        session_id,
        isolated > 0,
        channel,
        chat,
        bot,
        none > 0,
        payload.kind(),
    )?;
    Ok(CronCommand::Add(CronAddOptions {
        title,
        payload,
        session_id,
        rule,
        delivery,
        paused: paused > 0,
    }))
}

/// Lower the declared `cron edit` fields to the semantic command.
fn edit_from_tree(args: CronEditArgs, now: Timestamp) -> Result<CronCommand, UsageError> {
    let CronEditArgs {
        words,
        revision,
        title,
        prompt,
        command,
        output_format,
        timeout_seconds,
        kind,
        rule,
    } = args;
    let id = match words.as_slice() {
        [id] => parse_job_id(id, "cron edit")?,
        [] => return Err(UsageError::new("cron edit requires a job id")),
        _ => return Err(edit_usage()),
    };
    let revision = required(&revision, "--revision", "cron edit requires --revision")?;
    let revision = revision
        .parse::<u32>()
        .map_err(|_| UsageError::new("--revision is not a number"))?;
    let title = one(&title, "--title")?;
    let prompt = one(&prompt, "--prompt")?;
    let command = one(&command, "--command")?;
    let (output_format, timeout_seconds, kind) =
        parse_payload_flags(output_format, timeout_seconds, kind)?;
    let payload = parse_payload(prompt, command, output_format, timeout_seconds)?;
    if let Some(payload) = payload.as_ref() {
        check_kind(kind, payload)?;
    } else if kind.is_some() {
        return Err(UsageError::new("--kind requires --prompt or --command"));
    }
    let rule = if rule.is_empty() {
        None
    } else {
        Some(rule_from_tree(rule, now, None)?)
    };
    Ok(CronCommand::Edit(CronEditOptions {
        id,
        revision,
        title,
        payload,
        rule,
    }))
}

/// The parsed flags that shape a payload.
type PayloadFlags = (
    Option<CronShellOutputFormat>,
    Option<u32>,
    Option<CronPayloadKind>,
);

/// Lower the flags that shape a payload.
fn parse_payload_flags(
    output_format: Vec<String>,
    timeout_seconds: Vec<String>,
    kind: Vec<String>,
) -> Result<PayloadFlags, UsageError> {
    let output_format = match one(&output_format, "--output-format")? {
        Some(text) => Some(parse_output_format(&text)?),
        None => None,
    };
    let timeout_seconds = match one(&timeout_seconds, "--timeout-seconds")? {
        Some(text) => Some(parse_timeout(&text)?),
        None => None,
    };
    let kind = match one(&kind, "--kind")? {
        Some(text) => Some(
            CronPayloadKind::parse(&text)
                .ok_or_else(|| UsageError::new("--kind is agent or shell"))?,
        ),
        None => None,
    };
    Ok((output_format, timeout_seconds, kind))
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

/// Lower the declared id-only verb to its job id.
fn id_from_tree(args: CronIdArgs, subcommand: &str) -> Result<CronJobId, UsageError> {
    let CronIdArgs { words } = args;
    match words.as_slice() {
        [id] => parse_job_id(id, &format!("cron {subcommand}")),
        _ => Err(UsageError::new(format!(
            "usage: rsia cron {subcommand} <job_id>"
        ))),
    }
}

/// Lower the declared `cron runs` fields to the semantic command.
fn runs_from_tree(args: CronRunsArgs) -> Result<CronCommand, UsageError> {
    let CronRunsArgs {
        words,
        limit,
        cursor,
    } = args;
    let id = match words.as_slice() {
        [id] => parse_job_id(id, "cron runs")?,
        [] => return Err(UsageError::new("usage: rsia cron runs <job_id>")),
        _ => {
            return Err(UsageError::new(
                "usage: rsia cron runs <job_id> [--limit] [--cursor]",
            ));
        }
    };
    let limit = match one(&limit, "--limit")? {
        Some(text) => Some(parse_limit(&text)?),
        None => None,
    };
    let cursor = one(&cursor, "--cursor")?;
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
pub(crate) fn resolve(args: CronArgs, connection: &GlobalArgs) -> Result<CronCommand, UsageError> {
    super::entry::reject_ndjson(connection)?;
    let Some(subcommand) = args.command else {
        return Err(usage());
    };
    match subcommand {
        CronTree::List(args) => list_from_tree(args),
        CronTree::Add(args) => {
            let default = if args.rule.needs_default_time_zone() {
                match (&connection.socket, &connection.root) {
                    // An explicit --socket may point at a different deployment.
                    (Some(_), None) => None,
                    _ => connection
                        .data_root()
                        .ok()
                        .and_then(|root| crate::commands::config::cron_default_time_zone(&root)),
                }
            } else {
                None
            };
            add_from_tree(args, process_now(), default.as_deref())
        }
        CronTree::Show(args) => id_from_tree(args, "show").map(|id| CronCommand::Show { id }),
        CronTree::Edit(args) => edit_from_tree(args, process_now()),
        CronTree::Pause(args) => id_from_tree(args, "pause").map(|id| CronCommand::Pause { id }),
        CronTree::Resume(args) => id_from_tree(args, "resume").map(|id| CronCommand::Resume { id }),
        CronTree::Remove(args) => id_from_tree(args, "remove").map(|id| CronCommand::Remove { id }),
        CronTree::Run(args) => id_from_tree(args, "run").map(|id| CronCommand::Run { id }),
        CronTree::Runs(args) => runs_from_tree(args),
        CronTree::Status(CronStatusArgs {}) => Ok(CronCommand::Status),
    }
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
    use crate::cli::{Command, parse_args};

    const SESSION: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1B";
    const JOB: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1B";

    fn now() -> Timestamp {
        Timestamp::from_millis(1_793_232_000_000)
    }

    fn session() -> SessionId {
        SessionId::parse(SESSION).unwrap()
    }

    fn parsed(words: &[&str]) -> Result<CronCommand, UsageError> {
        let argv =
            std::iter::once("cron".to_owned()).chain(words.iter().map(|word| (*word).to_owned()));
        match parse_args(argv) {
            Ok(Command::Cron { command, .. }) => Ok(command),
            Ok(other) => panic!("expected a cron command, got {other:?}"),
            Err(error) => Err(error),
        }
    }

    fn message(words: &[&str]) -> String {
        match parsed(words) {
            Ok(other) => panic!("expected a refusal for {words:?}, got {other:?}"),
            Err(error) => error.to_string(),
        }
    }

    fn rule_tree(words: &[&str]) -> CronRuleArgs {
        let mut args = CronRuleArgs::default();
        let mut index = 0;
        while index < words.len() {
            let flag = words[index];
            index += 1;
            let slot = match flag {
                "--at" => &mut args.at,
                "--in" => &mut args.after,
                "--every" => &mut args.every,
                "--daily" => &mut args.daily,
                "--weekly" => &mut args.weekly,
                "--cron" => &mut args.cron,
                "--tz" => &mut args.tz,
                other => panic!("unknown rule flag {other}"),
            };
            slot.push(words[index].to_owned());
            index += 1;
            if flag == "--weekly" {
                slot.push(words[index].to_owned());
                index += 1;
            }
        }
        args
    }

    fn rule(words: &[&str]) -> Result<CronRule, UsageError> {
        rule_from_tree(rule_tree(words), now(), None)
    }

    fn add(extra: &[&str]) -> Result<CronCommand, UsageError> {
        let mut words = vec![
            "add",
            "--title",
            "Reminder",
            "--prompt",
            "drink water",
            "--session",
            SESSION,
        ];
        words.extend_from_slice(extra);
        parsed(&words)
    }

    fn add_words(words: &[&str]) -> Result<CronCommand, UsageError> {
        let mut full = vec!["add"];
        full.extend_from_slice(words);
        parsed(&full)
    }

    #[test]
    fn the_documented_cron_refusals_keep_their_text() {
        let base = ["add", "--title", "t", "--prompt", "p", "--session", SESSION];
        let with = |extra: &[&str]| {
            let mut words = base.to_vec();
            words.extend_from_slice(extra);
            message(&words)
        };
        let shell = |extra: &[&str]| {
            let mut words = vec![
                "add",
                "--title",
                "t",
                "--session",
                SESSION,
                "--command",
                "df -h",
                "--every",
                "60s",
            ];
            words.extend_from_slice(extra);
            message(&words)
        };

        assert_eq!(
            message(&[]),
            "usage: rsia cron <list|add|show|edit|pause|resume|remove|run|runs|status> ..."
        );
        assert_eq!(
            with(&[]),
            "exactly one of --at, --in, --every, --daily, --weekly, or --cron is required"
        );
        assert_eq!(
            with(&["--at", "2026-10-29T00:00:00Z", "--in", "1h"]),
            "exactly one of --at, --in, --every, --daily, --weekly, or --cron is required"
        );
        assert_eq!(
            message(&["add", "--every", "60s"]),
            "cron add requires --title"
        );
        assert_eq!(
            message(&["add", "--title", "t", "--prompt", "p", "--every", "60s"]),
            "cron add requires --session"
        );
        assert_eq!(
            message(&[
                "add",
                "--title",
                "t",
                "--session",
                SESSION,
                "--every",
                "60s",
            ]),
            "cron add requires --prompt or --command"
        );
        assert_eq!(
            message(&[
                "add",
                "--title",
                "t",
                "--prompt",
                "p",
                "--command",
                "df -h",
                "--session",
                SESSION,
                "--every",
                "60s",
            ]),
            "--prompt and --command are exclusive"
        );
        assert_eq!(
            with(&["--every", "60s", "--timeout-seconds", "30"]),
            "--output-format and --timeout-seconds require --command"
        );
        assert_eq!(
            shell(&["--output-format", "json"]),
            "--output-format is wrapped or raw"
        );
        assert_eq!(
            shell(&["--timeout-seconds", "abc"]),
            "--timeout-seconds is not a number"
        );
        assert_eq!(
            shell(&["--timeout-seconds", "5"]),
            "--timeout-seconds must be between 30 and 3600"
        );
        assert_eq!(shell(&["--kind", "robot"]), "--kind is agent or shell");
        assert_eq!(
            message(&["list", "--kind", "robot"]),
            "--kind is agent or shell"
        );
        assert_eq!(
            shell(&["--kind", "agent"]),
            "--kind does not match the payload flags"
        );
        assert_eq!(
            message(&["edit", JOB, "--revision", "1", "--kind", "shell"]),
            "--kind requires --prompt or --command"
        );
        assert_eq!(
            message(&[
                "add",
                "--title",
                "t",
                "--prompt",
                "p",
                "--session",
                "nope",
                "--every",
                "60s",
            ]),
            "--session is not a valid session id"
        );
        assert_eq!(
            message(&["edit", "--revision", "1"]),
            "cron edit requires a job id"
        );
        assert_eq!(message(&["edit", JOB]), "cron edit requires --revision");
        assert_eq!(
            message(&["edit", JOB, "--revision", "x"]),
            "--revision is not a number"
        );
        for verb in ["show", "pause", "resume", "remove", "run"] {
            assert_eq!(
                message(&[verb]),
                format!("usage: rsia cron {verb} <job_id>")
            );
            assert_eq!(
                message(&[verb, JOB, JOB]),
                format!("usage: rsia cron {verb} <job_id>")
            );
            assert_eq!(
                message(&[verb, "nope"]),
                format!("cron {verb}: nope is not a job id")
            );
        }
        assert_eq!(
            message(&["edit", JOB, JOB, "--revision", "1"]),
            "usage: rsia cron edit <job_id> --revision <n> [--title <t>] [--prompt <p>] [<--at|--in|--every|--daily|--weekly|--cron>]"
        );
        assert_eq!(message(&["runs"]), "usage: rsia cron runs <job_id>");
        assert_eq!(
            message(&["runs", JOB, JOB]),
            "usage: rsia cron runs <job_id> [--limit] [--cursor]"
        );
        assert_eq!(
            message(&["runs", "nope"]),
            "cron runs: nope is not a job id"
        );
        assert_eq!(
            message(&["list", "--status", "robot"]),
            "--status is active, paused, completed, or cancelled"
        );
        assert_eq!(
            message(&["list", "--limit", "abc"]),
            "--limit must be a number"
        );
        assert_eq!(
            message(&["list", "--limit", "101"]),
            "--limit must be between 1 and 100"
        );
        assert_eq!(
            message(&["list", "--limit", "1", "--limit", "2"]),
            "--limit may appear only once"
        );
        assert_eq!(
            message(&[
                "add",
                "--title",
                "t",
                "--title",
                "t2",
                "--prompt",
                "p",
                "--session",
                SESSION,
                "--every",
                "60s",
            ]),
            "--title may appear only once"
        );
        assert_eq!(
            message(&[
                "add",
                "--title",
                "t",
                "--session",
                SESSION,
                "--command",
                "df -h",
                "--command",
                "ls",
                "--every",
                "60s",
            ]),
            "--command may appear only once"
        );
        assert_eq!(
            message(&[
                "edit",
                JOB,
                "--revision",
                "1",
                "--at",
                "2026-10-29T00:00:00Z",
                "--tz",
                "UTC",
            ]),
            "--tz belongs to --daily, --weekly, or --cron"
        );
        assert_eq!(
            message(&["edit", JOB, "--revision", "1", "--daily", "09:00"]),
            "--daily, --weekly, and --cron require --tz <zone>"
        );
        assert_eq!(
            message(&[
                "edit",
                JOB,
                "--revision",
                "1",
                "--daily",
                "09:00",
                "--tz",
                ""
            ]),
            "--tz must not be empty"
        );
        assert_eq!(with(&["--every", "59s"]), "--every must be at least 60s");
        assert_eq!(
            with(&["--every", "1h30m"]),
            "--every takes one unit: 30s, 15m, 2h, 1d, or a bare number of seconds"
        );
        assert_eq!(
            with(&["--every", "18446744073709551615d"]),
            "--every is too large"
        );
        assert_eq!(
            with(&["--in", "31536001"]),
            "--in after_seconds: must be between 1 and 31536000"
        );
        assert_eq!(
            with(&["--daily", "25:00:00", "--tz", "UTC"]),
            "time: `25:00:00` is not an `HH:mm` or `HH:mm:ss` wall-clock time"
        );
        assert_eq!(
            with(&["--weekly", "mon", "25:00", "--tz", "UTC"]),
            "time: `25:00` is not an `HH:mm` or `HH:mm:ss` wall-clock time"
        );
        assert_eq!(
            with(&["--weekly", "funday", "09:00", "--tz", "UTC"]),
            "--weekly days are comma-separated `mon`..`sun` names"
        );
        assert_eq!(
            with(&["--every", "60s", "--channel", "!!", "--chat", "42"]),
            "--channel is not a valid channel id"
        );
        assert_eq!(
            with(&["--every", "60s", "--bot", "!!"]),
            "--bot is not a valid bot id"
        );
        assert_eq!(
            with(&["--every", "60s", "--none"]),
            "--none is only for a shell job"
        );
        assert_eq!(
            shell(&["--none", "--isolated"]),
            "--none cannot be combined with another delivery flag"
        );
        assert_eq!(
            shell(&["--isolated"]),
            "--isolated is only for an agent job"
        );
        assert_eq!(
            with(&["--every", "60s", "--channel", "telegram"]),
            "--channel requires --chat"
        );
        assert_eq!(
            with(&["--every", "60s", "--chat", "42"]),
            "--chat requires --channel"
        );
        assert_eq!(
            with(&["--every", "60s", "--bot", "pa"]),
            "--bot requires --channel"
        );
        assert_eq!(
            with(&["--every", "60s", "--isolated", "--bot", "pa"]),
            "--bot requires --channel and cannot be combined with --isolated"
        );
        assert_eq!(
            with(&[
                "--every",
                "60s",
                "--isolated",
                "--channel",
                "telegram",
                "--chat",
                "42",
            ]),
            "--isolated cannot be combined with --channel"
        );
    }

    #[test]
    fn mixed_refusals_follow_the_declared_field_order() {
        // The old word parser validated while scanning argv; the declared-field
        // converter checks in struct order. The texts are unchanged; these pin
        // which one wins when an invocation is wrong twice over.
        assert_eq!(
            message(&["add", "--kind", "robot"]),
            "cron add requires --title"
        );
        assert_eq!(
            message(&["edit", "--revision", "x"]),
            "cron edit requires a job id"
        );
        assert_eq!(
            message(&["list", "--status", "robot", "--status", "active"]),
            "--status may appear only once"
        );
    }

    #[test]
    fn the_in_edge_messages_are_distinct() {
        assert_eq!(
            rule_from_tree(
                rule_tree(&["--in", "31536000"]),
                Timestamp::from_millis(i64::MAX),
                None,
            )
            .expect_err("the sum overflows")
            .to_string(),
            "--in after_seconds: is too far in the future"
        );
        assert_eq!(
            rule_from_tree(
                rule_tree(&["--in", "1"]),
                Timestamp::from_millis(i64::MAX - 2_000),
                None,
            )
            .expect_err("jiff cannot represent it")
            .to_string(),
            "--in after_seconds: is not a representable instant"
        );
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
            parsed(&["list", "--kind", "shell"]),
            Ok(CronCommand::List {
                status: None,
                payload_kind: Some(CronPayloadKind::Shell),
                session_id: None,
                limit: DEFAULT_PAGE_LIMIT,
                cursor: None,
            })
        );
        assert!(parsed(&["list", "--kind", "robot"]).is_err());
    }

    #[test]
    fn rule_flags_degrade_to_kernel_forms() {
        assert_eq!(
            rule(&["--in", "2h"]),
            Ok(CronRule::At {
                at: "2026-10-29T02:00:00Z".into()
            })
        );
        assert_eq!(
            rule(&["--every", "90s"]),
            Ok(CronRule::Every { every_seconds: 90 })
        );
        assert_eq!(
            rule(&["--daily", "09:00:00", "--tz", "Asia/Shanghai"]),
            Ok(CronRule::Cron {
                expression: "0 9 * * *".into(),
                time_zone: "Asia/Shanghai".into()
            })
        );
        assert_eq!(
            rule(&["--weekly", "mon,wed", "09:00:00", "--tz", "Asia/Shanghai"]),
            Ok(CronRule::Cron {
                expression: "0 9 * * 1,3".into(),
                time_zone: "Asia/Shanghai".into()
            })
        );
        assert!(rule(&["--cron", "0 9 * * *"]).is_err());
        assert_eq!(
            rule(&["--cron", " 0 9 * * * ", "--tz", "UTC"]),
            Ok(CronRule::Cron {
                expression: "0 9 * * *".into(),
                time_zone: "UTC".into()
            })
        );
    }

    #[test]
    fn exactly_one_rule_source_is_required() {
        assert!(rule(&[]).is_err());
        assert!(rule(&["--in", "1h", "--every", "60s"]).is_err());
        assert!(rule(&["--every", "59s"]).is_err());
        assert!(rule(&["--in", "1h30m"]).is_err());
        assert!(rule(&["--daily", "25:00:00", "--tz", "UTC"]).is_err());
        assert!(rule(&["--daily", "09:00:00"]).is_err());
        assert!(rule(&["--weekly", "funday", "09:00:00", "--tz", "UTC"]).is_err());
        assert!(rule(&["--in", "0"]).is_err());
        assert!(rule(&["--every", "1h30m"]).is_err());
        assert!(rule(&["--in", "1.5h"]).is_err());
        assert!(rule(&["--at", "  "]).is_err());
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
        let base = ["add", "--every", "60s"];
        assert!(parsed(&base).is_err());
        assert!(
            parsed(&[
                "add",
                "--prompt",
                "p",
                "--session",
                SESSION,
                "--every",
                "60s"
            ])
            .is_err()
        );
        assert!(
            parsed(&[
                "add",
                "--title",
                "t",
                "--session",
                SESSION,
                "--every",
                "60s"
            ])
            .is_err()
        );
        assert!(parsed(&["add", "--title", "t", "--prompt", "p", "--every", "60s"]).is_err());
        assert!(
            parsed(&[
                "add",
                "--title",
                "t",
                "--prompt",
                "p",
                "--session",
                "not-a-session",
                "--every",
                "60s"
            ])
            .is_err()
        );
    }

    #[test]
    fn weekly_days_are_normalised() {
        assert_eq!(
            rule(&["--weekly", "wed,mon,wed", "09:00:00", "--tz", "UTC"]),
            Ok(CronRule::Cron {
                expression: "0 9 * * 1,3".into(),
                time_zone: "UTC".into()
            })
        );
        assert_eq!(
            rule(&["--weekly", "sun", "09:00:00", "--tz", "UTC"]),
            Ok(CronRule::Cron {
                expression: "0 9 * * 0".into(),
                time_zone: "UTC".into()
            })
        );
        assert!(rule(&["--weekly", "7", "09:00:00", "--tz", "UTC"]).is_err());
    }

    #[test]
    fn every_and_in_accept_bare_seconds() {
        assert_eq!(
            rule(&["--every", "60"]),
            Ok(CronRule::Every { every_seconds: 60 })
        );
        assert_eq!(
            rule(&["--in", "600"]),
            Ok(CronRule::At {
                at: "2026-10-29T00:10:00Z".into()
            })
        );
    }

    #[test]
    fn edit_requires_a_revision() {
        let id = "01JCE7Y8Z6QK4M2N8V3T5B9X1B";
        assert!(parsed(&["edit", id, "--title", "t"]).is_err());
        assert!(matches!(
            parsed(&["edit", id, "--revision", "3", "--title", "t"]),
            Ok(CronCommand::Edit(CronEditOptions { revision: 3, .. }))
        ));
        assert!(parsed(&["edit", "--revision", "3"]).is_err());
        assert!(parsed(&["edit", id, "--revision", "x"]).is_err());
        assert!(parsed(&["edit", id, "--revision", "1", "--every", "30s"]).is_err());
    }

    #[test]
    fn at_accepts_an_offset_instant() {
        assert_eq!(
            rule(&["--at", "2026-10-29T09:00:00+08:00"]),
            Ok(CronRule::At {
                at: "2026-10-29T09:00:00+08:00".into()
            })
        );
    }

    #[test]
    fn duplicate_and_misplaced_flags_are_usage_errors() {
        assert!(
            parsed(&["list", "--limit", "1", "--limit", "2"]).is_err(),
            "a repeated --limit is refused"
        );
        assert!(
            parsed(&[
                "runs",
                "01JCE7Y8Z6QK4M2N8V3T5B9X1B",
                "--limit",
                "1",
                "--limit",
                "2"
            ])
            .is_err()
        );
        assert!(
            rule(&["--at", "2026-10-29T00:00:00Z", "--tz", "UTC"]).is_err(),
            "--tz belongs to the cron forms"
        );
        let error = rule(&["--in", "31536001"]).unwrap_err();
        assert!(error.to_string().starts_with("--in "), "{error}");
        let error = parsed(&["edit", "not-an-id", "--revision", "1"]).unwrap_err();
        assert!(error.to_string().starts_with("cron edit:"), "{error}");
        let error = parsed(&["show", "not-an-id"]).unwrap_err();
        assert!(error.to_string().starts_with("cron show:"), "{error}");
    }

    #[test]
    fn the_create_entry_injects_the_default_but_edit_does_not() {
        let default = Some("Asia/Shanghai");
        let added = add_from_tree(
            CronAddArgs {
                title: vec!["daily".into()],
                prompt: vec!["ping".into()],
                session: vec![SESSION.into()],
                rule: rule_tree(&["--daily", "09:00"]),
                ..CronAddArgs::default()
            },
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

        let explicit = add_from_tree(
            CronAddArgs {
                title: vec!["daily".into()],
                prompt: vec!["ping".into()],
                session: vec![SESSION.into()],
                rule: rule_tree(&["--daily", "09:00", "--tz", "America/New_York"]),
                ..CronAddArgs::default()
            },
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

        let edit = parsed(&["edit", SESSION, "--revision", "1", "--daily", "09:00"]);
        assert!(edit.is_err(), "edit must never inject the default");
        assert!(edit.unwrap_err().to_string().contains("--tz"));
    }

    #[test]
    fn an_explicit_empty_zone_is_not_treated_as_missing() {
        let error = rule_from_tree(
            rule_tree(&["--daily", "09:00", "--tz", ""]),
            now(),
            Some("Asia/Shanghai"),
        )
        .expect_err("an explicit empty zone is rejected");
        assert!(error.to_string().contains("--tz must not be empty"));
    }
}
