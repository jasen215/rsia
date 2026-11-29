//! The five cron tools executed under a session principal (p130 §3.4).
//!
//! A tool rejection is a [`ToolResult`] with `is_error = true`, never a
//! [`ToolError`]: the model reads the JSON body and can correct the call. The
//! prompt is never echoed in a failure message.

use rsia_core::cron::{CRON_TOOL_IDS, sugar_after};
use rsia_core::tools::parse_args;
use rsia_extension::{ToolCall, ToolResult};
use rsia_protocol::{
    CronDelivery, CronJobId, CronJobStatus, CronPayload, CronRule, DomainError, ErrorCode,
    SessionId,
};
use serde::Deserialize;

use super::service::{CronCreate, CronPrincipal, CronService, CronUpdate};

/// The nested rule argument: exactly one of the three kernel forms.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleArgs {
    #[serde(default)]
    after_seconds: Option<u64>,
    #[serde(default)]
    every_seconds: Option<u64>,
    #[serde(default)]
    cron: Option<String>,
    #[serde(default)]
    time_zone: Option<String>,
}

/// `cron_create` arguments.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateArgs {
    title: String,
    prompt: String,
    rule: RuleArgs,
    #[serde(default)]
    delivery: Option<CronDelivery>,
    #[serde(default)]
    kind: Option<String>,
}

/// `cron_list` arguments.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListArgs {
    #[serde(default)]
    status: Option<CronJobStatus>,
    #[serde(default)]
    limit: Option<u32>,
}

/// `cron_get` and `cron_delete` arguments.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct IdArgs {
    id: String,
}

/// `cron_update` arguments. Delivery and status are deliberately absent.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateArgs {
    id: String,
    expected_revision: u32,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    prompt: Option<String>,
    #[serde(default)]
    rule: Option<RuleArgs>,
    #[serde(default)]
    kind: Option<String>,
}

/// A rejection that becomes a tool error result.
struct Rejection {
    code: &'static str,
    message: String,
    field: Option<String>,
}

impl Rejection {
    fn invalid(field: &str, message: impl Into<String>) -> Self {
        Self {
            code: "invalid_params",
            message: message.into(),
            field: Some(field.to_owned()),
        }
    }

    fn forbidden(field: &str) -> Self {
        Self {
            code: "forbidden",
            message: "a model tool cannot create or edit a shell payload".to_owned(),
            field: Some(field.to_owned()),
        }
    }

    fn invalid_rule(field: &str, message: impl Into<String>) -> Self {
        Self {
            code: "cron_invalid_rule",
            message: message.into(),
            field: Some(field.to_owned()),
        }
    }
}

/// Refuse every shell-shaped field before the typed parse.
///
/// The model surface has no shell payload: only the operator CLI/API may
/// create one. The check runs on the raw object so an unexpected `command`
/// is `forbidden`, not a generic unknown-field rejection.
fn reject_shell_fields(args: &serde_json::Value) -> Result<(), Rejection> {
    for field in ["command", "output_format", "timeout_seconds"] {
        if args.get(field).is_some() {
            return Err(Rejection::forbidden(field));
        }
    }
    if let Some(kind) = args.get("kind").and_then(serde_json::Value::as_str) {
        if kind == "shell" {
            return Err(Rejection::forbidden("kind"));
        }
        if kind != "agent" {
            return Err(Rejection::invalid(
                "kind",
                "kind must be \"agent\" when the model supplies it",
            ));
        }
    }
    Ok(())
}

impl CronService {
    /// Execute one cron tool call for `session_id`.
    #[doc(hidden)]
    pub async fn execute_tool(
        &self,
        id: &str,
        session_id: SessionId,
        call: ToolCall,
    ) -> ToolResult {
        let call_id = call.id;
        let outcome = match CRON_TOOL_IDS.iter().position(|candidate| *candidate == id) {
            Some(0) => self.tool_create(session_id, call.args).await,
            Some(1) => self.tool_list(session_id, call.args).await,
            Some(2) => self.tool_get(session_id, call.args).await,
            Some(3) => self.tool_update(session_id, call.args).await,
            Some(4) => self.tool_delete(session_id, call.args).await,
            _ => Err(Rejection {
                code: "internal",
                message: format!("unknown cron tool {id}"),
                field: None,
            }),
        };
        match outcome {
            Ok(value) => ToolResult::new(call_id, value.to_string(), false),
            Err(rejection) => {
                let body = serde_json::json!({
                    "code": rejection.code,
                    "message": rejection.message,
                    "field": rejection.field,
                });
                ToolResult::new(call_id, body.to_string(), true)
            }
        }
    }

    async fn tool_create(
        &self,
        session_id: SessionId,
        args: serde_json::Value,
    ) -> Result<serde_json::Value, Rejection> {
        if args.get("session_id").is_some() {
            return Err(Rejection::invalid(
                "session_id",
                "a cron tool always belongs to the calling session",
            ));
        }
        reject_shell_fields(&args)?;
        let args: CreateArgs = parse_args(args).map_err(args_rejection)?;
        let _ = args.kind;
        if let Some(delivery) = args.delivery.as_ref()
            && !matches!(delivery, CronDelivery::Session)
        {
            return Err(Rejection::invalid(
                "delivery",
                "only the calling session delivery is available to a model tool",
            ));
        }
        let default_zone = self.cron_config().time_zone;
        let rule = build_rule(self.deps.clock.now(), args.rule, default_zone.as_deref())?;
        let view = self
            .create(
                &CronPrincipal::Session(session_id),
                CronCreate {
                    title: args.title,
                    payload: CronPayload::Agent {
                        prompt: args.prompt,
                    },
                    rule,
                    delivery: args.delivery,
                    session_id: Some(session_id),
                    paused: false,
                },
            )
            .await
            .map_err(domain_rejection)?;
        Ok(serde_json::to_value(view).expect("a cron view serializes"))
    }

    async fn tool_list(
        &self,
        session_id: SessionId,
        args: serde_json::Value,
    ) -> Result<serde_json::Value, Rejection> {
        let args: ListArgs = parse_args(args).map_err(args_rejection)?;
        let limit = args.limit.unwrap_or(50);
        if !(1..=100).contains(&limit) {
            return Err(Rejection::invalid("limit", "must be between 1 and 100"));
        }
        let page = self
            .list(
                &CronPrincipal::Session(session_id),
                args.status,
                None,
                Some(session_id),
                None,
                limit,
            )
            .await
            .map_err(domain_rejection)?;
        Ok(serde_json::to_value(page).expect("a cron page serializes"))
    }

    async fn tool_get(
        &self,
        session_id: SessionId,
        args: serde_json::Value,
    ) -> Result<serde_json::Value, Rejection> {
        let args: IdArgs = parse_args(args).map_err(args_rejection)?;
        let id = parse_id(&args.id)?;
        let view = self
            .get(&CronPrincipal::Session(session_id), id)
            .await
            .map_err(domain_rejection)?;
        Ok(serde_json::to_value(view).expect("a cron view serializes"))
    }

    async fn tool_update(
        &self,
        session_id: SessionId,
        args: serde_json::Value,
    ) -> Result<serde_json::Value, Rejection> {
        for unsupported in ["delivery", "status"] {
            if args.get(unsupported).is_some() {
                return Err(Rejection::invalid(
                    unsupported,
                    "a model tool cannot change delivery or status",
                ));
            }
        }
        reject_shell_fields(&args)?;
        let args: UpdateArgs = parse_args(args).map_err(args_rejection)?;
        let _ = args.kind;
        let id = parse_id(&args.id)?;
        let rule = match args.rule {
            Some(rule) => Some(build_rule(self.deps.clock.now(), rule, None)?),
            None => None,
        };
        let result = self
            .update(
                &CronPrincipal::Session(session_id),
                CronUpdate {
                    id,
                    expected_revision: args.expected_revision,
                    title: args.title,
                    payload: args.prompt.map(|prompt| CronPayload::Agent { prompt }),
                    rule,
                    delivery: None,
                    status: None,
                },
            )
            .await
            .map_err(domain_rejection)?;
        Ok(serde_json::to_value(result).expect("a cron update result serializes"))
    }

    async fn tool_delete(
        &self,
        session_id: SessionId,
        args: serde_json::Value,
    ) -> Result<serde_json::Value, Rejection> {
        let args: IdArgs = parse_args(args).map_err(args_rejection)?;
        let id = parse_id(&args.id)?;
        let ack = self
            .delete(&CronPrincipal::Session(session_id), id)
            .await
            .map_err(domain_rejection)?;
        Ok(serde_json::to_value(ack).expect("a cron acknowledgement serializes"))
    }
}

/// Lower one nested rule object to one kernel rule.
fn build_rule(
    now: rsia_protocol::Timestamp,
    rule: RuleArgs,
    default_time_zone: Option<&str>,
) -> Result<CronRule, Rejection> {
    let RuleArgs {
        after_seconds,
        every_seconds,
        cron,
        time_zone,
    } = rule;
    let forms = usize::from(after_seconds.is_some())
        + usize::from(every_seconds.is_some())
        + usize::from(cron.is_some() || time_zone.is_some());
    match (forms, after_seconds, every_seconds, cron, time_zone) {
        (1, Some(seconds), None, None, None) => sugar_after(now, seconds)
            .map_err(|error| Rejection::invalid_rule(error.field, error.message)),
        (1, None, Some(seconds), None, None) => Ok(CronRule::Every {
            every_seconds: seconds,
        }),
        (1, None, None, Some(expression), Some(zone)) => Ok(CronRule::Cron {
            expression: expression.to_owned(),
            time_zone: zone.to_owned(),
        }),
        (1, None, None, Some(expression), None) => match default_time_zone {
            Some(zone) => Ok(CronRule::Cron {
                expression: expression.to_owned(),
                time_zone: zone.to_owned(),
            }),
            None => Err(Rejection::invalid_rule(
                "time_zone",
                "a cron rule needs a time_zone; set [cron] time_zone or pass one explicitly",
            )),
        },
        (1, None, None, None, Some(_)) => Err(Rejection::invalid(
            "cron",
            "a time_zone needs a cron expression",
        )),
        _ => Err(Rejection::invalid(
            "rule",
            "use exactly one of after_seconds, every_seconds, or cron with time_zone",
        )),
    }
}

fn parse_id(text: &str) -> Result<CronJobId, Rejection> {
    CronJobId::parse(text).map_err(|_| Rejection::invalid("id", "is not a cron job id"))
}

fn args_rejection(error: rsia_extension::ToolError) -> Rejection {
    let field = match &error {
        rsia_extension::ToolError::InvalidParams { field, .. } => field.clone(),
        _ => "args".to_owned(),
    };
    Rejection {
        code: "invalid_params",
        message: error.to_string(),
        field: Some(field),
    }
}

fn domain_rejection(error: DomainError) -> Rejection {
    let field = error
        .details
        .as_ref()
        .and_then(|details| details.get("field"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    Rejection {
        code: tool_code(error.code),
        message: error.message,
        field,
    }
}

fn tool_code(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::Forbidden => "forbidden",
        ErrorCode::NotFound_ => "not_found",
        ErrorCode::CronInvalidRule => "cron_invalid_rule",
        ErrorCode::InvalidParams => "invalid_params",
        ErrorCode::VersionConflict => "version_conflict",
        ErrorCode::CursorInvalid => "cursor_invalid",
        _ => "internal",
    }
}
