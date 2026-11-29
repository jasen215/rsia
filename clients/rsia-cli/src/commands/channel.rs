//! `rsia channel`: pairing, group bindings, members, and bot health
//! (spec 110 §4.3, 110.2 §4.4).
//!
//! `pending`, `bindings`, `member list`, and `status` are queries; `approve`,
//! `deny`, `set-tools`, `set-memory`, and the mutating member words are commands
//! that carry a fresh idempotency key. Every result is decoded into its protocol
//! view and printed as documented `field value` lines in text mode, or as the
//! raw result envelope under `--json`.
//!
//! A group approval prints a one-time visibility warning on stderr before the
//! request. The warning never names an absolute path.
//!
//! `set-key` and `clear-key` are credential verbs: they capture a value (or
//! none) and send exactly one `credential.put` / `credential.delete` to the
//! daemon, which is the only writer. A missing entry is a successful clear,
//! an unreachable daemon fails closed, and the value never reaches output or a
//! log line.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rsia_protocol::{
    BindingStatus, BotId, ChannelBindingSetMemoryParams, ChannelBindingSetToolsParams,
    ChannelBindingView, ChannelBindingsParams, ChannelHealth, ChannelId, ChannelMemberAddParams,
    ChannelMemberListParams, ChannelMemberListView, ChannelMemberRemoveParams,
    ChannelMemberSetRoleParams, ChannelPairApproveParams, ChannelPairDenyParams,
    ChannelPairPendingParams, ChannelPairPendingView, ChannelPhase, ChannelStatusView,
    CredentialStateView, Cursor, MemberView, Page, PendingPairing, TargetKind,
};
use serde::Serialize;
use serde_json::{Value, json};

use crate::cli::{
    ChannelCommand, ChannelMemberCommand, GlobalArgs, OutputMode, PairingReference, SecretCapture,
};
use rsia_provider::secret::{SecretSource, SecretValue, channel_entry_id};

use super::client::request as call;
use super::credential;
use super::{CliError, failure_envelope, print_lines, success_envelope, write_json};

/// The one-time warning printed before a group approval is sent.
///
/// The text names the exposure, never a host path, and offers the two narrower
/// postures.
const GROUP_CONFIRMATION: &str = "\
warning: approving a group binding
group members can see the assistant's answers, tool results, memory content,
and any file the profile can read.
inherit exposes the whole workspace.
use --group-tools read_only --shared-dir <dir> to limit which files are readable,
or --group-tools none to disable tools.";

/// `rsia channel ...`: run one channel request and return the exit code.
pub async fn run(command: ChannelCommand, connection: GlobalArgs) -> u8 {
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

async fn execute(command: &ChannelCommand, connection: &GlobalArgs) -> Result<Rendered, CliError> {
    match command {
        ChannelCommand::Status => {
            let view: ChannelStatusView = call(connection, "channel.status", json!({})).await?;
            Ok(Rendered {
                lines: view.bots.iter().map(bot_line).collect(),
                data: to_value(&view)?,
            })
        }
        ChannelCommand::Pending { channel_id, bot_id } => {
            let params = ChannelPairPendingParams {
                channel_id: channel_id.clone(),
                bot_id: bot_id.clone(),
            };
            let view: ChannelPairPendingView =
                call(connection, "channel.pair.pending", to_value(&params)?).await?;
            let now = now_millis()?;
            Ok(Rendered {
                lines: view
                    .pending
                    .iter()
                    .map(|pending| pending_line(pending, now))
                    .collect(),
                data: to_value(&view)?,
            })
        }
        ChannelCommand::Bindings {
            channel_id,
            bot_id,
            cursor,
        } => {
            let params = ChannelBindingsParams {
                channel_id: channel_id.clone(),
                bot_id: bot_id.clone(),
                cursor: cursor.as_ref().map(|id| Cursor::new(id.to_string())),
            };
            let page: Page<ChannelBindingView> =
                call(connection, "channel.bindings", to_value(&params)?).await?;
            let mut lines: Vec<String> = page.items.iter().map(binding_line).collect();
            if page.has_more
                && let Some(cursor) = &page.next_cursor
            {
                lines.push(format!("next cursor: {cursor}"));
            }
            Ok(Rendered {
                lines,
                data: to_value(&page)?,
            })
        }
        ChannelCommand::Approve {
            reference,
            bot_id,
            owner_peer_id,
            memory_injection,
            tool_profile,
            shared_dir,
        } => {
            confirm_group_approval(connection, reference).await?;
            let (pending_id, code) = split_reference(reference);
            let params = ChannelPairApproveParams {
                pending_id,
                code,
                bot_id: bot_id.clone(),
                owner_peer_id: owner_peer_id.clone(),
                memory_injection: Some(memory_injection.as_str().to_string()),
                tool_profile: Some(tool_profile.as_str().to_string()),
                shared_dir: shared_dir.clone(),
            };
            let view: ChannelBindingView =
                call(connection, "channel.pair.approve", command_params(&params)?).await?;
            Ok(Rendered {
                lines: vec![binding_line(&view)],
                data: to_value(&view)?,
            })
        }
        ChannelCommand::Deny { reference, bot_id } => {
            let (pending_id, code) = split_reference(reference);
            let params = ChannelPairDenyParams {
                pending_id,
                code,
                bot_id: bot_id.clone(),
            };
            let ack: rsia_protocol::Ack =
                call(connection, "channel.pair.deny", command_params(&params)?).await?;
            Ok(Rendered {
                lines: vec![format!("denied accepted={}", ack.accepted)],
                data: to_value(&ack)?,
            })
        }
        ChannelCommand::SetTools {
            binding_id,
            tool_profile,
            shared_dir,
        } => {
            let params = ChannelBindingSetToolsParams {
                binding_id: *binding_id,
                tool_profile: tool_profile.as_str().to_string(),
                shared_dir: shared_dir.clone(),
            };
            let view: ChannelBindingView = call(
                connection,
                "channel.bindings.set_tools",
                command_params(&params)?,
            )
            .await?;
            Ok(Rendered {
                lines: vec![binding_line(&view)],
                data: to_value(&view)?,
            })
        }
        ChannelCommand::SetMemory {
            binding_id,
            memory_injection,
        } => {
            let params = ChannelBindingSetMemoryParams {
                binding_id: *binding_id,
                memory_injection: memory_injection.as_str().to_string(),
            };
            let view: ChannelBindingView = call(
                connection,
                "channel.bindings.set_memory",
                command_params(&params)?,
            )
            .await?;
            Ok(Rendered {
                lines: vec![binding_line(&view)],
                data: to_value(&view)?,
            })
        }
        ChannelCommand::Member { command } => member(command, connection).await,
        ChannelCommand::SetKey {
            channel,
            bot_id,
            capture,
        } => set_key(channel, bot_id, capture, connection).await,
        ChannelCommand::ClearKey { channel, bot_id } => {
            clear_key(channel, bot_id, connection).await
        }
    }
}

/// `channel set-key`: capture one value and send `credential.put` for the
/// channel's declared entry.
///
/// The value is read before the request, so an unset variable or an aborted
/// prompt fails without contacting the daemon; the daemon remains the only
/// writer and the value never reaches the printed lines.
async fn set_key(
    channel: &ChannelId,
    bot_id: &BotId,
    capture: &SecretCapture,
    connection: &GlobalArgs,
) -> Result<Rendered, CliError> {
    connection.validate().map_err(CliError::from)?;
    let value = match capture {
        SecretCapture::Prompt => super::provider::capture_prompt()?,
        SecretCapture::Inline(secret) => SecretValue::new(secret.expose().to_owned()),
        SecretCapture::FromEnv(name) => super::provider::capture_from_env_with_hint(
            name,
            "omit --from-env to enter it at a prompt",
        )?,
    };
    let source = declared_channel_source(channel, bot_id, connection).await?;
    let view = credential::put(connection, &source.ref_string(), value.expose()).await?;
    if view.state != CredentialStateView::Present {
        return Err(CliError::Io(format!(
            "credential.put reported `{}` for {}; the value was not stored",
            view.state.as_str(),
            view.secret_ref
        )));
    }
    Ok(Rendered {
        lines: vec![format!("secret_ref = {}", view.secret_ref)],
        data: json!({ "secret_ref": view.secret_ref }),
    })
}

/// `channel clear-key`: send one `credential.delete` for the channel's declared
/// entry. A missing entry is a successful clear.
async fn clear_key(
    channel: &ChannelId,
    bot_id: &BotId,
    connection: &GlobalArgs,
) -> Result<Rendered, CliError> {
    connection.validate().map_err(CliError::from)?;
    let source = declared_channel_source(channel, bot_id, connection).await?;
    let view = credential::delete(connection, &source.ref_string()).await?;
    Ok(Rendered {
        lines: vec![
            format!("secret_ref = {}", view.secret_ref),
            format!("removed {}", view.removed),
        ],
        data: json!({ "secret_ref": view.secret_ref, "removed": view.removed }),
    })
}

/// The credential source the daemon declares for one bot.
///
/// `credential.status` is the daemon's own view: a configured bot appears as
/// `channel:<channel>/<bot_id>` with its authored `secret_ref`, which may be a
/// `keychain:` account or a `store:` entry. Writing the authored reference is
/// what keeps `set-key` and `clear-key` aligned with what the daemon reads.
///
/// An unconfigured bot has no declared entry, so the command keeps its legacy
/// derived `store:` target. A status failure fails the command closed: an
/// unreachable or outdated daemon is no reason to write a possibly-unused
/// reference.
async fn declared_channel_source(
    channel: &ChannelId,
    bot_id: &BotId,
    connection: &GlobalArgs,
) -> Result<SecretSource, CliError> {
    let consumer = format!("channel:{}/{}", channel.as_str(), bot_id.as_str());
    let status = credential::status(connection).await?;
    let Some(entry) = status
        .entries
        .iter()
        .find(|entry| entry.consumer == consumer)
    else {
        return Ok(channel_store_source(channel, bot_id));
    };
    SecretSource::parse_channel(&entry.secret_ref, channel.as_str(), bot_id.as_str()).map_err(
        |error| {
            CliError::config_invalid(format!(
                "credential.status declares {}: {}",
                entry.secret_ref, error.message
            ))
        },
    )
}

/// The `store:` source for one bot: the write-side twin of
/// `keychain_account`.
fn channel_store_source(channel: &ChannelId, bot_id: &BotId) -> SecretSource {
    SecretSource::Store {
        entry_id: channel_entry_id(channel.as_str(), bot_id.as_str()),
    }
}

/// Run one `channel member` word.
async fn member(
    command: &ChannelMemberCommand,
    connection: &GlobalArgs,
) -> Result<Rendered, CliError> {
    match command {
        ChannelMemberCommand::List { binding_id } => {
            let params = ChannelMemberListParams {
                binding_id: *binding_id,
            };
            let view: ChannelMemberListView =
                call(connection, "channel.member.list", to_value(&params)?).await?;
            Ok(Rendered {
                lines: view.members.iter().map(member_line).collect(),
                data: to_value(&view)?,
            })
        }
        ChannelMemberCommand::Add {
            binding_id,
            peer_id,
            display,
        } => {
            let params = ChannelMemberAddParams {
                binding_id: *binding_id,
                peer_id: peer_id.clone(),
                display: display.clone(),
            };
            let view: MemberView =
                call(connection, "channel.member.add", command_params(&params)?).await?;
            Ok(Rendered {
                lines: vec![member_line(&view)],
                data: to_value(&view)?,
            })
        }
        ChannelMemberCommand::Remove {
            binding_id,
            peer_id,
        } => {
            let params = ChannelMemberRemoveParams {
                binding_id: *binding_id,
                peer_id: peer_id.clone(),
            };
            let ack: rsia_protocol::Ack = call(
                connection,
                "channel.member.remove",
                command_params(&params)?,
            )
            .await?;
            Ok(Rendered {
                lines: vec![format!("removed accepted={}", ack.accepted)],
                data: to_value(&ack)?,
            })
        }
        ChannelMemberCommand::SetRole {
            binding_id,
            peer_id,
            role,
        } => {
            let params = ChannelMemberSetRoleParams {
                binding_id: *binding_id,
                peer_id: peer_id.clone(),
                role: role.as_str().to_string(),
            };
            let view: MemberView = call(
                connection,
                "channel.member.set_role",
                command_params(&params)?,
            )
            .await?;
            Ok(Rendered {
                lines: vec![member_line(&view)],
                data: to_value(&view)?,
            })
        }
    }
}

/// Print the one-time group warning before the approval request.
///
/// A group join is code-less, so only a pending id can name one. When the
/// pending list is readable the CLI checks the target kind; an unreadable list
/// is a request failure, not a reason to approve blind.
async fn confirm_group_approval(
    connection: &GlobalArgs,
    reference: &PairingReference,
) -> Result<(), CliError> {
    let PairingReference::Pending(pending_id) = reference else {
        return Ok(());
    };
    let params = ChannelPairPendingParams {
        channel_id: None,
        bot_id: None,
    };
    let view: ChannelPairPendingView =
        call(connection, "channel.pair.pending", to_value(&params)?).await?;
    if view.pending.iter().any(|pending| {
        pending.pending_id == *pending_id && pending.target_kind == TargetKind::Group
    }) {
        eprintln!("{GROUP_CONFIRMATION}");
    }
    Ok(())
}

/// Split one reference into the two exclusive wire fields.
fn split_reference(
    reference: &PairingReference,
) -> (Option<rsia_protocol::PairingId>, Option<String>) {
    match reference {
        PairingReference::Pending(id) => (Some(*id), None),
        PairingReference::Code(code) => (None, Some(code.clone())),
    }
}

/// Serialize command params and add a fresh idempotency key.
fn command_params<T: Serialize>(params: &T) -> Result<Value, CliError> {
    let mut value = to_value(params)?;
    let key = super::mint_idempotency_key()?;
    if let Some(object) = value.as_object_mut() {
        object.insert("idempotency_key".into(), json!(key.as_str()));
    }
    Ok(value)
}

fn to_value<T: Serialize>(value: &T) -> Result<Value, CliError> {
    serde_json::to_value(value).map_err(|error| CliError::Io(error.to_string()))
}

/// The current Unix time in milliseconds.
fn now_millis() -> Result<i64, CliError> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| CliError::Io(format!("the clock is before the epoch: {error}")))?;
    i64::try_from(elapsed.as_millis())
        .map_err(|_| CliError::Io("the clock does not fit in milliseconds".into()))
}

/// One pending row: type, name or hint, requester, age, and the pending id.
///
/// A pending join carries no code, so no code-shaped field is printed.
fn pending_line(pending: &PendingPairing, now: i64) -> String {
    let kind = target_kind_text(pending.target_kind);
    let label = pending.label.as_deref().unwrap_or("-");
    let hint = if pending.target_hint.is_empty() {
        "-"
    } else {
        pending.target_hint.as_str()
    };
    let requester = pending.requester_label.as_deref().unwrap_or("-");
    let age = age_text(now.saturating_sub(pending.created_at.as_millis()));
    format!(
        "pending_id {} type {} label {} target_hint {} requester {} age {}",
        pending.pending_id, kind, label, hint, requester, age
    )
}

/// One age label: minutes under an hour, then hours, then days.
fn age_text(millis: i64) -> String {
    let minutes = millis.max(0) / 60_000;
    if minutes < 1 {
        "<1m".to_string()
    } else if minutes < 60 {
        format!("{minutes}m")
    } else if minutes < 24 * 60 {
        format!("{}h", minutes / 60)
    } else {
        format!("{}d", minutes / (24 * 60))
    }
}

/// One binding row. `shared_dir` is printed only when it is relative.
///
/// `ChannelBindingView` has no `target_hint` field, so an unlabeled binding
/// prints `label -`. `target_id` stays its own column: a script must be able
/// to tell "no label" from "label equals the target".
fn binding_line(view: &ChannelBindingView) -> String {
    format!(
        "binding_id {} channel_id {} bot_id {} target_kind {} target_id {} label {} \
         status {} memory_injection {} tool_profile {} shared_dir {} paired_at {}",
        view.binding_id,
        view.channel_id,
        view.bot_id,
        view.target_kind.as_str(),
        view.target_id,
        view.label.as_deref().unwrap_or("-"),
        binding_status_name(view.status),
        view.memory_injection.as_str(),
        view.tool_profile.as_str(),
        visible_shared_dir(view.shared_dir.as_deref()),
        view.paired_at.as_millis()
    )
}

/// A stored shared directory, displayed only when it is workspace-relative.
fn visible_shared_dir(dir: Option<&str>) -> &str {
    match dir {
        Some(text) if !text.is_empty() && !Path::new(text).is_absolute() => text,
        _ => "-",
    }
}

/// One member row.
fn member_line(view: &MemberView) -> String {
    format!(
        "peer_id {} role {} state {} display {} added_at {}",
        view.peer_id,
        view.role.as_str(),
        view.state.as_str(),
        view.display.as_deref().unwrap_or("-"),
        view.added_at.as_millis()
    )
}

/// The type word the operator sees.
fn target_kind_text(kind: TargetKind) -> &'static str {
    match kind {
        TargetKind::Direct => "direct",
        TargetKind::Group => "group",
    }
}

/// One bot health row. It never carries a stored app secret or secret ref.
fn bot_line(bot: &rsia_protocol::BotStatus) -> String {
    format!(
        "channel_id {} bot_id {} enabled {} phase {} health {} pending_outbox {} active_runs {}",
        bot.channel_id,
        bot.bot_id,
        bot.enabled,
        phase_name(bot.phase),
        health_name(bot.health),
        bot.pending_outbox,
        bot.active_runs
    )
}

fn binding_status_name(status: BindingStatus) -> &'static str {
    match status {
        BindingStatus::Normal => "Normal",
        BindingStatus::Frozen => "Frozen",
        BindingStatus::Deleted => "Deleted",
    }
}

fn phase_name(phase: ChannelPhase) -> &'static str {
    match phase {
        ChannelPhase::Starting => "starting",
        ChannelPhase::Listening => "listening",
        ChannelPhase::RestartPending => "restart_pending",
        ChannelPhase::Degraded => "degraded",
        ChannelPhase::Stopped => "stopped",
    }
}

fn health_name(health: ChannelHealth) -> &'static str {
    match health {
        ChannelHealth::Unknown => "unknown",
        ChannelHealth::Healthy => "healthy",
        ChannelHealth::Degraded => "degraded",
    }
}
