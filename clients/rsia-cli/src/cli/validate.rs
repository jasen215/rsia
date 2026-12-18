//! Semantic refusals made after a successful clap parse (41.10 §2.1.3).
//!
//! Every message below is the literal the removed `entry.rs::from_tree`
//! produced before 41.10; they were moved, not retyped.

use super::entry::{reject_ndjson, unknown_argument};
use super::global::OutputMode;
use super::global::{flag_once, missing, one};
use super::{
    Command, DaemonCommand, McpCommand, ProviderCommand, ServiceCommand, SessionCommand,
    SkillsCommand, UsageError,
};

pub(crate) fn validate(command: &Command) -> Result<(), UsageError> {
    match command {
        Command::Chat { connection } => reject_ndjson(connection),
        Command::Tui { connection } => {
            // The TUI owns the screen; no machine output mode can be honoured.
            if connection.output.mode != OutputMode::Text {
                return Err(UsageError::new(
                    "--json, --ndjson, and --plain are not supported for tui",
                ));
            }
            Ok(())
        }
        Command::Status { connection } | Command::Doctor { connection } => {
            reject_ndjson(connection)
        }
        Command::Daemon {
            command,
            connection,
        } => {
            connection.validate()?;
            match command {
                DaemonCommand::Run { foreground } => {
                    let _ = flag_once(*foreground, "--foreground")?;
                    if *foreground == 0 {
                        return Err(UsageError::new("usage: rsia daemon run --foreground"));
                    }
                }
                DaemonCommand::Start | DaemonCommand::Restart => {
                    no_socket(connection)?;
                }
                DaemonCommand::Stop { force } => {
                    let _ = flag_once(*force, "--force")?;
                    no_socket(connection)?;
                }
                DaemonCommand::Gc { dry_run } => {
                    let _ = flag_once(*dry_run, "--dry-run")?;
                }
            }
            reject_ndjson(connection)
        }
        Command::Service {
            command,
            connection,
        } => {
            connection.validate()?;
            no_socket(connection)?;
            if let ServiceCommand::Install {
                user,
                system,
                force,
            } = command
            {
                let _ = flag_once(*user, "--user")?;
                let _ = flag_once(*system, "--system")?;
                let _ = flag_once(*force, "--force")?;
                if *user > 0 && *system > 0 {
                    return Err(UsageError::new(
                        "--user and --system cannot be used together",
                    ));
                }
            }
            reject_ndjson(connection)
        }
        Command::Ask {
            words,
            stream,
            no_stream,
            connection,
            ..
        } => {
            if words.is_empty() {
                return Err(UsageError::new("usage: rsia ask <prompt>"));
            }
            // A repeat of either switch, or both together, is the same refusal.
            if *stream > 1 || *no_stream > 1 || (*stream > 0 && *no_stream > 0) {
                return Err(UsageError::new(
                    "--stream and --no-stream cannot be used together",
                ));
            }
            // `--json` implies `--no-stream`; `--ndjson` implies `--stream`
            // (spec 41 §3.2). Only an explicit switch conflicts with the mode.
            if *stream > 0 && connection.output.mode == OutputMode::Json {
                return Err(UsageError::new("--json cannot be combined with --stream"));
            }
            if *no_stream > 0 && connection.output.mode == OutputMode::Ndjson {
                return Err(UsageError::new(
                    "--ndjson cannot be combined with --no-stream",
                ));
            }
            Ok(())
        }
        Command::Session {
            command,
            connection,
        } => {
            let Some(command) = command else {
                return Err(UsageError::new(
                    "usage: rsia session <list|attach|rm|restore> ...",
                ));
            };
            validate_session(command, connection)
        }
        Command::Init { options } => {
            let _ = flag_once(options.non_interactive, "--non-interactive")?;
            let _ = flag_once(options.check, "--check")?;
            let _ = flag_once(options.force, "--force")?;
            let _ = flag_once(options.no_secret, "--no-secret")?;
            let _ = one(&options.preset, "--preset")?;
            let _ = one(&options.provider, "--provider")?;
            let _ = one(&options.model, "--model")?;
            let _ = one(&options.base_url, "--base-url")?;
            let _ = one(&options.secret_ref, "--secret-ref")?;
            let _ = one(&options.agent_name, "--agent-name")?;
            let _ = one(&options.agent_id, "--agent-id")?;
            let _ = one(&options.workspace, "--workspace-root")?;
            if options.no_secret > 0 && !options.secret_ref.is_empty() {
                return Err(UsageError::new(
                    "--no-secret and --secret-ref cannot be used together",
                ));
            }
            reject_ndjson(&options.connection)
        }
        Command::Provider {
            command,
            connection,
        } => match command {
            ProviderCommand::List { template, words } => {
                let _ = flag_once(*template, "--template")?;
                if let Some(word) = words.first() {
                    return Err(unknown_argument(word));
                }
                reject_ndjson(connection)
            }
            ProviderCommand::Default { model, .. } => {
                // `--model` is required in the tree; this guards a future
                // declaration change without a usage helper.
                if one(model, "--model")?.is_none() {
                    return Err(missing("--model"));
                }
                reject_ndjson(connection)
            }
            ProviderCommand::Test {
                provider,
                model,
                words,
            } => {
                if let Some(word) = words.first() {
                    return Err(unknown_argument(word));
                }
                let _ = one(provider, "--provider")?;
                let _ = one(model, "--model")?;
                reject_ndjson(connection)
            }
            ProviderCommand::Login { .. } | ProviderCommand::Logout { .. } => {
                reject_ndjson(connection)
            }
            ProviderCommand::Add {
                api_key,
                from_env,
                no_secret,
                store,
                keychain,
                set_default,
                ..
            } => {
                let _ = flag_once(*no_secret, "--no-secret")?;
                let _ = flag_once(*store, "--store")?;
                let _ = flag_once(*keychain, "--keychain")?;
                let _ = flag_once(*set_default, "--set-default")?;
                let mut group = 0_usize;
                if api_key.is_some() {
                    group += 1;
                }
                if from_env.is_some() {
                    group += 1;
                }
                if *no_secret > 0 {
                    group += 1;
                }
                if group > 1 {
                    return Err(UsageError::new(
                        "usage: --api-key, --from-env, and --no-secret are mutually exclusive",
                    ));
                }
                if *store > 0 && *keychain > 0 {
                    return Err(UsageError::new(
                        "usage: --store and --keychain are mutually exclusive",
                    ));
                }
                if (*store > 0 || *keychain > 0) && api_key.is_none() && from_env.is_none() {
                    return Err(UsageError::new(
                        "usage: --store and --keychain require --api-key or --from-env",
                    ));
                }
                reject_ndjson(connection)
            }
            ProviderCommand::SetKey {
                api_key, from_env, ..
            } => {
                if api_key.is_some() && from_env.is_some() {
                    return Err(UsageError::new(
                        "usage: --api-key and --from-env are mutually exclusive",
                    ));
                }
                if api_key.is_none() && from_env.is_none() {
                    return Err(UsageError::new(
                        "usage: set-key needs --api-key or --from-env",
                    ));
                }
                reject_ndjson(connection)
            }
            ProviderCommand::ClearKey { .. } => reject_ndjson(connection),
            ProviderCommand::Remove { .. } => reject_ndjson(connection),
        },
        Command::Config {
            command,
            connection,
        } => {
            if command.is_none() {
                return Err(UsageError::new(
                    "usage: rsia config <path|status|validate|apply>",
                ));
            }
            reject_ndjson(connection)?;
            Ok(())
        }
        Command::Skills {
            command,
            connection,
        } => {
            let Some(command) = command else {
                return Err(UsageError::new("usage: rsia skills list"));
            };
            match command {
                SkillsCommand::List => {
                    reject_ndjson(connection)?;
                    if connection.output.mode == OutputMode::Json {
                        return Err(UsageError::new("--json is not supported for this command"));
                    }
                    Ok(())
                }
            }
        }
        Command::Mcp {
            command,
            connection,
        } => match command {
            McpCommand::Login { manual, .. } => {
                let _ = flag_once(*manual, "--manual")?;
                reject_ndjson(connection)
            }
            McpCommand::SetKey {
                value, from_env, ..
            } => {
                if value.is_some() && from_env.is_some() {
                    return Err(UsageError::new(
                        "--value and --from-env are mutually exclusive",
                    ));
                }
                reject_ndjson(connection)
            }
            McpCommand::ClearKey { .. } => reject_ndjson(connection),
            McpCommand::Logout { .. } => reject_ndjson(connection),
        },
        // Each deferred subtree and `permissions` resolved (or pre-scanned) its
        // own refusals before this point.
        Command::Workspace(_)
        | Command::Trust(_)
        | Command::WriteAuth(_)
        | Command::Agent(_)
        | Command::Channel { .. }
        | Command::Cron { .. }
        | Command::Goal(_)
        | Command::Permissions { .. } => Ok(()),
    }
}

/// The service manager needs a data root; a bare socket names no unit.
fn no_socket(connection: &super::GlobalArgs) -> Result<(), UsageError> {
    if connection.socket.is_some() {
        return Err(UsageError::new(
            "daemon start/stop/restart and service commands work on a data root, not --socket",
        ));
    }
    Ok(())
}

/// The `session` verbs' refusals, in the order the old `from_tree` made them.
fn validate_session(
    command: &SessionCommand,
    connection: &super::GlobalArgs,
) -> Result<(), UsageError> {
    match command {
        SessionCommand::List { all, cursor, words } => {
            if let Some(word) = words.first() {
                return Err(unknown_argument(word));
            }
            let _ = flag_once(*all, "--all")?;
            let _ = one(cursor, "--cursor")?;
            reject_ndjson(connection)
        }
        SessionCommand::Attach { from_seq, words } => {
            let mut words = words.iter();
            if words.next().is_none() {
                return Err(UsageError::new(
                    "usage: rsia session attach <id> [--from-seq <n>]",
                ));
            }
            if let Some(word) = words.next() {
                return Err(unknown_argument(word));
            }
            let _ = one(from_seq, "--from-seq")?;
            Ok(())
        }
        SessionCommand::Rm { words } => {
            session_id_word(words, "rm")?;
            reject_ndjson(connection)
        }
        SessionCommand::Restore { words } => {
            session_id_word(words, "restore")?;
            reject_ndjson(connection)
        }
    }
}

/// The single id word of `session rm|restore`, or the verb's own usage line.
fn session_id_word(words: &[String], verb: &str) -> Result<(), UsageError> {
    if words.is_empty() {
        return Err(UsageError::new(format!("usage: rsia session {verb} <id>")));
    }
    if let Some(extra) = words.get(1) {
        return Err(unknown_argument(extra));
    }
    Ok(())
}
