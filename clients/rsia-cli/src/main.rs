//! The rsia command line.

use std::process::ExitCode;

use rsia_cli::cli;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // The bridge supervisor runs before any runtime exists: its namespace legs
    // must happen while the process is still single-threaded, so it cannot be a
    // `#[tokio::main]` body.
    if args
        .first()
        .is_some_and(|first| first == rsia_cli::commands::bridge::SUBCOMMAND)
    {
        return ExitCode::from(rsia_cli::commands::bridge::run_blocking(&args[1..]));
    }
    if args
        .first()
        .is_some_and(|first| first == rsia_cli::commands::cred_client::SUBCOMMAND)
    {
        return ExitCode::from(rsia_cli::commands::cred_client::run_blocking(&args[1..]));
    }
    if args
        .first()
        .is_some_and(|first| first == rsia_cli::commands::sandbox_connect::SUBCOMMAND)
    {
        return ExitCode::from(rsia_cli::commands::sandbox_connect::run_blocking(
            &args[1..],
        ));
    }
    if args
        .first()
        .is_some_and(|first| first == rsia_cli::commands::sandbox_ssh::SUBCOMMAND)
    {
        return ExitCode::from(rsia_cli::commands::sandbox_ssh::run_blocking(&args[1..]));
    }
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::FAILURE;
        }
    };
    ExitCode::from(runtime.block_on(run(args)))
}

async fn run(args: Vec<String>) -> u8 {
    let command = match cli::parse_args(args) {
        Ok(command) => command,
        Err(error) => {
            eprintln!("{error}");
            return error.exit_code();
        }
    };
    match command {
        cli::Command::Init { options } => rsia_cli::commands::setup::run(options).await,
        cli::Command::Provider {
            command,
            connection,
        } => match command {
            cli::ProviderCommand::List { template, .. } => {
                rsia_cli::commands::provider::provider_list(connection, template > 0)
            }
            cli::ProviderCommand::Default { provider_id, model } => {
                let model = model
                    .into_iter()
                    .next()
                    .expect("validate requires one --model");
                rsia_cli::commands::provider::provider_default(provider_id, model, connection).await
            }
            cli::ProviderCommand::Test {
                provider, model, ..
            } => {
                let model = model.into_iter().next();
                let provider = provider.into_iter().next();
                rsia_cli::commands::provider::provider_test(provider, model, connection).await
            }
            cli::ProviderCommand::Login {
                provider_id,
                device,
            } => {
                rsia_cli::commands::provider::provider_login(provider_id, device > 0, connection)
                    .await
            }
            cli::ProviderCommand::Logout { provider_id } => {
                rsia_cli::commands::provider::provider_logout(provider_id, connection).await
            }
            cli::ProviderCommand::Add {
                template_id,
                model,
                base_url,
                api_key,
                from_env,
                no_secret,
                store,
                keychain,
                set_default,
            } => {
                rsia_cli::commands::provider_manage::provider_add(
                    rsia_cli::commands::provider_manage::AddOptions {
                        template_id,
                        model,
                        base_url,
                        api_key,
                        from_env,
                        no_secret: no_secret > 0,
                        store: store > 0,
                        keychain: keychain > 0,
                        set_default: set_default > 0,
                    },
                    connection,
                )
                .await
            }
            cli::ProviderCommand::SetKey {
                provider_id,
                api_key,
                from_env,
            } => {
                rsia_cli::commands::provider_manage::provider_set_key(
                    provider_id,
                    api_key,
                    from_env,
                    connection,
                )
                .await
            }
            cli::ProviderCommand::ClearKey { provider_id } => {
                rsia_cli::commands::provider_manage::provider_clear_key(provider_id, connection)
                    .await
            }
            cli::ProviderCommand::Remove { provider_id } => {
                rsia_cli::commands::provider_manage::provider_remove(provider_id, connection).await
            }
        },
        cli::Command::Config {
            command,
            connection,
        } => match command.expect("validate requires a config subcommand") {
            cli::ConfigCommand::Path => rsia_cli::commands::config::config_path(connection).await,
            cli::ConfigCommand::Status => rsia_cli::commands::config::status(connection).await,
            cli::ConfigCommand::Validate => rsia_cli::commands::config::validate(connection).await,
            cli::ConfigCommand::Apply => rsia_cli::commands::config::apply(connection).await,
        },
        cli::Command::Skills {
            command,
            connection,
        } => {
            let cli::SkillsCommand::List =
                command.expect("validate requires the skills list subcommand");
            rsia_cli::commands::skills::run(connection).await
        }
        cli::Command::Session {
            command,
            connection,
        } => {
            let command = command.expect("validate requires a session subcommand");
            rsia_cli::commands::session::run(command, connection).await
        }
        cli::Command::Mcp {
            command,
            connection,
        } => rsia_cli::commands::mcp::run(command, connection).await,
        cli::Command::Daemon {
            command,
            connection,
        } => rsia_cli::commands::daemon::run(command, connection).await,
        cli::Command::Service {
            command,
            connection,
        } => rsia_cli::commands::service::run(command, connection).await,
        cli::Command::Ask {
            words,
            connection,
            no_stream,
            add_dirs,
            attachments,
            ..
        } => {
            rsia_cli::commands::ask::run(
                words.join(" "),
                connection,
                no_stream == 0,
                add_dirs,
                attachments,
                rsia_cli::commands::stream::Interrupts::ctrl_c(),
            )
            .await
        }
        cli::Command::Tui { connection } => rsia_cli::commands::tui::run(connection).await,
        cli::Command::Workspace(command) => rsia_cli::commands::run(command).await,
        cli::Command::Trust(command) => rsia_cli::commands::trust::run(command).await,
        cli::Command::WriteAuth(command) => rsia_cli::commands::write_auth::run(command).await,
        cli::Command::Agent(command) => rsia_cli::commands::agent::run(command).await,
        cli::Command::Status { connection } => rsia_cli::commands::status::run(connection).await,
        cli::Command::Doctor { connection } => rsia_cli::commands::doctor::run(connection).await,
        cli::Command::Permissions {
            request,
            connection,
        } => rsia_cli::commands::permissions::run(request, connection).await,
        cli::Command::Channel {
            command,
            connection,
        } => rsia_cli::commands::channel::run(command, connection).await,
        cli::Command::Cron {
            command,
            connection,
        } => rsia_cli::commands::cron::run(command, connection).await,
        cli::Command::Goal(command) => rsia_cli::commands::goal::run(command).await,
        cli::Command::Chat { connection } => {
            rsia_cli::commands::chat::run(
                connection,
                rsia_cli::commands::stream::Interrupts::ctrl_c(),
            )
            .await
        }
    }
}
