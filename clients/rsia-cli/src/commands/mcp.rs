//! `rsia mcp login`: start, wait for, or complete an OAuth login; and
//! `rsia mcp set-key`/`clear-key`: write or delete one server's static bearer
//! token through the daemon; and `rsia mcp logout`: forget one server's stored
//! OAuth session.
//!
//! One `mcp.login` flow covers three requests: a bare request starts the login
//! and prints the authorization URL, a `login_id` waits for a browser callback,
//! and a `login_id` plus a pasted `callback_url` completes a manual login. The
//! daemon owns the flow; the CLI only renders the URL, opens a browser, or
//! reads one line back. The daemon is also the only credential writer: every
//! `set-key`, `clear-key`, and `logout` is one `credential.*` request, and a
//! value crosses the wire once inside `credential.put` and is never printed.

use std::io::{BufRead, Write};
use std::time::Duration;

use rsia_client::Client;
use rsia_protocol::McpLoginView;
use rsia_provider::config::{DeploymentView, McpServerView};
use rsia_provider::secret::{SecretSource, SecretValue};
use serde_json::{Value, json};

use crate::cli::{GlobalArgs, McpCommand, OutputMode};

use super::client::connect_one_shot;
use super::{CliError, failure_envelope, print_lines, success_envelope, write_json};
use super::{credential, deployment};

/// How long a browser login may wait for the callback.
///
/// The daemon's own pending-login budget is shorter; this budget only keeps
/// the client from giving up before the daemon answers.
const LOGIN_TIMEOUT: Duration = Duration::from_secs(6 * 60);

/// Why the login never reached a final view.
enum LoginFailure {
    /// The login itself failed: print `login failed: <error>` and exit 1.
    Login(CliError),
    /// A connection, handshake, or protocol failure: keep the `CliError` path.
    Connection(CliError),
}

/// `rsia mcp ...`: run one MCP command and return the exit code.
pub async fn run(command: McpCommand, connection: GlobalArgs) -> u8 {
    match command {
        McpCommand::Login { server, manual } => login(server, manual, connection).await,
        McpCommand::SetKey {
            server,
            value,
            from_env,
        } => set_key(&server, value.as_deref(), from_env.as_deref(), &connection).await,
        McpCommand::ClearKey { server } => clear_key(&server, &connection).await,
        McpCommand::Logout { server } => logout(&server, &connection).await,
    }
}

/// `rsia mcp login <server>`: start, wait for, or complete an OAuth login.
async fn login(server: String, manual: u8, connection: GlobalArgs) -> u8 {
    let json = connection.output.mode == OutputMode::Json;
    match login_flow(server, manual, &connection).await {
        Ok(view) => {
            if json {
                write_json(&success_envelope(json!(view)));
            } else if !connection.output.quiet {
                println!(
                    "login complete: {} {}, {} tools",
                    view.server,
                    view.state.as_str(),
                    view.tool_count
                );
            }
            0
        }
        Err(LoginFailure::Login(error)) => {
            if json {
                write_json(&failure_envelope(&error));
            } else {
                eprintln!("login failed: {error}");
            }
            1
        }
        Err(LoginFailure::Connection(error)) => {
            if json {
                write_json(&failure_envelope(&error));
            } else {
                eprintln!("{error}");
            }
            error.exit_code()
        }
    }
}

async fn login_flow(
    server: String,
    manual: u8,
    connection: &GlobalArgs,
) -> Result<McpLoginView, LoginFailure> {
    let json = connection.output.mode == OutputMode::Json;
    let client = connect_one_shot(connection)
        .await
        .map_err(LoginFailure::Connection)?;
    let result = flow(&client, &server, manual > 0, json).await;
    let _ = client.close().await;
    result
}

/// What a local verb prints: human rows and the same data for `--json`.
struct Rendered {
    lines: Vec<String>,
    data: Value,
}

/// Render one local verb's outcome and return its exit code.
fn finish(result: Result<Rendered, CliError>, connection: &GlobalArgs) -> u8 {
    let json = connection.output.mode == OutputMode::Json;
    match result {
        Ok(rendered) => {
            if json {
                write_json(&success_envelope(rendered.data));
            } else if !connection.output.quiet {
                print_lines(&rendered.lines);
            }
            0
        }
        Err(error) => {
            if json {
                write_json(&failure_envelope(&error));
            } else {
                eprintln!("{error}");
            }
            error.exit_code()
        }
    }
}

/// `rsia mcp set-key <server>`: write or rotate the server's static bearer
/// token in the store its `bearer_token` reference names.
async fn set_key(
    server: &str,
    value: Option<&str>,
    from_env: Option<&str>,
    connection: &GlobalArgs,
) -> u8 {
    finish(
        write_token(server, value, from_env, connection).await,
        connection,
    )
}

/// The credential entries `clear-key` may delete and what the config declared.
#[derive(Debug)]
struct ClearTargets {
    /// The entries to delete, each one a safe reference.
    sources: Vec<SecretSource>,
    /// Whether the server declares a `bearer_token` in config.toml.
    bearer_configured: bool,
    /// Whether the server itself is configured in config.toml.
    server_configured: bool,
}

/// `rsia mcp clear-key <server>`: delete the server's static bearer token
/// entry, idempotently.
async fn clear_key(server: &str, connection: &GlobalArgs) -> u8 {
    finish(clear_run(server, connection).await, connection)
}

/// Read the projection, decide the targets, delete them, and judge the outcome.
async fn clear_run(server: &str, connection: &GlobalArgs) -> Result<Rendered, CliError> {
    connection.validate().map_err(CliError::from)?;
    let root = connection.data_root().map_err(CliError::from_client)?;
    let view = deployment::read_config_view(&root)?;
    let targets = clear_targets(&view, server)?;
    let removed = delete_targets(connection, &targets.sources).await?;
    let removed = clear_outcome(&targets, server, removed)?;
    Ok(Rendered {
        lines: vec![format!("removed {removed}")],
        data: json!({ "server": server, "removed": removed }),
    })
}

/// Decide which entries `clear-key` may delete for `server`.
///
/// A same-named provider owns `keychain:<server>` and `store:providers/<server>`
/// too, so it refuses before either path can reach them. A configured
/// `bearer_token` names exactly one entry, so only it is deleted. Otherwise the
/// server owns no reference and both writable backends are candidates, but a
/// channel bot of the same name also owns the keychain entry: that collision
/// refuses instead of deleting another domain's credential.
///
/// # Errors
///
/// [`CliError::Io`] (exit 1) when the server's `bearer_token` is malformed, and
/// when a same-named provider or channel bot owns the candidate entries.
fn clear_targets(view: &DeploymentView, server: &str) -> Result<ClearTargets, CliError> {
    ensure_not_a_provider(view, server)?;
    let Some(entry) = view.mcp_server(server) else {
        return orphan_targets(server, false);
    };
    let Some(raw) = entry.bearer_token.as_deref() else {
        return orphan_targets(server, true);
    };
    let source = SecretSource::parse(raw, server).map_err(|error| {
        CliError::Io(format!(
            "mcp.servers.{server}.bearer_token: {}",
            error.message
        ))
    })?;
    Ok(ClearTargets {
        sources: vec![source],
        bearer_configured: true,
        server_configured: true,
    })
}

/// Refuse a name that is also a provider.
///
/// The guard cannot depend on `bearer_token`: a provider's credential lives at
/// `keychain:<id>` and `store:providers/<id>`, which is exactly where a declared
/// MCP reference of the same name can point. `set-key` and `clear-key` share
/// this check so neither can overwrite the other domain's credential.
fn ensure_not_a_provider(view: &DeploymentView, server: &str) -> Result<(), CliError> {
    if view.provider(server).is_some() {
        return Err(CliError::Io(format!(
            "`{server}` is also a provider and owns its credential; run `rsia provider set-key {server}` or `rsia provider clear-key {server}`"
        )));
    }
    Ok(())
}

/// The candidates for a server that declares no reference, or a refusal when
/// the same name belongs to another domain in the shared keychain service.
fn orphan_targets(server: &str, server_configured: bool) -> Result<ClearTargets, CliError> {
    // Channel bots share the same keychain service under
    // `channel-<channel>-<bot>`. Refusing a name with that shape keeps a typo
    // from deleting a bot's credential, which no MCP command can restore.
    if server.starts_with("channel-") {
        return Err(CliError::Io(format!(
            "`{server}` looks like a channel bot keychain account; channel credentials are cleared with `rsia channel clear-key`"
        )));
    }
    Ok(ClearTargets {
        sources: vec![
            SecretSource::Keychain {
                provider_id: server.to_owned(),
            },
            SecretSource::Store {
                entry_id: format!("providers/{server}"),
            },
        ],
        bearer_configured: false,
        server_configured,
    })
}

/// Delete every source through the daemon.
///
/// An unreachable daemon or a backend the daemon cannot reach fails the whole
/// command: `removed false` would only prove the backend was silent, so the
/// command fails closed instead of reporting an unproven removal.
///
/// # Errors
///
/// The daemon's error, including [`CliError::Unavailable`] with the start hint
/// when the daemon cannot be reached.
async fn delete_targets(
    connection: &GlobalArgs,
    sources: &[SecretSource],
) -> Result<bool, CliError> {
    let mut removed = false;
    for source in sources {
        let view = credential::delete(connection, &source.ref_string()).await?;
        if view.removed {
            removed = true;
        }
    }
    Ok(removed)
}

/// Reject an outcome that deleted nothing and had nothing to delete.
///
/// A configured bearer is idempotent: `removed false` is success because the
/// declaration still names the token. Without one, nothing was cleared, so a
/// configured server is pointed at `logout` and an unknown name is named.
///
/// # Errors
///
/// [`CliError::not_found`] (exit 1) in the two empty cases.
fn clear_outcome(targets: &ClearTargets, server: &str, removed: bool) -> Result<bool, CliError> {
    if removed || targets.bearer_configured {
        return Ok(removed);
    }
    if targets.server_configured {
        return Err(CliError::not_found(format!(
            "mcp server `{server}` has no bearer_token and no credential entry; its OAuth session is cleared with `rsia mcp logout {server}`"
        )));
    }
    Err(CliError::not_found(format!(
        "mcp server `{server}` is not configured and has no credential entry"
    )))
}

/// `rsia mcp logout <server>`: forget the server's stored OAuth session.
async fn logout(server: &str, connection: &GlobalArgs) -> u8 {
    finish(logout_run(server, connection).await, connection)
}

/// Read the projection, confirm the server is configured, and delete its
/// OAuth bundle.
async fn logout_run(server: &str, connection: &GlobalArgs) -> Result<Rendered, CliError> {
    connection.validate().map_err(CliError::from)?;
    let root = connection.data_root().map_err(CliError::from_client)?;
    let view = deployment::read_config_view(&root)?;
    let entry = view.mcp_server(server).ok_or_else(|| {
        CliError::not_found(format!(
            "mcp server `{server}` is not configured in config.toml"
        ))
    })?;
    ensure_oauth_session(entry)?;
    let removed = credential::delete(connection, &oauth_bundle_source(server).ref_string())
        .await?
        .removed;
    Ok(Rendered {
        lines: vec![
            format!("removed {removed}"),
            "note: the remote session was not revoked".to_string(),
        ],
        data: json!({ "server": server, "removed": removed, "remote_revoked": false }),
    })
}

/// The store entry that holds one server's OAuth bundle.
fn oauth_bundle_source(server: &str) -> SecretSource {
    SecretSource::Store {
        entry_id: format!("mcp/{server}"),
    }
}

/// Refuse a server whose credential is a static bearer.
///
/// A server with a static `bearer_token` keeps its credential in the
/// `bearer_token` entry, which is `clear-key`'s to delete, so `logout` refuses
/// and points there instead of deleting nothing.
///
/// # Errors
///
/// [`CliError::not_found`] (exit 1) when the server uses a static token.
fn ensure_oauth_session(entry: &McpServerView) -> Result<(), CliError> {
    if entry.bearer_token.is_some() {
        return Err(CliError::not_found(format!(
            "mcp server `{}` uses a static bearer_token; run `rsia mcp clear-key {}` to delete it",
            entry.name, entry.name
        )));
    }
    Ok(())
}

/// Read the configured server, resolve its reference, capture one value, and
/// write it to the store.
async fn write_token(
    server: &str,
    value: Option<&str>,
    from_env: Option<&str>,
    connection: &GlobalArgs,
) -> Result<Rendered, CliError> {
    connection.validate().map_err(CliError::from)?;
    let root = connection.data_root().map_err(CliError::from_client)?;
    let view = deployment::read_view(&root)?;
    let entry = view.mcp_server(server).ok_or_else(|| {
        CliError::not_found(format!(
            "mcp server `{server}` is not configured in config.toml"
        ))
    })?;
    ensure_not_a_provider(&view, server)?;
    // Decide where the value goes before reading it: a server without a
    // reference must fail without consuming a prompt or an environment value.
    let source = set_key_source(entry)?;
    let value = capture_value(value, from_env)?;
    let secret_ref = source.ref_string();
    credential::put(connection, &secret_ref, value.expose()).await?;
    Ok(Rendered {
        lines: vec![format!("secret_ref = {secret_ref}")],
        data: json!({ "server": server, "secret_ref": secret_ref }),
    })
}

/// The store source one configured server's `bearer_token` names.
///
/// # Errors
///
/// [`CliError::validation`] (exit 2) when the server has no `bearer_token`, and
/// [`CliError::config_invalid`] (exit 5) when the reference is malformed or
/// names another entry.
fn set_key_source(entry: &McpServerView) -> Result<SecretSource, CliError> {
    let raw = entry.bearer_token.as_deref().ok_or_else(|| {
        CliError::validation(format!(
            "mcp server `{}` has no bearer_token; add one in config.toml and run `rsia config apply`",
            entry.name
        ))
    })?;
    SecretSource::parse(raw, &entry.name).map_err(|error| {
        CliError::config_invalid(format!(
            "mcp.servers.{} bearer_token: {}",
            entry.name, error.message
        ))
    })
}

/// Capture the token from exactly one source: `--value`, `--from-env`, or the
/// prompt.
///
/// # Errors
///
/// [`CliError::validation`] (exit 2) for both flags together, an empty,
/// oversized, or control-character value, and an unset or invalid variable.
fn capture_value(value: Option<&str>, from_env: Option<&str>) -> Result<SecretValue, CliError> {
    match (value, from_env) {
        // `cli/validate.rs` rejects this combination at parse time; the arm is
        // kept so this private function is total for any future caller.
        (Some(_), Some(_)) => Err(CliError::validation(
            "--value and --from-env are mutually exclusive",
        )),
        (Some(""), None) => super::provider::capture_prompt(),
        (Some(raw), None) => capture_inline(raw),
        (None, Some(variable)) => super::provider::capture_from_env_with_hint(
            variable,
            "omit --from-env to enter it at a prompt",
        ),
        (None, None) => super::provider::capture_prompt(),
    }
}

/// Validate one literal `--value`.
fn capture_inline(raw: &str) -> Result<SecretValue, CliError> {
    let value = crate::secret_input::validate_secret_input(raw)
        .map_err(|error| CliError::validation(format!("--value: {error}")))?;
    if let Err(message) = crate::secret_input::reject_control_characters(value) {
        return Err(CliError::validation(format!("--value: {message}")));
    }
    Ok(SecretValue::new(value.to_owned()))
}

/// Run the start, then the wait or completion, on one connection.
async fn flow(
    client: &Client,
    server: &str,
    manual: bool,
    json: bool,
) -> Result<McpLoginView, LoginFailure> {
    let started = send(
        client,
        json!({"server": server, "manual": manual}),
        LOGIN_TIMEOUT,
    )
    .await?;
    let Some(login_id) = started.login_id else {
        return Err(LoginFailure::Login(CliError::Io(
            "the daemon returned no login id".to_string(),
        )));
    };
    let Some(url) = started.authorization_url else {
        return Err(LoginFailure::Login(CliError::Io(
            "the daemon returned no authorization URL".to_string(),
        )));
    };
    if !json {
        println!("authorization url: {url}");
    }

    // The daemon downgrades to a manual login when its loopback listener cannot
    // bind, so the started view decides how the callback arrives.
    let outcome = if started.manual {
        if !json {
            println!("paste the full callback URL:");
            let _ = std::io::stdout().flush();
        }
        let callback_url = tokio::task::spawn_blocking(read_callback)
            .await
            .map_err(|error| {
                LoginFailure::Login(CliError::Io(format!("callback reader failed: {error}")))
            })?
            .map_err(|error| LoginFailure::Login(CliError::Io(error)))?;
        send(
            client,
            json!({
                "server": server,
                "login_id": login_id,
                "callback_url": callback_url,
            }),
            LOGIN_TIMEOUT,
        )
        .await?
    } else {
        open_browser(&url);
        send(
            client,
            json!({"server": server, "login_id": login_id}),
            LOGIN_TIMEOUT,
        )
        .await?
    };

    match outcome.error {
        Some(reason) => Err(LoginFailure::Login(CliError::Io(reason))),
        None => Ok(outcome),
    }
}

/// Send one `mcp.login` request and decode the view.
///
/// A daemon-side refusal is a login failure; a transport, handshake, or decode
/// failure keeps the shared [`CliError`] exit code.
async fn send(
    client: &Client,
    params: Value,
    timeout: Duration,
) -> Result<McpLoginView, LoginFailure> {
    let value = client
        .request_with_timeout("mcp.login", params, timeout)
        .await
        .map_err(|error| {
            let error = CliError::from_client(error);
            match &error {
                CliError::Server { .. } => LoginFailure::Login(error),
                _ => LoginFailure::Connection(error),
            }
        })?;
    serde_json::from_value(value).map_err(|error| {
        LoginFailure::Connection(CliError::Io(format!("invalid mcp.login result: {error}")))
    })
}

/// Best-effort browser launch.
///
/// Every failure is ignored: the authorization URL is already printed, so the
/// user can open it by hand.
fn open_browser(url: &str) {
    let program = if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    let _ = std::process::Command::new(program)
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

/// Read one callback URL from stdin.
fn read_callback() -> Result<String, String> {
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|error| format!("could not read the callback URL: {error}"))?;
    let line = line.trim();
    if line.is_empty() {
        return Err("no callback URL was pasted".to_string());
    }
    Ok(line.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server(name: &str, bearer_token: Option<&str>) -> McpServerView {
        McpServerView {
            name: name.to_owned(),
            bearer_token: bearer_token.map(str::to_owned),
        }
    }

    #[test]
    fn set_key_source_follows_the_configured_reference() {
        assert_eq!(
            set_key_source(&server("remote", Some("keychain:remote")))
                .expect("a keychain reference"),
            SecretSource::Keychain {
                provider_id: "remote".into()
            }
        );
        assert_eq!(
            set_key_source(&server("remote", Some("store:providers/remote")))
                .expect("a store reference"),
            SecretSource::Store {
                entry_id: "providers/remote".into()
            }
        );
    }

    #[test]
    fn set_key_source_rejects_a_missing_bearer() {
        let error = set_key_source(&server("remote", None)).expect_err("no reference");
        assert_eq!(error.exit_code(), 2);
        assert!(error.to_string().contains("config apply"), "{error}");
    }

    #[test]
    fn set_key_source_rejects_a_foreign_reference() {
        let error =
            set_key_source(&server("remote", Some("store:mcp/remote"))).expect_err("wrong store");
        assert_eq!(error.exit_code(), 5);
    }

    #[test]
    fn capture_value_rejects_two_sources() {
        let error = capture_value(Some("tok"), Some("TOKEN")).expect_err("two sources");
        assert_eq!(error.exit_code(), 2);
        assert!(error.to_string().contains("mutually exclusive"), "{error}");
    }

    fn view(text: &str) -> rsia_provider::config::DeploymentView {
        rsia_provider::config::parse_deployment(text, std::path::Path::new("config.toml"))
            .expect("a valid deployment")
    }

    #[test]
    fn clear_targets_delete_the_declared_source_only() {
        let keychain = view("[mcp.servers.remote]\nbearer_token = \"keychain:remote\"\n");
        assert_eq!(
            clear_targets(&keychain, "remote").unwrap().sources,
            vec![SecretSource::Keychain {
                provider_id: "remote".into()
            }]
        );
        let store = view("[mcp.servers.remote]\nbearer_token = \"store:providers/remote\"\n");
        assert_eq!(
            clear_targets(&store, "remote").unwrap().sources,
            vec![SecretSource::Store {
                entry_id: "providers/remote".into()
            }]
        );
    }

    #[test]
    fn clear_targets_refuse_a_provider_name_collision() {
        let provider_only = view("[[providers]]\nprovider_id = \"alpha\"\n");
        let error = clear_targets(&provider_only, "alpha").unwrap_err();
        assert_eq!(error.exit_code(), 1);
        assert!(error.to_string().contains("provider clear-key"), "{error}");

        let both = view(
            "[[providers]]\nprovider_id = \"alpha\"\n\n[mcp.servers.alpha]\nurl = \"https://alpha.test/mcp\"\n",
        );
        let error = clear_targets(&both, "alpha").unwrap_err();
        assert_eq!(error.exit_code(), 1);
        assert!(error.to_string().contains("provider clear-key"), "{error}");

        // The guard cannot depend on `bearer_token`: a declared reference of the
        // same name points at the provider's own credential.
        let with_bearer = view(
            "[[providers]]\nprovider_id = \"alpha\"\n\n[mcp.servers.alpha]\nbearer_token = \"keychain:alpha\"\n",
        );
        let error = clear_targets(&with_bearer, "alpha").unwrap_err();
        assert_eq!(error.exit_code(), 1);
        assert!(error.to_string().contains("provider clear-key"), "{error}");
    }

    #[test]
    fn set_key_refuses_a_provider_name_collision() {
        let both = view(
            "[[providers]]\nprovider_id = \"alpha\"\n\n[mcp.servers.alpha]\nbearer_token = \"keychain:alpha\"\n",
        );
        let error = ensure_not_a_provider(&both, "alpha").unwrap_err();
        assert_eq!(error.exit_code(), 1);
        assert!(
            error.to_string().contains("provider set-key")
                && error.to_string().contains("provider clear-key"),
            "{error}"
        );
    }

    #[test]
    fn clear_targets_clean_orphans_that_no_provider_owns() {
        let empty = view("[[providers]]\nprovider_id = \"alpha\"\n");
        let targets = clear_targets(&empty, "gone").unwrap();
        assert_eq!(targets.sources.len(), 2);
        assert!(!targets.server_configured);
        assert!(!targets.bearer_configured);
    }

    #[test]
    fn clear_targets_refuse_a_channel_account_name() {
        let error = clear_targets(&view(""), "channel-slack-bot1").unwrap_err();
        assert_eq!(error.exit_code(), 1);
        assert!(error.to_string().contains("channel clear-key"), "{error}");
    }

    #[test]
    fn clear_outcome_is_idempotent_only_with_a_configured_bearer() {
        let idempotent = ClearTargets {
            sources: Vec::new(),
            bearer_configured: true,
            server_configured: true,
        };
        assert!(!clear_outcome(&idempotent, "remote", false).unwrap());
        let missing = ClearTargets {
            sources: Vec::new(),
            bearer_configured: false,
            server_configured: true,
        };
        let error = clear_outcome(&missing, "remote", false).unwrap_err();
        assert_eq!(error.exit_code(), 1);
        assert!(error.to_string().contains("mcp logout remote"), "{error}");
    }

    #[test]
    fn clear_outcome_accepts_a_removal_without_a_configured_bearer() {
        let targets = ClearTargets {
            sources: Vec::new(),
            bearer_configured: false,
            server_configured: false,
        };
        assert!(clear_outcome(&targets, "remote", true).unwrap());
    }

    #[test]
    fn logout_refuses_a_static_token_server() {
        let entry = McpServerView {
            name: "remote".into(),
            bearer_token: Some("keychain:remote".into()),
        };
        let error = ensure_oauth_session(&entry).unwrap_err();
        assert_eq!(error.exit_code(), 1);
        assert!(
            error.to_string().contains("rsia mcp clear-key remote"),
            "{error}"
        );
    }

    #[test]
    fn logout_accepts_a_server_without_a_static_bearer() {
        let entry = McpServerView {
            name: "remote".into(),
            bearer_token: None,
        };
        assert!(ensure_oauth_session(&entry).is_ok());
    }

    #[test]
    fn mcp_set_key_debug_redacts_the_value() {
        let rendered = format!(
            "{:?}",
            McpCommand::SetKey {
                server: "remote".into(),
                value: Some("tok".into()),
                from_env: None,
            }
        );
        assert!(!rendered.contains("tok"), "{rendered}");
        assert!(rendered.contains("[redacted]"), "{rendered}");
    }
}
