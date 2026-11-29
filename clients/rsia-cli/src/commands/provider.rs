//! `rsia provider`: the local management commands, `list` and `default`
//! (spec 143), the daemon probe (spec 32), and the credential verbs (specs 33
//! and 137) whose writes the daemon owns.

use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;

use rsia_protocol::{ConfigApplyView, ErrorCode, ErrorData, ProviderTestView, Timestamp};
use rsia_provider::config::{
    DeploymentConfig, ModelBinding, ProviderConfig, ProviderOAuthConfig, load_deployment,
    resolve_model_reference, validate_deployment,
};
use rsia_provider::diagnostics::NoDiagnostics;
use rsia_provider::oauth::{
    LOGIN_TIMEOUT, LoginError, LoginFlow, LoginPrompter, ReqwestTokenTransport, SystemOAuthClock,
    TokenError, login,
};
use rsia_provider::reqwest_transport::ReqwestTransport;
use rsia_provider::secret::{
    InMemorySecretStore, SecretError, SecretSource, SecretStore, SecretValue, is_valid_env_name,
    is_valid_provider_id,
};
use rsia_provider::test::{ProviderTestError, ProviderTestRequest, run_provider_test};
use rsia_provider::{
    PROVIDER_TEMPLATES, ProviderBuilder, ProviderSnapshot, ProviderTemplate, provider_template,
};
use serde_json::json;

use crate::cli::{self, GlobalArgs, OutputMode};

use super::client::{connect_one_shot, request};
use super::config::apply_status_word;
use super::credential;
use super::deployment;
use super::{CliError, failure_envelope, success_envelope, write_json};

/// `rsia provider list`: list every declared provider from the authored
/// `config.toml`.
///
/// Read-only and local: it never connects to a daemon and never resolves a
/// secret value, only the reference scheme. It intentionally lists what the
/// current applied validation would reject, so a hand-edited file stays
/// inspectable before it is published. Exit codes follow [`CliError`]: 2 for a
/// missing config, 5 for an invalid one or a bad `secret_ref`. `--quiet`
/// suppresses the text lines but still validates every reference, while
/// `--template` prints the built-in catalog without reading `config.toml`.
pub fn provider_list(connection: GlobalArgs, templates: bool) -> u8 {
    let json = connection.output.mode == OutputMode::Json;
    match list_providers(&connection, templates) {
        Ok(()) => 0,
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

fn list_providers(connection: &GlobalArgs, templates: bool) -> Result<(), CliError> {
    connection.validate().map_err(CliError::from)?;
    if templates {
        print_templates(connection);
        return Ok(());
    }
    let root = connection.data_root().map_err(CliError::from_client)?;
    let view = deployment::read_view(&root)?;
    let json = connection.output.mode == OutputMode::Json;
    let quiet = connection.output.quiet;

    let mut lines = Vec::new();
    let mut rows = Vec::new();
    for (index, provider) in view.providers.iter().enumerate() {
        let kind = credential_kind(index, &provider.provider_id, provider.secret_ref.as_deref())?;
        if json {
            rows.push(json!({
                "provider_id": provider.provider_id,
                "display": display_name(&provider.provider_id),
                "base_url": provider.base_url,
                "models": provider.models,
                "secret": kind,
            }));
        } else if !quiet {
            let models = if provider.models.is_empty() {
                "-".to_owned()
            } else {
                provider.models.join(",")
            };
            let display = display_name(&provider.provider_id);
            lines.push(format!(
                "{} {display} {} {models} {kind}",
                provider.provider_id, provider.base_url
            ));
        }
    }

    if json {
        write_json(&success_envelope(json!({ "providers": rows })));
    } else if !quiet {
        super::print_lines(&lines);
    }
    Ok(())
}

/// The catalog display name, or `-` for a provider the catalog does not list.
fn display_name(provider_id: &str) -> &'static str {
    provider_template(provider_id).map_or("-", |template| template.display)
}

/// `provider list --template`: print the built-in catalog without reading any
/// config, so a first-time user can discover an add target.
fn print_templates(connection: &GlobalArgs) {
    let json = connection.output.mode == OutputMode::Json;
    if json {
        let rows: Vec<_> = PROVIDER_TEMPLATES
            .iter()
            .map(|template| {
                json!({
                    "provider_id": template.provider_id,
                    "display": template.display,
                    "default_base_url": template.default_base_url,
                    "api_key_env_candidates": template.api_key_env_candidates,
                    "example_command": example_add_command(template),
                })
            })
            .collect();
        write_json(&success_envelope(json!({ "templates": rows })));
    } else if !connection.output.quiet {
        let lines: Vec<String> = PROVIDER_TEMPLATES
            .iter()
            .map(|template| {
                format!(
                    "{} {} {} {}",
                    template.provider_id,
                    template.display,
                    template.default_base_url,
                    example_add_command(template)
                )
            })
            .collect();
        super::print_lines(&lines);
    }
}

/// The example `provider add` command shown by `--template`.
fn example_add_command(template: &ProviderTemplate) -> String {
    match template.api_key_env_candidates.first() {
        Some(variable) => format!(
            "rsia provider add {} --model <model> --from-env {variable}",
            template.provider_id
        ),
        None => format!("rsia provider add {} --model <model>", template.provider_id),
    }
}

/// Captures one value from the CLI's own environment. The value is returned
/// once and never printed; a missing or empty variable is a validation error.
///
/// # Errors
///
/// [`CliError::validation`] (exit 2) for a malformed variable name, a variable
/// that is unset, empty, non-UTF-8, too large, or carries control characters.
pub fn capture_from_env(variable: &str) -> Result<SecretValue, CliError> {
    capture_from_env_with_hint(variable, "pass --api-key")
}

/// Captures one value from the CLI's own environment, naming the alternative a
/// caller offers when the variable is unset (a flag of its own command, or a
/// prompt). The value is returned once and never printed.
///
/// # Errors
///
/// [`CliError::validation`] (exit 2) for a malformed variable name, a variable
/// that is unset, empty, non-UTF-8, too large, or carries control characters.
pub fn capture_from_env_with_hint(
    variable: &str,
    alternative: &str,
) -> Result<SecretValue, CliError> {
    if !is_valid_env_name(variable) {
        return Err(CliError::validation(format!(
            "--from-env {variable}: not a valid environment variable name"
        )));
    }
    let raw = match std::env::var(variable) {
        Ok(raw) => raw,
        Err(std::env::VarError::NotPresent) => {
            return Err(CliError::validation(format!(
                "--from-env {variable}: variable {variable} is not set; set it in this shell or {alternative}"
            )));
        }
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(CliError::validation(format!(
                "--from-env {variable}: variable {variable} is not valid UTF-8"
            )));
        }
    };
    let raw = match crate::secret_input::take_secret_input(raw) {
        Ok(raw) => raw,
        Err(crate::secret_input::InputError::Empty) => {
            return Err(CliError::validation(format!(
                "--from-env {variable}: variable {variable} is empty"
            )));
        }
        Err(crate::secret_input::InputError::TooLarge) => {
            return Err(CliError::validation(format!(
                "--from-env {variable}: value exceeds {} bytes",
                rsia_provider::secret::MAX_SECRET_BYTES
            )));
        }
        Err(crate::secret_input::InputError::Io) => {
            return Err(CliError::validation(format!(
                "--from-env {variable}: variable {variable} could not be read"
            )));
        }
    };
    if let Err(message) = crate::secret_input::reject_control_characters(&raw) {
        return Err(CliError::validation(format!(
            "--from-env {variable}: {message}"
        )));
    }
    Ok(SecretValue::new(raw))
}

/// Captures one value from the masked prompt or piped standard input.
///
/// The prompt accepts the same bytes as `--value`, so it applies the same
/// control-character rule: a token carries printable bytes, and a control
/// character is a typo or an escape sequence.
///
/// # Errors
///
/// [`CliError::validation`] (exit 2) for an empty, oversized, unreadable, or
/// control-character value.
pub(crate) fn capture_prompt() -> Result<SecretValue, CliError> {
    let raw = crate::secret_input::read_secret_input()
        .map_err(|error| CliError::validation(error.to_string()))?;
    if let Err(message) = crate::secret_input::reject_control_characters(&raw) {
        return Err(CliError::validation(format!("the captured {message}")));
    }
    Ok(SecretValue::new(raw))
}

/// The credential kind of one provider: `none`, `keychain`, or `store`.
///
/// The reference itself is never returned or printed. An unrecognized scheme,
/// or a `keychain:` id that does not match its provider, is a config failure.
///
/// # Errors
///
/// [`CliError::config_invalid`] naming `providers.<index>.secret_ref`.
fn credential_kind(
    index: usize,
    provider_id: &str,
    secret_ref: Option<&str>,
) -> Result<&'static str, CliError> {
    let Some(raw) = secret_ref else {
        return Ok("none");
    };
    match SecretSource::parse(raw, provider_id) {
        Ok(SecretSource::Keychain { .. }) => Ok("keychain"),
        Ok(SecretSource::Store { .. }) => Ok("store"),
        Err(error) => Err(CliError::config_invalid(format!(
            "providers.{index}.secret_ref: {}",
            error.message
        ))),
    }
}

/// `rsia provider default <provider_id> --model <model>`: switch the
/// deployment's default provider and model.
///
/// Validates against the authored `config.toml` before connecting, so an
/// unknown provider (exit 1) or a model outside it (exit 2) never reaches the
/// daemon. On success it edits only the two `[model]` keys and publishes one
/// `config.apply` candidate; the local file is never written. Exit codes follow
/// [`CliError`].
///
/// The publication carries no `expected_version`, so an edit published between
/// this command's read and its apply is overwritten (last writer wins). Spec
/// 143 §6 records that risk as accepted, matching `agent create`.
pub async fn provider_default(provider_id: String, model: String, connection: GlobalArgs) -> u8 {
    let json = connection.output.mode == OutputMode::Json;
    match publish_default(&provider_id, &model, &connection).await {
        Ok((resolved, view)) => {
            if json {
                write_json(&success_envelope(json!({
                    "provider_id": resolved.provider_id,
                    "model": resolved.model,
                    "generation": view.generation,
                    "status": apply_status_word(view.status),
                    "cold_paths": view.cold_paths,
                })));
            } else if !connection.output.quiet {
                print_default(&resolved.provider_id, &resolved.model, &view);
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

/// Reject an id that cannot name a provider.
pub(crate) fn validate_provider_id(provider_id: &str) -> Result<(), CliError> {
    if is_valid_provider_id(provider_id) {
        Ok(())
    } else {
        Err(CliError::validation(
            "provider_id must match [a-z0-9][a-z0-9_-]{0,63}",
        ))
    }
}

/// Validate, edit, and publish the default pair.
///
/// The local checks run in a fixed order: read the authored document, reject a
/// malformed id, reject an id absent from `view.providers`, reject an empty
/// model, then resolve the model token against the authored alias table. Only
/// then does it connect. The returned pair is the resolved provider and model,
/// which may differ from the token the user typed when that token was an alias.
async fn publish_default(
    provider_id: &str,
    model: &str,
    connection: &GlobalArgs,
) -> Result<(ModelBinding, ConfigApplyView), CliError> {
    connection.validate().map_err(CliError::from)?;
    let root = connection.data_root().map_err(CliError::from_client)?;
    let authored = deployment::read_authored(&root)?;

    validate_provider_id(provider_id)?;
    authored.view.provider(provider_id).ok_or_else(|| {
        CliError::not_found(format!(
            "provider `{provider_id}` is not configured in config.toml"
        ))
    })?;
    if model.is_empty() {
        return Err(CliError::validation("model must not be empty"));
    }
    let resolved = resolve_model_reference(
        provider_id,
        model,
        &authored.view.model_aliases,
        &authored.view,
    )
    .map_err(|error| super::model_reference_error(error, model, &authored.view.model_aliases))?;

    let candidate = super::provider_config::with_default_pair(
        &authored.text,
        &resolved.provider_id,
        &resolved.model,
    )?;
    let view =
        request::<ConfigApplyView>(connection, "config.apply", json!({"content": candidate}))
            .await?;
    Ok((resolved, view))
}

/// Print the frozen five-line block, plus the restart note for cold paths.
fn print_default(provider_id: &str, model: &str, view: &ConfigApplyView) {
    println!("provider {provider_id}");
    println!("model {model}");
    println!("generation {}", view.generation);
    println!("status {}", apply_status_word(view.status));
    if view.cold_paths.is_empty() {
        println!("cold_paths -");
    } else {
        let paths = view.cold_paths.join(",");
        println!("cold_paths {paths}");
        println!("note restart the daemon for cold paths: {paths}");
    }
    println!("next: rsia provider test --provider {provider_id}");
}

/// `rsia provider test`: send one `provider.test` request and render the view.
///
/// Carries a fresh idempotency key and never creates a session or writes
/// events. Exit codes follow the shared [`CliError`] mapping: auth 4, config 5,
/// endpoint 1, unavailable 3, version 7.
pub async fn provider_test(
    provider: Option<String>,
    model: Option<String>,
    connection: GlobalArgs,
) -> u8 {
    let json = connection.output.mode == OutputMode::Json;

    let client = match connect_one_shot(&connection).await {
        Ok(client) => client,
        Err(error) => {
            eprintln!("{error}");
            return error.exit_code();
        }
    };

    let mut params = json!({"idempotency_key": ulid::Ulid::new().to_string()});
    if let Some(provider) = provider {
        params["provider"] = json!(provider);
    }
    if let Some(model) = model {
        params["model"] = json!(model);
    }

    let view: ProviderTestView = match client.request("provider.test", params).await {
        Ok(value) => match serde_json::from_value(value) {
            Ok(view) => view,
            Err(error) => {
                eprintln!("invalid provider.test result: {error}");
                let _ = client.close().await;
                return 1;
            }
        },
        Err(error) => {
            let error = CliError::from_client(error);
            eprintln!("{error}");
            let _ = client.close().await;
            return error.exit_code();
        }
    };
    let _ = client.close().await;

    if json {
        write_json(&success_envelope(json!(view)));
    } else if !connection.output.quiet {
        println!("{}", cli::render(&view));
    }
    0
}

/// The reference a login writes to, validated before any network request.
struct WritableTarget {
    source: SecretSource,
}

/// Read the provider's `secret_ref` and turn it into a writable source.
///
/// A missing reference names both accepted forms so the fix is copyable. A
/// removed `env:`/`file:` reference keeps the raw text and the parse error, and
/// adds no value.
///
/// # Errors
///
/// [`CliError::not_found`] (exit 1) for an unknown provider,
/// [`CliError::config_invalid`] (exit 5) for a missing or unusable reference.
fn writable_target(root: &Path, provider_id: &str) -> Result<WritableTarget, CliError> {
    let view = deployment::read_view(root)?;
    let provider = view.provider(provider_id).ok_or_else(|| {
        CliError::not_found(format!(
            "provider `{provider_id}` is not configured in config.toml"
        ))
    })?;
    let raw = provider.secret_ref.as_deref().ok_or_else(|| {
        CliError::config_invalid(format!(
            "provider `{provider_id}` has no writable secret_ref; add `secret_ref = \"keychain:{provider_id}\"` or `store:providers/{provider_id}` to its [[providers]] entry"
        ))
    })?;
    let source = SecretSource::parse(raw, provider_id).map_err(|error| {
        CliError::config_invalid(format!(
            "provider `{provider_id}` secret_ref `{raw}`: {}; use `keychain:{provider_id}` or `store:providers/{provider_id}`",
            error.message
        ))
    })?;
    Ok(WritableTarget { source })
}

/// What one login wrote, reported without any token material.
struct LoginReport {
    provider_id: String,
    secret_ref: String,
    expires_at: Timestamp,
    replaced_existing: bool,
}

/// What one logout removed.
struct LogoutReport {
    provider_id: String,
    removed: bool,
    revoked: &'static str,
}

/// `rsia provider login <provider_id>`: run an OAuth flow and write one
/// `oat1:` bundle to the provider's `secret_ref`.
///
/// The write happens only after the new access token passes the same
/// `provider.test` request a turn would send. Tokens never reach stdout,
/// stderr, JSON, or an error message. Exit codes follow [`CliError`].
pub async fn provider_login(provider_id: String, device: bool, connection: GlobalArgs) -> u8 {
    let json = connection.output.mode == OutputMode::Json;
    match login_run(&provider_id, device, &connection).await {
        Ok(report) => {
            render_login(&report, json, connection.output.quiet);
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

async fn login_run(
    provider_id: &str,
    device: bool,
    connection: &GlobalArgs,
) -> Result<LoginReport, CliError> {
    connection.validate().map_err(CliError::from)?;
    let root = connection.data_root().map_err(CliError::from_client)?;
    let target = writable_target(&root, provider_id)?;
    let deployment = validated_deployment(&root)?;
    let config = deployment
        .providers
        .iter()
        .find(|provider| provider.provider_id == provider_id)
        .ok_or_else(|| {
            CliError::not_found(format!(
                "provider `{provider_id}` is not configured in config.toml"
            ))
        })?;
    let oauth = config.oauth.as_ref().ok_or_else(|| {
        CliError::validation(format!(
            "provider `{provider_id}` has no OAuth configuration; use rsia provider set-key {provider_id}"
        ))
    })?;
    if (device || is_remote_session() || !open_command_available())
        && oauth.device_authorization_url.is_none()
    {
        return Err(CliError::validation(format!(
            "provider `{provider_id}` has no device authorization endpoint; run this on a machine with a browser, or configure [providers.oauth].device_authorization_url"
        )));
    }

    let flow = if prefer_device_flow(oauth, device) {
        LoginFlow::Device
    } else {
        LoginFlow::AuthorizationCode
    };
    let json = connection.output.mode == OutputMode::Json;
    let transport = ReqwestTokenTransport::new().map_err(oauth_cli_error)?;
    let prompter = CliPrompter::new(json);
    let tokens = login(
        oauth,
        flow,
        &prompter,
        &transport,
        &SystemOAuthClock,
        LOGIN_TIMEOUT,
    )
    .await
    .map_err(login_cli_error)?;

    verify_provider_token(&deployment, config, &tokens.access_token).await?;

    let secret_ref = target.source.ref_string();
    let replaced_existing = credential::ref_is_present(connection, &secret_ref).await?;
    let encoded = tokens.encode().map_err(token_cli_error)?;
    credential::put(connection, &secret_ref, encoded.expose()).await?;
    Ok(LoginReport {
        provider_id: provider_id.to_owned(),
        secret_ref,
        expires_at: tokens.expires_at,
        replaced_existing,
    })
}

fn render_login(report: &LoginReport, json: bool, quiet: bool) {
    if json {
        write_json(&success_envelope(json!({
            "provider_id": report.provider_id,
            "secret_ref": report.secret_ref,
            "expires_at": report.expires_at.as_millis(),
            "replaced_existing": report.replaced_existing,
        })));
    } else if !quiet {
        println!("provider {}", report.provider_id);
        println!("secret_ref {}", report.secret_ref);
        println!("expires_at {}", report.expires_at.as_millis());
        if report.replaced_existing {
            println!("note replaced the existing credential");
        }
    }
}

/// Run one `provider.test` request with the new access token as a plain value
/// in an in-memory store, so nothing is written before the provider accepts it.
///
/// # Errors
///
/// Exit 4 when the provider rejects the token, exit 5 for a configuration
/// failure, and exit 1 when no verdict arrived. The existing credential is
/// untouched in every case.
async fn verify_provider_token(
    deployment: &DeploymentConfig,
    config: &ProviderConfig,
    access_token: &str,
) -> Result<(), CliError> {
    let source = SecretSource::parse(
        config
            .secret_ref
            .as_deref()
            .expect("login checked secret_ref"),
        &config.provider_id,
    )
    .map_err(|error| CliError::config_invalid(error.message))?;
    let store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
    store
        .put(&source, SecretValue::new(access_token.to_owned()))
        .map_err(secret_cli_error)?;
    let builder = ProviderBuilder {
        transport: Arc::new(
            ReqwestTransport::new()
                .map_err(|_| CliError::Unavailable("cannot build the HTTP client".into()))?,
        ),
        diagnostics: Arc::new(NoDiagnostics),
        limits_observer: None,
    };
    let provider = builder
        .build(config)
        .map_err(|_| CliError::validation("the provider configuration cannot be built"))?;
    let snapshot = ProviderSnapshot {
        config: Arc::new(config.clone()),
        provider,
    };
    run_provider_test(
        &snapshot,
        &builder,
        deployment,
        store,
        None,
        ProviderTestRequest { model: None },
    )
    .await
    .map(|_| ())
    .map_err(|error| {
        if error.is_auth() {
            CliError::Server {
                data: ErrorData::for_code(
                    ErrorCode::Unauthorized,
                    "the provider rejected the new token; nothing was written",
                ),
            }
        } else if let ProviderTestError::Config(error) = error {
            CliError::config_invalid(error.message)
        } else {
            CliError::Io(
                "the provider did not answer the verification request; nothing was written".into(),
            )
        }
    })
}

/// `rsia provider logout <provider_id>`: delete one OAuth session.
///
/// The remote session is not revoked: the CLI no longer reads the token, so it
/// has nothing to revoke with. A missing bundle is idempotent success. A
/// provider without OAuth configuration is refused and left for
/// `provider clear-key`.
pub async fn provider_logout(provider_id: String, connection: GlobalArgs) -> u8 {
    let json = connection.output.mode == OutputMode::Json;
    match logout_run(&provider_id, &connection).await {
        Ok(report) => {
            render_logout(&report, json, connection.output.quiet);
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

async fn logout_run(provider_id: &str, connection: &GlobalArgs) -> Result<LogoutReport, CliError> {
    connection.validate().map_err(CliError::from)?;
    let root = connection.data_root().map_err(CliError::from_client)?;
    let target = writable_target(&root, provider_id)?;
    let deployment = validated_deployment(&root)?;
    let config = deployment
        .providers
        .iter()
        .find(|provider| provider.provider_id == provider_id)
        .ok_or_else(|| {
            CliError::not_found(format!(
                "provider `{provider_id}` is not configured in config.toml"
            ))
        })?;
    if config.oauth.is_none() {
        return Err(non_oauth_logout(provider_id));
    }

    // Delete only: the value is never read, so no remote revoke is possible.
    let view = credential::delete(connection, &target.source.ref_string()).await?;
    Ok(LogoutReport {
        provider_id: provider_id.to_owned(),
        removed: view.removed,
        revoked: "unsupported",
    })
}

fn render_logout(report: &LogoutReport, json: bool, quiet: bool) {
    if json {
        write_json(&success_envelope(json!({
            "provider_id": report.provider_id,
            "removed": report.removed,
            "revoked": report.revoked,
            "note": "the remote session was not revoked",
        })));
    } else if !quiet {
        println!("provider {}", report.provider_id);
        println!("removed {}", report.removed);
        println!("revoked {}", report.revoked);
        println!("note the remote session was not revoked");
    }
}

/// Read the deployment and run the same provider validation the daemon
/// applies at publication.
///
/// `load_deployment` only parses the document; it leaves `[providers.oauth]`
/// endpoints unchecked. Login would post credentials to whatever `token_url`
/// names and logout would post a refresh token to `revocation_url`, so both
/// run the deployment validation first and refuse an invalid document instead
/// of trusting it.
fn validated_deployment(root: &Path) -> Result<DeploymentConfig, CliError> {
    let deployment = load_deployment(root)
        .map_err(|error| deployment::deployment_config_error(error.field()))?;
    validate_deployment(&deployment).map_err(|error| match error.field() {
        Some(field) => CliError::config_invalid(format!(
            "config.toml: invalid `{field}`; run `rsia config validate`"
        )),
        None => CliError::config_invalid(format!(
            "config.toml: {}; run `rsia config validate`",
            error.message
        )),
    })?;
    Ok(deployment)
}

fn non_oauth_logout(provider_id: &str) -> CliError {
    CliError::not_found(format!(
        "provider `{provider_id}` has no OAuth session; delete its API key with rsia provider clear-key {provider_id}"
    ))
}

/// Whether to run the device flow instead of the loopback authorization-code
/// flow.
fn prefer_device_flow(oauth: &ProviderOAuthConfig, device: bool) -> bool {
    device
        || (oauth.device_authorization_url.is_some()
            && (is_remote_session() || !open_command_available()))
}

fn is_remote_session() -> bool {
    std::env::var_os("SSH_CONNECTION").is_some() || std::env::var_os("SSH_TTY").is_some()
}

fn browser_open_command() -> Option<&'static str> {
    if cfg!(target_os = "macos") {
        Some("open")
    } else if cfg!(target_os = "linux") {
        Some("xdg-open")
    } else {
        None
    }
}

fn open_command_available() -> bool {
    let Some(program) = browser_open_command() else {
        return false;
    };
    std::env::var_os("PATH")
        .is_some_and(|path| std::env::split_paths(&path).any(|dir| dir.join(program).is_file()))
}

/// Open `url` in the platform browser without waiting for the opener to exit.
///
/// The child is detached with null stdio: the authorization URL is the only
/// thing the user must see, and a slow or hung opener must not delay it or
/// block the login flow.
fn open_browser(url: &str) -> bool {
    let Some(program) = browser_open_command() else {
        return false;
    };
    Command::new(program)
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .is_ok()
}

/// The interactive login prompt: the authorization URL, or the device code.
struct CliPrompter {
    json: bool,
}

impl CliPrompter {
    fn new(json: bool) -> Self {
        Self { json }
    }
}

impl LoginPrompter for CliPrompter {
    fn authorization_url(&self, url: &str) {
        if self.json {
            eprintln!("open {url}");
        } else {
            println!("open {url}");
        }
        open_browser(url);
    }

    fn device_code(
        &self,
        user_code: &str,
        verification_uri: &str,
        expires_in: std::time::Duration,
    ) {
        let line = format!("visit {verification_uri} and enter {user_code}");
        if self.json {
            eprintln!("{line} (expires in {}s)", expires_in.as_secs());
        } else {
            println!("{line} (expires in {}s)", expires_in.as_secs());
        }
    }
}

fn oauth_cli_error(_error: rsia_provider::oauth::OAuthError) -> CliError {
    CliError::Unavailable("cannot build the OAuth HTTP client".into())
}

fn token_cli_error(error: TokenError) -> CliError {
    CliError::Io(format!("OAuth token bundle error: {error}"))
}

fn login_cli_error(error: LoginError) -> CliError {
    match error {
        LoginError::Unsupported => {
            CliError::validation("the provider does not support this OAuth login flow")
        }
        LoginError::Timeout => {
            CliError::Io("the OAuth login expired before it completed; nothing was written".into())
        }
        LoginError::Denied => CliError::Server {
            data: ErrorData::for_code(
                ErrorCode::Unauthorized,
                "the OAuth login was denied; nothing was written",
            ),
        },
        LoginError::Transport => CliError::Unavailable(
            "the OAuth authorization server could not be reached; nothing was written".into(),
        ),
        LoginError::Rejected | LoginError::Protocol => CliError::Io(
            "the OAuth authorization server rejected the request; nothing was written".into(),
        ),
        LoginError::Random | LoginError::OAuth(_) | LoginError::Callback(_) => {
            CliError::Io("the OAuth login failed; nothing was written".into())
        }
    }
}

/// One projection of a transient in-memory store failure during `provider
/// login`'s token verification. No CLI command reaches a persistent backend.
pub(crate) fn secret_cli_error(error: SecretError) -> CliError {
    match error {
        SecretError::Unavailable => {
            CliError::Unavailable("the secret backend is unavailable".to_owned())
        }
        SecretError::Denied => CliError::Server {
            data: ErrorData::for_code(ErrorCode::Forbidden, "secret access denied"),
        },
        other => CliError::Io(format!("secret entry error: {}", other.reason())),
    }
}
