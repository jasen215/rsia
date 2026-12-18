//! `rsia provider add`, and the credential helpers the other provider verbs
//! share (spec 143.4).
//!
//! `add` publishes the definition through one `config.apply` and only then
//! stores the credential with one `credential.put`; the daemon is the only
//! credential writer, so the CLI never opens a local store. Credential writes
//! default to the encrypted store; `--keychain` is the explicit opt-in. There
//! is no fallback: an explicit `--keychain` selects `keychain:<id>`, anything
//! else selects `store:providers/<id>`. A failed put leaves the applied
//! definition in place and names the explicit route that stores the value
//! later. `remove`, `set-key`, and `clear-key` live here too so the four verbs
//! share one projection of the authored document and one credential-target
//! rule.

use rsia_client::Client;
use rsia_protocol::{ConfigApplyView, ErrorCode, ModelCatalogView};
use rsia_provider::config::{
    DeploymentReadError, DeploymentView, ProviderView, base_url_is_loopback, read_deployment,
    valid_base_url,
};
use rsia_provider::secret::{SecretSource, SecretValue};
use rsia_provider::{PROVIDER_TEMPLATES, provider_template};
use serde_json::json;

use crate::cli::{GlobalArgs, OutputMode};
use crate::commands::provider::{capture_from_env_with_hint, validate_provider_id};
use crate::commands::{CliError, failure_envelope, success_envelope, write_json};
use crate::secret_input;

use super::client::{connect_one_shot, request};
use super::config::{apply_status_word, config_file};
use super::credential;
use super::deployment::read_authored;
use super::provider_config::{
    ProviderRow, with_default_pair, with_provider_table, without_provider_table,
};

/// The template id that means "no template: fill base_url by hand".
const CUSTOM_TEMPLATE: &str = "custom";

/// The flags `rsia provider add` parsed.
pub struct AddOptions {
    pub template_id: Option<String>,
    pub model: String,
    pub base_url: Option<String>,
    /// `Some("")` means the flag was present without a value: prompt.
    pub api_key: Option<String>,
    pub from_env: Option<String>,
    pub no_secret: bool,
    pub store: bool,
    pub keychain: bool,
    pub set_default: bool,
}

/// What the credential flags asked for, before any I/O.
#[derive(Debug, Clone, PartialEq, Eq)]
enum CredentialChoice {
    /// An inline value, or `None` when the flag asked for a masked prompt.
    Inline(Option<String>),
    /// The named environment variable, read when the command runs.
    FromEnv(String),
    /// An explicit "this endpoint needs no credential".
    NoSecret,
    /// No credential flag: a loopback base_url means none, anything else is an
    /// error.
    Derive,
}

/// The definition `add` will publish.
struct Added {
    provider_id: String,
    base_url: String,
    model: String,
    secret_ref: Option<String>,
    view: ConfigApplyView,
}

/// The credential `add` stores once the definition is published.
struct PendingCredential {
    source: SecretSource,
    value: SecretValue,
}

/// `rsia provider add <template_id> --model <model> [...]`.
pub async fn provider_add(options: AddOptions, connection: GlobalArgs) -> u8 {
    let json = connection.output.mode == OutputMode::Json;
    match add(&options, &connection).await {
        Ok(added) => {
            if json {
                write_json(&success_envelope(json!({
                    "provider_id": added.provider_id,
                    "base_url": added.base_url,
                    "model": added.model,
                    "secret_ref": added.secret_ref,
                    "generation": added.view.generation,
                    "status": apply_status_word(added.view.status),
                    "cold_paths": added.view.cold_paths,
                    "default_set": options.set_default,
                })));
            } else if !connection.output.quiet {
                print_add(&added, options.set_default);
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

async fn add(options: &AddOptions, connection: &GlobalArgs) -> Result<Added, CliError> {
    connection.validate().map_err(CliError::from)?;
    let root = connection.data_root().map_err(CliError::from_client)?;
    let (provider_id, base_url) = resolve_target(options)?;
    validate_model(&options.model)?;

    let authored = read_authored(&root)?;
    if authored.view.provider(&provider_id).is_some() {
        return Err(provider_exists(&provider_id));
    }
    let client = connect_one_shot(connection).await?;
    let conflict = check_daemon_conflict(&client, &authored.view, &provider_id).await;
    let _ = client.close().await;
    conflict?;

    let choice = choose_credential(
        options.api_key.as_deref(),
        options.from_env.as_deref(),
        options.no_secret,
    );
    let pending = match &choice {
        CredentialChoice::NoSecret => None,
        CredentialChoice::Derive => {
            if needs_credential(&base_url) {
                return Err(CliError::validation(format!(
                    "{base_url} is not loopback; pass --api-key, --from-env, or --no-secret"
                )));
            }
            None
        }
        CredentialChoice::Inline(value) => {
            let value = capture_inline(value)?;
            Some(PendingCredential {
                source: credential_source(&provider_id, options.keychain),
                value,
            })
        }
        CredentialChoice::FromEnv(name) => {
            let value = capture_from_env_with_hint(name, "pass --api-key")?;
            Some(PendingCredential {
                source: credential_source(&provider_id, options.keychain),
                value,
            })
        }
    };
    let secret_ref = pending.as_ref().map(|pending| pending.source.ref_string());

    let candidate = with_provider_table(
        &authored.text,
        &ProviderRow {
            provider_id: &provider_id,
            base_url: &base_url,
            secret_ref: secret_ref.as_deref(),
            model: &options.model,
        },
    )?;
    let candidate = if options.set_default {
        with_default_pair(&candidate, &provider_id, &options.model)?
    } else {
        candidate
    };
    let view: ConfigApplyView =
        request(connection, "config.apply", json!({ "content": candidate }))
            .await
            .map_err(|error| apply_failure(error, pending.is_some()))?;
    if let Some(pending) = &pending {
        credential::put(
            connection,
            &pending.source.ref_string(),
            pending.value.expose(),
        )
        .await
        .map_err(|error| put_failure(error, &pending.source, &provider_id))?;
    }
    Ok(Added {
        provider_id,
        base_url,
        model: options.model.clone(),
        secret_ref,
        view,
    })
}

/// Resolve the template id and the effective base_url.
fn resolve_target(options: &AddOptions) -> Result<(String, String), CliError> {
    let Some(template_id) = options.template_id.as_deref() else {
        return Err(CliError::Usage(
            "usage: rsia provider add <template_id> --model <model> [--base-url <url>]; \
             run `rsia provider list --template` to list templates"
                .into(),
        ));
    };
    if template_id == CUSTOM_TEMPLATE {
        let base_url = options
            .base_url
            .as_deref()
            .ok_or_else(|| CliError::validation("custom needs --base-url <url>"))?;
        check_base_url(base_url)?;
        return Ok((CUSTOM_TEMPLATE.to_owned(), base_url.to_owned()));
    }
    let template = provider_template(template_id).ok_or_else(|| {
        let available = PROVIDER_TEMPLATES
            .iter()
            .map(|template| template.provider_id)
            .collect::<Vec<_>>()
            .join(", ");
        CliError::not_found(format!(
            "unknown template `{template_id}`; available: {available}"
        ))
    })?;
    let base_url = options
        .base_url
        .as_deref()
        .unwrap_or(template.default_base_url);
    check_base_url(base_url)?;
    Ok((template.provider_id.to_owned(), base_url.to_owned()))
}

fn check_base_url(base_url: &str) -> Result<(), CliError> {
    if valid_base_url(base_url) {
        Ok(())
    } else {
        Err(CliError::validation(
            "--base-url must be an absolute http or https URL without userinfo, query, or fragment",
        ))
    }
}

/// A model must survive the daemon's own check: non-empty and untrimmed.
fn validate_model(model: &str) -> Result<(), CliError> {
    if model.trim().is_empty() || model.trim() != model {
        return Err(CliError::validation(
            "--model must be non-empty without leading or trailing whitespace",
        ));
    }
    Ok(())
}

fn needs_credential(base_url: &str) -> bool {
    !base_url_is_loopback(base_url)
}

/// Map the credential flags to one choice.
///
/// The flags are already checked to be mutually exclusive (spec 143.4 §3.1
/// rule 3), so the order below only picks the single flag that is present.
fn choose_credential(
    api_key: Option<&str>,
    from_env: Option<&str>,
    no_secret: bool,
) -> CredentialChoice {
    if let Some(name) = from_env {
        return CredentialChoice::FromEnv(name.to_owned());
    }
    if let Some(value) = api_key {
        return CredentialChoice::Inline((!value.is_empty()).then(|| value.to_owned()));
    }
    if no_secret {
        return CredentialChoice::NoSecret;
    }
    CredentialChoice::Derive
}

/// The reference `add` stores the credential behind.
///
/// The encrypted store is the default; an explicit `--keychain` is the only
/// way to leave it. There is no probe and no fallback, so the definition and
/// the write always agree.
fn credential_source(provider_id: &str, use_keychain: bool) -> SecretSource {
    if use_keychain {
        SecretSource::Keychain {
            provider_id: provider_id.to_owned(),
        }
    } else {
        SecretSource::Store {
            entry_id: format!("providers/{provider_id}"),
        }
    }
}

fn capture_inline(value: &Option<String>) -> Result<SecretValue, CliError> {
    match value.as_deref() {
        Some(raw) if !raw.is_empty() => validate_inline_value(raw),
        _ => super::provider::capture_prompt(),
    }
}

/// Validate one `--api-key` value with the shared secret-input rules.
fn validate_inline_value(raw: &str) -> Result<SecretValue, CliError> {
    let value = secret_input::validate_secret_input(raw)
        .map_err(|error| CliError::validation(format!("--api-key: {error}")))?;
    if let Err(message) = secret_input::reject_control_characters(value) {
        return Err(CliError::validation(format!("--api-key: {message}")));
    }
    Ok(SecretValue::new(value.to_owned()))
}

fn provider_exists(provider_id: &str) -> CliError {
    CliError::conflict(
        "provider_exists",
        format!(
            "provider `{provider_id}` already exists; rotate its credential with \
             `rsia provider set-key {provider_id}`, or remove and re-add it to change \
             the definition"
        ),
    )
}

/// Explain a failed publication before any credential was written.
///
/// The credential sits after the publication in the write order, so a retry
/// starts from a clean state and finishes the same command.
fn apply_failure(error: CliError, credential_pending: bool) -> CliError {
    match error {
        CliError::Server { mut data }
            if data.code == ErrorCode::ConfigInvalid.as_str()
                || data.code == ErrorCode::ConfigApplyFailed.as_str() =>
        {
            let suffix = if credential_pending {
                ". the credential was not written; fix the definition and re-run the same command"
            } else {
                "; fix the definition and re-run the same command"
            };
            data.message = format!("{}{suffix}", data.message);
            CliError::Server { data }
        }
        other => other,
    }
}

/// Explain a credential write that failed after the definition was applied.
///
/// The definition is not rolled back: the daemon already published it. What
/// the user should do next depends on the reference they chose and the state
/// the backend reported, not just on the error text. A keychain that is
/// unavailable or otherwise unusable in this daemon needs a `store:` reference
/// (a different write is no fix), while an authorized keychain wants the value
/// written again with `set-key`; a store failure needs `secrets/` fixed or the
/// provider re-added with `--keychain`.
fn put_failure(error: CliError, source: &SecretSource, provider_id: &str) -> CliError {
    if is_transport_hint(&error) {
        return error;
    }
    let state = backend_state(&error);
    if matches!(source, SecretSource::Keychain { .. }) {
        let message = if state == Some("denied") {
            format!(
                "provider `{provider_id}` was added, but the credential was not stored: {}; \
                 after authorizing, run `rsia provider set-key {provider_id}`; alternatively run \
                 `rsia provider remove {provider_id}` and re-add it with --store",
                error.display_message()
            )
        } else {
            format!(
                "provider `{provider_id}` was added, but the keychain cannot serve this daemon; \
                 run `rsia provider remove {provider_id}` and re-add it with --store \
                 (a logged-in graphical session may also make the keychain work)"
            )
        };
        return reworded(error, message);
    }
    let message = format!(
        "provider `{provider_id}` was added, but the credential store failed: {}; \
         fix the secrets/ directory or run `rsia provider remove {provider_id}` and re-add it with --keychain",
        error.display_message()
    );
    reworded(error, message)
}

/// The backend state a credential call reported, when it named one.
///
/// A state-mapped failure is either a server error that kept `details.state`
/// or the backend-unavailable mapping, which has no details; after
/// [`is_transport_hint`] excludes the transport, the only remaining
/// unavailable failure is the backend's `unavailable` state.
fn backend_state(error: &CliError) -> Option<&str> {
    match error {
        CliError::Server { data } => data
            .details
            .as_ref()
            .and_then(|details| details.get("state"))
            .and_then(serde_json::Value::as_str),
        CliError::Unavailable(_) => Some("unavailable"),
        _ => None,
    }
}

/// Whether the failure is the connection or an old daemon, not the backend.
///
/// Adding `set-key` advice here would tell the user to rotate a value whose
/// write never reached a backend, so these pass through unchanged.
fn is_transport_hint(error: &CliError) -> bool {
    matches!(
        error,
        CliError::Unavailable(message)
            if message.as_str() == credential::start_daemon_hint()
                || message.as_str() == credential::restart_daemon_hint()
    )
}

/// Replace a failure's message while keeping the variant's exit code.
fn reworded(error: CliError, message: String) -> CliError {
    match error {
        CliError::Unavailable(_) => CliError::Unavailable(message),
        CliError::Server { mut data } => {
            data.message = message;
            CliError::Server { data }
        }
        CliError::Io(_) => CliError::Io(message),
        CliError::Version(_) => CliError::Version(message),
        CliError::Usage(_) => CliError::Usage(message),
        other => other,
    }
}

/// Re-check the id against the published snapshot.
///
/// There is no `provider.list` method; `config.models` choices are the only
/// published projection that carries a provider id, and `add` always writes one
/// models row, so it covers this command's conflict case. A request failure is
/// not treated as a conflict: the local document is authoritative and the
/// publication validates again.
async fn check_daemon_conflict(
    client: &Client,
    view: &DeploymentView,
    provider_id: &str,
) -> Result<(), CliError> {
    let agent = view
        .default_agent
        .clone()
        .or_else(|| view.agents.keys().next().cloned());
    let Some(agent) = agent else {
        return Ok(());
    };
    let Ok(value) = client
        .request("config.models", json!({ "agent_id": agent }))
        .await
    else {
        return Ok(());
    };
    let catalog: ModelCatalogView = serde_json::from_value(value)
        .map_err(|error| CliError::Io(format!("invalid config.models result: {error}")))?;
    if catalog
        .choices
        .iter()
        .any(|choice| choice.provider_id == provider_id)
    {
        return Err(provider_exists(provider_id));
    }
    Ok(())
}

/// `rsia provider set-key <provider_id> --api-key|--from-env`.
pub async fn provider_set_key(
    provider_id: String,
    api_key: Option<String>,
    from_env: Option<String>,
    connection: GlobalArgs,
) -> u8 {
    let json = connection.output.mode == OutputMode::Json;
    match set_key(&provider_id, &api_key, &from_env, &connection).await {
        Ok(rotated) => {
            if json {
                write_json(&success_envelope(json!({
                    "provider_id": rotated.provider_id,
                    "secret_ref": rotated.secret_ref,
                    "replaced_existing": rotated.replaced_existing,
                })));
            } else if !connection.output.quiet {
                print_rotated(&rotated);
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

struct Rotated {
    provider_id: String,
    secret_ref: String,
    replaced_existing: bool,
}

/// Rotate the value behind the definition's current `secret_ref`.
///
/// The definition is never edited; the value is written once through
/// `credential.put` and a later turn reads it through the same reference. The
/// old value's kind cannot be read back any more, so any existing entry is
/// reported as replaced rather than classified.
async fn set_key(
    provider_id: &str,
    api_key: &Option<String>,
    from_env: &Option<String>,
    connection: &GlobalArgs,
) -> Result<Rotated, CliError> {
    connection.validate().map_err(CliError::from)?;
    let root = connection.data_root().map_err(CliError::from_client)?;
    validate_provider_id(provider_id)?;
    let authored = read_authored(&root)?;
    let definition = authored.view.provider(provider_id).ok_or_else(|| {
        CliError::not_found(format!(
            "provider `{provider_id}` is not configured in config.toml"
        ))
    })?;
    let raw = definition.secret_ref.as_deref().ok_or_else(|| {
        CliError::validation(format!(
            "provider `{provider_id}` was created without a credential; run \
             `rsia provider remove {provider_id}` and `rsia provider add ...` to give it one"
        ))
    })?;
    let source = SecretSource::parse(raw, provider_id).map_err(|error| {
        CliError::config_invalid(format!("providers.secret_ref: {}", error.message))
    })?;
    let value = match choose_credential(api_key.as_deref(), from_env.as_deref(), false) {
        CredentialChoice::Inline(value) => capture_inline(&value)?,
        CredentialChoice::FromEnv(name) => capture_from_env_with_hint(&name, "pass --api-key")?,
        CredentialChoice::NoSecret | CredentialChoice::Derive => {
            return Err(CliError::validation(
                "set-key needs --api-key or --from-env",
            ));
        }
    };
    let secret_ref = source.ref_string();
    let replaced_existing = credential::ref_is_present(connection, &secret_ref).await?;
    credential::put(connection, &secret_ref, value.expose()).await?;
    Ok(Rotated {
        provider_id: provider_id.to_owned(),
        secret_ref,
        replaced_existing,
    })
}

fn print_rotated(rotated: &Rotated) {
    println!("provider {}", rotated.provider_id);
    println!("secret_ref {}", rotated.secret_ref);
    if rotated.replaced_existing {
        println!("note replaced the existing credential");
    }
}

/// `rsia provider clear-key <provider_id>`.
pub async fn provider_clear_key(provider_id: String, connection: GlobalArgs) -> u8 {
    let json = connection.output.mode == OutputMode::Json;
    match clear_key(&provider_id, &connection).await {
        Ok(cleared) => {
            if json {
                write_json(&success_envelope(json!({
                    "provider_id": provider_id,
                    "removed": cleared.removed,
                })));
            } else if !connection.output.quiet {
                println!("provider {provider_id}");
                println!("removed {}", cleared.removed);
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

struct Cleared {
    removed: usize,
}

async fn clear_key(provider_id: &str, connection: &GlobalArgs) -> Result<Cleared, CliError> {
    connection.validate().map_err(CliError::from)?;
    let root = connection.data_root().map_err(CliError::from_client)?;
    validate_provider_id(provider_id)?;
    let view = match read_deployment(&config_file(&root)) {
        Ok(view) => view,
        Err(DeploymentReadError::Io(detail)) => return Err(CliError::Io(detail)),
        Err(DeploymentReadError::Parse(_)) => {
            return Err(CliError::config_invalid("config.toml is not valid TOML"));
        }
    };
    let definition = view.as_ref().and_then(|view| view.provider(provider_id));
    let sources = clear_sources(definition, provider_id)?;
    let cleared = delete_sources(connection, &sources).await?;
    if cleared.removed == 0 && definition.is_none() {
        return Err(CliError::not_found(format!(
            "no provider `{provider_id}` and no credential entry"
        )));
    }
    Ok(cleared)
}

/// Both writable backends, for a provider whose reference is unknown.
fn all_sources(provider_id: &str) -> Vec<SecretSource> {
    vec![
        SecretSource::Store {
            entry_id: format!("providers/{provider_id}"),
        },
        SecretSource::Keychain {
            provider_id: provider_id.to_owned(),
        },
    ]
}

/// The entries `remove` may delete for a provider definition.
///
/// `store:providers/<id>` belongs to the provider namespace, so it is always a
/// safe orphan candidate. A `keychain:<id>` account is shared with same-named
/// MCP servers and channels, so it is deleted only when the definition declares
/// it. This keeps `remove` from deleting another domain's credential.
fn remove_sources(
    definition: &ProviderView,
    provider_id: &str,
) -> Result<Vec<SecretSource>, CliError> {
    let store = SecretSource::Store {
        entry_id: format!("providers/{provider_id}"),
    };
    let mut sources = vec![store.clone()];
    if let Some(raw) = definition.secret_ref.as_deref() {
        let declared = SecretSource::parse(raw, provider_id).map_err(|error| {
            CliError::config_invalid(format!("providers.secret_ref: {}", error.message))
        })?;
        if declared.ref_string() != store.ref_string() {
            sources.push(declared);
        }
    }
    Ok(sources)
}

/// The entries `clear-key` deletes.
///
/// A definition names its own reference. Without one, the credential may be a
/// leftover from an `add` whose publication failed, so both writable backends
/// are candidates. `clear-key` is fail-closed: the first backend error aborts
/// the command. `remove` uses a best-effort loop that warns instead.
fn clear_sources(
    definition: Option<&ProviderView>,
    provider_id: &str,
) -> Result<Vec<SecretSource>, CliError> {
    match definition {
        Some(provider) => match provider.secret_ref.as_deref() {
            Some(raw) => Ok(vec![SecretSource::parse(raw, provider_id).map_err(
                |error| {
                    CliError::config_invalid(format!("providers.secret_ref: {}", error.message))
                },
            )?]),
            None => Ok(Vec::new()),
        },
        None => Ok(all_sources(provider_id)),
    }
}

async fn delete_sources(
    connection: &GlobalArgs,
    sources: &[SecretSource],
) -> Result<Cleared, CliError> {
    let mut cleared = Cleared { removed: 0 };
    for source in sources {
        let view = credential::delete(connection, &source.ref_string()).await?;
        if view.removed {
            cleared.removed += 1;
        }
    }
    Ok(cleared)
}

/// Remove every candidate, keeping the count of what was removed.
///
/// `remove` has already published the definition deletion, so a single backend
/// failure must not discard the removals that succeeded or abandon the
/// remaining sources. Each failure becomes one warning naming the reference
/// and the CLI error; a value never reaches this function.
async fn delete_sources_best_effort(
    connection: &GlobalArgs,
    provider_id: &str,
    sources: &[SecretSource],
) -> (usize, Vec<String>) {
    let mut removed = 0;
    let mut warnings = Vec::new();
    for source in sources {
        match credential::delete(connection, &source.ref_string()).await {
            Ok(view) => {
                if view.removed {
                    removed += 1;
                }
            }
            Err(error) => warnings.push(format!(
                "could not remove {}: {error}; remove it later with \
                 `rsia provider clear-key {provider_id}`",
                source.ref_string()
            )),
        }
    }
    (removed, warnings)
}

/// `rsia provider remove <provider_id>`.
pub async fn provider_remove(provider_id: String, connection: GlobalArgs) -> u8 {
    let json = connection.output.mode == OutputMode::Json;
    match remove(&provider_id, &connection).await {
        Ok(removed) => {
            for warning in &removed.warnings {
                eprintln!("warning: {warning}");
            }
            if json {
                write_json(&success_envelope(json!({
                    "provider_id": removed.provider_id,
                    "generation": removed.generation,
                    "status": removed.status,
                    "cold_paths": removed.cold_paths,
                    "credentials_removed": removed.credentials_removed,
                })));
            } else if !connection.output.quiet {
                print_removed(&removed);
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

struct Removed {
    provider_id: String,
    generation: String,
    status: &'static str,
    cold_paths: Vec<String>,
    credentials_removed: usize,
    warnings: Vec<String>,
}

/// Delete the definition first, then every credential entry it may own.
///
/// The definition is the authoritative existence check; a credential-cleanup
/// failure only warns because the entry can be deleted later with `clear-key`.
async fn remove(provider_id: &str, connection: &GlobalArgs) -> Result<Removed, CliError> {
    connection.validate().map_err(CliError::from)?;
    let root = connection.data_root().map_err(CliError::from_client)?;
    validate_provider_id(provider_id)?;
    let authored = read_authored(&root)?;
    let missing = || {
        CliError::not_found(format!(
            "provider `{provider_id}` is not configured in config.toml"
        ))
    };
    let definition = authored.view.provider(provider_id).ok_or_else(missing)?;
    let sources = remove_sources(definition, provider_id)?;
    let candidate = without_provider_table(&authored.text, provider_id)?.ok_or_else(missing)?;
    let view: ConfigApplyView =
        request(connection, "config.apply", json!({ "content": candidate })).await?;
    let (credentials_removed, warnings) =
        delete_sources_best_effort(connection, provider_id, &sources).await;
    Ok(Removed {
        provider_id: provider_id.to_owned(),
        generation: view.generation,
        status: apply_status_word(view.status),
        cold_paths: view.cold_paths,
        credentials_removed,
        warnings,
    })
}

fn print_removed(removed: &Removed) {
    println!("provider {}", removed.provider_id);
    println!("generation {}", removed.generation);
    println!("status {}", removed.status);
    if removed.cold_paths.is_empty() {
        println!("cold_paths -");
    } else {
        let paths = removed.cold_paths.join(",");
        println!("cold_paths {paths}");
        println!("note restart the daemon for cold paths: {paths}");
    }
    println!("credentials removed {}", removed.credentials_removed);
}

fn print_add(added: &Added, default_set: bool) {
    println!("provider {}", added.provider_id);
    println!("base_url {}", added.base_url);
    println!("model {}", added.model);
    println!("secret_ref {}", added.secret_ref.as_deref().unwrap_or("-"));
    println!("generation {}", added.view.generation);
    println!("status {}", apply_status_word(added.view.status));
    if added.view.cold_paths.is_empty() {
        println!("cold_paths -");
    } else {
        let paths = added.view.cold_paths.join(",");
        println!("cold_paths {paths}");
        println!("note restart the daemon for cold paths: {paths}");
    }
    println!("default {}", if default_set { "set" } else { "unchanged" });
    println!("next: rsia provider test --provider {}", added.provider_id);
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::path::Path;

    use rsia_provider::config::parse_deployment;

    fn view_with(id: &str, secret: Option<&str>) -> DeploymentView {
        let secret = secret.map_or_else(String::new, |raw| format!("secret_ref = \"{raw}\"\n"));
        let text = format!(
            "[[providers]]\nprovider_id = \"{id}\"\nkind = \"openai_compatible\"\nbase_url = \"https://{id}.test/v1\"\n{secret}\n[[providers.models]]\nmodel = \"{id}-1\"\ncontext_window = 1\nmax_output_tokens = 1\n"
        );
        parse_deployment(&text, Path::new("config.toml")).expect("a valid deployment")
    }

    #[test]
    fn clear_sources_follow_the_definition() {
        let store = view_with("alpha", Some("store:providers/alpha"));
        assert_eq!(
            clear_sources(store.provider("alpha"), "alpha").unwrap(),
            vec![source_store("alpha")]
        );
        let keychain = view_with("alpha", Some("keychain:alpha"));
        assert_eq!(
            clear_sources(keychain.provider("alpha"), "alpha").unwrap(),
            vec![source_keychain("alpha")]
        );
        let none = view_with("alpha", None);
        assert!(
            clear_sources(none.provider("alpha"), "alpha")
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            clear_sources(None, "alpha").unwrap(),
            vec![source_store("alpha"), source_keychain("alpha")]
        );
    }

    fn source_store(provider_id: &str) -> SecretSource {
        SecretSource::Store {
            entry_id: format!("providers/{provider_id}"),
        }
    }

    fn source_keychain(provider_id: &str) -> SecretSource {
        SecretSource::Keychain {
            provider_id: provider_id.to_owned(),
        }
    }

    #[test]
    fn keychain_is_opt_in_and_store_is_default() {
        assert_eq!(credential_source("beta", false), source_store("beta"));
        assert_eq!(credential_source("beta", true), source_keychain("beta"));
    }

    #[test]
    fn a_keychain_backend_failure_names_the_store_route() {
        let error = CliError::Io("backend failed".to_string());
        let message = put_failure(error, &source_keychain("beta"), "beta").to_string();
        assert!(message.contains("--store"), "{message}");
        assert!(!message.contains("set-key"), "{message}");
    }

    #[test]
    fn a_store_backend_failure_names_the_keychain_route() {
        let error = CliError::Io("backend failed".to_string());
        let message = put_failure(error, &source_store("beta"), "beta").to_string();
        assert!(message.contains("secrets/"), "{message}");
        assert!(message.contains("rsia provider remove beta"), "{message}");
        assert!(message.contains("--keychain"), "{message}");
        assert!(!message.contains("set-key"), "{message}");
    }

    #[test]
    fn a_transport_hint_passes_through_unchanged() {
        let error = CliError::Unavailable(credential::restart_daemon_hint().to_string());
        assert_eq!(
            put_failure(error.clone(), &source_store("beta"), "beta"),
            error
        );
    }

    #[test]
    fn rewording_a_server_error_preserves_code_class_retryable_and_details() {
        use rsia_protocol::{ErrorClass, ErrorData};

        let details = json!({"secret_ref": "keychain:openai", "state": "denied"});
        let original = CliError::Server {
            data: ErrorData {
                class: ErrorClass::Auth,
                retryable: true,
                code: ErrorCode::Forbidden.as_str().to_string(),
                message: "keychain denied".to_string(),
                details: Some(details.clone()),
            },
        };
        let result = reworded(original, "updated message".to_string());
        assert_eq!(result.exit_code(), 4);
        let actual = match result {
            CliError::Server { data } => data,
            _ => ErrorData {
                class: ErrorClass::Internal,
                retryable: false,
                code: String::new(),
                message: String::new(),
                details: None,
            },
        };
        assert_eq!(actual.code, ErrorCode::Forbidden.as_str());
        assert_eq!(actual.class, ErrorClass::Auth);
        assert!(actual.retryable);
        assert_eq!(actual.details, Some(details));
        assert_eq!(actual.message, "updated message");
    }

    #[test]
    fn only_a_remote_base_url_needs_a_credential() {
        assert!(!needs_credential("http://localhost:11434/v1"));
        assert!(!needs_credential("http://127.0.0.1:8000/v1"));
        assert!(needs_credential("https://api.openai.com/v1"));
    }

    #[test]
    fn inline_values_reject_empty_control_and_oversized_input() {
        assert!(validate_inline_value("").is_err());
        assert!(validate_inline_value("a\nb").is_err());
        assert!(
            validate_inline_value(&"a".repeat(rsia_provider::secret::MAX_SECRET_BYTES + 1))
                .is_err()
        );
        assert!(validate_inline_value("sk-ok").is_ok());
    }

    #[test]
    fn a_model_is_non_empty_and_untrimmed() {
        assert!(validate_model("").is_err());
        assert!(validate_model(" m").is_err());
        assert!(validate_model("m ").is_err());
        assert!(validate_model("m").is_ok());
    }

    #[test]
    fn credential_flags_map_to_one_choice() {
        assert_eq!(
            choose_credential(None, None, false),
            CredentialChoice::Derive
        );
        assert_eq!(
            choose_credential(Some(""), None, false),
            CredentialChoice::Inline(None)
        );
        assert_eq!(
            choose_credential(Some("sk"), None, false),
            CredentialChoice::Inline(Some("sk".into()))
        );
        assert_eq!(
            choose_credential(None, Some("K"), false),
            CredentialChoice::FromEnv("K".into())
        );
        assert_eq!(
            choose_credential(None, None, true),
            CredentialChoice::NoSecret
        );
    }
}
