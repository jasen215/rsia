//! The thin CLI layer over the daemon's credential methods (spec 33.6).
//!
//! The daemon is the only writer: every read and write here is one
//! `credential.*` request. A value crosses the wire once, inside
//! `credential.put`, and never reaches a message or a log line.

use rsia_client::{Client, ClientError};
use rsia_protocol::{
    CredentialDeleteParams, CredentialDeleteView, CredentialPutParams, CredentialPutView,
    CredentialStateView, CredentialStatusView, ErrorCode, ErrorData,
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::cli::GlobalArgs;

use super::{CliError, connect_one_shot};

/// Public prefix for an unavailable secret backend message.
pub(crate) const BACKEND_UNAVAILABLE_PREFIX: &str = "secret backend unavailable;";

/// The one hint every "daemon is not there" failure ends with.
#[must_use]
pub fn start_daemon_hint() -> &'static str {
    "the daemon is not reachable; start it with `rsia daemon start` (or `rsia init` to install the service)"
}

/// The one hint a daemon that predates the credential methods ends with.
#[must_use]
pub fn restart_daemon_hint() -> &'static str {
    "this daemon does not support credential methods; restart it with `rsia daemon restart`"
}

/// `credential.put` on an existing connection.
///
/// # Errors
///
/// The daemon's error, mapped to the CLI envelope.
pub async fn put_on(
    client: &Client,
    secret_ref: &str,
    value: &str,
) -> Result<CredentialPutView, CliError> {
    let params = CredentialPutParams {
        secret_ref: secret_ref.to_string(),
        value: value.to_string(),
    };
    call(
        client,
        "credential.put",
        encode("credential.put", &params)?,
        Some(secret_ref),
    )
    .await
}

/// `credential.delete` on an existing connection.
///
/// # Errors
///
/// The daemon's error, mapped to the CLI envelope.
pub async fn delete_on(
    client: &Client,
    secret_ref: &str,
) -> Result<CredentialDeleteView, CliError> {
    let params = CredentialDeleteParams {
        secret_ref: secret_ref.to_string(),
    };
    call(
        client,
        "credential.delete",
        encode("credential.delete", &params)?,
        Some(secret_ref),
    )
    .await
}

/// `credential.status` on an existing connection.
///
/// # Errors
///
/// The daemon's error, mapped to the CLI envelope.
pub async fn status_on(client: &Client) -> Result<CredentialStatusView, CliError> {
    call(
        client,
        "credential.status",
        encode("credential.status", &json!({}))?,
        None,
    )
    .await
}

/// `credential.put` over a fresh one-shot connection.
///
/// # Errors
///
/// [`start_daemon_hint`] when the daemon is unreachable; otherwise the
/// daemon's error.
pub async fn put(
    connection: &GlobalArgs,
    secret_ref: &str,
    value: &str,
) -> Result<CredentialPutView, CliError> {
    let client = connect(connection).await?;
    let result = put_on(&client, secret_ref, value).await;
    let _ = client.close().await;
    result
}

/// `credential.delete` over a fresh one-shot connection.
///
/// # Errors
///
/// [`start_daemon_hint`] when the daemon is unreachable; otherwise the
/// daemon's error.
pub async fn delete(
    connection: &GlobalArgs,
    secret_ref: &str,
) -> Result<CredentialDeleteView, CliError> {
    let client = connect(connection).await?;
    let result = delete_on(&client, secret_ref).await;
    let _ = client.close().await;
    result
}

/// `credential.status` over a fresh one-shot connection.
///
/// # Errors
///
/// [`start_daemon_hint`] when the daemon is unreachable; otherwise the
/// daemon's error.
pub async fn status(connection: &GlobalArgs) -> Result<CredentialStatusView, CliError> {
    let client = connect(connection).await?;
    let result = status_on(&client).await;
    let _ = client.close().await;
    result
}

/// Whether the daemon already reports `secret_ref` as present.
///
/// The status view carries presence only, never the value or its kind, so a
/// caller that replaces a credential can report it as replaced without
/// classifying what was there.
///
/// # Errors
///
/// The same failures as [`status`].
pub(crate) async fn ref_is_present(
    connection: &GlobalArgs,
    secret_ref: &str,
) -> Result<bool, CliError> {
    let status = status(connection).await?;
    Ok(status
        .entries
        .iter()
        .any(|entry| entry.secret_ref == secret_ref && entry.state == CredentialStateView::Present))
}

/// Connect, replacing the transport wording with the start hint.
async fn connect(connection: &GlobalArgs) -> Result<Client, CliError> {
    connect_one_shot(connection)
        .await
        .map_err(|error| match error {
            CliError::Unavailable(_) => CliError::Unavailable(start_daemon_hint().to_string()),
            other => other,
        })
}

/// Serialize params. The typed credential params never fail to serialize; a
/// failure here means a broken local value, not a daemon problem.
fn encode(method: &str, params: &impl serde::Serialize) -> Result<Value, CliError> {
    serde_json::to_value(params)
        .map_err(|error| CliError::Io(format!("invalid {method} params: {error}")))
}

/// Send one request and decode its typed result.
///
/// `secret_ref` is the reference this call addressed, kept as the fallback
/// identity for a state error whose details omit it.
async fn call<T: DeserializeOwned>(
    client: &Client,
    method: &str,
    params: Value,
    secret_ref: Option<&str>,
) -> Result<T, CliError> {
    let value = client
        .request(method, params)
        .await
        .map_err(|error| map_client_error(error, secret_ref))?;
    serde_json::from_value(value)
        .map_err(|error| CliError::Io(format!("invalid {method} result: {error}")))
}

/// Map one client failure onto the CLI envelope.
///
/// An old daemon answers `method_not_found` (or `not_implemented`); both mean
/// the running process predates the credential methods, so the user is told to
/// restart it rather than shown a protocol error. A backend failure carries a
/// state word and is mapped by [`map_state_error`]; its reference comes from
/// the details when the daemon kept them, else from the call that sent the
/// request.
fn map_client_error(error: ClientError, fallback: Option<&str>) -> CliError {
    if let ClientError::Server {
        code,
        message,
        data,
        ..
    } = &error
    {
        if matches!(code, ErrorCode::MethodNotFound | ErrorCode::NotImplemented) {
            return CliError::Unavailable(restart_daemon_hint().to_string());
        }
        let details = data.as_ref().and_then(|data| data.get("details"));
        if let Some(state) = details
            .and_then(|details| details.get("state"))
            .and_then(Value::as_str)
        {
            let secret_ref = details
                .and_then(|details| details.get("secret_ref"))
                .and_then(Value::as_str)
                .or(fallback)
                .unwrap_or_default();
            return map_state_error(state, message, secret_ref);
        }
    }
    CliError::from_client(error)
}

/// Map one frozen backend state onto an actionable failure.
///
/// The messages name the reference and the state word only; the value never
/// reaches this function.
fn map_state_error(state: &str, message: &str, secret_ref: &str) -> CliError {
    let details = json!({"secret_ref": secret_ref, "state": state});
    match state {
        "denied" => {
            // A legacy keychain entry is addressed by account, not by the raw
            // `keychain:` reference.
            let account = secret_ref.strip_prefix("keychain:").unwrap_or(secret_ref);
            server_error(
                ErrorCode::Forbidden,
                format!(
                    "{message}; authorize the daemon once in the graphical session, or delete the legacy entry with `security delete-generic-password -s rsia.provider -a {account}` and rerun the command"
                ),
                details,
            )
        }
        "unavailable" => CliError::Unavailable(format!(
            "{BACKEND_UNAVAILABLE_PREFIX} use a store: reference, or run the daemon in a logged-in graphical session"
        )),
        "insecure" | "corrupt" => CliError::config_invalid(
            "the credential store under ~/.rsia/secrets is insecure or corrupt; fix permissions or restore it from backup",
        ),
        "backend" => CliError::Io(message.to_string()),
        // The daemon's error mapper only attaches the five states above. Any
        // other word is a newer state this CLI does not know, so the daemon's
        // message is kept verbatim.
        _ => server_error(ErrorCode::InternalError, message.to_string(), details),
    }
}

/// Build a server failure from a catalog code and its details.
fn server_error(code: ErrorCode, message: String, details: Value) -> CliError {
    CliError::Server {
        data: ErrorData {
            class: code.class(),
            retryable: false,
            code: code.as_str().to_string(),
            message,
            details: Some(details),
        },
    }
}
