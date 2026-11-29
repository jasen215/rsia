//! Connection helpers shared by every one-shot command (spec 41 §3).

use rsia_client::{Client, ConnectOptions, Transport};
use rsia_protocol::Capability;
use serde::de::DeserializeOwned;

use crate::cli::GlobalArgs;

use super::CliError;

/// The connection options every CLI command uses: it identifies as `rsia-cli`
/// and advertises the `approval` capability.
#[must_use]
pub fn connect_options() -> ConnectOptions {
    ConnectOptions {
        client_name: "rsia-cli".into(),
        accepts: vec![Capability::Approval],
        ..ConnectOptions::default()
    }
}

/// Connect once, send one request, close, and decode the typed result.
///
/// One-shot commands share this sequence so connect/close/decode failures keep
/// the same exit codes and messages everywhere.
pub(crate) async fn request<T: DeserializeOwned>(
    connection: &GlobalArgs,
    method: &str,
    params: serde_json::Value,
) -> Result<T, CliError> {
    let client = connect_one_shot(connection).await?;
    let result = client.request(method, params).await;
    let _ = client.close().await;
    let value = result.map_err(CliError::from_client)?;
    serde_json::from_value(value)
        .map_err(|error| CliError::Io(format!("invalid {method} result: {error}")))
}

/// Connect to the daemon at `connection`'s socket over a Unix transport,
/// projecting any failure into a [`CliError`].
///
/// # Errors
///
/// [`CliError::Usage`] for `--socket` together with `--root`, and
/// [`CliError::Unavailable`] for a daemon that cannot be reached.
pub async fn connect_one_shot(connection: &GlobalArgs) -> Result<Client, CliError> {
    let socket = connection.socket().map_err(CliError::from)?;
    Client::connect(Transport::Unix(socket), connect_options())
        .await
        .map_err(CliError::from_client)
}
