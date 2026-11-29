//! Secret source selection and verification for `rsia init` (spec 134 §4.4).
//!
//! The daemon owns the secret: this module only names the default reference,
//! sends the one `credential.put` when the user supplies a value, and asks
//! `credential.status` whether the selected reference is present. The CLI never
//! opens a local backend, never falls back when the daemon cannot serve, and
//! never prints a value.

use rsia_client::Client;
use rsia_protocol::CredentialStateView;
use rsia_provider::secret::SecretSource;

use crate::commands::CliError;
use crate::commands::credential;

/// The source a run without `--secret-ref` picks.
///
/// The encrypted store stays reachable only through an explicit
/// `--secret-ref store:...`; a daemon that cannot serve the keychain answers
/// `unsupported` and the user reruns with that reference. The CLI never probes
/// the backend and never switches to it on failure.
#[must_use]
pub fn default_source(provider_id: &str) -> SecretSource {
    SecretSource::Keychain {
        provider_id: provider_id.to_owned(),
    }
}

/// Stores `value` behind `source` through the daemon.
///
/// A put failure is a step failure: nothing is skipped and no local backend is
/// tried. When the daemon reports `unsupported`, the error names the `store:`
/// reference that would work on this host.
///
/// # Errors
///
/// [`CliError::Unavailable`] (exit 3) when the daemon cannot serve the backend,
/// the daemon's own error otherwise, and [`CliError::Unavailable`] when a
/// reply oddly reports the entry as not present.
pub(crate) async fn put(
    client: &Client,
    source: &SecretSource,
    value: &str,
) -> Result<(), CliError> {
    let view = credential::put_on(client, &source.ref_string(), value)
        .await
        .map_err(|error| unsupported_route(error, source))?;
    if view.state == CredentialStateView::Present {
        return Ok(());
    }
    Err(CliError::Unavailable(format!(
        "the daemon reported {} for {}; {}",
        view.state.as_str(),
        source.ref_string(),
        rerun_hint(source)
    )))
}

/// The rerun hint that replaces `source` on a daemon that cannot serve it.
///
/// Only a `keychain:` source is pointed at the store; a `store:` source that
/// the daemon cannot serve has no second managed backend to offer, and the
/// generic form covers a run whose provider id is not known yet.
fn rerun_hint(source: &SecretSource) -> String {
    match source {
        SecretSource::Keychain { provider_id } if !provider_id.is_empty() => {
            format!("rerun with --secret-ref store:providers/{provider_id}")
        }
        SecretSource::Keychain { .. } | SecretSource::Store { .. } => {
            "rerun with --secret-ref <managed-ref>".to_string()
        }
    }
}

/// Append the store route to a daemon `unsupported` answer.
///
/// Every other failure keeps the daemon's own wording: a denied or unavailable
/// keychain wants authorization or a backend fix, not a different reference.
fn unsupported_route(error: CliError, source: &SecretSource) -> CliError {
    if backend_state(&error) != Some("unsupported") {
        return error;
    }
    CliError::Unavailable(format!(
        "{}; {}",
        error.display_message(),
        rerun_hint(source)
    ))
}

/// The backend state word a failed credential call carried, when it carried one.
fn backend_state(error: &CliError) -> Option<&str> {
    match error {
        CliError::Server { data } => data.details.as_ref()?.get("state")?.as_str(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{default_source, rerun_hint, unsupported_route};
    use crate::commands::CliError;
    use rsia_protocol::{ErrorCode, ErrorData};
    use rsia_provider::secret::SecretSource;
    use serde_json::json;

    fn keychain() -> SecretSource {
        SecretSource::Keychain {
            provider_id: "moonshot".into(),
        }
    }

    fn state_error(state: &str) -> CliError {
        CliError::Server {
            data: ErrorData {
                class: ErrorCode::InternalError.class(),
                retryable: false,
                code: ErrorCode::InternalError.as_str().to_string(),
                message: "the secret backend is unsupported".into(),
                details: Some(json!({"secret_ref": "keychain:moonshot", "state": state})),
            },
        }
    }

    #[test]
    fn the_default_source_is_the_keychain() {
        assert_eq!(
            default_source("moonshot"),
            SecretSource::Keychain {
                provider_id: "moonshot".into()
            }
        );
    }

    #[test]
    fn the_rerun_hint_names_the_store_only_for_a_known_keychain_provider() {
        assert_eq!(
            rerun_hint(&keychain()),
            "rerun with --secret-ref store:providers/moonshot"
        );
        assert_eq!(
            rerun_hint(&SecretSource::Keychain {
                provider_id: String::new()
            }),
            "rerun with --secret-ref <managed-ref>"
        );
        assert_eq!(
            rerun_hint(&SecretSource::Store {
                entry_id: "providers/moonshot".into()
            }),
            "rerun with --secret-ref <managed-ref>"
        );
    }

    #[test]
    fn an_unsupported_backend_names_the_store_route() {
        let error = unsupported_route(state_error("unsupported"), &keychain());
        assert_eq!(error.exit_code(), 3);
        let message = error.display_message();
        assert!(
            message.contains("--secret-ref store:providers/moonshot"),
            "{message}"
        );
    }

    #[test]
    fn another_backend_state_keeps_the_daemon_error() {
        let error = unsupported_route(state_error("denied"), &keychain());
        assert!(!matches!(error, CliError::Unavailable(_)), "{error:?}");
        assert!(error.display_message().contains("unsupported"));
    }
}
