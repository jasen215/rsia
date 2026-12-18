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
/// The encrypted store is the default; the keychain stays reachable through an
/// explicit `--secret-ref keychain:<provider_id>`. The CLI never probes a
/// backend and never switches to the other one on failure.
#[must_use]
pub fn default_source(provider_id: &str) -> SecretSource {
    SecretSource::Store {
        entry_id: format!("providers/{provider_id}"),
    }
}

/// Stores `value` behind `source` through the daemon.
///
/// A put failure is a step failure: nothing is skipped and no local backend is
/// tried. When the daemon reports `unsupported`, `denied`, or unavailable,
/// the error names the other backend's reference for the same provider.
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
        .map_err(|error| failure_route(error, source))?;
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
/// A `keychain:` source names the store reference that would work, and a
/// `store:` entry in the provider namespace names the keychain counterpart.
/// Any other entry (an empty id, a non-provider namespace, or an unknown
/// scheme) has no single counterpart reference, so the generic form covers it.
fn rerun_hint(source: &SecretSource) -> String {
    match source {
        SecretSource::Keychain { provider_id } if !provider_id.is_empty() => {
            format!("rerun with --secret-ref store:providers/{provider_id}")
        }
        SecretSource::Store { entry_id } => entry_id
            .strip_prefix("providers/")
            .filter(|provider_id| !provider_id.is_empty())
            .map_or_else(
                || "rerun with --secret-ref <managed-ref>".to_string(),
                |provider_id| format!("rerun with --secret-ref keychain:{provider_id}"),
            ),
        SecretSource::Keychain { .. } => "rerun with --secret-ref <managed-ref>".to_string(),
    }
}

/// Append the other backend's route for unsupported, denied, or unavailable
/// backend failures without changing the failure's exit code.
///
/// Other failures keep the daemon's own wording and variant.
fn failure_route(error: CliError, source: &SecretSource) -> CliError {
    let route = rerun_hint(source);
    match error {
        CliError::Server { mut data } => match backend_state(&data) {
            Some("unsupported") => CliError::Unavailable(format!("{}; {route}", data.message)),
            Some("denied") => {
                data.message = format!("{}; {route}", data.message);
                CliError::Server { data }
            }
            _ => CliError::Server { data },
        },
        CliError::Unavailable(message)
            if message.starts_with(credential::BACKEND_UNAVAILABLE_PREFIX) =>
        {
            CliError::Unavailable(format!("{message}; {route}"))
        }
        other => other,
    }
}

/// The backend state word a failed credential call carried, when it carried one.
fn backend_state(data: &rsia_protocol::ErrorData) -> Option<&str> {
    data.details.as_ref()?.get("state")?.as_str()
}

#[cfg(test)]
mod tests {
    use super::{default_source, failure_route, rerun_hint};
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
                message: format!("the secret backend is {state}"),
                details: Some(json!({"secret_ref": "keychain:moonshot", "state": state})),
            },
        }
    }

    #[test]
    fn the_default_source_is_the_store() {
        assert_eq!(
            default_source("moonshot"),
            SecretSource::Store {
                entry_id: "providers/moonshot".into()
            }
        );
    }

    #[test]
    fn the_rerun_hint_names_the_other_backend() {
        assert_eq!(
            rerun_hint(&keychain()),
            "rerun with --secret-ref store:providers/moonshot"
        );
        assert_eq!(
            rerun_hint(&SecretSource::Store {
                entry_id: "providers/moonshot".into()
            }),
            "rerun with --secret-ref keychain:moonshot"
        );
        // A keychain without a provider id and a store entry outside the
        // provider namespace have no single counterpart reference, so the
        // generic form names the placeholder instead of guessing.
        assert_eq!(
            rerun_hint(&SecretSource::Keychain {
                provider_id: String::new()
            }),
            "rerun with --secret-ref <managed-ref>"
        );
        for entry_id in [String::new(), "channels/feishu/bot-a".to_string()] {
            assert_eq!(
                rerun_hint(&SecretSource::Store { entry_id }),
                "rerun with --secret-ref <managed-ref>"
            );
        }
    }

    #[test]
    fn an_unsupported_backend_names_the_store_route() {
        let error = failure_route(state_error("unsupported"), &keychain());
        assert_eq!(error.exit_code(), 3);
        let message = error.display_message();
        assert!(
            message.contains("--secret-ref store:providers/moonshot"),
            "{message}"
        );
    }

    #[test]
    fn an_unsupported_store_names_the_keychain_route() {
        let error = failure_route(state_error("unsupported"), &default_source("moonshot"));
        assert_eq!(error.exit_code(), 3);
        let message = error.display_message();
        assert!(
            message.contains("--secret-ref keychain:moonshot"),
            "{message}"
        );
    }

    #[test]
    fn a_denied_backend_names_the_other_route() {
        for (source, other) in [
            (keychain(), "store:providers/moonshot"),
            (default_source("moonshot"), "keychain:moonshot"),
        ] {
            let original = state_error("denied");
            let expected = state_error("denied");
            let original_exit = original.exit_code();
            let error = failure_route(original, &source);
            assert!(
                matches!(error, CliError::Server { data: ref actual } if matches!(&expected, CliError::Server { data } if actual.code == data.code && actual.details == data.details))
            );
            assert_eq!(error.exit_code(), original_exit);
            let message = error.display_message();
            assert!(
                message.contains("the secret backend is denied"),
                "{message}"
            );
            assert!(
                message.contains(&format!("--secret-ref {other}")),
                "{message}"
            );
            assert!(
                !message.contains("security delete-generic-password"),
                "{message}"
            );
        }
    }
}
