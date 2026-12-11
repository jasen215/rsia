//! The daemon-owned credential checks: `keychain` and `secrets`.
//!
//! Both render one `credential.status` view. The daemon owns the backend, so
//! neither check constructs a local store, reads a value, or guesses at a
//! consumer's state. The `keychain` check names every declared consumer; the
//! `secrets` check narrows the same view to references the managed store owns.
//! The view is returned beside the checks so the `security` line can summarize
//! credential presence without a second daemon read.

use rsia_protocol::{CredentialEntryView, CredentialStateView, CredentialStatusView};
use rsia_provider::secret::backend_name;

use crate::cli::GlobalArgs;
use crate::commands::{CliError, credential};

use super::{Check, CheckStatus};

/// The `keychain` and `secrets` checks, from one daemon view, plus that view for
/// the `security` summary.
///
/// An unreachable daemon leaves both `unavailable` with the same fixed detail,
/// and the daemon's own error wording is kept for any other failure, such as a
/// daemon that predates the credential methods.
pub(super) async fn credential_checks(
    connection: &GlobalArgs,
) -> (Check, Check, Option<CredentialStatusView>) {
    match credential::status(connection).await {
        Ok(view) => {
            let keychain = check_keychain(&view);
            let secrets = check_secrets(&view);
            (keychain, secrets, Some(view))
        }
        Err(CliError::Unavailable(message)) if message == credential::start_daemon_hint() => {
            let detail = "daemon unreachable".to_string();
            (
                unavailable_check("keychain", detail.clone()),
                unavailable_check("secrets", detail),
                None,
            )
        }
        // An old daemon also answers `Unavailable`, but with the restart hint;
        // only the start hint means the socket itself could not be reached.
        Err(error) => {
            let detail = error.display_message();
            (
                unavailable_check("keychain", detail.clone()),
                unavailable_check("secrets", detail),
                None,
            )
        }
    }
}

/// A check that never consults the local install.
fn unavailable_check(name: &'static str, detail: String) -> Check {
    Check {
        name,
        status: CheckStatus::Unavailable,
        detail,
    }
}

/// `keychain`: every declared consumer and the daemon's state for it.
fn check_keychain(view: &CredentialStatusView) -> Check {
    let name = "keychain";
    if view.entries.is_empty() {
        return unavailable_check(name, "no secret_ref configured".to_string());
    }
    let parts: Vec<String> = view.entries.iter().map(describe_entry).collect();
    let status = aggregate(view.entries.iter().map(|entry| entry.state));
    let mut detail = format!("backend={} {}", backend_name(), parts.join("; "));
    if status != CheckStatus::Ok {
        detail.push_str("; store the missing secret with: rsia provider login");
    }
    Check {
        name,
        status,
        detail,
    }
}

/// `secrets`: the declared consumers whose reference the managed store owns.
fn check_secrets(view: &CredentialStatusView) -> Check {
    let name = "secrets";
    let entries: Vec<&CredentialEntryView> = view
        .entries
        .iter()
        .filter(|entry| entry.secret_ref.starts_with("store:"))
        .collect();
    if entries.is_empty() {
        return unavailable_check(name, "no store entries declared".to_string());
    }
    let parts: Vec<String> = entries.iter().map(|entry| describe_entry(entry)).collect();
    Check {
        name,
        status: aggregate(entries.iter().map(|entry| entry.state)),
        detail: format!("backend=store:file {}", parts.join("; ")),
    }
}

/// The overall status for the given entries.
///
/// A state a user must act on wins over one the backend simply cannot serve;
/// only an all-`present` set is healthy.
fn aggregate(states: impl Iterator<Item = CredentialStateView>) -> CheckStatus {
    let mut warned = false;
    let mut unsupported = false;
    for state in states {
        match state {
            CredentialStateView::Present => {}
            CredentialStateView::Denied
            | CredentialStateView::Absent
            | CredentialStateView::Corrupt
            | CredentialStateView::Insecure
            | CredentialStateView::Backend => warned = true,
            CredentialStateView::Unsupported | CredentialStateView::Unavailable => {
                unsupported = true;
            }
        }
    }
    if warned {
        CheckStatus::Warn
    } else if unsupported {
        CheckStatus::Unavailable
    } else {
        CheckStatus::Ok
    }
}

/// One entry's detail, with remediation for the states a user can fix.
fn describe_entry(entry: &CredentialEntryView) -> String {
    let state = entry.state.as_str();
    match remediation(entry) {
        Some(remediation) => format!("{}={state}, {remediation}", entry.consumer),
        None => format!("{}={state}", entry.consumer),
    }
}

/// The remediation for one entry's state, or `None` when the state needs none.
///
/// The text names the consumer's own verb. A denied legacy entry names both
/// one-shot paths: authorize the daemon where it can reach the login keychain,
/// or delete the stale entry so the daemon can write a fresh one.
fn remediation(entry: &CredentialEntryView) -> Option<String> {
    match entry.state {
        CredentialStateView::Present => None,
        CredentialStateView::Backend => Some(
            "fix the credential backend, or re-add the consumer with a `store:` reference"
                .to_string(),
        ),
        CredentialStateView::Absent => Some(absent_remediation(entry)),
        CredentialStateView::Denied => {
            let account = entry
                .secret_ref
                .strip_prefix("keychain:")
                .unwrap_or(&entry.secret_ref);
            Some(format!(
                "authorize the daemon once in the graphical session, or delete the legacy \
                 entry with `security delete-generic-password -s rsia.provider -a {account}` \
                 and retry"
            ))
        }
        CredentialStateView::Unsupported => Some("use a store: reference instead".to_string()),
        CredentialStateView::Unavailable => Some(
            "use a `store:` reference, or run the daemon in the logged-in graphical session"
                .to_string(),
        ),
        CredentialStateView::Corrupt | CredentialStateView::Insecure => {
            Some("fix or restore the store under ~/.rsia/secrets".to_string())
        }
    }
}

/// The `set-key` verb that fixes one absent consumer.
///
/// The command writes whatever reference the definition declares, so a
/// `keychain:` reference keeps the plain consumer verb; it is never redirected
/// to the `store:` form.
fn absent_remediation(entry: &CredentialEntryView) -> String {
    let consumer = entry.consumer.as_str();
    let target = consumer
        .split_once(':')
        .map_or(consumer, |(_, target)| target);
    match consumer.split_once(':').map(|(prefix, _)| prefix) {
        Some("mcp") => format!("write it with `rsia mcp set-key {target}`"),
        Some("channel") => {
            // The consumer label joins channel and bot with `/`; the command
            // takes them as two positional words.
            let words = target.replace('/', " ");
            format!("write it with `rsia channel set-key {words}`")
        }
        _ => format!("write it with `rsia provider set-key {target}`"),
    }
}

#[cfg(test)]
mod tests {
    use rsia_protocol::{CredentialEntryView, CredentialStateView};

    use super::{CheckStatus, absent_remediation, aggregate, remediation};

    fn entry(consumer: &str, secret_ref: &str) -> CredentialEntryView {
        CredentialEntryView {
            secret_ref: secret_ref.to_string(),
            consumer: consumer.to_string(),
            state: rsia_protocol::CredentialStateView::Absent,
        }
    }

    /// Each consumer kind gets its own `set-key` verb.
    #[test]
    fn absent_remediation_names_the_consumer_verb() {
        assert_eq!(
            absent_remediation(&entry("provider:main", "keychain:provider-main")),
            "write it with `rsia provider set-key main`"
        );
        assert_eq!(
            absent_remediation(&entry("mcp:github", "keychain:mcp-github")),
            "write it with `rsia mcp set-key github`"
        );
        assert_eq!(
            absent_remediation(&entry(
                "channel:telegram/bot",
                "keychain:channel-telegram-bot"
            )),
            "write it with `rsia channel set-key telegram bot`"
        );
        assert!(
            !absent_remediation(&entry("provider:main", "keychain:provider-main"))
                .contains("store:")
        );
    }

    /// An unsupported source points at the store form the reference resolves to.
    #[test]
    fn unsupported_names_the_store_form() {
        let mut item = entry("provider:main", "file:providers/main");
        item.state = rsia_protocol::CredentialStateView::Unsupported;
        let text = remediation(&item).expect("remediation");
        assert!(text.contains("store:"), "{text}");
    }

    /// An unavailable entry points at the store form or a graphical session.
    #[test]
    fn unavailable_names_the_store_or_graphical_session() {
        let mut item = entry("provider:main", "keychain:provider-main");
        item.state = CredentialStateView::Unavailable;
        let text = remediation(&item).expect("remediation");
        assert!(text.contains("store:"), "{text}");
        assert!(text.contains("graphical session"), "{text}");
    }

    /// Only an all-present set is healthy.
    #[test]
    fn all_present_is_ok() {
        let states = [CredentialStateView::Present, CredentialStateView::Present];
        assert_eq!(aggregate(states.into_iter()), CheckStatus::Ok);
    }
}
