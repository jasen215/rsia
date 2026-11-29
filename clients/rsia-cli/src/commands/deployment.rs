//! Shared local reads of the authored deployment document.
//!
//! Many commands read `config.toml` before doing any work, and they share this
//! module for the mapping from a missing or invalid file to the CLI's exit codes
//! and messages: [`read_authored`] for byte-preserving edits, [`read_view`] for a
//! required projection, and [`read_config_view`] for a projection that tolerates
//! an absent file.

use std::path::{Path, PathBuf};

use rsia_provider::config::{
    DeploymentReadError, DeploymentView, parse_deployment, read_deployment,
};
use toml_edit::DocumentMut;

use super::config::{config_file, missing_config, read_config};
use super::envelope::CliError;

/// The one redacted parse failure every local reader reports.
///
/// A TOML error quotes the offending source line, and that line may hold a
/// credential (spec 143 AC-5), so the message is fixed.
const INVALID_TOML: &str = "config.toml is not valid TOML; run `rsia config validate`";

/// The authored `config.toml`: its path, its exact text, and its projection.
pub(crate) struct Authored {
    pub(crate) path: PathBuf,
    pub(crate) text: String,
    pub(crate) view: DeploymentView,
}

/// Read and project `<root>/config.toml`.
///
/// # Errors
///
/// Exit 2 ([`CliError::Usage`]) when no file exists, [`CliError::Io`] when it
/// cannot be read, and exit 5 ([`CliError::config_invalid`]) when it is not a
/// valid deployment document.
pub(crate) fn read_authored(root: &Path) -> Result<Authored, CliError> {
    let path = config_file(root);
    let text = read_config(root, &path)?;
    // One read, one parse: the validated projection and the bytes a caller may
    // edit describe the same revision of the file.
    let view = parse_one(&text, &path)?;
    Ok(Authored { path, text, view })
}

/// Read and project `<root>/config.toml` without keeping its bytes.
///
/// # Errors
///
/// Same mapping as [`read_authored`].
pub(crate) fn read_view(root: &Path) -> Result<DeploymentView, CliError> {
    let path = config_file(root);
    read_deployment(&path)
        .map_err(deployment_error)?
        .ok_or_else(|| missing_config(root))
}

/// Read and project `<root>/config.toml`, tolerating a missing file.
///
/// The credential-clearing verbs read the projection to find their targets and
/// must not require a deployed config: an absent file yields an empty view.
///
/// # Errors
///
/// [`CliError::Io`] (exit 1) when the file cannot be read or is not a valid
/// deployment document, so the caller can refuse before deleting anything.
pub(crate) fn read_config_view(root: &Path) -> Result<DeploymentView, CliError> {
    let path = config_file(root);
    match read_deployment(&path) {
        Ok(Some(view)) => Ok(view),
        Ok(None) => Ok(DeploymentView::default()),
        Err(DeploymentReadError::Io(detail)) => Err(CliError::Io(detail)),
        // The parse reason is not forwarded: a TOML error quotes the offending
        // source line, and that line may hold a credential (spec 143 AC-5).
        Err(DeploymentReadError::Parse(_detail)) => Err(CliError::Io(INVALID_TOML.to_owned())),
    }
}

/// Project `text`, which was read from `path`.
fn parse_one(text: &str, path: &Path) -> Result<DeploymentView, CliError> {
    parse_deployment(text, path).map_err(deployment_error)
}

/// Parse an authored document for a byte-preserving edit.
///
/// # Errors
///
/// [`CliError::config_invalid`] (exit 5) when `text` is not valid TOML. The
/// diagnostic is fixed: a TOML error quotes the offending source line, and that
/// line may hold a credential (spec 143 AC-5).
pub(crate) fn parse_document(text: &str) -> Result<DocumentMut, CliError> {
    text.parse()
        .map_err(|_error: toml_edit::TomlError| invalid_toml())
}

/// Project a local deployment-read failure onto the CLI exit codes: an
/// unreadable file is I/O (1), an invalid one is a config failure (5).
///
/// The parse reason is not forwarded, for the same reason as [`parse_document`].
fn deployment_error(error: DeploymentReadError) -> CliError {
    match error {
        DeploymentReadError::Io(detail) => CliError::Io(detail),
        DeploymentReadError::Parse(_detail) => invalid_toml(),
    }
}

/// The one redacted parse failure every local reader reports.
fn invalid_toml() -> CliError {
    CliError::config_invalid(INVALID_TOML)
}

/// Project a `load_deployment` reject through the redacted config path.
///
/// The raw diagnostic may quote a source line that holds a credential (spec 143
/// AC-5), so only the offending field path, when the loader names one, is
/// forwarded. A failure without a field falls back to the fixed TOML message.
pub(crate) fn deployment_config_error(field: Option<&str>) -> CliError {
    match field {
        Some(field) => CliError::config_invalid(format!(
            "config.toml: invalid `{field}`; run `rsia config validate`"
        )),
        None => invalid_toml(),
    }
}
