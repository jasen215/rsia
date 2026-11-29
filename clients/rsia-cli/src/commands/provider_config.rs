//! Preserve-format editing of the deployment `[model]` default pair and the
//! `[[providers]]` tables.
//!
//! `rsia provider default` (spec 143) and the `rsia tui` `/model` switch
//! (spec 60.17) share one writer for the default pair; `rsia provider add` and
//! `rsia provider remove` (spec 143.4) share the provider-table writer, so a
//! definition change and an unrelated hand edit never reorder each other's
//! bytes.

use std::path::{Path, PathBuf};

use toml_edit::{ArrayOfTables, DocumentMut, InlineTable, Item, Table, Value};

use crate::commands::envelope::CliError;

use super::deployment::parse_document;
use super::init_content::{DEFAULT_CONTEXT_WINDOW, DEFAULT_MAX_OUTPUT_TOKENS};

/// Rewrite `model.default_provider` and `model.default_model` in `text`,
/// preserving every other byte, comment, and table shape.
///
/// A `model` key that is neither a table nor an inline table is rejected
/// rather than replaced, so a malformed deployment keeps its bytes.
pub(crate) fn with_default_pair(
    text: &str,
    provider: &str,
    model: &str,
) -> Result<String, CliError> {
    let mut document: DocumentMut = parse_document(text)?;
    match document.get_mut("model") {
        None => {
            let mut table = Table::new();
            set_table_key(&mut table, "default_provider", provider)?;
            set_table_key(&mut table, "default_model", model)?;
            document.insert("model", Item::Table(table));
        }
        Some(Item::Table(table)) => {
            set_table_key(table, "default_provider", provider)?;
            set_table_key(table, "default_model", model)?;
        }
        Some(Item::Value(Value::InlineTable(table))) => {
            set_inline_key(table, "default_provider", provider)?;
            set_inline_key(table, "default_model", model)?;
        }
        Some(_) => {
            return Err(CliError::config_invalid(
                "model must be a table or inline table",
            ));
        }
    }
    Ok(document.to_string())
}

/// One `[[providers]]` row to append verbatim.
pub(crate) struct ProviderRow<'a> {
    pub(crate) provider_id: &'a str,
    pub(crate) base_url: &'a str,
    pub(crate) secret_ref: Option<&'a str>,
    pub(crate) model: &'a str,
}

/// Append one `[[providers]]` table (with its single `[[providers.models]]`
/// row) to `text`, preserving every existing byte.
///
/// The row carries the fixed `openai_compatible` kind and the shared default
/// window pair, because the daemon's schema requires `kind`, `context_window`,
/// and `max_output_tokens`; a hand-edited row may tighten them later.
pub(crate) fn with_provider_table(text: &str, row: &ProviderRow<'_>) -> Result<String, CliError> {
    let mut document: DocumentMut = parse_document(text)?;
    let mut table = Table::new();
    table.insert("provider_id", toml_edit::value(row.provider_id));
    table.insert("kind", toml_edit::value("openai_compatible"));
    table.insert("base_url", toml_edit::value(row.base_url));
    if let Some(reference) = row.secret_ref {
        table.insert("secret_ref", toml_edit::value(reference));
    }
    let mut models = ArrayOfTables::new();
    let mut spec = Table::new();
    spec.insert("model", toml_edit::value(row.model));
    spec.insert(
        "context_window",
        toml_edit::value(i64::from(DEFAULT_CONTEXT_WINDOW)),
    );
    spec.insert(
        "max_output_tokens",
        toml_edit::value(i64::from(DEFAULT_MAX_OUTPUT_TOKENS)),
    );
    models.push(spec);
    table.insert("models", Item::ArrayOfTables(models));
    match document.get_mut("providers") {
        Some(Item::ArrayOfTables(existing)) => existing.push(table),
        Some(_) => {
            return Err(CliError::config_invalid(
                "providers must be an array of tables",
            ));
        }
        None => {
            let mut array = ArrayOfTables::new();
            array.push(table);
            document.insert("providers", Item::ArrayOfTables(array));
        }
    }
    Ok(document.to_string())
}

/// Remove the `[[providers]]` table whose `provider_id` is `provider_id`.
///
/// `None` means no such table exists, so the caller can decide whether that is
/// a conflict or a not-found. Removing the last table also removes the
/// `providers` key, so the document never carries an empty array.
pub(crate) fn without_provider_table(
    text: &str,
    provider_id: &str,
) -> Result<Option<String>, CliError> {
    let mut document: DocumentMut = parse_document(text)?;
    let empty = {
        let Some(item) = document.get_mut("providers") else {
            return Ok(None);
        };
        let Item::ArrayOfTables(providers) = item else {
            return Err(CliError::config_invalid(
                "providers must be an array of tables",
            ));
        };
        let Some(index) = providers
            .iter()
            .position(|table| table.get("provider_id").and_then(Item::as_str) == Some(provider_id))
        else {
            return Ok(None);
        };
        providers.remove(index);
        providers.is_empty()
    };
    if empty {
        document.remove("providers");
    }
    Ok(Some(document.to_string()))
}

/// Resolve `model` against the authored alias table, then return the
/// deployment text with the resolved default pair written.
///
/// Both callers (`rsia provider default` and the TUI `/model` switch) go
/// through the same resolver, so an alias token never reaches the written
/// file.
pub(crate) fn prepare_default_pair(
    root: &Path,
    provider: &str,
    model: &str,
) -> Result<String, CliError> {
    // One read, one parse: the projection checked here and the bytes returned
    // describe the same revision of the file.
    let authored = super::deployment::read_authored(root)?;
    if authored.view.provider(provider).is_none() {
        return Err(CliError::not_found(format!("unknown provider {provider}")));
    }
    let resolved = rsia_provider::config::resolve_model_reference(
        provider,
        model,
        &authored.view.model_aliases,
        &authored.view,
    )
    .map_err(|error| super::model_reference_error(error, model, &authored.view.model_aliases))?;
    with_default_pair(&authored.text, &resolved.provider_id, &resolved.model)
}

/// The `rsia tui` writer: the CLI's one preserve-format default-pair path.
pub(crate) struct CliModelWriter {
    pub(crate) root: PathBuf,
}

impl rsia_tui::DefaultModelWriter for CliModelWriter {
    fn prepare(&self, provider_id: &str, model: &str) -> Result<String, String> {
        prepare_default_pair(&self.root, provider_id, model).map_err(|error| error.to_string())
    }
}

/// Set `key` in a `[model]` table, keeping the existing value's decor.
fn set_table_key(table: &mut Table, key: &str, value: &str) -> Result<(), CliError> {
    match table.get_mut(key) {
        Some(item) => {
            let slot = item
                .as_value_mut()
                .ok_or_else(|| CliError::config_invalid(format!("model.{key} must be a string")))?;
            set_string_value(slot, value);
        }
        None => {
            table.insert(key, toml_edit::value(value));
        }
    }
    Ok(())
}

/// Set `key` in an inline `model = { ... }` table.
fn set_inline_key(table: &mut InlineTable, key: &str, value: &str) -> Result<(), CliError> {
    match table.get_mut(key) {
        Some(slot) if slot.is_str() => set_string_value(slot, value),
        Some(_) => {
            return Err(CliError::config_invalid(format!(
                "model.{key} must be a string"
            )));
        }
        None => {
            table.insert(key, Value::from(value));
        }
    }
    Ok(())
}

/// Replace a slot with a string value while keeping its comments and spacing.
fn set_string_value(slot: &mut Value, value: &str) {
    let decor = slot.decor().clone();
    *slot = Value::from(value);
    *slot.decor_mut() = decor;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_pair_rewrites_only_the_two_model_keys() {
        let text = "# top\n[model]\ndefault_provider = \"alpha\"\ndefault_model = \"alpha-1\"\n\n[unknown]\nkeep = true\n";
        let out = with_default_pair(text, "beta", "beta-1").unwrap();
        assert_eq!(
            out,
            "# top\n[model]\ndefault_provider = \"beta\"\ndefault_model = \"beta-1\"\n\n[unknown]\nkeep = true\n"
        );
    }

    #[test]
    fn default_pair_creates_the_model_table_when_absent() {
        let out = with_default_pair("[[providers]]\nprovider_id = \"a\"\n", "a", "a-1").unwrap();
        assert!(out.ends_with("[model]\ndefault_provider = \"a\"\ndefault_model = \"a-1\"\n"));
        assert_eq!(out.matches("[model]").count(), 1);
    }

    #[test]
    fn default_pair_edits_an_inline_model_table() {
        let text = "model = { default_provider = \"a\", default_model = \"a-1\" }\n";
        assert_eq!(
            with_default_pair(text, "b", "b-1").unwrap(),
            "model = { default_provider = \"b\", default_model = \"b-1\" }\n"
        );
    }

    #[test]
    fn a_non_table_model_key_is_rejected() {
        let text = "model = \"a\"\n";
        let error = with_default_pair(text, "a", "a-1").unwrap_err();
        assert_eq!(error.exit_code(), 5);
    }

    #[test]
    fn a_nested_default_provider_table_is_rejected() {
        let text = "[model.default_provider]\nid = \"a\"\n";
        let error = with_default_pair(text, "b", "b-1").unwrap_err();
        assert_eq!(error.exit_code(), 5);
        assert!(
            error
                .to_string()
                .contains("model.default_provider must be a string"),
            "error: {error}"
        );
    }

    #[test]
    fn a_nested_inline_default_provider_is_rejected() {
        let text = "model = { default_provider = { id = \"a\" }, default_model = \"a-1\" }\n";
        let error = with_default_pair(text, "b", "b-1").unwrap_err();
        assert_eq!(error.exit_code(), 5);
    }

    #[test]
    fn a_trailing_comment_on_a_rewritten_key_survives() {
        let text = "[model]\ndefault_provider = \"a\" # pinned\ndefault_model = \"a-1\"\n";
        let out = with_default_pair(text, "b", "b-1").unwrap();
        assert!(out.contains("default_provider = \"b\" # pinned\n"), "{out}");
    }

    #[test]
    fn prepare_default_pair_preserves_every_other_byte() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let text = "# kept\n[[providers]]\nprovider_id = \"a\"\nbase_url = \"http://x\"\n\n[[providers.models]]\nmodel = \"a-1\"\n\n[[providers.models]]\nmodel = \"a-2\"\n\n[model]\ndefault_provider = \"a\"\ndefault_model = \"a-1\"\n";
        std::fs::write(&path, text).unwrap();
        let out = prepare_default_pair(dir.path(), "a", "a-2").unwrap();
        assert_eq!(
            out,
            text.replace("default_model = \"a-1\"", "default_model = \"a-2\"")
        );
    }

    #[test]
    fn prepare_default_pair_resolves_an_alias() {
        let dir = tempfile::tempdir().unwrap();
        let text = "[[providers]]\nprovider_id = \"a\"\nbase_url = \"http://x\"\n\n[[providers.models]]\nmodel = \"a-1\"\n\n[[providers.models]]\nmodel = \"a-2\"\n\n[model_aliases.fast]\nprovider_id = \"a\"\nmodel = \"a-1\"\n\n[model]\ndefault_provider = \"a\"\ndefault_model = \"a-2\"\n";
        std::fs::write(dir.path().join("config.toml"), text).unwrap();
        let out = prepare_default_pair(dir.path(), "a", "fast").unwrap();
        assert!(!out.contains("default_model = \"fast\""), "{out}");
        assert!(out.contains("default_model = \"a-1\""), "{out}");
    }

    #[test]
    fn prepare_default_pair_rejects_an_unknown_provider() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("config.toml"),
            "[[providers]]\nprovider_id = \"a\"\nbase_url = \"http://x\"\n\n[[providers.models]]\nmodel = \"a-1\"\n",
        )
        .unwrap();
        let error = prepare_default_pair(dir.path(), "z", "a-1").unwrap_err();
        assert_eq!(error.exit_code(), 1);
    }

    #[test]
    fn prepare_default_pair_rejects_a_model_outside_the_provider() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("config.toml"),
            "[[providers]]\nprovider_id = \"a\"\nbase_url = \"http://x\"\n\n[[providers.models]]\nmodel = \"a-1\"\n",
        )
        .unwrap();
        let error = prepare_default_pair(dir.path(), "a", "b-1").unwrap_err();
        assert_eq!(error.exit_code(), 2);
    }

    #[test]
    fn prepare_default_pair_names_a_missing_config() {
        let dir = tempfile::tempdir().unwrap();
        let error = prepare_default_pair(dir.path(), "a", "a-1").unwrap_err();
        assert_eq!(error.exit_code(), 2);
        assert!(error.to_string().contains("rsia init"), "{error}");
    }

    #[test]
    fn a_parse_failure_does_not_echo_the_offending_line() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("config.toml"),
            "[[providers]]\napi_key = \"SECRET-VALUE\n",
        )
        .unwrap();
        let error = prepare_default_pair(dir.path(), "a", "a-1").unwrap_err();
        assert_eq!(error.exit_code(), 5);
        assert!(!error.to_string().contains("SECRET-VALUE"), "{error}");
        assert!(
            error.to_string().contains("rsia config validate"),
            "{error}"
        );
    }

    fn view(text: &str) -> rsia_provider::config::DeploymentView {
        rsia_provider::config::parse_deployment(text, Path::new("config.toml"))
            .expect("a valid deployment")
    }

    fn row<'a>(id: &'a str, secret: Option<&'a str>) -> ProviderRow<'a> {
        ProviderRow {
            provider_id: id,
            base_url: "https://beta.test/v1",
            secret_ref: secret,
            model: "beta-1",
        }
    }

    #[test]
    fn appending_a_provider_preserves_every_other_byte() {
        let text = "# kept\n\n[[providers]]\nprovider_id = \"alpha\"\nkind = \"openai_compatible\"\nbase_url = \"https://alpha.test/v1\"\n\n[[providers.models]]\nmodel = \"alpha-1\"\ncontext_window = 1\nmax_output_tokens = 1\n";
        let out = with_provider_table(text, &row("beta", Some("keychain:beta"))).unwrap();
        assert!(out.starts_with(text), "{out}");
        assert!(
            out.contains(
                "[[providers]]\nprovider_id = \"beta\"\nkind = \"openai_compatible\"\nbase_url = \"https://beta.test/v1\"\nsecret_ref = \"keychain:beta\""
            ),
            "{out}"
        );
        assert!(
            out.contains(
                "[[providers.models]]\nmodel = \"beta-1\"\ncontext_window = 131072\nmax_output_tokens = 32768"
            ),
            "{out}"
        );
        let view = view(&out);
        assert_eq!(view.provider("beta").expect("beta").models, vec!["beta-1"]);
        assert_eq!(
            view.provider("alpha").expect("alpha").models,
            vec!["alpha-1"]
        );
    }

    #[test]
    fn appending_creates_the_providers_array_when_absent() {
        let out = with_provider_table(
            "[model]\ndefault_provider = \"alpha\"\n",
            &row("beta", None),
        )
        .unwrap();
        assert!(
            out.starts_with("[model]\ndefault_provider = \"alpha\"\n"),
            "{out}"
        );
        assert!(!out.contains("secret_ref"), "{out}");
        assert_eq!(view(&out).providers.len(), 1);
    }

    #[test]
    fn removing_a_provider_keeps_the_other_blocks() {
        let text = "# kept\n[[providers]]\nprovider_id = \"alpha\"\nkind = \"openai_compatible\"\nbase_url = \"https://alpha.test/v1\"\n\n[[providers.models]]\nmodel = \"alpha-1\"\ncontext_window = 1\nmax_output_tokens = 1\n\n[[providers]]\nprovider_id = \"beta\"\nkind = \"openai_compatible\"\nbase_url = \"https://beta.test/v1\"\n\n[[providers.models]]\nmodel = \"beta-1\"\ncontext_window = 1\nmax_output_tokens = 1\n\n[unknown]\nkeep = true\n";
        let out = without_provider_table(text, "beta")
            .unwrap()
            .expect("removed");
        assert!(!out.contains("provider_id = \"beta\""), "{out}");
        assert!(!out.contains("model = \"beta-1\""), "{out}");
        assert!(out.contains("provider_id = \"alpha\""), "{out}");
        assert!(out.contains("# kept"), "{out}");
        assert!(out.contains("[unknown]\nkeep = true"), "{out}");
        assert_eq!(view(&out).providers.len(), 1);
    }

    #[test]
    fn removing_the_last_provider_drops_the_key() {
        let out = without_provider_table(
            "[[providers]]\nprovider_id = \"beta\"\nkind = \"openai_compatible\"\nbase_url = \"https://beta.test/v1\"\n\n[[providers.models]]\nmodel = \"beta-1\"\ncontext_window = 1\nmax_output_tokens = 1\n",
            "beta",
        )
        .unwrap()
        .expect("removed");
        assert!(!out.contains("[[providers]]"), "{out}");
        assert!(!out.contains("providers ="), "{out}");
        assert!(view(&out).providers.is_empty());
    }

    #[test]
    fn removing_an_unknown_provider_returns_none() {
        assert!(
            without_provider_table("[model]\n", "ghost")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn a_non_array_providers_key_is_rejected() {
        assert_eq!(
            with_provider_table("providers = 1\n", &row("beta", None))
                .unwrap_err()
                .exit_code(),
            5
        );
        assert_eq!(
            without_provider_table("providers = 1\n", "beta")
                .unwrap_err()
                .exit_code(),
            5
        );
    }
}
