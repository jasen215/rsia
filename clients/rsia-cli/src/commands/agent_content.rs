//! Byte-preserving edits to the authored `config.toml` for `rsia agent ...`.
//!
//! `rsia agent create` appends an `[agents.<id>]` table and, when a Workspace is
//! bound, a disabled `[channels.feishu.<bot>]` skeleton. The document is edited
//! with [`toml_edit`] so every existing byte survives: comments, key order,
//! quoting, blank lines, and unrelated tables. Only new nodes are appended;
//! nothing existing is rewritten or reformatted.
//!
//! Parent tables are created *implicit*, so the output never grows a bare
//! `[agents]` or `[channels]` header. `workspace_mode` is written by every
//! caller: plain `agent create` writes `follow`, `agent create --personal`
//! writes `fixed` (spec 143.2).
//!
//! [`crate::commands::agent`] calls these helpers from `agent create`.

use std::collections::BTreeSet;

use rsia_protocol::{AgentId, PresetId, WorkspaceId};
use toml_edit::{InlineTable, Item, Table, Value};

use crate::commands::envelope::CliError;

use super::deployment::parse_document;

/// The longest bot id the channel configuration accepts, in bytes.
const BOT_ID_MAX_BYTES: usize = 32;
/// The first numeric suffix tried for an occupied bot id.
const SUFFIX_FIRST: u32 = 2;
/// The last numeric suffix tried for an occupied bot id.
const SUFFIX_LAST: u32 = 99;

/// The values written into one `[agents.<id>]` table.
///
/// `workspace_mode` is always written; the other optional keys are omitted
/// entirely when absent.
pub(crate) struct AgentTable<'a> {
    pub(crate) agent_id: &'a AgentId,
    pub(crate) name: Option<&'a str>,
    pub(crate) workspace_mode: &'a str,
    pub(crate) default_workspace_id: Option<&'a WorkspaceId>,
    pub(crate) default_workspace: Option<&'a str>,
    pub(crate) preset_id: &'a PresetId,
    pub(crate) model: Option<(&'a str, &'a str)>,
}

/// Collapse runs of `-`, keep `_`, and truncate to 32 bytes.
///
/// The input is an ASCII slug, so every truncation lands on a character
/// boundary. The guard keeps the helper panic-free if it is ever handed
/// something else.
pub(crate) fn derive_bot_id(base: &str) -> String {
    let mut id = String::with_capacity(base.len());
    let mut after_dash = false;
    for ch in base.chars() {
        if ch == '-' {
            if after_dash {
                continue;
            }
            after_dash = true;
        } else {
            after_dash = false;
        }
        id.push(ch);
    }
    truncate_to(id, BOT_ID_MAX_BYTES)
}

/// Pick the first free bot id: the base, then `-2` .. `-99`.
///
/// A suffix shortens the base so the result stays within 32 bytes. `None`
/// means every candidate up to `-99` is already taken.
pub(crate) fn unique_bot_id(taken: &BTreeSet<String>, base: &str) -> Option<String> {
    let base = truncate_to(base.to_owned(), BOT_ID_MAX_BYTES);
    if !taken.contains(&base) {
        return Some(base);
    }
    for number in SUFFIX_FIRST..=SUFFIX_LAST {
        let suffix = format!("-{number}");
        let stem = truncate_to(base.clone(), BOT_ID_MAX_BYTES - suffix.len());
        let candidate = format!("{stem}{suffix}");
        if !taken.contains(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// Every table-valued key under `channels.feishu`.
///
/// Scalar keys such as `enabled` are the master switch, not bots, so they are
/// not reported. An absent `channels` or `channels.feishu` table means no bots.
///
/// # Errors
///
/// [`CliError::config_invalid`] when `channels` or `channels.feishu` is present
/// but is not a table.
pub(crate) fn feishu_bot_ids(config: &str) -> Result<BTreeSet<String>, CliError> {
    let document = parse_document(config)?;
    let Some(channels) = optional_table(document.get("channels"), "channels")? else {
        return Ok(BTreeSet::new());
    };
    let Some(feishu) = optional_table(channels.get("feishu"), "channels.feishu")? else {
        return Ok(BTreeSet::new());
    };
    Ok(feishu
        .iter()
        .filter(|(_, item)| item.as_table().is_some())
        .map(|(key, _)| key.to_owned())
        .collect())
}

/// The `channels.feishu.enabled` master switch, when the document has one.
///
/// # Errors
///
/// [`CliError::config_invalid`] when `enabled` is present but is not a boolean,
/// or when `channels`/`channels.feishu` is not a table.
pub(crate) fn feishu_master_enabled(config: &str) -> Result<Option<bool>, CliError> {
    let document = parse_document(config)?;
    let Some(channels) = optional_table(document.get("channels"), "channels")? else {
        return Ok(None);
    };
    let Some(feishu) = optional_table(channels.get("feishu"), "channels.feishu")? else {
        return Ok(None);
    };
    match feishu.get("enabled") {
        None => Ok(None),
        Some(item) => item
            .as_bool()
            .map(Some)
            .ok_or_else(|| CliError::config_invalid("channels.feishu.enabled must be a boolean")),
    }
}

/// Append one `[agents.<id>]` table, preserving every existing byte.
///
/// # Errors
///
/// [`CliError::config_invalid`] when the document does not parse or a parent
/// key has the wrong shape; [`CliError::conflict`] with reason `agent_exists`
/// when the table already exists.
pub(crate) fn with_agent_table(config: &str, table: &AgentTable<'_>) -> Result<String, CliError> {
    let mut document = parse_document(config)?;
    let agents = ensure_table(document.as_table_mut(), "agents", "agents")?;
    let key = table.agent_id.as_str();
    if agents.contains_key(key) {
        return Err(CliError::conflict(
            "agent_exists",
            format!("agent `{key}` already exists"),
        ));
    }

    let mut agent = Table::new();
    if let Some(name) = table.name {
        agent.insert("name", toml_edit::value(name));
    }
    agent.insert("workspace_mode", toml_edit::value(table.workspace_mode));
    if let Some(path) = table.default_workspace {
        agent.insert("default_workspace", toml_edit::value(path));
    } else if let Some(workspace_id) = table.default_workspace_id {
        agent.insert(
            "default_workspace_id",
            toml_edit::value(workspace_id.as_str()),
        );
    }
    agent.insert(
        "default_preset_id",
        toml_edit::value(table.preset_id.to_string()),
    );
    if let Some((provider_id, model)) = table.model {
        let mut inline = InlineTable::new();
        inline.insert("provider_id", provider_id.into());
        inline.insert("model", model.into());
        agent.insert("model", Item::Value(Value::InlineTable(inline)));
    }

    agents.insert(key, Item::Table(agent));
    Ok(document.to_string())
}

/// Append one disabled `[channels.feishu.<bot>]` skeleton, preserving bytes.
///
/// The master `[channels.feishu] enabled` switch is never created or modified.
///
/// # Errors
///
/// [`CliError::config_invalid`] when the document does not parse or a parent
/// key has the wrong shape; [`CliError::conflict`] with reason `bot_exists`
/// when the bot table already exists.
pub(crate) fn with_bot_skeleton(
    config: &str,
    bot_id: &str,
    agent_id: &AgentId,
    workspace_id: &WorkspaceId,
) -> Result<String, CliError> {
    let mut document = parse_document(config)?;
    let channels = ensure_table(document.as_table_mut(), "channels", "channels")?;
    let feishu = ensure_table(channels, "feishu", "channels.feishu")?;
    if feishu.contains_key(bot_id) {
        return Err(CliError::conflict(
            "bot_exists",
            format!("feishu bot `{bot_id}` already exists"),
        ));
    }

    let mut bot = Table::new();
    bot.insert("enabled", toml_edit::value(false));
    bot.insert("agent_id", toml_edit::value(agent_id.as_str()));
    bot.insert("workspace_id", toml_edit::value(workspace_id.as_str()));
    bot.insert("app_id", toml_edit::value(placeholder_app_id(bot_id)));
    bot.insert(
        "app_secret_ref",
        toml_edit::value(placeholder_secret_ref(bot_id)),
    );

    feishu.insert(bot_id, Item::Table(bot));
    Ok(document.to_string())
}

/// The placeholder `app_id` that must be replaced before the bot can connect.
fn placeholder_app_id(bot_id: &str) -> String {
    format!("replace-me-{bot_id}")
}

/// The secret-reference placeholder naming the bot's derived keychain account.
pub(crate) fn placeholder_secret_ref(bot_id: &str) -> String {
    format!(
        "keychain:{}",
        rsia_provider::secret::channel_account("feishu", bot_id)
    )
}

fn truncate_to(mut text: String, max_bytes: usize) -> String {
    if text.len() > max_bytes {
        let mut end = max_bytes;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

/// Borrow a child table, creating an implicit table when it is absent.
///
/// Only a real TOML table qualifies; an inline-table value is rejected with
/// `config_invalid` rather than rewritten, because appending a sub-table to it
/// has no byte-preserving representation.
fn ensure_table<'a>(
    parent: &'a mut Table,
    key: &str,
    path: &str,
) -> Result<&'a mut Table, CliError> {
    if !parent.contains_key(key) {
        let mut table = Table::new();
        table.set_implicit(true);
        parent.insert(key, Item::Table(table));
    }
    match parent.get_mut(key) {
        Some(Item::Table(table)) => Ok(table),
        Some(_) => Err(CliError::config_invalid(format!("{path} is not a table"))),
        None => Err(CliError::config_invalid(format!(
            "{path} could not be created"
        ))),
    }
}

fn optional_table<'a>(item: Option<&'a Item>, path: &str) -> Result<Option<&'a Table>, CliError> {
    match item {
        None => Ok(None),
        Some(item) => item
            .as_table()
            .map(Some)
            .ok_or_else(|| CliError::config_invalid(format!("{path} is not a table"))),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AgentTable, derive_bot_id, feishu_bot_ids, feishu_master_enabled, placeholder_app_id,
        placeholder_secret_ref, unique_bot_id, with_agent_table, with_bot_skeleton,
    };
    use rsia_protocol::{AgentId, PresetId, WorkspaceId};
    use std::collections::BTreeSet;

    fn agent() -> AgentId {
        AgentId::parse("scout").expect("agent id")
    }

    fn workspace() -> WorkspaceId {
        WorkspaceId::parse("workspace-a").expect("workspace id")
    }

    fn taken(ids: &[&str]) -> BTreeSet<String> {
        ids.iter().map(|id| (*id).to_string()).collect()
    }

    #[test]
    fn a_double_dash_collapses_and_underscore_survives() {
        assert_eq!(derive_bot_id("work--bot"), "work-bot");
        assert_eq!(derive_bot_id("work_bot"), "work_bot");
    }

    #[test]
    fn a_long_id_is_truncated_to_32_bytes() {
        assert_eq!(derive_bot_id(&"a".repeat(64)).len(), 32);
    }

    #[test]
    fn an_occupied_bot_id_gets_the_first_free_suffix() {
        assert_eq!(
            unique_bot_id(&taken(&["pa"]), "pa").as_deref(),
            Some("pa-2")
        );
        assert_eq!(
            unique_bot_id(&taken(&["pa", "pa-2"]), "pa").as_deref(),
            Some("pa-3")
        );
    }

    #[test]
    fn a_suffix_truncates_the_base_to_fit_32() {
        let base = "a".repeat(32);
        let id = unique_bot_id(&taken(&[base.as_str()]), &base).expect("free suffix");
        assert_eq!(id.len(), 32);
        assert_eq!(id, format!("{}-2", "a".repeat(30)));
    }

    #[test]
    fn every_suffix_taken_is_none() {
        let mut taken = taken(&["pa"]);
        for number in 2..=99 {
            taken.insert(format!("pa-{number}"));
        }
        assert_eq!(unique_bot_id(&taken, "pa"), None);
    }

    #[test]
    fn an_agent_table_omits_absent_keys() {
        let agent = agent();
        let preset = PresetId::standard();
        let table = AgentTable {
            agent_id: &agent,
            name: None,
            workspace_mode: "follow",
            default_workspace_id: None,
            default_workspace: None,
            preset_id: &preset,
            model: None,
        };
        let text = with_agent_table("", &table).expect("render");
        assert!(text.contains("[agents.scout]\n"), "{text}");
        assert!(text.contains("workspace_mode = \"follow\""), "{text}");
        assert!(
            text.contains(&format!("default_preset_id = \"{preset}\"")),
            "{text}"
        );
        assert!(!text.contains("name ="), "{text}");
        assert!(!text.contains("default_workspace_id"), "{text}");
        assert!(!text.contains("model"), "{text}");
        assert!(!text.contains("[agents]\n"), "{text}");
    }

    #[test]
    fn an_agent_table_writes_the_model_inline_table() {
        let agent = agent();
        let preset = PresetId::standard();
        let table = AgentTable {
            agent_id: &agent,
            name: Some("Scout"),
            workspace_mode: "follow",
            default_workspace_id: Some(&workspace()),
            default_workspace: None,
            preset_id: &preset,
            model: Some(("moonshot", "kimi")),
        };
        let text = with_agent_table("", &table).expect("render");
        assert!(text.contains("name = \"Scout\""), "{text}");
        assert!(
            text.contains("default_workspace_id = \"workspace-a\""),
            "{text}"
        );
        assert!(
            text.contains("model = { provider_id = \"moonshot\", model = \"kimi\" }"),
            "{text}"
        );
    }

    #[test]
    fn an_existing_agent_is_a_conflict() {
        let agent = agent();
        let preset = PresetId::standard();
        let table = AgentTable {
            agent_id: &agent,
            name: None,
            workspace_mode: "follow",
            default_workspace_id: None,
            default_workspace: None,
            preset_id: &preset,
            model: None,
        };
        let first = with_agent_table("", &table).expect("first write");
        let error = with_agent_table(&first, &table).expect_err("second write conflicts");
        assert_eq!(error.exit_code(), 6);
        assert!(error.display_message().contains("scout"), "{error}");
    }

    #[test]
    fn a_bot_skeleton_writes_exactly_five_keys() {
        let text = with_bot_skeleton("", "scout", &agent(), &workspace()).expect("render");
        let keys: Vec<&str> = text
            .lines()
            .filter(|line| !line.trim().is_empty() && !line.starts_with('['))
            .filter_map(|line| line.split_once('=').map(|(key, _)| key.trim()))
            .collect();
        assert_eq!(
            keys,
            [
                "enabled",
                "agent_id",
                "workspace_id",
                "app_id",
                "app_secret_ref"
            ],
            "{text}"
        );
        assert!(text.contains("[channels.feishu.scout]\n"), "{text}");
        assert!(!text.contains("[channels]\n"), "{text}");
        assert!(!text.contains("[channels.feishu]\n"), "{text}");
        assert!(text.contains("enabled = false"), "{text}");
        assert!(text.contains("agent_id = \"scout\""), "{text}");
        assert!(text.contains("workspace_id = \"workspace-a\""), "{text}");
        assert!(text.contains("app_id = \"replace-me-scout\""), "{text}");
        assert!(
            text.contains("app_secret_ref = \"keychain:channel-feishu-scout\""),
            "{text}"
        );
    }

    #[test]
    fn an_existing_channel_config_is_a_byte_prefix() {
        let original = "[channels.feishu]\nenabled = true\n";
        let text = with_bot_skeleton(original, "scout", &agent(), &workspace()).expect("render");
        assert!(text.starts_with(original), "{text}");
        assert!(text.contains("[channels.feishu.scout]\n"), "{text}");
        assert_eq!(text.matches("enabled = true").count(), 1, "{text}");
        assert_eq!(text.matches("[channels.feishu]").count(), 1, "{text}");
    }

    #[test]
    fn leading_comments_and_a_provider_table_survive() {
        let original = "# deployment\n\n[model]\ndefault_provider = \"p\"\n\n\
                        [[providers]]\nprovider_id = \"p\"\nbase_url = \"u\"\n";
        let agent = agent();
        let preset = PresetId::standard();
        let table = AgentTable {
            agent_id: &agent,
            name: None,
            workspace_mode: "follow",
            default_workspace_id: None,
            default_workspace: None,
            preset_id: &preset,
            model: None,
        };
        let with_agent = with_agent_table(original, &table).expect("render agent");
        assert!(with_agent.starts_with(original), "{with_agent}");
        assert!(with_agent.contains("# deployment"), "{with_agent}");
        assert!(with_agent.contains("[[providers]]"), "{with_agent}");

        let with_bot =
            with_bot_skeleton(original, "scout", &agent, &workspace()).expect("render bot");
        assert!(with_bot.starts_with(original), "{with_bot}");
        assert!(with_bot.contains("# deployment"), "{with_bot}");
        assert!(with_bot.contains("[[providers]]"), "{with_bot}");
    }

    #[test]
    fn an_existing_bot_is_a_conflict() {
        let original = "[channels.feishu.work]\nenabled = false\n";
        let error = with_bot_skeleton(original, "work", &agent(), &workspace())
            .expect_err("existing bot conflicts");
        assert_eq!(error.exit_code(), 6);
        assert!(error.display_message().contains("work"), "{error}");
    }

    #[test]
    fn the_feishu_master_enabled_is_reported_only_when_present() {
        assert_eq!(
            feishu_master_enabled("[channels.feishu]\nenabled = false\n").expect("parse"),
            Some(false)
        );
        assert_eq!(
            feishu_master_enabled("[channels.feishu]\nenabled = true\n").expect("parse"),
            Some(true)
        );
        assert_eq!(
            feishu_master_enabled("[channels.feishu]\n").expect("parse"),
            None
        );
        assert_eq!(feishu_master_enabled("").expect("parse"), None);
        let error = feishu_master_enabled("[channels.feishu]\nenabled = \"yes\"\n")
            .expect_err("not a boolean");
        assert_eq!(error.exit_code(), 5);
    }

    #[test]
    fn the_secret_reference_names_the_derived_channel_account() {
        assert_eq!(
            placeholder_secret_ref("work-bot"),
            "keychain:channel-feishu-work-bot"
        );
        assert_eq!(placeholder_app_id("work-bot"), "replace-me-work-bot");
    }

    #[test]
    fn bot_ids_are_only_the_table_valued_keys() {
        let config = "[channels.feishu]\nenabled = true\n\n\
                      [channels.feishu.pa]\nagent_id = \"scout\"\n\n\
                      [channels.feishu.work]\nagent_id = \"work\"\n";
        assert_eq!(
            feishu_bot_ids(config).expect("parse"),
            taken(&["pa", "work"])
        );
        assert_eq!(feishu_bot_ids("").expect("parse"), taken(&[]));
        assert_eq!(
            feishu_bot_ids("[channels.feishu]\nenabled = true\n").expect("parse"),
            taken(&[])
        );
    }

    #[test]
    fn a_non_table_parent_is_a_config_error() {
        let error = feishu_bot_ids("channels = 5\n").expect_err("not a table");
        assert_eq!(error.exit_code(), 5);
        let agent = agent();
        let preset = PresetId::standard();
        let table = AgentTable {
            agent_id: &agent,
            name: None,
            workspace_mode: "follow",
            default_workspace_id: None,
            default_workspace: None,
            preset_id: &preset,
            model: None,
        };
        let error = with_agent_table("agents = 5\n", &table).expect_err("not a table");
        assert_eq!(error.exit_code(), 5);

        let error = with_bot_skeleton(
            "[channels]\nfeishu = { enabled = true }\n",
            "scout",
            &agent,
            &workspace(),
        )
        .expect_err("inline parent is not appendable");
        assert_eq!(error.exit_code(), 5);
    }
}
