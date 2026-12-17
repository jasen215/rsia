//! Parsed edit state plus rendered bytes needed for authored-comment placement.
use super::toml_edit::{
    append_before_trailing_comment, bot_ids, conflict, ends_with_comment, ensure, master_enabled,
    parse,
};
use crate::publication::ConfigServiceError;
use rsia_protocol::{AgentId, PresetId, WorkspaceId};
use std::collections::BTreeSet;
use toml_edit::{DocumentMut, InlineTable, Item, Table, Value};

/// Values written into one agent table.
pub(crate) struct AgentTable<'a> {
    pub agent_id: &'a AgentId,
    pub name: Option<&'a str>,
    pub workspace_mode: &'a str,
    pub default_workspace_id: Option<&'a WorkspaceId>,
    pub default_workspace: Option<&'a str>,
    pub preset_id: &'a PresetId,
    pub model: Option<(&'a str, &'a str)>,
}

pub(crate) struct AppendDocument {
    source: String,
    document: DocumentMut,
}

impl AppendDocument {
    pub(crate) fn new(text: &str) -> Result<Self, ConfigServiceError> {
        Ok(Self {
            source: text.to_owned(),
            document: parse(text)?,
        })
    }

    pub(crate) fn bot_ids(&self) -> Result<BTreeSet<String>, ConfigServiceError> {
        bot_ids(&self.document)
    }

    pub(crate) fn master_enabled(&self) -> Result<Option<bool>, ConfigServiceError> {
        master_enabled(&self.document)
    }

    /// Append only an agent table, never forwarding parser messages.
    pub(crate) fn agent(mut self, table: &AgentTable<'_>) -> Result<Self, ConfigServiceError> {
        let text = &self.source;
        let doc = &mut self.document;
        let agents = ensure(doc.as_table_mut(), "agents", "agents")?;
        let id = table.agent_id.as_str();
        if agents.contains_key(id) {
            return Err(conflict(
                "agent_exists",
                format!("agent `{id}` already exists; choose another id"),
            ));
        }
        let mut agent = Table::new();
        if let Some(name) = table.name {
            agent.insert("name", toml_edit::value(name));
        }
        agent.insert("workspace_mode", toml_edit::value(table.workspace_mode));
        if let Some(path) = table.default_workspace {
            agent.insert("default_workspace", toml_edit::value(path));
        } else if let Some(id) = table.default_workspace_id {
            agent.insert("default_workspace_id", toml_edit::value(id.as_str()));
        }
        agent.insert(
            "default_preset_id",
            toml_edit::value(table.preset_id.to_string()),
        );
        if let Some((provider, model)) = table.model {
            let mut inline = InlineTable::new();
            inline.insert("provider_id", provider.into());
            inline.insert("model", model.into());
            agent.insert("model", Item::Value(Value::InlineTable(inline)));
        }
        let node_text = agent.to_string();
        agents.insert(id, Item::Table(agent));
        self.source = if ends_with_comment(text) {
            format!("{text}\n[agents.{}]\n{}", table.agent_id, node_text)
        } else {
            doc.to_string()
        };
        Ok(self)
    }

    /// Append the disabled five-key bot skeleton to the same document.
    pub(crate) fn bot(
        mut self,
        bot_id: &str,
        agent_id: &AgentId,
        workspace_id: &WorkspaceId,
    ) -> Result<Self, ConfigServiceError> {
        let text = &self.source;
        let doc = &mut self.document;
        let channels = ensure(doc.as_table_mut(), "channels", "channels")?;
        let feishu = ensure(channels, "feishu", "channels.feishu")?;
        if feishu.contains_key(bot_id) {
            return Err(conflict(
                "bot_exists",
                format!("feishu bot `{bot_id}` already exists"),
            ));
        }
        let mut bot = Table::new();
        bot.insert("enabled", toml_edit::value(false));
        bot.insert("agent_id", toml_edit::value(agent_id.as_str()));
        bot.insert("workspace_id", toml_edit::value(workspace_id.as_str()));
        bot.insert("app_id", toml_edit::value(format!("replace-me-{bot_id}")));
        bot.insert(
            "app_secret_ref",
            toml_edit::value(format!("keychain:channel-feishu-{bot_id}")),
        );
        let node_text = bot.to_string();
        feishu.insert(bot_id, Item::Table(bot));
        if let Some((head, tail)) = text.split_once("\n[agents.") {
            let head = head.trim_end();
            if let Some((prefix, suffix)) = head.rsplit_once("\n")
                && suffix.trim_start().starts_with('#')
            {
                let bot = format!("[channels.feishu.{bot_id}]\n{node_text}");
                self.source = format!("{prefix}\n{bot}\n[agents.{tail}\n{suffix}");
                return Ok(self);
            }
        }
        self.source = if ends_with_comment(text) {
            append_before_trailing_comment(
                text,
                &format!("[channels.feishu.{bot_id}]\n{}", node_text),
            )
        } else {
            doc.to_string()
        };
        Ok(self)
    }

    pub(crate) fn finish(self) -> String {
        self.source
    }
}
