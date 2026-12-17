//! Append-only, byte-preserving agent table and disabled bot skeleton edits.
use crate::publication::ConfigServiceError;
use rsia_core::config::ConfigError;
#[cfg(test)]
use rsia_protocol::PresetId;
#[cfg(test)]
use rsia_protocol::{AgentId, WorkspaceId};
use std::collections::BTreeSet;
use toml_edit::{DocumentMut, Item, Table};

fn invalid(message: impl Into<String>) -> ConfigServiceError {
    ConfigServiceError::Invalid(ConfigError::invalid("config.toml", message))
}
pub(super) fn conflict(reason: &'static str, message: String) -> ConfigServiceError {
    ConfigServiceError::Conflict { reason, message }
}
/// Collapse dashes, preserve underscores, and truncate to 32 UTF-8 bytes.
pub(crate) fn derive_bot_id(base: &str) -> String {
    let mut id = String::new();
    let mut dash = false;
    for ch in base.chars() {
        if ch == '-' && dash {
            continue;
        }
        dash = ch == '-';
        id.push(ch);
    }
    truncate(id, 32)
}
fn truncate(mut text: String, max: usize) -> String {
    let mut end = text.len().min(max);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    text
}
/// Choose the base or a numbered suffix, shortening it to fit.
pub(crate) fn unique_bot_id(taken: &BTreeSet<String>, base: &str) -> Option<String> {
    let base = truncate(base.to_owned(), 32);
    if !taken.contains(&base) {
        return Some(base);
    }
    for n in 2..=99 {
        let suffix = format!("-{n}");
        let stem = truncate(base.clone(), 32 - suffix.len());
        let candidate = format!("{stem}{suffix}");
        if !taken.contains(&candidate) {
            return Some(candidate);
        }
    }
    None
}
pub(super) fn parse(text: &str) -> Result<DocumentMut, ConfigServiceError> {
    text.parse()
        .map_err(|_| invalid("config.toml is not valid TOML; run `rsia config validate`"))
}
fn optional_table<'a>(
    item: Option<&'a Item>,
    path: &str,
) -> Result<Option<&'a Table>, ConfigServiceError> {
    match item {
        None => Ok(None),
        Some(item) => item
            .as_table()
            .map(Some)
            .ok_or_else(|| invalid(format!("{path} is not a table"))),
    }
}
/// All table-valued Feishu keys, excluding scalar master switches.
pub(super) fn bot_ids(doc: &DocumentMut) -> Result<BTreeSet<String>, ConfigServiceError> {
    let Some(channels) = optional_table(doc.get("channels"), "channels")? else {
        return Ok(BTreeSet::new());
    };
    let Some(feishu) = optional_table(channels.get("feishu"), "channels.feishu")? else {
        return Ok(BTreeSet::new());
    };
    Ok(feishu
        .iter()
        .filter(|(_, i)| i.as_table().is_some())
        .map(|(k, _)| k.to_owned())
        .collect())
}
#[cfg(test)]
pub(crate) fn feishu_bot_ids(text: &str) -> Result<BTreeSet<String>, ConfigServiceError> {
    bot_ids(&parse(text)?)
}
/// Read the existing master switch without creating it.
pub(super) fn master_enabled(doc: &DocumentMut) -> Result<Option<bool>, ConfigServiceError> {
    let Some(channels) = optional_table(doc.get("channels"), "channels")? else {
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
            .ok_or_else(|| invalid("channels.feishu.enabled must be a boolean")),
    }
}
#[cfg(test)]
pub(crate) fn feishu_master_enabled(text: &str) -> Result<Option<bool>, ConfigServiceError> {
    master_enabled(&parse(text)?)
}
pub(super) fn ensure<'a>(
    parent: &'a mut Table,
    key: &str,
    path: &str,
) -> Result<&'a mut Table, ConfigServiceError> {
    if !parent.contains_key(key) {
        let mut table = Table::new();
        table.set_implicit(true);
        parent.insert(key, Item::Table(table));
    }
    match parent.get_mut(key) {
        Some(Item::Table(table)) => Ok(table),
        _ => Err(invalid(format!("{path} is not a table"))),
    }
}
/// Whether appending would inherit an authored trailing comment.
pub(super) fn ends_with_comment(text: &str) -> bool {
    text.lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .is_some_and(|line| line.trim_start().starts_with('#'))
}
pub(super) fn append_before_trailing_comment(text: &str, node: &str) -> String {
    let trimmed = text.trim_end();
    let (prefix, suffix) = trimmed.rsplit_once('\n').unwrap_or(("", trimmed));
    format!("{prefix}\n\n{node}\n{suffix}{}", &text[trimmed.len()..])
}

#[cfg(test)]
use super::toml_document::{AgentTable, AppendDocument};
#[cfg(test)]
pub(crate) fn with_agent_table(
    text: &str,
    table: &AgentTable<'_>,
) -> Result<String, ConfigServiceError> {
    Ok(AppendDocument::new(text)?.agent(table)?.finish())
}

#[cfg(test)]
pub(crate) fn with_bot_skeleton(
    text: &str,
    bot_id: &str,
    agent_id: &AgentId,
    workspace_id: &WorkspaceId,
) -> Result<String, ConfigServiceError> {
    Ok(AppendDocument::new(text)?
        .bot(bot_id, agent_id, workspace_id)?
        .finish())
}

#[cfg(test)]
#[path = "toml_edit_tests.rs"]
mod tests;
