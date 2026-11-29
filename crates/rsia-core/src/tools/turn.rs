//! The frozen per-turn tool set (spec 44 §3.4).
//!
//! A [`TurnToolSet`] captures the tool catalog at [`ToolRegistry::open_turn`]
//! time. Registry changes after that point cannot alter what the turn sees:
//! [`name_index`](TurnToolSet::resolve_call) resolves only names frozen in, and
//! [`search`](TurnToolSet::search)/[`describe`](TurnToolSet::describe) operate
//! only on the capability-filtered candidate pool. Deferred discovery through
//! the meta tools activates tools atomically up to a hard ceiling.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use rsia_extension::{RegistrationHost, ToolCall, ToolError, ToolId, ToolSource, ToolSpec};
use serde::Serialize;

use super::registry::VisibleTools;
use super::schema::validate_call_args;
use super::wire::{
    DEFAULT_SEARCH_RESULTS, MAX_ACTIVE_TOOLS, MAX_DESCRIBE_BYTES, MAX_DESCRIBE_NAMES,
    MAX_SEARCH_QUERY_BYTES, MAX_SEARCH_RESULTS, SUMMARY_DESCRIPTION_CHARS,
};

/// A one-line search result entry.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ToolSummary {
    /// The model-facing tool name.
    pub name: String,
    /// The truncated one-line description.
    pub description: String,
    /// Where the tool implementation comes from.
    pub source: ToolSource,
}

/// A full tool description returned by `tool.describe`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ToolDescription {
    /// The model-facing tool name.
    pub name: String,
    /// The full description.
    pub description: String,
    /// The JSON Schema the arguments must match.
    pub schema: serde_json::Value,
    /// Where the tool implementation comes from.
    pub source: ToolSource,
}

/// The frozen tool set for one turn.
pub struct TurnToolSet {
    pub(crate) visible: VisibleTools,
    pub(crate) name_index: BTreeMap<String, ToolId>,
    pub(crate) specs_by_id: BTreeMap<ToolId, ToolSpec>,
    pub(crate) pool: Vec<ToolSpec>,
    pub(crate) activated: Mutex<BTreeSet<ToolId>>,
    pub(crate) host: Arc<RegistrationHost>,
}

impl TurnToolSet {
    /// The tools shown to the model, in `(source rank, ToolId)` order.
    #[must_use]
    pub fn specs(&self) -> &[ToolSpec] {
        &self.visible.specs
    }

    /// The frozen visible set this turn selected.
    #[must_use]
    pub fn visible_tools(&self) -> &VisibleTools {
        &self.visible
    }

    /// Searches the candidate pool by name, id, description, and property names.
    ///
    /// # Errors
    ///
    /// Returns [`ToolError::InvalidParams`] for an empty query, a query over 256
    /// bytes, or `limit == Some(0)`.
    pub fn search(&self, query: &str, limit: Option<usize>) -> Result<Vec<ToolSummary>, ToolError> {
        if query.trim().is_empty() {
            return Err(invalid_params("query", "query must not be empty"));
        }
        if query.len() > MAX_SEARCH_QUERY_BYTES {
            return Err(invalid_params(
                "query",
                format!("query must be at most {MAX_SEARCH_QUERY_BYTES} bytes"),
            ));
        }
        if limit == Some(0) {
            return Err(invalid_params("limit", "limit must be at least 1"));
        }
        let limit = limit
            .unwrap_or(DEFAULT_SEARCH_RESULTS)
            .min(MAX_SEARCH_RESULTS);

        let ascii = query.is_ascii();
        let lquery = query.to_ascii_lowercase();
        let query_tokens = ascii.then(|| ascii_tokens(query));
        let lquery_unicode = (!ascii).then(|| query.to_lowercase());
        let mut hits: Vec<(bool, bool, usize, &ToolSpec)> = Vec::new();
        for spec in &self.pool {
            let text = search_text(spec);
            let (exact, prefix, coverage) = if ascii {
                let lname = spec.name.to_ascii_lowercase();
                let exact = lname == lquery;
                let prefix = lname.starts_with(&lquery);
                let search_tokens = ascii_tokens(&text);
                let coverage = query_tokens
                    .as_ref()
                    .expect("ascii query has tokens")
                    .iter()
                    .filter(|token| search_tokens.contains(*token))
                    .count();
                (exact, prefix, coverage)
            } else {
                let lquery = lquery_unicode
                    .as_deref()
                    .expect("non-ascii query is lowercased");
                let lname = spec.name.to_lowercase();
                let ltext = text.to_lowercase();
                let exact = lname == lquery;
                let prefix = lname.starts_with(lquery);
                let coverage = usize::from(ltext.contains(lquery));
                (exact, prefix, coverage)
            };
            if exact || prefix || coverage > 0 {
                hits.push((exact, prefix, coverage, spec));
            }
        }

        hits.sort_by(|left, right| {
            right
                .0
                .cmp(&left.0)
                .then_with(|| right.1.cmp(&left.1))
                .then_with(|| right.2.cmp(&left.2))
                .then_with(|| left.3.id.cmp(&right.3.id))
        });

        Ok(hits
            .into_iter()
            .take(limit)
            .map(|(_, _, _, spec)| ToolSummary {
                name: spec.name.clone(),
                description: one_line_description(&spec.description),
                source: spec.source.clone(),
            })
            .collect())
    }

    /// Returns full descriptions for the named tools and activates any deferred.
    ///
    /// # Errors
    ///
    /// Returns [`ToolError::InvalidParams`] for more than [`MAX_DESCRIBE_NAMES`]
    /// names or an over-limit serialized response, and
    /// [`ToolError::ToolNotFound`] for any unknown, capability-denied, or meta
    /// name.
    pub fn describe(&self, names: &[String]) -> Result<Vec<ToolDescription>, ToolError> {
        if names.len() > MAX_DESCRIBE_NAMES {
            return Err(invalid_params("names", "too many names"));
        }

        let mut seen: BTreeSet<&str> = BTreeSet::new();
        let mut descriptions: Vec<ToolDescription> = Vec::new();
        let mut ids: Vec<ToolId> = Vec::new();
        for name in names {
            if !seen.insert(name.as_str()) {
                continue;
            }
            let id = self.name_index.get(name).ok_or(ToolError::ToolNotFound)?;
            let spec = self.specs_by_id.get(id).ok_or(ToolError::ToolNotFound)?;
            if !self.in_pool(id) {
                return Err(ToolError::ToolNotFound);
            }
            descriptions.push(ToolDescription {
                name: name.clone(),
                description: spec.description.clone(),
                schema: spec.schema.clone(),
                source: spec.source.clone(),
            });
            ids.push(id.clone());
        }

        if serde_json::to_vec(&descriptions)
            .map(|bytes| bytes.len())
            .unwrap_or(usize::MAX)
            > MAX_DESCRIBE_BYTES
        {
            return Err(invalid_params(
                "names",
                "describe output exceeds 32 KiB; request fewer names",
            ));
        }

        self.activate(&ids)?;
        Ok(descriptions)
    }

    /// Resolves a frozen wire name to its tool id, activating deferred tools.
    ///
    /// A name outside the snapshot, including the meta names, is
    /// [`ToolError::ToolNotFound`]. A name hidden by the role or allow-list
    /// filter is outside the snapshot. A capability-denied tool resolves
    /// without activation so feature 45 can return `Forbidden`.
    ///
    /// # Errors
    ///
    /// Returns [`ToolError::ToolNotFound`] for an unknown name and
    /// [`ToolError::InvalidParams`] when activation would exceed the ceiling.
    pub fn resolve_call(&self, name: &str) -> Result<ToolId, ToolError> {
        let id = self
            .name_index
            .get(name)
            .ok_or(ToolError::ToolNotFound)?
            .clone();
        if self.in_pool(&id) && !self.visible_contains(&id) {
            self.activate(std::slice::from_ref(&id))?;
        }
        Ok(id)
    }

    /// Validates a call's arguments against its frozen spec.
    ///
    /// # Errors
    ///
    /// Returns [`ToolError::ToolNotFound`] when the id is outside the snapshot
    /// or its registration was disposed after the freeze, and
    /// [`ToolError::InvalidParams`] when the arguments violate the schema.
    pub fn validate(&self, call: &ToolCall) -> Result<(), ToolError> {
        let spec = self
            .specs_by_id
            .get(&call.tool_id)
            .ok_or(ToolError::ToolNotFound)?;
        if !self.host.has_tool(&call.tool_id) {
            return Err(ToolError::ToolNotFound);
        }
        validate_call_args(spec, &call.args)
            .map_err(|violation| invalid_params(&violation.field, violation.message))
    }

    fn in_pool(&self, id: &ToolId) -> bool {
        self.pool.iter().any(|spec| &spec.id == id)
    }

    fn visible_contains(&self, id: &ToolId) -> bool {
        self.visible.specs.iter().any(|spec| &spec.id == id)
    }

    /// Atomically activates deferred ids, enforcing the per-turn ceiling.
    fn activate(&self, ids: &[ToolId]) -> Result<(), ToolError> {
        let mut activated = self
            .activated
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let new: Vec<ToolId> = ids
            .iter()
            .filter(|id| self.in_pool(id) && !self.visible_contains(id) && !activated.contains(*id))
            .cloned()
            .collect();
        if activated.len() + new.len() > MAX_ACTIVE_TOOLS {
            return Err(invalid_params("name", "activation limit reached"));
        }
        activated.extend(new);
        Ok(())
    }
}

fn invalid_params(field: &str, message: impl Into<String>) -> ToolError {
    ToolError::InvalidParams {
        field: field.to_owned(),
        message: message.into(),
    }
}

/// Renders the searchable text for one spec: id, name, description, and the
/// top-level property names.
fn search_text(spec: &ToolSpec) -> String {
    let mut text = String::new();
    text.push_str(spec.id.as_str());
    text.push(' ');
    text.push_str(&spec.name);
    text.push(' ');
    text.push_str(&spec.description);
    if let Some(properties) = spec
        .schema
        .get("properties")
        .and_then(serde_json::Value::as_object)
    {
        for key in properties.keys() {
            text.push(' ');
            text.push_str(key);
        }
    }
    text
}

/// Splits `s` into lowercased runs of ASCII alphanumeric characters.
fn ascii_tokens(s: &str) -> BTreeSet<String> {
    s.to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|token| !token.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Collapses a description to its first line, truncated to the summary limit.
fn one_line_description(description: &str) -> String {
    let line = description.lines().next().unwrap_or("");
    let chars: Vec<char> = line.chars().collect();
    if chars.len() > SUMMARY_DESCRIPTION_CHARS {
        let mut out: String = chars[..SUMMARY_DESCRIPTION_CHARS].iter().collect();
        out.push_str("...");
        out
    } else {
        line.to_owned()
    }
}
