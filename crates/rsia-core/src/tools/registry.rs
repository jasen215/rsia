//! The deterministic visible tool set (spec 44 §3).
//!
//! Registration validates every listed spec before insertion, then seals the
//! list in a private [`FrozenProvider`] so the real provider's `list` is called
//! exactly once. Selection is a pure function of the registered specs and the
//! [`ToolView`]: builtins first, meta tools when room remains, then external
//! tools by `(source rank, ToolId)`.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use rsia_extension::{
    CallCtx, Capability, Registration, RegistrationError, RegistrationHost, SeamFuture, ToolCall,
    ToolError, ToolId, ToolProvider, ToolQuery, ToolResult, ToolSource, ToolSpec,
};
use rsia_protocol::{PresetId, PromptRole};
use serde::Serialize;

use super::meta::cached_meta_tool_specs;
use super::schema::validate_tool_schema;
use super::task::{TASK_COMPLETE_ID, TASK_DELEGATE_ID};
use super::turn::TurnToolSet;
use super::wire::{
    DEFAULT_VISIBLE_TOOLS, HARD_VISIBLE_TOOLS, MAX_BUILTIN_TOOLS, META_DESCRIBE_ID, META_SEARCH_ID,
    tool_array_tokens, validate_wire_name,
};
use crate::memory::MEMORY_WRITE_ID;

/// The view a turn uses to select its visible tools.
#[derive(Debug, Clone)]
pub struct ToolView {
    /// The preset whose tool set applies, or `None` for the full registration set.
    ///
    /// This and `preset_generation` are attribution only. Selection filters on
    /// the already-resolved `capabilities`; the preset fields never gate tools.
    pub preset_id: Option<PresetId>,
    /// The preset revision in force.
    pub preset_generation: u64,
    /// Every capability a tool must declare to be visible.
    pub capabilities: Vec<Capability>,
    /// The largest visible set; `0` selects [`DEFAULT_VISIBLE_TOOLS`].
    pub max_count: usize,
    /// The tool-array token ceiling; `0` disables trimming.
    pub max_tool_tokens: usize,
    /// The prompt role the view is for; `task.delegate` is parent-only and
    /// `task.complete` is subagent-only (spec 87.2 §3.4).
    pub role: PromptRole,
    /// When present, only these ids may be visible; the role's task tool is
    /// always retained so a child can always return a result.
    pub allowed_tool_ids: Option<BTreeSet<ToolId>>,
    /// Tool ids removed from the visible set, the name index, and the pool
    /// (spec 110.2 §3.3). `tool.search` and `tool.describe` are synthesized, so
    /// they are filtered here too.
    pub excluded_tool_ids: BTreeSet<ToolId>,
    /// Tool-id prefixes removed from the same places as `excluded_tool_ids`.
    pub excluded_tool_prefixes: Vec<String>,
}

impl ToolView {
    /// Whether `id` is excluded by name or by a prefix.
    fn excludes(&self, id: &ToolId) -> bool {
        self.excluded_tool_ids.contains(id)
            || self
                .excluded_tool_prefixes
                .iter()
                .any(|prefix| id.as_str().starts_with(prefix))
    }
}

/// The frozen visible tool set for one turn.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct VisibleTools {
    /// The tools shown to the model, in `(source rank, ToolId)` order.
    pub specs: Vec<ToolSpec>,
    /// Tools left out of `specs` that `tool.search` may still surface.
    pub deferred_available: usize,
    /// Tools trimmed by the token budget, in removal order.
    pub dropped: Vec<ToolId>,
    /// The rule-19 token estimate of the serialized tool array.
    pub estimated_tokens: usize,
    /// Whether the trimmed set still exceeds the token ceiling.
    pub over_budget: bool,
}

/// The deterministic tool registry.
pub struct ToolRegistry {
    host: Arc<RegistrationHost>,
}

impl ToolRegistry {
    /// Builds a registry over the given host.
    #[must_use]
    pub fn new(host: Arc<RegistrationHost>) -> Self {
        Self { host }
    }

    /// Validates a provider's specs, seals them, and registers the wrapper.
    ///
    /// The real provider's `list` is called exactly once. Every listed spec is
    /// validated before anything is inserted, so a later invalid spec leaves
    /// zero tools from this registration behind. Conflicts come from the host's
    /// all-or-nothing atomic check.
    ///
    /// # Errors
    ///
    /// Returns [`RegistrationError::InvalidSpec`] when the provider lists too
    /// many builtins or any spec fails name or schema validation, and
    /// [`RegistrationError::Conflict`] when a listed id or name is taken.
    pub fn register_provider(
        &self,
        source: &str,
        provider: Arc<dyn ToolProvider>,
    ) -> Result<Registration, RegistrationError> {
        let listed = provider.list(&ToolQuery::registration());

        let builtin_count = listed
            .iter()
            .filter(|spec| spec.source == ToolSource::Builtin)
            .count();
        if builtin_count > MAX_BUILTIN_TOOLS {
            return Err(RegistrationError::InvalidSpec {
                message: format!(
                    "more than {MAX_BUILTIN_TOOLS} builtin tools requires a spec revision"
                ),
            });
        }

        for spec in &listed {
            if spec.id.as_str() == META_SEARCH_ID || spec.id.as_str() == META_DESCRIBE_ID {
                tracing::warn!(
                    tool_id = %spec.id,
                    name = %spec.name,
                    source = ?spec.source,
                    "rejecting tool: reserved meta tool id",
                );
                return Err(RegistrationError::InvalidSpec {
                    message: "reserved meta tool id".to_owned(),
                });
            }
            if let Err(message) = validate_wire_name(&spec.name) {
                tracing::warn!(
                    tool_id = %spec.id,
                    name = %spec.name,
                    source = ?spec.source,
                    pointer = "#",
                    "rejecting tool: {message}",
                );
                return Err(RegistrationError::InvalidSpec { message });
            }
            if let Err(violation) = validate_tool_schema(spec) {
                tracing::warn!(
                    tool_id = %spec.id,
                    name = %spec.name,
                    source = ?spec.source,
                    pointer = %violation.pointer,
                    "rejecting tool: {}",
                    violation.message,
                );
                return Err(RegistrationError::InvalidSpec {
                    message: format!("{}: {}", violation.pointer, violation.message),
                });
            }
        }

        self.host.register_tool_provider(
            source,
            Arc::new(FrozenProvider {
                inner: provider,
                listed,
            }),
        )
    }

    /// Selects the visible tool set for `view`.
    ///
    /// Fetches a fresh registration snapshot and defers to [`select_visible`].
    /// [`Self::open_turn`] calls [`select_visible`] directly on the snapshot it
    /// already fetched, so it queries the host exactly once.
    #[must_use]
    pub fn visible(&self, view: &ToolView) -> VisibleTools {
        select_visible(&self.host.tools(&ToolQuery::registration()), view)
    }

    /// Opens a frozen turn over `view` (spec 44 §3.4).
    ///
    /// The host snapshot is fetched exactly once here: `visible`, `name_index`,
    /// `specs_by_id`, and `pool` all derive from that one vector. A concurrent
    /// register or dispose therefore cannot split the turn's view of the
    /// catalog; a second query would release and re-acquire the host lock and
    /// could observe a different table.
    #[must_use]
    pub fn open_turn(&self, view: ToolView) -> TurnToolSet {
        let all = self.host.tools(&ToolQuery::registration());
        let visible = select_visible(&all, &view);
        let name_index: BTreeMap<String, ToolId> = all
            .iter()
            // A role-hidden or allow-listed-out name is not part of this
            // turn's snapshot at all, so it must not resolve. A
            // capability-denied name stays resolvable: feature 45 answers it
            // `Forbidden` instead of hiding the tool (`tool_acceptance` AC-9).
            .filter(|spec| role_and_allowlist_allows(spec, &view))
            .map(|spec| (spec.name.clone(), spec.id.clone()))
            .collect();
        let specs_by_id: BTreeMap<ToolId, ToolSpec> = all
            .iter()
            .map(|spec| (spec.id.clone(), spec.clone()))
            .collect();
        let pool: Vec<ToolSpec> = all
            .iter()
            .filter(|spec| view_allows(spec, &view))
            .cloned()
            .collect();
        TurnToolSet {
            visible,
            name_index,
            specs_by_id,
            pool,
            activated: Mutex::new(BTreeSet::new()),
            host: Arc::clone(&self.host),
        }
    }
}

/// Selects the visible tool set from an already-fetched snapshot.
///
/// This is the pure selection logic shared by [`ToolRegistry::visible`] and
/// [`ToolRegistry::open_turn`]; it takes the snapshot by reference so the
/// caller controls how many times the host is queried.
fn select_visible(all: &[ToolSpec], view: &ToolView) -> VisibleTools {
    let candidates: Vec<ToolSpec> = all
        .iter()
        .filter(|spec| view_allows(spec, view))
        .cloned()
        .collect();

    let meta: Vec<ToolSpec> = cached_meta_tool_specs()
        .iter()
        .filter(|spec| !view.excludes(&spec.id))
        .cloned()
        .collect();
    let limit = if view.max_count == 0 {
        DEFAULT_VISIBLE_TOOLS
    } else {
        view.max_count.clamp(2, HARD_VISIBLE_TOOLS)
    };

    let mut selected: Vec<ToolSpec> = Vec::new();

    // Builtins are always selected first and never truncated by count.
    let builtins: Vec<ToolSpec> = candidates
        .iter()
        .filter(|spec| spec.source == ToolSource::Builtin)
        .cloned()
        .collect();
    if builtins.len() > limit {
        tracing::warn!(
            builtins = builtins.len(),
            limit,
            "builtin tool count exceeds the visible limit",
        );
    }
    selected.extend(builtins);

    // Meta tools enter only when an external candidate exists and there is
    // room. When the builtins leave too few slots in the default view, the
    // default extends past `max_count` so builtins and discovery stay
    // available; an explicit `max_count` keeps its own ceiling. The hard
    // ceiling still bounds the result.
    let has_external = candidates
        .iter()
        .any(|spec| spec.source != ToolSource::Builtin);
    if has_external {
        if limit.saturating_sub(selected.len()) >= 2 {
            selected.extend(meta.iter().cloned());
        } else if view.max_count == 0
            && selected.len().saturating_add(meta.len()) <= HARD_VISIBLE_TOOLS
        {
            tracing::debug!(
                builtins = selected.len(),
                limit,
                "extending the visible set for the meta tools"
            );
            selected.extend(meta.iter().cloned());
        } else {
            tracing::warn!("omitting meta tools: fewer than two visible slots remain");
        }
    }

    // Fill remaining slots from non-builtins by (rank, ToolId).
    let mut externals: Vec<ToolSpec> = candidates
        .iter()
        .filter(|spec| spec.source != ToolSource::Builtin)
        .cloned()
        .collect();
    externals.sort_by(spec_cmp);
    selected.extend(
        externals
            .into_iter()
            .take(limit.saturating_sub(selected.len())),
    );

    // Final deterministic order.
    selected.sort_by(spec_cmp);

    // Budget trimming removes the highest (rank, ToolId) external first.
    let mut dropped: Vec<ToolId> = Vec::new();
    if view.max_tool_tokens > 0 {
        while tool_array_tokens(&selected) > view.max_tool_tokens {
            let removable = selected
                .iter()
                .enumerate()
                .filter(|(_, spec)| !is_meta(&spec.id) && spec.source != ToolSource::Builtin)
                .max_by(|(_, left), (_, right)| spec_cmp(left, right))
                .map(|(index, _)| index);
            match removable {
                Some(index) => dropped.push(selected.remove(index).id),
                None => break,
            }
        }
    }

    let estimated_tokens = tool_array_tokens(&selected);
    // Deferred count is external candidates that did not make the visible set.
    // Meta tools are synthesized, never candidates, so they cannot skew this.
    let external_candidates = candidates
        .iter()
        .filter(|spec| spec.source != ToolSource::Builtin)
        .count();
    let external_selected = selected
        .iter()
        .filter(|spec| spec.source != ToolSource::Builtin && !is_meta(&spec.id))
        .count();

    VisibleTools {
        specs: selected,
        deferred_available: external_candidates - external_selected,
        dropped,
        estimated_tokens,
        over_budget: view.max_tool_tokens > 0 && estimated_tokens > view.max_tool_tokens,
    }
}

/// Whether every capability a spec requires is present in the view.
fn capability_allows(spec: &ToolSpec, view: &ToolView) -> bool {
    spec.capabilities
        .iter()
        .all(|capability| view.capabilities.contains(capability))
}

/// Whether the capability filter and the role filter both admit `spec`.
fn candidate_allowed(spec: &ToolSpec, view: &ToolView) -> bool {
    capability_allows(spec, view) && role_allows(spec, view)
}

/// Whether `spec` belongs to the view's prompt role.
fn role_allows(spec: &ToolSpec, view: &ToolView) -> bool {
    match spec.id.as_str() {
        TASK_DELEGATE_ID => view.role == PromptRole::Parent,
        MEMORY_WRITE_ID => view.role == PromptRole::Parent,
        TASK_COMPLETE_ID => view.role == PromptRole::Subagent,
        _ => true,
    }
}

/// Whether `spec` is visible, discoverable, and resolvable in `view`.
///
/// This is the single view predicate: capability, role, allow-list, and the
/// group exclusion. The allow-list never removes `task.complete`, so a child
/// can always return a result.
fn view_allows(spec: &ToolSpec, view: &ToolView) -> bool {
    if view.excludes(&spec.id) {
        return false;
    }
    if !candidate_allowed(spec, view) {
        return false;
    }
    allowlist_allows(spec, view)
}

/// Whether the role and allow-list admit `spec`, ignoring capabilities.
///
/// Resolution uses this narrower predicate: a capability-denied tool must still
/// resolve so feature 45 can answer `Forbidden`. An excluded tool never
/// resolves, so `tool.search` cannot surface it either.
fn role_and_allowlist_allows(spec: &ToolSpec, view: &ToolView) -> bool {
    !view.excludes(&spec.id) && role_allows(spec, view) && allowlist_allows(spec, view)
}

/// Whether the allow-list admits `spec`, always retaining `task.complete`.
fn allowlist_allows(spec: &ToolSpec, view: &ToolView) -> bool {
    match &view.allowed_tool_ids {
        None => true,
        Some(allowed) => allowed.contains(&spec.id) || spec.id.as_str() == TASK_COMPLETE_ID,
    }
}

/// Seals the provider's listed specs so `list` never re-runs.
struct FrozenProvider {
    inner: Arc<dyn ToolProvider>,
    listed: Vec<ToolSpec>,
}

impl ToolProvider for FrozenProvider {
    fn list(&self, _query: &ToolQuery) -> Vec<ToolSpec> {
        self.listed.clone()
    }

    fn invoke(
        &self,
        call: ToolCall,
        ctx: &CallCtx<'_>,
    ) -> SeamFuture<'_, Result<ToolResult, ToolError>> {
        self.inner.invoke(call, ctx)
    }
}

/// Orders specs by `(rank, ToolId)`: meta `0`, Builtin `1`, Wasm `2`, Mcp `3`,
/// Codemode `4`, ties broken by the lexicographic [`ToolId`].
fn spec_cmp(left: &ToolSpec, right: &ToolSpec) -> Ordering {
    rank(left)
        .cmp(&rank(right))
        .then_with(|| left.id.cmp(&right.id))
}

fn rank(spec: &ToolSpec) -> u8 {
    if is_meta(&spec.id) {
        0
    } else {
        source_rank(&spec.source)
    }
}

fn source_rank(source: &ToolSource) -> u8 {
    match source {
        ToolSource::Builtin => 1,
        ToolSource::Wasm { .. } => 2,
        ToolSource::Mcp { .. } => 3,
        ToolSource::Codemode => 4,
    }
}

fn is_meta(id: &ToolId) -> bool {
    id.as_str() == META_SEARCH_ID || id.as_str() == META_DESCRIBE_ID
}
