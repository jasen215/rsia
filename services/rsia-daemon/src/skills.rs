//! `skills.list`: the skill names the daemon can serve (specs 126 and 251).
//!
//! The handler is read-only and reads the process-wide [`SkillCache`] the turn
//! runtime owns. A bound connection receives the effective catalog its own next
//! turn will freeze: the global root, its workspace's central root when listed,
//! and that workspace's primary root when trusted. An unbound connection
//! receives the daemon-wide union: the global root plus every known
//! workspace's central and project roots. The union path reads the global
//! partition once and each workspace adds only its own roots, so it does not
//! scan a root twice.

use std::collections::BTreeSet;
use std::sync::Arc;

use rsia_protocol::{SkillName, SkillsList, WorkspaceTrust};
use serde_json::Value;

use crate::handlers::{not_implemented, opaque_internal, wire};
use crate::router::{ConnectionContext, DaemonShared, Handler, HandlerFuture, RequestMeta};
use crate::skill_cache::{global_skill_roots, skill_roots, workspace_skill_roots};

/// `skills.list`: the names of the catalog's skills, sorted.
///
/// A bound connection reads the same roots and cache key a turn start uses, so
/// its answer is the catalog the session's next turn will freeze; only a
/// listing, trust, or root change between the query and the turn can differ.
///
/// An unbound connection reads the daemon-wide union: the global root, the
/// central root of each listed workspace, and the `.agents/skills` directory
/// under each known workspace's primary root. Every name passes the same
/// per-root caps a turn applies, and the default merge body budget applies
/// within each read group: the global root alone, and each workspace's central
/// plus project roots together. The unbound union can differ at the margin
/// because a turn budgets all three together; it is computed without scanning
/// a root twice.
pub struct SkillsListHandler {
    shared: Arc<DaemonShared>,
}

impl SkillsListHandler {
    /// A handler reading the process-wide cache the turn runtime owns.
    pub fn new(shared: Arc<DaemonShared>) -> Self {
        Self { shared }
    }
}

impl Handler for SkillsListHandler {
    fn handle<'a>(
        &'a self,
        _params: Value,
        _meta: &'a RequestMeta,
        conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            // The method takes no parameters; the router already canonicalized
            // and validated the body.
            let Some(turn) = self.shared.turn.as_ref() else {
                return Err(not_implemented());
            };
            let cache = turn.context.skills();
            let mut catalog: BTreeSet<String> = BTreeSet::new();
            match conn.active_session() {
                Some(session) => {
                    // A bound connection sees the catalog its own next turn
                    // will freeze: the global root, its registered workspace's
                    // central root, and a trusted workspace's project root.
                    let binding = turn.registry.session_binding(session).map_err(wire)?;
                    let trust =
                        crate::workspace_trust::read(turn.registry.as_ref(), &binding.workspace_id);
                    let listed = turn
                        .context
                        .listed_workspace(&binding.workspace_id)
                        .map_err(|error| error.to_error_object())?;
                    let generation = turn
                        .registry
                        .resolve_workspace_generation(
                            binding.workspace_id.clone(),
                            binding.workspace_generation,
                        )
                        .map_err(wire)?;
                    let project_root = if trust == WorkspaceTrust::Trusted {
                        generation.primary_root()
                    } else {
                        None
                    };
                    catalog.extend(cache.names(&skill_roots(
                        &self.shared.paths,
                        listed.then(|| binding.workspace_id.clone()),
                        project_root,
                    )));
                }
                None => {
                    // Unbound connections (the CLI) keep the daemon-wide
                    // union. Read the global partition once, then each
                    // workspace's own roots: merging the global root per
                    // workspace would re-stat and re-merge the same entries W
                    // times for no change in the union.
                    catalog.extend(cache.names(&global_skill_roots(&self.shared.paths)));
                    for workspace in cache.known_workspaces() {
                        catalog.extend(cache.names(&workspace_skill_roots(
                            &self.shared.paths,
                            workspace.listed.then(|| workspace.id.clone()),
                            Some(&workspace.primary_root),
                        )));
                    }
                }
            }
            let names = catalog
                .into_iter()
                .filter_map(|raw| match SkillName::parse(&raw) {
                    Ok(name) => Some(name),
                    Err(_) => {
                        self.shared
                            .log
                            .error(&format!("skills.list dropped an invalid name: {raw:?}"));
                        None
                    }
                })
                .collect();
            serde_json::to_value(SkillsList { names }).map_err(|_| opaque_internal())
        })
    }
}
