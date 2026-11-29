//! `skills.list`: the merged skill names the daemon can serve (spec 126).
//!
//! The handler is read-only. It reads the process-wide [`SkillCache`] the turn
//! runtime owns and unions three sources: the global root, the central root of
//! every listed workspace, and the `.agents/skills` directory under every known
//! workspace's primary root. The global partition is read once and each
//! workspace adds only its own roots, so a client sees the same catalog a turn
//! would freeze without paying for a scan per request.

use std::collections::BTreeSet;
use std::sync::Arc;

use rsia_protocol::{SkillName, SkillsList};
use serde_json::Value;

use crate::handlers::{not_implemented, opaque_internal};
use crate::router::{ConnectionContext, DaemonShared, Handler, HandlerFuture, RequestMeta};
use crate::skill_cache::{global_skill_roots, workspace_skill_roots};

/// `skills.list`: the names of the catalog's skills, sorted.
///
/// The three sources are the global root, the central root of each listed
/// workspace, and the `.agents/skills` directory under each known workspace's
/// primary root; an unlisted or ephemeral workspace contributes only the last
/// one. Every name passes the same per-root caps a turn applies, and the
/// default merge body budget applies within each read group: the global root
/// alone, and each workspace's central plus project roots together. A turn
/// budgets all three together, so at the margin a name here can differ from
/// the exact catalog a turn would freeze; the union is computed without
/// scanning a root twice.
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
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            // The method takes no parameters; the router already canonicalized
            // and validated the body.
            let Some(turn) = self.shared.turn.as_ref() else {
                return Err(not_implemented());
            };
            let cache = turn.context.skills();
            // Read the global partition once, then each workspace's own roots:
            // merging the global root per workspace would re-stat and re-merge
            // the same entries W times for no change in the union.
            let mut catalog: BTreeSet<String> = cache
                .names(&global_skill_roots(&self.shared.paths))
                .into_iter()
                .collect();
            for workspace in cache.known_workspaces() {
                catalog.extend(cache.names(&workspace_skill_roots(
                    &self.shared.paths,
                    workspace.listed.then(|| workspace.id.clone()),
                    Some(&workspace.primary_root),
                )));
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
