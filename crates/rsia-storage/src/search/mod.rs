//! Session search over the SQLite index (p79).
//!
//! Search reads the index projection, and scans a session's log only to
//! classify its hits against the surface projection. A missing index is
//! repaired in the background. Every cross-agent request is refused, and an
//! archived session stays readable by id.

mod browse;
mod classify;
mod discovery;
mod health;
mod query;
mod read;
mod scroll;

use std::sync::Arc;

use rsia_protocol::{DomainError, SearchMode, SearchPage, SearchRequest};

use crate::JsonlEventStore;
use crate::index::SqliteIndex;

/// The search surface over one index and the log store it projects.
pub struct SqliteSessionSearch {
    pub(crate) index: Arc<SqliteIndex>,
    pub(crate) store: Arc<JsonlEventStore>,
}

impl SqliteSessionSearch {
    /// Build a search surface over `index`, repairing it from `store`.
    pub fn new(index: Arc<SqliteIndex>, store: Arc<JsonlEventStore>) -> Self {
        Self { index, store }
    }

    /// Run one search request.
    ///
    /// Field validation runs first, then the index health check: a missing
    /// index starts one background rebuild and returns `IndexRebuilding`.
    pub fn search(&self, request: &SearchRequest) -> Result<SearchPage, DomainError> {
        request.validate()?;
        health::ensure_indexed(self, request)?;
        match &request.mode {
            SearchMode::Read {
                session_id,
                head_tail,
            } => read::run(self, request, *session_id, *head_tail),
            SearchMode::Discovery {
                query,
                include_archived,
            } => discovery::run(self, request, query, *include_archived),
            SearchMode::Scroll {
                session_id,
                around,
                window,
            } => scroll::run(self, request, *session_id, *around, *window),
            SearchMode::Browse { include_archived } => {
                browse::run(self, request, *include_archived)
            }
        }
    }
}
