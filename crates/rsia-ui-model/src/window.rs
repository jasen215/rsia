//! The client-side retention window over one transcript page.
//!
//! The window keeps the newest [`DEFAULT_CAP`] nodes. Loading older pages
//! raises the cap to [`EXPANDED_CAP`] once; beyond that the oldest nodes are
//! evicted and [`UiWindow::truncated_before_seq`] reports the new boundary.

use crate::{UiPage, sort_nodes};

/// Nodes retained before the user asks for older history.
pub const DEFAULT_CAP: usize = 2000;

/// Nodes retained after the user asks for older history. Never exceeded.
pub const EXPANDED_CAP: usize = 5000;

/// A page plus the local retention policy.
#[derive(Debug, Clone)]
pub struct UiWindow {
    pub page: UiPage,
    pub cap: usize,
    evicted: bool,
}

impl UiWindow {
    /// Wraps a page with the default retention cap.
    pub fn new(page: UiPage) -> Self {
        Self {
            page,
            cap: DEFAULT_CAP,
            evicted: false,
        }
    }

    /// Merges an older page in front of the retained nodes.
    ///
    /// Nodes are deduped by id with the higher revision winning, then sorted by
    /// `(seq, id)`. Nodes beyond the cap are evicted from the oldest end. The
    /// older page's pagination flags replace the current ones so the caller can
    /// keep walking backwards.
    pub fn merge_older(&mut self, older: UiPage) {
        if merge_older(&mut self.page, older, self.cap).is_some() {
            self.evicted = true;
        }
    }

    /// Raises the retention cap to [`EXPANDED_CAP`]. Idempotent.
    pub fn expand_for_older(&mut self) {
        self.cap = EXPANDED_CAP;
    }

    /// The `seq` of the oldest retained node after eviction, else `None`.
    pub fn truncated_before_seq(&self) -> Option<u64> {
        if !self.evicted {
            return None;
        }
        self.page.nodes.first().map(|node| node.seq)
    }
}

/// Merge an older page, then evict whole `seq` groups from the oldest end.
///
/// Nodes are deduped by id with the higher revision winning and sorted by
/// `(seq, id)`. Eviction never splits a `seq` group and never removes the
/// newest group, so `next_before_seq` always names a complete retained
/// boundary (spec 60.8 §3.8 rule 4).
///
/// Returns the first retained node's `seq` when anything was evicted.
pub fn merge_older(page: &mut UiPage, older: UiPage, cap: usize) -> Option<u64> {
    let UiPage {
        nodes,
        last_seq,
        has_more,
        next_before_seq,
        ..
    } = older;
    for node in nodes {
        crate::reducer::upsert_node(&mut page.nodes, node);
    }
    sort_nodes(&mut page.nodes);

    let mut evicted = false;
    while page.nodes.len() > cap {
        let boundary = page.nodes[0].seq;
        if page.nodes.iter().all(|node| node.seq == boundary) {
            break;
        }
        page.nodes.retain(|node| node.seq != boundary);
        evicted = true;
    }
    page.last_seq = page.last_seq.max(last_seq);
    if evicted {
        // The older page's boundary pointed into the range just dropped, so
        // resume from the first retained node instead.
        page.has_more = true;
        page.next_before_seq = page.nodes.first().map(|node| node.seq);
        page.next_before_seq
    } else {
        page.has_more = has_more;
        page.next_before_seq = next_before_seq;
        None
    }
}
