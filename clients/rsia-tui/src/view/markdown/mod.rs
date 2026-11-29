//! Markdown rendering for assistant text (spec 60.12).
//!
//! The text is cleaned, parsed once with `pulldown-cmark`, then walked into
//! styled `RenderedRow`s. Copy targets are collected block by block.

mod block;
mod copy;
mod inline;
mod table;
#[cfg(test)]
mod tests;

use pulldown_cmark::{Event, Options, Parser};
use ratatui::text::Line;

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use crate::view::surface::{self, RowBreak, wrap_line_with_breaks};

use block::render_blocks;

pub(crate) use copy::{CopyTarget, CopyTargetKind};

/// One rendered row and whether it continues the previous logical line.
#[derive(Clone)]
pub(crate) struct RenderedRow {
    pub line: Line<'static>,
    pub soft_wrap: bool,
    pub row_break: RowBreak,
    pub text: String,
}

impl RenderedRow {
    pub(crate) fn new(line: Line<'static>, row_break: RowBreak) -> Self {
        Self::with_text(line, row_break, String::new())
    }

    pub(crate) fn with_text(line: Line<'static>, row_break: RowBreak, text: String) -> Self {
        Self {
            line,
            // A row is a continuation exactly when the wrap broke it softly.
            soft_wrap: row_break != RowBreak::Hard,
            row_break,
            text,
        }
    }
}

/// A rendered assistant text block.
pub(crate) struct MarkdownRender {
    pub rows: Vec<RenderedRow>,
    #[allow(dead_code)] // read by 60.13 and the markdown tests
    pub targets: Vec<CopyTarget>,
}

/// Renders cleaned Markdown `text` at `width` display columns.
#[must_use]
pub(crate) fn render_markdown(text: &str, width: usize) -> MarkdownRender {
    let cleaned = surface::clean_text(text);
    if width == 0 || cleaned.trim().is_empty() {
        return MarkdownRender {
            rows: Vec::new(),
            targets: Vec::new(),
        };
    }
    if width < 8 {
        let mut rows = Vec::new();
        for line in cleaned.split('\n') {
            for (chunk, row_break) in wrap_line_with_breaks(line, width) {
                rows.push(RenderedRow::new(Line::from(chunk), row_break));
            }
        }
        return MarkdownRender {
            rows,
            targets: Vec::new(),
        };
    }

    let events: Vec<Event<'static>> = Parser::new_ext(&cleaned, options())
        .map(Event::into_static)
        .collect();
    let mut index = 0;
    let mut targets = Vec::new();
    let mut rows = render_blocks(&events, &mut index, width, &mut targets);
    while rows.last().is_some_and(|row| row.line.width() == 0) {
        rows.pop();
    }
    MarkdownRender { rows, targets }
}

fn options() -> Options {
    Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH | Options::ENABLE_TASKLISTS
}

/// The identity of one cached block parse.
pub(crate) struct MarkdownCacheKey<'a> {
    pub node_id: &'a str,
    pub revision: u32,
    pub block_index: usize,
    pub width: usize,
    pub theme_revision: u64,
}

#[derive(PartialEq, Eq)]
struct CacheKey {
    node_id: String,
    revision: u32,
    block_index: usize,
    width: usize,
    theme_revision: u64,
}

struct Entry {
    key: CacheKey,
    rows: usize,
    value: Rc<MarkdownRender>,
}

struct Cache {
    entries: VecDeque<Entry>,
    rows: usize,
}

thread_local! {
    static CACHE: RefCell<Cache> = const {
        RefCell::new(Cache {
            entries: VecDeque::new(),
            rows: 0,
        })
    };
}

/// Renders a completed block, returning the cached parse when the key matches.
pub(crate) fn render_markdown_cached(text: &str, key: MarkdownCacheKey<'_>) -> Rc<MarkdownRender> {
    let owned = CacheKey {
        node_id: key.node_id.to_string(),
        revision: key.revision,
        block_index: key.block_index,
        width: key.width,
        theme_revision: key.theme_revision,
    };
    CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if let Some(position) = cache.entries.iter().position(|entry| entry.key == owned)
            && let Some(entry) = cache.entries.remove(position)
        {
            let value = entry.value.clone();
            cache.entries.push_back(entry);
            return value;
        }
        let render = Rc::new(render_markdown(text, key.width));
        let rows = render.rows.len();
        cache.rows += rows;
        cache.entries.push_back(Entry {
            key: owned,
            rows,
            value: render.clone(),
        });
        while cache.entries.len() > 256 || (cache.rows > 20_000 && cache.entries.len() > 1) {
            let Some(old) = cache.entries.pop_front() else {
                break;
            };
            cache.rows = cache.rows.saturating_sub(old.rows);
        }
        render
    })
}

#[cfg(test)]
pub(crate) fn cache_len() -> usize {
    CACHE.with(|cache| cache.borrow().entries.len())
}
