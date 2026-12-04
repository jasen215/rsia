//! The one-row top bar: product name, session title, and deployment counts
//! (spec 203).

use unicode_width::UnicodeWidthStr;

use crate::TuiView;
use crate::view::SEPARATOR;
use crate::view::surface::{clean_single_line, truncate_display};

/// The left half of the top bar, fitted into `reserve` display columns.
///
/// `reserve` excludes the last column, which always carries the connection
/// glyph. A segment is kept whole or dropped whole; the title yields first.
#[must_use]
pub fn fitted(title: &str, mcp: Option<usize>, skills: Option<usize>, reserve: usize) -> String {
    let mut segments = Vec::with_capacity(2);
    if let Some(count) = mcp {
        segments.push(format!("[MCP] {count}"));
    }
    if let Some(count) = skills {
        segments.push(format!("[Skill] {count}"));
    }

    for keep in (0..=segments.len()).rev() {
        let suffix = if keep == 0 {
            String::new()
        } else {
            format!("{SEPARATOR}{}", segments[..keep].join(SEPARATOR))
        };
        if title.is_empty() {
            let text = format!("RSIA{suffix}");
            if text.width() <= reserve {
                return text;
            }
        } else {
            let fixed_width = "RSIA".width() + SEPARATOR.width() + suffix.width();
            if reserve > fixed_width {
                let budget = u16::try_from(reserve - fixed_width).unwrap_or(u16::MAX);
                return format!("RSIA{SEPARATOR}{}{suffix}", truncate_display(title, budget));
            }
        }
    }
    truncate_display("RSIA", u16::try_from(reserve).unwrap_or(u16::MAX))
}

/// The left half of the top bar for `view`, fitted into `reserve` columns.
#[must_use]
pub fn render(view: &TuiView, reserve: usize) -> String {
    let skills = view.skills_available.then_some(view.skills.len());
    fitted(
        &clean_single_line(&view.page.title),
        view.mcp_configured,
        skills,
        reserve,
    )
}
