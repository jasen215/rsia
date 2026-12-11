//! The one-row top bar: product name, session title, and loaded counts
//! (specs 203 and 251).

use unicode_width::UnicodeWidthStr;

use crate::TuiView;
use crate::view::SEPARATOR;
use crate::view::surface::{clean_single_line, truncate_display};

/// The product name at the start of the top bar.
///
/// The drawing code splits the row on this prefix so the product name keeps
/// the default style while the title and the counts are dimmed (spec 229).
pub(crate) const BRAND: &str = "RSIA";

/// The left half of the top bar, fitted into `reserve` display columns.
///
/// `reserve` excludes the last column, which always carries the connection
/// glyph. A segment is kept whole or dropped whole; the title yields first.
/// `mcp_loaded` and `skills_loaded` are the loaded counts; `None` hides the
/// segment. The result always starts with [`BRAND`]: below the brand's own
/// width it is a truncated brand with no title or counts. The draw path never
/// reaches that case, because every drawn top bar reserves at least 19 columns.
#[must_use]
pub fn fitted(
    title: &str,
    mcp_loaded: Option<usize>,
    skills_loaded: Option<usize>,
    reserve: usize,
) -> String {
    let mut segments = Vec::with_capacity(2);
    if let Some(count) = mcp_loaded {
        segments.push(format!("[MCP] {count}"));
    }
    if let Some(count) = skills_loaded {
        segments.push(format!("[Skill] {count}"));
    }

    for keep in (0..=segments.len()).rev() {
        let suffix = if keep == 0 {
            String::new()
        } else {
            format!("{SEPARATOR}{}", segments[..keep].join(SEPARATOR))
        };
        if title.is_empty() {
            let text = format!("{BRAND}{suffix}");
            if text.width() <= reserve {
                return text;
            }
        } else {
            let fixed_width = BRAND.width() + SEPARATOR.width() + suffix.width();
            if reserve > fixed_width {
                let budget = u16::try_from(reserve - fixed_width).unwrap_or(u16::MAX);
                return format!(
                    "{BRAND}{SEPARATOR}{}{suffix}",
                    truncate_display(title, budget)
                );
            }
        }
    }
    truncate_display(BRAND, u16::try_from(reserve).unwrap_or(u16::MAX))
}

/// The left half of the top bar for `view`, fitted into `reserve` columns.
#[must_use]
pub fn render(view: &TuiView, reserve: usize) -> String {
    let skills = view.skills_available.then_some(view.skills.len());
    fitted(
        &clean_single_line(&view.page.title),
        view.mcp_loaded,
        skills,
        reserve,
    )
}
