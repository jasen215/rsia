//! Pure renders for the p62 todo strip and the unified todos panel.

use ratatui::style::{Color, Modifier};
use rsia_tui::view::todo::{panel_row_count, panel_rows, panel_title, render_strip};
use rsia_ui_model::{TodoItemView, TodoStatus, TodoView};
use unicode_width::UnicodeWidthStr;

fn todo(version: u64, items: &[(&str, TodoStatus)]) -> TodoView {
    TodoView {
        version,
        items: items
            .iter()
            .map(|(content, status)| TodoItemView {
                content: (*content).to_string(),
                status: *status,
            })
            .collect(),
        fingerprint: "fixture".to_string(),
    }
}

#[test]
fn the_panel_title_names_version_and_counts() {
    assert_eq!(panel_title(None), "todos");
    assert_eq!(panel_title(Some(&todo(1, &[]))), "todos · v1 · 0/0");
    assert_eq!(
        panel_title(Some(&todo(
            3,
            &[("a", TodoStatus::Completed), ("b", TodoStatus::Pending)]
        ))),
        "todos · v3 · 1/2"
    );
    assert_eq!(
        panel_title(Some(&todo(12, &[("a", TodoStatus::Cancelled)]))),
        "todos · v12 · all cancelled"
    );
}

#[test]
fn every_item_is_a_row_and_nothing_is_folded() {
    let list = twelve_items(10);
    assert_eq!(panel_row_count(Some(&list)), 12);
    let lines = panel_rows(Some(&list), 80);
    assert_eq!(lines.len(), 12);
    assert!(lines.iter().any(|line| line.to_string() == "▶ item 10"));
    assert!(!lines.iter().any(|line| line.to_string().contains("more")));
}

#[test]
fn an_empty_list_is_one_no_todos_row() {
    assert_eq!(panel_row_count(None), 1);
    assert_eq!(panel_rows(None, 80)[0].to_string(), "No todos");
    assert_eq!(panel_row_count(Some(&todo(1, &[]))), 1);
    assert_eq!(
        panel_rows(Some(&todo(1, &[])), 80)[0].to_string(),
        "No todos"
    );
}

#[test]
fn the_strip_names_counts_and_the_first_in_progress() {
    let list = todo(
        2,
        &[
            ("done", TodoStatus::Completed),
            ("first", TodoStatus::InProgress),
            ("second", TodoStatus::InProgress),
            ("later", TodoStatus::Pending),
        ],
    );
    assert_eq!(
        render_strip(Some(&list), 80).unwrap().to_string(),
        "[todo] 1/4 · first"
    );
}

#[test]
fn the_strip_is_absent_when_nothing_is_unfinished() {
    assert!(render_strip(None, 80).is_none());
    assert!(render_strip(Some(&todo(1, &[])), 80).is_none());
    assert!(render_strip(Some(&todo(1, &[("gone", TodoStatus::Cancelled)])), 80).is_none());
    assert!(
        render_strip(
            Some(&todo(
                1,
                &[
                    ("done", TodoStatus::Completed),
                    ("also done", TodoStatus::Completed),
                ]
            )),
            80
        )
        .is_none(),
        "an all-completed list must not reserve a strip row"
    );
}

#[test]
fn the_strip_follows_the_width_bands() {
    let list = todo(
        1,
        &[
            ("done", TodoStatus::Completed),
            ("first", TodoStatus::InProgress),
            ("other", TodoStatus::Pending),
        ],
    );
    assert_eq!(
        render_strip(Some(&list), 120).unwrap().to_string(),
        "[todo] 1/3 · first"
    );
    assert_eq!(
        render_strip(Some(&list), 80).unwrap().to_string(),
        "[todo] 1/3 · first"
    );
    assert_eq!(
        render_strip(Some(&list), 40).unwrap().to_string(),
        "[todo] 1/3 · first"
    );
    assert_eq!(
        render_strip(Some(&list), 39).unwrap().to_string(),
        "[todo] 1/3"
    );
    assert_eq!(
        render_strip(Some(&list), 12).unwrap().to_string(),
        "[todo] 1/3"
    );
    assert!(render_strip(Some(&list), 11).is_none());
    assert!(render_strip(Some(&list), 0).is_none());
}

#[test]
fn only_the_current_item_is_truncated_at_width_40() {
    let list = todo(
        1,
        &[(
            "Write the whole plan very carefully and completely",
            TodoStatus::InProgress,
        )],
    );
    let line = render_strip(Some(&list), 40).unwrap().to_string();
    assert!(line.starts_with("[todo] 0/1 · "), "line: {line}");
    assert_eq!(line.width(), 40, "line: {line}");
    assert!(line.ends_with('…'), "line: {line}");
    assert_eq!(
        render_strip(Some(&list), 39).unwrap().to_string(),
        "[todo] 0/1"
    );
}

#[test]
fn control_characters_and_ansi_are_stripped_from_the_current_item() {
    let list = todo(
        1,
        &[(
            "run\u{1b}[31m tests\nnow\tplease\u{7}\u{1b}]8;;http://example\u{7}link\u{1b}]8;;\u{7}",
            TodoStatus::InProgress,
        )],
    );
    assert_eq!(
        render_strip(Some(&list), 120).unwrap().to_string(),
        "[todo] 0/1 · run tests now please link"
    );
}

#[test]
fn an_empty_current_item_omits_the_separator() {
    let list = todo(1, &[("", TodoStatus::InProgress)]);
    assert_eq!(
        render_strip(Some(&list), 80).unwrap().to_string(),
        "[todo] 0/1"
    );
}

#[test]
fn truncation_never_splits_a_grapheme_or_a_wide_character() {
    // Fullwidth Latin letters are two columns wide, so this pins wide-char
    // truncation without relying on CJK text.
    assert_eq!(rsia_tui::truncate_display("ＡＢ", 3), "Ａ…");
    assert_eq!(rsia_tui::truncate_display("e\u{0301}", 1), "e\u{0301}");
    assert_eq!(rsia_tui::truncate_display("👍", 1), "…");
    assert_eq!(rsia_tui::truncate_display("👨‍👩‍👧", 2), "👨‍👩‍👧");
    assert_eq!(rsia_tui::truncate_display("🇨🇳", 1), "…");
    assert_eq!(rsia_tui::truncate_display("🇨🇳", 2), "🇨🇳");
    assert_eq!(rsia_tui::truncate_display("❤️", 1), "…");
    assert_eq!(rsia_tui::truncate_display("❤️", 2), "❤️");
    assert_eq!(rsia_tui::truncate_display("👍🏽", 1), "…");
    assert_eq!(rsia_tui::truncate_display("👍🏽", 2), "👍🏽");
    assert_eq!(rsia_tui::truncate_display("🏳️‍🌈", 1), "…");
    assert_eq!(rsia_tui::truncate_display("🇨🇳x", 2), "…");
    assert_eq!(rsia_tui::truncate_display("❤️x", 2), "…");
    assert_eq!(rsia_tui::truncate_display("👍🏽x", 2), "…");
}

fn twelve_items(in_progress_index: usize) -> TodoView {
    let items = (0..12)
        .map(|index| {
            let status = if index == in_progress_index {
                TodoStatus::InProgress
            } else {
                TodoStatus::Pending
            };
            (format!("item {index}"), status)
        })
        .collect::<Vec<_>>();
    let refs = items
        .iter()
        .map(|(content, status)| (content.as_str(), *status))
        .collect::<Vec<_>>();
    todo(3, &refs)
}

#[test]
fn every_status_has_its_glyph_and_style() {
    let list = todo(
        1,
        &[
            ("p", TodoStatus::Pending),
            ("i", TodoStatus::InProgress),
            ("c", TodoStatus::Completed),
            ("x", TodoStatus::Cancelled),
        ],
    );
    let lines = panel_rows(Some(&list), 80);
    assert_eq!(
        lines.iter().map(ToString::to_string).collect::<Vec<_>>(),
        ["□ p", "▶ i", "✓ c", "⊘ x"]
    );

    // glyph span: pending dim, in-progress cyan, completed green, cancelled yellow.
    assert_eq!(lines[0].spans[0].style.fg, None);
    assert!(lines[0].spans[0].style.add_modifier.contains(Modifier::DIM));
    assert_eq!(lines[1].spans[0].style.fg, Some(Color::Cyan));
    assert_eq!(lines[2].spans[0].style.fg, Some(Color::Green));
    assert_eq!(lines[3].spans[0].style.fg, Some(Color::Yellow));

    // text span: pending/in-progress normal, completed dim, cancelled dim+crossed out.
    assert!(lines[0].spans[1].style.add_modifier.is_empty());
    assert!(lines[1].spans[1].style.add_modifier.is_empty());
    assert!(lines[2].spans[1].style.add_modifier.contains(Modifier::DIM));
    assert!(
        lines[3].spans[1]
            .style
            .add_modifier
            .contains(Modifier::DIM | Modifier::CROSSED_OUT)
    );
}

#[test]
fn items_keep_list_order_and_duplicate_content_stays_separate() {
    let list = todo(
        1,
        &[
            ("first", TodoStatus::Pending),
            ("working", TodoStatus::InProgress),
            ("same", TodoStatus::Pending),
            ("same", TodoStatus::Completed),
        ],
    );
    let lines = panel_rows(Some(&list), 80);
    assert_eq!(lines[0].to_string(), "□ first");
    assert_eq!(lines[1].to_string(), "▶ working");
    assert_eq!(lines[2].to_string(), "□ same");
    assert_eq!(lines[3].to_string(), "✓ same");
}

#[test]
fn each_item_is_one_cleaned_truncated_line() {
    let long = "a\nb\tc\u{7}d\u{1b}[1m e and much more after the boundary";
    let list = todo(1, &[(long, TodoStatus::Pending)]);
    for width in [1_u16, 3, 4, 11, 40] {
        let lines = panel_rows(Some(&list), width);
        for line in &lines {
            let line = line.to_string();
            assert!(!line.contains('\n') && !line.contains('\t'));
            assert!(
                line.width() <= usize::from(width),
                "width {width}: {line:?}"
            );
        }
    }
    let at_11 = panel_rows(Some(&list), 11);
    assert_eq!(at_11[0].to_string(), "□ a b   c …");
}

#[test]
fn a_glyph_reserves_two_columns_before_the_text_budget() {
    let list = todo(1, &[("ab", TodoStatus::Pending)]);
    assert_eq!(panel_rows(Some(&list), 4)[0].to_string(), "□ ab");
    assert_eq!(panel_rows(Some(&list), 3)[0].to_string(), "□ …");
    // At width 1 even the two-column prefix does not fit, so it degrades to
    // the bare ellipsis, the same rule `truncate_display` applies elsewhere.
    assert_eq!(panel_rows(Some(&list), 1)[0].to_string(), "…");
    assert_eq!(panel_rows(Some(&list), 0)[0].to_string(), "");
    for width in [0_u16, 1, 2, 3, 4] {
        let line = panel_rows(Some(&list), width)[0].to_string();
        assert!(
            line.width() <= usize::from(width),
            "width {width}: {line:?}"
        );
    }
}
