//! Telegram HTML rendering and unit splitting tests (spec 110.1 task 6).

use rsia_channel::OutboundPart;
use rsia_channel::PartFormat;
use rsia_channel::telegram::{
    TELEGRAM_MAX_UNITS, telegram_html, telegram_parts, visible_text, visible_units,
};
use serde_json::Value;

fn html_of(part: &OutboundPart) -> String {
    let envelope: Value = serde_json::from_str(&part.text).expect("part text is an envelope");
    envelope["html"]
        .as_str()
        .expect("the envelope carries html")
        .to_string()
}

fn join_plain(parts: &[OutboundPart]) -> String {
    parts
        .iter()
        .map(|part| part.plain_text.as_str())
        .collect::<String>()
}

#[test]
fn ampersand_angle_brackets_are_escaped_once() {
    assert_eq!(telegram_html("a & b < c > d"), "a &amp; b &lt; c &gt; d");
}

#[test]
fn inline_emphasis_code_and_links_use_the_html_subset() {
    assert_eq!(
        telegram_html("**bold** _italic_ `x < y` [site](https://e.x/a?b=1&c=2)"),
        "<b>bold</b> <i>italic</i> <code>x &lt; y</code> <a href=\"https://e.x/a?b=1&amp;c=2\">site</a>"
    );
}

#[test]
fn headings_become_a_bold_line() {
    assert_eq!(telegram_html("## Title\ntext"), "<b>Title</b>\ntext");
}

#[test]
fn a_fenced_block_keeps_its_language() {
    assert_eq!(
        telegram_html("```rust\nfn main() {}\n```"),
        "<pre><code class=\"language-rust\">fn main() {}</code></pre>"
    );
}

#[test]
fn a_table_renders_as_a_monospace_grid() {
    let html = telegram_html("| name | qty |\n|---|---|\n| apple | 1 |\n");
    assert_eq!(html, "<pre>name   qty\n-----  ---\napple  1</pre>");
}

#[test]
fn a_wide_table_is_split_by_rows_and_repeats_the_header() {
    let mut markdown = String::from("| name | qty |\n|---|---|\n");
    for index in 0..200 {
        markdown.push_str(&format!("| row {index} | {} |\n", "z".repeat(40)));
    }

    let parts = telegram_parts(&markdown);
    assert!(parts.len() >= 2, "the table must split");
    let mut combined = String::new();
    for part in &parts {
        assert!(
            visible_units(&html_of(part)) <= TELEGRAM_MAX_UNITS,
            "part exceeds the limit"
        );
        assert!(part.plain_text.contains("name"), "{}", part.plain_text);
        assert!(part.plain_text.contains("qty"), "{}", part.plain_text);
        combined.push_str(&part.plain_text);
        combined.push('\n');
    }
    for index in 0..200 {
        assert!(combined.contains(&format!("row {index} ")), "row {index}");
    }
}

#[test]
fn a_single_wide_row_loses_no_content_and_stays_bounded() {
    let cell = "x".repeat(5000);
    let markdown = format!("| name | qty |\n|---|---|\n| {cell} | 1 |\n");

    let parts = telegram_parts(&markdown);
    assert!(parts.len() >= 2);
    for part in &parts {
        assert!(visible_units(&html_of(part)) <= TELEGRAM_MAX_UNITS);
    }
    assert!(join_plain(&parts).contains(&cell));
}

#[test]
fn a_paragraph_and_a_table_are_never_cut_through_each_other() {
    let paragraph = "a".repeat(3000);
    let mut markdown = format!("{paragraph}\n\n| name | qty |\n|---|---|\n");
    for index in 0..60 {
        markdown.push_str(&format!("| row {index} | {} |\n", "y".repeat(40)));
    }

    let parts = telegram_parts(&markdown);
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0].plain_text, paragraph);
    assert!(html_of(&parts[1]).starts_with("<pre>"));
    assert!(parts[1].plain_text.contains("name"));
}

#[test]
fn an_answer_is_a_card_envelope_and_the_plain_text_is_visible() {
    let part = &telegram_parts("**hi**")[0];
    assert_eq!(part.format, PartFormat::Card);
    assert_eq!(part.text, "{\"v\":1,\"html\":\"<b>hi</b>\"}");
    assert_eq!(part.plain_text, "hi");
}

#[test]
fn an_emoji_counts_as_two_units() {
    let emoji = "😀".repeat(3000);
    let parts = telegram_parts(&emoji);
    assert!(parts.len() >= 2);
    for part in &parts {
        assert!(part.plain_text.encode_utf16().count() <= TELEGRAM_MAX_UNITS);
    }
    assert_eq!(join_plain(&parts), emoji);
}

#[test]
fn a_reply_of_5000_visible_units_splits_and_every_part_fits() {
    let reply = "漢".repeat(5000);
    let parts = telegram_parts(&reply);
    assert!(parts.len() >= 2);
    for part in &parts {
        assert!(part.plain_text.encode_utf16().count() <= TELEGRAM_MAX_UNITS);
    }
    assert_eq!(join_plain(&parts), reply);
}

#[test]
fn a_fence_is_closed_and_reopened_across_a_cut() {
    let mut markdown = String::from("```rust\n");
    for index in 0..3000 {
        markdown.push_str(&format!("let x{index} = {index};\n"));
    }
    markdown.push_str("```\n");

    let parts = telegram_parts(&markdown);
    assert!(parts.len() >= 2);
    for (index, part) in parts.iter().enumerate() {
        assert!(
            html_of(part).ends_with("</code></pre>"),
            "part {index} is not closed"
        );
        if index > 0 {
            assert!(
                html_of(part).starts_with("<pre><code class=\"language-rust\">"),
                "part {index} is not reopened: {}",
                html_of(part)
            );
        }
    }
}

#[test]
fn unmatched_double_markers_stay_literal() {
    assert_eq!(telegram_html("2**3"), "2**3");
    assert_eq!(telegram_html("a__b"), "a__b");
    assert_eq!(telegram_html("**unclosed"), "**unclosed");
}

#[test]
fn part_numbers_are_one_based() {
    let markdown = format!("one\n\n{}", "x".repeat(5000));
    let parts = telegram_parts(&markdown);
    assert!(parts.len() >= 2);
    for (index, part) in parts.iter().enumerate() {
        assert_eq!(part.part_no, u32::try_from(index + 1).expect("fits"));
    }
}

#[test]
fn plain_text_is_the_visible_text_of_the_same_part() {
    let markdown = "**hi** & <x>\n\n| a | b |\n|---|---|\n| 1 | 2 |\n\n```rust\nfn main() {}\n```";
    let parts = telegram_parts(markdown);
    assert!(!parts.is_empty());
    for part in &parts {
        assert_eq!(part.plain_text, visible_text(&html_of(part)));
    }
}

#[test]
fn no_empty_parts() {
    assert!(telegram_parts("").is_empty());
    assert!(telegram_parts("   \n\n ").is_empty());
}

#[test]
fn a_table_cell_cannot_inject_html() {
    let markdown = "| a | b |\n|---|---|\n| </pre><b>pwn</b> | 1 |\n";
    let html = telegram_html(markdown);
    assert!(html.contains("&lt;/pre&gt;"), "{html}");
    assert!(!html.contains("</pre><b>"), "{html}");

    let parts = telegram_parts(markdown);
    assert!(
        parts
            .iter()
            .any(|part| part.plain_text.contains("</pre><b>pwn</b>"))
    );
}

#[test]
fn a_table_cell_with_angle_brackets_is_visible() {
    let parts = telegram_parts("| a | b |\n|---|---|\n| 5 < 6 | 1 |\n");
    assert!(
        parts
            .iter()
            .any(|part| part.plain_text.contains("5 < 6") && part.plain_text.contains('6'))
    );
}

#[test]
fn text_after_a_closing_fence_survives() {
    let markdown = "```\ncode\n```\ntrailing";
    assert!(telegram_html(markdown).contains("trailing"));

    let parts = telegram_parts(markdown);
    assert!(join_plain(&parts).contains("trailing"));
}

#[test]
fn a_paragraph_directly_before_a_table_is_not_cut_through() {
    let paragraph = "a".repeat(3000);
    let mut markdown = format!("{paragraph}\n| name | qty |\n|---|---|\n");
    for index in 0..60 {
        markdown.push_str(&format!("| row {index} | {} |\n", "y".repeat(40)));
    }

    let parts = telegram_parts(&markdown);
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0].plain_text, paragraph);
    assert!(html_of(&parts[1]).starts_with("<pre>"));
    for part in &parts {
        assert!(
            !part.plain_text.lines().any(|line| line.starts_with('|')),
            "{}",
            part.plain_text
        );
    }
}

#[test]
fn a_link_url_may_contain_parentheses() {
    assert_eq!(
        telegram_html("[x](https://e.x/a(b))"),
        "<a href=\"https://e.x/a(b)\">x</a>"
    );
}

#[test]
fn a_single_wide_row_keeps_the_header() {
    let cell = "x".repeat(5000);
    let markdown = format!("| name | qty |\n|---|---|\n| {cell} | 1 |\n");

    let parts = telegram_parts(&markdown);
    assert!(
        parts[0].plain_text.contains("name"),
        "{}",
        parts[0].plain_text
    );
    assert!(
        parts[0].plain_text.contains("qty"),
        "{}",
        parts[0].plain_text
    );
    for part in &parts {
        assert!(visible_units(&html_of(part)) <= TELEGRAM_MAX_UNITS);
    }
    assert!(join_plain(&parts).contains(&cell));
}

#[test]
fn visible_text_decodes_entities_after_stripping_tags() {
    assert_eq!(visible_text("<b>a &amp; b &lt;b&gt;</b>"), "a & b <b>");
}

#[test]
fn visible_units_counts_utf16_units_of_visible_text() {
    assert_eq!(visible_units("<b>😀</b>"), 2);
}

#[test]
fn an_oversized_header_is_not_lost() {
    let header = "h".repeat(5000);
    let markdown = format!("| {header} | qty |\n|---|---|\n| a | 1 |\n");

    let parts = telegram_parts(&markdown);
    assert!(parts.len() >= 2);
    for part in &parts {
        assert!(
            visible_units(&html_of(part)) <= TELEGRAM_MAX_UNITS,
            "part exceeds the limit"
        );
    }
    assert!(join_plain(&parts).contains(&header), "the header is lost");
}
