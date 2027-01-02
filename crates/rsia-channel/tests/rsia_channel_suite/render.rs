//! Rendering and splitting of outbound parts (spec 110 §3.4, 110.3).
//!
//! Every assertion here is pure: the renderer may not read a clock, the
//! network, or the filesystem, so the same input always yields the same bytes.

use rsia_channel::feishu::card::{card_json, card_len};
use rsia_channel::{
    CARD_MAX_BYTES, OutboundPart, PartFormat, card_parts, plain_parts, strip_markdown,
};
use serde_json::Value;

fn content(part: &OutboundPart) -> String {
    let card: Value = serde_json::from_str(&part.text).expect("valid card json");
    card["body"]["elements"][0]["content"]
        .as_str()
        .expect("one markdown element")
        .to_owned()
}

/// Count complete GFM tables outside fences, independently of `render.rs`.
fn table_count(markdown: &str) -> usize {
    let mut visible = Vec::new();
    let mut fenced = false;
    for line in markdown.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            fenced = !fenced;
            continue;
        }
        if !fenced {
            visible.push(line);
        }
    }
    let mut count = 0;
    let mut index = 0;
    while index + 1 < visible.len() {
        let delimiter = visible[index + 1].trim();
        let is_delimiter = delimiter.contains('|')
            && delimiter.contains('-')
            && delimiter
                .chars()
                .all(|c| matches!(c, '|' | '-' | ':' | ' '));
        if visible[index].contains('|') && is_delimiter {
            let mut end = index + 2;
            while end < visible.len()
                && !visible[end].trim().is_empty()
                && visible[end].contains('|')
            {
                end += 1;
            }
            if end > index + 2 {
                count += 1;
            }
            index = end;
        } else {
            index += 1;
        }
    }
    count
}

#[test]
fn a_reply_is_one_card_2_0_markdown_element() {
    let text = "## 标题\n\n**粗体**、`行内代码` 与 [链接](https://example.com)\n\n\
                | 项 | 值 |\n|---|---|\n| 内存 | 1 GiB |\n\n\
                ```rust\nfn main() {}\n```";
    let parts = card_parts(text);
    assert_eq!(parts.len(), 1);
    let card: Value = serde_json::from_str(&parts[0].text).expect("valid card json");
    assert_eq!(card["schema"], "2.0");
    let elements = card["body"]["elements"].as_array().expect("elements");
    assert_eq!(elements.len(), 1, "exactly one element");
    assert_eq!(elements[0]["tag"], "markdown");
    assert_eq!(
        elements[0]["content"], text,
        "content is the input byte for byte"
    );
}

#[test]
fn render_splits_at_paragraph_boundaries() {
    let text = format!("{}\n\n{}", "a".repeat(20_000), "b".repeat(20_000));
    let parts = card_parts(&text);
    assert_eq!(parts.len(), 2);
    assert!(content(&parts[0]).ends_with('a'));
    assert!(content(&parts[1]).starts_with('b'));
}

#[test]
fn render_never_splits_a_utf8_character() {
    let text = "😀".repeat(10_000); // 40,000 bytes
    let parts = card_parts(&text);
    for part in &parts {
        assert!(part.text.is_char_boundary(part.text.len()));
        assert!(serde_json::from_str::<Value>(&part.text).is_ok());
        assert!(part.text.len() <= CARD_MAX_BYTES);
    }
    assert_eq!(
        parts
            .iter()
            .map(|p| p.text.matches('😀').count())
            .sum::<usize>(),
        10_000
    );
}

#[test]
fn card_keeps_a_single_part_byte_identical() {
    let text = "## Title\n\n**bold** and `code`\n\nlast line";
    let parts = card_parts(text);
    assert_eq!(parts.len(), 1);
    assert_eq!(content(&parts[0]), text);
    assert_eq!(parts[0].plain_text, "Title\n\nbold and code\n\nlast line");
}

#[test]
fn card_boundary_is_measured_on_the_serialized_card() {
    let overhead = card_len("");
    let exact = "x".repeat(CARD_MAX_BYTES - overhead);
    let parts = card_parts(&exact);
    assert_eq!(parts.len(), 1, "a card at the limit still fits one part");
    assert_eq!(parts[0].text.len(), CARD_MAX_BYTES);
    assert_eq!(content(&parts[0]), exact);

    let over = format!("{exact}x");
    let parts = card_parts(&over);
    assert_eq!(parts.len(), 2, "one byte past the limit splits");
    let joined: String = parts.iter().map(content).collect();
    assert_eq!(joined, over, "the split loses no byte");
    assert!(parts.iter().all(|part| part.text.len() <= CARD_MAX_BYTES));
}

#[test]
fn long_reply_is_not_truncated() {
    let text = "x".repeat(300_000); // far past the old 8-part cap
    let parts = card_parts(&text);
    assert!(parts.len() > 8, "no cap: got {} parts", parts.len());
    let joined: String = parts.iter().map(content).collect();
    assert_eq!(joined, text, "no bytes are dropped");
    for part in &parts {
        assert!(!part.text.contains("truncated"));
        assert!(!part.text.contains("content too long"));
    }
}

#[test]
fn part_numbers_are_one_based_and_contiguous() {
    let text = "y".repeat(100_000);
    let parts = card_parts(&text);
    let numbers: Vec<u32> = parts.iter().map(|part| part.part_no).collect();
    let expected: Vec<u32> = (1..=parts.len() as u32).collect();
    assert_eq!(numbers, expected);
}

#[test]
fn plain_text_is_derived_from_the_same_chunk() {
    let text = "**a**\n\n".repeat(5_000) + &"`code`\n\n".repeat(5_000);
    let parts = card_parts(&text);
    assert!(parts.len() > 1);
    for part in &parts {
        let card_content = content(part);
        assert_eq!(part.plain_text, strip_markdown(&card_content));
        assert!(!part.plain_text.contains("**"));
    }
}

#[test]
fn render_100k_markdown_produces_only_valid_cards() {
    let text = "## Title\n\n**bold** and `code`\n\n".repeat(5_000);
    let parts = card_parts(&text);
    assert!(!parts.is_empty());
    for part in &parts {
        let card: Value = serde_json::from_str(&part.text).unwrap();
        assert_eq!(card["body"]["elements"][0]["tag"], "markdown");
        assert!(part.text.len() <= CARD_MAX_BYTES);
        assert_eq!(part.format, PartFormat::Card);
    }
}

#[test]
fn render_is_deterministic() {
    let text = format!(
        "| a | b |\n|---|---|\n| 1 | 2 |\n\n```rust\n{}\n```\n",
        "x".repeat(30_000)
    );
    assert_eq!(card_parts(&text), card_parts(&text));
}

#[test]
fn parts_carry_both_forms() {
    let parts = card_parts("hello");
    assert_eq!(
        parts,
        vec![OutboundPart {
            part_no: 1,
            text: card_json("hello"),
            plain_text: "hello".to_string(),
            format: PartFormat::Card,
        }]
    );
    let plain = plain_parts("**hi** `there` [x](https://e.test)");
    assert_eq!(plain[0].text, "hi there x");
    assert_eq!(plain[0].plain_text, "hi there x");
    assert_eq!(plain[0].part_no, 1);
}

#[test]
fn card_json_matches_the_golden() {
    let gold = include_str!("golden/card.md.json");
    assert_eq!(card_json("## Title\n\n**bold**"), gold.trim_end());

    let card: Value = serde_json::from_str(gold).expect("the golden is JSON");
    assert_eq!(card["schema"], "2.0");
    assert_eq!(card["body"]["elements"][0]["tag"], "markdown");
    assert!(card.get("config").is_none(), "no Card 1.0 config");
    assert!(card.get("elements").is_none(), "elements live in body");
}

#[test]
fn a_code_block_that_crosses_the_limit_closes_and_reopens() {
    let code = "x".repeat(40_000);
    let text = format!("```rust\n{code}\n```\n");
    let parts = card_parts(&text);
    assert_eq!(parts.len(), 2);
    let first = content(&parts[0]);
    let second = content(&parts[1]);
    assert!(first.starts_with("```rust\n"));
    assert!(first.ends_with("\n```\n"), "the cut closes the fence");
    assert!(second.starts_with("```rust\n"), "the next part reopens it");
    assert!(second.ends_with("\n```\n"));
    for part in &parts {
        assert!(part.text.len() <= CARD_MAX_BYTES);
    }
    let head = first
        .strip_prefix("```rust\n")
        .and_then(|text| text.strip_suffix("\n```\n"))
        .expect("synthetic markers");
    let tail = second
        .strip_prefix("```rust\n")
        .and_then(|text| text.strip_suffix("\n```\n"))
        .expect("synthetic markers");
    assert_eq!(format!("{head}{tail}"), code);
}

#[test]
fn a_single_line_code_block_uses_the_whole_part() {
    let text = format!("```\n{}\n```\n", "x".repeat(60_000));
    let parts = card_parts(&text);
    assert_eq!(parts.len(), 3);
    for part in &parts[..2] {
        assert!(
            content(part).len() > 25_000,
            "a cut at the opening fence line wastes a part"
        );
    }
    for part in &parts {
        assert!(part.text.len() <= CARD_MAX_BYTES);
    }
}

#[test]
fn a_fitting_reply_is_not_rewritten() {
    let text = "```rust\nfn main() {}\n";
    let parts = card_parts(text);
    assert_eq!(parts.len(), 1);
    assert_eq!(content(&parts[0]), text, "no closing marker is invented");
}

#[test]
fn at_most_five_tables_share_one_card() {
    let table = "| 项 | 值 |\n|---|---|\n| 内存 | 1 GiB |";
    let text = (0..6)
        .map(|index| format!("## 表 {index}\n\n{table}"))
        .collect::<Vec<_>>()
        .join("\n\n");
    let parts = card_parts(&text);
    assert!(parts.len() >= 2, "six tables need more than one card");
    assert_eq!(parts.len(), 2, "five tables plus one");
    for part in &parts {
        assert!(table_count(&content(part)) <= 5);
        assert!(part.text.len() <= CARD_MAX_BYTES);
    }
    assert_eq!(table_count(&content(&parts[0])), 5);
    assert_eq!(table_count(&content(&parts[1])), 1);
    let joined: String = parts.iter().map(content).collect::<Vec<_>>().join("\n\n");
    assert_eq!(joined, text, "the split loses no content");
}

#[test]
fn a_row_wider_than_one_card_is_cut_by_code_point() {
    let row = format!("| {} |\n", "内".repeat(20_000));
    let table = format!("| a |\n|---|\n{row}");
    let parts = card_parts(&table);
    assert!(parts.len() >= 2);
    for part in &parts {
        assert!(part.text.len() <= CARD_MAX_BYTES);
    }
    let joined: String = parts.iter().map(content).collect();
    assert_eq!(joined, table, "a code-point cut loses no byte");
}

#[test]
fn the_limit_never_cuts_a_multibyte_character() {
    let text = "aé内😀".repeat(10_000); // 1-, 2-, 3-, and 4-byte code points
    let parts = card_parts(&text);
    assert!(parts.len() > 1);
    let joined: String = parts.iter().map(content).collect();
    assert_eq!(joined, text, "no code point is cut or dropped");
    for part in &parts {
        assert!(part.text.len() <= CARD_MAX_BYTES);
    }
}

#[test]
fn a_fence_like_line_beyond_the_caps_is_plain_text_and_fits() {
    // A huge marker plus a huge info string makes the reopen prefix and the
    // close marker together larger than one card.
    let text = format!("{}{}\nbody\n", "`".repeat(9_000), "x".repeat(25_000));
    let parts = card_parts(&text);
    assert!(parts.len() >= 2);
    for part in &parts {
        assert!(
            part.text.len() <= CARD_MAX_BYTES,
            "{} > {CARD_MAX_BYTES}",
            part.text.len()
        );
    }
}

#[test]
fn a_cut_inside_a_fence_keeps_its_separators() {
    let code = ("x".repeat(10_000) + "\n\n").repeat(4);
    let text = format!("```rust\n{code}\n```\n");
    let parts = card_parts(&text);
    assert!(parts.len() >= 2);

    let mut rebuilt = String::new();
    for (index, part) in parts.iter().enumerate() {
        let mut body = content(part);
        if index > 0 {
            body = body
                .strip_prefix("```rust\n")
                .expect("the reopened fence")
                .to_owned();
        }
        if index + 1 < parts.len() {
            body = body
                .strip_suffix("\n```\n")
                .expect("the closed fence")
                .to_owned();
        }
        rebuilt.push_str(&body);
    }
    assert_eq!(rebuilt, text, "blank lines inside code survive the split");
}

#[test]
fn plain_text_drops_tilde_fences() {
    let plain = strip_markdown("~~~rust\nfn main() {}\n~~~");
    assert_eq!(plain, "\nfn main() {}\n");
    assert!(!plain.contains("~~~"));
}

#[test]
fn plain_text_keeps_a_fence_like_line_inside_a_block() {
    let plain = strip_markdown("~~~rust\n```\ninner\n~~~");
    assert!(plain.contains("```"), "code content is not a fence marker");
    assert!(!plain.contains("~~~"), "the real tilde fences are dropped");
}

/// Count fence marker lines; a balanced chunk has an even count.
fn fence_lines(markdown: &str) -> usize {
    markdown
        .lines()
        .filter(|line| {
            let trimmed = line.trim_start();
            trimmed.starts_with("```") || trimmed.starts_with("~~~")
        })
        .count()
}

#[test]
fn generated_replies_keep_every_card_valid_and_bounded() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (seed >> 33) as usize
    };

    for case in 0..40 {
        let target = 40_000 + next() % 40_000;
        let mut text = String::new();
        while text.len() < target {
            match next() % 5 {
                0 => {
                    text.push_str(&"x".repeat(500 + next() % 3_000));
                    text.push_str("\n\n");
                }
                1 => text.push_str("## 标题\n\n**粗体** 与 `代码`\n\n"),
                2 => text.push_str("| a | b |\n|---|---|\n| 1 | 2 |\n\n"),
                3 => {
                    text.push_str("```rust\n");
                    text.push_str(&"内".repeat(200 + next() % 2_000));
                    text.push_str("\n```\n\n");
                }
                _ => {
                    text.push_str(&"😀".repeat(100 + next() % 500));
                    text.push('\n');
                }
            }
        }

        let parts = card_parts(&text);
        assert!(!parts.is_empty(), "case {case}");
        for part in &parts {
            assert!(
                part.text.len() <= CARD_MAX_BYTES,
                "case {case}: {} > {CARD_MAX_BYTES}",
                part.text.len()
            );
            let card: Value = serde_json::from_str(&part.text).expect("valid card json");
            assert_eq!(card["schema"], "2.0", "case {case}");
            let elements = card["body"]["elements"].as_array().expect("elements");
            assert_eq!(elements.len(), 1, "case {case}");
            assert_eq!(elements[0]["tag"], "markdown", "case {case}");
            let chunk = elements[0]["content"].as_str().expect("content");
            assert!(table_count(chunk) <= 5, "case {case}: too many tables");
            assert_eq!(
                part.plain_text,
                strip_markdown(chunk),
                "case {case}: fallback comes from the same chunk"
            );
            assert_eq!(
                fence_lines(chunk) % 2,
                0,
                "case {case}: each card closes its fences"
            );
        }
        assert_eq!(card_parts(&text), parts, "case {case}: deterministic");
    }
}

#[test]
fn malformed_markdown_never_panics_or_overflows() {
    let alphabet = [
        "a", "é", "内", "😀", "\n", "\r\n", "```", "~~~", "|", "---", "# ", "**", "`", " ", "\t",
        "x",
    ];
    let mut seed = 0x0123_4567_89ab_cdefu64;
    let mut next = || {
        seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (seed >> 33) as usize
    };

    for case in 0..60 {
        let filler = ["x", "内", "😀"][next() % 3];
        let mut text = filler.repeat(20_000 + next() % 20_000);
        for _ in 0..50 + next() % 350 {
            text.push_str(alphabet[next() % alphabet.len()]);
        }

        let parts = card_parts(&text);
        assert!(!parts.is_empty(), "case {case}");
        for part in &parts {
            assert!(
                part.text.len() <= CARD_MAX_BYTES,
                "case {case}: {} > {CARD_MAX_BYTES}",
                part.text.len()
            );
            let card: Value = serde_json::from_str(&part.text).expect("valid card json");
            assert_eq!(card["schema"], "2.0", "case {case}");
            let elements = card["body"]["elements"].as_array().expect("elements");
            assert_eq!(elements.len(), 1, "case {case}");
            assert_eq!(elements[0]["tag"], "markdown", "case {case}");
        }
        assert_eq!(card_parts(&text), parts, "case {case}: deterministic");
    }
}

#[test]
fn crlf_replies_preserve_every_carriage_return() {
    let text = "line\r\n\r\n".repeat(10_000);
    let parts = card_parts(&text);
    assert!(parts.len() > 1);
    for part in &parts {
        assert!(part.text.len() <= CARD_MAX_BYTES);
    }
    let carriage_returns: usize = parts
        .iter()
        .map(|part| content(part).matches('\r').count())
        .sum();
    assert_eq!(carriage_returns, 20_000, "no CR byte is dropped");
}
