#![allow(dead_code, unused_imports)]
//! Raw colours live only in `rsia_tui::theme` (spec 60.22 §3). Every view and
//! composer production module must paint from theme tokens instead.

/// The production part of `source`: everything before the last
/// `#[cfg(test)]` test module.
///
/// Truncating at the *last* marker is deliberate: `view/markdown/mod.rs`
/// declares `mod tests;` near the top, so splitting at the first marker would
/// blank the whole file and make this guard pass on empty input. Each scanned
/// prefix is asserted non-empty below for the same reason.
fn production_of(source: &'static str) -> &'static str {
    source
        .rfind("\n#[cfg(test)]\n")
        .map_or(source, |at| &source[..at])
}

fn assert_only_tokens(path: &str, source: &'static str) {
    let production = production_of(source);
    assert!(
        !production.trim().is_empty(),
        "{path}: production prefix must not be empty"
    );
    for banned in [
        "Color::Rgb",
        "Color::Yellow",
        "Color::Red",
        "Color::Green",
        "Color::Cyan",
        "Color::DarkGray",
        "Color::Gray",
    ] {
        assert!(
            !production.contains(banned),
            "{path} still defines a raw colour: {banned}"
        );
    }
}

#[test]
fn every_view_surface_reads_the_theme_tokens() {
    let files: [(&str, &str); 13] = [
        ("view/surface.rs", include_str!("../../src/view/surface.rs")),
        ("view/panel.rs", include_str!("../../src/view/panel.rs")),
        (
            "view/highlight.rs",
            include_str!("../../src/view/highlight.rs"),
        ),
        ("view/list.rs", include_str!("../../src/view/list.rs")),
        ("view/modal.rs", include_str!("../../src/view/modal.rs")),
        ("view/tool.rs", include_str!("../../src/view/tool.rs")),
        ("view/todo.rs", include_str!("../../src/view/todo.rs")),
        ("composer.rs", include_str!("../../src/composer.rs")),
        (
            "view/markdown/mod.rs",
            include_str!("../../src/view/markdown/mod.rs"),
        ),
        (
            "view/markdown/block.rs",
            include_str!("../../src/view/markdown/block.rs"),
        ),
        (
            "view/markdown/inline.rs",
            include_str!("../../src/view/markdown/inline.rs"),
        ),
        (
            "view/markdown/table.rs",
            include_str!("../../src/view/markdown/table.rs"),
        ),
        (
            "view/markdown/copy.rs",
            include_str!("../../src/view/markdown/copy.rs"),
        ),
    ];
    for (path, source) in files {
        assert_only_tokens(path, source);
    }
}
