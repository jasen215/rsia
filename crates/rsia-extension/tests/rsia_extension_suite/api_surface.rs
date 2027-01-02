//! AC-3 source gate: the seam exposes exactly one async expression and a narrow
//! dependency surface.
//!
//! The gate walks `src` instead of trusting a single file, so a new module cannot
//! smuggle in `async fn`, `async_trait`, or a second hand-written boxed future.
//!
//! Every file is reduced to *code-only* text before scanning: comments are
//! dropped (so prose in doc comments may legally mention the banned constructs),
//! and string and char literal contents are blanked (so a quoted `"async fn"` is
//! not code). The result is then whitespace-normalized, so neither a line break
//! nor a stray space nor an interstitial comment can hide a construct.

use std::fs;
use std::path::{Path, PathBuf};

/// The one permitted boxed-future spelling, compared with whitespace removed.
const PIN_BOX_DYN: &str = "Pin<Box<dyn";

/// The async spelling banned from the seam, compared after whitespace
/// normalization (so `async\nfn` and `async /*x*/ fn` collapse to `async fn`).
const ASYNC_FN: &str = "async fn";

/// The other banned spelling, compared the same way.
const ASYNC_TRAIT: &str = "async_trait";

/// The alias that `src/future.rs` must define, whitespace-insensitively.
const SEAM_FUTURE_ALIAS: &str = "pub type SeamFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;";

/// Dependency names that would widen the seam (AC-13, source level).
const FORBIDDEN_DEPENDENCIES: [&str; 4] = ["tokio", "rsia-storage", "rsia-client", "rsia-secrets"];

/// Placeholder left where a comment or a literal used to be. It is neither
/// whitespace nor an identifier character, so it cannot fuse two tokens into a
/// false match.
const BLANK: char = '#';

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Collect every `.rs` file under `dir`, recursing into subdirectories. Sorting
/// keeps traversal deterministic.
fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|error| {
        panic!("cannot read directory {}: {error}", dir.display());
    });
    let mut paths: Vec<PathBuf> = entries
        .map(|entry| {
            entry
                .unwrap_or_else(|error| panic!("cannot read entry in {}: {error}", dir.display()))
                .path()
        })
        .collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            rust_sources(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

fn is_identifier_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// `true` when the byte at the index starts a new token, i.e. the preceding byte
/// is not part of an identifier.
fn on_token_boundary(bytes: &[u8], index: usize) -> bool {
    match index.checked_sub(1).and_then(|prev| bytes.get(prev)) {
        Some(byte) => !is_identifier_char(char::from(*byte)),
        None => true,
    }
}

/// Skip a raw string starting at `index` (`r"..."`, `r#"..."#`, `br##"..."##`).
fn skip_raw_string(bytes: &[u8], index: usize) -> Option<usize> {
    if !on_token_boundary(bytes, index) {
        return None;
    }
    let mut cursor = index;
    if bytes.get(cursor) == Some(&b'b') {
        cursor += 1;
    }
    if bytes.get(cursor) != Some(&b'r') {
        return None;
    }
    cursor += 1;
    let mut hashes = 0;
    while bytes.get(cursor) == Some(&b'#') {
        hashes += 1;
        cursor += 1;
    }
    if bytes.get(cursor) != Some(&b'"') {
        return None;
    }
    cursor += 1;
    while cursor < bytes.len() {
        if bytes[cursor] == b'"' {
            let mut probe = cursor + 1;
            let mut closing = 0;
            while closing < hashes && bytes.get(probe) == Some(&b'#') {
                closing += 1;
                probe += 1;
            }
            if closing == hashes {
                return Some(probe);
            }
        }
        cursor += 1;
    }
    Some(bytes.len())
}

/// Skip a `"..."` string starting at `index`.
fn skip_string(bytes: &[u8], index: usize) -> usize {
    let mut cursor = index + 1;
    while cursor < bytes.len() {
        match bytes[cursor] {
            b'\\' => cursor += 2,
            b'"' => return cursor + 1,
            _ => cursor += 1,
        }
    }
    bytes.len()
}

/// Skip a char literal (`'x'`, `'"'`, `'\n'`, `'\''`) starting at `index`.
/// Returns `None` for a lifetime such as `'a`, which is not a literal.
fn skip_char_literal(bytes: &[u8], source: &str, index: usize) -> Option<usize> {
    let rest = source.get(index + 1..)?;
    let first = rest.chars().next()?;
    if first == '\\' {
        // Escaped literal: scan to the closing quote on the same line. Landing a
        // byte early on `'\''` is harmless, the stray quote is rescanned as text.
        let mut cursor = index + 2;
        while cursor < bytes.len() {
            match bytes[cursor] {
                b'\'' => return Some(cursor + 1),
                b'\n' => return None,
                _ => cursor += 1,
            }
        }
        return None;
    }
    let closing = index + 1 + first.len_utf8();
    (bytes.get(closing) == Some(&b'\'')).then_some(closing + 1)
}

/// Skip a (possibly nested) block comment starting at `index`.
fn skip_block_comment(bytes: &[u8], index: usize) -> usize {
    let mut depth = 0;
    let mut cursor = index;
    while cursor < bytes.len() {
        if bytes[cursor] == b'/' && bytes.get(cursor + 1) == Some(&b'*') {
            depth += 1;
            cursor += 2;
        } else if bytes[cursor] == b'*' && bytes.get(cursor + 1) == Some(&b'/') {
            depth -= 1;
            cursor += 2;
            if depth == 0 {
                return cursor;
            }
        } else {
            cursor += 1;
        }
    }
    bytes.len()
}

/// Reduce Rust source to code-only text.
///
/// - `//` line comments are dropped;
/// - `/* ... */` block comments are dropped, including nested ones;
/// - `"..."`, raw strings (`r#"..."#`, `br#"..."#`), and char literals are
///   replaced by a single [`BLANK`], so comment markers and banned spellings
///   inside a literal are not mistaken for code.
///
/// A comment leaves one space, so `async/*x*/fn` becomes `async fn` (still not
/// `asyncfn`) and `Pin</*gap*/Box` still reads as `Pin<Box` once whitespace is
/// collapsed. A literal leaves one [`BLANK`], which is not whitespace, so
/// `"async"` + `"fn"` can never fuse into `async fn`.
fn scan_source(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut cursor = 0;
    let mut copied = 0;
    while cursor < bytes.len() {
        let replacement = match bytes[cursor] {
            b'/' if bytes.get(cursor + 1) == Some(&b'/') => {
                let mut end = cursor;
                while end < bytes.len() && bytes[end] != b'\n' {
                    end += 1;
                }
                Some((end, ' '))
            }
            b'/' if bytes.get(cursor + 1) == Some(&b'*') => {
                Some((skip_block_comment(bytes, cursor), ' '))
            }
            b'"' => Some((skip_string(bytes, cursor), BLANK)),
            b'\'' => skip_char_literal(bytes, source, cursor).map(|end| (end, BLANK)),
            b'r' | b'b' => skip_raw_string(bytes, cursor).map(|end| (end, BLANK)),
            _ => None,
        };
        match replacement {
            Some((end, marker)) => {
                out.push_str(&source[copied..cursor]);
                out.push(marker);
                cursor = end;
                copied = end;
            }
            None => cursor += 1,
        }
    }
    out.push_str(&source[copied..]);
    out
}

/// Collapse every whitespace run to a single space.
fn normalize_whitespace(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Remove whitespace so `Pin< Box<dyn` and a rustfmt-wrapped spelling still match
/// `Pin<Box<dyn`.
///
/// A [`BLANK`] is inserted where removed whitespace used to separate two
/// identifier characters, so `dyn std` becomes `dyn#std` and cannot fuse into
/// `dynstd`.
fn compact(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut pending_space = false;
    for c in text.chars() {
        if c.is_whitespace() {
            pending_space = true;
            continue;
        }
        if pending_space {
            pending_space = false;
            let fuses =
                out.chars().next_back().is_some_and(is_identifier_char) && is_identifier_char(c);
            if fuses {
                out.push(BLANK);
            }
        }
        out.push(c);
    }
    out
}

/// Count `needle` in `haystack` at token boundaries only, so `aPin<Box<dyn` or
/// `async fnord` do not count.
fn occurrences_at_token_boundaries(haystack: &str, needle: &str) -> usize {
    haystack
        .match_indices(needle)
        .filter(|(index, _)| {
            let before = haystack[..*index].chars().next_back();
            let after = haystack[index + needle.len()..].chars().next();
            !before.is_some_and(is_identifier_char) && !after.is_some_and(is_identifier_char)
        })
        .count()
}

/// `async fn` occurrences in code-only source, regardless of line breaks or
/// interstitial comments.
fn async_fn_occurrences(code: &str) -> usize {
    occurrences_at_token_boundaries(&normalize_whitespace(code), ASYNC_FN)
}

/// `async_trait` occurrences in code-only source, regardless of line breaks.
fn async_trait_occurrences(code: &str) -> usize {
    occurrences_at_token_boundaries(&normalize_whitespace(code), ASYNC_TRAIT)
}

/// `Pin<Box<dyn` occurrences in code-only source, ignoring every whitespace.
fn boxed_future_occurrences(code: &str) -> usize {
    occurrences_at_token_boundaries(&compact(code), PIN_BOX_DYN)
}

/// Strip `#` comments from TOML, leaving quoted keys and strings untouched.
fn strip_toml_comments(manifest: &str) -> String {
    let mut out = String::with_capacity(manifest.len());
    for line in manifest.lines() {
        let mut in_basic = false;
        let mut in_literal = false;
        let mut escaped = false;
        let mut cut = line.len();
        for (index, c) in line.char_indices() {
            if in_basic {
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == '"' {
                    in_basic = false;
                }
            } else if in_literal {
                if c == '\'' {
                    in_literal = false;
                }
            } else if c == '"' {
                in_basic = true;
            } else if c == '\'' {
                in_literal = true;
            } else if c == '#' {
                cut = index;
                break;
            }
        }
        out.push_str(&line[..cut]);
        out.push('\n');
    }
    out
}

/// Every forbidden dependency mention in a manifest, one `path:line: token in
/// "line"` entry each.
fn forbidden_dependency_hits(manifest_path: &Path, manifest: &str) -> Vec<String> {
    let stripped = strip_toml_comments(manifest);
    let mut hits = Vec::new();
    for (line_number, line) in stripped.lines().enumerate() {
        let lowered = line.to_ascii_lowercase();
        for forbidden in FORBIDDEN_DEPENDENCIES {
            if lowered.contains(forbidden) {
                hits.push(format!(
                    "{}:{}: {forbidden} in `{}`",
                    manifest_path.display(),
                    line_number + 1,
                    line.trim()
                ));
            }
        }
    }
    hits
}

/// Code-only text of every file under `src`, paired with its path.
fn seam_sources() -> Vec<(PathBuf, String)> {
    let src = manifest_dir().join("src");
    let mut files = Vec::new();
    rust_sources(&src, &mut files);
    assert!(
        !files.is_empty(),
        "no Rust sources found under {}",
        src.display()
    );
    files
        .into_iter()
        .map(|path| {
            let raw = fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()));
            (path, scan_source(&raw))
        })
        .collect()
}

#[test]
fn no_async_trait_anywhere_in_src() {
    let mut leaks = Vec::new();
    for (path, code) in seam_sources() {
        if async_trait_occurrences(&code) > 0 {
            leaks.push(path.display().to_string());
        }
    }
    assert!(
        leaks.is_empty(),
        "`{ASYNC_TRAIT}` is not part of the seam; found in {leaks:#?}"
    );
}

#[test]
fn no_async_fn_anywhere_in_src() {
    let mut leaks = Vec::new();
    for (path, code) in seam_sources() {
        if async_fn_occurrences(&code) > 0 {
            leaks.push(path.display().to_string());
        }
    }
    assert!(
        leaks.is_empty(),
        "`{ASYNC_FN}` is not part of the seam; found in {leaks:#?}"
    );
}

#[test]
fn exactly_one_boxed_future_and_it_is_the_alias() {
    let sources = seam_sources();
    let mut hits = Vec::new();
    for (path, code) in &sources {
        for _ in 0..boxed_future_occurrences(code) {
            hits.push(path.clone());
        }
    }
    assert_eq!(
        hits.len(),
        1,
        "expected exactly one `{PIN_BOX_DYN}` in src, found in {hits:#?}"
    );
    let path = &hits[0];
    assert!(
        path.ends_with(Path::new("src/future.rs")),
        "the only boxed future must live in src/future.rs, found in {}",
        path.display()
    );

    let future_code = &sources
        .iter()
        .find(|(candidate, _)| candidate == path)
        .expect("future.rs was just scanned")
        .1;
    assert!(
        normalize_whitespace(future_code).contains(&normalize_whitespace(SEAM_FUTURE_ALIAS)),
        "future.rs must define exactly `{SEAM_FUTURE_ALIAS}`"
    );
}

#[test]
fn manifest_keeps_the_dependency_surface_narrow() {
    let manifest_path = manifest_dir().join("Cargo.toml");
    let manifest = fs::read_to_string(&manifest_path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", manifest_path.display()));
    let hits = forbidden_dependency_hits(&manifest_path, &manifest);
    assert!(
        hits.is_empty(),
        "the extension crate must not depend on the wider stack: {hits:#?}"
    );
}

/// Helper-level tests: each banned spelling must be caught through the same code
/// path the real-tree assertions use.
#[cfg(test)]
mod tests {
    use super::*;

    fn occurrences(source: &str) -> usize {
        async_fn_occurrences(&scan_source(source))
    }

    fn boxed(source: &str) -> usize {
        boxed_future_occurrences(&scan_source(source))
    }

    #[test]
    fn detects_async_fn_across_a_line_break() {
        assert_eq!(occurrences("pub async\nfn run() {}"), 1);
    }

    #[test]
    fn detects_async_fn_split_by_a_block_comment() {
        assert_eq!(occurrences("pub async /*x*/ fn run() {}"), 1);
        assert_eq!(occurrences("pub async/*x*/fn run() {}"), 1);
    }

    #[test]
    fn ignores_async_fn_inside_a_block_comment() {
        assert_eq!(occurrences("/* async fn run() {} */ pub fn ok() {}"), 0);
    }

    #[test]
    fn handles_nested_block_comments() {
        let source = "/* outer /* inner */ async fn still_commented() {} */ pub fn ok() {}";
        assert_eq!(occurrences(source), 0);
        assert_eq!(occurrences("/* /* */ */ pub async fn leak() {}"), 1);
        assert_eq!(occurrences("/* unterminated async fn"), 0);
    }

    #[test]
    fn ignores_async_fn_inside_string_and_raw_string_literals() {
        assert_eq!(occurrences(r#"let s = "async fn run() {}";"#), 0);
        assert_eq!(occurrences(r##"let s = r#"async fn run() {}"#;"##), 0);
        assert_eq!(occurrences(r##"let s = br#"async fn"#;"##), 0);
        assert_eq!(occurrences(r#"let s = "/*"; // trailing"#), 0);
        assert_eq!(occurrences(r#"let s = "async"; let t = "fn";"#), 0);
    }

    #[test]
    fn ignores_comment_markers_inside_literals() {
        assert_eq!(
            scan_source(r#"let q = '"'; let url = "http://x"; // gone"#).trim(),
            r#"let q = #; let url = #;"#
        );
        assert_eq!(
            scan_source(r#"let s = "/* not a comment */";"#).trim(),
            "let s = #;"
        );
        assert_eq!(
            scan_source("let life: &'a str = \"x\"; let c = '\\n';").trim(),
            "let life: &'a str = #; let c = #;"
        );
    }

    #[test]
    fn detects_boxed_future_split_by_whitespace() {
        assert_eq!(boxed(PIN_BOX_DYN), 1);
        assert_eq!(boxed("Pin< Box<dyn Future>"), 1);
        assert_eq!(boxed("Pin<\n    Box<dyn Future>"), 1);
        assert_eq!(boxed("Pin</* gap */Box<dyn Future>"), 1);
        assert_eq!(boxed("Pin<Box<dyn std::future::Future>"), 1);
    }

    #[test]
    fn boxed_future_count_respects_token_boundaries() {
        assert_eq!(boxed("aPin<Box<dyn Future>"), 0);
        assert_eq!(boxed("Pin<Box<dyn A> + Pin<Box<dyn B>>"), 2);
    }

    #[test]
    fn code_text_never_fuses_the_alias_needle() {
        // `dyn std` must not become `dynstd` in the compact form.
        let alias = scan_source(SEAM_FUTURE_ALIAS);
        assert_eq!(boxed(&alias), 1);
        assert_eq!(
            normalize_whitespace(&scan_source(SEAM_FUTURE_ALIAS)),
            normalize_whitespace(SEAM_FUTURE_ALIAS)
        );
    }

    #[test]
    fn toml_comments_do_not_count_as_dependencies() {
        let path = Path::new("Cargo.toml");
        assert!(forbidden_dependency_hits(path, "# tokio\n# rsia-secrets\n").is_empty());
        assert!(forbidden_dependency_hits(path, "#[dependencies]\n").is_empty());
        assert!(
            forbidden_dependency_hits(path, "rsia-protocol = { path = \"../rsia-protocol\" }\n")
                .is_empty()
        );
        let hits = forbidden_dependency_hits(path, "tokio = { workspace = true }\n");
        assert_eq!(hits.len(), 1, "{hits:#?}");
        let hits =
            forbidden_dependency_hits(path, "[dependencies.rsia-client]\nworkspace = true\n");
        assert_eq!(hits.len(), 1, "{hits:#?}");
        // A `#` inside a string is not a comment start, so the rest of the line
        // is still scanned.
        let hits = forbidden_dependency_hits(path, "description = \"a # tokio\"\n");
        assert_eq!(hits.len(), 1, "{hits:#?}");
    }
}
