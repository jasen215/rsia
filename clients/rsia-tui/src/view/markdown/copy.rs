//! Block-level copy targets (spec 60.12 §3.2).

use pulldown_cmark::{Event, Tag, TagEnd};

/// The kind of block a copy target came from.
#[allow(dead_code)] // read by 60.13 and the markdown tests
pub(crate) enum CopyTargetKind {
    CodeBlock { language: Option<String> },
    Blockquote,
}

/// One block whose original text can be copied whole.
#[allow(dead_code)] // read by 60.13 and the markdown tests
pub(crate) struct CopyTarget {
    pub kind: CopyTargetKind,
    pub content: String,
}

/// Serializes a block's event range back to plain text.
///
/// Lines and paragraphs use the source structure (soft breaks become
/// newlines), so a wrapped render never glues words together.
pub(crate) fn plain_text(events: &[Event<'static>]) -> String {
    let mut out = String::new();
    let mut lists: Vec<Option<u64>> = Vec::new();
    for event in events {
        match event {
            Event::Text(text) | Event::Code(text) | Event::InlineHtml(text) => out.push_str(text),
            Event::SoftBreak | Event::HardBreak => newline(&mut out),
            Event::Rule => {
                newline(&mut out);
                out.push_str("---");
                newline(&mut out);
            }
            Event::TaskListMarker(done) => {
                out.push_str(if *done { "[x] " } else { "[ ] " });
            }
            Event::Start(Tag::List(start)) => {
                newline(&mut out);
                lists.push(*start);
            }
            Event::End(TagEnd::List(_)) => {
                lists.pop();
                newline(&mut out);
            }
            Event::Start(Tag::Item) => {
                newline(&mut out);
                match lists.last_mut() {
                    Some(Some(next)) => {
                        out.push_str(&format!("{next}. "));
                        *next += 1;
                    }
                    Some(None) => out.push_str("- "),
                    None => {}
                }
            }
            Event::End(TagEnd::Item)
            | Event::End(TagEnd::CodeBlock)
            | Event::End(TagEnd::Heading(_)) => newline(&mut out),
            Event::End(TagEnd::Paragraph) => {
                newline(&mut out);
                if !out.is_empty() {
                    out.push('\n');
                }
            }
            _ => {}
        }
    }
    out.trim_end().to_string()
}

fn newline(out: &mut String) {
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
}
