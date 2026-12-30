//! Detection of shell commands that rewrite files in place (spec 52.11 §3).
//!
//! The detector is a pure function over the raw command text. It does not
//! parse quotes, expand aliases, strip wrappers, or read the parsed plan.

use std::borrow::Cow;

use super::ShellRequest;

/// The fixed model-facing guidance appended when the command rewrites files
/// in place (spec 52.11 §3 rule 4).
pub const IN_PLACE_EDIT_GUIDANCE: &str = "Note: this command edits files in place; a missed \
match changes nothing and still exits 0. Next time use fs.read then fs.edit (exact \
replacement; a missed or ambiguous match fails with a line hint instead of silently \
changing nothing) or fs.write.";

/// Whether the request's raw command text matches the in-place rewrite table
/// (spec 52.11 §3 rules 1-3).
///
/// The input is `command` verbatim, or the `argv` words joined by single
/// spaces; it is not the parsed plan. Only segment head words and literal
/// substrings are matched: no quote awareness, no wrapper stripping, no
/// payload extraction, no second tokenizer.
#[must_use]
pub fn detects_in_place_file_edit(request: &ShellRequest) -> bool {
    let Some(text) = request_text(request) else {
        return false;
    };
    let mut has_script_head = false;
    for segment in text.split(['|', ';', '&', '\n']) {
        let mut words = segment.split_whitespace();
        let Some(head) = words.next() else {
            continue;
        };
        if head == "sed"
            && words.any(|word| is_in_place_long(word) || is_short_option_cluster(word))
        {
            return true;
        }
        if head == "perl"
            && words.any(|word| {
                word.starts_with("-i") || word.starts_with("-pi") || is_in_place_long(word)
            })
        {
            return true;
        }
        if matches!(head, "python" | "python3" | "node") {
            has_script_head = true;
        }
    }
    has_script_head && has_script_write_markers(&text)
}

/// The raw command text the detector scans (spec 52.11 §3 rule 1).
fn request_text(request: &ShellRequest) -> Option<Cow<'_, str>> {
    if let Some(command) = request.command.as_deref() {
        return Some(Cow::Borrowed(command));
    }
    request.argv.as_ref().map(|argv| Cow::Owned(argv.join(" ")))
}

/// Whether a subsequent word is `--in-place` or `--in-place=<suffix>`.
fn is_in_place_long(word: &str) -> bool {
    word == "--in-place" || word.starts_with("--in-place=")
}

/// Whether a subsequent word is a short option cluster carrying `i`
/// (spec 52.11 §3 rule 2): `-i`, `-Ei`, `-i.bak`.
fn is_short_option_cluster(word: &str) -> bool {
    match word.strip_prefix('-') {
        Some(rest) => !rest.starts_with('-') && rest.contains('i'),
        None => false,
    }
}

/// Whether the whole command text carries a script write marker
/// (spec 52.11 §3 rule 3).
fn has_script_write_markers(text: &str) -> bool {
    text.contains("write_text(")
        || text.contains("writeFileSync(")
        || ((text.contains(".replace(") || text.contains("re.sub("))
            && (text.contains("'w'") || text.contains("\"w\"")))
}

#[cfg(test)]
mod tests {
    use super::{IN_PLACE_EDIT_GUIDANCE, detects_in_place_file_edit};
    use crate::tools::shell::ShellRequest;

    fn command(text: &str) -> ShellRequest {
        ShellRequest {
            yield_ms: None,
            persist: None,
            pty: None,
            argv: None,
            command: Some(text.to_owned()),
            cwd: None,
            timeout_ms: None,
            escalate: None,
            wait_for_previous: false,
        }
    }

    fn argv(words: &[&str]) -> ShellRequest {
        ShellRequest {
            yield_ms: None,
            persist: None,
            pty: None,
            argv: Some(words.iter().map(|word| (*word).to_owned()).collect()),
            command: None,
            cwd: None,
            timeout_ms: None,
            escalate: None,
            wait_for_previous: false,
        }
    }

    #[test]
    fn sed_in_place_forms_are_detected() {
        for text in [
            "sed -i 's/a/b/' notes.txt",
            "sed -Ei 's/a/b/' notes.txt",
            "sed -i.bak 's/a/b/' notes.txt",
            "sed --in-place 's/a/b/' notes.txt",
            "sed --in-place=.bak 's/a/b/' notes.txt",
        ] {
            assert!(detects_in_place_file_edit(&command(text)), "{text:?}");
        }
    }

    #[test]
    fn perl_in_place_forms_are_detected() {
        for text in [
            "perl -i -pe 's/a/b/' notes.txt",
            "perl -pi -e 's/a/b/' notes.txt",
            "perl -pi.bak -e 's/a/b/' notes.txt",
            "perl --in-place -e 's/a/b/' notes.txt",
            "perl --in-place=.bak -e 's/a/b/' notes.txt",
        ] {
            assert!(detects_in_place_file_edit(&command(text)), "{text:?}");
        }
    }

    #[test]
    fn python_and_node_write_markers_are_detected() {
        for text in [
            "python3 -c \"open('notes.txt').write_text(s)\"",
            "python -c \"open('notes.txt').write_text(s)\"",
            "node -e \"require('fs').writeFileSync('a.js', s)\"",
            "python3 -c \"s=open('f').read().replace('a','b'); open('f','w').write(s)\"",
            r#"python3 -c "s=open('f').read().replace('a','b'); open('f',"w").write(s)""#,
            "python3 -c \"import re; t=re.sub('a','b',s); open('f','w').write(t)\"",
        ] {
            assert!(detects_in_place_file_edit(&command(text)), "{text:?}");
        }
    }

    #[test]
    fn multi_segment_commands_match_any_segment() {
        for text in [
            "echo x | sed -i s/a/b/ notes.txt",
            "true && perl -pi -e 's/a/b/' f",
            "cd x; sed -Ei 's/a/b/' f",
            "echo y\npython3 -c \"s=open('f').read().replace('a','b'); open('f','w').write(s)\"",
            "sed -i s/a/b/ f &",
        ] {
            assert!(detects_in_place_file_edit(&command(text)), "{text:?}");
        }
        assert!(!detects_in_place_file_edit(&command(
            "sed -n p f; grep -i x f"
        )));
    }

    #[test]
    fn a_heredoc_python_rewrite_is_detected() {
        let text = "python3 - <<'EOF'\ns = open('notes.txt').read()\ns = s.replace('a', 'b')\nopen('notes.txt', 'w').write(s)\nEOF";
        assert!(detects_in_place_file_edit(&command(text)));
    }

    #[test]
    fn argv_requests_use_the_space_joined_words() {
        assert!(detects_in_place_file_edit(&argv(&[
            "sed",
            "-i",
            "s/a/b/",
            "notes.txt"
        ])));
        assert!(detects_in_place_file_edit(&argv(&[
            "python3",
            "-c",
            "open('f','w').write_text(s)"
        ])));
        assert!(detects_in_place_file_edit(&argv(&[
            "node",
            "-e",
            "fs.writeFileSync('a.js', s)"
        ])));
        assert!(!detects_in_place_file_edit(&argv(&[
            "python3", "-c", "print(1)"
        ])));
    }

    #[test]
    fn cross_segment_combinations_are_accepted_false_positives() {
        assert!(detects_in_place_file_edit(&command(
            "python3 -c \"print(1)\"; echo \"open('f','w').write_text(s\""
        )));
        assert!(!detects_in_place_file_edit(&command(
            "python3 script.py; echo \"hi\""
        )));
    }

    #[test]
    fn the_negative_list_from_the_spec_is_not_detected() {
        for text in [
            "sed -n '1,5p' f",
            "sed 's/a/b/' f",
            "grep -i x f",
            "git log -i",
            "python3 -c \"print('a'.replace('a','b'))\"",
            "perl -Ilib -e 'print 1'",
            "perl -Mstrict -e 'print 1'",
            "node -e \"console.log('x')\"",
        ] {
            assert!(!detects_in_place_file_edit(&command(text)), "{text:?}");
        }
    }

    #[test]
    fn documented_misses_stay_undetected() {
        for text in [
            "perl -ni -e 'print' f",
            "ruby -i -pe 's/a/b/' f",
            "awk -i inplace '{print}' f",
            "bash -c \"sed -i s/a/b/ f\"",
            "sh -c \"perl -pi -e 's/a/b/' f\"",
            "echo $(sed -i s/a/b/ f)",
            "/usr/bin/python3 -c \"open('f','w').write_text(s)\"",
            "uv run python script.py",
            "env python3 script.py",
            "NAME=1 sed -i s/a/b/ f",
            "sudo sed -i s/a/b/ f",
            "xargs sed -i s/a/b/ f",
        ] {
            assert!(!detects_in_place_file_edit(&command(text)), "{text:?}");
        }
    }

    #[test]
    fn markers_without_an_interpreter_head_do_not_match() {
        for text in [
            "echo \"write_text(\" ; echo \".replace(\"",
            "printf '%s' \"x\"; true",
        ] {
            assert!(!detects_in_place_file_edit(&command(text)), "{text:?}");
        }
        let empty = ShellRequest {
            yield_ms: None,
            persist: None,
            pty: None,
            argv: None,
            command: None,
            cwd: None,
            timeout_ms: None,
            escalate: None,
            wait_for_previous: false,
        };
        assert!(!detects_in_place_file_edit(&empty));
    }

    #[test]
    fn the_guidance_is_the_fixed_constant() {
        assert_eq!(
            IN_PLACE_EDIT_GUIDANCE,
            "Note: this command edits files in place; a missed match changes nothing and still exits 0. Next time use fs.read then fs.edit (exact replacement; a missed or ambiguous match fails with a line hint instead of silently changing nothing) or fs.write."
        );
        assert!(!IN_PLACE_EDIT_GUIDANCE.contains('\n'));
        assert!(IN_PLACE_EDIT_GUIDANCE.contains("fs.read"));
        assert!(IN_PLACE_EDIT_GUIDANCE.contains("fs.edit"));
        assert!(IN_PLACE_EDIT_GUIDANCE.contains("fs.write"));
        assert!(IN_PLACE_EDIT_GUIDANCE.contains("a line hint"));
    }
}
