#![allow(dead_code, unused_imports)]
//! Every `rsia` command the README quick start teaches must still parse
//! (spec 74 §8: a doc command that does not match the binary is a bug).

#![cfg(unix)]

use std::path::Path;
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_rsia");

/// The `rsia` command lines inside bash fences, with `<placeholder>` tokens
/// replaced by `x` so clap's `--help` short-circuit covers them too.
fn readme_commands() -> Vec<String> {
    let readme =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../README.md"))
            .unwrap();
    let mut commands = Vec::new();
    let mut in_bash = false;
    for line in readme.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("```bash") {
            in_bash = true;
        } else if trimmed == "```" {
            in_bash = false;
        } else if in_bash && trimmed.starts_with("rsia ") {
            // A trailing `# comment` is README prose for humans, not shell args.
            let command = match trimmed.find(" #") {
                Some(idx) => &trimmed[..idx],
                None => trimmed,
            };
            commands.push(replace_placeholders(command));
        }
    }
    commands
}

/// `<...>` tokens stand for values only the user knows; `x` parses the same.
fn replace_placeholders(line: &str) -> String {
    let mut out = String::new();
    let mut rest = line;
    while let Some(start) = rest.find('<') {
        let Some(end_rel) = rest[start..].find('>') else {
            break;
        };
        let end = start + end_rel;
        out.push_str(&rest[..start]);
        out.push('x');
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    out
}

#[test]
fn every_readme_command_parses() {
    let commands = readme_commands();
    assert!(
        commands.iter().any(|c| c.starts_with("rsia init")),
        "{commands:?}"
    );
    assert!(
        commands.iter().any(|c| c.starts_with("rsia ask")),
        "{commands:?}"
    );
    assert!(
        commands
            .iter()
            .any(|c| c.starts_with("rsia service install")),
        "{commands:?}"
    );
    assert!(
        commands.iter().any(|c| c.starts_with("rsia session list")),
        "{commands:?}"
    );
    assert!(
        commands
            .iter()
            .any(|c| c.starts_with("rsia session attach")),
        "{commands:?}"
    );
    for command in &commands {
        let words: Vec<&str> = command.split_whitespace().collect();
        // The README writes `rsia <command>`; the binary under test IS rsia,
        // so the leading program name is not an argument.
        let output = Command::new(BIN)
            .args(&words[1..])
            .arg("--help")
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(0),
            "command failed: {command}\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
