//! Test files that no test target compiles (spec 334.3 §2, 334.4 §6).
//!
//! A package that sets `autotests = false` stops compiling every top-level
//! `tests/*.rs` file that no `[[test]]` target names and no test entry
//! references, and `cargo nextest list` never reports it. A package whose tests
//! were aggregated into `tests/<suite>/main.rs` has the same hole one level
//! down: cargo discovers `main.rs` but not a sibling `tests/<suite>/foo.rs`
//! that no `mod foo;` line declares. This module reads `cargo metadata
//! --no-deps` and the `tests/` tree of every package and reports both kinds of
//! unwired file.

use std::fmt;
use std::path::{Path, PathBuf};

use crate::metadata::{self, ParseError};

/// One package's test targets, derived from `cargo metadata --no-deps`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageTests {
    pub package: String,
    pub tests_dir: PathBuf,
    pub src_paths: Vec<PathBuf>,
}

/// One aggregated suite's inputs to the unwired-file judgement (spec 334.4 §6).
///
/// `dir` is the suite directory name under `tests/`, `entry_text` is
/// `tests/<dir>/main.rs`, and `files` are the `*.rs` files beside that entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuiteScan {
    pub dir: String,
    pub entry_text: String,
    pub files: Vec<String>,
}

/// One package's inputs to the orphan judgement (spec 334.3 §2, 334.4 §6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageScan {
    pub package: String,
    pub tests_dir: PathBuf,
    pub src_paths: Vec<PathBuf>,
    pub top_level: Vec<String>,
    pub entry_texts: Vec<String>,
    pub suites: Vec<SuiteScan>,
}

/// A test file that no target compiles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    pub package: String,
    /// The file relative to `tests/`: `orphan.rs`, or `<suite>/orphan.rs`.
    pub file: String,
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.file.split_once('/') {
            Some((suite, file)) => write!(
                f,
                "{}: tests/{} is not declared by tests/{}/main.rs; add `mod {};` to that entry",
                self.package,
                self.file,
                suite,
                stem(file)
            ),
            None => write!(
                f,
                "{}: tests/{} is neither a test target nor wired into an entry; add `#[path = \"{}\"] mod <ident>;` to a test entry file, or declare a [[test]] target",
                self.package, self.file, self.file
            ),
        }
    }
}

/// Parses `cargo metadata --format-version 1 --no-deps` output into per-package
/// test targets.
///
/// Pure: the only input is the JSON text (spec 334.3 §2). Every package is
/// returned, including one without a test target, because a package that set
/// `autotests = false` and declared no `[[test]]` target owns orphans.
pub fn parse(json: &str) -> Result<Vec<PackageTests>, ParseError> {
    let root: serde_json::Value =
        serde_json::from_str(json).map_err(|error| ParseError::Json(error.to_string()))?;
    let packages = metadata::as_array(&root, "packages")?;

    let mut result = Vec::with_capacity(packages.len());
    for package in packages {
        let name = metadata::as_str(package, "name", "packages[].name")?;
        let manifest_path = metadata::as_str(package, "manifest_path", "packages[].manifest_path")?;
        let manifest_dir = Path::new(manifest_path).parent().ok_or_else(|| {
            metadata::invalid_shape("packages[].manifest_path", "a path with a parent directory")
        })?;
        let targets = metadata::as_array(package, "targets")?;

        let mut src_paths = Vec::new();
        for target in targets {
            let kind = metadata::as_array(target, "kind")?;
            let mut is_test = false;
            for entry in kind {
                match entry.as_str() {
                    Some("test") => is_test = true,
                    Some(_) => {}
                    None => {
                        return Err(metadata::invalid_shape("targets[].kind[]", "string"));
                    }
                }
            }
            let src_path = metadata::as_str(target, "src_path", "targets[].src_path")?;
            if is_test {
                src_paths.push(PathBuf::from(src_path));
            }
        }

        result.push(PackageTests {
            package: name.to_string(),
            tests_dir: manifest_dir.join("tests"),
            src_paths,
        });
    }
    Ok(result)
}

/// True when `entry_text` wires `file_name` in the canonical form
/// `#[path = "<file_name>"] mod <ident>;` (spec 334.3 §2).
///
/// The line must hold the attribute and the `mod` declaration together, with
/// no visibility and nothing else on it, and the nearest non-blank line above
/// it must not be an attribute, so a `#[cfg(...)]`-gated wiring does not count.
#[must_use]
pub fn wired(entry_text: &str, file_name: &str) -> bool {
    let mut previous: Option<&str> = None;
    for line in entry_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(target) = wiring_target(trimmed) {
            let gated = previous.is_some_and(|line| line.starts_with("#["));
            if target == file_name && !gated {
                return true;
            }
        }
        previous = Some(trimmed);
    }
    false
}

/// True when `entry_text` declares `stem` as a module of the suite:
/// `mod <stem>;`, `pub mod <stem>;`, or the raw `mod r#<stem>;` form.
///
/// The declaration must be alone on its line and end with a semicolon, so a
/// commented-out line or an inline `mod <stem> { … }` block does not count.
#[must_use]
pub fn declares(entry_text: &str, stem: &str) -> bool {
    let raw = format!("r#{stem}");
    entry_text.lines().any(|line| {
        let rest = line.trim();
        let rest = rest.strip_prefix("pub ").unwrap_or(rest);
        let Some(rest) = rest.strip_prefix("mod ") else {
            return false;
        };
        let Some(ident) = rest.strip_suffix(';') else {
            return false;
        };
        let ident = ident.trim();
        ident == stem || ident == raw
    })
}

/// Files that no target compiles, sorted by package then file (spec 334.3 §3).
///
/// A top-level file passes when it is itself a test target's `src_path`, or
/// when one of this package's test entries wires it. A file beside an aggregated
/// suite entry passes when that entry declares it with a `mod` line.
#[must_use]
pub fn violations(scans: &[PackageScan]) -> Vec<Violation> {
    let mut violations = Vec::new();
    for scan in scans {
        for file in &scan.top_level {
            let path = scan.tests_dir.join(file);
            if scan.src_paths.contains(&path) {
                continue;
            }
            if scan.entry_texts.iter().any(|text| wired(text, file)) {
                continue;
            }
            violations.push(Violation {
                package: scan.package.clone(),
                file: file.clone(),
            });
        }
        for suite in &scan.suites {
            for file in &suite.files {
                if declares(&suite.entry_text, stem(file)) {
                    continue;
                }
                violations.push(Violation {
                    package: scan.package.clone(),
                    file: format!("{}/{}", suite.dir, file),
                });
            }
        }
    }
    violations.sort_by(|left, right| {
        (left.package.as_str(), left.file.as_str())
            .cmp(&(right.package.as_str(), right.file.as_str()))
    });
    violations
}

/// Runs the orphan judgement over the workspace under `root`.
///
/// This is the only impure part: it runs `cargo metadata --no-deps`, reads the
/// top-level `tests/*.rs` names of every package and the text of every test
/// entry. `root` only shortens the paths in error messages.
pub fn check(root: &Path) -> Result<Vec<Violation>, String> {
    let json = metadata::load_json().map_err(|error| format!("{error}"))?;
    let packages = parse(&json).map_err(|error| format!("metadata parse error: {error}"))?;

    let mut scans = Vec::with_capacity(packages.len());
    for package in packages {
        let top_level = top_level_files(&package.tests_dir, root)?;
        let mut entry_texts = Vec::with_capacity(package.src_paths.len());
        for src_path in &package.src_paths {
            let text = std::fs::read_to_string(src_path).map_err(|error| {
                format!("failed to read `{}`: {error}", display(root, src_path))
            })?;
            entry_texts.push(text);
        }
        let suites = suite_scans(&package.tests_dir, root)?;
        scans.push(PackageScan {
            package: package.package,
            tests_dir: package.tests_dir,
            src_paths: package.src_paths,
            top_level,
            entry_texts,
            suites,
        });
    }
    Ok(violations(&scans))
}

/// The file name of a canonical wiring line, if `line` is one.
fn wiring_target(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("#[path = \"")?;
    let (target, rest) = rest.split_once("\"] mod ")?;
    let ident = rest.strip_suffix(';')?;
    if !is_ident(ident) {
        return None;
    }
    let target = target.strip_prefix("./").unwrap_or(target);
    if target.is_empty() || target.contains(['/', '\\']) || !target.ends_with(".rs") {
        return None;
    }
    Some(target)
}

/// A Rust identifier, optionally a raw one (`r#type`).
fn is_ident(text: &str) -> bool {
    let text = text.strip_prefix("r#").unwrap_or(text);
    let mut chars = text.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() || first == '_' => {}
        _ => return false,
    }
    chars.all(|character| character.is_ascii_alphanumeric() || character == '_')
}

/// The `*.rs` files directly under `tests_dir`; a missing directory is empty.
fn top_level_files(tests_dir: &Path, root: &Path) -> Result<Vec<String>, String> {
    let entries = match std::fs::read_dir(tests_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(format!(
                "failed to read `{}`: {error}",
                display(root, tests_dir)
            ));
        }
    };

    let mut files = Vec::new();
    for entry in entries {
        let entry = entry
            .map_err(|error| format!("failed to read `{}`: {error}", display(root, tests_dir)))?;
        let path = entry.path();
        let is_file = entry
            .file_type()
            .map(|kind| kind.is_file())
            .map_err(|error| format!("failed to read `{}`: {error}", display(root, &path)))?;
        if is_file
            && path.extension().is_some_and(|extension| extension == "rs")
            && let Some(name) = path.file_name().and_then(|name| name.to_str())
        {
            files.push(name.to_string());
        }
    }
    files.sort();
    Ok(files)
}

/// The stem of an `*.rs` file name (`foo.rs` becomes `foo`).
fn stem(file: &str) -> &str {
    file.strip_suffix(".rs").unwrap_or(file)
}

/// Every aggregated suite under `tests_dir`: a directory holding `main.rs` is a
/// cargo test target, and its sibling `*.rs` files are the modules it declares.
fn suite_scans(tests_dir: &Path, root: &Path) -> Result<Vec<SuiteScan>, String> {
    let entries = match std::fs::read_dir(tests_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(format!(
                "failed to read `{}`: {error}",
                display(root, tests_dir)
            ));
        }
    };

    let mut suites = Vec::new();
    for entry in entries {
        let entry = entry
            .map_err(|error| format!("failed to read `{}`: {error}", display(root, tests_dir)))?;
        let dir = entry.path();
        let is_dir = entry
            .file_type()
            .map(|kind| kind.is_dir())
            .map_err(|error| format!("failed to read `{}`: {error}", display(root, &dir)))?;
        if !is_dir || !dir.join("main.rs").is_file() {
            continue;
        }
        let Some(name) = dir.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let entry_path = dir.join("main.rs");
        let entry_text = std::fs::read_to_string(&entry_path)
            .map_err(|error| format!("failed to read `{}`: {error}", display(root, &entry_path)))?;
        let files = top_level_files(&dir, root)?
            .into_iter()
            .filter(|file| file != "main.rs")
            .collect();
        suites.push(SuiteScan {
            dir: name.to_string(),
            entry_text,
            files,
        });
    }
    suites.sort_by(|left, right| left.dir.cmp(&right.dir));
    Ok(suites)
}

/// `path` relative to `root` when it is inside it, for error messages.
fn display(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .display()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metadata_json(packages: &str) -> String {
        format!("{{\"packages\":[{packages}]}}")
    }

    fn scan(
        package: &str,
        src_paths: &[&str],
        top_level: &[&str],
        entry_texts: &[&str],
    ) -> PackageScan {
        PackageScan {
            package: package.to_string(),
            tests_dir: PathBuf::from(format!("/ws/{package}/tests")),
            src_paths: src_paths.iter().map(PathBuf::from).collect(),
            top_level: top_level.iter().map(|file| (*file).to_string()).collect(),
            entry_texts: entry_texts.iter().map(|text| (*text).to_string()).collect(),
            suites: Vec::new(),
        }
    }

    fn scan_suite(package: &str, dir: &str, entry_text: &str, files: &[&str]) -> PackageScan {
        let mut scan = scan(package, &[], &[], &[]);
        scan.suites.push(SuiteScan {
            dir: dir.to_string(),
            entry_text: entry_text.to_string(),
            files: files.iter().map(|file| (*file).to_string()).collect(),
        });
        scan
    }

    #[test]
    fn declares_accepts_a_plain_and_a_raw_module_line() {
        assert!(declares("mod one;\n", "one"));
        assert!(declares("pub mod one;\n", "one"));
        assert!(declares("mod r#override;\n", "override"));
    }

    #[test]
    fn declares_rejects_a_commented_or_inline_module() {
        assert!(!declares("// mod one;\n", "one"));
        assert!(!declares("mod one { }\n", "one"));
        assert!(!declares("mod one; // later\n", "one"));
        assert!(!declares("mod two;\n", "one"));
    }

    #[test]
    fn violations_report_an_undeclared_suite_file() {
        let violations = violations(&[scan_suite(
            "alpha",
            "alpha_suite",
            "mod one;\n",
            &["two.rs"],
        )]);
        assert_eq!(
            violations,
            vec![Violation {
                package: "alpha".to_string(),
                file: "alpha_suite/two.rs".to_string(),
            }]
        );
        assert_eq!(
            violations[0].to_string(),
            "alpha: tests/alpha_suite/two.rs is not declared by tests/alpha_suite/main.rs; add `mod two;` to that entry"
        );
    }

    #[test]
    fn violations_accept_a_declared_suite_file() {
        let violations = violations(&[scan_suite(
            "alpha",
            "alpha_suite",
            "mod one;\nmod r#override;\n",
            &["one.rs", "override.rs"],
        )]);
        assert!(violations.is_empty());
    }

    #[test]
    fn parse_reads_name_manifest_path_and_test_targets() {
        let json = metadata_json(
            r#"{"name":"alpha","manifest_path":"/ws/crates/alpha/Cargo.toml","targets":[
                 {"kind":["lib"],"src_path":"/ws/crates/alpha/src/lib.rs"},
                 {"kind":["test"],"src_path":"/ws/crates/alpha/tests/one.rs"},
                 {"kind":["test"],"src_path":"/ws/crates/alpha/tests/two.rs"}]}"#,
        );
        let parsed = parse(&json).expect("metadata parses");
        assert_eq!(
            parsed,
            vec![PackageTests {
                package: "alpha".to_string(),
                tests_dir: PathBuf::from("/ws/crates/alpha/tests"),
                src_paths: vec![
                    PathBuf::from("/ws/crates/alpha/tests/one.rs"),
                    PathBuf::from("/ws/crates/alpha/tests/two.rs"),
                ],
            }]
        );
    }

    #[test]
    fn parse_keeps_a_package_without_test_targets() {
        let json = metadata_json(
            r#"{"name":"beta","manifest_path":"/ws/crates/beta/Cargo.toml","targets":[]}"#,
        );
        let parsed = parse(&json).expect("metadata parses");
        assert_eq!(
            parsed,
            vec![PackageTests {
                package: "beta".to_string(),
                tests_dir: PathBuf::from("/ws/crates/beta/tests"),
                src_paths: Vec::new(),
            }]
        );
    }

    #[test]
    fn parse_skips_targets_whose_kind_is_not_test() {
        let json = metadata_json(
            r#"{"name":"gamma","manifest_path":"/ws/crates/gamma/Cargo.toml","targets":[
                 {"kind":["lib","rlib"],"src_path":"/ws/crates/gamma/src/lib.rs"},
                 {"kind":["bin"],"src_path":"/ws/crates/gamma/src/main.rs"},
                 {"kind":["bench"],"src_path":"/ws/crates/gamma/benches/run.rs"}]}"#,
        );
        let parsed = parse(&json).expect("metadata parses");
        assert!(parsed[0].src_paths.is_empty());
    }

    #[test]
    fn parse_rejects_a_missing_packages_array() {
        assert_eq!(
            parse("{}").unwrap_err(),
            ParseError::MissingField("packages")
        );
    }

    #[test]
    fn parse_rejects_a_missing_manifest_path() {
        let json = metadata_json(r#"{"name":"alpha","targets":[]}"#);
        assert_eq!(
            parse(&json).unwrap_err(),
            ParseError::MissingField("packages[].manifest_path")
        );
    }

    #[test]
    fn parse_rejects_a_missing_targets_array() {
        let json = metadata_json(r#"{"name":"alpha","manifest_path":"/ws/alpha/Cargo.toml"}"#);
        assert_eq!(
            parse(&json).unwrap_err(),
            ParseError::MissingField("targets")
        );
    }

    #[test]
    fn parse_rejects_a_non_string_kind_element() {
        let json = metadata_json(
            r#"{"name":"alpha","manifest_path":"/ws/alpha/Cargo.toml","targets":[
                 {"kind":["test",7],"src_path":"/ws/alpha/tests/one.rs"}]}"#,
        );
        assert_eq!(
            parse(&json).unwrap_err(),
            ParseError::InvalidShape {
                path: "targets[].kind[]".to_string(),
                expected: "string",
            }
        );
    }

    #[test]
    fn parse_rejects_a_missing_src_path() {
        let json = metadata_json(
            r#"{"name":"alpha","manifest_path":"/ws/alpha/Cargo.toml","targets":[
                 {"kind":["test"]}]}"#,
        );
        assert_eq!(
            parse(&json).unwrap_err(),
            ParseError::MissingField("targets[].src_path")
        );
    }

    #[test]
    fn parse_rejects_invalid_json() {
        assert!(matches!(parse("{not json"), Err(ParseError::Json(_))));
    }

    #[test]
    fn wired_accepts_the_canonical_line() {
        assert!(wired(
            "#![allow(clippy::expect_used)]\n\n#[path = \"one.rs\"] mod one;\n",
            "one.rs"
        ));
    }

    #[test]
    fn wired_accepts_a_leading_dot_slash() {
        assert!(wired("#[path = \"./one.rs\"] mod one;\n", "one.rs"));
    }

    #[test]
    fn wired_accepts_a_raw_identifier() {
        assert!(wired(
            "#[path = \"override.rs\"] mod r#override;\n",
            "override.rs"
        ));
    }

    #[test]
    fn wired_accepts_a_line_after_a_plain_comment() {
        assert!(wired(
            "// shared fixtures live in support\n#[path = \"one.rs\"] mod one;\n",
            "one.rs"
        ));
    }

    #[test]
    fn wired_rejects_a_visibility_modifier() {
        assert!(!wired("#[path = \"one.rs\"] pub mod one;\n", "one.rs"));
        assert!(!wired(
            "#[path = \"one.rs\"] pub(crate) mod one;\n",
            "one.rs"
        ));
    }

    #[test]
    fn wired_rejects_a_split_across_two_lines() {
        assert!(!wired("#[path = \"one.rs\"]\nmod one;\n", "one.rs"));
    }

    #[test]
    fn wired_rejects_a_trailing_comment() {
        assert!(!wired(
            "#[path = \"one.rs\"] mod one; // fixture\n",
            "one.rs"
        ));
    }

    #[test]
    fn wired_rejects_an_attribute_line_above() {
        assert!(!wired(
            "#[cfg(target_os = \"macos\")]\n#[path = \"one.rs\"] mod one;\n",
            "one.rs"
        ));
    }

    #[test]
    fn wired_rejects_a_directory_component() {
        assert!(!wired(
            "#[path = \"support/fake_daemon.rs\"] mod fake_daemon;\n",
            "fake_daemon.rs"
        ));
        assert!(!wired("#[path = \"../tests/one.rs\"] mod one;\n", "one.rs"));
    }

    #[test]
    fn wired_rejects_a_bare_mod_declaration() {
        assert!(!wired("mod one;\n", "one.rs"));
        assert!(!wired("pub mod one;\n", "one.rs"));
    }

    #[test]
    fn wired_rejects_an_include_macro() {
        assert!(!wired("include!(\"one.rs\");\n", "one.rs"));
    }

    #[test]
    fn wired_rejects_a_different_file_name() {
        assert!(!wired("#[path = \"two.rs\"] mod two;\n", "one.rs"));
    }

    #[test]
    fn violations_report_an_unwired_file() {
        let violations = violations(&[scan(
            "alpha",
            &[],
            &["orphan.rs"],
            &["#[path = \"other.rs\"] mod other;\n"],
        )]);
        assert_eq!(
            violations,
            vec![Violation {
                package: "alpha".to_string(),
                file: "orphan.rs".to_string(),
            }]
        );
        assert_eq!(
            violations[0].to_string(),
            "alpha: tests/orphan.rs is neither a test target nor wired into an entry; add `#[path = \"orphan.rs\"] mod <ident>;` to a test entry file, or declare a [[test]] target"
        );
    }

    #[test]
    fn violations_accept_a_test_target() {
        let violations =
            violations(&[scan("alpha", &["/ws/alpha/tests/one.rs"], &["one.rs"], &[])]);
        assert!(violations.is_empty());
    }

    #[test]
    fn violations_reject_a_target_in_a_subdirectory_with_the_same_name() {
        let violations = violations(&[scan(
            "alpha",
            &["/ws/alpha/tests/support/one.rs"],
            &["one.rs"],
            &[],
        )]);
        assert_eq!(violations.len(), 1);
    }

    #[test]
    fn violations_accept_a_wired_file() {
        let violations = violations(&[scan(
            "alpha",
            &["/ws/alpha/tests/suite.rs"],
            &["one.rs"],
            &["#[path = \"one.rs\"] mod one;\n"],
        )]);
        assert!(violations.is_empty());
    }

    #[test]
    fn violations_sort_by_package_then_file() {
        let violations = violations(&[
            scan("beta", &[], &["z.rs", "a.rs"], &[]),
            scan("alpha", &[], &["b.rs"], &[]),
        ]);
        assert_eq!(
            violations
                .iter()
                .map(|violation| format!("{}/{}", violation.package, violation.file))
                .collect::<Vec<_>>(),
            vec!["alpha/b.rs", "beta/a.rs", "beta/z.rs"]
        );
    }

    #[test]
    fn violations_ignore_a_reference_in_another_packages_entry() {
        let violations = violations(&[
            scan("alpha", &[], &["shared.rs"], &[]),
            scan("beta", &[], &[], &["#[path = \"shared.rs\"] mod shared;\n"]),
        ]);
        assert_eq!(
            violations,
            vec![Violation {
                package: "alpha".to_string(),
                file: "shared.rs".to_string(),
            }]
        );
    }

    #[test]
    fn violations_report_every_top_level_file_of_a_package_without_targets() {
        let violations = violations(&[scan("alpha", &[], &["one.rs", "two.rs"], &[])]);
        assert_eq!(violations.len(), 2);
    }
}
