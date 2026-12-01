//! Static test-selection gate (p189 §3.1).
//!
//! `nextest --no-tests=fail` only notices a whole phase that selects nothing.
//! It cannot see a `binary(...)` name that no longer exists, a binary covered
//! by neither phase, or a duplicated binary name that silently moves two
//! packages at once. This gate reruns `cargo nextest list` for the workspace
//! and for both phases and checks those properties itself.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::ExitCode;

/// Every `#[ignore]` test in the workspace.
///
/// Adding an ignored test is a deliberate loss of coverage, so it must be
/// listed here; the gate fails on anything unlisted. The key is
/// `package/binary::test`.
const ALLOWED_IGNORED: &[&str] = &[
    "rsia-core/append_only_replay::the_real_87_2_session_keeps_the_original_goal_when_requested",
    "rsia-core/turn_context_golden::print_golden",
    "rsia-daemon/shell_user::the_deadline_ends_a_long_command",
    "rsia-protocol/rsia_protocol::manual::tests::write_manual",
    "rsia-provider/real_endpoint::a_real_endpoint_answers_a_short_request",
    "rsia-provider/secret_keychain::secret_keychain_real",
    "rsia-tui/paste_clipboard::a_rejected_file_reports_itself_and_the_rest_stage",
    "rsia-tui/rsia_tui::view::markdown::tests::perf_20kb_node_parses_within_frame_gate",
];

/// Ignored tests whose whole suite only compiles on macOS.
///
/// `tests/power_assertion_macos.rs` starts with `#![cfg(target_os = "macos")]`,
/// so on Linux `cargo nextest list` reports the suite with zero tests. Listing
/// the entry unconditionally would make the Linux gate report it as stale;
/// scoping it here keeps the macOS gate enforcing it.
const ALLOWED_IGNORED_MACOS: &[&str] =
    &["rsia-daemon/power_assertion_macos::the_caffeinate_assertion_follows_the_work_signal"];

/// The allowlist for the platform this gate runs on.
fn allowed_ignored() -> Vec<&'static str> {
    let mut entries = ALLOWED_IGNORED.to_vec();
    if cfg!(target_os = "macos") {
        entries.extend_from_slice(ALLOWED_IGNORED_MACOS);
    }
    entries
}

/// One nextest test binary (a suite) and the tests it would run.
#[derive(Debug)]
pub struct Suite {
    pub package: String,
    pub binary: String,
    pub tests: Vec<Test>,
}

/// One test case as nextest lists it under one filter.
#[derive(Debug)]
pub struct Test {
    pub name: String,
    pub ignored: bool,
    pub selected: bool,
}

/// One reference parsed out of the `naked` filter expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Term {
    Binary {
        package: Option<String>,
        binary: String,
    },
    Test {
        name: String,
        regex: bool,
    },
}

/// What a passing gate reports.
#[derive(Debug)]
pub struct Summary {
    pub full_selected: usize,
    pub stage1_selected: usize,
    pub stage2_selected: usize,
    pub ignored: usize,
    pub exempt_binaries: usize,
    pub duplicates: Vec<String>,
}

/// `cargo xtask check-test-selection --naked <expr> --stage1 <expr> --stage2 <expr>`.
///
/// The stage expressions are passed in rather than re-derived here, so the
/// gate validates exactly the filters `just test` runs.
pub fn run(args: &[String]) -> ExitCode {
    let (naked, stage1_expression, stage2_expression) = match args {
        [naked_flag, naked, stage1_flag, stage1, stage2_flag, stage2]
            if naked_flag == "--naked"
                && stage1_flag == "--stage1"
                && stage2_flag == "--stage2" =>
        {
            (naked.as_str(), stage1.as_str(), stage2.as_str())
        }
        _ => {
            eprintln!(
                "usage: cargo xtask check-test-selection --naked <expr> --stage1 <expr> --stage2 <expr>"
            );
            return ExitCode::from(2);
        }
    };
    let Some(root) = Path::new(env!("CARGO_MANIFEST_DIR")).parent() else {
        eprintln!("test-selection: cannot locate the workspace root");
        return ExitCode::from(1);
    };

    let lists = (|| {
        let full = nextest_list(root, None)?;
        let stage1 = nextest_list(root, Some(stage1_expression))?;
        let stage2 = nextest_list(root, Some(stage2_expression))?;
        Ok::<_, String>((full, stage1, stage2))
    })();
    let (full, stage1, stage2) = match lists {
        Ok(lists) => lists,
        Err(error) => {
            eprintln!("test-selection: {error}");
            return ExitCode::from(1);
        }
    };

    let terms = parse_terms(naked);
    let allowlist = allowed_ignored();
    match check(&terms, &full, &stage1, &stage2, &allowlist) {
        Ok(summary) => {
            for duplicate in &summary.duplicates {
                println!("test-selection: note: duplicate binary {duplicate}");
            }
            println!(
                "test-selection: full={} stage1={} stage2={} ignored={} exempt-binaries={}",
                summary.full_selected,
                summary.stage1_selected,
                summary.stage2_selected,
                summary.ignored,
                summary.exempt_binaries
            );
            ExitCode::SUCCESS
        }
        Err(errors) => {
            for error in errors {
                eprintln!("test-selection: {error}");
            }
            ExitCode::from(1)
        }
    }
}

/// Run `cargo nextest list --workspace --message-format json`, optionally
/// filtered, and parse the suites it reports.
fn nextest_list(root: &Path, filter: Option<&str>) -> Result<Vec<Suite>, String> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let mut command = std::process::Command::new(cargo);
    command
        .args(["nextest", "list", "--workspace", "--message-format", "json"])
        .current_dir(root);
    if let Some(filter) = filter {
        command.args(["-E", filter]);
    }
    let output = command
        .output()
        .map_err(|error| format!("run `cargo nextest list`: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "`cargo nextest list` failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    parse_list(&String::from_utf8_lossy(&output.stdout))
}

/// Parse nextest's JSON list into suites and test cases.
pub fn parse_list(json: &str) -> Result<Vec<Suite>, String> {
    let value: serde_json::Value =
        serde_json::from_str(json).map_err(|error| format!("parse nextest list json: {error}"))?;
    let Some(suites) = value.get("rust-suites").and_then(|value| value.as_object()) else {
        return Err("nextest list json has no rust-suites object".to_owned());
    };
    let mut parsed = Vec::with_capacity(suites.len());
    for (suite_id, suite) in suites {
        let package = suite
            .get("package-name")
            .and_then(|value| value.as_str())
            .ok_or_else(|| format!("nextest suite {suite_id} has no package-name"))?
            .to_owned();
        let binary = suite
            .get("binary-name")
            .and_then(|value| value.as_str())
            .ok_or_else(|| format!("nextest suite {suite_id} has no binary-name"))?
            .to_owned();
        let mut tests = Vec::new();
        if let Some(testcases) = suite.get("testcases").and_then(|value| value.as_object()) {
            for (name, test) in testcases {
                if test.get("kind").and_then(|value| value.as_str()) != Some("test") {
                    continue;
                }
                let ignored = test
                    .get("ignored")
                    .and_then(|value| value.as_bool())
                    .unwrap_or(false);
                let status = test
                    .get("filter-match")
                    .and_then(|value| value.get("status"))
                    .and_then(|value| value.as_str())
                    .ok_or_else(|| {
                        format!("nextest test {suite_id}::{name} has no filter-match status")
                    })?;
                let selected = match status {
                    "matches" => true,
                    "mismatch" => false,
                    other => {
                        return Err(format!(
                            "nextest test {suite_id}::{name} has unknown filter-match status {other:?}"
                        ));
                    }
                };
                tests.push(Test {
                    name: name.clone(),
                    ignored,
                    selected,
                });
            }
        }
        parsed.push(Suite {
            package,
            binary,
            tests,
        });
    }
    Ok(parsed)
}

/// Extract `binary(...)` and `test(...)` references from the `naked` filter.
///
/// Hand-written on purpose: the gate only needs these two predicates, and a
/// general nextest-expression parser would be more code than the check.
pub fn parse_terms(expression: &str) -> Vec<Term> {
    let mut terms = Vec::new();
    let mut cursor = 0;
    while cursor < expression.len() {
        let next_binary = expression[cursor..]
            .find("binary(")
            .map(|at| (cursor + at, true));
        let next_test = expression[cursor..]
            .find("test(")
            .map(|at| (cursor + at, false));
        let next = match (next_binary, next_test) {
            (Some(binary), Some(test)) => {
                if binary.0 <= test.0 {
                    Some(binary)
                } else {
                    Some(test)
                }
            }
            (Some(binary), None) => Some(binary),
            (None, Some(test)) => Some(test),
            (None, None) => None,
        };
        let Some((start, is_binary)) = next else {
            break;
        };
        let open = start
            + if is_binary {
                "binary(".len()
            } else {
                "test(".len()
            };

        if !is_binary && expression[open..].starts_with('/') {
            let rest = &expression[open + 1..];
            let Some(end) = rest.find('/') else {
                break;
            };
            terms.push(Term::Test {
                name: rest[..end].to_owned(),
                regex: true,
            });
            cursor = open + 1 + end + 1;
            if expression[cursor..].starts_with(')') {
                cursor += 1;
            }
            continue;
        }

        let Some(close) = expression[open..].find(')') else {
            break;
        };
        let inner = expression[open..open + close].trim();
        cursor = open + close + 1;
        if is_binary {
            terms.push(Term::Binary {
                package: package_qualifier(&expression[..start]),
                binary: inner.to_owned(),
            });
        } else {
            terms.push(Term::Test {
                name: inner.to_owned(),
                regex: false,
            });
        }
    }
    terms
}

/// The package name in a `package(<name>) & ` prefix, if there is one.
fn package_qualifier(prefix: &str) -> Option<String> {
    let before_amp = prefix.trim_end().strip_suffix('&')?.trim_end();
    let inner = before_amp.strip_suffix(')')?;
    let open = inner.rfind("package(")?;
    Some(inner[open + "package(".len()..].trim().to_owned())
}

fn ignore_key(package: &str, binary: &str, test: &str) -> String {
    format!("{package}/{binary}::{test}")
}

/// The ambiguity error for a bare `binary(...)` name shared by two packages.
fn ambiguity_error(
    package: Option<&String>,
    binary: &str,
    names: &BTreeMap<&str, BTreeSet<&str>>,
) -> Option<String> {
    if package.is_some() {
        return None;
    }
    let packages = names.get(binary)?;
    if packages.len() < 2 {
        return None;
    }
    Some(format!(
        "ambiguous test binary {binary}: {}; use package(<name>) & binary({binary})",
        packages.iter().copied().collect::<Vec<_>>().join(", ")
    ))
}

/// The pure checks: names exist, duplicates are qualified, both phases cover
/// every test binary, the phases partition the selected tests, and every
/// ignored test is allowlisted.
pub fn check(
    terms: &[Term],
    full: &[Suite],
    stage1: &[Suite],
    stage2: &[Suite],
    allowlist: &[&str],
) -> Result<Summary, Vec<String>> {
    let mut errors = Vec::new();
    let tested: Vec<&Suite> = full
        .iter()
        .filter(|suite| !suite.tests.is_empty())
        .collect();

    let mut names: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for suite in &tested {
        names
            .entry(suite.binary.as_str())
            .or_default()
            .insert(suite.package.as_str());
    }
    let duplicates: Vec<String> = names
        .iter()
        .filter(|(_, packages)| packages.len() > 1)
        .map(|(binary, packages)| {
            format!(
                "{binary} ({})",
                packages.iter().copied().collect::<Vec<_>>().join(", ")
            )
        })
        .collect();

    for term in terms {
        match term {
            Term::Binary { package, binary } => {
                let exists = full.iter().any(|suite| {
                    suite.binary == *binary
                        && package
                            .as_ref()
                            .is_none_or(|package| suite.package == *package)
                });
                if !exists {
                    match package {
                        Some(package) => errors.push(format!(
                            "no such test binary {package}::{binary}; check the spelling in the naked_* groups"
                        )),
                        None => errors.push(format!(
                            "no such test binary {binary}; check the spelling in the naked_* groups"
                        )),
                    }
                } else if let Some(error) = ambiguity_error(package.as_ref(), binary, &names) {
                    errors.push(error);
                }
            }
            Term::Test { name, regex } => {
                if !regex
                    && !tested.iter().any(|suite| {
                        suite
                            .tests
                            .iter()
                            .any(|test| test.name.contains(name.as_str()))
                    })
                {
                    errors.push(format!(
                        "no test name contains {name}; the filter went stale after a rename"
                    ));
                }
            }
        }
    }

    let covered: BTreeSet<(&str, &str)> = stage1
        .iter()
        .chain(stage2.iter())
        .filter(|suite| suite.tests.iter().any(|test| test.selected))
        .map(|suite| (suite.package.as_str(), suite.binary.as_str()))
        .collect();

    let mut exempt_binaries = 0;
    for suite in &tested {
        if covered.contains(&(suite.package.as_str(), suite.binary.as_str())) {
            continue;
        }
        let all_ignored = suite.tests.iter().all(|test| test.ignored);
        let all_allowlisted = suite.tests.iter().all(|test| {
            let key = ignore_key(&suite.package, &suite.binary, &test.name);
            allowlist.contains(&key.as_str())
        });
        if all_ignored && all_allowlisted {
            exempt_binaries += 1;
        } else {
            errors.push(format!(
                "{}::{} is not covered by either stage; add it to a naked_* group or #[ignore] it and allowlist the test",
                suite.package, suite.binary
            ));
        }
    }

    let selected = |suites: &[Suite]| {
        suites
            .iter()
            .flat_map(|suite| &suite.tests)
            .filter(|test| test.selected)
            .count()
    };
    let full_selected = selected(full);
    let stage1_selected = selected(stage1);
    let stage2_selected = selected(stage2);
    if stage1_selected + stage2_selected != full_selected {
        errors.push(format!(
            "selection is not a partition: stage1={stage1_selected} stage2={stage2_selected} full={full_selected}"
        ));
    }

    let ignored: Vec<(&Suite, &Test)> = full
        .iter()
        .flat_map(|suite| {
            suite
                .tests
                .iter()
                .filter(|test| test.ignored)
                .map(move |test| (suite, test))
        })
        .collect();
    for (suite, test) in &ignored {
        let key = ignore_key(&suite.package, &suite.binary, &test.name);
        if !allowlist.contains(&key.as_str()) {
            errors.push(format!(
                "ignored test {key} is not in the allowlist; add it to ALLOWED_IGNORED in xtask/src/test_selection.rs"
            ));
        }
    }
    let ignored_keys: BTreeSet<String> = ignored
        .iter()
        .map(|(suite, test)| ignore_key(&suite.package, &suite.binary, &test.name))
        .collect();
    for key in allowlist {
        if !ignored_keys.contains(*key) {
            errors.push(format!(
                "allowlist entry {key} matches no ignored test; remove it from ALLOWED_IGNORED"
            ));
        }
    }

    if errors.is_empty() {
        Ok(Summary {
            full_selected,
            stage1_selected,
            stage2_selected,
            ignored: ignored.len(),
            exempt_binaries,
            duplicates,
        })
    } else {
        Err(errors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn suite(package: &str, binary: &str, tests: &[(&str, bool, bool)]) -> Suite {
        Suite {
            package: package.to_owned(),
            binary: binary.to_owned(),
            tests: tests
                .iter()
                .map(|(name, ignored, selected)| Test {
                    name: (*name).to_owned(),
                    ignored: *ignored,
                    selected: *selected,
                })
                .collect(),
        }
    }

    fn binary_term(binary: &str) -> Term {
        Term::Binary {
            package: None,
            binary: binary.to_owned(),
        }
    }

    #[test]
    fn parse_terms_reads_bare_qualified_and_regex_terms() {
        let terms = parse_terms(
            "(package(rsia-daemon) & binary(turn_context_acceptance)) or binary(sandbox_cache) or test(/^mcp::(host|http|oauth)::/)",
        );
        assert_eq!(
            terms,
            vec![
                Term::Binary {
                    package: Some("rsia-daemon".to_owned()),
                    binary: "turn_context_acceptance".to_owned(),
                },
                binary_term("sandbox_cache"),
                Term::Test {
                    name: "^mcp::(host|http|oauth)::".to_owned(),
                    regex: true,
                },
            ]
        );
    }

    #[test]
    fn an_empty_test_binary_still_counts_as_existing() {
        // `sandbox_runtime_linux` is cfg'd out on macOS: the suite exists with
        // zero tests, and naming it in `naked` is still valid.
        let empty = Suite {
            package: "rsia-core".to_owned(),
            binary: "sandbox_runtime_linux".to_owned(),
            tests: Vec::new(),
        };
        let full = vec![
            suite("rsia-core", "sandbox_cache", &[("t", false, true)]),
            empty,
        ];
        let term = binary_term("sandbox_runtime_linux");
        assert!(check(&[term], &full, &full, &[], &[]).is_ok());
    }

    #[test]
    fn an_unknown_binary_name_is_an_error() {
        let full = vec![suite("rsia-core", "sandbox_cache", &[("t", false, true)])];
        let errors = check(&[binary_term("sadnbox_cache")], &full, &full, &[], &[]).unwrap_err();
        assert!(
            errors.iter().any(|error| error.contains("sadnbox_cache")),
            "{errors:?}"
        );
    }

    #[test]
    fn an_unknown_qualified_term_is_an_error() {
        let full = vec![suite(
            "rsia-daemon",
            "turn_context_acceptance",
            &[("t", false, true)],
        )];
        let term = Term::Binary {
            package: Some("rsia-storage".to_owned()),
            binary: "turn_context_acceptance".to_owned(),
        };
        let errors = check(&[term], &full, &full, &[], &[]).unwrap_err();
        assert!(
            errors.iter().any(|error| error.contains("rsia-storage")),
            "{errors:?}"
        );
    }

    #[test]
    fn an_unqualified_duplicate_binary_name_is_an_error() {
        let full = vec![
            suite(
                "rsia-daemon",
                "turn_context_acceptance",
                &[("t", false, true)],
            ),
            suite(
                "rsia-storage",
                "turn_context_acceptance",
                &[("t", false, true)],
            ),
        ];
        let errors = check(
            &[binary_term("turn_context_acceptance")],
            &full,
            &full,
            &[],
            &[],
        )
        .unwrap_err();
        assert!(
            errors
                .iter()
                .any(|error| error.contains("ambiguous") && error.contains("package(")),
            "{errors:?}"
        );
    }

    #[test]
    fn a_qualified_duplicate_binary_name_is_accepted() {
        let full = vec![
            suite(
                "rsia-daemon",
                "turn_context_acceptance",
                &[("t", false, true)],
            ),
            suite(
                "rsia-storage",
                "turn_context_acceptance",
                &[("t", false, true)],
            ),
        ];
        let term = Term::Binary {
            package: Some("rsia-daemon".to_owned()),
            binary: "turn_context_acceptance".to_owned(),
        };
        assert!(check(&[term], &full, &full, &[], &[]).is_ok());
    }

    #[test]
    fn an_unknown_test_name_is_an_error() {
        let full = vec![suite(
            "rsia-daemon",
            "sandbox_proxy",
            &[("delete_stops_the_sessions_proxy", false, true)],
        )];
        let term = Term::Test {
            name: "delete_stops_the_session_proxy".to_owned(),
            regex: false,
        };
        let errors = check(&[term], &full, &full, &[], &[]).unwrap_err();
        assert!(
            errors
                .iter()
                .any(|error| error.contains("delete_stops_the_session_proxy")),
            "{errors:?}"
        );
    }

    #[test]
    fn every_binary_with_tests_must_run_in_one_stage() {
        let full = vec![suite("rsia-core", "sandbox_cache", &[("t", false, true)])];
        let errors = check(&[], &full, &[], &[], &[]).unwrap_err();
        assert!(
            errors
                .iter()
                .any(|error| error.contains("sandbox_cache") && error.contains("not covered")),
            "{errors:?}"
        );
    }

    #[test]
    fn the_stages_must_partition_the_selected_tests() {
        let full = vec![suite(
            "rsia-core",
            "sandbox_cache",
            &[("a", false, true), ("b", false, true)],
        )];
        let stage1 = vec![suite("rsia-core", "sandbox_cache", &[("a", false, true)])];
        let stage2 = vec![suite("rsia-core", "sandbox_cache", &[("b", false, false)])];
        let errors = check(&[], &full, &stage1, &stage2, &[]).unwrap_err();
        assert!(
            errors.iter().any(|error| error.contains("partition")),
            "{errors:?}"
        );
    }

    #[test]
    fn an_ignored_test_must_be_allowlisted() {
        let full = vec![suite(
            "rsia-core",
            "append_only_replay",
            &[("the_real", true, false)],
        )];
        let errors = check(&[], &full, &[], &[], &[]).unwrap_err();
        assert!(
            errors.iter().any(|error| error.contains("allowlist")),
            "{errors:?}"
        );
    }

    #[test]
    fn an_allowlisted_ignored_only_binary_is_exempt() {
        let full = vec![suite(
            "rsia-core",
            "append_only_replay",
            &[("the_real", true, false)],
        )];
        let allowlist = ["rsia-core/append_only_replay::the_real"];
        assert!(check(&[], &full, &[], &[], &allowlist).is_ok());
    }

    #[test]
    fn a_stale_allowlist_entry_is_an_error() {
        let full = vec![suite(
            "rsia-core",
            "append_only_replay",
            &[("the_real", true, false)],
        )];
        let allowlist = [
            "rsia-core/append_only_replay::the_real",
            "rsia-core/append_only_replay::removed_test",
        ];
        let errors = check(&[], &full, &[], &[], &allowlist).unwrap_err();
        assert!(
            errors
                .iter()
                .any(|error| error.contains("removed_test") && error.contains("allowlist")),
            "{errors:?}"
        );
    }

    #[test]
    fn the_macos_only_ignored_test_is_scoped_to_the_macos_gate() {
        const MACOS_ONLY: &str =
            "rsia-daemon/power_assertion_macos::the_caffeinate_assertion_follows_the_work_signal";
        assert_eq!(
            allowed_ignored().contains(&MACOS_ONLY),
            cfg!(target_os = "macos")
        );
    }

    #[test]
    fn parse_list_reads_selected_ignored_and_empty_suites() {
        let json = r#"{"rust-suites":{
            "p::b":{"package-name":"p","binary-name":"b","testcases":{
                "a":{"kind":"test","ignored":false,"filter-match":{"status":"matches"}},
                "b":{"kind":"test","ignored":true,"filter-match":{"status":"mismatch"}}}},
            "p::empty":{"package-name":"p","binary-name":"empty","testcases":{}}
        }}"#;
        let suites = parse_list(json).expect("valid nextest json");
        assert_eq!(suites.len(), 2);
        let tests = &suites
            .iter()
            .find(|suite| suite.binary == "b")
            .expect("the b suite")
            .tests;
        assert_eq!(tests.len(), 2);
        assert!(tests.iter().any(|test| test.name == "a" && test.selected));
        assert!(tests.iter().any(|test| test.name == "b" && test.ignored));
    }

    #[test]
    fn parse_list_rejects_a_suite_without_a_package_name() {
        let json = r#"{"rust-suites":{"p::b":{"binary-name":"b","testcases":{}}}}"#;
        let error = parse_list(json).unwrap_err();
        assert!(error.contains("package-name"), "{error}");
    }

    #[test]
    fn parse_list_rejects_an_unknown_filter_status() {
        let json = r#"{"rust-suites":{"p::b":{"package-name":"p","binary-name":"b",
            "testcases":{"t":{"kind":"test","filter-match":{"status":"maybe"}}}}}}"#;
        let error = parse_list(json).unwrap_err();
        assert!(error.contains("unknown filter-match status"), "{error}");
    }
}
