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

use crate::test_expression::{self, Expr};

/// Every `#[ignore]` test in the workspace.
///
/// Adding an ignored test is a deliberate loss of coverage, so it must be
/// listed here; the gate fails on anything unlisted. The key is
/// `package/<suite binary>::<module path>::<test>`.
const ALLOWED_IGNORED: &[&str] = &[
    "rsia-core/rsia_core_suite::append_only_replay::the_real_87_2_session_keeps_the_original_goal_when_requested",
    "rsia-core/rsia_core_suite::turn_context_golden::print_golden",
    "rsia-daemon/rsia_daemon_suite::shell_user::the_deadline_ends_a_long_command",
    "rsia-provider/rsia_provider_suite::real_endpoint::a_real_endpoint_answers_a_short_request",
    "rsia-provider/rsia_provider_suite::secret_keychain::secret_keychain_real",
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
/// The stage expressions are passed in rather than re-derived here; the gate
/// rejects a `--stage1` or `--stage2` that does not derive from `--naked`
/// (spec 334.2 §2 rule 4), so the filters it validates are the ones `just
/// test` runs.
///
/// Before the three `cargo nextest list` runs it rejects every top-level
/// `tests/*.rs` file that no test target compiles (spec 334.3 §2), so a file
/// that `autotests = false` left out of the list fails the gate instead of
/// silently running nowhere.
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
    let expr = match test_expression::parse(naked) {
        Ok(expr) => expr,
        Err(error) => {
            eprintln!("test-selection: {error}");
            return ExitCode::from(1);
        }
    };
    if let Some(error) = stage_derivation_error(naked, stage1_expression, stage2_expression) {
        eprintln!("test-selection: {error}");
        return ExitCode::from(1);
    }
    let Some(root) = Path::new(env!("CARGO_MANIFEST_DIR")).parent() else {
        eprintln!("test-selection: cannot locate the workspace root");
        return ExitCode::from(1);
    };

    match crate::test_targets::check(root) {
        Ok(violations) if violations.is_empty() => {}
        Ok(violations) => {
            for violation in &violations {
                eprintln!("test-selection: {violation}");
            }
            return ExitCode::from(1);
        }
        Err(error) => {
            eprintln!("test-selection: {error}");
            return ExitCode::from(1);
        }
    }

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

    let allowlist = allowed_ignored();
    match check(&expr, &full, &stage1, &stage2, &allowlist) {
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

/// `Some(message)` when `--stage1` / `--stage2` are not derived from
/// `--naked` (spec 334.2 §2 rule 4).
fn stage_derivation_error(naked: &str, stage1: &str, stage2: &str) -> Option<String> {
    let strip = |value: &str| {
        value
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
    };
    let naked_stripped = strip(naked);
    if strip(stage2) == naked_stripped && strip(stage1) == format!("not({naked_stripped})") {
        return None;
    }
    Some(format!(
        "--stage1/--stage2 must derive from --naked (stage2 == naked, stage1 == not (naked)): naked=`{naked}` stage1=`{stage1}` stage2=`{stage2}`"
    ))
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

fn ignore_key(package: &str, binary: &str, test: &str) -> String {
    format!("{package}/{binary}::{test}")
}

/// The ambiguity error for a bare `binary(...)` name shared by two packages.
fn ambiguity_error(
    package: Option<&str>,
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

/// The pure checks: every leaf is satisfiable in its conjunction scope
/// (spec 334.2 §2 rules 1 and 2), duplicates are qualified, both phases cover
/// every test binary, the phases partition the selected tests, and every
/// ignored test is allowlisted.
pub fn check(
    expr: &Expr,
    full: &[Suite],
    stage1: &[Suite],
    stage2: &[Suite],
    allowlist: &[&str],
) -> Result<Summary, Vec<String>> {
    let mut errors = test_expression::audit(expr, full);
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

    for term in test_expression::binary_terms(expr) {
        if let Some(error) = ambiguity_error(term.package.as_deref(), &term.binary, &names) {
            errors.push(error);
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

    fn naked(expr: &str) -> Expr {
        test_expression::parse(expr).expect("valid expression")
    }

    #[test]
    fn the_stage_expressions_must_derive_from_naked() {
        let naked = "binary(a) or package(p) & test(/^x::/)";
        assert_eq!(
            stage_derivation_error(naked, &format!("not ({naked})"), naked),
            None
        );
        assert_eq!(
            stage_derivation_error(
                naked,
                "not ( binary(a) or package(p) & test(/^x::/) )",
                " binary(a) or package(p) & test(/^x::/) ",
            ),
            None
        );
        for (stage1, stage2) in [
            (format!("not ({naked})"), "binary(a)".to_owned()),
            ("not (binary(a))".to_owned(), naked.to_owned()),
            (naked.to_owned(), naked.to_owned()),
            ("not ()".to_owned(), naked.to_owned()),
        ] {
            let message = stage_derivation_error(naked, &stage1, &stage2).expect("a mismatch");
            assert!(message.contains(naked), "{message}");
            assert!(message.contains(&stage1), "{message}");
            assert!(message.contains(&stage2), "{message}");
        }
    }

    #[test]
    fn run_rejects_a_stage_that_is_not_derived_from_naked() {
        let exit = run(&[
            "--naked".to_owned(),
            "binary(x)".to_owned(),
            "--stage1".to_owned(),
            "not (binary(x))".to_owned(),
            "--stage2".to_owned(),
            "binary(y)".to_owned(),
        ]);
        assert_eq!(exit, ExitCode::from(1));
    }

    #[test]
    fn run_rejects_an_unparsable_naked_expression() {
        let exit = run(&[
            "--naked".to_owned(),
            "test(=name)".to_owned(),
            "--stage1".to_owned(),
            "not (test(=name))".to_owned(),
            "--stage2".to_owned(),
            "test(=name)".to_owned(),
        ]);
        assert_eq!(exit, ExitCode::from(1));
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
        let expr = naked("binary(sandbox_runtime_linux)");
        assert!(check(&expr, &full, &full, &[], &[]).is_ok());
    }

    #[test]
    fn an_unknown_binary_name_is_an_error() {
        let full = vec![suite("rsia-core", "sandbox_cache", &[("t", false, true)])];
        let errors = check(&naked("binary(sadnbox_cache)"), &full, &full, &[], &[]).unwrap_err();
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
        let expr = naked("package(rsia-storage) & binary(turn_context_acceptance)");
        let errors = check(&expr, &full, &full, &[], &[]).unwrap_err();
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
            &naked("binary(turn_context_acceptance)"),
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
        let expr = naked("package(rsia-daemon) & binary(turn_context_acceptance)");
        assert!(check(&expr, &full, &full, &[], &[]).is_ok());
    }

    #[test]
    fn an_unknown_test_name_is_an_error() {
        let full = vec![suite(
            "rsia-daemon",
            "sandbox_proxy",
            &[("delete_stops_the_sessions_proxy", false, true)],
        )];
        let errors = check(
            &naked("test(delete_stops_the_session_proxy)"),
            &full,
            &full,
            &[],
            &[],
        )
        .unwrap_err();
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
        let errors = check(&naked("test(t)"), &full, &[], &[], &[]).unwrap_err();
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
        let errors = check(&naked("test(a)"), &full, &stage1, &stage2, &[]).unwrap_err();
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
        let errors = check(&naked("test(the_real)"), &full, &[], &[], &[]).unwrap_err();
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
        assert!(check(&naked("test(the_real)"), &full, &[], &[], &allowlist).is_ok());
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
        let errors = check(&naked("test(the_real)"), &full, &[], &[], &allowlist).unwrap_err();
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
