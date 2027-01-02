//! Test selection filter expressions (spec 334.2 §2).
//!
//! The gate parses the `naked` filter `just test` runs into an expression tree
//! and evaluates every leaf in its conjunction context, so a stale, ambiguous
//! or over-matching term fails the gate instead of silently moving tests
//! between the two phases.

use crate::test_selection::Suite;

/// One node of the selection filter (spec 334.2 §2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr {
    /// `package(<name>)`.
    Package(String),
    /// `binary(<name>)`.
    Binary(String),
    /// `test(<substring>)` or `test(/<regex>/)`.
    Test(TestMatch),
    /// A conjunction: every atom narrows the scope of the next one.
    And(Vec<Expr>),
    /// A disjunction: every branch is audited in the incoming scope.
    Or(Vec<Expr>),
}

/// The argument of a `test(...)` atom (spec 334.2 §2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TestMatch {
    /// `test(<substring>)`: a plain substring of the test name.
    Substring(String),
    /// `test(/<regex>/)`: an unanchored regex over the test name.
    Regex(String),
}

/// One `binary(<name>)` leaf with the package qualifier of its conjunction
/// (spec 334.2 §2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinaryTerm {
    /// The first `package(<name>)` of the enclosing conjunction, if any.
    pub package: Option<String>,
    /// The binary name.
    pub binary: String,
}

/// Parse the hand-written filter grammar (spec 334.2 §2 rules 3 and 4).
///
/// `expr := branch ('or' branch)*`; `branch := atom ('&' atom)*`;
/// `atom := package(<name>) | binary(<name>) | test(<substring>) |
/// test(/<regex>/) | '(' expr ')'`. Anything outside that whitelist fails with
/// the byte offset and the unconsumed remainder.
pub fn parse(expression: &str) -> Result<Expr, String> {
    let mut parser = Parser {
        input: expression,
        cursor: 0,
    };
    let expr = parser.expression()?;
    parser.skip_whitespace();
    if parser.cursor < expression.len() {
        return Err(parser.error("unexpected trailing input"));
    }
    Ok(expr)
}

/// Check every leaf of `expr` in its conjunction context (spec 334.2 §2
/// rules 1 and 2).
#[must_use]
pub fn audit(expr: &Expr, suites: &[Suite]) -> Vec<String> {
    let scope: Vec<&Suite> = suites.iter().collect();
    let mut errors = Vec::new();
    audit_expr(expr, &scope, &mut errors);
    errors
}

/// Every `binary(...)` leaf with the package qualifier of its conjunction
/// (spec 334.2 §2).
#[must_use]
pub fn binary_terms(expr: &Expr) -> Vec<BinaryTerm> {
    let mut terms = Vec::new();
    collect_binary_terms(expr, None, &mut terms);
    terms
}

struct Parser<'a> {
    input: &'a str,
    cursor: usize,
}

impl<'a> Parser<'a> {
    fn rest(&self) -> &'a str {
        &self.input[self.cursor..]
    }

    fn skip_whitespace(&mut self) {
        let trimmed = self.rest().trim_start();
        self.cursor = self.input.len() - trimmed.len();
    }

    fn error(&self, reason: &str) -> String {
        self.error_at(self.cursor, reason)
    }

    fn error_at(&self, offset: usize, reason: &str) -> String {
        format!(
            "invalid test expression at byte {offset}: {reason}; remaining: {}",
            &self.input[offset..]
        )
    }

    fn starts_keyword(&self, keyword: &str) -> bool {
        let rest = self.rest();
        rest.starts_with(keyword)
            && !rest[keyword.len()..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
    }

    fn eat_keyword(&mut self, keyword: &str) -> bool {
        if self.starts_keyword(keyword) {
            self.cursor += keyword.len();
            true
        } else {
            false
        }
    }

    fn expression(&mut self) -> Result<Expr, String> {
        let mut branches = vec![self.branch()?];
        loop {
            self.skip_whitespace();
            if self.eat_keyword("or") {
                branches.push(self.branch()?);
                continue;
            }
            if self.rest().starts_with('|') {
                return Err(self.error("use `or` instead of `|`"));
            }
            if self.starts_keyword("and") {
                return Err(self.error("use `&` instead of `and`"));
            }
            break;
        }
        if branches.len() == 1 {
            Ok(branches.remove(0))
        } else {
            Ok(Expr::Or(branches))
        }
    }

    fn branch(&mut self) -> Result<Expr, String> {
        let mut atoms = vec![self.atom()?];
        loop {
            self.skip_whitespace();
            if self.rest().starts_with('&') {
                self.cursor += 1;
                atoms.push(self.atom()?);
                continue;
            }
            break;
        }
        if atoms.len() == 1 {
            Ok(atoms.remove(0))
        } else {
            Ok(Expr::And(atoms))
        }
    }

    fn atom(&mut self) -> Result<Expr, String> {
        self.skip_whitespace();
        let start = self.cursor;
        let rest = self.rest();
        if rest.is_empty() {
            let reason = if self.input.trim().is_empty() {
                "empty test expression"
            } else {
                "expected an atom"
            };
            return Err(self.error(reason));
        }
        if rest.starts_with('(') {
            self.cursor += 1;
            let inner = self.expression()?;
            self.skip_whitespace();
            if !self.rest().starts_with(')') {
                return Err(self.error_at(start, "expected `)` to close the group"));
            }
            self.cursor += 1;
            return Ok(inner);
        }
        if rest.starts_with(')') {
            return Err(self.error("unexpected `)`"));
        }
        let name_len = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(rest.len());
        if name_len > 0 && rest[name_len..].starts_with('(') {
            let name = &rest[..name_len];
            self.cursor = start + name_len + 1;
            return match name {
                "package" => Ok(Expr::Package(self.call_argument(start, "package")?)),
                "binary" => Ok(Expr::Binary(self.call_argument(start, "binary")?)),
                "test" => self.test_atom(start),
                other => Err(self.error_at(
                    start,
                    &format!(
                        "unsupported filter form `{other}(...)`; allowed forms are package(<name>), binary(<name>), test(<substring>), test(/<regex>/)"
                    ),
                )),
            };
        }
        Err(self.error("expected an atom"))
    }

    fn call_argument(&mut self, start: usize, form: &str) -> Result<String, String> {
        let rest = self.rest();
        let Some(close) = rest.find(')') else {
            return Err(self.error_at(start, &format!("unterminated {form}(...)")));
        };
        let raw = &rest[..close];
        if raw.contains('(') {
            return Err(self.error_at(start, &format!("unexpected `(` inside {form}(...)")));
        }
        let value = raw.trim();
        if value.is_empty() {
            return Err(self.error_at(start, &format!("empty {form} argument")));
        }
        if let Some(first @ ('=' | '~')) = value.chars().next() {
            return Err(self.error_at(
                start,
                &format!("{form} argument must not start with `{first}`"),
            ));
        }
        self.cursor += close + 1;
        Ok(value.to_owned())
    }

    fn test_atom(&mut self, start: usize) -> Result<Expr, String> {
        let rest = self.rest();
        if let Some(inner) = rest.strip_prefix('/') {
            let Some(end) = inner.find('/') else {
                return Err(self.error_at(start, "unterminated test(/.../) regex"));
            };
            let pattern = &inner[..end];
            self.cursor += end + 2;
            self.skip_whitespace();
            if !self.rest().starts_with(')') {
                return Err(self.error_at(start, "expected `)` after test(/.../) regex"));
            }
            self.cursor += 1;
            return Ok(Expr::Test(TestMatch::Regex(pattern.to_owned())));
        }
        Ok(Expr::Test(TestMatch::Substring(
            self.call_argument(start, "test")?,
        )))
    }
}

fn audit_expr<'a>(expr: &Expr, scope: &[&'a Suite], errors: &mut Vec<String>) -> Vec<&'a Suite> {
    match expr {
        Expr::Package(package) => {
            let narrowed: Vec<&Suite> = scope
                .iter()
                .copied()
                .filter(|suite| suite.package == *package)
                .collect();
            if narrowed.is_empty() {
                errors.push(format!(
                    "package({package}) matches no suite in scope {}",
                    describe_scope(scope)
                ));
            }
            narrowed
        }
        Expr::Binary(binary) => {
            let narrowed: Vec<&Suite> = scope
                .iter()
                .copied()
                .filter(|suite| suite.binary == *binary)
                .collect();
            if narrowed.is_empty() {
                errors.push(format!(
                    "binary({binary}) matches no suite in scope {}",
                    describe_scope(scope)
                ));
            }
            narrowed
        }
        Expr::Test(TestMatch::Substring(substring)) => {
            let narrowed: Vec<&Suite> = scope
                .iter()
                .copied()
                .filter(|suite| {
                    suite
                        .tests
                        .iter()
                        .any(|test| test.name.contains(substring.as_str()))
                })
                .collect();
            if narrowed.is_empty() {
                errors.push(format!(
                    "test({substring}) matches no test in scope {}",
                    describe_scope(scope)
                ));
            }
            narrowed
        }
        Expr::Test(TestMatch::Regex(pattern)) => {
            let regex = match regex::Regex::new(pattern) {
                Ok(regex) => regex,
                Err(error) => {
                    errors.push(format!("test(/{pattern}/) is not a valid regex: {error}"));
                    return Vec::new();
                }
            };
            let narrowed: Vec<&Suite> = scope
                .iter()
                .copied()
                .filter(|suite| suite.tests.iter().any(|test| regex.is_match(&test.name)))
                .collect();
            if narrowed.is_empty() {
                errors.push(format!(
                    "test(/{pattern}/) matches no test in scope {}",
                    describe_scope(scope)
                ));
            } else {
                let mut packages: Vec<&str> = narrowed
                    .iter()
                    .map(|suite| suite.package.as_str())
                    .collect();
                packages.sort_unstable();
                packages.dedup();
                if packages.len() > 1 {
                    errors.push(format!(
                        "test(/{pattern}/) matches tests in {} packages ({}); add package(<name>) to the conjunction",
                        packages.len(),
                        packages.join(", ")
                    ));
                }
            }
            narrowed
        }
        Expr::And(atoms) => {
            let mut current: Vec<&Suite> = scope.to_vec();
            for atom in atoms {
                current = audit_expr(atom, &current, errors);
            }
            current
        }
        Expr::Or(branches) => {
            let mut union: Vec<&Suite> = Vec::new();
            for branch in branches {
                for suite in audit_expr(branch, scope, errors) {
                    if !union
                        .iter()
                        .any(|seen| seen.package == suite.package && seen.binary == suite.binary)
                    {
                        union.push(suite);
                    }
                }
            }
            union
        }
    }
}

fn describe_scope(scope: &[&Suite]) -> String {
    let mut entries: Vec<String> = scope
        .iter()
        .map(|suite| format!("{}/{}", suite.package, suite.binary))
        .collect();
    entries.sort();
    entries.dedup();
    if entries.is_empty() {
        return "(empty)".to_owned();
    }
    let total = entries.len();
    entries.truncate(8);
    let mut text = format!("[{}]", entries.join(", "));
    if total > 8 {
        text.push_str(&format!(" (+{} more)", total - 8));
    }
    text
}

fn collect_binary_terms(expr: &Expr, package: Option<&str>, terms: &mut Vec<BinaryTerm>) {
    match expr {
        Expr::Package(_) | Expr::Test(_) => {}
        Expr::Binary(binary) => terms.push(BinaryTerm {
            package: package.map(str::to_owned),
            binary: binary.clone(),
        }),
        Expr::And(atoms) => {
            let context = package.or_else(|| atoms.iter().find_map(first_package));
            for atom in atoms {
                collect_binary_terms(atom, context, terms);
            }
        }
        Expr::Or(branches) => {
            for branch in branches {
                collect_binary_terms(branch, package, terms);
            }
        }
    }
}

fn first_package(expr: &Expr) -> Option<&str> {
    match expr {
        Expr::Package(package) => Some(package.as_str()),
        Expr::And(atoms) => atoms.iter().find_map(first_package),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_selection::Test;

    const NAKED: &str = "binary(sandbox_execution) or binary(sandbox_probe) or binary(sandbox_selftest) or binary(sandbox_shell) or binary(workspace_bounded_shell) or binary(sandbox_root_read) or binary(sandbox_rebind) or binary(sandbox_runtime_linux) or binary(sandbox_runtime_macos) or binary(sandbox_credential_forwarding) or binary(sandbox_ssh) or binary(host_ssh_contract) or binary(git_push_host_ssh) or binary(git_fetch_host_ssh) or binary(git_host_discovery) or binary(permission_acceptance) or binary(permission_rules) or binary(shell_user) or (package(rsia-daemon) & binary(turn_context_acceptance)) or binary(turn_tooling) or binary(sandbox_proxy) or binary(sandbox_proxy_upstream) or binary(sandbox_session_policies) or binary(sandbox_proxy_acceptance) or binary(sandbox_connect_cli) or binary(mcp_http) or binary(mcp_http_process) or binary(mcp_oauth) or binary(oauth_login) or binary(oauth_tokens) or binary(provider_oauth_cli) or test(delete_stops_the_sessions_proxy) or test(a_stalled_upstream_fails_the_handshake_bound) or test(security_status_uses_the_attached_sessions_snapshot) or test(a_second_ensure_returns_the_running_proxy) or test(the_proxy_denial_leg_waits_for_the_configured_timeout) or test(an_unreachable_proxy_reports_the_unreachable_detail) or test(/^mcp::(host|http|oauth)::/)";

    fn suite(package: &str, binary: &str, tests: &[&str]) -> Suite {
        Suite {
            package: package.to_owned(),
            binary: binary.to_owned(),
            tests: tests
                .iter()
                .map(|name| Test {
                    name: (*name).to_owned(),
                    ignored: false,
                    selected: false,
                })
                .collect(),
        }
    }

    fn expr(text: &str) -> Expr {
        parse(text).expect("valid expression")
    }

    #[test]
    fn parse_reads_package_binary_substring_and_regex_atoms() {
        assert_eq!(
            expr("package(p) & binary(b)"),
            Expr::And(vec![
                Expr::Package("p".to_owned()),
                Expr::Binary("b".to_owned()),
            ])
        );
        assert_eq!(
            expr("test(abc)"),
            Expr::Test(TestMatch::Substring("abc".to_owned()))
        );
        assert_eq!(
            expr("test(/^x::/)"),
            Expr::Test(TestMatch::Regex("^x::".to_owned()))
        );
    }

    #[test]
    fn parse_reads_or_chains_and_conjunction_groups() {
        assert_eq!(
            expr(
                "(package(rsia-daemon) & binary(turn_context_acceptance)) or binary(sandbox_cache) or test(/^mcp::(host|http|oauth)::/)"
            ),
            Expr::Or(vec![
                Expr::And(vec![
                    Expr::Package("rsia-daemon".to_owned()),
                    Expr::Binary("turn_context_acceptance".to_owned()),
                ]),
                Expr::Binary("sandbox_cache".to_owned()),
                Expr::Test(TestMatch::Regex("^mcp::(host|http|oauth)::".to_owned())),
            ])
        );
    }

    #[test]
    fn parse_reads_and_chains_flat() {
        assert_eq!(
            expr("package(p) & binary(a) & binary(b)"),
            Expr::And(vec![
                Expr::Package("p".to_owned()),
                Expr::Binary("a".to_owned()),
                Expr::Binary("b".to_owned()),
            ])
        );
    }

    #[test]
    fn parse_accepts_the_current_justfile_naked_expression() {
        let Expr::Or(branches) = expr(NAKED) else {
            panic!("the naked filter is an or chain");
        };
        assert_eq!(branches.len(), 38);
    }

    #[test]
    fn parse_rejects_test_and_binary_equality_forms() {
        for text in ["test(=name)", "binary(=name)", "test(~name)"] {
            let error = parse(text).unwrap_err();
            assert!(error.contains("must not start with"), "{text}: {error}");
            assert!(error.contains("at byte 0"), "{text}: {error}");
        }
    }

    #[test]
    fn parse_rejects_unknown_filter_forms() {
        for (text, name) in [
            ("binary_id(x)", "binary_id"),
            ("kind(test)", "kind"),
            ("platform(linux)", "platform"),
            ("all()", "all"),
            ("any()", "any"),
            ("not(x)", "not"),
        ] {
            let error = parse(text).unwrap_err();
            assert!(error.contains("unsupported filter form"), "{text}: {error}");
            assert!(error.contains(&format!("`{name}(...)`")), "{text}: {error}");
            assert!(error.contains("allowed forms"), "{text}: {error}");
            assert!(
                error.contains(&format!("remaining: {text}")),
                "{text}: {error}"
            );
        }
    }

    #[test]
    fn parse_rejects_pipe_and_word_and() {
        let pipe = parse("binary(a) | binary(b)").unwrap_err();
        assert!(pipe.contains("`or`"), "{pipe}");
        let and = parse("binary(a) and binary(b)").unwrap_err();
        assert!(and.contains("`&`"), "{and}");
    }

    #[test]
    fn parse_rejects_unterminated_regex_and_group() {
        let regex = parse("test(/abc").unwrap_err();
        assert!(regex.contains("unterminated test(/.../) regex"), "{regex}");
        let group = parse("(binary(a)").unwrap_err();
        assert!(group.contains("expected `)` to close the group"), "{group}");
    }

    #[test]
    fn parse_rejects_an_unbalanced_paren() {
        let trailing = parse("binary(a))").unwrap_err();
        assert!(trailing.contains("unexpected trailing input"), "{trailing}");
        assert!(trailing.contains("remaining: )"), "{trailing}");
        let lone = parse(")").unwrap_err();
        assert!(lone.contains("unexpected `)`"), "{lone}");
    }

    #[test]
    fn parse_rejects_empty_and_trailing_input() {
        assert!(parse("").unwrap_err().contains("empty test expression"));
        assert!(parse("   ").unwrap_err().contains("empty test expression"));
        let trailing = parse("binary(a) binary(b)").unwrap_err();
        assert!(trailing.contains("unexpected trailing input"), "{trailing}");
        assert!(trailing.contains("remaining: binary(b)"), "{trailing}");
    }

    #[test]
    fn audit_reports_a_regex_leaf_with_no_match() {
        let full = [suite("p", "b", &["alpha"])];
        let errors = audit(&expr("test(/^beta::/)"), &full);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains("test(/^beta::/)"), "{errors:?}");
        assert!(
            errors[0].contains("matches no test in scope [p/b]"),
            "{errors:?}"
        );
    }

    #[test]
    fn audit_reports_a_substring_leaf_with_no_match() {
        let full = [suite("p", "b", &["alpha"])];
        let errors = audit(&expr("test(missing)"), &full);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains("test(missing)"), "{errors:?}");
        assert!(errors[0].contains("matches no test"), "{errors:?}");
    }

    #[test]
    fn audit_reports_a_regex_that_only_matches_another_package() {
        let full = [suite("p", "b", &["other"]), suite("q", "c", &["x::t"])];
        let errors = audit(&expr("package(p) & test(/^x::/)"), &full);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains("test(/^x::/)"), "{errors:?}");
        assert!(errors[0].contains("scope [p/b]"), "{errors:?}");
    }

    #[test]
    fn audit_reports_a_binary_scoped_test_with_no_match() {
        let full = [suite("p", "b", &["other"]), suite("p", "c", &["x::t"])];
        let errors = audit(&expr("package(p) & binary(b) & test(/^x::/)"), &full);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains("test(/^x::/)"), "{errors:?}");
        assert!(errors[0].contains("scope [p/b]"), "{errors:?}");
    }

    #[test]
    fn audit_reports_two_different_packages_in_one_conjunction() {
        let full = [suite("p", "b", &["t"]), suite("q", "c", &["t"])];
        let errors = audit(&expr("package(p) & package(q) & binary(b)"), &full);
        assert!(
            errors
                .iter()
                .any(|error| error.contains("package(q) matches no suite in scope [p/b]")),
            "{errors:?}"
        );
    }

    #[test]
    fn audit_counts_an_empty_suite_binary_as_existing() {
        let full = [suite("p", "linux_only", &[])];
        let errors = audit(&expr("binary(linux_only)"), &full);
        assert!(errors.is_empty(), "{errors:?}");
    }

    #[test]
    fn audit_rejects_a_bare_regex_matching_two_packages() {
        let full = [suite("p", "b", &["x::t"]), suite("q", "c", &["x::t"])];
        let errors = audit(&expr("test(/^x::/)"), &full);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(
            errors[0].contains("matches tests in 2 packages (p, q)"),
            "{errors:?}"
        );
    }

    #[test]
    fn audit_accepts_a_package_scoped_regex() {
        let full = [suite("p", "b", &["x::t"]), suite("q", "c", &["x::t"])];
        let errors = audit(&expr("package(p) & test(/^x::/)"), &full);
        assert!(errors.is_empty(), "{errors:?}");
    }

    #[test]
    fn audit_reports_an_invalid_regex() {
        let full = [suite("p", "b", &["t"])];
        let errors = audit(&expr("test(/unclosed[/)"), &full);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains("is not a valid regex"), "{errors:?}");
    }

    #[test]
    fn audit_accepts_a_grouped_package_scoped_regex() {
        let full = [suite("p", "b", &["x::t"]), suite("q", "c", &["x::t"])];
        let errors = audit(&expr("package(p) & (test(/^x::/))"), &full);
        assert!(errors.is_empty(), "{errors:?}");
    }

    #[test]
    fn audit_reports_a_scope_description() {
        let full = [suite("p", "b", &["t"]), suite("p", "c", &["t"])];
        let errors = audit(&expr("binary(missing)"), &full);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains("scope [p/b, p/c]"), "{errors:?}");
    }

    #[test]
    fn binary_terms_reads_the_enclosing_package_regardless_of_order() {
        let qualified = vec![BinaryTerm {
            package: Some("p".to_owned()),
            binary: "x".to_owned(),
        }];
        assert_eq!(binary_terms(&expr("package(p) & binary(x)")), qualified);
        assert_eq!(binary_terms(&expr("binary(x) & package(p)")), qualified);
        assert_eq!(binary_terms(&expr("(package(p) & binary(x))")), qualified);
        assert_eq!(
            binary_terms(&expr("binary(x)")),
            vec![BinaryTerm {
                package: None,
                binary: "x".to_owned(),
            }]
        );
        assert_eq!(
            binary_terms(&expr("(package(p) & binary(x)) or binary(y)")),
            vec![
                BinaryTerm {
                    package: Some("p".to_owned()),
                    binary: "x".to_owned(),
                },
                BinaryTerm {
                    package: None,
                    binary: "y".to_owned(),
                },
            ]
        );
    }
}
