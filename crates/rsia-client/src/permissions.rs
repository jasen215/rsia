//! Parsing and rendering shared by the TUI `/permissions` command and
//! `rsia permissions`.
//!
//! The parser is frontend-neutral: the TUI and `rsia permissions` both build the
//! same [`PermissionsRequest`] from their argument vector and read the same
//! [`rule_rows`] rendering, so the two surfaces cannot drift.
//!
//! The only writer of the project layer in the TUI is `a` in the approval
//! modal. `/permissions add --scope user` is the one in-TUI path that writes a
//! user rule; `list`, `add`, and `revoke` otherwise behave like the CLI.

use rsia_protocol::shell_quote::quote_word;
use rsia_protocol::{
    GrantId, PermissionEffect, PermissionMatcherView, PermissionRuleId, PermissionScope,
    RulesAddParams, RulesListParams, RulesListResult, RulesRevokeParams, RulesSuggestParams,
    RulesSuggestResult, SessionGrantState, SessionId,
};

/// The command body every parse error carries, without a frontend prefix.
pub const USAGE_ARGS: &str = "list [--scope project|user] | \
     add [--scope project|user] [--effect allow|ask|deny] -- <words...> | \
     add [--scope project|user] [--effect allow|ask|deny] --allow-path <path> [--write] | \
     add [--scope project|user] [--effect allow|ask|deny] --tool <tool_id> | \
     revoke <id|last> [--scope project|user] | revoke --all --scope project|user | \
     revoke --grant <id> | \
     list|revoke --all --session <id> | \
     suggest [--days <n>] [--min-count <n>] [--limit <n>] | \
     confirm";

/// The usage line for one frontend, for example `rsia permissions ...` or
/// `/permissions ...`.
#[must_use]
pub fn usage(frontend: &str) -> String {
    format!("{frontend} {USAGE_ARGS}")
}

/// One `/permissions` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PermissionsRequest {
    /// List the rules, optionally restricted to one layer.
    List {
        /// The layer to list, or every layer.
        scope: Option<PermissionScope>,
        /// List this approval root's session grants instead of the workspace's.
        session: Option<SessionId>,
    },
    /// Add one exact rule.
    Add {
        /// The layer the rule is written to.
        scope: PermissionScope,
        /// What the rule decides.
        effect: PermissionEffect,
        /// The exact matcher the rule carries.
        matcher: PermissionMatcherView,
    },
    /// Revoke one id, the newest rules in a scope, or a whole scope.
    Revoke {
        /// The rule id, or `None` for `last`/`--all`.
        rule_id: Option<PermissionRuleId>,
        /// The layer to revoke from.
        scope: Option<PermissionScope>,
        /// Whether every rule in `scope` is removed.
        all: bool,
        /// Revoke every session grant of this approval root.
        session: Option<SessionId>,
        /// Revoke one ledger grant by its grant id (spec 316.2 §3.2.4).
        grant_id: Option<GrantId>,
    },
    /// Read rule candidates mined from the approval history.
    Suggest {
        /// Look back this many days, or the protocol default.
        days: Option<u32>,
        /// Only candidates approved at least this many times.
        min_count: Option<u32>,
        /// Return at most this many candidates.
        limit: Option<u32>,
    },
    /// Accept the current policy files as the new baseline (spec 325 §3.4).
    Confirm,
}

impl PermissionsRequest {
    /// The protocol method this request calls.
    #[must_use]
    pub fn method(&self) -> &'static str {
        match self {
            Self::List { .. } => "approval.rules.list",
            Self::Add { .. } => "approval.rules.add",
            Self::Revoke { .. } => "approval.rules.revoke",
            Self::Suggest { .. } => "approval.rules.suggest",
            Self::Confirm => "approval.baseline.confirm",
        }
    }

    /// Whether the request mutates the rule store and needs an idempotency key.
    #[must_use]
    pub fn is_mutation(&self) -> bool {
        matches!(self, Self::Add { .. } | Self::Revoke { .. } | Self::Confirm)
    }

    /// The protocol params for this request.
    ///
    /// # Errors
    ///
    /// Returns the serializer error when a view cannot be encoded. The views
    /// are plain data, so this cannot happen for a value built by the parser.
    pub fn params(&self) -> Result<serde_json::Value, serde_json::Error> {
        match self {
            Self::List { scope, session } => serde_json::to_value(RulesListParams {
                scope: *scope,
                session: *session,
            }),
            Self::Add {
                scope,
                effect,
                matcher,
            } => serde_json::to_value(RulesAddParams {
                scope: *scope,
                effect: *effect,
                matcher: matcher.clone(),
                note: None,
                expires_at: None,
            }),
            Self::Revoke {
                rule_id,
                scope,
                all,
                session,
                grant_id,
            } => serde_json::to_value(RulesRevokeParams {
                rule_id: *rule_id,
                scope: *scope,
                all: Some(*all),
                session: *session,
                grant_id: *grant_id,
            }),
            Self::Suggest {
                days,
                min_count,
                limit,
            } => serde_json::to_value(RulesSuggestParams {
                days: *days,
                min_count: *min_count,
                limit: *limit,
            }),
            // `approval.baseline.confirm` takes no params beyond the envelope.
            Self::Confirm => Ok(serde_json::Value::Object(serde_json::Map::new())),
        }
    }
}

/// Parses `/permissions` arguments (without the command name).
///
/// # Errors
///
/// Returns the usage line for a missing action, an unknown flag, a missing
/// value, a bad scope or effect, or a revoke that names no target.
pub fn parse_permissions_args(args: &[String]) -> Result<PermissionsRequest, String> {
    match args.first().map(String::as_str) {
        Some("list") => parse_list(&args[1..]),
        Some("add") => parse_add(&args[1..]),
        Some("revoke") => parse_revoke(&args[1..]),
        Some("suggest") => parse_suggest(&args[1..]),
        Some("confirm") => parse_confirm(&args[1..]),
        _ => Err(USAGE_ARGS.to_string()),
    }
}

fn parse_list(args: &[String]) -> Result<PermissionsRequest, String> {
    let mut scope = None;
    let mut session = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--scope" => {
                scope = Some(parse_scope(value(args, index)?)?);
                index += 2;
            }
            "--session" => {
                session = Some(parse_session(value(args, index)?)?);
                index += 2;
            }
            _ => return Err(USAGE_ARGS.to_string()),
        }
    }
    Ok(PermissionsRequest::List { scope, session })
}

fn parse_add(args: &[String]) -> Result<PermissionsRequest, String> {
    let boundary = args.iter().position(|arg| arg == "--");
    let (flags, rule_words) = match boundary {
        Some(index) => (&args[..index], Some(&args[index + 1..])),
        None => (args, None),
    };
    let mut scope = PermissionScope::Project;
    let mut effect = PermissionEffect::Allow;
    let mut path: Option<String> = None;
    let mut tool: Option<String> = None;
    let mut write = false;
    let mut index = 0;
    while index < flags.len() {
        match flags[index].as_str() {
            "--scope" => {
                scope = parse_scope(value(flags, index)?)?;
                index += 2;
            }
            "--effect" => {
                effect = parse_effect(value(flags, index)?)?;
                index += 2;
            }
            "--allow-path" => {
                path = Some(value(flags, index)?.to_string());
                index += 2;
            }
            "--tool" => {
                if tool.is_some() {
                    return Err(USAGE_ARGS.to_string());
                }
                tool = Some(value(flags, index)?.to_string());
                index += 2;
            }
            "--write" => {
                write = true;
                index += 1;
            }
            _ => return Err(USAGE_ARGS.to_string()),
        }
    }
    let matchers = usize::from(rule_words.is_some())
        + usize::from(path.is_some())
        + usize::from(tool.is_some());
    if matchers != 1 || (write && path.is_none()) {
        return Err(USAGE_ARGS.to_string());
    }
    match (rule_words, path, tool) {
        (None, None, Some(tool_id)) => {
            if tool_id.trim().is_empty() || tool_id.contains('*') {
                return Err(USAGE_ARGS.to_string());
            }
            Ok(PermissionsRequest::Add {
                scope,
                effect,
                matcher: PermissionMatcherView::Tool { tool_id },
            })
        }
        (Some(words), None, None) => {
            if words.is_empty() {
                return Err(USAGE_ARGS.to_string());
            }
            Ok(PermissionsRequest::Add {
                scope,
                effect,
                matcher: PermissionMatcherView::CommandPrefix {
                    argv: words.to_vec(),
                },
            })
        }
        (None, Some(path), None) => {
            if path.trim().is_empty() {
                return Err(USAGE_ARGS.to_string());
            }
            Ok(PermissionsRequest::Add {
                scope,
                effect,
                matcher: PermissionMatcherView::Path {
                    path,
                    access: if write {
                        rsia_protocol::PathAccess::Write
                    } else {
                        rsia_protocol::PathAccess::Read
                    },
                },
            })
        }
        _ => Err(USAGE_ARGS.to_string()),
    }
}

fn parse_suggest(args: &[String]) -> Result<PermissionsRequest, String> {
    let mut days = None;
    let mut min_count = None;
    let mut limit = None;
    let mut index = 0;
    while index < args.len() {
        let slot = match args[index].as_str() {
            "--days" => &mut days,
            "--min-count" => &mut min_count,
            "--limit" => &mut limit,
            _ => return Err(USAGE_ARGS.to_string()),
        };
        let raw = value(args, index)?;
        *slot = Some(raw.parse::<u32>().map_err(|_| USAGE_ARGS.to_string())?);
        index += 2;
    }
    Ok(PermissionsRequest::Suggest {
        days,
        min_count,
        limit,
    })
}

fn parse_confirm(args: &[String]) -> Result<PermissionsRequest, String> {
    if args.is_empty() {
        Ok(PermissionsRequest::Confirm)
    } else {
        Err(USAGE_ARGS.to_string())
    }
}

fn parse_revoke(args: &[String]) -> Result<PermissionsRequest, String> {
    let mut scope = None;
    let mut all = false;
    let mut session = None;
    let mut grant_id = None;
    let mut target: Option<String> = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--scope" => {
                scope = Some(parse_scope(value(args, index)?)?);
                index += 2;
            }
            "--all" => {
                all = true;
                index += 1;
            }
            "--session" => {
                session = Some(parse_session(value(args, index)?)?);
                index += 2;
            }
            "--grant" => {
                let raw = value(args, index)?;
                grant_id = Some(GrantId::parse(raw).map_err(|_| USAGE_ARGS.to_string())?);
                index += 2;
            }
            token if token.starts_with("--") => return Err(USAGE_ARGS.to_string()),
            token => {
                if target.replace(token.to_string()).is_some() {
                    return Err(USAGE_ARGS.to_string());
                }
                index += 1;
            }
        }
    }
    if let Some(grant_id) = grant_id {
        // One grant is revoked by its own id: no rule id, no scope, no `--all`
        // and no session (spec 316.2 §3.2.4).
        if target.is_some() || scope.is_some() || all || session.is_some() {
            return Err(USAGE_ARGS.to_string());
        }
        return Ok(PermissionsRequest::Revoke {
            rule_id: None,
            scope: None,
            all: false,
            session: None,
            grant_id: Some(grant_id),
        });
    }
    if let Some(session) = session {
        // A session root is cleared as a whole: no rule id, no rule scope, and
        // an explicit `--all` so a typo cannot silently wipe the root.
        if target.is_some() || scope.is_some() || !all {
            return Err(USAGE_ARGS.to_string());
        }
        return Ok(PermissionsRequest::Revoke {
            rule_id: None,
            scope: None,
            all: true,
            session: Some(session),
            grant_id: None,
        });
    }
    if all {
        if target.is_some() || scope.is_none() {
            return Err(USAGE_ARGS.to_string());
        }
        return Ok(PermissionsRequest::Revoke {
            rule_id: None,
            scope,
            all: true,
            session: None,
            grant_id: None,
        });
    }
    let Some(target) = target else {
        return Err(USAGE_ARGS.to_string());
    };
    if target == "last" {
        return Ok(PermissionsRequest::Revoke {
            rule_id: None,
            scope: scope.or(Some(PermissionScope::Project)),
            all: false,
            session: None,
            grant_id: None,
        });
    }
    let rule_id = PermissionRuleId::parse(&target).map_err(|_| USAGE_ARGS.to_string())?;
    Ok(PermissionsRequest::Revoke {
        rule_id: Some(rule_id),
        scope,
        all: false,
        session: None,
        grant_id: None,
    })
}

fn value(args: &[String], index: usize) -> Result<&str, String> {
    args.get(index + 1)
        .map(String::as_str)
        .ok_or_else(|| USAGE_ARGS.to_string())
}

fn parse_scope(text: &str) -> Result<PermissionScope, String> {
    match text {
        "project" => Ok(PermissionScope::Project),
        "user" => Ok(PermissionScope::User),
        _ => Err(USAGE_ARGS.to_string()),
    }
}

fn parse_session(text: &str) -> Result<SessionId, String> {
    SessionId::parse(text).map_err(|_| USAGE_ARGS.to_string())
}

fn parse_effect(text: &str) -> Result<PermissionEffect, String> {
    match text {
        "allow" => Ok(PermissionEffect::Allow),
        "ask" => Ok(PermissionEffect::Ask),
        "deny" => Ok(PermissionEffect::Deny),
        _ => Err(USAGE_ARGS.to_string()),
    }
}

/// Renders one list row per rule: `id  scope  effect  matcher  summary`.
#[must_use]
pub fn rule_rows(result: &RulesListResult) -> Vec<String> {
    result
        .rules
        .iter()
        .map(|rule| {
            let mut row = format!(
                "{}  {}  {}  {}  {}",
                rule.id,
                scope_word(rule.scope),
                effect_word(rule.effect),
                render_matcher(&rule.matcher),
                rule.summary
            );
            if !rule.active {
                row.push_str("  (inactive)");
            }
            row
        })
        .collect()
}

/// Renders one row per session grant: `id  session  matcher  summary`.
///
/// A row that carries the ledger fields appends its state, expiry and source
/// approval (spec 316.2 §3.2.4); a row with only the five legacy fields renders
/// exactly as it did before.
#[must_use]
pub fn session_grant_rows(result: &RulesListResult) -> Vec<String> {
    result
        .session_grants
        .iter()
        .map(|grant| {
            let mut row = format!(
                "{}  session  {}  {}  {}",
                grant.rule_id,
                grant.session_id,
                render_matcher(&grant.matcher),
                grant.summary
            );
            if let Some(state) = grant.state {
                row.push_str("  ");
                row.push_str(state_word(state));
            }
            if let Some(expires_at) = grant.expires_at {
                row.push_str(&format!("  expires {}", expires_at.rfc3339_utc()));
            }
            if let Some(approval_id) = grant.source_approval_id {
                row.push_str(&format!("  from {approval_id}"));
            }
            if let Some(reason) = grant.revoked_reason.as_deref() {
                row.push_str(&format!("  revoked: {reason}"));
            }
            row
        })
        .collect()
}

/// The wire word of one session grant state.
fn state_word(state: SessionGrantState) -> &'static str {
    match state {
        SessionGrantState::Active => "active",
        SessionGrantState::Revoked => "revoked",
        SessionGrantState::Expired => "expired",
    }
}

/// The one-line confirmation for an added rule.
///
/// The CLI and the TUI both use this, so the wording cannot drift.
#[must_use]
pub fn added_row(scope: PermissionScope, effect: PermissionEffect, summary: &str) -> String {
    format!(
        "added {} rule with effect {}: {summary}",
        scope_word(scope),
        effect_word(effect)
    )
}

/// The one-line confirmation for a revoke, with a singular/plural noun.
#[must_use]
pub fn revoked_row(count: u32) -> String {
    let noun = if count == 1 { "rule" } else { "rules" };
    format!("revoked {count} {noun}")
}

/// The row `rsia permissions confirm` prints (spec 325 §3.4.4).
#[must_use]
pub fn confirmed_row(files: u64, generation: u64) -> String {
    format!("confirmed {files} policy files at baseline generation {generation}")
}

/// The lowercase word for a rule scope.
#[must_use]
pub const fn scope_word(scope: PermissionScope) -> &'static str {
    match scope {
        PermissionScope::Project => "project",
        PermissionScope::User => "user",
    }
}

/// The lowercase word for a rule effect.
#[must_use]
pub const fn effect_word(effect: PermissionEffect) -> &'static str {
    match effect {
        PermissionEffect::Allow => "allow",
        PermissionEffect::Ask => "ask",
        PermissionEffect::Deny => "deny",
    }
}

/// The header line for a non-empty `rsia permissions suggest` result.
#[must_use]
pub fn suggestion_header(days: u32, min_count: u32) -> String {
    format!("permission rule candidates (last {days} days, min count {min_count}):")
}

/// The notice when the approval history yields no candidates.
#[must_use]
pub fn no_candidates_row(days: u32, min_count: u32) -> String {
    format!("no permission rule candidates found (last {days} days, min count {min_count})")
}

/// The `(days, min_count)` a suggest header shows, with protocol defaults.
#[must_use]
pub fn suggest_labels(days: Option<u32>, min_count: Option<u32>) -> (u32, u32) {
    let params = RulesSuggestParams {
        days,
        min_count,
        limit: None,
    };
    (params.days(), params.min_count())
}

/// The copyable `rsia permissions add` command for one candidate matcher.
fn add_command(frontend: &str, matcher: &PermissionMatcherView) -> String {
    let scope = scope_word(PermissionScope::Project);
    match matcher {
        PermissionMatcherView::Tool { tool_id } => {
            format!(
                "{frontend} add --scope {scope} --tool {}",
                quote_word(tool_id)
            )
        }
        PermissionMatcherView::CommandPrefix { argv } => {
            let words = argv
                .iter()
                .map(|word| quote_word(word))
                .collect::<Vec<_>>()
                .join(" ");
            format!("{frontend} add --scope {scope} -- {words}")
        }
        PermissionMatcherView::Path { path, access } => {
            let write = match access {
                rsia_protocol::PathAccess::Read => "",
                rsia_protocol::PathAccess::Write => " --write",
            };
            format!(
                "{frontend} add --scope {scope} --allow-path {}{write}",
                quote_word(path)
            )
        }
    }
}

/// Render one candidate as a summary line and its add command line.
#[must_use]
pub fn candidate_rows(result: &RulesSuggestResult, frontend: &str) -> Vec<String> {
    let mut rows = Vec::with_capacity(result.candidates.len() * 2);
    for (index, candidate) in result.candidates.iter().enumerate() {
        rows.push(format!(
            "  {}. {}   approved {}x; last {}",
            index + 1,
            render_matcher(&candidate.matcher),
            candidate.count,
            candidate.last_seen.rfc3339_utc()
        ));
        rows.push(format!(
            "     {}",
            add_command(frontend, &candidate.matcher)
        ));
    }
    rows
}

/// A secret-free one-line rendering of a matcher.
#[must_use]
pub fn render_matcher(matcher: &PermissionMatcherView) -> String {
    match matcher {
        PermissionMatcherView::Tool { tool_id } => format!("tool {tool_id}"),
        PermissionMatcherView::CommandPrefix { argv } => {
            let quoted = argv
                .iter()
                .map(|word| format!("\"{}\"", escape_word(word)))
                .collect::<Vec<_>>()
                .join(",");
            format!("command_prefix [{quoted}]")
        }
        PermissionMatcherView::Path { path, access } => {
            let access = match access {
                rsia_protocol::PathAccess::Read => "read",
                rsia_protocol::PathAccess::Write => "write",
            };
            format!("path {path} ({access})")
        }
    }
}

fn escape_word(word: &str) -> String {
    let mut escaped = String::with_capacity(word.len());
    for character in word.chars() {
        match character {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            other => escaped.push(other),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsia_protocol::{PermissionRuleView, Timestamp};

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_string()).collect()
    }

    #[test]
    fn usage_takes_the_frontend_prefix() {
        assert!(usage("rsia permissions").starts_with("rsia permissions list"));
        assert!(usage("/permissions").starts_with("/permissions list"));
        assert!(
            usage("rsia permissions")
                .contains("add [--scope project|user] [--effect allow|ask|deny] -- <words...>")
        );
        assert!(!USAGE_ARGS.contains("allow-command"));
    }

    #[test]
    fn list_defaults_to_every_scope() {
        assert_eq!(
            parse_permissions_args(&args(&["list"])),
            Ok(PermissionsRequest::List {
                scope: None,
                session: None
            })
        );
        assert_eq!(
            parse_permissions_args(&args(&["list", "--scope", "user"])),
            Ok(PermissionsRequest::List {
                scope: Some(PermissionScope::User),
                session: None
            })
        );
    }

    #[test]
    fn add_defaults_to_project_and_allow() {
        assert_eq!(
            parse_permissions_args(&args(&["add", "--", "cargo", "test"])),
            Ok(PermissionsRequest::Add {
                scope: PermissionScope::Project,
                effect: PermissionEffect::Allow,
                matcher: PermissionMatcherView::CommandPrefix {
                    argv: vec!["cargo".to_string(), "test".to_string()]
                }
            })
        );
    }

    #[test]
    fn add_accepts_a_user_scope_before_the_boundary() {
        assert_eq!(
            parse_permissions_args(&args(&["add", "--scope", "user", "--", "cargo", "test"])),
            Ok(PermissionsRequest::Add {
                scope: PermissionScope::User,
                effect: PermissionEffect::Allow,
                matcher: PermissionMatcherView::CommandPrefix {
                    argv: vec!["cargo".to_string(), "test".to_string()]
                }
            })
        );
    }

    #[test]
    fn add_accepts_a_write_path_and_an_effect() {
        assert_eq!(
            parse_permissions_args(&args(&[
                "add",
                "--allow-path",
                "/tmp/work",
                "--write",
                "--effect",
                "deny"
            ])),
            Ok(PermissionsRequest::Add {
                scope: PermissionScope::Project,
                effect: PermissionEffect::Deny,
                matcher: PermissionMatcherView::Path {
                    path: "/tmp/work".to_string(),
                    access: rsia_protocol::PathAccess::Write,
                }
            })
        );
    }

    #[test]
    fn add_a_tool_rule_defaults_to_project_allow() {
        assert_eq!(
            parse_permissions_args(&args(&["add", "--tool", "mcp.x.q"])),
            Ok(PermissionsRequest::Add {
                scope: PermissionScope::Project,
                effect: PermissionEffect::Allow,
                matcher: PermissionMatcherView::Tool {
                    tool_id: "mcp.x.q".to_string()
                },
            })
        );
    }

    #[test]
    fn add_a_tool_rule_honours_effect() {
        assert_eq!(
            parse_permissions_args(&args(&["add", "--tool", "mcp.x.q", "--effect", "deny"])),
            Ok(PermissionsRequest::Add {
                scope: PermissionScope::Project,
                effect: PermissionEffect::Deny,
                matcher: PermissionMatcherView::Tool {
                    tool_id: "mcp.x.q".to_string()
                },
            })
        );
    }

    #[test]
    fn add_tool_rejects_a_wildcard_or_a_second_matcher() {
        for argv in [
            vec!["add", "--tool", "mcp.x.*"],
            vec!["add", "--tool", "fs_read", "--allow-path", "/tmp"],
            vec!["add", "--tool", "fs_read", "--", "cargo", "test"],
            vec!["add", "--tool", ""],
            vec!["add", "--tool", " "],
            vec!["add", "--tool", "mcp.a", "--tool", "mcp.b"],
            vec!["add", "--tool", "fs_read", "--write"],
        ] {
            assert_eq!(
                parse_permissions_args(&args(&argv)),
                Err(USAGE_ARGS.to_string())
            );
        }
    }

    #[test]
    fn add_accepts_a_command_with_its_own_flags() {
        assert_eq!(
            parse_permissions_args(&args(&["add", "--", "cargo", "test", "--release"])),
            Ok(PermissionsRequest::Add {
                scope: PermissionScope::Project,
                effect: PermissionEffect::Allow,
                matcher: PermissionMatcherView::CommandPrefix {
                    argv: vec![
                        "cargo".to_string(),
                        "test".to_string(),
                        "--release".to_string(),
                    ],
                },
            })
        );
    }

    #[test]
    fn everything_after_the_boundary_is_a_rule_word() {
        for (words, expected) in [
            (
                vec!["--", "cargo", "test", "--json"],
                vec!["cargo", "test", "--json"],
            ),
            (
                vec!["--", "cargo", "test", "--root", "/srv"],
                vec!["cargo", "test", "--root", "/srv"],
            ),
            (
                vec!["--", "cargo", "test", "--help"],
                vec!["cargo", "test", "--help"],
            ),
            (
                vec!["--", "cargo", "--", "test"],
                vec!["cargo", "--", "test"],
            ),
        ] {
            let mut argv = vec!["add"];
            argv.extend(words);
            assert_eq!(
                parse_permissions_args(&args(&argv)),
                Ok(PermissionsRequest::Add {
                    scope: PermissionScope::Project,
                    effect: PermissionEffect::Allow,
                    matcher: PermissionMatcherView::CommandPrefix {
                        argv: expected.into_iter().map(str::to_string).collect(),
                    },
                })
            );
        }
    }

    #[test]
    fn add_requires_a_matcher() {
        assert!(parse_permissions_args(&args(&["add"])).is_err());
    }

    #[test]
    fn a_command_rule_requires_the_boundary() {
        let error = parse_permissions_args(&args(&["add", "cargo", "test"])).unwrap_err();
        assert_eq!(error, USAGE_ARGS);
        assert!(
            error.contains("add [--scope project|user] [--effect allow|ask|deny] -- <words...>")
        );
    }

    #[test]
    fn the_boundary_requires_at_least_one_rule_word() {
        assert!(parse_permissions_args(&args(&["add", "--"])).is_err());
        assert!(parse_permissions_args(&args(&["add", "--effect", "deny", "--"])).is_err());
    }

    #[test]
    fn unknown_flags_before_the_boundary_are_usage_errors() {
        assert!(parse_permissions_args(&args(&["add", "--bogus", "--", "cargo"])).is_err());
        assert!(
            parse_permissions_args(&args(&["add", "--allow-command", "cargo", "test"])).is_err()
        );
    }

    #[test]
    fn a_path_rule_and_a_boundary_are_mutually_exclusive() {
        assert!(
            parse_permissions_args(&args(&["add", "--allow-path", "/tmp", "--", "cargo", "x"]))
                .is_err()
        );
    }

    #[test]
    fn a_flag_value_that_looks_like_help_is_a_value() {
        assert_eq!(
            parse_permissions_args(&args(&["add", "--allow-path", "--help"])),
            Ok(PermissionsRequest::Add {
                scope: PermissionScope::Project,
                effect: PermissionEffect::Allow,
                matcher: PermissionMatcherView::Path {
                    path: "--help".to_string(),
                    access: rsia_protocol::PathAccess::Read,
                },
            })
        );
    }

    #[test]
    fn a_token_with_a_space_is_one_verbatim_word() {
        assert_eq!(
            parse_permissions_args(&args(&["add", "--", "cargo test", "--release"])),
            Ok(PermissionsRequest::Add {
                scope: PermissionScope::Project,
                effect: PermissionEffect::Allow,
                matcher: PermissionMatcherView::CommandPrefix {
                    argv: vec!["cargo test".to_string(), "--release".to_string()],
                },
            })
        );
    }

    #[test]
    fn revoke_last_defaults_to_the_project_layer() {
        assert_eq!(
            parse_permissions_args(&args(&["revoke", "last"])),
            Ok(PermissionsRequest::Revoke {
                rule_id: None,
                scope: Some(PermissionScope::Project),
                all: false,
                session: None,
                grant_id: None,
            })
        );
    }

    #[test]
    fn revoke_all_requires_a_scope() {
        assert!(parse_permissions_args(&args(&["revoke", "--all"])).is_err());
        assert_eq!(
            parse_permissions_args(&args(&["revoke", "--all", "--scope", "user"])),
            Ok(PermissionsRequest::Revoke {
                rule_id: None,
                scope: Some(PermissionScope::User),
                all: true,
                session: None,
                grant_id: None,
            })
        );
        assert!(parse_permissions_args(&args(&["revoke", "--all", "last"])).is_err());
    }

    #[test]
    fn revoke_accepts_a_rule_id() {
        let id = PermissionRuleId::new();
        assert_eq!(
            parse_permissions_args(&args(&["revoke", &id.to_string()])),
            Ok(PermissionsRequest::Revoke {
                rule_id: Some(id),
                scope: None,
                all: false,
                session: None,
                grant_id: None,
            })
        );
    }

    fn session_id() -> rsia_protocol::SessionId {
        rsia_protocol::SessionId::parse("01ARZ3NDEKTSV4RRFFQ69G5FAV").expect("a valid ULID")
    }

    #[test]
    fn scope_session_is_not_a_rule_scope() {
        let error = parse_permissions_args(&args(&[
            "add", "--scope", "session", "--", "rtk", "python3",
        ]))
        .unwrap_err();
        assert_eq!(error, USAGE_ARGS);
    }

    #[test]
    fn list_and_revoke_accept_a_session() {
        assert_eq!(
            parse_permissions_args(&args(&["list", "--session", "01ARZ3NDEKTSV4RRFFQ69G5FAV"])),
            Ok(PermissionsRequest::List {
                scope: None,
                session: Some(session_id()),
            })
        );
        assert!(
            parse_permissions_args(&args(&[
                "revoke",
                "--all",
                "--session",
                "01ARZ3NDEKTSV4RRFFQ69G5FAV"
            ]))
            .is_ok()
        );
        assert!(
            parse_permissions_args(&args(&[
                "revoke",
                "01ARZ3NDEKTSV4RRFFQ69G5FA0",
                "--session",
                "01ARZ3NDEKTSV4RRFFQ69G5FAV"
            ]))
            .is_err()
        );
    }

    #[test]
    fn unknown_actions_and_flags_are_usage_errors() {
        assert!(parse_permissions_args(&[]).is_err());
        assert!(parse_permissions_args(&args(&["show"])).is_err());
        assert!(parse_permissions_args(&args(&["list", "--nope"])).is_err());
        assert!(parse_permissions_args(&args(&["list", "--scope", "global"])).is_err());
    }

    #[test]
    fn rows_name_the_scope_effect_matcher_and_summary() {
        let rule = PermissionRuleView {
            id: PermissionRuleId::new(),
            effect: PermissionEffect::Allow,
            scope: PermissionScope::Project,
            matcher: PermissionMatcherView::CommandPrefix {
                argv: vec!["cargo".to_string(), "test".to_string()],
            },
            created_at: Timestamp::from_millis(0),
            expires_at: None,
            active: true,
            summary: "cargo test".to_string(),
        };
        let rows = rule_rows(&RulesListResult {
            generation: 1,
            rules: vec![rule],
            errors: Vec::new(),
            session_grants: Vec::new(),
        });
        assert_eq!(rows.len(), 1);
        assert!(rows[0].contains("prm_"));
        assert!(rows[0].contains("project"));
        assert!(rows[0].contains("allow"));
        assert!(rows[0].contains("command_prefix [\"cargo\",\"test\"]"));
    }

    #[test]
    fn session_grant_rows_name_the_root_and_matcher() {
        let session = session_id();
        let result = RulesListResult {
            generation: 0,
            rules: Vec::new(),
            errors: Vec::new(),
            session_grants: vec![rsia_protocol::SessionGrantView {
                rule_id: PermissionRuleId::new(),
                session_id: session,
                matcher: PermissionMatcherView::CommandPrefix {
                    argv: vec!["rtk".to_string(), "python3".to_string()],
                },
                summary: "rtk python3".to_string(),
                created_at: Timestamp::from_millis(0),
                grant_id: None,
                state: None,
                expires_at: None,
                source_approval_id: None,
                revoked_reason: None,
                revoked_at: None,
            }],
        };
        let rows = session_grant_rows(&result);
        assert_eq!(rows.len(), 1);
        assert!(rows[0].contains("session"));
        assert!(rows[0].contains(&session.to_string()));
        assert!(rows[0].contains("command_prefix [\"rtk\",\"python3\"]"));
    }

    #[test]
    fn paths_and_tools_render_without_secrets() {
        assert_eq!(
            render_matcher(&PermissionMatcherView::Path {
                path: "/tmp/a".to_string(),
                access: rsia_protocol::PathAccess::Write,
            }),
            "path /tmp/a (write)"
        );
        assert_eq!(
            render_matcher(&PermissionMatcherView::Tool {
                tool_id: "mcp__x__y".to_string(),
            }),
            "tool mcp__x__y"
        );
    }

    fn suggest_result(
        candidates: Vec<(PermissionMatcherView, u32, Timestamp)>,
    ) -> rsia_protocol::RulesSuggestResult {
        rsia_protocol::RulesSuggestResult {
            candidates: candidates
                .into_iter()
                .map(
                    |(matcher, count, last_seen)| rsia_protocol::RuleSuggestionCandidateView {
                        matcher,
                        count,
                        last_seen,
                    },
                )
                .collect(),
        }
    }

    #[test]
    fn suggest_parses_flags_and_keeps_defaults_none() {
        assert_eq!(
            parse_permissions_args(&args(&["suggest"])),
            Ok(PermissionsRequest::Suggest {
                days: None,
                min_count: None,
                limit: None,
            })
        );
        assert_eq!(
            parse_permissions_args(&args(&[
                "suggest",
                "--days",
                "7",
                "--min-count",
                "2",
                "--limit",
                "5"
            ])),
            Ok(PermissionsRequest::Suggest {
                days: Some(7),
                min_count: Some(2),
                limit: Some(5),
            })
        );
        for argv in [
            vec!["suggest", "--days"],
            vec!["suggest", "--days", "abc"],
            vec!["suggest", "--scope", "project"],
            vec!["suggest", "extra"],
            vec!["suggest", "--bogus"],
        ] {
            assert_eq!(
                parse_permissions_args(&args(&argv)),
                Err(USAGE_ARGS.to_string()),
                "{argv:?}"
            );
        }
    }

    #[test]
    fn suggest_is_a_read_only_query() {
        let default = PermissionsRequest::Suggest {
            days: None,
            min_count: None,
            limit: None,
        };
        assert_eq!(default.method(), "approval.rules.suggest");
        assert!(!default.is_mutation());
        assert_eq!(default.params().expect("params"), serde_json::json!({}));
        let set = PermissionsRequest::Suggest {
            days: Some(7),
            min_count: Some(2),
            limit: Some(5),
        };
        assert_eq!(
            set.params().expect("params"),
            serde_json::json!({"days": 7, "min_count": 2, "limit": 5})
        );
    }

    #[test]
    fn usage_lists_the_suggest_verb() {
        assert!(
            USAGE_ARGS.contains("suggest [--days <n>] [--min-count <n>] [--limit <n>]"),
            "{USAGE_ARGS}"
        );
        assert!(usage("rsia permissions").starts_with("rsia permissions list"));
        assert!(usage("rsia permissions").contains("suggest"));
    }

    #[test]
    fn add_command_renders_all_four_matcher_forms() {
        assert_eq!(
            add_command(
                "rsia permissions",
                &PermissionMatcherView::Tool {
                    tool_id: "mcp__docs__search".into()
                }
            ),
            "rsia permissions add --scope project --tool mcp__docs__search"
        );
        assert_eq!(
            add_command(
                "rsia permissions",
                &PermissionMatcherView::CommandPrefix {
                    argv: vec!["cargo".into(), "test".into()]
                }
            ),
            "rsia permissions add --scope project -- cargo test"
        );
        assert_eq!(
            add_command(
                "rsia permissions",
                &PermissionMatcherView::Path {
                    path: "/repo/docs".into(),
                    access: rsia_protocol::PathAccess::Read,
                }
            ),
            "rsia permissions add --scope project --allow-path /repo/docs"
        );
        assert_eq!(
            add_command(
                "rsia permissions",
                &PermissionMatcherView::Path {
                    path: "/repo/out".into(),
                    access: rsia_protocol::PathAccess::Write,
                }
            ),
            "rsia permissions add --scope project --allow-path /repo/out --write"
        );
        assert_eq!(
            add_command(
                "/permissions",
                &PermissionMatcherView::Tool {
                    tool_id: "mcp__docs__search".into()
                }
            ),
            "/permissions add --scope project --tool mcp__docs__search"
        );
    }

    #[test]
    fn add_command_quotes_unsafe_tokens_and_paths() {
        assert_eq!(
            add_command(
                "rsia permissions",
                &PermissionMatcherView::CommandPrefix {
                    argv: vec![
                        "my script".into(),
                        "it's".into(),
                        "a;b".into(),
                        "$(touch x)".into(),
                    ]
                }
            ),
            "rsia permissions add --scope project -- 'my script' 'it'\\''s' 'a;b' '$(touch x)'"
        );
        assert_eq!(
            add_command(
                "rsia permissions",
                &PermissionMatcherView::Path {
                    path: "/a b/it's;$(x)".into(),
                    access: rsia_protocol::PathAccess::Read,
                }
            ),
            "rsia permissions add --scope project --allow-path '/a b/it'\\''s;$(x)'"
        );
    }

    #[test]
    fn candidate_rows_render_summary_count_time_and_command() {
        let result = suggest_result(vec![
            (
                PermissionMatcherView::CommandPrefix {
                    argv: vec!["cargo".into(), "test".into()],
                },
                5,
                Timestamp::from_millis(0),
            ),
            (
                PermissionMatcherView::Path {
                    path: "/repo/docs".into(),
                    access: rsia_protocol::PathAccess::Read,
                },
                3,
                Timestamp::from_millis(0),
            ),
            (
                PermissionMatcherView::Tool {
                    tool_id: "mcp__docs__search".into(),
                },
                2,
                Timestamp::from_millis(0),
            ),
        ]);
        let rows = candidate_rows(&result, "rsia permissions");
        assert_eq!(rows.len(), 6);
        assert_eq!(
            rows[0],
            "  1. command_prefix [\"cargo\",\"test\"]   approved 5x; last 1970-01-01T00:00:00Z"
        );
        assert_eq!(
            rows[1],
            "     rsia permissions add --scope project -- cargo test"
        );
        assert!(
            rows[2].starts_with("  2. path /repo/docs (read)"),
            "{}",
            rows[2]
        );
        assert!(
            rows[4].starts_with("  3. tool mcp__docs__search"),
            "{}",
            rows[4]
        );
        let tui = candidate_rows(&result, "/permissions");
        assert_eq!(
            tui[1],
            "     /permissions add --scope project -- cargo test"
        );
    }

    #[test]
    fn header_and_empty_notice_use_the_effective_window() {
        assert_eq!(
            suggestion_header(30, 3),
            "permission rule candidates (last 30 days, min count 3):"
        );
        assert_eq!(
            no_candidates_row(30, 3),
            "no permission rule candidates found (last 30 days, min count 3)"
        );
        assert_eq!(
            no_candidates_row(7, 2),
            "no permission rule candidates found (last 7 days, min count 2)"
        );
    }
}

#[cfg(test)]
mod grant_revoke_tests {
    use super::*;
    use rsia_protocol::SessionGrantView;

    fn args(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    #[test]
    fn r_07_the_cli_parses_and_passes_a_grant_revoke() {
        let grant_id = GrantId::new();
        let request = parse_permissions_args(&args(&["revoke", "--grant", &grant_id.to_string()]))
            .expect("a grant revoke parses");
        assert_eq!(
            request,
            PermissionsRequest::Revoke {
                rule_id: None,
                scope: None,
                all: false,
                session: None,
                grant_id: Some(grant_id),
            }
        );
        assert_eq!(request.method(), "approval.rules.revoke");
        let params = request.params().expect("the params encode");
        assert_eq!(params["grant_id"], serde_json::json!(grant_id.to_string()));
        assert!(params.get("session").is_none_or(serde_json::Value::is_null));
        assert!(params.get("rule_id").is_none_or(serde_json::Value::is_null));

        // A grant revoke takes nothing else.
        assert!(
            parse_permissions_args(&args(&[
                "revoke",
                "--grant",
                &grant_id.to_string(),
                "--all"
            ]))
            .is_err()
        );
        assert!(parse_permissions_args(&args(&["revoke", "--grant", "not-a-ulid"])).is_err());
        assert!(USAGE_ARGS.contains("revoke --grant <id>"));
    }

    fn legacy_grant() -> SessionGrantView {
        SessionGrantView {
            rule_id: PermissionRuleId::new(),
            session_id: rsia_protocol::SessionId::parse("01ARZ3NDEKTSV4RRFFQ69G5FAV")
                .expect("a valid ULID"),
            matcher: PermissionMatcherView::Path {
                path: "/work/a.txt".to_owned(),
                access: rsia_protocol::PathAccess::Write,
            },
            summary: "write /work/a.txt".to_owned(),
            created_at: rsia_protocol::Timestamp::from_millis(1),
            grant_id: None,
            state: None,
            expires_at: None,
            source_approval_id: None,
            revoked_reason: None,
            revoked_at: None,
        }
    }

    fn result_with(grants: Vec<SessionGrantView>) -> RulesListResult {
        RulesListResult {
            generation: 1,
            rules: Vec::new(),
            errors: Vec::new(),
            session_grants: grants,
        }
    }

    #[test]
    fn r_07_a_legacy_session_grant_row_is_unchanged() {
        let grant = legacy_grant();
        let rows = session_grant_rows(&result_with(vec![grant.clone()]));
        assert_eq!(
            rows,
            vec![format!(
                "{}  session  {}  path /work/a.txt (write)  write /work/a.txt",
                grant.rule_id,
                rsia_protocol::SessionId::parse("01ARZ3NDEKTSV4RRFFQ69G5FAV")
                    .expect("a valid ULID")
            )]
        );
    }

    #[test]
    fn r_07_an_extended_row_shows_state_expiry_and_source() {
        let mut grant = legacy_grant();
        grant.grant_id = Some(GrantId::new());
        grant.state = Some(SessionGrantState::Expired);
        grant.expires_at = Some(rsia_protocol::Timestamp::from_millis(1_700_000_000_000));
        grant.source_approval_id = Some(
            rsia_protocol::ApprovalId::parse("01ARZ3NDEKTSV4RRFFQ69G5FAV").expect("a valid ULID"),
        );
        let row = session_grant_rows(&result_with(vec![grant])).remove(0);
        assert!(row.contains("  expired"), "{row}");
        assert!(row.contains("  expires 2023-11-14T22:13:20Z"), "{row}");
        assert!(row.contains("  from 01ARZ3NDEKTSV4RRFFQ69G5FAV"), "{row}");
    }
}
