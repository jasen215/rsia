//! Rule suggestions mined from the structured approval history (spec 307).
//!
//! The read path is the only consumer of `SessionEvent::Approval.suggestions`.
//! It never writes rules: candidates are returned for the user to copy into
//! `rsia permissions add`, and every candidate has been re-validated against
//! the same creation-time `validate_rule` `add` runs.

use std::sync::{Arc, OnceLock};

use rsia_core::permissions::{
    CanonicalTarget, MatchSubject, PermissionEffect, PermissionMatcher, PermissionRule,
    PermissionScope, PermissionSnapshot, is_expired_at,
};
use rsia_core::tools::policy::ApprovalSuggestion;
use rsia_extension::ToolId;
use rsia_protocol::{
    ApprovalStatus, RuleSuggestionCandidateView, RulesSuggestParams, RulesSuggestResult,
    SessionEvent, SessionId, Timestamp, WorkspaceId,
};
use rsia_storage::JsonlEventStore;
use serde_json::Value;

use crate::approval::attached_workspace;
use crate::permissions::{PermissionService, core_matcher, wire_matcher};
use crate::router::{ConnectionContext, Handler, HandlerFuture, RequestMeta};
use crate::turn::TurnRuntime;

/// The millisecond length of one look-back day.
const DAY_MILLIS: i64 = 86_400_000;

/// A tool id no real invocation uses, so a tool-level rule cannot cover a
/// command-prefix or path candidate.
const CANDIDATE_PLACEHOLDER_TOOL: &str = "rsia.suggest.candidate-placeholder";

/// One matcher aggregated across approval events.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Aggregate {
    matcher: PermissionMatcher,
    count: u32,
    last_seen: Timestamp,
}

/// Merge one approval occurrence into `aggregates`.
fn merge_candidate(aggregates: &mut Vec<Aggregate>, matcher: PermissionMatcher, seen: Timestamp) {
    if let Some(existing) = aggregates
        .iter_mut()
        .find(|aggregate| aggregate.matcher == matcher)
    {
        existing.count = existing.count.saturating_add(1);
        if seen.as_millis() > existing.last_seen.as_millis() {
            existing.last_seen = seen;
        }
        return;
    }
    aggregates.push(Aggregate {
        matcher,
        count: 1,
        last_seen: seen,
    });
}

/// The inclusive look-back window ending at `now` (spec 307 §4).
fn window(now: Timestamp, days: u32) -> (Timestamp, Timestamp) {
    let look_back = i64::from(days).saturating_mul(DAY_MILLIS);
    (
        Timestamp::from_millis(now.as_millis().saturating_sub(look_back)),
        now,
    )
}

/// Sum one session log into `aggregates`, counting only approvals whose
/// `created_at` falls inside `from..=to`.
///
/// A scan error (a corrupt line, a torn tail, a missing log) stops that
/// session and keeps every event visited so far; the next session still runs.
fn collect_session(
    store: &JsonlEventStore,
    session: SessionId,
    from: Timestamp,
    to: Timestamp,
    aggregates: &mut Vec<Aggregate>,
) {
    let result = store.replay_each(session, |event| {
        if event.created_at.as_millis() < from.as_millis()
            || event.created_at.as_millis() > to.as_millis()
        {
            return;
        }
        let SessionEvent::Approval {
            status: ApprovalStatus::Approved,
            suggestions,
            ..
        } = &event.event
        else {
            return;
        };
        for view in suggestions {
            let Ok(matcher) = core_matcher(view) else {
                continue;
            };
            merge_candidate(aggregates, matcher, event.created_at);
        }
    });
    if let Err(error) = result {
        tracing::debug!(%session, %error, "permissions.suggest.session_skipped");
    }
}

/// Sum every listed session log into one candidate list.
fn collect_sessions(
    store: &JsonlEventStore,
    sessions: &[SessionId],
    from: Timestamp,
    to: Timestamp,
) -> Vec<Aggregate> {
    let mut aggregates = Vec::new();
    for session in sessions {
        collect_session(store, *session, from, to, &mut aggregates);
    }
    aggregates
}

/// The unexpired `Allow` rules in `snapshot` that can cover a candidate.
///
/// `Ask`, `Deny`, and expired rules never cover: a candidate still behind an
/// approval prompt must not be hidden by them (spec 307 §2.1).
fn allow_rules_at(snapshot: &PermissionSnapshot, now_millis: i64) -> Vec<&PermissionRule> {
    snapshot
        .user
        .iter()
        .chain(snapshot.project.iter())
        .filter(|rule| rule.effect == PermissionEffect::Allow && !is_expired_at(rule, now_millis))
        .collect()
}

/// The placeholder tool id shared by every non-tool coverage check.
fn placeholder_tool_id() -> &'static ToolId {
    static PLACEHOLDER: OnceLock<ToolId> = OnceLock::new();
    PLACEHOLDER.get_or_init(|| {
        ToolId::new(CANDIDATE_PLACEHOLDER_TOOL)
            .expect("the candidate placeholder tool id is non-empty")
    })
}

/// Whether an existing allow rule covers `matcher`.
///
/// The candidate is turned into the subject a rule matches against; non-tool
/// candidates use the placeholder tool id, so only rule kinds that can grant
/// them can cover them.
fn is_covered(matcher: &PermissionMatcher, allow_rules: &[&PermissionRule]) -> bool {
    if allow_rules.is_empty() {
        return false;
    }
    let targets: Vec<CanonicalTarget> = match matcher {
        PermissionMatcher::Path { path, access } => vec![CanonicalTarget {
            path: path.clone(),
            access: *access,
        }],
        _ => Vec::new(),
    };
    let subject = MatchSubject {
        tool_id: match matcher {
            PermissionMatcher::Tool { tool_id } => tool_id,
            _ => placeholder_tool_id(),
        },
        argv: match matcher {
            PermissionMatcher::CommandPrefix { argv } => Some(argv.as_slice()),
            _ => None,
        },
        targets: &targets,
    };
    allow_rules
        .iter()
        .any(|rule| rule.matcher.matches(&subject))
}

/// Whether the suggestion validator accepts `matcher` as a rule.
fn is_allowed(service: &PermissionService, matcher: &PermissionMatcher) -> bool {
    service.suggestion_allowed(&ApprovalSuggestion {
        scope: PermissionScope::Project,
        matcher: matcher.clone(),
        summary: String::new(),
    })
}

/// Keep the candidates at or above `min_count`.
fn keep_min_count(aggregates: Vec<Aggregate>, min_count: u32) -> Vec<Aggregate> {
    aggregates
        .into_iter()
        .filter(|aggregate| aggregate.count >= min_count)
        .collect()
}

/// Rank the candidates by count and recency, then truncate to `limit`.
fn rank_candidates(mut kept: Vec<Aggregate>, limit: u32) -> Vec<Aggregate> {
    kept.sort_by(|left, right| {
        right
            .count
            .cmp(&left.count)
            .then_with(|| right.last_seen.as_millis().cmp(&left.last_seen.as_millis()))
    });
    let keep = usize::try_from(limit).unwrap_or(usize::MAX);
    kept.truncate(keep);
    kept
}

/// Filter (coverage + validation), rank, and truncate to the wire result.
///
/// The in-memory coverage check runs before the validator, because the
/// validator canonicalizes paths on disk.
fn select_candidates(
    aggregates: Vec<Aggregate>,
    snapshot: &PermissionSnapshot,
    service: &PermissionService,
    now: Timestamp,
    limit: u32,
) -> Vec<RuleSuggestionCandidateView> {
    let allow_rules = allow_rules_at(snapshot, now.as_millis());
    let eligible: Vec<Aggregate> = aggregates
        .into_iter()
        .filter(|aggregate| !is_covered(&aggregate.matcher, &allow_rules))
        .filter(|aggregate| is_allowed(service, &aggregate.matcher))
        .collect();
    rank_candidates(eligible, limit)
        .into_iter()
        .map(|aggregate| RuleSuggestionCandidateView {
            matcher: wire_matcher(&aggregate.matcher),
            count: aggregate.count,
            last_seen: aggregate.last_seen,
        })
        .collect()
}

/// Build the suggestion result for `sessions` over the inclusive window
/// `from..=to` (spec 307 §4).
fn suggest(
    store: &JsonlEventStore,
    service: &PermissionService,
    workspace: WorkspaceId,
    sessions: &[SessionId],
    window: (Timestamp, Timestamp),
    params: &RulesSuggestParams,
) -> RulesSuggestResult {
    let (from, to) = window;
    let aggregates = keep_min_count(
        collect_sessions(store, sessions, from, to),
        params.min_count(),
    );
    if aggregates.is_empty() {
        return RulesSuggestResult {
            candidates: Vec::new(),
        };
    }
    let snapshot = service.snapshot(Some(workspace));
    RulesSuggestResult {
        candidates: select_candidates(aggregates, &snapshot, service, to, params.limit()),
    }
}

/// `approval.rules.suggest`: read-only rule candidates from approval history.
pub struct RulesSuggestHandler {
    runtime: Arc<TurnRuntime>,
}

impl RulesSuggestHandler {
    /// A handler over one process's turn runtime.
    #[must_use]
    pub fn new(runtime: Arc<TurnRuntime>) -> Self {
        Self { runtime }
    }
}

impl Handler for RulesSuggestHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let params = crate::handlers::decode_params::<RulesSuggestParams>(params)?;
            let (_session, workspace) = attached_workspace(&self.runtime, conn)?;
            let now = self.runtime.clock.now();
            let runtime = Arc::clone(&self.runtime);
            let result = tokio::task::spawn_blocking(move || {
                let (from, to) = window(now, params.days());
                let sessions = runtime
                    .index
                    .approval_session_ids_in_window(workspace.clone(), from, to)
                    .map_err(|error| error.to_string())?;
                Ok::<_, String>(suggest(
                    &runtime.event_log,
                    &runtime.permissions,
                    workspace,
                    &sessions,
                    (from, to),
                    &params,
                ))
            })
            .await;
            let log = Arc::clone(&self.runtime.log);
            let inner = result.map_err(|error| {
                crate::handlers::internal(&log, "approval.rules.suggest", error)
            })?;
            let result = inner.map_err(|detail| {
                crate::handlers::internal(&log, "approval.rules.suggest", detail)
            })?;
            crate::handlers::encode(result)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use rsia_core::permissions::{
        PathAccess, PermissionMatcher, PermissionRule, PermissionScope, RuleAuthor,
    };
    use rsia_protocol::{
        ApprovalId, ApprovalStatus, Event, EventId, PathAccess as WireAccess,
        PermissionMatcherView, SessionEvent, SessionId, Timestamp,
    };
    use rsia_storage::JsonlEventStore;

    use super::{
        Aggregate, CANDIDATE_PLACEHOLDER_TOOL, DAY_MILLIS, allow_rules_at, collect_session,
        is_covered, keep_min_count, merge_candidate, rank_candidates, window,
    };

    fn at(millis: i64) -> Timestamp {
        Timestamp::from_millis(millis)
    }

    fn command(argv: &[&str]) -> PermissionMatcher {
        PermissionMatcher::CommandPrefix {
            argv: argv.iter().map(|token| (*token).to_owned()).collect(),
        }
    }

    fn path(text: &str, access: PathAccess) -> PermissionMatcher {
        PermissionMatcher::Path {
            path: PathBuf::from(text),
            access,
        }
    }

    fn rule(
        effect: rsia_core::permissions::PermissionEffect,
        matcher: PermissionMatcher,
    ) -> PermissionRule {
        PermissionRule {
            id: rsia_protocol::PermissionRuleId::new(),
            effect,
            matcher,
            scope: PermissionScope::Project,
            created_at: at(0),
            created_by: RuleAuthor::User,
            source_session: None,
            expires_at: None,
        }
    }

    fn approval_event(
        session: SessionId,
        seq: u64,
        status: ApprovalStatus,
        suggestions: Vec<PermissionMatcherView>,
        created_at: Timestamp,
    ) -> Event {
        Event::new(
            EventId::new(),
            session,
            seq,
            SessionEvent::Approval {
                approval_id: ApprovalId::new(),
                status,
                key: None,
                host: None,
                port: None,
                rule_ids: Vec::new(),
                reason: None,
                targets: Vec::new(),
                suggestions,
            },
            None,
            None,
            created_at,
        )
        .expect("a valid approval event")
    }

    fn log_file(dir: &Path) -> PathBuf {
        let mut stack = vec![dir.to_path_buf()];
        while let Some(path) = stack.pop() {
            for entry in std::fs::read_dir(&path).expect("read the store dir") {
                let entry = entry.expect("a dir entry");
                if entry.file_type().expect("file type").is_dir() {
                    stack.push(entry.path());
                } else {
                    return entry.path();
                }
            }
        }
        panic!("no log file under {}", dir.display());
    }

    #[test]
    fn merge_counts_exact_matchers_and_keeps_the_latest_time() {
        let mut aggregates = Vec::new();
        merge_candidate(&mut aggregates, command(&["cargo", "test"]), at(10));
        merge_candidate(&mut aggregates, command(&["cargo", "test"]), at(30));
        merge_candidate(&mut aggregates, command(&["cargo", "test"]), at(20));
        assert_eq!(aggregates.len(), 1);
        assert_eq!(aggregates[0].count, 3);
        assert_eq!(aggregates[0].last_seen, at(30));

        merge_candidate(&mut aggregates, path("/x", PathAccess::Read), at(1));
        merge_candidate(&mut aggregates, path("/x", PathAccess::Write), at(1));
        merge_candidate(
            &mut aggregates,
            command(&["cargo", "test", "--release"]),
            at(1),
        );
        assert_eq!(aggregates.len(), 4);
        assert_eq!(
            aggregates
                .iter()
                .find(|aggregate| aggregate.matcher == path("/x", PathAccess::Read))
                .expect("read candidate")
                .count,
            1
        );
    }

    #[test]
    fn collect_session_only_counts_approved_events_with_suggestions() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = JsonlEventStore::open(dir.path());
        let session = SessionId::new();
        let suggestions = vec![
            PermissionMatcherView::CommandPrefix {
                argv: vec!["cargo".into(), "test".into()],
            },
            PermissionMatcherView::Path {
                path: "/repo/docs".into(),
                access: WireAccess::Read,
            },
        ];
        let events = [
            approval_event(
                session,
                1,
                ApprovalStatus::Pending,
                suggestions.clone(),
                at(10),
            ),
            approval_event(
                session,
                2,
                ApprovalStatus::Denied,
                suggestions.clone(),
                at(11),
            ),
            approval_event(
                session,
                3,
                ApprovalStatus::Expired,
                suggestions.clone(),
                at(12),
            ),
            approval_event(session, 4, ApprovalStatus::Approved, Vec::new(), at(13)),
            approval_event(
                session,
                5,
                ApprovalStatus::Approved,
                suggestions.clone(),
                at(14),
            ),
        ];
        for event in events {
            store.append(event).expect("append");
        }
        // A corrupt trailing line stops this session after the valid events.
        let file = log_file(dir.path());
        let mut text = std::fs::read_to_string(&file).expect("read log");
        text.push_str("not json\n");
        std::fs::write(&file, text).expect("write log");

        let mut aggregates = Vec::new();
        collect_session(
            &store,
            session,
            Timestamp::from_millis(0),
            Timestamp::from_millis(i64::MAX),
            &mut aggregates,
        );
        assert_eq!(aggregates.len(), 2);
        for aggregate in &aggregates {
            assert_eq!(aggregate.count, 1);
            assert_eq!(aggregate.last_seen, at(14));
        }
    }

    #[test]
    fn collect_session_keeps_only_events_inside_the_window() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = JsonlEventStore::open(dir.path());
        let session = SessionId::new();
        let suggestions = vec![PermissionMatcherView::CommandPrefix {
            argv: vec!["cargo".into()],
        }];
        for (seq, at_millis) in [(1, 10), (2, 100)] {
            store
                .append(approval_event(
                    session,
                    seq,
                    ApprovalStatus::Approved,
                    suggestions.clone(),
                    at(at_millis),
                ))
                .expect("append");
        }
        let mut aggregates = Vec::new();
        collect_session(&store, session, at(5), at(50), &mut aggregates);
        assert_eq!(aggregates.len(), 1);
        assert_eq!(aggregates[0].count, 1);
        assert_eq!(aggregates[0].last_seen, at(10));
        assert_eq!(window(at(100), 0), (at(100), at(100)));
        assert_eq!(window(at(100), 1), (at(100 - DAY_MILLIS), at(100)));
    }

    #[test]
    fn allow_rules_cover_and_ask_deny_expired_do_not() {
        use rsia_core::permissions::PermissionEffect;
        let allow_path = rule(PermissionEffect::Allow, path("/x", PathAccess::Read));
        assert!(is_covered(&path("/x", PathAccess::Read), &[&allow_path]));
        assert!(is_covered(&path("/x/y", PathAccess::Read), &[&allow_path]));
        assert!(!is_covered(&path("/x", PathAccess::Write), &[&allow_path]));
        assert!(!is_covered(&path("/y", PathAccess::Read), &[&allow_path]));

        let allow_write = rule(PermissionEffect::Allow, path("/x", PathAccess::Write));
        assert!(is_covered(&path("/x", PathAccess::Read), &[&allow_write]));

        let allow_command = rule(PermissionEffect::Allow, command(&["cargo"]));
        assert!(is_covered(&command(&["cargo", "test"]), &[&allow_command]));
        assert!(!is_covered(&command(&["rustc"]), &[&allow_command]));

        let ask = rule(PermissionEffect::Ask, command(&["cargo", "test"]));
        let deny = rule(PermissionEffect::Deny, command(&["cargo", "test"]));
        let mut expired = rule(PermissionEffect::Allow, command(&["cargo", "test"]));
        expired.expires_at = Some(rsia_protocol::Timestamp::from_millis(50));
        let snapshot = rsia_core::permissions::PermissionSnapshot {
            generation: 0,
            user: vec![ask, deny],
            project: vec![allow_command.clone(), expired],
            errors: Vec::new(),
            warnings: Vec::new(),
        };
        let covering = allow_rules_at(&snapshot, 100);
        assert_eq!(covering.len(), 1, "{covering:?}");
        assert_eq!(covering[0].matcher, allow_command.matcher);

        let allow_tool = rule(
            PermissionEffect::Allow,
            PermissionMatcher::Tool {
                tool_id: rsia_extension::ToolId::new("cargo").expect("non-empty"),
            },
        );
        assert!(!is_covered(&command(&["cargo", "test"]), &[&allow_tool]));
        assert!(!is_covered(&path("/x", PathAccess::Read), &[&allow_tool]));
        assert!(is_covered(
            &PermissionMatcher::Tool {
                tool_id: rsia_extension::ToolId::new("cargo").expect("non-empty"),
            },
            &[&allow_tool]
        ));
        assert!(!is_covered(
            &PermissionMatcher::Tool {
                tool_id: rsia_extension::ToolId::new(CANDIDATE_PLACEHOLDER_TOOL)
                    .expect("non-empty"),
            },
            &[&allow_tool]
        ));
    }

    #[test]
    fn rank_keeps_min_count_orders_and_truncates() {
        let aggregate = |argv: &[&str], count: u32, last_seen: i64| Aggregate {
            matcher: command(argv),
            count,
            last_seen: at(last_seen),
        };
        let kept = keep_min_count(
            vec![
                aggregate(&["low"], 1, 100),
                aggregate(&["older"], 5, 10),
                aggregate(&["newer"], 5, 20),
                aggregate(&["third"], 3, 30),
            ],
            3,
        );
        assert_eq!(kept.len(), 3);
        let ranked = rank_candidates(kept, 3);
        let order: Vec<Vec<String>> = ranked
            .iter()
            .map(|aggregate| match &aggregate.matcher {
                PermissionMatcher::CommandPrefix { argv } => argv.clone(),
                other => panic!("a command prefix: {other:?}"),
            })
            .collect();
        assert_eq!(
            order,
            vec![
                vec!["newer".to_owned()],
                vec!["older".to_owned()],
                vec!["third".to_owned()]
            ]
        );

        let truncated = rank_candidates(vec![aggregate(&["a"], 4, 1), aggregate(&["b"], 4, 1)], 1);
        assert_eq!(truncated.len(), 1);
        assert_eq!(truncated[0].matcher, command(&["a"]));

        let zero = rank_candidates(vec![aggregate(&["a"], 4, 1)], 0);
        assert!(zero.is_empty());
    }
}
