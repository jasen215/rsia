//! The daemon's permission-rule service and the per-turn evaluator seam
//! (spec 45.2 §3.2, §3.8).
//!
//! Exactly one [`RuleFileStore`] lives in the process. It caches each rule file
//! by `(modified, len)`, so `generation` is per store and a snapshot that sees
//! no file change returns the same generation. Every turn reads a fresh
//! snapshot through [`TurnPermissionEvaluator`], which is why a rule written by
//! `a` takes effect on the very next call.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use rsia_core::permissions::{
    OneShotRoot, PathAccess, PermissionDefaults, PermissionEffect, PermissionMatcher,
    PermissionRule, PermissionScope, PermissionSnapshot, RuleAuthor, RuleEnvironment,
    RuleFileError, RuleValidationError, SessionGrant, SessionGrantKey, SessionMemoryEntry,
    SessionMemoryKey, is_expired, render_matcher, validate_rule,
};
use rsia_core::sandbox::proxy::NetworkTarget;
use rsia_core::security::{GrantFilter, GrantLedger, LedgerError, SecurityPublication};
use rsia_core::tools::policy::{ApprovalSuggestion, PermissionEvaluator};
use rsia_extension::ToolId;
use rsia_protocol::security::{GrantScope, Principal, RequestDigest, SecuritySubject};
use rsia_protocol::{
    ApprovalId, ErrorCode, EventId, GrantId, NotificationEnvelope, PermissionEffect as WireEffect,
    PermissionRuleId, PermissionRuleView, PermissionScope as WireScope, PermissionsStatusView,
    RootMode, RulesAddParams, SessionId, Timestamp, WorkspaceId,
};
use rsia_storage::permissions::{
    RuleEnvironmentOwned, RuleFileStore, RuleFileWrite, RuleStoreError,
};

use crate::connection::ConnectionSenders;
use crate::log::DaemonLog;
use crate::publication::ConfigService;
use crate::turn::policy_integrity::BaselineConfirm;

/// The file name of the user-scope rule file at the data root.
const USER_FILE: &str = "permissions.toml";

/// The maximum number of live session grants one approval root may hold
/// (spec 142 §3.5).
pub const SESSION_GRANT_LIMIT: usize = 256;

/// The tombstone reason one `approval.rules.revoke { grant_id }` writes
/// (spec 316.2 §3.2.4). A fixed word, so a reader can tell an operator revoke
/// from a session clear.
pub const REVOKED_BY_OPERATOR: &str = "revoked_by_operator";

/// What the startup grant-migration diagnostic counted (spec 316.2 C8).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GrantMigrationReport {
    /// Every static rule in the user file and the project files.
    pub rules: usize,
    /// Rules whose matcher a v1 grant expresses without loss.
    pub mapped: usize,
    /// Rules a v1 grant cannot express and that stay on their strictest
    /// meaning.
    pub conservative: usize,
}

impl GrantMigrationReport {
    /// The one startup line.
    #[must_use]
    pub fn line(&self) -> String {
        format!(
            "security.grant_migration rules={} mapped={} conservative={} surfaces=fs,shell",
            self.rules, self.mapped, self.conservative
        )
    }
}

/// A session-grant insertion was refused because its root is full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionGrantLimit {
    /// The approval root that holds [`SESSION_GRANT_LIMIT`] grants.
    pub approval_root: SessionId,
}

impl std::fmt::Display for SessionGrantLimit {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "the session grant store holds at most {SESSION_GRANT_LIMIT} grants per root"
        )
    }
}

impl std::error::Error for SessionGrantLimit {}

/// Why a rule operation failed before it reached the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PermError {
    /// The rule (or its target) is forbidden by the hard line.
    Forbidden(String),
    /// The request is malformed or names no rule.
    Validation(String),
    /// The named rule does not exist.
    NotFound(String),
    /// The rule file could not be read or written.
    Io(String),
    /// The request conflicts with the current state of the policy store.
    Conflict(String),
}

impl PermError {
    /// Maps the failure onto the frozen protocol error.
    #[must_use]
    pub fn into_error(self) -> rsia_protocol::DomainError {
        match self {
            Self::Forbidden(message) => {
                rsia_protocol::DomainError::new(ErrorCode::Forbidden, message)
            }
            Self::Validation(message) => {
                rsia_protocol::DomainError::new(ErrorCode::Validation_, message)
            }
            Self::NotFound(message) => {
                rsia_protocol::DomainError::new(ErrorCode::NotFound_, message)
            }
            Self::Conflict(message) => {
                rsia_protocol::DomainError::new(ErrorCode::Conflict_, message)
            }
            Self::Io(message) => rsia_protocol::DomainError::new(
                ErrorCode::InternalError,
                format!("permission rule file: {message}"),
            ),
        }
    }
}

impl From<RuleStoreError> for PermError {
    fn from(error: RuleStoreError) -> Self {
        match error {
            RuleStoreError::MissingProject => {
                Self::Validation("a project rule requires a workspace".to_owned())
            }
            RuleStoreError::InvalidRule { detail } => {
                if detail.contains("forbidden") {
                    Self::Forbidden(detail)
                } else {
                    Self::Validation(detail)
                }
            }
            RuleStoreError::UnusableFile { path, detail } => Self::Validation(format!(
                "rule file {} cannot be updated: {detail}",
                path.display()
            )),
            RuleStoreError::Io { path, detail } => {
                Self::Io(format!("{}: {detail}", path.display()))
            }
        }
    }
}

/// The approval counters `security.status.permissions` reports.
///
/// They live beside the rule service so the status method reads them from the
/// one service the turn layer already shares (spec 142 §3.8).
#[derive(Debug, Default)]
pub struct ApprovalMetrics {
    approval_requests: AtomicU64,
    approval_suppressed_contained: AtomicU64,
    session_grants: AtomicU64,
    wrapper_unverified: AtomicU64,
}

impl ApprovalMetrics {
    /// Counts one `approval.audit event=request` line.
    pub fn record_approval_requested(&self) {
        self.approval_requests.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one prompt the sandbox contained instead of asking.
    pub fn record_contained(&self) {
        self.approval_suppressed_contained
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one request or allow whose verdict carried an unverified
    /// wrapper.
    pub fn record_wrapper_unverified(&self) {
        self.wrapper_unverified.fetch_add(1, Ordering::Relaxed);
    }

    /// The number of prompts the gate asked for.
    #[must_use]
    pub fn approval_requests(&self) -> u64 {
        self.approval_requests.load(Ordering::Relaxed)
    }

    /// The number of prompts containment suppressed.
    #[must_use]
    pub fn approval_suppressed_contained(&self) -> u64 {
        self.approval_suppressed_contained.load(Ordering::Relaxed)
    }

    /// The live session grants across every approval root (spec 142 §3.5).
    #[must_use]
    pub fn session_grants(&self) -> u64 {
        self.session_grants.load(Ordering::Relaxed)
    }

    /// Records the number of live session grants.
    pub fn set_session_grants(&self, count: u64) {
        self.session_grants.store(count, Ordering::Relaxed);
    }

    /// The number of decisions that carried `shell.risk.wrapper_unverified`.
    #[must_use]
    pub fn wrapper_unverified(&self) -> u64 {
        self.wrapper_unverified.load(Ordering::Relaxed)
    }
}

/// The process-wide rule service. One store, one generation counter.
pub struct PermissionService {
    store: RuleFileStore,
    /// The `<data_root>/workspaces` directory each project rule file lives in.
    /// Kept beside the store so the startup diagnostic can count every project
    /// file without a workspace list (spec 316.2 C8).
    projects: PathBuf,
    env: RuleEnvironmentOwned,
    config: Option<Arc<ConfigService>>,
    log: Option<Arc<DaemonLog>>,
    metrics: Arc<ApprovalMetrics>,
    seen_errors: Mutex<BTreeSet<(PathBuf, String)>>,
    seen_warnings: Mutex<BTreeSet<(PathBuf, String)>>,
    /// Every live connection, attached once after startup built this service.
    connections: OnceLock<Arc<ConnectionSenders>>,
    /// The one process-wide grant ledger the session grants live in
    /// (spec 316.2 §3.3). The 142 store it replaces had no other writer.
    ledger: Arc<GrantLedger>,
    /// The in-memory session-memory entries, bucketed by approval root
    /// (spec 314.1 C3). They share [`SESSION_GRANT_LIMIT`] with the grants.
    session_memory: Mutex<HashMap<SessionId, Vec<SessionMemoryEntry>>>,
    /// The live network session grants of one approval root (spec 342 §3.2).
    ///
    /// One target is a member: there is no per-entry id because nothing reads
    /// one. The bucket is its own store with its own lock and its own count,
    /// so a network grant never shows up in `status.session_grants` and never
    /// consumes [`SESSION_GRANT_LIMIT`] (spec 342 D3, D8).
    network_session_grants: Mutex<HashMap<SessionId, HashSet<NetworkTarget>>>,
    /// The bounded display map of revoked grants the listing renders from
    /// (spec 316.2 §3.2.4, D10). A display cache only: the ledger tombstone is
    /// the authority.
    revoked_grants: crate::approval_grants::RevokedGrantViews,
}

impl PermissionService {
    /// The service over `data_root` and the `<data_root>/workspaces` directory.
    #[must_use]
    pub fn new(data_root: PathBuf, projects: PathBuf, config: Arc<ConfigService>) -> Self {
        Self::build(data_root, projects, Some(config), None)
    }

    /// The same store with an explicit home directory.
    #[must_use]
    pub fn new_with_home(
        data_root: PathBuf,
        projects: PathBuf,
        config: Arc<ConfigService>,
        home: PathBuf,
    ) -> Self {
        Self::build(data_root, projects, Some(config), Some(home))
    }

    /// The same store with no published configuration; tests use it when they
    /// only need the rule-file semantics.
    #[must_use]
    pub fn for_test(data_root: PathBuf, projects: PathBuf) -> Self {
        let home = data_root.join("home");
        Self::build(data_root, projects, None, Some(home))
    }

    fn build(
        data_root: PathBuf,
        projects: PathBuf,
        config: Option<Arc<ConfigService>>,
        home: Option<PathBuf>,
    ) -> Self {
        let env = RuleEnvironmentOwned {
            data_root: data_root.clone(),
            home: home.or_else(|| std::env::var_os("HOME").map(PathBuf::from)),
            workspace_roots: Vec::new(),
        };
        let store = RuleFileStore::new(data_root.join(USER_FILE), projects.clone(), env.clone());
        Self {
            store,
            projects,
            env,
            config,
            log: None,
            metrics: Arc::new(ApprovalMetrics::default()),
            seen_errors: Mutex::new(BTreeSet::new()),
            seen_warnings: Mutex::new(BTreeSet::new()),
            connections: OnceLock::new(),
            ledger: Arc::new(GrantLedger::new(Arc::new(SecurityPublication::new()))),
            session_memory: Mutex::new(HashMap::new()),
            network_session_grants: Mutex::new(HashMap::new()),
            revoked_grants: crate::approval_grants::RevokedGrantViews::new(),
        }
    }

    /// The same service over an existing ledger (spec 316.2 §3.3).
    ///
    /// Startup passes the one process-wide ledger the approval hub and the
    /// permit store share, so a session grant and a one-shot permit never
    /// live in two publications.
    #[must_use]
    pub fn with_ledger(mut self, ledger: Arc<GrantLedger>) -> Self {
        self.ledger = ledger;
        self
    }

    /// The ledger the session grants live in.
    #[must_use]
    pub fn ledger(&self) -> &Arc<GrantLedger> {
        &self.ledger
    }

    /// Counts the static rules the grant migration sees: one `mapped` per
    /// matcher a v1 grant expresses without loss, one `conservative` per
    /// matcher it cannot (spec 316.2 §3.1, C8).
    #[must_use]
    pub fn grant_migration_report(&self) -> GrantMigrationReport {
        let mut matchers: Vec<PermissionMatcher> = self
            .snapshot(None)
            .user
            .iter()
            .map(|rule| rule.matcher.clone())
            .collect();
        if let Ok(entries) = std::fs::read_dir(&self.projects) {
            for entry in entries.flatten() {
                if !entry.path().is_dir() {
                    continue;
                }
                let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                let Ok(workspace) = WorkspaceId::parse(&name) else {
                    continue;
                };
                matchers.extend(
                    self.snapshot(Some(workspace))
                        .project
                        .iter()
                        .map(|rule| rule.matcher.clone()),
                );
            }
        }
        let mut report = GrantMigrationReport::default();
        for matcher in &matchers {
            match matcher {
                PermissionMatcher::Path { .. } | PermissionMatcher::CommandPrefix { .. } => {
                    report.mapped += 1;
                }
                PermissionMatcher::Tool { .. } => report.conservative += 1,
            }
        }
        report.rules = matchers.len();
        report
    }

    /// Writes the startup grant-migration line, and one warning per matcher
    /// category a v1 grant cannot express (spec 316.2 C8, D11).
    ///
    /// The line carries counts only: a path, a command or a tool id never
    /// reaches the log. The run is never blocked, and no rule file is written.
    pub fn log_grant_migration(&self) {
        let report = self.grant_migration_report();
        let Some(log) = self.log.as_ref() else {
            return;
        };
        log.line(&report.line());
        if report.conservative > 0 {
            log.warn(&format!(
                "security.grant_migration_conservative matcher=tool count={} action=ask",
                report.conservative
            ));
        }
    }

    /// The bounded display map of revoked grants (spec 316.2 §3.2.4).
    #[must_use]
    pub fn revoked_grants(&self) -> &crate::approval_grants::RevokedGrantViews {
        &self.revoked_grants
    }

    /// Revoke one grant by id: the ledger drops it and keeps the tombstone,
    /// the display map keeps its row (spec 316.2 §3.2.4).
    ///
    /// Returns whether the grant was live. An unknown id is not an error: the
    /// caller reports `revoked: 0` and the ledger is untouched.
    pub fn revoke_grant(&self, grant_id: rsia_protocol::GrantId) -> bool {
        let now = Timestamp::from_millis(now_millis());
        let live = self
            .ledger
            .active()
            .grants
            .iter()
            .find(|grant| grant.id == grant_id)
            .cloned();
        match self.ledger.revoke(grant_id, REVOKED_BY_OPERATOR, now) {
            Ok(rsia_core::security::RevokeOutcome::Revoked { tombstone, .. }) => {
                if let Some(grant) = live.as_ref() {
                    self.revoked_grants.record(grant, &tombstone);
                }
                self.refresh_session_gauge();
                true
            }
            Ok(rsia_core::security::RevokeOutcome::NotFound) => false,
            Err(error) => {
                if let Some(log) = self.log.as_ref() {
                    log.warn(&format!(
                        "security.state_changed reason=grant_revoke_failed area=permissions code={}",
                        ledger_error_code(&error)
                    ));
                }
                false
            }
        }
    }

    /// Record unreadable rule files in the process log once per `(path,
    /// signature)`.
    #[must_use]
    pub fn with_log(mut self, log: Arc<DaemonLog>) -> Self {
        self.log = Some(log);
        self
    }

    /// Attaches the live connection registry so an unreadable rule file can
    /// broadcast `security.state_changed` (spec 45.2 §3.2 rule 4).
    ///
    /// Startup builds this service before the connection registry exists, so
    /// the attachment is a one-time setter after both are available.
    pub fn attach_connections(&self, connections: Arc<ConnectionSenders>) {
        let _ = self.connections.set(connections);
    }

    /// The data root the store validates against.
    #[must_use]
    pub fn data_root(&self) -> &Path {
        &self.env.data_root
    }

    /// The approval counters this service shares with the turn observers.
    #[must_use]
    pub fn metrics(&self) -> Arc<ApprovalMetrics> {
        Arc::clone(&self.metrics)
    }

    /// The user's home directory, when known.
    #[must_use]
    pub fn home(&self) -> Option<&Path> {
        self.env.home.as_deref()
    }

    /// The home directory the baseline covers, or the data root when the home
    /// is unknown.
    #[must_use]
    pub fn home_or_data_root(&self) -> PathBuf {
        self.env
            .home
            .clone()
            .unwrap_or_else(|| self.env.data_root.clone())
    }

    /// Whether an operator confirmation rebuilds the accepted policy baseline
    /// (spec 325 §3.6).
    ///
    /// A missing configuration, table or field reads as `true`.
    #[must_use]
    pub fn policy_baseline_reconfirm(&self) -> bool {
        self.config
            .as_ref()
            .and_then(|config| {
                config
                    .snapshot()
                    .0
                    .deployment
                    .permissions
                    .as_ref()
                    .map(|table| table.policy_baseline_reconfirm)
            })
            .unwrap_or(true)
    }

    /// The current rules visible to `workspace`.
    #[must_use]
    pub fn snapshot(&self, workspace: Option<WorkspaceId>) -> Arc<PermissionSnapshot> {
        let snapshot = self.store.load(workspace);
        self.record_new_errors(&snapshot.errors);
        self.record_warnings(&snapshot.warnings);
        Arc::new(snapshot)
    }

    /// The published `[permissions]` defaults, or the defaults when absent.
    #[must_use]
    pub fn defaults(&self) -> PermissionDefaults {
        self.config
            .as_ref()
            .and_then(|config| {
                config
                    .snapshot()
                    .0
                    .deployment
                    .permissions
                    .as_ref()
                    .and_then(|table| table.resolve().ok())
            })
            .unwrap_or_default()
    }

    /// Whether a suggested matcher passes creation-time validation.
    ///
    /// This is the same validation `add` runs, so a suggestion the UI offers is
    /// exactly a rule the store accepts. The full environment check (data
    /// root, home, credentials, protected workspace files) runs here; the
    /// suggestion generator alone only checks the stateless hard line.
    #[must_use]
    pub fn suggestion_allowed(&self, suggestion: &ApprovalSuggestion) -> bool {
        let rule = PermissionRule {
            id: PermissionRuleId::new(),
            effect: PermissionEffect::Allow,
            matcher: suggestion.matcher.clone(),
            scope: suggestion.scope,
            created_at: Timestamp::from_millis(0),
            created_by: RuleAuthor::User,
            source_session: None,
            expires_at: None,
        };
        validate_rule(&rule, &self.env.as_borrowed()).is_ok()
    }

    /// The suggestion rewritten to the matcher `add` will persist.
    ///
    /// A read of one file is stored as its parent directory because the fs
    /// tools root a call at a directory (spec 45.2 §3.7). The `a` label and the
    /// one-shot mount use this form, so the approver sees the exact rule.
    #[must_use]
    pub fn stored_suggestion(&self, suggestion: &ApprovalSuggestion) -> ApprovalSuggestion {
        let matcher = store_matcher(suggestion.matcher.clone());
        if matcher == suggestion.matcher {
            return suggestion.clone();
        }
        ApprovalSuggestion {
            scope: suggestion.scope,
            summary: rsia_core::permissions::suggestion_summary(&matcher),
            matcher,
        }
    }

    /// Record one session grant in the ledger (spec 316.2 §3.3).
    ///
    /// The matcher is mapped by [`crate::approval_grants::capability_for_matcher`];
    /// a matcher the v1 grant cannot express writes nothing and returns
    /// `Ok(None)`. Re-adding an equal grant returns the id the first add
    /// produced, so a retried approval response is idempotent. A root already
    /// holding [`SESSION_GRANT_LIMIT`] grants together with its session-memory
    /// entries refuses the new one and records
    /// `security.state_changed reason=session_grant_limit`; the caller then
    /// fails the asking call closed.
    ///
    /// # Errors
    ///
    /// Returns [`SessionGrantLimit`] when the root is full or the ledger refuses
    /// the grant.
    #[expect(
        clippy::too_many_arguments,
        reason = "one legacy grant names every frozen fact; a struct would only rename them"
    )]
    pub fn record_session_grant(
        &self,
        subject: &SecuritySubject,
        approval_root: SessionId,
        workspace: WorkspaceId,
        cwd: PathBuf,
        matcher: PermissionMatcher,
        created_at: Timestamp,
        source_approval_id: ApprovalId,
    ) -> Result<Option<GrantId>, SessionGrantLimit> {
        self.record_grant(
            subject,
            approval_root,
            workspace,
            cwd,
            matcher,
            created_at,
            source_approval_id,
            None,
        )
    }

    /// Record the `remember=true` grant: the same mapping bound to the frozen
    /// request digest (spec 316.2 §3.3).
    ///
    /// # Errors
    ///
    /// Returns [`SessionGrantLimit`] under the same rules as
    /// [`Self::record_session_grant`].
    #[expect(
        clippy::too_many_arguments,
        reason = "one legacy grant names every frozen fact plus the frozen request digest"
    )]
    pub fn record_remember_grant(
        &self,
        subject: &SecuritySubject,
        approval_root: SessionId,
        workspace: WorkspaceId,
        cwd: PathBuf,
        matcher: PermissionMatcher,
        created_at: Timestamp,
        source_approval_id: ApprovalId,
        digest: RequestDigest,
    ) -> Result<Option<GrantId>, SessionGrantLimit> {
        self.record_grant(
            subject,
            approval_root,
            workspace,
            cwd,
            matcher,
            created_at,
            source_approval_id,
            Some(digest),
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "one legacy grant names every frozen fact"
    )]
    fn record_grant(
        &self,
        subject: &SecuritySubject,
        approval_root: SessionId,
        workspace: WorkspaceId,
        cwd: PathBuf,
        matcher: PermissionMatcher,
        created_at: Timestamp,
        source_approval_id: ApprovalId,
        digest: Option<RequestDigest>,
    ) -> Result<Option<GrantId>, SessionGrantLimit> {
        let keys = SessionGrantKey {
            approval_root,
            workspace: workspace.clone(),
            cwd,
            matcher: matcher.clone(),
        };
        let Some(mut grant) = crate::approval_grants::capability_for_matcher(
            subject,
            Principal::User,
            &keys,
            &matcher,
            created_at,
            source_approval_id,
        ) else {
            return Ok(None);
        };
        grant.constraints.exact_args_digest = digest;
        if let Some(existing) = self
            .session_grants(approval_root)
            .into_iter()
            .find(|existing| {
                existing.key.workspace == workspace
                    && existing.key.cwd == keys.cwd
                    && existing.key.matcher == matcher
            })
        {
            return Ok(Some(crate::approval_grants::grant_id_of(existing.rule_id)));
        }
        let held =
            self.session_grant_count(approval_root) + self.session_memory_count(approval_root);
        self.check_session_capacity(approval_root, &keys.cwd, held)?;
        match self
            .ledger
            .commit_grants(std::slice::from_ref(&grant), created_at)
        {
            Ok(_) => {
                self.refresh_session_gauge();
                Ok(Some(grant.id))
            }
            Err(error) => {
                if let Some(log) = self.log.as_ref() {
                    log.warn(&format!(
                        "security.state_changed reason=session_grant_ledger area=permissions \
                         root={} code={}",
                        approval_root,
                        ledger_error_code(&error)
                    ));
                }
                Err(SessionGrantLimit { approval_root })
            }
        }
    }

    /// Record one in-memory session grant for `approval_root` (spec 142 §3.5).
    ///
    /// Test-facing wrapper over [`Self::record_session_grant`]: it names a
    /// placeholder subject and no approval, which is what a grant seeded before
    /// the approval path existed looks like. A matcher the v1 grant cannot
    /// express still yields an id here, because this wrapper only exists for
    /// tests that seed the store directly.
    ///
    /// # Errors
    ///
    /// Returns [`SessionGrantLimit`] when the root is full.
    pub fn add_session_grant(
        &self,
        approval_root: SessionId,
        workspace: WorkspaceId,
        cwd: PathBuf,
        matcher: PermissionMatcher,
        created_at: Timestamp,
    ) -> Result<PermissionRuleId, SessionGrantLimit> {
        let Some(subject) = crate::approval_grants::subject_for_root(approval_root) else {
            return Err(SessionGrantLimit { approval_root });
        };
        match self.record_session_grant(
            &subject,
            approval_root,
            workspace,
            cwd,
            matcher,
            created_at,
            rsia_protocol::UlidId::from_ulid(ulid::Ulid::nil()),
        )? {
            Some(grant_id) => Ok(crate::approval_grants::rule_id_of(grant_id)),
            None => Err(SessionGrantLimit { approval_root }),
        }
    }

    /// Record one in-memory session-memory entry for `approval_root`
    /// (spec 314.1 C3).
    ///
    /// The store shares [`SESSION_GRANT_LIMIT`] with the session grants: a
    /// root that already holds the limit refuses the new entry, and the
    /// asking call fails closed. Re-adding an equal key returns the id the
    /// first add produced.
    ///
    /// # Errors
    ///
    /// Returns [`SessionGrantLimit`] when the root is full.
    pub fn add_session_memory(
        &self,
        approval_root: SessionId,
        workspace: WorkspaceId,
        cwd: PathBuf,
        key: SessionMemoryKey,
        created_at: Timestamp,
    ) -> Result<PermissionRuleId, SessionGrantLimit> {
        let rule_id = {
            let mut memory = self
                .session_memory
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let held = memory.get(&approval_root).map_or(0, Vec::len)
                + self.session_grant_count(approval_root);
            let entries = memory.entry(approval_root).or_default();
            if let Some(existing) = entries.iter().find(|entry| entry.key == key) {
                return Ok(existing.rule_id);
            }
            self.check_session_capacity(approval_root, &cwd, held)?;
            let rule_id = PermissionRuleId::new();
            entries.push(SessionMemoryEntry {
                key,
                approval_root,
                workspace,
                cwd,
                rule_id,
                created_at,
            });
            rule_id
        };
        self.refresh_session_gauge();
        Ok(rule_id)
    }

    /// Refuses one more entry when the root already holds
    /// [`SESSION_GRANT_LIMIT`] grants and session-memory entries together,
    /// recording the same `security.state_changed` line for both stores
    /// (spec 314.1 C3).
    fn check_session_capacity(
        &self,
        approval_root: SessionId,
        cwd: &Path,
        held: usize,
    ) -> Result<(), SessionGrantLimit> {
        if held < SESSION_GRANT_LIMIT {
            return Ok(());
        }
        if let Some(log) = self.log.as_ref() {
            log.warn(&format!(
                "security.state_changed reason=session_grant_limit area=permissions \
                 root={} cwd={} held={}",
                approval_root,
                cwd.display(),
                held
            ));
        }
        Err(SessionGrantLimit { approval_root })
    }

    /// Report both stores in the one gauge, because they share one limit
    /// (spec 316.2 §3.3).
    fn refresh_session_gauge(&self) {
        let memory = self
            .session_memory
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let grants = self
            .ledger
            .grants_for(&GrantFilter::All)
            .iter()
            .filter(|grant| matches!(grant.scope, GrantScope::Session { .. }))
            .count();
        self.metrics.set_session_grants(
            count_grants(std::iter::once(grants)) + count_grants(memory.values().map(Vec::len)),
        );
    }

    /// How many ledger session grants `approval_root` holds.
    #[must_use]
    fn session_grant_count(&self, approval_root: SessionId) -> usize {
        self.session_grants(approval_root).len()
    }

    /// The session-memory entry `approval_root` holds for `key`
    /// (spec 314.1 C3).
    #[must_use]
    pub fn session_memory_grant(
        &self,
        approval_root: SessionId,
        key: &SessionMemoryKey,
    ) -> Option<PermissionRuleId> {
        self.session_memory
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&approval_root)?
            .iter()
            .find(|entry| &entry.key == key)
            .map(|entry| entry.rule_id)
    }

    /// How many session-memory entries `approval_root` holds (spec 302 §2.1
    /// item 7).
    #[must_use]
    pub fn session_memory_count(&self, approval_root: SessionId) -> usize {
        self.session_memory
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&approval_root)
            .map_or(0, Vec::len)
    }

    /// The live session grants `approval_root` holds, derived from the ledger
    /// (spec 316.2 §3.3).
    #[must_use]
    pub fn session_grants(&self, approval_root: SessionId) -> Vec<SessionGrant> {
        self.ledger
            .grants_for(&GrantFilter::ApprovalRoot(approval_root))
            .iter()
            .filter_map(crate::approval_grants::session_grant_from)
            .collect()
    }

    /// Whether `approval_root` may record one more session grant.
    ///
    /// The approval surface uses this before offering `s`, so the grant the
    /// approver would choose is one [`Self::add_session_grant`] accepts. The
    /// session-memory entries count against the same limit (spec 314.1 C3).
    #[must_use]
    pub fn session_grant_has_capacity(&self, approval_root: SessionId) -> bool {
        self.session_grant_count(approval_root) + self.session_memory_count(approval_root)
            < SESSION_GRANT_LIMIT
    }

    /// Every live session grant recorded for `workspace`, oldest first.
    ///
    /// The store buckets grants by approval root, so a listing that names no
    /// root has to flatten the buckets and filter by the workspace the grant
    /// was made in (spec 142 §3.5).
    #[must_use]
    pub fn session_grants_for_workspace(&self, workspace: WorkspaceId) -> Vec<SessionGrant> {
        let mut grants: Vec<SessionGrant> = self
            .ledger
            .grants_for(&GrantFilter::Workspace(workspace.clone()))
            .iter()
            .filter_map(crate::approval_grants::session_grant_from)
            .filter(|grant| grant.key.workspace == workspace)
            .collect();
        grants.sort_by_key(|grant| (grant.created_at, grant.rule_id));
        grants
    }

    /// Remember one network target for `approval_root` (spec 342 §3.2).
    ///
    /// This is the only write point of a network session grant: the proxy's
    /// `s` answer and any later tool-gate `s` both call it. Re-adding an equal
    /// target keeps the single member, and there is no limit and no failure,
    /// so the approval card always offers `s` (spec 342 §3.3, D8).
    pub fn add_network_session_grant(&self, approval_root: SessionId, target: &NetworkTarget) {
        self.network_session_grants
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(approval_root)
            .or_default()
            .insert(target.clone());
    }

    /// Whether `approval_root` already holds a session grant for `target`
    /// (spec 342 §3.3).
    ///
    /// This is the only membership read of a network session grant. A proxy
    /// without a ledger handle never reaches it and therefore never allows a
    /// target by grant.
    #[must_use]
    pub fn has_network_session_grant(
        &self,
        approval_root: SessionId,
        target: &NetworkTarget,
    ) -> bool {
        self.network_session_grants
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&approval_root)
            .is_some_and(|targets| targets.contains(target))
    }

    /// Drop every grant one root holds, or every grant when `None`.
    ///
    /// The session-memory entries of the same root go with the grants: they
    /// are remembered approvals of the same session (spec 314.1 C3). The
    /// network bucket goes with them too (spec 342 §3.2), which is what makes
    /// a clear, an estop, and a config re-apply revoke a network grant without
    /// any invalidation hook.
    pub fn clear_session_grants(&self, approval_root: Option<SessionId>) {
        {
            let mut memory = self
                .session_memory
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut network = self
                .network_session_grants
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match approval_root {
                Some(root) => {
                    memory.remove(&root);
                    network.remove(&root);
                }
                None => {
                    memory.clear();
                    network.clear();
                }
            }
        }
        self.revoked_grants.clear(approval_root);
        let now = Timestamp::from_millis(now_millis());
        let cleared = match approval_root {
            Some(root) => self.ledger.clear_session(root, now),
            None => self.ledger.clear_all(now),
        };
        if let Err(error) = cleared
            && let Some(log) = self.log.as_ref()
        {
            log.warn(&format!(
                "security.state_changed reason=session_grant_clear_failed area=permissions code={}",
                ledger_error_code(&error)
            ));
        }
        self.refresh_session_gauge();
    }

    /// Validate one `rsia ask --add-dir` root.
    ///
    /// This runs exactly the creation-time path rules (`validate_rule` on a
    /// `Path` matcher): the path must be absolute and existing, and it may not
    /// cover the data root, home, a credential directory, a system root, or a
    /// protected workspace file. Nothing is written to a rule file.
    ///
    /// A read of a single file falls back to its parent directory, matching
    /// the one-shot mount an `o` approval builds.
    ///
    /// # Errors
    ///
    /// [`RuleValidationError::Invalid`] for a relative or missing path, and
    /// [`RuleValidationError::Forbidden`] for a protected target.
    pub fn add_dir_root(
        &self,
        path: &Path,
        write: bool,
    ) -> Result<OneShotRoot, RuleValidationError> {
        if !path.is_absolute() {
            return Err(RuleValidationError::Invalid {
                field: "path".to_owned(),
                detail: format!("{} is not absolute", path.display()),
            });
        }
        let access = if write {
            PathAccess::Write
        } else {
            PathAccess::Read
        };
        let candidate = PermissionRule {
            id: PermissionRuleId::new(),
            effect: PermissionEffect::Allow,
            matcher: PermissionMatcher::Path {
                path: path.to_path_buf(),
                access,
            },
            scope: PermissionScope::Project,
            created_at: Timestamp::from_millis(0),
            created_by: RuleAuthor::User,
            source_session: None,
            expires_at: None,
        };
        let normalized = validate_rule(&candidate, &self.env.as_borrowed())?;
        let PermissionMatcher::Path { path, .. } = normalized.matcher else {
            // The candidate above is a Path matcher; validate_rule preserves
            // the matcher kind, so this branch names a broken invariant.
            return Err(RuleValidationError::Invalid {
                field: "path".to_owned(),
                detail: "the validated matcher changed shape".to_owned(),
            });
        };
        let path = if !write && path.is_file() {
            path.parent().map_or(path.clone(), Path::to_path_buf)
        } else {
            path
        };
        Ok(OneShotRoot {
            path,
            mode: if write { RootMode::Rw } else { RootMode::Ro },
        })
    }

    /// Validate and persist one rule, returning the stored form.
    ///
    /// # Errors
    ///
    /// Returns [`PermError::Validation`] for a project rule without a
    /// workspace, [`PermError::Forbidden`] for a hard-line target, and
    /// [`PermError::Io`] when the file cannot be written.
    pub fn add(
        &self,
        workspace: Option<WorkspaceId>,
        request: RulesAddParams,
    ) -> Result<PermissionRule, PermError> {
        self.add_for_session(workspace, request, None)
    }

    /// [`Self::add`] with the approval that produced the rule recorded.
    ///
    /// # Errors
    ///
    /// See [`Self::add`].
    pub fn add_for_session(
        &self,
        workspace: Option<WorkspaceId>,
        request: RulesAddParams,
        source_session: Option<rsia_protocol::SessionId>,
    ) -> Result<PermissionRule, PermError> {
        self.add_in(workspace, &[], request, source_session)
    }

    /// [`Self::add_for_session`] with the workspace's roots.
    ///
    /// The roots make the protected-file check live: a write rule that would
    /// cover `WORKSPACE.md`, `AGENT.md`, or `PERMISSIONS.toml` is refused with
    /// the real workspace layout instead of the name check alone (spec 45.2
    /// §3.7 rule 4).
    ///
    /// # Errors
    ///
    /// See [`Self::add`].
    pub fn add_in(
        &self,
        workspace: Option<WorkspaceId>,
        workspace_roots: &[PathBuf],
        request: RulesAddParams,
        source_session: Option<rsia_protocol::SessionId>,
    ) -> Result<PermissionRule, PermError> {
        let scope = core_scope(request.scope);
        if scope == PermissionScope::Project && workspace.is_none() {
            return Err(PermError::Validation(
                "a project rule requires a workspace".to_owned(),
            ));
        }
        let matcher = store_matcher(core_matcher(&request.matcher)?);
        let candidate = PermissionRule {
            id: PermissionRuleId::new(),
            effect: core_effect(request.effect),
            matcher,
            scope,
            created_at: Timestamp::from_millis(now_millis()),
            created_by: RuleAuthor::User,
            source_session,
            expires_at: request.expires_at,
        };
        let (snapshot, written) =
            self.store
                .add_with_roots(scope, workspace, candidate.clone(), workspace_roots)?;
        self.accept_rule_write(&written);
        let env = RuleEnvironment {
            data_root: &self.env.data_root,
            home: self.env.home.as_deref(),
            workspace_roots,
        };
        let normalized = validate_rule(&candidate, &env)
            .map(|rule| rule.matcher)
            .unwrap_or_else(|_| candidate.matcher.clone());
        snapshot
            .user
            .iter()
            .chain(snapshot.project.iter())
            .find(|rule| rule.id == candidate.id || rule.matcher == normalized)
            .cloned()
            .ok_or_else(|| PermError::Io("the written rule was not readable back".to_owned()))
    }

    /// Revoke one rule id, every rule in a scope, or the newest rule.
    ///
    /// `all` wins over `rule_id`; with neither, the most recently created rule
    /// in `scope` is removed (`rsia permissions revoke last`).
    ///
    /// # Errors
    ///
    /// Returns [`PermError::Validation`] when the target cannot be resolved and
    /// [`PermError::Io`] when the file cannot be written.
    pub fn revoke(
        &self,
        workspace: Option<WorkspaceId>,
        rule_id: Option<PermissionRuleId>,
        scope: Option<WireScope>,
        all: bool,
    ) -> Result<u32, PermError> {
        let snapshot = self.snapshot(workspace.clone());
        let scope = match scope {
            Some(scope) => core_scope(scope),
            None => match rule_id {
                Some(id) => find_rule_scope(&snapshot, id)
                    .ok_or_else(|| PermError::NotFound("permission rule not found".to_owned()))?,
                None => {
                    return Err(PermError::Validation(
                        "a revoke requires a rule id or all".to_owned(),
                    ));
                }
            },
        };
        if scope == PermissionScope::Project && workspace.is_none() {
            return Err(PermError::Validation(
                "a project rule requires a workspace".to_owned(),
            ));
        }

        if all {
            let (removed, written) = self.store.revoke_all(scope, workspace)?;
            if let Some(written) = written {
                self.accept_rule_write(&written);
            }
            return Ok(removed);
        }

        let id = match rule_id {
            Some(id) => id,
            None => newest_rule(&snapshot, scope)
                .map(|rule| rule.id)
                .ok_or_else(|| PermError::NotFound("no permission rule to revoke".to_owned()))?,
        };
        let removed = self.store.revoke(scope, workspace, id)?;
        if let Some(written) = removed {
            self.accept_rule_write(&written);
            Ok(1)
        } else {
            Err(PermError::NotFound("permission rule not found".to_owned()))
        }
    }

    /// Rebuilds the accepted policy baseline and the anchor record from what is
    /// on disk, then drops the rule-file cache (spec 325 §3.4).
    ///
    /// # Errors
    ///
    /// Returns [`PermError::Conflict`] when the switch is off, and
    /// [`PermError::Io`] when the baseline or the record cannot be rebuilt; a
    /// failure leaves the previous state and record in place.
    pub fn confirm_baseline(&self, log: &Arc<DaemonLog>) -> Result<BaselineConfirm, PermError> {
        if !self.policy_baseline_reconfirm() {
            return Err(PermError::Conflict(
                "policy baseline reconfirmation is disabled by [permissions].policy_baseline_reconfirm"
                    .to_owned(),
            ));
        }
        let checker = crate::turn::policy_integrity::DaemonPolicyIntegrity::shared(
            &self.env.data_root,
            &self.home_or_data_root(),
            log,
            true,
        );
        let outcome = checker.confirm(log).map_err(PermError::Io)?;
        self.store.invalidate_cache();
        Ok(outcome)
    }

    /// Accepts an authoritative rule-file write into the baseline
    /// (spec 325 §3.3.1).
    ///
    /// A service built without a log is a test double: nothing is wired,
    /// because the acceptance has no daemon log to report to.
    fn accept_rule_write(&self, written: &RuleFileWrite) {
        let Some(log) = self.log.as_ref() else {
            return;
        };
        if !self.policy_baseline_reconfirm() {
            return;
        }
        crate::turn::policy_integrity::accept_rule_write(
            &self.env.data_root,
            &self.home_or_data_root(),
            log,
            written,
        );
    }

    /// The rules in `scope` as wire views, with the store's generation.
    #[must_use]
    pub fn list(
        &self,
        workspace: Option<WorkspaceId>,
        scope: Option<WireScope>,
        read_only_roots: &[PathBuf],
    ) -> (Arc<PermissionSnapshot>, Vec<PermissionRuleView>) {
        let snapshot = self.snapshot(workspace);
        let rules = snapshot
            .user
            .iter()
            .chain(snapshot.project.iter())
            .filter(|rule| scope.is_none_or(|scope| core_scope(scope) == rule.scope))
            .map(|rule| self.rule_view(rule, read_only_roots))
            .collect();
        (snapshot, rules)
    }

    /// Counts for `security.status.permissions`.
    #[must_use]
    pub fn status(
        &self,
        workspace: Option<WorkspaceId>,
        read_only_roots: &[PathBuf],
    ) -> PermissionsStatusView {
        // The gauge is refreshed from the ledger and the memory store here, so
        // `security.status` always reports the live count even if a mutation
        // path missed it (spec 316.2 §3.3).
        self.refresh_session_gauge();
        let snapshot = self.snapshot(workspace);
        let active_rules = snapshot
            .user
            .iter()
            .chain(snapshot.project.iter())
            .filter(|rule| rule_is_active(&rule.matcher, read_only_roots))
            .count();
        PermissionsStatusView {
            user_rules: to_u32(snapshot.user.len()),
            project_rules: to_u32(snapshot.project.len()),
            active_rules: to_u32(active_rules),
            errors: to_u32(snapshot.errors.len()),
            generation: snapshot.generation,
            approval_requests: self.metrics.approval_requests(),
            approval_suppressed_contained: self.metrics.approval_suppressed_contained(),
            session_grants: u32::try_from(self.metrics.session_grants()).unwrap_or(u32::MAX),
            wrapper_unverified: self.metrics.wrapper_unverified(),
        }
    }

    /// One rule view; `active` is display-only and never widens the gate.
    #[must_use]
    pub fn rule_view(
        &self,
        rule: &PermissionRule,
        read_only_roots: &[PathBuf],
    ) -> PermissionRuleView {
        PermissionRuleView {
            id: rule.id,
            effect: wire_effect(rule.effect),
            scope: wire_scope(rule.scope),
            matcher: wire_matcher(&rule.matcher),
            created_at: rule.created_at,
            expires_at: rule.expires_at,
            active: !is_expired(rule) && rule_is_active(&rule.matcher, read_only_roots),
            summary: render_matcher(&rule.matcher),
        }
    }

    /// Log one line and broadcast one notification per unseen
    /// `(path, message)` pair.
    ///
    /// The signature is the error's path plus its code and message, so a file
    /// that stays broken does not spam: only a new failure or a changed one
    /// emits again.
    fn record_new_errors(&self, errors: &[RuleFileError]) {
        self.for_each_new_diagnostic(&self.seen_errors, errors, |error, total| {
            if let Some(log) = self.log.as_ref() {
                log.warn(&format!(
                    "permission.state_changed area=permissions path={} code={} errors={}",
                    error.path.display(),
                    error.code,
                    total
                ));
            }
            if let Some(connections) = self.connections.get() {
                let envelope = NotificationEnvelope::daemon(
                    "security.state_changed",
                    crate::config::DAEMON_PROTOCOL_VERSION.to_string(),
                    EventId::new(),
                    Timestamp::from_millis(now_millis()),
                    serde_json::json!({
                        "engaged": false,
                        "scope": "global",
                        "reason": "permission rule file unreadable",
                        "area": "permissions",
                        "path": error.path.display().to_string(),
                        "code": error.code,
                    }),
                );
                connections.broadcast(envelope.to_notification());
            }
        });
    }

    /// Log a dropped legacy rule once; the file loaded, so this is not a
    /// security-state change.
    fn record_warnings(&self, warnings: &[RuleFileError]) {
        self.for_each_new_diagnostic(&self.seen_warnings, warnings, |warning, _total| {
            if let Some(log) = self.log.as_ref() {
                log.warn(&format!(
                    "permission.migration_warning path={} message={}",
                    warning.path.display(),
                    warning.message
                ));
            }
        });
    }

    /// Calls `render` once for each `(path, code:message)` not seen before.
    fn for_each_new_diagnostic(
        &self,
        seen: &Mutex<BTreeSet<(PathBuf, String)>>,
        items: &[RuleFileError],
        mut render: impl FnMut(&RuleFileError, usize),
    ) {
        let mut seen = seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for item in items {
            let key = (item.path.clone(), format!("{}:{}", item.code, item.message));
            if seen.insert(key) {
                render(item, items.len());
            }
        }
    }
}

/// The per-turn evaluator: one workspace and the published defaults.
pub struct TurnPermissionEvaluator {
    service: Arc<PermissionService>,
    workspace: WorkspaceId,
    defaults: PermissionDefaults,
}

impl TurnPermissionEvaluator {
    /// An evaluator reading `service` for `workspace`.
    #[must_use]
    pub fn new(service: Arc<PermissionService>, workspace: WorkspaceId) -> Self {
        let defaults = service.defaults();
        Self {
            service,
            workspace,
            defaults,
        }
    }
}

impl PermissionEvaluator for TurnPermissionEvaluator {
    fn snapshot(&self) -> Arc<PermissionSnapshot> {
        self.service.snapshot(Some(self.workspace.clone()))
    }

    fn defaults(&self) -> PermissionDefaults {
        self.defaults
    }

    fn suggestion_allowed(&self, suggestion: &ApprovalSuggestion) -> bool {
        self.service.suggestion_allowed(suggestion)
    }

    fn stored_suggestion(&self, suggestion: &ApprovalSuggestion) -> ApprovalSuggestion {
        self.service.stored_suggestion(suggestion)
    }

    fn session_grants(&self, root: SessionId) -> Vec<SessionGrant> {
        self.service.session_grants(root)
    }

    fn session_grant_has_capacity(&self, root: SessionId) -> bool {
        self.service.session_grant_has_capacity(root)
    }

    fn session_memory_grant(
        &self,
        root: SessionId,
        key: &SessionMemoryKey,
    ) -> Option<rsia_protocol::PermissionRuleId> {
        self.service.session_memory_grant(root, key)
    }
}

/// The total number of grants across every root.
/// The stable secret-free code of one ledger refusal, for a diagnostic line.
fn ledger_error_code(error: &LedgerError) -> &'static str {
    match error {
        LedgerError::Rejected(reason) => reason.code(),
        LedgerError::Conflict(_) => "conflict",
        LedgerError::Capacity { .. } => "capacity",
        LedgerError::EpochOverflow => "epoch_overflow",
    }
}

fn count_grants(lengths: impl Iterator<Item = usize>) -> u64 {
    lengths.fold(0u64, |total, len| {
        total.saturating_add(u64::try_from(len).unwrap_or(u64::MAX))
    })
}

fn core_scope(scope: WireScope) -> PermissionScope {
    match scope {
        WireScope::Project => PermissionScope::Project,
        WireScope::User => PermissionScope::User,
    }
}

fn wire_scope(scope: PermissionScope) -> WireScope {
    match scope {
        PermissionScope::Project => WireScope::Project,
        PermissionScope::User => WireScope::User,
    }
}

fn core_effect(effect: WireEffect) -> PermissionEffect {
    match effect {
        WireEffect::Allow => PermissionEffect::Allow,
        WireEffect::Ask => PermissionEffect::Ask,
        WireEffect::Deny => PermissionEffect::Deny,
    }
}

fn wire_effect(effect: PermissionEffect) -> WireEffect {
    match effect {
        PermissionEffect::Allow => WireEffect::Allow,
        PermissionEffect::Ask => WireEffect::Ask,
        PermissionEffect::Deny => WireEffect::Deny,
    }
}

pub(crate) fn core_matcher(
    matcher: &rsia_protocol::PermissionMatcherView,
) -> Result<PermissionMatcher, PermError> {
    use rsia_protocol::PermissionMatcherView;
    Ok(match matcher {
        PermissionMatcherView::Tool { tool_id } => PermissionMatcher::Tool {
            tool_id: ToolId::new(tool_id.clone())
                .map_err(|error| PermError::Validation(error.to_string()))?,
        },
        PermissionMatcherView::CommandPrefix { argv } => {
            PermissionMatcher::CommandPrefix { argv: argv.clone() }
        }
        PermissionMatcherView::Path { path, access } => PermissionMatcher::Path {
            path: PathBuf::from(path),
            access: match access {
                rsia_protocol::PathAccess::Read => PathAccess::Read,
                rsia_protocol::PathAccess::Write => PathAccess::Write,
            },
        },
    })
}

pub(crate) fn wire_matcher(matcher: &PermissionMatcher) -> rsia_protocol::PermissionMatcherView {
    use rsia_protocol::{PathAccess as WireAccess, PermissionMatcherView};
    match matcher {
        PermissionMatcher::Tool { tool_id } => PermissionMatcherView::Tool {
            tool_id: tool_id.as_str().to_owned(),
        },
        PermissionMatcher::CommandPrefix { argv } => {
            PermissionMatcherView::CommandPrefix { argv: argv.clone() }
        }
        PermissionMatcher::Path { path, access } => PermissionMatcherView::Path {
            path: path.to_string_lossy().into_owned(),
            access: match access {
                PathAccess::Read => WireAccess::Read,
                PathAccess::Write => WireAccess::Write,
            },
        },
    }
}

/// The matcher the daemon's directory-rooted tools can actually honor.
///
/// The fs tools root a call at a directory (`read_file_beneath` opens the root
/// as a `Dir`), so a read rule that names one file is stored as that file's
/// parent directory read-only. This is the backend fallback spec 45.2 §3.7
/// allows when single-file binding is unavailable; the rule still matches the
/// same read and the mount is the narrowest directory the tool can use.
fn store_matcher(matcher: PermissionMatcher) -> PermissionMatcher {
    match matcher {
        PermissionMatcher::Path {
            path,
            access: PathAccess::Read,
        } if path.is_file() => PermissionMatcher::Path {
            path: path
                .parent()
                .map_or(path.clone(), std::path::Path::to_path_buf),
            access: PathAccess::Read,
        },
        other => other,
    }
}

/// Whether a rule can still authorize anything (spec 45.2 §5).
fn rule_is_active(matcher: &PermissionMatcher, read_only_roots: &[PathBuf]) -> bool {
    match matcher {
        PermissionMatcher::Path { path, access } => {
            if !path.exists() {
                return false;
            }
            !(*access == PathAccess::Write
                && read_only_roots.iter().any(|root| path.starts_with(root)))
        }
        PermissionMatcher::Tool { .. } | PermissionMatcher::CommandPrefix { .. } => true,
    }
}

fn find_rule_scope(snapshot: &PermissionSnapshot, id: PermissionRuleId) -> Option<PermissionScope> {
    if snapshot.user.iter().any(|rule| rule.id == id) {
        return Some(PermissionScope::User);
    }
    snapshot
        .project
        .iter()
        .any(|rule| rule.id == id)
        .then_some(PermissionScope::Project)
}

fn newest_rule(snapshot: &PermissionSnapshot, scope: PermissionScope) -> Option<&PermissionRule> {
    let rules = match scope {
        PermissionScope::User => &snapshot.user,
        PermissionScope::Project => &snapshot.project,
    };
    rules.iter().max_by_key(|rule| rule.created_at)
}

fn to_u32(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsia_core::security::integrity::{AnchorRead, AnchorRecord, anchor_path, read_anchor};
    use rsia_core::tools::shell::{PolicyIntegrity, PolicyIntegrityState};
    use rsia_protocol::PermissionMatcherView;

    use crate::log::{DaemonLog, LogLevel};
    use crate::turn::policy_integrity::DaemonPolicyIntegrity;

    struct Fixture {
        _root: tempfile::TempDir,
        data_root: PathBuf,
        log: Arc<DaemonLog>,
        service: PermissionService,
        checker: Arc<DaemonPolicyIntegrity>,
        anchor: PathBuf,
    }

    fn fixture() -> Fixture {
        let root = tempfile::tempdir().expect("a temp directory");
        let data_root = root.path().join("data");
        std::fs::create_dir_all(data_root.join("home")).expect("the home");
        std::fs::write(data_root.join("config.toml"), "schema = 1\n").expect("config.toml");
        let binary = root.path().join("rsia-daemon");
        std::fs::write(&binary, b"binary").expect("the binary");
        let log = Arc::new(
            DaemonLog::open_with_level(&root.path().join("logs"), LogLevel::Info).expect("the log"),
        );
        let service = PermissionService::for_test(data_root.clone(), data_root.join("workspaces"))
            .with_log(Arc::clone(&log));
        let checker = DaemonPolicyIntegrity::shared_with_binary(
            &data_root,
            &data_root.join("home"),
            &log,
            true,
            || Ok(binary.clone()),
        );
        Fixture {
            _root: root,
            anchor: anchor_path(&data_root),
            data_root,
            log,
            service,
            checker,
        }
    }

    fn command_request(scope: WireScope, argv: &[&str]) -> RulesAddParams {
        RulesAddParams {
            scope,
            effect: WireEffect::Allow,
            matcher: PermissionMatcherView::CommandPrefix {
                argv: argv.iter().map(|token| (*token).to_owned()).collect(),
            },
            note: None,
            expires_at: None,
        }
    }

    fn add_command(
        service: &PermissionService,
        argv: &[&str],
    ) -> Result<PermissionRule, PermError> {
        service.add_in(None, &[], command_request(WireScope::User, argv), None)
    }

    fn record(fixture: &Fixture) -> AnchorRecord {
        match read_anchor(&fixture.anchor) {
            AnchorRead::Present(record) => record,
            other => panic!("the anchor record is unreadable: {other:?}"),
        }
    }

    #[test]
    fn u01_a_rule_write_is_accepted_and_the_next_check_is_unchanged() {
        let fixture = fixture();
        assert_eq!(fixture.checker.check(&[]), PolicyIntegrityState::Unchanged);
        add_command(&fixture.service, &["cargo", "test"]).expect("the rule is storable");
        assert_eq!(fixture.checker.check(&[]), PolicyIntegrityState::Unchanged);
        let record = record(&fixture);
        assert_eq!(record.generation, 1);
        assert!(
            record
                .files
                .iter()
                .any(|file| file.path.ends_with("permissions.toml")),
            "{record:?}"
        );
        std::fs::write(
            fixture.data_root.join("permissions.toml"),
            "schema = \"rsia.permissions.v1\"\nrevision = 9\nrules = []\n",
        )
        .expect("rewrite the rule file outside the service");
        assert!(matches!(
            fixture.checker.check(&[]),
            PolicyIntegrityState::Changed(_)
        ));
    }

    #[test]
    fn u02_a_rule_revoke_is_accepted() {
        let fixture = fixture();
        add_command(&fixture.service, &["cargo", "test"]).expect("a rule");
        let second = add_command(&fixture.service, &["cargo", "build"]).expect("a rule");
        assert_eq!(record(&fixture).generation, 2);
        fixture
            .service
            .revoke(None, Some(second.id), None, false)
            .expect("a revoke");
        assert_eq!(fixture.checker.check(&[]), PolicyIntegrityState::Unchanged);
        assert_eq!(record(&fixture).generation, 3);
        fixture
            .service
            .revoke(None, None, Some(WireScope::User), true)
            .expect("a revoke of all");
        assert_eq!(fixture.checker.check(&[]), PolicyIntegrityState::Unchanged);
        assert_eq!(record(&fixture).generation, 4);
        // A refused write leaves the generation and the record byte for byte.
        let before = std::fs::read(&fixture.anchor).expect("the record");
        let refused = fixture.service.add_in(
            None,
            &[],
            command_request(WireScope::Project, &["cargo", "test"]),
            None,
        );
        assert!(refused.is_err(), "a project rule needs a workspace");
        assert_eq!(std::fs::read(&fixture.anchor).expect("the record"), before);
    }

    #[test]
    fn u03_confirm_restores_a_checked_baseline_and_drops_the_rule_cache() {
        let fixture = fixture();
        add_command(&fixture.service, &["cargo", "test"]).expect("a rule");
        assert_eq!(fixture.checker.check(&[]), PolicyIntegrityState::Unchanged);
        let path = fixture.data_root.join("permissions.toml");
        let original = std::fs::read_to_string(&path).expect("the rule file");
        std::fs::write(&path, original.replace("test", "lint")).expect("rewrite the rule file");
        assert!(matches!(
            fixture.checker.check(&[]),
            PolicyIntegrityState::Changed(_)
        ));
        let before = record(&fixture).generation;
        let outcome = fixture
            .service
            .confirm_baseline(&fixture.log)
            .expect("a confirmation");
        assert_eq!(outcome.generation, before + 1);
        assert_eq!(fixture.checker.check(&[]), PolicyIntegrityState::Unchanged);
        let snapshot = fixture.service.snapshot(None);
        assert!(
            snapshot.user.iter().any(|rule| {
                matches!(
                    &rule.matcher,
                    PermissionMatcher::CommandPrefix { argv }
                        if argv == &["cargo".to_owned(), "lint".to_owned()]
                )
            }),
            "the reload sees the rewritten rule: {snapshot:?}"
        );
    }

    #[test]
    fn u05_a_failed_confirm_leaves_the_record_alone() {
        let fixture = fixture();
        add_command(&fixture.service, &["cargo", "test"]).expect("a rule");
        let before = std::fs::read(&fixture.anchor).expect("the record");
        std::fs::remove_file(fixture.data_root.join("config.toml")).expect("remove config.toml");
        let error = fixture
            .service
            .confirm_baseline(&fixture.log)
            .expect_err("a confirmation without config.toml");
        assert!(error.into_error().message.contains("config.toml"));
        assert_eq!(std::fs::read(&fixture.anchor).expect("the record"), before);
        assert!(matches!(
            fixture.checker.check(&[]),
            PolicyIntegrityState::Unavailable(_)
        ));
    }
}
