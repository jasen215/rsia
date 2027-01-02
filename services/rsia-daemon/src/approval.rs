//! The daemon's approval seam: the hub, the connection-routed sender, and
//! `approval.respond`.
//!
//! The hub bundles the pending-table broker and the session-scoped approver
//! router the daemon shares between `client.capabilities`, `approval.respond`,
//! and the turn loop. Delivery carries the notice's journal `seq` into one
//! session envelope per approver connection.

use std::sync::{Arc, OnceLock};

use rsia_core::permissions::{
    OneShotRoot, PathAccess, PermissionMatcher, PermissionRule, PermissionScope,
};
use rsia_core::tools::policy::{
    ApprovalBroker, ApprovalCache, ApprovalDenyReason, ApprovalGrant, ApprovalHistoryFacts,
    ApprovalNotice, ApprovalRequestMeta, ApprovalRoute, ApprovalRouter, ApprovalSender,
    ApprovalSuggestion, ApprovalTarget, ChannelApprovalDelivery, ClaimError, Claimed,
    DenialBreaker, RespondError, Responded, Responder, RouteError,
};
use rsia_protocol::{
    Ack, ApprovalDecidedPayload, ApprovalDecision, ApprovalGrantScope, ApprovalId, ApprovalKind,
    ApprovalRequestedPayload, ApprovalRespondParams, ApprovalStatus, BaselineConfirmResult,
    Capability, ChannelId, DomainError, ErrorCode, ErrorObject, EventId, NotificationEnvelope,
    PeerId, PermissionRuleView, PermissionScope as WireScope, ProtocolVersion, RootMode,
    RuleFileErrorView, RulesAddParams, RulesListParams, RulesListResult, RulesRevokeParams,
    RulesRevokeResult, SessionEvent, SessionGrantView, SessionId, WorkspaceId,
};
use serde_json::Value;

use crate::approval_history::{self, ApprovalEvent};
use crate::channel::settings::peer_hash;
use crate::connection::ConnectionSenders;
use crate::log::{DaemonLog, DropCounter, DropKey};
use crate::permissions::PermError;
use crate::router::{ConnectionContext, Handler, HandlerFuture, RequestMeta};
use crate::turn::TurnRuntime;
use rsia_storage::registry::Registry;

/// The fallible `approval.audit` sink (spec 316.2 §3.2.3).
///
/// The daemon log is drop-counting and has no synchronous failure surface, so
/// the production sink always answers `Ok(())`. Tests inject a refusing sink to
/// cover the fail-closed audit branch.
pub trait RespondAudit: Send + Sync {
    /// Writes one audit line.
    ///
    /// # Errors
    ///
    /// Returns an error when the line could not be recorded; the answer then
    /// fails closed and rolls its grant back.
    fn line(&self, text: &str) -> Result<(), std::io::Error>;
}

/// The process-wide approval state shared by the method layer and the turn loop.
pub struct ApprovalHub {
    broker: Arc<ApprovalBroker>,
    router: Arc<ApprovalRouter>,
    cache: Arc<ApprovalCache>,
    breaker: Arc<DenialBreaker>,
    /// The grant ledger answers write their session grants into (spec 316.2
    /// §3.2.3). Startup hands the same instance to the permission service.
    grants: Arc<rsia_core::security::GrantLedger>,
    /// The one-shot permit store an `once` answer issues into.
    permits: Arc<rsia_core::security::PermitStore>,
    /// An installed audit sink; `None` writes through the runtime log.
    respond_audit: Option<Arc<dyn RespondAudit>>,
    /// Installed once the registry exists, so a channel command can name the
    /// agent that owns the answer.
    registry: OnceLock<Arc<dyn Registry>>,
}

impl ApprovalHub {
    /// A hub routing through `router` and delivering via `sender`.
    #[must_use]
    pub fn new(router: Arc<ApprovalRouter>, sender: Arc<dyn ApprovalSender>) -> Self {
        let broker = Arc::new(ApprovalBroker::new(Arc::clone(&router), sender));
        Self {
            broker,
            router,
            // Rule 8 and rule 16 make remembered approvals and the denial
            // streak session-scoped, so both live for the process rather than
            // for one turn.
            cache: Arc::new(ApprovalCache::new()),
            breaker: Arc::new(DenialBreaker::new()),
            grants: Arc::new(rsia_core::security::GrantLedger::new(Arc::new(
                rsia_core::security::SecurityPublication::new(),
            ))),
            permits: Arc::new(rsia_core::security::PermitStore::new()),
            respond_audit: None,
            registry: OnceLock::new(),
        }
    }

    /// The same hub over an existing grant ledger and permit store
    /// (spec 316.2 §3.2.3).
    #[must_use]
    pub fn with_grants(
        mut self,
        grants: Arc<rsia_core::security::GrantLedger>,
        permits: Arc<rsia_core::security::PermitStore>,
    ) -> Self {
        self.grants = grants;
        self.permits = permits;
        self
    }

    /// The same hub writing `approval.audit` lines through `audit`.
    #[must_use]
    pub fn with_respond_audit(mut self, audit: Arc<dyn RespondAudit>) -> Self {
        self.respond_audit = Some(audit);
        self
    }

    /// The grant ledger answers write into.
    #[must_use]
    pub fn grants(&self) -> &Arc<rsia_core::security::GrantLedger> {
        &self.grants
    }

    /// The one-shot permit store an `once` answer issues into.
    #[must_use]
    pub fn permits(&self) -> &Arc<rsia_core::security::PermitStore> {
        &self.permits
    }

    /// The installed audit sink, when a test installed one.
    #[must_use]
    pub fn respond_audit(&self) -> Option<&Arc<dyn RespondAudit>> {
        self.respond_audit.as_ref()
    }

    /// Install the registry a channel-side answer resolves its agent from.
    ///
    /// A second install keeps the first: another registry can only be a test
    /// fixture.
    #[must_use]
    pub fn with_registry(self, registry: Arc<dyn Registry>) -> Self {
        let _ = self.registry.set(registry);
        self
    }

    /// The pending-table broker.
    #[must_use]
    pub fn broker(&self) -> &Arc<ApprovalBroker> {
        &self.broker
    }

    /// The session-scoped approver router.
    #[must_use]
    pub fn router(&self) -> &Arc<ApprovalRouter> {
        &self.router
    }

    /// The session-scoped approval cache every turn's gate shares.
    #[must_use]
    pub fn cache(&self) -> &Arc<ApprovalCache> {
        &self.cache
    }

    /// The session-scoped denial breaker every turn's gate shares.
    #[must_use]
    pub fn breaker(&self) -> &Arc<DenialBreaker> {
        &self.breaker
    }

    /// Record one answer with the grant a channel built from the pending meta.
    ///
    /// The responder is rebuilt from the session's registry binding, so a
    /// channel answer passes the same ownership check as `approval.respond`.
    ///
    /// A path suggestion whose rule was written after the turn froze still
    /// needs its mount for this one call, so the caller passes the same
    /// one-shot roots `approval.respond` builds.
    ///
    /// A `deny` carries the optional `user_reason` into the broker's sanitized
    /// deny; `allow` is the only branch that uses `grant`.
    ///
    /// # Errors
    ///
    /// Returns [`RespondError::NotFound`] when the approval is unknown, the
    /// responder does not own it, or the registry cannot resolve the session.
    pub fn respond_grant_from_channel(
        &self,
        session: SessionId,
        approval_id: ApprovalId,
        decision: ApprovalDecision,
        grant: ApprovalGrant,
        user_reason: Option<String>,
    ) -> Result<Responded, RespondError> {
        let Some(registry) = self.registry.get() else {
            return Err(RespondError::NotFound);
        };
        let binding = registry
            .session_binding(session)
            .map_err(|_| RespondError::NotFound)?;
        let responder = Responder {
            session_id: session,
            agent_id: binding.agent_id,
        };
        if decision == ApprovalDecision::Deny {
            self.broker
                .respond_deny_with_reason(responder, approval_id, user_reason)
        } else {
            self.broker
                .respond_grant(responder, approval_id, decision, grant)
        }
    }

    /// The audit facts and kind of one channel-routed approval, when the session
    /// owns it.
    #[must_use]
    pub fn pending_channel_facts(
        &self,
        session: SessionId,
        approval_id: ApprovalId,
    ) -> Option<(ApprovalHistoryFacts, ApprovalKind)> {
        let registry = self.registry.get()?;
        let binding = registry.session_binding(session).ok()?;
        let responder = Responder {
            session_id: session,
            agent_id: binding.agent_id,
        };
        let history = self
            .broker
            .pending_history(responder.clone(), approval_id)?;
        let kind = self.broker.pending_kind(responder, approval_id)?;
        Some((history, kind))
    }

    /// Registers `conn` as an approver for `session` when the connection has
    /// declared the approval capability. Idempotent: the router stores connection
    /// ids in a set (spec 45.1 §3.1).
    pub fn register_if_capable(&self, conn: &ConnectionContext, session: SessionId) {
        if conn.has_capability(Capability::Approval) {
            self.router.register_approver(session, conn.id);
        }
    }
}

/// The approval sender the daemon installs once its connection registry exists.
///
/// Every envelope is a session-scoped notification anchored at the notice's
/// journal `seq` and `created_at`, so the sequence the turn loop owns is the
/// one the client sees. The sender never mints an anchor of its own.
pub struct DaemonApprovalSender {
    connections: Arc<ConnectionSenders>,
    router: Arc<ApprovalRouter>,
    protocol_version: ProtocolVersion,
    log: Arc<DaemonLog>,
    drops: Arc<DropCounter>,
    /// Installed once the channel runtime exists; absent for a daemon with no
    /// configured bot, where a `Channel` route correctly has no approver.
    channel_delivery: OnceLock<Arc<dyn ChannelApprovalDelivery>>,
}

impl DaemonApprovalSender {
    /// A sender delivering over the process's connection registry, resolving
    /// connection routes through `router` at send time.
    #[must_use]
    pub fn new(
        connections: Arc<ConnectionSenders>,
        router: Arc<ApprovalRouter>,
        protocol_version: ProtocolVersion,
        log: Arc<DaemonLog>,
    ) -> Self {
        let drops = Arc::new(DropCounter::new());
        log.register_drops(&drops);
        Self {
            connections,
            router,
            protocol_version,
            log,
            drops,
            channel_delivery: OnceLock::new(),
        }
    }

    /// Install the channel delivery seam before the sender is shared.
    #[must_use]
    pub fn with_channel_delivery(self, delivery: Arc<dyn ChannelApprovalDelivery>) -> Self {
        self.install_channel_delivery(delivery);
        self
    }

    /// Install the channel delivery seam after the sender was shared.
    ///
    /// Startup builds the sender before the channel runtime (whose outbox the
    /// delivery needs) and installs it here. A second install keeps the first:
    /// another channel runtime can only be a test fixture.
    pub fn install_channel_delivery(&self, delivery: Arc<dyn ChannelApprovalDelivery>) -> bool {
        if self.channel_delivery.set(delivery).is_err() {
            self.log
                .warn("channel approval delivery already installed; keeping the first");
            return false;
        }
        true
    }

    /// One session envelope anchored at `notice` for `method` and `payload`.
    fn envelope(
        &self,
        method: &str,
        notice: ApprovalNotice,
        payload: Value,
    ) -> NotificationEnvelope {
        NotificationEnvelope::session(
            method,
            self.protocol_version.to_string(),
            EventId::new(),
            notice.session_id,
            notice.seq,
            notice.created_at,
            payload,
        )
    }
}

impl DaemonApprovalSender {
    /// One `approval.requested` envelope per live client approver of the
    /// notice's session.
    fn notify_connections(
        &self,
        notice: ApprovalNotice,
        payload: &ApprovalRequestedPayload,
    ) -> Result<(), RouteError> {
        // A connection route is resolved when the notice is sent, never when
        // the policy was frozen: a connection that attached after the turn
        // started still receives the request (spec 45.3).
        let targets = client_connections(self.router.targets(notice.session_id));
        if targets.is_empty() {
            return Err(RouteError::NoApprover);
        }
        let payload = serde_json::to_value(payload).map_err(|_| RouteError::SendFailed)?;
        // Every target is attempted before reporting, so one failed queue does
        // not starve the approvers after it.
        let mut failed = false;
        for connection_id in targets {
            let envelope = self.envelope("approval.requested", notice, payload.clone());
            let method = envelope.method.clone();
            if !self
                .connections
                .send(connection_id, envelope.to_notification())
            {
                failed = true;
                self.drops.record(
                    &self.log,
                    DropKey::approval(connection_id, notice.session_id, &method),
                );
            }
        }
        if failed {
            return Err(RouteError::SendFailed);
        }
        Ok(())
    }

    /// One `approval.decided` envelope per live client approver of the notice's
    /// session.
    fn notify_decided(&self, notice: ApprovalNotice, payload: &ApprovalDecidedPayload) {
        let Ok(payload) = serde_json::to_value(payload) else {
            self.log
                .warn("approval decision notification dropped: payload encoding failed");
            return;
        };
        let targets = client_connections(self.router.targets(notice.session_id));
        if targets.is_empty() {
            self.log.warn(&format!(
                "approval decision notification dropped: no live approver connection session={}",
                notice.session_id
            ));
            return;
        }
        for connection_id in targets {
            let envelope = self.envelope("approval.decided", notice, payload.clone());
            let method = envelope.method.clone();
            if !self
                .connections
                .send(connection_id, envelope.to_notification())
            {
                // The decision is already final, so a lost notice is only a
                // log line and never changes the approval outcome.
                self.drops.record(
                    &self.log,
                    DropKey::approval(connection_id, notice.session_id, &method),
                );
            }
        }
    }
}

/// The client connection ids a target list names; channel targets are not a
/// client delivery path.
fn client_connections(targets: Vec<ApprovalTarget>) -> Vec<u64> {
    targets
        .into_iter()
        .filter_map(|target| match target {
            ApprovalTarget::Client { connection_id } => Some(connection_id),
            ApprovalTarget::Channel { .. } => None,
        })
        .collect()
}

impl ApprovalSender for DaemonApprovalSender {
    fn send_requested(
        &self,
        notice: ApprovalNotice,
        route: &ApprovalRoute,
        payload: &ApprovalRequestedPayload,
    ) -> Result<(), RouteError> {
        match route {
            ApprovalRoute::Connection => self.notify_connections(notice, payload),
            ApprovalRoute::Channel { .. } => match self.channel_delivery.get() {
                Some(delivery) => delivery.request(route, payload),
                None => Err(RouteError::NoApprover),
            },
            // A configured approver has no delivery seam in this build.
            ApprovalRoute::Configured { .. } | ApprovalRoute::Unavailable => {
                Err(RouteError::NoApprover)
            }
        }
    }

    fn send_decided(
        &self,
        notice: ApprovalNotice,
        route: &ApprovalRoute,
        payload: &ApprovalDecidedPayload,
    ) {
        match route {
            ApprovalRoute::Connection => self.notify_decided(notice, payload),
            ApprovalRoute::Channel { .. } => match self.channel_delivery.get() {
                Some(delivery) => delivery.decided(route, payload),
                None => self.log.warn(&format!(
                    "approval decision notification dropped: no channel delivery session={}",
                    notice.session_id
                )),
            },
            ApprovalRoute::Configured { .. } | ApprovalRoute::Unavailable => {
                self.log.warn(&format!(
                    "approval decision notification dropped: route has no delivery session={}",
                    notice.session_id
                ));
            }
        }
    }
}

impl Drop for DaemonApprovalSender {
    fn drop(&mut self) {
        self.drops.flush_all(&self.log);
    }
}

/// Which grant an `allow` records, after the legacy fields are normalized.
enum GrantPlan {
    Once,
    Session,
    /// The legacy `remember=true`: the session exact-argument cache.
    Remember,
    Rule(WireScope),
}

/// The only two grants a network approval can record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NetworkGrantPlan {
    Once,
    Session,
}

/// Normalize a network answer, rejecting every grant a network approval cannot
/// record (spec 45.5 §3.3).
fn network_grant_plan(
    grant: Option<ApprovalGrantScope>,
    remember: Option<bool>,
    scope: Option<WireScope>,
) -> Result<NetworkGrantPlan, ()> {
    match (grant, remember == Some(true), scope) {
        (None, false, None) | (Some(ApprovalGrantScope::Once), false, None) => {
            Ok(NetworkGrantPlan::Once)
        }
        (Some(ApprovalGrantScope::Session), false, None) => Ok(NetworkGrantPlan::Session),
        _ => Err(()),
    }
}

/// `approval.respond`: answer one pending approval for this connection's session.
pub struct ApprovalRespondHandler {
    runtime: Arc<TurnRuntime>,
}

impl ApprovalRespondHandler {
    /// A handler over one process's turn runtime.
    #[must_use]
    pub fn new(runtime: Arc<TurnRuntime>) -> Self {
        Self { runtime }
    }
}

impl Handler for ApprovalRespondHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            // ① The rejected-grant word is read from the raw params before
            // decoding, because the inbound fallback scope keeps no text
            // (spec 316.2 §3.2.3).
            let grant_word = grant_rejected_word(&params);
            let params: ApprovalRespondParams =
                serde_json::from_value(params).map_err(|_| crate::turn::invalid_params())?;

            let Some(session) = conn.active_session() else {
                return Err(ErrorObject::from_code(
                    ErrorCode::NotFound_,
                    "no session is attached to this connection",
                ));
            };
            // A connection that never accepted the approval capability cannot
            // answer, and reports the same `NotFound_` as an unknown approval
            // id so a peer cannot tell the two apart (spec 45 rule 13).
            if !conn.has_capability(Capability::Approval) {
                return Err(ErrorObject::from_code(
                    ErrorCode::NotFound_,
                    "the connection has not accepted the approval capability",
                ));
            }
            let binding = self
                .runtime
                .registry
                .session_binding(session)
                .map_err(|error| ErrorObject::from(DomainError::from(error)))?;

            let grant_fields_set = usize::from(params.grant.is_some())
                + usize::from(params.remember == Some(true))
                + usize::from(params.scope.is_some());
            if grant_fields_set > 1 {
                return Err(ErrorObject::from_code(
                    ErrorCode::Validation_,
                    "grant, remember, and scope are mutually exclusive",
                ));
            }
            // The answering identity and the request id share one line, so an
            // audit reader can tell who decided what (spec 268 §6.2).
            self.runtime.log.line(&format!(
                "approval.audit event=respond request_id={} approver=session:{} agent={}",
                params.approval_id, session, binding.agent_id
            ));

            let responder = Responder {
                session_id: session,
                agent_id: binding.agent_id,
            };
            // ③ Claim before committing anything: an id that already left the
            // pending table is a replay, and a grant is only written while the
            // answer owns the entry (spec 316.2 §3.2.3).
            let claimed = match self
                .runtime
                .approvals
                .broker()
                .claim(responder, params.approval_id)
            {
                Ok(claimed) => claimed,
                Err(ClaimError::NotFound) => {
                    return serde_json::to_value(Ack {
                        accepted: true,
                        idempotent_replay: true,
                    })
                    .map_err(|_| crate::turn::internal());
                }
                Err(ClaimError::NotOwned) => {
                    return Err(ErrorObject::from_code(
                        ErrorCode::NotFound_,
                        "approval not found",
                    ));
                }
            };
            let txn = AnswerTxn {
                handler: self,
                claimed,
                grant_word,
                permit: None,
                grants: Vec::new(),
                rule: None,
            };

            // ④ The plan and its capability gates.
            let plan = match (params.grant, params.remember == Some(true), params.scope) {
                (Some(ApprovalGrantScope::Unknown), _, _) => {
                    txn.deny_rejected("once")?;
                    return serde_json::to_value(Ack {
                        accepted: true,
                        idempotent_replay: false,
                    })
                    .map_err(|_| crate::turn::internal());
                }
                (Some(ApprovalGrantScope::Once), _, _) => GrantPlan::Once,
                (Some(ApprovalGrantScope::Session), _, _) => GrantPlan::Session,
                (Some(ApprovalGrantScope::Project), _, _) => GrantPlan::Rule(WireScope::Project),
                (Some(ApprovalGrantScope::User), _, _) => GrantPlan::Rule(WireScope::User),
                (None, true, _) => GrantPlan::Remember,
                (None, _, Some(scope)) => GrantPlan::Rule(scope),
                (None, _, None) => GrantPlan::Once,
            };
            let workspace = binding.workspace_id.clone();
            let outcome = if txn.claimed.kind() == ApprovalKind::Network {
                txn.answer_network(params.decision, params.grant, params.remember, params.scope)
            } else {
                match params.decision {
                    rsia_protocol::ApprovalDecision::Deny => txn.deny_user(params.reason),
                    rsia_protocol::ApprovalDecision::Allow => match plan {
                        GrantPlan::Once => txn.allow_once(),
                        GrantPlan::Session => txn.allow_session(session, workspace),
                        GrantPlan::Remember => txn.allow_remember(session, workspace),
                        GrantPlan::Rule(scope) => txn.allow_with_scope(session, workspace, scope),
                    },
                }
            };
            outcome?;
            serde_json::to_value(Ack {
                accepted: true,
                idempotent_replay: false,
            })
            .map_err(|_| crate::turn::internal())
        })
    }
}

impl ApprovalRespondHandler {
    /// One audit line, through the injectable sink when one is installed.
    ///
    /// Returns an error when the sink refuses the line, so the answer can fail
    /// closed and roll back what it committed (spec 316.2 §3.2.3).
    fn audit(
        &self,
        approval_id: rsia_protocol::ApprovalId,
        history: &ApprovalHistoryFacts,
        row: AuditRow<'_>,
    ) -> Result<(), std::io::Error> {
        let key = history
            .key
            .as_ref()
            .map_or_else(|| "-".to_owned(), |key| key.hex());
        let target = approval_target_fields(history);
        let rejected = row
            .grant_rejected
            .map_or_else(String::new, |word| format!(" grant_rejected={word}"));
        let uncertain = if row.grant_uncertain {
            " grant_uncertain=1"
        } else {
            ""
        };
        let line = format!(
            "approval.audit event=decided approval={approval_id} key={key} decision={} \
             scope={} rule={} write={} one_shot={} grant={}{rejected}{uncertain}{target}",
            row.decision, row.scope, row.rule, row.write, row.one_shot, row.grant
        );
        match self.runtime.approvals.respond_audit() {
            Some(sink) => sink.line(&line),
            None => {
                self.runtime.log.line(&line);
                Ok(())
            }
        }
    }

    /// Append the terminal approval event after a decision was recorded.
    fn record_decision(
        &self,
        approval_id: rsia_protocol::ApprovalId,
        history: &ApprovalHistoryFacts,
        status: ApprovalStatus,
        reason: Option<&str>,
        meta: &ApprovalRequestMeta,
    ) {
        let key = history.key.as_ref().map(|key| key.hex());
        approval_history::append(
            &self.runtime.writer,
            &self.runtime.log,
            ApprovalEvent {
                session: history.session_id,
                approval_id,
                status,
                key: key.as_deref(),
                host: history.host.as_deref(),
                port: history.port,
                rule_ids: &history.rule_ids,
                reason,
                targets: &history.targets,
                suggestions: &meta.suggestions,
            },
        );
    }

    /// A durable `approval_rule` notice: the announcer emits `notice.appended`
    /// at the committed `seq`, so a reconnect replays it in order.
    fn append_notice(&self, session: SessionId, text: &str) {
        let event = SessionEvent::Custom {
            kind: "approval_rule".to_owned(),
            payload: serde_json::json!({ "text": text }),
            display: true,
        };
        if let Err(error) = self.runtime.writer.append(session, None, event) {
            self.runtime.log.warn(&format!(
                "approval.notice_append_failed session={session} error={error}"
            ));
        }
    }

    /// Tell every connection that the rule layer changed.
    fn broadcast_permissions_changed(&self) {
        let envelope = NotificationEnvelope::daemon(
            "security.state_changed",
            self.runtime.protocol_version.to_string(),
            EventId::new(),
            self.runtime.clock.now(),
            serde_json::json!({
                "engaged": false,
                "scope": "global",
                "reason": "permissions changed",
                "area": "permissions",
            }),
        );
        self.runtime
            .connections
            .broadcast(envelope.to_notification());
    }
}

/// One `approval.audit event=decided` row (spec 316.2 §3.2.3).
struct AuditRow<'r> {
    decision: &'r str,
    scope: &'r str,
    rule: &'r str,
    write: &'r str,
    one_shot: &'r str,
    grant: &'r str,
    grant_rejected: Option<&'r str>,
    grant_uncertain: bool,
}

impl<'r> AuditRow<'r> {
    /// A row that names no rule, no one-shot root and no grant.
    fn bare(decision: &'r str, write: &'r str) -> Self {
        Self {
            decision,
            scope: "-",
            rule: "-",
            write,
            one_shot: "-",
            grant: "-",
            grant_rejected: None,
            grant_uncertain: false,
        }
    }
}

/// The `grant` word an answer named, for the audit line of a refused one
/// (spec 316.2 §3.2.3): printable ASCII only and at most 32 bytes.
fn grant_rejected_word(params: &Value) -> Option<String> {
    let raw = params.get("grant")?;
    let Some(text) = raw.as_str() else {
        return Some("invalid".to_owned());
    };
    let cleaned: String = text
        .chars()
        .filter(char::is_ascii_graphic)
        .take(32)
        .collect();
    if cleaned.is_empty() {
        Some("invalid".to_owned())
    } else {
        Some(cleaned)
    }
}

/// One answer in flight: the claim plus everything it already committed, so a
/// later failure rolls exactly that back and never more (spec 316.2 §3.2.3).
struct AnswerTxn<'a> {
    handler: &'a ApprovalRespondHandler,
    claimed: Claimed,
    /// The raw `grant` wire word the answer named, when it named one.
    grant_word: Option<String>,
    /// The permit this answer issued, if any.
    permit: Option<rsia_protocol::security::RequestId>,
    /// The ledger grants this answer wrote.
    grants: Vec<rsia_protocol::GrantId>,
    /// The L2 rule this answer wrote.
    rule: Option<(Option<WorkspaceId>, rsia_protocol::PermissionRuleId)>,
}

impl AnswerTxn<'_> {
    fn approval_id(&self) -> rsia_protocol::ApprovalId {
        self.claimed.approval_id()
    }

    fn history(&self) -> ApprovalHistoryFacts {
        self.claimed.history().clone()
    }

    fn meta(&self) -> ApprovalRequestMeta {
        self.claimed.meta().clone()
    }

    fn freeze(&self) -> Option<rsia_core::tools::policy::ApprovalFreeze> {
        self.claimed.approval().cloned()
    }

    fn now(&self) -> rsia_protocol::Timestamp {
        self.handler.runtime.clock.now()
    }

    /// The subject a grant is recorded under: the asking agent and session.
    fn subject(&self) -> rsia_protocol::security::SecuritySubject {
        rsia_protocol::security::SecuritySubject {
            agent_id: self.claimed.agent_id(),
            session_id: self.claimed.history().session_id,
            turn_id: None,
        }
    }

    /// Rolls back everything this answer committed (never the claim itself).
    fn rollback(&mut self) -> bool {
        let now = self.now();
        let mut rule_failed = false;
        if let Some(request_id) = self.permit.take() {
            self.handler.runtime.approvals.permits().revoke(&request_id);
        }
        for grant_id in self.grants.drain(..) {
            // The grants this answer wrote live in the permission service's
            // ledger, so the rollback names the same instance (spec 316.2
            // §3.2.3).
            if self
                .handler
                .runtime
                .permissions
                .ledger()
                .revoke(grant_id, "answer_rollback", now)
                .is_err()
            {
                rule_failed = true;
            }
        }
        if let Some((workspace, rule_id)) = self.rule.take()
            && self
                .handler
                .runtime
                .permissions
                .revoke(workspace, Some(rule_id), None, false)
                .is_err()
        {
            rule_failed = true;
        }
        rule_failed
    }

    /// Publishes an allow after its grant landed: one audit line, then one
    /// `approval.decided`. A refused audit line rolls the commit back and ends
    /// the approval as denied (spec 316.2 §3.2.3).
    fn publish_allow(
        mut self,
        grant: ApprovalGrant,
        row: AuditRow<'_>,
        status: ApprovalStatus,
        record: bool,
    ) -> Result<(), ErrorObject> {
        let approval_id = self.approval_id();
        let history = self.history();
        let meta = self.meta();
        if self.handler.audit(approval_id, &history, row).is_err() {
            let rule_failed = self.rollback();
            let row = AuditRow {
                grant_uncertain: rule_failed,
                grant_rejected: self.grant_word.as_deref(),
                ..AuditRow::bare("allow", "audit_failed")
            };
            let _ = self.handler.audit(approval_id, &history, row);
            self.handler.runtime.approvals.broker().finish(
                self.claimed,
                ApprovalDecision::Deny,
                ApprovalGrant::default(),
                ApprovalDenyReason::Denied,
                None,
            );
            self.handler.record_decision(
                approval_id,
                &history,
                ApprovalStatus::Denied,
                Some("denied"),
                &meta,
            );
            return Ok(());
        }
        self.handler.runtime.approvals.broker().finish(
            self.claimed,
            ApprovalDecision::Allow,
            grant,
            ApprovalDenyReason::Denied,
            None,
        );
        // A network approval has no session event: its approver owns both
        // network events (spec 45.5).
        if record {
            self.handler
                .record_decision(approval_id, &history, status, None, &meta);
        }
        Ok(())
    }

    /// Ends an answer that failed closed after it committed something.
    fn deny_after_commit(
        mut self,
        deny_reason: ApprovalDenyReason,
        write: &str,
        grant_uncertain: bool,
    ) -> Result<(), ErrorObject> {
        let rule_failed = self.rollback();
        let approval_id = self.approval_id();
        let history = self.history();
        let meta = self.meta();
        let row = AuditRow {
            grant_uncertain: grant_uncertain || rule_failed,
            grant_rejected: self.grant_word.as_deref(),
            ..AuditRow::bare("allow", write)
        };
        let _ = self.handler.audit(approval_id, &history, row);
        self.handler.runtime.approvals.broker().finish(
            self.claimed,
            ApprovalDecision::Deny,
            ApprovalGrant::default(),
            deny_reason,
            None,
        );
        self.handler.record_decision(
            approval_id,
            &history,
            ApprovalStatus::Denied,
            Some(deny_reason.as_str()),
            &meta,
        );
        Ok(())
    }

    /// Ends an answer refused before anything was committed: an unknown grant
    /// word or a failed capability gate. There is nothing to roll back; the
    /// entry is denied and audited with the word the request named
    /// (spec 316.2 §3.2.3).
    fn deny_refused(self, grant: &str, rejected: Option<&str>) -> Result<(), ErrorObject> {
        let approval_id = self.approval_id();
        let history = self.history();
        let meta = self.meta();
        let row = AuditRow {
            grant,
            grant_rejected: rejected,
            ..AuditRow::bare("deny", "skipped")
        };
        let _ = self.handler.audit(approval_id, &history, row);
        self.handler.runtime.approvals.broker().finish(
            self.claimed,
            ApprovalDecision::Deny,
            ApprovalGrant::default(),
            ApprovalDenyReason::Denied,
            None,
        );
        self.handler.record_decision(
            approval_id,
            &history,
            ApprovalStatus::Denied,
            Some("denied"),
            &meta,
        );
        Ok(())
    }

    /// Ends an answer whose `grant` this build does not know: fail closed and
    /// audit the raw wire word, never the fallback token (spec 316.2 §3.2.3).
    fn deny_rejected(self, grant: &str) -> Result<(), ErrorObject> {
        let word = self.grant_word.clone();
        self.deny_refused(grant, word.as_deref())
    }

    /// Ends an answer refused by a capability gate, auditing the word the
    /// request named (spec 316.2 §3.2.3).
    fn deny_gate(self, rejected: &str) -> Result<(), ErrorObject> {
        self.deny_refused("-", Some(rejected))
    }

    /// A user denial.
    fn deny_user(self, user_reason: Option<String>) -> Result<(), ErrorObject> {
        let approval_id = self.approval_id();
        let history = self.history();
        let meta = self.meta();
        let _ = self
            .handler
            .audit(approval_id, &history, AuditRow::bare("deny", "skipped"));
        self.handler.runtime.approvals.broker().finish(
            self.claimed,
            ApprovalDecision::Deny,
            ApprovalGrant::default(),
            ApprovalDenyReason::Denied,
            user_reason,
        );
        self.handler.record_decision(
            approval_id,
            &history,
            ApprovalStatus::Denied,
            Some("denied"),
            &meta,
        );
        Ok(())
    }

    /// A network answer: `deny`, `once`, or `session`, and nothing else.
    fn answer_network(
        self,
        decision: ApprovalDecision,
        grant_scope: Option<ApprovalGrantScope>,
        remember: Option<bool>,
        scope: Option<WireScope>,
    ) -> Result<(), ErrorObject> {
        if decision == ApprovalDecision::Deny {
            return self.deny_user(None);
        }
        let plan = match network_grant_plan(grant_scope, remember, scope) {
            Ok(plan) => plan,
            Err(()) => return self.deny_gate(network_rejected_word(grant_scope, remember, scope)),
        };
        let grant = ApprovalGrant {
            session: plan == NetworkGrantPlan::Session,
            scope: if plan == NetworkGrantPlan::Session {
                ApprovalGrantScope::Session
            } else {
                ApprovalGrantScope::Once
            },
            ..ApprovalGrant::default()
        };
        let grant_word = if plan == NetworkGrantPlan::Session {
            "session"
        } else {
            "once"
        };
        let row = AuditRow {
            grant: grant_word,
            ..AuditRow::bare("allow", "skipped")
        };
        self.publish_allow(grant, row, ApprovalStatus::Approved, false)
    }

    /// `o`: allow once. With a frozen prompt the answer issues one permit bound
    /// to the request facts; without one it keeps the legacy allow (spec 316.2
    /// §3.2.3, D9).
    fn allow_once(mut self) -> Result<(), ErrorObject> {
        let meta = self.meta();
        let one_shot = one_shot_roots(&self.handler.runtime, &meta);
        if let Some(freeze) = self.freeze() {
            let permit = rsia_protocol::security::OneShotPermit {
                approval_id: self.approval_id(),
                request_id: freeze.prompt.request_id,
                request_digest: freeze.prompt.request_digest.clone(),
                policy_digest: freeze.policy_digest.clone(),
                snapshot_id: freeze.prompt.snapshot_id,
                expires_at: self.claimed.deadline(self.now()),
                state: rsia_protocol::security::PermitState::Issued,
            };
            if self
                .handler
                .runtime
                .approvals
                .permits()
                .issue(permit, self.now())
                .is_err()
            {
                return self.deny_after_commit(ApprovalDenyReason::Denied, "permit_failed", false);
            }
            self.permit = Some(freeze.prompt.request_id);
        }
        let rendered = render_one_shot(&one_shot);
        let row = AuditRow {
            one_shot: &rendered,
            grant: "once",
            ..AuditRow::bare("allow", "skipped")
        };
        let grant = ApprovalGrant {
            remember: false,
            session: false,
            one_shot,
            scope: ApprovalGrantScope::Once,
        };
        self.publish_allow(grant, row, ApprovalStatus::Approved, true)
    }

    /// `s`: record one ledger session grant per offered matcher and allow the
    /// asking call (spec 316.2 §3.2.3).
    fn allow_session(
        mut self,
        session: SessionId,
        workspace: WorkspaceId,
    ) -> Result<(), ErrorObject> {
        let meta = self.meta();
        if !meta.session_rememberable {
            return self.deny_gate("session");
        }
        let now = self.now();
        let late = self.claimed.abandoned();
        // A card that carries a session-memory key remembers the narrow
        // decision itself; it offers no matcher to turn into a grant
        // (spec 314.1 §3.2).
        if let Some(key) = self.claimed.session_key().cloned() {
            let cwd = self.claimed.cwd().to_path_buf();
            if self
                .handler
                .runtime
                .permissions
                .add_session_memory(session, workspace, cwd, key, now)
                .is_err()
            {
                return self.deny_after_commit(
                    ApprovalDenyReason::RouteFailed,
                    "session_grant_limit",
                    false,
                );
            }
            let one_shot = one_shot_roots(&self.handler.runtime, &meta);
            let rendered = render_one_shot(&one_shot);
            let row = AuditRow {
                scope: "session",
                one_shot: &rendered,
                grant: "session",
                ..AuditRow::bare("allow", "ok")
            };
            let grant = ApprovalGrant {
                remember: false,
                session: false,
                one_shot,
                scope: ApprovalGrantScope::Session,
            };
            return self.publish_allow(grant, row, ApprovalStatus::Approved, true);
        }
        let Some(first) = meta.suggestions.first().cloned() else {
            return self.deny_gate("session");
        };
        // A batched path request records every path entry (spec 305 §3.2.4).
        let all_path = meta
            .suggestions
            .iter()
            .all(|suggestion| matches!(suggestion.matcher, PermissionMatcher::Path { .. }));
        let suggestions: Vec<ApprovalSuggestion> = if all_path {
            meta.suggestions.clone()
        } else {
            vec![first]
        };
        let cwd = self.claimed.cwd().to_path_buf();
        let subject = self.subject();
        for suggestion in &suggestions {
            match self.handler.runtime.permissions.record_session_grant(
                &subject,
                session,
                workspace.clone(),
                cwd.clone(),
                suggestion.matcher.clone(),
                now,
                self.approval_id(),
            ) {
                Ok(Some(grant_id)) => self.grants.push(grant_id),
                Ok(None) => {
                    // A matcher the v1 grant vocabulary cannot express writes
                    // nothing: the answer fails closed rather than widening.
                    return self.deny_after_commit(
                        ApprovalDenyReason::RouteFailed,
                        "unmappable",
                        false,
                    );
                }
                Err(_) => {
                    return self.deny_after_commit(
                        ApprovalDenyReason::RouteFailed,
                        "session_grant_limit",
                        false,
                    );
                }
            }
        }
        let one_shot = one_shot_roots(&self.handler.runtime, &meta);
        let rendered = render_one_shot(&one_shot);
        let write = if late { "skipped" } else { "ok" };
        let row = AuditRow {
            scope: "session",
            one_shot: &rendered,
            grant: if late { "late" } else { "session" },
            ..AuditRow::bare("allow", write)
        };
        let grant = ApprovalGrant {
            remember: false,
            session: false,
            one_shot,
            scope: ApprovalGrantScope::Session,
        };
        self.publish_allow(grant, row, ApprovalStatus::Approved, true)
    }

    /// Legacy `remember=true`: the session exact-argument cache. With a frozen
    /// prompt it also writes the digest-bound session grant and indexes the
    /// cache entry to it (spec 316.2 §3.3, D9).
    fn allow_remember(
        mut self,
        session: SessionId,
        workspace: WorkspaceId,
    ) -> Result<(), ErrorObject> {
        let meta = self.meta();
        if !meta.rememberable {
            return self.deny_gate("remember");
        }
        if meta
            .suggestions
            .iter()
            .any(|suggestion| matches!(suggestion.matcher, PermissionMatcher::Path { .. }))
        {
            return self.deny_gate("remember");
        }
        let mut grant_word = "-";
        if let Some(freeze) = self.freeze() {
            let Some(first) = meta.suggestions.first().cloned() else {
                return self.deny_gate("remember");
            };
            let cwd = self.claimed.cwd().to_path_buf();
            let subject = self.subject();
            match self.handler.runtime.permissions.record_remember_grant(
                &subject,
                session,
                workspace,
                cwd,
                first.matcher.clone(),
                self.now(),
                self.approval_id(),
                freeze.prompt.request_digest.clone(),
            ) {
                Ok(Some(grant_id)) => self.grants.push(grant_id),
                Ok(None) => {}
                Err(_) => {
                    return self.deny_after_commit(
                        ApprovalDenyReason::RouteFailed,
                        "session_grant_limit",
                        false,
                    );
                }
            }
            grant_word = "session";
        }
        let row = AuditRow {
            grant: grant_word,
            ..AuditRow::bare("allow", "skipped")
        };
        let grant = ApprovalGrant {
            remember: true,
            session: false,
            one_shot: Vec::new(),
            scope: ApprovalGrantScope::Once,
        };
        self.publish_allow(grant, row, ApprovalStatus::Approved, true)
    }

    /// `a` or `allow + scope`: persist the offered rule, then allow.
    fn allow_with_scope(
        mut self,
        session: SessionId,
        workspace: WorkspaceId,
        scope: WireScope,
    ) -> Result<(), ErrorObject> {
        let meta = self.meta();
        let rejected = scope_name(scope);
        let late = self.claimed.abandoned();
        // A client that invents `scope` cannot promote a verdict the gate
        // refused to remember. The persisted rule and the approval must agree.
        if !meta.rememberable || !meta.rule_resolvable {
            return self.deny_gate(rejected);
        }
        let Some(suggestion) = meta
            .suggestions
            .iter()
            .find(|suggestion| wire_scope(suggestion.scope) == scope)
            .cloned()
        else {
            return self.deny_gate(rejected);
        };
        if late {
            // A late answer cannot authorize future operations: it records the
            // followup and writes no L2 rule (spec 316.2 §3.2.3).
            let row = AuditRow {
                scope: rejected,
                grant: "late",
                ..AuditRow::bare("allow", "skipped")
            };
            let grant = ApprovalGrant {
                remember: false,
                session: false,
                one_shot: Vec::new(),
                scope: ApprovalGrantScope::Once,
            };
            return self.publish_allow(grant, row, ApprovalStatus::Approved, true);
        }
        let workspace_opt = Some(workspace.clone());
        match persist_offered_rule(
            &self.handler.runtime,
            session,
            workspace_opt.clone(),
            scope,
            &meta,
            &suggestion,
        ) {
            Ok((rule, one_shot)) => {
                self.rule = Some((workspace_opt, rule.id));
                let summary = rsia_core::permissions::suggestion_summary(&rule.matcher);
                self.handler.append_notice(
                    session,
                    &format!("allowed {summary}; rsia permissions revoke last"),
                );
                self.handler.broadcast_permissions_changed();
                let rule_id = rule.id.to_string();
                let rendered = render_one_shot(&one_shot);
                let row = AuditRow {
                    scope: rejected,
                    rule: &rule_id,
                    one_shot: &rendered,
                    grant: rejected,
                    ..AuditRow::bare("allow", "ok")
                };
                let grant = ApprovalGrant {
                    remember: false,
                    session: false,
                    one_shot,
                    scope: match scope {
                        WireScope::Project => ApprovalGrantScope::Project,
                        WireScope::User => ApprovalGrantScope::User,
                    },
                };
                self.publish_allow(grant, row, ApprovalStatus::Approved, true)
            }
            Err(_) => {
                self.handler.runtime.log.warn(&format!(
                    "approval.rule_write_failed session={session} scope={rejected}"
                ));
                self.deny_after_commit(ApprovalDenyReason::Denied, "failed", true)
            }
        }
    }
}

/// The wire word a refused network answer is audited under (spec 316.2
/// §3.2.3).
fn network_rejected_word(
    grant: Option<ApprovalGrantScope>,
    remember: Option<bool>,
    scope: Option<WireScope>,
) -> &'static str {
    match (grant, remember == Some(true), scope) {
        (Some(ApprovalGrantScope::Project), _, _) => "project",
        (Some(ApprovalGrantScope::User), _, _) => "user",
        (Some(ApprovalGrantScope::Session), true, _)
        | (Some(ApprovalGrantScope::Session), _, Some(_)) => "session",
        (_, true, _) => "remember",
        (_, _, Some(WireScope::Project)) => "project",
        (_, _, Some(WireScope::User)) => "user",
        _ => "invalid",
    }
}

/// Persist the rule one offered suggestion names (spec 45.2 §3.6).
///
/// This is the single write path `approval.respond` and a channel `/always`
/// share, so both surfaces store the same `PermissionRule` shape and the same
/// audit facts.
fn persist_offered_rule(
    runtime: &TurnRuntime,
    session: SessionId,
    workspace: Option<WorkspaceId>,
    scope: WireScope,
    meta: &ApprovalRequestMeta,
    suggestion: &ApprovalSuggestion,
) -> Result<(PermissionRule, Vec<OneShotRoot>), PermError> {
    let request = RulesAddParams {
        scope,
        effect: rsia_protocol::PermissionEffect::Allow,
        matcher: crate::permissions::wire_matcher(&suggestion.matcher),
        note: None,
        expires_at: None,
    };
    let roots = workspace
        .clone()
        .map(|workspace| workspace_roots(runtime, workspace))
        .unwrap_or_default();
    let rule = runtime
        .permissions
        .add_in(workspace, &roots, request, Some(session))?;
    Ok((rule, one_shot_roots(runtime, meta)))
}

/// Persist the `Project` rule a channel `/always` offers.
///
/// Returns `None` when the approval offers no rememberable project rule; the
/// caller then answers once and says the approval cannot be remembered.
pub(crate) fn write_project_rule(
    runtime: &TurnRuntime,
    session: SessionId,
    workspace: Option<WorkspaceId>,
    meta: &ApprovalRequestMeta,
) -> Option<Result<(PermissionRule, Vec<OneShotRoot>), PermError>> {
    if !meta.rememberable || !meta.rule_resolvable {
        return None;
    }
    let suggestion = meta
        .suggestions
        .iter()
        .find(|suggestion| suggestion.scope == PermissionScope::Project)?;
    Some(persist_offered_rule(
        runtime,
        session,
        workspace,
        WireScope::Project,
        meta,
        suggestion,
    ))
}

/// The grant a channel answer carries for one pending approval.
///
/// A path suggestion mounts its target for exactly this call, matching what
/// `approval.respond` does with `scope` and the allow-once option.
pub(crate) fn channel_grant(
    runtime: &TurnRuntime,
    meta: &ApprovalRequestMeta,
    remember: bool,
) -> ApprovalGrant {
    ApprovalGrant {
        remember,
        session: false,
        one_shot: one_shot_roots(runtime, meta),
        // A channel answer is once or always; only `permission.request` reads
        // the scope and its `/always` is rejected (rememberable=false).
        scope: ApprovalGrantScope::Once,
    }
}

/// One audit line for a channel answer: the same fields `approval.respond`
/// writes plus the channel attribution 45.3 rule 10 requires.
#[allow(clippy::too_many_arguments)] // The frozen audit facts are distinct, not interchangeable.
pub(crate) fn audit_channel_answer(
    runtime: &TurnRuntime,
    approval_id: ApprovalId,
    history: &ApprovalHistoryFacts,
    decision: &str,
    scope: &str,
    rule: &str,
    write: &str,
    one_shot: &[OneShotRoot],
    channel: &ChannelId,
    peer: &PeerId,
) {
    let key = history
        .key
        .as_ref()
        .map_or_else(|| "-".to_owned(), |key| key.hex());
    let target = approval_target_fields(history);
    runtime.log.line(&format!(
        "approval.audit event=decided approval={approval_id} key={key} decision={decision} \
         scope={scope} rule={rule} write={write} one_shot={} channel={channel} peer_hash={}{target}",
        render_one_shot(one_shot),
        peer_hash(peer)
    ));
}

/// The `host=` and `port=` fields both decided audit lines carry, in that
/// order (spec 309.3 §3.1). Empty when the approval names no network target,
/// so a non-network line keeps its exact bytes.
fn approval_target_fields(history: &ApprovalHistoryFacts) -> String {
    let mut fields = String::new();
    if let Some(host) = history.host.as_deref() {
        fields.push_str(&format!(" host={host}"));
    }
    if let Some(port) = history.port {
        fields.push_str(&format!(" port={port}"));
    }
    fields
}

/// The one-shot mounts a path suggestion authorizes.
fn one_shot_roots(runtime: &TurnRuntime, meta: &ApprovalRequestMeta) -> Vec<OneShotRoot> {
    meta.suggestions
        .iter()
        // The gate already drops a suggestion the store would refuse; this
        // second check keeps a malformed pending record from widening the
        // mount (spec 45.2 §3.7).
        .filter(|suggestion| runtime.permissions.suggestion_allowed(suggestion))
        .filter_map(|suggestion| match &suggestion.matcher {
            PermissionMatcher::Path { path, access } => {
                // The backend roots a tool at a directory: a read of one file
                // falls back to its parent directory mounted read-only (spec
                // 45.2 §3.7). A write suggestion is already a directory.
                let path = match access {
                    PathAccess::Read if path.is_file() => path
                        .parent()
                        .map_or_else(|| path.clone(), std::path::Path::to_path_buf),
                    PathAccess::Read | PathAccess::Write => path.clone(),
                };
                Some(OneShotRoot {
                    path,
                    mode: match access {
                        PathAccess::Read => RootMode::Ro,
                        PathAccess::Write => RootMode::Rw,
                    },
                })
            }
            PermissionMatcher::Tool { .. } | PermissionMatcher::CommandPrefix { .. } => None,
        })
        .collect()
}

/// Renders the one-shot roots for the approval audit line.
///
/// Every root is listed in suggestion order, `,`-separated. Past eight roots
/// the line lists the first eight and appends `,+N` for the remainder (spec
/// 305 §3.3.4).
fn render_one_shot(roots: &[OneShotRoot]) -> String {
    const MAX_RENDERED_ROOTS: usize = 8;
    if roots.is_empty() {
        return "-".to_owned();
    }
    let mut rendered = roots
        .iter()
        .take(MAX_RENDERED_ROOTS)
        .map(|root| {
            format!(
                "{}:{}",
                root.path.display(),
                match root.mode {
                    RootMode::Ro => "ro",
                    RootMode::Rw => "rw",
                }
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let rest = roots.len().saturating_sub(MAX_RENDERED_ROOTS);
    if rest > 0 {
        rendered.push_str(&format!(",+{rest}"));
    }
    rendered
}

fn wire_scope(scope: PermissionScope) -> WireScope {
    match scope {
        PermissionScope::Project => WireScope::Project,
        PermissionScope::User => WireScope::User,
    }
}

fn scope_name(scope: WireScope) -> &'static str {
    match scope {
        WireScope::Project => "project",
        WireScope::User => "user",
    }
}

/// The session and workspace a rule method needs.
pub(crate) fn attached_workspace(
    runtime: &TurnRuntime,
    conn: &ConnectionContext,
) -> Result<(SessionId, WorkspaceId), ErrorObject> {
    let Some(session) = conn.active_session() else {
        return Err(ErrorObject::from_code(
            ErrorCode::NotFound_,
            "no session is attached to this connection",
        ));
    };
    let binding = runtime
        .registry
        .session_binding(session)
        .map_err(|error| ErrorObject::from(DomainError::from(error)))?;
    Ok((session, binding.workspace_id))
}

/// Every root of `workspace`, for creation-time validation.
fn workspace_roots(runtime: &TurnRuntime, workspace: WorkspaceId) -> Vec<std::path::PathBuf> {
    runtime
        .registry
        .get_workspace(workspace)
        .map(|workspace| workspace.roots.into_iter().map(|root| root.path).collect())
        .unwrap_or_default()
}

/// The write rule targets a `Ro` root can never authorize; used for `active`.
fn read_only_roots(runtime: &TurnRuntime, workspace: WorkspaceId) -> Vec<std::path::PathBuf> {
    runtime
        .registry
        .get_workspace(workspace)
        .map(|workspace| {
            workspace
                .roots
                .into_iter()
                .filter(|root| root.mode == RootMode::Ro)
                .map(|root| root.path)
                .collect()
        })
        .unwrap_or_default()
}

fn rules_list_result(
    snapshot: &rsia_core::permissions::PermissionSnapshot,
    rules: Vec<PermissionRuleView>,
    session_grants: Vec<SessionGrantView>,
) -> RulesListResult {
    RulesListResult {
        generation: snapshot.generation,
        rules,
        errors: snapshot
            .errors
            .iter()
            .map(|error| RuleFileErrorView {
                path: error.path.display().to_string(),
                code: error.code.clone(),
                message: error.message.clone(),
            })
            .collect(),
        session_grants,
    }
}

/// `approval.rules.list`.
pub struct RulesListHandler {
    runtime: Arc<TurnRuntime>,
}

impl RulesListHandler {
    /// A handler over one process's turn runtime.
    #[must_use]
    pub fn new(runtime: Arc<TurnRuntime>) -> Self {
        Self { runtime }
    }
}

impl Handler for RulesListHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let params: RulesListParams =
                serde_json::from_value(params).map_err(|_| crate::turn::invalid_params())?;
            let (_session, workspace) = attached_workspace(&self.runtime, conn)?;
            let scope = match params.session {
                Some(root) => crate::approval_grants::GrantListScope::Root(root),
                None => crate::approval_grants::GrantListScope::Workspace(workspace.clone()),
            };
            let grants = crate::approval_grants::session_grant_views(
                self.runtime.permissions.ledger(),
                self.runtime.permissions.revoked_grants(),
                &scope,
                self.runtime.clock.now(),
            );
            let read_only = read_only_roots(&self.runtime, workspace.clone());
            let (snapshot, rules) =
                self.runtime
                    .permissions
                    .list(Some(workspace.clone()), params.scope, &read_only);
            serde_json::to_value(rules_list_result(&snapshot, rules, grants))
                .map_err(|_| crate::turn::internal())
        })
    }
}

/// `approval.rules.add`.
pub struct RulesAddHandler {
    runtime: Arc<TurnRuntime>,
}

impl RulesAddHandler {
    /// A handler over one process's turn runtime.
    #[must_use]
    pub fn new(runtime: Arc<TurnRuntime>) -> Self {
        Self { runtime }
    }
}

impl Handler for RulesAddHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let params: RulesAddParams =
                serde_json::from_value(params).map_err(|_| crate::turn::invalid_params())?;
            let (_session, workspace) = attached_workspace(&self.runtime, conn)?;
            let read_only = read_only_roots(&self.runtime, workspace.clone());
            let roots = workspace_roots(&self.runtime, workspace.clone());
            let rule = self
                .runtime
                .permissions
                .add_in(Some(workspace), &roots, params, None)
                .map_err(|error| ErrorObject::from(error.into_error()))?;
            self.runtime
                .connections
                .broadcast(permission_changed_envelope(&self.runtime));
            serde_json::to_value(self.runtime.permissions.rule_view(&rule, &read_only))
                .map_err(|_| crate::turn::internal())
        })
    }
}

/// `approval.rules.revoke`.
pub struct RulesRevokeHandler {
    runtime: Arc<TurnRuntime>,
}

impl RulesRevokeHandler {
    /// A handler over one process's turn runtime.
    #[must_use]
    pub fn new(runtime: Arc<TurnRuntime>) -> Self {
        Self { runtime }
    }
}

impl Handler for RulesRevokeHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let params: RulesRevokeParams =
                serde_json::from_value(params).map_err(|_| crate::turn::invalid_params())?;
            let (_session, workspace) = attached_workspace(&self.runtime, conn)?;
            let revoked = if let Some(grant_id) = params.grant_id {
                // One grant revoke names the ledger grant itself: the ledger
                // drops it and keeps the tombstone, the listing keeps its row,
                // and the exact-argument cache entry it covered goes with it
                // (spec 316.2 §3.2.4). An unknown id is `revoked: 0`, not an
                // error.
                let revoked = self.runtime.permissions.revoke_grant(grant_id);
                if revoked {
                    self.runtime.approvals.cache().revoke_grant(grant_id);
                }
                u32::from(revoked)
            } else if let Some(root) = params.session {
                // A session revoke drops the root's whole in-memory grant list
                // and its session-memory entries with it; no rule file is
                // touched (spec 302 §2.1 item 7).
                let removed = self.runtime.permissions.session_grants(root).len()
                    + self.runtime.permissions.session_memory_count(root);
                self.runtime.permissions.clear_session_grants(Some(root));
                self.runtime.approvals.cache().clear_session(root);
                u32::try_from(removed).unwrap_or(u32::MAX)
            } else {
                self.runtime
                    .permissions
                    .revoke(
                        Some(workspace),
                        params.rule_id,
                        params.scope,
                        params.all == Some(true),
                    )
                    .map_err(|error| ErrorObject::from(error.into_error()))?
            };
            self.runtime
                .connections
                .broadcast(permission_changed_envelope(&self.runtime));
            serde_json::to_value(RulesRevokeResult { revoked }).map_err(|_| crate::turn::internal())
        })
    }
}

/// `approval.baseline.confirm`: accepts the current policy files as the new
/// baseline (spec 325 §3.4).
pub struct BaselineConfirmHandler {
    runtime: Arc<TurnRuntime>,
}

impl BaselineConfirmHandler {
    /// A handler over one process's turn runtime.
    #[must_use]
    pub fn new(runtime: Arc<TurnRuntime>) -> Self {
        Self { runtime }
    }
}

impl Handler for BaselineConfirmHandler {
    fn handle<'a>(
        &'a self,
        _params: Value,
        meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            // The files the baseline covers are the operator's own credentials
            // and the rule files, so only the same-uid local socket may accept
            // them (spec 325 §3.4.2).
            if !meta.local_operator {
                return Err(ErrorObject::from_code(
                    ErrorCode::Forbidden,
                    "policy baseline confirmation is local-only",
                ));
            }
            let outcome = self
                .runtime
                .permissions
                .confirm_baseline(&self.runtime.log)
                .map_err(|error| ErrorObject::from(error.into_error()))?;
            serde_json::to_value(BaselineConfirmResult {
                files: outcome.files,
                generation: outcome.generation,
            })
            .map_err(|_| crate::turn::internal())
        })
    }
}

fn permission_changed_envelope(runtime: &TurnRuntime) -> rsia_protocol::Notification {
    NotificationEnvelope::daemon(
        "security.state_changed",
        runtime.protocol_version.to_string(),
        EventId::new(),
        runtime.clock.now(),
        serde_json::json!({
            "engaged": false,
            "scope": "global",
            "reason": "permissions changed",
            "area": "permissions",
        }),
    )
    .to_notification()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_one_shot_lists_every_root_and_elides_the_tail() {
        assert_eq!(render_one_shot(&[]), "-");
        let root = |index: usize| OneShotRoot {
            path: std::path::PathBuf::from(format!("/ext/{index}")),
            mode: if index.is_multiple_of(2) {
                RootMode::Ro
            } else {
                RootMode::Rw
            },
        };
        assert_eq!(render_one_shot(&[root(0)]), "/ext/0:ro");
        let two: Vec<_> = (0..2).map(root).collect();
        assert_eq!(render_one_shot(&two), "/ext/0:ro,/ext/1:rw");
        let eight: Vec<_> = (0..8).map(root).collect();
        let rendered = render_one_shot(&eight);
        assert!(rendered.ends_with("/ext/7:rw"), "{rendered}");
        assert_eq!(rendered.split(',').count(), 8, "{rendered}");
        let nine: Vec<_> = (0..9).map(root).collect();
        let rendered = render_one_shot(&nine);
        assert!(rendered.ends_with("/ext/7:rw,+1"), "{rendered}");
    }

    #[test]
    fn a_network_approval_accepts_once_and_session_only() {
        assert_eq!(
            network_grant_plan(None, None, None),
            Ok(NetworkGrantPlan::Once)
        );
        assert_eq!(
            network_grant_plan(Some(ApprovalGrantScope::Once), None, None),
            Ok(NetworkGrantPlan::Once)
        );
        assert_eq!(
            network_grant_plan(Some(ApprovalGrantScope::Session), None, None),
            Ok(NetworkGrantPlan::Session)
        );
        assert!(network_grant_plan(Some(ApprovalGrantScope::Project), None, None).is_err());
        assert!(network_grant_plan(Some(ApprovalGrantScope::User), None, None).is_err());
        assert!(network_grant_plan(None, Some(true), None).is_err());
        assert!(network_grant_plan(None, None, Some(WireScope::Project)).is_err());
    }
}
