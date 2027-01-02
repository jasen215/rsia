//! The seam between the loopback proxy and the approval broker (spec 45.5).

use std::path::PathBuf;
use std::sync::Arc;

use rsia_core::sandbox::proxy::{NetworkTarget, format_authority};
use rsia_core::tools::policy::{
    ApprovalBroker, ApprovalHistoryFacts, ApprovalNotice, ApprovalOutcome, ApprovalRequest,
    ApprovalRequestMeta, ApprovalRoute,
};
use rsia_core::turn::{AbortCell, Clock, Meter, remaining_wall_ms};
use rsia_extension::SeamFuture;
use rsia_protocol::{
    AgentId, ApprovalAction, ApprovalDisplayView, ApprovalId, ApprovalKind, ApprovalStatus,
    SessionId, Timestamp, TurnId,
};

use crate::approval_history::{self, ApprovalEvent};
use crate::log::DaemonLog;
use crate::session_events::SessionEventWriter;
use crate::turn::DaemonPolicyClock;

/// The answer the proxy acts on for one pending target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkApproval {
    /// Release this connection only; the next one asks again.
    Once,
    /// Release this connection and every later one for this `(host, port)`
    /// this session (spec 309.3 §3.2).
    Session,
    /// A human refused; remember the refusal for this target until the proxy
    /// is destroyed.
    Denied,
    /// No answer is possible or the wait ended without a decision.
    Unavailable,
}

/// Asks an approver about one target and waits for the decision.
///
/// The proxy awaits this future while holding the connection. Implementations
/// must fail closed: a missing approver, a timeout, a cancelled turn, or an
/// emergency stop resolves to [`NetworkApproval::Unavailable`].
pub trait NetworkApprover: Send + Sync {
    /// Wait for the decision about `target`.
    fn approve<'a>(&'a self, target: &'a NetworkTarget) -> SeamFuture<'a, NetworkApproval>;
}

/// The frozen turn facts one proxy's approvals are routed with.
#[derive(Debug, Clone)]
pub struct NetworkTurnFacts {
    /// The session whose sandbox asked.
    pub session_id: SessionId,
    /// The session whose approvers answer.
    pub root_session: SessionId,
    /// The agent that owns the turn.
    pub agent_id: AgentId,
    /// The live turn the proxy is serving.
    pub turn_id: TurnId,
    /// Where the approval notification goes.
    pub route: ApprovalRoute,
    /// The frozen approval wait, in milliseconds.
    pub approval_timeout_ms: u64,
    /// The turn wall budget, or `0` for unbounded.
    pub wall_limit_ms: u64,
}

/// The daemon's network approver: one broker request per pending host.
pub struct DaemonNetworkApprover {
    broker: Arc<ApprovalBroker>,
    clock: Arc<dyn Clock>,
    log: Arc<DaemonLog>,
    writer: Arc<SessionEventWriter>,
    meter: Arc<dyn Meter>,
    facts: NetworkTurnFacts,
}

impl DaemonNetworkApprover {
    /// An approver over the process broker and this turn's frozen facts.
    #[must_use]
    pub fn new(
        broker: Arc<ApprovalBroker>,
        clock: Arc<dyn Clock>,
        log: Arc<DaemonLog>,
        writer: Arc<SessionEventWriter>,
        meter: Arc<dyn Meter>,
        facts: NetworkTurnFacts,
    ) -> Self {
        Self {
            broker,
            clock,
            log,
            writer,
            meter,
            facts,
        }
    }

    /// The remaining turn wall clock as an absolute deadline.
    fn turn_deadline(&self) -> Option<Timestamp> {
        if self.facts.wall_limit_ms == 0 {
            return None;
        }
        let used = self.meter.usage(self.facts.turn_id).budget.wall_time_ms;
        let remaining = remaining_wall_ms(self.facts.wall_limit_ms, used);
        self.clock
            .now()
            .checked_add_millis(i64::try_from(remaining).unwrap_or(i64::MAX))
    }
}

impl NetworkApprover for DaemonNetworkApprover {
    fn approve<'a>(&'a self, target: &'a NetworkTarget) -> SeamFuture<'a, NetworkApproval> {
        Box::pin(async move {
            let host = target.host.as_str();
            let port = target.port;
            let approval_id = ApprovalId::new();
            self.log.line(&format!(
                "approval.audit event=request session={} approval={approval_id} host={host} \
                 port={port} key=- rule=- rule_ids=- suggestion=- suggestions=0 \
                 can_remember=false can_remember_session=true reason=network containment=-",
                self.facts.session_id
            ));
            approval_history::append(
                &self.writer,
                &self.log,
                ApprovalEvent {
                    session: self.facts.session_id,
                    approval_id,
                    status: ApprovalStatus::Pending,
                    key: None,
                    host: Some(host),
                    port: Some(port),
                    rule_ids: &[],
                    reason: None,
                    targets: &[],
                    suggestions: &[],
                },
            );
            let request = ApprovalRequest {
                approval_id,
                history: ApprovalHistoryFacts::network(self.facts.session_id, host, port),
                session_id: self.facts.session_id,
                root_session: self.facts.root_session,
                agent_id: self.facts.agent_id.clone(),
                turn_id: self.facts.turn_id,
                kind: ApprovalKind::Network,
                tool_id: None,
                tool_call_id: None,
                summary: "a sandboxed network request needs approval".to_owned(),
                approval_timeout_ms: self.facts.approval_timeout_ms,
                turn_deadline: self.turn_deadline(),
                notice: ApprovalNotice {
                    session_id: self.facts.root_session,
                    seq: self.writer.last_seq(self.facts.root_session),
                    created_at: self.clock.now(),
                },
                route: self.facts.route.clone(),
                meta: ApprovalRequestMeta {
                    rememberable: false,
                    rule_resolvable: false,
                    suggestions: Vec::new(),
                    session_rememberable: true,
                },
                display: Some(ApprovalDisplayView {
                    action: ApprovalAction::Network,
                    target: format_authority(host, port),
                }),
                cwd: PathBuf::new(),
                session_key: None,
                execution: None,
                approval: None,
            };
            let clock = DaemonPolicyClock {
                clock: Arc::clone(&self.clock),
            };
            let abort = AbortCell::new();
            let (outcome, _user_reason) = self
                .broker
                .request(request, &clock, &abort)
                .await
                .into_parts();
            let terminal = match &outcome {
                ApprovalOutcome::Allowed { .. } => Some((ApprovalStatus::Approved, None)),
                ApprovalOutcome::Denied(reason) => {
                    Some((ApprovalStatus::Denied, Some(reason.as_str())))
                }
                ApprovalOutcome::Estop | ApprovalOutcome::Conflict => None,
            };
            if let Some((status, reason)) = terminal {
                approval_history::append(
                    &self.writer,
                    &self.log,
                    ApprovalEvent {
                        session: self.facts.session_id,
                        approval_id,
                        status,
                        key: None,
                        host: Some(host),
                        port: Some(port),
                        rule_ids: &[],
                        reason,
                        targets: &[],
                        suggestions: &[],
                    },
                );
            }
            match outcome {
                ApprovalOutcome::Allowed { grant } if grant.session => NetworkApproval::Session,
                ApprovalOutcome::Allowed { .. } => NetworkApproval::Once,
                ApprovalOutcome::Denied(rsia_core::tools::policy::ApprovalDenyReason::Denied) => {
                    NetworkApproval::Denied
                }
                _ => NetworkApproval::Unavailable,
            }
        })
    }
}
