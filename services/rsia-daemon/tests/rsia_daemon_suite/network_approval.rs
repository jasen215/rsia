#![allow(dead_code, unused_imports)]
//! A pending host becomes exactly one approval request (spec 45.5 §3.2).

use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};

use rsia_core::sandbox::proxy::{NetworkTarget, format_authority};
use rsia_core::tools::policy::{
    ApprovalBroker, ApprovalGrant, ApprovalRoute, ApprovalSender, CancelCause, Responder,
    RouteError,
};
use rsia_core::turn::{Clock, SystemClock, TurnMeter};
use rsia_core::{EventStore, StorageError};
use rsia_daemon::approval::ApprovalHub;
use rsia_daemon::log::DaemonLog;
use rsia_daemon::sandbox_proxy::{
    DaemonNetworkApprover, NetworkApproval, NetworkApprover, NetworkTurnFacts,
};
use rsia_daemon::session_events::SessionEventWriter;
use rsia_protocol::{
    AgentId, ApprovalAction, ApprovalDecision, ApprovalKind, ApprovalRequestedPayload,
    ApprovalStatus, Event, SessionEvent, SessionId, TurnId,
};

#[derive(Default)]
struct RecordingStore {
    events: Mutex<Vec<Event>>,
}

impl RecordingStore {
    fn events(&self) -> Vec<Event> {
        self.events.lock().unwrap().clone()
    }
}

impl EventStore for RecordingStore {
    fn append(&self, event: Event) -> Result<u64, StorageError> {
        let seq = event.seq;
        self.events.lock().unwrap().push(event);
        Ok(seq)
    }

    fn read_from(
        &self,
        _session: SessionId,
        _seq: u64,
        _limit: usize,
    ) -> Result<Vec<Event>, StorageError> {
        Ok(Vec::new())
    }
}

/// A sender that hands every request to the test thread.
#[derive(Default)]
struct TestSender {
    sent: Mutex<Option<Sender<ApprovalRequestedPayload>>>,
}

impl ApprovalSender for TestSender {
    fn send_requested(
        &self,
        _notice: rsia_core::tools::policy::ApprovalNotice,
        _route: &ApprovalRoute,
        payload: &ApprovalRequestedPayload,
    ) -> Result<(), RouteError> {
        let sent = self.sent.lock().unwrap();
        let sender = sent.as_ref().ok_or(RouteError::NoApprover)?;
        sender
            .send(payload.clone())
            .map_err(|_| RouteError::SendFailed)
    }

    fn send_decided(
        &self,
        _notice: rsia_core::tools::policy::ApprovalNotice,
        _route: &ApprovalRoute,
        _payload: &rsia_protocol::ApprovalDecidedPayload,
    ) {
    }
}

struct Fixture {
    approver: Arc<DaemonNetworkApprover>,
    broker: Arc<ApprovalBroker>,
    responder: Responder,
    turn_id: TurnId,
    requests: Receiver<ApprovalRequestedPayload>,
    store: Arc<RecordingStore>,
    log: Arc<DaemonLog>,
    log_path: std::path::PathBuf,
    _log: tempfile::TempDir,
}

/// One proxy target for these fixtures (spec 309.3 §3.2).
fn target(host: &str, port: u16) -> NetworkTarget {
    NetworkTarget {
        host: host.to_owned(),
        port,
    }
}

fn fixture(session: SessionId, agent: AgentId, route: ApprovalRoute) -> Fixture {
    let clock = Arc::new(SystemClock);
    let router = Arc::new(rsia_core::tools::policy::ApprovalRouter::new());
    router.register_approver(session, 1);
    let (tx, rx) = channel();
    let sender = Arc::new(TestSender {
        sent: Mutex::new(Some(tx)),
    });
    let hub = ApprovalHub::new(router, sender);
    let log_dir = tempfile::tempdir().unwrap();
    let log = Arc::new(DaemonLog::open(log_dir.path()).unwrap());
    let log_path = log.path().to_path_buf();
    let store = Arc::new(RecordingStore::default());
    let writer = Arc::new(SessionEventWriter::new(
        store.clone(),
        Arc::clone(&clock) as Arc<dyn Clock>,
    ));
    let turn_id = TurnId::new();
    let approver = Arc::new(DaemonNetworkApprover::new(
        Arc::clone(hub.broker()),
        Arc::clone(&clock) as Arc<dyn Clock>,
        Arc::clone(&log),
        writer,
        Arc::new(TurnMeter::new()),
        NetworkTurnFacts {
            session_id: session,
            root_session: session,
            agent_id: agent.clone(),
            turn_id,
            route,
            approval_timeout_ms: 5_000,
            wall_limit_ms: 0,
        },
    ));
    Fixture {
        approver,
        broker: Arc::clone(hub.broker()),
        responder: Responder {
            session_id: session,
            agent_id: agent,
        },
        turn_id,
        requests: rx,
        store,
        log,
        log_path,
        _log: log_dir,
    }
}

async fn decide_keeping(
    fixture: Fixture,
    target: &NetworkTarget,
    decision: ApprovalDecision,
    grant: ApprovalGrant,
) -> (NetworkApproval, Fixture) {
    let approver = Arc::clone(&fixture.approver);
    let ask = target.clone();
    let task = tokio::spawn(async move { approver.approve(&ask).await });
    let payload = fixture.requests.recv().unwrap();
    assert_eq!(payload.kind, ApprovalKind::Network);
    assert_eq!(
        payload.summary,
        "a sandboxed network request needs approval"
    );
    assert_eq!(payload.tool_id, None);
    assert_eq!(payload.tool_call_id, None);
    assert_eq!(payload.can_remember, Some(false));
    assert_eq!(payload.can_remember_session, Some(true));
    assert!(payload.suggestions.is_empty());
    let display = payload.display.expect("network approval carries a display");
    assert_eq!(display.action, ApprovalAction::Network);
    assert_eq!(
        display.target,
        format_authority(&target.host, target.port),
        "the card names the host and port (spec 309.3 §3.1)"
    );
    fixture
        .broker
        .respond_grant(
            fixture.responder.clone(),
            payload.approval_id,
            decision,
            grant,
        )
        .unwrap();
    let outcome = task.await.unwrap();
    (outcome, fixture)
}

async fn decide(
    fixture: Fixture,
    target: &NetworkTarget,
    decision: ApprovalDecision,
    grant: ApprovalGrant,
) -> NetworkApproval {
    decide_keeping(fixture, target, decision, grant).await.0
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn network_approval_events_pair_and_carry_the_host_and_port() {
    let session = SessionId::new();
    let agent = AgentId::parse("agent-a").unwrap();
    let fixture = fixture(session, agent, ApprovalRoute::Connection);
    let (outcome, fixture) = decide_keeping(
        fixture,
        &target("example.com", 443),
        ApprovalDecision::Allow,
        ApprovalGrant::default(),
    )
    .await;
    assert_eq!(outcome, NetworkApproval::Once);

    let approvals: Vec<_> = fixture
        .store
        .events()
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::Approval {
                approval_id,
                status,
                host,
                port,
                ..
            } => Some((approval_id, status, host, port)),
            _ => None,
        })
        .collect();
    assert_eq!(approvals.len(), 2, "{approvals:?}");
    assert_eq!(approvals[0].0, approvals[1].0);
    assert_eq!(approvals[0].1, ApprovalStatus::Pending);
    assert_eq!(approvals[1].1, ApprovalStatus::Approved);
    assert_eq!(approvals[0].2.as_deref(), Some("example.com"));
    assert_eq!(approvals[1].2.as_deref(), Some("example.com"));
    assert_eq!(approvals[0].3, Some(443));
    assert_eq!(approvals[1].3, Some(443));
}

/// The request audit line and the card carry the same `(host, port)` the
/// events do, so a reader of either can tell :443 from :22 (spec 309.3 §3.1).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_request_line_and_card_carry_the_port() {
    let session = SessionId::new();
    let agent = AgentId::parse("agent-a").unwrap();
    let fixture = fixture(session, agent, ApprovalRoute::Connection);
    let (outcome, fixture) = decide_keeping(
        fixture,
        &target("example.com", 22),
        ApprovalDecision::Deny,
        ApprovalGrant::default(),
    )
    .await;
    assert_eq!(outcome, NetworkApproval::Denied);
    fixture.log.flush();
    let log = std::fs::read_to_string(&fixture.log_path).expect("the daemon log");
    let request = log
        .lines()
        .find(|line| line.contains("approval.audit event=request"))
        .unwrap_or_else(|| panic!("a request line:\n{log}"));
    assert!(request.contains("host=example.com port=22"), "{request}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ipv6_target_is_bracketed_on_the_card() {
    let session = SessionId::new();
    let agent = AgentId::parse("agent-a").unwrap();
    let fixture = fixture(session, agent, ApprovalRoute::Connection);
    let outcome = decide(
        fixture,
        &target("::1", 443),
        ApprovalDecision::Allow,
        ApprovalGrant::default(),
    )
    .await;
    assert_eq!(outcome, NetworkApproval::Once);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_once_answer_releases_the_target_once() {
    let session = SessionId::new();
    let agent = AgentId::parse("agent-a").unwrap();
    let fixture = fixture(session, agent, ApprovalRoute::Connection);
    let outcome = decide(
        fixture,
        &target("example.com", 443),
        ApprovalDecision::Allow,
        ApprovalGrant::default(),
    )
    .await;
    assert_eq!(outcome, NetworkApproval::Once);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_answer_releases_the_target_for_the_session() {
    let session = SessionId::new();
    let agent = AgentId::parse("agent-a").unwrap();
    let fixture = fixture(session, agent, ApprovalRoute::Connection);
    let outcome = decide(
        fixture,
        &target("example.com", 443),
        ApprovalDecision::Allow,
        ApprovalGrant {
            remember: false,
            session: true,
            one_shot: Vec::new(),
            scope: rsia_protocol::ApprovalGrantScope::Session,
        },
    )
    .await;
    assert_eq!(outcome, NetworkApproval::Session);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_denied_answer_refuses_the_target() {
    let session = SessionId::new();
    let agent = AgentId::parse("agent-a").unwrap();
    let fixture = fixture(session, agent, ApprovalRoute::Connection);
    let outcome = decide(
        fixture,
        &target("example.com", 443),
        ApprovalDecision::Deny,
        ApprovalGrant::default(),
    )
    .await;
    assert_eq!(outcome, NetworkApproval::Denied);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_private_target_round_trips_the_same_request_shape() {
    let session = SessionId::new();
    let agent = AgentId::parse("agent-a").unwrap();
    let fixture = fixture(session, agent, ApprovalRoute::Connection);
    let outcome = decide(
        fixture,
        &target("127.0.0.1", 443),
        ApprovalDecision::Allow,
        ApprovalGrant::default(),
    )
    .await;
    assert_eq!(outcome, NetworkApproval::Once);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_route_with_no_approver_is_unavailable_not_denied() {
    let session = SessionId::new();
    let agent = AgentId::parse("agent-a").unwrap();
    let fixture = fixture(session, agent, ApprovalRoute::Unavailable);
    let approver = Arc::clone(&fixture.approver);
    let outcome = approver.approve(&target("example.com", 443)).await;
    assert_eq!(outcome, NetworkApproval::Unavailable);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_turn_releases_a_pending_network_approval() {
    let session = SessionId::new();
    let agent = AgentId::parse("agent-a").unwrap();
    let fixture = fixture(session, agent, ApprovalRoute::Connection);
    let approver = Arc::clone(&fixture.approver);
    let task = tokio::spawn(async move { approver.approve(&target("example.com", 443)).await });
    let _payload = fixture.requests.recv().unwrap();
    assert_eq!(fixture.broker.pending_count(session), 1);
    fixture
        .broker
        .cancel_turn(fixture.turn_id, CancelCause::Cancelled);
    assert_eq!(task.await.unwrap(), NetworkApproval::Unavailable);
    assert_eq!(fixture.broker.pending_count(session), 0);
}
