//! Opening a session: factory, first page, and attach.
//!
//! The first page is read through a short-lived `Client`; the live event
//! stream then attaches through a `ResumeClient` starting at the page's
//! `last_seq + 1`. Nothing here uses `session.replay`: recovery is the resume
//! driver's attach/replay, and the UI page is refetched when the driver reports
//! that the log was collected.

use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rsia_client::{
    Client, ClientError, ConnectOptions, ReconnectPlan, ResumeClient, ResumeEvents, ResumeOptions,
    ResumeOutcome, ResumeState, Transport,
};
use rsia_keymap::Binding;
use rsia_protocol::{
    AgentId, Capability, ClientId, ErrorCode, SessionCreateParams, SessionHandle, SessionId,
    WorkspaceGetParams, WorkspaceId, WorkspaceTrust, WorkspaceView,
};
use rsia_ui_model::wire::UiPageWire;
use rsia_ui_model::{UiFacts, UiPage, from_wire};
use serde_json::{Value, json};
use tokio::sync::{mpsc, watch};

use crate::session_command::fresh_key;
use crate::theme::ThemeMode;

/// Per-attempt budget for `session.ui_page`.
pub(crate) const PAGE_TIMEOUT: Duration = Duration::from_secs(5);
/// The first page is retried exactly once after a timeout.
const PAGE_RETRY_DELAY: Duration = Duration::from_millis(100);
/// Requested page size; the daemon clamps it to its maximum.
pub(crate) const PAGE_LIMIT: u16 = 50;
/// The single background prefetch after the first page.
pub(crate) const PAGE_PREFETCH_LIMIT: u16 = 200;
/// One older-history page per Alt+P.
pub(crate) const PAGE_OLDER_LIMIT: u16 = 200;
/// Per-attempt budget for the one startup `workspace.get`.
const TRUST_READ_TIMEOUT: Duration = Duration::from_secs(2);

/// How to build a transport for every connection startup makes.
#[derive(Clone)]
pub struct SessionFactory {
    make_transport: Arc<dyn Fn() -> Result<Transport, ClientError> + Send + Sync>,
    connect: ConnectOptions,
    resume_options: ResumeOptions,
}

impl SessionFactory {
    /// Connect to the daemon at `socket`.
    #[must_use]
    pub fn unix(socket: PathBuf) -> Self {
        Self::from_transport(Arc::new(move || Ok(Transport::Unix(socket.clone()))))
    }

    /// Connect over transports produced by `make`.
    ///
    /// Each call must return a fresh transport; `Client::connect` consumes it.
    /// This is the single factory for both the first connect and every resume,
    /// so the reconnect plan inherits the approval capability declaration.
    #[must_use]
    pub fn from_transport(
        make: Arc<dyn Fn() -> Result<Transport, ClientError> + Send + Sync>,
    ) -> Self {
        let connect = ConnectOptions {
            accepts: vec![Capability::Approval],
            close_timeout: Duration::from_millis(250),
            ..ConnectOptions::default()
        };
        Self {
            make_transport: make,
            connect,
            resume_options: ResumeOptions::default(),
        }
    }

    /// A fresh resume client that attaches from `last_seq + 1`.
    #[must_use]
    pub fn resume(&self, session_id: SessionId, last_seq: u64) -> (ResumeClient, ResumeEvents) {
        let make = Arc::clone(&self.make_transport);
        let plan = ReconnectPlan {
            make_transport: Box::new(move || make()),
            connect: self.connect.clone(),
        };
        ResumeClient::new(
            plan,
            ResumeState {
                session_id,
                last_seq,
                pending: Vec::new(),
            },
            self.resume_options.clone(),
        )
    }

    /// The attachment budget the actor uses before a page reload.
    pub(crate) fn attempt_timeout(&self) -> Duration {
        self.resume_options.attempt_timeout
    }
}

/// Everything startup needs before it can open a session.
pub struct Startup {
    pub factory: SessionFactory,
    pub agent_id: AgentId,
    /// The listed Workspace to create the session in. `None` starts in an
    /// ephemeral workspace: `session.create` omits the id and the daemon
    /// derives one from `cwd` (spec 152).
    pub workspace_id: Option<WorkspaceId>,
    pub cwd: PathBuf,
    pub client_id: ClientId,
    /// An existing session to open; a new one is created when `None`.
    pub session: Option<SessionId>,
}

/// Progress reported to the UI while a session is opening.
// The brief fixes the `Ready(OpenedSession)` shape; indirection here would
// change the public contract for a value delivered exactly once.
#[allow(clippy::large_enum_variant)]
pub enum StartupEvent {
    /// A page attempt failed and the next one waits `next_delay`.
    Loading {
        /// The 1-based attempt number that is about to run.
        attempt: u32,
        /// How long until that attempt starts.
        next_delay: Duration,
    },
    /// The daemon does not implement `session.ui_page`; the UI starts empty.
    PageUnavailable,
    /// Startup succeeded and the session is attached.
    Ready(OpenedSession),
    /// Startup failed; no further event follows.
    Failed(String),
}

/// A session that is open and attached.
pub struct OpenedSession {
    pub session_id: SessionId,
    /// The client identity this session was opened with. Later commands send
    /// it on the protocol methods that require a client id.
    pub client_id: ClientId,
    pub page: UiPage,
    pub client: ResumeClient,
    pub events: ResumeEvents,
    /// Whether the first page came from `session.ui_page`.
    pub page_available: bool,
    /// Whether the event stream starts at seq 1 because no page was available.
    pub replayed_from_one: bool,
    /// The effective keybinding table this session dispatches through.
    pub keybindings: Vec<Binding>,
    /// The configured `tui.theme`, when the daemon reported a known value.
    pub theme: Option<ThemeMode>,
    /// The startup `[tui] notifications` switch; `None` on a session switch,
    /// which keeps the running choice.
    pub notifications: Option<bool>,
    /// The workspace's trust at startup, when it could be read. `None` on a
    /// session switch and whenever the read failed or the workspace is
    /// ephemeral.
    pub workspace_trust: Option<WorkspaceTrust>,
}

/// What one page fetch can conclude.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum PageFetch {
    /// A consistent first page.
    Page(UiPage),
    /// The daemon does not implement `session.ui_page`.
    Unsupported,
}

/// Why startup or restart failed.
#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error(transparent)]
    Client(#[from] ClientError),
    /// The daemon answered with a payload this build cannot decode.
    #[error("invalid page payload: {0}")]
    InvalidPage(String),
    /// The `session.create` params could not be serialized.
    #[error("invalid session.create params: {0}")]
    InvalidCreate(String),
    /// A switch requires `session.ui_page` to locate the target and its watermark.
    #[error("session.ui_page is required to switch sessions")]
    PageRequired,
    /// A resumed session has no create response, so an unavailable page needs
    /// the workspace id from startup.
    #[error("a resumed session without session.ui_page requires a workspace id")]
    WorkspaceRequired,
    #[error("startup cancelled")]
    Cancelled,
}

/// Fetch the newest page over a live one-shot client.
pub async fn fetch_page(client: &Client, session_id: SessionId) -> Result<PageFetch, ClientError> {
    let params = page_params(session_id)?;
    let value = match client
        .request_with_timeout("session.ui_page", params, PAGE_TIMEOUT)
        .await
    {
        Ok(value) => value,
        Err(ClientError::Server { code, .. })
            if code == ErrorCode::MethodNotFound || code == ErrorCode::NotImplemented =>
        {
            return Ok(PageFetch::Unsupported);
        }
        Err(error) => return Err(error),
    };
    decode_page(value).map(PageFetch::Page)
}

/// Create a fresh resume client and attach it.
pub async fn restart(
    factory: &SessionFactory,
    session_id: SessionId,
    last_seq: u64,
) -> Result<(ResumeClient, ResumeEvents), SessionError> {
    let (mut client, events) = factory.resume(session_id, last_seq);
    client.connect().await?;
    Ok((client, events))
}

/// Opens `session_id` on a fresh connection and attaches it without a failure
/// path that leaves the caller without a session.
///
/// A switch needs a page for two reasons: the page carries the target agent and
/// workspace, and its watermark is the only safe attach point. A daemon
/// without `session.ui_page` therefore fails here instead of degrading to an
/// empty page the way startup does.
pub async fn open_session(
    factory: &SessionFactory,
    session_id: SessionId,
    client_id: ClientId,
    keybindings: Vec<Binding>,
) -> Result<OpenedSession, SessionError> {
    let transport = (factory.make_transport)()?;
    let client = Client::connect(transport, factory.connect.clone()).await?;
    let mut page = match fetch_page(&client, session_id).await {
        Ok(PageFetch::Page(page)) => page,
        Ok(PageFetch::Unsupported) => {
            let _ = client.close().await;
            return Err(SessionError::PageRequired);
        }
        Err(error) => {
            let _ = client.close().await;
            return Err(error.into());
        }
    };
    let _ = client.close().await;

    let (mut client, events) = factory.resume(session_id, page.last_seq);
    let outcome = match client.connect().await {
        Ok(outcome) => outcome,
        Err(error) => {
            let _ = client.close().await;
            return Err(error.into());
        }
    };
    let mut replayed_from_one = false;
    if let ResumeOutcome::Replayed { from_seq } = outcome {
        replayed_from_one = from_seq <= 1;
        if replayed_from_one {
            // The log was collected: rebuild from the replay, never refetch.
            page.clear_transcript();
        }
    }
    Ok(OpenedSession {
        session_id,
        client_id,
        page,
        client,
        events,
        page_available: true,
        replayed_from_one,
        keybindings,
        theme: None,
        notifications: None,
        workspace_trust: None,
    })
}

/// Open the session and report exactly one `Ready` or `Failed` event.
pub async fn start(
    startup: Startup,
    report: mpsc::Sender<StartupEvent>,
    mut cancel: watch::Receiver<bool>,
) -> Result<(), SessionError> {
    if *cancel.borrow() {
        return Err(fail(&report, SessionError::Cancelled).await);
    }

    let Startup {
        factory,
        agent_id,
        workspace_id,
        cwd,
        client_id: id,
        session,
    } = startup;
    let transport = match (factory.make_transport)() {
        Ok(transport) => transport,
        Err(error) => return Err(fail(&report, error.into()).await),
    };
    let client = match Client::connect(transport, factory.connect.clone()).await {
        Ok(client) => client,
        Err(error) => return Err(fail(&report, error.into()).await),
    };

    // One read at startup: a session switch keeps this table, so a mid-run
    // config change never makes the running TUI's help and dispatch disagree.
    // The configured theme travels with it and is applied at `Ready`.
    let settings = crate::keybindings::fetch_tui(&client, &agent_id).await;

    let (session_id, page_workspace_id) = match session {
        Some(session_id) => (session_id, workspace_id.clone()),
        None => {
            match create_session(&client, agent_id.clone(), workspace_id.clone(), &cwd, id).await {
                Ok(handle) => (handle.session_id, Some(handle.workspace_id)),
                Err(error) => return Err(fail(&report, error).await),
            }
        }
    };

    let mut page_available = true;
    let mut page = match page_supported(&client) {
        true => match load_page(&client, session_id, &report, &mut cancel).await {
            Ok(page) => page,
            Err(LoadError::Unsupported | LoadError::Unavailable) => {
                page_available = false;
                let _ = report.send(StartupEvent::PageUnavailable).await;
                match empty_page_with_id(agent_id.clone(), page_workspace_id.clone(), session_id) {
                    Ok(page) => page,
                    Err(error) => return Err(fail(&report, error).await),
                }
            }
            Err(LoadError::Error(error)) => return Err(fail(&report, error).await),
        },
        false => {
            page_available = false;
            let _ = report.send(StartupEvent::PageUnavailable).await;
            match empty_page_with_id(agent_id, page_workspace_id, session_id) {
                Ok(page) => page,
                Err(error) => return Err(fail(&report, error).await),
            }
        }
    };

    // One read at startup, before the throwaway client closes. The prompt
    // only opens when this says untrusted; every failure degrades to no
    // prompt and no write.
    let workspace_trust = if page.workspace_id.is_ephemeral() {
        None
    } else {
        read_workspace_trust(&page.workspace_id, |params| {
            client.request_with_timeout("workspace.get", params, TRUST_READ_TIMEOUT)
        })
        .await
        .ok()
    };

    // The page is already in hand; a failed close of the throwaway client is
    // not a startup failure. The resume client below is a fresh connection.
    let _ = client.close().await;

    let attach_from = page.last_seq;
    let (mut client, events) = factory.resume(session_id, attach_from);
    let outcome = match client.connect().await {
        Ok(outcome) => outcome,
        Err(error) => return Err(fail(&report, error.into()).await),
    };

    let mut replayed_from_one = !page_available;
    if let ResumeOutcome::Replayed { from_seq } = outcome {
        replayed_from_one = from_seq <= 1;
        if replayed_from_one {
            // The only rebuild signal: clear the page and let the replay fill
            // it (spec 60.8 §3.7 rule 5). No second page request.
            page.clear_transcript();
        }
    }

    let _ = report
        .send(StartupEvent::Ready(OpenedSession {
            session_id,
            client_id: id,
            page,
            client,
            events,
            page_available,
            replayed_from_one,
            keybindings: settings.keybindings,
            theme: settings.theme,
            notifications: Some(settings.notifications),
            workspace_trust,
        }))
        .await;
    Ok(())
}

/// One `workspace.get` read of the workspace's current trust.
///
/// The request is supplied by the caller so startup can bound it with
/// `TRUST_READ_TIMEOUT` and the command actor can use its own connection. The
/// params and result decode live here so both paths agree on the wire shape.
pub(crate) async fn read_workspace_trust<F, Fut, E>(
    workspace: &WorkspaceId,
    request: F,
) -> Result<WorkspaceTrust, String>
where
    F: FnOnce(Value) -> Fut,
    Fut: Future<Output = Result<Value, E>>,
    E: std::fmt::Display,
{
    let params = serde_json::to_value(WorkspaceGetParams {
        handle: workspace.to_string(),
    })
    .map_err(|error| error.to_string())?;
    let value = request(params).await.map_err(|error| error.to_string())?;
    let view = serde_json::from_value::<WorkspaceView>(value).map_err(|error| error.to_string())?;
    Ok(view.trust)
}

/// Whether the handshake advertised `session.ui_page`.
fn page_supported(client: &Client) -> bool {
    client
        .methods()
        .iter()
        .any(|method| method == "session.ui_page")
}

enum LoadError {
    Unsupported,
    /// The first page stayed unavailable after the retry; replay from 1.
    Unavailable,
    Error(SessionError),
}

/// One page fetch with exactly one retry on `Timeout`.
async fn load_page(
    client: &Client,
    session_id: SessionId,
    report: &mpsc::Sender<StartupEvent>,
    cancel: &mut watch::Receiver<bool>,
) -> Result<UiPage, LoadError> {
    let mut attempt = 1;
    loop {
        match fetch_page(client, session_id).await {
            Ok(PageFetch::Page(page)) => return Ok(page),
            Ok(PageFetch::Unsupported) => return Err(LoadError::Unsupported),
            Err(ClientError::Timeout { .. }) if attempt == 1 => {
                attempt = 2;
                let _ = report
                    .send(StartupEvent::Loading {
                        attempt: 2,
                        next_delay: PAGE_RETRY_DELAY,
                    })
                    .await;
                if let Err(error) = sleep_or_cancel(PAGE_RETRY_DELAY, cancel).await {
                    return Err(LoadError::Error(error));
                }
            }
            // A second timeout falls back to the replay instead of failing
            // startup (spec 60.8 §3.8 rule 1).
            Err(ClientError::Timeout { .. }) => return Err(LoadError::Unavailable),
            Err(error) => return Err(LoadError::Error(error.into())),
        }
    }
}

pub(crate) fn page_params(session_id: SessionId) -> Result<Value, ClientError> {
    crate::projection::page_params_for(session_id, None, PAGE_LIMIT)
}

/// Decode a wire page. Any malformed field aborts instead of truncating.
pub(crate) fn decode_page(value: Value) -> Result<UiPage, ClientError> {
    let wire: UiPageWire =
        serde_json::from_value(value).map_err(|error| ClientError::HandshakeFailed {
            reason: format!("invalid session.ui_page: {error}"),
        })?;
    from_wire(wire).map_err(|error| ClientError::HandshakeFailed {
        reason: format!("invalid session.ui_page: {error}"),
    })
}

/// Report one failed startup and hand the error back for `start` to return.
async fn fail(report: &mpsc::Sender<StartupEvent>, error: SessionError) -> SessionError {
    let _ = report.send(StartupEvent::Failed(error.to_string())).await;
    error
}

/// The `session.create` params for one startup.
///
/// `workspace_id` stays out of the wire when it is `None` (the struct skips
/// `None`), so the daemon derives an ephemeral workspace from `cwd`.
fn create_params(
    agent_id: AgentId,
    workspace_id: Option<WorkspaceId>,
    cwd: &std::path::Path,
    client_id: ClientId,
) -> Result<Value, SessionError> {
    let params = SessionCreateParams {
        agent_id,
        workspace_id,
        cwd: Some(cwd.to_string_lossy().into_owned()),
        workspace_generation: None,
        client_id,
        preset_id: None,
        preset_generation: None,
        security_profile: None,
        client_env: rsia_client::client_env::capture(),
    };
    let mut value = serde_json::to_value(params)
        .map_err(|error| SessionError::InvalidCreate(error.to_string()))?;
    let key = fresh_key().map_err(SessionError::InvalidCreate)?;
    if let Value::Object(map) = &mut value {
        map.insert("idempotency_key".to_string(), json!(key.as_str()));
    }
    Ok(value)
}

async fn create_session(
    client: &Client,
    agent_id: AgentId,
    workspace_id: Option<WorkspaceId>,
    cwd: &std::path::Path,
    client_id: ClientId,
) -> Result<SessionHandle, SessionError> {
    let value = create_params(agent_id, workspace_id, cwd, client_id)?;
    let handle = client.request("session.create", value).await?;
    serde_json::from_value(handle).map_err(|error| SessionError::InvalidPage(error.to_string()))
}

/// The empty page, or the failure a resumed session gets when startup carried
/// no workspace id: the page has no other source for it (spec 152 §8.1).
fn empty_page_with_id(
    agent_id: AgentId,
    workspace_id: Option<WorkspaceId>,
    session_id: SessionId,
) -> Result<UiPage, SessionError> {
    let workspace_id = workspace_id.ok_or(SessionError::WorkspaceRequired)?;
    Ok(empty_page(agent_id, workspace_id, session_id))
}

/// The page used when `session.ui_page` is unavailable.
fn empty_page(agent_id: AgentId, workspace_id: WorkspaceId, session_id: SessionId) -> UiPage {
    UiPage {
        session_id,
        agent_id,
        workspace_id,
        title: String::new(),
        security_profile: None,
        last_seq: 0,
        nodes: Vec::new(),
        facts: UiFacts::default(),
        has_more: false,
        next_before_seq: None,
    }
}

/// Sleep for `delay`, returning `Cancelled` as soon as `cancel` becomes true.
async fn sleep_or_cancel(
    delay: Duration,
    cancel: &mut watch::Receiver<bool>,
) -> Result<(), SessionError> {
    let deadline = tokio::time::Instant::now() + delay;
    loop {
        if *cancel.borrow() {
            return Err(SessionError::Cancelled);
        }
        match tokio::time::timeout_at(deadline, cancel.changed()).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return Err(SessionError::Cancelled),
            Err(_) => return Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsia_protocol::Capability;
    use std::path::Path;

    fn agent() -> AgentId {
        AgentId::parse("agent-a").unwrap()
    }

    #[test]
    fn create_params_omit_the_workspace_id_for_an_unlisted_directory() {
        let value = create_params(
            agent(),
            None,
            Path::new("/tmp/rsia-unlisted"),
            ClientId::new(),
        )
        .unwrap();
        assert!(
            value.get("workspace_id").is_none(),
            "workspace_id must be absent, not null: {value}"
        );
        assert_eq!(value["cwd"], "/tmp/rsia-unlisted");
    }

    #[test]
    fn create_params_carry_the_workspace_id_for_a_listed_directory() {
        let workspace = WorkspaceId::parse("workspace-a").unwrap();
        let value = create_params(
            agent(),
            Some(workspace),
            Path::new("/tmp/rsia-listed"),
            ClientId::new(),
        )
        .unwrap();
        assert_eq!(value["workspace_id"], "workspace-a");
    }

    #[test]
    fn an_empty_page_without_a_workspace_id_fails_instead_of_inventing_one() {
        let error = empty_page_with_id(agent(), None, SessionId::new()).unwrap_err();
        assert!(matches!(error, SessionError::WorkspaceRequired));
    }

    #[test]
    fn the_empty_page_uses_the_given_workspace_id() {
        let id = WorkspaceId::parse("e_0123456789abcdef").unwrap();
        let page = empty_page_with_id(agent(), Some(id.clone()), SessionId::new()).unwrap();
        assert_eq!(page.workspace_id, id);
    }

    #[test]
    fn session_factory_declares_the_approval_capability() {
        let factory = SessionFactory::from_transport(Arc::new(|| {
            Ok(Transport::Unix(PathBuf::from("/nonexistent/rsia.sock")))
        }));
        assert_eq!(factory.connect.accepts, vec![Capability::Approval]);
    }
}
