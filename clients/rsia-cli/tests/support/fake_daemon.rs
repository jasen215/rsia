//! A scriptable fake daemon served over a Unix socket.
//!
//! `Script::start` binds `dir/run/rsia.sock`, answers the `daemon.capabilities`
//! and `client.capabilities` handshake itself, records every request, and then
//! dispatches each request to a scripted handler. Handlers may queue
//! notifications and/or close the connection after their reply; the listener
//! keeps accepting the next connection.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rsia_protocol::{
    Capability, DaemonCapabilitiesView, ErrorCode, ErrorObject, Notification, Request, Response,
    WorkspaceWriteAuthorizationView, WriteAuthorizationLifetime, WriteAuthorizationOutcome,
};
use serde_json::Value;
use tokio::io::BufReader;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::oneshot;

use super::{read_request, send, send_notification};

/// One request the daemon recorded, in wire order.
#[derive(Debug, Clone)]
pub struct WireRequest {
    pub method: String,
    pub params: Value,
}

/// What a handler returns for one request.
pub enum Reply {
    /// A JSON-RPC success response carrying the result value.
    Value(Value),
    /// A JSON-RPC error object carrying a feature 14 `data` object.
    Error { code: ErrorCode, message: String },
    /// A JSON-RPC error object whose `data.details` carries `data`.
    ErrorData {
        code: ErrorCode,
        message: String,
        data: Value,
    },
}

/// Per-connection effects a handler may request.
pub struct Conn {
    inner: Mutex<ConnInner>,
}

#[derive(Default)]
struct ConnInner {
    notifications: Vec<Notification>,
    close_after: bool,
}

impl Conn {
    /// Queue a notification to send after this request's reply.
    pub fn notify(&self, method: &str, params: Value) {
        self.inner
            .lock()
            .unwrap()
            .notifications
            .push(Notification::new(method, params));
    }

    /// Close this connection after the reply and queued notifications.
    pub fn close_after_reply(&self) {
        self.inner.lock().unwrap().close_after = true;
    }
}

type Handler = Box<dyn Fn(&WireRequest, &Conn) -> Reply + Send + Sync + 'static>;

/// A script of handlers the fake daemon serves, in registration order.
#[derive(Default)]
pub struct Script {
    handlers: Vec<(String, Handler)>,
}

impl Script {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a handler for `method`. The first matching handler wins.
    pub fn on<F>(&mut self, method: &str, handler: F)
    where
        F: Fn(&WireRequest, &Conn) -> Reply + Send + Sync + 'static,
    {
        self.handlers.push((method.to_string(), Box::new(handler)));
    }

    /// Bind the socket under `dir` and start serving on a background thread.
    pub fn start(self, dir: &Path) -> FakeDaemon {
        FakeDaemon::start(self, dir)
    }
}

struct Shared {
    requests: Mutex<Vec<WireRequest>>,
    client_accepts: Mutex<Vec<Capability>>,
    handlers: Vec<(String, Handler)>,
}

/// A running fake daemon.
pub struct FakeDaemon {
    root: PathBuf,
    socket: PathBuf,
    state: Arc<Shared>,
    shutdown: Mutex<Option<oneshot::Sender<()>>>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl FakeDaemon {
    fn start(script: Script, dir: &Path) -> Self {
        let socket = dir.join("run").join("rsia.sock");
        std::fs::create_dir_all(socket.parent().expect("socket parent")).expect("run dir");

        let state = Arc::new(Shared {
            requests: Mutex::new(Vec::new()),
            client_accepts: Mutex::new(Vec::new()),
            handlers: script.handlers,
        });

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        // Bind before returning, so `socket()` is immediately connectable.
        let listener = UnixListener::bind(&socket).expect("bind socket");

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let state_for_thread = Arc::clone(&state);
        let thread = std::thread::spawn(move || {
            runtime.block_on(accept_loop(listener, state_for_thread, shutdown_rx));
        });

        Self {
            root: dir.to_path_buf(),
            socket,
            state,
            shutdown: Mutex::new(Some(shutdown_tx)),
            thread: Mutex::new(Some(thread)),
        }
    }

    /// The data root passed to [`Script::start`].
    pub fn root(&self) -> PathBuf {
        self.root.clone()
    }

    /// The bound socket path: `root()/run/rsia.sock`.
    pub fn socket(&self) -> PathBuf {
        self.socket.clone()
    }

    /// Every request recorded so far, in wire order.
    pub fn requests(&self) -> Vec<WireRequest> {
        self.state.requests.lock().unwrap().clone()
    }

    /// Recorded requests whose method matches.
    pub fn requests_named(&self, method: &str) -> Vec<WireRequest> {
        self.requests()
            .into_iter()
            .filter(|request| request.method == method)
            .collect()
    }

    /// Poll for the first request matching `method`, returning its params.
    pub fn wait_for(&self, method: &str, timeout: Duration) -> Option<Value> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(request) = self.requests_named(method).into_iter().next() {
                return Some(request.params);
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// The client's `accepts` list recorded from `client.capabilities`.
    pub fn client_accepts(&self) -> Vec<Capability> {
        self.state.client_accepts.lock().unwrap().clone()
    }

    /// Stop accepting and join the background thread.
    pub fn stop(&self) {
        if let Some(sender) = self.shutdown.lock().unwrap().take() {
            let _ = sender.send(());
        }
        if let Some(handle) = self.thread.lock().unwrap().take() {
            let _ = handle.join();
        }
    }
}

async fn accept_loop(
    listener: UnixListener,
    state: Arc<Shared>,
    mut shutdown: oneshot::Receiver<()>,
) {
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else { continue };
                handle_connection(stream, &state).await;
            }
        }
    }
}

async fn handle_connection(stream: UnixStream, state: &Shared) {
    let (read, write) = tokio::io::split(stream);
    let mut reader = BufReader::new(read);
    let mut writer = write;

    // Handshake: `daemon.capabilities` then `client.capabilities`.
    let Some(daemon_request) = read_request(&mut reader).await else {
        return;
    };
    record(state, &daemon_request);
    let view = DaemonCapabilitiesView {
        protocol_version: "1.0".to_string(),
        methods: Vec::new(),
        notifications: Vec::new(),
        capabilities: vec![Capability::Approval],
    };
    send(
        &mut writer,
        Response::success(daemon_request.id, serde_json::to_value(view).expect("view")),
    )
    .await;

    let Some(client_request) = read_request(&mut reader).await else {
        return;
    };
    record(state, &client_request);
    let accepts = client_request
        .params
        .get("accepts")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| serde_json::from_value::<Capability>(item.clone()).ok())
                .collect()
        })
        .unwrap_or_default();
    *state.client_accepts.lock().unwrap() = accepts;
    send(
        &mut writer,
        Response::success(
            client_request.id,
            serde_json::json!({"accepted": true, "idempotent_replay": false}),
        ),
    )
    .await;

    loop {
        let Some(request) = read_request(&mut reader).await else {
            break;
        };
        let wire = record(state, &request);

        let conn = Conn {
            inner: Mutex::new(ConnInner::default()),
        };
        let reply = match state
            .handlers
            .iter()
            .find(|(method, _)| method == &request.method)
        {
            Some((_, handler)) => handler(&wire, &conn),
            None => Reply::Error {
                code: ErrorCode::MethodNotFound,
                message: ErrorCode::MethodNotFound.default_message().to_string(),
            },
        };

        match reply {
            Reply::Value(value) => {
                send(&mut writer, Response::success(request.id, value)).await;
            }
            Reply::Error { code, message } => {
                send(
                    &mut writer,
                    Response::error(Some(request.id), ErrorObject::from_code(code, message)),
                )
                .await;
            }
            Reply::ErrorData {
                code,
                message,
                data,
            } => {
                send(
                    &mut writer,
                    Response::error(
                        Some(request.id),
                        ErrorObject::from_code(code, message).with_details(data),
                    ),
                )
                .await;
            }
        }

        let inner = conn.inner.into_inner().unwrap();
        for notification in inner.notifications {
            send_notification(&mut writer, notification).await;
        }
        if inner.close_after {
            break;
        }
    }
}

fn record(state: &Shared, request: &Request) -> WireRequest {
    let wire = WireRequest {
        method: request.method.clone(),
        params: request.params.clone(),
    };
    state.requests.lock().unwrap().push(wire.clone());
    wire
}

/// One canned `workspace.write_authorization` view as the daemon serializes it.
pub fn write_authorization_view(
    outcome: WriteAuthorizationOutcome,
    lifetime: Option<WriteAuthorizationLifetime>,
    expires_at: Option<i64>,
    reason: Option<&str>,
) -> Value {
    serde_json::to_value(WorkspaceWriteAuthorizationView {
        workspace_write: outcome.as_str().to_string(),
        scope: "workspace-write".to_string(),
        lifetime,
        expires_at,
        authorization_id: None,
        reason: reason.map(str::to_string),
    })
    .expect("the write authorization view serializes")
}

/// Answer `workspace.write_authorization` with one canned view per action.
///
/// The request itself is still recorded by the listener, so a test can assert
/// the exact params the CLI sent.
pub fn on_write_authorization(script: &mut Script, grant: Value, status: Value, revoke: Value) {
    script.on("workspace.write_authorization", move |request, _| {
        let action = request
            .params
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let value = match action {
            "grant" => &grant,
            "revoke" => &revoke,
            _ => &status,
        };
        Reply::Value(value.clone())
    });
}

/// Refuse every `workspace.write_authorization`, as a remote connection sees it.
pub fn forbid_write_authorization(script: &mut Script) {
    script.on("workspace.write_authorization", |_, _| Reply::Error {
        code: ErrorCode::Forbidden,
        message: "workspace write authorization is local-operator only".to_string(),
    });
}
