//! A local streamable-HTTP MCP server for the daemon's HTTP transport tests.
//!
//! It binds `127.0.0.1:0`, reads exactly one HTTP/1.1 request per connection,
//! answers with the handler's scripted reply, and closes. Every request is
//! recorded so a test can assert the wire shape after the fact.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// One request as the fixture received it.
#[derive(Clone, Debug)]
pub struct Request {
    /// The HTTP method.
    pub method: String,
    /// The request target.
    pub path: String,
    /// Lowercase header names and their trimmed values.
    pub headers: BTreeMap<String, String>,
    /// The parsed JSON body, or `null` when there was none.
    pub body: Value,
    /// The raw body bytes exactly as received.
    pub raw_body: Vec<u8>,
}

/// One scripted response.
#[derive(Clone, Debug)]
pub enum Reply {
    /// A JSON document.
    Json {
        status: u16,
        headers: Vec<(&'static str, String)>,
        body: Value,
    },
    /// An event stream whose events are wrapped as `data: <event>\n\n`.
    #[allow(dead_code)]
    Sse {
        status: u16,
        headers: Vec<(&'static str, String)>,
        events: Vec<String>,
        trailer: String,
    },
    /// A raw body with the given status.
    Status {
        status: u16,
        headers: Vec<(&'static str, String)>,
        body: Vec<u8>,
    },
    /// Sleeps in this connection's task, then answers.
    Delay { after: Duration, then: Box<Reply> },
}

impl Reply {
    /// A 200 `application/json` reply.
    pub fn json(body: Value) -> Self {
        Self::json_with(body, Vec::new())
    }

    /// A 200 `application/json` reply with extra headers.
    pub fn json_with(body: Value, headers: Vec<(&'static str, String)>) -> Self {
        Self::Json {
            status: 200,
            headers,
            body,
        }
    }

    /// A 200 `text/event-stream` reply.
    #[allow(dead_code)]
    pub fn sse(events: Vec<String>) -> Self {
        Self::sse_with(events, Vec::new())
    }

    /// A 200 `text/event-stream` reply with extra headers.
    #[allow(dead_code)]
    pub fn sse_with(events: Vec<String>, headers: Vec<(&'static str, String)>) -> Self {
        Self::Sse {
            status: 200,
            headers,
            events,
            trailer: String::new(),
        }
    }

    /// A bare status with no body.
    pub fn status(status: u16) -> Self {
        Self::status_with(status, Vec::new())
    }

    /// A bare status with extra headers.
    pub fn status_with(status: u16, headers: Vec<(&'static str, String)>) -> Self {
        Self::Status {
            status,
            headers,
            body: Vec::new(),
        }
    }

    /// Sleeps for `after` before answering with `then`.
    pub fn delay(after: Duration, then: Reply) -> Self {
        Self::Delay {
            after,
            then: Box::new(then),
        }
    }
}

/// A running fixture server.
pub struct FakeHttpServer {
    url: String,
    requests: Arc<Mutex<Vec<Request>>>,
}

impl FakeHttpServer {
    /// Binds a loopback port and serves `handler` for every connection.
    pub async fn start(handler: impl FnMut(&Request) -> Reply + Send + 'static) -> Self {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("a loopback listener");
        let port = listener.local_addr().expect("a bound address").port();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        let handler = Arc::new(Mutex::new(handler));
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let recorded = Arc::clone(&recorded);
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    serve(stream, recorded, handler).await;
                });
            }
        });
        Self {
            url: format!("http://127.0.0.1:{port}/mcp"),
            requests,
        }
    }

    /// The endpoint URL the daemon should be configured with.
    pub fn url(&self) -> String {
        self.url.clone()
    }

    /// Every request received so far, in arrival order.
    pub fn requests(&self) -> Vec<Request> {
        self.requests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

/// The JSON-RPC method of a request body, when it carries one.
pub fn body_method(body: &Value) -> Option<&str> {
    body.get("method").and_then(Value::as_str)
}

/// The numeric JSON-RPC id of a request body, when it carries one.
#[allow(dead_code)]
pub fn body_id(body: &Value) -> Option<u64> {
    body.get("id").and_then(Value::as_u64)
}

async fn serve<H>(mut stream: TcpStream, recorded: Arc<Mutex<Vec<Request>>>, handler: Arc<Mutex<H>>)
where
    H: FnMut(&Request) -> Reply + Send + 'static,
{
    let Some((head, body)) = read_request(&mut stream).await else {
        return;
    };
    let Some(request) = parse_request(&head, &body) else {
        return;
    };
    recorded
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(request.clone());
    let reply = {
        let mut handler = handler
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        handler(&request)
    };
    write_reply(&mut stream, reply).await;
    let _ = stream.shutdown().await;
}

/// Reads one request head and its declared body.
async fn read_request(stream: &mut TcpStream) -> Option<(String, Vec<u8>)> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 8192];
    let head_end = loop {
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..read]);
        if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            break position + 4;
        }
    };
    let head = String::from_utf8_lossy(&buffer[..head_end]).into_owned();
    let length = head
        .split("\r\n")
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = buffer[head_end..].to_vec();
    while body.len() < length {
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..read]);
    }
    body.truncate(length);
    Some((head, body))
}

/// Parses the request line, headers, and JSON body.
fn parse_request(head: &str, body: &[u8]) -> Option<Request> {
    let mut lines = head.split("\r\n");
    let mut request_line = lines.next()?.split_whitespace();
    let method = request_line.next()?.to_owned();
    let path = request_line.next().unwrap_or_default().to_owned();
    let mut headers = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
        }
    }
    let raw_body = body.to_vec();
    let body = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(body).unwrap_or(Value::Null)
    };
    Some(Request {
        method,
        path,
        headers,
        body,
        raw_body,
    })
}

impl Request {
    /// The form-decoded body, or an empty map when the body is not a valid
    /// `application/x-www-form-urlencoded` payload.
    pub fn form(&self) -> BTreeMap<String, String> {
        url::form_urlencoded::parse(&self.raw_body)
            .map(|(key, value)| (key.into_owned(), value.into_owned()))
            .collect()
    }
}

async fn write_reply(stream: &mut TcpStream, reply: Reply) {
    match reply {
        Reply::Delay { after, then } => {
            tokio::time::sleep(after).await;
            Box::pin(write_reply(stream, *then)).await;
        }
        Reply::Json {
            status,
            headers,
            body,
        } => {
            let mut headers = headers;
            headers.push(("Content-Type", "application/json".to_owned()));
            let body = serde_json::to_vec(&body).unwrap_or_default();
            write_response(stream, status, &headers, &body).await;
        }
        Reply::Sse {
            status,
            mut headers,
            events,
            trailer,
        } => {
            headers.push(("Content-Type", "text/event-stream".to_owned()));
            let mut body = String::new();
            for event in events {
                body.push_str(&format!("data: {event}\n\n"));
            }
            body.push_str(&trailer);
            write_response(stream, status, &headers, body.as_bytes()).await;
        }
        Reply::Status {
            status,
            headers,
            body,
        } => write_response(stream, status, &headers, &body).await,
    }
}

async fn write_response(
    stream: &mut TcpStream,
    status: u16,
    headers: &[(&str, String)],
    body: &[u8],
) {
    let mut head = format!("HTTP/1.1 {status} {}\r\n", reason(status));
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str(&format!(
        "content-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    ));
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(body).await;
    let _ = stream.flush().await;
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        202 => "Accepted",
        204 => "No Content",
        302 => "Found",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        406 => "Not Acceptable",
        415 => "Unsupported Media Type",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Status",
    }
}
