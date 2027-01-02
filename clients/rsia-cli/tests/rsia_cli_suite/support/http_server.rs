//! A minimal loopback HTTP/1.1 server for the CLI OAuth tests.
//!
//! Every request is read whole, recorded, and answered on its own connection.
//! The server is deliberately small: no keep-alive, no chunking, no TLS.

#![allow(dead_code)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;

/// One request as the server read it.
#[derive(Clone, Debug)]
pub struct RecordedRequest {
    pub method: String,
    pub path: String,
    pub body: String,
}

/// One response body.
pub struct Reply {
    status: u16,
    content_type: &'static str,
    body: String,
}

impl Reply {
    /// A `200` JSON response.
    pub fn json(body: impl Into<String>) -> Self {
        Self {
            status: 200,
            content_type: "application/json",
            body: body.into(),
        }
    }

    /// A `200` event stream response.
    pub fn sse(body: impl Into<String>) -> Self {
        Self {
            status: 200,
            content_type: "text/event-stream",
            body: body.into(),
        }
    }

    /// A status with an empty JSON body.
    pub fn status(status: u16) -> Self {
        Self::json_status(status, "{}")
    }

    /// A status with a JSON body.
    pub fn json_status(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            content_type: "application/json",
            body: body.into(),
        }
    }
}

/// The handler the server calls for each request.
pub type Handler = dyn Fn(&RecordedRequest) -> Reply + Send + Sync;

/// A running server; dropping it stops the accept loop.
pub struct HttpServer {
    base: String,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    listener: Arc<TcpListener>,
}

impl HttpServer {
    /// Bind `127.0.0.1:0` and answer requests with `handler`.
    pub fn start(handler: impl Fn(&RecordedRequest) -> Reply + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
        let address = listener.local_addr().expect("read listener address");
        let listener = Arc::new(listener);
        let requests = Arc::new(Mutex::new(Vec::new()));
        let handler: Arc<Handler> = Arc::new(handler);

        let accept_listener = Arc::clone(&listener);
        let accept_requests = Arc::clone(&requests);
        let accept_handler = Arc::clone(&handler);
        thread::spawn(move || {
            for stream in accept_listener.incoming() {
                let Ok(stream) = stream else { break };
                let requests = Arc::clone(&accept_requests);
                let handler = Arc::clone(&accept_handler);
                thread::spawn(move || serve(stream, &*handler, &requests));
            }
        });

        Self {
            base: format!("http://{address}"),
            requests,
            listener,
        }
    }

    /// The `http://host:port` base URL.
    pub fn base(&self) -> String {
        self.base.clone()
    }

    /// Every request answered so far, in arrival order.
    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.requests.lock().expect("requests lock").clone()
    }
}

impl Drop for HttpServer {
    fn drop(&mut self) {
        // Close the listener so the accept loop ends after this test.
        let _ = self.listener.set_nonblocking(true);
        // A local connect wakes `incoming()`; a subsequent accept fails.
        if let Some(address) = self.base.strip_prefix("http://") {
            let _ = TcpStream::connect(address);
        }
    }
}

fn serve(mut stream: TcpStream, handler: &Handler, requests: &Mutex<Vec<RecordedRequest>>) {
    let Some(request) = read_request(&stream) else {
        return;
    };
    requests
        .lock()
        .expect("requests lock")
        .push(request.clone());
    let reply = handler(&request);
    let response = format!(
        "HTTP/1.1 {} {}\r\ncontent-type: {}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
        reply.status,
        reason(reply.status),
        reply.content_type,
        reply.body.len(),
        reply.body
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Status",
    }
}

fn read_request(stream: &TcpStream) -> Option<RecordedRequest> {
    let mut reader = BufReader::new(stream.try_clone().ok()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).ok()? == 0 {
        return None;
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let target = parts.next()?;
    let path = target.split('?').next().unwrap_or(target).to_owned();

    let mut content_length = 0usize;
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header).ok()? == 0 {
            break;
        }
        if header == "\r\n" || header == "\n" {
            break;
        }
        if let Some((name, value)) = header.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            content_length = value.trim().parse().unwrap_or(0);
        }
    }
    let mut body = vec![0u8; content_length];
    reader.read_exact(&mut body).ok()?;
    Some(RecordedRequest {
        method,
        path,
        body: String::from_utf8_lossy(&body).into_owned(),
    })
}
