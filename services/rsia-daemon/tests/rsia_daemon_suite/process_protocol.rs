#![allow(dead_code, unused_imports)]
//! Process acceptance for protocol routing, the version gate, oversized
//! frames, and the connection ceiling.
//!
//! Each test drives the real binary over its Unix socket, so the assertions
//! are the ones a client can make: the numeric error code, the frames that
//! follow it, and whether another connection is still served.

#![cfg(unix)]

use crate::support;

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::thread;
use std::time::{Duration, Instant};

use rsia_daemon::DEFAULT_MAX_CONNECTIONS;
use rsia_protocol::{MAX_FRAME_BYTES, Outgoing, Request, RequestId, Response, encode_frame};
use serde_json::json;
use support::{DEADLINE, call, call_line, connect_with_deadline, paths, spawn_ready, temp_root};

#[test]
fn ac4_out_of_catalog_is_minus_32601_and_unwired_is_1035() {
    let temp = temp_root();
    let socket = paths(&temp).socket;
    let _daemon = spawn_ready(temp.path(), &socket);

    let unknown = call(&socket, "agent.rename", json!({}));
    assert_eq!(
        error_code(&unknown),
        -32601,
        "a method outside the catalog is MethodNotFound"
    );

    let unwired = call(&socket, "preset.list", json!({}));
    assert_eq!(
        error_code(&unwired),
        1035,
        "a catalog method with no handler is NotImplemented"
    );
}

#[test]
fn ac9_missing_version_is_minus_32002_and_major_mismatch_is_minus_32001() {
    let temp = temp_root();
    let socket = paths(&temp).socket;
    let _daemon = spawn_ready(temp.path(), &socket);

    // `preset.list` is in the catalog but unwired, so a dispatched request would
    // answer 1035. The version errors below prove the gate runs before dispatch.
    let missing = call_line(
        &socket,
        r#"{"jsonrpc":"2.0","id":"no-version","method":"preset.list","params":{}}"#,
    );
    assert_eq!(
        error_code(&missing),
        -32002,
        "a request without protocol_version is refused before dispatch"
    );
    assert_eq!(missing.id, Some(RequestId::String("no-version".to_owned())));

    let mismatch = call_line(
        &socket,
        r#"{"jsonrpc":"2.0","id":"major-2","method":"preset.list","params":{"protocol_version":"2.0"}}"#,
    );
    assert_eq!(
        error_code(&mismatch),
        -32001,
        "a request for another major version is refused before dispatch"
    );
    assert_eq!(mismatch.id, Some(RequestId::String("major-2".to_owned())));
    let data = mismatch
        .error
        .as_ref()
        .and_then(|error| error.data.clone())
        .expect("a version mismatch carries data");
    assert_eq!(data["details"]["supported"]["major"], json!(1));
}

#[test]
fn ac10_oversized_frame_does_not_disturb_another_connection() {
    let temp = temp_root();
    let socket = paths(&temp).socket;
    let _daemon = spawn_ready(temp.path(), &socket);

    let mut stream = connect_with_deadline(&socket);
    let mut frame = vec![b'x'; MAX_FRAME_BYTES + 1];
    frame.push(b'\n');
    // The daemon stops reading once the limit is crossed, so this write may
    // fail on a closed pipe before the whole frame leaves. The refusal is
    // still readable, and the read after it must be end of stream.
    let _ = stream.write_all(&frame);
    let _ = stream.flush();

    let mut reader = BufReader::new(&stream);
    let line = read_line(&mut reader);
    let response = Response::parse(&line).expect("a valid refusal frame");
    assert_eq!(
        error_code(&response),
        -32600,
        "an oversized frame is InvalidRequest"
    );
    expect_eof(&mut reader);
    drop(reader);

    let health = call(&socket, "daemon.health", json!({}));
    assert!(
        health.error.is_none(),
        "the daemon still answers after the oversized frame: {health:?}"
    );
    assert_eq!(
        health.result.expect("health result")["protocol_version"],
        "1.0"
    );
}

#[test]
fn ac11_connection_limit_refuses_the_65th_then_recovers() {
    let temp = temp_root();
    let socket = paths(&temp).socket;
    let _daemon = spawn_ready(temp.path(), &socket);

    // Every connection answers one request before the next is opened, so the
    // ceiling is measured on live, serving connections rather than on a race.
    let mut live: Vec<UnixStream> = (0..DEFAULT_MAX_CONNECTIONS)
        .map(|index| {
            let stream = connect_with_deadline(&socket);
            let response = health(&stream, &format!("limit-{index}"));
            assert!(
                response.error.is_none(),
                "connection {index} was not served: {response:?}"
            );
            assert_eq!(
                response.result.expect("health result")["protocol_version"],
                "1.0"
            );
            stream
        })
        .collect();

    let refused = connect_with_deadline(&socket);
    let mut reader = BufReader::new(&refused);
    let line = read_line(&mut reader);
    let response = Response::parse(&line).expect("a valid refusal frame");
    assert_eq!(
        error_code(&response),
        1004,
        "the connection over the ceiling is refused with Conflict_"
    );
    expect_eof(&mut reader);
    drop(reader);
    drop(refused);

    // Closing a live connection releases its slot asynchronously, so the retry
    // is bounded by the shared deadline instead of assuming the release lands
    // before the next connect.
    drop(live.pop().expect("one live connection"));
    let deadline = Instant::now() + DEADLINE;
    loop {
        let stream = connect_with_deadline(&socket);
        let response = health(&stream, "recovered");
        if response.error.is_none() {
            assert_eq!(
                response.result.expect("health result")["protocol_version"],
                "1.0"
            );
            break;
        }
        assert_eq!(
            error_code(&response),
            1004,
            "only the connection ceiling may refuse the retry: {response:?}"
        );
        assert!(
            Instant::now() < deadline,
            "a freed slot was never reused within {DEADLINE:?}"
        );
        thread::sleep(Duration::from_millis(10));
    }
    drop(live);
}

/// Send one `daemon.health` request over an open connection and read its reply.
fn health(stream: &UnixStream, id: &str) -> Response {
    let request = Request::new(
        RequestId::String(id.to_owned()),
        "daemon.health",
        json!({"protocol_version": "1.0"}),
    );
    let bytes = encode_frame(&Outgoing::Request(request)).expect("encode the health request");
    let mut writer: &UnixStream = stream;
    writer.write_all(&bytes).expect("write the health request");
    writer.flush().expect("flush the health request");
    let line = read_line(&mut BufReader::new(stream));
    Response::parse(&line).expect("a valid response frame")
}

/// Read one response line, failing on end of stream or an elapsed deadline.
fn read_line(reader: &mut BufReader<&UnixStream>) -> String {
    let mut line = String::new();
    match reader.read_line(&mut line) {
        Ok(0) => panic!("the daemon closed the connection without a response"),
        Ok(_) => line,
        Err(error) => panic!("no response within {DEADLINE:?}: {error}"),
    }
}

/// Assert that the next read observes end of stream and nothing before it.
fn expect_eof(reader: &mut BufReader<&UnixStream>) {
    let mut line = String::new();
    match reader.read_line(&mut line) {
        Ok(0) => {}
        Ok(_) => panic!("expected end of stream, got {line:?}"),
        Err(error) => panic!("no end of stream within {DEADLINE:?}: {error}"),
    }
}

/// The numeric code of an error response, failing when the reply succeeded.
fn error_code(response: &Response) -> i32 {
    response
        .error
        .as_ref()
        .unwrap_or_else(|| panic!("expected an error response, got {response:?}"))
        .code
}
