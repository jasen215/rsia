//! End-to-end key and paste writes against a real PTY child (spec 52.5 §7
//! AC-1, AC-4, AC-7, AC-8, AC-9).

#![allow(dead_code, unused_imports)]

use crate::support;

use std::sync::Arc;
use std::time::Duration;

use rsia_core::tools::shell::session::{
    SessionManager, SessionStatus, ShellSessionPreExecution, ShellSessionProvider, WaitOutcome,
};
use rsia_extension::{CallCtx, CancelToken, Limits, ToolCall, ToolId};
use rsia_protocol::ToolCallId;
use serde_json::json;
use support::session::{hex_bytes, manager, policy, spawn, write_call};

struct Harness {
    manager: Arc<SessionManager>,
    limits: Limits,
    cancel: CancelToken,
}

impl Harness {
    fn new() -> Self {
        Self {
            manager: manager(),
            limits: Limits::new(120_000, 512 * 1024),
            cancel: CancelToken::new(),
        }
    }

    fn ctx(&self) -> CallCtx<'_> {
        CallCtx::new(None, None, &self.limits, &self.cancel)
    }

    async fn open(&self, command: &str) -> String {
        let ctx = self.ctx();
        let session = self
            .manager
            .open(spawn(command, true), &ctx)
            .await
            .expect("pty session opens");
        session.id
    }

    async fn read_until(&self, id: &str, needle: &str) -> String {
        let mut seen = String::new();
        for _ in 0..150 {
            let (_, slice) = self.manager.read(id, None, 512 * 1024).expect("read");
            seen.push_str(&slice.output);
            if seen.contains(needle) {
                return seen;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("output never contained {needle:?}; saw {seen:?}");
    }

    /// Runs one `write` through the precondition and then the provider, as the
    /// gate does, and returns the model-visible text.
    async fn write(&self, args: serde_json::Value) -> String {
        let call = ToolCall::new(
            ToolCallId::new(),
            ToolId::new("shell.session").unwrap(),
            args,
        );
        ShellSessionPreExecution::with_sessions(Arc::clone(&self.manager))
            .check_call(&call)
            .expect("precondition passes");
        let ctx = self.ctx();
        let result = ShellSessionProvider::new(Arc::clone(&self.manager))
            .with_policy(Arc::new(policy()))
            .run(call, &ctx)
            .await
            .expect("write runs");
        assert!(!result.is_error, "{}", result.output);
        result.output
    }

    async fn wait(&self, id: &str) -> WaitOutcome {
        self.manager
            .wait(id, 10_000, 0, 512 * 1024, CancelToken::new())
            .await
            .expect("wait")
    }

    async fn close(&self, id: &str) {
        let _ = self.manager.close(id).await;
    }
}

/// A PTY command that prints `ready` then dumps exactly `count` input bytes
/// in raw mode, so the test sees the precise bytes the write sent.
fn echo_raw(count: usize) -> String {
    format!("stty raw -echo; printf ready; dd bs=1 count={count} 2>/dev/null | od -An -tx1")
}

#[tokio::test]
async fn ctrl_c_interrupts_a_foreground_program_and_is_counted_as_one_byte() {
    let h = Harness::new();
    let id = h
        .open("trap 'printf caught; exit 0' INT; printf ready; sleep 30")
        .await;
    h.read_until(&id, "ready").await;
    let text = h
        .write(json!({"action": "write", "session_id": id, "keys": ["ctrl-c"]}))
        .await;
    assert!(text.contains("Wrote 1 bytes."), "{text}");
    let outcome = h.wait(&id).await;
    assert!(
        outcome.slice.output.contains("caught"),
        "{}",
        outcome.slice.output
    );
    assert_eq!(
        outcome.handle.status,
        SessionStatus::Exited { exit_code: 0 }
    );
    h.close(&id).await;
}

#[tokio::test]
async fn arrows_send_the_normal_and_application_cursor_sequences() {
    let h = Harness::new();
    let id = h.open(&echo_raw(6)).await;
    h.read_until(&id, "ready").await;
    let text = h
        .write(json!({"action": "write", "session_id": id, "keys": ["up", "down"]}))
        .await;
    assert!(text.contains("Wrote 6 bytes."), "{text}");
    let output = h.read_until(&id, "1b").await;
    assert_eq!(
        hex_bytes(&output),
        [0x1b, 0x5b, 0x41, 0x1b, 0x5b, 0x42],
        "{output}"
    );
    h.close(&id).await;

    let id = h
        .open(&format!("printf '\\033[?1h'; {}", echo_raw(6)))
        .await;
    h.read_until(&id, "ready").await;
    h.write(json!({"action": "write", "session_id": id, "keys": ["up", "down"]}))
        .await;
    let output = h.read_until(&id, "1b").await;
    assert_eq!(
        hex_bytes(&output),
        [0x1b, 0x4f, 0x41, 0x1b, 0x4f, 0x42],
        "{output}"
    );
    h.close(&id).await;
}

#[tokio::test]
async fn every_other_key_sends_its_table_bytes() {
    let h = Harness::new();
    // escape(1) tab(1) backtab(3) backspace(1) delete(4) insert(4) pageup(4)
    // pagedown(4) = 22 bytes.
    let id = h.open(&echo_raw(22)).await;
    h.read_until(&id, "ready").await;
    let text = h
        .write(json!({
            "action": "write",
            "session_id": id,
            "keys": ["escape", "tab", "backtab", "backspace", "delete", "insert", "pageup", "pagedown"]
        }))
        .await;
    assert!(text.contains("Wrote 22 bytes."), "{text}");
    let output = h.read_until(&id, "1b").await;
    assert_eq!(
        hex_bytes(&output),
        [
            0x1b, 0x09, 0x1b, 0x5b, 0x5a, 0x7f, 0x1b, 0x5b, 0x33, 0x7e, 0x1b, 0x5b, 0x32, 0x7e,
            0x1b, 0x5b, 0x35, 0x7e, 0x1b, 0x5b, 0x36, 0x7e,
        ],
        "{output}"
    );
    h.close(&id).await;

    // home(3) end(3) right(3) left(3) ctrl-a(1) ctrl-z(1) = 14 bytes.
    let id = h.open(&echo_raw(14)).await;
    h.read_until(&id, "ready").await;
    let text = h
        .write(json!({
            "action": "write",
            "session_id": id,
            "keys": ["home", "end", "right", "left", "ctrl-a", "ctrl-z"]
        }))
        .await;
    assert!(text.contains("Wrote 14 bytes."), "{text}");
    let output = h.read_until(&id, "1b").await;
    assert_eq!(
        hex_bytes(&output),
        [
            0x1b, 0x5b, 0x48, 0x1b, 0x5b, 0x46, 0x1b, 0x5b, 0x43, 0x1b, 0x5b, 0x44, 0x01, 0x1a,
        ],
        "{output}"
    );
    h.close(&id).await;
}

#[tokio::test]
async fn text_keys_and_submit_are_written_in_that_order() {
    let h = Harness::new();
    let id = h.open("IFS= read -r line; printf 'got:%s' \"$line\"").await;
    h.read_until(&id, "").await;
    let text = h
        .write(json!({
            "action": "write",
            "session_id": id,
            "text": "ab",
            "keys": ["tab"],
            "submit": true
        }))
        .await;
    assert!(text.contains("Wrote 4 bytes."), "{text}");
    let outcome = h.wait(&id).await;
    assert!(
        outcome.slice.output.contains("got:ab"),
        "{}",
        outcome.slice.output
    );
    h.close(&id).await;
}

#[tokio::test]
async fn a_paste_is_wrapped_in_the_markers_and_submit_follows_them() {
    let h = Harness::new();
    // 6 + 3 + 6 markers and text, plus the CR submit byte = 16 bytes.
    let id = h
        .open(&format!("printf '\\033[?2004h'; {}", echo_raw(16)))
        .await;
    h.read_until(&id, "ready").await;
    let text = h
        .write(json!({
            "action": "write",
            "session_id": id,
            "text": "abc",
            "paste": true,
            "submit": true
        }))
        .await;
    assert!(text.contains("Wrote 16 bytes."), "{text}");
    let output = h.read_until(&id, "1b").await;
    assert_eq!(
        hex_bytes(&output),
        [
            0x1b, 0x5b, 0x32, 0x30, 0x30, 0x7e, 0x61, 0x62, 0x63, 0x1b, 0x5b, 0x32, 0x30, 0x31,
            0x7e, 0x0d,
        ],
        "{output}"
    );
    h.close(&id).await;
}

#[tokio::test]
async fn a_paste_without_the_mode_is_refused_and_writes_nothing() {
    let h = Harness::new();
    let id = h.open(&echo_raw(1)).await;
    h.read_until(&id, "ready").await;
    let call = write_call(
        ToolCallId::new(),
        json!({"action": "write", "session_id": id, "text": "abc", "paste": true}),
    );
    let error = ShellSessionPreExecution::with_sessions(Arc::clone(&h.manager))
        .check_call(&call)
        .expect_err("paste refused");
    assert_eq!(error.details()["field"], "paste");
    assert_eq!(
        error.details()["message"],
        "bracketed paste is not enabled in this session; send the text without paste"
    );
    // The refused paste wrote nothing: the next write is still the first byte
    // the child's raw reader sees.
    let _ = h.manager.read(&id, None, 512 * 1024).expect("read");
    h.write(json!({"action": "write", "session_id": id, "keys": ["tab"]}))
        .await;
    let outcome = h.wait(&id).await;
    assert_eq!(
        hex_bytes(&outcome.slice.output),
        [0x09],
        "{}",
        outcome.slice.output
    );
    h.close(&id).await;
}

#[tokio::test]
async fn a_pasted_line_reaches_a_program_after_the_mode_is_enabled() {
    let h = Harness::new();
    let id = h
        .open("printf '\\033[?2004h'; printf ready; IFS= read -r line; printf 'got:%s' \"$line\"")
        .await;
    h.read_until(&id, "ready").await;
    let text = h
        .write(json!({
            "action": "write",
            "session_id": id,
            "text": "hi",
            "paste": true,
            "submit": true
        }))
        .await;
    assert!(text.contains("Wrote 15 bytes."), "{text}");
    // The shell's line editor keeps the markers out of the line.
    let outcome = h.wait(&id).await;
    assert!(
        outcome.slice.output.contains("got:hi"),
        "{}",
        outcome.slice.output
    );
    h.close(&id).await;
}

#[tokio::test]
async fn an_escape_c_reset_returns_the_arrows_to_normal_mode() {
    let h = Harness::new();
    // The child switches to application cursor mode, then later resets it with
    // `ESC c` and only then prints `ready`, so the write below cannot race the
    // reset.
    let id = h
        .open(
            "printf '\\033[?1h'; (sleep 0.2; printf '\\033c'; printf ready) & stty raw -echo; dd bs=1 count=3 2>/dev/null | od -An -tx1",
        )
        .await;
    h.read_until(&id, "ready").await;
    h.write(json!({"action": "write", "session_id": id, "keys": ["up"]}))
        .await;
    let output = h.read_until(&id, "1b").await;
    assert_eq!(hex_bytes(&output), [0x1b, 0x5b, 0x41], "{output}");
    h.close(&id).await;
}

#[tokio::test]
async fn writing_to_an_exited_session_is_rejected() {
    let h = Harness::new();
    let id = h.open("printf done; exit 0").await;
    let outcome = h.wait(&id).await;
    assert_eq!(
        outcome.handle.status,
        SessionStatus::Exited { exit_code: 0 }
    );
    let call = write_call(
        ToolCallId::new(),
        json!({"action": "write", "session_id": id, "keys": ["up"]}),
    );
    let error = ShellSessionPreExecution::with_sessions(Arc::clone(&h.manager))
        .check_call(&call)
        .expect_err("exited session");
    assert_eq!(error.details()["field"], "session_id");
    assert_eq!(error.details()["message"], "session has exited");
    h.close(&id).await;
}
