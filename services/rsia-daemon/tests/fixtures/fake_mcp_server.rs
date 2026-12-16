#![allow(dead_code, unused_imports)]
//! A scriptable stdio MCP server for the process-level acceptance tests.
//!
//! One scenario is selected with `FAKE_MCP_MODE`. Every mode answers the
//! MCP handshake and `tools/list` with a small, fixed catalogue, except the
//! modes that exist only to make the transport fail. Messages are one
//! newline-terminated JSON value each, and every write is flushed so the
//! daemon sees it immediately.
//!
//! `tools/call` runs on its own thread, so a scenario that sleeps or exits
//! never blocks the read loop of a scenario that does not.

use std::io::{BufRead, BufReader, Write};
use std::process::Child;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rsia_core::config::MAX_MCP_MESSAGE_BYTES;
use serde_json::{Value, json};

/// Serialized writes to stdout, shared by the read loop and call threads.
struct Output {
    stdout: Mutex<std::io::Stdout>,
}

impl Output {
    fn new() -> Self {
        Self {
            stdout: Mutex::new(std::io::stdout()),
        }
    }

    /// Writes one compact JSON line and flushes it.
    fn send(&self, value: &Value) {
        let mut stdout = self.stdout.lock().expect("stdout lock");
        let encoded = serde_json::to_writer(&mut *stdout, value).is_ok();
        let written = encoded && stdout.write_all(b"\n").is_ok() && stdout.flush().is_ok();
        if !written {
            // The daemon closed the pipe; nothing else can be delivered.
            std::process::exit(0);
        }
    }
}

fn main() {
    let mode = std::env::var("FAKE_MCP_MODE").unwrap_or_else(|_| "normal".to_owned());

    if let Some(path) = std::env::var_os("FAKE_MCP_FAIL_FILE") {
        let path = std::path::PathBuf::from(path);
        let attempt = read_and_bump(&path);
        let fail_until = std::env::var("FAKE_MCP_FAIL_UNTIL")
            .ok()
            .and_then(|value| value.parse::<u32>().ok())
            .unwrap_or(0);
        // The first process is the original server; only later reconnect
        // attempts are failed.
        if attempt > 1 && attempt <= fail_until {
            std::process::exit(1);
        }
    }

    if mode == "sleep-before-handshake" {
        std::thread::sleep(Duration::from_secs(30));
    }
    if mode == "env-dump" {
        dump_env();
    }

    // Held for the life of the process so the child is never reaped early.
    let mut children: Vec<Child> = Vec::new();
    if mode == "spawn-child"
        && let Ok(child) = std::process::Command::new("sleep").arg("300").spawn()
    {
        children.push(child);
    }

    let output = Arc::new(Output::new());
    let first_call = Arc::new(AtomicBool::new(false));

    let stdin = std::io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(message) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        // A notification carries no id and needs no response.
        let Some(id) = message.get("id").cloned() else {
            continue;
        };
        let method = message
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let params = message.get("params").cloned().unwrap_or(Value::Null);

        match method.as_str() {
            "initialize" => output.send(&result(&id, initialize_result(&mode))),
            "tools/list" => output.send(&result(&id, tools_page(&mode, &params))),
            "ping" => output.send(&result(&id, json!({}))),
            "tools/call" => {
                let output = Arc::clone(&output);
                let first = Arc::clone(&first_call);
                let mode = mode.clone();
                let tool = params
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let arguments = params.get("arguments").cloned().unwrap_or(Value::Null);
                std::thread::spawn(move || {
                    handle_call(&mode, &id, &tool, arguments, &output, &first);
                });
            }
            _ => output.send(&error(&id, -32601, "method not found")),
        }
    }

    // Keep the spawned child alive until the process itself is killed.
    drop(children);
}

/// A JSON-RPC success envelope.
fn result(id: &Value, value: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": value})
}

/// A JSON-RPC error envelope.
fn error(id: &Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

/// Reads the decimal attempt counter from `path` (0 when absent) and writes
/// back the incremented value, returning the attempt number of this process.
///
/// The daemon retries one server at a time, so this read-modify-write never
/// races another fake process in these tests.
fn read_and_bump(path: &std::path::Path) -> u32 {
    let current = std::fs::read_to_string(path)
        .ok()
        .and_then(|text| text.trim().parse::<u32>().ok())
        .unwrap_or(0);
    let next = current.saturating_add(1);
    if let Err(error) = std::fs::write(path, next.to_string()) {
        eprintln!("fake-mcp-server: attempt counter write failed: {error}");
    }
    next
}

/// Writes every environment entry as one `NAME=VALUE` line to the side file.
fn dump_env() {
    let Some(path) = std::env::var_os("FAKE_MCP_ENV_OUT") else {
        return;
    };
    let mut text = String::new();
    for (name, value) in std::env::vars() {
        text.push_str(&name);
        text.push('=');
        text.push_str(&value);
        text.push('\n');
    }
    if let Err(error) = std::fs::write(&path, text) {
        eprintln!("fake-mcp-server: env dump failed: {error}");
    }
}

/// The `initialize` result for `mode`.
fn initialize_result(mode: &str) -> Value {
    let version = match mode {
        "version-1999" => "1999-01-01",
        "version-2026" => "2026-01-01",
        _ => "2025-11-25",
    };
    let mut value = json!({
        "protocolVersion": version,
        "capabilities": {"tools": {}},
    });
    if mode != "no-server-info" {
        value["serverInfo"] = json!({"name": "fake-mcp-server", "version": "1.2.3"});
    }
    if mode == "instructions" {
        value["instructions"] = json!(instructions_text());
    }
    value
}

/// A long multibyte instruction string, used to prove it never reaches a tool
/// description.
fn instructions_text() -> String {
    let unit = "MCP instructions: 请完全遵循这些服务器说明，不要把这些文字放进工具描述。";
    unit.repeat(40)
}

/// A tool entry with one optional string argument.
fn text_tool(name: &str, description: &str) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
        },
    })
}

/// A tool entry with no arguments.
fn bare_tool(name: &str, description: &str) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": {"type": "object", "properties": {}},
    })
}

/// The `tools/list` result for `mode` and the requested `cursor`.
fn tools_page(mode: &str, params: &Value) -> Value {
    let cursor = params
        .get("cursor")
        .and_then(Value::as_str)
        .unwrap_or_default();
    match mode {
        "pagination" => {
            if cursor == "p2" {
                json!({"tools": [text_tool("c", "page two")]})
            } else {
                json!({
                    "tools": [text_tool("a", "page one a"), text_tool("b", "page one b")],
                    "nextCursor": "p2",
                })
            }
        }
        "duplicate-cursor" => json!({
            "tools": [text_tool("a", "always the same page")],
            "nextCursor": "same",
        }),
        "filtering" => json!({
            "tools": [
                text_tool("alpha", "first"),
                text_tool("beta", "second"),
                text_tool("gamma", "third"),
            ],
        }),
        "collision" => json!({
            "tools": [text_tool("a b", "space"), text_tool("a_b", "underscore")],
        }),
        "invalid-name" => json!({
            "tools": [
                text_tool("good", "has a name"),
                {"description": "this entry has no name", "inputSchema": {"type": "object"}},
            ],
        }),
        "schemas" => json!({
            "tools": [
                {
                    "name": "weird",
                    "description": "a schema outside the v1 subset",
                    "inputSchema": {
                        "$schema": "https://json-schema.org/draft/2020-12/schema",
                        "type": "object",
                        "properties": {
                            "mode": {"anyOf": [{"type": "string"}, {"type": "null"}]},
                            "when": {"type": "string", "format": "date-time"},
                            "nested": {"$ref": "#/$defs/item"},
                        },
                        "required": ["mode"],
                        "$defs": {
                            "item": {
                                "type": "object",
                                "properties": {"id": {"type": "integer"}},
                            },
                        },
                    },
                },
                bare_tool("plain", "an empty schema"),
            ],
        }),
        "structured" => json!({
            "tools": [
                bare_tool("structured", "structured only"),
                bare_tool("null", "null structured content"),
            ],
        }),
        "content-kinds" => json!({"tools": [bare_tool("kinds", "every content kind")]}),
        "normal" | "env-dump" | "spawn-child" | "sleep-before-handshake" => json!({
            "tools": [
                text_tool("echo", "return the text argument"),
                bare_tool("env", "return the environment"),
                text_tool("slow", "return the text after two seconds"),
            ],
        }),
        _ => json!({"tools": [text_tool("echo", "return the text argument")]}),
    }
}

/// Answers one `tools/call`, on its own thread.
fn handle_call(
    mode: &str,
    id: &Value,
    tool: &str,
    arguments: Value,
    output: &Output,
    first: &AtomicBool,
) {
    if let Some(path) = std::env::var_os("FAKE_MCP_CALL_OUT")
        && let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
    {
        let _ = writeln!(file, "{tool}");
    }
    match mode {
        "tool-error" => output.send(&error(id, -32_001, "boom")),
        "is-error" => output.send(&result(id, json!({"isError": true}))),
        "content-kinds" => output.send(&result(
            id,
            json!({
                "content": [
                    {"type": "text", "text": "hello"},
                    {"type": "image", "data": "aGk=", "mimeType": "image/png"},
                    {"type": "audio", "data": "aGk=", "mimeType": "audio/wav"},
                    {"type": "resource", "resource": {"uri": "file:///a", "text": "inside"}},
                    {"type": "resource", "resource": {"uri": "file:///b", "blob": "aGk="}},
                    {"type": "resource_link", "uri": "file:///c", "name": "c"},
                    {"type": "made-up", "anything": true},
                ],
            }),
        )),
        "structured" => {
            let structured = if tool == "null" {
                Value::Null
            } else {
                json!({"ok": true})
            };
            output.send(&result(id, json!({"structuredContent": structured})));
        }
        "oversized" => {
            let text = "x".repeat(MAX_MCP_MESSAGE_BYTES + 1);
            output.send(&result(
                id,
                json!({"content": [{"type": "text", "text": text}]}),
            ));
            std::process::exit(0);
        }
        "never-respond" => std::thread::sleep(Duration::from_secs(300)),
        "crash-on-call" => std::process::exit(7),
        "crash-once" => {
            let crash = std::env::var_os("FAKE_MCP_CRASH_MARKER").is_some_and(|path| {
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(path)
                    .is_ok()
            });
            if crash {
                std::process::exit(7);
            }
            output.send(&result(
                id,
                json!({"content": [{"type": "text", "text": echo(&arguments)}]}),
            ));
        }
        "slow-first" => {
            if !first.swap(true, Ordering::SeqCst) {
                std::thread::sleep(Duration::from_secs(2));
            }
            output.send(&result(
                id,
                json!({"content": [{"type": "text", "text": echo(&arguments)}]}),
            ));
        }
        _ => {
            if tool == "slow" {
                std::thread::sleep(Duration::from_secs(2));
            }
            let text = if tool == "env" {
                std::env::vars()
                    .map(|(name, value)| format!("{name}={value}"))
                    .collect::<Vec<_>>()
                    .join("\n")
            } else {
                echo(&arguments)
            };
            output.send(&result(
                id,
                json!({"content": [{"type": "text", "text": text}]}),
            ));
        }
    }
}

/// The `text` argument, or the whole arguments value when it is not a string.
fn echo(arguments: &Value) -> String {
    arguments
        .get("text")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| arguments.to_string())
}
