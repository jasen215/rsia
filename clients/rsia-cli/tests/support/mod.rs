//! Minimal fake-daemon framing helpers shared by CLI integration tests.
//!
//! Copied (and trimmed) from `crates/rsia-client/tests/support/mod.rs`, which
//! is the reference implementation. This crate keeps only what the fake daemon
//! needs: line framing plus a Unix-socket reader/writer pair.

#![allow(dead_code)]
#![cfg(unix)]

pub mod fake_daemon;
pub mod http_server;
pub mod service;

use std::path::Path;

use rsia_protocol::workspace_list::{WorkspaceEntry, WorkspaceListFile, WorkspaceRootRecord};
use rsia_protocol::{
    AgentId, Incoming, Notification, Outgoing, Request, Response, RootMode, Timestamp, WorkspaceId,
};
use rsia_protocol::{decode_frame, encode_frame};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, ReadHalf, WriteHalf};
use tokio::net::UnixStream;

pub type Reader = BufReader<ReadHalf<UnixStream>>;
pub type Writer = WriteHalf<UnixStream>;

/// Read the next request, skipping any notifications in between. `None` at EOF.
pub async fn read_request(reader: &mut Reader) -> Option<Request> {
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).await.unwrap() == 0 {
            return None;
        }
        match decode_frame(line.as_bytes()) {
            Ok(Incoming::Request(request)) => return Some(request),
            Ok(Incoming::Notification(_)) => continue,
            Err(error) => panic!("server saw an undecodable frame: {error}"),
        }
    }
}

/// Write one response frame and flush.
pub async fn send(writer: &mut Writer, response: Response) {
    write_frame(writer, Outgoing::Response(response)).await;
}

/// Write one notification frame and flush.
pub async fn send_notification(writer: &mut Writer, notification: Notification) {
    write_frame(writer, Outgoing::Notification(notification)).await;
}

async fn write_frame(writer: &mut Writer, frame: Outgoing) {
    let bytes = encode_frame(&frame).unwrap();
    writer.write_all(&bytes).await.unwrap();
    writer.flush().await.unwrap();
}

/// Write one `config.toml` `[agents.<id>]` table and one
/// `workspaces/workspace_list.json` matching the CLI `Catalog` and `Profile`
/// shape, and return both ids.
pub fn write_catalog(root: &Path) -> (AgentId, WorkspaceId) {
    let agent_id = AgentId::parse("agent-a").expect("agent id");

    let project = root.join("project");
    std::fs::create_dir_all(&project).expect("project root");
    let primary_root = std::fs::canonicalize(&project)
        .expect("canonical project root")
        .display()
        .to_string();
    let workspace_id = WorkspaceId::parse("workspace-a").expect("test workspace id");

    let workspaces_dir = root.join("workspaces");
    std::fs::create_dir_all(&workspaces_dir).expect("workspaces dir");
    let list = WorkspaceListFile {
        version: 1,
        revision: 1,
        workspaces: vec![WorkspaceEntry {
            trust: rsia_protocol::WorkspaceTrust::Untrusted,
            workspace_id: workspace_id.clone(),
            name: "Project".into(),
            primary_root: primary_root.clone(),
            roots: vec![WorkspaceRootRecord {
                path: primary_root,
                mode: RootMode::Rw,
                primary: true,
            }],
            default_agent_id: None,
            generation: 1,
            created_at: Timestamp::from_millis(0),
        }],
        aliases: None,
    };
    std::fs::write(
        workspaces_dir.join("workspace_list.json"),
        serde_json::to_string_pretty(&list).expect("workspace list json"),
    )
    .expect("workspace list");

    let config = format!(
        "[agents.{agent_id}]\nname = \"Agent\"\nworkspace_mode = \"follow\"\n\
         default_workspace_id = \"{workspace_id}\"\n"
    );
    std::fs::write(root.join("config.toml"), config).expect("config.toml");

    (agent_id, workspace_id)
}
