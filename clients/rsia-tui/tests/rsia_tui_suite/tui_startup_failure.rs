#![allow(dead_code, unused_imports)]
//! A startup failure must reach the caller as an error, so the terminal can be
//! restored before the CLI prints the reason (spec 60, spec 185 regression).

use std::path::PathBuf;

use rsia_protocol::{AgentId, ClientId, WorkspaceId};
use rsia_tui::{
    DrawMode, Frontend, RunOptions, SessionFactory, Startup, TuiError, TuiState, UiMode, run_with,
};

struct NullFrontend;

impl Frontend for NullFrontend {
    fn draw(&mut self, _state: &TuiState, _mode: DrawMode) -> Result<(), TuiError> {
        Ok(())
    }
}

#[tokio::test]
async fn a_failed_startup_returns_the_reason() {
    let startup = Startup {
        factory: SessionFactory::unix(PathBuf::from("/nonexistent/rsia-test.sock")),
        agent_id: AgentId::parse("agent-a").unwrap(),
        workspace_id: Some(WorkspaceId::parse("workspace-a").unwrap()),
        cwd: PathBuf::from("/tmp"),
        client_id: ClientId::new(),
        session: None,
    };
    // Keep the sender alive: a closed input channel exits the loop with Ok(0)
    // before the connection attempt reports its failure.
    let (_input, input) = tokio::sync::mpsc::channel(1);
    let result = run_with(
        RunOptions {
            startup,
            mode: UiMode::Headless {
                width: 80,
                height: 24,
            },
            clipboard: None,
            releases_reported: false,
            default_model_writer: None,
            paste_reader: None,
            theme: None,
            theme_probe: None,
            theme_environment: None,
        },
        NullFrontend,
        input,
    )
    .await;
    let error = result.expect_err("a failed connection is a startup error");
    assert!(matches!(error, TuiError::StartupFailed(_)), "{error:?}");
    assert!(!error.to_string().is_empty());
}
