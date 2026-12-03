//! `rsia tui`: the full-screen interactive frontend (spec 60).
//!
//! The CLI resolves the Workspace and builds the startup state; the TUI crate
//! owns the connection, the event loop, and the terminal. Any stdin that is
//! not a terminal is refused before touching the daemon, so a piped invocation
//! cannot block waiting for keystrokes.

use std::io::IsTerminal;
use std::sync::Arc;

use rsia_protocol::ClientId;
use rsia_tui::interactive::{RunOptions, run as run_tui};
use rsia_tui::session::{SessionFactory, Startup};
use rsia_tui::state::UiMode;

use crate::cli::GlobalArgs;
use crate::commands::provider_config::CliModelWriter;

/// `rsia tui`: open the full-screen session UI.
///
/// An unlisted directory starts in an ephemeral workspace: the daemon derives
/// the identity from `cwd` (spec 152). The ephemeral warning from
/// `resolve_context` is the same line `ask`/`chat` print.
///
/// Returns the exit code: 2 when stdin is not a terminal (before any
/// connection), the context error's code, the loop's own code, or 1 when the
/// terminal loop fails.
pub async fn run(connection: GlobalArgs) -> u8 {
    if !std::io::stdin().is_terminal() {
        eprintln!("tui requires an interactive terminal");
        return 2;
    }
    let context = match super::ask::resolve_context(&connection, true) {
        Ok(context) => context,
        Err(error) => {
            eprintln!("{error}");
            return error.exit_code();
        }
    };
    if let Err(error) =
        super::service::ensure_started(&connection, &context.socket, &context.root, true).await
    {
        eprintln!("{error}");
        return error.exit_code();
    }
    let root = context.root.clone();
    let factory = SessionFactory::unix(context.socket);
    let startup = Startup {
        factory,
        agent_id: context.agent_id,
        workspace_id: context.workspace_id,
        cwd: context.cwd,
        client_id: ClientId::new(),
        session: None,
    };
    match run_tui(RunOptions {
        startup,
        mode: UiMode::Terminal,
        clipboard: None,
        releases_reported: false,
        default_model_writer: Some(Arc::new(CliModelWriter { root })),
        paste_reader: None,
        theme: None,
        theme_probe: None,
        theme_environment: None,
    })
    .await
    {
        Ok(code) => code,
        Err(error) => {
            eprintln!("{error}");
            1
        }
    }
}
