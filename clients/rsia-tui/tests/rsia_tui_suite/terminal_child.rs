#![allow(dead_code, unused_imports)]
//! The process-exit restore path, exercised in a real child process.
//!
//! The test harness cannot observe `std::process::exit`, so the parent spawns
//! this same test binary with `--exact` and `RSIA_TUI_EXIT_CHILD=1`. The child
//! installs a restore that appends one line to a marker file, calls
//! `restore_process_terminal`, and exits. Exactly one line proves the restore
//! ran once on the exit path.
//!
//! `TerminalSession::enter` is never called: the test runner has no TTY.

use std::io::Write;
use std::path::PathBuf;

use rsia_tui::{install_panic_hook, restore_process_terminal};

const CHILD_ENV: &str = "RSIA_TUI_EXIT_CHILD";
const MARKER_ENV: &str = "RSIA_TUI_EXIT_MARKER";
const CHILD_TEST: &str = "terminal_child::child_exits_through_restore_path";

/// Removes the marker directory on drop, including when an assertion panics.
struct Cleanup(PathBuf);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn child_exits_through_restore_path() {
    if std::env::var_os(CHILD_ENV).is_none() {
        return;
    }
    let marker = std::env::var(MARKER_ENV).expect("marker path is set by the parent");
    install_panic_hook(move || {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&marker)
            .expect("open marker");
        writeln!(file, "restore").expect("write marker");
        file.flush().expect("flush marker");
    });
    restore_process_terminal();
    std::process::exit(0);
}

#[test]
fn parent_observes_one_restore_line() {
    if std::env::var_os(CHILD_ENV).is_some() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("rsia-tui-exit-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create marker dir");
    let _cleanup = Cleanup(dir.clone());
    let marker = dir.join("restore.marker");
    let _ = std::fs::remove_file(&marker);

    let status = std::process::Command::new(std::env::current_exe().expect("current exe"))
        .arg("--exact")
        .arg(CHILD_TEST)
        .env(CHILD_ENV, "1")
        .env(MARKER_ENV, &marker)
        .status()
        .expect("spawn child");

    assert!(status.success(), "child exited with {status}");
    let text = std::fs::read_to_string(&marker).expect("marker file");
    assert_eq!(
        text.lines().count(),
        1,
        "the exit path must restore exactly once: {text:?}"
    );
}
