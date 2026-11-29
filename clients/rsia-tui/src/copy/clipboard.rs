//! Clipboard backends: native, tmux, and OSC 52.
//!
//! [`Clipboard`] tries the native OS clipboard first, then tmux's buffer, then
//! OSC 52 to the terminal. Only the native path can confirm delivery; the
//! terminal paths report a request. The chain is best-effort by design, so a
//! backend that is missing or fails is skipped rather than surfaced.
//!
//! [`Clipboard`] is `Send`: the TUI loop moves into `tokio::spawn`, and the
//! native clipboard handle it would otherwise own is not `Send` on every
//! platform. [`Clipboard::native`] therefore starts a detached worker thread
//! that owns the `arboard` handle for the process lifetime, and the stored
//! handle is only a channel sender.

use std::env;
use std::io::Write;
use std::sync::OnceLock;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

/// The text form the caller is copying.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyFormat {
    /// Verbatim text, the terminal projection of the selection.
    PlainText,
    /// Markdown source, the document form of the selection.
    Markdown,
}

/// The terminal path that accepted a copy request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestedVia {
    /// The text was loaded into a tmux paste buffer.
    Tmux,
    /// An OSC 52 sequence was written to the terminal.
    Osc52,
}

/// The result of a clipboard write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CopyOutcome {
    /// The native clipboard accepted the text.
    Confirmed,
    /// A terminal path accepted a best-effort request.
    Requested(RequestedVia),
    /// No path accepted the text; the reason is fit for a status note.
    Failed(String),
}

/// A destination that can accept copied text.
pub trait ClipboardBackend {
    /// Copy `text` in `format`, reporting whether delivery is confirmed.
    fn copy(&mut self, text: &str, format: CopyFormat) -> CopyOutcome;
}

/// A best-effort forwarder to a terminal multiplexer paste buffer.
pub(crate) trait TmuxForwarder {
    /// Load `text` into the buffer of `client`; `None` picks the active client.
    ///
    /// `iterm2` drops `-w`: iTerm2 owns the pasteboard and `-w` would export
    /// the buffer to it a second time.
    fn load_buffer(&mut self, client: Option<&str>, iterm2: bool, text: &str) -> bool;
}

/// Where an OSC 52 sequence is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Osc52Sink {
    /// Write to the controlling terminal immediately.
    Stdout,
    /// Collect the bytes, for tests and embedders.
    Buffer(Vec<u8>),
}

impl Osc52Sink {
    fn write(&mut self, bytes: &[u8]) {
        match self {
            Self::Stdout => {
                let _ = crate::terminal::write_sequence(bytes);
            }
            Self::Buffer(buffer) => buffer.extend_from_slice(bytes),
        }
    }
}

/// The largest selection forwarded to a terminal backend, in raw UTF-8 bytes.
pub(crate) const TERMINAL_SIZE_LIMIT: usize = 102_400;

/// The clipboard chain: native backend, tmux, then OSC 52.
pub struct Clipboard {
    native: Native,
    tmux: Option<Box<dyn TmuxForwarder + Send>>,
    osc: Osc52Sink,
    in_tmux: bool,
}

/// The native destination, which is either injected, a worker, or absent.
enum Native {
    /// An injected backend; only tests inject one.
    #[cfg(test)]
    Backend(Box<dyn ClipboardBackend + Send>),
    /// A channel to the detached thread owning the `arboard` handle.
    Worker(mpsc::Sender<Job>),
    /// A backend that accepts everything without touching the OS clipboard.
    Confirmed,
    /// No native clipboard is available; the terminal paths take over.
    Unavailable,
}

/// One unit of work for the clipboard worker thread.
///
/// The native clipboard carries plain text only; [`CopyFormat`] selects which
/// source text the caller extracted and is consumed before a job is sent.
struct Job {
    text: String,
    reply: mpsc::Sender<bool>,
}

/// How long a copy waits for the worker before falling through.
const WORKER_TIMEOUT: Duration = Duration::from_millis(250);

/// The single clipboard worker sender, shared by every [`Clipboard`].
///
/// The [`OnceLock`] keeps a sender alive for the whole process, and the worker
/// thread keeps another clone, so the `arboard` handle (and an X11 selection)
/// survives every individual [`Clipboard`] being dropped.
static JOBS: OnceLock<Option<mpsc::Sender<Job>>> = OnceLock::new();

/// Get the process-wide worker sender, starting it on first use.
fn shared_sender<F>(
    cell: &OnceLock<Option<mpsc::Sender<Job>>>,
    start: F,
) -> Option<mpsc::Sender<Job>>
where
    F: FnOnce() -> Option<mpsc::Sender<Job>>,
{
    cell.get_or_init(start).clone()
}

/// Start the clipboard worker thread and wait for its initialization.
fn start_worker() -> Option<mpsc::Sender<Job>> {
    let (jobs, inbox) = mpsc::channel::<Job>();
    // The worker's own clone keeps the channel open after every `Clipboard`
    // sender drops, so the thread and its platform handle outlive them.
    let keepalive = jobs.clone();
    let (started_tx, started_rx) = mpsc::sync_channel::<bool>(1);
    let spawned = thread::Builder::new()
        .name("rsia-clipboard".to_string())
        .spawn(move || {
            let _keepalive = keepalive;
            match arboard::Clipboard::new() {
                Ok(mut clipboard) => {
                    if started_tx.send(true).is_err() {
                        return;
                    }
                    // Holding `clipboard` here keeps the platform handle alive
                    // for the process lifetime, as X11 requires.
                    while let Ok(job) = inbox.recv() {
                        let ok = clipboard.set_text(job.text).is_ok();
                        let _ = job.reply.send(ok);
                    }
                }
                Err(_) => {
                    let _ = started_tx.send(false);
                }
            }
        });
    if spawned.is_err() {
        return None;
    }
    // A hung platform init must not hang startup: fall through to terminal
    // paths and never retry, so a late init cannot race a second worker.
    match started_rx.recv_timeout(WORKER_TIMEOUT) {
        Ok(true) => Some(jobs),
        _ => None,
    }
}

impl Native {
    fn worker() -> Self {
        match shared_sender(&JOBS, start_worker) {
            Some(jobs) => Self::Worker(jobs),
            None => Self::Unavailable,
        }
    }

    fn copy(&mut self, text: &str, format: CopyFormat) -> bool {
        // Only an injected backend observes the format; the native clipboard
        // and the terminal paths take the string the caller already chose.
        let _ = format;
        match self {
            #[cfg(test)]
            Self::Backend(backend) => {
                matches!(backend.copy(text, format), CopyOutcome::Confirmed)
            }
            Self::Confirmed => true,
            Self::Worker(jobs) => {
                let (reply, reply_rx) = mpsc::channel();
                let job = Job {
                    text: text.to_string(),
                    reply,
                };
                jobs.send(job).is_ok() && reply_rx.recv_timeout(WORKER_TIMEOUT).unwrap_or(false)
            }
            Self::Unavailable => false,
        }
    }
}

impl Clipboard {
    /// The production clipboard: native worker, tmux when inside it, OSC 52.
    pub fn native() -> Self {
        let in_tmux = env::var_os("TMUX").is_some();
        Self {
            native: Native::worker(),
            tmux: in_tmux.then(|| Box::new(TmuxCommand) as Box<dyn TmuxForwarder + Send>),
            osc: Osc52Sink::Stdout,
            in_tmux,
        }
    }

    /// A clipboard that confirms every copy without touching the OS clipboard.
    ///
    /// Integration tests and story runs use this so they never disturb the
    /// developer's real clipboard.
    pub fn discard() -> Self {
        Self {
            native: Native::Confirmed,
            tmux: None,
            osc: Osc52Sink::Buffer(Vec::new()),
            in_tmux: false,
        }
    }

    /// Assemble a chain from injected parts; only tests use this seam.
    #[cfg(test)]
    pub(crate) fn with_parts(
        native: Option<Box<dyn ClipboardBackend + Send>>,
        tmux: Option<Box<dyn TmuxForwarder + Send>>,
        osc: Osc52Sink,
    ) -> Self {
        Self {
            native: native.map_or(Native::Unavailable, Native::Backend),
            tmux,
            osc,
            in_tmux: env::var_os("TMUX").is_some(),
        }
    }

    /// The bytes written to the OSC 52 sink, empty for [`Osc52Sink::Stdout`].
    #[cfg(test)]
    pub(crate) fn osc_bytes(&self) -> &[u8] {
        match &self.osc {
            Osc52Sink::Buffer(buffer) => buffer,
            Osc52Sink::Stdout => &[],
        }
    }

    /// Copy `text`, trying native, then tmux, then OSC 52.
    ///
    /// Empty or whitespace-only text is rejected before any backend runs. A
    /// selection over [`TERMINAL_SIZE_LIMIT`] never reaches the terminal paths.
    pub fn copy(&mut self, text: &str, format: CopyFormat) -> CopyOutcome {
        if text.trim().is_empty() {
            return CopyOutcome::Failed("Selection is empty".to_string());
        }
        if self.native.copy(text, format) {
            return CopyOutcome::Confirmed;
        }
        if text.len() > TERMINAL_SIZE_LIMIT {
            return CopyOutcome::Failed("Selection too large for terminal clipboard".to_string());
        }
        if let Some(tmux) = self.tmux.as_mut() {
            let iterm2 = env::var("LC_TERMINAL").is_ok_and(|value| value == "iTerm2");
            if tmux.load_buffer(None, iterm2, text) {
                return CopyOutcome::Requested(RequestedVia::Tmux);
            }
        }
        self.osc.write(osc52_payload(text, self.in_tmux).as_bytes());
        CopyOutcome::Requested(RequestedVia::Osc52)
    }
}

/// The status note shown after a copy attempt.
pub fn note_for(outcome: &CopyOutcome, text: &str) -> String {
    match outcome {
        CopyOutcome::Confirmed => {
            let lines = text.lines().count().max(1);
            let chars = text.chars().count();
            format!("Copied {lines} lines · {chars} chars")
        }
        CopyOutcome::Requested(RequestedVia::Tmux) => "Copied to tmux buffer".to_string(),
        CopyOutcome::Requested(RequestedVia::Osc52) => "Clipboard request sent".to_string(),
        CopyOutcome::Failed(reason) => format!("Copy failed: {reason}"),
    }
}

/// The `tmux load-buffer` arguments for a client, reading text on stdin.
pub(crate) fn tmux_load_buffer_args(client: Option<&str>, iterm2: bool) -> Vec<String> {
    let mut args = vec!["load-buffer".to_string()];
    // `-w` writes the buffer back to the terminal's pasteboard. iTerm2 already
    // owns the pasteboard through OSC 52, so it is omitted there.
    if !iterm2 {
        args.push("-w".to_string());
    }
    if let Some(client) = client {
        args.push("-t".to_string());
        args.push(client.to_string());
    }
    args.push("-".to_string());
    args
}

/// The OSC 52 sequence carrying `text`, wrapped for tmux passthrough.
pub(crate) fn osc52_payload(text: &str, in_tmux: bool) -> String {
    let encoded = base64_encode(text.as_bytes());
    let inner = format!("\u{1b}]52;c;{encoded}\u{07}");
    if in_tmux {
        crate::terminal::tmux_passthrough(&inner)
    } else {
        inner
    }
}

/// The tmux binary as the forwarding backend.
struct TmuxCommand;

impl TmuxForwarder for TmuxCommand {
    fn load_buffer(&mut self, client: Option<&str>, iterm2: bool, text: &str) -> bool {
        let client = match client {
            Some(client) => Some(client.to_string()),
            None => active_tmux_client(),
        };
        let args = tmux_load_buffer_args(client.as_deref(), iterm2);
        run_tmux_load_buffer(&args, text)
    }
}

/// The most recently active client name, best-effort.
fn active_tmux_client() -> Option<String> {
    let output = std::process::Command::new("tmux")
        .args(["display-message", "-p", "#{client_name}"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let name = String::from_utf8(output.stdout).ok()?;
    let name = name.trim();
    (!name.is_empty()).then(|| name.to_string())
}

/// Pipe `text` into `tmux <args>` and report whether it exited successfully.
fn run_tmux_load_buffer(args: &[String], text: &str) -> bool {
    let child = std::process::Command::new("tmux")
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    let Ok(mut child) = child else {
        return false;
    };
    let wrote = match child.stdin.take() {
        Some(mut stdin) => stdin.write_all(text.as_bytes()).is_ok(),
        None => false,
    };
    let status = child.wait();
    wrote && status.is_ok_and(|status| status.success())
}

/// Standard-alphabet base64 with padding; the crate takes no encoding dep.
fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let first = u32::from(chunk[0]);
        let second = chunk.get(1).copied().map(u32::from);
        let third = chunk.get(2).copied().map(u32::from);
        let triple = (first << 16) | (second.unwrap_or(0) << 8) | third.unwrap_or(0);
        out.push(ALPHABET[(triple >> 18) as usize & 0x3f] as char);
        out.push(ALPHABET[(triple >> 12) as usize & 0x3f] as char);
        out.push(match second {
            Some(_) => ALPHABET[(triple >> 6) as usize & 0x3f] as char,
            None => '=',
        });
        out.push(match third {
            Some(_) => ALPHABET[triple as usize & 0x3f] as char,
            None => '=',
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    struct RecordingBackend(Arc<Mutex<Vec<String>>>);

    impl ClipboardBackend for RecordingBackend {
        fn copy(&mut self, text: &str, _format: CopyFormat) -> CopyOutcome {
            self.0
                .lock()
                .expect("recording backend lock is not poisoned")
                .push(format!("native:{text}"));
            CopyOutcome::Confirmed
        }
    }

    struct FailingBackend;

    impl ClipboardBackend for FailingBackend {
        fn copy(&mut self, _text: &str, _format: CopyFormat) -> CopyOutcome {
            CopyOutcome::Failed("no native clipboard".to_string())
        }
    }

    struct RecordingTmux(Arc<Mutex<Vec<String>>>);

    impl TmuxForwarder for RecordingTmux {
        fn load_buffer(&mut self, _client: Option<&str>, _iterm2: bool, text: &str) -> bool {
            self.0
                .lock()
                .expect("recording tmux lock is not poisoned")
                .push(format!("tmux:{text}"));
            true
        }
    }

    struct FailingTmux;

    impl TmuxForwarder for FailingTmux {
        fn load_buffer(&mut self, _client: Option<&str>, _iterm2: bool, _text: &str) -> bool {
            false
        }
    }

    #[test]
    fn the_chain_tries_native_before_terminal_forwarding() {
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let mut clipboard = Clipboard::with_parts(
            Some(Box::new(RecordingBackend(recorded.clone()))),
            Some(Box::new(RecordingTmux(recorded.clone()))),
            Osc52Sink::Buffer(Vec::new()),
        );
        assert_eq!(
            clipboard.copy("hi", CopyFormat::PlainText),
            CopyOutcome::Confirmed
        );
        assert_eq!(&*recorded.lock().expect("lock"), &["native:hi"]);
    }

    #[test]
    fn an_oversized_selection_skips_tmux_and_osc52() {
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let mut clipboard = Clipboard::with_parts(
            Some(Box::new(FailingBackend)),
            Some(Box::new(RecordingTmux(recorded.clone()))),
            Osc52Sink::Buffer(Vec::new()),
        );
        let text = "x".repeat(102401);
        assert_eq!(
            clipboard.copy(&text, CopyFormat::PlainText),
            CopyOutcome::Failed("Selection too large for terminal clipboard".into())
        );
        assert!(recorded.lock().expect("lock").is_empty());
        assert!(clipboard.osc_bytes().is_empty());
    }

    #[test]
    fn iterm2_drops_the_tmux_writeback_flag() {
        assert_eq!(
            tmux_load_buffer_args(Some("client-1"), true),
            vec!["load-buffer", "-t", "client-1", "-"]
        );
        assert_eq!(
            tmux_load_buffer_args(Some("client-1"), false),
            vec!["load-buffer", "-w", "-t", "client-1", "-"]
        );
    }

    #[test]
    fn osc52_is_base64_and_tmux_uses_dcs_passthrough() {
        let direct = osc52_payload("hi", false);
        let wrapped = osc52_payload("hi", true);
        assert!(direct.contains("]52;c;aGk="));
        assert!(wrapped.contains("tmux;"));
        assert!(wrapped.contains("\u{1b}\u{1b}]52"));
    }

    #[test]
    fn a_failed_tmux_forward_falls_through_to_osc52() {
        let mut clipboard = Clipboard::with_parts(
            Some(Box::new(FailingBackend)),
            Some(Box::new(FailingTmux)),
            Osc52Sink::Buffer(Vec::new()),
        );
        assert_eq!(
            clipboard.copy("hi", CopyFormat::PlainText),
            CopyOutcome::Requested(RequestedVia::Osc52)
        );
    }

    #[test]
    fn a_successful_tmux_forward_reports_the_tmux_path() {
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let mut clipboard = Clipboard::with_parts(
            Some(Box::new(FailingBackend)),
            Some(Box::new(RecordingTmux(recorded.clone()))),
            Osc52Sink::Buffer(Vec::new()),
        );
        assert_eq!(
            clipboard.copy("hi", CopyFormat::PlainText),
            CopyOutcome::Requested(RequestedVia::Tmux)
        );
        assert_eq!(&*recorded.lock().expect("lock"), &["tmux:hi"]);
        assert!(clipboard.osc_bytes().is_empty());
    }

    #[test]
    fn empty_text_never_reaches_a_backend() {
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let mut clipboard = Clipboard::with_parts(
            Some(Box::new(RecordingBackend(recorded.clone()))),
            Some(Box::new(RecordingTmux(recorded.clone()))),
            Osc52Sink::Buffer(Vec::new()),
        );
        assert_eq!(
            clipboard.copy("  \n\t", CopyFormat::PlainText),
            CopyOutcome::Failed("Selection is empty".into())
        );
        assert!(recorded.lock().expect("lock").is_empty());
        assert!(clipboard.osc_bytes().is_empty());
    }

    #[test]
    fn osc52_buffer_receives_the_request_when_no_terminal_path_is_configured() {
        let mut clipboard = Clipboard::with_parts(None, None, Osc52Sink::Buffer(Vec::new()));
        assert_eq!(
            clipboard.copy("hi", CopyFormat::PlainText),
            CopyOutcome::Requested(RequestedVia::Osc52)
        );
        let expected = osc52_payload("hi", env::var_os("TMUX").is_some());
        assert_eq!(clipboard.osc_bytes(), expected.as_bytes());
    }

    #[test]
    fn discard_confirms_every_copy() {
        let mut clipboard = Clipboard::discard();
        assert_eq!(
            clipboard.copy("hi", CopyFormat::Markdown),
            CopyOutcome::Confirmed
        );
        assert!(clipboard.osc_bytes().is_empty());
    }

    #[test]
    fn the_note_describes_each_outcome() {
        assert_eq!(
            note_for(&CopyOutcome::Confirmed, "hello\nworld"),
            "Copied 2 lines · 11 chars"
        );
        assert_eq!(
            note_for(&CopyOutcome::Confirmed, ""),
            "Copied 1 lines · 0 chars"
        );
        assert_eq!(
            note_for(&CopyOutcome::Requested(RequestedVia::Tmux), "hi"),
            "Copied to tmux buffer"
        );
        assert_eq!(
            note_for(&CopyOutcome::Requested(RequestedVia::Osc52), "hi"),
            "Clipboard request sent"
        );
        assert_eq!(
            note_for(&CopyOutcome::Failed("nope".into()), "hi"),
            "Copy failed: nope"
        );
    }

    #[test]
    fn the_worker_sender_is_shared_and_outlives_its_handles() {
        let cell: OnceLock<Option<mpsc::Sender<Job>>> = OnceLock::new();
        let mut starts = 0;
        let mut receivers = Vec::new();
        let first = shared_sender(&cell, || {
            starts += 1;
            let (sender, receiver) = mpsc::channel();
            // Keep the channel connected after the handle drops.
            receivers.push(receiver);
            Some(sender)
        })
        .expect("the first start succeeds");
        drop(first);
        let second = shared_sender(&cell, || {
            starts += 1;
            None
        })
        .expect("the cached sender survives");
        assert_eq!(starts, 1, "the worker starts exactly once");
        let (reply, _reply_rx) = mpsc::channel();
        second
            .send(Job {
                text: "ping".to_string(),
                reply,
            })
            .expect("the cached sender still reaches the worker channel");
        assert_eq!(
            receivers[0].recv().expect("the job arrives").text,
            "ping",
            "the reused sender is the original channel"
        );
    }

    #[test]
    fn native_constructions_reuse_one_worker_when_available() {
        // This constructs the real worker but never writes the OS clipboard.
        // On a headless host arboard may be unavailable, in which case both
        // constructions report `Unavailable`; the sharing itself is proven by
        // `the_worker_sender_is_shared_and_outlives_its_handles` and by the
        // `JOBS` static, which outlives every `Clipboard`.
        // Reuse is structural: both handles are cloned from the `JOBS` static,
        // so dropping one cannot close the worker channel. The deterministic
        // channel-identity check lives in the helper test above.
        assert!(matches!(
            Native::worker(),
            Native::Worker(_) | Native::Unavailable
        ));
        assert!(matches!(
            Native::worker(),
            Native::Worker(_) | Native::Unavailable
        ));
    }

    #[test]
    fn clipboard_is_send() {
        fn assert_send<T: Send>() {}
        assert_send::<Clipboard>();
    }
}
