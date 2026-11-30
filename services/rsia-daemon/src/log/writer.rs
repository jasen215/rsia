//! The background log writer.
//!
//! Producers format one line and hand it to a bounded channel; this module
//! owns the only thread that appends to `daemon.log` and `errors.log`. It also
//! enforces the size-based rotation and writes one summary line when lines
//! were dropped because the queue was full or a write failed.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::log::format::{format_line, sanitize};
use crate::log::{DAEMON_LOG_FILE, ERRORS_LOG_FILE, LogLevel, LogScope, unix_millis};
use crate::sync::lock;

/// The number of formatted lines the channel can hold.
pub(crate) const LOG_QUEUE_CAPACITY: usize = 4096;

/// The size at which `daemon.log` rotates.
pub(crate) const DAEMON_LOG_LIMIT: u64 = 5 * 1024 * 1024;

/// The number of `daemon.log` backups.
pub(crate) const DAEMON_LOG_BACKUPS: u8 = 3;

/// The size at which `errors.log` rotates.
pub(crate) const ERRORS_LOG_LIMIT: u64 = 2 * 1024 * 1024;

/// The number of `errors.log` backups.
pub(crate) const ERRORS_LOG_BACKUPS: u8 = 2;

/// The number of lines between forced syncs inside the writer thread.
const LOG_BATCH_LINES: u64 = 100;

/// The longest the writer thread waits before syncing an idle file.
const LOG_SYNC_INTERVAL: Duration = Duration::from_secs(1);

/// How long a warn-or-more line waits for room in a full queue.
const LOG_DROP_RETRY: Duration = Duration::from_millis(50);

/// Which sinks accept one line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Targets {
    /// `daemon.log` accepts the line.
    pub daemon: bool,
    /// `errors.log` accepts the line.
    pub errors: bool,
}

/// The destination every writer thread owns.
pub(crate) trait Sink: Send {
    /// Append one formatted line to the sinks named by `targets`.
    fn append(&mut self, targets: Targets, line: &str) -> io::Result<()>;
    /// Flush every open file.
    fn sync(&mut self) -> io::Result<()>;
    /// Write the shutdown summary to `errors.log`; false when that failed.
    fn report_dropped(&mut self, count: u64) -> bool;
}

enum Message {
    Line { line: String, targets: Targets },
    Flush(SyncSender<()>),
}

/// The producer handle and the writer thread that drains it.
pub(crate) struct Writer {
    sender: Mutex<Option<SyncSender<Message>>>,
    worker: Mutex<Option<JoinHandle<()>>>,
    dropped: Arc<AtomicU64>,
    summary_ok: Arc<AtomicBool>,
}

impl Writer {
    /// Open both log files and start the writer thread.
    pub(crate) fn files(logs_dir: &Path) -> io::Result<Self> {
        Self::start(Box::new(FilesSink::open(logs_dir)?), LOG_QUEUE_CAPACITY)
    }

    #[cfg(test)]
    pub(crate) fn with_sink(capacity: usize, sink: Box<dyn Sink>) -> Self {
        Self::start(sink, capacity).expect("the writer thread starts")
    }

    fn start(sink: Box<dyn Sink>, capacity: usize) -> io::Result<Self> {
        let (sender, receiver) = mpsc::sync_channel(capacity);
        let dropped = Arc::new(AtomicU64::new(0));
        let summary_ok = Arc::new(AtomicBool::new(false));
        let worker_dropped = Arc::clone(&dropped);
        let worker_summary = Arc::clone(&summary_ok);
        let worker = thread::Builder::new()
            .name("rsia-log-writer".to_owned())
            .spawn(move || run(sink, receiver, worker_dropped, worker_summary))?;
        Ok(Self {
            sender: Mutex::new(Some(sender)),
            worker: Mutex::new(Some(worker)),
            dropped,
            summary_ok,
        })
    }

    /// Hand one formatted line to the writer thread without waiting.
    ///
    /// A full queue drops the line. A line that belongs in `errors.log` gets
    /// one bounded retry so a short stall does not lose the line that explains
    /// a failure.
    pub(crate) fn enqueue(&self, line: String, targets: Targets) {
        let sender = lock(&self.sender).clone();
        let Some(sender) = sender else {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let message = Message::Line { line, targets };
        match sender.try_send(message) {
            Ok(()) => {}
            Err(TrySendError::Full(message)) => {
                if targets.errors && send_with_timeout(&sender, message, LOG_DROP_RETRY) {
                    return;
                }
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
            Err(TrySendError::Disconnected(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Block until the writer thread has appended and synced every line sent
    /// before this call.
    pub(crate) fn flush(&self) {
        let sender = lock(&self.sender).clone();
        let Some(sender) = sender else {
            return;
        };
        let (acknowledge, acknowledged) = mpsc::sync_channel(0);
        if sender.send(Message::Flush(acknowledge)).is_ok() {
            let _ = acknowledged.recv();
        }
    }

    /// Close the queue, drain it, and join the writer thread.
    ///
    /// Safe to call from a shared handle and safe to call twice; later lines
    /// are counted as dropped rather than written.
    pub(crate) fn shutdown(&self) {
        drop(lock(&self.sender).take());
        let worker = lock(&self.worker).take();
        let Some(worker) = worker else {
            return;
        };
        if worker.join().is_err() {
            let count = self.dropped.load(Ordering::Relaxed);
            if count > 0 && !self.summary_ok.load(Ordering::Relaxed) {
                eprintln!("log writes dropped count={count}");
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

/// Retry one send until `timeout` elapses, sleeping between attempts.
///
/// `SyncSender::send_timeout` is not stable on the workspace toolchain, so the
/// bounded wait is expressed as a short retry loop. The producer still returns
/// within roughly the timeout plus one sleep step.
fn send_with_timeout(
    sender: &SyncSender<Message>,
    mut message: Message,
    timeout: Duration,
) -> bool {
    match sender.try_send(message) {
        Ok(()) => return true,
        Err(TrySendError::Full(returned)) => message = returned,
        Err(TrySendError::Disconnected(_)) => return false,
    }
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
        match sender.try_send(message) {
            Ok(()) => return true,
            Err(TrySendError::Full(returned)) => message = returned,
            Err(TrySendError::Disconnected(_)) => return false,
        }
    }
    false
}

impl Drop for Writer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn run(
    mut sink: Box<dyn Sink>,
    receiver: Receiver<Message>,
    dropped: Arc<AtomicU64>,
    summary_ok: Arc<AtomicBool>,
) {
    let mut lines = 0_u64;
    let mut last_sync = Instant::now();
    loop {
        match receiver.recv_timeout(LOG_SYNC_INTERVAL) {
            Ok(Message::Line { line, targets }) => {
                if sink.append(targets, &line).is_err() {
                    dropped.fetch_add(1, Ordering::Relaxed);
                }
                lines += 1;
                if lines >= LOG_BATCH_LINES || last_sync.elapsed() >= LOG_SYNC_INTERVAL {
                    let _ = sink.sync();
                    lines = 0;
                    last_sync = Instant::now();
                }
            }
            Ok(Message::Flush(acknowledge)) => {
                let _ = sink.sync();
                let _ = acknowledge.send(());
                lines = 0;
                last_sync = Instant::now();
            }
            Err(RecvTimeoutError::Timeout) => {
                if lines > 0 {
                    let _ = sink.sync();
                    lines = 0;
                    last_sync = Instant::now();
                }
            }
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    let _ = sink.sync();
    let count = dropped.load(Ordering::Relaxed);
    if count > 0 {
        if !sink.report_dropped(count) {
            eprintln!("log writes dropped count={count}");
        }
        let _ = sink.sync();
    }
    summary_ok.store(true, Ordering::Relaxed);
}

/// The two files the daemon owns.
pub(crate) struct FilesSink {
    daemon: RotatingFile,
    errors: RotatingFile,
}

impl FilesSink {
    fn open(logs_dir: &Path) -> io::Result<Self> {
        Self::try_with_limits(
            logs_dir,
            DAEMON_LOG_LIMIT,
            DAEMON_LOG_BACKUPS,
            ERRORS_LOG_LIMIT,
            ERRORS_LOG_BACKUPS,
        )
    }

    #[cfg(test)]
    pub(crate) fn with_limits(
        logs_dir: &Path,
        daemon_limit: u64,
        daemon_backups: u8,
        errors_limit: u64,
        errors_backups: u8,
    ) -> Self {
        Self::try_with_limits(
            logs_dir,
            daemon_limit,
            daemon_backups,
            errors_limit,
            errors_backups,
        )
        .expect("the log files open")
    }

    fn try_with_limits(
        logs_dir: &Path,
        daemon_limit: u64,
        daemon_backups: u8,
        errors_limit: u64,
        errors_backups: u8,
    ) -> io::Result<Self> {
        std::fs::create_dir_all(logs_dir)?;
        Ok(Self {
            daemon: RotatingFile::open(
                logs_dir.join(DAEMON_LOG_FILE),
                daemon_limit,
                daemon_backups,
                "daemon",
            )?,
            errors: RotatingFile::open(
                logs_dir.join(ERRORS_LOG_FILE),
                errors_limit,
                errors_backups,
                "errors",
            )?,
        })
    }
}

impl Sink for FilesSink {
    fn append(&mut self, targets: Targets, line: &str) -> io::Result<()> {
        let daemon = if targets.daemon {
            self.daemon.append(line)
        } else {
            Ok(())
        };
        let errors = if targets.errors {
            self.errors.append(line)
        } else {
            Ok(())
        };
        daemon.and(errors)
    }

    fn sync(&mut self) -> io::Result<()> {
        let daemon = self.daemon.sync();
        let errors = self.errors.sync();
        daemon.and(errors)
    }

    fn report_dropped(&mut self, count: u64) -> bool {
        let text = sanitize(&format!("log writes dropped count={count}"));
        let line = format_line(unix_millis(), LogLevel::Error, LogScope::default(), &text);
        self.errors.append(&line).is_ok()
    }
}

struct RotatingFile {
    path: PathBuf,
    file: File,
    size: u64,
    dirty: bool,
    limit: u64,
    backups: u8,
    layer: &'static str,
    reported: bool,
}

impl RotatingFile {
    fn open(path: PathBuf, limit: u64, backups: u8, layer: &'static str) -> io::Result<Self> {
        let file = open_append(&path)?;
        let size = file.metadata()?.len();
        let mut file = Self {
            path,
            file,
            size,
            dirty: false,
            limit,
            backups,
            layer,
            reported: false,
        };
        if file.size >= file.limit {
            file.rotate();
        }
        Ok(file)
    }

    fn append(&mut self, line: &str) -> io::Result<()> {
        if self.size.saturating_add(line.len() as u64) > self.limit {
            self.rotate();
        }
        self.file.write_all(line.as_bytes())?;
        self.size += line.len() as u64;
        self.dirty = true;
        Ok(())
    }

    fn sync(&mut self) -> io::Result<()> {
        if !self.dirty {
            return Ok(());
        }
        self.file.sync_all()?;
        self.dirty = false;
        Ok(())
    }

    fn backup(&self, index: u8) -> PathBuf {
        PathBuf::from(format!("{}.{index}", self.path.display()))
    }

    fn rotate(&mut self) {
        if let Err(error) = self.try_rotate()
            && !self.reported
        {
            eprintln!(
                "log rotation failed layer={} error={:?}",
                self.layer,
                error.kind()
            );
            self.reported = true;
        }
    }

    fn try_rotate(&mut self) -> io::Result<()> {
        match std::fs::remove_file(self.backup(self.backups)) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        for index in (1..self.backups).rev() {
            rename_if_exists(&self.backup(index), &self.backup(index + 1))?;
        }
        rename_if_exists(&self.path, &self.backup(1))?;
        match open_append(&self.path) {
            Ok(file) => {
                self.file = file;
                self.size = 0;
                self.dirty = false;
                Ok(())
            }
            Err(error) => {
                // The old handle still points at the inode now named `.1`;
                // put the name back so continued writes land in the current
                // file instead of a backup that the next rotation removes.
                let _ = rename_if_exists(&self.backup(1), &self.path);
                Err(error)
            }
        }
    }
}

fn rename_if_exists(from: &Path, to: &Path) -> io::Result<()> {
    match std::fs::rename(from, to) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn open_append(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    use super::{FilesSink, Sink, Targets, Writer};
    type Gate = Arc<(Mutex<bool>, Condvar)>;
    type Lines = Arc<Mutex<Vec<String>>>;
    type Summary = Arc<Mutex<Option<u64>>>;

    struct GateSink {
        open: Gate,
        lines: Lines,
        summary: Summary,
        /// Set once the writer thread has entered `append`, so the test can
        /// sequence the flood after the consumer is parked at the gate.
        parked: Arc<AtomicBool>,
    }

    impl Sink for GateSink {
        fn append(&mut self, _: Targets, line: &str) -> std::io::Result<()> {
            let (lock, cv) = &*self.open;
            let mut open = lock.lock().unwrap();
            self.parked.store(true, Ordering::SeqCst);
            while !*open {
                open = cv.wait(open).unwrap();
            }
            self.lines.lock().unwrap().push(line.to_owned());
            Ok(())
        }

        fn sync(&mut self) -> std::io::Result<()> {
            Ok(())
        }

        fn report_dropped(&mut self, count: u64) -> bool {
            *self.summary.lock().unwrap() = Some(count);
            true
        }
    }

    fn gated() -> (Gate, Lines, Summary, Arc<AtomicBool>) {
        (
            Arc::new((Mutex::new(false), Condvar::new())),
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(Mutex::new(None)),
            Arc::new(AtomicBool::new(false)),
        )
    }

    /// Opens the gate when the test leaves its scope, including on panic, so a
    /// failed assertion cannot deadlock the writer's join.
    struct Release(Gate);

    impl Drop for Release {
        fn drop(&mut self) {
            *self.0.0.lock().unwrap() = true;
            self.0.1.notify_all();
        }
    }

    #[test]
    fn a_full_queue_drops_and_never_blocks() {
        let (open, lines, summary, parked) = gated();
        let writer = Writer::with_sink(
            8,
            Box::new(GateSink {
                open: Arc::clone(&open),
                lines: Arc::clone(&lines),
                summary: Arc::clone(&summary),
                parked: Arc::clone(&parked),
            }),
        );
        let _release = Release(Arc::clone(&open));
        // Send one line and wait for the writer thread to park at the gate
        // with it consumed; the flood then fills the queue deterministically.
        // Without this handshake a late worker start leaves a queue slot free
        // and the warn send succeeds in a few milliseconds, breaking the
        // lower bound below.
        writer.enqueue(
            "first\n".into(),
            Targets {
                daemon: true,
                errors: false,
            },
        );
        let parked_start = Instant::now();
        while !parked.load(Ordering::SeqCst) {
            assert!(
                parked_start.elapsed() < Duration::from_secs(5),
                "the writer thread never reached the gate"
            );
            thread::sleep(Duration::from_millis(1));
        }
        let targets = Targets {
            daemon: true,
            errors: false,
        };
        let started = Instant::now();
        for index in 0..2000 {
            writer.enqueue(format!("line {index}\n"), targets);
        }
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "enqueue blocked for {:?}",
            started.elapsed()
        );
        assert!(writer.dropped() > 0, "the queue never filled");
        let started = Instant::now();
        writer.enqueue(
            "warn line\n".into(),
            Targets {
                daemon: true,
                errors: true,
            },
        );
        let waited = started.elapsed();
        assert!(
            waited >= Duration::from_millis(50) && waited < Duration::from_millis(500),
            "warn waited {waited:?}"
        );
        *open.0.lock().unwrap() = true;
        open.1.notify_all();
        drop(writer);
        let dropped = summary.lock().unwrap().expect("a summary was written");
        assert!(dropped >= 1990, "{dropped}");
    }

    #[test]
    fn daemon_rotation_keeps_three_newest_backups() {
        let dir = tempfile::tempdir().unwrap();
        let mut sink = FilesSink::with_limits(dir.path(), 100, 3, 1_000, 2);
        let targets = Targets {
            daemon: true,
            errors: false,
        };
        let line = format!("{}\n", "x".repeat(59));
        for _ in 0..10 {
            sink.append(targets, &line).unwrap();
        }
        for backup in 1..=3 {
            assert!(
                dir.path().join(format!("daemon.log.{backup}")).exists(),
                "missing backup {backup}"
            );
        }
        assert!(!dir.path().join("daemon.log.4").exists());
        assert!(dir.path().join("daemon.log").exists());
        assert_eq!(
            std::fs::metadata(dir.path().join("daemon.log"))
                .unwrap()
                .len(),
            60
        );
    }

    #[test]
    fn errors_rotation_keeps_two_newest_backups() {
        let dir = tempfile::tempdir().unwrap();
        let mut sink = FilesSink::with_limits(dir.path(), 1_000, 3, 50, 2);
        let targets = Targets {
            daemon: false,
            errors: true,
        };
        let line = format!("{}\n", "e".repeat(39));
        for _ in 0..8 {
            sink.append(targets, &line).unwrap();
        }
        assert!(dir.path().join("errors.log.1").exists());
        assert!(dir.path().join("errors.log.2").exists());
        assert!(!dir.path().join("errors.log.3").exists());
        assert_eq!(
            std::fs::metadata(dir.path().join("daemon.log"))
                .unwrap()
                .len(),
            0
        );
    }
}
