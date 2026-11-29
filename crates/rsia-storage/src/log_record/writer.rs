//! The bounded record writer.
//!
//! Producers serialize one JSONL line and hand it to a bounded channel; this
//! module owns the only thread that appends to the daily segments. A full
//! queue never blocks a producer: low levels are counted as dropped, while
//! `warn` and `error` go to stderr so a failure is never lost. A write failure
//! never calls back into the writer, which is what keeps a broken disk from
//! turning into a recursive logging loop.

use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rsia_protocol::{Level, Timestamp};

use super::segment::SegmentSet;

/// The number of serialized lines the channel can hold.
pub const LOG_QUEUE_CAPACITY: usize = 1024;

/// The number of lines between forced syncs inside the writer thread.
pub const LOG_BATCH_RECORDS: u64 = 100;

/// The longest the writer thread waits before syncing an idle file.
pub const LOG_SYNC_INTERVAL: Duration = Duration::from_secs(1);

/// A snapshot of what the writer accepted, filtered, or lost.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LogCounts {
    /// Records rejected by the level filter.
    pub filtered: u64,
    /// `trace`/`debug` records dropped because the queue was full.
    pub dropped_low: u64,
    /// `info` records dropped because the queue was full.
    pub dropped_info: u64,
    /// `warn`/`error` records written to stderr instead of the queue or disk.
    pub overflow_stderr: u64,
    /// Records whose segment write failed.
    pub write_failed: u64,
    /// Records dropped because redaction rejected the policy.
    pub redaction_failed: u64,
    /// Records dropped because they could not be serialized.
    pub serialize_failed: u64,
}

/// The counters shared by the store and the writer thread.
#[derive(Debug, Default)]
pub(crate) struct Counters {
    pub(crate) filtered: AtomicU64,
    pub(crate) dropped_low: AtomicU64,
    pub(crate) dropped_info: AtomicU64,
    pub(crate) overflow_stderr: AtomicU64,
    pub(crate) write_failed: AtomicU64,
    pub(crate) redaction_failed: AtomicU64,
    pub(crate) serialize_failed: AtomicU64,
}

impl Counters {
    pub(crate) fn snapshot(&self) -> LogCounts {
        LogCounts {
            filtered: self.filtered.load(Ordering::Relaxed),
            dropped_low: self.dropped_low.load(Ordering::Relaxed),
            dropped_info: self.dropped_info.load(Ordering::Relaxed),
            overflow_stderr: self.overflow_stderr.load(Ordering::Relaxed),
            write_failed: self.write_failed.load(Ordering::Relaxed),
            redaction_failed: self.redaction_failed.load(Ordering::Relaxed),
            serialize_failed: self.serialize_failed.load(Ordering::Relaxed),
        }
    }
}

/// The file layer the writer thread owns.
pub(crate) trait Sink: Send {
    fn append(&mut self, line: &str, ts: Timestamp) -> io::Result<()>;
    fn sync(&mut self) -> io::Result<()>;
}

/// Where a line that cannot reach the queue or disk is reported.
pub(crate) trait Fallback: Send + Sync {
    fn line(&self, text: &str);
}

/// The production fallback: one line on stderr.
pub(crate) struct StderrFallback;

impl Fallback for StderrFallback {
    fn line(&self, text: &str) {
        eprintln!("{text}");
    }
}

enum Message {
    Line {
        line: String,
        level: Level,
        ts: Timestamp,
    },
    Flush(SyncSender<()>),
}

struct FilesSink {
    segments: SegmentSet,
}

impl Sink for FilesSink {
    fn append(&mut self, line: &str, ts: Timestamp) -> io::Result<()> {
        self.segments.append(line, ts)
    }

    fn sync(&mut self) -> io::Result<()> {
        self.segments.sync()
    }
}

/// The producer handle and the writer thread that drains it.
pub(crate) struct LogWriter {
    sender: Mutex<Option<SyncSender<Message>>>,
    worker: Mutex<Option<JoinHandle<()>>>,
    counters: Arc<Counters>,
    fallback: Arc<dyn Fallback>,
}

impl LogWriter {
    /// Open the segment directory and start the writer thread.
    pub(crate) fn open(dir: &Path, counters: Arc<Counters>) -> io::Result<Self> {
        let segments = SegmentSet::open(dir, super::record::now().as_millis())?;
        Self::start(
            Box::new(FilesSink { segments }),
            LOG_QUEUE_CAPACITY,
            counters,
            Arc::new(StderrFallback),
        )
    }

    #[cfg(test)]
    fn with_sink(
        capacity: usize,
        sink: Box<dyn Sink>,
        counters: Arc<Counters>,
        fallback: Arc<dyn Fallback>,
    ) -> Self {
        Self::start(sink, capacity, counters, fallback).expect("the log writer thread starts")
    }

    fn start(
        sink: Box<dyn Sink>,
        capacity: usize,
        counters: Arc<Counters>,
        fallback: Arc<dyn Fallback>,
    ) -> io::Result<Self> {
        let (sender, receiver) = mpsc::sync_channel(capacity);
        let worker_counters = Arc::clone(&counters);
        let worker_fallback = Arc::clone(&fallback);
        let worker = thread::Builder::new()
            .name("rsia-log-record-writer".to_owned())
            .spawn(move || run(sink, receiver, worker_counters, worker_fallback))?;
        Ok(Self {
            sender: Mutex::new(Some(sender)),
            worker: Mutex::new(Some(worker)),
            counters,
            fallback,
        })
    }

    /// Hand one serialized line to the writer thread without waiting.
    pub(crate) fn record(&self, line: String, level: Level, ts: Timestamp) {
        let sender = lock(&self.sender).clone();
        let Some(sender) = sender else {
            self.rejected(Message::Line { line, level, ts });
            return;
        };
        if let Err(error) = sender.try_send(Message::Line { line, level, ts }) {
            let message = match error {
                TrySendError::Full(message) | TrySendError::Disconnected(message) => message,
            };
            self.rejected(message);
        }
    }

    /// Block until every line enqueued before this call is on disk.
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
    pub(crate) fn shutdown(&self) {
        drop(lock(&self.sender).take());
        let worker = lock(&self.worker).take();
        if let Some(worker) = worker {
            let _ = worker.join();
        }
    }

    /// A snapshot of the counters.
    pub(crate) fn counts(&self) -> LogCounts {
        self.counters.snapshot()
    }

    fn rejected(&self, message: Message) {
        let Message::Line { line, level, .. } = message else {
            return;
        };
        if level >= Level::Warn {
            self.fallback.line(&line);
            self.counters
                .overflow_stderr
                .fetch_add(1, Ordering::Relaxed);
        } else if level == Level::Info {
            self.counters.dropped_info.fetch_add(1, Ordering::Relaxed);
        } else {
            self.counters.dropped_low.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl Drop for LogWriter {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn lock<T>(slot: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    slot.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn run(
    mut sink: Box<dyn Sink>,
    receiver: Receiver<Message>,
    counters: Arc<Counters>,
    fallback: Arc<dyn Fallback>,
) {
    let mut pending = 0_u64;
    let mut last_sync = Instant::now();
    loop {
        match receiver.recv_timeout(LOG_SYNC_INTERVAL) {
            Ok(Message::Line { line, level, ts }) => match sink.append(&line, ts) {
                Ok(()) => {
                    pending += 1;
                    if level >= Level::Warn
                        || pending >= LOG_BATCH_RECORDS
                        || last_sync.elapsed() >= LOG_SYNC_INTERVAL
                    {
                        let _ = sink.sync();
                        pending = 0;
                        last_sync = Instant::now();
                    }
                }
                Err(_) => {
                    counters.write_failed.fetch_add(1, Ordering::Relaxed);
                    if level >= Level::Warn {
                        fallback.line(&line);
                        counters.overflow_stderr.fetch_add(1, Ordering::Relaxed);
                    } else {
                        counters.dropped_low.fetch_add(1, Ordering::Relaxed);
                    }
                }
            },
            Ok(Message::Flush(acknowledge)) => {
                let _ = sink.sync();
                let _ = acknowledge.send(());
                pending = 0;
                last_sync = Instant::now();
            }
            Err(RecvTimeoutError::Timeout) => {
                if pending > 0 {
                    let _ = sink.sync();
                    pending = 0;
                }
                last_sync = Instant::now();
            }
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    let _ = sink.sync();
    let counts = counters.snapshot();
    if counts.dropped_low > 0
        || counts.dropped_info > 0
        || counts.overflow_stderr > 0
        || counts.write_failed > 0
    {
        fallback.line(&format!(
            "log records dropped_low={} dropped_info={} overflow_stderr={} write_failed={}",
            counts.dropped_low, counts.dropped_info, counts.overflow_stderr, counts.write_failed
        ));
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};

    use rsia_protocol::{Level, Timestamp};

    use super::{Counters, Fallback, LogWriter, Sink, lock};

    type Gate = Arc<(Mutex<bool>, Condvar)>;

    struct RecordingFallback {
        lines: Mutex<Vec<String>>,
    }

    impl RecordingFallback {
        fn new() -> Self {
            Self {
                lines: Mutex::new(Vec::new()),
            }
        }

        fn lines(&self) -> Vec<String> {
            lock(&self.lines).clone()
        }
    }

    impl Fallback for RecordingFallback {
        fn line(&self, text: &str) {
            lock(&self.lines).push(text.to_owned());
        }
    }

    struct GateSink {
        open: Gate,
        lines: Mutex<Vec<String>>,
        calls: Arc<AtomicU64>,
    }

    impl Sink for GateSink {
        fn append(&mut self, line: &str, _ts: Timestamp) -> std::io::Result<()> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            let (gate, condvar) = &*self.open;
            let mut open = gate
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while !*open {
                open = condvar
                    .wait(open)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
            lock(&self.lines).push(line.to_owned());
            Ok(())
        }

        fn sync(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Opens the gate when the test leaves its scope, including on panic.
    struct Release(Gate);

    impl Drop for Release {
        fn drop(&mut self) {
            *lock(&self.0.0) = true;
            self.0.1.notify_all();
        }
    }

    fn gated() -> (Gate, Arc<AtomicU64>) {
        (
            Arc::new((Mutex::new(false), Condvar::new())),
            Arc::new(AtomicU64::new(0)),
        )
    }

    fn ts() -> Timestamp {
        Timestamp::from_millis(0)
    }

    #[test]
    fn a_full_queue_drops_low_levels_and_never_blocks() {
        let (gate, calls) = gated();
        let counters = Arc::new(Counters::default());
        let fallback = Arc::new(RecordingFallback::new());
        let writer = LogWriter::with_sink(
            8,
            Box::new(GateSink {
                open: Arc::clone(&gate),
                lines: Mutex::new(Vec::new()),
                calls: Arc::clone(&calls),
            }),
            Arc::clone(&counters),
            fallback,
        );
        let _release = Release(Arc::clone(&gate));
        let started = Instant::now();
        for index in 0..2000 {
            writer.record(format!("line {index}"), Level::Trace, ts());
        }
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "enqueue blocked for {:?}",
            started.elapsed()
        );
        assert!(writer.counts().dropped_low > 0, "the queue never filled");
    }

    #[test]
    fn a_full_queue_keeps_warn_on_stderr_without_blocking() {
        let (gate, calls) = gated();
        let counters = Arc::new(Counters::default());
        let fallback = Arc::new(RecordingFallback::new());
        let writer = LogWriter::with_sink(
            4,
            Box::new(GateSink {
                open: Arc::clone(&gate),
                lines: Mutex::new(Vec::new()),
                calls,
            }),
            Arc::clone(&counters),
            Arc::clone(&fallback) as Arc<dyn Fallback>,
        );
        let _release = Release(Arc::clone(&gate));
        for index in 0..8 {
            writer.record(format!("line {index}"), Level::Trace, ts());
        }
        let started = Instant::now();
        writer.record("warn line".to_owned(), Level::Warn, ts());
        assert!(
            started.elapsed() < Duration::from_millis(100),
            "warn blocked for {:?}",
            started.elapsed()
        );
        assert!(fallback.lines().iter().any(|line| line == "warn line"));
        assert_eq!(writer.counts().overflow_stderr, 1);
    }

    struct FailingSink {
        calls: Arc<AtomicU64>,
    }

    impl Sink for FailingSink {
        fn append(&mut self, _line: &str, _ts: Timestamp) -> std::io::Result<()> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Err(std::io::Error::other("disk full"))
        }

        fn sync(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn an_append_failure_does_not_recurse() {
        let calls = Arc::new(AtomicU64::new(0));
        let counters = Arc::new(Counters::default());
        let fallback = Arc::new(RecordingFallback::new());
        let writer = LogWriter::with_sink(
            8,
            Box::new(FailingSink {
                calls: Arc::clone(&calls),
            }),
            Arc::clone(&counters),
            Arc::clone(&fallback) as Arc<dyn Fallback>,
        );
        writer.record("warn line".to_owned(), Level::Warn, ts());
        writer.record("trace line".to_owned(), Level::Trace, ts());
        writer.flush();
        assert_eq!(calls.load(Ordering::Relaxed), 2);
        assert_eq!(fallback.lines(), ["warn line".to_owned()]);
        assert_eq!(writer.counts().write_failed, 2);
        assert_eq!(writer.counts().dropped_low, 1);
    }

    struct CountingSink {
        sync: std::sync::mpsc::Sender<()>,
    }

    impl Sink for CountingSink {
        fn append(&mut self, _line: &str, _ts: Timestamp) -> std::io::Result<()> {
            Ok(())
        }

        fn sync(&mut self) -> std::io::Result<()> {
            let _ = self.sync.send(());
            Ok(())
        }
    }

    #[test]
    fn warn_syncs_immediately_while_info_batches() {
        let (sender, receiver) = std::sync::mpsc::channel();
        let counters = Arc::new(Counters::default());
        let writer = LogWriter::with_sink(
            8,
            Box::new(CountingSink { sync: sender }),
            counters,
            Arc::new(RecordingFallback::new()),
        );
        writer.record("warn line".to_owned(), Level::Warn, ts());
        receiver
            .recv_timeout(Duration::from_secs(2))
            .expect("a warn line syncs immediately");
    }

    #[test]
    fn flush_waits_until_the_writer_has_synced() {
        let dir = tempfile::tempdir().unwrap();
        let writer = LogWriter::open(dir.path(), Arc::new(Counters::default())).unwrap();
        writer.record("{\"a\":1}".to_owned(), Level::Info, ts());
        writer.flush();
        let text: String = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| std::fs::read_to_string(entry.unwrap().path()).unwrap())
            .collect();
        assert!(text.contains("{\"a\":1}"), "{text}");
    }
}
