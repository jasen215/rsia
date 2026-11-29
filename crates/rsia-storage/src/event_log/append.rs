//! The append protocol: lock, validate, write one line, fsync, return.
//!
//! A write that fails part-way, or whose `fsync` fails, is rolled back to the
//! length the file had before the call, so the log never keeps a partial line
//! it did not report. The caller may treat a returned `seq` as durable.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};

use rsia_core::StorageError;
use rsia_protocol::Event;

use super::lock::{Unlock, open_lock_file};
use super::segment::{SessionLayout, io_error, should_switch};
use super::{CachedSegment, JsonlEventStore, LogLocation};

impl JsonlEventStore {
    /// Append one event, returning its sequence after the line is durable.
    ///
    /// The sequence must be exactly `last_seq + 1`; anything else is
    /// [`StorageError::EventLogGap`] and writes nothing. A torn tail is
    /// [`StorageError::TornTail`] until recovery truncates it.
    pub fn append(&self, event: Event) -> Result<u64, StorageError> {
        let session = event.session_id;
        let layout = self.layout(session);

        let _process = self.lock_session(session)?;
        layout.ensure()?;
        let lock_file = open_lock_file(&layout)?;
        let _unlock = Unlock(lock_file);

        let state = self.refresh(session, &layout)?;
        if event.seq != state.last_seq.saturating_add(1) {
            return Err(StorageError::EventLogGap {
                last_seq: state.last_seq,
                seq: event.seq,
            });
        }

        let mut line = serde_json::to_string(&event)
            .map_err(|error| StorageError::Serialization {
                detail: error.to_string(),
            })?
            .into_bytes();
        line.push(b'\n');
        let line_len = line.len() as u64;

        let next = if state.segment == 0 {
            1
        } else if should_switch(self.policy, state.events, state.bytes, line_len) {
            state.segment + 1
        } else {
            state.segment
        };
        if next != state.segment {
            layout.create_segment(next)?;
        }

        let path = layout.segment(next);
        let mut file = OpenOptions::new()
            .append(true)
            .open(&path)
            .map_err(|error| io_error(&path, error))?;
        let original_len = file
            .metadata()
            .map_err(|error| io_error(&path, error))?
            .len();
        commit_line(&mut file, &line, original_len, File::sync_all)
            .map_err(|error| io_error(&path, error))?;

        self.store_state(
            session,
            CachedSegment {
                segment: next,
                bytes: original_len + line_len,
                events: if next == state.segment {
                    state.events + 1
                } else {
                    1
                },
                last_seq: event.seq,
            },
        );

        if let Some(index) = &self.index {
            let location = LogLocation {
                path: path.clone(),
                offset: original_len,
            };
            if let Err(error) = index.index_event(&event, &location) {
                tracing::warn!(
                    session = %session,
                    seq = event.seq,
                    %error,
                    "event index write failed; rebuild required"
                );
            }
        }
        Ok(event.seq)
    }

    /// The session's current write state, rescanned when the file changed.
    fn refresh(
        &self,
        session: rsia_protocol::SessionId,
        layout: &SessionLayout<'_>,
    ) -> Result<CachedSegment, StorageError> {
        let segments = layout.discover()?;
        let Some(&last) = segments.last() else {
            return Ok(CachedSegment {
                segment: 0,
                bytes: 0,
                events: 0,
                last_seq: 0,
            });
        };
        let len = layout.len(last)?;
        if let Some(cached) = self.cached(session)
            && cached.segment == last
            && cached.bytes == len
        {
            return Ok(cached);
        }

        let scanned = layout.scan(last)?;
        if scanned.torn {
            return Err(StorageError::TornTail {
                path: layout.segment(last),
            });
        }
        let (events, last_seq) = if scanned.events == 0 && len == 0 && segments.len() > 1 {
            let previous = segments[segments.len() - 2];
            (0, layout.scan(previous)?.last_seq)
        } else {
            (scanned.events, scanned.last_seq)
        };
        let state = CachedSegment {
            segment: last,
            bytes: len,
            events,
            last_seq,
        };
        self.store_state(session, state);
        Ok(state)
    }

    fn cached(&self, session: rsia_protocol::SessionId) -> Option<CachedSegment> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&session)
            .copied()
    }

    fn store_state(&self, session: rsia_protocol::SessionId, state: CachedSegment) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(session, state);
    }
}

/// Write and sync one line, restoring the previous length on any failure.
fn commit_line(
    file: &mut File,
    line: &[u8],
    original_len: u64,
    sync: impl FnOnce(&File) -> io::Result<()>,
) -> io::Result<()> {
    let result = file.write_all(line).and_then(|()| sync(file));
    if let Err(error) = result {
        let _ = file.set_len(original_len);
        let _ = file.sync_all();
        return Err(error);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::{Error, ErrorKind};

    use super::commit_line;

    #[test]
    fn commit_line_rolls_back_a_partial_write_and_fsync_failure() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events-000001.jsonl");
        std::fs::write(&path, b"one\n").unwrap();
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        let error = commit_line(&mut file, b"two\n", 4, |_| {
            Err(Error::from(ErrorKind::StorageFull))
        })
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::StorageFull);
        assert_eq!(std::fs::read(&path).unwrap(), b"one\n");
    }

    #[test]
    fn commit_line_keeps_a_successful_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events-000001.jsonl");
        std::fs::write(&path, b"one\n").unwrap();
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        commit_line(&mut file, b"two\n", 4, std::fs::File::sync_all).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"one\ntwo\n");
    }
}
