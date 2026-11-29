//! Reading by `seq` across segments (spec 20 §4.2).
//!
//! Reads take no lock: a line being appended is incomplete and is reported as
//! a torn tail rather than parsed. Unknown variants from a newer writer are
//! counted and skipped. A complete line that does not parse is corruption, not
//! a version difference, and stops the read.

use std::fs;
use std::io::{BufRead, BufReader};

use rsia_core::StorageError;
use rsia_protocol::{Event, ParsedEvent, SessionId};

use super::segment::io_error;
use super::{JsonlEventStore, LocatedEvent, LogLocation, ReadResult, ReplayPage};

impl JsonlEventStore {
    /// Replay up to `limit` known events starting at `seq`, carrying each
    /// event's segment path and byte offset so a caller can rebuild an index.
    pub fn replay_page(
        &self,
        session: SessionId,
        seq: u64,
        limit: usize,
    ) -> Result<ReplayPage, StorageError> {
        let mut page = ReplayPage {
            entries: Vec::new(),
            skipped_unknown: 0,
            torn_path: None,
        };
        if limit == 0 {
            return Ok(page);
        }

        let layout = self.layout(session);
        let segments = layout.discover()?;
        'segments: for number in segments {
            let path = layout.segment(number);
            let file = fs::File::open(&path).map_err(|error| io_error(&path, error))?;
            let mut reader = BufReader::new(file);
            let mut buffer = Vec::new();
            let mut line_number = 0u64;
            let mut offset = 0u64;
            loop {
                buffer.clear();
                let start = offset;
                let read = reader
                    .read_until(b'\n', &mut buffer)
                    .map_err(|error| io_error(&path, error))?;
                if read == 0 {
                    break;
                }
                offset += read as u64;
                line_number += 1;
                if buffer.last() != Some(&b'\n') {
                    page.torn_path = Some(path.clone());
                    break 'segments;
                }
                let text = std::str::from_utf8(&buffer).map_err(|_| StorageError::CorruptLine {
                    path: path.clone(),
                    line: line_number,
                })?;
                match Event::parse(text) {
                    Ok(ParsedEvent::Known(event)) => {
                        if event.seq >= seq {
                            page.entries.push(LocatedEvent {
                                event: *event,
                                location: LogLocation {
                                    path: path.clone(),
                                    offset: start,
                                },
                            });
                            if page.entries.len() == limit {
                                break 'segments;
                            }
                        }
                    }
                    Ok(ParsedEvent::Unknown(unknown)) => {
                        let unknown_seq = unknown
                            .raw
                            .get("seq")
                            .and_then(|value| value.as_u64())
                            .unwrap_or(0);
                        if unknown_seq >= seq && page.entries.len() < limit {
                            page.skipped_unknown += 1;
                        }
                    }
                    Err(_) => {
                        return Err(StorageError::CorruptLine {
                            path,
                            line: line_number,
                        });
                    }
                }
            }
        }
        Ok(page)
    }

    /// Visit every known event in log order with a single pass over the
    /// segments, without collecting them.
    ///
    /// Unknown variants are skipped. An unreadable line, a torn tail or a
    /// parse failure stops the scan with the same error a read would return,
    /// after the events before it have been visited.
    pub fn replay_each(
        &self,
        session: SessionId,
        mut visit: impl FnMut(&Event),
    ) -> Result<(), StorageError> {
        let layout = self.layout(session);
        for number in layout.discover()? {
            let path = layout.segment(number);
            let file = fs::File::open(&path).map_err(|error| io_error(&path, error))?;
            let mut reader = BufReader::new(file);
            let mut buffer = Vec::new();
            let mut line_number = 0u64;
            loop {
                buffer.clear();
                let read = reader
                    .read_until(b'\n', &mut buffer)
                    .map_err(|error| io_error(&path, error))?;
                if read == 0 {
                    break;
                }
                line_number += 1;
                if buffer.last() != Some(&b'\n') {
                    return Err(StorageError::TornTail { path });
                }
                let text = std::str::from_utf8(&buffer).map_err(|_| StorageError::CorruptLine {
                    path: path.clone(),
                    line: line_number,
                })?;
                match Event::parse(text) {
                    Ok(ParsedEvent::Known(event)) => visit(&event),
                    Ok(ParsedEvent::Unknown(_)) => {}
                    Err(_) => {
                        return Err(StorageError::CorruptLine {
                            path,
                            line: line_number,
                        });
                    }
                }
            }
        }
        Ok(())
    }

    /// Read up to `limit` known events starting at `seq`, with the metadata
    /// `EventStore::read_from` cannot carry.
    pub fn read_page(
        &self,
        session: SessionId,
        seq: u64,
        limit: usize,
    ) -> Result<ReadResult, StorageError> {
        let page = self.replay_page(session, seq, limit)?;
        Ok(ReadResult {
            events: page.entries.into_iter().map(|entry| entry.event).collect(),
            skipped_unknown: page.skipped_unknown,
            torn_tail: page.torn_path.is_some(),
        })
    }
}
