//! Daily log-record segments and their retention.
//!
//! One segment is `YYYY-MM-DD.NNNN.jsonl` under `logs/records/`, where the date
//! is UTC and `NNNN` starts at `0001` for that day. A segment rolls over when
//! the next line would cross [`LOG_SEGMENT_MAX_BYTES`]; a single line larger
//! than the cap still lands whole in a fresh segment, because a split line is
//! a torn record.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use rsia_protocol::Timestamp;

use crate::paths::fs::{create_dir_all_private, sync_dir};

/// The directory under `logs/` that holds record segments.
pub const LOG_RECORDS_DIR: &str = "records";

/// The byte count at which the next record opens a new sequence.
pub const LOG_SEGMENT_MAX_BYTES: u64 = 32 * 1024 * 1024;

/// How many days of age are kept; a segment exactly this old survives.
pub const LOG_RETENTION_DAYS: i64 = 30;

/// One existing segment found on disk.
struct SegmentFile {
    day: i64,
    sequence: u32,
    path: PathBuf,
    size: u64,
}

/// The open current segment.
struct Current {
    day: i64,
    sequence: u32,
    file: File,
    size: u64,
}

/// The set of daily segments under one directory, with one current file.
pub(crate) struct SegmentSet {
    dir: PathBuf,
    limit: u64,
    current: Option<Current>,
}

impl SegmentSet {
    /// Open `dir`, remove expired segments, and continue the newest one.
    pub(crate) fn open(dir: &Path, now_ms: i64) -> io::Result<Self> {
        create_dir_all_private(dir).map_err(|error| io::Error::other(error.to_string()))?;
        let _ = sweep_dir(dir, now_ms);
        let mut files = scan(dir)?;
        files.sort_by_key(|file| (file.day, file.sequence));
        let current = match files.pop() {
            Some(file) => Some(open_current(file)?),
            None => None,
        };
        Ok(Self {
            dir: dir.to_path_buf(),
            limit: LOG_SEGMENT_MAX_BYTES,
            current,
        })
    }

    /// Append one record line, rotating the segment when the cap is crossed.
    pub(crate) fn append(&mut self, line: &str, ts: Timestamp) -> io::Result<()> {
        let day = epoch_day(ts.as_millis());
        if self
            .current
            .as_ref()
            .is_none_or(|current| current.day != day)
        {
            self.open_for_day(day)?;
            let _ = self.sweep(ts.as_millis());
        }
        let needed = line.len() as u64 + 1;
        let needs_rotation = self
            .current
            .as_ref()
            .is_some_and(|current| current.size > 0 && current.size + needed > self.limit);
        if needs_rotation {
            self.open_next()?;
        }
        let Some(current) = self.current.as_mut() else {
            return Err(io::Error::other("log segment missing after open"));
        };
        current.file.write_all(line.as_bytes())?;
        current.file.write_all(b"\n")?;
        current.size += needed;
        Ok(())
    }

    /// Sync the current segment to disk.
    pub(crate) fn sync(&mut self) -> io::Result<()> {
        match self.current.as_mut() {
            Some(current) => current.file.sync_all(),
            None => Ok(()),
        }
    }

    /// Remove segments older than the retention window.
    pub(crate) fn sweep(&mut self, now_ms: i64) -> io::Result<u32> {
        sweep_dir(&self.dir, now_ms)
    }

    fn open_for_day(&mut self, day: i64) -> io::Result<()> {
        let files = scan(&self.dir)?;
        let latest = files
            .into_iter()
            .filter(|file| file.day == day)
            .max_by_key(|file| file.sequence);
        self.current = Some(match latest {
            Some(file) => open_current(file)?,
            None => self.create(day, 1)?,
        });
        Ok(())
    }

    fn open_next(&mut self) -> io::Result<()> {
        let Some(current) = self.current.as_ref() else {
            return Err(io::Error::other("log segment missing"));
        };
        let day = current.day;
        let sequence = current
            .sequence
            .checked_add(1)
            .ok_or_else(|| io::Error::other("log segment sequence overflow"))?;
        self.current = Some(self.create(day, sequence)?);
        Ok(())
    }

    fn create(&mut self, day: i64, sequence: u32) -> io::Result<Current> {
        let path = self.dir.join(segment_name(day, sequence));
        let file = open_append(&path)?;
        sync_dir(&self.dir)?;
        Ok(Current {
            day,
            sequence,
            file,
            size: 0,
        })
    }
}

fn open_current(file: SegmentFile) -> io::Result<Current> {
    let handle = open_append(&file.path)?;
    Ok(Current {
        day: file.day,
        sequence: file.sequence,
        file: handle,
        size: file.size,
    })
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

fn scan(dir: &Path) -> io::Result<Vec<SegmentFile>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Some((day, sequence)) = parse_segment_name(&name) else {
            continue;
        };
        let path = entry.path();
        let size = entry.metadata()?.len();
        files.push(SegmentFile {
            day,
            sequence,
            path,
            size,
        });
    }
    Ok(files)
}

fn sweep_dir(dir: &Path, now_ms: i64) -> io::Result<u32> {
    let cutoff = epoch_day(now_ms) - LOG_RETENTION_DAYS;
    let mut removed = 0;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Some((day, _)) = parse_segment_name(&name) else {
            continue;
        };
        if day < cutoff && fs::remove_file(entry.path()).is_ok() {
            removed += 1;
        }
    }
    Ok(removed)
}

fn segment_name(day: i64, sequence: u32) -> String {
    let (year, month, date) = civil_from_days(day);
    format!("{year:04}-{month:02}-{date:02}.{sequence:04}.jsonl")
}

fn parse_segment_name(name: &str) -> Option<(i64, u32)> {
    let stem = name.strip_suffix(".jsonl")?;
    let (date, sequence) = stem.split_once('.')?;
    let mut parts = date.split('-');
    let year: i32 = parts.next()?.parse().ok()?;
    let month: u32 = parts.next()?.parse().ok()?;
    let day: u32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let epoch = days_from_civil(year, month, day);
    if civil_from_days(epoch) != (year, month, day) {
        return None;
    }
    Some((epoch, sequence.parse().ok()?))
}

fn epoch_day(ms: i64) -> i64 {
    ms.div_euclid(86_400_000)
}

fn civil_from_days(days: i64) -> (i32, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year as i32, m as u32, d as u32)
}

fn days_from_civil(y: i32, m: u32, d: u32) -> i64 {
    let y = i64::from(y) - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * i64::from(mp) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::{SegmentSet, civil_from_days, days_from_civil, epoch_day, parse_segment_name};
    use rsia_protocol::Timestamp;

    fn ms(year: i32, month: u32, day: u32) -> i64 {
        days_from_civil(year, month, day) * 86_400_000
    }

    fn ts(year: i32, month: u32, day: u32, hour: u32) -> Timestamp {
        Timestamp::from_millis(ms(year, month, day) + i64::from(hour) * 3_600_000)
    }

    fn read(dir: &std::path::Path, name: &str) -> String {
        fs::read_to_string(dir.join(name)).unwrap()
    }

    #[test]
    fn the_civil_day_conversion_round_trips_known_dates() {
        for date in [(1970, 1, 1), (2024, 2, 29), (2026, 10, 26), (2026, 11, 26)] {
            let day = days_from_civil(date.0, date.1, date.2);
            assert_eq!(civil_from_days(day), date);
        }
        assert_eq!(epoch_day(ms(2026, 11, 26)), days_from_civil(2026, 11, 26));
        assert_eq!(
            parse_segment_name("2026-11-26.0001.jsonl"),
            Some((days_from_civil(2026, 11, 26), 1))
        );
        assert_eq!(parse_segment_name("2026-02-30.0001.jsonl"), None);
        assert_eq!(parse_segment_name("records.txt"), None);
    }

    #[test]
    fn two_records_on_one_day_share_one_segment() {
        let dir = tempfile::tempdir().unwrap();
        let mut set = SegmentSet::open(dir.path(), ms(2026, 11, 26)).unwrap();
        set.append("{\"a\":1}", ts(2026, 11, 26, 10)).unwrap();
        set.append("{\"a\":2}", ts(2026, 11, 26, 11)).unwrap();
        set.sync().unwrap();
        assert_eq!(
            read(dir.path(), "2026-11-26.0001.jsonl"),
            "{\"a\":1}\n{\"a\":2}\n"
        );
    }

    #[test]
    fn the_next_day_opens_a_new_segment() {
        let dir = tempfile::tempdir().unwrap();
        let mut set = SegmentSet::open(dir.path(), ms(2026, 11, 26)).unwrap();
        set.append("{\"a\":1}", ts(2026, 11, 26, 23)).unwrap();
        set.append("{\"a\":2}", ts(2026, 11, 27, 1)).unwrap();
        set.sync().unwrap();
        assert_eq!(read(dir.path(), "2026-11-26.0001.jsonl"), "{\"a\":1}\n");
        assert_eq!(read(dir.path(), "2026-11-27.0001.jsonl"), "{\"a\":2}\n");
    }

    #[test]
    fn a_line_that_exceeds_the_cap_opens_the_next_sequence() {
        let dir = tempfile::tempdir().unwrap();
        let mut set = SegmentSet::open(dir.path(), ms(2026, 11, 26)).unwrap();
        set.limit = 100;
        let first = format!("{{\"a\":\"{}\"}}", "x".repeat(50));
        let second = format!("{{\"a\":\"{}\"}}", "y".repeat(50));
        set.append(&first, ts(2026, 11, 26, 10)).unwrap();
        set.append(&second, ts(2026, 11, 26, 10)).unwrap();
        set.sync().unwrap();
        assert_eq!(
            read(dir.path(), "2026-11-26.0001.jsonl"),
            format!("{first}\n")
        );
        assert_eq!(
            read(dir.path(), "2026-11-26.0002.jsonl"),
            format!("{second}\n")
        );
    }

    #[test]
    fn a_line_larger_than_the_cap_is_never_split() {
        let dir = tempfile::tempdir().unwrap();
        let mut set = SegmentSet::open(dir.path(), ms(2026, 11, 26)).unwrap();
        set.limit = 20;
        let line = format!("{{\"a\":\"{}\"}}", "x".repeat(200));
        set.append(&line, ts(2026, 11, 26, 10)).unwrap();
        set.sync().unwrap();
        let text = read(dir.path(), "2026-11-26.0001.jsonl");
        assert_eq!(text, format!("{line}\n"));
        assert!(text.len() > 20);
        assert_eq!(text.lines().count(), 1);
        serde_json::from_str::<serde_json::Value>(text.trim_end()).unwrap();
    }

    #[test]
    fn reopening_continues_the_last_segment() {
        let dir = tempfile::tempdir().unwrap();
        {
            let mut set = SegmentSet::open(dir.path(), ms(2026, 11, 26)).unwrap();
            set.append("{\"a\":1}", ts(2026, 11, 26, 10)).unwrap();
            set.sync().unwrap();
        }
        {
            let mut set = SegmentSet::open(dir.path(), ms(2026, 11, 26)).unwrap();
            set.append("{\"a\":2}", ts(2026, 11, 26, 11)).unwrap();
            set.sync().unwrap();
        }
        assert_eq!(
            read(dir.path(), "2026-11-26.0001.jsonl"),
            "{\"a\":1}\n{\"a\":2}\n"
        );
    }

    #[test]
    fn an_older_timestamp_opens_the_older_day_segment() {
        let dir = tempfile::tempdir().unwrap();
        let mut set = SegmentSet::open(dir.path(), ms(2026, 11, 26)).unwrap();
        set.append("{\"a\":1}", ts(2026, 11, 27, 1)).unwrap();
        set.append("{\"a\":2}", ts(2026, 11, 26, 23)).unwrap();
        set.sync().unwrap();
        assert_eq!(read(dir.path(), "2026-11-27.0001.jsonl"), "{\"a\":1}\n");
        assert_eq!(read(dir.path(), "2026-11-26.0001.jsonl"), "{\"a\":2}\n");
    }

    #[test]
    fn sweep_removes_segments_older_than_thirty_days() {
        let dir = tempfile::tempdir().unwrap();
        let mut set = SegmentSet::open(dir.path(), ms(2026, 11, 26)).unwrap();
        fs::write(dir.path().join("2026-10-26.0001.jsonl"), "").unwrap();
        fs::write(dir.path().join("2026-10-27.0001.jsonl"), "").unwrap();
        let removed = set.sweep(ms(2026, 11, 26)).unwrap();
        assert_eq!(removed, 1);
        assert!(!dir.path().join("2026-10-26.0001.jsonl").exists());
        assert!(dir.path().join("2026-10-27.0001.jsonl").exists());
    }
}
