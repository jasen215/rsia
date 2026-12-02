//! The cron shell output archive (spec 130.1 §4.2).
//!
//! One file per run, below `<root>/cron/output/{job_id}/{run_id}.log`. The
//! archive holds the exact bytes the process wrote, truncated only by
//! [`SHELL_ARCHIVE_MAX_BYTES`] per stream, never by the delivery cap. On unix
//! the directory is `0700` and every file is `0600`: a command may print a
//! secret, and an archive is not a public surface.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;

use rsia_protocol::CronJobId;
use rsia_storage::DataPaths;

/// The per-run output archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronShellArchive {
    output_root: PathBuf,
}

impl CronShellArchive {
    /// Build the archive below a deployment's data paths.
    #[must_use]
    pub fn new(paths: &DataPaths) -> Self {
        Self::at(paths.cron.join("output"))
    }

    /// Build the archive at `root`, which is the `output/` directory itself.
    #[must_use]
    pub fn at(root: PathBuf) -> Self {
        Self { output_root: root }
    }

    /// The path of one run's archive.
    #[must_use]
    pub fn path_for(&self, job_id: CronJobId, run_id: i64) -> PathBuf {
        self.output_root
            .join(job_id.to_string())
            .join(format!("{run_id}.log"))
    }

    /// Write one run's archive, returning the path written.
    ///
    /// # Errors
    ///
    /// Returns the filesystem error when the directory or file cannot be
    /// created or written.
    pub fn write(&self, job_id: CronJobId, run_id: i64, bytes: &[u8]) -> std::io::Result<PathBuf> {
        let directory = self.output_root.join(job_id.to_string());
        fs::create_dir_all(&directory)?;
        #[cfg(unix)]
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
        let path = self.path_for(job_id, run_id);
        let mut options = OpenOptions::new();
        options.create(true).truncate(true).write(true);
        #[cfg(unix)]
        options.mode(0o600);
        let mut file = options.open(&path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(path)
    }

    /// Keep only the run ids in `keep` for one job.
    ///
    /// A missing job directory is not an error: a job whose runs were all
    /// deleted has nothing to retain.
    ///
    /// # Errors
    ///
    /// Returns the filesystem error when the directory cannot be read or a
    /// file cannot be removed.
    pub fn retain(&self, job_id: CronJobId, keep: &BTreeSet<i64>) -> std::io::Result<()> {
        let directory = self.output_root.join(job_id.to_string());
        let entries = match fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            let Some(stem) = path.file_stem().and_then(|stem| stem.to_str()) else {
                continue;
            };
            let Some(run_id) = stem.parse::<i64>().ok() else {
                continue;
            };
            if path.extension().and_then(|extension| extension.to_str()) == Some("log")
                && !keep.contains(&run_id)
            {
                fs::remove_file(path)?;
            }
        }
        Ok(())
    }

    /// Remove every archive file of one job.
    ///
    /// # Errors
    ///
    /// Returns the filesystem error when the directory cannot be removed.
    pub fn remove_job(&self, job_id: CronJobId) -> std::io::Result<()> {
        let directory = self.output_root.join(job_id.to_string());
        match fs::remove_dir_all(&directory) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_written_archive_has_the_run_path_and_private_permissions() {
        let root = tempfile::tempdir().unwrap();
        let archive = CronShellArchive::at(root.path().to_path_buf());
        let job = CronJobId::new();
        let path = archive.write(job, 7, b"status=0\n").unwrap();
        assert_eq!(path, archive.path_for(job, 7));
        assert_eq!(fs::read(&path).unwrap(), b"status=0\n");
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let directory = path.parent().unwrap();
        let mode = fs::metadata(directory).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }

    #[test]
    fn retain_removes_only_unknown_run_files() {
        let root = tempfile::tempdir().unwrap();
        let archive = CronShellArchive::at(root.path().to_path_buf());
        let job = CronJobId::new();
        for run in [1, 2, 3] {
            archive.write(job, run, b"x").unwrap();
        }
        let keep = BTreeSet::from([2]);
        archive.retain(job, &keep).unwrap();
        assert!(!archive.path_for(job, 1).exists());
        assert!(archive.path_for(job, 2).exists());
        assert!(!archive.path_for(job, 3).exists());
        archive.remove_job(job).unwrap();
        assert!(!archive.path_for(job, 2).exists());
        archive.remove_job(job).unwrap();
    }
}
