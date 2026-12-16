#![allow(dead_code, unused_imports)]
//! Host process recovery after a restart or an estop (spec 268 §9).

use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use rsia_core::process::identity::{IdentityRegistry, ProcessIdentity, ReapOutcome};
use rsia_core::turn::SystemClock;
use rsia_daemon::estop::{EstopService, HostProcessReaper};
use rsia_protocol::EstopScope;
use rsia_storage::SqliteIndex;

#[cfg(unix)]
fn spawn_grouped() -> std::process::Child {
    use std::os::unix::process::CommandExt;
    Command::new("sleep")
        .arg("30")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .expect("the test process starts")
}

#[cfg(unix)]
#[test]
fn a_recorded_live_process_is_terminated_on_startup() {
    let temp = tempfile::tempdir().expect("temp");
    let registry = IdentityRegistry::for_data_root(temp.path());
    let mut child = spawn_grouped();
    let identity = ProcessIdentity::capture(child.id()).expect("the platform exposes a start time");
    registry.record(&identity).expect("record");
    let report = std::thread::scope(|scope| {
        let reaper = scope.spawn(|| registry.reap_recorded());
        while child.try_wait().expect("try_wait").is_none() {
            std::thread::sleep(Duration::from_millis(20));
        }
        reaper.join().expect("reaper thread")
    });
    assert_eq!(report.reaped, 1, "{report:?}");
    assert!(registry.live().expect("read").is_empty());
}

#[cfg(unix)]
#[test]
fn a_reused_pid_is_not_killed() {
    let temp = tempfile::tempdir().expect("temp");
    let registry = IdentityRegistry::for_data_root(temp.path());
    let mut child = spawn_grouped();
    let fake = ProcessIdentity {
        pid: child.id(),
        start_time: "0".to_owned(),
    };
    assert_eq!(registry.reap(&fake), ReapOutcome::IdentityChanged);
    assert!(child.try_wait().expect("try_wait").is_none(), "still alive");
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn an_unreadable_identity_registry_is_reported_not_ignored() {
    let temp = tempfile::tempdir().expect("temp");
    let registry = IdentityRegistry::for_data_root(temp.path());
    std::fs::create_dir_all(registry.path().parent().expect("parent")).expect("dir");
    std::fs::write(registry.path(), b"not json").expect("write");
    let report = registry.reap_recorded();
    assert!(!report.complete(), "{report:?}");
    assert_eq!(report.reaped, 0);
}

#[test]
fn estop_terminates_recorded_host_processes() {
    #[cfg(unix)]
    {
        let temp = tempfile::tempdir().expect("temp");
        let registry = Arc::new(IdentityRegistry::for_data_root(temp.path()));
        let mut child = spawn_grouped();
        let identity = ProcessIdentity::capture(child.id()).expect("identity");
        registry.record(&identity).expect("record");
        let index = Arc::new(SqliteIndex::open_in_memory().expect("index"));
        let estop = EstopService::new(index, Arc::new(SystemClock))
            .with_reaper(Arc::clone(&registry) as Arc<dyn HostProcessReaper>);
        let report = std::thread::scope(|scope| {
            let engage = scope.spawn(|| {
                estop
                    .engage(&EstopScope::Global, "test", "operator")
                    .expect("engage")
            });
            while child.try_wait().expect("try_wait").is_none() {
                std::thread::sleep(Duration::from_millis(20));
            }
            engage.join().expect("engage thread")
        });
        assert_eq!(report.reaped.expect("reap report").reaped, 1);
    }
}

#[test]
fn estop_reports_an_unreapable_process_truthfully() {
    let temp = tempfile::tempdir().expect("temp");
    let registry = Arc::new(IdentityRegistry::for_data_root(temp.path()));
    registry
        .record(&ProcessIdentity {
            pid: 0,
            start_time: String::new(),
        })
        .expect("record");
    let index = Arc::new(SqliteIndex::open_in_memory().expect("index"));
    let estop = EstopService::new(index, Arc::new(SystemClock))
        .with_reaper(Arc::clone(&registry) as Arc<dyn HostProcessReaper>);
    let outcome = estop
        .engage(&EstopScope::Global, "test", "operator")
        .expect("engage");
    let report = outcome.reaped.expect("reap report");
    assert_eq!(report.unverified, 1);
    assert_eq!(report.reaped, 0);
    let _ = Duration::from_millis(0);
}
