#![allow(dead_code, unused_imports)]
use std::sync::Arc;

use rsia_daemon::DaemonLog;
use rsia_daemon::log::install;

#[test]
fn ac9_a_second_install_reports_the_existing_subscriber_once() {
    let first_dir = tempfile::tempdir().unwrap();
    let first = DaemonLog::open(first_dir.path()).unwrap();
    let first_path = first.path().to_path_buf();
    install(Arc::new(first));
    let first_text = std::fs::read_to_string(&first_path).unwrap();
    assert!(
        !first_text.contains("tracing bridge skipped"),
        "{first_text}"
    );

    let second_dir = tempfile::tempdir().unwrap();
    let second = Arc::new(DaemonLog::open(second_dir.path()).unwrap());
    install(Arc::clone(&second));
    second.flush();

    let text = std::fs::read_to_string(second.path()).unwrap();
    assert_eq!(text.lines().count(), 1, "{text}");
    assert!(
        text.contains("tracing bridge skipped reason=global_subscriber_present"),
        "{text}"
    );
}
