#![allow(dead_code, unused_imports)]
use rsia_provider::secret::run_bounded;
use std::time::Duration;

#[test]
fn a_slow_backend_call_is_abandoned_at_the_timeout() {
    let started = std::time::Instant::now();
    let value = run_bounded(Duration::from_millis(10), || {
        std::thread::sleep(Duration::from_millis(200));
        7
    });
    assert_eq!(value, None);
    assert!(started.elapsed() < Duration::from_millis(150));
}

#[test]
fn a_fast_backend_call_returns_its_value() {
    assert_eq!(run_bounded(Duration::from_secs(1), || 7), Some(7));
}

#[test]
fn a_panicking_backend_call_is_abandoned() {
    assert_eq!(
        run_bounded(Duration::from_secs(1), || -> u8 { panic!("backend") }),
        None
    );
}
