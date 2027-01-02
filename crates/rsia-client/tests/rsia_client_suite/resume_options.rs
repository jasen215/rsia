use std::time::Duration;

use rsia_client::ResumeOptions;

#[test]
fn resume_defaults_match_the_spec() {
    let options = ResumeOptions::default();
    assert_eq!(options.initial_max_attempts, Some(1));
    assert_eq!(options.reconnect_max_attempts, Some(6));
    assert_eq!(options.reconnect_window, Duration::from_secs(120));
    assert_eq!(options.base_delay, Duration::from_secs(1));
    assert_eq!(options.max_delay, Duration::from_secs(32));
    assert_eq!(options.jitter, 0.2);
    assert_eq!(options.stable_after, Duration::from_secs(5));
    assert_eq!(options.attempt_timeout, Duration::from_secs(10));
    assert_eq!(options.event_capacity, 1024);
}
