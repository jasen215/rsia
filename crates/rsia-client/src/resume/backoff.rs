//! Deterministic exponential backoff with jitter for reconnect scheduling.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rsia_protocol::SessionId;

use super::types::ResumeOptions;

/// Deterministic exponential backoff schedule capped at `max_delay`, with
/// optional jitter.
///
/// `delay_for` is 1-based: attempt 1 yields `base_delay` (plus jitter), and the
/// exponent saturates at 31 so `2.pow(31)` cannot overflow. Jitter is derived
/// deterministically from the seed and attempt via splitmix64, which keeps the
/// schedule reproducible for a given seed without depending on `rand`.
///
pub(crate) struct Backoff {
    base: Duration,
    max: Duration,
    jitter: f64,
    seed: u64,
}

impl Backoff {
    /// Build a schedule from `options` with an implicit zero seed.
    #[cfg(test)]
    pub(crate) fn new(options: &ResumeOptions) -> Self {
        Self::with_seed(options, 0)
    }

    /// Build a schedule from `options` with an explicit seed for jitter.
    ///
    /// Jitter is a ratio in `0..=1`; `NaN` is treated as `0.0` (no jitter)
    /// because it would otherwise reach `Duration::from_secs_f64` and panic.
    /// This is the single place the value is normalized.
    pub(crate) fn with_seed(options: &ResumeOptions, seed: u64) -> Self {
        let jitter = if options.jitter.is_nan() {
            0.0
        } else {
            options.jitter.clamp(0.0, 1.0)
        };
        Self {
            base: options.base_delay,
            max: options.max_delay,
            jitter,
            seed,
        }
    }

    /// The delay to wait before `attempt` (1-based).
    pub(crate) fn delay_for(&self, attempt: u32) -> Duration {
        let exponent = (attempt.saturating_sub(1)).min(31);
        let step = self.base.saturating_mul(2u32.pow(exponent));
        let step = step.min(self.max);
        let unit = splitmix64(self.seed ^ attempt as u64) as f64 * (2.0 / u64::MAX as f64) - 1.0;
        let delay = step.as_secs_f64() * (1.0 + unit * self.jitter);
        Duration::from_secs_f64(delay.clamp(0.0, self.max.as_secs_f64()))
    }
}

/// Splitmix64 finalizer: a bijective murmur-style mix used as a cheap,
/// deterministic hash of a single `u64`.
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// A per-client jitter seed: the session id bytes mixed with the wall clock, so
/// two processes following the same session do not share one jitter curve.
pub(crate) fn seed_for_session(session: &SessionId) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in session.into_inner().to_bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos() as u64 ^ (elapsed.subsec_nanos() as u64).rotate_left(32))
        .unwrap_or(0);
    splitmix64(hash ^ nanos)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::Backoff;
    use crate::ResumeOptions;

    fn options(base: Duration, max: Duration, jitter: f64) -> ResumeOptions {
        ResumeOptions {
            base_delay: base,
            max_delay: max,
            jitter,
            ..ResumeOptions::default()
        }
    }

    #[test]
    fn doubles_until_the_cap_without_jitter() {
        let backoff = Backoff::new(&options(
            Duration::from_secs(1),
            Duration::from_secs(32),
            0.0,
        ));
        let delays: Vec<u64> = (1..=6).map(|n| backoff.delay_for(n).as_secs()).collect();
        assert_eq!(delays, vec![1, 2, 4, 8, 16, 32]);
        assert_eq!(backoff.delay_for(7), Duration::from_secs(32));
    }

    #[test]
    fn the_exponent_saturates_at_thirty_one() {
        let backoff = Backoff::new(&options(
            Duration::from_secs(1),
            Duration::from_secs(32),
            0.0,
        ));
        assert_eq!(backoff.delay_for(u32::MAX), Duration::from_secs(32));
    }

    #[test]
    fn jitter_stays_inside_the_band_and_the_cap() {
        let backoff = Backoff::with_seed(
            &options(Duration::from_secs(1), Duration::from_secs(32), 0.5),
            7,
        );
        for attempt in 1u32..=64 {
            let nominal = 1u64 << (attempt.saturating_sub(1)).min(31);
            let nominal = nominal.min(32);
            let delay = backoff.delay_for(attempt);
            assert!(
                delay >= Duration::from_millis(nominal * 500),
                "{attempt}: {delay:?}"
            );
            assert!(delay <= Duration::from_secs(32), "{attempt}: {delay:?}");
        }
    }

    #[test]
    fn jitter_is_deterministic_and_out_of_range_values_are_clamped() {
        let one = Backoff::with_seed(
            &options(Duration::from_secs(1), Duration::from_secs(8), 0.5),
            9,
        );
        let two = Backoff::with_seed(
            &options(Duration::from_secs(1), Duration::from_secs(8), 0.5),
            9,
        );
        assert_eq!(one.delay_for(3), two.delay_for(3));

        let none = Backoff::with_seed(
            &options(Duration::from_secs(1), Duration::from_secs(8), -1.0),
            9,
        );
        assert_eq!(none.delay_for(1), Duration::from_secs(1));
        let full = Backoff::with_seed(
            &options(Duration::from_secs(1), Duration::from_secs(8), 2.0),
            9,
        );
        assert!(full.delay_for(1) <= Duration::from_secs(8));
        assert!(full.delay_for(1) >= Duration::from_millis(1));
    }
}
