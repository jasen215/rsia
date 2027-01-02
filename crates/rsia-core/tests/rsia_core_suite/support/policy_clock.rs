//! A manual clock for the approval wait tests (spec 45 §3, rule 11).

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use rsia_core::tools::policy::PolicyClock;
use rsia_extension::SeamFuture;
use rsia_protocol::Timestamp;

/// A clock whose `now` only advances when a test calls [`ManualClock::advance`].
#[derive(Default)]
pub struct ManualClock {
    millis: Mutex<i64>,
    sleepers: Mutex<BTreeMap<i64, Vec<Waker>>>,
}

impl ManualClock {
    /// A clock starting at Unix epoch 0.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Advances the clock by `duration`, waking every sleeper that is now due.
    pub fn advance(&self, duration: Duration) {
        let millis = i64::try_from(duration.as_millis()).unwrap_or(i64::MAX);
        let new_now = {
            let mut now = self.millis.lock().unwrap();
            *now += millis;
            *now
        };
        let due: Vec<Waker> = {
            let mut sleepers = self.sleepers.lock().unwrap();
            let due_keys: Vec<i64> = sleepers.range(..=new_now).map(|(key, _)| *key).collect();
            let mut wakers = Vec::new();
            for key in due_keys {
                if let Some(ready) = sleepers.remove(&key) {
                    wakers.extend(ready);
                }
            }
            wakers
        };
        for waker in due {
            waker.wake();
        }
    }
}

impl PolicyClock for ManualClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_millis(*self.millis.lock().unwrap())
    }

    fn sleep_until(&self, deadline: Timestamp) -> SeamFuture<'_, ()> {
        Box::pin(ManualSleep {
            clock: self,
            deadline,
            registered: false,
        })
    }
}

/// The sleep future `ManualClock::sleep_until` hands back.
struct ManualSleep<'a> {
    clock: &'a ManualClock,
    deadline: Timestamp,
    registered: bool,
}

impl Future for ManualSleep<'_> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        if this.clock.now() >= this.deadline {
            return Poll::Ready(());
        }
        if !this.registered {
            this.clock
                .sleepers
                .lock()
                .unwrap()
                .entry(this.deadline.as_millis())
                .or_default()
                .push(cx.waker().clone());
            this.registered = true;
        }
        Poll::Pending
    }
}
