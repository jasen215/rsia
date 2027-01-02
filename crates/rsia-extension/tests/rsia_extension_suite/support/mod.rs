//! Test-only executor support, shared by integration tests.
//!
//! This module is compiled into the rsia-extension suite binary and is never
//! exported from the crate itself.
#![allow(dead_code, unused_imports)]

use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

/// A waker that unparks the thread which created it.
struct ThreadWaker {
    thread: std::thread::Thread,
}

impl Wake for ThreadWaker {
    fn wake(self: Arc<Self>) {
        self.thread.unpark();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.thread.unpark();
    }
}

/// Drives `future` to completion on the current thread.
///
/// `unpark` tokens are not lost, so a wake that lands between `poll` and
/// `park_timeout` still returns immediately. The timeout is only a guard
/// against a future that forgets to wake.
pub fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = Box::pin(future);
    let waker = Waker::from(Arc::new(ThreadWaker {
        thread: std::thread::current(),
    }));
    let mut cx = Context::from_waker(&waker);
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return output;
        }
        std::thread::park_timeout(Duration::from_millis(50));
    }
}
