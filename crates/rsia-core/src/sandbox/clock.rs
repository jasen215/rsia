//! The clock seam the probe uses for `probed_at` (spec 53 §3).
//!
//! The turn layer already owns a wall-clock seam with the same signature, so
//! the sandbox re-exports it rather than defining a second clock.

pub use crate::turn::{Clock, SystemClock};
