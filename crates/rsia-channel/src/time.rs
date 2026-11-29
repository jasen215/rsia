//! Wall-clock helpers shared by the platform adapters.

use std::time::{SystemTime, UNIX_EPOCH};

use rsia_protocol::Timestamp;

/// The current wall-clock instant as a protocol timestamp.
///
/// A clock that cannot be read is reported as the far future, so nothing that
/// compares against it treats an unknown instant as fresh.
pub(crate) fn now_timestamp() -> Timestamp {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_millis()).ok())
        .unwrap_or(i64::MAX);
    Timestamp::from_millis(millis)
}
