#![allow(dead_code, unused_imports)]
//! The C3 contract is object-safe, thread-safe, and reports a gap verbatim.

use rsia_core::{EventStore, StorageError};
use rsia_protocol::{Event, SessionId};

struct NullStore;

impl EventStore for NullStore {
    fn append(&self, _event: Event) -> Result<u64, StorageError> {
        Ok(1)
    }

    fn read_from(
        &self,
        _session: SessionId,
        _seq: u64,
        _limit: usize,
    ) -> Result<Vec<Event>, StorageError> {
        Ok(Vec::new())
    }
}

#[test]
fn the_store_trait_is_object_safe_and_send_sync() {
    fn assert_send_sync<T: Send + Sync + ?Sized>() {}
    assert_send_sync::<dyn EventStore>();
    let store: Box<dyn EventStore> = Box::new(NullStore);
    assert!(store.read_from(SessionId::new(), 1, 10).unwrap().is_empty());
}

#[test]
fn the_gap_error_names_both_sequences() {
    let error = StorageError::EventLogGap {
        last_seq: 2,
        seq: 4,
    };
    assert_eq!(error.to_string(), "event log gap: last seq 2, new seq 4");
    assert_eq!(
        error,
        StorageError::EventLogGap {
            last_seq: 2,
            seq: 4
        }
    );
}

#[test]
fn the_new_storage_errors_keep_their_contract_text() {
    assert_eq!(
        StorageError::SchemaTooNew {
            found: 9,
            supported: 1
        }
        .to_string(),
        "database schema version 9 is newer than 1; upgrade rsia"
    );
    assert_eq!(
        StorageError::MigrationFailed {
            version: 1,
            detail: "boom".into()
        }
        .to_string(),
        "migration 1 failed: boom"
    );
    assert_eq!(
        StorageError::Database {
            detail: "file is not a database".into()
        }
        .to_string(),
        "database error: file is not a database"
    );
}
