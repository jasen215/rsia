#![allow(dead_code, unused_imports)]
use crate::support;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rsia_core::config::ConfigError;
use rsia_core::sandbox::{BackendPreference, SandboxConfig};
use rsia_protocol::PresetRef;
use rsia_storage::registry::{Registry, RegistryError, RegistryService, SandboxSnapshotSource};

use support::session::{fixture, fixture_with_clock};

struct FixedSource {
    config: Option<SandboxConfig>,
    fail: AtomicBool,
}

impl SandboxSnapshotSource for FixedSource {
    fn snapshot(&self, _preset: PresetRef) -> Result<Option<SandboxConfig>, RegistryError> {
        if self.fail.load(Ordering::Relaxed) {
            return Err(RegistryError::Config(ConfigError::invalid(
                "presets.p1",
                "injected",
            )));
        }
        Ok(self.config.clone())
    }
}

fn snapshot_config() -> SandboxConfig {
    SandboxConfig {
        backend: BackendPreference::None,
        probe_timeout_ms: 250,
        ..SandboxConfig::default()
    }
}

#[test]
fn a_source_snapshot_is_written_and_read_back() {
    let f = fixture();
    let source = Arc::new(FixedSource {
        config: Some(snapshot_config()),
        fail: AtomicBool::new(false),
    });
    f.service.install_sandbox_source(source);
    let handle = f.service.create_session(f.request()).expect("create");
    let stored = f
        .service
        .session_sandbox(handle.session_id)
        .unwrap()
        .expect("snapshot");
    assert_eq!(stored, snapshot_config());
}

#[test]
fn an_invalid_preset_fails_create_before_any_session() {
    let f = fixture();
    f.service.install_sandbox_source(Arc::new(FixedSource {
        config: None,
        fail: AtomicBool::new(true),
    }));
    let error = f
        .service
        .create_session(f.request())
        .expect_err("invalid preset");
    assert!(matches!(error, RegistryError::Config(_)));
    assert_eq!(f.session_dirs().count(), 0);
}

#[test]
fn no_source_means_no_snapshot() {
    let f = fixture();
    let handle = f.service.create_session(f.request()).expect("create");
    assert!(
        f.service
            .session_sandbox(handle.session_id)
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_corrupt_row_fails_closed() {
    let f = fixture();
    let handle = f.service.create_session(f.request()).expect("create");
    f.service.with_connection(|conn| {
        conn.execute(
            "UPDATE sessions SET sandbox_json = 'not json' WHERE id = ?1",
            rusqlite::params![handle.session_id.to_string()],
        )
        .unwrap();
    });
    assert!(f.service.session_sandbox(handle.session_id).is_err());
}

#[test]
fn a_snapshot_survives_reopening_the_registry() {
    let f = fixture();
    let source = Arc::new(FixedSource {
        config: Some(snapshot_config()),
        fail: AtomicBool::new(false),
    });
    f.service.install_sandbox_source(source);
    let handle = f.service.create_session(f.request()).expect("create");
    let paths = f.service.paths().clone();
    drop(f.service); // Close the first connection; the directory and DB stay.
    let reopened = RegistryService::open(paths).expect("reopen");
    assert_eq!(
        reopened.session_sandbox(handle.session_id).unwrap(),
        Some(snapshot_config())
    );
}

#[test]
fn a_read_does_not_consult_the_source() {
    let f = fixture();
    let source = Arc::new(FixedSource {
        config: Some(snapshot_config()),
        fail: AtomicBool::new(false),
    });
    f.service.install_sandbox_source(source);
    let handle = f.service.create_session(f.request()).expect("create");
    f.service.install_sandbox_source(Arc::new(FixedSource {
        config: None,
        fail: AtomicBool::new(true),
    }));
    assert_eq!(
        f.service.session_sandbox(handle.session_id).unwrap(),
        Some(snapshot_config()),
        "the row is the snapshot, not the current file"
    );
}

#[test]
fn a_replay_does_not_read_the_preset_file_again() {
    let f = fixture_with_clock();
    let source = Arc::new(FixedSource {
        config: Some(snapshot_config()),
        fail: AtomicBool::new(false),
    });
    f.service.install_sandbox_source(source.clone());
    let mut request = f.request();
    request.idempotency_key = Some("k1".into());
    let first = f.service.create_session(request.clone()).expect("first");
    source.fail.store(true, Ordering::Relaxed);
    assert_eq!(f.service.create_session(request).expect("replay"), first);
}
