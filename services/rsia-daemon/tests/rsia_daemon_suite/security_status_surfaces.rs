//! `security.status` carries the daemon-level v1 execution surface report
//! (spec 318 §3.1, 315.5 §3.1).

#![cfg(unix)]
// The shared fixture module is used only partly by this target.
#![allow(dead_code)]

use crate::support;

use std::sync::Arc;

use rsia_core::security::v1_surface_reports;
use rsia_daemon::DaemonShared;
use rsia_protocol::SecurityStatusView;
use rsia_protocol::methods::views::EnforcementView;
use rsia_protocol::security::{AvailabilityStatus, GuaranteeLevel};
use serde_json::{Value, json};
use support::method_fixture::Fixture;

async fn status(shared: &Arc<DaemonShared>, fixture: &Fixture) -> Value {
    rsia_daemon::Router::from_catalog(Arc::clone(shared))
        .dispatch("security.status", json!({}), &fixture.conn())
        .await
        .expect("security.status")
}

#[tokio::test]
async fn security_status_always_carries_the_v1_surfaces() {
    let fixture = Fixture::new(vec![]);
    let shared = fixture.shared(false);
    let value = status(&shared, &fixture).await;
    let surfaces = value["surfaces"].as_array().expect("surfaces array");
    assert_eq!(surfaces.len(), 15, "{value}");
    let ids: Vec<&str> = surfaces
        .iter()
        .map(|row| row["id"].as_str().expect("surface id"))
        .collect();
    let mut sorted = ids.clone();
    sorted.sort_unstable();
    assert_eq!(ids, sorted);
    for id in ["fs", "shell"] {
        let row = surfaces
            .iter()
            .find(|row| row["id"] == id)
            .expect("registered surface");
        assert_eq!(row["registration"], "registered", "{id}");
    }
    let uncovered: Vec<&Value> = surfaces
        .iter()
        .filter(|row| row["registration"] == "unregistered")
        .collect();
    assert_eq!(uncovered.len(), 13);
    for row in uncovered {
        assert!(
            row["uncovered_reason"]
                .as_str()
                .is_some_and(|reason| !reason.is_empty()),
            "{row}"
        );
        assert!(row.get("guarantee").is_none(), "{row}");
        assert_eq!(row["availability"], "unavailable", "{row}");
    }
    for forbidden in ["sandbox_proxy", "isolation", "process", "container", "vm"] {
        assert!(!ids.contains(&forbidden), "{forbidden}");
    }
    assert!(value.get("policy").is_none(), "{value}");
}

#[tokio::test]
async fn the_reported_shell_surface_matches_the_reported_sandbox_view() {
    let fixture = Fixture::new(vec![]);
    let shared = fixture.shared(false);
    let value = status(&shared, &fixture).await;
    let view: SecurityStatusView = serde_json::from_value(value.clone()).expect("status decodes");
    assert_eq!(
        view.surfaces,
        Some(v1_surface_reports(view.sandbox.as_ref(), false)),
        "{value}"
    );
    let surfaces = view.surfaces.expect("surfaces");
    let shell = surfaces
        .iter()
        .find(|row| row.id.0 == "shell")
        .expect("shell row");
    match view.sandbox.as_ref() {
        Some(sandbox) => {
            let expected = match sandbox.enforcement {
                EnforcementView::Full => AvailabilityStatus::Available,
                EnforcementView::Partial => AvailabilityStatus::Partial,
                EnforcementView::Unavailable => AvailabilityStatus::Unavailable,
            };
            assert_eq!(shell.availability, expected, "{value}");
        }
        None => {
            assert_eq!(
                shell.availability,
                AvailabilityStatus::Unavailable,
                "{value}"
            );
            assert_eq!(
                shell.guarantee.as_ref().expect("guarantee").level,
                GuaranteeLevel::Declared,
                "{value}"
            );
        }
    }
    for row in &surfaces {
        assert!(row.combination_is_legal(), "{row:?}");
    }
}

#[tokio::test]
async fn a_local_operator_connection_reports_the_shell_surface_as_declared() {
    let fixture = Fixture::new(vec![]);
    let shared = fixture.shared(false);
    let conn = fixture.conn().with_local_operator();
    let value = rsia_daemon::Router::from_catalog(Arc::clone(&shared))
        .dispatch("security.status", json!({}), &conn)
        .await
        .expect("security.status");
    let surfaces = value["surfaces"].as_array().expect("surfaces array");
    assert_eq!(surfaces.len(), 15, "{value}");
    let shell = surfaces
        .iter()
        .find(|row| row["id"] == "shell")
        .expect("shell row");
    assert_eq!(shell["registration"], "registered", "{value}");
    assert_eq!(shell["availability"], "available", "{value}");
    assert_eq!(shell["guarantee"]["level"], "declared", "{value}");
    assert!(
        shell["guarantee"]["limitation"]
            .as_str()
            .is_some_and(|limitation| !limitation.is_empty()),
        "{value}"
    );
    let fs = surfaces
        .iter()
        .find(|row| row["id"] == "fs")
        .expect("fs row");
    assert_eq!(fs["guarantee"]["level"], "probed", "{value}");
    assert_eq!(value["execution"]["backend"], "host", "{value}");
    assert!(value.get("policy").is_none(), "{value}");
    let view: SecurityStatusView = serde_json::from_value(value).expect("status decodes");
    for row in view.surfaces.expect("surfaces") {
        assert!(row.combination_is_legal(), "{row:?}");
    }
}
