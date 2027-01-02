#![allow(dead_code, unused_imports)]
//! Route identity and the v2 model-limit cache document (spec 32.1 §3.8).

use std::collections::BTreeMap;

use rsia_core::config::CatalogCapabilities;
use rsia_core::context::model_limits::{
    CacheEntry, MODEL_LIMITS_CACHE_VERSION, ModelLimitSource, ModelLimitsCache, ModelRoute,
    account_fingerprint, normalize_base_url,
};

#[test]
fn a_trailing_slash_does_not_create_a_second_route() {
    let a = ModelRoute::new("p", "https://API.Example.com/v1/", "m", Some("keychain:p"));
    let b = ModelRoute::new("p", "https://api.example.com/v1", "m", Some("keychain:p"));
    assert_eq!(a, b);
    assert_eq!(a.normalized_base_url, "https://api.example.com/v1");
    assert_eq!(
        a.key(),
        format!("p|https://api.example.com/v1|m|{}", a.account_fingerprint)
    );
}

#[test]
fn the_fingerprint_is_twelve_hex_characters_and_uses_anon() {
    let fingerprint = account_fingerprint("p", "https://api.example.com/v1", None);
    assert_eq!(fingerprint.len(), 12);
    assert!(fingerprint.chars().all(|c| c.is_ascii_hexdigit()));
    assert_ne!(
        fingerprint,
        account_fingerprint("p", "https://api.example.com/v1", Some("keychain:p"))
    );
}

#[test]
fn a_v2_entry_without_capabilities_still_parses() {
    let json = br#"{"version":2,"entries":{"r":{"catalog_window":131072,"model_max_output_tokens":8192,"input_limit":122880}}}"#;
    let document = ModelLimitsCache::parse(json).expect("v2 parses");
    let entry = document.entries.get("r").expect("entry");
    assert_eq!(entry.capabilities, CatalogCapabilities::default());
}

#[test]
fn a_capability_field_round_trips_without_a_version_bump() {
    let entry = CacheEntry {
        capabilities: CatalogCapabilities { vision: Some(true) },
        ..CacheEntry::default()
    };
    let document = ModelLimitsCache {
        version: MODEL_LIMITS_CACHE_VERSION,
        entries: [("r".to_string(), entry)].into_iter().collect(),
    };
    let encoded = document.encode().expect("encode");
    let decoded = ModelLimitsCache::parse(&encoded).expect("parse");
    assert_eq!(
        decoded.entries.get("r").expect("entry").capabilities,
        CatalogCapabilities { vision: Some(true) }
    );
}

#[test]
fn a_v2_cache_round_trips_every_resolved_and_calibration_field() {
    let mut entries = BTreeMap::new();
    entries.insert(
        "route".to_string(),
        CacheEntry {
            config_window: Some(1_000_000),
            catalog_window: Some(131_072),
            max_input_tokens: Some(131_072),
            model_max_output_tokens: 8192,
            turn_output_reservation: 8192,
            output_counts_in_window: true,
            input_limit: 131_072,
            window_source: ModelLimitSource::Catalog,
            input_source: ModelLimitSource::Catalog,
            source: ModelLimitSource::Catalog,
            fallback: false,
            observed_input_min: Some(120_000),
            observed_input_max: Some(240_000),
            estimate_ratio: 1.12,
            samples: 7,
            ..CacheEntry::default()
        },
    );
    let document = ModelLimitsCache {
        version: MODEL_LIMITS_CACHE_VERSION,
        entries,
    };
    let parsed = ModelLimitsCache::parse(&document.encode().expect("encode")).expect("parse");
    assert_eq!(parsed, document);
}

#[test]
fn a_v1_document_is_ignored() {
    let bytes = br#"{"version":1,"entries":{}}"#;
    assert_eq!(ModelLimitsCache::parse(bytes), None);
}

#[test]
fn differing_window_and_input_sources_aggregate_to_mixed() {
    assert_eq!(
        ModelLimitSource::aggregate(ModelLimitSource::Header, ModelLimitSource::Catalog),
        ModelLimitSource::Mixed
    );
    assert_eq!(
        ModelLimitSource::aggregate(ModelLimitSource::Config, ModelLimitSource::Config),
        ModelLimitSource::Config
    );
}

#[test]
fn a_path_keeps_its_case_and_a_corrupt_document_is_ignored() {
    assert_eq!(
        normalize_base_url("HTTP://API.Example.com/V1/Models//"),
        "http://api.example.com/V1/Models"
    );
    assert_eq!(normalize_base_url("api.example.com/"), "api.example.com");
    assert_eq!(
        normalize_base_url("https://User:Pass@Example.COM/v1/"),
        "https://User:Pass@example.com/v1"
    );
    assert_eq!(ModelLimitsCache::parse(b"{not json"), None);
    assert_eq!(ModelLimitsCache::parse(br#"{"entries":{}}"#), None);
}

#[test]
fn a_stored_source_is_recomputed_from_the_window_and_input_sources() {
    let bytes = br#"{
        "version": 2,
        "entries": {
            "r": {
                "window_source": "header",
                "input_source": "config",
                "source": "config"
            }
        }
    }"#;
    let parsed = ModelLimitsCache::parse(bytes).expect("parse");
    assert_eq!(
        parsed.entries.get("r").map(|entry| entry.source),
        Some(ModelLimitSource::Mixed)
    );
}

#[test]
fn an_entry_rebuilds_its_calibration_and_keeps_its_resolved_fields() {
    let entry = CacheEntry {
        config_window: Some(1_000_000),
        catalog_window: Some(131_072),
        max_input_tokens: Some(131_072),
        model_max_output_tokens: 8192,
        turn_output_reservation: 8192,
        input_limit: 131_072,
        window_source: ModelLimitSource::Catalog,
        input_source: ModelLimitSource::Catalog,
        observed_input_min: Some(120_000),
        observed_input_max: Some(240_000),
        estimate_ratio: 1.12,
        samples: 7,
        ..CacheEntry::default()
    };
    assert_eq!(entry.catalog_window, Some(131_072));
    assert_eq!(entry.input_limit, 131_072);
    assert_eq!(entry.window_source, ModelLimitSource::Catalog);
    let calibration = entry.calibration();
    assert_eq!(calibration.samples, 7);
    assert_eq!(calibration.observed_input_max, Some(240_000));
}

#[test]
fn the_cache_indexes_entries_by_route_key() {
    let route = ModelRoute::new("p", "https://api.example.com/v1", "m", None);
    let mut cache = ModelLimitsCache::empty();
    assert!(cache.get(&route).is_none());
    cache.insert(
        &route,
        CacheEntry {
            samples: 3,
            ..CacheEntry::default()
        },
    );
    assert_eq!(cache.get(&route).map(|entry| entry.samples), Some(3));
    cache.get_mut(&route).expect("entry").samples = 4;
    assert_eq!(cache.get(&route).map(|entry| entry.samples), Some(4));
}

#[test]
fn the_calibration_cell_persists_only_through_a_sink() {
    use rsia_core::context::model_limits::{
        ModelCalibration, ModelCalibrationCell, ModelCalibrationSink,
    };
    use std::sync::{Arc, Mutex};

    struct Recorder(Mutex<Vec<ModelCalibration>>);
    impl ModelCalibrationSink for Recorder {
        fn persist(&self, calibration: &ModelCalibration) {
            self.0
                .lock()
                .expect("recorder lock")
                .push(calibration.clone());
        }
    }

    let detached = ModelCalibrationCell::detached(ModelCalibration::default());
    detached.record_success(120_000, 100_000);
    assert_eq!(detached.snapshot().samples, 1);
    assert!(format!("{detached:?}").contains("has_sink: false"));

    let recorder = Arc::new(Recorder(Mutex::new(Vec::new())));
    let cell = ModelCalibrationCell::with_sink(ModelCalibration::default(), recorder.clone());
    cell.record_success(120_000, 100_000);
    cell.record_success(120_000, 100_000);
    assert_eq!(cell.snapshot().samples, 2);
    assert_eq!(recorder.0.lock().expect("recorder lock").len(), 2);
    assert!(format!("{cell:?}").contains("has_sink: true"));
}
