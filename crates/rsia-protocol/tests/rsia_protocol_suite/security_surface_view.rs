//! Execution surface contract types (spec 318 §3.1).

use std::collections::BTreeSet;

use rsia_protocol::security::{
    AvailabilityStatus, BackendGuarantee, ExecutionSurfaceId, ExecutionSurfaceReport,
    GuaranteeLevel, RegistrationStatus,
};
use serde_json::json;

fn report(
    id: &str,
    registration: RegistrationStatus,
    availability: AvailabilityStatus,
    guarantee: Option<BackendGuarantee>,
    uncovered_reason: Option<&str>,
) -> ExecutionSurfaceReport {
    ExecutionSurfaceReport {
        id: ExecutionSurfaceId(id.to_owned()),
        registration,
        availability,
        guarantee,
        uncovered_reason: uncovered_reason.map(str::to_owned),
    }
}

fn guarantee(level: GuaranteeLevel, limitation: Option<&str>) -> Option<BackendGuarantee> {
    Some(BackendGuarantee {
        level,
        limitation: limitation.map(str::to_owned),
    })
}

fn registered(
    availability: AvailabilityStatus,
    guarantee: Option<BackendGuarantee>,
) -> ExecutionSurfaceReport {
    report(
        "shell",
        RegistrationStatus::Registered,
        availability,
        guarantee,
        None,
    )
}

fn unregistered(
    availability: AvailabilityStatus,
    guarantee: Option<BackendGuarantee>,
) -> ExecutionSurfaceReport {
    report(
        "cron",
        RegistrationStatus::Unregistered,
        availability,
        guarantee,
        Some("not integrated in v1"),
    )
}

#[test]
fn the_surface_contract_types_roundtrip_their_wire_names() {
    for (value, raw) in [
        (RegistrationStatus::Registered, "registered"),
        (RegistrationStatus::Unregistered, "unregistered"),
    ] {
        assert_eq!(serde_json::to_string(&value).unwrap(), format!("\"{raw}\""));
        let decoded: RegistrationStatus = serde_json::from_str(&format!("\"{raw}\"")).unwrap();
        assert_eq!(decoded, value, "{raw}");
    }
    for (value, raw) in [
        (AvailabilityStatus::Available, "available"),
        (AvailabilityStatus::Partial, "partial"),
        (AvailabilityStatus::Unavailable, "unavailable"),
    ] {
        assert_eq!(serde_json::to_string(&value).unwrap(), format!("\"{raw}\""));
        let decoded: AvailabilityStatus = serde_json::from_str(&format!("\"{raw}\"")).unwrap();
        assert_eq!(decoded, value, "{raw}");
    }
    for (value, raw) in [
        (GuaranteeLevel::Declared, "declared"),
        (GuaranteeLevel::Probed, "probed"),
        (GuaranteeLevel::Enforced, "enforced"),
    ] {
        assert_eq!(serde_json::to_string(&value).unwrap(), format!("\"{raw}\""));
        let decoded: GuaranteeLevel = serde_json::from_str(&format!("\"{raw}\"")).unwrap();
        assert_eq!(decoded, value, "{raw}");
    }

    let fs = report(
        "fs",
        RegistrationStatus::Registered,
        AvailabilityStatus::Available,
        guarantee(GuaranteeLevel::Probed, None),
        None,
    );
    let value = serde_json::to_value(&fs).unwrap();
    assert_eq!(
        value,
        json!({
            "id": "fs",
            "registration": "registered",
            "availability": "available",
            "guarantee": {"level": "probed"}
        })
    );
    let round: ExecutionSurfaceReport = serde_json::from_value(value).unwrap();
    assert_eq!(round, fs);

    let id = ExecutionSurfaceId("shell".to_owned());
    assert_eq!(serde_json::to_string(&id).unwrap(), "\"shell\"");
    let decoded: ExecutionSurfaceId = serde_json::from_str("\"shell\"").unwrap();
    assert_eq!(decoded, id);
    let mut ids = vec![
        ExecutionSurfaceId("shell".to_owned()),
        ExecutionSurfaceId("fs".to_owned()),
        ExecutionSurfaceId("computer_use".to_owned()),
    ];
    ids.sort();
    assert_eq!(
        ids,
        vec![
            ExecutionSurfaceId("computer_use".to_owned()),
            ExecutionSurfaceId("fs".to_owned()),
            ExecutionSurfaceId("shell".to_owned()),
        ]
    );
}

#[test]
fn a_surface_report_golden_is_byte_stable_and_round_trips() {
    let partial = report(
        "shell",
        RegistrationStatus::Registered,
        AvailabilityStatus::Partial,
        guarantee(
            GuaranteeLevel::Probed,
            Some("required dimensions not all full: network=partial, sockets=partial"),
        ),
        None,
    );
    let wire = concat!(
        r#"{"id":"shell","registration":"registered","availability":"partial","#,
        r#""guarantee":{"level":"probed","limitation":"required dimensions not all full: network=partial, sockets=partial"}}"#
    );
    assert_eq!(serde_json::to_string(&partial).unwrap(), wire);
    let round: ExecutionSurfaceReport = serde_json::from_str(wire).unwrap();
    assert_eq!(round, partial);

    let uncovered = report(
        "cron",
        RegistrationStatus::Unregistered,
        AvailabilityStatus::Unavailable,
        None,
        Some("not integrated in v1; full registration and boundary follow in 318.2/318.3"),
    );
    let wire = concat!(
        r#"{"id":"cron","registration":"unregistered","availability":"unavailable","#,
        r#""uncovered_reason":"not integrated in v1; full registration and boundary follow in 318.2/318.3"}"#
    );
    assert_eq!(serde_json::to_string(&uncovered).unwrap(), wire);
    let round: ExecutionSurfaceReport = serde_json::from_str(wire).unwrap();
    assert_eq!(round, uncovered);
}

#[test]
fn unknown_surface_enum_values_stay_unknown_and_fail_closed() {
    let raw = r#"{"id":"shell","registration":"future_reg","availability":"future_av","guarantee":{"level":"attested"}}"#;
    let report: ExecutionSurfaceReport =
        serde_json::from_str(raw).expect("unknown values do not reject the payload");
    assert_eq!(report.registration, RegistrationStatus::Unknown);
    assert_eq!(report.availability, AvailabilityStatus::Unknown);
    assert_eq!(
        report.guarantee.as_ref().expect("guarantee").level,
        GuaranteeLevel::Unknown
    );
    assert!(!report.registration.is_registered());
    assert!(!report.availability.is_available());
    assert!(
        !report
            .guarantee
            .as_ref()
            .expect("guarantee")
            .level
            .is_enforced()
    );
    assert!(!report.combination_is_legal());
}

#[test]
fn an_unknown_surface_id_is_kept_and_not_v1_known() {
    let raw = r#"{"id":"future_surface","registration":"registered","availability":"available","guarantee":{"level":"enforced"}}"#;
    let report: ExecutionSurfaceReport = serde_json::from_str(raw).unwrap();
    assert_eq!(report.id, ExecutionSurfaceId("future_surface".to_owned()));
    assert!(!report.id.is_v1_known());
    assert!(ExecutionSurfaceId(ExecutionSurfaceId::FS.to_owned()).is_v1_known());
    assert!(ExecutionSurfaceId(ExecutionSurfaceId::SHELL.to_owned()).is_v1_known());
}

#[test]
fn the_v1_surface_word_lists_match_the_spec() {
    assert_eq!(ExecutionSurfaceId::V1_REGISTERED, &["fs", "shell"]);
    assert_eq!(ExecutionSurfaceId::V1_UNCOVERED.len(), 13);
    let mut uncovered = ExecutionSurfaceId::V1_UNCOVERED.to_vec();
    uncovered.sort_unstable();
    let mut expected = vec![
        "cron",
        "git",
        "ssh",
        "mcp",
        "plugin",
        "skill",
        "memory",
        "provider",
        "channel",
        "subagent",
        "browser",
        "computer_use",
        "remote_workspace",
    ];
    expected.sort_unstable();
    assert_eq!(uncovered, expected);
    for id in ExecutionSurfaceId::V1_REGISTERED {
        assert!(!ExecutionSurfaceId::V1_UNCOVERED.contains(id), "{id}");
    }
    for id in [
        "sandbox_proxy",
        "isolation",
        "none",
        "process",
        "container",
        "vm",
    ] {
        assert!(!ExecutionSurfaceId::V1_REGISTERED.contains(&id));
        assert!(!ExecutionSurfaceId::V1_UNCOVERED.contains(&id));
        assert!(!ExecutionSurfaceId(id.to_owned()).is_v1_known(), "{id}");
    }
}

#[test]
fn the_legal_combination_matrix_matches_the_spec() {
    for level in [
        GuaranteeLevel::Declared,
        GuaranteeLevel::Probed,
        GuaranteeLevel::Enforced,
    ] {
        assert!(
            registered(AvailabilityStatus::Available, guarantee(level, None))
                .combination_is_legal(),
            "available {level:?}"
        );
    }
    assert!(!registered(AvailabilityStatus::Available, None).combination_is_legal());

    for level in [GuaranteeLevel::Declared, GuaranteeLevel::Probed] {
        assert!(
            registered(AvailabilityStatus::Partial, guarantee(level, Some("gap")))
                .combination_is_legal(),
            "partial {level:?}"
        );
    }
    assert!(
        !registered(
            AvailabilityStatus::Partial,
            guarantee(GuaranteeLevel::Probed, None)
        )
        .combination_is_legal()
    );
    assert!(
        !registered(
            AvailabilityStatus::Partial,
            guarantee(GuaranteeLevel::Enforced, Some("gap"))
        )
        .combination_is_legal()
    );

    assert!(
        registered(
            AvailabilityStatus::Unavailable,
            guarantee(GuaranteeLevel::Declared, Some("sandbox status unavailable"))
        )
        .combination_is_legal()
    );
    assert!(
        !registered(
            AvailabilityStatus::Unavailable,
            guarantee(GuaranteeLevel::Declared, None)
        )
        .combination_is_legal()
    );
    assert!(
        !registered(
            AvailabilityStatus::Unavailable,
            guarantee(GuaranteeLevel::Probed, None)
        )
        .combination_is_legal()
    );
    assert!(
        !registered(
            AvailabilityStatus::Unavailable,
            guarantee(GuaranteeLevel::Enforced, None)
        )
        .combination_is_legal()
    );
    assert!(!registered(AvailabilityStatus::Unavailable, None).combination_is_legal());

    assert!(unregistered(AvailabilityStatus::Unavailable, None).combination_is_legal());
    assert!(!unregistered(AvailabilityStatus::Available, None).combination_is_legal());
    assert!(
        !unregistered(
            AvailabilityStatus::Unavailable,
            guarantee(GuaranteeLevel::Declared, None)
        )
        .combination_is_legal()
    );
    let mut missing_reason = unregistered(AvailabilityStatus::Unavailable, None);
    missing_reason.uncovered_reason = None;
    assert!(!missing_reason.combination_is_legal());

    let mut leaked = registered(
        AvailabilityStatus::Available,
        guarantee(GuaranteeLevel::Probed, None),
    );
    leaked.uncovered_reason = Some("unexpected".to_owned());
    assert!(!leaked.combination_is_legal());

    assert!(
        !report(
            "shell",
            RegistrationStatus::Unknown,
            AvailabilityStatus::Unavailable,
            None,
            None
        )
        .combination_is_legal()
    );
    assert!(
        !registered(
            AvailabilityStatus::Unknown,
            guarantee(GuaranteeLevel::Declared, None)
        )
        .combination_is_legal()
    );
    assert!(
        !registered(
            AvailabilityStatus::Available,
            guarantee(GuaranteeLevel::Unknown, None)
        )
        .combination_is_legal()
    );
}

#[test]
fn a_v1_surface_report_carries_no_evidence_reference_fields() {
    let full = report(
        "shell",
        RegistrationStatus::Registered,
        AvailabilityStatus::Partial,
        guarantee(GuaranteeLevel::Probed, Some("gap")),
        None,
    );
    let value = serde_json::to_value(&full).unwrap();
    let keys: BTreeSet<&str> = value
        .as_object()
        .expect("report object")
        .keys()
        .map(String::as_str)
        .collect();
    let allowed = BTreeSet::from([
        "id",
        "registration",
        "availability",
        "guarantee",
        "uncovered_reason",
    ]);
    assert!(keys.is_subset(&allowed), "{keys:?}");
    let guarantee_keys: BTreeSet<&str> = value["guarantee"]
        .as_object()
        .expect("guarantee object")
        .keys()
        .map(String::as_str)
        .collect();
    let allowed_guarantee = BTreeSet::from(["level", "limitation"]);
    assert!(guarantee_keys.is_subset(&allowed_guarantee));
    let text = serde_json::to_string(&full).unwrap();
    for word in [
        "evidence_refs",
        "evidence",
        "attested",
        "grandfathered",
        "denied",
        "measured",
    ] {
        assert!(!text.contains(word), "{word} in {text}");
    }
}

#[test]
fn an_old_surface_report_payload_still_decodes_after_v4_additions() {
    let raw = concat!(
        r#"{"id":"fs","registration":"registered","availability":"available","#,
        r#""guarantee":{"level":"attested","evidence_refs":[]},"evidence_refs":[]}"#
    );
    let report: ExecutionSurfaceReport =
        serde_json::from_str(raw).expect("unknown extra fields are ignored");
    assert_eq!(report.registration, RegistrationStatus::Registered);
    assert_eq!(
        report.guarantee.as_ref().expect("guarantee").level,
        GuaranteeLevel::Unknown
    );
    let raw = r#"{"id":"git","registration":"grandfathered","availability":"denied"}"#;
    let report: ExecutionSurfaceReport = serde_json::from_str(raw).unwrap();
    assert_eq!(report.registration, RegistrationStatus::Unknown);
    assert_eq!(report.availability, AvailabilityStatus::Unknown);
    assert_eq!(report.guarantee, None);
}
