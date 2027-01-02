//! The v1 minimal execution surface registry (spec 318 §3.1, AC-1/AC-3/AC-4/AC-5).

use rsia_core::security::{
    NOT_INTEGRATED_V1_REASON, RegistryIntegrityError, v1_registration, v1_surface_reports,
    validate_v1_registry,
};
use rsia_protocol::Timestamp;
use rsia_protocol::methods::views::{
    EnforcementView, SandboxBackendView, SandboxDimensionsView, SandboxPreferenceView,
    SandboxStatusView,
};
use rsia_protocol::security::{
    AvailabilityStatus, BackendGuarantee, ExecutionSurfaceId, ExecutionSurfaceReport,
    GuaranteeLevel, RegistrationStatus,
};

const FS_LIMITATION: &str = "in-process directory handles and path checks; no OS-level enforcement";
const SHELL_DEPLOYMENT_BOUNDARY: &str = "boundary established by the deployment, not rsia";
const SHELL_NO_KERNEL_POINT: &str = "no OS-kernel enforcement point selected";
const SHELL_HOST_POSTURE: &str =
    "local operator host posture: commands run as the daemon user without an OS sandbox";

#[allow(clippy::too_many_arguments)]
fn view(
    selected: SandboxBackendView,
    enforcement: EnforcementView,
    files: EnforcementView,
    network: EnforcementView,
    sockets: EnforcementView,
) -> SandboxStatusView {
    SandboxStatusView {
        requested: SandboxPreferenceView::Auto,
        selected,
        enforcement,
        dimensions: SandboxDimensionsView {
            files,
            network,
            sockets,
            process: EnforcementView::Full,
        },
        fallback: false,
        reasons: vec!["selftest_passed".to_owned(), "covers_shell_only".to_owned()],
        abi: None,
        network_egress: None,
        network_proxy: None,
        scratch_tmp: None,
        read_scope: None,
        probed_at: Timestamp::from_millis(0),
    }
}

fn row<'a>(reports: &'a [ExecutionSurfaceReport], id: &str) -> &'a ExecutionSurfaceReport {
    reports
        .iter()
        .find(|report| report.id.0 == id)
        .unwrap_or_else(|| panic!("{id} row"))
}

fn row_mut<'a>(
    reports: &'a mut [ExecutionSurfaceReport],
    id: &str,
) -> &'a mut ExecutionSurfaceReport {
    reports
        .iter_mut()
        .find(|report| report.id.0 == id)
        .unwrap_or_else(|| panic!("{id} row"))
}

fn shell(reports: &[ExecutionSurfaceReport]) -> &ExecutionSurfaceReport {
    row(reports, ExecutionSurfaceId::SHELL)
}

fn level(report: &ExecutionSurfaceReport) -> GuaranteeLevel {
    report.guarantee.as_ref().expect("guarantee").level
}

fn limitation(report: &ExecutionSurfaceReport) -> Option<&str> {
    report
        .guarantee
        .as_ref()
        .and_then(|guarantee| guarantee.limitation.as_deref())
}

fn shell_availability(enforcement: EnforcementView) -> AvailabilityStatus {
    match enforcement {
        EnforcementView::Full => AvailabilityStatus::Available,
        EnforcementView::Partial => AvailabilityStatus::Partial,
        EnforcementView::Unavailable => AvailabilityStatus::Unavailable,
    }
}

#[test]
fn the_v1_registry_lists_fs_and_shell_registered_and_the_thirteen_uncovered_rows() {
    let reports = v1_surface_reports(None, false);
    assert_eq!(reports.len(), 15);
    let fs = row(&reports, ExecutionSurfaceId::FS);
    assert_eq!(fs.registration, RegistrationStatus::Registered);
    assert_eq!(fs.availability, AvailabilityStatus::Available);
    assert_eq!(level(fs), GuaranteeLevel::Probed);
    assert_eq!(limitation(fs), Some(FS_LIMITATION));
    assert_eq!(fs.uncovered_reason, None);

    let shell = shell(&reports);
    assert_eq!(shell.registration, RegistrationStatus::Registered);
    assert_eq!(shell.availability, AvailabilityStatus::Unavailable);
    assert_eq!(level(shell), GuaranteeLevel::Declared);
    assert_eq!(limitation(shell), Some("sandbox status unavailable"));
    assert_eq!(shell.uncovered_reason, None);

    let uncovered: Vec<&str> = reports
        .iter()
        .filter(|report| report.registration == RegistrationStatus::Unregistered)
        .map(|report| report.id.0.as_str())
        .collect();
    let mut expected = ExecutionSurfaceId::V1_UNCOVERED.to_vec();
    expected.sort_unstable();
    let mut actual = uncovered.clone();
    actual.sort_unstable();
    assert_eq!(actual, expected);
    for report in reports
        .iter()
        .filter(|report| report.registration == RegistrationStatus::Unregistered)
    {
        assert_eq!(report.availability, AvailabilityStatus::Unavailable);
        assert_eq!(report.guarantee, None);
        assert_eq!(
            report.uncovered_reason.as_deref(),
            Some(NOT_INTEGRATED_V1_REASON)
        );
    }
}

#[test]
fn the_v1_registry_is_sorted_and_excludes_proxy_and_isolation() {
    let reports = v1_surface_reports(
        Some(&view(
            SandboxBackendView::Seatbelt,
            EnforcementView::Full,
            EnforcementView::Full,
            EnforcementView::Full,
            EnforcementView::Full,
        )),
        false,
    );
    let ids: Vec<&str> = reports.iter().map(|report| report.id.0.as_str()).collect();
    assert_eq!(
        ids,
        vec![
            "browser",
            "channel",
            "computer_use",
            "cron",
            "fs",
            "git",
            "mcp",
            "memory",
            "plugin",
            "provider",
            "remote_workspace",
            "shell",
            "skill",
            "ssh",
            "subagent",
        ]
    );
    for forbidden in [
        "sandbox_proxy",
        "isolation",
        "none",
        "process",
        "container",
        "vm",
    ] {
        assert!(!ids.contains(&forbidden), "{forbidden}");
    }
    assert!(ids.iter().position(|id| *id == "fs") < ids.iter().position(|id| *id == "git"));
    assert!(ids.iter().position(|id| *id == "shell") < ids.iter().position(|id| *id == "skill"));
}

#[test]
fn fs_is_available_probed_and_independent_of_the_sandbox_probe() {
    let mut views: Vec<Option<SandboxStatusView>> = vec![None];
    for selected in [
        SandboxBackendView::Seatbelt,
        SandboxBackendView::Bubblewrap,
        SandboxBackendView::None,
    ] {
        for enforcement in [
            EnforcementView::Full,
            EnforcementView::Partial,
            EnforcementView::Unavailable,
        ] {
            views.push(Some(view(
                selected,
                enforcement,
                enforcement,
                enforcement,
                enforcement,
            )));
        }
    }
    for sandbox in &views {
        let reports = v1_surface_reports(sandbox.as_ref(), false);
        let fs = row(&reports, ExecutionSurfaceId::FS);
        assert_eq!(fs.registration, RegistrationStatus::Registered);
        assert_eq!(fs.availability, AvailabilityStatus::Available);
        assert_eq!(level(fs), GuaranteeLevel::Probed);
        assert_ne!(level(fs), GuaranteeLevel::Enforced);
        assert_eq!(limitation(fs), Some(FS_LIMITATION));
        assert!(fs.combination_is_legal());
    }
}

#[test]
fn shell_availability_is_the_same_source_as_sandbox_enforcement() {
    for selected in [
        SandboxBackendView::Seatbelt,
        SandboxBackendView::Bubblewrap,
        SandboxBackendView::None,
    ] {
        for enforcement in [
            EnforcementView::Full,
            EnforcementView::Partial,
            EnforcementView::Unavailable,
        ] {
            let sandbox = view(selected, enforcement, enforcement, enforcement, enforcement);
            let reports = v1_surface_reports(Some(&sandbox), false);
            let shell = shell(&reports);
            assert_eq!(
                shell.availability,
                shell_availability(enforcement),
                "{selected:?} {enforcement:?}"
            );
            assert_eq!(shell.registration, RegistrationStatus::Registered);
        }
    }
}

#[test]
fn shell_is_enforced_only_with_an_os_kernel_point_and_all_required_dimensions_full() {
    let backends = [
        SandboxBackendView::Seatbelt,
        SandboxBackendView::Bubblewrap,
        SandboxBackendView::Landlock,
        SandboxBackendView::Firejail,
        SandboxBackendView::Docker,
        SandboxBackendView::DockerRuntime,
        SandboxBackendView::None,
    ];
    let dimension_sets = [
        (
            EnforcementView::Full,
            EnforcementView::Full,
            EnforcementView::Full,
        ),
        (
            EnforcementView::Partial,
            EnforcementView::Full,
            EnforcementView::Full,
        ),
        (
            EnforcementView::Full,
            EnforcementView::Unavailable,
            EnforcementView::Full,
        ),
        (
            EnforcementView::Full,
            EnforcementView::Full,
            EnforcementView::Partial,
        ),
    ];
    for backend in backends {
        for enforcement in [
            EnforcementView::Full,
            EnforcementView::Partial,
            EnforcementView::Unavailable,
        ] {
            for (files, network, sockets) in dimension_sets {
                let sandbox = view(backend, enforcement, files, network, sockets);
                let reports = v1_surface_reports(Some(&sandbox), false);
                let shell = shell(&reports);
                let expected_enforced = matches!(
                    backend,
                    SandboxBackendView::Seatbelt | SandboxBackendView::Bubblewrap
                ) && enforcement == EnforcementView::Full
                    && files == EnforcementView::Full
                    && network == EnforcementView::Full
                    && sockets == EnforcementView::Full;
                assert_eq!(
                    level(shell) == GuaranteeLevel::Enforced,
                    expected_enforced,
                    "{backend:?} {enforcement:?} {files:?} {network:?} {sockets:?}"
                );
                if expected_enforced {
                    assert_eq!(limitation(shell), None);
                }
            }
        }
    }

    for backend in [SandboxBackendView::Seatbelt, SandboxBackendView::Bubblewrap] {
        let mut full = view(
            backend,
            EnforcementView::Full,
            EnforcementView::Full,
            EnforcementView::Full,
            EnforcementView::Full,
        );
        full.dimensions.process = EnforcementView::Unavailable;
        let reports = v1_surface_reports(Some(&full), false);
        assert_eq!(level(shell(&reports)), GuaranteeLevel::Enforced);

        let mut partial = view(
            backend,
            EnforcementView::Partial,
            EnforcementView::Full,
            EnforcementView::Partial,
            EnforcementView::Partial,
        );
        partial.dimensions.process = EnforcementView::Unavailable;
        let reports = v1_surface_reports(Some(&partial), false);
        assert_ne!(level(shell(&reports)), GuaranteeLevel::Enforced);
        partial.dimensions.process = EnforcementView::Full;
        let reports = v1_surface_reports(Some(&partial), false);
        assert_ne!(level(shell(&reports)), GuaranteeLevel::Enforced);
    }
}

#[test]
fn the_shell_guarantee_is_not_derivable_from_enforcement_alone() {
    let seatbelt = v1_surface_reports(
        Some(&view(
            SandboxBackendView::Seatbelt,
            EnforcementView::Full,
            EnforcementView::Full,
            EnforcementView::Full,
            EnforcementView::Full,
        )),
        false,
    );
    let docker = v1_surface_reports(
        Some(&view(
            SandboxBackendView::DockerRuntime,
            EnforcementView::Full,
            EnforcementView::Full,
            EnforcementView::Full,
            EnforcementView::Full,
        )),
        false,
    );
    let none = v1_surface_reports(
        Some(&view(
            SandboxBackendView::None,
            EnforcementView::Full,
            EnforcementView::Full,
            EnforcementView::Full,
            EnforcementView::Full,
        )),
        false,
    );
    assert_eq!(level(shell(&seatbelt)), GuaranteeLevel::Enforced);
    assert_eq!(limitation(shell(&seatbelt)), None);
    assert_eq!(level(shell(&docker)), GuaranteeLevel::Declared);
    assert_eq!(limitation(shell(&docker)), Some(SHELL_DEPLOYMENT_BOUNDARY));
    assert_eq!(level(shell(&none)), GuaranteeLevel::Probed);
    assert_eq!(limitation(shell(&none)), Some(SHELL_NO_KERNEL_POINT));
    assert_ne!(level(shell(&seatbelt)), level(shell(&docker)));
    assert_ne!(level(shell(&seatbelt)), level(shell(&none)));
    assert_ne!(level(shell(&docker)), level(shell(&none)));
}

#[test]
fn every_v1_report_satisfies_the_legal_combination_table() {
    let mut views: Vec<Option<SandboxStatusView>> = vec![None];
    for backend in [
        SandboxBackendView::Seatbelt,
        SandboxBackendView::Bubblewrap,
        SandboxBackendView::DockerRuntime,
        SandboxBackendView::None,
    ] {
        for enforcement in [
            EnforcementView::Full,
            EnforcementView::Partial,
            EnforcementView::Unavailable,
        ] {
            views.push(Some(view(
                backend,
                enforcement,
                enforcement,
                enforcement,
                enforcement,
            )));
        }
    }
    for sandbox in &views {
        let reports = v1_surface_reports(sandbox.as_ref(), false);
        for report in &reports {
            assert!(report.combination_is_legal(), "{}: {report:?}", report.id.0);
            if report.availability == AvailabilityStatus::Partial {
                assert!(limitation(report).is_some(), "{}", report.id.0);
            }
        }
    }
}

#[test]
fn the_v1_report_never_contains_unknown_values() {
    let mut views: Vec<Option<SandboxStatusView>> = vec![None];
    for backend in [
        SandboxBackendView::Seatbelt,
        SandboxBackendView::Bubblewrap,
        SandboxBackendView::DockerRuntime,
        SandboxBackendView::None,
    ] {
        for enforcement in [
            EnforcementView::Full,
            EnforcementView::Partial,
            EnforcementView::Unavailable,
        ] {
            views.push(Some(view(
                backend,
                enforcement,
                enforcement,
                enforcement,
                enforcement,
            )));
        }
    }
    for sandbox in &views {
        let reports = v1_surface_reports(sandbox.as_ref(), false);
        for report in &reports {
            assert_ne!(report.registration, RegistrationStatus::Unknown);
            assert_ne!(report.availability, AvailabilityStatus::Unknown);
            if let Some(guarantee) = report.guarantee.as_ref() {
                assert_ne!(guarantee.level, GuaranteeLevel::Unknown);
            }
            let wire = serde_json::to_string(report).unwrap();
            assert!(!wire.contains("\"unknown\""), "{wire}");
            let round: ExecutionSurfaceReport = serde_json::from_str(&wire).unwrap();
            assert_eq!(&round, report);
        }
    }
}

#[test]
fn an_absent_sandbox_view_reports_shell_unavailable_declared_with_limitation() {
    let reports = v1_surface_reports(None, false);
    let shell = shell(&reports);
    assert_eq!(shell.availability, AvailabilityStatus::Unavailable);
    assert_eq!(level(shell), GuaranteeLevel::Declared);
    assert_eq!(limitation(shell), Some("sandbox status unavailable"));
    assert_eq!(shell.uncovered_reason, None);
    assert!(shell.combination_is_legal());
}

#[test]
fn the_v1_registry_ignores_writable_state_and_rejects_tampering() {
    let base = v1_surface_reports(None, false);
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("surfaces.json"),
        r#"[{"id":"evil","registration":"registered"}]"#,
    )
    .unwrap();
    std::fs::write(dir.path().join("config.toml"), "[security.surfaces]\n").unwrap();
    std::fs::create_dir_all(dir.path().join("security")).unwrap();
    std::fs::write(
        dir.path().join("security/surfaces.toml"),
        "shell = \"registered\"\n",
    )
    .unwrap();

    let after = v1_surface_reports(None, false);
    assert_eq!(after, base);
    validate_v1_registry(&after).unwrap();
    validate_v1_registry(&v1_surface_reports(
        Some(&view(
            SandboxBackendView::Seatbelt,
            EnforcementView::Full,
            EnforcementView::Full,
            EnforcementView::Full,
            EnforcementView::Full,
        )),
        false,
    ))
    .unwrap();

    let mut flipped = base.clone();
    row_mut(&mut flipped, ExecutionSurfaceId::FS).registration = RegistrationStatus::Unregistered;
    assert_eq!(
        validate_v1_registry(&flipped),
        Err(RegistryIntegrityError::WrongRegistration(
            ExecutionSurfaceId("fs".to_owned())
        ))
    );

    let mut unknown = base.clone();
    row_mut(&mut unknown, "cron").id = ExecutionSurfaceId("cron_future".to_owned());
    assert_eq!(
        validate_v1_registry(&unknown),
        Err(RegistryIntegrityError::UnknownId(ExecutionSurfaceId(
            "cron_future".to_owned()
        )))
    );

    let mut missing = base.clone();
    missing.remove(3);
    assert_eq!(
        validate_v1_registry(&missing),
        Err(RegistryIntegrityError::RowCount {
            expected: 15,
            found: 14
        })
    );

    let mut swapped = base.clone();
    swapped.swap(0, 1);
    assert_eq!(
        validate_v1_registry(&swapped),
        Err(RegistryIntegrityError::Unsorted { at: 1 })
    );

    let mut duplicated = base.clone();
    let duplicate = duplicated[2].clone();
    duplicated[1] = duplicate;
    assert_eq!(
        validate_v1_registry(&duplicated),
        Err(RegistryIntegrityError::Duplicate(ExecutionSurfaceId(
            "computer_use".to_owned()
        )))
    );

    let mut illegal = base.clone();
    let fs = row_mut(&mut illegal, ExecutionSurfaceId::FS);
    fs.availability = AvailabilityStatus::Partial;
    fs.guarantee = Some(BackendGuarantee {
        level: GuaranteeLevel::Enforced,
        limitation: None,
    });
    assert_eq!(
        validate_v1_registry(&illegal),
        Err(RegistryIntegrityError::IllegalCombination(
            ExecutionSurfaceId("fs".to_owned())
        ))
    );
}

#[test]
fn a_partial_shell_reports_its_dimension_gap() {
    let sandbox = view(
        SandboxBackendView::Seatbelt,
        EnforcementView::Partial,
        EnforcementView::Full,
        EnforcementView::Partial,
        EnforcementView::Partial,
    );
    let reports = v1_surface_reports(Some(&sandbox), false);
    let shell = shell(&reports);
    assert_eq!(shell.availability, AvailabilityStatus::Partial);
    assert_eq!(level(shell), GuaranteeLevel::Probed);
    assert_eq!(
        limitation(shell),
        Some("required dimensions not all full: network=partial, sockets=partial")
    );
    assert!(shell.combination_is_legal());
}

#[test]
fn an_unprobed_shell_names_the_missing_probe() {
    let mut unprobed = view(
        SandboxBackendView::None,
        EnforcementView::Unavailable,
        EnforcementView::Unavailable,
        EnforcementView::Unavailable,
        EnforcementView::Unavailable,
    );
    unprobed.reasons = vec!["not_probed".to_owned(), "covers_shell_only".to_owned()];
    let reports = v1_surface_reports(Some(&unprobed), false);
    let shell_report = shell(&reports);
    assert_eq!(level(shell_report), GuaranteeLevel::Declared);
    assert_eq!(
        limitation(shell_report),
        Some("no sandbox probe has run yet")
    );

    let mut pending = unprobed.clone();
    pending.reasons = vec![
        "selftest_pending".to_owned(),
        "auto_none".to_owned(),
        "covers_shell_only".to_owned(),
    ];
    let reports = v1_surface_reports(Some(&pending), false);
    assert_eq!(
        limitation(shell(&reports)),
        Some("no sandbox probe has run yet")
    );

    let mut failed = unprobed.clone();
    failed.reasons = vec![
        "launcher_missing: bwrap".to_owned(),
        "covers_shell_only".to_owned(),
    ];
    let reports = v1_surface_reports(Some(&failed), false);
    assert_eq!(
        limitation(shell(&reports)),
        Some("sandbox backend unavailable")
    );

    let mut failed_self_test = pending.clone();
    failed_self_test.reasons = vec![
        "selftest_pending".to_owned(),
        "selftest_failed: seatbelt".to_owned(),
        "covers_shell_only".to_owned(),
    ];
    let reports = v1_surface_reports(Some(&failed_self_test), false);
    assert_eq!(
        limitation(shell(&reports)),
        Some("sandbox backend unavailable")
    );
}

#[test]
fn a_docker_runtime_shell_is_declared_not_enforced() {
    let sandbox = view(
        SandboxBackendView::DockerRuntime,
        EnforcementView::Full,
        EnforcementView::Full,
        EnforcementView::Full,
        EnforcementView::Full,
    );
    let reports = v1_surface_reports(Some(&sandbox), false);
    let shell = shell(&reports);
    assert_eq!(shell.availability, AvailabilityStatus::Available);
    assert_eq!(level(shell), GuaranteeLevel::Declared);
    assert_eq!(limitation(shell), Some(SHELL_DEPLOYMENT_BOUNDARY));
    assert_ne!(level(shell), GuaranteeLevel::Enforced);
    assert!(shell.combination_is_legal());
}

#[test]
fn v1_registration_defaults_unknown_ids_to_unregistered() {
    for id in ExecutionSurfaceId::V1_REGISTERED {
        assert_eq!(
            v1_registration(&ExecutionSurfaceId((*id).to_owned())),
            RegistrationStatus::Registered,
            "{id}"
        );
    }
    for id in ExecutionSurfaceId::V1_UNCOVERED {
        assert_eq!(
            v1_registration(&ExecutionSurfaceId((*id).to_owned())),
            RegistrationStatus::Unregistered,
            "{id}"
        );
    }
    assert_eq!(
        v1_registration(&ExecutionSurfaceId("future_surface".to_owned())),
        RegistrationStatus::Unregistered
    );
}

#[test]
fn a_host_posture_shell_reports_declared_and_never_enforced() {
    let full = view(
        SandboxBackendView::Seatbelt,
        EnforcementView::Full,
        EnforcementView::Full,
        EnforcementView::Full,
        EnforcementView::Full,
    );
    let host = v1_surface_reports(Some(&full), true);
    assert_eq!(host.len(), 15);
    let shell_row = shell(&host);
    assert_eq!(shell_row.registration, RegistrationStatus::Registered);
    assert_eq!(shell_row.availability, AvailabilityStatus::Available);
    assert_eq!(level(shell_row), GuaranteeLevel::Declared);
    assert_eq!(limitation(shell_row), Some(SHELL_HOST_POSTURE));
    assert!(shell_row.combination_is_legal());
    assert_eq!(
        row(&host, ExecutionSurfaceId::FS),
        row(
            &v1_surface_reports(Some(&full), false),
            ExecutionSurfaceId::FS
        )
    );
    let uncovered = |reports: &[ExecutionSurfaceReport]| -> Vec<ExecutionSurfaceReport> {
        reports
            .iter()
            .filter(|report| report.registration == RegistrationStatus::Unregistered)
            .cloned()
            .collect()
    };
    assert_eq!(uncovered(&host).len(), 13);
    assert_eq!(
        uncovered(&host),
        uncovered(&v1_surface_reports(Some(&full), false))
    );

    let no_view = v1_surface_reports(None, true);
    let shell_row = shell(&no_view);
    assert_eq!(shell_row.availability, AvailabilityStatus::Available);
    assert_eq!(level(shell_row), GuaranteeLevel::Declared);
    assert_eq!(limitation(shell_row), Some(SHELL_HOST_POSTURE));
    assert!(shell_row.combination_is_legal());

    let sandboxed = v1_surface_reports(Some(&full), false);
    let shell_row = shell(&sandboxed);
    assert_eq!(shell_row.availability, AvailabilityStatus::Available);
    assert_eq!(level(shell_row), GuaranteeLevel::Enforced);
    assert_eq!(limitation(shell_row), None);
}
