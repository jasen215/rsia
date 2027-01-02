#![allow(dead_code, unused_imports)]
use rsia_core::sandbox::{DimensionState, SandboxDimensions};
use rsia_extension::SandboxEnforcement;

fn dims(
    files: DimensionState,
    network: DimensionState,
    sockets: DimensionState,
    process: DimensionState,
) -> SandboxDimensions {
    SandboxDimensions {
        files,
        network,
        sockets,
        process,
    }
}

#[test]
fn only_all_three_full_is_full() {
    use DimensionState::*;
    assert_eq!(
        dims(Full, Full, Full, Unavailable).enforcement(),
        SandboxEnforcement::Full
    );
    assert_eq!(
        dims(Full, Partial, Full, Full).enforcement(),
        SandboxEnforcement::Partial
    );
    assert_eq!(
        dims(Full, Full, Unavailable, Full).enforcement(),
        SandboxEnforcement::Partial
    );
}

#[test]
fn the_seatbelt_proxy_row_is_network_partial_and_sockets_full() {
    use rsia_core::sandbox::{BackendCapabilities, NetworkOutbound, SandboxBackend};

    let row = SandboxDimensions::for_backend(
        SandboxBackend::Seatbelt,
        BackendCapabilities {
            unshare_net: false,
            unshare_pid: false,
            network_outbound: NetworkOutbound::ProxyEndpoint,
        },
    );
    assert_eq!(row.files, DimensionState::Full);
    assert_eq!(row.network, DimensionState::Partial);
    assert_eq!(row.sockets, DimensionState::Full);
    assert_eq!(row.enforcement(), SandboxEnforcement::Partial);
}

#[test]
fn no_selected_backend_is_unavailable() {
    use DimensionState::*;
    assert_eq!(
        dims(Unavailable, Unavailable, Unavailable, Unavailable).enforcement(),
        SandboxEnforcement::Unavailable
    );
}

#[test]
fn process_never_raises_the_aggregate() {
    use DimensionState::*;
    assert_eq!(
        dims(Full, Full, Full, Unavailable).enforcement(),
        SandboxEnforcement::Full
    );
    assert_eq!(
        dims(Unavailable, Unavailable, Unavailable, Full).enforcement(),
        SandboxEnforcement::Unavailable
    );
}

#[test]
fn the_backend_capability_table_matches_spec_139_2_3() {
    use DimensionState::*;
    use rsia_core::sandbox::{BackendCapabilities, NetworkOutbound, SandboxBackend};
    let caps = |unshare_net, unshare_pid, network_outbound| BackendCapabilities {
        unshare_net,
        unshare_pid,
        network_outbound,
    };
    assert_eq!(
        SandboxDimensions::for_backend(
            SandboxBackend::Bubblewrap,
            caps(true, true, NetworkOutbound::Isolated)
        ),
        dims(Full, Full, Full, Full)
    );
    assert_eq!(
        SandboxDimensions::for_backend(
            SandboxBackend::Bubblewrap,
            caps(false, true, NetworkOutbound::Open)
        ),
        dims(Full, Unavailable, Unavailable, Full),
        "allow keeps the pid namespace"
    );
    assert_eq!(
        SandboxDimensions::for_backend(
            SandboxBackend::Bubblewrap,
            caps(false, false, NetworkOutbound::Open)
        ),
        dims(Full, Unavailable, Unavailable, Unavailable)
    );
    assert_eq!(
        SandboxDimensions::for_backend(
            SandboxBackend::Seatbelt,
            caps(false, false, NetworkOutbound::Isolated)
        ),
        dims(Full, Full, Full, Full)
    );
    assert_eq!(
        SandboxDimensions::for_backend(
            SandboxBackend::Seatbelt,
            caps(false, false, NetworkOutbound::IpOnly)
        ),
        dims(Full, Partial, Partial, Full)
    );
    assert_eq!(
        SandboxDimensions::for_backend(
            SandboxBackend::Seatbelt,
            caps(false, false, NetworkOutbound::Open)
        ),
        dims(Full, Partial, Unavailable, Full)
    );
    assert_eq!(
        SandboxDimensions::for_backend(
            SandboxBackend::None,
            caps(true, true, NetworkOutbound::Isolated)
        ),
        dims(Unavailable, Unavailable, Unavailable, Unavailable)
    );
}

#[test]
fn dimension_states_order_from_full_to_unavailable() {
    use DimensionState::{Full, Partial, Unavailable};
    assert!(Full > Partial && Partial > Unavailable);
}
