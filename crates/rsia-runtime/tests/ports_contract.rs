//! The injection surface is exactly thirteen fields.

#![allow(
    clippy::too_many_arguments,
    reason = "the helper names each port field once"
)]

use rsia_core::context::turn_context::TurnBuild;
use rsia_core::turn::{AbortCell, Clock, IdSource, Meter, SessionMeter};
use rsia_protocol::{Budget, MessageId};
use rsia_runtime::{
    TurnCompaction, TurnEventSink, TurnInput, TurnInputs, TurnLog, TurnNoticeSink, TurnPorts,
    TurnSessionStore, TurnToolExecutor,
};

#[test]
fn turn_ports_has_exactly_the_thirteen_injection_points() {
    fn build<'a>(
        provider: &'a dyn rsia_extension::Provider,
        tooling: &'a dyn TurnToolExecutor,
        events: &'a dyn TurnEventSink,
        notices: &'a dyn TurnNoticeSink,
        session: &'a dyn TurnSessionStore,
        meter: &'a dyn Meter,
        session_meter: &'a dyn SessionMeter,
        clock: &'a dyn Clock,
        ids: &'a dyn IdSource,
        log: &'a dyn TurnLog,
        compaction: &'a dyn TurnCompaction,
        blobs: &'a dyn rsia_runtime::BlobReader,
        inputs: &'a dyn TurnInputs,
    ) -> TurnPorts<'a> {
        TurnPorts {
            provider,
            tooling: Some(tooling),
            events,
            notices,
            session,
            meter,
            session_meter,
            clock,
            ids,
            log,
            compaction,
            blobs,
            inputs,
        }
    }

    let _ = build;
}

#[test]
fn the_no_input_adapter_has_nothing_pending() {
    let inputs = rsia_runtime::NoTurnInputs;
    assert!(rsia_runtime::TurnInputs::take_pending(&inputs).is_empty());
}

#[test]
fn turn_input_names_the_frozen_build_and_abort_cell() {
    fn build<'a>(
        build: &'a TurnBuild,
        input_message_id: MessageId,
        abort: &'a AbortCell,
        session_budget: Budget,
    ) -> TurnInput<'a> {
        TurnInput {
            build,
            input_message_id,
            abort,
            session_budget,
            max_tool_rounds: 0,
            retry: rsia_core::config::RetryPolicy::default(),
        }
    }

    let _ = build;
}
