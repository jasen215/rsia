//! The p65 compaction adapter (spec 44.2 §3.3).

use rsia_core::context::compaction::{CompactionError, TriggerPoint};
use rsia_core::turn::{AbortCell, Clock, IdSource, Meter, SessionBudgetDimension, SessionMeter};
use rsia_extension::{Provider, SeamFuture};
use rsia_protocol::{Budget, TurnId};
use rsia_runtime::{
    CompactionOutcome, CompactionRequest, TurnCompaction, TurnEventSink, TurnLog, TurnSessionStore,
};

use super::compaction::{CompactionDeps, CompactionOutcome as ServiceOutcome, CompactionService};

/// Exposes the daemon compaction service through the runtime port.
pub struct DaemonCompaction<'a> {
    service: &'a CompactionService,
    events: &'a dyn TurnSessionStore,
    meter: &'a dyn Meter,
    session_budget: Option<(Budget, &'a dyn SessionMeter)>,
    provider: &'a dyn Provider,
    abort: &'a AbortCell,
    clock: &'a dyn Clock,
    ids: &'a dyn IdSource,
    log: &'a dyn TurnLog,
    blobs: &'a dyn rsia_runtime::BlobReader,
}

impl<'a> DaemonCompaction<'a> {
    /// Bind the adapter to one turn's ports.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        service: &'a CompactionService,
        events: &'a dyn TurnSessionStore,
        meter: &'a dyn Meter,
        provider: &'a dyn Provider,
        abort: &'a AbortCell,
        clock: &'a dyn Clock,
        ids: &'a dyn IdSource,
        log: &'a dyn TurnLog,
        blobs: &'a dyn rsia_runtime::BlobReader,
    ) -> Self {
        Self {
            service,
            events,
            meter,
            session_budget: None,
            provider,
            abort,
            clock,
            ids,
            log,
            blobs,
        }
    }
    pub(crate) fn with_session_budget(
        mut self,
        limits: Budget,
        meter: &'a dyn SessionMeter,
    ) -> Self {
        if SessionBudgetDimension::ALERTABLE
            .iter()
            .any(|dimension| dimension.limit(&limits) > 0)
        {
            self.session_budget = Some((limits, meter));
        }
        self
    }
}

impl TurnCompaction for DaemonCompaction<'_> {
    fn threshold(&self, effective_total: u64) -> Result<Option<u64>, CompactionError> {
        self.service
            .policy()
            .trigger_threshold(effective_total, effective_total)
            .map(Some)
    }

    fn claim_overflow(&self, turn: TurnId) -> bool {
        self.service.claim_overflow(turn)
    }

    fn finish_turn(&self, turn: TurnId) {
        self.service.finish_turn(turn);
    }

    fn compact<'a>(
        &'a self,
        request: CompactionRequest<'a>,
        sink: &'a dyn TurnEventSink,
    ) -> SeamFuture<'a, Result<CompactionOutcome, CompactionError>> {
        Box::pin(async move {
            let deps = CompactionDeps {
                events: self.events,
                sink,
                meter: self.meter,
                session_budget: self.session_budget,
                provider: self.provider,
                abort: self.abort,
                clock: self.clock,
                ids: self.ids,
                log: self.log,
                blobs: self.blobs,
            };
            let trigger_point: TriggerPoint = request.trigger_point;
            match self
                .service
                .compact(
                    &deps,
                    request.build,
                    request.trigger,
                    trigger_point,
                    request.tokens_before,
                    request.effective_total,
                    request.output_cap,
                    request.goal.as_ref(),
                )
                .await
            {
                Ok(ServiceOutcome::Written(result)) => Ok(CompactionOutcome::Written(result)),
                Ok(ServiceOutcome::AlreadyApplied(result)) => {
                    Ok(CompactionOutcome::AlreadyApplied(result))
                }
                Ok(ServiceOutcome::Skipped(error)) => Ok(CompactionOutcome::Skipped(error)),
                Err(error) => Err(error),
            }
        })
    }
}
