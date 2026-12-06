//! The pure route plan (spec 124 §3, §4).
//!
//! A plan is resolved once when a turn starts: the configured candidate order
//! becomes a [`RoutePlan`] of [`RouteEntry`] values, each carrying the skip
//! reason that is decidable without a request. Nothing here reads a clock, a
//! cooldown table, or a credential; those belong to the routing layer, which
//! only filters further.

use rsia_protocol::{CandidateRef, RouteEntry, RoutePlan, RouteSkip};

use super::capabilities::{CapabilitySnapshot, resolve_effective_capabilities};
use super::schema::{AgentConfig, ModelCandidate, ModelSpec, ProviderConfig};

/// Resolve `agent`'s configured candidates against the published providers.
///
/// Returns `None` when the agent has no `route` table. The candidate order is
/// the configuration order; a candidate that cannot be attempted carries its
/// skip reason rather than being dropped, so the frozen plan still shows the
/// policy the operator wrote.
#[must_use]
pub fn plan_route(
    agent: &AgentConfig,
    providers: &[ProviderConfig],
    capabilities: &CapabilitySnapshot,
) -> Option<RoutePlan> {
    let policy = agent.route.as_ref()?;
    let entries = policy
        .candidates
        .iter()
        .map(|candidate| RouteEntry {
            candidate: CandidateRef {
                provider_id: candidate.provider_id.clone(),
                model: candidate.model.clone(),
            },
            skip: locate(
                providers,
                &agent.allowed_provider_ids,
                candidate,
                capabilities,
            ),
        })
        .collect();
    Some(RoutePlan {
        max_attempts: policy.max_attempts,
        entries,
    })
}

/// Why `candidate` cannot be attempted under `spec`, or `None` when it can.
///
/// Capability and context-window mismatches both report [`RouteSkip::Capability`]:
/// they are static facts about the model, decided before any request.
/// `capabilities` supplies the catalog facts resolved at turn start; a flag
/// that is neither declared in configuration nor named by the catalog is
/// unknown, not unsupported, so it never skips the candidate.
/// A candidate whose window is unset is attempted: `min_context_window` only
/// rejects a window the deployment actually declared.
#[must_use]
pub fn candidate_skip(
    spec: &ModelSpec,
    candidate: &ModelCandidate,
    capabilities: &CapabilitySnapshot,
) -> Option<RouteSkip> {
    let catalog = capabilities.catalog(&candidate.provider_id, &candidate.model);
    let effective = resolve_effective_capabilities(spec, catalog);
    let vision_known = spec.capabilities.is_some()
        || catalog
            .and_then(|capabilities| capabilities.vision)
            .is_some();
    for required in &candidate.required_capabilities {
        let supported = match required {
            rsia_protocol::RouteCapability::Tools => effective.tools,
            // A cold catalog pair has no fact to decide on; attempting the
            // candidate is the only way to learn one, and the provider still
            // rejects an unsupported request.
            rsia_protocol::RouteCapability::Vision if !vision_known => true,
            rsia_protocol::RouteCapability::Vision => effective.vision,
        };
        if !supported {
            return Some(RouteSkip::Capability);
        }
    }
    if candidate
        .min_context_window
        .is_some_and(|min| spec.declared_window().is_some_and(|window| window < min))
    {
        return Some(RouteSkip::Capability);
    }
    None
}

/// Find the published spec behind `candidate` and decide whether it is usable.
///
/// A validated configuration always names a published provider and model, so
/// the missing branches only guard against a plan resolved from stale memory;
/// they report [`RouteSkip::OutsideGrant`] rather than letting the candidate
/// reach an endpoint the deployment no longer publishes.
fn locate(
    providers: &[ProviderConfig],
    allowed: &[String],
    candidate: &ModelCandidate,
    capabilities: &CapabilitySnapshot,
) -> Option<RouteSkip> {
    if !allowed.is_empty() && !allowed.contains(&candidate.provider_id) {
        return Some(RouteSkip::OutsideGrant);
    }
    let Some(provider) = providers
        .iter()
        .find(|provider| provider.provider_id == candidate.provider_id)
    else {
        return Some(RouteSkip::OutsideGrant);
    };
    let Some(spec) = provider
        .models
        .iter()
        .find(|spec| spec.model == candidate.model)
    else {
        return Some(RouteSkip::OutsideGrant);
    };
    candidate_skip(spec, candidate, capabilities)
}
