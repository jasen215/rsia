//! The routing layer: candidate cooldowns and the pre-delta switch (p124).

mod cooldown;
mod provider;

pub use cooldown::RouteCooldowns;
pub(crate) use provider::{CredentialState, RouteSlot, RouteState, RoutingProvider};
