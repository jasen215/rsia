//! The fixed model-visible sandbox text (spec 53 §4.4).
//!
//! This text belongs to the snapshot `PolicyContext` segment only. It must
//! never enter [`crate::context::turn_context::builtin::SAFETY_PREAMBLE`] or
//! [`crate::context::turn_context::builtin::BASE_PROMPT`], because those feed
//! the prompt-input hash and are frozen.

use super::{DimensionState, NetworkEgress, SandboxBackend, SandboxFacts};

/// The fixed guidance a model sees when a sandbox is in force.
///
/// It is a constant rather than a format string: the wording is part of the
/// policy contract, and a denial is a moment where improvisation is exactly
/// what the runtime does not want.
pub const SANDBOX_DENIAL_GUIDANCE: &str = "- If the sandbox denies a command, choose a different command or tell the user; do not try to bypass the sandbox.";

/// The guidance when egress is explicitly allowed.
///
/// A failed connection is then a host or network failure, not a sandbox
/// denial, and bypassing the sandbox is still forbidden.
pub const SANDBOX_NETWORK_GUIDANCE: &str = "- If a connection fails, it is a host or network failure, not a sandbox denial. Do not report that the sandbox blocked the command and do not try to bypass the sandbox.";

/// The guidance when egress is confined to the proxy allowlist.
///
/// A blocked connection here is a policy denial, not a network failure, and
/// bypassing the sandbox is still forbidden.
pub const SANDBOX_PROXY_GUIDANCE: &str = "- If a connection is blocked by the sandbox network policy, it is a policy denial, not a network failure. Do not try to bypass the sandbox.";

/// The policy block's sandbox line for one resolved [`SandboxFacts`].
///
/// The line states files and network as two independent axes. Files are
/// `isolated` exactly when the report's measured `files` dimension is `Full`;
/// network is `isolated` exactly when egress is `deny`. It also names the
/// selected backend and the one boundary the model must not overstate: the
/// sandbox covers shell commands only.
#[must_use]
pub fn sandbox_block(facts: &SandboxFacts) -> String {
    if facts.backend == SandboxBackend::DockerRuntime {
        return format!(
            "- sandbox: {}; files: not isolated by rsia; network: not isolated by rsia; \
             backend: docker_runtime (boundary established by the deployment); covers shell only",
            facts.mode.as_str()
        );
    }
    let files = if facts.files == DimensionState::Full {
        "isolated"
    } else {
        "not isolated"
    };
    let network = match facts.network_egress {
        NetworkEgress::Deny => "isolated",
        NetworkEgress::Allow => "not isolated (policy: allow)",
        NetworkEgress::Proxy => {
            return format!(
                "- sandbox: {}; files: {files}; network: restricted to a proxy allowlist ({} hosts); backend: {}; covers shell only",
                facts.mode.as_str(),
                facts.proxy_hosts.unwrap_or(0),
                facts.backend.as_str(),
            );
        }
    };
    format!(
        "- sandbox: {}; files: {files}; network: {network}; backend: {}; covers shell only",
        facts.mode.as_str(),
        facts.backend.as_str(),
    )
}
