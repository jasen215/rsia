//! The per-session loopback proxy a `proxy` egress sandbox may reach
//! (spec 139.1).

mod approval;
mod engine;
mod registry;
mod upstream;

pub use approval::{DaemonNetworkApprover, NetworkApproval, NetworkApprover, NetworkTurnFacts};
pub use engine::{MAX_PENDING_NETWORK_APPROVALS, NetworkGrantLedger, ProxyServer, ProxyStartError};
pub use registry::{NetworkApproverGuard, ProxyHandle, SandboxProxyRegistry};
pub use upstream::ProxyEnv;
