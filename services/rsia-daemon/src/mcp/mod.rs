//! The daemon's MCP client host and the spawn environment it builds.

pub(crate) mod env;
mod host;
pub(crate) mod http;
mod http_sse;
pub(crate) mod methods;
pub(crate) mod oauth;
pub(crate) mod protocol;
mod provider;
pub(crate) mod result;
pub(crate) mod schema;
pub(crate) mod stdio;
pub(crate) mod tool;

pub use host::{LoginError, LoginOutcome, LoginStart, McpHost};
pub use provider::McpToolProvider;

pub(crate) use result::convert_result;
