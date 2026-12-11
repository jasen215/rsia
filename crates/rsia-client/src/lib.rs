//! The RSIA client SDK: transport, handshake, requests, and notifications.

pub mod attachment;
mod client;
pub mod client_env;
mod connection;
mod error;
mod frame;
mod notify;
mod options;
mod path;
pub mod permissions;
mod resume;

pub use client::Client;
pub use error::ClientError;
pub use notify::{NotificationError, NotificationStream};
pub use options::{ConnectOptions, ConnectionState, Transport};
pub use path::default_data_root;
pub use resume::{
    PendingRequest, ReconnectPlan, ReplayWindow, ResumeClient, ResumeEventError, ResumeEvents,
    ResumeOptions, ResumeOutcome, ResumeState, ResumeStatus,
};
