//! Feishu platform surface: card JSON, event parsing, the long-connection
//! adapter, and the transport.

pub mod adapter;
pub mod api;
pub mod card;
pub mod event;
pub mod frame;
pub mod transport;
pub mod ws;

pub use adapter::{FeishuAdapter, FeishuAdapterConfig, FeishuClient};
pub use api::{FeishuApi, FeishuApiConfig, WsEndpoint, classify_failure};
pub use transport::{FeishuHttp, HttpResponse, ReqwestHttp};
pub use ws::{FeishuSocket, TungsteniteSocket, WsConnection};
