//! Telegram platform surface: the HTTP seam, the Bot API client, and update
//! mapping.

pub mod adapter;
pub mod api;
pub mod event;
pub mod render;
pub mod transport;

pub use adapter::{TelegramAdapter, TelegramAdapterConfig, TelegramClient};
pub use api::{COMMANDS, TelegramApi, TelegramApiConfig, TelegramIdentity, classify_failure};
pub use event::{ParsedUpdate, parse_update};
pub use render::{
    TELEGRAM_MAX_UNITS, escape_html, telegram_html, telegram_parts, visible_text, visible_units,
};
pub use transport::{ReqwestTelegramHttp, TelegramHttp, TelegramResponse};
