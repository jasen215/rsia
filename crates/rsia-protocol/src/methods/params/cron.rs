//! Cron method parameters (p130 §3.3).

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::methods::common::{Cursor, Field};
use crate::{
    CronDelivery, CronJobId, CronJobStatus, CronPayload, CronPayloadKind, CronRule, CronRunMode,
    DomainError, ErrorCode, SessionId,
};

use super::Params;

/// The largest page the cron methods accept.
pub const MAX_CRON_PAGE_LIMIT: u32 = 100;

/// `cron.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CronListParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<CronJobStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_kind: Option<CronPayloadKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<Cursor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

impl Params for CronListParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "status",
            required: false,
        },
        Field {
            name: "payload_kind",
            required: false,
        },
        Field {
            name: "session_id",
            required: false,
        },
        Field {
            name: "cursor",
            required: false,
        },
        Field {
            name: "limit",
            required: false,
        },
    ];

    fn validate(&self) -> Result<(), DomainError> {
        check_limit(self.limit)
    }
}

/// `cron.get`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CronGetParams {
    pub id: CronJobId,
}

impl Params for CronGetParams {
    const FIELDS: &'static [Field] = &[Field {
        name: "id",
        required: true,
    }];
}

/// `cron.create`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CronCreateParams {
    pub title: String,
    pub payload: CronPayload,
    pub rule: CronRule,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery: Option<CronDelivery>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<SessionId>,
}

impl Params for CronCreateParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "title",
            required: true,
        },
        Field {
            name: "payload",
            required: true,
        },
        Field {
            name: "rule",
            required: true,
        },
        Field {
            name: "delivery",
            required: false,
        },
        Field {
            name: "session_id",
            required: false,
        },
    ];
}

/// `cron.update`: a compare-and-swap over the given fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CronUpdateParams {
    pub id: CronJobId,
    pub expected_revision: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<CronPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<CronRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery: Option<CronDelivery>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<CronJobStatus>,
}

impl Params for CronUpdateParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "id",
            required: true,
        },
        Field {
            name: "expected_revision",
            required: true,
        },
        Field {
            name: "title",
            required: false,
        },
        Field {
            name: "payload",
            required: false,
        },
        Field {
            name: "rule",
            required: false,
        },
        Field {
            name: "delivery",
            required: false,
        },
        Field {
            name: "status",
            required: false,
        },
    ];
}

/// `cron.delete`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CronDeleteParams {
    pub id: CronJobId,
}

impl Params for CronDeleteParams {
    const FIELDS: &'static [Field] = &[Field {
        name: "id",
        required: true,
    }];
}

/// `cron.run`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CronRunParams {
    pub id: CronJobId,
    pub mode: CronRunMode,
}

impl Params for CronRunParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "id",
            required: true,
        },
        Field {
            name: "mode",
            required: true,
        },
    ];
}

/// `cron.runs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CronRunsParams {
    pub id: CronJobId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<Cursor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

impl Params for CronRunsParams {
    const FIELDS: &'static [Field] = &[
        Field {
            name: "id",
            required: true,
        },
        Field {
            name: "cursor",
            required: false,
        },
        Field {
            name: "limit",
            required: false,
        },
    ];

    fn validate(&self) -> Result<(), DomainError> {
        check_limit(self.limit)
    }
}

fn check_limit(limit: Option<u32>) -> Result<(), DomainError> {
    match limit {
        Some(value) if !(1..=MAX_CRON_PAGE_LIMIT).contains(&value) => {
            Err(DomainError::new(ErrorCode::InvalidParams, "invalid limit")
                .with_details(json!({"field": "limit"})))
        }
        _ => Ok(()),
    }
}
