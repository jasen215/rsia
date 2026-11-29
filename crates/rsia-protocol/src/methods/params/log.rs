//! `log.record` parameters (spec 66).

use serde::{Deserialize, Serialize};

use crate::methods::common::Field;
use crate::{DomainError, LogRecordInput, MAX_LOG_CATEGORY_BYTES, MAX_LOG_RECORDS_PER_CALL};

use super::{Params, invalid_path};

/// One batch of client-reported log records.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogRecordParams {
    /// The records in this batch, at most [`MAX_LOG_RECORDS_PER_CALL`].
    pub records: Vec<LogRecordInput>,
}

impl Params for LogRecordParams {
    const FIELDS: &'static [Field] = &[Field {
        name: "records",
        required: true,
    }];

    fn validate(&self) -> Result<(), DomainError> {
        if self.records.len() > MAX_LOG_RECORDS_PER_CALL {
            return Err(invalid_path("params.records"));
        }
        for (index, record) in self.records.iter().enumerate() {
            if record.category.is_empty() || record.category.len() > MAX_LOG_CATEGORY_BYTES {
                return Err(invalid_path(format!("params.records[{index}].category")));
            }
            if !record.fields.is_null() && !record.fields.is_object() {
                return Err(invalid_path(format!("params.records[{index}].fields")));
            }
        }
        Ok(())
    }
}
