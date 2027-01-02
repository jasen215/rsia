//! Shared helpers for rsia-testkit integration tests.

#![allow(dead_code, unused_imports)]

use std::sync::Mutex;

use rsia_extension::{
    CallCtx, CancelToken, CompletionRequest, DeltaSink, Limits, SinkClosed, ToolCall, ToolCallDelta,
};
use rsia_protocol::{
    ContentBlock, MessageId, MessageRole, MessageSource, SessionMessage, Timestamp, ToolCallId,
};
use rsia_testkit::ContractCase;

#[derive(Default)]
pub struct RecordingSink {
    texts: Mutex<Vec<String>>,
    tool_deltas: Mutex<Vec<ToolCallDelta>>,
}

impl RecordingSink {
    pub fn texts(&self) -> Vec<String> {
        self.texts.lock().unwrap().clone()
    }

    pub fn tool_deltas(&self) -> Vec<ToolCallDelta> {
        self.tool_deltas.lock().unwrap().clone()
    }
}

impl DeltaSink for RecordingSink {
    fn text(&self, delta: &str) -> Result<(), SinkClosed> {
        self.texts.lock().unwrap().push(delta.to_string());
        Ok(())
    }

    fn reasoning(&self, _delta: &str) -> Result<(), SinkClosed> {
        Ok(())
    }

    fn tool_call(&self, delta: &ToolCallDelta) -> Result<(), SinkClosed> {
        self.tool_deltas.lock().unwrap().push(delta.clone());
        Ok(())
    }
}

pub struct ClosedSink(pub SinkClosed);

impl DeltaSink for ClosedSink {
    fn text(&self, _delta: &str) -> Result<(), SinkClosed> {
        Err(self.0)
    }

    fn reasoning(&self, _delta: &str) -> Result<(), SinkClosed> {
        Err(self.0)
    }

    fn tool_call(&self, _delta: &ToolCallDelta) -> Result<(), SinkClosed> {
        Err(self.0)
    }
}

pub fn limits() -> Limits {
    Limits::new(1_000, 64 * 1024)
}

pub fn cancel() -> CancelToken {
    CancelToken::new()
}

pub fn ctx<'a>(limits: &'a Limits, cancel: &'a CancelToken) -> CallCtx<'a> {
    CallCtx::new(None, None, limits, cancel)
}

pub fn test_request(model: &str) -> CompletionRequest {
    let message = SessionMessage::new(
        MessageId::new(),
        MessageRole::User,
        vec![ContentBlock::Text {
            text: "hi".to_string(),
        }],
        MessageSource {
            producer: "testkit".to_string(),
            form: None,
        },
        None,
        false,
        Timestamp::from_millis(0),
    )
    .expect("user message is valid");
    CompletionRequest::new(model, vec![message], Vec::new(), 64).with_message_id(MessageId::new())
}

pub fn echo_call() -> ToolCall {
    ToolCall::new(
        ToolCallId::new(),
        rsia_extension::ToolId::new("echo").expect("tool id"),
        serde_json::json!({"x": 1}),
    )
}

pub fn panic_text(panic: Box<dyn std::any::Any + Send>) -> String {
    if let Some(text) = panic.downcast_ref::<String>() {
        return text.clone();
    }
    if let Some(text) = panic.downcast_ref::<&str>() {
        return (*text).to_string();
    }
    String::from("<non-string panic>")
}

pub fn scripted_for(case: ContractCase) -> Box<dyn rsia_extension::Provider> {
    use rsia_testkit::{ScriptedProvider, ScriptedTurn};
    let turns = match case {
        ContractCase::Text | ContractCase::SinkClosed | ContractCase::Cancelled => {
            vec![ScriptedTurn::Text {
                chunks: vec!["ok".to_string()],
                delay: None,
            }]
        }
        ContractCase::ToolCall => vec![ScriptedTurn::ToolCalls(vec![echo_call()])],
    };
    Box::new(ScriptedProvider::new(turns))
}
