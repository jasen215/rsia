//! Provider contract assertions shared by testkit and real adapters.

use std::sync::Mutex;

use rsia_extension::{
    CallCtx, CancelToken, CompletionRequest, DeltaSink, FinishReason, Limits, Provider,
    ProviderError, SinkClosed, ToolCallDelta,
};
use rsia_protocol::MessageId;

/// One behavior a provider adapter must satisfy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContractCase {
    /// Stream text in chunks.
    Text,
    /// Stream a tool call before the final message.
    ToolCall,
    /// A closed sink ends the call successfully with `Cancelled`.
    SinkClosed,
    /// A cancelled sink returns `ProviderError::Aborted`.
    Cancelled,
}

/// Asserts the four C4 provider behaviors against `make`.
///
/// `make` is called once per case, so a scripted provider can build the right
/// turn for each behavior. Stateless adapters ignore the argument.
///
/// # Panics
///
/// Panics with the failing case when the provider deviates.
pub fn assert_provider_contract(make: impl Fn(ContractCase) -> Box<dyn Provider>) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("contract runtime");

    for case in [
        ContractCase::Text,
        ContractCase::ToolCall,
        ContractCase::SinkClosed,
        ContractCase::Cancelled,
    ] {
        runtime.block_on(async {
            let provider = make(case);
            let sink = ContractSink::new(case);
            let limits = Limits::new(1_000, 64 * 1024);
            let cancel = CancelToken::new();
            let ctx = CallCtx::new(None, None, &limits, &cancel);
            let request = CompletionRequest::new("contract", Vec::new(), Vec::new(), 64)
                .with_message_id(MessageId::new());
            let result = provider.complete(request, &sink, &ctx).await;

            match case {
                ContractCase::Text => {
                    assert!(result.is_ok(), "{case:?}: expected a completion");
                    assert!(
                        !sink.texts().is_empty(),
                        "{case:?}: no text reached the sink"
                    );
                }
                ContractCase::ToolCall => {
                    let completion = result.expect("tool call completion");
                    assert!(
                        !sink.tool_deltas().is_empty(),
                        "{case:?}: no tool delta reached the sink"
                    );
                    assert!(
                        completion.message.content.iter().any(|block| matches!(
                            block,
                            rsia_protocol::ContentBlock::ToolCall { .. }
                        )),
                        "{case:?}: completion carried no tool call"
                    );
                }
                ContractCase::SinkClosed => {
                    let completion = result.expect("closed sink completes");
                    assert!(
                        completion.finish_reason == FinishReason::Cancelled,
                        "{case:?}: expected FinishReason::Cancelled"
                    );
                }
                ContractCase::Cancelled => {
                    assert!(
                        matches!(result, Err(ProviderError::Aborted)),
                        "{case:?}: expected ProviderError::Aborted"
                    );
                }
            }
        });
    }
}

#[derive(Debug, Clone, Copy)]
enum SinkMode {
    Open,
    Closed,
    Cancelled,
}

struct ContractSink {
    mode: SinkMode,
    texts: Mutex<Vec<String>>,
    tool_deltas: Mutex<Vec<ToolCallDelta>>,
}

impl ContractSink {
    fn new(case: ContractCase) -> Self {
        let mode = match case {
            ContractCase::SinkClosed => SinkMode::Closed,
            ContractCase::Cancelled => SinkMode::Cancelled,
            ContractCase::Text | ContractCase::ToolCall => SinkMode::Open,
        };
        Self {
            mode,
            texts: Mutex::new(Vec::new()),
            tool_deltas: Mutex::new(Vec::new()),
        }
    }

    fn texts(&self) -> Vec<String> {
        self.texts.lock().expect("texts lock").clone()
    }

    fn tool_deltas(&self) -> Vec<ToolCallDelta> {
        self.tool_deltas.lock().expect("tool delta lock").clone()
    }
}

impl DeltaSink for ContractSink {
    fn text(&self, delta: &str) -> Result<(), SinkClosed> {
        match self.mode {
            SinkMode::Open => {
                self.texts
                    .lock()
                    .expect("texts lock")
                    .push(delta.to_string());
                Ok(())
            }
            SinkMode::Closed => Err(SinkClosed::Closed),
            SinkMode::Cancelled => Err(SinkClosed::Cancelled),
        }
    }

    fn reasoning(&self, _delta: &str) -> Result<(), SinkClosed> {
        match self.mode {
            SinkMode::Open => Ok(()),
            SinkMode::Closed => Err(SinkClosed::Closed),
            SinkMode::Cancelled => Err(SinkClosed::Cancelled),
        }
    }

    fn tool_call(&self, delta: &ToolCallDelta) -> Result<(), SinkClosed> {
        match self.mode {
            SinkMode::Open => {
                self.tool_deltas
                    .lock()
                    .expect("tool delta lock")
                    .push(delta.clone());
                Ok(())
            }
            SinkMode::Closed => Err(SinkClosed::Closed),
            SinkMode::Cancelled => Err(SinkClosed::Cancelled),
        }
    }
}
