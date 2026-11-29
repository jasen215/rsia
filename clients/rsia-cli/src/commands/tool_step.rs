//! Text-mode progress lines for tool rounds (spec 41 §3.4 rule 19).

use std::collections::BTreeMap;

use serde_json::Value;

/// Renders `tool.call` and `tool.result` as one diagnostic line each.
///
/// `tool.result` carries only `tool_call_id`, so this type remembers the
/// `tool_id` of every call it saw. A result with no remembered call (a replayed
/// result after attach) falls back to the call id.
#[derive(Debug, Default)]
pub struct ToolSteps {
    tool_ids: BTreeMap<String, String>,
}

impl ToolSteps {
    /// The progress line for one notification, or `None` when the method is not
    /// a tool step.
    pub fn line(&mut self, method: &str, payload: &Value) -> Option<String> {
        if !matches!(method, "tool.call" | "tool.result") {
            return None;
        }
        let call_id = payload.get("tool_call_id")?.as_str()?;
        if method == "tool.call" {
            let tool_id = text(payload, "tool_id").unwrap_or("tool");
            self.tool_ids
                .insert(call_id.to_string(), tool_id.to_string());
            let args = text(payload, "args_preview").unwrap_or("");
            return Some(format!("tool.call {tool_id} {args}").trim_end().to_string());
        }
        // One result per call, so the entry is no longer needed and a
        // long-lived `chat` process does not accumulate it.
        let name = self
            .tool_ids
            .remove(call_id)
            .unwrap_or_else(|| call_id.to_string());
        let status = text(payload, "status").unwrap_or("unknown");
        Some(format!("tool.result {name} {status}"))
    }
}

/// One string payload key.
fn text<'a>(payload: &'a Value, key: &str) -> Option<&'a str> {
    payload.get(key).and_then(Value::as_str)
}

#[cfg(test)]
mod tests {
    use super::ToolSteps;
    use serde_json::json;

    #[test]
    fn a_call_prints_its_tool_id_and_arguments() {
        let mut steps = ToolSteps::default();
        let line = steps.line(
            "tool.call",
            &json!({
                "tool_call_id": "call-1",
                "tool_id": "fs.read",
                "args_preview": "{\"path\":\"AGENTS.md\"}",
            }),
        );
        assert_eq!(
            line.as_deref(),
            Some("tool.call fs.read {\"path\":\"AGENTS.md\"}")
        );
    }

    #[test]
    fn a_result_reuses_the_name_from_its_call() {
        let mut steps = ToolSteps::default();
        steps.line(
            "tool.call",
            &json!({"tool_call_id": "call-1", "tool_id": "fs.read", "args_preview": ""}),
        );
        let line = steps.line(
            "tool.result",
            &json!({"tool_call_id": "call-1", "status": "ok"}),
        );
        assert_eq!(line.as_deref(), Some("tool.result fs.read ok"));
    }

    #[test]
    fn a_result_without_a_seen_call_falls_back_to_the_call_id() {
        let mut steps = ToolSteps::default();
        let line = steps.line(
            "tool.result",
            &json!({"tool_call_id": "call-1", "status": "error"}),
        );
        assert_eq!(line.as_deref(), Some("tool.result call-1 error"));
    }

    #[test]
    fn other_notifications_produce_no_line() {
        let mut steps = ToolSteps::default();
        assert_eq!(steps.line("message.delta", &json!({"text": "hi"})), None);
    }
}
