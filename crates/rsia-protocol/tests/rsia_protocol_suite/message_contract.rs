#![allow(dead_code, unused_imports)]
use rsia_protocol::{
    BlobRef, ContentBlock, ContextForm, MessageId, MessageRole, MessageSource, SessionMessage,
    Timestamp, ToolCallId,
};
use serde_json::json;

const BLOCKS: &str = include_str!("../contract/messages/content_blocks.json");
const HASH: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn blocks() -> Vec<ContentBlock> {
    vec![
        ContentBlock::Text {
            text: "hello".into(),
        },
        ContentBlock::Image {
            mime: "image/png".into(),
            blob: BlobRef::parse(HASH).unwrap(),
        },
        ContentBlock::File {
            name: "notes.txt".into(),
            mime: "text/plain".into(),
            blob: BlobRef::parse(HASH).unwrap(),
        },
        ContentBlock::Reasoning {
            text: "consider".into(),
            signature: None,
        },
        ContentBlock::ToolCall {
            id: ToolCallId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1E").unwrap(),
            name: "read_file".into(),
            args: json!({"path": "src/lib.rs"}),
        },
    ]
}

#[test]
fn content_block_golden_is_byte_stable_and_round_trips() {
    let wire = format!("{}\n", serde_json::to_string(&blocks()).unwrap());
    assert_eq!(wire, BLOCKS);
    assert_eq!(
        serde_json::from_str::<Vec<ContentBlock>>(BLOCKS).unwrap(),
        blocks()
    );
}

#[test]
fn blob_ref_requires_64_lowercase_hex_characters() {
    assert_eq!(BlobRef::parse(HASH).unwrap().as_str(), HASH);
    let bads = [
        String::new(),
        HASH[..63].to_string(),
        format!("{HASH}0"),
        HASH.to_uppercase(),
        "z".repeat(64),
        "not-a-hash".to_string(),
    ];
    for bad in &bads {
        let error = BlobRef::parse(bad).unwrap_err();
        assert_eq!(error.code, rsia_protocol::ErrorCode::Validation_);
        assert_eq!(error.details.unwrap()["field"], "blob");
    }
}

#[test]
fn blob_ref_is_transparent_in_json() {
    let hash = json!(HASH);
    assert_eq!(
        serde_json::to_value(BlobRef::parse(HASH).unwrap()).unwrap(),
        hash
    );
    assert_eq!(
        serde_json::from_value::<BlobRef>(hash).unwrap().as_str(),
        HASH
    );
}

#[test]
fn unknown_content_block_type_and_context_form_fail() {
    assert!(serde_json::from_str::<ContentBlock>(r#"{"type":"video","uri":"x"}"#).is_err());
    assert!(serde_json::from_str::<ContentBlock>(r#"{"text":"no type"}"#).is_err());
    assert!(serde_json::from_str::<ContextForm>(r#""Scratchpad""#).is_err());
}

#[test]
fn message_source_omits_an_absent_form_and_round_trips_a_present_one() {
    let plain = MessageSource {
        producer: "agent".into(),
        form: None,
    };
    assert_eq!(
        serde_json::to_string(&plain).unwrap(),
        r#"{"producer":"agent"}"#
    );
    let recall = MessageSource {
        producer: "memory".into(),
        form: Some(ContextForm::Recall),
    };
    assert_eq!(
        serde_json::to_string(&recall).unwrap(),
        r#"{"producer":"memory","form":"recall"}"#
    );
    assert_eq!(
        serde_json::from_str::<MessageSource>(r#"{"producer":"memory","form":"recall"}"#).unwrap(),
        recall
    );
}

const TOOL_MESSAGE: &str = include_str!("../contract/messages/tool_message.json");

fn tool_call_id() -> ToolCallId {
    ToolCallId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1E").unwrap()
}

fn tool_message() -> SessionMessage {
    SessionMessage::new(
        MessageId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1D").unwrap(),
        MessageRole::Tool,
        blocks(),
        MessageSource {
            producer: "agent".into(),
            form: None,
        },
        Some(tool_call_id()),
        false,
        Timestamp::from_millis(1_793_232_000_000),
    )
    .unwrap()
}

#[test]
fn tool_message_golden_is_byte_stable_and_round_trips() {
    let wire = format!("{}\n", serde_json::to_string(&tool_message()).unwrap());
    assert_eq!(wire, TOOL_MESSAGE);
    assert_eq!(
        serde_json::from_str::<SessionMessage>(TOOL_MESSAGE).unwrap(),
        tool_message()
    );
}

#[test]
fn tool_message_requires_a_tool_call_id() {
    let error = SessionMessage::new(
        MessageId::new(),
        MessageRole::Tool,
        vec![],
        MessageSource {
            producer: "agent".into(),
            form: None,
        },
        None,
        false,
        Timestamp::from_millis(1),
    )
    .unwrap_err();
    assert_eq!(error.code, rsia_protocol::ErrorCode::Validation_);
    assert_eq!(error.details.unwrap()["field"], "tool_call_id");
}

#[test]
fn developer_message_must_not_carry_a_tool_call_id() {
    let error = SessionMessage::new(
        MessageId::new(),
        MessageRole::Developer,
        vec![],
        MessageSource {
            producer: "system".into(),
            form: None,
        },
        Some(tool_call_id()),
        false,
        Timestamp::from_millis(1),
    )
    .unwrap_err();
    assert_eq!(error.code, rsia_protocol::ErrorCode::Validation_);
    assert_eq!(error.details.unwrap()["field"], "tool_call_id");
}

#[test]
fn assistant_may_carry_a_tool_call_id() {
    let message = SessionMessage::new(
        MessageId::new(),
        MessageRole::Assistant,
        vec![],
        MessageSource {
            producer: "agent".into(),
            form: None,
        },
        Some(tool_call_id()),
        false,
        Timestamp::from_millis(1),
    )
    .unwrap();
    assert_eq!(message.validate(), Ok(()));
}

#[test]
fn deserialization_rejects_an_illegal_role_pairing() {
    let mut value = serde_json::to_value(tool_message()).unwrap();
    value.as_object_mut().unwrap().remove("tool_call_id");
    assert!(serde_json::from_value::<SessionMessage>(value.clone()).is_err());
    value
        .as_object_mut()
        .unwrap()
        .insert("tool_call_id".into(), serde_json::Value::Null);
    assert!(serde_json::from_value::<SessionMessage>(value).is_err());

    let mut value = serde_json::to_value(tool_message()).unwrap();
    value
        .as_object_mut()
        .unwrap()
        .insert("role".into(), json!("wizard"));
    assert!(serde_json::from_value::<SessionMessage>(value).is_err());
}

#[test]
fn a_reasoning_signature_is_optional_and_omitted_when_absent() {
    let unsigned = ContentBlock::Reasoning {
        text: "consider".into(),
        signature: None,
    };
    assert_eq!(
        serde_json::to_string(&unsigned).unwrap(),
        r#"{"type":"reasoning","text":"consider"}"#
    );

    let signed = ContentBlock::Reasoning {
        text: "consider".into(),
        signature: Some("sig-abc+/=".into()),
    };
    assert_eq!(
        serde_json::to_string(&signed).unwrap(),
        r#"{"type":"reasoning","text":"consider","signature":"sig-abc+/="}"#
    );
    assert_eq!(
        serde_json::from_str::<ContentBlock>(
            r#"{"type":"reasoning","text":"consider","signature":"sig-abc+/="}"#
        )
        .unwrap(),
        signed
    );
}

#[test]
fn an_older_reasoning_block_opens_without_a_signature() {
    for old in [
        r#"{"type":"reasoning","text":"legacy"}"#,
        r#"{"type":"reasoning","text":"legacy","signature":null}"#,
    ] {
        assert_eq!(
            serde_json::from_str::<ContentBlock>(old).unwrap(),
            ContentBlock::Reasoning {
                text: "legacy".into(),
                signature: None,
            },
            "{old}"
        );
    }
}

#[test]
fn an_empty_signature_string_is_kept_verbatim() {
    let block = ContentBlock::Reasoning {
        text: "t".into(),
        signature: Some(String::new()),
    };
    let wire = serde_json::to_string(&block).unwrap();
    assert_eq!(wire, r#"{"type":"reasoning","text":"t","signature":""}"#);
    assert_eq!(serde_json::from_str::<ContentBlock>(&wire).unwrap(), block);
}
