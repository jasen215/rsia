//! Telegram HTTP seam and polling client tests (spec 110.1 task 3).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rsia_channel::ChannelError;
use rsia_channel::telegram::{
    COMMANDS, TelegramApi, TelegramApiConfig, TelegramHttp, TelegramResponse, classify_failure,
};
use rsia_channel::{
    BotId, ChannelId, ConversationKey, OutboundPart, PartFormat, PeerId, SendErrorKind,
    SendFailure, SentPart, TargetKind, ThreadId,
};
use rsia_extension::{SeamFuture, SecretValue};
use serde_json::{Value, json};

/// A v1 card envelope with one row of two approval buttons.
const BUTTON_CARD: &str = r#"{"v":1,"html":"<b>hi</b>","kb":[[{"text":"Allow once","data":"/approve a1b2"},{"text":"Deny","data":"/deny a1b2"}]]}"#;

#[derive(Clone, Debug)]
struct Call {
    url: String,
    body: Value,
    timeout: Duration,
}

#[derive(Default)]
struct ScriptedHttp {
    responses: Mutex<VecDeque<Result<TelegramResponse, ChannelError>>>,
    calls: Mutex<Vec<Call>>,
}

impl ScriptedHttp {
    fn push(&self, response: TelegramResponse) {
        self.responses
            .lock()
            .expect("script queue is not poisoned")
            .push_back(Ok(response));
    }

    fn push_err(&self, error: ChannelError) {
        self.responses
            .lock()
            .expect("script queue is not poisoned")
            .push_back(Err(error));
    }

    fn calls(&self) -> Vec<Call> {
        self.calls.lock().expect("call log is not poisoned").clone()
    }
}

impl TelegramHttp for ScriptedHttp {
    fn post_json<'a>(
        &'a self,
        url: &'a str,
        body: &'a Value,
        timeout: Duration,
    ) -> SeamFuture<'a, Result<TelegramResponse, ChannelError>> {
        Box::pin(async move {
            self.calls
                .lock()
                .expect("call log is not poisoned")
                .push(Call {
                    url: url.to_string(),
                    body: body.clone(),
                    timeout,
                });
            self.responses
                .lock()
                .expect("script queue is not poisoned")
                .pop_front()
                .expect("one scripted response per call")
        })
    }
}

fn api(http: &Arc<ScriptedHttp>) -> TelegramApi {
    api_at(http, "https://api.telegram.org")
}

fn api_at(http: &Arc<ScriptedHttp>, api_base: &str) -> TelegramApi {
    TelegramApi::new(
        Arc::clone(http) as Arc<dyn TelegramHttp>,
        TelegramApiConfig {
            api_base: api_base.into(),
            bot_token: SecretValue::new("123:secret"),
        },
    )
}

fn ok(body: Value) -> TelegramResponse {
    TelegramResponse {
        status: 200,
        body: json!({ "ok": true, "result": body }),
    }
}

fn sent(message_id: i64) -> TelegramResponse {
    ok(json!({ "message_id": message_id }))
}

fn peer_key() -> ConversationKey {
    ConversationKey {
        channel_id: ChannelId::new("telegram"),
        bot_id: BotId::parse("pa").unwrap(),
        target_kind: TargetKind::Direct,
        target_id: PeerId::new("42"),
        thread_id: None,
    }
}

fn group_key(thread: Option<&str>) -> ConversationKey {
    ConversationKey {
        channel_id: ChannelId::new("telegram"),
        bot_id: BotId::parse("pa").unwrap(),
        target_kind: TargetKind::Group,
        target_id: PeerId::new("-100"),
        thread_id: thread.map(ThreadId::new),
    }
}

fn plain(text: &str) -> OutboundPart {
    OutboundPart {
        part_no: 1,
        text: text.to_string(),
        plain_text: text.to_string(),
        format: PartFormat::Plain,
    }
}

fn card(text: &str) -> OutboundPart {
    OutboundPart {
        part_no: 1,
        text: text.to_string(),
        plain_text: String::new(),
        format: PartFormat::Card,
    }
}

#[tokio::test]
async fn get_me_reads_the_bot_identity() {
    let http = Arc::new(ScriptedHttp::default());
    http.push(ok(json!({ "id": 42, "username": "rsia_bot" })));
    let me = api(&http).get_me().await.expect("getMe succeeds");
    assert_eq!(me.id, 42);
    assert_eq!(me.username.as_deref(), Some("rsia_bot"));
    assert_eq!(
        http.calls()[0].url,
        "https://api.telegram.org/bot123:secret/getMe"
    );
    assert_eq!(http.calls()[0].timeout, Duration::from_secs(30));
}

#[tokio::test]
async fn get_me_without_a_username_still_succeeds() {
    let http = Arc::new(ScriptedHttp::default());
    http.push(ok(json!({ "id": 42 })));
    assert_eq!(api(&http).get_me().await.unwrap().username, None);
}

#[tokio::test]
async fn a_trailing_slash_in_the_api_base_is_trimmed() {
    let http = Arc::new(ScriptedHttp::default());
    http.push(ok(json!({ "id": 42 })));
    api_at(&http, "https://api.telegram.org/")
        .get_me()
        .await
        .expect("getMe succeeds");
    assert_eq!(
        http.calls()[0].url,
        "https://api.telegram.org/bot123:secret/getMe"
    );
}

#[tokio::test]
async fn get_me_rejects_a_result_without_an_id() {
    let http = Arc::new(ScriptedHttp::default());
    http.push(ok(json!({ "username": "rsia_bot" })));
    assert_eq!(api(&http).get_me().await.unwrap_err().label(), "protocol");
}

#[tokio::test]
async fn get_updates_asks_for_the_three_update_kinds_and_a_thirty_second_poll() {
    let http = Arc::new(ScriptedHttp::default());
    http.push(ok(json!([{ "update_id": 7 }])));
    let updates = api(&http).get_updates(0, 100, 30).await.unwrap();
    assert_eq!(updates.len(), 1);
    assert_eq!(
        http.calls()[0].body,
        json!({
            "offset": 0,
            "limit": 100,
            "timeout": 30,
            "allowed_updates": ["message", "callback_query", "my_chat_member"],
        })
    );
    assert_eq!(http.calls()[0].timeout, Duration::from_secs(40));
}

#[tokio::test]
async fn get_updates_rejects_a_non_array_result() {
    let http = Arc::new(ScriptedHttp::default());
    http.push(ok(json!({ "update_id": 7 })));
    assert_eq!(
        api(&http)
            .get_updates(0, 100, 30)
            .await
            .unwrap_err()
            .label(),
        "protocol"
    );
}

#[tokio::test]
async fn a_401_is_auth_and_a_409_is_conflict() {
    for (status, body, expected) in [
        (401, json!({ "ok": false, "error_code": 401 }), "auth"),
        (409, json!({ "ok": false, "error_code": 409 }), "conflict"),
        (401, json!({ "ok": false }), "auth"),
        (409, json!({ "ok": false }), "conflict"),
        (500, json!({ "ok": false }), "transport"),
    ] {
        let http = Arc::new(ScriptedHttp::default());
        http.push(TelegramResponse { status, body });
        let error = api(&http).get_me().await.unwrap_err();
        assert_eq!(error.label(), expected, "status {status}");
    }
}

#[tokio::test]
async fn an_ok_false_body_with_http_200_is_classified_by_its_error_code() {
    for (body, expected) in [
        (json!({ "ok": false, "error_code": 401 }), "auth"),
        (json!({ "ok": false, "error_code": 409 }), "conflict"),
    ] {
        let http = Arc::new(ScriptedHttp::default());
        http.push(TelegramResponse { status: 200, body });
        let error = api(&http).get_me().await.unwrap_err();
        assert_eq!(error.label(), expected);
    }
}

#[tokio::test]
async fn an_error_never_carries_the_token() {
    let http = Arc::new(ScriptedHttp::default());
    http.push(TelegramResponse {
        status: 400,
        body: json!({ "ok": false, "description": "bad 123:secret" }),
    });
    let error = api(&http).get_updates(0, 100, 30).await.unwrap_err();
    let ChannelError::Transport(detail) = &error else {
        panic!("expected a transport failure, got {error:?}");
    };
    assert_eq!(detail, "getUpdates failed with 400");
    assert!(!detail.contains("123:secret"), "{detail}");
    assert!(!detail.contains("/bot"), "{detail}");
    assert!(!detail.contains("bad"), "{detail}");
    assert!(!format!("{error:?}").contains("123:secret"));
}

#[test]
fn a_429_is_retryable_with_the_platform_delay() {
    for body in [
        json!({ "ok": false, "error_code": 429, "parameters": { "retry_after": 7 } }),
        json!({ "ok": false, "parameters": { "retry_after": 7 } }),
    ] {
        assert_eq!(
            classify_failure(429, &body),
            SendFailure::Retryable {
                kind: SendErrorKind::RateLimited,
                retry_after: Some(Duration::from_secs(7)),
            }
        );
    }
    assert_eq!(
        classify_failure(
            200,
            &json!({ "ok": false, "error_code": 429, "parameters": { "retry_after": 7 } })
        ),
        SendFailure::Retryable {
            kind: SendErrorKind::RateLimited,
            retry_after: Some(Duration::from_secs(7)),
        }
    );
}

#[test]
fn a_5xx_is_a_transient_retry() {
    assert_eq!(
        classify_failure(502, &json!({ "ok": false })),
        SendFailure::Retryable {
            kind: SendErrorKind::Transient,
            retry_after: None,
        }
    );
}

#[test]
fn the_permanent_kinds_are_classified() {
    for (status, body, kind) in [
        (401, json!({ "ok": false }), SendErrorKind::Auth),
        (403, json!({ "ok": false }), SendErrorKind::Forbidden),
        (
            400,
            json!({ "ok": false, "description": "Bad Request: message is too long" }),
            SendErrorKind::TooLong,
        ),
        (
            400,
            json!({ "ok": false, "description": "Bad Request: can't parse entities" }),
            SendErrorKind::BadFormat,
        ),
        (
            400,
            json!({ "ok": false, "description": "Bad Request: chat not found" }),
            SendErrorKind::NotFound,
        ),
        (
            400,
            json!({ "ok": false, "description": "Bad Request: message to edit not found" }),
            SendErrorKind::NotFound,
        ),
        (
            400,
            json!({ "ok": false, "description": "Bad Request: MESSAGE IS TOO LONG" }),
            SendErrorKind::TooLong,
        ),
        (
            400,
            json!({ "ok": false, "description": "Bad Request: CHAT NOT FOUND" }),
            SendErrorKind::NotFound,
        ),
        (
            200,
            json!({ "ok": false, "error_code": 400, "description": "Bad Request: message is too long" }),
            SendErrorKind::TooLong,
        ),
    ] {
        assert_eq!(
            classify_failure(status, &body),
            SendFailure::Permanent { kind }
        );
    }
}

#[test]
fn an_unrecognized_failure_is_a_retryable_unknown() {
    assert_eq!(
        classify_failure(400, &json!({ "ok": false, "description": "Bad Request" })),
        SendFailure::Retryable {
            kind: SendErrorKind::Unknown,
            retry_after: None,
        }
    );
}

#[tokio::test]
async fn send_message_sets_the_reply_anchor_and_uses_html_for_a_card() {
    let http = Arc::new(ScriptedHttp::default());
    http.push(sent(11));
    let sent = api(&http)
        .send_message(
            &peer_key(),
            &card(r#"{"v":1,"html":"<b>hi</b>"}"#),
            Some("9"),
        )
        .await
        .expect("send succeeds");
    assert_eq!(
        sent,
        SentPart {
            platform_message_id: Some("11".into()),
        }
    );
    assert_eq!(
        http.calls()[0].url,
        "https://api.telegram.org/bot123:secret/sendMessage"
    );
    assert_eq!(
        http.calls()[0].body,
        json!({
            "chat_id": 42,
            "text": "<b>hi</b>",
            "parse_mode": "HTML",
            "reply_parameters": { "message_id": 9, "allow_sending_without_reply": true },
        })
    );
}

#[tokio::test]
async fn send_message_omits_parse_mode_for_plain_text() {
    let http = Arc::new(ScriptedHttp::default());
    http.push(sent(12));
    api(&http)
        .send_message(&peer_key(), &plain("hello"), None)
        .await
        .expect("send succeeds");
    let body = &http.calls()[0].body;
    assert_eq!(body, &json!({ "chat_id": 42, "text": "hello" }));
    assert!(body.get("parse_mode").is_none());
    assert!(body.get("reply_markup").is_none());
    assert!(body.get("reply_parameters").is_none());
}

#[tokio::test]
async fn a_card_with_buttons_sends_the_inline_keyboard() {
    let http = Arc::new(ScriptedHttp::default());
    http.push(sent(15));
    api(&http)
        .send_message(&peer_key(), &card(BUTTON_CARD), None)
        .await
        .expect("send succeeds");
    let body = &http.calls()[0].body;
    assert_eq!(
        body["reply_markup"],
        json!({
            "inline_keyboard": [[
                { "text": "Allow once", "callback_data": "/approve a1b2" },
                { "text": "Deny", "callback_data": "/deny a1b2" },
            ]]
        })
    );
    assert_eq!(body["parse_mode"], "HTML");
}

#[tokio::test]
async fn a_card_with_an_empty_keyboard_sends_no_reply_markup() {
    let http = Arc::new(ScriptedHttp::default());
    http.push(sent(16));
    api(&http)
        .send_message(&peer_key(), &card(r#"{"v":1,"html":"<b>hi</b>"}"#), None)
        .await
        .expect("send succeeds");
    let body = &http.calls()[0].body;
    assert_eq!(body["parse_mode"], "HTML");
    assert!(body.get("reply_markup").is_none());
}

#[tokio::test]
async fn a_group_topic_sends_the_message_thread_id() {
    let http = Arc::new(ScriptedHttp::default());
    http.push(sent(13));
    api(&http)
        .send_message(&group_key(Some("17")), &plain("hi"), None)
        .await
        .expect("send succeeds");
    assert_eq!(
        http.calls()[0].body,
        json!({ "chat_id": -100, "text": "hi", "message_thread_id": 17 })
    );
}

#[tokio::test]
async fn an_unparseable_thread_is_permanent_unknown() {
    let http = Arc::new(ScriptedHttp::default());
    let error = api(&http)
        .send_message(&group_key(Some("not-a-number")), &plain("hi"), None)
        .await
        .unwrap_err();
    assert_eq!(
        error,
        SendFailure::Permanent {
            kind: SendErrorKind::Unknown,
        }
    );
    assert!(http.calls().is_empty());
}

#[tokio::test]
async fn an_unparseable_chat_or_reply_anchor_is_permanent_unknown() {
    let http = Arc::new(ScriptedHttp::default());
    let error = api(&http)
        .send_message(&peer_key(), &plain("hi"), Some("not-a-number"))
        .await
        .unwrap_err();
    assert_eq!(
        error,
        SendFailure::Permanent {
            kind: SendErrorKind::Unknown,
        }
    );
    assert!(http.calls().is_empty());
}

#[tokio::test]
async fn a_card_part_that_is_not_a_v1_envelope_is_bad_format() {
    for text in [
        "not json",
        r#"{"v":2,"html":"<b>hi</b>"}"#,
        r#"{"v":1}"#,
        r#"{"v":1,"html":""}"#,
    ] {
        let http = Arc::new(ScriptedHttp::default());
        let error = api(&http)
            .send_message(&peer_key(), &card(text), None)
            .await
            .unwrap_err();
        assert_eq!(
            error,
            SendFailure::Permanent {
                kind: SendErrorKind::BadFormat,
            },
            "{text}"
        );
        assert!(http.calls().is_empty());
    }
}

#[tokio::test]
async fn send_failures_follow_the_spec_table() {
    for (response, expected) in [
        (
            TelegramResponse {
                status: 429,
                body: json!({ "ok": false, "error_code": 429, "parameters": { "retry_after": 7 } }),
            },
            SendFailure::Retryable {
                kind: SendErrorKind::RateLimited,
                retry_after: Some(Duration::from_secs(7)),
            },
        ),
        (
            TelegramResponse {
                status: 200,
                body: json!({ "ok": false, "error_code": 429 }),
            },
            SendFailure::Retryable {
                kind: SendErrorKind::RateLimited,
                retry_after: None,
            },
        ),
        (
            TelegramResponse {
                status: 400,
                body: json!({ "ok": false, "description": "Bad Request: message is too long" }),
            },
            SendFailure::Permanent {
                kind: SendErrorKind::TooLong,
            },
        ),
        (
            TelegramResponse {
                status: 400,
                body: json!({ "ok": false, "description": "Bad Request: can't parse entities" }),
            },
            SendFailure::Permanent {
                kind: SendErrorKind::BadFormat,
            },
        ),
        (
            TelegramResponse {
                status: 403,
                body: json!({ "ok": false }),
            },
            SendFailure::Permanent {
                kind: SendErrorKind::Forbidden,
            },
        ),
        (
            TelegramResponse {
                status: 400,
                body: json!({ "ok": false, "description": "Bad Request: chat not found" }),
            },
            SendFailure::Permanent {
                kind: SendErrorKind::NotFound,
            },
        ),
        (
            TelegramResponse {
                status: 500,
                body: json!({ "ok": false }),
            },
            SendFailure::Retryable {
                kind: SendErrorKind::Transient,
                retry_after: None,
            },
        ),
    ] {
        let http = Arc::new(ScriptedHttp::default());
        http.push(response);
        let error = api(&http)
            .send_message(&peer_key(), &plain("hi"), None)
            .await
            .unwrap_err();
        assert_eq!(error, expected);
    }
}

#[tokio::test]
async fn a_send_result_without_a_message_id_is_permanent_unknown() {
    let http = Arc::new(ScriptedHttp::default());
    http.push(ok(json!({})));
    let error = api(&http)
        .send_message(&peer_key(), &plain("hi"), None)
        .await
        .unwrap_err();
    assert_eq!(
        error,
        SendFailure::Permanent {
            kind: SendErrorKind::Unknown,
        }
    );
}

#[tokio::test]
async fn edit_treats_message_is_not_modified_as_success() {
    let http = Arc::new(ScriptedHttp::default());
    http.push(TelegramResponse {
        status: 400,
        body: json!({
            "ok": false,
            "description": "Bad Request: message is not modified: specified new message content and reply markup are exactly the same",
        }),
    });
    api(&http)
        .edit_message_text(&peer_key(), "11", &plain("hi"))
        .await
        .expect("not modified is success");
    assert_eq!(
        http.calls()[0].url,
        "https://api.telegram.org/bot123:secret/editMessageText"
    );
    assert_eq!(
        http.calls()[0].body,
        json!({ "chat_id": 42, "message_id": 11, "text": "hi" })
    );
}

#[tokio::test]
async fn edit_uses_html_for_a_card_and_sends_no_thread_fields() {
    let http = Arc::new(ScriptedHttp::default());
    http.push(ok(json!({ "message_id": 11 })));
    api(&http)
        .edit_message_text(
            &group_key(Some("17")),
            "11",
            &card(r#"{"v":1,"html":"<b>hi</b>"}"#),
        )
        .await
        .expect("edit succeeds");
    let body = &http.calls()[0].body;
    assert_eq!(
        body,
        &json!({
            "chat_id": -100,
            "message_id": 11,
            "text": "<b>hi</b>",
            "parse_mode": "HTML",
        })
    );
    assert!(body.get("reply_parameters").is_none());
    assert!(body.get("message_thread_id").is_none());
}

#[tokio::test]
async fn edit_sends_the_inline_keyboard() {
    let http = Arc::new(ScriptedHttp::default());
    http.push(ok(json!({ "message_id": 11 })));
    api(&http)
        .edit_message_text(&group_key(Some("17")), "11", &card(BUTTON_CARD))
        .await
        .expect("edit succeeds");
    let body = &http.calls()[0].body;
    assert_eq!(
        body["reply_markup"],
        json!({
            "inline_keyboard": [[
                { "text": "Allow once", "callback_data": "/approve a1b2" },
                { "text": "Deny", "callback_data": "/deny a1b2" },
            ]]
        })
    );
    assert!(body.get("reply_parameters").is_none());
    assert!(body.get("message_thread_id").is_none());
}

#[tokio::test]
async fn a_direct_key_never_sends_a_thread_id() {
    let http = Arc::new(ScriptedHttp::default());
    http.push(sent(17));
    let mut key = peer_key();
    key.thread_id = Some(ThreadId::new("17"));
    api(&http)
        .send_message(&key, &plain("hi"), None)
        .await
        .expect("send succeeds");
    let body = &http.calls()[0].body;
    assert_eq!(body, &json!({ "chat_id": 42, "text": "hi" }));
    assert!(body.get("message_thread_id").is_none());
}

#[tokio::test]
async fn an_unparseable_chat_id_is_permanent_unknown() {
    let http = Arc::new(ScriptedHttp::default());
    let mut key = peer_key();
    key.target_id = PeerId::new("not-a-number");
    let error = api(&http)
        .send_message(&key, &plain("hi"), None)
        .await
        .unwrap_err();
    assert_eq!(
        error,
        SendFailure::Permanent {
            kind: SendErrorKind::Unknown,
        }
    );
    assert!(http.calls().is_empty());
}

#[tokio::test]
async fn message_is_not_modified_is_only_success_on_400() {
    let http = Arc::new(ScriptedHttp::default());
    http.push(TelegramResponse {
        status: 200,
        body: json!({
            "ok": false,
            "error_code": 400,
            "description": "Bad Request: message is not modified",
        }),
    });
    let error = api(&http)
        .edit_message_text(&peer_key(), "11", &plain("hi"))
        .await
        .unwrap_err();
    assert_eq!(
        error,
        SendFailure::Retryable {
            kind: SendErrorKind::Unknown,
            retry_after: None,
        }
    );
}

#[tokio::test]
async fn a_seam_auth_error_is_permanent() {
    let http = Arc::new(ScriptedHttp::default());
    http.push_err(ChannelError::Auth);
    let error = api(&http)
        .send_message(&peer_key(), &plain("hi"), None)
        .await
        .unwrap_err();
    assert_eq!(
        error,
        SendFailure::Permanent {
            kind: SendErrorKind::Auth,
        }
    );
}

#[tokio::test]
async fn a_seam_transport_error_is_retryable() {
    let http = Arc::new(ScriptedHttp::default());
    http.push_err(ChannelError::Transport("transport failure".into()));
    let error = api(&http)
        .send_message(&peer_key(), &plain("hi"), None)
        .await
        .unwrap_err();
    assert_eq!(
        error,
        SendFailure::Retryable {
            kind: SendErrorKind::Transient,
            retry_after: None,
        }
    );
}

#[tokio::test]
async fn typing_answers_and_commands_use_their_methods() {
    let http = Arc::new(ScriptedHttp::default());
    for _ in 0..4 {
        http.push(ok(json!(true)));
    }
    api(&http)
        .send_chat_action(&group_key(Some("17")))
        .await
        .expect("typing succeeds");
    api(&http)
        .send_chat_action(&peer_key())
        .await
        .expect("typing succeeds");
    api(&http)
        .answer_callback_query("cb1")
        .await
        .expect("answer succeeds");
    api(&http).set_my_commands().await.expect("menu succeeds");

    let calls = http.calls();
    assert_eq!(
        calls[0].url,
        "https://api.telegram.org/bot123:secret/sendChatAction"
    );
    assert_eq!(
        calls[0].body,
        json!({ "chat_id": -100, "action": "typing", "message_thread_id": 17 })
    );
    assert_eq!(calls[1].body, json!({ "chat_id": 42, "action": "typing" }));
    assert_eq!(
        calls[2].url,
        "https://api.telegram.org/bot123:secret/answerCallbackQuery"
    );
    assert_eq!(calls[2].body, json!({ "callback_query_id": "cb1" }));
    assert_eq!(
        calls[3].url,
        "https://api.telegram.org/bot123:secret/setMyCommands"
    );
    let commands: Vec<Value> = COMMANDS
        .iter()
        .map(|(command, description)| json!({ "command": command, "description": description }))
        .collect();
    assert_eq!(calls[3].body, json!({ "commands": commands }));
}

#[test]
fn the_command_menu_names_the_seven_commands_in_order() {
    let names: Vec<&str> = COMMANDS.iter().map(|(name, _)| *name).collect();
    assert_eq!(
        names,
        ["stop", "new", "status", "help", "approve", "deny", "always"]
    );
    for (name, description) in COMMANDS {
        assert!(!description.is_empty(), "{name} has no description");
    }
}
