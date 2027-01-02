//! Feishu HTTP API tests against a scripted seam (spec 110 §3.6).

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rsia_channel::feishu::{
    FeishuApi, FeishuApiConfig, FeishuHttp, HttpResponse, classify_failure,
};
use rsia_channel::{
    BotId, ChannelDomain, ChannelError, ChannelId, ConversationKey, OutboundPart, PartFormat,
    PeerId, SendErrorKind, SendFailure, TargetKind, ThreadId, card_parts,
};
use rsia_extension::{SeamFuture, SecretValue};
use serde_json::{Value, json};

#[derive(Debug, Clone)]
struct Recorded {
    method: String,
    url: String,
    bearer: Option<String>,
    body: Option<Value>,
}

#[derive(Debug)]
enum Scripted {
    Response(HttpResponse),
    Transport,
}

#[derive(Debug, Default)]
struct State {
    requests: Vec<Recorded>,
    token_calls: usize,
    queue: VecDeque<Scripted>,
}

/// An HTTP seam driven by a scripted queue: one response per request, in
/// order. Token endpoint calls are counted separately.
struct ScriptedHttp {
    state: Mutex<State>,
}

impl ScriptedHttp {
    fn new() -> Self {
        Self {
            state: Mutex::new(State::default()),
        }
    }

    fn push(&self, response: HttpResponse) {
        self.state
            .lock()
            .expect("script state is not poisoned")
            .queue
            .push_back(Scripted::Response(response));
    }

    fn push_transport_error(&self) {
        self.state
            .lock()
            .expect("script state is not poisoned")
            .queue
            .push_back(Scripted::Transport);
    }

    fn respond(
        &self,
        method: &str,
        url: &str,
        bearer: Option<&str>,
        body: Option<&Value>,
    ) -> Result<HttpResponse, ChannelError> {
        let mut state = self.state.lock().expect("script state is not poisoned");
        if url.contains("tenant_access_token") {
            state.token_calls += 1;
        }
        state.requests.push(Recorded {
            method: method.to_string(),
            url: url.to_string(),
            bearer: bearer.map(str::to_string),
            body: body.cloned(),
        });
        match state
            .queue
            .pop_front()
            .expect("a scripted response is queued")
        {
            Scripted::Response(response) => Ok(response),
            Scripted::Transport => Err(ChannelError::Transport("scripted transport".into())),
        }
    }

    fn token_calls(&self) -> usize {
        self.state
            .lock()
            .expect("script state is not poisoned")
            .token_calls
    }

    fn requests(&self) -> Vec<Recorded> {
        self.state
            .lock()
            .expect("script state is not poisoned")
            .requests
            .clone()
    }

    fn request(&self, index: usize) -> Recorded {
        self.requests()
            .get(index)
            .cloned()
            .expect("the request was recorded")
    }
}

impl FeishuHttp for ScriptedHttp {
    fn get<'a>(
        &'a self,
        url: &'a str,
        bearer: Option<&'a str>,
    ) -> SeamFuture<'a, Result<HttpResponse, ChannelError>> {
        Box::pin(async move { self.respond("GET", url, bearer, None) })
    }

    fn post_json<'a>(
        &'a self,
        url: &'a str,
        bearer: Option<&'a str>,
        body: &'a Value,
    ) -> SeamFuture<'a, Result<HttpResponse, ChannelError>> {
        Box::pin(async move { self.respond("POST", url, bearer, Some(body)) })
    }

    fn patch_json<'a>(
        &'a self,
        url: &'a str,
        bearer: Option<&'a str>,
        body: &'a Value,
    ) -> SeamFuture<'a, Result<HttpResponse, ChannelError>> {
        Box::pin(async move { self.respond("PATCH", url, bearer, Some(body)) })
    }

    fn delete<'a>(
        &'a self,
        url: &'a str,
        bearer: Option<&'a str>,
    ) -> SeamFuture<'a, Result<HttpResponse, ChannelError>> {
        Box::pin(async move { self.respond("DELETE", url, bearer, None) })
    }
}

fn api(http: &Arc<ScriptedHttp>) -> FeishuApi {
    FeishuApi::new(
        http.clone(),
        FeishuApiConfig {
            domain: ChannelDomain::Feishu,
            app_id: "cli_a1".into(),
            app_secret: SecretValue::new("sekrit"),
        },
    )
}

fn peer() -> ConversationKey {
    ConversationKey {
        channel_id: ChannelId::new("feishu"),
        bot_id: BotId::new("pa"),
        target_kind: TargetKind::Direct,
        target_id: PeerId::new("ou_x"),
        thread_id: None,
    }
}

fn group() -> ConversationKey {
    ConversationKey {
        channel_id: ChannelId::new("feishu"),
        bot_id: BotId::new("pa"),
        target_kind: TargetKind::Group,
        target_id: PeerId::new("oc_1"),
        thread_id: None,
    }
}

fn part(format: PartFormat) -> OutboundPart {
    let text: String = if format == PartFormat::Card {
        r#"{"schema":"2.0","body":{"elements":[{"tag":"markdown","content":"hi"}]}}"#.into()
    } else {
        "hi".into()
    };
    OutboundPart {
        part_no: 1,
        text: text.clone(),
        plain_text: if format == PartFormat::Card {
            "hi".into()
        } else {
            text
        },
        format,
    }
}

fn token_response(token: &str, expire: u64) -> HttpResponse {
    HttpResponse {
        status: 200,
        headers: BTreeMap::new(),
        body: json!({
            "code": 0,
            "msg": "ok",
            "tenant_access_token": token,
            "expire": expire,
        }),
    }
}

fn send_response(message_id: &str) -> HttpResponse {
    HttpResponse {
        status: 200,
        headers: BTreeMap::new(),
        body: json!({
            "code": 0,
            "msg": "success",
            "data": {"message_id": message_id},
        }),
    }
}

fn ok_json(body: Value) -> HttpResponse {
    HttpResponse {
        status: 200,
        headers: BTreeMap::new(),
        body,
    }
}

fn card() -> OutboundPart {
    OutboundPart {
        part_no: 1,
        text: "{\"schema\":\"2.0\"}".into(),
        plain_text: String::new(),
        format: PartFormat::Card,
    }
}

fn failure_response(status: u16, code: i64, msg: &str) -> HttpResponse {
    HttpResponse {
        status,
        headers: BTreeMap::new(),
        body: json!({"code": code, "msg": msg}),
    }
}

#[tokio::test]
async fn token_is_cached_until_five_minutes_before_expiry() {
    let http = Arc::new(ScriptedHttp::new());
    http.push(token_response("t-1", 7200));
    http.push(send_response("om_1"));
    http.push(send_response("om_2"));
    let api = api(&http);
    let peer = peer();
    let part = part(PartFormat::Card);

    assert!(api.send(&peer, &part, None).await.is_ok());
    assert!(api.send(&peer, &part, None).await.is_ok());

    assert_eq!(http.token_calls(), 1);
    assert_eq!(
        http.request(0).bearer,
        None,
        "the token exchange has no bearer"
    );
}

#[tokio::test]
async fn a_card_2_0_part_crosses_the_real_request_boundary_unchanged() {
    let http = Arc::new(ScriptedHttp::new());
    http.push(token_response("t-1", 7200));
    http.push(send_response("om_card"));
    let api = api(&http);
    let peer = peer();

    let text = "## 标题\n\n**粗体** 与 `代码`\n\n\
                | 项 | 值 |\n|---|---|\n| 内存 | 1 GiB |\n\n\
                ```rust\nfn main() {}\n```";
    let parts = card_parts(text);
    assert_eq!(parts.len(), 1);
    let sent = api
        .send(&peer, &parts[0], None)
        .await
        .expect("the send succeeds");
    assert_eq!(sent.platform_message_id.as_deref(), Some("om_card"));

    let request = http.request(1);
    assert_eq!(request.method, "POST");
    assert!(request.url.contains("/open-apis/im/v1/messages"));
    let body = request.body.expect("a request body");
    assert_eq!(body["receive_id"], peer.target_id.0);
    assert_eq!(body["msg_type"], "interactive");
    let content = body["content"].as_str().expect("content is a string");
    assert_eq!(content, parts[0].text, "the card JSON crosses unchanged");

    let card: Value = serde_json::from_str(content).expect("the card is JSON");
    assert_eq!(card["schema"], "2.0");
    let elements = card["body"]["elements"].as_array().expect("elements");
    assert_eq!(elements.len(), 1);
    assert_eq!(elements[0]["tag"], "markdown");
    assert_eq!(elements[0]["content"], text);
}

#[tokio::test]
async fn token_inside_the_refresh_margin_is_renewed() {
    let http = Arc::new(ScriptedHttp::new());
    // Sixty seconds of life is inside the five-minute refresh margin, so each
    // send renews the token.
    http.push(token_response("t-1", 60));
    http.push(send_response("om_1"));
    http.push(token_response("t-2", 60));
    http.push(send_response("om_2"));
    let api = api(&http);
    let peer = peer();
    let part = part(PartFormat::Plain);

    assert!(api.send(&peer, &part, None).await.is_ok());
    assert!(api.send(&peer, &part, None).await.is_ok());

    assert_eq!(http.token_calls(), 2);
    assert_eq!(http.request(3).bearer.as_deref(), Some("t-2"));
}

#[tokio::test]
async fn token_invalid_refreshes_and_retries_once() {
    let http = Arc::new(ScriptedHttp::new());
    http.push(token_response("t-1", 7200));
    http.push(failure_response(200, 99_991_663, "invalid access token"));
    http.push(token_response("t-2", 7200));
    http.push(send_response("om_1"));
    let api = api(&http);
    let peer = peer();
    let part = part(PartFormat::Card);

    let send = api.send(&peer, &part, None).await;

    assert!(send.is_ok(), "the refreshed retry succeeds: {send:?}");
    assert_eq!(http.token_calls(), 2);
    assert_eq!(http.request(3).bearer.as_deref(), Some("t-2"));
}

#[tokio::test]
async fn a_second_token_expiry_is_permanent_auth() {
    let http = Arc::new(ScriptedHttp::new());
    http.push(token_response("t-1", 7200));
    http.push(failure_response(200, 99_991_663, "invalid access token"));
    http.push(token_response("t-2", 7200));
    http.push(failure_response(200, 99_991_663, "invalid access token"));
    let api = api(&http);
    let peer = peer();
    let part = part(PartFormat::Card);

    let send = api.send(&peer, &part, None).await;

    assert!(matches!(
        send,
        Err(SendFailure::Permanent {
            kind: SendErrorKind::Auth
        })
    ));
    assert_eq!(http.token_calls(), 2, "exactly one refresh retry");
}

#[test]
fn card_rejection_maps_to_permanent_bad_format() {
    let failure = classify_failure(
        400,
        &BTreeMap::new(),
        &json!({"code": 230001, "msg": "invalid card"}),
    );
    assert!(matches!(
        failure,
        SendFailure::Permanent {
            kind: SendErrorKind::BadFormat
        }
    ));
}

#[test]
fn unknown_card_structure_code_is_bad_format() {
    for code in [230_025, 11_310] {
        let failure = classify_failure(400, &BTreeMap::new(), &json!({"code": code}));
        assert!(matches!(
            failure,
            SendFailure::Permanent {
                kind: SendErrorKind::BadFormat
            }
        ));
        assert!(matches!(
            classify_failure(400, &BTreeMap::new(), &json!({"code": 230_003})),
            SendFailure::Permanent {
                kind: SendErrorKind::TooLong
            }
        ));
    }
}

#[test]
fn rate_limit_maps_to_retryable_with_retry_after() {
    let headers = BTreeMap::from([("x-ogw-ratelimit-reset".into(), "2".into())]);
    let failure = classify_failure(
        400,
        &headers,
        &json!({"code": 230_020, "msg": "too frequent"}),
    );
    assert!(matches!(
        failure,
        SendFailure::Retryable {
            kind: SendErrorKind::RateLimited,
            retry_after: Some(retry_after)
        } if retry_after == Duration::from_secs(2)
    ));
}

#[test]
fn rate_limit_without_a_header_waits_one_second() {
    let failure = classify_failure(400, &BTreeMap::new(), &json!({"code": 99_991_400}));
    assert!(matches!(
        failure,
        SendFailure::Retryable {
            kind: SendErrorKind::RateLimited,
            retry_after: Some(retry_after)
        } if retry_after == Duration::from_secs(1)
    ));
}

#[test]
fn forbidden_maps_to_permanent_forbidden() {
    assert!(matches!(
        classify_failure(403, &BTreeMap::new(), &json!({})),
        SendFailure::Permanent {
            kind: SendErrorKind::Forbidden
        }
    ));
    assert!(matches!(
        classify_failure(401, &BTreeMap::new(), &json!({})),
        SendFailure::Permanent {
            kind: SendErrorKind::Forbidden
        }
    ));
}

#[test]
fn missing_message_maps_to_permanent_not_found() {
    assert!(matches!(
        classify_failure(404, &BTreeMap::new(), &json!({})),
        SendFailure::Permanent {
            kind: SendErrorKind::NotFound
        }
    ));
    assert!(matches!(
        classify_failure(400, &BTreeMap::new(), &json!({"code": 230_002})),
        SendFailure::Permanent {
            kind: SendErrorKind::NotFound
        }
    ));
}

#[test]
fn server_error_maps_to_retryable_transient() {
    assert!(matches!(
        classify_failure(503, &BTreeMap::new(), &json!({})),
        SendFailure::Retryable {
            kind: SendErrorKind::Transient,
            ..
        }
    ));
}

#[test]
fn unrecognized_failure_maps_to_retryable_unknown() {
    assert!(matches!(
        classify_failure(200, &BTreeMap::new(), &json!({"code": 42})),
        SendFailure::Retryable {
            kind: SendErrorKind::Unknown,
            ..
        }
    ));
}

#[tokio::test]
async fn network_error_maps_to_retryable_transient() {
    let http = Arc::new(ScriptedHttp::new());
    http.push(token_response("t-1", 7200));
    http.push_transport_error();
    let api = api(&http);
    let peer = peer();
    let part = part(PartFormat::Plain);

    let send = api.send(&peer, &part, None).await;

    assert!(matches!(
        send,
        Err(SendFailure::Retryable {
            kind: SendErrorKind::Transient,
            ..
        })
    ));
}

#[tokio::test]
async fn send_card_posts_interactive_with_json_string_content() {
    let http = Arc::new(ScriptedHttp::new());
    http.push(token_response("t-1", 7200));
    http.push(send_response("om_9"));
    let api = api(&http);
    let peer = peer();
    let part = part(PartFormat::Card);

    let sent = api
        .send(&peer, &part, None)
        .await
        .expect("the scripted card send succeeds");

    assert_eq!(sent.platform_message_id.as_deref(), Some("om_9"));
    let request = http.request(1);
    assert_eq!(request.method, "POST");
    assert_eq!(
        request.url,
        "https://open.feishu.cn/open-apis/im/v1/messages?receive_id_type=open_id"
    );
    assert_eq!(request.bearer.as_deref(), Some("t-1"));
    let body = request.body.expect("the send has a body");
    assert_eq!(body["msg_type"], "interactive");
    assert_eq!(body["receive_id"], "ou_x");
    let content = body["content"].as_str().expect("content is a JSON string");
    assert_eq!(content, part.text, "the card JSON travels as a string");
}

#[tokio::test]
async fn send_plain_posts_text_encoded_content() {
    let http = Arc::new(ScriptedHttp::new());
    http.push(token_response("t-1", 7200));
    http.push(send_response("om_9"));
    let api = api(&http);
    let peer = peer();

    assert!(
        api.send(&peer, &part(PartFormat::Plain), None)
            .await
            .is_ok()
    );

    let body = http.request(1).body.expect("the send has a body");
    assert_eq!(body["msg_type"], "text");
    assert_eq!(body["content"], "{\"text\":\"hi\"}");
}

#[tokio::test]
async fn reply_uses_the_reply_endpoint_without_receive_id() {
    let http = Arc::new(ScriptedHttp::new());
    http.push(token_response("t-1", 7200));
    http.push(send_response("om_10"));
    let api = api(&http);
    let peer = peer();

    let sent = api
        .send(&peer, &part(PartFormat::Card), Some("om_1"))
        .await
        .expect("the scripted reply succeeds");

    assert_eq!(sent.platform_message_id.as_deref(), Some("om_10"));
    let request = http.request(1);
    assert_eq!(
        request.url,
        "https://open.feishu.cn/open-apis/im/v1/messages/om_1/reply"
    );
    let body = request.body.expect("the reply has a body");
    assert_eq!(body["msg_type"], "interactive");
    assert!(
        body.get("receive_id").is_none(),
        "a reply anchors on the message, not the peer"
    );
}

#[tokio::test]
async fn a_card_edit_patches_the_message_with_the_card_content() {
    let http = Arc::new(ScriptedHttp::new());
    http.push(ok_json(
        json!({"code": 0, "tenant_access_token": "t1", "expire": 7200}),
    ));
    http.push(ok_json(json!({"code": 0})));
    let api = api(&http);
    let sent = card();
    api.update_message(&peer(), "om_1", &sent)
        .await
        .expect("the edit is accepted");
    let request = http.request(1);
    assert_eq!(request.method, "PATCH");
    assert_eq!(
        request.url,
        "https://open.feishu.cn/open-apis/im/v1/messages/om_1"
    );
    assert_eq!(request.body.as_ref().unwrap()["content"], sent.text);
}

#[tokio::test]
async fn a_rate_limit_edit_is_a_retryable_failure() {
    let http = Arc::new(ScriptedHttp::new());
    http.push(ok_json(
        json!({"code": 0, "tenant_access_token": "t1", "expire": 7200}),
    ));
    http.push(ok_json(json!({"code": 230_020, "msg": "rate limited"})));
    let error = api(&http)
        .update_message(&peer(), "om_1", &card())
        .await
        .expect_err("rejected");
    assert!(matches!(
        error,
        SendFailure::Retryable {
            kind: SendErrorKind::RateLimited,
            ..
        }
    ));
}

#[tokio::test]
async fn an_expired_token_refreshes_and_retries_the_edit_once() {
    let http = Arc::new(ScriptedHttp::new());
    http.push(ok_json(
        json!({"code": 0, "tenant_access_token": "t1", "expire": 7200}),
    ));
    http.push(ok_json(json!({"code": 99_991_663})));
    http.push(ok_json(
        json!({"code": 0, "tenant_access_token": "t2", "expire": 7200}),
    ));
    http.push(ok_json(json!({"code": 0})));
    api(&http)
        .update_message(&peer(), "om_1", &card())
        .await
        .expect("retried once");
    let patches = http
        .requests()
        .into_iter()
        .filter(|r| r.method == "PATCH")
        .count();
    assert_eq!(patches, 2);
    assert_eq!(http.token_calls(), 2);
}

#[tokio::test]
async fn add_and_remove_reaction_use_the_message_paths() {
    let http = Arc::new(ScriptedHttp::new());
    http.push(token_response("t-1", 7200));
    http.push(HttpResponse {
        status: 200,
        headers: BTreeMap::new(),
        body: json!({"code": 0, "data": {"reaction_id": "re_1"}}),
    });
    http.push(HttpResponse {
        status: 404,
        headers: BTreeMap::new(),
        body: json!({"code": 230_002, "msg": "not found"}),
    });
    let api = api(&http);
    let peer = peer();

    let reaction_id = api
        .add_reaction(&peer, "om_1", "OneSecond")
        .await
        .expect("the scripted reaction add succeeds");
    assert_eq!(reaction_id.as_deref(), Some("re_1"));
    let request = http.request(1);
    assert_eq!(request.method, "POST");
    assert_eq!(
        request.url,
        "https://open.feishu.cn/open-apis/im/v1/messages/om_1/reactions"
    );
    assert_eq!(
        request.body.expect("the reaction has a body")["reaction_type"]["emoji_type"],
        "OneSecond"
    );

    // Already gone is success, and the cached token means no second exchange.
    api.remove_reaction(&peer, "om_1", "re_1")
        .await
        .expect("a 404 on delete is already gone");
    let request = http.request(2);
    assert_eq!(request.method, "DELETE");
    assert_eq!(
        request.url,
        "https://open.feishu.cn/open-apis/im/v1/messages/om_1/reactions/re_1"
    );
    assert_eq!(http.token_calls(), 1);
}

#[tokio::test]
async fn platform_error_on_add_reaction_is_a_protocol_error() {
    let http = Arc::new(ScriptedHttp::new());
    http.push(token_response("t-1", 7200));
    http.push(failure_response(403, 99_991_672, "forbidden"));
    let api = api(&http);

    let result = api.add_reaction(&peer(), "om_1", "OneSecond").await;
    assert!(matches!(result, Err(ChannelError::Protocol(_))));
}

#[tokio::test]
async fn bot_info_reads_with_the_tenant_token() {
    let http = Arc::new(ScriptedHttp::new());
    http.push(token_response("t-1", 7200));
    http.push(HttpResponse {
        status: 200,
        headers: BTreeMap::new(),
        body: json!({"code": 0, "bot": {"open_id": "ou_bot"}}),
    });
    let api = api(&http);

    let identity = api
        .bot_info()
        .await
        .expect("the scripted bot info succeeds");
    assert_eq!(identity, Some(PeerId::new("ou_bot")));

    let request = http.request(1);
    assert_eq!(request.method, "GET");
    assert_eq!(request.url, "https://open.feishu.cn/open-apis/bot/v3/info");
    assert_eq!(request.bearer.as_deref(), Some("t-1"));
}

#[tokio::test]
async fn bot_info_reads_the_identity_from_data() {
    let http = Arc::new(ScriptedHttp::new());
    http.push(token_response("t-1", 7200));
    http.push(HttpResponse {
        status: 200,
        headers: BTreeMap::new(),
        body: json!({"code": 0, "data": {"open_id": "ou_bot"}}),
    });
    let api = api(&http);

    assert_eq!(
        api.bot_info().await.expect("bot info succeeds"),
        Some(PeerId::new("ou_bot"))
    );
}

#[tokio::test]
async fn a_group_send_addresses_the_chat_id() {
    let http = Arc::new(ScriptedHttp::new());
    http.push(token_response("t-1", 7200));
    http.push(send_response("om_2"));
    let api = api(&http);

    api.send(&group(), &part(PartFormat::Plain), None)
        .await
        .expect("the group send succeeds");

    let request = http.request(1);
    assert_eq!(
        request.url,
        "https://open.feishu.cn/open-apis/im/v1/messages?receive_id_type=chat_id"
    );
    assert_eq!(request.body.expect("a body")["receive_id"], "oc_1");
}

#[tokio::test]
async fn a_thread_send_replies_inside_the_thread() {
    let http = Arc::new(ScriptedHttp::new());
    http.push(token_response("t-1", 7200));
    http.push(send_response("om_3"));
    let api = api(&http);
    let key = ConversationKey {
        thread_id: Some(ThreadId::parse("omt_1").unwrap()),
        ..group()
    };

    api.send(&key, &part(PartFormat::Plain), Some("om_2"))
        .await
        .expect("the thread send succeeds");

    let request = http.request(1);
    assert_eq!(
        request.url,
        "https://open.feishu.cn/open-apis/im/v1/messages/om_2/reply"
    );
    assert_eq!(request.body.expect("a body")["reply_in_thread"], true);
}

#[tokio::test]
async fn a_thread_send_without_reply_to_is_a_plain_chat_send() {
    let http = Arc::new(ScriptedHttp::new());
    http.push(token_response("t-1", 7200));
    http.push(send_response("om_3"));
    let api = api(&http);
    let key = ConversationKey {
        thread_id: Some(ThreadId::parse("omt_1").unwrap()),
        ..group()
    };

    api.send(&key, &part(PartFormat::Plain), None)
        .await
        .expect("the thread send succeeds");

    let request = http.request(1);
    assert_eq!(
        request.url, "https://open.feishu.cn/open-apis/im/v1/messages?receive_id_type=chat_id",
        "an `omt_` thread id is not a message id and cannot be replied to"
    );
    assert_eq!(request.body.expect("a body")["receive_id"], "oc_1");
}

#[tokio::test]
async fn a_reply_without_a_thread_is_not_a_thread_reply() {
    let http = Arc::new(ScriptedHttp::new());
    http.push(token_response("t-1", 7200));
    http.push(send_response("om_2"));
    let api = api(&http);

    api.send(&peer(), &part(PartFormat::Plain), Some("om_1"))
        .await
        .expect("the reply succeeds");

    let request = http.request(1);
    assert_eq!(
        request.url,
        "https://open.feishu.cn/open-apis/im/v1/messages/om_1/reply"
    );
    let body = request.body.expect("a body");
    assert!(body.get("reply_in_thread").is_none());
}

#[tokio::test]
async fn user_names_are_cached_and_a_miss_is_cached_too() {
    let http = Arc::new(ScriptedHttp::new());
    http.push(token_response("t-1", 7200));
    http.push(HttpResponse {
        status: 200,
        headers: BTreeMap::new(),
        body: json!({"code": 0, "data": {"user": {"name": "Alice"}}}),
    });
    let api = api(&http);
    let alice = PeerId::new("ou_alice");

    assert_eq!(
        api.user_name(&alice).await.expect("a name"),
        Some("Alice".into())
    );
    assert_eq!(
        api.user_name(&alice).await.expect("a name"),
        Some("Alice".into())
    );
    assert_eq!(http.requests().len(), 2, "one token and one lookup");

    http.push(HttpResponse {
        status: 200,
        headers: BTreeMap::new(),
        body: json!({"code": 0, "data": {"user": {}}}),
    });
    let bob = PeerId::new("ou_bob");
    assert_eq!(api.user_name(&bob).await.expect("a name"), None);
    assert_eq!(api.user_name(&bob).await.expect("a name"), None);
    assert_eq!(http.requests().len(), 3, "the miss is cached too");
}

#[tokio::test]
async fn chat_names_are_cached() {
    let http = Arc::new(ScriptedHttp::new());
    http.push(token_response("t-1", 7200));
    http.push(HttpResponse {
        status: 200,
        headers: BTreeMap::new(),
        body: json!({"code": 0, "data": {"name": "Engineering"}}),
    });
    let api = api(&http);
    let chat = PeerId::new("oc_1");

    assert_eq!(
        api.chat_name(&chat).await.expect("a name"),
        Some("Engineering".into())
    );
    assert_eq!(
        api.chat_name(&chat).await.expect("a name"),
        Some("Engineering".into())
    );
    assert_eq!(http.requests().len(), 2);
    assert_eq!(
        http.request(1).url,
        "https://open.feishu.cn/open-apis/im/v1/chats/oc_1"
    );
}

#[tokio::test]
async fn cached_names_make_no_http_request() {
    let http = Arc::new(ScriptedHttp::new());
    http.push(token_response("t-1", 7200));
    http.push(HttpResponse {
        status: 200,
        headers: BTreeMap::new(),
        body: json!({"code": 0, "data": {"user": {"name": "Alice"}}}),
    });
    http.push(HttpResponse {
        status: 200,
        headers: BTreeMap::new(),
        body: json!({"code": 0, "data": {"name": "Engineering"}}),
    });
    let api = api(&http);
    let alice = PeerId::new("ou_alice");
    let chat = PeerId::new("oc_1");

    assert_eq!(
        api.user_name(&alice).await.expect("a name"),
        Some("Alice".into())
    );
    assert_eq!(
        api.chat_name(&chat).await.expect("a name"),
        Some("Engineering".into())
    );

    let requests = http.requests().len();
    assert_eq!(
        api.user_name(&alice).await.expect("a cached name"),
        Some("Alice".into())
    );
    assert_eq!(
        api.chat_name(&chat).await.expect("a cached name"),
        Some("Engineering".into())
    );
    assert_eq!(
        http.requests().len(),
        requests,
        "a cached name must not touch the network"
    );
}

#[tokio::test]
async fn a_failed_name_lookup_is_not_cached() {
    let http = Arc::new(ScriptedHttp::new());
    http.push(token_response("t-1", 7200));
    http.push_transport_error();
    http.push(HttpResponse {
        status: 200,
        headers: BTreeMap::new(),
        body: json!({"code": 0, "data": {"user": {"name": "Alice"}}}),
    });
    let api = api(&http);
    let alice = PeerId::new("ou_alice");

    assert_eq!(
        api.user_name(&alice).await.expect("a failed lookup"),
        None,
        "a transport failure degrades to None"
    );
    assert_eq!(
        api.user_name(&alice).await.expect("a name"),
        Some("Alice".into()),
        "the failure was not cached as a negative"
    );
    assert_eq!(http.requests().len(), 3, "one token and two lookups");
}

#[tokio::test]
async fn message_thread_reads_the_first_item_and_degrades() {
    let http = Arc::new(ScriptedHttp::new());
    http.push(token_response("t-1", 7200));
    http.push(HttpResponse {
        status: 200,
        headers: BTreeMap::new(),
        body: json!({"code": 0, "data": {"items": [{"thread_id": "omt_1"}]}}),
    });
    http.push(failure_response(200, 230_002, "not found"));
    let api = api(&http);

    assert_eq!(
        api.message_thread("om_1").await.expect("a thread"),
        Some(ThreadId::parse("omt_1").unwrap())
    );
    assert_eq!(
        api.message_thread("om_missing").await.expect("no thread"),
        None
    );
}

#[tokio::test]
async fn bot_info_failure_is_auth() {
    let http = Arc::new(ScriptedHttp::new());
    http.push(token_response("t-1", 7200));
    http.push(failure_response(200, 10_003, "no bot"));
    let api = api(&http);

    assert!(matches!(api.bot_info().await, Err(ChannelError::Auth)));
}

#[tokio::test]
async fn ws_endpoint_maps_the_url_and_intervals() {
    let http = Arc::new(ScriptedHttp::new());
    http.push(HttpResponse {
        status: 200,
        headers: BTreeMap::new(),
        body: json!({
            "code": 0,
            "data": {
                "URL": "wss://open.feishu.cn/ws",
                // The real payload carries ClientConfig as a JSON string.
                "ClientConfig": "{\"PingInterval\":120,\"ReconnectInterval\":45}",
            },
        }),
    });
    let api = api(&http);

    let endpoint = api
        .ws_endpoint()
        .await
        .expect("the scripted endpoint succeeds");

    assert_eq!(endpoint.url, "wss://open.feishu.cn/ws");
    assert_eq!(endpoint.ping_interval, Duration::from_secs(120));
    assert_eq!(endpoint.reconnect_interval, Duration::from_secs(45));
    let request = http.request(0);
    assert_eq!(request.method, "POST");
    assert_eq!(request.url, "https://open.feishu.cn/callback/ws/endpoint");
    let body = request.body.expect("the endpoint request has a body");
    assert_eq!(body["AppID"], "cli_a1");
    assert_eq!(body["AppSecret"], "sekrit");
}

#[tokio::test]
async fn lark_uses_the_larksuite_base_url() {
    let http = Arc::new(ScriptedHttp::new());
    http.push(token_response("t-1", 7200));
    http.push(send_response("om_1"));
    let api = FeishuApi::new(
        http.clone(),
        FeishuApiConfig {
            domain: ChannelDomain::Lark,
            app_id: "cli_a1".into(),
            app_secret: SecretValue::new("sekrit"),
        },
    );

    assert!(
        api.send(&peer(), &part(PartFormat::Plain), None)
            .await
            .is_ok()
    );

    assert_eq!(
        http.request(0).url,
        "https://open.larksuite.com/open-apis/auth/v3/tenant_access_token/internal"
    );
    assert_eq!(
        http.request(1).url,
        "https://open.larksuite.com/open-apis/im/v1/messages?receive_id_type=open_id"
    );
}

#[tokio::test]
async fn ws_endpoint_reads_service_id_or_leaves_it_absent() {
    let http = Arc::new(ScriptedHttp::new());
    http.push(HttpResponse {
        status: 200,
        headers: BTreeMap::new(),
        body: json!({
            "code": 0,
            "data": {
                "URL": "wss://open.feishu.cn/ws?device_id=d-1&service_id=42#fragment",
                "ClientConfig": "{\"PingInterval\":120,\"ReconnectInterval\":45}",
            },
        }),
    });
    http.push(HttpResponse {
        status: 200,
        headers: BTreeMap::new(),
        body: json!({
            "code": 0,
            "data": {
                "URL": "wss://open.feishu.cn/ws",
                "ClientConfig": "{\"PingInterval\":120,\"ReconnectInterval\":45}",
            },
        }),
    });
    http.push(HttpResponse {
        status: 200,
        headers: BTreeMap::new(),
        body: json!({
            "code": 0,
            "data": {
                "URL": "wss://open.feishu.cn/ws?service_id=not-a-number",
                "ClientConfig": "{\"PingInterval\":120,\"ReconnectInterval\":45}",
            },
        }),
    });
    let api = api(&http);

    assert_eq!(
        api.ws_endpoint()
            .await
            .expect("the scripted endpoint succeeds")
            .service_id,
        Some(42)
    );
    assert_eq!(
        api.ws_endpoint()
            .await
            .expect("the scripted endpoint succeeds")
            .service_id,
        None
    );
    assert_eq!(
        api.ws_endpoint()
            .await
            .expect("the scripted endpoint succeeds")
            .service_id,
        None,
        "an unparseable service id is absent, not zero"
    );
}
