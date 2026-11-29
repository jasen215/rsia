//! Feishu WebSocket frame codec and multi-frame event reassembly.
//!
//! Frames are the `pbbp2` protobuf messages Feishu's long connection uses. This
//! module converts them to and from wire bytes, extracts the JSON payload of an
//! event, and puts a large event back together when the platform splits it
//! across frames (`message_id` + `seq` + `sum`).

use std::collections::{BTreeMap, HashMap};
use std::time::{SystemTime, UNIX_EPOCH};

use lark_websocket_protobuf::pbbp2::{Frame, Header};
use prost::Message;
use serde_json::Value;

use crate::types::ChannelError;

/// The header that names a frame's role: `event`, `ping`, or `pong`.
pub(crate) const TYPE_HEADER: &str = "type";
/// The frame type that carries an event.
pub(crate) const EVENT_TYPE: &str = "event";
/// The frame type an idle connection sends to keep itself alive.
pub(crate) const PING_TYPE: &str = "ping";
/// The frame type that answers a ping.
pub(crate) const PONG_TYPE: &str = "pong";
/// The acknowledgment body Feishu expects within three seconds.
const ACK_PAYLOAD: &[u8] = br#"{"code":200}"#;
/// The header that groups the fragments of one event.
const MESSAGE_ID_HEADER: &str = "message_id";
/// The zero-based index of one fragment.
const SEQ_HEADER: &str = "seq";
/// The total fragment count of one event.
const SUM_HEADER: &str = "sum";

/// Decode one wire frame.
///
/// # Errors
///
/// Returns [`ChannelError::Protocol`] when the bytes are not a valid frame.
pub fn decode(bytes: &[u8]) -> Result<Frame, ChannelError> {
    Frame::decode(bytes)
        .map_err(|error| ChannelError::Protocol(format!("malformed frame: {error}")))
}

/// Encode one frame to wire bytes.
#[must_use]
pub fn encode(frame: &Frame) -> Vec<u8> {
    frame.encode_to_vec()
}

/// Return the frame's JSON payload when it carries an event.
///
/// A frame without a `type` header counts as an event, matching the platform's
/// default. Every other frame type is a protocol error.
///
/// # Errors
///
/// Returns [`ChannelError::Protocol`] when the frame is not an event frame, has
/// no payload, or its payload is not valid JSON.
pub fn event_payload(frame: &Frame) -> Result<Value, ChannelError> {
    let frame_type = header_value(frame, TYPE_HEADER).unwrap_or(EVENT_TYPE);
    if frame_type != EVENT_TYPE {
        return Err(ChannelError::Protocol(format!(
            "frame type {frame_type:?} is not an event"
        )));
    }
    let payload = frame
        .payload
        .as_deref()
        .ok_or_else(|| ChannelError::Protocol("event frame has no payload".to_string()))?;
    serde_json::from_slice(payload)
        .map_err(|error| ChannelError::Protocol(format!("event payload is not JSON: {error}")))
}

/// Build the acknowledgment frame for one event frame.
///
/// The identity and headers are echoed so the platform can match the response,
/// and the payload is the literal `{"code":200}`.
#[must_use]
pub fn ack_frame(frame: &Frame) -> Frame {
    Frame {
        seq_id: frame.seq_id,
        log_id: frame.log_id,
        service: frame.service,
        method: frame.method,
        headers: frame.headers.clone(),
        payload_encoding: None,
        payload_type: None,
        payload: Some(ACK_PAYLOAD.to_vec()),
        log_id_new: frame.log_id_new.clone(),
    }
}

/// Build the pong frame that answers one ping.
///
/// Feishu's protocol has no method string on the wire: the frame role lives in
/// the `type` header, so the pong is expressed there. Identity is echoed and
/// the payload is empty.
#[must_use]
pub fn pong_frame(frame: &Frame) -> Frame {
    let mut pong = Frame {
        seq_id: frame.seq_id,
        log_id: frame.log_id,
        service: frame.service,
        method: frame.method,
        headers: frame.headers.clone(),
        payload_encoding: None,
        payload_type: None,
        payload: None,
        log_id_new: frame.log_id_new.clone(),
    };
    set_header(&mut pong, TYPE_HEADER, PONG_TYPE);
    pong
}

/// Build the ping frame that keeps an idle connection alive.
///
/// The frame carries no payload and a zero method: the role lives in the
/// `type` header. The sequence number is the caller's; `log_id` is zero
/// because the platform assigns the log identifier on the frames it sends.
#[must_use]
pub fn ping_frame(service: i32, seq_id: u64) -> Frame {
    Frame {
        seq_id,
        log_id: 0,
        service,
        method: 0,
        headers: vec![Header {
            key: TYPE_HEADER.to_string(),
            value: PING_TYPE.to_string(),
        }],
        payload_encoding: None,
        payload_type: None,
        payload: None,
        log_id_new: None,
    }
}

/// Pending fragments of one multi-frame event.
#[derive(Debug)]
struct Pending {
    first_seen_millis: i64,
    sum: u32,
    parts: BTreeMap<u32, Vec<u8>>,
}

/// Reassembles events that the platform splits across frames.
///
/// Fragments are grouped by the `message_id` header and ordered by `seq` until
/// all `sum` fragments are present. A repeated `seq` is ignored, so a
/// retransmitted frame cannot duplicate bytes. Events with no fragment headers,
/// or with a single fragment, are returned immediately.
#[derive(Debug, Default)]
pub struct Reassembler {
    pending: HashMap<String, Pending>,
}

impl Reassembler {
    /// Create an empty reassembler.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Accept one frame.
    ///
    /// Returns `Ok(Some(bytes))` only when the event is complete, so the caller
    /// never ingests a partial event.
    ///
    /// # Errors
    ///
    /// Returns [`ChannelError::Protocol`] when `seq` or `sum` is present but not
    /// a `u32`, or when a fragment contradicts the event's recorded `sum`.
    pub fn push(&mut self, frame: Frame) -> Result<Option<Vec<u8>>, ChannelError> {
        let message_id = header_value(&frame, MESSAGE_ID_HEADER).map(str::to_string);
        let seq = header_u32(&frame, SEQ_HEADER)?;
        let sum = header_u32(&frame, SUM_HEADER)?;
        let (Some(message_id), Some(seq), Some(sum)) = (message_id, seq, sum) else {
            // Not a fragmented event: hand the payload straight through.
            return Ok(Some(frame.payload.unwrap_or_default()));
        };
        if sum <= 1 {
            return Ok(Some(frame.payload.unwrap_or_default()));
        }
        if seq >= sum {
            // Out-of-range fragments are not part of this event; keep them out
            // of the entry so they cannot stand in for a missing fragment.
            return Ok(None);
        }

        let payload = frame.payload.unwrap_or_default();
        let complete = {
            let entry = self
                .pending
                .entry(message_id.clone())
                .or_insert_with(|| Pending {
                    first_seen_millis: now_millis(),
                    sum,
                    parts: BTreeMap::new(),
                });
            if entry.sum != sum {
                return Err(ChannelError::Protocol(format!(
                    "frame for message {message_id} carries sum {sum}, expected {}",
                    entry.sum
                )));
            }
            entry.parts.entry(seq).or_insert(payload);
            // Completion needs every expected index exactly once, not merely
            // the right number of fragments: `seq = 5, sum = 2` must not pass
            // for a complete event.
            (0..entry.sum).all(|seq| entry.parts.contains_key(&seq))
        };
        if !complete {
            return Ok(None);
        }

        let Some(entry) = self.pending.remove(&message_id) else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        for part in entry.parts.into_values() {
            bytes.extend_from_slice(&part);
        }
        Ok(Some(bytes))
    }

    /// Drop events whose first fragment arrived before `ts_millis`.
    pub fn evict_before(&mut self, ts_millis: i64) {
        self.pending
            .retain(|_, entry| entry.first_seen_millis >= ts_millis);
    }
}

fn header_value<'a>(frame: &'a Frame, key: &str) -> Option<&'a str> {
    frame
        .headers
        .iter()
        .find(|header| header.key == key)
        .map(|header| header.value.as_str())
}

fn header_u32(frame: &Frame, key: &str) -> Result<Option<u32>, ChannelError> {
    header_value(frame, key)
        .map(|value| {
            value.parse::<u32>().map_err(|error| {
                ChannelError::Protocol(format!("frame header {key} is not a u32: {error}"))
            })
        })
        .transpose()
}

fn set_header(frame: &mut Frame, key: &str, value: &str) {
    if let Some(header) = frame.headers.iter_mut().find(|header| header.key == key) {
        header.value = value.to_string();
    } else {
        frame.headers.push(Header {
            key: key.to_string(),
            value: value.to_string(),
        });
    }
}

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_millis()).ok())
        .unwrap_or(i64::MAX)
}
