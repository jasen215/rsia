//! Async frame reading over the shared line codec.
//!
//! The synchronous `read_frame` cannot be used on an async socket, so the
//! client buffers lines itself and calls `decode_frame` for request-shaped
//! frames. A response has no `method`, which is how the two are told apart.

use rsia_protocol::{
    FrameError, Incoming, MAX_FRAME_BYTES, Notification, ProtocolRejection, Response, decode_frame,
};
use tokio::io::{AsyncBufRead, AsyncBufReadExt};

use crate::ClientError;

/// One frame received from the daemon.
pub(crate) enum PeerFrame {
    Response(Response),
    Notification(Notification),
}

/// Read one line, including its trailing newline, without the synchronous
/// `read_frame`.
///
/// `Ok(None)` is a clean end of stream between frames; `Truncated` is EOF in
/// the middle of a frame; `TooLarge` means the content exceeded
/// [`MAX_FRAME_BYTES`], excluding the newline.
pub(crate) async fn read_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<Option<Vec<u8>>, FrameError> {
    let mut buffer = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return if buffer.is_empty() {
                Ok(None)
            } else {
                Err(FrameError::Truncated)
            };
        }

        if let Some(position) = available.iter().position(|byte| *byte == b'\n') {
            if buffer.len() + position > MAX_FRAME_BYTES {
                return Err(FrameError::TooLarge {
                    limit: MAX_FRAME_BYTES,
                });
            }
            buffer.extend_from_slice(&available[..=position]);
            reader.consume(position + 1);
            return Ok(Some(buffer));
        }

        if buffer.len() + available.len() > MAX_FRAME_BYTES {
            return Err(FrameError::TooLarge {
                limit: MAX_FRAME_BYTES,
            });
        }
        let len = available.len();
        buffer.extend_from_slice(available);
        reader.consume(len);
    }
}

/// Decode one line into the only two shapes a daemon may send.
pub(crate) fn decode_peer_frame(line: &[u8]) -> Result<PeerFrame, FrameError> {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if line.len() > MAX_FRAME_BYTES {
        return Err(FrameError::TooLarge {
            limit: MAX_FRAME_BYTES,
        });
    }
    let text = std::str::from_utf8(line).map_err(|_| FrameError::NotUtf8)?;
    let value: serde_json::Value = serde_json::from_str(text)
        .map_err(|_| FrameError::Rejection(ProtocolRejection::parse_error(None)))?;
    if value.get("method").is_some() {
        return match decode_frame(line)? {
            Incoming::Notification(notification) => Ok(PeerFrame::Notification(notification)),
            Incoming::Request(_) => Err(FrameError::Rejection(ProtocolRejection::invalid_request(
                None,
                "server sent a request",
            ))),
        };
    }
    Response::parse(text)
        .map(PeerFrame::Response)
        .map_err(FrameError::Rejection)
}

/// Reject an outgoing frame whose content exceeds the wire limit.
pub(crate) fn check_frame_size(bytes: &[u8]) -> Result<(), ClientError> {
    if bytes.len().saturating_sub(1) > MAX_FRAME_BYTES {
        Err(ClientError::FrameTooLarge {
            limit: MAX_FRAME_BYTES,
        })
    } else {
        Ok(())
    }
}

/// Rebuild a `FrameError` so every in-flight request can own one.
pub(crate) fn clone_frame_error(error: &FrameError) -> FrameError {
    match error {
        FrameError::Io(error) => {
            FrameError::Io(std::io::Error::new(error.kind(), error.to_string()))
        }
        FrameError::Rejection(rejection) => FrameError::Rejection(rejection.clone()),
        FrameError::TooLarge { limit } => FrameError::TooLarge { limit: *limit },
        FrameError::Truncated => FrameError::Truncated,
        FrameError::NotUtf8 => FrameError::NotUtf8,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsia_protocol::{EventId, MAX_FRAME_BYTES, NotificationEnvelope, RequestId, Timestamp};
    use serde_json::json;
    use tokio::io::BufReader;

    fn response_line() -> Vec<u8> {
        rsia_protocol::encode_frame(&rsia_protocol::Outgoing::Response(
            rsia_protocol::Response::success(RequestId::Number(1), json!({"ok": true})),
        ))
        .unwrap()
    }

    fn notification_line() -> Vec<u8> {
        let envelope = NotificationEnvelope::daemon(
            "daemon.warning",
            "1.0",
            EventId::new(),
            Timestamp::from_millis(1_793_232_000_000),
            json!({"code": "slow", "message": "slow disk"}),
        );
        rsia_protocol::encode_frame(&rsia_protocol::Outgoing::Notification(
            envelope.to_notification(),
        ))
        .unwrap()
    }

    #[tokio::test]
    async fn a_line_arrives_with_its_newline_and_eof_is_none() {
        let mut reader = BufReader::new(&b"one\ntwo\n"[..]);
        assert_eq!(read_line(&mut reader).await.unwrap().unwrap(), b"one\n");
        assert_eq!(read_line(&mut reader).await.unwrap().unwrap(), b"two\n");
        assert!(read_line(&mut reader).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn an_unterminated_tail_is_truncated() {
        let mut reader = BufReader::new(&b"one"[..]);
        assert!(matches!(
            read_line(&mut reader).await,
            Err(FrameError::Truncated)
        ));
    }

    #[tokio::test]
    async fn exactly_the_limit_is_accepted_and_one_more_is_too_large() {
        let mut at_limit = vec![b'a'; MAX_FRAME_BYTES];
        at_limit.push(b'\n');
        let mut reader = BufReader::new(&at_limit[..]);
        assert_eq!(
            read_line(&mut reader).await.unwrap().unwrap().len(),
            MAX_FRAME_BYTES + 1
        );

        let mut over = vec![b'a'; MAX_FRAME_BYTES + 1];
        over.push(b'\n');
        let mut reader = BufReader::new(&over[..]);
        assert!(matches!(
            read_line(&mut reader).await,
            Err(FrameError::TooLarge { .. })
        ));
    }

    #[test]
    fn responses_and_notifications_are_distinguished() {
        assert!(matches!(
            decode_peer_frame(&response_line()).unwrap(),
            PeerFrame::Response(_)
        ));
        assert!(matches!(
            decode_peer_frame(&notification_line()).unwrap(),
            PeerFrame::Notification(_)
        ));
    }

    #[test]
    fn a_server_request_is_a_protocol_rejection() {
        let line = br#"{"jsonrpc":"2.0","id":1,"method":"m","params":{"protocol_version":"1.0"}}"#;
        assert!(matches!(
            decode_peer_frame(line),
            Err(FrameError::Rejection(_))
        ));
    }

    #[test]
    fn malformed_and_non_utf8_lines_are_errors() {
        assert!(matches!(
            decode_peer_frame(b"\n"),
            Err(FrameError::Rejection(_))
        ));
        assert!(matches!(
            decode_peer_frame(b"{\"jsonrpc\":\xff}\n"),
            Err(FrameError::NotUtf8)
        ));
    }

    #[test]
    fn frame_size_counts_content_without_the_newline() {
        let mut bytes = vec![b'x'; MAX_FRAME_BYTES];
        bytes.push(b'\n');
        assert!(check_frame_size(&bytes).is_ok());
        bytes.insert(bytes.len() - 1, b'x');
        assert!(matches!(
            check_frame_size(&bytes),
            Err(ClientError::FrameTooLarge { limit }) if limit == MAX_FRAME_BYTES
        ));
    }

    #[test]
    fn a_cloned_frame_error_keeps_its_variant_and_limit() {
        let cloned = clone_frame_error(&FrameError::TooLarge {
            limit: MAX_FRAME_BYTES,
        });
        assert!(matches!(
            cloned,
            FrameError::TooLarge { limit } if limit == MAX_FRAME_BYTES
        ));
    }
}
