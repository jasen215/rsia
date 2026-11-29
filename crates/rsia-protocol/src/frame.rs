//! Line framing for the JSON-RPC envelope.
//!
//! The wire format is one UTF-8 JSON object per line, terminated by `\n`.
//! [`encode_frame`] and [`decode_frame`] are the byte-level primitives; the
//! synchronous [`read_frame`] and [`write_frame`] are thin wrappers. Async
//! transports buffer lines themselves and call the byte-level functions, so
//! every transport shares one codec.

use std::io::{BufRead, ErrorKind, Write};

use crate::envelope::parse_frame;
use crate::reject::ProtocolRejection;
use crate::{Incoming, Notification, Request, Response};

/// Maximum bytes in one frame, excluding the trailing `\n`.
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// A frame this process may write.
#[derive(Debug, Clone, PartialEq)]
pub enum Outgoing {
    /// A request that expects a response.
    Request(Request),
    /// A response to a request.
    Response(Response),
    /// A notification that expects no response.
    Notification(Notification),
}

/// A framing failure.
#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    /// The underlying reader or writer failed.
    #[error("frame io error: {0}")]
    Io(#[from] std::io::Error),
    /// The bytes were a frame, but not a valid envelope.
    #[error("frame protocol error: {0}")]
    Rejection(#[from] ProtocolRejection),
    /// The frame exceeded [`MAX_FRAME_BYTES`].
    #[error("frame exceeds {limit} bytes")]
    TooLarge {
        /// The configured limit.
        limit: usize,
    },
    /// The input ended before a line terminator.
    #[error("frame ended before a newline")]
    Truncated,
    /// The frame was not valid UTF-8.
    #[error("frame is not valid UTF-8")]
    NotUtf8,
}

/// Serialize one frame to a single line ending in `\n`.
///
/// # Errors
///
/// Returns the serializer error if the envelope cannot be encoded.
pub fn encode_frame(frame: &Outgoing) -> Result<Vec<u8>, serde_json::Error> {
    let mut bytes = match frame {
        Outgoing::Request(request) => serde_json::to_vec(request)?,
        Outgoing::Response(response) => serde_json::to_vec(response)?,
        Outgoing::Notification(notification) => serde_json::to_vec(notification)?,
    };
    bytes.push(b'\n');
    Ok(bytes)
}

/// Decode one line, with or without its trailing `\n` and `\r`.
///
/// # Errors
///
/// Returns [`FrameError`] when the line is oversized, not UTF-8, or not a
/// valid envelope.
pub fn decode_frame(line: &[u8]) -> Result<Incoming, FrameError> {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if line.len() > MAX_FRAME_BYTES {
        return Err(FrameError::TooLarge {
            limit: MAX_FRAME_BYTES,
        });
    }
    let text = std::str::from_utf8(line).map_err(|_| FrameError::NotUtf8)?;
    Ok(parse_frame(text)?)
}

/// Read one frame from a buffered reader.
///
/// # Errors
///
/// Returns [`FrameError::Truncated`] when EOF arrives before a newline,
/// [`FrameError::TooLarge`] when the line exceeds [`MAX_FRAME_BYTES`], and
/// [`FrameError::Io`] for reader failures.
pub fn read_frame<R: BufRead>(reader: &mut R) -> Result<Incoming, FrameError> {
    let mut buffer = Vec::new();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return if buffer.is_empty() {
                Err(FrameError::Io(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "no frame available",
                )))
            } else {
                Err(FrameError::Truncated)
            };
        }

        if let Some(position) = available.iter().position(|byte| *byte == b'\n') {
            let take = position + 1;
            if buffer.len() + take > MAX_FRAME_BYTES + 1 {
                return Err(FrameError::TooLarge {
                    limit: MAX_FRAME_BYTES,
                });
            }
            buffer.extend_from_slice(&available[..take]);
            reader.consume(take);
            return decode_frame(&buffer);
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

/// Write one frame as a single line.
///
/// # Errors
///
/// Returns the writer error, or a serialization error mapped to
/// [`ErrorKind::InvalidData`].
pub fn write_frame<W: Write>(writer: &mut W, frame: &Outgoing) -> std::io::Result<()> {
    let bytes =
        encode_frame(frame).map_err(|error| std::io::Error::new(ErrorKind::InvalidData, error))?;
    writer.write_all(&bytes)
}
