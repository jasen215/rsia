//! Frame reading for the connection loop.
//!
//! The wire format is one UTF-8 JSON object per line. The connection loop needs
//! a read that can be cancelled by shutdown, idle, and activity wakeups without
//! losing bytes, so the accumulating buffer lives with the caller and only
//! completed frames are handed back.

use tokio::io::{AsyncBufRead, AsyncBufReadExt};

/// A failure to read one frame off the wire.
#[derive(Debug, thiserror::Error)]
pub enum FrameReadError {
    /// The underlying reader failed.
    #[error("frame io error: {0}")]
    Io(#[from] std::io::Error),
    /// The input ended before a line terminator.
    #[error("frame ended before a newline")]
    Truncated,
    /// The frame content exceeded the configured limit.
    #[error("frame exceeds the configured limit")]
    TooLarge,
}

/// Read one frame, including its trailing `\n`.
///
/// The content limit excludes the trailing newline. `None` means the stream
/// ended cleanly between frames; bytes without a terminator are
/// [`FrameReadError::Truncated`]; more content than `limit` is
/// [`FrameReadError::TooLarge`].
///
/// # Errors
///
/// Returns [`FrameReadError::Io`] when the reader fails, plus `Truncated` and
/// `TooLarge` as described above.
pub async fn read_frame_bytes<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    limit: usize,
) -> Result<Option<Vec<u8>>, FrameReadError> {
    let mut buffer = Vec::new();
    read_into(reader, &mut buffer, limit).await
}

/// Read one frame into `buffer`, which is cleared before it is returned.
///
/// Bytes are appended to `buffer` before they are consumed, so cancelling the
/// future at any `.await` loses nothing: the caller keeps the partial frame and
/// resumes by calling again with the same buffer.
///
/// # Errors
///
/// Same cases as [`read_frame_bytes`].
pub(crate) async fn read_into<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    buffer: &mut Vec<u8>,
    limit: usize,
) -> Result<Option<Vec<u8>>, FrameReadError> {
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return if buffer.is_empty() {
                Ok(None)
            } else {
                Err(FrameReadError::Truncated)
            };
        }

        if let Some(position) = available.iter().position(|byte| *byte == b'\n') {
            // `position` counts the content bytes before the terminator.
            if buffer.len() + position > limit {
                return Err(FrameReadError::TooLarge);
            }
            buffer.extend_from_slice(&available[..=position]);
            reader.consume(position + 1);
            return Ok(Some(std::mem::take(buffer)));
        }

        if buffer.len() + available.len() > limit {
            return Err(FrameReadError::TooLarge);
        }
        let len = available.len();
        buffer.extend_from_slice(available);
        reader.consume(len);
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::BufReader;

    use super::*;

    #[tokio::test]
    async fn a_line_is_returned_with_its_newline() {
        let mut reader = BufReader::new(&b"one\n"[..]);
        assert_eq!(
            read_frame_bytes(&mut reader, 8).await.unwrap().unwrap(),
            b"one\n"
        );
        assert!(read_frame_bytes(&mut reader, 8).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn an_unterminated_tail_is_truncated() {
        let mut reader = BufReader::new(&b"one"[..]);
        assert!(matches!(
            read_frame_bytes(&mut reader, 8).await,
            Err(FrameReadError::Truncated)
        ));
    }

    #[tokio::test]
    async fn a_line_over_the_limit_is_too_large() {
        let mut reader = BufReader::new(&b"0123456789\n"[..]);
        assert!(matches!(
            read_frame_bytes(&mut reader, 8).await,
            Err(FrameReadError::TooLarge)
        ));
    }
}
