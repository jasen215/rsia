//! Attachment limits and the MIME whitelist (spec 70 §3 rules 1 and 2).

/// Largest single attachment the daemon accepts.
pub const MAX_ATTACHMENT_BYTES: u64 = 20 * 1024 * 1024;

/// Largest attachment total one turn may reference.
pub const MAX_TURN_ATTACHMENT_BYTES: u64 = 40 * 1024 * 1024;

/// Raw bytes per `blob.put` chunk (spec 24 §3 rule 17).
pub const BLOB_CHUNK_BYTES: usize = 512 * 1024;

/// Largest raw chunk `blob.get` returns.
pub const MAX_BLOB_CHUNK_BYTES: usize = BLOB_CHUNK_BYTES;

/// The bare type of a MIME value, lowercased and without parameters.
fn bare_mime(mime: &str) -> String {
    mime.split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

/// Whether an attachment of `mime` is inside the frozen whitelist.
#[must_use]
pub fn is_allowed_mime(mime: &str) -> bool {
    let mime = bare_mime(mime);
    matches!(mime.as_str(), "image/png" | "image/jpeg" | "image/webp") || mime.starts_with("text/")
}

/// Whether `mime` is one of the three accepted image types.
#[must_use]
pub fn is_image_mime(mime: &str) -> bool {
    matches!(
        bare_mime(mime).as_str(),
        "image/png" | "image/jpeg" | "image/webp"
    )
}

/// Whether `mime` is a text type.
#[must_use]
pub fn is_text_mime(mime: &str) -> bool {
    bare_mime(mime).starts_with("text/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_limits_are_the_spec_values() {
        assert_eq!(MAX_ATTACHMENT_BYTES, 20 * 1024 * 1024);
        assert_eq!(MAX_TURN_ATTACHMENT_BYTES, 40 * 1024 * 1024);
        assert_eq!(BLOB_CHUNK_BYTES, 512 * 1024);
        assert_eq!(MAX_BLOB_CHUNK_BYTES, BLOB_CHUNK_BYTES);
    }

    #[test]
    fn the_whitelist_accepts_only_the_frozen_mimes() {
        for mime in [
            "image/png",
            "image/jpeg",
            "image/webp",
            "text/plain",
            "text/markdown",
        ] {
            assert!(is_allowed_mime(mime), "{mime}");
        }
        for mime in [
            "application/json",
            "application/pdf",
            "image/gif",
            "video/mp4",
            "",
        ] {
            assert!(!is_allowed_mime(mime), "{mime}");
        }
        assert!(is_allowed_mime("text/plain; charset=utf-8"));
    }

    #[test]
    fn image_and_text_helpers_split_the_whitelist() {
        assert!(is_image_mime("image/png"));
        assert!(!is_image_mime("text/plain"));
        assert!(is_text_mime("text/markdown"));
        assert!(!is_text_mime("image/jpeg"));
    }
}
