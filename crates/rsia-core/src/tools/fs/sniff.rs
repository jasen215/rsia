//! Binary detection and the frozen media-type table (spec 49 §3.5).
//!
//! The extension set and its media types are part of the public contract. A
//! change to either raises `ReadCoverage.version`. The system MIME database is
//! never consulted.

use std::path::Path;

/// Media type reported for an extension outside the frozen set.
pub const OCTET_STREAM: &str = "application/octet-stream";

/// The frozen extension set and the media type each extension reports.
const MEDIA_TYPES: &[(&str, &str)] = &[
    ("png", "image/png"),
    ("jpg", "image/jpeg"),
    ("jpeg", "image/jpeg"),
    ("gif", "image/gif"),
    ("bmp", "image/bmp"),
    ("ico", "image/x-icon"),
    ("tif", "image/tiff"),
    ("tiff", "image/tiff"),
    ("webp", "image/webp"),
    ("zip", "application/zip"),
    ("tar", "application/x-tar"),
    ("gz", "application/gzip"),
    ("bz2", "application/x-bzip2"),
    ("xz", "application/x-xz"),
    ("7z", "application/x-7z-compressed"),
    ("rar", "application/vnd.rar"),
    ("exe", "application/vnd.microsoft.portable-executable"),
    ("dll", "application/vnd.microsoft.portable-executable"),
    ("so", "application/x-sharedlib"),
    ("dylib", "application/x-sharedlib"),
    ("o", "application/x-object"),
    ("a", "application/x-archive"),
    ("class", "application/java-vm"),
    ("pyc", "application/x-python-code"),
    ("wasm", "application/wasm"),
    ("mp3", "audio/mpeg"),
    ("mp4", "video/mp4"),
    ("avi", "video/x-msvideo"),
    ("mov", "video/quicktime"),
    ("mkv", "video/x-matroska"),
    ("flac", "audio/flac"),
    ("ogg", "audio/ogg"),
    ("wav", "audio/wav"),
    ("pdf", "application/pdf"),
    (
        "docx",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ),
    (
        "xlsx",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ),
    (
        "pptx",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    ),
    ("woff", "font/woff"),
    ("woff2", "font/woff2"),
    ("ttf", "font/ttf"),
    ("otf", "font/otf"),
];

/// The media type for an extension, compared ASCII-case-insensitively.
///
/// `extension` is passed without the dot. Unknown and missing extensions
/// report [`OCTET_STREAM`].
#[must_use]
pub fn media_type_for(extension: &str) -> &'static str {
    let lowered = extension.to_ascii_lowercase();
    MEDIA_TYPES
        .iter()
        .find(|(known, _)| *known == lowered)
        .map_or(OCTET_STREAM, |(_, media_type)| *media_type)
}

/// Whether the path's extension belongs to the frozen binary set.
#[must_use]
pub fn is_binary_name(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| media_type_for(extension) != OCTET_STREAM)
}

/// The media type for a path, or [`OCTET_STREAM`] when it has no extension.
#[must_use]
pub fn media_type_for_path(path: &Path) -> &'static str {
    path.extension()
        .and_then(|extension| extension.to_str())
        .map_or(OCTET_STREAM, media_type_for)
}
