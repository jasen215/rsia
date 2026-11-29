//! Clipboard reads for attachment paste (spec 70.1).
//!
//! The write side lives in [`crate::copy::clipboard`]; this module is the read
//! side. Reads are blocking (`osascript`, `arboard`), so the interactive loop
//! runs them on a blocking thread and applies the [`PasteOutcome`] that comes
//! back through its channel. An injected [`ClipboardReader`] keeps tests off
//! the real pasteboard. The paste hint itself is a static shortcut-hints row
//! entry, not a clipboard read (spec 70.1 §4 rule 3).

use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use arboard::ImageData;
use rsia_client::attachment::{PreparedAttachment, prepare_bytes, prepare_path};

/// macOS shows an image clipboard as several flavors at once; these class
/// names are the ones the paste hint recognizes (spec 70.1 §3 rule 7).
const IMAGE_CLASS_MARKERS: [&str; 4] = ["PNGf", "JPEG picture", "TIFF picture", "GIF picture"];

/// One paste takes at most this many files; the rest are ignored with a note
/// (spec 70.1 §3 rule 5, aligned with the per-connection attachment cap).
pub const MAX_PASTE_FILES: usize = 8;

/// What one clipboard read resolved to (spec 70.1 §3 rules 2-4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasteResult {
    /// The clipboard held file flavors; every entry is already validated.
    Files {
        /// One prepared attachment per accepted file, one error message per
        /// rejected one, in clipboard order.
        staged: Vec<Result<PreparedAttachment, String>>,
        /// Files beyond [`MAX_PASTE_FILES`], ignored.
        ignored_more: usize,
    },
    /// The clipboard held an image; it is already PNG-encoded and validated.
    Image(Result<PreparedAttachment, String>),
    /// Only text: the caller inserts it into the draft like a bracketed paste.
    Text(String),
    /// Nothing the paste path can use.
    Empty,
}

/// One finished background paste read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasteOutcome {
    /// Whether the user asked for it explicitly (Ctrl+V). An implicit
    /// trigger (an empty paste) stays silent when there is nothing to paste.
    pub explicit: bool,
    pub result: PasteResult,
}

/// The blocking clipboard read seam.
///
/// Production uses [`OsClipboardReader`]; tests inject a fake so they never
/// touch the real pasteboard.
pub trait ClipboardReader: Send + Sync + 'static {
    /// Reads the clipboard for one paste action: files, then image, then text.
    fn read_paste(&self) -> PasteResult;
    /// Whether this reader can see file-url flavors, so an empty bracketed
    /// paste should run the attachment check (macOS only, spec 70.1 §4).
    fn reads_file_urls(&self) -> bool {
        false
    }
}

/// The production reader: `osascript` for flavor detection and file URLs on
/// macOS, `arboard` for image and text everywhere.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsClipboardReader;

impl ClipboardReader for OsClipboardReader {
    fn read_paste(&self) -> PasteResult {
        if cfg!(target_os = "macos") {
            let flavors = probe_flavors();
            if flavors.files {
                return read_files();
            }
            if flavors.image {
                return read_image();
            }
        } else if let PasteResult::Image(Ok(prepared)) = read_image() {
            // Without a flavor probe the image read is itself the probe: an
            // error here usually means no image, so fall through to text.
            return PasteResult::Image(Ok(prepared));
        }
        read_text()
    }

    fn reads_file_urls(&self) -> bool {
        cfg!(target_os = "macos")
    }
}

/// The flavor classes one `clipboard info` run can report.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Flavors {
    files: bool,
    image: bool,
}

/// Runs `osascript -e 'clipboard info'` and classifies the output.
///
/// One process spawn answers every question the read path has without
/// reading any bytes; a failure simply reports no flavors (spec 70.1 §5).
fn probe_flavors() -> Flavors {
    let Ok(output) = Command::new("osascript")
        .arg("-e")
        .arg("clipboard info")
        .output()
    else {
        return Flavors::default();
    };
    if !output.status.success() {
        return Flavors::default();
    }
    let text = String::from_utf8_lossy(&output.stdout);
    flavors_from_info(&text)
}

/// Classifies one `clipboard info` dump.
#[must_use]
fn flavors_from_info(info: &str) -> Flavors {
    Flavors {
        files: info.contains("alias,") || info.contains("list,"),
        image: IMAGE_CLASS_MARKERS
            .iter()
            .any(|marker| info.contains(marker)),
    }
}

/// Enumerates the clipboard's file URLs and validates each one through the
/// `/attach` pipeline (spec 70.1 §3 rules 2 and 5).
fn read_files() -> PasteResult {
    let script = "set out to \"\"
repeat with f in (the clipboard as list)
  set out to out & (POSIX path of (contents of f)) & linefeed
end repeat
return out";
    let Ok(output) = Command::new("osascript").arg("-e").arg(script).output() else {
        return PasteResult::Empty;
    };
    if !output.status.success() {
        return PasteResult::Empty;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let paths: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    if paths.is_empty() {
        return PasteResult::Empty;
    }
    let mut staged = Vec::new();
    let mut ignored_more = 0;
    for (index, path) in paths.iter().enumerate() {
        if index >= MAX_PASTE_FILES {
            ignored_more += 1;
            continue;
        }
        staged.push(
            prepare_path(std::path::Path::new(path.trim())).map_err(|error| error.to_string()),
        );
    }
    PasteResult::Files {
        staged,
        ignored_more,
    }
}

/// Reads the clipboard image, re-encodes it as PNG, and validates it.
fn read_image() -> PasteResult {
    let result = arboard::Clipboard::new()
        .and_then(|mut clipboard| clipboard.get_image())
        .map_err(|error| error.to_string())
        .and_then(|image| encode_png(&image).and_then(stage_png));
    PasteResult::Image(result)
}

/// Names and validates one clipboard image (spec 70.1 §3 rule 3).
fn stage_png(bytes: Vec<u8>) -> Result<PreparedAttachment, String> {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|since| since.as_millis())
        .unwrap_or_default();
    prepare_bytes(format!("pasted-image-{stamp}.png"), "image/png", bytes)
        .map_err(|error| error.to_string())
}

/// Encodes RGBA pixels from `arboard` as PNG.
fn encode_png(image: &ImageData<'_>) -> Result<Vec<u8>, String> {
    if image.width == 0 || image.height == 0 {
        return Err("empty image".into());
    }
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, image.width as u32, image.height as u32);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().map_err(|error| error.to_string())?;
    writer
        .write_image_data(&image.bytes)
        .map_err(|error| error.to_string())?;
    // The writer borrows `out` until dropped; finishing first is required
    // for a valid PNG stream anyway.
    drop(writer);
    Ok(out)
}

/// Reads clipboard text for the paste fallback.
fn read_text() -> PasteResult {
    let text = arboard::Clipboard::new()
        .and_then(|mut clipboard| clipboard.get_text())
        .unwrap_or_default();
    if text.is_empty() {
        PasteResult::Empty
    } else {
        PasteResult::Text(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_single_file_copy_reports_files() {
        // Observed 2026-11-22 on macOS 26: Finder copy of one file.
        let flavors = flavors_from_info("alias, 310");
        assert!(flavors.files);
        assert!(!flavors.image);
    }

    #[test]
    fn a_multi_file_copy_reports_files() {
        // Observed 2026-11-22 on macOS 26: Finder copy of two files.
        let flavors = flavors_from_info("list, 640, list, 640");
        assert!(flavors.files);
        assert!(!flavors.image);
    }

    #[test]
    fn a_screenshot_reports_images() {
        // Observed 2026-11-22 on macOS 26 after `screencapture -c`: many
        // image flavors coexist; PNGf is the one the reader prefers.
        let info = "\u{ab}class PNGf\u{bb}, 1056693, \u{ab}class AVIF\u{bb}, 13323, \
            \u{ab}class 8BPS\u{bb}, 20985122, GIF picture, 22811, JPEG picture, 161599, \
            TIFF picture, 30427174, \u{ab}class BMP \u{bb}, 30424458";
        let flavors = flavors_from_info(info);
        assert!(flavors.image);
        assert!(!flavors.files);
    }

    #[test]
    fn plain_text_reports_nothing_special() {
        let flavors = flavors_from_info(
            "\u{ab}class RTF \u{bb}, 542, \u{ab}class utf8\u{bb}, 168, string, 168, \
            Unicode text, 336",
        );
        assert!(!flavors.files);
        assert!(!flavors.image);
    }

    #[test]
    fn an_image_and_files_report_both_flavors() {
        let flavors = flavors_from_info("alias, 310, \u{ab}class PNGf\u{bb}, 12");
        assert!(flavors.files);
        assert!(flavors.image);
    }
}
