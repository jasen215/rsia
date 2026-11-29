//! Front-matter documents and prose splitting (spec 28 §3.6).
//!
//! Machine configuration lives in `config.toml`; the files read here are
//! content. Only the splitter and the raw document reader remain.

use std::fs;
use std::path::Path;

use serde_yaml_ng::Value;

use super::ConfigError;

/// A front-matter document before it is typed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    pub header: Value,
    pub body: String,
}

/// Split `---\n<yaml>---\n<body>` into its YAML block and body.
///
/// The YAML block keeps its trailing newline. A document that does not start
/// with `---\n` or does not close the block returns `None`.
pub fn split_front_matter(text: &str) -> Option<(&str, &str)> {
    let rest = text.strip_prefix("---\n")?;
    let end = rest.find("\n---\n")?;
    Some((&rest[..end + 1], &rest[end + 5..]))
}

/// Read a front-matter document. A missing file is `None`; an existing file
/// without a YAML block is `ConfigInvalid`.
pub fn read_document(path: &Path) -> Result<Option<Document>, ConfigError> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(ConfigError::invalid(
                "front_matter",
                format!("{}: {error}", path.display()),
            ));
        }
    };
    let Some((yaml, body)) = split_front_matter(&text) else {
        return Err(ConfigError::invalid(
            "front_matter",
            format!("{}: missing YAML block", path.display()),
        ));
    };
    let header: Value = serde_yaml_ng::from_str(yaml)
        .map_err(|error| ConfigError::invalid("front_matter", error.to_string()))?;
    Ok(Some(Document {
        header,
        body: body.to_string(),
    }))
}
