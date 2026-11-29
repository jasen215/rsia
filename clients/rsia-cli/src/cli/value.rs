//! Single-value parsers lifted out of the former `from_tree` checks (41.10).
//!
//! `add_dir` and `from_seq` run as clap value parsers; a failure is a clap
//! `InvalidValue`: multi-line, stderr, exit 2 (41.13). `agent_id` is both a
//! clap parser (init) and the semantic agent converter's parser, so its failure
//! is either clap-direct or a one-line `UsageError`, with the same text.

use rsia_protocol::{AddDirParams, AgentId};

/// `/path` and `/path:ro` are read-only; `/path:rw` is writable.
pub(crate) fn add_dir(value: &str) -> Result<AddDirParams, String> {
    let (path, write) = if let Some(path) = value.strip_suffix(":rw") {
        (path, true)
    } else if let Some(path) = value.strip_suffix(":ro") {
        (path, false)
    } else {
        (value, false)
    };
    if path.is_empty() {
        return Err("--add-dir needs a non-empty path".to_string());
    }
    Ok(AddDirParams {
        path: path.to_string(),
        write,
    })
}

/// `--from-seq`: a positive replay sequence.
pub(crate) fn from_seq(value: &str) -> Result<u64, String> {
    let seq: u64 = value
        .parse()
        .map_err(|_| format!("invalid --from-seq: {value}"))?;
    if seq == 0 {
        return Err("--from-seq must be at least 1".to_string());
    }
    Ok(seq)
}

/// `--agent-id`: a slug, with the init command's suggestion on failure.
pub(crate) fn agent_id(value: &str) -> Result<AgentId, String> {
    AgentId::parse(value).map_err(|_| {
        let suggestion = AgentId::suggest(value)
            .map(|suggestion| format!("; try {suggestion:?}"))
            .unwrap_or_default();
        format!("invalid agent id: {value}{suggestion}")
    })
}

#[cfg(test)]
mod tests {
    use super::{add_dir, agent_id, from_seq};

    #[test]
    fn add_dir_keeps_the_trailing_mode_and_rejects_an_empty_path() {
        assert_eq!(add_dir("/tmp/a:b:rw").expect("rw").path, "/tmp/a:b");
        assert!(add_dir("/tmp/a:b:rw").expect("rw").write);
        assert_eq!(add_dir("/x:ro").expect("ro").path, "/x");
        assert!(!add_dir("/x:ro").expect("ro").write);
        assert_eq!(
            add_dir(":rw").expect_err("empty"),
            "--add-dir needs a non-empty path"
        );
    }

    #[test]
    fn from_seq_rejects_zero_and_a_non_number() {
        assert_eq!(from_seq("4").expect("four"), 4);
        assert_eq!(
            from_seq("0").expect_err("zero"),
            "--from-seq must be at least 1"
        );
        assert_eq!(
            from_seq("abc").expect_err("text"),
            "invalid --from-seq: abc"
        );
    }

    #[test]
    fn agent_id_carries_the_suggestion() {
        assert_eq!(
            agent_id("Bad").expect_err("upper case"),
            "invalid agent id: Bad; try \"bad\""
        );
        assert_eq!(agent_id("scout").expect("slug").as_str(), "scout");
    }
}
