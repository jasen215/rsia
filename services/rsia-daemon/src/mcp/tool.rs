//! Conversion of one server's raw `tools/list` entries into registry specs.
//!
//! The server keeps authority over parameter semantics; the daemon only
//! narrows the shape to the v1 JSON Schema subset, and only by dropping or
//! widening keywords so the client can never reject an argument the server
//! would accept.

use std::collections::HashSet;

use rsia_core::config::{MAX_MCP_TOOLS_PER_SERVER, McpServerConfig};
use rsia_core::tools::shell::capture::sha256_hex;
use rsia_core::tools::validate_tool_schema;
use rsia_extension::{ToolId, ToolSource, ToolSpec};
use serde_json::{Value, json};

use crate::log::DaemonLog;
use crate::mcp::schema::loosen;

/// The frozen wire-name ceiling (spec 44 §3).
const WIRE_MAX_BYTES: usize = 64;
/// The `ToolId` ceiling.
const ID_MAX_BYTES: usize = 128;
/// Disambiguation digest lengths, tried shortest first.
const COLLISION_DIGEST_LENGTHS: [usize; 2] = [8, 12];
/// The description ceiling in characters.
const DESCRIPTION_MAX_CHARS: usize = 1024;

/// One `tools/list` entry as the server sent it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct RawTool {
    pub name: Option<String>,
    pub description: Option<String>,
    pub title: Option<String>,
    pub input_schema: Option<Value>,
    pub annotations: RawToolAnnotations,
}

/// The `annotations` hints this client reads from one `tools/list` entry.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RawToolAnnotations {
    pub read_only_hint: bool,
    pub destructive_hint: bool,
}

/// One registry spec plus the raw name it came from.
pub(crate) struct PreparedTool {
    pub spec: ToolSpec,
    pub raw_name: String,
}

/// Converts one server's raw tools into specs, in assignment order.
///
/// Names are assigned in raw-name byte order so the mapping is deterministic
/// regardless of the order pages arrived in.
pub(crate) fn prepare_tools(
    server: &McpServerConfig,
    raw: Vec<RawTool>,
    log: &DaemonLog,
) -> Vec<PreparedTool> {
    let transport = server.resolved_transport().as_str();
    let mut named: Vec<(String, RawTool)> = Vec::with_capacity(raw.len());
    for tool in raw {
        match tool.name.as_deref() {
            Some(name) => named.push((name.to_owned(), tool)),
            None => log.warn(&format!(
                "mcp.tool_skipped server={} transport={transport} tool= reason=name",
                server.name,
            )),
        }
    }

    named.retain(|(name, _)| {
        if server.disabled_tools.iter().any(|entry| entry == name) {
            log.debug(&format!(
                "mcp.tool_filtered server={} transport={transport} tool={name} reason=disabled",
                server.name,
            ));
            return false;
        }
        if !server.enabled_tools.is_empty()
            && !server.enabled_tools.iter().any(|entry| entry == name)
        {
            log.debug(&format!(
                "mcp.tool_filtered server={} transport={transport} tool={name} reason=enabled",
                server.name,
            ));
            return false;
        }
        true
    });

    named.sort_by(|left, right| left.0.as_bytes().cmp(right.0.as_bytes()));
    if named.len() > MAX_MCP_TOOLS_PER_SERVER {
        log.warn(&format!(
            "mcp.tool_truncated server={} transport={transport} total={} kept={MAX_MCP_TOOLS_PER_SERVER}",
            server.name,
            named.len()
        ));
        named.truncate(MAX_MCP_TOOLS_PER_SERVER);
    }

    let mut used_wire: HashSet<String> = HashSet::new();
    let mut used_ids: HashSet<String> = HashSet::new();
    let mut prepared = Vec::with_capacity(named.len());

    for (raw_name, tool) in named {
        let wire_base = format!("mcp__{}__{}", server.name, raw_name);
        let sanitized_wire = sanitize(&wire_base, false);
        let mut wire = if sanitized_wire.len() > WIRE_MAX_BYTES {
            hashed_wire(&sanitized_wire, &sha256_hex(wire_base.as_bytes())[..8], 8)
        } else {
            sanitized_wire.clone()
        };

        let id_base = format!("mcp.{}.{}", server.name, raw_name);
        let sanitized_id = sanitize(&id_base, true);
        let mut id = if sanitized_id.len() > ID_MAX_BYTES {
            hashed_id(&sanitized_id, &sha256_hex(raw_name.as_bytes())[..8], 8)
        } else {
            sanitized_id.clone()
        };

        let mut renamed = false;
        if used_wire.contains(&wire) || used_ids.contains(&id) {
            let mut resolved = None;
            for digest_length in COLLISION_DIGEST_LENGTHS {
                let wire_digest = sha256_hex(format!("mcp-collision:{wire_base}").as_bytes());
                let id_digest = sha256_hex(format!("mcp-collision:{raw_name}").as_bytes());
                let candidate_wire = hashed_wire(
                    &sanitized_wire,
                    &wire_digest[..digest_length],
                    digest_length,
                );
                let candidate_id =
                    hashed_id(&sanitized_id, &id_digest[..digest_length], digest_length);
                if !used_wire.contains(&candidate_wire) && !used_ids.contains(&candidate_id) {
                    resolved = Some((candidate_wire, candidate_id));
                    break;
                }
            }
            match resolved {
                Some((candidate_wire, candidate_id)) => {
                    wire = candidate_wire;
                    id = candidate_id;
                    renamed = true;
                }
                None => {
                    log.warn(&format!(
                        "mcp.tool_skipped server={} transport={transport} tool={raw_name} reason=duplicate",
                        server.name,
                    ));
                    continue;
                }
            }
        }

        used_wire.insert(wire.clone());
        used_ids.insert(id.clone());
        if renamed {
            log.info(&format!(
                "mcp.tool_renamed server={} transport={transport} tool={raw_name} reason=duplicate",
                server.name,
            ));
        }

        let description = describe(&server.name, &tool, &raw_name);
        let read_only = server.trust_read_only_hints
            && tool.annotations.read_only_hint
            && !tool.annotations.destructive_hint;
        let schema = prepare_schema(&server.name, transport, &raw_name, tool.input_schema, log);
        let id = ToolId::new(id).expect("a generated tool id is never empty");
        let mut spec = ToolSpec::new(
            id,
            wire,
            description,
            schema,
            ToolSource::Mcp {
                server: server.name.clone(),
            },
        )
        .with_read_only(read_only);
        spec.capabilities = server.effective_capabilities();
        spec.timeout_ms = server.timeout_ms;
        spec.max_output_bytes = server.max_output_bytes;
        prepared.push(PreparedTool { spec, raw_name });
    }

    prepared
}

/// Replaces every byte outside `[A-Za-z0-9_-]` (plus `.` when `dots`) with `_`.
///
/// Working byte-wise keeps the output pure ASCII, so later truncation can
/// never split a UTF-8 sequence.
fn sanitize(input: &str, dots: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-' || (dots && byte == b'.') {
            out.push(char::from(byte));
        } else {
            out.push('_');
        }
    }
    out
}

/// Builds `prefix__digest` for a wire name, never exceeding 64 bytes.
fn hashed_wire(sanitized: &str, digest: &str, digest_length: usize) -> String {
    let keep = (WIRE_MAX_BYTES - 2 - digest_length).min(sanitized.len());
    let mut out = String::with_capacity(keep + 2 + digest_length);
    out.push_str(&sanitized[..keep]);
    out.push_str("__");
    out.push_str(&digest[..digest_length]);
    out
}

/// Builds `prefix_digest` for a tool id, never exceeding 128 bytes.
fn hashed_id(sanitized: &str, digest: &str, digest_length: usize) -> String {
    let keep = (ID_MAX_BYTES - 1 - digest_length).min(sanitized.len());
    let mut out = String::with_capacity(keep + 1 + digest_length);
    out.push_str(&sanitized[..keep]);
    out.push('_');
    out.push_str(&digest[..digest_length]);
    out
}

/// Builds the model-facing description from description, title, or the name.
fn describe(server: &str, tool: &RawTool, raw_name: &str) -> String {
    let body = tool
        .description
        .as_deref()
        .map(collapse_controls)
        .filter(|text| !text.is_empty())
        .or_else(|| {
            tool.title
                .as_deref()
                .map(collapse_controls)
                .filter(|text| !text.is_empty())
        })
        .unwrap_or_else(|| format!("tool {raw_name}"));
    let mut description = format!("MCP server `{server}`: {body}");
    if description.chars().count() > DESCRIPTION_MAX_CHARS {
        description = description.chars().take(DESCRIPTION_MAX_CHARS).collect();
        description.push_str("...");
    }
    description
}

/// Collapses control characters to spaces and trims the result.
fn collapse_controls(text: &str) -> String {
    text.chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Returns a schema the v1 subset accepts, loosening only when necessary.
fn prepare_schema(
    server: &str,
    transport: &str,
    raw_name: &str,
    input_schema: Option<Value>,
    log: &DaemonLog,
) -> Value {
    let source = input_schema.unwrap_or_else(|| json!({}));
    if source.is_object() && schema_is_valid(server, &source) {
        return source;
    }

    let mut first_removed: Option<(String, String)> = None;
    let loosened = loosen(&source, &source, "#", 0, true, &mut first_removed);
    let schema = if schema_is_valid(server, &loosened) {
        loosened
    } else {
        json!({"type": "object", "additionalProperties": true})
    };
    if let Some((keyword, pointer)) = first_removed {
        log.info(&format!(
            "mcp.tool_simplified server={server} transport={transport} tool={raw_name} removed={keyword} pointer={pointer}"
        ));
    }
    schema
}

/// Validates a bare schema through a temporary MCP spec.
fn schema_is_valid(server: &str, schema: &Value) -> bool {
    let spec = ToolSpec::new(
        ToolId::new("mcp.schema.check").expect("a static id is not empty"),
        "mcp_schema_check",
        "",
        schema.clone(),
        ToolSource::Mcp {
            server: server.to_owned(),
        },
    );
    validate_tool_schema(&spec).is_ok()
}

#[cfg(test)]
mod tests {
    use rsia_core::config::McpServerConfig;
    use rsia_core::tools::{validate_tool_schema, validate_wire_name};
    use serde_json::json;

    use super::{RawTool, RawToolAnnotations, hashed_id, hashed_wire, prepare_tools};
    use crate::log::{DaemonLog, LogLevel};

    fn server(name: &str) -> McpServerConfig {
        McpServerConfig {
            name: name.to_owned(),
            command: vec!["node".to_owned()],
            transport: None,
            url: None,
            bearer_token: None,
            client_id: None,
            env: Vec::new(),
            cwd: None,
            enabled: true,
            enabled_tools: Vec::new(),
            disabled_tools: Vec::new(),
            capabilities: Vec::new(),
            trust_read_only_hints: false,
            timeout_ms: 1_234,
            max_output_bytes: 4_096,
        }
    }

    fn raw(name: &str, description: &str, schema: serde_json::Value) -> RawTool {
        RawTool {
            name: Some(name.to_owned()),
            description: Some(description.to_owned()),
            title: None,
            input_schema: Some(schema),
            annotations: RawToolAnnotations::default(),
        }
    }

    fn daemon_log() -> (tempfile::TempDir, DaemonLog) {
        let dir = tempfile::tempdir().unwrap();
        let log = DaemonLog::open_with_level(dir.path(), LogLevel::Debug).unwrap();
        (dir, log)
    }

    fn annotated(read_only_hint: bool, destructive_hint: bool) -> RawTool {
        RawTool {
            name: Some("t".to_owned()),
            description: None,
            title: None,
            input_schema: Some(json!({})),
            annotations: RawToolAnnotations {
                read_only_hint,
                destructive_hint,
            },
        }
    }

    #[test]
    fn read_only_hint_requires_server_trust() {
        let (_dir, log) = daemon_log();

        let untrusted = prepare_tools(&server("srv"), vec![annotated(true, false)], &log);
        assert!(!untrusted[0].spec.read_only);

        let mut trusted = server("srv");
        trusted.trust_read_only_hints = true;
        let read_only = prepare_tools(&trusted, vec![annotated(true, false)], &log);
        assert!(read_only[0].spec.read_only);

        let destructive = prepare_tools(&trusted, vec![annotated(true, true)], &log);
        assert!(!destructive[0].spec.read_only);

        let defaulted = prepare_tools(&trusted, vec![annotated(false, false)], &log);
        assert!(!defaulted[0].spec.read_only);
    }

    fn log_text(dir: &tempfile::TempDir, log: &DaemonLog) -> String {
        log.flush();
        std::fs::read_to_string(dir.path().join("daemon.log")).unwrap()
    }

    #[test]
    fn three_tools_get_the_prefix_and_keep_properties_and_required() {
        let (_dir, log) = daemon_log();
        let specs = prepare_tools(
            &server("github"),
            vec![
                raw(
                    "search_repositories",
                    "Search repositories",
                    json!({
                        "type": "object",
                        "properties": {"query": {"type": "string"}},
                        "required": ["query"],
                    }),
                ),
                raw(
                    "get_file_contents",
                    "Read a file",
                    json!({"type": "object"}),
                ),
                raw("list_issues", "List issues", json!({"type": "object"})),
            ],
            &log,
        );

        assert_eq!(specs.len(), 3);
        assert_eq!(specs[0].raw_name, "get_file_contents");
        for prepared in &specs {
            assert!(
                prepared.spec.name.starts_with("mcp__github__"),
                "{}",
                prepared.spec.name
            );
            validate_wire_name(&prepared.spec.name).unwrap();
            assert_eq!(
                prepared.spec.capabilities,
                vec![rsia_core::Capability::McpConnect]
            );
            assert_eq!(prepared.spec.timeout_ms, 1_234);
            assert_eq!(prepared.spec.max_output_bytes, 4_096);
            assert_eq!(
                prepared.spec.source,
                rsia_extension::ToolSource::Mcp {
                    server: "github".to_owned()
                }
            );
        }

        let search = specs
            .iter()
            .find(|prepared| prepared.raw_name == "search_repositories")
            .expect("search is registered");
        assert_eq!(search.spec.name, "mcp__github__search_repositories");
        assert_eq!(search.spec.id.as_str(), "mcp.github.search_repositories");
        assert_eq!(
            search.spec.schema["properties"]["query"]["type"],
            json!("string")
        );
        assert_eq!(search.spec.schema["required"], json!(["query"]));
        assert!(
            search.spec.description.starts_with("MCP server `github`: "),
            "{}",
            search.spec.description
        );
        assert!(search.spec.description.ends_with("Search repositories"));
        validate_tool_schema(&search.spec).unwrap();
    }

    #[test]
    fn two_servers_with_the_same_raw_tool_get_distinct_wire_names() {
        let (_dir, log) = daemon_log();
        let first = prepare_tools(&server("a"), vec![raw("echo", "Echo", json!({}))], &log);
        let second = prepare_tools(&server("b"), vec![raw("echo", "Echo", json!({}))], &log);

        assert_eq!(first[0].spec.name, "mcp__a__echo");
        assert_eq!(second[0].spec.name, "mcp__b__echo");
        assert_ne!(first[0].spec.name, second[0].spec.name);
        assert_ne!(first[0].spec.id, second[0].spec.id);
    }

    #[test]
    fn an_unsupported_keyword_is_dropped_and_recorded_at_its_pointer() {
        let (dir, log) = daemon_log();
        let specs = prepare_tools(
            &server("github"),
            vec![raw(
                "x",
                "X",
                json!({
                    "$schema": "http://json-schema.org/draft-07/schema#",
                    "anyOf": [{"type": "object"}, {"type": "null"}],
                    "type": "object",
                    "properties": {
                        "x": {"type": "string", "format": "date-time"},
                        "y": {"$ref": "#/$defs/when"},
                    },
                    "required": ["x", "missing"],
                    "$defs": {"when": {"type": "string", "description": "timestamp"}},
                }),
            )],
            &log,
        );

        let spec = &specs[0].spec;
        validate_tool_schema(spec).unwrap();
        assert_eq!(spec.schema["properties"]["x"]["type"], json!("string"));
        assert_eq!(spec.schema["required"], json!(["x"]));
        assert_eq!(spec.schema["properties"]["y"]["type"], json!("string"));
        assert_eq!(
            spec.schema["properties"]["y"]["description"],
            json!("timestamp")
        );
        assert_eq!(spec.schema["type"], json!("object"));

        let text = log_text(&dir, &log);
        assert!(
            text.contains("mcp.tool_simplified server=github transport=stdio tool=x"),
            "{text}"
        );
        assert!(text.contains("pointer=#/"), "{text}");
    }

    #[test]
    fn the_first_removed_keyword_is_reported_at_its_pointer() {
        let (dir, log) = daemon_log();
        let _specs = prepare_tools(
            &server("github"),
            vec![raw(
                "x",
                "X",
                json!({
                    "type": "object",
                    "properties": {"x": {"type": "string", "format": "date-time"}},
                }),
            )],
            &log,
        );

        let text = log_text(&dir, &log);
        assert!(
            text.contains("removed=format pointer=#/properties/x/format"),
            "{text}"
        );
    }

    #[test]
    fn collision_after_normalization_renames_both_tools() {
        let (dir, log) = daemon_log();
        let specs = prepare_tools(
            &server("srv"),
            vec![
                raw("a b", "Space", json!({})),
                raw("a_b", "Underscore", json!({})),
            ],
            &log,
        );

        assert_eq!(specs.len(), 2);
        assert_ne!(specs[0].spec.name, specs[1].spec.name);
        assert_ne!(specs[0].spec.id, specs[1].spec.id);
        for prepared in &specs {
            validate_wire_name(&prepared.spec.name).unwrap();
        }

        let text = log_text(&dir, &log);
        assert!(
            text.contains("mcp.tool_renamed server=srv transport=stdio tool=a_b reason=duplicate"),
            "{text}"
        );
    }

    #[test]
    fn long_wire_names_are_exactly_64_bytes_and_long_ids_128() {
        let (_dir, log) = daemon_log();
        let first = "a".repeat(200);
        let second = "b".repeat(200);
        let specs = prepare_tools(
            &server("srv"),
            vec![raw(&first, "A", json!({})), raw(&second, "B", json!({}))],
            &log,
        );

        assert_eq!(specs.len(), 2);
        for prepared in &specs {
            assert_eq!(prepared.spec.name.len(), 64, "{}", prepared.spec.name);
            assert_eq!(prepared.spec.id.as_str().len(), 128);
            validate_wire_name(&prepared.spec.name).unwrap();
        }
        assert_ne!(specs[0].spec.name, specs[1].spec.name);
        assert_ne!(specs[0].spec.id, specs[1].spec.id);
    }

    #[test]
    fn filters_apply_before_truncation_and_disabled_wins() {
        let (dir, log) = daemon_log();
        let mut config = server("srv");
        config.enabled_tools = vec!["alpha".to_owned(), "beta".to_owned()];
        config.disabled_tools = vec!["beta".to_owned()];
        let specs = prepare_tools(
            &config,
            vec![
                raw("alpha", "A", json!({})),
                raw("beta", "B", json!({})),
                raw("gamma", "G", json!({})),
            ],
            &log,
        );

        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].raw_name, "alpha");

        let text = log_text(&dir, &log);
        assert!(
            text.contains("mcp.tool_filtered server=srv transport=stdio tool=beta reason=disabled"),
            "{text}"
        );
        assert!(
            text.contains("mcp.tool_filtered server=srv transport=stdio tool=gamma reason=enabled"),
            "{text}"
        );
    }

    #[test]
    fn descriptions_collapse_control_characters_and_stop_at_1024_characters() {
        let (_dir, log) = daemon_log();
        let body = format!("line one\nline\ttwo\u{0007} {}", "é".repeat(2000));
        let specs = prepare_tools(
            &server("srv"),
            vec![RawTool {
                name: Some("t".to_owned()),
                description: Some(body),
                title: None,
                input_schema: Some(json!({})),
                annotations: RawToolAnnotations::default(),
            }],
            &log,
        );

        let description = &specs[0].spec.description;
        assert!(description.starts_with("MCP server `srv`: line one line two"));
        assert!(!description.contains('\n'));
        assert!(!description.contains('\t'));
        assert_eq!(description.chars().count(), 1024 + 3);
        assert!(description.ends_with("..."));
    }

    #[test]
    fn a_missing_description_falls_back_to_the_title_then_the_raw_name() {
        let (_dir, log) = daemon_log();
        let specs = prepare_tools(
            &server("srv"),
            vec![
                RawTool {
                    name: Some("a".to_owned()),
                    description: None,
                    title: Some("Title".to_owned()),
                    input_schema: None,
                    annotations: RawToolAnnotations::default(),
                },
                RawTool {
                    name: Some("b".to_owned()),
                    description: None,
                    title: None,
                    input_schema: None,
                    annotations: RawToolAnnotations::default(),
                },
            ],
            &log,
        );

        assert_eq!(specs[0].spec.description, "MCP server `srv`: Title");
        assert_eq!(specs[1].spec.description, "MCP server `srv`: tool b");
        validate_tool_schema(&specs[0].spec).unwrap();
        validate_tool_schema(&specs[1].spec).unwrap();
    }

    #[test]
    fn nested_constructs_are_loosened_into_the_subset() {
        let (_dir, log) = daemon_log();
        let specs = prepare_tools(
            &server("srv"),
            vec![raw(
                "nested",
                "Nested",
                json!({
                    "type": ["object", "null"],
                    "properties": {
                        "a": {
                            "type": "array",
                            "items": {
                                "type": ["string", "null"],
                                "anyOf": [{"type": "string"}],
                            },
                        },
                        "b": {
                            "oneOf": [
                                {"type": "string", "format": "uri"},
                                {"type": "integer"},
                            ],
                        },
                        "c": {"type": "object", "additionalProperties": {"type": "string"}},
                        "d": {"$ref": "https://example.invalid/schema"},
                    },
                    "additionalProperties": {"type": "string"},
                    "required": "not-an-array",
                }),
            )],
            &log,
        );

        let schema = &specs[0].spec.schema;
        validate_tool_schema(&specs[0].spec).unwrap();
        assert_eq!(schema["type"], json!("object"));
        assert_eq!(schema["additionalProperties"], json!(true));
        assert!(schema.get("required").is_none());
        assert_eq!(schema["properties"]["a"]["items"]["type"], json!("string"));
        assert_eq!(
            schema["properties"]["b"]["oneOf"].as_array().unwrap().len(),
            2
        );
        assert_eq!(
            schema["properties"]["c"]["additionalProperties"],
            json!(true)
        );
        assert_eq!(schema["properties"]["d"], json!({}));
    }

    #[test]
    fn a_tool_without_a_name_is_skipped_and_logged() {
        let (dir, log) = daemon_log();
        let specs = prepare_tools(
            &server("srv"),
            vec![
                RawTool {
                    name: None,
                    description: Some("nameless".to_owned()),
                    title: None,
                    input_schema: None,
                    annotations: RawToolAnnotations::default(),
                },
                raw("ok", "OK", json!({})),
            ],
            &log,
        );

        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].raw_name, "ok");
        let text = log_text(&dir, &log);
        assert!(
            text.contains("mcp.tool_skipped server=srv transport=stdio tool= reason=name"),
            "{text}"
        );
    }

    #[test]
    fn hashed_names_stay_within_limits_for_both_digest_lengths() {
        let long = format!("mcp__srv__{}", "x".repeat(300));
        for digest_length in [8_usize, 12] {
            let wire = hashed_wire(&long, &"a".repeat(digest_length), digest_length);
            assert!(wire.len() <= 64, "{wire}");
            validate_wire_name(&wire).unwrap();
            let id = hashed_id(&long, &"b".repeat(digest_length), digest_length);
            assert!(id.len() <= 128, "{id}");
        }
    }

    #[test]
    fn more_than_256_tools_keeps_the_first_256_by_raw_name() {
        let (_dir, log) = daemon_log();
        let tools = (0..300)
            .map(|index| raw(&format!("t{index:03}"), "T", json!({})))
            .collect();
        let specs = prepare_tools(&server("srv"), tools, &log);

        assert_eq!(specs.len(), 256);
        assert_eq!(specs[0].raw_name, "t000");
        assert_eq!(specs[255].raw_name, "t255");
    }
}
