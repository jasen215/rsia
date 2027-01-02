//! Parses `cargo metadata --format-version 1 --no-deps` into a workspace graph.
//!
//! Only `workspace_members`, `packages[].{id,name}`, and
//! `dependencies[].{name,kind}` are read (spec 11 §8). Anything else is
//! ignored, and a missing or wrongly shaped field is an error rather than a
//! silent pass.

use std::path::Path;

use serde_json::Value;

/// Kind of a dependency edge, normalized from `cargo metadata`'s
/// `dependencies[].kind` (`null` means a normal dependency).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DepKind {
    Normal,
    Dev,
    Build,
}

/// The workspace as seen by the boundary check: member names in manifest order,
/// and dependency edges `(from, to, kind)` sorted and deduped. External edges
/// are kept so the network-client rule can see them; the matrix check skips
/// every target that is not a member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceGraph {
    pub members: Vec<String>,
    pub deps: Vec<(String, String, DepKind)>,
}

/// Why metadata could not be turned into a [`WorkspaceGraph`].
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ParseError {
    #[error("missing field `{0}`")]
    MissingField(&'static str),
    #[error("invalid shape at `{path}`: expected {expected}")]
    InvalidShape {
        path: String,
        expected: &'static str,
    },
    #[error("unknown workspace member id `{0}`")]
    UnknownMember(String),
    #[error("invalid json: {0}")]
    Json(String),
}

/// Why loading metadata failed. `CommandFailed` carries cargo's stderr so the
/// CLI can pass it through verbatim (spec 11 §4.1).
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    #[error("failed to run `cargo metadata`: {0}")]
    Spawn(std::io::Error),
    #[error("{stderr}")]
    CommandFailed { stderr: String },
    #[error("{0}")]
    Parse(ParseError),
    #[error("failed to read `{path}`: {source}")]
    Read {
        path: String,
        source: std::io::Error,
    },
}

/// Parses `cargo metadata --format-version 1 --no-deps` output.
///
/// Pure: the only input is the JSON text (spec 11 §3).
pub fn parse(json: &str) -> Result<WorkspaceGraph, ParseError> {
    let root: Value = serde_json::from_str(json).map_err(|e| ParseError::Json(e.to_string()))?;

    let packages = as_array(&root, "packages")?;
    let members_raw = as_array(&root, "workspace_members")?;

    // `id -> name`, from the packages array.
    let mut id_to_name: Vec<(&str, &str)> = Vec::with_capacity(packages.len());
    for package in packages {
        let id = as_str(package, "id", "packages[].id")?;
        let name = as_str(package, "name", "packages[].name")?;
        id_to_name.push((id, name));
    }

    let mut members: Vec<String> = Vec::with_capacity(members_raw.len());
    for member in members_raw {
        let id = member.as_str().ok_or(ParseError::InvalidShape {
            path: "workspace_members[]".to_string(),
            expected: "string",
        })?;
        let name = id_to_name
            .iter()
            .find(|(candidate, _)| *candidate == id)
            .map(|(_, name)| *name)
            .ok_or_else(|| ParseError::UnknownMember(id.to_string()))?;
        members.push(name.to_string());
    }

    let mut deps: Vec<(String, String, DepKind)> = Vec::new();
    for package in packages {
        let from = as_str(package, "name", "packages[].name")?;
        let dependencies = as_array(package, "dependencies")?;
        for dependency in dependencies {
            let to = as_str(dependency, "name", "dependencies[].name")?;
            let kind = match dependency.get("kind") {
                None => return Err(ParseError::MissingField("dependencies[].kind")),
                Some(Value::Null) => DepKind::Normal,
                Some(Value::String(text)) if text == "dev" => DepKind::Dev,
                Some(Value::String(text)) if text == "build" => DepKind::Build,
                Some(_) => {
                    return Err(ParseError::InvalidShape {
                        path: "dependencies[].kind".to_string(),
                        expected: "\"dev\", \"build\" or null",
                    });
                }
            };
            deps.push((from.to_string(), to.to_string(), kind));
        }
    }
    deps.sort();
    deps.dedup();

    Ok(WorkspaceGraph { members, deps })
}

/// Runs `cargo metadata --format-version 1 --no-deps` in the current directory
/// and returns its stdout.
pub fn load_json() -> Result<String, LoadError> {
    let output = std::process::Command::new("cargo")
        .args(["metadata", "--format-version", "1", "--no-deps"])
        .output()
        .map_err(LoadError::Spawn)?;

    if !output.status.success() {
        return Err(LoadError::CommandFailed {
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }

    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Runs `cargo metadata --format-version 1 --no-deps` in the current directory.
pub fn load() -> Result<WorkspaceGraph, LoadError> {
    let json = load_json()?;
    parse(&json).map_err(LoadError::Parse)
}

/// Parses metadata JSON read from a file. Used by failure-path fixtures.
pub fn load_file(path: &Path) -> Result<WorkspaceGraph, LoadError> {
    let text = std::fs::read_to_string(path).map_err(|source| LoadError::Read {
        path: path.display().to_string(),
        source,
    })?;
    parse(&text).map_err(LoadError::Parse)
}

pub(crate) fn as_array<'a>(value: &'a Value, key: &'static str) -> Result<&'a [Value], ParseError> {
    match value.get(key) {
        None => Err(ParseError::MissingField(key)),
        Some(Value::Array(items)) => Ok(items.as_slice()),
        Some(_) => Err(invalid_shape(key, "array")),
    }
}

pub(crate) fn as_str<'a>(
    value: &'a Value,
    key: &str,
    path: &'static str,
) -> Result<&'a str, ParseError> {
    match value.get(key) {
        None => Err(ParseError::MissingField(path)),
        Some(Value::String(text)) => Ok(text.as_str()),
        Some(_) => Err(invalid_shape(path, "string")),
    }
}

pub(crate) fn invalid_shape(path: &str, expected: &'static str) -> ParseError {
    ParseError::InvalidShape {
        path: path.to_string(),
        expected,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLEAN: &str = include_str!("../tests/fixtures/clean.json");

    #[test]
    fn parses_all_members_including_xtask() {
        let g = parse(CLEAN).expect("clean fixture parses");
        assert_eq!(g.members.len(), 16);
        assert!(g.members.contains(&"xtask".to_string()));
        assert!(g.members.contains(&"rsia-command".to_string()));
        assert!(g.members.contains(&"rsia-testkit".to_string()));
        assert!(g.members.contains(&"rsia-keymap".to_string()));
    }

    #[test]
    fn external_dependencies_are_retained_for_the_network_rule() {
        let g = parse(CLEAN).unwrap();
        assert!(g.deps.contains(&(
            "rsia-protocol".to_string(),
            "serde".to_string(),
            DepKind::Normal
        )));
        assert_eq!(g.deps.len(), 25);
    }

    #[test]
    fn maps_dependency_kinds() {
        let json = r#"{"workspace_members":["core","cli","client","testkit"],
          "packages":[
            {"id":"core","name":"rsia-core","dependencies":[]},
            {"id":"client","name":"rsia-client","dependencies":[]},
            {"id":"testkit","name":"rsia-testkit","dependencies":[]},
            {"id":"cli","name":"rsia-cli","dependencies":[
              {"name":"rsia-core","kind":null},
              {"name":"rsia-testkit","kind":"dev"},
              {"name":"rsia-client","kind":"build"}]}]}"#;
        let g = parse(json).unwrap();
        assert_eq!(
            g.deps,
            vec![
                (
                    "rsia-cli".to_string(),
                    "rsia-client".to_string(),
                    DepKind::Build
                ),
                (
                    "rsia-cli".to_string(),
                    "rsia-core".to_string(),
                    DepKind::Normal
                ),
                (
                    "rsia-cli".to_string(),
                    "rsia-testkit".to_string(),
                    DepKind::Dev
                ),
            ]
        );
    }

    #[test]
    fn duplicate_edges_are_collapsed() {
        let json = r#"{"workspace_members":["core","protocol"],
          "packages":[
            {"id":"protocol","name":"rsia-protocol","dependencies":[]},
            {"id":"core","name":"rsia-core","dependencies":[
              {"name":"rsia-protocol","kind":null},
              {"name":"rsia-protocol","kind":null}]}]}"#;
        assert_eq!(parse(json).unwrap().deps.len(), 1);
    }

    #[test]
    fn missing_packages_field_is_an_error() {
        let err = parse(r#"{"workspace_members":[]}"#).unwrap_err();
        assert_eq!(err, ParseError::MissingField("packages"));
    }

    #[test]
    fn missing_dependencies_field_is_an_error() {
        let json = r#"{"workspace_members":["a"],"packages":[{"id":"a","name":"rsia-core"}]}"#;
        assert_eq!(
            parse(json).unwrap_err(),
            ParseError::MissingField("dependencies")
        );
    }

    #[test]
    fn unknown_member_id_is_an_error() {
        let json = r#"{"workspace_members":["ghost"],"packages":[]}"#;
        assert_eq!(
            parse(json).unwrap_err(),
            ParseError::UnknownMember("ghost".to_string())
        );
    }

    #[test]
    fn invalid_json_is_an_error() {
        assert!(matches!(parse("{not json"), Err(ParseError::Json(_))));
    }
}
