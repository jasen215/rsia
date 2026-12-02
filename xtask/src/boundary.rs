//! The static crate dependency matrix and the pure check that enforces it.
//!
//! Matrix values follow the overview (p02 §5), restricted to the crates that
//! exist today: each future crate adds its own row in its own feature (spec 11
//! §6). `check` is pure so tests never touch the real workspace (spec 11 §3).

use std::fmt;

use crate::metadata::{DepKind, WorkspaceGraph};

/// One row of the dependency matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrateRule {
    pub name: &'static str,
    pub allowed: &'static [&'static str],
    /// The crate may only appear as a dev-dependency of its dependents.
    pub dev_only: bool,
}

/// One matrix violation. `Ord` is derived, so output order is stable: variant
/// declaration order first, then `from`, then `to`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Violation {
    UnclassifiedCrate(String),
    MissingCrate(String),
    ForbiddenDep { from: String, to: String },
    TestkitAsNormalDep { from: String },
    NetworkClientDep { from: String, to: String },
}

/// HTTP/WebSocket client crates only `rsia-client` may depend on.
pub const NETWORK_CLIENT_CRATES: &[&str] = &[
    "reqwest",
    "hyper",
    "ureq",
    "curl",
    "isahc",
    "surf",
    "tokio-tungstenite",
];

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Violation::UnclassifiedCrate(name) => write!(f, "unclassified-crate: {name}"),
            Violation::MissingCrate(name) => write!(f, "missing-crate: {name}"),
            Violation::ForbiddenDep { from, to } => write!(f, "forbidden-dep: {from} -> {to}"),
            Violation::TestkitAsNormalDep { from } => write!(f, "testkit-as-normal-dep: {from}"),
            Violation::NetworkClientDep { from, to } => {
                write!(f, "network-client-dep: {from} -> {to}")
            }
        }
    }
}

/// The v1 dependency matrix (p02 §5). Every crate that exists in the workspace
/// must appear here in the same commit that adds it (spec 11 §6).
pub fn matrix() -> &'static [CrateRule] {
    &[
        CrateRule {
            name: "rsia-protocol",
            allowed: &[],
            dev_only: false,
        },
        CrateRule {
            name: "rsia-keymap",
            allowed: &[],
            dev_only: false,
        },
        CrateRule {
            name: "rsia-command",
            allowed: &[],
            dev_only: false,
        },
        CrateRule {
            name: "rsia-ui-model",
            allowed: &["rsia-protocol"],
            dev_only: false,
        },
        CrateRule {
            name: "rsia-client",
            allowed: &["rsia-protocol"],
            dev_only: false,
        },
        CrateRule {
            name: "rsia-core",
            allowed: &["rsia-protocol", "rsia-extension", "rsia-keymap"],
            dev_only: false,
        },
        CrateRule {
            name: "rsia-runtime",
            allowed: &["rsia-protocol", "rsia-extension", "rsia-core"],
            dev_only: false,
        },
        CrateRule {
            name: "rsia-storage",
            allowed: &["rsia-core", "rsia-protocol"],
            dev_only: false,
        },
        CrateRule {
            name: "rsia-extension",
            allowed: &["rsia-protocol"],
            dev_only: false,
        },
        CrateRule {
            name: "rsia-provider",
            allowed: &["rsia-core", "rsia-extension", "rsia-protocol"],
            dev_only: false,
        },
        CrateRule {
            name: "rsia-channel",
            allowed: &["rsia-protocol", "rsia-extension", "rsia-core"],
            dev_only: false,
        },
        CrateRule {
            name: "rsia-testkit",
            allowed: &[
                "rsia-protocol",
                "rsia-client",
                "rsia-core",
                "rsia-storage",
                "rsia-extension",
                "rsia-provider",
                "rsia-daemon",
                "rsia-cli",
                "rsia-runtime",
            ],
            dev_only: true,
        },
        CrateRule {
            name: "rsia-daemon",
            allowed: &[
                "rsia-protocol",
                "rsia-ui-model",
                "rsia-core",
                "rsia-storage",
                "rsia-extension",
                "rsia-provider",
                "rsia-runtime",
                "rsia-channel",
            ],
            dev_only: false,
        },
        CrateRule {
            name: "rsia-cli",
            allowed: &[
                "rsia-client",
                // The daemon library is allowed only for the in-process
                // `daemon run`/`gc` commands; process isolation comes from the
                // unit-supervised daemon process (spec 185).
                "rsia-daemon",
                "rsia-protocol",
                "rsia-provider",
                "rsia-tui",
            ],
            dev_only: false,
        },
        CrateRule {
            name: "rsia-tui",
            allowed: &[
                "rsia-client",
                "rsia-command",
                "rsia-keymap",
                "rsia-protocol",
                "rsia-ui-model",
            ],
            dev_only: false,
        },
    ]
}

/// Workspace members that take part in the matrix. Repository tooling such as
/// `xtask` is deliberately outside it: it is neither classified nor required.
pub fn rsia_members(graph: &WorkspaceGraph) -> Vec<&str> {
    graph
        .members
        .iter()
        .map(String::as_str)
        .filter(|name| name.starts_with("rsia-"))
        .collect()
}

/// Collects every violation. Pure and total: no early return (spec 11 §4.3).
pub fn check(graph: &WorkspaceGraph) -> Vec<Violation> {
    let members = rsia_members(graph);
    let rules = matrix();
    let mut violations = Vec::new();

    for rule in rules {
        if !members.contains(&rule.name) {
            violations.push(Violation::MissingCrate(rule.name.to_string()));
        }
    }

    for member in &members {
        if !rules.iter().any(|rule| rule.name == *member) {
            violations.push(Violation::UnclassifiedCrate((*member).to_string()));
        }
    }

    for (from, to, kind) in &graph.deps {
        if members.contains(&from.as_str())
            && from != "rsia-client"
            && matches!(kind, DepKind::Dev | DepKind::Build)
            && NETWORK_CLIENT_CRATES.contains(&to.as_str())
        {
            violations.push(Violation::NetworkClientDep {
                from: from.clone(),
                to: to.clone(),
            });
            continue;
        }
        if !members.contains(&to.as_str()) {
            continue;
        }
        if to == "rsia-testkit" {
            if *kind != DepKind::Dev {
                violations.push(Violation::TestkitAsNormalDep { from: from.clone() });
            }
            continue;
        }
        // v1 leaves dev edges between other crates unconstrained (spec 11 §8).
        if *kind == DepKind::Dev {
            continue;
        }
        let Some(rule) = rules.iter().find(|rule| rule.name == from) else {
            // Unclassified `from` is already reported above.
            continue;
        };
        if !rule.allowed.contains(&to.as_str()) {
            violations.push(Violation::ForbiddenDep {
                from: from.clone(),
                to: to.clone(),
            });
        }
    }

    violations.sort();
    violations.dedup();
    violations
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metadata::parse;

    const CLEAN: &str = include_str!("../tests/fixtures/clean.json");

    fn graph(json: &str) -> WorkspaceGraph {
        parse(json).unwrap()
    }

    /// A complete, matrix-satisfying workspace with exactly `deps` as edges.
    /// Lets a test isolate one dependency rule without fixture noise.
    fn graph_with(deps: &[(&str, &str, DepKind)]) -> WorkspaceGraph {
        let mut members: Vec<String> = matrix().iter().map(|r| r.name.to_string()).collect();
        members.push("xtask".to_string());
        WorkspaceGraph {
            members,
            deps: deps
                .iter()
                .map(|(from, to, kind)| (from.to_string(), to.to_string(), *kind))
                .collect(),
        }
    }

    #[test]
    fn matrix_names_are_the_fifteen_v1_crates() {
        let names: Vec<&str> = matrix().iter().map(|r| r.name).collect();
        assert_eq!(
            names,
            vec![
                "rsia-protocol",
                "rsia-keymap",
                "rsia-command",
                "rsia-ui-model",
                "rsia-client",
                "rsia-core",
                "rsia-runtime",
                "rsia-storage",
                "rsia-extension",
                "rsia-provider",
                "rsia-channel",
                "rsia-testkit",
                "rsia-daemon",
                "rsia-cli",
                "rsia-tui",
            ]
        );
        let testkit = matrix().iter().find(|r| r.name == "rsia-testkit").unwrap();
        assert!(testkit.dev_only);
    }

    #[test]
    fn cli_may_depend_on_the_daemon_library() {
        let g = graph_with(&[("rsia-cli", "rsia-daemon", DepKind::Normal)]);
        assert!(check(&g).is_empty());
    }

    #[test]
    fn clean_fixture_has_no_violations() {
        assert!(check(&graph(CLEAN)).is_empty());
    }

    #[test]
    fn cli_depending_on_core_is_forbidden() {
        let v = check(&graph(include_str!("../tests/fixtures/cli_dep_core.json")));
        assert_eq!(
            v,
            vec![Violation::ForbiddenDep {
                from: "rsia-cli".into(),
                to: "rsia-core".into()
            }]
        );
        assert_eq!(v[0].to_string(), "forbidden-dep: rsia-cli -> rsia-core");
    }

    #[test]
    fn normal_dependency_on_testkit_is_its_own_violation() {
        let v = check(&graph(include_str!(
            "../tests/fixtures/testkit_normal_dep.json"
        )));
        assert_eq!(
            v,
            vec![Violation::TestkitAsNormalDep {
                from: "rsia-cli".into()
            }]
        );
        assert_eq!(v[0].to_string(), "testkit-as-normal-dep: rsia-cli");
    }

    #[test]
    fn dev_dependency_on_testkit_is_allowed() {
        let g = graph_with(&[("rsia-cli", "rsia-testkit", DepKind::Dev)]);
        assert!(check(&g).is_empty());
    }

    #[test]
    fn non_client_crate_cannot_dev_depend_on_a_network_client() {
        let g = graph_with(&[("rsia-core", "reqwest", DepKind::Dev)]);
        assert_eq!(
            check(&g),
            vec![Violation::NetworkClientDep {
                from: "rsia-core".into(),
                to: "reqwest".into()
            }]
        );
    }

    #[test]
    fn non_client_crate_cannot_build_depend_on_a_network_client() {
        let g = graph_with(&[("rsia-extension", "hyper", DepKind::Build)]);
        assert_eq!(
            check(&g),
            vec![Violation::NetworkClientDep {
                from: "rsia-extension".into(),
                to: "hyper".into()
            }]
        );
    }

    #[test]
    fn rsia_client_may_depend_on_tokio_tungstenite() {
        let g = graph_with(&[("rsia-client", "tokio-tungstenite", DepKind::Normal)]);
        assert!(check(&g).is_empty());
    }

    #[test]
    fn external_normal_dependency_is_not_a_network_violation() {
        let g = graph_with(&[("rsia-core", "serde", DepKind::Normal)]);
        assert!(check(&g).is_empty());
    }

    #[test]
    fn build_dependency_on_core_is_forbidden() {
        let g = graph_with(&[("rsia-cli", "rsia-core", DepKind::Build)]);
        assert_eq!(
            check(&g),
            vec![Violation::ForbiddenDep {
                from: "rsia-cli".into(),
                to: "rsia-core".into()
            }]
        );
    }

    #[test]
    fn dev_dependency_across_layers_is_ignored_in_v1() {
        let g = graph_with(&[("rsia-cli", "rsia-core", DepKind::Dev)]);
        assert!(check(&g).is_empty());
    }

    #[test]
    fn xtask_is_not_classified() {
        let g = graph(CLEAN);
        assert_eq!(rsia_members(&g).len(), 15);
        assert!(
            !check(&g)
                .iter()
                .any(|v| matches!(v, Violation::UnclassifiedCrate(_)))
        );
    }

    #[test]
    fn unknown_member_is_unclassified() {
        let v = check(&graph(include_str!("../tests/fixtures/unclassified.json")));
        assert_eq!(v, vec![Violation::UnclassifiedCrate("rsia-foo".into())]);
        assert_eq!(v[0].to_string(), "unclassified-crate: rsia-foo");
    }

    #[test]
    fn absent_matrix_crate_is_missing() {
        let v = check(&graph(include_str!("../tests/fixtures/missing_crate.json")));
        assert_eq!(v, vec![Violation::MissingCrate("rsia-extension".into())]);
        assert_eq!(v[0].to_string(), "missing-crate: rsia-extension");
    }

    #[test]
    fn violations_are_collected_and_sorted() {
        let v = check(&graph(include_str!(
            "../tests/fixtures/two_violations.json"
        )));
        assert_eq!(
            v,
            vec![
                Violation::ForbiddenDep {
                    from: "rsia-cli".into(),
                    to: "rsia-core".into()
                },
                Violation::ForbiddenDep {
                    from: "rsia-client".into(),
                    to: "rsia-core".into()
                },
            ]
        );
    }

    #[test]
    fn repeated_edges_produce_one_violation() {
        let g = graph_with(&[
            ("rsia-cli", "rsia-core", DepKind::Normal),
            ("rsia-cli", "rsia-core", DepKind::Build),
        ]);
        assert_eq!(
            check(&g),
            vec![Violation::ForbiddenDep {
                from: "rsia-cli".into(),
                to: "rsia-core".into()
            }]
        );
    }
}
