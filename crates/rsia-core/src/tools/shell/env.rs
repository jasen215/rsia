//! Environment construction (spec 52 rule 9, spec 268 §4.2).

use super::types::{CommandPolicy, EnvModel};

/// Builds the child environment from the policy's chosen model.
///
/// `Whitelist` is the sandbox and legacy model: only `shell_env_passthrough`
/// keys are read through `source`. `Inherit` is the host model: the daemon's
/// environment is inherited and the named deny set is removed. `RSIA_*` keys
/// are always dropped in the whitelist model, even when the policy lists them.
#[must_use]
pub fn build_env(
    policy: &CommandPolicy,
    source: impl Fn(&str) -> Option<String>,
) -> Vec<(String, String)> {
    match policy.env_model {
        EnvModel::Whitelist => build_whitelist(policy, source),
        EnvModel::Inherit => crate::process::env::host_env_from_process(),
    }
}

fn build_whitelist(
    policy: &CommandPolicy,
    source: impl Fn(&str) -> Option<String>,
) -> Vec<(String, String)> {
    let mut env = Vec::new();
    for key in &policy.shell_env_passthrough {
        if key
            .get(..5)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("RSIA_"))
        {
            continue;
        }
        if env.iter().any(|(existing, _)| existing == key) {
            continue;
        }
        if let Some(value) = source(key) {
            env.push((key.clone(), value));
        }
    }
    env
}
