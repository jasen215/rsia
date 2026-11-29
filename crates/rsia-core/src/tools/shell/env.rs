//! Environment whitelist construction (spec 52 rule 9).

use super::types::CommandPolicy;

/// Builds the child environment from the policy's passthrough list.
///
/// The closure supplies the current value for a key. `RSIA_*` keys are always
/// dropped, even when the policy lists them.
#[must_use]
pub fn build_env(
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
