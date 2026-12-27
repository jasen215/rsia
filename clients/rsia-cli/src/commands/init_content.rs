//! Deterministic `config.toml` documents for `rsia init`.
//!
//! p41.1 assumes validated input: no `"`, `\`, control characters, or
//! leading/trailing whitespace in any value. The renderers therefore never
//! need to escape anything.

use rsia_protocol::{AgentId, PresetId};

/// The `[cron]` comment block appended before the generated `time_zone` line.
const CRON_COMMENT_BLOCK: &str = "
[cron]
# default time_zone (an IANA name) for cron jobs that omit one; changing it only affects jobs created afterwards
";

/// The values `config.toml` is rendered from.
pub struct ConfigContent<'a> {
    pub provider_id: &'a str,
    pub model: &'a str,
    pub base_url: &'a str,
    pub secret_ref: Option<&'a str>,
    pub agent_id: AgentId,
    /// Omitted from the table when `None`; an absent name is the id.
    pub agent_name: Option<&'a str>,
    pub default_preset_id: PresetId,
    /// The default IANA zone for new cron jobs.
    pub time_zone: &'a str,
}

/// Render the candidate `config.toml` exactly as the daemon should save it.
#[must_use]
pub fn config_toml(content: &ConfigContent<'_>) -> String {
    let secret = content
        .secret_ref
        .map(|value| format!("secret_ref = \"{value}\"\n"))
        .unwrap_or_default();
    let name = content
        .agent_name
        .map(|value| format!("name = \"{value}\"\n"))
        .unwrap_or_default();
    format!(
        "[model]\n\
         default_provider = \"{provider}\"\n\
         default_model = \"{model}\"\n\
         \n\
         [[providers]]\n\
         provider_id = \"{provider}\"\n\
         kind = \"openai_compatible\"\n\
         base_url = \"{base_url}\"\n\
         {secret}\n\
         [[providers.models]]\n\
         # context_window / max_output_tokens are optional; omitted means resolved from the provider catalog, then a model-family default.\n\
         model = \"{model}\"\n\
         \n\
         [agent]\n\
         default_agent = \"{agent_id}\"\n\
         \n\
         [agents.{agent_id}]\n\
         {name}\
         workspace_mode = \"follow\"\n\
         default_preset_id = \"{preset_id}\"\n\
         {cron_comment_block}time_zone = \"{time_zone}\"\n\
         \n\
         [sandbox.fs]\n\
         # Read scope: scoped (default; system baseline, toolchains, workspace, explicit extra_read_paths)\n\
         # Full-disk read is explicit opt-in and keeps credential and sensitive-path hard denies\n\
         read_scope = \"scoped\"\n",
        provider = content.provider_id,
        model = content.model,
        base_url = content.base_url,
        secret = secret,
        agent_id = content.agent_id,
        name = name,
        preset_id = content.default_preset_id,
        cron_comment_block = CRON_COMMENT_BLOCK,
        time_zone = content.time_zone,
    )
}

/// The zone `rsia init` writes: the detected host zone, or UTC.
#[must_use]
pub fn init_time_zone(detected: Option<String>) -> String {
    detected.unwrap_or_else(|| "UTC".to_owned())
}

/// The initial `USER.md` body.
#[must_use]
pub fn user_md() -> &'static str {
    "# User\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent() -> AgentId {
        AgentId::parse("agent-a").expect("agent id")
    }

    fn config(secret_ref: Option<&str>) -> ConfigContent<'_> {
        ConfigContent {
            provider_id: "moonshot",
            model: "kimi-k2.7-code-highspeed",
            base_url: "https://api.moonshot.cn/v1",
            secret_ref,
            agent_id: agent(),
            agent_name: Some("Scout"),
            default_preset_id: PresetId::standard(),
            time_zone: "Asia/Shanghai",
        }
    }

    #[test]
    fn config_toml_is_stable() {
        let text = config_toml(&config(Some("keychain:moonshot")));
        assert_eq!(
            text,
            "\
[model]
default_provider = \"moonshot\"
default_model = \"kimi-k2.7-code-highspeed\"

[[providers]]
provider_id = \"moonshot\"
kind = \"openai_compatible\"
base_url = \"https://api.moonshot.cn/v1\"
secret_ref = \"keychain:moonshot\"

[[providers.models]]
# context_window / max_output_tokens are optional; omitted means resolved from the provider catalog, then a model-family default.
model = \"kimi-k2.7-code-highspeed\"

[agent]
default_agent = \"agent-a\"

[agents.agent-a]
name = \"Scout\"
workspace_mode = \"follow\"
default_preset_id = \"01JCE7Y8Z6QK4M2N8V3T5B9X20\"

[cron]
# default time_zone (an IANA name) for cron jobs that omit one; changing it only affects jobs created afterwards
time_zone = \"Asia/Shanghai\"

[sandbox.fs]
# Read scope: scoped (default; system baseline, toolchains, workspace, explicit extra_read_paths)
# Full-disk read is explicit opt-in and keeps credential and sensitive-path hard denies
read_scope = \"scoped\"
"
        );
    }

    #[test]
    fn config_toml_omits_an_absent_secret_ref() {
        let text = config_toml(&config(None));
        assert!(!text.contains("secret_ref"));
        assert!(text.contains("\n\n[[providers.models]]\n"));
    }

    #[test]
    fn config_toml_carries_the_agent_table() {
        let text = config_toml(&config(None));
        assert!(text.contains("[agent]\ndefault_agent = \"agent-a\"\n"));
        assert!(text.contains("[agents.agent-a]"));
        assert!(text.contains("name = \"Scout\""));
        assert!(text.contains("workspace_mode = \"follow\""));
        assert!(!text.contains("default_workspace_id"), "{text}");
        assert!(text.contains("default_preset_id = \"01JCE7Y8Z6QK4M2N8V3T5B9X20\""));
    }

    #[test]
    fn config_toml_omits_an_absent_agent_name() {
        let mut content = config(None);
        content.agent_name = None;
        let text = config_toml(&content);
        assert!(!text.contains("name ="), "{text}");
        assert!(text.contains("[agents.agent-a]"), "{text}");
    }

    #[test]
    fn config_toml_writes_only_the_scoped_default() {
        let text = config_toml(&config(None));
        assert!(text.contains("[sandbox.fs]\n"), "{text}");
        assert!(text.contains("read_scope = \"scoped\"\n"), "{text}");
        assert!(!text.contains("full_disk"), "{text}");
        assert!(!text.contains("scratch_tmp"), "{text}");
        assert!(!text.contains("on_denied"), "{text}");
    }

    #[test]
    fn the_init_document_parses_to_scoped() {
        use rsia_protocol::security::ReadScope;

        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("config.toml"),
            config_toml(&config(Some("keychain:moonshot"))),
        )
        .expect("config.toml");
        let deployment =
            rsia_provider::config::load_deployment(dir.path()).expect("the init document parses");
        let sandbox = deployment
            .sandbox
            .expect("the init document carries [sandbox]")
            .resolve()
            .expect("the sandbox table resolves");
        assert_eq!(sandbox.read_scope, ReadScope::Scoped);
    }

    #[test]
    fn init_time_zone_falls_back_to_utc() {
        assert_eq!(
            init_time_zone(Some("Asia/Shanghai".into())),
            "Asia/Shanghai"
        );
        assert_eq!(init_time_zone(None), "UTC");
    }

    #[test]
    fn user_md_is_exactly_the_heading() {
        assert_eq!(user_md(), "# User\n");
    }
}
