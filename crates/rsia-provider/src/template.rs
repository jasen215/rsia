//! The built-in provider template catalog (spec 143.3).
//!
//! Every entry is compile-time data: no entry is loaded from disk, and the
//! daemon never reads this module. A `[[providers]]` entry in `config.toml` is
//! self-sufficient once written. Consumers compile the table in; the catalog
//! only answers "what does this provider usually look like" for `rsia init`,
//! `rsia provider list`, and a future `rsia provider add`.

/// One built-in provider template.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderTemplate {
    /// The id written to `[[providers]]`; same shape as a configured id.
    pub provider_id: &'static str,
    /// The human-readable name shown by `provider list`.
    pub display: &'static str,
    /// The default absolute `http(s)` base URL. A loopback address means a
    /// local inference server that usually needs no credential.
    pub default_base_url: &'static str,
    /// Environment variable names worth showing as a hint (`provider list
    /// --template`, and later `provider add --from-env`). Empty means no
    /// vendor convention; `<PROVIDER_ID>_API_KEY` is the conventional fallback.
    /// There is no precedence: the daemon only reads the stored entry, and the
    /// name is only the capture hint.
    pub api_key_env_candidates: &'static [&'static str],
}

/// Every built-in template, grouped as direct vendors, gateways, then local
/// servers.
pub const PROVIDER_TEMPLATES: &[ProviderTemplate] = &[
    ProviderTemplate {
        provider_id: "openai",
        display: "OpenAI",
        default_base_url: "https://api.openai.com/v1",
        api_key_env_candidates: &["OPENAI_API_KEY"],
    },
    ProviderTemplate {
        provider_id: "anthropic",
        display: "Anthropic",
        default_base_url: "https://api.anthropic.com/v1",
        api_key_env_candidates: &["ANTHROPIC_API_KEY"],
    },
    ProviderTemplate {
        provider_id: "google",
        display: "Google Gemini",
        default_base_url: "https://generativelanguage.googleapis.com/v1beta/openai",
        api_key_env_candidates: &["GEMINI_API_KEY"],
    },
    ProviderTemplate {
        provider_id: "deepseek",
        display: "DeepSeek",
        default_base_url: "https://api.deepseek.com/v1",
        api_key_env_candidates: &["DEEPSEEK_API_KEY"],
    },
    ProviderTemplate {
        provider_id: "moonshot",
        display: "Moonshot",
        default_base_url: "https://api.moonshot.cn/v1",
        api_key_env_candidates: &["MOONSHOT_API_KEY"],
    },
    ProviderTemplate {
        provider_id: "minimax",
        display: "MiniMax",
        default_base_url: "https://api.minimax.io/v1",
        api_key_env_candidates: &["MINIMAX_API_KEY"],
    },
    ProviderTemplate {
        provider_id: "zai",
        display: "Z.ai",
        default_base_url: "https://api.z.ai/api/paas/v4",
        api_key_env_candidates: &["ZAI_API_KEY"],
    },
    ProviderTemplate {
        provider_id: "xai",
        display: "xAI",
        default_base_url: "https://api.x.ai/v1",
        api_key_env_candidates: &["XAI_API_KEY"],
    },
    ProviderTemplate {
        provider_id: "mistral",
        display: "Mistral",
        default_base_url: "https://api.mistral.ai/v1",
        api_key_env_candidates: &["MISTRAL_API_KEY"],
    },
    ProviderTemplate {
        provider_id: "qwen",
        display: "Qwen (DashScope)",
        default_base_url: "https://dashscope.aliyuncs.com/compatible-mode/v1",
        api_key_env_candidates: &["DASHSCOPE_API_KEY"],
    },
    ProviderTemplate {
        provider_id: "qwen-coding-plan",
        display: "Qwen Coding Plan",
        default_base_url: "https://coding-intl.dashscope.aliyuncs.com/v1",
        api_key_env_candidates: &["ALIBABA_CODING_PLAN_API_KEY", "DASHSCOPE_API_KEY"],
    },
    ProviderTemplate {
        provider_id: "volcengine",
        display: "Volcengine Ark",
        default_base_url: "https://ark.cn-beijing.volces.com/api/v3",
        api_key_env_candidates: &["ARK_API_KEY"],
    },
    ProviderTemplate {
        provider_id: "xiaomi",
        display: "Xiaomi MiMo",
        default_base_url: "https://api.xiaomimimo.com/v1",
        api_key_env_candidates: &["XIAOMI_MIMO_API_KEY", "XIAOMI_API_KEY"],
    },
    ProviderTemplate {
        provider_id: "xiaomi-token-plan",
        display: "Xiaomi Token Plan",
        default_base_url: "https://token-plan-cn.xiaomimimo.com/v1",
        api_key_env_candidates: &["XIAOMI_TOKEN_PLAN_CN_API_KEY"],
    },
    ProviderTemplate {
        provider_id: "openrouter",
        display: "OpenRouter",
        default_base_url: "https://openrouter.ai/api/v1",
        api_key_env_candidates: &["OPENROUTER_API_KEY"],
    },
    ProviderTemplate {
        provider_id: "groq",
        display: "Groq",
        default_base_url: "https://api.groq.com/openai/v1",
        api_key_env_candidates: &["GROQ_API_KEY"],
    },
    ProviderTemplate {
        provider_id: "together",
        display: "Together AI",
        default_base_url: "https://api.together.xyz/v1",
        api_key_env_candidates: &["TOGETHER_API_KEY"],
    },
    ProviderTemplate {
        provider_id: "cerebras",
        display: "Cerebras",
        default_base_url: "https://api.cerebras.ai/v1",
        api_key_env_candidates: &["CEREBRAS_API_KEY"],
    },
    ProviderTemplate {
        provider_id: "fireworks",
        display: "Fireworks AI",
        default_base_url: "https://api.fireworks.ai/inference/v1",
        api_key_env_candidates: &["FIREWORKS_API_KEY"],
    },
    ProviderTemplate {
        provider_id: "nvidia",
        display: "NVIDIA NIM",
        default_base_url: "https://integrate.api.nvidia.com/v1",
        api_key_env_candidates: &["NVIDIA_API_KEY"],
    },
    ProviderTemplate {
        provider_id: "huggingface",
        display: "Hugging Face",
        default_base_url: "https://router.huggingface.co/v1",
        api_key_env_candidates: &["HF_TOKEN"],
    },
    ProviderTemplate {
        provider_id: "deepinfra",
        display: "DeepInfra",
        default_base_url: "https://api.deepinfra.com/v1/openai",
        api_key_env_candidates: &["DEEPINFRA_API_KEY"],
    },
    ProviderTemplate {
        provider_id: "nebius",
        display: "Nebius AI Studio",
        default_base_url: "https://api.studio.nebius.ai/v1",
        api_key_env_candidates: &["NEBIUS_API_KEY"],
    },
    ProviderTemplate {
        provider_id: "ollama",
        display: "Ollama",
        default_base_url: "http://localhost:11434/v1",
        api_key_env_candidates: &[],
    },
    ProviderTemplate {
        provider_id: "vllm",
        display: "vLLM",
        default_base_url: "http://localhost:8000/v1",
        api_key_env_candidates: &[],
    },
    ProviderTemplate {
        provider_id: "lmstudio",
        display: "LM Studio",
        default_base_url: "http://localhost:1234/v1",
        api_key_env_candidates: &[],
    },
    ProviderTemplate {
        provider_id: "llama-cpp",
        display: "llama.cpp",
        default_base_url: "http://localhost:8080/v1",
        api_key_env_candidates: &[],
    },
    ProviderTemplate {
        provider_id: "sushi",
        display: "Sushi",
        default_base_url: "http://localhost:12345/v1",
        api_key_env_candidates: &[],
    },
    ProviderTemplate {
        provider_id: "omlx",
        display: "omlx",
        default_base_url: "http://127.0.0.1:8000/v1",
        api_key_env_candidates: &[],
    },
];

/// The template whose `provider_id` matches, if the catalog lists it.
#[must_use]
pub fn provider_template(provider_id: &str) -> Option<&'static ProviderTemplate> {
    PROVIDER_TEMPLATES
        .iter()
        .find(|template| template.provider_id == provider_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{base_url_is_loopback, valid_base_url};
    use crate::secret::is_valid_env_name;
    use crate::secret::is_valid_provider_id;

    fn is_upper_env_name(name: &str) -> bool {
        let mut chars = name.chars();
        let Some(first) = chars.next() else {
            return false;
        };
        matches!(first, 'A'..='Z' | '_')
            && chars.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
    }

    #[test]
    fn template_ids_are_unique_and_well_formed() {
        let mut seen = std::collections::BTreeSet::new();
        for template in PROVIDER_TEMPLATES {
            assert!(
                seen.insert(template.provider_id),
                "duplicate {}",
                template.provider_id
            );
            assert!(
                is_valid_provider_id(template.provider_id),
                "{}",
                template.provider_id
            );
        }
        assert_eq!(PROVIDER_TEMPLATES.len(), 29);
    }

    #[test]
    fn template_base_urls_are_absolute_http_urls() {
        for template in PROVIDER_TEMPLATES {
            assert!(
                valid_base_url(template.default_base_url),
                "{}: {}",
                template.provider_id,
                template.default_base_url
            );
        }
    }

    #[test]
    fn template_env_candidates_are_valid_variable_names() {
        for template in PROVIDER_TEMPLATES {
            for name in template.api_key_env_candidates {
                assert!(
                    is_valid_env_name(name),
                    "{}: {name:?}",
                    template.provider_id
                );
                assert!(
                    is_upper_env_name(name),
                    "catalog candidates use uppercase names: {}: {name:?}",
                    template.provider_id
                );
            }
        }
    }

    #[test]
    fn the_catalog_lists_the_spec_providers_in_group_order() {
        let ids: Vec<&str> = PROVIDER_TEMPLATES
            .iter()
            .map(|template| template.provider_id)
            .collect();
        assert_eq!(
            ids,
            vec![
                "openai",
                "anthropic",
                "google",
                "deepseek",
                "moonshot",
                "minimax",
                "zai",
                "xai",
                "mistral",
                "qwen",
                "qwen-coding-plan",
                "volcengine",
                "xiaomi",
                "xiaomi-token-plan",
                "openrouter",
                "groq",
                "together",
                "cerebras",
                "fireworks",
                "nvidia",
                "huggingface",
                "deepinfra",
                "nebius",
                "ollama",
                "vllm",
                "lmstudio",
                "llama-cpp",
                "sushi",
                "omlx",
            ]
        );
    }

    #[test]
    fn lookup_uses_the_provider_id() {
        assert_eq!(
            provider_template("ollama").map(|template| template.default_base_url),
            Some("http://localhost:11434/v1")
        );
        assert!(provider_template("not-a-provider").is_none());
    }

    #[test]
    fn loopback_detection_covers_localhost_and_127_0_0_1() {
        assert!(base_url_is_loopback("http://localhost:11434/v1"));
        assert!(base_url_is_loopback("http://127.0.0.1:8000/v1"));
        assert!(base_url_is_loopback("https://localhost/v1"));
        assert!(base_url_is_loopback("http://[::1]:11434/v1"));
        assert!(!base_url_is_loopback("https://api.openai.com/v1"));
        assert!(!base_url_is_loopback("http://localhost.example.com/v1"));
    }
}
