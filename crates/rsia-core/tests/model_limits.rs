#![allow(dead_code, unused_imports)]
use rsia_core::config::CatalogTrust;
use rsia_core::context::budget::ContextBudgetError;
use rsia_core::context::model_limits::{
    CatalogDiagnostic, CatalogModelLimits, EndpointFamily, LimitsInput, ModelCalibration,
    ModelLimitSource, ModelLimits, ObservedHeaders, default_context_window, default_output_tokens,
    resolve_model_limits,
};

fn limits(window: u32, output: u32, cap: Option<u32>, output_counts: bool) -> ModelLimits {
    ModelLimits {
        context_window: window,
        model_max_output_tokens: output,
        max_input_tokens: cap,
        output_counts_in_window: output_counts,
        turn_output_reservation: output,
        input_limit: cap.unwrap_or(window),
        window_source: ModelLimitSource::Config,
        input_source: ModelLimitSource::Config,
        fallback: false,
    }
}

#[test]
fn a_catalog_input_cap_is_not_reduced_by_output_twice() {
    let limits = limits(1_000_000, 8192, Some(200_000), true);
    assert_eq!(limits.call_input_limit(4096), 200_000);
    assert_eq!(limits.call_input_limit(0), 200_000);
}

#[test]
fn a_call_recovers_output_it_did_not_reserve() {
    let limits = limits(1_000_000, 8192, None, true);
    assert_eq!(limits.call_input_limit(4096), 995_904);
    assert_eq!(limits.call_input_limit(0), 991_808);
}

#[test]
fn output_outside_the_window_is_not_subtracted() {
    let limits = limits(1_000_000, 8192, None, false);
    assert_eq!(limits.call_input_limit(4096), 1_000_000);
}

#[test]
fn calibration_uses_ema_and_only_shrinks_after_three_samples() {
    let mut calibration = ModelCalibration::default();
    calibration.record_success(120_000, 100_000);
    assert_eq!(calibration.samples, 1);
    assert!((calibration.estimate_ratio - 1.04).abs() < 1e-9);
    assert!((calibration.estimate_factor() - 1.092).abs() < 1e-9);

    let mut shrunk = ModelCalibration::default();
    for _ in 0..3 {
        shrunk.record_success(50_000, 100_000);
    }
    assert!((shrunk.estimate_factor() - 0.8).abs() < 1e-9);
}

#[test]
fn observed_max_above_the_window_is_a_diagnostic_not_a_window_change() {
    let mut calibration = ModelCalibration::default();
    calibration.record_success(1_200_000, 1_000_000);
    assert!(calibration.observed_above_window(1_000_000));
    assert_eq!(calibration.observed_input_max, Some(1_200_000));
}

#[test]
fn a_missing_usage_report_is_not_a_zero_token_sample() {
    let mut calibration = ModelCalibration::default();
    calibration.record_success(0, 1_000);
    assert_eq!(calibration.samples, 0);
    assert_eq!(calibration.observed_input_min, None);
    assert_eq!(calibration.observed_input_max, None);
    assert_eq!(calibration.estimate_ratio, 1.0);
}

fn catalog(window: u32, input: Option<u32>, output: Option<u32>) -> CatalogModelLimits {
    CatalogModelLimits {
        context_window: Some(window),
        max_input_tokens: input,
        max_completion_tokens: output,
    }
}

#[test]
fn authoritative_catalog_overrides_a_larger_config() {
    let resolved = resolve_model_limits(LimitsInput {
        model: "unknown-model",
        config_window: 1_000_000,
        config_max_output_tokens: 8192,
        catalog: Some(&catalog(131_072, Some(131_072), Some(8192))),
        catalog_trust: CatalogTrust::Authoritative,
        output_counts_in_window: true,
        header: None,
        endpoint_family: EndpointFamily::Remote,
    })
    .expect("limits resolve");
    assert_eq!(resolved.limits.context_window, 131_072);
    assert_eq!(resolved.limits.input_limit, 131_072);
    assert_eq!(resolved.limits.window_source, ModelLimitSource::Catalog);
    assert_eq!(resolved.limits.input_source, ModelLimitSource::Catalog);
    assert!(
        resolved
            .diagnostics
            .contains(&CatalogDiagnostic::CatalogShrink)
    );
}

#[test]
fn an_authoritative_catalog_lowers_a_larger_configured_output_cap() {
    let resolved = resolve_model_limits(LimitsInput {
        model: "unknown-model",
        config_window: 1_000_000,
        config_max_output_tokens: 65_536,
        catalog: Some(&catalog(1_000_000, Some(1_000_000), Some(32_768))),
        catalog_trust: CatalogTrust::Authoritative,
        output_counts_in_window: true,
        header: None,
        endpoint_family: EndpointFamily::Remote,
    })
    .expect("limits resolve");
    assert_eq!(resolved.limits.model_max_output_tokens, 32_768);
    assert_eq!(resolved.limits.turn_output_reservation, 32_768);
}

#[test]
fn advisory_catalog_never_overrides_an_explicit_config() {
    let resolved = resolve_model_limits(LimitsInput {
        model: "unknown-model",
        config_window: 1_000_000,
        config_max_output_tokens: 8192,
        catalog: Some(&catalog(131_072, Some(131_072), Some(8192))),
        catalog_trust: CatalogTrust::Advisory,
        output_counts_in_window: true,
        header: None,
        endpoint_family: EndpointFamily::Remote,
    })
    .expect("limits resolve");
    assert_eq!(resolved.limits.context_window, 1_000_000);
    assert_eq!(resolved.limits.input_limit, 991_808);
    assert_eq!(resolved.limits.window_source, ModelLimitSource::Config);
    assert!(
        resolved
            .diagnostics
            .contains(&CatalogDiagnostic::CatalogShrinkIgnored)
    );
}

#[test]
fn zero_config_without_any_source_uses_the_family_default() {
    for (family, expected) in [
        (EndpointFamily::Remote, 128_000),
        (EndpointFamily::LocalOpenAiCompatible, 32_768),
        (EndpointFamily::Ollama, 4_096),
    ] {
        let resolved = resolve_model_limits(LimitsInput {
            model: "unknown-model",
            config_window: 0,
            config_max_output_tokens: 2_048,
            catalog: None,
            catalog_trust: CatalogTrust::Authoritative,
            output_counts_in_window: true,
            header: None,
            endpoint_family: family,
        })
        .expect("limits resolve");
        assert_eq!(resolved.limits.context_window, expected);
        assert_eq!(resolved.limits.window_source, ModelLimitSource::Static);
        assert!(resolved.limits.fallback);
    }
}

#[test]
fn static_fallback_without_input_room_is_a_budget_error() {
    let resolved = resolve_model_limits(LimitsInput {
        model: "unknown-model",
        config_window: 0,
        config_max_output_tokens: 8192,
        catalog: None,
        catalog_trust: CatalogTrust::Authoritative,
        output_counts_in_window: true,
        header: None,
        endpoint_family: EndpointFamily::Ollama,
    });
    assert!(matches!(
        resolved,
        Err(ContextBudgetError::ContextBudgetTooSmall(_))
    ));
}

#[test]
fn a_header_only_raises_the_window() {
    let raised = resolve_model_limits(LimitsInput {
        model: "unknown-model",
        config_window: 128_000,
        config_max_output_tokens: 8192,
        catalog: None,
        catalog_trust: CatalogTrust::Authoritative,
        output_counts_in_window: true,
        header: Some(&ObservedHeaders {
            context_window: Some(1_000_000),
            max_completion_tokens: None,
            models_etag: None,
            invalid: Vec::new(),
        }),
        endpoint_family: EndpointFamily::Remote,
    })
    .expect("limits resolve");
    assert_eq!(raised.limits.context_window, 1_000_000);
    assert_eq!(raised.limits.window_source, ModelLimitSource::Header);

    let ignored = resolve_model_limits(LimitsInput {
        model: "unknown-model",
        config_window: 1_000_000,
        config_max_output_tokens: 8192,
        catalog: None,
        catalog_trust: CatalogTrust::Authoritative,
        output_counts_in_window: true,
        header: Some(&ObservedHeaders {
            context_window: Some(64_000),
            max_completion_tokens: None,
            models_etag: None,
            invalid: Vec::new(),
        }),
        endpoint_family: EndpointFamily::Remote,
    })
    .expect("limits resolve");
    assert_eq!(ignored.limits.context_window, 1_000_000);
    assert!(
        ignored
            .diagnostics
            .contains(&CatalogDiagnostic::HeaderShrinkIgnored)
    );
}

#[test]
fn a_catalog_input_cap_sets_the_turn_input_limit() {
    let resolved = resolve_model_limits(LimitsInput {
        model: "unknown-model",
        config_window: 1_000_000,
        config_max_output_tokens: 8192,
        catalog: Some(&catalog(1_000_000, Some(200_000), Some(8192))),
        catalog_trust: CatalogTrust::Authoritative,
        output_counts_in_window: true,
        header: None,
        endpoint_family: EndpointFamily::Remote,
    })
    .expect("limits resolve");
    assert_eq!(resolved.limits.max_input_tokens, Some(200_000));
    assert_eq!(resolved.limits.input_limit, 200_000);
    assert_eq!(resolved.limits.input_source, ModelLimitSource::Catalog);
}

#[test]
fn a_missing_output_ceiling_uses_the_static_formula() {
    let resolved = resolve_model_limits(LimitsInput {
        model: "unknown-model",
        config_window: 1_000_000,
        config_max_output_tokens: 0,
        catalog: None,
        catalog_trust: CatalogTrust::Authoritative,
        output_counts_in_window: true,
        header: None,
        endpoint_family: EndpointFamily::Remote,
    })
    .expect("limits resolve");
    assert_eq!(resolved.limits.model_max_output_tokens, 32_768);
    assert_eq!(resolved.limits.turn_output_reservation, 32_768);
}

#[test]
fn a_window_without_input_room_is_a_budget_error() {
    let input = resolve_model_limits(LimitsInput {
        model: "unknown-model",
        config_window: 4_096,
        config_max_output_tokens: 4_096,
        catalog: None,
        catalog_trust: CatalogTrust::Authoritative,
        output_counts_in_window: true,
        header: None,
        endpoint_family: EndpointFamily::Remote,
    });
    assert!(matches!(
        input,
        Err(ContextBudgetError::ContextBudgetTooSmall(_))
    ));
}

#[test]
fn a_model_family_window_precedes_the_endpoint_default() {
    let resolved = resolve_model_limits(LimitsInput {
        model: "deepseek/deepseek-flash",
        config_window: 0,
        config_max_output_tokens: 0,
        catalog: None,
        catalog_trust: CatalogTrust::Authoritative,
        output_counts_in_window: true,
        header: None,
        endpoint_family: EndpointFamily::Ollama,
    })
    .expect("limits resolve");
    assert_eq!(resolved.limits.context_window, 1_000_000);
    assert_eq!(resolved.limits.model_max_output_tokens, 32_768);
    assert_eq!(resolved.limits.window_source, ModelLimitSource::Static);
    assert!(resolved.limits.fallback);
}

#[test]
fn an_explicit_output_ceiling_caps_a_larger_catalog_ceiling() {
    let resolved = resolve_model_limits(LimitsInput {
        model: "unknown-model",
        config_window: 0,
        config_max_output_tokens: 32_768,
        catalog: Some(&catalog(1_000_000, None, Some(65_536))),
        catalog_trust: CatalogTrust::Authoritative,
        output_counts_in_window: true,
        header: None,
        endpoint_family: EndpointFamily::Remote,
    })
    .expect("limits resolve");
    assert_eq!(resolved.limits.context_window, 1_000_000);
    assert_eq!(resolved.limits.model_max_output_tokens, 32_768);
}

#[test]
fn a_catalog_output_ceiling_applies_when_config_is_unset() {
    let resolved = resolve_model_limits(LimitsInput {
        model: "unknown-model",
        config_window: 0,
        config_max_output_tokens: 0,
        catalog: Some(&catalog(1_000_000, None, Some(65_536))),
        catalog_trust: CatalogTrust::Authoritative,
        output_counts_in_window: true,
        header: None,
        endpoint_family: EndpointFamily::Remote,
    })
    .expect("limits resolve");
    assert_eq!(resolved.limits.model_max_output_tokens, 65_536);
}

#[test]
fn a_small_window_halves_the_static_output() {
    let resolved = resolve_model_limits(LimitsInput {
        model: "unknown-model",
        config_window: 8_192,
        config_max_output_tokens: 0,
        catalog: None,
        catalog_trust: CatalogTrust::Authoritative,
        output_counts_in_window: true,
        header: None,
        endpoint_family: EndpointFamily::Remote,
    })
    .expect("limits resolve");
    assert_eq!(resolved.limits.model_max_output_tokens, 4_096);
}

#[test]
fn a_header_output_ceiling_participates_in_the_minimum() {
    let resolved = resolve_model_limits(LimitsInput {
        model: "unknown-model",
        config_window: 128_000,
        config_max_output_tokens: 0,
        catalog: None,
        catalog_trust: CatalogTrust::Authoritative,
        output_counts_in_window: true,
        header: Some(&ObservedHeaders {
            context_window: None,
            max_completion_tokens: Some(2_048),
            models_etag: None,
            invalid: Vec::new(),
        }),
        endpoint_family: EndpointFamily::Remote,
    })
    .expect("limits resolve");
    assert_eq!(resolved.limits.model_max_output_tokens, 2_048);
}

#[test]
fn family_defaults_cover_the_v1_table() {
    for (model, expected) in [
        ("deepseek/deepseek-flash", 1_000_000),
        ("deepseek-v4", 1_000_000),
        ("gemini-2.5-pro", 1_000_000),
        ("gemini-3-flash", 1_000_000),
        ("gpt-5.4", 1_000_000),
        ("gpt-6", 1_000_000),
        ("gpt-5.3-codex-spark", 128_000),
        ("gpt-5-chat", 128_000),
        ("gpt-5", 272_000),
        ("claude-sonnet-4", 200_000),
        ("qwen3-coder", 262_144),
        ("glm-5.2", 1_000_000),
        ("glm-5", 200_000),
        ("kimi-k3", 1_048_576),
        ("kimi-k2", 262_144),
        ("minimax-text-01", 204_800),
        ("mimo-v2.6", 1_048_576),
        ("mimo-v1", 262_144),
        ("unknown-remote", 128_000),
        ("deepseek-v3", 128_000),
    ] {
        assert_eq!(
            default_context_window(model, EndpointFamily::Remote),
            expected,
            "{model}"
        );
    }
    assert_eq!(
        default_context_window("KIMI-K3", EndpointFamily::Ollama),
        1_048_576
    );
    assert_eq!(
        default_context_window("unknown-ollama", EndpointFamily::Ollama),
        4_096
    );
}

#[test]
fn output_default_is_half_the_window_capped_at_32k() {
    for (window, expected) in [
        (4_096, 2_048),
        (8_192, 4_096),
        (32_768, 16_384),
        (131_072, 32_768),
        (1_000_000, 32_768),
        (1, 1),
    ] {
        assert_eq!(default_output_tokens(window), expected, "window {window}");
    }
}
