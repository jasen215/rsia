#[test]
fn agent_create_rejects_invalid_inputs_without_writes() {
    let config = format!(
        "{CONFIG}\n[[providers]]\nprovider_id = \"other\"\nkind = \"openai_compatible\"\nbase_url = \"https://example.test/v1\"\n[[providers.models]]\nmodel = \"other-model\"\ncontext_window = 200000\nmax_output_tokens = 8192\n[model_aliases.cross]\nprovider_id = \"other\"\nmodel = \"other-model\"\n"
    );
    let e = Env::new(Some(&config));
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        for (p, code, field, reason) in [
            (
                json!({"agent_id":"../bad"}),
                ErrorCode::InvalidParams,
                "validation: invalid agent id",
                None,
            ),
            (
                json!({"agent_id":"a","name":" bad "}),
                ErrorCode::InvalidParams,
                "params.name",
                None,
            ),
            (
                json!({"agent_id":"a","name":"bad\u{0007}"}),
                ErrorCode::InvalidParams,
                "params.name",
                None,
            ),
            (
                json!({"agent_id":"a","workspace":"bad"}),
                ErrorCode::Validation_,
                "workspace",
                None,
            ),
            (
                json!({"agent_id":"a","workspace":"/missing"}),
                ErrorCode::Validation_,
                "workspace",
                None,
            ),
            (
                json!({"agent_id":"a","workspace":""}),
                ErrorCode::InvalidParams,
                "params.workspace",
                None,
            ),
            (
                json!({"agent_id":"a","provider":"bad","model":"x"}),
                ErrorCode::Validation_,
                "provider",
                None,
            ),
            (
                json!({"agent_id":"a","provider":"test","model":"bad"}),
                ErrorCode::Validation_,
                "model",
                None,
            ),
            (
                json!({"agent_id":"a","provider":"test","model":"cross"}),
                ErrorCode::Validation_,
                "model",
                None,
            ),
            (
                json!({"agent_id":"a","preset":"bad"}),
                ErrorCode::InvalidParams,
                "invalid length",
                Some("invalid_type"),
            ),
            (
                json!({"agent_id":"a","provider":"test"}),
                ErrorCode::InvalidParams,
                "params.model",
                None,
            ),
            (
                json!({"agent_id":"a","model":"test-model"}),
                ErrorCode::InvalidParams,
                "params.model",
                None,
            ),
            (
                json!({"agent_id":"a","workspace":"/dev/null"}),
                ErrorCode::Validation_,
                "workspace",
                None,
            ),
            (
                json!({"agent_id":"a","workspace":"./missing"}),
                ErrorCode::Validation_,
                "workspace",
                None,
            ),
            (
                json!({"agent_id":"a","workspace":"../missing"}),
                ErrorCode::Validation_,
                "workspace",
                None,
            ),
        ] {
            let before = e.bytes();
            let roots = entries(&e);
            let err = e.create(p).await.unwrap_err();

            assert_eq!(err.code, wire(code));
            let details = err.data.unwrap()["details"].clone();
            if field == "invalid length" {
                assert_eq!(details["field"], "params");
                assert_eq!(details["detail"], field);
            } else if field.starts_with("params.") || field.starts_with("validation:") {
                assert_eq!(
                    details["detail"],
                    if field.starts_with("validation:") {
                        json!(field)
                    } else if code == ErrorCode::InvalidParams {
                        json!(format!("invalid parameter {field}"))
                    } else {
                        json!(field)
                    }
                );
            } else {
                assert_eq!(details["field"], field);
            }
            if reason.is_some() {
                assert_eq!(details["reason"].as_str(), reason);
            }
            assert_eq!(before, e.bytes());
            assert_eq!(roots, entries(&e));
        }
    });
    let missing = Env::new(None);
    let before = entries(&missing);
    let err = tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(missing.create(json!({"agent_id":"a"})))
        .unwrap_err();
    assert_eq!(err.code, wire(ErrorCode::Validation_));
    assert_eq!(err.data.unwrap()["details"]["field"], "config.toml");
    assert_eq!(before, entries(&missing));
}
