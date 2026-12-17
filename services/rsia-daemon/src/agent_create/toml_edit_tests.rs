use super::*;
#[test]
fn combined_append_preserves_original_prefix_and_trailing_comment_suffix() {
    let original = "# root comment\r\n[model]\r\ndefault_provider = 'p'\r\n\r\n# authored suffix";
    let id = AgentId::parse("scout").unwrap();
    let ws = WorkspaceId::parse("work").unwrap();
    let preset = PresetId::standard();
    let bound = AgentTable {
        workspace_mode: "fixed",
        default_workspace_id: Some(&ws),
        ..table(&id, &preset)
    };
    let edited = with_bot_skeleton(
        &with_agent_table(original, &bound).unwrap(),
        "scout",
        &id,
        &ws,
    )
    .unwrap();
    let suffix = "# authored suffix";
    assert!(
        edited
            .as_bytes()
            .starts_with(&original.as_bytes()[..original.len() - suffix.len()])
    );
    assert!(edited.ends_with(suffix));
}
fn table<'a>(id: &'a AgentId, preset: &'a PresetId) -> AgentTable<'a> {
    AgentTable {
        agent_id: id,
        name: None,
        workspace_mode: "follow",
        default_workspace_id: None,
        default_workspace: None,
        preset_id: preset,
        model: None,
    }
}
#[test]
fn derive_collapses_and_truncates() {
    assert_eq!(derive_bot_id("work--bot"), "work-bot");
    assert_eq!(derive_bot_id("work_bot"), "work_bot");
    assert_eq!(derive_bot_id(&"a".repeat(64)).len(), 32);
}
#[test]
fn suffix_is_free_and_bounded() {
    let taken = BTreeSet::from(["pa".into(), "pa-2".into()]);
    assert_eq!(unique_bot_id(&taken, "pa").as_deref(), Some("pa-3"));
    let base = "a".repeat(32);
    assert_eq!(
        unique_bot_id(&BTreeSet::from([base.clone()]), &base),
        Some(format!("{}-2", "a".repeat(30)))
    );
}
#[test]
fn exhausted_suffix_returns_none() {
    let mut ids = BTreeSet::from(["pa".into()]);
    for n in 2..=99 {
        ids.insert(format!("pa-{n}"));
    }
    assert_eq!(unique_bot_id(&ids, "pa"), None);
}
#[test]
fn implicit_agent_parents_and_optional_keys() {
    let id = AgentId::parse("scout").unwrap();
    let preset = PresetId::standard();
    let text = with_agent_table("", &table(&id, &preset)).unwrap();
    assert!(text.contains("[agents.scout]"));
    assert!(!text.contains("[agents]"));
    assert!(!text.contains("name ="));
    assert!(!text.contains("model"));
}
#[test]
fn inline_model_and_byte_prefix() {
    let id = AgentId::parse("scout").unwrap();
    let preset = PresetId::standard();
    let ws = WorkspaceId::parse("work").unwrap();
    let original = "# authored\n[model]\ndefault_provider = 'p'\n";
    let t = AgentTable {
        name: Some("Scout"),
        default_workspace_id: Some(&ws),
        default_workspace: None,
        model: Some(("p", "k")),
        ..table(&id, &preset)
    };
    let text = with_agent_table(original, &t).unwrap();
    assert!(text.starts_with(original));
    assert!(text.contains("model = { provider_id = \"p\", model = \"k\" }"));
}
#[test]
fn agent_conflict() {
    let id = AgentId::parse("scout").unwrap();
    let preset = PresetId::standard();
    let t = table(&id, &preset);
    let text = with_agent_table("", &t).unwrap();
    assert!(matches!(
        with_agent_table(&text, &t),
        Err(ConfigServiceError::Conflict {
            reason: "agent_exists",
            ..
        })
    ));
}
#[test]
fn disabled_five_key_skeleton() {
    let text = with_bot_skeleton(
        "[channels.feishu]\nenabled = true\n",
        "scout",
        &AgentId::parse("scout").unwrap(),
        &WorkspaceId::parse("work").unwrap(),
    )
    .unwrap();
    assert!(text.starts_with("[channels.feishu]\nenabled = true\n"));
    assert!(text.contains("enabled = false"));
    assert!(text.contains("replace-me-scout"));
    assert!(text.contains("keychain:channel-feishu-scout"));
    assert!(!text.contains("[channels]\n"));
}
#[test]
fn master_and_bot_ids() {
    assert_eq!(
        feishu_master_enabled("[channels.feishu]\nenabled = false\n").unwrap(),
        Some(false)
    );
    assert_eq!(feishu_master_enabled("").unwrap(), None);
    assert_eq!(
        feishu_bot_ids(
            "[channels.feishu]\nenabled = true\n[channels.feishu.work]\nagent_id = \"a\"\n"
        )
        .unwrap(),
        BTreeSet::from(["work".into()])
    );
}
#[test]
fn wrong_shapes_and_parse_are_redacted() {
    let id = AgentId::parse("scout").unwrap();
    let preset = PresetId::standard();
    let t = table(&id, &preset);
    assert!(matches!(
        with_agent_table("agents = 5\n", &t),
        Err(ConfigServiceError::Invalid(_))
    ));
    assert!(matches!(
        with_bot_skeleton(
            "[channels]\nfeishu = { enabled = true }\n",
            "scout",
            &id,
            &WorkspaceId::parse("work").unwrap()
        ),
        Err(ConfigServiceError::Invalid(_))
    ));
    assert!(matches!(
        feishu_bot_ids("channels = 5"),
        Err(ConfigServiceError::Invalid(_))
    ));
    let err = feishu_master_enabled("SECRET = \"unterminated").unwrap_err();
    assert!(!err.to_string().contains("SECRET"));
    assert!(matches!(
        with_bot_skeleton(
            "[channels.feishu.work]\n",
            "work",
            &id,
            &WorkspaceId::parse("work").unwrap()
        ),
        Err(ConfigServiceError::Conflict {
            reason: "bot_exists",
            ..
        })
    ));
}
#[test]
fn trailing_comments_remain_root_comments_when_agent_is_added() {
    let original = "[model]\ndefault_provider = 'p'\n# manual edit\n";
    let id = AgentId::parse("scout").unwrap();
    let preset = PresetId::standard();
    let text = with_agent_table(original, &table(&id, &preset)).unwrap();
    assert!(text.starts_with(original), "{text}");
    assert_eq!(text.matches("# manual edit").count(), 1);
}
