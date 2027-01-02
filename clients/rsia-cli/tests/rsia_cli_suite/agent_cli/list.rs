#[tokio::test]
async fn list_prints_each_agent_id_and_name() {
    let running = start_list(BASE_CONFIG, json!([]), listed_agents());
    let out = run_against(&running, &["agent", "list"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "agent-a Scout\nagent-b Ops\n");

    let quiet = run_against(&running, &["agent", "list", "--quiet"]).await;
    assert_eq!(quiet.status.code(), Some(0), "stderr: {}", stderr(&quiet));
    assert_eq!(stdout(&quiet), "");

    assert!(running.daemon.requests_named("config.apply").is_empty());
    assert_config_unchanged(&running, BASE_CONFIG);
}

#[tokio::test]
async fn global_workspace_does_not_filter_agent_list() {
    let running = start_list(
        &bound_config(),
        json!([workspace("workspace-a", "Alpha", "/a")]),
        listed_agents(),
    );
    let out = run_against(&running, &["agent", "list", "--workspace", "workspace-a"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(running.daemon.requests_named("workspace.list").is_empty());
    assert!(stdout(&out).contains("agent-a Scout"), "{}", stdout(&out));
    assert!(stdout(&out).contains("agent-b Ops"), "{}", stdout(&out));
}

#[tokio::test]
async fn workspace_filter_uses_the_agent_default_binding() {
    let running = start_list(
        &bound_config(),
        json!([workspace("workspace-a", "Alpha", "/a")]),
        listed_agents(),
    );
    let out = run_against(
        &running,
        &["agent", "list", "--bind-workspace", "workspace-a"],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(stdout(&out), "agent-a Scout\n");
    assert_eq!(running.daemon.requests_named("workspace.list").len(), 1);

    // The same binding also resolves by display name.
    let by_name = run_against(&running, &["agent", "list", "--bind-workspace", "alpha"]).await;
    assert_eq!(
        by_name.status.code(),
        Some(0),
        "stderr: {}",
        stderr(&by_name)
    );
    assert_eq!(stdout(&by_name), "agent-a Scout\n");
}

#[tokio::test]
async fn workspace_filter_excludes_an_unbound_agent() {
    let running = start_list(
        &bound_config(),
        json!([workspace("workspace-a", "Alpha", "/a")]),
        listed_agents(),
    );
    let out = run_against(
        &running,
        &["agent", "list", "--bind-workspace", "workspace-a"],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(!stdout(&out).contains("agent-b"), "{}", stdout(&out));
    assert!(!stdout(&out).contains("Ops"), "{}", stdout(&out));
}

#[tokio::test]
async fn workspace_filter_rejects_an_unknown_handle() {
    let running = start_list(&bound_config(), json!([]), listed_agents());
    let out = run_against(&running, &["agent", "list", "--bind-workspace", "nope"]).await;
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("rsia workspace add"),
        "{}",
        stderr(&out)
    );
    assert!(running.daemon.requests_named("config.apply").is_empty());
    assert_eq!(stdout(&out), "");
}

#[tokio::test]
async fn list_json_keeps_the_agent_list_page_shape() {
    let running = start_list(
        &bound_config(),
        json!([workspace("workspace-a", "Alpha", "/a")]),
        listed_agents(),
    );
    let out = run_against(
        &running,
        &["agent", "list", "--bind-workspace", "workspace-a", "--json"],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));

    let envelope: Value = serde_json::from_slice(&out.stdout).expect("json stdout");
    assert_eq!(envelope["ok"], true);
    let data = &envelope["data"];
    let items = data["items"].as_array().expect("items array");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["agent_id"], "agent-a");
    assert_eq!(items[0]["name"], "Scout");
    assert!(items[0].get("default_preset_id").is_some());
    assert!(items[0].get("preset_generation").is_some());
    assert!(data["next_cursor"].is_null());
    assert_eq!(data["has_more"], false);

    // Unfiltered JSON is the merged page with both agents.
    let all = run_against(&running, &["agent", "list", "--json"]).await;
    assert_eq!(all.status.code(), Some(0), "stderr: {}", stderr(&all));
    let envelope: Value = serde_json::from_slice(&all.stdout).expect("json stdout");
    let items = envelope["data"]["items"].as_array().expect("items array");
    assert_eq!(items.len(), 2);
}
