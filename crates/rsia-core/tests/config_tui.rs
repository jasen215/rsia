#![allow(dead_code, unused_imports)]
use rsia_core::config::{ConfigError, TuiTheme, load_deployment};

fn error_of(text: &str) -> ConfigError {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("config.toml"), text).unwrap();
    load_deployment(root.path()).unwrap_err()
}

#[test]
fn a_theme_value_is_accepted_and_stored() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("config.toml"), "[tui]\ntheme = \"dark\"\n").unwrap();
    let tui = load_deployment(root.path())
        .unwrap()
        .tui
        .expect("tui table");
    assert_eq!(tui.theme, TuiTheme::Dark);
}

#[test]
fn an_invalid_theme_names_the_field_and_the_value_domain() {
    let error = error_of("[tui]\ntheme = \"blue\"\n");
    assert_eq!(error.field(), Some("tui.theme"));
    assert!(
        error.message.contains("expected auto, dark, or light"),
        "{}",
        error.message
    );
}

#[test]
fn a_default_theme_table_folds_into_absence() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("config.toml"), "[tui]\ntheme = \"auto\"\n").unwrap();
    assert!(load_deployment(root.path()).unwrap().tui.is_none());
}

#[test]
fn nested_and_flat_forms_load_and_only_replace_their_action() {
    let root = tempfile::tempdir().unwrap();
    let text = "[tui.keybindings.todo]\npanel_toggle = \"ctrl+x\"\n\
                [tui.keybindings]\n\"view.clear\" = \"alt+l\"\n";
    std::fs::write(root.path().join("config.toml"), text).unwrap();
    let deployment = load_deployment(root.path()).unwrap();
    let tui = deployment.tui.expect("tui table");
    assert_eq!(tui.keybindings.0["todo.panel_toggle"], vec!["ctrl+x"]);
    assert_eq!(tui.keybindings.0["view.clear"], vec!["alt+l"]);
    assert_eq!(tui.keybindings.0.len(), 2, "only the overrides are stored");
}

#[test]
fn nested_and_flat_forms_that_repeat_an_id_are_rejected() {
    let error = error_of(
        "[tui.keybindings.view]\nclear = \"ctrl+x\"\n\
         [tui.keybindings]\n\"view.clear\" = \"alt+l\"\n",
    );
    assert_eq!(error.field(), Some("tui.keybindings.view.clear"));
    assert!(
        error.message.contains("more than once"),
        "{}",
        error.message
    );
}

#[test]
fn a_three_level_table_is_an_unknown_action() {
    let error = error_of("[tui.keybindings.view.clear.x]\ny = \"ctrl+x\"\n");
    assert_eq!(error.field(), Some("tui.keybindings.view.clear.x.y"));
    assert!(error.message.contains("unknown action"));
}

#[test]
fn unknown_and_fixed_actions_report_the_full_path() {
    let unknown = error_of("[tui.keybindings.view]\nblur = \"ctrl+x\"\n");
    assert_eq!(unknown.field(), Some("tui.keybindings.view.blur"));

    let fixed = error_of("[tui.keybindings.input]\nsubmit = \"ctrl+x\"\n");
    assert_eq!(fixed.field(), Some("tui.keybindings.input.submit"));
}

#[test]
fn a_same_layer_conflict_is_rejected_and_a_cross_layer_pair_is_allowed() {
    let conflict = error_of("[tui.keybindings]\n\"view.clear\" = \"ctrl+t\"\n");
    assert_eq!(conflict.field(), Some("tui.keybindings.view.clear"));
    assert!(conflict.message.contains("todo.panel_toggle"));
    assert!(conflict.message.contains("ctrl+t"));

    let transcript = error_of("[tui.keybindings]\n\"view.clear\" = \"ctrl+o\"\n");
    assert_eq!(transcript.field(), Some("tui.keybindings.view.clear"));
    assert!(
        transcript.message.contains("transcript.detail_cycle"),
        "{}",
        transcript.message
    );

    let root = tempfile::tempdir().unwrap();
    std::fs::write(
        root.path().join("config.toml"),
        "[tui.keybindings.transcript]\ndetail_cycle = \"ctrl+tab\"\n",
    )
    .unwrap();
    let deployment = load_deployment(root.path()).unwrap();
    assert_eq!(
        deployment.tui.unwrap().keybindings.0["transcript.detail_cycle"],
        vec!["ctrl+tab"]
    );
}

#[test]
fn a_lone_tui_table_folds_into_absence() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("config.toml"), "[tui]\n").unwrap();
    let deployment = load_deployment(root.path()).unwrap();
    assert!(deployment.tui.is_none());
}

#[test]
fn an_empty_keybindings_table_is_rejected() {
    let error = error_of("[tui.keybindings]\n");
    assert_eq!(error.field(), Some("tui.keybindings"));
    assert!(
        error.message.contains("tui.keybindings"),
        "{}",
        error.message
    );
}

#[test]
fn old_configs_without_tui_still_load() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(
        root.path().join("config.toml"),
        "[model]\ndefault_provider = \"p\"\ndefault_model = \"m\"\n",
    )
    .unwrap();
    assert!(load_deployment(root.path()).unwrap().tui.is_none());
}

#[test]
fn unknown_keys_elsewhere_are_still_rejected() {
    let error = error_of("[model]\nbogus = \"x\"\n");
    assert_eq!(error.code, rsia_protocol::ErrorCode::ConfigInvalid);
    assert_eq!(error.field(), Some("model.bogus"));

    let tui = error_of("[tui]\nbogus = 1\n");
    assert_eq!(tui.field(), Some("tui.bogus"));
}

#[test]
fn notifications_default_to_true_and_false_is_stored() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("config.toml"), "[tui]\ntheme = \"dark\"\n").unwrap();
    assert!(
        load_deployment(root.path())
            .unwrap()
            .tui
            .expect("tui table")
            .notifications
    );

    let root = tempfile::tempdir().unwrap();
    std::fs::write(
        root.path().join("config.toml"),
        "[tui]\nnotifications = false\n",
    )
    .unwrap();
    assert!(
        !load_deployment(root.path())
            .unwrap()
            .tui
            .expect("tui table")
            .notifications
    );
}

#[test]
fn an_explicit_true_notification_folds_into_absence() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(
        root.path().join("config.toml"),
        "[tui]\nnotifications = true\n",
    )
    .unwrap();
    assert!(load_deployment(root.path()).unwrap().tui.is_none());
}

#[test]
fn a_non_boolean_notification_is_rejected() {
    let error = error_of("[tui]\nnotifications = \"yes\"\n");
    assert_eq!(error.field(), Some("tui.notifications"));
    assert!(error.message.contains("boolean"), "{}", error.message);
}
