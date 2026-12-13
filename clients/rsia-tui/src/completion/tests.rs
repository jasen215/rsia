use super::*;
use crate::headless::HeadlessDriver;
use rsia_protocol::{AgentId, SessionId, WorkspaceId};
use rsia_ui_model::{UiFacts, UiPage};

fn fixture_page() -> UiPage {
    UiPage {
        session_id: SessionId::new(),
        agent_id: AgentId::parse("agent-a").unwrap(),
        workspace_id: WorkspaceId::parse("workspace-a").unwrap(),
        title: "completion".to_string(),
        security_profile: None,
        last_seq: 0,
        nodes: Vec::new(),
        facts: UiFacts::default(),
        has_more: false,
        next_before_seq: None,
    }
}

fn view(draft: &str) -> crate::TuiState {
    let mut state = HeadlessDriver::new(fixture_page()).state;
    state.draft = draft.to_string();
    state.draft_cursor = draft.chars().count();
    state
}

fn skill_view(draft: &str, names: &[&str]) -> crate::TuiState {
    let mut state = view(draft);
    state.skills = names.iter().map(|name| (*name).to_string()).collect();
    state.skills_available = true;
    state
}

fn effort_view(draft: &str, levels: &[&str], current: Option<&str>) -> crate::TuiState {
    let mut state = view(draft);
    state.completion.effort = Some(crate::state::EffortCandidates {
        levels: levels.iter().map(|level| (*level).to_string()).collect(),
        current: current.map(ToString::to_string),
    });
    state
}

const AREA: ratatui::layout::Rect = ratatui::layout::Rect {
    x: 0,
    y: 0,
    width: 80,
    height: 24,
};

#[test]
fn skills_follow_static_commands_and_render_with_a_slash() {
    let found = items(&skill_view("/", &["deploy"]));
    assert_eq!(found.len(), 16);
    assert!(matches!(found.first(), Some(OverlayItem::Command(row)) if row.name == "help"));
    assert!(matches!(found.last(), Some(OverlayItem::Skill(name)) if name.as_str() == "deploy"));

    let lines = overlay_lines(&skill_view("/de", &["deploy"]), 40, 8);
    assert_eq!(lines[0].to_string().trim_end(), "› /deploy  use skill");
}

#[test]
fn an_exact_skill_name_closes_the_overlay_and_a_second_argument_stays_closed() {
    assert!(is_open(&skill_view("/dep", &["deploy"]), AREA));
    assert!(!is_open(&skill_view("/deploy", &["deploy"]), AREA));
    assert!(!is_open(&skill_view("/deploy run", &["deploy"]), AREA));
}

#[test]
fn skills_match_case_insensitively_and_an_exact_name_closes() {
    assert_eq!(items(&skill_view("/DE", &["deploy"])).len(), 1);
    assert!(!is_open(&skill_view("/DEPLOY", &["deploy"]), AREA));
}

#[test]
fn an_exact_static_command_closes_even_with_a_longer_skill() {
    assert!(!is_open(&skill_view("/help", &["helper"]), AREA));
}

#[test]
fn accepting_a_skill_writes_the_slash_name_and_a_trailing_space() {
    let mut state = skill_view("/de", &["deploy"]);
    let mut editor = crate::input::Editor::default();
    editor.set_text("/de".to_string());
    assert_eq!(accept(&state, &mut editor).as_deref(), Some("/deploy"));
    assert_eq!(editor.text(), "/deploy ");
    state.draft = editor.text().to_string();
    state.draft_cursor = editor.text().chars().count();
    assert!(!is_open(&state, AREA));
}

#[test]
fn accepting_a_skill_preserves_an_existing_separator() {
    let mut state = skill_view("/de foo", &["deploy"]);
    state.draft_cursor = 3;
    let mut editor = crate::input::Editor::default();
    editor.set_text("/de foo".to_string());
    assert_eq!(accept(&state, &mut editor).as_deref(), Some("/deploy"));
    assert_eq!(editor.text(), "/deploy foo");
}

#[test]
fn a_skill_named_like_a_static_command_is_not_a_candidate() {
    let found = items(&skill_view("/", &["help", "deploy"]));
    assert!(
        !found
            .iter()
            .any(|item| matches!(item, OverlayItem::Skill(name) if name.as_str() == "help"))
    );
    assert!(items(&skill_view("/he", &["help"])).len() == 1);
}

#[test]
fn an_unavailable_or_empty_skill_list_adds_no_rows_or_empty_state() {
    let mut unavailable = skill_view("/de", &["deploy"]);
    unavailable.skills_available = false;
    assert!(items(&unavailable).is_empty());

    let empty = skill_view("/", &[]);
    assert_eq!(items(&empty).len(), 15);
    assert!(
        !overlay_lines(&empty, 40, 8)
            .iter()
            .any(|line| line.to_string().contains("no available skills"))
    );
}

#[test]
fn an_effort_argument_lists_the_candidates_and_marks_the_current_level() {
    let state = effort_view("/effort ", &["off", "low", "high"], Some("high"));
    let lines = overlay_lines(&state, 80, 8);
    // The name column is padded to the widest label, so compare trimmed text.
    assert_eq!(lines[0].to_string().trim_end(), "› off");
    // Only the level the session runs now carries the marker, in the same
    // words the effort picker uses (spec 60.20.1 §3.5).
    assert!(lines[1].to_string().trim_end().ends_with("low"));
    assert!(!lines[1].to_string().contains("[current]"));
    assert!(lines[2].to_string().contains("high"));
    assert!(lines[2].to_string().contains("[current]"));
    assert!(!lines[0].to_string().contains("[current]"));
}

#[test]
fn an_effort_stage_without_candidates_never_opens() {
    // Nothing fetched yet, a failed catalogue, and an empty `supported` list
    // all land here: no rows, so no overlay and no notice.
    let mut pending = view("/effort ");
    assert!(pending.completion.effort.is_none());
    assert!(!is_open(&pending, AREA));
    pending.completion.effort = Some(crate::state::EffortCandidates::default());
    assert!(!is_open(&pending, AREA));
}

#[test]
fn an_effort_prefix_filters_and_an_exact_level_closes_the_overlay() {
    let levels = ["off", "low", "medium", "high"];
    assert!(is_open(&effort_view("/effort ", &levels, None), AREA));
    assert!(is_open(&effort_view("/effort l", &levels, None), AREA));
    assert!(!is_open(&effort_view("/effort low", &levels, None), AREA));
    assert!(!is_open(&effort_view("/effort zzz", &levels, None), AREA));
    // Casing is case-insensitive and accepts the canonical spelling.
    assert_eq!(
        items(&effort_view("/effort H", &levels, None)).len(),
        1,
        "only `high` matches the uppercase prefix"
    );
}

#[test]
fn accepting_an_effort_level_writes_it_and_a_space() {
    let state = effort_view("/effort h", &["off", "high"], None);
    let mut editor = crate::input::Editor::default();
    editor.set_text("/effort h".to_string());
    assert_eq!(accept(&state, &mut editor).as_deref(), Some("high"));
    assert_eq!(editor.text(), "/effort high ");
}

#[test]
fn effort_suppression_is_the_exact_argument_token() {
    let mut state = effort_view("/effort l", &["low", "high"], None);
    dismiss(&mut state);
    assert_eq!(state.completion.suppressed.as_deref(), Some("l"));
    assert!(!is_open(&state, AREA));
    state.draft = "/effort lo".to_string();
    state.draft_cursor = 10;
    assert!(is_open(&state, AREA));
}

#[test]
fn the_row_constants_agree_on_width() {
    assert_eq!(FOCUS_PREFIX.width(), FOCUS_PREFIX_WIDTH);
    assert_eq!(UNFOCUSED_PREFIX.width(), FOCUS_PREFIX_WIDTH);
    assert_eq!(GAP.width(), GAP_WIDTH);
}

#[test]
fn the_token_ends_at_the_first_separator() {
    assert_eq!(token("/re"), "/re");
    assert_eq!(token("/help arg"), "/help");
    assert_eq!(token("/help\targ"), "/help");
    assert_eq!(token_end("/help arg"), 5);
}

#[test]
fn the_cursor_converts_from_characters_to_bytes_and_clamps() {
    assert_eq!(byte_cursor("/réx", 2), 2);
    assert_eq!(byte_cursor("/réx", 3), 4);
    assert_eq!(byte_cursor("/réx", 99), 5);
}

#[test]
fn a_bare_slash_is_open_and_a_complete_name_is_not() {
    assert!(is_open(&view("/"), AREA));
    assert!(!is_open(&view("/help"), AREA));
    assert!(is_open(&view("/hel"), AREA));
}

#[test]
fn suppression_matches_the_current_token_only() {
    let mut state = view("/re");
    state.completion.suppressed = Some("/re".to_string());
    assert!(!is_open(&state, AREA));
    state.draft = "/res".to_string();
    state.draft_cursor = 4;
    assert!(is_open(&state, AREA));
}

#[test]
fn an_overlay_copy_mode_or_replay_hides_the_completion() {
    let mut state = view("/");
    assert!(state.show_help());
    assert!(!is_open(&state, AREA));
    state.panel.close();
    state.copy.mode = crate::copy::CopyMode::Keyboard;
    assert!(!is_open(&state, AREA));
    state.copy.mode = crate::copy::CopyMode::Off;
    state.picker.open = true;
    assert!(!is_open(&state, AREA));
    state.picker.open = false;
    state.replay_active = true;
    assert!(!is_open(&state, AREA));
}

#[test]
fn a_too_small_area_is_closed() {
    let area = ratatui::layout::Rect {
        x: 0,
        y: 0,
        width: 30,
        height: 5,
    };
    assert!(!is_open(&view("/"), area));
    assert_eq!(overlay_rect(&view("/"), area), None);
}

#[test]
fn narrow_rows_truncate_the_name_and_drop_the_count() {
    let state = view("/");
    let wide = overlay_lines(&state, 10, 8);
    assert!(wide[0].to_string().starts_with("› /help"));
    // The count is a `selected/total` suffix, so a row ending in `/` followed
    // only by digits would carry it; at this width every row must be free of
    // one, whatever the current table length happens to be.
    assert!(!wide.iter().any(|row| {
        let text = row.to_string();
        text.rsplit('/')
            .next()
            .is_some_and(|tail| !tail.is_empty() && tail.chars().all(|c| c.is_ascii_digit()))
    }));
    let narrow = overlay_lines(&state, 6, 8);
    assert!(narrow.iter().all(|row| row.width() <= 6));
    assert!(narrow[0].to_string().contains('…'));
}

#[test]
fn zero_and_one_column_overlays_do_not_panic() {
    let state = view("/");
    assert!(overlay_lines(&state, 0, 8).is_empty());
    let rows = overlay_lines(&state, 1, 8);
    assert!(rows.iter().all(|row| row.width() <= 1));
}

#[test]
fn the_anchor_falls_back_to_the_editor() {
    let plan = crate::layout::LayoutPlan {
        top_bar: ratatui::layout::Rect {
            x: 0,
            y: 0,
            width: 80,
            height: 1,
        },
        transcript: ratatui::layout::Rect {
            x: 0,
            y: 1,
            width: 80,
            height: 6,
        },
        activity_strip: None,
        composer_status: None,
        editor: ratatui::layout::Rect {
            x: 0,
            y: 7,
            width: 80,
            height: 3,
        },
        status: ratatui::layout::Rect {
            x: 0,
            y: 10,
            width: 80,
            height: 1,
        },
        hints: None,
        too_small: false,
    };
    assert_eq!(composer_anchor(&plan), 7);
    assert_eq!(available_rows(&plan, 7), 6);
}

#[test]
fn a_copy_argument_lists_its_choices_without_a_slash() {
    let lines = overlay_lines(&view("/copy "), 40, 8);
    assert_eq!(lines[0].to_string(), "› message");
    assert_eq!(lines[1].to_string().trim_end(), "  code");
    assert_eq!(items(&view("/copy zzz")).len(), 0);
}

#[test]
fn a_help_argument_lists_command_names() {
    let lines = overlay_lines(&view("/help st"), 40, 8);
    assert_eq!(lines[0].to_string(), "› status");
    assert!(!lines.iter().any(|line| line.to_string().contains('/')));
    assert_eq!(items(&view("/help cl")).len(), 0);
}

#[test]
fn an_attach_argument_lists_walked_files() {
    let found = items(&view("/attach Car"));
    let labels: Vec<String> = found.iter().map(OverlayItem::label).collect();
    assert!(
        labels.iter().any(|label| label == "Cargo.toml"),
        "{labels:?}"
    );
    assert!(labels.iter().all(|label| !label.starts_with('/')));
}

#[test]
fn an_absolute_attach_path_has_no_candidate() {
    assert!(items(&view("/attach /Users/x")).is_empty());
    assert!(items(&view("/attach ~/x")).is_empty());
}

#[test]
fn an_argument_overlay_opens_and_closes_on_exact_matches() {
    assert!(is_open(&view("/copy "), AREA));
    assert!(is_open(&view("/copy m"), AREA));
    assert!(!is_open(&view("/copy message"), AREA));
    assert!(!is_open(&view("/copy zzz"), AREA));
    assert!(is_open(&view("/help st"), AREA));
    assert!(!is_open(&view("/attach /Users/x"), AREA));
}

#[test]
fn argument_suppression_is_the_exact_first_argument_token() {
    let mut state = view("/copy m");
    dismiss(&mut state);
    assert_eq!(state.completion.suppressed.as_deref(), Some("m"));
    assert!(!is_open(&state, AREA));
    state.draft = "/copy me".to_string();
    state.draft_cursor = 8;
    assert!(is_open(&state, AREA));
}

#[test]
fn accepting_a_static_choice_writes_it_and_a_space() {
    let state = view("/copy m");
    let mut editor = crate::input::Editor::default();
    editor.set_text("/copy m".to_string());
    assert_eq!(accept(&state, &mut editor).as_deref(), Some("message"));
    assert_eq!(editor.text(), "/copy message ");
}

#[test]
fn accepting_an_attach_path_writes_it_and_closes_for_the_next_argument() {
    let state = view("/attach Carg");
    let mut editor = crate::input::Editor::default();
    editor.set_text("/attach Carg".to_string());
    let key = accept(&state, &mut editor).expect("a file");
    let text = editor.text().to_string();
    assert!(text.starts_with("/attach Cargo."), "{text}");
    assert!(text.ends_with(' '), "{text}");
    assert_eq!(key, text["/attach ".len()..text.len() - 1]);

    let mut state = state;
    state.draft = text;
    state.draft_cursor = state.draft.chars().count();
    assert!(
        !is_open(&state, AREA),
        "the second path is typed, not completed"
    );
}
