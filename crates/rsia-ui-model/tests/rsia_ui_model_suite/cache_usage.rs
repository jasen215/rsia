use rsia_ui_model::{
    CacheCountsView, CacheUsageView, UiFacts, UiFactsPatch, UiPatch, UsageView, apply_facts,
};

fn counts(read: Option<u64>, prompt: u64) -> Option<CacheCountsView> {
    CacheCountsView::new(read, None, prompt)
}

#[test]
fn cache_percent_boundaries() {
    assert_eq!(counts(Some(0), 1000).unwrap().hit_percent(), Some(0));
    assert_eq!(counts(Some(500), 1000).unwrap().hit_percent(), Some(50));
    assert_eq!(counts(Some(1000), 1000).unwrap().hit_percent(), Some(100));
}

#[test]
fn unknown_or_empty_prompt_is_unavailable() {
    assert!(counts(None, 1000).is_none());
    assert!(counts(Some(0), 0).is_none());
}

#[test]
fn cache_percent_clamps_above_the_prompt() {
    let view = counts(Some(1_200), 1_000).unwrap();
    assert_eq!(view.hit_percent(), Some(100));
    assert_eq!(view.read_tokens, 1_200);
    assert_eq!(view.prompt_tokens, 1_000);
}

#[test]
fn setting_usage_replaces_the_whole_cache_snapshot() {
    let mut facts = UiFacts {
        usage: Some(UsageView {
            cache: Some(CacheUsageView {
                session: None,
                turn: counts(Some(900), 1_000),
            }),
            ..UsageView::default()
        }),
        ..UiFacts::default()
    };
    apply_facts(
        &mut facts,
        UiFactsPatch {
            usage: UiPatch::Set(UsageView::default()),
            ..UiFactsPatch::default()
        },
    );
    assert!(facts.usage.unwrap().cache.is_none());
}
