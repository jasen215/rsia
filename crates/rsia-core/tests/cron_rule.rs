#![allow(dead_code, unused_imports)]
//! The cron rule engine and entry sugar (p130 §3.1, §4.5).
//!
//! Every expectation is a UTC millisecond value: `at` builds the instant from
//! a UTC civil datetime, so a zone-shifted wall clock has to be written in
//! UTC here (09:00 Asia/Shanghai is 01:00Z).

use jiff::civil;
use jiff::tz::TimeZone;
use rsia_core::cron::{
    CRON_ISOLATED_EXCLUDED_IDS, CRON_ISOLATED_EXCLUDED_PREFIXES, CRON_TOOL_IDS, CRON_TOOL_NAMES,
    CompiledRule, MAX_CATCH_UP_SCAN, MAX_MISFIRE_GRACE_MS, MIN_FIRE_GAP_MS, compile_rule,
    daily_expression, sugar_after, validate_rule, weekly_expression,
};
use rsia_protocol::{CronRule, Timestamp};

/// A UTC millisecond instant.
fn at(year: i32, month: u32, day: u32, hour: u32, minute: u32) -> i64 {
    civil::date(year as i16, month as i8, day as i8)
        .at(hour as i8, minute as i8, 0, 0)
        .to_zoned(TimeZone::UTC)
        .expect("the test civil datetime is valid in UTC")
        .timestamp()
        .as_millisecond()
}

fn cron(expression: &str, time_zone: &str) -> CronRule {
    CronRule::Cron {
        expression: expression.into(),
        time_zone: time_zone.into(),
    }
}

#[test]
fn five_fields_parse_and_six_fields_are_rejected() {
    let now = Timestamp::from_millis(at(2026, 11, 20, 0, 0));
    let ok = validate_rule(&cron("*/15 9-17 * * 1-5", "Asia/Shanghai"), now).unwrap();
    // 09:00 Asia/Shanghai is 01:00 UTC; `at` builds UTC milliseconds.
    assert_eq!(
        ok.next_after(now.as_millis()).unwrap(),
        at(2026, 11, 20, 1, 0)
    );
    let bad = validate_rule(&cron("0 9 * * * *", "UTC"), now).unwrap_err();
    assert_eq!(bad.field, "expression");
    assert_eq!(bad.code(), "cron_invalid_rule");
}

#[test]
fn every_requires_sixty_seconds() {
    let now = Timestamp::from_millis(0);
    assert_eq!(
        validate_rule(&CronRule::Every { every_seconds: 59 }, now)
            .unwrap_err()
            .field,
        "every_seconds"
    );
    assert!(validate_rule(&CronRule::Every { every_seconds: 60 }, now).is_ok());
    // u64 seconds beyond i64 milliseconds are rejected, not wrapped.
    let huge = i64::MAX as u64 / 1000 + 1;
    assert_eq!(
        validate_rule(
            &CronRule::Every {
                every_seconds: huge
            },
            now
        )
        .unwrap_err()
        .field,
        "every_seconds"
    );
}

#[test]
fn at_must_be_future_and_carry_an_offset() {
    let now = Timestamp::from_millis(1_793_232_000_000); // 2026-10-29T00:00:00Z
    assert!(
        validate_rule(
            &CronRule::At {
                at: "2026-10-29T00:00:00Z".into()
            },
            now
        )
        .is_err()
    );
    assert!(
        validate_rule(
            &CronRule::At {
                at: "2026-10-29T01:00:00+08:00".into()
            },
            now
        )
        .is_err()
    );
    assert!(
        validate_rule(
            &CronRule::At {
                at: "2026-10-29T00:01:00Z".into()
            },
            now
        )
        .is_ok()
    );
    // No offset and no `Z` is not an RFC 3339 instant.
    assert_eq!(
        validate_rule(
            &CronRule::At {
                at: "2026-10-29T00:01:00".into()
            },
            now
        )
        .unwrap_err()
        .field,
        "at"
    );
}

#[test]
fn dom_and_dow_use_the_vixie_or_rule() {
    let now = Timestamp::from_millis(at(2026, 11, 20, 0, 0));
    // 2026-11-20 is a Friday; 2026-12-01 is a Tuesday.
    let both = validate_rule(&cron("0 9 1 * 1", "UTC"), now).unwrap();
    assert_eq!(
        both.next_after(now.as_millis()),
        Some(at(2026, 11, 23, 9, 0))
    ); // Monday
    let dow = validate_rule(&cron("0 9 * * 1", "UTC"), now).unwrap();
    assert_eq!(
        dow.next_after(now.as_millis()),
        Some(at(2026, 11, 23, 9, 0))
    );
    let dom = validate_rule(&cron("0 9 1 * *", "UTC"), now).unwrap();
    assert_eq!(dom.next_after(now.as_millis()), Some(at(2026, 12, 1, 9, 0)));
}

#[test]
fn a_dst_gap_is_skipped_and_a_fold_fires_once_at_the_earlier_instant() {
    let rule = cron("30 2 * * *", "America/New_York");
    // 2026-03-08 02:30 does not exist; the next fire is 2026-03-09 02:30 EDT.
    let before_gap = Timestamp::from_millis(at(2026, 3, 7, 12, 0));
    let gap = validate_rule(&rule, before_gap).unwrap();
    assert_eq!(
        gap.next_after(before_gap.as_millis()),
        Some(at(2026, 3, 9, 6, 30))
    );
    // 2026-11-01 01:30 occurs twice (EDT then EST); only the earlier
    // 05:30Z instant is a fire. 02:30 itself is unambiguous at 07:30Z.
    let fold_rule = cron("30 1 * * *", "America/New_York");
    let before_fold = Timestamp::from_millis(at(2026, 10, 31, 12, 0));
    let fold = validate_rule(&fold_rule, before_fold).unwrap();
    assert_eq!(
        fold.next_after(before_fold.as_millis()),
        Some(at(2026, 11, 1, 5, 30))
    );
    // The later instant alone is not a second fire.
    assert_eq!(
        fold.next_after(at(2026, 11, 1, 5, 30)),
        Some(at(2026, 11, 2, 6, 30))
    );
    // Between the two instants (05:30Z < 06:00Z < 06:30Z) the later fold
    // instant is still not used; the next fire is the following day.
    assert_eq!(
        fold.next_after(at(2026, 11, 1, 6, 0)),
        Some(at(2026, 11, 2, 6, 30))
    );
    // The 02:30 rule crosses the fold without duplicating: 07:30Z is the
    // single 02:30 EST fire.
    assert_eq!(
        gap.next_after(at(2026, 10, 31, 12, 0)),
        Some(at(2026, 11, 1, 7, 30))
    );
}

#[test]
fn entry_sugar_degrades_to_the_kernel_forms() {
    let now = Timestamp::from_millis(1_793_232_000_000);
    assert_eq!(
        sugar_after(now, 3600).unwrap(),
        CronRule::At {
            at: "2026-10-29T01:00:00Z".into()
        }
    );
    assert_eq!(daily_expression("09:00:00").unwrap(), "0 9 * * *");
    assert_eq!(
        weekly_expression("mon,wed", "09:00:00").unwrap(),
        "0 9 * * 1,3"
    );
}

#[test]
fn unsupported_tokens_name_the_field_that_carries_them() {
    let now = Timestamp::from_millis(at(2026, 11, 20, 0, 0));
    let cases = [
        ("L 9 * * *", "minute"),         // `L` is not a minute token
        ("0 9 * * MON", "day_of_week"),  // English weekday names are rejected
        ("0 9 1W * *", "day_of_month"),  // `W` is not supported
        ("0 9 * * 1#2", "day_of_week"),  // `#` is not supported
        ("0 9 ? * *", "day_of_month"),   // `?` is not supported
        ("0 9 1-0 * *", "day_of_month"), // reversed range
        ("0 9 * 13 *", "month"),         // month out of range
        ("0 9 * * 8", "day_of_week"),    // day-of-week out of range
        ("0 60 * * *", "hour"),          // hour out of range
        ("*/0 9 * * *", "minute"),       // zero step
        ("0 9 * * 1,", "day_of_week"),   // empty list item
        ("0 9 * *", "expression"),       // four fields
        ("0 9 * * * *", "expression"),   // six fields
        ("", "expression"),              // empty expression
    ];
    for (expression, field) in cases {
        let error = validate_rule(&cron(expression, "UTC"), now).unwrap_err();
        assert_eq!(error.field, field, "{expression:?}");
        assert_eq!(error.code(), "cron_invalid_rule");
    }
}

#[test]
fn day_of_week_seven_folds_to_sunday() {
    let now = Timestamp::from_millis(at(2026, 11, 20, 0, 0));
    // 2026-11-22 is a Sunday.
    let seven = validate_rule(&cron("0 9 * * 7", "UTC"), now).unwrap();
    assert_eq!(
        seven.next_after(now.as_millis()),
        Some(at(2026, 11, 22, 9, 0))
    );
    let zero = validate_rule(&cron("0 9 * * 0", "UTC"), now).unwrap();
    assert_eq!(
        zero.next_after(now.as_millis()),
        Some(at(2026, 11, 22, 9, 0))
    );
}

#[test]
fn only_a_whole_star_or_step_star_counts_as_a_star() {
    let now = Timestamp::from_millis(at(2026, 11, 20, 0, 0));
    // dow is `*/2` (a star step), so the DOM restriction alone applies:
    // 2026-12-15 is the next 15th.
    let dom_only = validate_rule(&cron("0 9 15 * */2", "UTC"), now).unwrap();
    assert_eq!(
        dom_only.next_after(now.as_millis()),
        Some(at(2026, 12, 15, 9, 0))
    );
    // dom is `*/2` (a star step), so only Monday (dow=1) applies.
    let dow_only = validate_rule(&cron("0 9 */2 * 1", "UTC"), now).unwrap();
    assert_eq!(
        dow_only.next_after(now.as_millis()),
        Some(at(2026, 11, 23, 9, 0))
    );
    // `1-31` is a range, not a star, so DOM and DOW OR together; the DOM
    // branch alone matches every day, so the next fire is today.
    let range = validate_rule(&cron("0 9 1-31 * 1", "UTC"), now).unwrap();
    assert_eq!(
        range.next_after(now.as_millis()),
        Some(at(2026, 11, 20, 9, 0))
    );
}

#[test]
fn compile_rule_accepts_stored_rows_but_validate_rule_rejects_no_future_occurrence() {
    let now = Timestamp::from_millis(at(2026, 11, 20, 0, 0));
    let past = CronRule::At {
        at: "2020-01-01T00:00:00Z".into(),
    };
    assert!(compile_rule(&past).is_ok());
    assert_eq!(validate_rule(&past, now).unwrap_err().field, "at");

    let impossible = cron("0 0 31 2 *", "UTC");
    let compiled = compile_rule(&impossible).unwrap();
    assert!(matches!(compiled, CompiledRule::Cron { .. }));
    let error = validate_rule(&impossible, now).unwrap_err();
    assert_eq!(error.field, "day_of_month");
    assert_eq!(error.message, "the expression never matches");
}

#[test]
fn advance_after_fire_keeps_a_two_second_gap_and_never_repeats() {
    let scheduled = at(2026, 11, 20, 0, 0);
    let every = CompiledRule::Every { every_ms: 60_000 };
    // A normal fire advances one period.
    assert_eq!(
        every.advance_after_fire(scheduled, scheduled),
        Some(scheduled + 60_000)
    );

    // Ten minutes late: the next fire must be at least now + 2s, so the
    // anchor lands on scheduled + 11 minutes, not on the first stale step.
    let now = scheduled + 10 * 60_000;
    let next = every.advance_after_fire(scheduled, now).unwrap();
    assert_eq!(next, scheduled + 11 * 60_000);
    assert!(next >= now + MIN_FIRE_GAP_MS);
    assert!(next > scheduled);

    // `at` never advances after it fires once.
    let once = CompiledRule::At { at_ms: scheduled };
    assert_eq!(once.advance_after_fire(scheduled, now), None);

    // A cron occurrence that equals `now` is still selected, because the
    // search starts one second before now.
    let cron = validate_rule(&cron("0 9 * * *", "UTC"), Timestamp::from_millis(scheduled)).unwrap();
    let nine = at(2026, 11, 20, 9, 0);
    assert_eq!(cron.advance_after_fire(scheduled, nine), Some(nine));
    // Once committed, the same occurrence is not selected again.
    assert_eq!(
        cron.advance_after_fire(nine, nine),
        Some(at(2026, 11, 21, 9, 0))
    );
}

#[test]
fn latest_at_or_before_snaps_back_to_the_most_recent_occurrence() {
    let scheduled = at(2026, 11, 20, 0, 0);
    let every = CompiledRule::Every { every_ms: 60_000 };
    assert_eq!(
        every.latest_at_or_before(scheduled, scheduled + 10 * 60_000 + 30_000),
        scheduled + 10 * 60_000
    );
    let once = CompiledRule::At { at_ms: scheduled };
    assert_eq!(
        once.latest_at_or_before(scheduled, scheduled + 1_000_000),
        scheduled
    );

    let cron = validate_rule(&cron("0 9 * * *", "UTC"), Timestamp::from_millis(scheduled)).unwrap();
    let latest = cron.latest_at_or_before(at(2026, 11, 20, 9, 0), at(2026, 11, 23, 10, 0));
    assert_eq!(latest, at(2026, 11, 23, 9, 0));
    // The scan bound is exposed so the daemon can reason about worst cases.
    assert_eq!(MAX_CATCH_UP_SCAN, 100_000);
}

#[test]
fn period_hint_reports_the_period_or_the_two_hour_fallback() {
    let scheduled = at(2026, 11, 20, 9, 0);
    assert_eq!(
        CompiledRule::Every { every_ms: 90_000 }.period_hint(scheduled),
        90_000
    );
    let daily = validate_rule(
        &cron("0 9 * * *", "UTC"),
        Timestamp::from_millis(at(2026, 11, 20, 0, 0)),
    )
    .unwrap();
    assert_eq!(daily.period_hint(scheduled), 86_400_000);
    let once = CompiledRule::At { at_ms: scheduled };
    assert_eq!(once.period_hint(scheduled), MAX_MISFIRE_GRACE_MS);
}

#[test]
fn sugar_bounds_and_normalization() {
    let now = Timestamp::from_millis(1_793_232_000_000);
    assert_eq!(sugar_after(now, 0).unwrap_err().field, "after_seconds");
    assert_eq!(
        sugar_after(now, 31_536_001).unwrap_err().field,
        "after_seconds"
    );
    assert_eq!(
        sugar_after(now, 31_536_000).unwrap(),
        CronRule::At {
            at: "2027-10-29T00:00:00Z".into()
        }
    );

    // `HH:mm` and `HH:mm:ss` both work; the output is minute resolution.
    assert_eq!(daily_expression("09:00").unwrap(), "0 9 * * *");
    assert_eq!(daily_expression("23:59:00").unwrap(), "59 23 * * *");
    assert!(daily_expression("24:00").is_err());
    assert!(daily_expression("09:60").is_err());
    assert!(daily_expression("09:00:30").is_err());

    // Days accept names or numbers, are deduplicated and sorted.
    assert_eq!(
        weekly_expression("wed,mon,wed", "09:00:00").unwrap(),
        "0 9 * * 1,3"
    );
    assert_eq!(weekly_expression("sun", "09:00").unwrap(), "0 9 * * 0");
    assert_eq!(weekly_expression("6,0", "09:00").unwrap(), "0 9 * * 0,6");
    assert!(weekly_expression("funday", "09:00").is_err());
}

#[test]
fn huge_steps_terminate_without_overflowing_the_scan() {
    let now = Timestamp::from_millis(at(2026, 11, 20, 0, 0));
    // 1-5/huge is a range, so only the 1st matches day-of-month.
    let range = validate_rule(&cron("0 0 1-5/9223372036854775807 * *", "UTC"), now).unwrap();
    assert_eq!(
        range.next_after(now.as_millis()),
        Some(at(2026, 12, 1, 0, 0))
    );
    // */huge is a star form, so day-of-month defers to day-of-week (`*`)
    // and the rule fires daily at 00:00.
    let star = validate_rule(&cron("0 0 */9223372036854775807 * *", "UTC"), now).unwrap();
    assert_eq!(
        star.next_after(now.as_millis()),
        Some(at(2026, 11, 21, 0, 0))
    );
    assert_eq!(
        star.next_after(at(2026, 12, 2, 0, 0)),
        Some(at(2026, 12, 3, 0, 0))
    );
}

#[test]
fn star_semantics_survive_a_step_beyond_u32() {
    let now = Timestamp::from_millis(at(2026, 11, 20, 0, 0));
    // 4294967296 > u32::MAX but is a valid i64 step; `*/n` stays a star, so
    // the rule fires every day rather than only on the 1st.
    let daily = validate_rule(&cron("0 0 */4294967296 * *", "UTC"), now).unwrap();
    assert_eq!(
        daily.next_after(now.as_millis()),
        Some(at(2026, 11, 21, 0, 0))
    );
    assert_eq!(
        daily.next_after(at(2026, 12, 2, 0, 0)),
        Some(at(2026, 12, 3, 0, 0))
    );
}

#[test]
fn exclusion_constants_are_pinned() {
    assert_eq!(
        CRON_TOOL_IDS,
        [
            "cron.create",
            "cron.list",
            "cron.get",
            "cron.update",
            "cron.delete",
        ]
        .as_slice()
    );
    assert_eq!(
        CRON_TOOL_NAMES,
        [
            "cron_create",
            "cron_list",
            "cron_get",
            "cron_update",
            "cron_delete",
        ]
        .as_slice()
    );
    assert_eq!(
        CRON_ISOLATED_EXCLUDED_IDS,
        [
            "cron.create",
            "cron.list",
            "cron.get",
            "cron.update",
            "cron.delete",
            "task.delegate",
            "task.complete",
            "goal.create",
            "goal.read",
            "goal.update",
        ]
        .as_slice()
    );
    assert_eq!(
        CRON_ISOLATED_EXCLUDED_PREFIXES,
        ["channel.", "approval."].as_slice()
    );
    assert_eq!(MIN_FIRE_GAP_MS, 2_000);
    assert_eq!(MAX_MISFIRE_GRACE_MS, 7_200_000);
    assert_eq!(MAX_CATCH_UP_SCAN, 100_000);
}

#[test]
fn an_unknown_time_zone_is_rejected_by_both_paths() {
    let rule = cron("0 9 * * *", "Not/AZone");
    let compiled = compile_rule(&rule).unwrap_err();
    assert_eq!(compiled.field, "time_zone");
    assert_eq!(compiled.code(), "cron_invalid_rule");
    let validated =
        validate_rule(&rule, Timestamp::from_millis(at(2026, 11, 20, 0, 0))).unwrap_err();
    assert_eq!(validated.field, "time_zone");
    assert_eq!(validated.code(), "cron_invalid_rule");
}
