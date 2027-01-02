use super::*;

fn input<'a>(
    app_key: &'a str,
    attention_score: i32,
    first_seen: i64,
    last_seen: i64,
) -> AppRollupInput<'a> {
    AppRollupInput {
        app_key,
        app_name: app_key,
        attention_score,
        first_seen,
        last_seen,
    }
}

#[test]
fn rollup_counts_items_review_high_max_and_seen_extremes() {
    let rollups = app_rollups([
        input("alpha", 5, 100, 300),
        input("alpha", 30, 200, 400),
        input("alpha", 80, 150, 350),
        input("beta", 10, 500, 600),
    ]);
    assert_eq!(rollups.len(), 2);
    let alpha = &rollups[0];
    assert_eq!(alpha.app_key, "alpha");
    assert_eq!(alpha.items, 3);
    assert_eq!(alpha.review_count, 1);
    assert_eq!(alpha.high_count, 1);
    assert_eq!(alpha.attention_count(), 2);
    assert_eq!(alpha.max_score, 80);
    assert_eq!(alpha.highest_band(), ScoreBand::HighAttention);
    assert_eq!(alpha.newest_first_seen, 200);
    assert_eq!(alpha.last_seen, 400);
    assert_eq!(alpha.review_text(), "2 to review");
    assert_eq!(rollups[1].items, 1);
    assert_eq!(rollups[1].attention_count(), 0);
    assert_eq!(rollups[1].review_text(), "0 to review");
}

#[test]
fn exactly_seven_days_old_is_still_new() {
    let first_seen = 1_700_000_000;
    let exactly_seven_days = first_seen + NEW_ITEM_SECONDS;
    assert!(is_new_within_days(first_seen, exactly_seven_days));
    assert!(!is_new_within_days(first_seen, exactly_seven_days + 1));
    assert!(
        is_new_within_days(first_seen, first_seen - 60),
        "clock skew must not hide a row whose first-seen timestamp is slightly in the future"
    );
}

#[test]
fn rollup_handles_one_thousand_rows_deterministically() {
    let inputs = (0_usize..1000)
        .map(|index| {
            let app = if index.is_multiple_of(2) {
                "even"
            } else {
                "odd"
            };
            AppRollupInput {
                app_key: app,
                app_name: app,
                attention_score: if index.is_multiple_of(10) {
                    70
                } else if index.is_multiple_of(3) {
                    30
                } else {
                    1
                },
                first_seen: index as i64,
                last_seen: index as i64 + 10,
            }
        })
        .collect::<Vec<_>>();
    let first = app_rollups(inputs.iter().copied());
    let second = app_rollups(inputs.iter().copied());
    assert_eq!(first, second);
    assert_eq!(first.len(), 2);
    assert_eq!(first[0].items + first[1].items, 1000);
    assert_eq!(first[0].newest_first_seen, 998);
    assert_eq!(first[1].newest_first_seen, 999);
}
