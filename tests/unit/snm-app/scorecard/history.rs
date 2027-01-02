use super::*;
use crate::scorecard::{ClearLearnedMode, clear_learned, reset_suggestions, set_learning_enabled};

const TS: i64 = 1_767_000_000;

fn count(db: &Db) -> i64 {
    db.with_connection(|conn| {
        conn.query_row("SELECT COUNT(*) FROM scorecard_history", [], |row| {
            row.get(0)
        })
        .unwrap()
    })
}

fn write_row(db: &Db, item_key: &str, day: i64, score: i32, band: ScoreBand) {
    db.with_connection(|conn| {
            conn.execute(
                "INSERT OR REPLACE INTO scorecard_history (item_key,day,score,band) VALUES (?1,?2,?3,?4)",
                params![item_key, day, score, band_storage(band)],
            )
            .unwrap();
        });
}

#[test]
fn writer_records_at_most_once_per_item_per_day() {
    let db = Db::open_in_memory().unwrap();
    set_learning_enabled(&db, true);
    let mut writer = ScorecardHistoryWriter::default();
    assert_eq!(
        writer
            .write_run(&db, TS, [("app|host", 20, ScoreBand::Low)])
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        writer
            .write_run(&db, TS + 60, [("app|host", 70, ScoreBand::HighAttention)])
            .unwrap()
            .len(),
        0
    );
    let stored: i64 = db.with_connection(|conn| {
        conn.query_row("SELECT score FROM scorecard_history", [], |row| row.get(0))
            .unwrap()
    });
    assert_eq!(stored, 20);
    assert_eq!(
        writer
            .write_run(
                &db,
                TS + 86_400,
                [("app|host", 70, ScoreBand::HighAttention)],
            )
            .unwrap()
            .len(),
        1
    );
    assert_eq!(count(&db), 2);
}

#[test]
fn learning_off_writes_no_history() {
    let db = Db::open_in_memory().unwrap();
    set_learning_enabled(&db, false);
    let mut writer = ScorecardHistoryWriter::default();
    assert_eq!(
        writer
            .write_run(&db, TS, [("app|host", 20, ScoreBand::Low)])
            .unwrap()
            .len(),
        0
    );
    assert_eq!(count(&db), 0);
}

#[test]
fn maintain_prunes_only_days_beyond_thirty_day_edge() {
    let db = Db::open_in_memory().unwrap();
    set_learning_enabled(&db, true);
    let today = unix_day(TS);
    write_row(&db, "app|old", today - 30, 10, ScoreBand::Low);
    write_row(&db, "app|edge", today - 29, 20, ScoreBand::Low);
    write_row(&db, "app|today", today, 30, ScoreBand::Review);
    crate::scorecard::maintain(&db, TS);
    let days = load_history(&db, "app|old").unwrap();
    assert!(days.is_empty());
    assert_eq!(load_history(&db, "app|edge").unwrap().len(), 1);
    assert_eq!(load_history(&db, "app|today").unwrap().len(), 1);
}

#[test]
fn clear_learned_and_reset_suggestions_empty_history() {
    let db = Db::open_in_memory().unwrap();
    write_row(&db, "app|host", unix_day(TS), 20, ScoreBand::Low);
    clear_learned(&db, ClearLearnedMode::IncludeFeedback);
    assert_eq!(count(&db), 0);

    write_row(&db, "app|host", unix_day(TS), 20, ScoreBand::Low);
    reset_suggestions(&db);
    assert_eq!(count(&db), 0);
}

#[test]
fn load_history_returns_latest_thirty_points_ascending() {
    let db = Db::open_in_memory().unwrap();
    for offset in 0..35 {
        write_row(
            &db,
            "app|host",
            offset,
            offset as i32,
            if offset >= 25 {
                ScoreBand::Review
            } else {
                ScoreBand::Low
            },
        );
    }
    let points = load_history(&db, "app|host").unwrap();
    assert_eq!(points.len(), 30);
    assert_eq!(points.first().unwrap().day, 5);
    assert_eq!(points.last().unwrap().day, 34);
    assert!(points.windows(2).all(|pair| pair[0].day < pair[1].day));
}

#[test]
fn load_histories_batches_chunked_keys_with_single_item_semantics() {
    let db = Db::open_in_memory().unwrap();
    for offset in 0..35 {
        write_row(&db, "app|many", offset, offset as i32, ScoreBand::Low);
    }
    db.with_connection(|conn| {
        conn.execute(
            "INSERT INTO scorecard_history (item_key,day,score,band) VALUES ('app|many',35,50,99)",
            [],
        )
        .unwrap();
    });
    let mut keys = Vec::new();
    for index in 0..205 {
        let key = format!("app|chunk{index}");
        write_row(&db, &key, 1, 10, ScoreBand::Low);
        write_row(&db, &key, 2, 20, ScoreBand::Review);
        keys.push(key);
    }
    keys.push("app|many".to_string());
    keys.push("app|many".to_string());
    keys.push(String::new());

    let batch = load_histories(&db, keys.iter().map(String::as_str)).unwrap();
    assert_eq!(batch.len(), 206);
    let many = batch.get("app|many").unwrap();
    let single = load_history(&db, "app|many").unwrap();
    assert_eq!(many.as_slice(), single.as_slice());
    assert_eq!(many.len(), 29);
    assert_eq!(many.first().unwrap().day, 6);
    assert_eq!(many.last().unwrap().day, 34);
    for index in 0..205 {
        let key = format!("app|chunk{index}");
        let points = batch.get(&key).unwrap();
        assert_eq!(points.len(), 2);
        assert_eq!(points[0].day, 1);
        assert_eq!(points[1].day, 2);
    }
}

#[test]
fn trend_summary_band_since_handles_rising_falling_and_flat_series() {
    fn point(day: i64, score: i32, band: ScoreBand) -> ScoreHistoryPoint {
        ScoreHistoryPoint { day, score, band }
    }
    let rising = [
        point(1, 10, ScoreBand::Low),
        point(2, 30, ScoreBand::Review),
        point(3, 70, ScoreBand::HighAttention),
        point(4, 80, ScoreBand::HighAttention),
    ];
    let summary = trend_summary(&rising).unwrap();
    assert_eq!(summary.first, 10);
    assert_eq!(summary.last, 80);
    assert_eq!(summary.band_since_day, 3);

    let falling = [
        point(1, 80, ScoreBand::HighAttention),
        point(2, 30, ScoreBand::Review),
        point(3, 10, ScoreBand::Low),
    ];
    assert_eq!(trend_summary(&falling).unwrap().band_since_day, 3);

    let flat = [
        point(1, 30, ScoreBand::Review),
        point(2, 35, ScoreBand::Review),
        point(3, 40, ScoreBand::Review),
    ];
    assert_eq!(trend_summary(&flat).unwrap().band_since_day, 1);
}

#[test]
fn writer_clear_allows_same_day_rewrite_after_an_explicit_reset() {
    let db = Db::open_in_memory().unwrap();
    set_learning_enabled(&db, true);
    let mut writer = ScorecardHistoryWriter::default();
    assert_eq!(
        writer
            .write_run(&db, TS, [("app|host", 20, ScoreBand::Low)])
            .unwrap()
            .len(),
        1
    );
    writer.clear();
    assert_eq!(
        writer
            .write_run(&db, TS + 60, [("app|host", 70, ScoreBand::HighAttention)])
            .unwrap()
            .len(),
        1
    );
    assert_eq!(count(&db), 1);
}

#[test]
fn upsert_history_point_replaces_same_day_and_bounds_the_series() {
    let mut points = Vec::new();
    for day in 0..35 {
        upsert_history_point(
            &mut points,
            ScoreHistoryPoint {
                day,
                score: day as i32,
                band: ScoreBand::Low,
            },
        );
    }
    assert_eq!(points.len(), SCORECARD_HISTORY_DAYS as usize);
    assert_eq!(points.first().expect("bounded first point").day, 5);
    upsert_history_point(
        &mut points,
        ScoreHistoryPoint {
            day: 20,
            score: 99,
            band: ScoreBand::HighAttention,
        },
    );
    let replaced = points
        .iter()
        .find(|point| point.day == 20)
        .expect("same-day point exists");
    assert_eq!(replaced.score, 99);
    assert_eq!(replaced.band, ScoreBand::HighAttention);
    assert_eq!(points.len(), SCORECARD_HISTORY_DAYS as usize);
}

#[test]
fn unrepresentable_history_days_fall_back_to_a_stable_label() {
    assert_eq!(history_day_label(i64::MAX), format!("day {}", i64::MAX));
}
