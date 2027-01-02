use super::score::ScoreBand;
use super::store::learning_enabled;
use crate::db::Db;
use rusqlite::{params, params_from_iter};
use std::collections::{HashMap, HashSet};

pub const SCORECARD_HISTORY_DAYS: i64 = 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScoreHistoryPoint {
    pub day: i64,
    pub score: i32,
    pub band: ScoreBand,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrendSummary {
    pub first: i32,
    pub last: i32,
    pub band_since_day: i64,
}

#[derive(Default)]
pub struct ScorecardHistoryWriter {
    last_written_day: HashMap<String, i64>,
}

impl ScorecardHistoryWriter {
    pub fn clear(&mut self) {
        self.last_written_day.clear();
    }

    pub fn write_run<'a>(
        &mut self,
        db: &Db,
        now_unix: i64,
        rows: impl IntoIterator<Item = (&'a str, i32, ScoreBand)>,
    ) -> rusqlite::Result<Vec<String>> {
        if !learning_enabled(db) {
            return Ok(Vec::new());
        }
        let day = unix_day(now_unix);
        self.last_written_day
            .retain(|_, written_day| *written_day == day);
        let mut seen = HashSet::new();
        let mut writes = Vec::new();
        for (item_key, score, band) in rows {
            if item_key.is_empty() || !seen.insert(item_key.to_string()) {
                continue;
            }
            if self.last_written_day.get(item_key) == Some(&day) {
                continue;
            }
            writes.push((item_key.to_string(), score.clamp(0, 100), band));
        }
        if writes.is_empty() {
            return Ok(Vec::new());
        }
        let written_keys = writes
            .iter()
            .map(|(item_key, _, _)| item_key.clone())
            .collect::<Vec<_>>();
        db.with_connection(|conn| -> rusqlite::Result<()> {
            let tx = conn.transaction()?;
            for (item_key, score, band) in &writes {
                tx.execute(
                    "INSERT OR REPLACE INTO scorecard_history (item_key,day,score,band) VALUES (?1,?2,?3,?4)",
                    params![item_key, day, score, band_storage(*band)],
                )?;
            }
            tx.commit()
        })?;
        for (item_key, _, _) in writes {
            self.last_written_day.insert(item_key, day);
        }
        Ok(written_keys)
    }
}

pub fn load_history(db: &Db, item_key: &str) -> rusqlite::Result<Vec<ScoreHistoryPoint>> {
    Ok(load_histories(db, [item_key])?
        .remove(item_key)
        .unwrap_or_default())
}

/// Load 30-day histories for one bounded scoring batch without one SQLite
/// round trip per row. Keys are parameterized in small `IN` chunks; ordering
/// and the latest-thirty-days cap exactly match `load_history` for every key.
pub fn load_histories<'a>(
    db: &Db,
    item_keys: impl IntoIterator<Item = &'a str>,
) -> rusqlite::Result<HashMap<String, Vec<ScoreHistoryPoint>>> {
    let keys = item_keys
        .into_iter()
        .filter(|key| !key.is_empty())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let mut grouped = HashMap::<String, Vec<(i64, i64, i64)>>::new();
    if keys.is_empty() {
        return Ok(HashMap::new());
    }
    db.with_connection(|conn| -> rusqlite::Result<()> {
        for chunk in keys.chunks(200) {
            let placeholders = vec!["?"; chunk.len()].join(",");
            let sql = format!(
                "SELECT item_key,day,score,band FROM (
                   SELECT item_key,day,score,band,
                          ROW_NUMBER() OVER (PARTITION BY item_key ORDER BY day DESC) AS recent_rank
                   FROM scorecard_history WHERE item_key IN ({placeholders})
                 ) WHERE recent_rank <= {SCORECARD_HISTORY_DAYS}
                 ORDER BY item_key,day ASC"
            );
            let mut statement = conn.prepare(&sql)?;
            let rows = statement.query_map(params_from_iter(chunk.iter().copied()), |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            })?;
            for row in rows {
                let (item_key, day, score, band) = row?;
                grouped
                    .entry(item_key)
                    .or_default()
                    .push((day, score, band));
            }
        }
        Ok(())
    })?;
    Ok(grouped
        .into_iter()
        .map(|(item_key, mut rows)| {
            if rows.len() > SCORECARD_HISTORY_DAYS as usize {
                let excess = rows.len() - SCORECARD_HISTORY_DAYS as usize;
                rows.drain(..excess);
            }
            let points = rows
                .into_iter()
                .filter_map(|(day, score, band)| {
                    storage_band(band).map(|band| ScoreHistoryPoint {
                        day,
                        score: (score as i32).clamp(0, 100),
                        band,
                    })
                })
                .collect();
            (item_key, points)
        })
        .collect())
}

pub fn trend_summary(points: &[ScoreHistoryPoint]) -> Option<TrendSummary> {
    if points.is_empty() {
        return None;
    }
    let mut ordered = points.to_vec();
    ordered.sort_by_key(|point| point.day);
    let first = ordered.first()?.score;
    let last_point = ordered.last()?;
    let last = last_point.score;
    let current_band = last_point.band;
    let mut band_since_day = last_point.day;
    for point in ordered.iter().rev().skip(1) {
        if point.band != current_band {
            break;
        }
        band_since_day = point.day;
    }
    Some(TrendSummary {
        first,
        last,
        band_since_day,
    })
}

pub fn upsert_history_point(points: &mut Vec<ScoreHistoryPoint>, point: ScoreHistoryPoint) {
    match points.binary_search_by_key(&point.day, |existing| existing.day) {
        Ok(index) => points[index] = point,
        Err(index) => points.insert(index, point),
    }
    if points.len() > SCORECARD_HISTORY_DAYS as usize {
        let excess = points.len() - SCORECARD_HISTORY_DAYS as usize;
        points.drain(..excess);
    }
}

pub fn history_day_label(day: i64) -> String {
    const FORMAT: &[time::format_description::FormatItem<'static>] =
        time::macros::format_description!("[year]-[month]-[day]");
    day.checked_mul(86_400)
        .and_then(|ts| time::OffsetDateTime::from_unix_timestamp(ts).ok())
        .and_then(|date| date.format(FORMAT).ok())
        .unwrap_or_else(|| format!("day {day}"))
}

pub(crate) fn unix_day(ts: i64) -> i64 {
    ts.div_euclid(86_400)
}

pub(crate) fn band_storage(band: ScoreBand) -> i64 {
    match band {
        ScoreBand::Low => 0,
        ScoreBand::Review => 1,
        ScoreBand::HighAttention => 2,
    }
}

fn storage_band(value: i64) -> Option<ScoreBand> {
    match value {
        0 => Some(ScoreBand::Low),
        1 => Some(ScoreBand::Review),
        2 => Some(ScoreBand::HighAttention),
        _ => None,
    }
}

#[cfg(test)]
#[path = "../../../../tests/unit/snm-app/scorecard/history.rs"]
mod tests;
