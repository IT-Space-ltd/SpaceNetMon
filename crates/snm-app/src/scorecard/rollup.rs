use super::score::{ScoreBand, band};
use std::collections::HashMap;

pub const NEWEST_SORT_LABEL: &str = "Newest";
pub const NEW_THIS_WEEK_FILTER_LABEL: &str = "New this week";
pub const NEW_TAG_LABEL: &str = "New";
pub const TO_REVIEW_LABEL: &str = "to review";
pub const ROLLUP_HELP_TITLE: &str = "Application roll-up";
pub const ROLLUP_HELP_TEXT: &str = "Applications view keeps one row per application. It shows the highest band, a count such as '2 to review' for Review plus High-attention destinations, and a New tag when any destination first appeared within the last 7 days. Newest sorts by first-seen time with deterministic ties; New this week keeps rows inside the same window. Roll-up display never changes scoring or decisions.";

pub const NEW_ITEM_DAYS: i64 = 7;
pub const NEW_ITEM_SECONDS: i64 = NEW_ITEM_DAYS * 24 * 60 * 60;

pub const APP_SUMMARY_LABEL_KEY: &str = "scorecard.rollup.summary.label";
pub const APP_SUMMARY_VALUE_KEY: &str = "scorecard.rollup.summary.value";

/// Returns the English text for a stable application roll-up string key.
/// Hungarian or another translation can later replace the lookup body without
/// changing the roll-up model, tests, or detail-row plumbing.
pub fn scorecard_rollup_text(key: &str) -> Option<&'static str> {
    match key {
        APP_SUMMARY_LABEL_KEY => Some("Application summary"),
        APP_SUMMARY_VALUE_KEY => {
            Some("Highest band: {band} — {review} to review — {new} new this week")
        }
        _ => None,
    }
}

#[derive(Clone, Copy, Debug)]
pub struct AppRollupInput<'a> {
    pub app_key: &'a str,
    pub app_name: &'a str,
    pub attention_score: i32,
    pub first_seen: i64,
    pub last_seen: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppRollup {
    pub app_key: String,
    pub app_name: String,
    pub items: usize,
    pub review_count: usize,
    pub high_count: usize,
    pub max_score: i32,
    pub newest_first_seen: i64,
    pub last_seen: i64,
}

impl AppRollup {
    pub fn attention_count(&self) -> usize {
        self.review_count.saturating_add(self.high_count)
    }

    pub fn highest_band(&self) -> ScoreBand {
        band(self.max_score)
    }

    pub fn is_new(&self, now_unix: i64) -> bool {
        is_new_within_days(self.newest_first_seen, now_unix)
    }

    pub fn review_text(&self) -> String {
        format!("{} {}", self.attention_count(), TO_REVIEW_LABEL)
    }
}

pub fn is_new_within_days(first_seen_unix: i64, now_unix: i64) -> bool {
    now_unix.saturating_sub(first_seen_unix) <= NEW_ITEM_SECONDS
}

pub fn app_rollups<'a>(inputs: impl IntoIterator<Item = AppRollupInput<'a>>) -> Vec<AppRollup> {
    let mut positions = HashMap::<String, usize>::new();
    let mut rollups = Vec::<AppRollup>::new();
    for input in inputs {
        let index = if let Some(index) = positions.get(input.app_key).copied() {
            index
        } else {
            positions.insert(input.app_key.to_string(), rollups.len());
            rollups.push(AppRollup {
                app_key: input.app_key.to_string(),
                app_name: input.app_name.to_string(),
                items: 0,
                review_count: 0,
                high_count: 0,
                max_score: i32::MIN,
                newest_first_seen: i64::MIN,
                last_seen: i64::MIN,
            });
            rollups.len() - 1
        };
        let rollup = &mut rollups[index];
        rollup.items = rollup.items.saturating_add(1);
        match band(input.attention_score) {
            ScoreBand::Review => rollup.review_count = rollup.review_count.saturating_add(1),
            ScoreBand::HighAttention => rollup.high_count = rollup.high_count.saturating_add(1),
            ScoreBand::Low => {}
        }
        rollup.max_score = rollup.max_score.max(input.attention_score);
        rollup.newest_first_seen = rollup.newest_first_seen.max(input.first_seen);
        rollup.last_seen = rollup.last_seen.max(input.last_seen);
    }
    rollups
}

#[cfg(test)]
#[path = "../../../../tests/unit/snm-app/scorecard/rollup.rs"]
mod tests;
