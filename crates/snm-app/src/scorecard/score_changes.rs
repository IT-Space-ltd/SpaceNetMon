//! Display-only "What would change this score" lines for active factors.
//!
//! Every line is generated at runtime from the scoring result itself: the
//! point value is the exact contribution the scoring engine recorded in
//! `FactorHit.points`, which the factor evaluators derive from `weight(id)`
//! (including the lawful local-baseline halving and unusualness scaling).
//! Nothing here recomputes, hard-codes, or feeds back into scoring; the lines
//! are presentation evidence only and must never become factor, preference,
//! weight, firewall, automatic-rule, or default-decision input.

use super::factors::{FactorHit, factor_title};
use super::model::UNUSUALNESS_FACTOR_ID;
use super::score::ScoreResult;

pub const SCORE_CHANGES_SECTION_TITLE_KEY: &str = "scorecard.score_changes.section.title";
pub const RAISE_TEMPLATE_KEY: &str = "scorecard.score_changes.raise";
pub const LOWER_TEMPLATE_KEY: &str = "scorecard.score_changes.lower";
pub const LOOKS_FINE_TEMPLATE_KEY: &str = "scorecard.score_changes.looks_fine";
pub const SUSPICIOUS_TEMPLATE_KEY: &str = "scorecard.score_changes.suspicious";
pub const UNUSUALNESS_TEMPLATE_KEY: &str = "scorecard.score_changes.unusualness";

pub const SCORE_CHANGES_SECTION_TITLE: &str = "What would change this score";

/// Returns the English text for a stable score-change string key. Hungarian
/// or another translation can later replace the lookup body without changing
/// the line model, tests, or detail-row plumbing.
pub fn score_change_text(key: &str) -> Option<&'static str> {
    match key {
        SCORE_CHANGES_SECTION_TITLE_KEY => Some(SCORE_CHANGES_SECTION_TITLE),
        RAISE_TEMPLATE_KEY => Some("{factor} raises the score by {points}."),
        LOWER_TEMPLATE_KEY => Some("{factor} lowers the score by {points}."),
        LOOKS_FINE_TEMPLATE_KEY => Some("Marking this looks fine lowers the score by {points}."),
        SUSPICIOUS_TEMPLATE_KEY => Some("Marking this suspicious raises the score by {points}."),
        UNUSUALNESS_TEMPLATE_KEY => Some("Unusual local behaviour raises the score by {points}."),
        _ => None,
    }
}

fn keyed_text(key: &'static str) -> &'static str {
    score_change_text(key).expect("registered SX08 score-change string key")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScoreChangeLine {
    pub factor_id: &'static str,
    /// Exact signed contribution recorded by the scoring engine for this
    /// active factor. For reducers R01-R03 and every unadjusted rule factor
    /// this equals `weight(id)`; baseline-adjusted rule factors carry their
    /// halved local contribution and U01 carries the scaled unusualness
    /// bonus, so the sum of visible lines always matches the visible score.
    pub points: i32,
    pub text: String,
}

fn line_text(hit: &FactorHit) -> String {
    let points = hit.points.unsigned_abs();
    let render = |template: &'static str| {
        template
            .replace("{factor}", factor_title(hit.id))
            .replace("{points}", &points.to_string())
    };
    match hit.id {
        "R02" => render(keyed_text(LOOKS_FINE_TEMPLATE_KEY)),
        "R03" => render(keyed_text(SUSPICIOUS_TEMPLATE_KEY)),
        UNUSUALNESS_FACTOR_ID => render(keyed_text(UNUSUALNESS_TEMPLATE_KEY)),
        _ if hit.points < 0 => render(keyed_text(LOWER_TEMPLATE_KEY)),
        _ => render(keyed_text(RAISE_TEMPLATE_KEY)),
    }
}

/// One fixed line per active factor in the deterministic score-hit order.
/// Zero-point hits cannot change the score and are omitted rather than shown
/// as empty statements.
pub fn score_change_lines(result: &ScoreResult) -> Vec<ScoreChangeLine> {
    result
        .hits
        .iter()
        .filter(|hit| hit.points != 0)
        .map(|hit| ScoreChangeLine {
            factor_id: hit.id,
            points: hit.points,
            text: line_text(hit),
        })
        .collect()
}

/// Sum of the signed contributions shown in the lines. Kept as a named helper
/// so the drift-proof test reads exactly like the owner requirement.
pub fn listed_points_sum(lines: &[ScoreChangeLine]) -> i64 {
    lines.iter().map(|line| i64::from(line.points)).sum()
}

#[cfg(test)]
#[path = "../../../../tests/unit/snm-app/scorecard/score_changes.rs"]
mod tests;
