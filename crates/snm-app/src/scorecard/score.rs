use super::context::ItemContext;
use super::factors::{FACTORS, FactorHit};
use super::model::{UNUSUALNESS_FACTOR_ID, Unusualness, unusualness};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScoreBand {
    Low,
    Review,
    HighAttention,
}

impl ScoreBand {
    pub fn label(self) -> &'static str {
        match self {
            Self::Low => "Low",
            Self::Review => "Review",
            Self::HighAttention => "High attention",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ScoreResult {
    pub rule_score: i32,
    pub attention_score: i32,
    pub band: ScoreBand,
    pub hits: Vec<FactorHit>,
    pub not_checked: Vec<FactorHit>,
    pub unusualness: Option<Unusualness>,
}

pub fn band(score: i32) -> ScoreBand {
    if score >= 60 {
        ScoreBand::HighAttention
    } else if score >= 25 {
        ScoreBand::Review
    } else {
        ScoreBand::Low
    }
}

pub fn score_item(context: &ItemContext<'_>) -> ScoreResult {
    let mut hits = Vec::new();
    let mut not_checked = Vec::new();
    for factor in FACTORS {
        if let Some(assessment) = (factor.eval)(context) {
            if assessment.inactive {
                not_checked.push(assessment);
            } else {
                hits.push(assessment);
            }
        }
    }
    let rule_score = hits
        .iter()
        .map(|hit| i64::from(hit.points))
        .sum::<i64>()
        .clamp(0, 100) as i32;
    let unusualness = unusualness(context);
    let mut bonus = 0;
    if let Some(value) = unusualness.as_ref()
        && value.bonus > 0
    {
        bonus = value.bonus;
        hits.push(FactorHit {
            id: UNUSUALNESS_FACTOR_ID,
            points: bonus,
            text: format!(
                "Unusual for this computer (+{}): local baseline unusualness is {} of 100.",
                bonus, value.value
            ),
            link: None,
            inactive: false,
        });
    }
    hits.sort_by(|a, b| {
        b.points
            .cmp(&a.points)
            .then_with(|| a.id.cmp(b.id))
            .then_with(|| a.text.cmp(&b.text))
    });
    not_checked.sort_by(|a, b| a.id.cmp(b.id));
    let attention_score = (i64::from(rule_score) + i64::from(bonus)).clamp(0, 100) as i32;
    ScoreResult {
        rule_score,
        attention_score,
        band: band(attention_score),
        hits,
        not_checked,
        unusualness,
    }
}

#[cfg(test)]
#[path = "../../../../tests/unit/snm-app/scorecard/score.rs"]
mod tests;
