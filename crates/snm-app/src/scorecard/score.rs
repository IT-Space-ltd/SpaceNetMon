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
mod tests {
    use super::*;
    use crate::geo::GeoInfo;
    use crate::scorecard::context::{BlacklistHit, CatalogConfidence, CatalogInfo, ObservedPort};
    use crate::scorecard::{Baseline, band};
    use std::collections::HashMap;

    fn baseline() -> Baseline {
        let mut hour_counts = [0.0; 24];
        hour_counts[12] = 10.0;
        hour_counts[9] = 40.0;
        Baseline {
            days_observed: 7,
            total_conns: 50,
            host_counts: HashMap::from([("example.com".to_string(), 3)]),
            port_counts: HashMap::from([(443, 10), (4444, 1)]),
            asn_counts: HashMap::from([("AS64500 Example Net".to_string(), 10)]),
            country_counts: HashMap::from([("DE".to_string(), 10)]),
            hour_counts,
            tx_daily: vec![1024 * 1024],
        }
    }

    fn base_context<'a>(baseline: &'a Baseline) -> ItemContext<'a> {
        ItemContext {
            item_key: "firefox|example.com".to_string(),
            app_key: "firefox".to_string(),
            host_key: "example.com".to_string(),
            app_name: "Firefox".to_string(),
            exe: "/usr/bin/firefox".to_string(),
            proto: "tcp".to_string(),
            remote_host: "example.com".to_string(),
            remote_ip: "192.0.2.8".to_string(),
            remote_ports: vec![ObservedPort {
                port: 443,
                proto: "tcp".to_string(),
            }],
            listen_all_endpoints: Vec::new(),
            is_local: false,
            service: "https".to_string(),
            service_category: "web".to_string(),
            states: vec!["ESTABLISHED".to_string()],
            first_seen: 100,
            last_seen: 200,
            start_hour: Some(12),
            catalog: None,
            catalog_available: true,
            blacklist: None,
            blacklist_checked: true,
            geo: Some(GeoInfo {
                country_code: "DE".to_string(),
                country_name: "Germany".to_string(),
                asn_org: "AS64500 Example Net".to_string(),
            }),
            geo_country_available: true,
            geo_asn_available: true,
            baseline: Some(baseline),
            recent_starts: None,
            learning_enabled: true,
            bytes_24h: Some((0, 0)),
            feedback: None,
            feedback_checked: true,
        }
    }

    fn busy_context<'a>(baseline: &'a Baseline) -> ItemContext<'a> {
        let mut context = base_context(baseline);
        context.blacklist = Some(BlacklistHit {
            id: 1,
            kind: "domain".to_string(),
            value: "example.com".to_string(),
            source: "fixture".to_string(),
        });
        context.remote_ports = vec![ObservedPort {
            port: 4444,
            proto: "tcp".to_string(),
        }];
        context.exe = "/tmp/firefox-copy".to_string();
        context.feedback = Some(1);
        context
    }

    #[test]
    fn feedback_factors_change_only_the_deterministic_rule_score() {
        let baseline = baseline();
        let mut context = base_context(&baseline);
        context.blacklist = Some(BlacklistHit {
            id: 1,
            kind: "domain".to_string(),
            value: "example.com".to_string(),
            source: "fixture".to_string(),
        });
        let base = score_item(&context);
        assert!(
            (30..=70).contains(&base.rule_score),
            "fixture must stay inside clamp bounds: {}",
            base.rule_score
        );
        let base_unusual_bonus = base
            .unusualness
            .as_ref()
            .map(|value| value.bonus)
            .unwrap_or_default();

        context.feedback = Some(0);
        let fine = score_item(&context);
        assert!(
            fine.hits
                .iter()
                .any(|hit| hit.id == "R02" && hit.points == -30)
        );
        assert_eq!(fine.rule_score, base.rule_score - 30);
        assert_eq!(
            fine.attention_score,
            fine.rule_score + base_unusual_bonus,
            "the unusualness bonus is independent of feedback"
        );

        context.feedback = Some(1);
        let suspicious = score_item(&context);
        assert!(
            suspicious
                .hits
                .iter()
                .any(|hit| hit.id == "R03" && hit.points == 20)
        );
        assert_eq!(suspicious.rule_score, base.rule_score + 20);
        assert!(!suspicious.hits.iter().any(|hit| hit.id == "R02"));
    }

    #[test]
    fn hits_are_ordered_by_points_then_identifier() {
        let baseline = baseline();
        let context = busy_context(&baseline);
        let result = score_item(&context);
        let ordered = result
            .hits
            .iter()
            .map(|hit| (hit.id, hit.points))
            .collect::<Vec<_>>();
        assert_eq!(
            ordered,
            vec![
                ("S01", 40),
                ("S02", 25),
                ("R03", 20),
                ("S03", 10),
                ("S12", 10),
                ("U01", 4)
            ]
        );
    }

    #[test]
    fn score_clamps_at_zero_and_one_hundred() {
        let baseline = baseline();
        let context = busy_context(&baseline);
        assert_eq!(score_item(&context).rule_score, 100);

        let mut exact_only = base_context(&baseline);
        exact_only.catalog = Some(CatalogInfo {
            confidence: CatalogConfidence::ProtectedExePath,
            entry_name: "firefox".into(),
            display_name: "Firefox".to_string(),
            source_label: "fixture".to_string(),
            category: String::new(),
        });
        let result = score_item(&exact_only);
        assert_eq!(result.rule_score, 0);
        assert_eq!(
            result.hits.iter().map(|hit| hit.id).collect::<Vec<_>>(),
            ["U01", "R01"]
        );
        assert_eq!(result.rule_score, 0);
        assert_eq!(result.attention_score, 3);
        assert_eq!(
            result.unusualness.as_ref().map(|value| value.value),
            Some(22)
        );
    }

    #[test]
    fn band_edges_are_exact() {
        assert_eq!(band(0).label(), "Low");
        assert_eq!(band(24).label(), "Low");
        assert_eq!(band(25).label(), "Review");
        assert_eq!(band(59).label(), "Review");
        assert_eq!(band(60).label(), "High attention");
        assert_eq!(band(100).label(), "High attention");
    }

    #[test]
    fn scoring_is_deterministic() {
        let baseline = baseline();
        let mut context = base_context(&baseline);
        context.catalog = Some(CatalogInfo {
            confidence: CatalogConfidence::ProtectedExePath,
            entry_name: "firefox".into(),
            display_name: "Firefox".to_string(),
            source_label: "fixture".to_string(),
            category: String::new(),
        });
        let first = score_item(&context);
        let second = score_item(&context);
        assert_eq!(first, second);
        assert!(first.attention_score >= first.rule_score);
        assert_eq!(
            first.attention_score - first.rule_score,
            first
                .unusualness
                .as_ref()
                .map(|value| value.bonus)
                .unwrap_or_default()
        );
    }

    #[test]
    fn unusualness_bonus_raises_attention_without_changing_rule_score() {
        let baseline = baseline();
        let mut context = base_context(&baseline);
        context.catalog = Some(CatalogInfo {
            confidence: CatalogConfidence::ProtectedExePath,
            entry_name: "firefox".into(),
            display_name: "Firefox".to_string(),
            source_label: "fixture".to_string(),
            category: String::new(),
        });
        let result = score_item(&context);
        assert_eq!(result.rule_score, 0);
        assert_eq!(
            result.unusualness.as_ref().map(|value| value.bonus),
            Some(3)
        );
        assert_eq!(result.attention_score, 3);
        assert!(result.hits.iter().any(|hit| hit.id == "U01"
            && hit.points == 3
            && hit.text.contains("Unusual for this computer")));
    }

    #[test]
    fn inactive_factor_lines_are_reported_without_scoring() {
        let baseline = baseline();
        let mut context = base_context(&baseline);
        context.learning_enabled = false;
        context.bytes_24h = None;
        let result = score_item(&context);
        assert!(result.hits.is_empty() || result.hits.iter().all(|hit| hit.points <= 10));
        for id in ["S04", "S05", "S06", "S07", "S08"] {
            let inactive = result
                .not_checked
                .iter()
                .find(|hit| hit.id == id)
                .unwrap_or_else(|| panic!("missing inactive line for {id}"));
            assert_eq!(inactive.points, 0);
            assert!(inactive.text.starts_with("Not checked: "));
        }
    }

    #[test]
    #[ignore = "benchmark evidence for CP-05; run in release mode"]
    fn scorecard_benchmark_scores_ten_thousand_items_under_budget() {
        let baseline = baseline();
        let context = busy_context(&baseline);
        let started = std::time::Instant::now();
        let mut total = 0_i32;
        for _ in 0..10_000 {
            total = total.wrapping_add(
                std::hint::black_box(score_item(std::hint::black_box(&context))).rule_score,
            );
        }
        let elapsed = started.elapsed();
        println!(
            "scorecard benchmark: 10,000 items in {:.3} ms ({total})",
            elapsed.as_secs_f64() * 1000.0
        );
        assert!(
            elapsed.as_millis() < 200,
            "scoring budget exceeded: {elapsed:?}"
        );
    }
}
