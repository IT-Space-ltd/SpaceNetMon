use super::*;
use crate::geo::GeoInfo;
use crate::scorecard::context::{BlacklistHit, ItemContext, ObservedPort};
use crate::scorecard::factors::weight;
use crate::scorecard::{Baseline, score_item};
use std::collections::HashMap;

fn hit_for(id: &'static str) -> FactorHit {
    FactorHit {
        id,
        points: weight(id),
        text: String::new(),
        link: None,
        inactive: false,
    }
}

fn result_with(hits: Vec<FactorHit>) -> ScoreResult {
    ScoreResult {
        rule_score: 0,
        attention_score: 0,
        band: crate::scorecard::ScoreBand::Low,
        hits,
        not_checked: Vec::new(),
        unusualness: None,
    }
}

fn baseline() -> Baseline {
    Baseline {
        days_observed: 7,
        total_conns: 50,
        host_counts: HashMap::from([("example.com".to_string(), 30)]),
        port_counts: HashMap::from([(443_u16, 30)]),
        asn_counts: HashMap::from([("AS64500 Example Net".to_string(), 30)]),
        country_counts: HashMap::from([("DE".to_string(), 30)]),
        hour_counts: [2.0; 24],
        tx_daily: vec![1024 * 1024],
    }
}

fn rules_only_context<'a>() -> ItemContext<'a> {
    ItemContext {
        item_key: "unknownapp|evil.example".into(),
        app_key: "unknownapp".into(),
        host_key: "evil.example".into(),
        app_name: "unknownapp".into(),
        exe: "/opt/unknownapp/unknownapp".into(),
        proto: "tcp".into(),
        remote_host: "evil.example".into(),
        remote_ip: "192.0.2.9".into(),
        remote_ports: vec![ObservedPort {
            port: 443,
            proto: "tcp".into(),
        }],
        listen_all_endpoints: Vec::new(),
        is_local: false,
        service: "https".into(),
        service_category: "web".into(),
        states: vec!["ESTABLISHED".into()],
        first_seen: 10,
        last_seen: 20,
        start_hour: Some(12),
        catalog: None,
        catalog_available: true,
        blacklist: Some(BlacklistHit {
            id: 1,
            kind: "domain".into(),
            value: "evil.example".into(),
            source: "local".into(),
        }),
        blacklist_checked: true,
        geo: Some(GeoInfo {
            country_code: "DE".into(),
            country_name: "Germany".into(),
            asn_org: "AS64500 Example Net".into(),
        }),
        geo_country_available: true,
        geo_asn_available: true,
        baseline: None,
        recent_starts: None,
        learning_enabled: false,
        bytes_24h: None,
        feedback: Some(1),
        feedback_checked: true,
    }
}

#[test]
fn reducer_lines_use_exact_weight_points_and_fixed_templates() {
    let result = result_with(vec![hit_for("R01"), hit_for("R02"), hit_for("R03")]);
    let lines = score_change_lines(&result);
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0].points, weight("R01"));
    assert_eq!(
        lines[0].text,
        "Protected system path match lowers the score by 10."
    );
    assert_eq!(lines[1].points, weight("R02"));
    assert_eq!(
        lines[1].text,
        "Marking this looks fine lowers the score by 30."
    );
    assert_eq!(lines[2].points, weight("R03"));
    assert_eq!(
        lines[2].text,
        "Marking this suspicious raises the score by 20."
    );
}

#[test]
fn generic_lines_use_the_registry_factor_title_and_absolute_points() {
    let result = result_with(vec![hit_for("S01"), hit_for("S03")]);
    let lines = score_change_lines(&result);
    assert_eq!(
        lines[0].text,
        "Listed by a blocklist raises the score by 40."
    );
    assert_eq!(
        lines[1].text,
        "Application not identified raises the score by 10."
    );
}

#[test]
fn listed_factor_weights_sum_to_the_unclamped_item_score() {
    let context = rules_only_context();
    let result = score_item(&context);
    assert!(
        result.attention_score < 100,
        "the fixture must stay below the clamp so the sum proof is meaningful"
    );
    assert!(!result.hits.is_empty());
    let lines = score_change_lines(&result);
    assert_eq!(lines.len(), result.hits.len());
    assert_eq!(
        listed_points_sum(&lines),
        i64::from(result.attention_score),
        "the sum of the listed factor weights must equal the item score"
    );
    for hit in &result.hits {
        assert_eq!(
            hit.points,
            weight(hit.id),
            "rules-only hit {} must come straight from weight(id) with no recompute",
            hit.id
        );
    }
}

#[test]
fn learning_adjusted_hits_show_their_actual_scored_contribution() {
    let baseline = baseline();
    let mut context = rules_only_context();
    context.blacklist = None;
    context.feedback = None;
    context.host_key = "unseen.example".into();
    context.remote_host = "unseen.example".into();
    context.item_key = "unknownapp|unseen.example".into();
    context.is_local = true;
    context.baseline = Some(&baseline);
    context.learning_enabled = true;
    let result = score_item(&context);
    assert!(
        result.hits.iter().any(|hit| hit.id == "S04"),
        "the fixture must activate the baseline-adjusted new-destination factor"
    );
    assert!(
        result.attention_score < 100,
        "the fixture must stay below the clamp"
    );
    let lines = score_change_lines(&result);
    assert_eq!(
        listed_points_sum(&lines),
        i64::from(result.attention_score),
        "the visible lines must still sum to the visible score"
    );
    let s04 = lines
        .iter()
        .find(|line| line.factor_id == "S04")
        .expect("S04 line exists");
    let raw_weight = weight("S04");
    assert_eq!(
        s04.points * 2,
        raw_weight,
        "a local item halves the baseline weight inside the scoring engine; the line shows the actual halved contribution"
    );
    assert!(
        s04.text.contains(&s04.points.unsigned_abs().to_string()),
        "the line text carries the actual scored points rather than the raw weight"
    );
}

#[test]
fn unusualness_line_uses_the_scaled_bonus_from_the_score_result() {
    let result = result_with(vec![FactorHit {
        id: UNUSUALNESS_FACTOR_ID,
        points: 7,
        text: String::new(),
        link: None,
        inactive: false,
    }]);
    let lines = score_change_lines(&result);
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0].points, 7);
    assert_eq!(
        lines[0].text,
        "Unusual local behaviour raises the score by 7."
    );
}

#[test]
fn no_active_factors_means_no_lines() {
    assert!(score_change_lines(&result_with(Vec::new())).is_empty());
    let zero = result_with(vec![FactorHit {
        id: "S03",
        points: 0,
        text: String::new(),
        link: None,
        inactive: false,
    }]);
    assert!(
        score_change_lines(&zero).is_empty(),
        "zero-point entries cannot change the score and stay hidden"
    );
}

#[test]
fn every_score_change_keyed_string_is_registered() {
    for key in [
        SCORE_CHANGES_SECTION_TITLE_KEY,
        RAISE_TEMPLATE_KEY,
        LOWER_TEMPLATE_KEY,
        LOOKS_FINE_TEMPLATE_KEY,
        SUSPICIOUS_TEMPLATE_KEY,
        UNUSUALNESS_TEMPLATE_KEY,
    ] {
        assert!(score_change_text(key).is_some(), "missing key {key}");
    }
    assert_eq!(score_change_text("scorecard.score_changes.unknown"), None);
    assert_eq!(
        keyed_text(SCORE_CHANGES_SECTION_TITLE_KEY),
        SCORE_CHANGES_SECTION_TITLE
    );
}

#[test]
fn scoring_modules_do_not_reference_score_change_lines() {
    for (name, source) in [
        (
            "factors.rs",
            include_str!("../../../../crates/snm-app/src/scorecard/factors.rs"),
        ),
        (
            "score.rs",
            include_str!("../../../../crates/snm-app/src/scorecard/score.rs"),
        ),
        (
            "model.rs",
            include_str!("../../../../crates/snm-app/src/scorecard/model.rs"),
        ),
        (
            "context.rs",
            include_str!("../../../../crates/snm-app/src/scorecard/context.rs"),
        ),
    ] {
        assert!(
            !source.contains("score_changes"),
            "{name} references the module"
        );
        assert!(
            !source.contains("ScoreChangeLine"),
            "{name} references ScoreChangeLine"
        );
    }
}
