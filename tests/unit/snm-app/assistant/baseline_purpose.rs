use super::*;
use crate::assistant::baseline::AssistantBaselineApp;
use crate::assistant::facts::{FactCollectorInput, collect_facts};
use crate::catalog::CatalogDomainPurposeTag;
use crate::scorecard::{FactorHit, PREFERENCE_FEATURE_COUNT, ScoreBand, ScoreResult, ScoredItem};
use std::collections::HashMap;

const NOW_MS: i64 = 1_800_000_000_000;
const NOW_SECS: i64 = NOW_MS / 1000;
const TRAFFIC_EPOCH_HOUR: i64 = NOW_SECS / 3600;

fn scored_item() -> ScoredItem {
    ScoredItem {
        item_key: "example|update.example.com".into(),
        app_key: "example".into(),
        host_key: "update.example.com".into(),
        app_name: "Example App".into(),
        exe: "/opt/example/bin/example".into(),
        destination: "update.example.com".into(),
        remote_ip: "192.0.2.10".into(),
        proto: "tcp".into(),
        ports: vec![443],
        country: "US".into(),
        asn: "Example ASN".into(),
        service: "https".into(),
        catalog_category: "productivity".into(),
        catalog_entry_name: "example-entry".into(),
        catalog_expected_domain_suffixes: Vec::new(),
        catalog_linked_service_domain_suffixes: Default::default(),
        catalog_protected_path: false,
        catalog_file_name_match: true,
        catalog_dual_use: false,
        catalog_install_folders: Vec::new(),
        catalog_location_hint_count: 0,
        catalog_unresolved_location_hint_count: 0,
        catalog_background_class: "interactive".into(),
        catalog_domain_purpose_tags: Vec::new(),
        active_now: true,
        active_leaves_computer: true,
        active_outbound_initiation_observed: true,
        is_local: false,
        first_seen: NOW_SECS - 100,
        last_seen: NOW_SECS,
        conn: crate::models::Connection::default(),
        result: ScoreResult {
            rule_score: 10,
            attention_score: 10,
            band: ScoreBand::Low,
            hits: vec![FactorHit {
                id: "S01",
                points: 10,
                text: "test factor".into(),
                link: None,
                inactive: false,
            }],
            not_checked: Vec::new(),
            unusualness: None,
        },
        learning_status: "ready".into(),
        decision: -1,
        decision_source: None,
        mark_not_applied_text: String::new(),
        suggestion: String::new(),
        features: [0.0; PREFERENCE_FEATURE_COUNT],
        context_facts: crate::scorecard::ContextFacts::default(),
        history: Vec::new(),
    }
}

fn baseline_app(ready: bool, changed_item_key: &str) -> AssistantBaselineApp {
    AssistantBaselineApp {
        app_key: "example".into(),
        first_seen: if ready {
            NOW_SECS - 8 * 24 * 3600
        } else {
            NOW_SECS - 3600
        },
        last_seen: NOW_SECS,
        total_connections: if ready { 200 } else { 199 },
        exe_path: "/opt/example/bin/example".into(),
        file_size: Some(200),
        file_modified_unix_ns: Some(2_000),
        file_observed: Some(NOW_SECS),
        file_change_conn_key: if changed_item_key.is_empty() {
            String::new()
        } else {
            "123|tcp|40000|192.0.2.10|443".into()
        },
        file_change_item_key: changed_item_key.into(),
        file_change_previous_size: (!changed_item_key.is_empty()).then_some(100),
        file_change_previous_modified_unix_ns: (!changed_item_key.is_empty()).then_some(1_000),
        file_change_detected: (!changed_item_key.is_empty()).then_some(NOW_SECS - 10),
    }
}

fn purpose_tag(purpose: &str, suffix: &str) -> CatalogDomainPurposeTag {
    CatalogDomainPurposeTag {
        domain_suffix: suffix.into(),
        purpose: purpose.into(),
        source_type: "test".into(),
        source_ref: "fixture".into(),
    }
}

fn evaluate_items(
    items: &[ScoredItem],
    baseline_apps: &HashMap<String, AssistantBaselineApp>,
    baseline_hours: Option<&HashMap<String, Vec<AssistantBaselineHour>>>,
    learning_enabled: bool,
) -> BaselinePurposeEvaluation {
    let snapshot = collect_facts(
        FactCollectorInput {
            scorecard_items: Some(items),
            baseline_apps: Some(baseline_apps),
            ..FactCollectorInput::default()
        },
        UnixMillis(NOW_MS),
    );
    evaluate_baseline_purpose(
        &snapshot,
        BaselinePurposeEvalContext {
            prior_first_seen: None,
            learning_enabled,
            baseline_hours,
        },
    )
}

fn finding<'a>(evaluation: &'a BaselinePurposeEvaluation, kind: &str) -> Option<&'a Finding> {
    evaluation
        .findings
        .iter()
        .find(|finding| finding.kind.as_str() == kind)
}

fn fact_text(finding: &Finding, key: &str) -> Option<String> {
    finding.facts.iter().find_map(|(fact_key, value)| {
        if fact_key.as_str() == key {
            match value {
                FactValue::Text(value) => Some(value.clone()),
                _ => None,
            }
        } else {
            None
        }
    })
}

#[test]
fn unusual_hour_threshold_is_centralized_and_matches_baseline_retention() {
    assert_eq!(UNUSUAL_HOUR_NO_TRAFFIC_WINDOW_MS, 14 * 24 * 60 * 60 * 1000);
    assert_eq!(
        UNUSUAL_HOUR_NO_TRAFFIC_WINDOW_MS.div_euclid(3_600_000),
        crate::assistant::baseline::BASELINE_HOURLY_RETENTION_SECS.div_euclid(3600),
        "the fixed approved evidence window must not exceed retained hourly baseline evidence"
    );
}

#[test]
fn b03_fires_for_interactive_ready_baseline_at_hour_without_prior_traffic() {
    let item = scored_item();
    let baseline = HashMap::from([("example".to_string(), baseline_app(true, ""))]);
    let hours = HashMap::new();
    let evaluation = evaluate_items(std::slice::from_ref(&item), &baseline, Some(&hours), true);
    let finding = finding(&evaluation, "PB-B03").expect("unusual hour fires");
    assert_eq!(finding.severity, Severity::Low);
    assert_eq!(
        finding.subject.id,
        format!("example|hour-{TRAFFIC_EPOCH_HOUR}")
    );
    assert_eq!(fact_text(finding, "hour"), Some("08:00 UTC".into()));
    assert_eq!(fact_text(finding, "app"), Some("Example App".into()));
}

#[test]
fn b03_does_not_fire_when_retained_baseline_has_same_hour_traffic() {
    let item = scored_item();
    let baseline = HashMap::from([("example".to_string(), baseline_app(true, ""))]);
    let hours = HashMap::from([(
        "example".to_string(),
        vec![AssistantBaselineHour {
            app_key: "example".into(),
            hour: TRAFFIC_EPOCH_HOUR - 24,
            rx_bytes: 10,
            tx_bytes: 10,
            conn_count: 1,
        }],
    )]);
    let evaluation = evaluate_items(std::slice::from_ref(&item), &baseline, Some(&hours), true);
    assert!(finding(&evaluation, "PB-B03").is_none());
}

#[test]
fn b03_not_when_learning_off_unready_noninteractive_looks_fine_or_stale() {
    for (learning, ready, background, decision, last_seen, use_hours, label) in [
        (
            false,
            true,
            "interactive",
            -1,
            NOW_SECS,
            true,
            "learning off",
        ),
        (
            true,
            false,
            "interactive",
            -1,
            NOW_SECS,
            true,
            "baseline not ready",
        ),
        (
            true,
            true,
            "background",
            -1,
            NOW_SECS,
            true,
            "not interactive",
        ),
        (true, true, "interactive", 0, NOW_SECS, true, "looks fine"),
        (
            true,
            true,
            "interactive",
            -1,
            NOW_SECS - 3600,
            true,
            "stale item",
        ),
        (
            true,
            true,
            "interactive",
            -1,
            NOW_SECS,
            false,
            "hours unavailable",
        ),
    ] {
        let mut item = scored_item();
        item.catalog_background_class = background.into();
        item.decision = decision;
        item.last_seen = last_seen;
        let baseline = HashMap::from([("example".to_string(), baseline_app(ready, ""))]);
        let hours = HashMap::new();
        let evaluation = evaluate_items(
            std::slice::from_ref(&item),
            &baseline,
            use_hours.then_some(&hours),
            learning,
        );
        assert!(
            finding(&evaluation, "PB-B03").is_none(),
            "PB-B03 must not fire when {label}"
        );
    }
}

#[test]
fn b04_fires_only_for_exact_file_change_item_key() {
    let item = scored_item();
    let baseline = HashMap::from([(
        "example".to_string(),
        baseline_app(true, "example|update.example.com"),
    )]);
    let hours = HashMap::new();
    let evaluation = evaluate_items(std::slice::from_ref(&item), &baseline, Some(&hours), true);
    let exact_match = finding(&evaluation, "PB-B04").expect("exact item key fires");
    assert_eq!(exact_match.severity, Severity::Low);
    assert_eq!(exact_match.subject.id, "example|update.example.com");
    assert!(
        exact_match
            .facts
            .keys()
            .any(|key| key.as_str() == "baseline_file_change_detected")
    );

    let baseline = HashMap::from([(
        "example".to_string(),
        baseline_app(true, "example|other.example.com"),
    )]);
    let evaluation = evaluate_items(std::slice::from_ref(&item), &baseline, Some(&hours), true);
    assert!(finding(&evaluation, "PB-B04").is_none());
}

#[test]
fn b04_not_when_learning_off_unready_looks_fine_or_no_prior_values() {
    for (learning, ready, decision, changed_key, label) in [
        (
            false,
            true,
            -1,
            "example|update.example.com",
            "learning off",
        ),
        (
            true,
            false,
            -1,
            "example|update.example.com",
            "baseline not ready",
        ),
        (true, true, 0, "example|update.example.com", "looks fine"),
        (true, true, -1, "", "no earlier file comparison"),
    ] {
        let mut item = scored_item();
        item.decision = decision;
        let baseline = HashMap::from([("example".to_string(), baseline_app(ready, changed_key))]);
        let hours = HashMap::new();
        let evaluation = evaluate_items(
            std::slice::from_ref(&item),
            &baseline,
            Some(&hours),
            learning,
        );
        assert!(
            finding(&evaluation, "PB-B04").is_none(),
            "PB-B04 must not fire when {label}"
        );
    }
}

#[test]
fn purpose_cards_fire_for_their_exact_catalog_tags() {
    let baseline = HashMap::new();
    let hours = HashMap::new();
    for (purpose, kind) in [
        ("update", "PB-U01"),
        ("telemetry", "PB-U02"),
        ("crash-report", "PB-U02"),
        ("time-sync", "PB-U03"),
        ("ocsp-crl", "PB-U03"),
        ("captive-portal", "PB-U03"),
    ] {
        let mut item = scored_item();
        item.catalog_domain_purpose_tags = vec![purpose_tag(purpose, "example.com")];
        let evaluation = evaluate_items(std::slice::from_ref(&item), &baseline, Some(&hours), true);
        let found =
            finding(&evaluation, kind).unwrap_or_else(|| panic!("{kind} fires for {purpose}"));
        assert_eq!(found.severity, Severity::Low);
        assert_eq!(fact_text(found, "purpose"), Some(purpose.into()));
    }
}

#[test]
fn purpose_cards_use_exact_or_dot_boundary_host_matching() {
    let baseline = HashMap::new();
    let hours = HashMap::new();
    for (host, suffix, should_fire) in [
        ("example.com", "example.com", true),
        ("update.example.com", "example.com", true),
        ("deep.update.example.com", "example.com", true),
        ("UPDATE.EXAMPLE.COM.", "EXAMPLE.COM", true),
        ("badexample.com", "example.com", false),
        ("example.com.evil", "example.com", false),
    ] {
        let mut item = scored_item();
        item.host_key = host.into();
        item.catalog_domain_purpose_tags = vec![purpose_tag("update", suffix)];
        let evaluation = evaluate_items(std::slice::from_ref(&item), &baseline, Some(&hours), true);
        assert_eq!(
            finding(&evaluation, "PB-U01").is_some(),
            should_fire,
            "{host} versus {suffix}"
        );
    }
}

#[test]
fn purpose_cards_not_when_tag_absent_other_or_item_looks_fine() {
    let baseline = HashMap::new();
    let hours = HashMap::new();
    for (tags, decision, label) in [
        (Vec::new(), -1, "no purpose tag"),
        (
            vec![purpose_tag("cdn", "example.com")],
            -1,
            "other purpose tag",
        ),
        (vec![purpose_tag("update", "example.com")], 0, "looks fine"),
    ] {
        let mut item = scored_item();
        item.catalog_domain_purpose_tags = tags;
        item.decision = decision;
        let evaluation = evaluate_items(std::slice::from_ref(&item), &baseline, Some(&hours), true);
        for kind in ["PB-U01", "PB-U02", "PB-U03"] {
            assert!(
                finding(&evaluation, kind).is_none(),
                "{kind} must not fire when {label}"
            );
        }
    }
}

#[test]
fn findings_reuse_prior_first_seen_for_the_same_stable_key() {
    let mut item = scored_item();
    item.catalog_domain_purpose_tags = vec![purpose_tag("update", "example.com")];
    let items = [item];
    let baseline = HashMap::new();
    let hours = HashMap::new();
    let snapshot = collect_facts(
        FactCollectorInput {
            scorecard_items: Some(&items),
            baseline_apps: Some(&baseline),
            ..FactCollectorInput::default()
        },
        UnixMillis(NOW_MS),
    );
    let initial = evaluate_baseline_purpose(
        &snapshot,
        BaselinePurposeEvalContext {
            prior_first_seen: None,
            learning_enabled: true,
            baseline_hours: Some(&hours),
        },
    );
    let key = finding(&initial, "PB-U01")
        .expect("PB-U01 fires")
        .stable_key();
    let prior_seen = UnixMillis(12_345);
    let prior = BTreeMap::from([(key, prior_seen)]);
    let with_prior = evaluate_baseline_purpose(
        &snapshot,
        BaselinePurposeEvalContext {
            prior_first_seen: Some(&prior),
            learning_enabled: true,
            baseline_hours: Some(&hours),
        },
    );
    assert_eq!(
        finding(&with_prior, "PB-U01")
            .expect("PB-U01 remains")
            .first_seen,
        prior_seen
    );
}

#[test]
fn evaluator_output_is_deterministic_for_fact_order() {
    let mut first_item = scored_item();
    first_item.catalog_domain_purpose_tags = vec![
        purpose_tag("telemetry", "example.com"),
        purpose_tag("update", "example.com"),
    ];
    let second_item = first_item.clone();
    let baseline = HashMap::new();
    let hours = HashMap::new();
    for items in [
        vec![first_item.clone(), second_item.clone()],
        vec![second_item, first_item],
    ] {
        let evaluation = evaluate_items(&items, &baseline, Some(&hours), true);
        let kinds = evaluation
            .findings
            .iter()
            .map(|finding| finding.kind.as_str().to_string())
            .collect::<Vec<_>>();
        assert_eq!(kinds, vec!["PB-U01", "PB-U02"]);
    }
}
