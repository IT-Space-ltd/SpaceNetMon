use super::*;
use crate::geo::GeoInfo;
use crate::scorecard::Baseline;
use crate::scorecard::context::{BlacklistHit, CatalogInfo, ObservedPort};
use std::collections::HashMap;
use std::sync::OnceLock;

fn ready_baseline() -> Baseline {
    Baseline {
        days_observed: 7,
        total_conns: 50,
        host_counts: HashMap::from([("example.com".to_string(), 4)]),
        port_counts: HashMap::from([(443, 20)]),
        asn_counts: HashMap::from([("AS64500 Example Net".to_string(), 30)]),
        country_counts: HashMap::from([("DE".to_string(), 30)]),
        hour_counts: [0.0; 24],
        tx_daily: vec![1024 * 1024],
    }
}

fn context_with_baseline<'a>(baseline: Option<&'a Baseline>) -> ItemContext<'a> {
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
        baseline,
        recent_starts: None,
        learning_enabled: true,
        bytes_24h: Some((0, 0)),
        feedback: None,
        feedback_checked: true,
    }
}

fn context() -> ItemContext<'static> {
    static BASELINE: OnceLock<Baseline> = OnceLock::new();
    context_with_baseline(Some(BASELINE.get_or_init(ready_baseline)))
}

fn protected_path_catalog() -> CatalogInfo {
    CatalogInfo {
        confidence: CatalogConfidence::ProtectedExePath,
        entry_name: "firefox".into(),
        display_name: "Firefox".to_string(),
        source_label: "test catalog".to_string(),
        category: String::new(),
    }
}

fn name_only_catalog() -> CatalogInfo {
    CatalogInfo {
        confidence: CatalogConfidence::NameOnly,
        entry_name: "firefox".into(),
        display_name: "Firefox".to_string(),
        source_label: "test catalog".to_string(),
        category: String::new(),
    }
}

fn eval_one(id: &str, context: &ItemContext<'_>) -> Option<FactorHit> {
    FACTORS
        .iter()
        .find(|factor| factor.id == id)
        .and_then(|factor| (factor.eval)(context))
}

fn fire(id: &str, context: &ItemContext<'_>) -> FactorHit {
    let hit = eval_one(id, context).unwrap_or_else(|| panic!("{id} did not fire"));
    assert!(!hit.inactive);
    hit
}

#[test]
fn s01_fires_does_not_fire_and_is_inactive() {
    let mut context = context();
    assert!(eval_one("S01", &context).is_none());
    context.blacklist = Some(BlacklistHit {
        id: 1,
        kind: "domain".to_string(),
        value: "example.com".to_string(),
        source: "test".to_string(),
    });
    let hit = fire("S01", &context);
    assert_eq!(hit.points, 40);
    assert!(hit.text.contains("example.com"));
    context.blacklist_checked = false;
    assert!(eval_one("S01", &context).is_some_and(|hit| hit.inactive));
}

#[test]
fn s02_fires_does_not_fire_and_is_inactive() {
    let mut context = context();
    assert!(eval_one("S02", &context).is_none());
    context.remote_ports = vec![ObservedPort {
        port: 4444,
        proto: "tcp".to_string(),
    }];
    assert_eq!(fire("S02", &context).points, 25);
    context.remote_ports.clear();
    assert!(eval_one("S02", &context).is_some_and(|hit| hit.inactive));
}

#[test]
fn s03_fires_for_missing_and_probable_identity_not_exact_and_inactive() {
    let mut context = context();
    assert_eq!(fire("S03", &context).points, 10);
    context.catalog = Some(name_only_catalog());
    assert_eq!(fire("S03", &context).points, 5);
    context.catalog = Some(protected_path_catalog());
    assert!(eval_one("S03", &context).is_none());
    context.catalog_available = false;
    assert!(eval_one("S03", &context).is_some_and(|hit| hit.inactive));
}

#[test]
fn local_application_metadata_has_no_scorecard_decision_input() {
    // CB03/CAT-43 regression: platform fallback metadata is display-only.
    // ItemContext intentionally has no metadata field, so even metadata
    // resembling catalog/publisher text cannot alter S03 or any other hit.
    let metadata = crate::app_metadata::AppMetadata {
        display_name: "Firefox".into(),
        publisher: "test catalog".into(),
        version: "1.0".into(),
        description: "authoritative-looking metadata".into(),
        copyright: String::new(),
        category_hint: "web-browser".into(),
        origin: crate::app_metadata::AppMetadataOrigin::LinuxDesktop,
    };
    assert_eq!(metadata.display_name, "Firefox");
    let context = context();
    let hits = FACTORS
        .iter()
        .filter_map(|factor| (factor.eval)(&context))
        .map(|hit| (hit.id, hit.points, hit.inactive))
        .collect::<Vec<_>>();
    assert!(
        hits.iter()
            .any(|(id, points, inactive)| { *id == "S03" && *points == 10 && !*inactive })
    );
    let catalog_hit = application_not_identified(&context).expect("S03 hit");
    assert_eq!(catalog_hit.points, 10);
    assert!(
        catalog_hit
            .text
            .contains("The local catalog does not identify application")
    );
    assert!(context.catalog.is_none());
}

#[test]
fn catalog_additive_facts_have_no_scorecard_decision_input() {
    // DT08/DT10/DT11/CAT09 regression boundary: schema-3/4/5/6 explanatory facts
    // intentionally have no representation anywhere in the pure scorecard
    // context or factor evaluator. Keep the spellings split here so this regression
    // test can scan its own source without matching the test itself.
    for source in [
        include_str!("../../../../crates/snm-app/src/scorecard/context.rs"),
        include_str!("../../../../crates/snm-app/src/scorecard/factors.rs"),
    ] {
        for forbidden in [
            concat!("if", "_blocked"),
            concat!("background", "_class"),
            concat!("dual", "_use"),
            concat!("expected", "_domains"),
            concat!("location", "_hints"),
            concat!("domain", "_purpose_tags"),
            concat!("domain", "_suffix"),
            concat!("port", "_metadata"),
            concat!("publisher", "_profile"),
            concat!("usually", "_internal"),
            concat!("clear", "text"),
            concat!("unexpected", "_location"),
        ] {
            assert!(
                !source.contains(forbidden),
                "scorecard decision input unexpectedly references {forbidden}"
            );
        }
    }
}

#[test]
fn s04_fires_does_not_fire_and_is_inactive() {
    let baseline = ready_baseline();
    let mut context = context_with_baseline(Some(&baseline));
    assert!(eval_one("S04", &context).is_none());
    context.host_key = "new.example".to_string();
    assert_eq!(fire("S04", &context).points, 10);
    context.learning_enabled = false;
    assert!(eval_one("S04", &context).is_some_and(|hit| hit.inactive));

    let mut learning = ready_baseline();
    learning.total_conns = 49;
    let context = context_with_baseline(Some(&learning));
    let hit = eval_one("S04", &context).expect("learning baseline is inactive");
    assert!(hit.inactive);
    assert!(
        hit.text
            .contains("Learning: 7 of 7 days and 49 of 50 connections")
    );
}

#[test]
fn s05_fires_does_not_fire_and_is_inactive() {
    let baseline = ready_baseline();
    let mut context = context_with_baseline(Some(&baseline));
    assert!(eval_one("S05", &context).is_none());
    context.geo.as_mut().unwrap().asn_org = "AS64501 New Net".to_string();
    assert_eq!(fire("S05", &context).points, 8);
    context.geo_asn_available = false;
    assert!(eval_one("S05", &context).is_some_and(|hit| hit.inactive));
}

#[test]
fn s06_fires_does_not_fire_and_is_inactive() {
    let baseline = ready_baseline();
    let mut context = context_with_baseline(Some(&baseline));
    assert!(eval_one("S06", &context).is_none());
    context.geo.as_mut().unwrap().country_code = "FR".to_string();
    assert_eq!(fire("S06", &context).points, 8);
    context.geo_country_available = false;
    assert!(eval_one("S06", &context).is_some_and(|hit| hit.inactive));
}

#[test]
fn s07_fires_does_not_fire_and_is_inactive() {
    let baseline = ready_baseline();
    let mut context = context_with_baseline(Some(&baseline));
    assert!(eval_one("S07", &context).is_none());
    context.remote_ports = vec![ObservedPort {
        port: 8080,
        proto: "tcp".to_string(),
    }];
    assert_eq!(fire("S07", &context).points, 6);
    context.remote_ports.clear();
    assert!(eval_one("S07", &context).is_some_and(|hit| hit.inactive));
}

#[test]
fn s08_fires_does_not_fire_and_is_inactive() {
    let baseline = ready_baseline();
    let mut context = context_with_baseline(Some(&baseline));
    assert!(eval_one("S08", &context).is_none());
    context.bytes_24h = Some((0, 10 * 1024 * 1024));
    assert!(eval_one("S08", &context).is_none());
    context.bytes_24h = Some((0, 10 * 1024 * 1024 + 1));
    assert_eq!(fire("S08", &context).points, 12);
    context.bytes_24h = None;
    assert!(eval_one("S08", &context).is_some_and(|hit| hit.inactive));
}

#[test]
fn s09_fires_for_regular_starts_and_not_for_irregular_or_insufficient_starts() {
    let regular = [0, 100, 200, 300, 400, 500];
    let mut context = context();
    context.recent_starts = Some(&regular);
    let hit = fire("S09", &context);
    assert_eq!(hit.points, 10);
    assert!(hit.text.contains("median gap 100 s"));
    assert!(hit.text.contains("coefficient of variation 0.00"));
    assert!(hit.text.contains("6 recorded starts"));

    let insufficient = [0, 100, 200, 300, 400];
    context.recent_starts = Some(&insufficient);
    assert!(eval_one("S09", &context).is_none());

    let irregular = [0, 10, 30, 430, 440, 640];
    context.recent_starts = Some(&irregular);
    assert!(eval_one("S09", &context).is_none());

    let too_fast = [0, 5, 10, 15, 20, 25];
    context.recent_starts = Some(&too_fast);
    assert!(eval_one("S09", &context).is_none());
}

#[test]
fn s09_is_inactive_when_learning_data_is_unavailable() {
    let regular = [0, 100, 200, 300, 400, 500];
    let mut context = context();
    context.recent_starts = Some(&regular);
    context.learning_enabled = false;
    let hit = eval_one("S09", &context).expect("learning off is inactive");
    assert!(hit.inactive);
    assert!(hit.text.contains("Learning is off"));

    context.learning_enabled = true;
    context.baseline = None;
    assert_eq!(fire("S09", &context).points, 10);
    context.recent_starts = None;
    assert!(eval_one("S09", &context).is_none());
}

#[test]
fn s10_fires_does_not_fire_for_tls_or_local_and_is_inactive() {
    let mut context = context();
    assert!(eval_one("S10", &context).is_none());
    context.remote_ports = vec![ObservedPort {
        port: 23,
        proto: "tcp".to_string(),
    }];
    assert_eq!(fire("S10", &context).points, 10);
    context.is_local = true;
    assert!(eval_one("S10", &context).is_none());
    context.is_local = false;
    context.remote_ports.clear();
    assert!(eval_one("S10", &context).is_some_and(|hit| hit.inactive));
}

#[test]
fn s11_fires_does_not_fire_and_is_inactive() {
    let mut context = context();
    assert!(eval_one("S11", &context).is_none());
    context.listen_all_endpoints = vec!["0.0.0.0:8080/tcp".to_string()];
    assert_eq!(fire("S11", &context).points, 8);
    context.catalog = Some(protected_path_catalog());
    assert!(eval_one("S11", &context).is_none());
    context.catalog_available = false;
    assert!(eval_one("S11", &context).is_some_and(|hit| hit.inactive));
}

#[test]
fn s12_fires_does_not_fire_and_is_inactive() {
    let mut context = context();
    assert!(eval_one("S12", &context).is_none());
    context.exe = "/tmp/downloaded-tool".to_string();
    assert_eq!(fire("S12", &context).points, 10);
    context.exe.clear();
    assert!(eval_one("S12", &context).is_some_and(|hit| hit.inactive));
}

#[test]
fn r01_fires_does_not_fire_and_is_inactive() {
    let mut context = context();
    assert!(eval_one("R01", &context).is_none());
    context.catalog = Some(protected_path_catalog());
    let hit = fire("R01", &context);
    assert_eq!(hit.points, -10);
    context.exe.clear();
    assert!(eval_one("R01", &context).is_some_and(|hit| hit.inactive));
}

#[test]
fn r02_fires_does_not_fire_and_is_inactive() {
    let mut context = context();
    assert!(eval_one("R02", &context).is_none());
    context.feedback = Some(1);
    assert!(eval_one("R02", &context).is_none());
    context.feedback = Some(0);
    assert_eq!(fire("R02", &context).points, -30);
    context.feedback_checked = false;
    assert!(eval_one("R02", &context).is_some_and(|hit| hit.inactive));
}

#[test]
fn r03_fires_does_not_fire_and_is_inactive() {
    let mut context = context();
    assert!(eval_one("R03", &context).is_none());
    context.feedback = Some(0);
    assert!(eval_one("R03", &context).is_none());
    context.feedback = Some(1);
    assert_eq!(fire("R03", &context).points, 20);
    context.feedback_checked = false;
    assert!(eval_one("R03", &context).is_some_and(|hit| hit.inactive));
}

#[test]
fn local_items_halve_s04_to_s07_points() {
    let mut baseline = ready_baseline();
    baseline.host_counts.clear();
    baseline.asn_counts.clear();
    baseline.country_counts.clear();
    baseline.port_counts.clear();
    let mut context = context_with_baseline(Some(&baseline));
    context.is_local = true;
    context.geo.as_mut().unwrap().asn_org = "AS64501 New Net".to_string();
    context.geo.as_mut().unwrap().country_code = "FR".to_string();
    context.host_key = "new.example".to_string();
    context.remote_ports = vec![ObservedPort {
        port: 8080,
        proto: "tcp".to_string(),
    }];
    assert_eq!(fire("S04", &context).points, 5);
    assert_eq!(fire("S05", &context).points, 4);
    assert_eq!(fire("S06", &context).points, 4);
    assert_eq!(fire("S07", &context).points, 3);
}

#[test]
fn factor_registry_ids_are_unique_and_have_weights() {
    let mut ids = FACTORS.iter().map(|factor| factor.id).collect::<Vec<_>>();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), FACTORS.len());
    for factor in FACTORS {
        assert_ne!(weight(factor.id), 0, "{} missing a weight", factor.id);
    }
}

#[test]
fn temporary_and_download_path_matching_is_cross_platform() {
    for path in [
        "/tmp/tool",
        "/var/tmp/tool",
        "/home/alice/Downloads/tool",
        "/Users/alice/Downloads/tool",
        "/Users/alice/Library/Caches/tool",
        "C:\\Users\\alice\\AppData\\Local\\Temp\\tool.exe",
        "C:\\Users\\alice\\Downloads\\tool.exe",
        "~/Library/Caches/tool",
    ] {
        assert!(is_temporary_or_download_path(path), "{path}");
    }
    for path in [
        "/usr/bin/tool",
        "/opt/tmpish/tool",
        "/home/alice/Documents/DownloadsBackup/tool",
    ] {
        assert!(!is_temporary_or_download_path(path), "{path}");
    }
}
