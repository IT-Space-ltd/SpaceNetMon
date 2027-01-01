//! COV04 behavior tests for deterministic scorecard filtering, ordering,
//! table projection, detail text, and outbound-initiation evidence.

use snm_app::capture;
use snm_app::db::Db;
use snm_app::geo::GeoResolver;
use snm_app::models::Connection;
use snm_app::scorecard::{
    self, ContextFacts, FactorHit, PresentationMode, ScoreBand, ScoreResult, ScoredItem,
};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn scored_connection(key: &str, app: &str, destination: &str) -> Connection {
    Connection {
        key: key.into(),
        app: app.into(),
        exe: format!("/usr/bin/{app}"),
        pid: 1,
        proto: "TCP".into(),
        local_ip: "192.168.1.20".into(),
        local_port: 40000,
        remote_ip: "192.0.2.10".into(),
        remote_port: 443,
        remote_host: destination.into(),
        state: "ESTABLISHED".into(),
        is_local: false,
        service: "https".into(),
        service_category: "web".into(),
    }
}

fn scored_item(key: &str, app: &str, destination: &str, score: i32) -> ScoredItem {
    let band = scorecard::band(score);
    ScoredItem {
        item_key: key.into(),
        app_key: app.to_lowercase(),
        host_key: destination.into(),
        app_name: app.into(),
        exe: format!("/usr/bin/{app}"),
        destination: destination.into(),
        remote_ip: "192.0.2.10".into(),
        proto: "tcp".into(),
        ports: vec![443],
        country: "DE".into(),
        asn: "AS64500 Example".into(),
        service: "https".into(),
        catalog_category: String::new(),
        catalog_entry_name: String::new(),
        catalog_expected_domain_suffixes: Vec::new(),
        catalog_linked_service_domain_suffixes: Default::default(),
        catalog_protected_path: false,
        catalog_file_name_match: false,
        catalog_dual_use: false,
        catalog_install_folders: Vec::new(),
        catalog_location_hint_count: 0,
        catalog_unresolved_location_hint_count: 0,
        catalog_background_class: String::new(),
        catalog_domain_purpose_tags: Vec::new(),
        active_now: false,
        active_leaves_computer: false,
        active_outbound_initiation_observed: false,
        is_local: false,
        first_seen: 10,
        last_seen: 20,
        conn: scored_connection(key, app, destination),
        result: ScoreResult {
            rule_score: score,
            attention_score: score,
            band,
            hits: vec![FactorHit {
                id: "T",
                points: score,
                text: format!("reason {score}"),
                link: None,
                inactive: false,
            }],
            not_checked: Vec::new(),
            unusualness: None,
        },
        learning_status: "Learning active for this application".into(),
        decision: -1,
        decision_source: None,
        mark_not_applied_text: String::new(),
        suggestion: "-".into(),
        features: [0.0; scorecard::PREFERENCE_FEATURE_COUNT],
        context_facts: ContextFacts::default(),
        history: Vec::new(),
    }
}

fn keys(items: &[ScoredItem]) -> Vec<String> {
    items.iter().map(|item| item.item_key.clone()).collect()
}

#[test]
fn scorecard_filtering_ordering_and_row_projection_are_deterministic() {
    assert_eq!(scorecard::band_index(ScoreBand::Low), 0);
    assert_eq!(scorecard::band_index(ScoreBand::Review), 1);
    assert_eq!(scorecard::band_index(ScoreBand::HighAttention), 2);
    assert_eq!(scorecard::band(10), ScoreBand::Low);
    assert_eq!(scorecard::band(25), ScoreBand::Review);
    assert_eq!(scorecard::band(60), ScoreBand::HighAttention);

    let mut conn = scored_connection("app|example.com", "Alpha", "example.com");
    assert_eq!(
        scorecard::item_key_for_connection(&conn),
        Some("alpha|example.com".to_string())
    );
    conn.state = "LISTEN".into();
    assert_eq!(scorecard::item_key_for_connection(&conn), None);
    conn.state = "ESTABLISHED".into();
    conn.remote_port = 0;
    assert_eq!(scorecard::item_key_for_connection(&conn), None);

    let low = scored_item("alpha|low.example", "Alpha", "low.example", 10);
    let review = scored_item("alpha|review.example", "Alpha", "review.example", 30);
    let high = scored_item("beta|high.example", "Beta", "high.example", 70);
    assert!(scorecard::item_matches_filter(&high, "beta"));
    assert!(scorecard::item_matches_filter(
        &high,
        "app:beta host:high proto:tcp port:443"
    ));
    assert!(scorecard::item_matches_filter(
        &high,
        "band:high score:>=60"
    ));
    assert!(scorecard::item_matches_filter(
        &review,
        "band:review score:30"
    ));
    assert!(scorecard::item_matches_filter(&low, "band:low score:<25"));
    assert!(!scorecard::item_matches_filter(&high, "app:beta port:22"));
    assert!(!scorecard::item_matches_filter(&high, "band:low"));

    let existing = vec![low.clone(), review.clone()];
    let mut updated_review = review.clone();
    updated_review.result.attention_score = 45;
    let merged = scorecard::merge_stable_order(
        &existing,
        vec![low.clone(), updated_review.clone(), high.clone()],
        false,
        scorecard::ScoreSort::Score,
    );
    assert_eq!(
        keys(&merged),
        vec![
            "alpha|low.example",
            "alpha|review.example",
            "beta|high.example"
        ]
    );
    let resorted = scorecard::merge_stable_order(
        &existing,
        vec![low.clone(), updated_review, high.clone()],
        true,
        scorecard::ScoreSort::Score,
    );
    assert_eq!(
        keys(&resorted),
        vec![
            "beta|high.example",
            "alpha|review.example",
            "alpha|low.example"
        ]
    );

    let items = vec![low.clone(), review.clone(), high.clone()];
    let (destination_rows, total_destinations) = scorecard::build_table_rows(
        &items,
        "",
        0,
        false,
        false,
        100,
        PresentationMode::Destinations,
    );
    assert_eq!(total_destinations, 3);
    assert_eq!(destination_rows.len(), 3);
    assert!(
        destination_rows
            .iter()
            .any(|row| row.destination == "high.example")
    );
    let (application_rows, total_applications) = scorecard::build_table_rows(
        &items,
        "",
        0,
        false,
        false,
        100,
        PresentationMode::Applications,
    );
    assert_eq!(total_applications, 2);
    assert_eq!(application_rows.len(), 2);
    assert!(
        application_rows
            .iter()
            .any(|row| row.destination == "2 scored destinations" && row.app == "Alpha")
    );

    let plan = scorecard::plan_table_rows(
        &items,
        "band:high",
        0,
        false,
        false,
        100,
        PresentationMode::Destinations,
    );
    assert_eq!(plan.total_rows(), 1);
    let planned_rows = scorecard::build_table_rows_from_plan(&items, &plan, 0, 10);
    assert_eq!(planned_rows.len(), 1);
    assert_eq!(planned_rows[0].app, "Beta");
    let (ranged_rows, ranged_total) = scorecard::build_table_rows_range(
        &items,
        "",
        2,
        true,
        true,
        100,
        PresentationMode::Destinations,
        0,
        1,
    );
    assert_eq!(ranged_total, 1);
    assert_eq!(ranged_rows.len(), 1);
    assert_eq!(ranged_rows[0].band, 2);
}

#[test]
fn scorecard_details_notifications_settings_and_syn_evidence_are_explicit() {
    let high = scored_item("beta|high.example", "Beta", "high.example", 70);
    let low = scored_item("alpha|low.example", "Alpha", "low.example", 10);

    let empty_rows = scorecard::score_detail_rows(None, true);
    assert!(
        empty_rows
            .iter()
            .any(|row| row.value == "Score not calculated yet")
    );
    let detail_rows = scorecard::score_detail_rows(Some(&high), false);
    assert!(
        detail_rows
            .iter()
            .any(|row| row.label == "Score" && row.value.contains("70 of 100"))
    );
    assert!(
        detail_rows
            .iter()
            .any(|row| row.label == "Main reason" && row.value == "reason 70")
    );
    let app_rows = scorecard::app_score_rows(&[&high, &low], true, 100);
    assert!(app_rows.iter().any(|row| row.label == "Application score"));
    assert!(
        app_rows
            .iter()
            .any(|row| row.label == "Top scored destinations")
    );
    let empty_app_rows = scorecard::app_score_rows(&[], false, 100);
    assert!(
        empty_app_rows
            .iter()
            .any(|row| row.value == "Score not calculated yet")
    );

    assert_eq!(scorecard::settings_title(0), "General");
    assert_eq!(scorecard::settings_title(5), "Scorecard");
    assert_eq!(scorecard::settings_title(-1), "Settings");
    assert_eq!(
        scorecard::settings_subtitle(4),
        "Retention, backup, and local database cleanup"
    );
    assert_eq!(scorecard::settings_subtitle(99), "Preferences");
    assert!(scorecard::should_request_run(
        scorecard::SCORECARD_TAB_ID,
        true,
        false
    ));
    assert!(scorecard::should_request_run(0, true, true));
    assert!(!scorecard::should_request_run(0, false, true));
    assert!(scorecard::should_request_run_with_notifications(
        0, false, false, true
    ));
    assert!(scorecard::attention_escalated(None, ScoreBand::Review));
    assert!(scorecard::attention_escalated(
        Some(ScoreBand::Review),
        ScoreBand::HighAttention
    ));
    assert!(!scorecard::attention_escalated(
        Some(ScoreBand::HighAttention),
        ScoreBand::Review
    ));
    assert_eq!(scorecard::needs_review_count(2, 3), 5);
    assert!(scorecard::scorecard_notification_message(&high).contains("Beta → high.example"));
    assert!(scorecard::is_stale_run(1, 2));
    assert!(!scorecard::is_stale_run(2, 2));
    assert!(scorecard::scorecard_help_rows().len() > 4);

    let mut evidence = HashSet::new();
    let mut rows = HashMap::new();
    let mut syn = scored_connection("live-key", "Alpha", "example.com");
    syn.state = "SYN_SENT".into();
    rows.insert(syn.key.clone(), syn.clone());
    scorecard::refresh_outbound_initiation_evidence(&mut evidence, &rows);
    assert!(evidence.contains("live-key"));
    let mut established = syn.clone();
    established.state = "ESTABLISHED".into();
    rows.insert(established.key.clone(), established);
    scorecard::refresh_outbound_initiation_evidence(&mut evidence, &rows);
    assert!(
        evidence.contains("live-key"),
        "positive SYN evidence persists for row lifetime"
    );
    rows.clear();
    scorecard::refresh_outbound_initiation_evidence(&mut evidence, &rows);
    assert!(
        evidence.is_empty(),
        "evidence is cleared when the row disappears"
    );
}

#[test]
fn scorecard_worker_scores_a_live_connection_end_to_end() {
    let db = Arc::new(Db::open_in_memory().expect("scorecard worker database"));
    let capture_state = capture::new_shared_state();
    let (tx, rx) = scorecard::start_worker(Arc::clone(&db), capture_state);
    let conn = scored_connection(
        "worker|TCP|40000|192.0.2.10|443",
        "WorkerApp",
        "worker.example",
    );
    let blacklist: scorecard::SharedBlacklistMatcher = Arc::new(Mutex::new(None));
    tx.send(scorecard::ScorecardRunRequest {
        run_id: 42,
        cutoff_unix: 0,
        now_unix: 1_700_000_200,
        live_connections: vec![scorecard::LiveScorecardConnection {
            conn: conn.clone(),
            first_seen: 1_700_000_100,
            last_seen: 1_700_000_200,
            outbound_initiation_observed: true,
        }],
        blacklist,
        geo: Arc::new(GeoResolver::empty()),
        resort: true,
        warmup_only: false,
    })
    .expect("submit scorecard run");
    let result = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("scorecard worker result");
    assert_eq!(result.run_id, 42);
    assert_eq!(result.generated_at, 1_700_000_200);
    assert!(result.resort);
    assert_eq!(result.items.len(), 1);
    let item = &result.items[0];
    assert_eq!(item.item_key, "workerapp|worker.example");
    assert_eq!(item.app_name, "WorkerApp");
    assert_eq!(item.destination, "worker.example");
    assert!(item.active_now);
    assert!(item.active_leaves_computer);
    assert!(item.active_outbound_initiation_observed);
    assert!((0..=100).contains(&item.result.attention_score));
    assert_eq!(
        result.low_count + result.review_count + result.high_count,
        result.items.len()
    );
    assert!(!result.learning_status.is_empty());
}
