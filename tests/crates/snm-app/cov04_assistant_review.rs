//! COV04 behavior tests for deterministic Assistant review orchestration and
//! result/presentation state. The review runs against isolated in-memory local
//! state only; no daemon connection or network lookup is involved.

use snm_app::assistant::facts::{CatalogPortMetadataBatch, LiveConnectionReviewBatch};
use snm_app::assistant::rolling_windows::RollingWindowsSnapshot;
use snm_app::assistant::ui_glue::{
    self, AssistantAppHealthRequest, AssistantReviewRequest, AssistantReviewThrottle,
    AssistantReviewTrigger,
};
use snm_app::db::Db;
use snm_app::network::NetworkInventory;
use snm_core::{AdblockStats, AdblockStatus, CapabilityStatus, DaemonStatus, FeatureState};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn adblock_status() -> AdblockStatus {
    AdblockStatus {
        enabled: false,
        resolver_running: false,
        paused_until_unix_ms: 0,
        listen_port: 0,
        bound_addresses: Vec::new(),
        upstreams: Vec::new(),
        blocked_answer: "0.0.0.0".into(),
        query_log_mode: "off".into(),
        encrypted_dns: Default::default(),
        encrypted_dns_status: Default::default(),
        lan_dns: Default::default(),
        domain_rule_count: 0,
        network_rule_count: 0,
        unsupported_lines: 0,
        lists: Vec::new(),
        stats: AdblockStats::default(),
        recent_queries: Vec::new(),
        personal_allow_content: String::new(),
        personal_block_content: String::new(),
        last_error: None,
    }
}

fn review_request() -> AssistantReviewRequest {
    AssistantReviewRequest {
        trigger: AssistantReviewTrigger::Manual,
        firewall_status: Some(Default::default()),
        adblock_status: Some(adblock_status()),
        daemon_status: Some(DaemonStatus {
            protocol_version: snm_core::IPC_PROTOCOL_VERSION,
            daemon_version: "coverage-test".into(),
            started_unix_ms: 1,
            uptime_seconds: 2,
            protection: FeatureState::Disabled,
            dns: CapabilityStatus {
                name: "dns".into(),
                state: FeatureState::Disabled,
                detail: String::new(),
            },
            firewall: CapabilityStatus {
                name: "firewall".into(),
                state: FeatureState::Disabled,
                detail: String::new(),
            },
            pid: std::process::id(),
            install_path_insecure: false,
        }),
        tls_status: None,
        scorecard_items: Some(Vec::new()),
        network_inventory: Some(NetworkInventory::default()),
        network_history_port_reuse_observations: Default::default(),
        network_history_active_connections: Vec::new(),
        network_history_device_transitions: Default::default(),
        live_connections: Some(LiveConnectionReviewBatch::default()),
        rolling_windows: Some(RollingWindowsSnapshot {
            collected_at_ms: 1,
            ..RollingWindowsSnapshot::default()
        }),
        catalog_port_metadata: Some(CatalogPortMetadataBatch::default()),
        catalog_dns_metadata: None,
        app_health: Some(AssistantAppHealthRequest::default()),
    }
}

#[test]
fn review_throttle_presentation_counts_and_signatures_are_deterministic() {
    assert_eq!(ui_glue::assistant_badge_text(0), "");
    assert_eq!(ui_glue::assistant_badge_text(7), "7");
    assert!(ui_glue::assistant_badge_text(usize::MAX).ends_with('+'));
    assert_eq!(ui_glue::initial_presentation_count(0), 0);
    assert_eq!(ui_glue::initial_presentation_count(4), 4);
    assert_eq!(ui_glue::initial_presentation_count(80), 10);
    assert_eq!(ui_glue::presentation_count_after_show_more(0, 5), 5);
    assert_eq!(ui_glue::presentation_count_after_show_more(10, 80), 30);
    assert_eq!(AssistantReviewTrigger::Startup.as_str(), "app start");
    assert_eq!(AssistantReviewTrigger::Manual.as_str(), "manual re-run");

    let start = Instant::now();
    let mut throttle = AssistantReviewThrottle::default();
    assert!(throttle.request(start, AssistantReviewTrigger::Startup));
    assert!(throttle.in_flight());
    assert!(!throttle.request(start, AssistantReviewTrigger::FirewallState));
    assert!(!throttle.request(start, AssistantReviewTrigger::Manual));
    throttle.complete();
    assert_eq!(
        throttle.pending_trigger_if_due(start + ui_glue::REVIEW_THROTTLE),
        Some(AssistantReviewTrigger::Manual)
    );
    assert!(throttle.in_flight());
    throttle.cancel_in_flight(AssistantReviewTrigger::AdblockState);
    assert_eq!(
        throttle.pending_trigger_if_due(start + ui_glue::REVIEW_THROTTLE * 2),
        Some(AssistantReviewTrigger::AdblockState)
    );
    throttle.clear_pending();
    throttle.complete();
    assert_eq!(
        throttle.pending_trigger_if_due(start + ui_glue::REVIEW_THROTTLE * 3),
        None
    );

    let mut firewall = snm_core::FirewallDaemonStatus::default();
    let firewall_signature = ui_glue::firewall_review_signature(&firewall);
    firewall.enabled = true;
    assert_ne!(
        ui_glue::firewall_review_signature(&firewall),
        firewall_signature
    );
    let mut adblock = adblock_status();
    let adblock_signature = ui_glue::adblock_review_signature(&adblock);
    adblock.enabled = true;
    assert_ne!(
        ui_glue::adblock_review_signature(&adblock),
        adblock_signature
    );
    assert_eq!(
        ui_glue::scorecard_review_signature(&[]),
        ui_glue::scorecard_review_signature(&[])
    );
}

#[test]
fn empty_local_review_runs_end_to_end_and_worker_returns_same_shape() {
    let db = Db::open_in_memory().expect("in-memory assistant database");
    let request = review_request();
    let result = ui_glue::run_review(&db, &request);
    assert_eq!(result.trigger, AssistantReviewTrigger::Manual);
    assert!(result.finished_unix_ms >= result.started_unix_ms);
    assert!(
        result.errors.is_empty(),
        "review errors: {:?}",
        result.errors
    );
    assert_eq!(
        result.total_findings,
        result.active_findings - result.dismissed_findings
    );
    assert!(result.retained_findings >= result.total_findings);
    assert!(result.total_cases <= result.total_findings);
    assert_eq!(
        result.badge_text(),
        ui_glue::assistant_badge_text(result.total_findings)
    );
    for row in &result.findings {
        assert!(!row.stable_key.is_empty());
        assert!(!row.title.is_empty());
        assert!(!row.plain_words.is_empty());
        assert!(matches!(
            (row.severity_rank, row.severity_label.as_str()),
            (0, "Low") | (1, "Medium") | (2, "High")
        ));
    }

    let shared_db = Arc::new(Db::open_in_memory().expect("worker assistant database"));
    let (tx, rx) = ui_glue::start_review_worker(shared_db);
    tx.send(request).expect("submit worker review");
    let worker_result = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("worker review result");
    assert_eq!(worker_result.trigger, AssistantReviewTrigger::Manual);
    assert!(worker_result.errors.is_empty());
}
