//! COV06 lightweight Gherkin-mapped behaviour tests for the Slint-independent
//! application domain. Each test names exactly one scenario in tests/features;
//! the consistency test below fails if either side drifts.

#[path = "../../../tests/support/gherkin.rs"]
mod gherkin;

use snm_app::assistant::store;
use snm_app::assistant::ui_glue::{self, AssistantReviewRequest, AssistantReviewTrigger};
use snm_app::assistant::{self, AssistantFindingGroup, AssistantSensitivity};
use snm_app::capture;
use snm_app::catalog::Catalog;
use snm_app::db::Db;
use snm_app::models::Connection;
use snm_app::scorecard::{self, ScorecardMarkExpiry, ScorecardMarkScope};
use std::ffi::OsString;
use std::sync::{Mutex, MutexGuard};

static ENV_LOCK: Mutex<()> = Mutex::new(());

fn env_lock() -> MutexGuard<'static, ()> {
    ENV_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

struct EnvRestore {
    key: &'static str,
    previous: Option<OsString>,
}

impl EnvRestore {
    fn set_path(key: &'static str, value: &std::path::Path) -> Self {
        let previous = std::env::var_os(key);
        unsafe {
            std::env::set_var(key, value);
        }
        Self { key, previous }
    }
}

impl Drop for EnvRestore {
    fn drop(&mut self) {
        unsafe {
            match &self.previous {
                Some(value) => std::env::set_var(self.key, value),
                None => std::env::remove_var(self.key),
            }
        }
    }
}

fn open_reopenable_db() -> (MutexGuard<'static, ()>, tempfile::TempDir, EnvRestore, Db) {
    let guard = env_lock();
    let tempdir = tempfile::tempdir().expect("isolated settings directory");
    let env = EnvRestore::set_path("SPACENETMON_DATA_DIR", tempdir.path());
    let db = Db::open().expect("isolated application state opens");
    (guard, tempdir, env, db)
}

fn scenario(file: &str, name: &str) {
    let scenario = gherkin::scenario(file, name);
    assert!(
        scenario.steps.len() >= 3,
        "scenario '{name}' must retain behaviour steps"
    );
}

#[test]
fn app_feature_files_match_registered_scenarios() {
    gherkin::assert_exact_scenarios(
        "tests/features/scorecard_review_decisions.feature",
        &[
            "Looks fine applies to a destination only until its promised expiry",
            "A suspicious item decision takes precedence over broader marks",
            "Watching a destination does not change its safety decision",
        ],
    );
    gherkin::assert_exact_scenarios(
        "tests/features/assistant_review_cards.feature",
        &[
            "The same condition keeps the same review card identity",
            "Dismissing a card hides it while the same condition remains",
            "A one-time dismissal applies only to the current occurrence",
        ],
    );
    gherkin::assert_exact_scenarios(
        "tests/features/catalog_lookup.feature",
        &[
            "A known program is shown by its familiar display name",
            "The most specific domain explanation wins",
            "An unknown destination is not given a made-up name",
        ],
    );
    gherkin::assert_exact_scenarios(
        "tests/features/settings_persistence.feature",
        &[
            "Assistant choices survive closing and reopening the local state",
            "An unsupported sensitivity value falls back to the normal choice",
            "A disabled finding group stays disabled",
        ],
    );
    gherkin::assert_exact_scenarios(
        "tests/features/connection_details.feature",
        &[
            "A named remote endpoint is preferred over technical state text",
            "An unnamed connection falls back honestly",
            "Stored inspection facts survive without fabricated traffic measurements",
        ],
    );
}

#[test]
fn looks_fine_applies_to_a_destination_only_until_its_promised_expiry() {
    const FILE: &str = "tests/features/scorecard_review_decisions.feature";
    const NAME: &str = "Looks fine applies to a destination only until its promised expiry";
    scenario(FILE, NAME);

    let db = Db::open_in_memory().expect("in-memory scorecard state");
    let created = 1_700_000_000;
    assert!(scorecard::save_mark(
        &db,
        ScorecardMarkScope::Destination,
        "destination.example",
        0,
        ScorecardMarkExpiry::ThirtyDays,
        created,
    ));
    let mark = scorecard::load_marks(&db)
        .into_iter()
        .find(|mark| mark.scope == ScorecardMarkScope::Destination)
        .expect("destination mark persisted");
    let expires = mark.expires_at.expect("thirty-day mark has an expiry");
    assert_eq!(expires, created + 30 * 86_400);
    assert_eq!(
        scorecard::resolve_feedback(None, None, Some(&mark), expires - 1, None),
        Some(0),
        "active looks-fine destination mark must apply"
    );
    assert_eq!(
        scorecard::resolve_feedback(None, None, Some(&mark), expires, None),
        None,
        "the exact expiry instant is already outside the promised active period"
    );
}

#[test]
fn a_suspicious_item_decision_takes_precedence_over_broader_marks() {
    const FILE: &str = "tests/features/scorecard_review_decisions.feature";
    const NAME: &str = "A suspicious item decision takes precedence over broader marks";
    scenario(FILE, NAME);

    let db = Db::open_in_memory().expect("in-memory scorecard state");
    let features = [0.0_f32; scorecard::PREFERENCE_FEATURE_COUNT];
    assert!(scorecard::save_decision(
        &db,
        "app|destination.example",
        "app",
        "destination.example",
        1,
        &features,
        1_700_000_000,
    ));
    assert!(scorecard::save_mark(
        &db,
        ScorecardMarkScope::App,
        "app",
        0,
        ScorecardMarkExpiry::Never,
        1_700_000_000,
    ));
    assert!(scorecard::save_mark(
        &db,
        ScorecardMarkScope::Destination,
        "destination.example",
        0,
        ScorecardMarkExpiry::Never,
        1_700_000_000,
    ));
    let marks = scorecard::load_marks(&db);
    let app_mark = marks
        .iter()
        .find(|mark| mark.scope == ScorecardMarkScope::App);
    let destination_mark = marks
        .iter()
        .find(|mark| mark.scope == ScorecardMarkScope::Destination);
    let resolution = scorecard::resolve_feedback_detailed(
        Some(1),
        app_mark,
        destination_mark,
        1_700_000_100,
        None,
    );
    assert_eq!(resolution.label, Some(1));
    assert_eq!(
        resolution.source,
        Some(scorecard::ScorecardFeedbackSource::Item)
    );
    assert_eq!(
        scorecard::load_feedback_samples(&db)
            .iter()
            .find(|sample| sample.item_key == "app|destination.example")
            .map(|sample| sample.label),
        Some(1)
    );
}

#[test]
fn watching_a_destination_does_not_change_its_safety_decision() {
    const FILE: &str = "tests/features/scorecard_review_decisions.feature";
    const NAME: &str = "Watching a destination does not change its safety decision";
    scenario(FILE, NAME);

    let db = Db::open_in_memory().expect("in-memory scorecard state");
    db.add_favorite("host", "watch.example", "");
    assert!(
        db.favorites()
            .iter()
            .any(|favorite| favorite.kind == "host" && favorite.value == "watch.example")
    );
    assert!(scorecard::load_marks(&db).is_empty());
    assert!(scorecard::load_feedback_samples(&db).is_empty());
}

fn firewall_status_with_old_unused_rule(include_rule: bool) -> snm_core::FirewallDaemonStatus {
    let rules = include_rule
        .then(|| {
            vec![snm_core::FirewallRule {
                id: "old-unused".into(),
                enabled: true,
                action: snm_core::RuleAction::Allow,
                direction: snm_core::RuleDirection::Outbound,
                lifetime: snm_core::RuleLifetime::Permanent,
                created_unix_ms: 1,
                hit_count: 0,
                lifetime_hit_baseline: 0,
                last_hit_unix_ms: 0,
                ..Default::default()
            }]
        })
        .unwrap_or_default();
    snm_core::FirewallDaemonStatus {
        enabled: true,
        active: true,
        input_policy: "drop".into(),
        mode: "silent_deny".into(),
        prompt_fail_open: false,
        rule_count: rules.len(),
        rules,
        rule_groups: vec![snm_core::FirewallRuleGroup {
            name: "User rules".into(),
            enabled: true,
            built_in: false,
            protected: false,
            note: String::new(),
        }],
        ..Default::default()
    }
}

fn review_request(firewall_status: snm_core::FirewallDaemonStatus) -> AssistantReviewRequest {
    AssistantReviewRequest {
        trigger: AssistantReviewTrigger::Manual,
        firewall_status: Some(firewall_status),
        adblock_status: None,
        daemon_status: None,
        tls_status: None,
        scorecard_items: None,
        network_inventory: None,
        network_history_port_reuse_observations: Default::default(),
        network_history_active_connections: Vec::new(),
        network_history_device_transitions: Default::default(),
        live_connections: None,
        rolling_windows: None,
        catalog_port_metadata: None,
        catalog_dns_metadata: None,
        app_health: None,
    }
}

fn run_unused_rule_review(db: &Db, include_rule: bool) -> ui_glue::AssistantReviewResult {
    ui_glue::run_review(
        db,
        &review_request(firewall_status_with_old_unused_rule(include_rule)),
    )
}

fn unused_rule_card(result: &ui_glue::AssistantReviewResult) -> ui_glue::AssistantFindingView {
    assert!(
        result.errors.is_empty(),
        "assistant review errors: {:?}",
        result.errors
    );
    result
        .findings
        .iter()
        .find(|view| {
            view.finding_keys
                .iter()
                .any(|key| key == "PB-R01|rule|old-unused")
        })
        .unwrap_or_else(|| panic!("unused-rule review card missing: {:?}", result.findings))
        .clone()
}

fn dismiss_visible_card(
    db: &Db,
    card: &ui_glue::AssistantFindingView,
    scope: store::DismissalScope,
) -> Vec<assistant::StableKey> {
    let keys = card
        .finding_keys
        .iter()
        .map(|key| {
            assistant::StableKey::from_canonical(key.clone()).expect("canonical finding key")
        })
        .collect::<Vec<_>>();
    assert!(
        keys.len() > 1,
        "this fixture must exercise the production merged-card dismissal contract"
    );
    let dismissals = keys
        .iter()
        .map(|finding_key| store::AssistantDismissal {
            finding_key: finding_key.clone(),
            scope,
            until: None,
        })
        .collect::<Vec<_>>();
    store::save_dismissals(db, &dismissals).expect("card dismissals are stored");
    keys
}

#[test]
fn the_same_condition_keeps_the_same_review_card_identity() {
    const FILE: &str = "tests/features/assistant_review_cards.feature";
    const NAME: &str = "The same condition keeps the same review card identity";
    scenario(FILE, NAME);

    let db = Db::open_in_memory().expect("in-memory assistant state");
    let first = run_unused_rule_review(&db, true);
    let second = run_unused_rule_review(&db, true);
    let first_key = unused_rule_card(&first).stable_key;
    assert_eq!(unused_rule_card(&second).stable_key, first_key);
    assert!(first.total_cases > 0);
    assert!(second.total_cases > 0);
}

#[test]
fn dismissing_a_card_hides_it_while_the_same_condition_remains() {
    const FILE: &str = "tests/features/assistant_review_cards.feature";
    const NAME: &str = "Dismissing a card hides it while the same condition remains";
    scenario(FILE, NAME);

    let db = Db::open_in_memory().expect("in-memory assistant state");
    let before = run_unused_rule_review(&db, true);
    let card = unused_rule_card(&before);
    let key = card.stable_key.clone();
    dismiss_visible_card(&db, &card, store::DismissalScope::AlwaysForItem);

    let after = run_unused_rule_review(&db, true);
    assert!(
        !after.findings.iter().any(|view| view.stable_key == key),
        "dismissed card must not be visible"
    );
    assert!(
        after.dismissed_findings >= 1,
        "review must count the hidden dismissal"
    );
    assert_eq!(
        after.active_findings,
        after.total_findings + after.dismissed_findings,
        "visible plus hidden findings must account for every active finding"
    );
}

#[test]
fn a_one_time_dismissal_applies_only_to_the_current_occurrence() {
    const FILE: &str = "tests/features/assistant_review_cards.feature";
    const NAME: &str = "A one-time dismissal applies only to the current occurrence";
    scenario(FILE, NAME);

    let db = Db::open_in_memory().expect("in-memory assistant state");
    let initial = run_unused_rule_review(&db, true);
    let card = unused_rule_card(&initial);
    let key = card.stable_key.clone();
    let dismissed_keys = dismiss_visible_card(&db, &card, store::DismissalScope::Once);

    let still_present = run_unused_rule_review(&db, true);
    assert!(
        !still_present
            .findings
            .iter()
            .any(|view| view.stable_key == key),
        "the current occurrence is hidden by the one-time dismissal"
    );

    let disappeared = run_unused_rule_review(&db, false);
    assert!(
        !disappeared
            .findings
            .iter()
            .any(|view| view.stable_key == key),
        "the condition is absent in the intermediate review"
    );
    let remaining = store::dismissals(&db).expect("dismissals reload");
    assert!(
        dismissed_keys.iter().all(|key| {
            remaining
                .iter()
                .all(|dismissal| dismissal.finding_key.as_str() != key.as_str())
        }),
        "every one-time dismissal for the occurrence is consumed once its condition disappears"
    );

    let reappeared = run_unused_rule_review(&db, true);
    assert_eq!(unused_rule_card(&reappeared).stable_key, key);
}

#[test]
fn a_known_program_is_shown_by_its_familiar_display_name() {
    const FILE: &str = "tests/features/catalog_lookup.feature";
    const NAME: &str = "A known program is shown by its familiar display name";
    scenario(FILE, NAME);

    let catalog = Catalog::load();
    assert_eq!(catalog.status, "ready");
    let found = catalog
        .lookup_process("firefox", "firefox")
        .expect("Firefox must be present in the bundled offline catalog");
    assert_eq!(found.display_name, "Firefox");
    assert!(!found.summary.trim().is_empty());
}

#[test]
fn the_most_specific_domain_explanation_wins() {
    const FILE: &str = "tests/features/catalog_lookup.feature";
    const NAME: &str = "The most specific domain explanation wins";
    scenario(FILE, NAME);

    let catalog = Catalog::load();
    assert_eq!(catalog.status, "ready");
    for host in ["archive.ubuntu.com", "mirror.archive.ubuntu.com"] {
        let found = catalog
            .lookup_domain(host)
            .expect("Ubuntu archive lookup must resolve");
        assert_eq!(found.name, "ubuntu-package-updates");
        assert_eq!(found.display_name, "Ubuntu package archives");
    }
}

#[test]
fn an_unknown_destination_is_not_given_a_made_up_name() {
    const FILE: &str = "tests/features/catalog_lookup.feature";
    const NAME: &str = "An unknown destination is not given a made-up name";
    scenario(FILE, NAME);

    let catalog = Catalog::load();
    assert_eq!(catalog.status, "ready");
    assert!(
        catalog
            .lookup_domain("definitely-not-cataloged.example")
            .is_none()
    );
}

#[test]
fn assistant_choices_survive_closing_and_reopening_the_local_state() {
    const FILE: &str = "tests/features/settings_persistence.feature";
    const NAME: &str = "Assistant choices survive closing and reopening the local state";
    scenario(FILE, NAME);

    let (_guard, _tempdir, env, db) = open_reopenable_db();
    assistant::set_review_enabled(&db, false);
    assistant::set_learn_normal_enabled(&db, false);
    assistant::set_sensitivity(&db, AssistantSensitivity::High);
    drop(db);
    let reopened = Db::open().expect("isolated application state reopens");
    assert!(!assistant::review_enabled(&reopened));
    assert!(!assistant::learn_normal_enabled(&reopened));
    assert_eq!(
        assistant::sensitivity(&reopened),
        AssistantSensitivity::High
    );
    drop(reopened);
    drop(env);
}

#[test]
fn an_unsupported_sensitivity_value_falls_back_to_the_normal_choice() {
    const FILE: &str = "tests/features/settings_persistence.feature";
    const NAME: &str = "An unsupported sensitivity value falls back to the normal choice";
    scenario(FILE, NAME);

    let db = Db::open_in_memory().expect("in-memory settings state");
    db.set_setting(assistant::SENSITIVITY_SETTING, "unsupported");
    assert_eq!(assistant::sensitivity(&db), AssistantSensitivity::Normal);
    assert!(assistant::review_enabled(&db));
}

#[test]
fn a_disabled_finding_group_stays_disabled() {
    const FILE: &str = "tests/features/settings_persistence.feature";
    const NAME: &str = "A disabled finding group stays disabled";
    scenario(FILE, NAME);

    let (_guard, _tempdir, env, db) = open_reopenable_db();
    assistant::set_finding_group_enabled(&db, AssistantFindingGroup::Rules, false);
    drop(db);
    let reopened = Db::open().expect("isolated application state reopens");
    assert!(!assistant::finding_group_enabled(
        &reopened,
        AssistantFindingGroup::Rules
    ));
    assert!(assistant::finding_group_enabled(
        &reopened,
        AssistantFindingGroup::Threats
    ));
    drop(reopened);
    drop(env);
}

fn detail_connection(remote_host: &str, state: &str) -> Connection {
    Connection {
        key: "4242|TCP|51000|192.0.2.44|443".into(),
        app: "browser".into(),
        exe: "/usr/bin/browser".into(),
        pid: 4242,
        proto: "TCP".into(),
        local_ip: "192.168.1.20".into(),
        local_port: 51000,
        remote_ip: "192.0.2.44".into(),
        remote_port: 443,
        remote_host: remote_host.into(),
        state: state.into(),
        is_local: false,
        service: "https".into(),
        service_category: "service".into(),
    }
}

#[test]
fn a_named_remote_endpoint_is_preferred_over_technical_state_text() {
    const FILE: &str = "tests/features/connection_details.feature";
    const NAME: &str = "A named remote endpoint is preferred over technical state text";
    scenario(FILE, NAME);

    let conn = detail_connection("service.example", "ESTABLISHED");
    assert_eq!(conn.endpoint_label(), "service.example");
}

#[test]
fn an_unnamed_connection_falls_back_honestly() {
    const FILE: &str = "tests/features/connection_details.feature";
    const NAME: &str = "An unnamed connection falls back honestly";
    scenario(FILE, NAME);

    let conn = detail_connection("", "LISTEN");
    assert_eq!(conn.endpoint_label(), "LISTEN");
}

#[test]
fn stored_inspection_facts_survive_without_fabricated_traffic_measurements() {
    const FILE: &str = "tests/features/connection_details.feature";
    const NAME: &str = "Stored inspection facts survive without fabricated traffic measurements";
    scenario(FILE, NAME);

    let db = Db::open_in_memory().expect("in-memory connection state");
    db.seed_services().expect("service seed");
    let conn = detail_connection("service.example", "ESTABLISHED");
    db.dns_put("192.0.2.44", "service.example");
    db.record_connection_activity(std::slice::from_ref(&conn), 1_700_000_000, 86_400);

    let stored = db.connection_activity_since(1_699_999_999);
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].conn.key, conn.key);
    assert_eq!(stored[0].conn.remote_host, "service.example");
    assert_eq!(stored[0].conn.remote_port, 443);
    assert_eq!(stored[0].conn.service, "https");
    assert_eq!(
        db.dns_get_record("192.0.2.44").map(|(host, _)| host),
        Some("service.example".to_string())
    );
    assert_eq!(
        db.service(443, "tcp"),
        Some(("https".to_string(), "service".to_string()))
    );

    let capture_state = capture::new_shared_state();
    assert!(
        capture_state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .conn_bytes
            .peek(&conn.key)
            .is_none(),
        "an unmeasured connection must not acquire a fabricated byte-count row"
    );
}
