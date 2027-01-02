//! COV05 headless binary-module coverage harness.
//!
//! These tests are compiled only into the binary test harness. They use a
//! minimal software-window Slint platform and an isolated data/IPC namespace;
//! they never contact a display server, the system daemon, or the network.

use crate::*;
use crossbeam_channel::Sender;
use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{EventLoopProxy, PlatformError, WindowAdapter};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, Once};
use std::time::Duration;

static INSTALL_PLATFORM: Once = Once::new();
static HEADLESS_QUIT: AtomicBool = AtomicBool::new(false);
type HeadlessEvent = Box<dyn FnOnce() + Send>;

static HEADLESS_EVENTS: LazyLock<Mutex<Vec<HeadlessEvent>>> =
    LazyLock::new(|| Mutex::new(Vec::new()));
static HEADLESS_CLIPBOARD: LazyLock<Mutex<String>> = LazyLock::new(|| Mutex::new(String::new()));
static COV05_WATCHDOG_ACTIVE: AtomicBool = AtomicBool::new(false);
static COV05_STAGE: LazyLock<Mutex<&'static str>> = LazyLock::new(|| Mutex::new("test setup"));

fn mark_cov05_stage(stage: &'static str) {
    *COV05_STAGE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = stage;
}

struct Cov05WatchdogGuard;

impl Drop for Cov05WatchdogGuard {
    fn drop(&mut self) {
        COV05_WATCHDOG_ACTIVE.store(false, Ordering::SeqCst);
    }
}

fn start_cov05_watchdog() -> Cov05WatchdogGuard {
    COV05_WATCHDOG_ACTIVE.store(true, Ordering::SeqCst);
    std::thread::Builder::new()
        .name("cov05-watchdog".into())
        .spawn(|| {
            std::thread::sleep(Duration::from_secs(180));
            if COV05_WATCHDOG_ACTIVE.load(Ordering::SeqCst) {
                let stage = *COV05_STAGE
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let message = format!(
                    "COV05 headless application test exceeded 180 seconds at stage `{stage}`; aborting instead of spinning indefinitely"
                );
                if let Ok(mut stderr) = std::fs::OpenOptions::new()
                    .write(true)
                    .open("/proc/self/fd/2")
                {
                    use std::io::Write;
                    let _ = writeln!(stderr, "{message}");
                } else {
                    eprintln!("{message}");
                }
                std::process::abort();
            }
        })
        .expect("COV05 watchdog thread starts");
    Cov05WatchdogGuard
}

struct HeadlessEventLoopProxy;

impl EventLoopProxy for HeadlessEventLoopProxy {
    fn quit_event_loop(&self) -> Result<(), slint::EventLoopError> {
        HEADLESS_QUIT.store(true, Ordering::SeqCst);
        Ok(())
    }

    fn invoke_from_event_loop(
        &self,
        event: Box<dyn FnOnce() + Send>,
    ) -> Result<(), slint::EventLoopError> {
        HEADLESS_EVENTS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(event);
        Ok(())
    }
}

struct HeadlessPlatform;

impl slint::platform::Platform for HeadlessPlatform {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
        let window = MinimalSoftwareWindow::new(RepaintBufferType::ReusedBuffer);
        window.set_size(slint::PhysicalSize::new(1280, 800));
        Ok(window as Rc<dyn WindowAdapter>)
    }

    fn new_event_loop_proxy(&self) -> Option<Box<dyn EventLoopProxy>> {
        Some(Box::new(HeadlessEventLoopProxy))
    }

    fn run_event_loop(&self) -> Result<(), PlatformError> {
        loop {
            if HEADLESS_QUIT.load(Ordering::SeqCst) {
                return Ok(());
            }
            let events = std::mem::take(
                &mut *HEADLESS_EVENTS
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()),
            );
            for event in events {
                event();
            }
            if HEADLESS_QUIT.load(Ordering::SeqCst) {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn open_url(&self, _url: &str) -> Result<(), PlatformError> {
        Ok(())
    }

    fn set_clipboard_text(&self, text: &str, _clipboard: slint::platform::Clipboard) {
        *HEADLESS_CLIPBOARD
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = text.to_string();
    }

    fn clipboard_text(&self, _clipboard: slint::platform::Clipboard) -> Option<String> {
        Some(
            HEADLESS_CLIPBOARD
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone(),
        )
    }
}

fn install_headless_platform() {
    INSTALL_PLATFORM.call_once(|| {
        slint::platform::set_platform(Box::new(HeadlessPlatform))
            .expect("COV05 headless Slint platform installs once");
    });
}

fn cov05_connection() -> Connection {
    Connection {
        key: "cov05-connection".into(),
        app: "cov05-browser".into(),
        exe: "/usr/bin/cov05-browser".into(),
        pid: 4242,
        proto: "TCP".into(),
        local_ip: "192.0.2.2".into(),
        local_port: 40_000,
        remote_ip: "192.0.2.53".into(),
        remote_port: 443,
        remote_host: "cov05.example".into(),
        state: "ESTABLISHED".into(),
        is_local: false,
        service: "https".into(),
        service_category: "web".into(),
    }
}

fn cov05_snapshot() -> Snapshot {
    let conn = cov05_connection();
    let mut snapshot = Snapshot {
        rx_rate: 2048.0,
        tx_rate: 1024.0,
        interfaces: vec![models::NetworkInterfaceInfo {
            name: "cov05if".into(),
            addresses: "192.0.2.2/24".into(),
            mac: "02:00:00:00:00:05".into(),
            mtu: 1500,
            speed: "1 Gb/s".into(),
            rx_rate: 2048.0,
            tx_rate: 1024.0,
        }],
        neighbor_entries: vec![
            network::NeighborEntry {
                ip: "192.0.2.99".parse().expect("COV05 neighbor IP"),
                mac: String::new(),
                interface: "cov05if".into(),
                state: "REACHABLE".into(),
            },
            network::NeighborEntry {
                ip: "192.0.2.1".parse().expect("COV05 gateway IP"),
                mac: String::new(),
                interface: "cov05if".into(),
                state: "REACHABLE".into(),
            },
        ],
        gateways: vec![network::GatewayInfo {
            address: "192.0.2.1".parse().expect("COV05 gateway IP"),
            interface: "cov05if".into(),
            metric: 100,
        }],
        ..Default::default()
    };
    snapshot.rows.insert(conn.key.clone(), conn.clone());

    let mut same_app_https = conn.clone();
    same_app_https.key = "cov05-connection-alt".into();
    same_app_https.local_port = 40_001;
    same_app_https.remote_ip = "2001:db8::53".into();
    same_app_https.remote_host = "cdn.cov05.example".into();
    snapshot
        .rows
        .insert(same_app_https.key.clone(), same_app_https);

    let mut listener = conn.clone();
    listener.key = "cov05-listener".into();
    listener.app = "cov05-service".into();
    listener.exe = String::new();
    listener.pid = 0;
    listener.proto = "UDP".into();
    listener.local_port = 5353;
    listener.remote_ip = String::new();
    listener.remote_port = 0;
    listener.remote_host = String::new();
    listener.state = "LISTEN".into();
    listener.is_local = true;
    listener.service = String::new();
    listener.service_category = String::new();
    snapshot.rows.insert(listener.key.clone(), listener);

    let mut lan_peer = conn.clone();
    lan_peer.key = "cov05-lan-peer".into();
    lan_peer.app = "cov05-helper".into();
    lan_peer.exe = "cov05-helper".into();
    lan_peer.proto = "udp".into();
    lan_peer.remote_ip = "192.0.2.99".into();
    lan_peer.remote_port = 53;
    lan_peer.remote_host = "-".into();
    lan_peer.is_local = true;
    lan_peer.service = "dns".into();
    lan_peer.service_category = "network".into();
    snapshot.rows.insert(lan_peer.key.clone(), lan_peer);

    let mut lan_active = conn.clone();
    lan_active.key = "cov05-lan-active".into();
    lan_active.app = "cov05-lan-app".into();
    lan_active.exe = "/usr/bin/cov05-lan-app".into();
    lan_active.proto = "TCP".into();
    lan_active.remote_ip = "192.168.99.20".into();
    lan_active.remote_port = 445;
    lan_active.remote_host = "lanhost".into();
    lan_active.is_local = true;
    lan_active.service = "smb".into();
    lan_active.service_category = "file sharing".into();
    snapshot.rows.insert(lan_active.key.clone(), lan_active);

    let mut closing = conn.clone();
    closing.key = "cov05-closing".into();
    closing.app = String::new();
    closing.exe = String::new();
    closing.pid = 0;
    closing.state = "TIME_WAIT".into();
    closing.remote_host = "-".into();
    closing.service.clear();
    closing.service_category.clear();
    snapshot.rows.insert(closing.key.clone(), closing);
    snapshot
}

fn cov05_blacklist_snapshot() -> BlacklistSnapshot {
    let entries = vec![
        BlacklistEntry {
            id: 1,
            kind: "domain".into(),
            value: "cov05.example".into(),
            source: "cov05-feed".into(),
            enabled: true,
            usage_count: 2,
            last_used: 1_700_000_000,
        },
        BlacklistEntry {
            id: 2,
            kind: "ip".into(),
            value: "192.0.2.53".into(),
            source: "cov05-feed".into(),
            enabled: true,
            usage_count: 1,
            last_used: 1_700_000_001,
        },
    ];
    BlacklistSnapshot {
        revision: 1,
        preview: entries.clone(),
        matcher: Arc::new({
            let mut matcher = BlacklistMatcher::default();
            for entry in entries.clone() {
                matcher.add_entry(entry);
            }
            matcher.finish()
        }),
        feed_stats: vec![("cov05-feed".into(), 2, 2, 3, 1_700_000_001)],
        threat_indicator_sources: firewall_ui::ThreatIndicatorSourceMap::new(),
    }
}

fn cov05_scorecard_item() -> scorecard::ScoredItem {
    let score = 42;
    let band = scorecard::band(score);
    let conn = cov05_connection();
    scorecard::ScoredItem {
        item_key: "cov05-browser|cov05.example".into(),
        app_key: "cov05-browser".into(),
        host_key: "cov05.example".into(),
        app_name: conn.app.clone(),
        exe: conn.exe.clone(),
        destination: conn.remote_host.clone(),
        remote_ip: conn.remote_ip.clone(),
        proto: "tcp".into(),
        ports: vec![443],
        country: "ZZ".into(),
        asn: "AS64500 COV05".into(),
        service: "https".into(),
        catalog_category: "web".into(),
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
        active_now: true,
        active_leaves_computer: true,
        active_outbound_initiation_observed: true,
        is_local: false,
        first_seen: 1_700_000_000,
        last_seen: 1_700_000_100,
        conn,
        result: scorecard::ScoreResult {
            rule_score: score,
            attention_score: score,
            band,
            hits: vec![scorecard::FactorHit {
                id: "COV05",
                points: score,
                text: "deterministic coverage fixture".into(),
                link: None,
                inactive: false,
            }],
            not_checked: Vec::new(),
            unusualness: None,
        },
        learning_status: "coverage fixture".into(),
        decision: -1,
        decision_source: None,
        mark_not_applied_text: String::new(),
        suggestion: "Review the deterministic fixture".into(),
        features: [0.0; scorecard::PREFERENCE_FEATURE_COUNT],
        context_facts: scorecard::ContextFacts::default(),
        history: vec![scorecard::ScoreHistoryPoint {
            day: 19_000,
            score,
            band,
        }],
    }
}

fn cov05_scorecard_result(run_id: u64) -> scorecard::ScorecardRunResult {
    let base = cov05_scorecard_item();
    let mut high = base.clone();
    high.item_key = "cov05-browser|high.cov05.example".into();
    high.host_key = "high.cov05.example".into();
    high.destination = "high.cov05.example".into();
    high.ports = vec![80, 443];
    high.catalog_entry_name = "cov05-browser".into();
    high.catalog_expected_domain_suffixes = vec!["cov05.example".into()];
    high.catalog_linked_service_domain_suffixes = Arc::new(vec!["cdn.cov05.example".into()]);
    high.catalog_protected_path = true;
    high.catalog_file_name_match = true;
    high.catalog_dual_use = true;
    high.catalog_install_folders = vec!["/usr/bin".into()];
    high.catalog_location_hint_count = 1;
    high.catalog_unresolved_location_hint_count = 1;
    high.catalog_background_class = "user-interactive".into();
    high.catalog_domain_purpose_tags = vec![catalog::CatalogDomainPurposeTag {
        domain_suffix: "cov05.example".into(),
        purpose: "content".into(),
        source_type: "coverage fixture".into(),
        source_ref: "cov05".into(),
    }];
    high.active_now = false;
    high.active_outbound_initiation_observed = false;
    high.result.rule_score = 85;
    high.result.attention_score = 85;
    high.result.band = scorecard::band(85);
    high.decision = 1;
    high.decision_source = Some(scorecard::ScorecardFeedbackSource::App);
    high.mark_not_applied_text = "decision changed after the fixture".into();

    let mut low = base.clone();
    low.item_key = "cov05-helper|lan.cov05.example".into();
    low.app_key = "cov05-helper".into();
    low.host_key = "lan.cov05.example".into();
    low.app_name = "cov05-helper".into();
    low.exe = String::new();
    low.destination = "lan.cov05.example".into();
    low.remote_ip = "192.0.2.99".into();
    low.proto = "udp".into();
    low.ports = vec![53];
    low.country.clear();
    low.asn.clear();
    low.service.clear();
    low.catalog_category.clear();
    low.active_leaves_computer = false;
    low.is_local = true;
    low.result.rule_score = 5;
    low.result.attention_score = 5;
    low.result.band = scorecard::band(5);
    low.result.hits.clear();
    low.decision = 0;

    let mut cloud = base.clone();
    cloud.item_key = "cov05-cloud|cloud.cov05.example".into();
    cloud.app_key = "cov05-cloud".into();
    cloud.host_key = "cloud.cov05.example".into();
    cloud.app_name = "cov05-cloud".into();
    cloud.exe = String::new();
    cloud.destination = "cloud.cov05.example".into();
    cloud.remote_ip = "2001:db8::53".into();
    cloud.service = "https".into();
    cloud.catalog_category = "cloud".into();
    cloud.active_now = true;
    cloud.active_outbound_initiation_observed = false;
    cloud.history.clear();

    scorecard::ScorecardRunResult {
        run_id,
        items: vec![base, high, low, cloud],
        low_count: 1,
        review_count: 2,
        high_count: 1,
        learning_enabled: true,
        learning_status: "coverage fixture".into(),
        generated_at: 1_700_000_100,
        resort: true,
    }
}

fn cov05_adjust(
    label: &str,
    target: &str,
    prefill: &[(&str, &str)],
    actions: &[&str],
) -> assistant::ui_glue::AssistantAdjustView {
    assistant::ui_glue::AssistantAdjustView {
        label: label.into(),
        target: target.into(),
        instruction: format!("Open {label} for deterministic review."),
        instruction_styled: format!("Open {label} for deterministic review."),
        prefill: prefill
            .iter()
            .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
            .collect(),
        actions: actions.iter().map(|action| (*action).to_string()).collect(),
        unavailable_reason: None,
    }
}

fn cov05_suggestion(
    id: &str,
    label: &str,
    action: assistant::suggest::AssistantSuggestionAction,
    app_wide: bool,
) -> assistant::suggest::AssistantSuggestionView {
    assistant::suggest::AssistantSuggestionView {
        id: id.into(),
        label: label.into(),
        consequence_label: "Consequence".into(),
        consequence: "Only the explicitly reviewed local action is prepared.".into(),
        consequence_styled: "Only the explicitly reviewed local action is prepared.".into(),
        action,
        app_wide,
    }
}

fn cov05_assistant_finding(
    index: usize,
    adjusts: Vec<assistant::ui_glue::AssistantAdjustView>,
    suggestions: Vec<assistant::suggest::AssistantSuggestionView>,
) -> assistant::ui_glue::AssistantFindingView {
    let mut mute_keys = BTreeSet::new();
    mute_keys.insert("cov05-browser".to_string());
    let stable_key = format!("PB-COV05{index:02}|app|cov05-browser");
    assistant::ui_glue::AssistantFindingView {
        finding_keys: vec![stable_key.clone()],
        stable_key,
        app_mute_key: Some("cov05-browser".into()),
        app_mute_keys: mute_keys,
        feedback_vote: None,
        feedback_mixed: false,
        severity_rank: 2,
        severity_label: "Review".into(),
        confidence_label: "High confidence".into(),
        title: format!("Coverage fixture case {index}"),
        context: "cov05-browser contacted cov05.example".into(),
        plain_words: "This deterministic fixture exercises the review panel.".into(),
        what_saw: "One outbound HTTPS connection was observed.".into(),
        why: "The fixture is intentionally unfamiliar.".into(),
        if_allowed_label: "If allowed".into(),
        if_allowed: "The fixture connection can continue.".into(),
        if_blocked_label: "If blocked".into(),
        if_blocked: "The fixture connection stops.".into(),
        if_ignored_label: "If ignored".into(),
        if_ignored: "No enforcement changes.".into(),
        steps_text: "Review the local evidence.".into(),
        plain_words_styled: "This deterministic fixture exercises the review panel.".into(),
        why_styled: "The fixture is intentionally unfamiliar.".into(),
        if_allowed_styled: "The fixture connection can continue.".into(),
        if_blocked_styled: "The fixture connection stops.".into(),
        if_ignored_styled: "No enforcement changes.".into(),
        steps_text_styled: "Review the local evidence.".into(),
        glossary_term_ids: Vec::new(),
        adjusts,
        suggestions,
        check_details_first: false,
    }
}

fn cov05_assistant_result() -> assistant::ui_glue::AssistantReviewResult {
    let suggestions = vec![
        cov05_suggestion(
            "adjust",
            "Open the reviewed control",
            assistant::suggest::AssistantSuggestionAction::Adjust(0),
            false,
        ),
        cov05_suggestion(
            "keep_watching",
            "Keep watching",
            assistant::suggest::AssistantSuggestionAction::KeepWatching,
            false,
        ),
        cov05_suggestion(
            "mute_app",
            "Mute for this app",
            assistant::suggest::AssistantSuggestionAction::MuteApp,
            true,
        ),
    ];
    let findings = vec![
        cov05_assistant_finding(
            0,
            vec![
                cov05_adjust(
                    "firewall draft",
                    "firewall_rule_editor",
                    &[
                        ("destination", "192.0.2.53"),
                        ("port", "443"),
                        ("protocol", "tcp"),
                        ("direction", "outbound"),
                        ("action", "block"),
                        ("app", "/usr/bin/cov05-browser"),
                        ("interface", "cov05if"),
                    ],
                    &["create_block_rule"],
                ),
                cov05_adjust(
                    "existing firewall rule",
                    "firewall_rule_editor",
                    &[("rule_id", "cov05-rule"), ("other_rule_id", "cov05-rule")],
                    &["edit_scope"],
                ),
                cov05_adjust(
                    "rule group assignment",
                    "firewall_rule_group_assignment",
                    &[],
                    &[],
                ),
            ],
            suggestions.clone(),
        ),
        cov05_assistant_finding(
            1,
            vec![
                cov05_adjust("expired rules", "firewall_rule_list_expired", &[], &[]),
                cov05_adjust("firewall controls", "firewall_control_settings", &[], &[]),
                cov05_adjust(
                    "default policy",
                    "firewall_default_policy_settings",
                    &[("direction", "outbound")],
                    &[],
                ),
            ],
            suggestions.clone(),
        ),
        cov05_assistant_finding(
            2,
            vec![
                cov05_adjust(
                    "service status",
                    "firewall_service_status_settings",
                    &[],
                    &[],
                ),
                cov05_adjust(
                    "forwarded device rule",
                    "forwarded_device_rule_editor",
                    &[
                        ("device_id", "cov05-device"),
                        ("device_name", "Coverage router"),
                        ("address", "192.0.2.99"),
                        ("mac", "02:00:00:00:00:99"),
                        ("interface", "cov05if"),
                    ],
                    &["quarantine_device"],
                ),
                cov05_adjust(
                    "adblock allow list",
                    "adblock_allow_list",
                    &[("domain", "trusted.cov05.example")],
                    &["add_allow_entry"],
                ),
            ],
            suggestions.clone(),
        ),
        cov05_assistant_finding(
            3,
            vec![
                cov05_adjust(
                    "adblock block list",
                    "adblock_custom_block_list",
                    &[("domain", "bad.cov05.example")],
                    &["add_block_entry"],
                ),
                cov05_adjust(
                    "adblock list settings",
                    "adblock_list_settings",
                    &[("list_id", "999"), ("list_name", "COV05 missing list")],
                    &[],
                ),
                cov05_adjust(
                    "adblock list settings by name",
                    "adblock_list_settings",
                    &[("list_name", "COV05 list")],
                    &[],
                ),
                cov05_adjust(
                    "DNS bypass settings",
                    "dns_bypass_settings",
                    &[("resolver", "192.0.2.53"), ("app", "cov05-browser")],
                    &[],
                ),
            ],
            suggestions.clone(),
        ),
        cov05_assistant_finding(
            4,
            vec![
                cov05_adjust(
                    "encrypted DNS settings",
                    "encrypted_dns_settings",
                    &[("resolver", "192.0.2.53")],
                    &[],
                ),
                cov05_adjust(
                    "resolver settings",
                    "resolver_settings",
                    &[("resolver", "192.0.2.53")],
                    &[],
                ),
                cov05_adjust(
                    "TLS exclusions",
                    "tls_inspection_exclusions",
                    &[("domain", "exclude.cov05.example")],
                    &[],
                ),
            ],
            suggestions.clone(),
        ),
        cov05_assistant_finding(
            5,
            vec![
                cov05_adjust("TLS settings", "tls_inspection_settings", &[], &[]),
                cov05_adjust(
                    "network device details",
                    "network_device_details",
                    &[("device_id", "cov05-device")],
                    &["name_device"],
                ),
                cov05_adjust(
                    "network highlights",
                    "network_graph_highlight_devices",
                    &[("device_id", "cov05-device")],
                    &[],
                ),
            ],
            suggestions.clone(),
        ),
        cov05_assistant_finding(
            6,
            vec![
                cov05_adjust(
                    "scorecard details",
                    "scorecard_details",
                    &[("item_key", "cov05-browser|cov05.example")],
                    &[],
                ),
                cov05_adjust(
                    "application details",
                    "app_details",
                    &[("app", "cov05-browser")],
                    &[],
                ),
                cov05_adjust(
                    "assistant sensitivity",
                    "assistant_settings",
                    &[],
                    &["edit_sensitivity"],
                ),
            ],
            suggestions.clone(),
        ),
        cov05_assistant_finding(
            7,
            vec![
                cov05_adjust(
                    "assistant finding group",
                    "assistant_settings",
                    &[("group", "Rules")],
                    &["edit_assistant_group"],
                ),
                cov05_adjust(
                    "muted applications",
                    "assistant_settings",
                    &[],
                    &["review_muted_applications"],
                ),
                cov05_adjust(
                    "application mute",
                    "assistant_settings",
                    &[("app", "cov05-browser")],
                    &["mute_application"],
                ),
            ],
            suggestions,
        ),
    ];
    let findings = {
        let mut findings = findings;
        findings.push(cov05_assistant_finding(
            8,
            vec![
                cov05_adjust(
                    "unresolved forwarded device rule",
                    "forwarded_device_rule_editor",
                    &[
                        ("device_id", "cov05-missing-device"),
                        ("device_name", "Missing device"),
                        ("address", "198.51.100.77"),
                        ("mac", "02:00:00:00:00:77"),
                        ("interface", "cov05if"),
                    ],
                    &[],
                ),
                cov05_adjust(
                    "application DNS bypass settings",
                    "dns_bypass_settings",
                    &[("app", "cov05-browser")],
                    &[],
                ),
                cov05_adjust(
                    "unresolved network device details",
                    "network_device_details",
                    &[("device_id", "cov05-missing-device")],
                    &[],
                ),
            ],
            Vec::new(),
        ));
        findings
    };
    let finding_count = findings.len();
    assistant::ui_glue::AssistantReviewResult {
        trigger: assistant::ui_glue::AssistantReviewTrigger::Manual,
        started_unix_ms: 1_700_000_100_000,
        finished_unix_ms: 1_700_000_100_100,
        findings,
        item_findings: BTreeMap::new(),
        device_findings: BTreeMap::new(),
        active_findings: finding_count,
        total_findings: finding_count,
        dismissed_findings: 0,
        retained_findings: finding_count,
        total_cases: finding_count,
        unavailable_sources: Vec::new(),
        errors: Vec::new(),
    }
}

fn cov05_firewall_status() -> snm_core::FirewallDaemonStatus {
    let rule = snm_core::FirewallRule {
        id: "cov05-rule".into(),
        enabled: true,
        action: snm_core::RuleAction::Allow,
        direction: snm_core::RuleDirection::Outbound,
        program: Some("/usr/bin/cov05-browser".into()),
        remote_host: Some("cov05.example".into()),
        remote_ports: vec![snm_core::PortRange::single(443)],
        protocol: Some("tcp".into()),
        group: "User rules".into(),
        note: "coverage fixture".into(),
        created_unix_ms: 1_700_000_000_000,
        hit_count: 3,
        last_hit_unix_ms: 1_700_000_100_000,
        ..Default::default()
    };
    let mut status = snm_core::FirewallDaemonStatus {
        enabled: true,
        active: true,
        backend: "linux-nftables".into(),
        input_policy: "drop".into(),
        mode: "silent_allow".into(),
        prompt_fail_open: true,
        prompt_timeout_seconds: 30,
        rule_count: 1,
        inbound_service_count: 1,
        pending_confirmation: true,
        pending_seconds_remaining: 42,
        forwarding_detected: true,
        threat_firewall_enabled: true,
        threat_firewall_active: true,
        threat_firewall_indicators: 2,
        threat_firewall_domain_indicators: 1,
        threat_firewall_domains: 1,
        dns_bypass_enabled: true,
        dns_bypass_active: false,
        dns_bypass_exceptions: 1,
        last_error: String::new(),
        ..Default::default()
    };
    status.inbound_services = snm_core::inbound_service_presets()
        .into_iter()
        .take(1)
        .collect();
    status.inbound_services.push(snm_core::InboundService {
        id: "custom-cov05-service".into(),
        name: "COV05 dual service".into(),
        enabled: true,
        ports: vec![snm_core::PortRange {
            start: 443,
            end: 8443,
        }],
        protocol: "tcp_udp".into(),
        source: snm_core::InboundSource::Cidr {
            cidr: "192.168.99.0/24".into(),
        },
        interface: Some("cov05if".into()),
    });
    let mut any_rule = snm_core::FirewallRule {
        id: "cov05-any-rule".into(),
        enabled: false,
        action: snm_core::RuleAction::Reject,
        direction: snm_core::RuleDirection::Both,
        group: "Extra rules".into(),
        note: "coverage fallback row".into(),
        ..Default::default()
    };
    any_rule.user = Some("cov05-user".into());
    any_rule.lifetime = snm_core::RuleLifetime::UntilReboot;
    let mut script_rule = rule.clone();
    script_rule.id = "cov05-script-rule".into();
    script_rule.program = Some("/usr/bin/cov05-interpreter".into());
    script_rule.program_script = Some("/opt/cov05/script.py".into());
    script_rule.program_script_sha256 = Some("cov05-script-sha256".into());
    script_rule.program_sha256 = Some("cov05-program-sha256".into());
    script_rule.group = "Extra rules".into();
    status.rules = vec![rule, any_rule, script_rule];
    status.rule_count = status.rules.len();
    status.inbound_service_count = status.inbound_services.len();
    status.rule_groups = vec![
        snm_core::FirewallRuleGroup {
            name: "User rules".into(),
            enabled: true,
            built_in: false,
            protected: false,
            note: "coverage fixture".into(),
        },
        snm_core::FirewallRuleGroup {
            name: "Extra rules".into(),
            enabled: false,
            built_in: false,
            protected: false,
            note: "coverage fixture".into(),
        },
        snm_core::FirewallRuleGroup {
            name: "System updates".into(),
            enabled: true,
            built_in: true,
            protected: true,
            note: "coverage built-in fixture".into(),
        },
    ];
    let outbound_blocked = snm_core::FirewallBlockedConnection {
        id: "cov05-blocked".into(),
        time_unix_ms: 1_700_000_100_000,
        process_name: "cov05-browser".into(),
        pid: Some(4242),
        process_path: Some("/usr/bin/cov05-browser".into()),
        source: "192.0.2.2".into(),
        source_port: Some(40_000),
        destination: "cov05.example".into(),
        destination_port: Some(443),
        protocol: "tcp".into(),
        direction: "outbound".into(),
        rule_id: Some("cov05-rule".into()),
        reason: "coverage fixture".into(),
        decision_source: "rule".into(),
        decision_kind: "rule".into(),
        decision_subject: "cov05-rule".into(),
        decision_rule_action: "block".into(),
        decision_rule_group: "User rules".into(),
        count: 1,
    };
    let mut inbound_blocked = outbound_blocked.clone();
    inbound_blocked.id = "cov05-inbound-blocked".into();
    inbound_blocked.direction = "inbound".into();
    inbound_blocked.pid = None;
    inbound_blocked.process_path = None;
    inbound_blocked.decision_kind = "input-policy".into();
    inbound_blocked.decision_subject = "drop".into();
    let mut forwarded_blocked = outbound_blocked.clone();
    forwarded_blocked.id = "cov05-forwarded-blocked".into();
    forwarded_blocked.direction = "forwarded".into();
    forwarded_blocked.source = "192.168.99.20".into();
    forwarded_blocked.destination = "192.0.2.53".into();
    forwarded_blocked.decision_kind = "threat-indicator".into();
    forwarded_blocked.decision_subject = "ip:192.0.2.53".into();
    status.blocked = vec![outbound_blocked, inbound_blocked, forwarded_blocked];
    status.threat_indicator_hits = vec![snm_core::ThreatIndicatorHit {
        kind: "ip".into(),
        value: "192.0.2.53".into(),
        count: 1,
        last_unix_ms: 1_700_000_100_000,
    }];
    status.new_forwarded_devices = vec![snm_core::ForwardedDeviceObservation {
        address: "192.0.2.99".into(),
        family: "ipv4".into(),
        first_seen_unix_ms: 1_700_000_100_000,
    }];
    status.forwarded_device_rule_events = vec!["coverage forwarded-device event".into()];
    status.forwarding = snm_core::FirewallForwardingConfig {
        enabled: true,
        policy: snm_core::ForwardingPolicy::Drop,
        zones: vec![snm_core::ForwardingZone {
            id: "cov05-zone".into(),
            name: "COV05 zone".into(),
            enabled: true,
            interfaces: vec!["cov05if".into()],
            note: "coverage fixture".into(),
        }],
        device_rules: vec![snm_core::ForwardedDeviceRule {
            id: "cov05-device-rule".into(),
            device_ref: "ip:192.0.2.99".into(),
            label: "COV05 device".into(),
            device_mac: None,
            device_ips: vec!["192.0.2.99".into()],
            match_by: snm_core::ForwardedDeviceMatchBy::Ip,
            direction: snm_core::ForwardedDeviceRuleDirection::Both,
            action: snm_core::ForwardedDeviceRuleAction::Allow,
            destination: Some("192.0.2.53".into()),
            protocol: Some("tcp".into()),
            remote_ports: vec![snm_core::PortRange::single(443)],
            interface: Some("cov05if".into()),
            zone_id: Some("cov05-zone".into()),
            group: "Devices".into(),
            expiry: snm_core::ForwardedDeviceRuleExpiry::Never,
            enabled: true,
            created_by: "cov05".into(),
            created_unix_ms: 1_700_000_000_000,
            note: "coverage fixture".into(),
            hit_count: 1,
            last_hit_unix_ms: 1_700_000_100_000,
        }],
    };
    status.forwarding_traffic = snm_core::FirewallForwardingTrafficStatus {
        available: true,
        sample_pending: false,
        detail: "coverage fixture".into(),
        scanned_unix_ms: 1_700_000_100_000,
        zone_counters: vec![snm_core::ForwardingZoneTrafficCounter {
            zone_id: "cov05-zone".into(),
            ingress_packets: 4,
            ingress_bytes: 2048,
            egress_packets: 3,
            egress_bytes: 1024,
        }],
        top_talkers: vec![snm_core::ForwardedDeviceTrafficCounter {
            address: "192.0.2.99".into(),
            family: "ipv4".into(),
            packets: 4,
            bytes: 2048,
            expires_seconds: 300,
        }],
        tracked_devices: 1,
        top_talker_limit: 16,
        top_talker_idle_timeout_seconds: 300,
        top_talker_set_limit_per_family: 128,
        top_talker_set_full: false,
        observed_device_keys: vec!["192.0.2.99".into()],
    };
    status.external_firewall = snm_core::ExternalFirewallReport {
        objects: vec![snm_core::ExternalFirewallObject {
            implementation: "nftables".into(),
            kind: "forwarding".into(),
            object: "cov05-object".into(),
            detail: "coverage fixture".into(),
        }],
        flowtables: vec![snm_core::NftFlowtableOffload {
            family: "inet".into(),
            table: "filter".into(),
            name: "cov05-flowtable".into(),
            devices: vec!["cov05if".into()],
            forward_chains: vec!["forward".into()],
        }],
        truncated: false,
    };
    status.lan_dns = snm_core::LanDnsRuntimeStatus {
        config: snm_core::LanDnsConfig {
            enabled: true,
            interface: "cov05if".into(),
            listen_address: "192.168.99.2".into(),
            allowed_subnets: vec!["192.168.99.0/24".into()],
        },
        active: true,
        bound_addresses: vec!["192.168.99.2:53".into()],
        detail: "coverage fixture".into(),
    };
    status
}

fn cov05_tls_status() -> snm_core::TlsInspectionStatus {
    snm_core::TlsInspectionStatus {
        config: snm_core::TlsInspectionConfig {
            enabled: true,
            fail_closed: true,
            store_headers: true,
            proxy_port: 8443,
            transparent_enabled: true,
            quic_mode: snm_core::TlsQuicMode::Block,
            scope: vec![
                snm_core::TlsInspectionScopeEntry {
                    id: "ui-domain-cov05".into(),
                    enabled: true,
                    kind: snm_core::TlsInspectionScopeKind::Domain,
                    action: snm_core::TlsInspectionAction::Inspect,
                    value: "ui.cov05.example".into(),
                    application_script: None,
                    application_script_sha256: None,
                    application_sha256: None,
                    ports: vec![snm_core::PortRange::single(443)],
                    note: "coverage UI domain scope".into(),
                },
                snm_core::TlsInspectionScopeEntry {
                    id: "ui-app-cov05".into(),
                    enabled: true,
                    kind: snm_core::TlsInspectionScopeKind::Application,
                    action: snm_core::TlsInspectionAction::Inspect,
                    value: "/usr/bin/cov05-browser".into(),
                    application_script: Some("/opt/cov05/script.py".into()),
                    application_script_sha256: None,
                    application_sha256: None,
                    ports: vec![snm_core::PortRange::single(443)],
                    note: "coverage UI application scope".into(),
                },
                snm_core::TlsInspectionScopeEntry {
                    id: "cov05-domain".into(),
                    enabled: true,
                    kind: snm_core::TlsInspectionScopeKind::Domain,
                    action: snm_core::TlsInspectionAction::Inspect,
                    value: "cov05.example".into(),
                    application_script: None,
                    application_script_sha256: None,
                    application_sha256: None,
                    ports: vec![snm_core::PortRange::single(443)],
                    note: "coverage domain scope".into(),
                },
                snm_core::TlsInspectionScopeEntry {
                    id: "cov05-application".into(),
                    enabled: true,
                    kind: snm_core::TlsInspectionScopeKind::Application,
                    action: snm_core::TlsInspectionAction::PassThrough,
                    value: "/usr/bin/cov05-browser".into(),
                    application_script: None,
                    application_script_sha256: None,
                    application_sha256: None,
                    ports: Vec::new(),
                    note: "coverage application scope".into(),
                },
            ],
            extra_never_intercept: vec!["never.cov05.example".into()],
            expert_never_intercept_override: true,
            removed_default_never_intercept: vec!["removed.cov05.example".into()],
            forwarded_devices: vec!["192.0.2.99".into()],
            lan_proxy: snm_core::TlsLanProxyConfig {
                enabled: true,
                port: 8444,
                bindings: vec![snm_core::TlsLanProxyBinding {
                    interface: "cov05if".into(),
                    address: "192.168.99.2".into(),
                }],
                allowed_sources: vec!["192.168.99.0/24".into()],
                block_udp443_fallback: true,
                exposure_acknowledged: true,
            },
        },
        implementation_available: true,
        enabled: true,
        proxy_running: true,
        proxy_endpoint: "127.0.0.1:8443".into(),
        transparent_active: true,
        forwarded_active: true,
        lan_proxy_endpoints: vec!["cov05if 192.168.99.2:8444".into()],
        lan_proxy_status: "coverage LAN proxy active".into(),
        lan_proxy_rejected_total: 1,
        lan_proxy_udp443_fallback_active: true,
        ca_present: true,
        ca_subject: "COV05 test CA".into(),
        ca_created_unix_ms: 1_700_000_000_000,
        ca_expires_unix_ms: 1_800_000_000_000,
        ca_days_remaining: 90,
        active_inspected_connections: 1,
        inspected_total: 2,
        passed_through_total: 1,
        blocked_total: 1,
        never_intercept_total: 1,
        http_requests_total: 2,
        http_blocked_total: 1,
        quic_packets_queued: 2,
        quic_flows_allowed: 1,
        quic_flows_blocked: 1,
        quic_packets_dropped: 1,
        recent_http: vec![snm_core::TlsHttpMetadataEntry {
            time_unix_ms: 1_700_000_100_000,
            connect_host: "cov05.example".into(),
            method: "GET".into(),
            host: "cov05.example".into(),
            target: "/".into(),
            decision: "inspected".into(),
            detail: "coverage fixture".into(),
            headers: "user-agent: cov05".into(),
        }],
        recent_flows: vec![snm_core::TlsFlowDecision {
            remote: "192.0.2.53:443".into(),
            host: "cov05.example".into(),
            ..Default::default()
        }],
        last_error: String::new(),
    }
}

fn cov05_firewall_prompt() -> snm_core::FirewallPrompt {
    snm_core::FirewallPrompt {
        id: "cov05-prompt".into(),
        flow_key: "cov05-flow".into(),
        process_name: "cov05-browser".into(),
        pid: Some(4242),
        parent_name: Some("cov05-parent".into()),
        process_path: Some("/usr/bin/cov05-browser".into()),
        process_sha256: None,
        process_script_path: None,
        process_script_sha256: None,
        user: Some("cov05-user".into()),
        destination: "cov05.example".into(),
        destination_port: Some(443),
        protocol: "tcp".into(),
        interface: Some("cov05if".into()),
        created_unix_ms: 1_700_000_100_000,
        expires_unix_ms: 1_700_000_130_000,
        detail: "Program changed coverage fixture".into(),
    }
}

fn cov05_sparse_firewall_prompt() -> snm_core::FirewallPrompt {
    snm_core::FirewallPrompt {
        id: "cov05-sparse-prompt".into(),
        flow_key: "cov05-sparse-flow".into(),
        process_name: "cov05-unknown".into(),
        pid: None,
        parent_name: None,
        process_path: None,
        process_sha256: None,
        process_script_path: None,
        process_script_sha256: None,
        user: None,
        destination: "192.0.2.53".into(),
        destination_port: None,
        protocol: "udp".into(),
        interface: None,
        created_unix_ms: 1_700_000_100_000,
        expires_unix_ms: 1_700_000_130_000,
        detail: "coverage sparse fixture".into(),
    }
}

fn cov05_adblock_status() -> snm_core::AdblockStatus {
    snm_core::AdblockStatus {
        enabled: true,
        resolver_running: true,
        paused_until_unix_ms: 0,
        listen_port: 53,
        bound_addresses: vec!["127.0.0.1".into()],
        upstreams: vec!["192.0.2.1".into()],
        blocked_answer: "zero".into(),
        query_log_mode: "blocked".into(),
        encrypted_dns: snm_core::EncryptedDnsConfig {
            enabled: true,
            protocol: snm_core::EncryptedDnsProtocol::Tls,
            servers: vec![snm_core::EncryptedDnsServer {
                name: "COV05 resolver".into(),
                server_name: "dns.cov05.example".into(),
                address: "192.0.2.53:853".parse().expect("COV05 resolver address"),
                path: "/dns-query".into(),
            }],
            failover_timeout_ms: 1500,
            exceptions: vec!["exception.cov05.example".into()],
            allow_plain_fallback: true,
            captive_portal_until_unix_ms: 1_700_000_100_000,
        },
        encrypted_dns_status: snm_core::EncryptedDnsRuntimeStatus {
            active: true,
            last_server: "COV05 resolver".into(),
            last_protocol: "tls".into(),
            last_latency_ms: 20,
            encrypted_queries_total: 8,
            encrypted_failures_total: 1,
            plain_fallback_total: 1,
            last_error: "coverage fixture".into(),
        },
        lan_dns: snm_core::LanDnsRuntimeStatus {
            config: snm_core::LanDnsConfig {
                enabled: true,
                interface: "cov05if".into(),
                listen_address: "192.168.99.2".into(),
                allowed_subnets: vec!["192.168.99.0/24".into()],
            },
            active: true,
            bound_addresses: vec!["192.168.99.2:53".into()],
            detail: "coverage fixture".into(),
        },
        domain_rule_count: 2,
        network_rule_count: 1,
        unsupported_lines: 0,
        lists: vec![snm_core::AdblockListInfo {
            list_id: 1,
            name: "COV05 list".into(),
            license: "CC0".into(),
            category: "Malware".into(),
            enabled: true,
            url: Some("https://example.invalid/cov05.txt".into()),
            domain_rules: 2,
            network_rules: 1,
            unsupported_lines: 0,
            updated_unix_ms: 1_700_000_000_000,
        }],
        stats: snm_core::AdblockStats {
            queries_total: 10,
            blocked_total: 4,
            forwarded_total: 6,
            upstream_errors_total: 0,
            dropped_overload_total: 0,
            active_unique_domains: 3,
        },
        recent_queries: vec![
            snm_core::AdblockQueryLogEntry {
                time_unix_ms: 1_700_000_100_000,
                name: "ads.cov05.example".into(),
                query_type: "A".into(),
                result: "blocked".into(),
                matched_pattern: Some("||ads.cov05.example^".into()),
                list_id: Some(1),
                client_addr: Some("127.0.0.1:53000".into()),
                client_pid: Some(4242),
                client_process_name: Some("cov05-browser".into()),
                client_exe: Some("/usr/bin/cov05-browser".into()),
            },
            snm_core::AdblockQueryLogEntry {
                time_unix_ms: 1_700_000_101_000,
                name: "malware.cov05.example".into(),
                query_type: "A".into(),
                result: "blocked".into(),
                matched_pattern: Some("||malware.cov05.example^".into()),
                list_id: Some(1),
                client_addr: Some("127.0.0.1:53001".into()),
                client_pid: Some(4243),
                client_process_name: Some("firefox".into()),
                client_exe: Some("/usr/bin/firefox".into()),
            },
            snm_core::AdblockQueryLogEntry {
                time_unix_ms: 1_700_000_102_000,
                name: "forwarded.cov05.example".into(),
                query_type: "AAAA".into(),
                result: "forwarded".into(),
                matched_pattern: None,
                list_id: None,
                client_addr: None,
                client_pid: None,
                client_process_name: None,
                client_exe: None,
            },
        ],
        personal_allow_content: "allow.cov05.example".into(),
        personal_block_content: "block.cov05.example".into(),
        last_error: None,
    }
}

static COV05_LOOPBACK_BASE: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// Deterministic in-process HTTP server on loopback. The offline fixture
/// blocks external downloads but deliberately keeps loopback reachable so the
/// production HTTP response/header/cache path runs against fixed content.
fn start_cov05_loopback_http() -> &'static str {
    COV05_LOOPBACK_BASE.get_or_init(|| {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")
            .expect("COV05 loopback HTTP listener binds");
        let port = listener
            .local_addr()
            .expect("COV05 loopback listener address")
            .port();
        std::thread::Builder::new()
            .name("cov05-loopback-http".into())
            .spawn(move || {
                while let Ok((mut stream, _)) = listener.accept() {
                    use std::io::{Read as _, Write as _};
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut buffer = [0u8; 4096];
                    let mut request = Vec::new();
                    loop {
                        match stream.read(&mut buffer) {
                            Ok(0) | Err(_) => break,
                            Ok(read) => {
                                request.extend_from_slice(&buffer[..read]);
                                let header_end = request.len() >= 4
                                    && request[request.len() - 4..].last() == Some(&b'\n')
                                    && String::from_utf8_lossy(&request).contains("\r\n\r\n");
                                if header_end || request.len() > 16_384 {
                                    break;
                                }
                            }
                        }
                    }
                    let request_text = String::from_utf8_lossy(&request);
                    let path = request_text.split_whitespace().nth(1).unwrap_or("/");
                    let (status, body) = if path.starts_with("/adblock") {
                        (
                            "200 OK",
                            "||download-ads.cov05.example^\n0.0.0.0 download-tracker.cov05.example\n"
                                .to_string(),
                        )
                    } else {
                        (
                            "200 OK",
                            "download-indicator.cov05.example\n192.0.2.111\n".to_string(),
                        )
                    };
                    let response = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nContent-Type: text/plain\r\nETag: \"cov05-etag\"\r\nLast-Modified: Wed, 01 Jan 2025 00:00:00 GMT\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(response.as_bytes());
                    let _ = stream.flush();
                }
            })
            .expect("COV05 loopback HTTP thread spawns");
        format!("http://127.0.0.1:{port}")
    })
}

fn cov05_loopback_url(path: &str) -> String {
    format!("{}{}", start_cov05_loopback_http(), path)
}

fn send_cov05_message<T>(app: &AppWindow, sender: &Sender<T>, message: T) {
    let mut message = message;
    for _ in 0..64 {
        match sender.try_send(message) {
            Ok(()) => return,
            Err(crossbeam_channel::TrySendError::Full(returned)) => {
                message = returned;
                app.invoke_ui_wakeup();
            }
            Err(crossbeam_channel::TrySendError::Disconnected(_)) => {
                panic!("COV05 UI event channel disconnected")
            }
        }
    }
    panic!("COV05 UI event channel stayed full after repeated drains");
}

fn pump_cov05_headless_events() -> usize {
    slint::platform::update_timers_and_animations();
    let mut pumped = 0usize;
    for _ in 0..64 {
        let events = std::mem::take(
            &mut *HEADLESS_EVENTS
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        );
        if events.is_empty() {
            break;
        }
        pumped += events.len();
        for event in events {
            event();
        }
    }
    pumped
}

fn cov05_action(app: &AppWindow, action: impl FnOnce()) {
    drain_cov05_ui(app);
    action();
    std::thread::sleep(Duration::from_millis(2));
    drain_cov05_ui(app);
}

fn drain_cov05_ui(app: &AppWindow) {
    // The real application interleaves user callbacks with event-loop delivery.
    // This harness deliberately performs that interleaving manually: draining
    // the UI receivers lets bounded forwarder/source channels make progress
    // before the next synthetic callback instead of reproducing an artificial
    // producer/consumer deadlock that a real event loop would service.
    let mut idle_rounds = 0usize;
    for _ in 0..12 {
        app.invoke_ui_wakeup();
        if pump_cov05_headless_events() == 0 {
            idle_rounds += 1;
            if idle_rounds == 3 {
                break;
            }
        } else {
            idle_rounds = 0;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

pub(crate) struct Cov05WorkerChannels {
    pub(crate) snapshot_event_tx: Sender<Snapshot>,
    pub(crate) security_event_tx: Sender<(String, Result<String, String>)>,
    pub(crate) adblock_event_tx: Sender<AdblockUiMessage>,
    pub(crate) firewall_event_tx: Sender<FirewallUiMessage>,
    pub(crate) geo_event_tx: Sender<Result<String, String>>,
    pub(crate) scorecard_event_tx: Sender<scorecard::ScorecardRunResult>,
    pub(crate) assistant_event_tx: Sender<assistant::ui_glue::AssistantReviewResult>,
    pub(crate) catalog_event_tx: Sender<catalog::Catalog>,
    pub(crate) blacklist_snapshot_event_tx: Sender<BlacklistSnapshot>,
    pub(crate) network_graph_layout_event_tx: Sender<network::graph::GraphLayoutResult>,
    pub(crate) identity_result_event_tx: Sender<IdentityResolutionResult>,
    pub(crate) metadata_result_event_tx: Sender<app_metadata::MetadataReadResult>,
}

fn queue_cov05_worker_messages(
    app: &AppWindow,
    channels: &Cov05WorkerChannels,
    scorecard_run_id: u64,
) {
    let Cov05WorkerChannels {
        snapshot_event_tx,
        security_event_tx,
        adblock_event_tx,
        firewall_event_tx,
        geo_event_tx,
        scorecard_event_tx,
        assistant_event_tx,
        catalog_event_tx,
        blacklist_snapshot_event_tx,
        network_graph_layout_event_tx,
        identity_result_event_tx,
        metadata_result_event_tx,
    } = channels;
    tray::TRAY_PANEL_OPEN.store(true, Ordering::Relaxed);
    send_cov05_message(app, catalog_event_tx, catalog::Catalog::load());
    send_cov05_message(app, blacklist_snapshot_event_tx, cov05_blacklist_snapshot());
    send_cov05_message(app, snapshot_event_tx, cov05_snapshot());
    send_cov05_message(
        app,
        security_event_tx,
        (
            "https://example.invalid/cov05-feed.txt".into(),
            Ok("cov05.example\n192.0.2.53\n".into()),
        ),
    );
    send_cov05_message(
        app,
        security_event_tx,
        (
            "https://example.invalid/cov05-error.txt".into(),
            Err("deterministic offline failure".into()),
        ),
    );
    send_cov05_message(
        app,
        geo_event_tx,
        Ok("deterministic offline GeoIP load fixture".into()),
    );
    send_cov05_message(
        app,
        geo_event_tx,
        Err("deterministic offline geo fixture".into()),
    );
    send_cov05_message(
        app,
        scorecard_event_tx,
        cov05_scorecard_result(scorecard_run_id),
    );
    send_cov05_message(app, assistant_event_tx, cov05_assistant_result());
    send_cov05_message(
        app,
        network_graph_layout_event_tx,
        network::graph::GraphLayoutResult {
            revision: 1,
            nodes: vec![
                network::graph::GraphLayoutNode {
                    id: "this-computer".into(),
                    x: 0.0,
                    y: 0.0,
                    this_computer: true,
                    ..Default::default()
                },
                network::graph::GraphLayoutNode {
                    id: "ip:192.0.2.99".into(),
                    x: 120.0,
                    y: 0.0,
                    cluster: "LAN".into(),
                    ..Default::default()
                },
                network::graph::GraphLayoutNode {
                    id: "ip:192.0.2.1".into(),
                    x: 240.0,
                    y: 0.0,
                    cluster: "LAN".into(),
                    ..Default::default()
                },
            ],
            truncated_devices: 0,
        },
    );
    send_cov05_message(
        app,
        identity_result_event_tx,
        IdentityResolutionResult {
            key: "cov05-connection".into(),
            identity: identify::ItemIdentity {
                pid: 4242,
                app_name: "cov05-browser".into(),
                exe_path: "/usr/bin/cov05-browser".into(),
                exe_name: "cov05-browser".into(),
                publisher: "COV05 publisher".into(),
                enriched: true,
                ..Default::default()
            },
        },
    );
    send_cov05_message(
        app,
        metadata_result_event_tx,
        app_metadata::MetadataReadResult {
            path: "/usr/bin/cov05-browser".into(),
            metadata: Some(app_metadata::AppMetadata {
                display_name: "COV05 Browser".into(),
                publisher: "COV05 publisher".into(),
                version: "1.0".into(),
                description: "deterministic coverage fixture".into(),
                copyright: String::new(),
                category_hint: "network".into(),
                origin: app_metadata::AppMetadataOrigin::LinuxDesktop,
            }),
        },
    );

    send_cov05_message(app, firewall_event_tx, FirewallUiMessage::AskModeEnabled);
    send_cov05_message(
        app,
        firewall_event_tx,
        FirewallUiMessage::Status(Err("deterministic firewall status failure".into())),
    );
    send_cov05_message(
        app,
        firewall_event_tx,
        FirewallUiMessage::TlsStatus(Err("deterministic TLS status failure".into())),
    );
    let firewall_status = cov05_firewall_status();
    send_cov05_message(
        app,
        firewall_event_tx,
        FirewallUiMessage::Status(Ok(Box::new(firewall_status))),
    );
    send_cov05_message(
        app,
        firewall_event_tx,
        FirewallUiMessage::TlsStatus(Ok(Box::new(cov05_tls_status()))),
    );
    send_cov05_message(
        app,
        firewall_event_tx,
        FirewallUiMessage::ThreatSyncError("deterministic threat sync fixture".into()),
    );
    send_cov05_message(
        app,
        firewall_event_tx,
        FirewallUiMessage::DnsBypassSyncError("deterministic DNS sync fixture".into()),
    );
    send_cov05_message(
        app,
        firewall_event_tx,
        FirewallUiMessage::ListenSockets(vec![firewall_ui::FirewallListenSocket {
            key: "tcp:8080".into(),
            endpoint: "127.0.0.1:8080".into(),
            process: "cov05-browser".into(),
            detail: "coverage fixture".into(),
            pid: 4242,
            process_name: "cov05-browser".into(),
            process_path: "/usr/bin/cov05-browser".into(),
        }]),
    );
    tray::TRAY_PANEL_OPEN.store(false, Ordering::SeqCst);
    send_cov05_message(
        app,
        firewall_event_tx,
        FirewallUiMessage::Prompts(vec![
            cov05_sparse_firewall_prompt(),
            cov05_firewall_prompt(),
        ]),
    );
    drain_cov05_ui(app);
    tray::TRAY_PANEL_OPEN.store(true, Ordering::SeqCst);
    send_cov05_message(
        app,
        firewall_event_tx,
        FirewallUiMessage::Prompts(vec![cov05_sparse_firewall_prompt()]),
    );
    drain_cov05_ui(app);
    tray::TRAY_PANEL_OPEN.store(false, Ordering::SeqCst);
    send_cov05_message(
        app,
        firewall_event_tx,
        FirewallUiMessage::Prompts(vec![cov05_firewall_prompt()]),
    );
    drain_cov05_ui(app);
    tray::TRAY_PANEL_OPEN.store(true, Ordering::SeqCst);
    send_cov05_message(
        app,
        firewall_event_tx,
        FirewallUiMessage::Prompts(vec![cov05_firewall_prompt()]),
    );
    drain_cov05_ui(app);
    tray::TRAY_PANEL_OPEN.store(false, Ordering::SeqCst);
    let mut catalog_prompt = cov05_firewall_prompt();
    catalog_prompt.id = "cov05-catalog-prompt".into();
    catalog_prompt.flow_key = "cov05-catalog-flow".into();
    catalog_prompt.process_name = "firefox".into();
    catalog_prompt.process_path = Some("/usr/bin/firefox".into());
    catalog_prompt.destination = "firefox.com".into();
    catalog_prompt.detail = "catalog prompt coverage fixture".into();
    send_cov05_message(
        app,
        firewall_event_tx,
        FirewallUiMessage::Prompts(vec![catalog_prompt]),
    );
    drain_cov05_ui(app);
    send_cov05_message(
        app,
        firewall_event_tx,
        FirewallUiMessage::Notice("deterministic firewall notice".into()),
    );
    send_cov05_message(
        app,
        firewall_event_tx,
        FirewallUiMessage::CustomServiceAdded,
    );
    send_cov05_message(app, firewall_event_tx, FirewallUiMessage::RuleSaved);
    send_cov05_message(
        app,
        firewall_event_tx,
        FirewallUiMessage::ForwardingZoneSaved,
    );
    send_cov05_message(app, firewall_event_tx, FirewallUiMessage::DeviceRuleSaved);
    send_cov05_message(app, firewall_event_tx, FirewallUiMessage::LanDnsSaved);

    send_cov05_message(
        app,
        adblock_event_tx,
        AdblockUiMessage::Status(Err("deterministic adblock status failure".into())),
    );
    send_cov05_message(
        app,
        adblock_event_tx,
        AdblockUiMessage::Status(Ok(Box::new(cov05_adblock_status()))),
    );
    let mut harmful_adblock = cov05_adblock_status();
    harmful_adblock.lists[0].category = "Malware phishing threat".into();
    harmful_adblock.recent_queries[0].time_unix_ms = 1_700_000_101_000;
    harmful_adblock.recent_queries[0].name = "phishing.cov05.example".into();
    harmful_adblock.stats.blocked_total = 5;
    if let Ok(db) = Db::open() {
        db.set_setting("notify_malware", "1");
    }
    send_cov05_message(
        app,
        adblock_event_tx,
        AdblockUiMessage::Status(Ok(Box::new(harmful_adblock))),
    );
    drain_cov05_ui(app);
    if let Ok(db) = Db::open() {
        db.set_setting("notify_malware", "0");
    }
    send_cov05_message(
        app,
        adblock_event_tx,
        AdblockUiMessage::ServiceInstallState(true),
    );
    send_cov05_message(
        app,
        adblock_event_tx,
        AdblockUiMessage::ServiceActionNotice("deterministic service notice".into()),
    );
    send_cov05_message(
        app,
        adblock_event_tx,
        AdblockUiMessage::Test(Ok(snm_core::DomainTestResult {
            input: "ads.cov05.example".into(),
            normalized_domain: Some("ads.cov05.example".into()),
            decision: "blocked".into(),
            matched_pattern: Some("||ads.cov05.example^".into()),
            list_id: Some(1),
            line: Some(1),
            origin: Some("COV05 list".into()),
        })),
    );
    send_cov05_message(
        app,
        adblock_event_tx,
        AdblockUiMessage::EncryptedTest("deterministic encrypted DNS result".into()),
    );
    send_cov05_message(
        app,
        adblock_event_tx,
        AdblockUiMessage::PersonalImported(true, "deterministic import".into()),
    );
    send_cov05_message(
        app,
        adblock_event_tx,
        AdblockUiMessage::Notice("deterministic adblock notice".into()),
    );
    send_cov05_message(
        app,
        adblock_event_tx,
        AdblockUiMessage::ListUpdateSummary("deterministic update summary".into()),
    );
    send_cov05_message(
        app,
        adblock_event_tx,
        AdblockUiMessage::ListUpdateFailed("COV05 list".into(), "deterministic failure".into()),
    );
    send_cov05_message(
        app,
        adblock_event_tx,
        AdblockUiMessage::UpdatesFinished(true),
    );
}

fn invoke_connection_overview_and_detail_callbacks(app: &AppWindow) {
    cov05_action(app, || app.invoke_conn_clicked(0));
    for action in [
        "details",
        "fav-app",
        "fav-host",
        "fw-why",
        "fw-allow",
        "fw-block",
        "copy-remote",
        "copy-address",
        "copy-path",
    ] {
        cov05_action(app, || app.invoke_conn_action(0, action.into()));
    }
    cov05_action(app, || app.invoke_app_clicked(0));
    for action in ["details", "connections", "fav-app", "copy-app", "copy-path"] {
        cov05_action(app, || app.invoke_app_action(0, action.into()));
    }
    cov05_action(app, || app.invoke_overview_clicked(0, "app".into()));
    cov05_action(app, || app.invoke_overview_clicked(0, "host".into()));
    for action in ["copy", "connections", "details"] {
        cov05_action(app, || {
            app.invoke_overview_action(0, "app".into(), action.into())
        });
    }
    cov05_action(app, || app.invoke_favorite_clicked(0));
    cov05_action(app, || app.invoke_favorite_delete(-1));
    cov05_action(app, || app.invoke_security_match_clicked(0));

    cov05_action(app, || app.invoke_detail_allow());
    cov05_action(app, || app.invoke_detail_block());
    cov05_action(app, || app.invoke_detail_block_domain());
    cov05_action(app, || app.invoke_detail_create_rule());
    cov05_action(app, || app.invoke_detail_show_rules());
    cov05_action(app, || app.invoke_detail_score_fine());
    cov05_action(app, || app.invoke_detail_score_suspicious());
    cov05_action(app, || app.invoke_detail_score_watch());
    cov05_action(app, || app.invoke_detail_score_undo());
    cov05_action(app, || app.invoke_detail_score_mark_confirm());
    cov05_action(app, || app.invoke_detail_score_mark_cancel());
    cov05_action(app, || app.invoke_detail_rule_choice_confirm());
    cov05_action(app, || app.invoke_detail_rule_choice_cancel());
    cov05_action(app, || app.invoke_save_detail_note());
    cov05_action(app, || app.invoke_copy_detail_identifiers());
    cov05_action(app, || app.invoke_save_detail_overrides());
    cov05_action(app, || app.invoke_reset_detail_overrides());
    cov05_action(app, || app.invoke_add_detail_description());
    cov05_action(app, || app.invoke_toggle_detail_edit());
    cov05_action(app, || {
        app.invoke_copy_detail_text("cov05 detail text".into())
    });
    cov05_action(app, || {
        app.invoke_open_detail_link("spacenetmon://firewall/rules/destination".into())
    });
    cov05_action(app, || app.invoke_assistant_open_case("cov05-case".into()));
    cov05_action(app, || app.invoke_close_details());
}

fn invoke_settings_security_and_adblock_callbacks(app: &AppWindow) {
    cov05_action(app, || app.invoke_filter_changed("cov05".into()));
    cov05_action(app, || app.invoke_filter_changed("".into()));
    cov05_action(app, || app.invoke_filter_changed("cov05-browser".into()));
    cov05_action(app, || app.invoke_listening_toggled(false));
    cov05_action(app, || app.invoke_listening_toggled(true));
    cov05_action(app, || app.invoke_pause_toggled(true));
    cov05_action(app, || app.invoke_pause_toggled(false));
    cov05_action(app, || app.invoke_pause_toggled(true));
    for index in [0, 1, 2, 3] {
        cov05_action(app, || app.invoke_refresh_selected(index));
        cov05_action(app, || app.invoke_history_selected(index));
        cov05_action(app, || app.invoke_security_update_selected(index));
        cov05_action(app, || app.invoke_adblock_update_selected(index));
        cov05_action(app, || app.invoke_adblock_block_answer_selected(index));
        cov05_action(app, || app.invoke_adblock_query_log_selected(index));
        cov05_action(app, || app.invoke_adblock_encrypted_dns_selected(index));
        cov05_action(app, || app.invoke_adblock_pause_selected(index));
    }
    for index in [0, 1, 2] {
        cov05_action(app, || app.invoke_group_selected(index));
        cov05_action(app, || app.invoke_sort_selected(index));
    }
    cov05_action(app, || app.invoke_theme_changed(false));
    cov05_action(app, || app.invoke_theme_changed(true));
    cov05_action(app, || app.invoke_chart_drag_start(10.0));
    cov05_action(app, || app.invoke_chart_drag_update(20.0));
    cov05_action(app, || app.invoke_chart_drag_end(30.0));
    cov05_action(app, || app.invoke_chart_hover(15.0));
    cov05_action(app, || app.invoke_chart_reset_zoom());
    cov05_action(app, || app.invoke_map_clicked(1.0, 2.0, 100.0, 100.0));
    cov05_action(app, || app.invoke_chart_range_selected(1));
    cov05_action(app, || app.invoke_map_entry_clicked(0));
    cov05_action(app, || app.invoke_country_row_activated(0));
    cov05_action(app, || app.invoke_map_zoom(1.25));
    cov05_action(app, || app.invoke_country_filter_cleared());
    cov05_action(app, || app.invoke_threat_countries_toggled(true));
    cov05_action(app, || app.invoke_threat_countries_toggled(false));

    cov05_action(app, || app.invoke_threat_firewall_toggled(true));
    cov05_action(app, || {
        app.invoke_threat_forward_exceptions_changed("192.0.2.0/24".into())
    });
    cov05_action(app, || app.invoke_dns_bypass_toggled(true));
    cov05_action(app, || app.invoke_dns_bypass_block_doh_toggled(true));
    cov05_action(app, || {
        app.invoke_dns_bypass_exceptions_changed("192.0.2.1".into())
    });
    cov05_action(app, || app.invoke_blacklist_toggle(1));
    cov05_action(app, || app.invoke_blacklist_delete(2));
    cov05_action(app, || app.invoke_import_blacklist_url());
    cov05_action(app, || app.invoke_update_blacklists_now());
    cov05_action(app, || app.invoke_load_recommended_security());
    cov05_action(app, || app.invoke_refresh_ui());
    cov05_action(app, || app.invoke_catalog_sources_requested());
    cov05_action(app, || app.invoke_help_requested());
    cov05_action(app, || app.invoke_prefer_builtin_icons_changed(true));
    cov05_action(app, || app.invoke_prefer_builtin_icons_changed(false));
    cov05_action(app, || app.invoke_show_brand_logos_changed(false));
    cov05_action(app, || app.invoke_show_brand_logos_changed(true));

    app.set_adblock_test_text("ads.cov05.example".into());
    app.set_adblock_url_text("https://example.invalid/cov05-adblock.txt".into());
    app.set_adblock_allow_text("allow.cov05.example".into());
    app.set_adblock_block_text("block.cov05.example".into());
    app.set_adblock_selected_domain("ads.cov05.example".into());
    cov05_action(app, || app.invoke_adblock_refresh());
    cov05_action(app, || app.invoke_adblock_toggled(false));
    cov05_action(app, || app.invoke_adblock_toggled(true));
    cov05_action(app, || app.invoke_adblock_test_requested());
    cov05_action(app, || app.invoke_adblock_save_personal(true));
    cov05_action(app, || app.invoke_adblock_save_personal(false));
    cov05_action(app, || app.invoke_adblock_import_url());
    cov05_action(app, || app.invoke_adblock_download_defaults());
    cov05_action(app, || app.invoke_adblock_update_all());
    cov05_action(app, || app.invoke_adblock_add_suggested(-1));
    cov05_action(app, || {
        app.invoke_adblock_suggested_group_toggled("Ads".into())
    });
    cov05_action(app, || app.invoke_adblock_remove_list(1));
    cov05_action(app, || app.invoke_adblock_update_list(1));
    cov05_action(app, || app.invoke_adblock_list_toggled(1, false));
    cov05_action(app, || app.invoke_adblock_list_toggled(1, true));
    cov05_action(app, || app.invoke_adblock_install_confirmed());
    app.set_daemon_service_installed(true);
    cov05_action(app, || app.invoke_adblock_uninstall_confirmed());
    app.set_daemon_service_installed(false);
    for allow in [true, false] {
        cov05_action(app, || app.invoke_adblock_export_personal(allow));
        cov05_action(app, || app.invoke_adblock_import_personal(allow));
    }
    cov05_action(app, || app.invoke_adblock_import_file());
    cov05_action(app, || app.invoke_adblock_encrypted_apply_custom());
    cov05_action(app, || app.invoke_adblock_encrypted_fallback_toggled(true));
    cov05_action(app, || app.invoke_adblock_encrypted_fallback_toggled(false));
    cov05_action(app, || app.invoke_adblock_encrypted_test());
    cov05_action(app, || app.invoke_adblock_captive_portal());
    cov05_action(app, || app.invoke_adblock_query_filter_edited("ads".into()));
    cov05_action(app, || app.invoke_adblock_query_details(0));
    cov05_action(app, || app.invoke_adblock_copy_selected());
    cov05_action(app, || app.invoke_adblock_add_selected_rule(true));
    cov05_action(app, || app.invoke_adblock_add_selected_rule(false));
}

fn invoke_firewall_and_tls_callbacks(app: &AppWindow) {
    cov05_action(app, || app.invoke_firewall_refresh());
    cov05_action(app, || app.invoke_firewall_enabled_toggled(false));
    cov05_action(app, || app.invoke_firewall_enabled_toggled(true));
    cov05_action(app, || app.invoke_firewall_input_policy_selected(0));
    cov05_action(app, || app.invoke_firewall_input_policy_selected(1));
    cov05_action(app, || app.invoke_firewall_input_policy_selected(2));
    cov05_action(app, || app.invoke_firewall_mode_selected(0));
    cov05_action(app, || app.invoke_firewall_mode_selected(1));
    cov05_action(app, || app.invoke_firewall_mode_selected(2));
    cov05_action(app, || app.invoke_firewall_ask_offer_toggled(0));
    cov05_action(app, || app.invoke_firewall_ask_offer_toggled(0));
    cov05_action(app, || app.invoke_firewall_ask_offer_toggled(0));
    cov05_action(app, || app.invoke_firewall_ask_wizard_confirmed());
    cov05_action(app, || app.invoke_firewall_mode_selected(2));
    cov05_action(app, || app.invoke_firewall_ask_wizard_cancelled());
    cov05_action(app, || app.invoke_firewall_prompt_fail_open_toggled(false));
    cov05_action(app, || app.invoke_firewall_prompt_fail_open_toggled(true));
    for index in [0, 1, 2, 3] {
        cov05_action(app, || app.invoke_firewall_prompt_timeout_selected(index));
    }
    cov05_action(app, || {
        app.invoke_firewall_service_toggled("ssh".into(), true)
    });
    cov05_action(app, || {
        app.invoke_firewall_service_toggled("ssh".into(), false)
    });
    cov05_action(app, || app.invoke_firewall_confirm_apply());
    cov05_action(app, || app.invoke_firewall_revert_apply());
    app.set_firewall_custom_name("COV05 custom".into());
    app.set_firewall_custom_ports("8443, 9000-9001".into());
    app.set_firewall_custom_protocol_index(1);
    app.set_firewall_custom_source_index(1);
    app.set_firewall_custom_cidr(String::new().into());
    app.set_firewall_custom_interface("cov05if".into());
    cov05_action(app, || app.invoke_firewall_add_custom_service());
    app.set_firewall_custom_source_index(2);
    app.set_firewall_custom_cidr("192.168.99.0/24".into());
    cov05_action(app, || app.invoke_firewall_add_custom_service());
    cov05_action(app, || {
        app.invoke_firewall_remove_service("custom-cov05-service".into())
    });
    cov05_action(app, || app.invoke_firewall_listen_allow("tcp:8080".into()));
    cov05_action(app, || app.invoke_firewall_copy_ruleset());

    app.set_firewall_rule_edit_id(String::new().into());
    app.set_firewall_rule_action_index(0);
    app.set_firewall_rule_direction_index(0);
    app.set_firewall_rule_protocol_index(1);
    app.set_firewall_rule_destination("cov05.example".into());
    app.set_firewall_rule_ports("443".into());
    app.set_firewall_rule_program("/bin/sh".into());
    app.set_firewall_rule_program_pinned(true);
    app.set_firewall_rule_user_index(1);
    app.set_firewall_rule_user_text(String::new().into());
    app.set_firewall_rule_interface("cov05if".into());
    app.set_firewall_rule_interface_index(0);
    app.set_firewall_rule_group("User rules".into());
    app.set_firewall_rule_note("coverage fixture".into());
    app.set_firewall_rule_priority_high(false);
    app.set_firewall_rule_lifetime_index(5);
    cov05_action(app, || app.invoke_firewall_save_rule());
    app.set_firewall_rule_user_index(2);
    app.set_firewall_rule_lifetime_index(1);
    cov05_action(app, || app.invoke_firewall_save_rule());
    firewall_ui::prefill_firewall_rule_interface(app, "cov05if");
    app.set_firewall_rule_destination("cov05.invalid/99".into());
    cov05_action(app, || app.invoke_firewall_save_rule());
    app.set_firewall_rule_destination("192.0.2.53/not-a-prefix".into());
    cov05_action(app, || app.invoke_firewall_save_rule());
    app.set_firewall_rule_destination("*.sub.cov05.example".into());
    app.set_firewall_rule_user_index(3);
    app.set_firewall_rule_user_text("cov05-user".into());
    app.set_firewall_rule_lifetime_index(2);
    cov05_action(app, || app.invoke_firewall_save_rule());
    app.set_firewall_rule_edit_id("cov05-rule".into());
    app.set_firewall_rule_destination("edit.cov05.example".into());
    app.set_firewall_rule_program(String::new().into());
    app.set_firewall_rule_lifetime_index(0);
    app.set_firewall_rule_user_index(0);
    cov05_action(app, || app.invoke_firewall_save_rule());
    app.set_firewall_rule_interface("bad interface!".into());
    cov05_action(app, || app.invoke_firewall_save_rule());
    firewall_ui::prefill_firewall_rule_interface(app, "cov05if");
    app.set_firewall_rule_protocol_index(1);
    app.set_firewall_rule_direction_index(0);
    app.set_firewall_rule_program("/definitely/missing/cov05-program".into());
    cov05_action(app, || app.invoke_firewall_save_rule());
    app.set_firewall_rule_program(String::new().into());
    app.set_firewall_rule_protocol_index(0);
    app.set_firewall_rule_ports("443".into());
    cov05_action(app, || app.invoke_firewall_save_rule());
    app.set_firewall_rule_protocol_index(1);
    app.set_firewall_rule_direction_index(1);
    app.set_firewall_rule_user_index(1);
    cov05_action(app, || app.invoke_firewall_save_rule());
    app.set_firewall_rule_direction_index(0);
    app.set_firewall_rule_user_index(0);
    app.set_firewall_rule_lifetime_index(5);
    cov05_action(app, || app.invoke_firewall_save_rule());
    app.set_firewall_rule_program("/bin/sh".into());
    app.set_firewall_rule_program_pinned(true);
    cov05_action(app, || app.invoke_firewall_browse_rule_program());
    cov05_action(app, || app.invoke_firewall_save_rule());
    app.set_firewall_rule_edit_id(String::new().into());
    cov05_action(app, || app.invoke_firewall_catalog_service_selected(0));
    cov05_action(app, || app.invoke_firewall_catalog_service_selected(1));
    cov05_action(app, || app.invoke_firewall_save_rule());
    cov05_action(app, || app.invoke_firewall_clear_rule_form());
    cov05_action(app, || app.invoke_firewall_edit_rule("cov05-rule".into()));
    cov05_action(app, || {
        app.invoke_firewall_duplicate_rule("cov05-rule".into())
    });
    cov05_action(app, || app.invoke_firewall_clear_rule_form());
    cov05_action(app, || {
        app.invoke_firewall_rule_toggled("cov05-rule".into(), false)
    });
    cov05_action(app, || {
        app.invoke_firewall_rule_toggled("cov05-rule".into(), true)
    });
    cov05_action(app, || app.invoke_firewall_remove_rule("cov05-rule".into()));
    cov05_action(app, || {
        app.invoke_firewall_group_set_enabled("User rules".into(), false)
    });
    cov05_action(app, || {
        app.invoke_firewall_group_set_enabled("User rules".into(), true)
    });
    cov05_action(app, || {
        app.invoke_firewall_delete_group("cov05-missing-group".into())
    });
    app.set_firewall_group_name_text("COV05 coverage group".into());
    cov05_action(app, || app.invoke_firewall_create_group());
    app.set_firewall_group_name_text("COV05 renamed group".into());
    cov05_action(app, || {
        app.invoke_firewall_rename_group("User rules".into())
    });
    cov05_action(app, || {
        app.invoke_firewall_export_group("User rules".into())
    });
    cov05_action(app, || {
        app.invoke_firewall_export_group("Extra rules".into())
    });
    cov05_action(app, || {
        app.invoke_firewall_delete_group("User rules".into())
    });
    cov05_action(app, || {
        app.invoke_firewall_delete_group("User rules".into())
    });
    cov05_action(app, || {
        app.invoke_firewall_export_group("User rules".into())
    });
    cov05_action(app, || app.invoke_firewall_import_group());
    cov05_action(app, || app.invoke_firewall_confirm_group_import());
    cov05_action(app, || app.invoke_firewall_cancel_group_import());
    cov05_action(app, || {
        app.invoke_firewall_allow_blocked("cov05-blocked".into())
    });

    cov05_action(app, || {
        app.invoke_firewall_forwarding_enabled_toggled(false)
    });
    cov05_action(app, || app.invoke_firewall_forwarding_enabled_toggled(true));
    cov05_action(app, || app.invoke_firewall_forwarding_policy_selected(0));
    cov05_action(app, || app.invoke_firewall_forwarding_policy_selected(1));
    cov05_action(app, || app.invoke_firewall_preview_device_rule());
    app.set_firewall_device_rule_edit_id(String::new().into());
    app.set_firewall_device_rule_device_ref("ip:192.0.2.99".into());
    app.set_firewall_device_rule_label("COV05 device".into());
    app.set_firewall_device_rule_mac("02:00:00:00:00:99".into());
    app.set_firewall_device_rule_ips("192.0.2.99, 192.0.2.99 192.0.2.100".into());
    app.set_firewall_device_rule_match_index(1);
    app.set_firewall_device_rule_direction_index(0);
    app.set_firewall_device_rule_action_index(0);
    app.set_firewall_device_rule_scope(String::new().into());
    app.set_firewall_device_rule_protocol_index(0);
    app.set_firewall_device_rule_ports(String::new().into());
    app.set_firewall_device_rule_interface(String::new().into());
    app.set_firewall_device_rule_zone(String::new().into());
    app.set_firewall_device_rule_zone_index(0);
    app.set_firewall_device_rule_group("Devices".into());
    app.set_firewall_device_rule_expiry_index(0);
    app.set_firewall_device_rule_note("coverage fixture".into());
    app.set_firewall_device_rule_enabled(true);
    cov05_action(app, || app.invoke_firewall_save_device_rule());
    app.set_firewall_device_rule_action_index(1);
    app.set_firewall_device_rule_protocol_index(1);
    app.set_firewall_device_rule_ports("22, 3389, 1-65535".into());
    cov05_action(app, || app.invoke_firewall_preview_device_rule());
    cov05_action(app, || app.invoke_firewall_save_device_rule());
    cov05_action(app, || app.invoke_firewall_clear_device_rule_form());
    cov05_action(app, || {
        app.invoke_firewall_edit_device_rule("cov05-device-rule".into())
    });
    cov05_action(app, || app.invoke_firewall_save_device_rule());
    cov05_action(app, || {
        app.invoke_firewall_device_rule_toggled("cov05-device-rule".into(), false)
    });
    cov05_action(app, || {
        app.invoke_firewall_remove_device_rule("cov05-device-rule".into())
    });
    cov05_action(app, || {
        app.invoke_firewall_move_device_rule("cov05-device-rule".into(), -1)
    });
    cov05_action(app, || {
        app.invoke_firewall_move_device_rule("cov05-device-rule".into(), 1)
    });
    cov05_action(app, || app.invoke_firewall_quarantine_device_rule());
    cov05_action(app, || {
        app.invoke_firewall_create_device_rule_from_address("192.0.2.99".into())
    });
    cov05_action(app, || {
        app.invoke_firewall_make_device_rule_from_blocked("cov05-blocked".into())
    });

    app.set_firewall_forwarding_zone_edit_id(String::new().into());
    app.set_firewall_forwarding_zone_name("COV05 zone".into());
    app.set_firewall_forwarding_zone_interfaces("cov05if, cov05if".into());
    app.set_firewall_forwarding_zone_note("coverage fixture".into());
    app.set_firewall_forwarding_zone_enabled(true);
    cov05_action(app, || app.invoke_firewall_save_forwarding_zone());
    cov05_action(app, || app.invoke_firewall_clear_forwarding_zone_form());
    cov05_action(app, || {
        app.invoke_firewall_edit_forwarding_zone("cov05-zone".into())
    });
    cov05_action(app, || {
        app.invoke_firewall_forwarding_zone_toggled("cov05-zone".into(), false)
    });
    cov05_action(app, || {
        app.invoke_firewall_remove_forwarding_zone("cov05-zone".into())
    });
    cov05_action(app, || app.invoke_firewall_lan_dns_apply());

    // The host-dependent firewall refresh worker reports the daemon as
    // unavailable and thereby clears the cached TLS status. Reapply the
    // deterministic fixture immediately before the TLS callbacks so the
    // production cache/UI paths see a populated configuration.
    firewall_ui::apply_tls_status(app, &cov05_tls_status());
    app.set_tls_proxy_port_text("not-a-port".into());
    cov05_action(app, || app.invoke_tls_apply());
    app.set_tls_proxy_port_text("8443".into());
    app.set_tls_scope_text("cov05.example, *.sub.cov05.example".into());
    app.set_tls_app_scope_text("/definitely/missing/cov05-tls-app".into());
    cov05_action(app, || app.invoke_tls_apply());
    app.set_tls_app_scope_text("/bin/sh".into());
    app.set_tls_never_intercept_text("never.cov05.example".into());
    app.set_tls_forwarded_devices_text("192.0.2.0/24 | if=cov05if | mac=02:00:00:00:00:99".into());
    app.set_tls_lan_proxy_enabled(true);
    app.set_tls_lan_proxy_acknowledged(true);
    app.set_tls_lan_proxy_port_text("not-a-port".into());
    cov05_action(app, || app.invoke_tls_apply());
    app.set_tls_lan_proxy_port_text("8444".into());
    app.set_tls_lan_proxy_bindings_text("cov05if=192.168.99.2".into());
    app.set_tls_lan_proxy_sources_text("192.168.99.0/24".into());
    app.set_tls_lan_binding_model(ModelRc::new(VecModel::from(vec![
        SharedString::from("Select private interface/address…"),
        SharedString::from("cov05if=192.168.99.2"),
    ])));
    // Copy/binding callbacks read the cached status before the deterministic
    // daemon-offline answer to a successful apply replaces it.
    firewall_ui::apply_tls_status(app, &cov05_tls_status());
    cov05_action(app, || app.invoke_tls_copy_lan_endpoints());
    cov05_action(app, || app.invoke_tls_apply());
    firewall_ui::apply_tls_status(app, &cov05_tls_status());
    cov05_action(app, || app.invoke_tls_copy_lan_endpoints());
    for index in [0, 1, 2] {
        cov05_action(app, || app.invoke_tls_lan_binding_selected(index));
    }
    cov05_action(app, || app.invoke_tls_export_ca());
    cov05_action(app, || app.invoke_tls_rotate_ca());
    cov05_action(app, || app.invoke_firewall_disable_all());
    cov05_action(app, || app.invoke_firewall_disable_all());
}

fn invoke_scorecard_network_and_assistant_callbacks(app: &AppWindow) {
    cov05_action(app, || app.invoke_scorecard_refresh_requested());
    for index in [0, 1, 2, 3] {
        cov05_action(app, || app.invoke_scorecard_sort_selected(index));
        cov05_action(app, || app.invoke_scorecard_band_selected(index));
        cov05_action(app, || app.invoke_scorecard_mode_selected(index));
        cov05_action(app, || app.invoke_scorecard_days_selected(index));
    }
    cov05_action(app, || app.invoke_scorecard_review_toggled(true));
    cov05_action(app, || app.invoke_scorecard_review_toggled(false));
    cov05_action(app, || app.invoke_scorecard_new_this_week_toggled(true));
    cov05_action(app, || app.invoke_scorecard_new_this_week_toggled(false));
    cov05_action(app, || app.invoke_scorecard_row_clicked(0));
    for action in [
        "details",
        "connections",
        "fine",
        "suspicious",
        "undo",
        "favorite",
        "block-domain",
    ] {
        cov05_action(app, || app.invoke_scorecard_row_action(0, action.into()));
    }
    cov05_action(app, || app.invoke_scorecard_marks_toggled());
    cov05_action(app, || app.invoke_scorecard_mark_removed(0));
    cov05_action(app, || app.invoke_scorecard_learn_changed(false));
    cov05_action(app, || app.invoke_scorecard_learn_changed(true));
    cov05_action(app, || app.invoke_scorecard_clear_learned());
    cov05_action(app, || app.invoke_scorecard_reset_suggestions());
    cov05_action(app, || app.invoke_scorecard_tray_changed(false));
    cov05_action(app, || app.invoke_scorecard_tray_changed(true));
    cov05_action(app, || app.invoke_scorecard_notify_changed(true));
    cov05_action(app, || app.invoke_scorecard_notify_changed(false));

    cov05_action(app, || {
        app.invoke_network_graph_node_clicked("ip:192.0.2.99".into())
    });
    cov05_action(app, || {
        app.invoke_network_graph_node_hover_changed("ip:192.0.2.99".into(), true)
    });
    cov05_action(app, || {
        app.invoke_network_graph_node_hover_changed("ip:192.0.2.99".into(), false)
    });
    cov05_action(app, || {
        app.invoke_network_graph_node_dragged("ip:192.0.2.99".into(), 100.0, 120.0)
    });
    cov05_action(app, || {
        app.invoke_network_graph_node_drag_finished("ip:192.0.2.99".into())
    });
    cov05_action(app, || app.invoke_network_graph_auto_layout());
    cov05_action(app, || app.invoke_network_graph_fit(800.0, 600.0));
    cov05_action(app, || app.invoke_network_graph_overlay_toggled(false));
    cov05_action(app, || app.invoke_network_graph_overlay_toggled(true));
    cov05_action(app, || {
        app.invoke_network_graph_internet_expansion_toggled()
    });
    for index in [0, 1, 2] {
        cov05_action(app, || app.invoke_network_graph_view_changed(index));
        cov05_action(app, || app.invoke_network_graph_type_filter_selected(index));
        cov05_action(app, || {
            app.invoke_network_graph_cluster_filter_selected(index)
        });
        cov05_action(app, || app.invoke_network_graph_list_sort_clicked(index));
    }
    cov05_action(app, || {
        app.invoke_network_graph_search_edited("cov05".into())
    });
    cov05_action(app, || app.invoke_network_graph_online_only_toggled(true));
    cov05_action(app, || app.invoke_network_graph_online_only_toggled(false));
    cov05_action(app, || app.invoke_network_graph_findings_only_toggled(true));
    cov05_action(app, || {
        app.invoke_network_graph_findings_only_toggled(false)
    });
    cov05_action(app, || app.invoke_network_graph_new_only_toggled(true));
    cov05_action(app, || app.invoke_network_graph_new_only_toggled(false));
    cov05_action(app, || app.invoke_network_graph_clear_filters());
    cov05_action(app, || {
        app.invoke_network_graph_list_row_clicked("ip:192.0.2.99".into())
    });
    cov05_action(app, || app.invoke_network_graph_notify_changed(true));
    cov05_action(app, || app.invoke_network_graph_notify_changed(false));
    cov05_action(app, || app.invoke_network_device_save());
    cov05_action(app, || app.invoke_network_device_copy_ip());
    cov05_action(app, || app.invoke_network_device_copy_mac());
    cov05_action(app, || app.invoke_network_device_show_connections());
    cov05_action(app, || app.invoke_network_device_forwarding_rule());
    cov05_action(app, || app.invoke_network_device_quarantine());
    cov05_action(app, || {
        app.invoke_network_device_rule_toggled("cov05-device-rule".into(), false)
    });
    cov05_action(app, || {
        app.invoke_network_device_rule_edit("cov05-device-rule".into())
    });
    cov05_action(app, || {
        app.invoke_network_device_rule_remove("cov05-device-rule".into())
    });
    cov05_action(app, || app.invoke_network_device_forget());

    cov05_action(app, || app.invoke_assistant_toggle());
    cov05_action(app, || app.invoke_assistant_rerun());
    cov05_action(app, || app.invoke_assistant_show_more());
    cov05_action(app, || app.invoke_assistant_row_toggled(0));
    for action in [0, 1] {
        cov05_action(app, || app.invoke_assistant_adjust_requested(0, action));
        cov05_action(app, || app.invoke_assistant_suggestion_requested(0, action));
        cov05_action(app, || app.invoke_assistant_dismiss_requested(0, action));
        cov05_action(app, || app.invoke_assistant_feedback_requested(0, action));
    }
    cov05_action(app, || app.invoke_assistant_help_requested());
    cov05_action(app, || {
        app.invoke_assistant_glossary_link_activated(0, "cov05-term".into())
    });
    cov05_action(app, || app.invoke_assistant_glossary_row_requested(0));
    cov05_action(app, || {
        app.invoke_assistant_protection_open("firewall".into())
    });
    cov05_action(app, || app.invoke_assistant_review_changed(false));
    cov05_action(app, || app.invoke_assistant_review_changed(true));
    cov05_action(app, || app.invoke_assistant_learn_changed(false));
    cov05_action(app, || app.invoke_assistant_learn_changed(true));
    for index in [0, 1, 2] {
        cov05_action(app, || app.invoke_assistant_sensitivity_selected(index));
    }
    cov05_action(app, || app.invoke_assistant_group_toggled(0, false));
    cov05_action(app, || app.invoke_assistant_group_toggled(0, true));
    cov05_action(app, || {
        app.invoke_assistant_unmute_requested("cov05-browser".into())
    });
    cov05_action(app, || app.invoke_assistant_confirm_pending_mute());
    cov05_action(app, || app.invoke_assistant_cancel_pending_mute());
    cov05_action(app, || app.invoke_assistant_clear_learned());
    cov05_action(app, || app.invoke_assistant_clear_learned());
    cov05_action(app, || app.invoke_assistant_restore_dismissed());
    cov05_action(app, || app.invoke_assistant_reset_data());
    cov05_action(app, || app.invoke_assistant_reset_data());
    cov05_action(app, || app.invoke_assistant_close());
}

fn invoke_misc_settings_callbacks(app: &AppWindow) {
    cov05_action(app, || app.invoke_download_geoip());
    cov05_action(app, || app.invoke_import_geoip_file());
    cov05_action(app, || app.invoke_import_blacklist_file());
    cov05_action(app, || app.invoke_scorecard_export_csv());
    cov05_action(app, || app.invoke_export_user_catalog());
    cov05_action(app, || app.invoke_import_user_catalog());
    cov05_action(app, || app.invoke_import_catalog_file());
    cov05_action(app, || app.invoke_export_history());
    cov05_action(app, || app.invoke_import_history());
    cov05_action(app, || app.invoke_export_csv_report());
    cov05_action(app, || app.invoke_export_catalog_report());
    cov05_action(app, || app.invoke_lan_discovery_export_devices());
    cov05_action(app, || app.invoke_clear_history());
    cov05_action(app, || app.invoke_home_location_changed("52.0,13.0".into()));
    for enabled in [true, false] {
        cov05_action(app, || app.invoke_notify_favorites_changed(enabled));
        cov05_action(app, || app.invoke_notify_malware_changed(enabled));
        cov05_action(app, || app.invoke_notify_blacklist_changed(enabled));
        cov05_action(app, || app.invoke_notify_adblock_changed(enabled));
        cov05_action(app, || app.invoke_notify_firewall_changed(enabled));
        cov05_action(app, || app.invoke_notify_dns_changed(enabled));
        cov05_action(app, || app.invoke_notify_protection_changed(enabled));
        cov05_action(app, || app.invoke_notify_ads_summary_changed(enabled));
        cov05_action(app, || {
            app.invoke_notify_connection_timeouts_changed(enabled)
        });
        cov05_action(app, || app.invoke_notify_program_changed_changed(enabled));
        cov05_action(app, || app.invoke_notify_firewall_rollback_changed(enabled));
        cov05_action(app, || app.invoke_notify_forwarded_device_changed(enabled));
        cov05_action(app, || {
            app.invoke_notify_connection_waiting_changed(enabled)
        });
        cov05_action(app, || app.invoke_notify_inbound_blocked_changed(enabled));
        cov05_action(app, || {
            app.invoke_notify_list_update_failed_changed(enabled)
        });
        cov05_action(app, || app.invoke_notify_adblock_pause_changed(enabled));
        cov05_action(app, || app.invoke_notify_hide_names_changed(enabled));
        cov05_action(app, || app.invoke_sound_alerts_changed(enabled));
    }
    cov05_action(app, || app.invoke_capture_enabled_changed(false));
    cov05_action(app, || {
        app.invoke_process_aliases_changed("cov05-browser=Coverage Browser".into())
    });
    cov05_action(app, || {
        app.invoke_runtime_processes_changed("cov05-browser".into())
    });
    cov05_action(app, || {
        app.invoke_helper_processes_changed("cov05-helper".into())
    });
    cov05_action(app, || app.invoke_flow_collector_toggled(false));
    cov05_action(app, || {
        app.invoke_flow_collector_port_changed("2055".into())
    });
    cov05_action(app, || app.invoke_lan_discovery_toggled(false));
    cov05_action(app, || app.invoke_lan_discovery_consent_cancelled());
    cov05_action(app, || app.invoke_lan_discovery_consent_accepted());
    cov05_action(app, || app.invoke_lan_discovery_scan_now());
    cov05_action(app, || app.invoke_lan_discovery_interface_toggled(0, false));
    cov05_action(app, || app.invoke_lan_discovery_stop_scan());
    for index in [0, 1, 2, 3] {
        cov05_action(app, || app.invoke_lan_discovery_interval_selected(index));
        cov05_action(app, || app.invoke_lan_discovery_retention_selected(index));
        cov05_action(app, || app.invoke_settings_category_changed(index));
    }
    cov05_action(app, || app.invoke_lan_discovery_clear_devices());
    cov05_action(app, || app.invoke_interface_row_clicked(0));
    cov05_action(app, || app.invoke_column_layout_changed());
    cov05_action(app, || app.invoke_interface_select_all());
    cov05_action(app, || app.invoke_interface_select_none());
    for index in [0, 1, 2] {
        cov05_action(app, || app.invoke_tray_backend_selected(index));
    }
    for tab in 0..=10 {
        cov05_action(app, || app.invoke_tab_changed(tab));
    }
    cov05_action(app, || app.invoke_hide_to_tray());
}

fn invoke_tray_and_prompt_callbacks(
    app: &AppWindow,
    tray_panel: &TrayPanel,
    tray_menu: &TrayMenu,
    prompt_window: &FirewallPromptWindow,
    state: &Rc<RefCell<AppState>>,
) {
    cov05_action(app, || tray_panel.invoke_open_main());
    cov05_action(app, || tray_panel.invoke_protection_adblock_toggled(false));
    cov05_action(app, || tray_panel.invoke_protection_adblock_toggled(true));
    cov05_action(app, || tray_panel.invoke_protection_firewall_toggled(false));
    cov05_action(app, || tray_panel.invoke_protection_firewall_toggled(true));
    cov05_action(app, || tray_panel.invoke_focus_lost());
    cov05_action(app, || tray_panel.invoke_close_requested());

    cov05_action(app, || prompt_window.invoke_decide(true));
    cov05_action(app, || prompt_window.invoke_decide(false));
    cov05_action(app, || prompt_window.invoke_close_requested());

    cov05_action(app, || tray_menu.invoke_open_main());
    cov05_action(app, || tray_menu.invoke_open_adblock_tab());
    cov05_action(app, || tray_menu.invoke_open_firewall_tab());
    cov05_action(app, || tray_menu.invoke_open_scorecard_tab());
    cov05_action(app, || tray_menu.invoke_toggle_adblock());
    cov05_action(app, || tray_menu.invoke_pause_adblock());
    cov05_action(app, || tray_menu.invoke_toggle_firewall());
    cov05_action(app, || tray_menu.invoke_cycle_firewall_mode());
    cov05_action(app, || tray_menu.invoke_cycle_input_policy());
    cov05_action(app, || tray_menu.invoke_review_pending());
    cov05_action(app, || tray_menu.invoke_toggle_encrypted_dns());
    cov05_action(app, || tray_menu.invoke_focus_lost());
    cov05_action(app, || tray_menu.invoke_close_requested());

    tray_status::sync_tray_menu_state(tray_menu);
    tray_status::apply_tray_panel_protection(tray_panel, &mut state.borrow_mut());
    tray_status::refresh_tray_protection_state();

    // Exercise the real tray-command forwarder thread with one command of each
    // shape. The headless tray backends never emit these themselves, so the
    // harness drives the production forwarding/marshal path directly.
    let (tray_tx, tray_rx) = crossbeam_channel::bounded::<tray::TrayCommand>(32);
    let tray_db = Arc::new(Db::open().expect("COV05 tray forwarder database opens"));
    tray_popover::start_tray_command_forwarder(
        tray_rx,
        tray_panel.as_weak(),
        tray_menu.as_weak(),
        app.as_weak(),
        tray_db,
    );
    let anchor = tray::TrayAnchor {
        x: 24.0,
        y: 24.0,
        screen: Some((0.0, 0.0, 1280.0, 800.0)),
    };
    for command in [
        tray::TrayCommand::TogglePanel {
            activation_token: Some("cov05-token".into()),
            position: Some(anchor),
        },
        tray::TrayCommand::ShowMenu { position: anchor },
        tray::TrayCommand::HideMenu,
        tray::TrayCommand::HidePanel,
        tray::TrayCommand::TogglePanel {
            activation_token: None,
            position: None,
        },
        tray::TrayCommand::OpenMain,
        tray::TrayCommand::OpenAdblockTab,
        tray::TrayCommand::OpenFirewallTab,
        tray::TrayCommand::OpenScorecardTab,
        tray::TrayCommand::ToggleAdblock,
        tray::TrayCommand::PauseAdblock,
        tray::TrayCommand::UpdateLists,
        tray::TrayCommand::ToggleFirewall,
        tray::TrayCommand::CycleFirewallMode,
        tray::TrayCommand::CycleInputPolicy,
        tray::TrayCommand::ReviewPending,
        tray::TrayCommand::ToggleEncryptedDns,
        tray::TrayCommand::QuitStopProtection,
    ] {
        tray_tx
            .send(command)
            .expect("COV05 tray command forwarder accepts");
    }
    drain_cov05_ui(app);
    // Keep the panel/menu state deterministic for later assertions regardless
    // of which forwarded command ran last.
    tray_tx
        .send(tray::TrayCommand::HideMenu)
        .expect("COV05 tray command forwarder accepts");
    tray_tx
        .send(tray::TrayCommand::HidePanel)
        .expect("COV05 tray command forwarder accepts");
    drain_cov05_ui(app);
}

fn cov05_catalog_match() -> CatalogMatch {
    CatalogMatch {
        kind: "application".into(),
        platform: "linux".into(),
        name: "cov05-browser".into(),
        display_name: "COV05 Browser".into(),
        summary: "deterministic browser fixture".into(),
        description: "deterministic browser fixture description".into(),
        publisher: "COV05 publisher".into(),
        category: "web".into(),
        homepage_url: "https://example.invalid/".into(),
        os_versions: "linux".into(),
        default_startup: "user".into(),
        recommendation: "review".into(),
        source_id: "cov05".into(),
        source_label: "COV05 fixture".into(),
        source_url: "https://example.invalid/source".into(),
        attribution: "fixture attribution".into(),
        licence: "CC0".into(),
        icon: String::new(),
        confidence: "exact".into(),
        alternative_descriptions: 0,
        alternative_text: String::new(),
        user_overridden: false,
    }
}

fn cov05_metadata() -> app_metadata::AppMetadata {
    app_metadata::AppMetadata {
        display_name: "COV05 Browser".into(),
        publisher: "COV05 publisher".into(),
        version: "1.0".into(),
        description: "deterministic metadata fixture".into(),
        copyright: "none".into(),
        category_hint: "network".into(),
        origin: app_metadata::AppMetadataOrigin::LinuxDesktop,
    }
}

fn exercise_cov05_main_window_closure_paths(app: &AppWindow, state: &Rc<RefCell<AppState>>) {
    // Chart hover snaps to the nearest stored sample once the time domain has
    // two distinct sample instants; the zoom range alone is not enough because
    // the nearest-sample scan still iterates the history deque.
    {
        let mut state_mut = state.borrow_mut();
        push_history(&mut state_mut.history, 2048.0, 1024.0);
        push_history(&mut state_mut.history, 4096.0, 2048.0);
        let start = std::time::Instant::now();
        state_mut.zoom_range = Some((start, start));
    }
    cov05_action(app, || app.invoke_chart_hover(15.0));
    cov05_action(app, || app.invoke_chart_hover(75.0));
    {
        let mut state_mut = state.borrow_mut();
        state_mut.zoom_range = None;
    }

    // Expanded application groups expose child connection rows through the
    // same clicked-index path as top-level app rows.
    {
        let mut state_mut = state.borrow_mut();
        state_mut.visible_apps = vec![
            "child::cov05-connection".into(),
            "child::cov05-missing-connection".into(),
        ];
    }
    cov05_action(app, || app.invoke_app_clicked(0));
    cov05_action(app, || app.invoke_app_clicked(1));
    cov05_action(app, || app.invoke_app_clicked(99));

    // User detail descriptions parse the exact exe/domain identifier lines and
    // fall back to the item key when no identifier line matches.
    for identifiers in ["cov05-note=1\nexe_name=cov05-browser", "cov05-note=1"] {
        app.set_details_item_key("domain:cov05.example".into());
        app.set_details_custom_display_name("COV05 detail".into());
        app.set_details_custom_summary("coverage summary".into());
        app.set_details_custom_description("coverage description".into());
        app.set_details_identifiers(identifiers.into());
        cov05_action(app, || app.invoke_add_detail_description());
    }
    app.set_details_item_key(String::new().into());
    app.set_details_custom_display_name(String::new().into());
    app.set_details_custom_summary(String::new().into());
    app.set_details_custom_description(String::new().into());
    drain_cov05_ui(app);
}

fn exercise_cov05_geo_and_ingest_paths(app: &AppWindow, state: &Rc<RefCell<AppState>>) {
    let mut state_mut = state.borrow_mut();
    let base = cov05_connection();
    let mut map_conns = Vec::new();
    for (index, ip) in ["8.8.8.8", "1.1.1.1", "208.67.222.222"].iter().enumerate() {
        let mut conn = base.clone();
        conn.key = format!("cov05-geo-{index}");
        conn.remote_ip = (*ip).to_string();
        conn.remote_host = (*ip).to_string();
        conn.is_local = false;
        map_conns.push(conn);
    }
    let now = std::time::Instant::now();
    for conn in &map_conns {
        state_mut.rows.insert(conn.key.clone(), conn.clone());
        state_mut.activity.insert(
            conn.key.clone(),
            ConnectionActivity {
                first_seen: now,
                last_seen: now,
                conn: conn.clone(),
            },
        );
    }
    {
        let mut capture = state_mut
            .capture_state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for conn in &map_conns {
            capture.conn_bytes.insert(
                conn.key.clone(),
                crate::capture::ByteCounts { rx: 4096, tx: 2048 },
            );
            let mut minutes = std::collections::HashMap::new();
            minutes.insert(
                connections_view::now_unix().div_euclid(60) as u64,
                crate::capture::ByteCounts { rx: 4096, tx: 2048 },
            );
            capture
                .conn_minute_activity
                .insert(conn.key.clone(), minutes);
        }
    }
    // The zoom window uses the capture minute activity cache to keep recently
    // active connections visible inside the selected time range.
    state_mut.zoom_range = Some((now, now));
    for conn in &map_conns {
        let _ = connections_view::connection_active_in_zoom(&state_mut, conn);
    }
    state_mut.zoom_range = None;
    let db = state_mut.db.clone();
    state_mut.last_history_persist = std::time::Instant::now()
        .checked_sub(Duration::from_secs(10))
        .unwrap_or_else(std::time::Instant::now);
    connections_view::persist_history_if_due(&mut state_mut, &db);

    let refs = map_conns.iter().collect::<Vec<_>>();
    let matcher = BlacklistMatcher::default();
    connections_view::update_intelligence_map(app, &mut state_mut, &db, &refs, &matcher);
    if let Some(first) = state_mut.map_points.first() {
        state_mut.selected_map_country = Some(first.code.clone());
    }
    connections_view::update_intelligence_map(app, &mut state_mut, &db, &refs, &matcher);
    state_mut.selected_map_country = None;
    connections_view::update_intelligence_map(app, &mut state_mut, &db, &refs, &matcher);
    assert!(
        !state_mut.map_points.is_empty(),
        "the staged GeoIP fixture databases enrich the well-known public fixture addresses"
    );
    // Country group details use the same enriched lookup chain as the map.
    state_mut.filter.clear();
    state_mut.group_index = 2;
    let country_group = map_conns
        .first()
        .map(|conn| connections_view::connection_group(&state_mut, conn));
    if let Some((key, label, kind)) = country_group {
        details_panel::show_group_details(
            app,
            &state_mut,
            &key,
            &label,
            kind,
            slint::Image::default(),
        );
    }
    state_mut.group_index = 0;
    // Cloud application groups resolve their exact connection keys through the
    // cloud-key path instead of scanning every row by application name.
    state_mut.cloud_apps.insert(
        "cov05-cloud".into(),
        vec!["cov05-geo-0".into(), "cov05-missing".into()],
    );
    details_panel::show_app_details(app, &mut state_mut, "cov05-cloud", slint::Image::default());
    state_mut.cloud_apps.clear();
    for conn in &map_conns {
        state_mut.rows.remove(&conn.key);
    }
    drop(state_mut);
    drain_cov05_ui(app);
}

fn exercise_cov05_additional_production_paths(
    app: &AppWindow,
    state: &Rc<RefCell<AppState>>,
    tray_panel: &TrayPanel,
) {
    use std::io::Write as _;

    #[cfg(target_os = "linux")]
    {
        tray_x11::register_menu_window(4242);
        tray_x11::register_panel_window(4243);
        tray_x11::clear_menu_window(4242);
        tray_x11::clear_panel_window(4243);
        let x11_screen = x11rb::protocol::xproto::Screen {
            root: 0,
            default_colormap: 0,
            white_pixel: 0,
            black_pixel: 0,
            current_input_masks: x11rb::protocol::xproto::EventMask::NO_EVENT,
            width_in_pixels: 1280,
            height_in_pixels: 800,
            width_in_millimeters: 340,
            height_in_millimeters: 210,
            min_installed_maps: 1,
            max_installed_maps: 1,
            root_visual: 0,
            backing_stores: x11rb::protocol::xproto::BackingStore::WHEN_MAPPED,
            save_unders: false,
            root_depth: 24,
            allowed_depths: Vec::new(),
        };
        assert_eq!(
            tray_x11::panel_rectangle(tray::TrayAnchor::new(20.0, 10.0), &x11_screen),
            (0, 24, 430, 640)
        );
        assert_eq!(
            tray_x11::panel_rectangle(tray::TrayAnchor::new(1200.0, 790.0), &x11_screen),
            (850, 136, 430, 640)
        );
        let menu_top = tray_x11::menu_rectangle(tray::TrayAnchor::new(20.0, 10.0), &x11_screen);
        let menu_bottom =
            tray_x11::menu_rectangle(tray::TrayAnchor::new(1200.0, 790.0), &x11_screen);
        assert_eq!((menu_top.0, menu_top.1, menu_top.2), (0, 22, 292));
        assert_eq!((menu_bottom.0, menu_bottom.2), (988, 292));
        assert!(menu_top.3 > 0);
        assert_eq!(menu_top.3, menu_bottom.3);

        {
            let _libgl = EnvVarRestore::set_text("LIBGL_ALWAYS_SOFTWARE", "yes");
            assert!(render_backend::env_flag_enabled("LIBGL_ALWAYS_SOFTWARE"));
            assert!(render_backend::forced_software_gl());
        }
        {
            let _libgl = EnvVarRestore::set_text("LIBGL_ALWAYS_SOFTWARE", "0");
            assert!(!render_backend::env_flag_enabled("LIBGL_ALWAYS_SOFTWARE"));
        }
        {
            let _libgl = EnvVarRestore::remove("LIBGL_ALWAYS_SOFTWARE");
            let _gallium = EnvVarRestore::set_text("GALLIUM_DRIVER", "llvmpipe");
            assert!(render_backend::forced_software_gl());
        }
        {
            let _libgl = EnvVarRestore::remove("LIBGL_ALWAYS_SOFTWARE");
            let _gallium = EnvVarRestore::remove("GALLIUM_DRIVER");
            let _mesa = EnvVarRestore::set_text("MESA_LOADER_DRIVER_OVERRIDE", "swrast");
            assert!(render_backend::forced_software_gl());
        }
        {
            let _wayland = EnvVarRestore::set_text("WAYLAND_DISPLAY", "wayland-cov05");
            assert!(render_backend::env_var_present("WAYLAND_DISPLAY"));
        }
        {
            let _backend = EnvVarRestore::set_text("SLINT_BACKEND", "cov05-explicit-backend");
            assert_eq!(
                render_backend::select_software_renderer_if_unaccelerated(),
                Ok(false)
            );
        }
        let expected_drm = std::fs::read_dir("/dev/dri")
            .map(|entries| {
                entries.filter_map(Result::ok).any(|entry| {
                    let name = entry.file_name();
                    let name = name.to_string_lossy();
                    name.starts_with("card") || name.starts_with("renderD")
                })
            })
            .unwrap_or(false);
        assert_eq!(render_backend::drm_device_present(), expected_drm);
    }
    // Render the real tray icon overlay painters for every protection state;
    // the headless harness has no host tray, so these deterministic pixel
    // compositions are exercised directly with a correctly sized buffer.
    for protection in [
        tray::TrayProtectionState::Unknown,
        tray::TrayProtectionState::Normal,
        tray::TrayProtectionState::Off,
        tray::TrayProtectionState::Paused,
        tray::TrayProtectionState::Error,
    ] {
        let rgba = vec![0_u8; 24 * 24 * 4];
        let overlaid = tray::add_protection_overlay(rgba, 24, 24, protection);
        assert_eq!(overlaid.len(), 24 * 24 * 4);
    }
    let rgba = vec![0_u8; 24 * 24 * 4];
    assert_eq!(
        tray::add_tls_overlay(rgba.clone(), 24, 24).len(),
        rgba.len()
    );
    assert_eq!(
        tray::add_attention_overlay(rgba.clone(), 24, 24).len(),
        rgba.len()
    );
    assert!(tray::tray_menu_height(true) > tray::tray_menu_height(false));
    assert!(tray::scorecard_review_label(3).contains('3'));

    let mut anchor = tray::TrayAnchor::new(24.0, 24.0);
    anchor.screen = Some((0.0, 0.0, 1280.0, 800.0));
    tray_popover::show_tray_panel(tray_panel, Some("cov05-activation-token"), Some(anchor));
    tray_popover::hide_tray_panel(tray_panel);

    let coverage_state = Arc::clone(&state.borrow().catalog_coverage);
    tray_popover::invalidate_catalog_coverage(&coverage_state);
    assert!(tray_popover::catalog_coverage_summary(&coverage_state).is_none());
    tray_popover::refresh_catalog_coverage(&coverage_state, app.as_weak());
    tray_popover::refresh_catalog_coverage(&coverage_state, app.as_weak());

    let db = state.borrow().db.clone();
    let report_dir = tempfile::tempdir().expect("COV05 CSV report directory");
    let report = notifications_reports::export_csv_report_files(&db, report_dir.path(), None);
    assert!(report.contains("CSV report written"));
    let now_instant = std::time::Instant::now();
    let zoomed_report = notifications_reports::export_csv_report_files(
        &db,
        report_dir.path(),
        Some((now_instant, now_instant)),
    );
    assert!(zoomed_report.contains("CSV report written"));
    assert!(notifications_reports::csv_escape("a,\"b\"\n").starts_with('"'));
    assert!(notifications_reports::csv_row(&["a".into(), "b,c".into()]).contains("b,c"));
    let sound = notifications_reports::ensure_alert_sound();
    assert!(sound.as_ref().is_some_and(|path| path.is_file()));

    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gzip.write_all(b"cov05-seed.example\n192.0.2.77\n")
        .expect("COV05 gzip fixture accepts input");
    let compressed = gzip.finish().expect("COV05 gzip fixture finishes");
    let decoded = security_feeds::decode_embedded_feed(&compressed).expect("gzip fixture decodes");
    assert!(decoded.contains("cov05-seed.example"));
    assert!(security_feeds::decode_embedded_feed(b"not a gzip stream").is_err());
    // The deterministic loopback listener exercises the production HTTP
    // response/header/ETag-cache path without any external connectivity.
    let loopback_body = feed_config::download_text_capped_with_cache(
        &cov05_loopback_url("/adblock.txt"),
        &db,
        true,
    )
    .expect("loopback adblock download succeeds")
    .expect("loopback adblock download returns fresh content");
    assert!(loopback_body.contains("download-ads.cov05.example"));
    let loopback_security = feed_config::download_text_capped_with_cache(
        &cov05_loopback_url("/indicators.txt"),
        &db,
        true,
    )
    .expect("loopback indicator download succeeds");
    assert!(loopback_security.is_some());
    let (seeded_feeds, bundled_count) = security_feeds::seed_bundled_default_feeds(&db);
    assert!(
        !seeded_feeds.is_empty() && bundled_count > 0,
        "the bundled permissive-license feeds seed the isolated database"
    );
    startup_workers::print_icon_report();
    let _ = startup_workers::icon_preferences_from_db(&db);
    let mut seed_status = cov05_adblock_status();
    seed_status.lists.clear();
    let _ = feed_config::seed_missing_bundled_adblock_lists(&seed_status);
    assert!(feed_config::default_adblock_category(1) == "Ads & trackers");
    let (saw_indicators, inserted) =
        security_feeds::seed_embedded_blacklist_feed(&db, &compressed, "cov05-embedded-feed")
            .expect("embedded fixture seeds the isolated database");
    assert!(saw_indicators);
    assert!(inserted >= 2);
    assert!(
        security_feeds::import_blacklist_text(
            &db,
            "cov05-import.example\n192.0.2.78\n",
            "cov05-manual-import"
        )
        .contains("Imported")
    );
    assert!(
        security_feeds::refresh_blacklist_text(
            &db,
            "cov05-refresh.example\n",
            "cov05-embedded-feed"
        )
        .contains("Updated")
    );
    let (security_notice_tx, _security_notice_rx) = crossbeam_channel::bounded(1);
    assert_eq!(
        security_feeds::start_blacklist_updates(Vec::new(), &security_notice_tx),
        0
    );
    for index in 0..=4 {
        let _ = security_feeds::blacklist_update_interval(index);
    }

    let shared_matcher: scorecard::SharedBlacklistMatcher = Arc::new(Mutex::new(None));
    let seed_in_progress = AtomicBool::new(false);
    let compiled =
        background_workers::compile_blacklist_snapshot(&db, &shared_matcher, &seed_in_progress);
    assert!(!compiled.preview.is_empty());
    let cached =
        background_workers::compile_blacklist_snapshot(&db, &shared_matcher, &seed_in_progress);
    assert_eq!(cached.revision, compiled.revision);

    let matcher_snapshot = cov05_blacklist_snapshot();
    let notifier = Notifier::default();
    let favorites = db.favorites();
    {
        let mut state_mut = state.borrow_mut();
        security_feeds::process_connection_alert(
            &mut state_mut,
            &cov05_connection(),
            &favorites,
            &matcher_snapshot.matcher,
            &db,
            &notifier,
        );
        let mut malware_conn = cov05_connection();
        malware_conn.key = "cov05-malware-service".into();
        malware_conn.service_category = "trojan".into();
        security_feeds::process_connection_alert(
            &mut state_mut,
            &malware_conn,
            &favorites,
            &matcher_snapshot.matcher,
            &db,
            &notifier,
        );
        state_mut.first_pass = false;
        state_mut.blacklist_loading = true;
        let mut rows = HashMap::new();
        rows.insert(malware_conn.key.clone(), malware_conn.clone());
        security_feeds::detect_events(&mut state_mut, &rows, &db, &notifier);
        state_mut.blacklist_loading = false;
        security_feeds::detect_events(&mut state_mut, &rows, &db, &notifier);
    }

    let mut rich_adblock = cov05_adblock_status();
    rich_adblock.paused_until_unix_ms = 1_700_000_200_000;
    rich_adblock.blocked_answer = "Nxdomain".into();
    rich_adblock.query_log_mode = "Off".into();
    rich_adblock.lists.push(snm_core::AdblockListInfo {
        list_id: 2,
        name: "COV05 Security".into(),
        license: "CC0".into(),
        category: String::new(),
        enabled: true,
        url: None,
        domain_rules: 3,
        network_rules: 0,
        unsupported_lines: 1,
        updated_unix_ms: 1,
    });
    let mut catalog_query = rich_adblock.recent_queries[0].clone();
    catalog_query.name = "firefox.com".into();
    catalog_query.result = "blocked".into();
    catalog_query.matched_pattern = None;
    catalog_query.list_id = Some(2);
    catalog_query.client_process_name = None;
    catalog_query.client_exe = None;
    let mut sparse_query = rich_adblock.recent_queries[0].clone();
    sparse_query.result = "forwarded".into();
    sparse_query.matched_pattern = None;
    sparse_query.list_id = None;
    sparse_query.client_pid = None;
    sparse_query.client_process_name = None;
    sparse_query.client_exe = None;
    rich_adblock.recent_queries.extend([
        rich_adblock.recent_queries[0].clone(),
        catalog_query,
        sparse_query,
    ]);
    app.set_adblock_query_filter("cov05".into());
    {
        let mut state_mut = state.borrow_mut();
        adblock_ui::apply_adblock_status(app, &rich_adblock, true, Some(&mut state_mut));
    }
    app.set_adblock_query_filter(String::new().into());
    let mut sparse_adblock = cov05_adblock_status();
    sparse_adblock.resolver_running = false;
    sparse_adblock.paused_until_unix_ms = 0;
    sparse_adblock.recent_queries.clear();
    sparse_adblock.lists.clear();
    adblock_ui::apply_adblock_status(app, &sparse_adblock, false, None);
    adblock_ui::apply_adblock_status(app, &cov05_adblock_status(), true, None);

    app.set_current_tab(scorecard::SCORECARD_TAB_ID);
    {
        let mut state_mut = state.borrow_mut();
        state_mut.assistant_result = Some(cov05_assistant_result());
        scorecard_panel::refresh_scorecard_table(app, &mut state_mut);
        scorecard_panel::refresh_scorecard_table(app, &mut state_mut);
        if let Some(item) = state_mut.scorecard_items.first() {
            state_mut.scorecard_selected_key = Some(item.item_key.clone());
        }
        scorecard_panel::refresh_scorecard_table(app, &mut state_mut);
        state_mut.scorecard_publication_active = true;
        state_mut.scorecard_publication_timer_pending = false;
        scorecard_panel::refresh_scorecard_table(app, &mut state_mut);
        scorecard_panel::publish_next_scorecard_table_chunk(app, &mut state_mut);
        let _ = scorecard_panel::publish_scorecard_table_slice(app, &mut state_mut, 0, 1);
        scorecard_panel::reset_scorecard_publication_progress(&mut state_mut);
        scorecard_panel::publish_next_scorecard_table_chunk(app, &mut state_mut);
        let scorecard_db = state_mut.db.clone();
        scorecard::save_mark(
            &scorecard_db,
            scorecard::ScorecardMarkScope::App,
            "cov05-browser",
            0,
            scorecard::ScorecardMarkExpiry::ThirtyDays,
            connections_view::now_unix(),
        );
        scorecard_panel::refresh_scorecard_marks(app, &scorecard_db);
        assert!(!scorecard_panel::active_scorecard_marks(&scorecard_db).is_empty());
        let _ = scorecard_panel::icon_for_named_app(&mut state_mut, "cov05-browser");
        scorecard_panel::refresh_open_details(app, &mut state_mut);
        for mode in [0, 1] {
            app.set_scorecard_mode_index(mode);
            for band in [0, 1, 2] {
                app.set_scorecard_band_filter(band);
                app.set_scorecard_needs_review_only(band == 1);
                app.set_scorecard_new_this_week_only(band == 2);
                scorecard_panel::refresh_scorecard_table(app, &mut state_mut);
                let _ = scorecard_panel::scorecard_export_items(app, &state_mut);
            }
        }
        app.set_scorecard_mode_index(0);
        app.set_scorecard_band_filter(0);
        app.set_scorecard_needs_review_only(false);
        app.set_scorecard_new_this_week_only(false);
    }
    app.set_current_tab(0);
    {
        let mut state_mut = state.borrow_mut();
        scorecard_panel::refresh_scorecard_table(app, &mut state_mut);
    }

    let mut rich_device = network::NetworkDevice {
        id: "cov05-device".into(),
        ipv4_addresses: vec!["192.0.2.99".into()],
        ipv6_addresses: vec!["2001:db8::99".into()],
        mac: "02:00:00:00:00:99".into(),
        vendor: "Private address".into(),
        hostname: "cov05-device".into(),
        mdns_name: "cov05-mdns".into(),
        mdns_model: "COV05 model".into(),
        mdns_services: (0..8)
            .map(|index| format!("_cov05{index}._tcp.local"))
            .collect(),
        open_ports: vec![22, 80, 443, 445, 631, 1900, 3389, 8080],
        ssdp_server: "COV05-ssdp".into(),
        ssdp_type: "urn:schemas-upnp-org:device:InternetGatewayDevice:1".into(),
        interface: "cov05if".into(),
        kind: network::DeviceKind::Router,
        confidence: 87,
        kind_reason: "coverage evidence".into(),
        first_seen: 1_700_000_000,
        last_seen: 1_700_000_100,
        online: true,
        presence_since: 1_700_000_050,
        user_label: "Coverage router".into(),
        user_kind: Some(network::DeviceKind::Printer),
        gateway: true,
        cluster: "LAN".into(),
    };
    let mut device_conn = cov05_connection();
    device_conn.key = "cov05-device-traffic".into();
    device_conn.remote_ip = rich_device.ipv4_addresses[0].clone();
    device_conn.remote_host = "device.cov05.example".into();
    db.record_connection_activity(&[device_conn], connections_view::now_unix(), 86_400);
    let mut assistant_result = cov05_assistant_result();
    if let Some(finding) = assistant_result.findings.first() {
        assistant_result.device_findings.insert(
            rich_device.id.clone(),
            assistant::review::ItemFindingsSummary {
                count: 2,
                max_severity: assistant::findings::Severity::High,
                first_case_id: finding.stable_key.clone(),
                case_ids: vec![
                    finding.stable_key.clone(),
                    "missing-cov05-device-case".into(),
                    String::new(),
                ],
            },
        );
    }
    {
        let mut state_mut = state.borrow_mut();
        state_mut.assistant_review_enabled = true;
        state_mut.assistant_result = Some(assistant_result);
        state_mut.network_devices = vec![rich_device.clone()];
        network_graph_view::show_network_device_details(app, &mut state_mut, &rich_device);
        for section in ["service-open-ports", "service-mdns"] {
            state_mut.network_device_detail_expanded.insert(
                network_graph_view::network_device_detail_expansion_key(&rich_device.id, section),
            );
        }
        network_graph_view::show_network_device_details(app, &mut state_mut, &rich_device);
        rich_device.online = false;
        rich_device.gateway = false;
        rich_device.user_kind = None;
        network_graph_view::show_network_device_details(app, &mut state_mut, &rich_device);
    }

    app.set_current_tab(network::graph::NETWORK_GRAPH_TAB_ID);
    app.set_network_graph_overlay_enabled(true);
    {
        let mut state_mut = state.borrow_mut();
        state_mut.network_graph_layout_applied_signature = 0;
        state_mut.network_graph_layout_in_flight = false;
        for view_index in [0, 1] {
            state_mut.network_graph_view_index = view_index;
            for (column, ascending) in [(0, true), (1, false), (2, true)] {
                state_mut.network_graph_list_sort_column = column;
                state_mut.network_graph_list_sort_ascending = ascending;
                state_mut.network_graph_filter.query = if ascending {
                    "cov05".into()
                } else {
                    String::new()
                };
                network_graph_view::update_network_graph_model(app, &mut state_mut);
            }
        }
        state_mut.network_graph_filter = network::graph_filter::GraphFilter::default();
    }
    app.set_current_tab(0);
}

fn exercise_cov05_state_helpers(app: &AppWindow, state: &Rc<RefCell<AppState>>) {
    let conn = cov05_connection();
    let catalog_match = cov05_catalog_match();
    let metadata = cov05_metadata();
    {
        let mut state_mut = state.borrow_mut();
        state_mut.defer_connection_alert(&conn);
        state_mut.defer_threat_indicator_hits(&cov05_firewall_status().threat_indicator_hits);
    }
    let _ = profile_render_frames_delta();

    assert!(details_panel::compact_middle_text("abcdefghijklmnopqrstuvwxyz", 11).contains('…'));
    assert_eq!(details_panel::detail_row("empty", "").value.as_str(), "-");
    assert!(details_panel::detail_section("section").is_section);
    assert_eq!(
        details_panel::detail_link_row("link", "value", "https://example.invalid/")
            .action_url
            .as_str(),
        "https://example.invalid/"
    );
    assert_eq!(
        details_panel::detail_action_row("action", "value", "https://example.invalid/", "open")
            .action_label
            .as_str(),
        "open"
    );
    assert!(
        details_panel::wrap_detail_value(
            "alpha beta gamma delta epsilon zeta eta theta iota kappa",
            12
        )
        .lines()
        .count()
            > 1
    );
    assert!(details_panel::host_filter_matches(&conn, "192.0.2.0/24"));
    assert!(details_panel::matches_filter(
        &conn,
        "app:cov05-browser host:cov05.example port:443 proto:tcp"
    ));
    let favorite = Favorite {
        id: 1,
        kind: "app".into(),
        value: conn.app.clone(),
        note: String::new(),
    };
    assert!(details_panel::favorite_matches(&favorite, &conn));
    let matcher = cov05_blacklist_snapshot().matcher;
    assert_eq!(details_panel::conn_tone(&conn, &[favorite], &matcher), 1);
    assert_eq!(
        details_panel::metadata_origin_label(app_metadata::AppMetadataOrigin::LinuxDesktop),
        "Linux desktop entry"
    );
    assert!(details_panel::firewall_prompt_metadata_line(&metadata).contains("COV05 Browser"));
    let mut detail_rows = Vec::new();
    details_panel::append_metadata_detail_rows(&mut detail_rows, &metadata);
    assert!(detail_rows.len() > 2);
    assert_eq!(
        details_panel::detail_row_value(&detail_rows, "Version (not verified)"),
        "1.0"
    );
    {
        let state_ref = state.borrow();
        let mut enriched_match = catalog_match.clone();
        enriched_match.confidence = "probable".into();
        enriched_match.alternative_descriptions = 2;
        enriched_match.alternative_text = "alternate one\nalternate two".into();
        let overrides = std::collections::HashMap::from([
            (
                "display_name".to_string(),
                "Edited COV05 Browser".to_string(),
            ),
            ("summary".to_string(), "edited summary".to_string()),
            ("description".to_string(), "edited description".to_string()),
            ("category".to_string(), "edited category".to_string()),
        ]);
        details_panel::append_match_rows(
            &state_ref,
            &mut detail_rows,
            &enriched_match,
            &overrides,
            false,
        );
        details_panel::append_match_rows(
            &state_ref,
            &mut detail_rows,
            &catalog_match,
            &std::collections::HashMap::new(),
            true,
        );
        let identity = identify::ItemIdentity {
            pid: conn.pid,
            app_name: conn.app.clone(),
            exe_path: conn.exe.clone(),
            exe_name: "cov05-browser".into(),
            service_identifiers: vec![("systemd_unit".into(), "cov05.service".into())],
            service_descriptions: vec![("cov05.service".into(), "coverage service".into())],
            publisher: "COV05 publisher".into(),
            signing_identity: "COV05 signing".into(),
            package: "cov05-package".into(),
            package_summary: "coverage package".into(),
            desktop_name: "COV05 Browser".into(),
            desktop_comment: "coverage desktop comment".into(),
            system_description: "coverage unit description".into(),
            manual_summary: "coverage manual".into(),
            service_documentation: "man:cov05".into(),
            service_file: "/etc/systemd/system/cov05.service".into(),
            unexpected_location: false,
            enriched: true,
        };
        details_panel::append_local_system_rows(&state_ref, &mut detail_rows, &identity);
        let cached_identity = identify::ItemIdentity {
            exe_name: "cov05-cached".into(),
            ..Default::default()
        };
        state_ref.userdb.cache_local(
            &cached_identity.strongest_key(),
            "cached COV05 unit description",
            "cached COV05 manual summary",
        );
        details_panel::append_local_system_rows(&state_ref, &mut detail_rows, &cached_identity);
        assert!(
            detail_rows
                .iter()
                .any(|row| row.value.as_str() == "cached COV05 unit description")
        );
        assert!(
            detail_rows
                .iter()
                .any(|row| row.value.as_str() == "cached COV05 manual summary")
        );
        details_panel::append_network_rows(
            &state_ref,
            &mut detail_rows,
            std::slice::from_ref(&enriched_match),
            "www.firefox.com",
            &["firefox.com".into(), "cdn.firefox.com".into()],
            443,
            "tcp",
        );
        let mut firefox_match = enriched_match.clone();
        firefox_match.name = "firefox".into();
        details_panel::append_network_rows(
            &state_ref,
            &mut detail_rows,
            &[firefox_match],
            "cov05-host.invalid",
            &["cov05-seen.invalid".into(), "cov05-seen.invalid".into()],
            443,
            "tcp",
        );
        let not_in_catalog = details_panel::detail_row_value(&detail_rows, "Not in catalog entry");
        assert!(not_in_catalog.contains("cov05-seen.invalid"));
        assert!(not_in_catalog.contains("cov05-host.invalid"));
    }
    let mut app_conn = conn.clone();
    app_conn.key = "cov05-app-protection-extra".into();
    app_conn.exe.clear();
    app_conn.pid = 0;
    let (app_rows, app_verdict) = details_panel::app_protection_rows(&[conn.clone(), app_conn]);
    assert!(!app_rows.is_empty() || !app_verdict.is_empty());
    let flow = snm_core::TlsFlowDecision {
        remote: "192.0.2.53:443".into(),
        state: "inspected".into(),
        ..Default::default()
    };
    assert!(details_panel::tls_flow_decision_matches(&conn, &flow));
    let mut tls_status = cov05_tls_status();
    tls_status.recent_flows = vec![flow.clone()];
    assert!(details_panel::connection_tls_text(&conn, Some(&tls_status)).contains("Inspected"));
    assert!(!details_panel::connection_protection_rows(&conn, None).is_empty());
    let previous_adblock = LAST_ADBLOCK_STATUS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    {
        *LAST_ADBLOCK_STATUS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(cov05_adblock_status());
        let mut dns_conn = conn.clone();
        dns_conn.remote_host = "ads.cov05.example".into();
        let protection_rows = details_panel::connection_protection_rows(&dns_conn, None);
        let decided_by = details_panel::detail_row_value(&protection_rows, "Decided by");
        assert!(decided_by.contains("COV05 list"));
        assert!(decided_by.contains("matched pattern ||ads.cov05.example^"));
        assert!(details_panel::detail_row_value(&protection_rows, "Listed in").contains("Malware"));
        assert!(details_panel::detail_row_value(&protection_rows, "DNS").contains("encrypted DNS"));
        *LAST_ADBLOCK_STATUS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = previous_adblock;
    }
    let service = snm_core::InboundService {
        id: "cov05-service".into(),
        name: "COV05 service".into(),
        enabled: true,
        protocol: "tcp".into(),
        ports: vec![snm_core::PortRange::single(443)],
        source: snm_core::InboundSource::Lan,
        interface: None,
    };
    assert!(details_panel::inbound_service_allows_port(
        &service, 443, "tcp"
    ));
    assert!(details_panel::firewall_rule_matches_application(
        &cov05_firewall_status().rules[0],
        "cov05-browser",
        &[String::from("/usr/bin/cov05-browser")]
    ));
    let hash_path = db::db_path().with_file_name("cov05-sha256-fixture");
    std::fs::write(&hash_path, b"cov05").expect("hash fixture writes");
    assert_eq!(
        details_panel::sha256_file_text(hash_path.to_str().expect("utf8 fixture path")).as_deref(),
        Some("cbf7147d77e0f4cc4c62607f3a071bcffb2ba9db19d30a6451337f3b4cab71a8")
    );
    let _ = std::fs::remove_file(&hash_path);
    assert!(!details_panel::format_unix_time(1_700_000_000).is_empty());
    assert!(!details_panel::format_short_ts(1_700_000_000).is_empty());
    assert!(!details_panel::format_ts(1_700_000_000).is_empty());
    assert_eq!(details_panel::format_unix_time(i64::MAX), "—");
    assert_eq!(details_panel::format_ts(i64::MAX), i64::MAX.to_string());

    assert_eq!(connections_view::clamp_fraction(2.0), 1.0);
    assert_eq!(
        connections_view::history_retention_secs_for_index(1),
        86_400
    );
    assert_eq!(connections_view::history_retention_secs_for_index(9), 7_200);
    assert_eq!(
        connections_view::parse_home_location_text("52.0, 13.0"),
        Some((52.0, 13.0))
    );
    assert_eq!(
        connections_view::registrable_domain("www.cov05.example"),
        "cov05.example"
    );
    let now = std::time::Instant::now();
    let (zoom_start, zoom_end) = connections_view::clamp_zoom_resolution(
        now,
        now + Duration::from_secs(120),
        now + Duration::from_secs(10),
        now + Duration::from_secs(11),
    );
    assert!(zoom_end > zoom_start);
    let _ = connections_view::network_inventory_signature(&[], &[], &[], &[], &[]);
    connections_view::clear_chart_selection(app);
    {
        let mut state_mut = state.borrow_mut();
        let zoom_now = std::time::Instant::now();
        let zoom_start = zoom_now
            .checked_sub(Duration::from_secs(120))
            .unwrap_or(zoom_now);
        let mut zoom_conn = conn.clone();
        zoom_conn.key = "cov05-zoom-activity".into();
        let original_filter = state_mut.filter.clone();
        let original_group_index = state_mut.group_index;
        let original_country_filter = state_mut.country_filter.clone();
        state_mut.filter.clear();
        state_mut.group_index = 0;
        state_mut.country_filter = None;
        state_mut.zoom_range = Some((zoom_start, zoom_now));
        state_mut.activity.insert(
            zoom_conn.key.clone(),
            ConnectionActivity {
                first_seen: zoom_now
                    .checked_sub(Duration::from_secs(60))
                    .unwrap_or(zoom_now),
                last_seen: zoom_now,
                conn: zoom_conn.clone(),
            },
        );
        assert!(connections_view::connection_active_in_zoom(
            &state_mut, &zoom_conn
        ));
        let current_minute = connections_view::now_unix().max(0) as u64 / 60;
        {
            let mut capture = state_mut
                .capture_state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            capture.conn_minute_activity.insert(
                zoom_conn.key.clone(),
                HashMap::from([(
                    current_minute,
                    crate::capture::ByteCounts { rx: 64, tx: 32 },
                )]),
            );
        }
        assert!(connections_view::connection_active_in_zoom(
            &state_mut, &zoom_conn
        ));
        let original_history = state_mut.history.clone();
        state_mut.history = History::new();
        state_mut.history.push_back(chart::TrafficSample {
            at: zoom_now
                .checked_sub(Duration::from_secs(180))
                .unwrap_or(zoom_now),
            rx: 10.0,
            tx: 5.0,
        });
        state_mut.history.push_back(chart::TrafficSample {
            at: zoom_now
                .checked_sub(Duration::from_secs(60))
                .unwrap_or(zoom_now),
            rx: 20.0,
            tx: 10.0,
        });
        assert_eq!(connections_view::chart_visible_history(&state_mut).len(), 2);
        let visible_sources = connections_view::visible_source_connections(&state_mut);
        assert!(
            visible_sources
                .iter()
                .any(|visible| visible.key.as_str() == zoom_conn.key.as_str())
        );
        state_mut.history = original_history;
        state_mut.zoom_range = None;
        state_mut.filter = original_filter;
        state_mut.group_index = original_group_index;
        state_mut.country_filter = original_country_filter;
        state_mut.activity.remove(&zoom_conn.key);
        let mut capture = state_mut
            .capture_state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        capture.conn_minute_activity.remove(&zoom_conn.key);
    }

    assert_eq!(
        notifications_reports::csv_escape("a,\"b\"\n"),
        "\"a,\"\"b\"\"\n\""
    );
    assert_eq!(
        notifications_reports::csv_row(&["a".into(), "b,c".into()]),
        "a,\"b,c\""
    );
    assert!(matches!(
        notifications_reports::current_platform(),
        "linux" | "macos" | "windows"
    ));
    assert!(
        !notifications_reports::strip_notification_urls("see https://example.invalid/path")
            .contains("https://")
    );
    assert!(
        !notifications_reports::user_identifiers_from_text(
            "exe_path:/usr/bin/cov05-browser",
            "exe_path=/usr/bin/cov05-browser\npid=1"
        )
        .is_empty()
    );
    assert!(notifications_reports::firewall_prompt_suppressed(
        true, false
    ));
    assert!(!notifications_reports::firewall_prompt_suppressed(
        true, true
    ));
    assert_eq!(
        notifications_reports::inbound_blocked_notification_key(443),
        "inbound-blocked:443"
    );

    assert_eq!(security_feeds::blacklist_update_interval(1), Some(3_600));
    assert_eq!(security_feeds::blacklist_update_interval(0), None);
    assert_eq!(
        security_feeds::parse_indicators_streaming("cov05.example\n").count(),
        1
    );
    let memory_db = Db::open_in_memory().expect("in-memory COV05 db");
    assert!(
        security_feeds::import_blacklist_text(&memory_db, "cov05.example\n", "fixture")
            .contains("Imported")
    );
    assert!(
        security_feeds::refresh_blacklist_text(&memory_db, "192.0.2.53\n", "fixture")
            .contains("Updated")
    );

    assert!(feed_config::stable_adblock_list_id("https://example.invalid/one") >= 1000);
    assert_eq!(feed_config::default_adblock_category(1), "Ads & trackers");
    assert!(
        feed_config::adblock_http_cache_key("https://example.invalid/feed", "adblock")
            .starts_with("adblock_http_adblock:")
    );
    assert_eq!(
        feed_config::restricted_feed_marker("https://example.invalid/openphish"),
        Some("openphish")
    );
    let encrypted = feed_config::encrypted_config_for_index(
        5,
        &snm_core::EncryptedDnsConfig::default(),
        "Custom | dns.example | 192.0.2.53:853 | /dns-query",
    );
    assert!(encrypted.is_ok());
    assert_eq!(
        feed_config::encrypted_dns_index(&encrypted.clone().unwrap()),
        5
    );
    let mut encrypted = encrypted.unwrap();
    assert!(!feed_config::encrypted_dns_custom_text(&encrypted).is_empty());
    assert!(
        feed_config::apply_encrypted_detail_text(&mut encrypted, ".example, invalid.", "500")
            .is_ok()
    );
    assert_eq!(
        encrypted.exceptions,
        vec!["example".to_string(), "invalid".to_string()]
    );
    assert!(
        feed_config::parse_encrypted_custom_servers("bad | dns.example | not-an-ip")
            .expect_err("invalid resolver addresses are rejected")
            .contains("invalid IP:port")
    );
    assert!(
        feed_config::apply_encrypted_detail_text(&mut encrypted, "example", "not-ms")
            .expect_err("non-numeric failover timeouts are rejected")
            .contains("milliseconds")
    );
    {
        let _daemon_override = EnvVarRestore::remove("SPACENETMON_DAEMON_BINARY");
        match feed_config::daemon_binary_path() {
            Ok(path) => assert!(path.is_file()),
            Err(error) => assert!(
                error.contains("spacenetmond") || error.contains("cannot locate"),
                "unexpected daemon lookup error: {error}"
            ),
        }
    }

    assert!(network_graph_view::is_lan_endpoint("192.168.1.20"));
    assert!(!network_graph_view::is_lan_endpoint("8.8.8.8"));
    assert!(network_graph_view::is_internet_expansion_endpoint(
        "8.8.8.8"
    ));
    let selected =
        network_graph_view::interface_selection_set("cov05if", &["cov05if".into(), "other".into()]);
    assert_eq!(
        network_graph_view::encode_interface_selection(&selected, 2),
        "cov05if"
    );
    assert_eq!(
        network_graph_view::interface_selection_text("*"),
        "All interfaces"
    );
    assert_eq!(
        network_graph_view::interface_selection_text("cov05if"),
        "cov05if"
    );
    assert_eq!(
        network_graph_view::interface_selection_text("cov05if\nother"),
        "2 interfaces"
    );
    assert_eq!(
        network_graph_view::network_graph_kind_index(Some(network::DeviceKind::Router)),
        9
    );
    assert_eq!(
        network_graph_view::network_graph_kind_for_index(9),
        Some(network::DeviceKind::Router)
    );
    assert_eq!(
        network_graph_view::network_graph_kind_label(network::DeviceKind::Nas),
        "NAS"
    );
    assert_eq!(
        network_graph_view::network_device_detail_expansion_key("dev", "traffic"),
        "dev\u{1f}traffic"
    );
    assert_eq!(
        network_graph_view::assistant_severity_text(assistant::findings::Severity::High),
        "High"
    );
    let mut device = network::NetworkDevice {
        id: "cov05-device".into(),
        ipv4_addresses: vec!["192.0.2.99".into()],
        mac: "02:00:00:00:00:99".into(),
        hostname: "cov05-device".into(),
        kind: network::DeviceKind::Router,
        last_seen: 1_700_000_000,
        online: true,
        cluster: "LAN".into(),
        ..Default::default()
    };
    assert_eq!(
        network_graph_view::network_device_ip_strings(&device),
        vec!["192.0.2.99".to_string()]
    );
    device.user_label = "Coverage router".into();
    assert_eq!(device.display_name(), "Coverage router");
    let graph_row = network_graph_view::network_graph_list_row(
        network::graph_filter::GraphListItem {
            id: "cov05-device".into(),
            name: "Coverage router".into(),
            ip: String::new(),
            mac: String::new(),
            vendor: String::new(),
            kind: network::DeviceKind::Router,
            online: true,
            last_seen: 0,
            findings: 2,
            traffic_last_hour: Some(network::graph_info::TrafficVolume { rx: 1024, tx: 2048 }),
        },
        Some("cov05-device"),
    );
    assert!(graph_row.selected);
    assert_eq!(graph_row.ip.as_str(), "no IP");
    assert!(graph_row.traffic.as_str().contains('↓'));

    assert!(firewall_catalog::path_looks_interpreted_script(
        "/tmp/cov05.py"
    ));
    #[cfg(target_os = "linux")]
    assert_eq!(
        firewall_catalog::interpreter_script_argument(&[
            "python3".into(),
            "-OO".into(),
            "/tmp/cov05.py".into()
        ]),
        Some("/tmp/cov05.py".into())
    );
    assert_eq!(
        firewall_catalog::adblock_domain_for_connection(&conn).as_deref(),
        Some("cov05.example")
    );
    assert_eq!(
        firewall_catalog::catalog_match_display_name(&catalog_match, "fallback"),
        "COV05 Browser"
    );
    assert_eq!(
        firewall_catalog::catalog_prompt_confidence("Application", &catalog_match),
        "confidence: exact service or catalog identifier; no signature check"
    );
    assert!(
        firewall_catalog::catalog_prompt_line("Application", Some(catalog_match.clone()))
            .contains("COV05 Browser")
    );
    assert!(
        firewall_catalog::catalog_prompt_line_with_note("Application", None, "fixture note")
            .contains("fixture note")
    );
    assert!(firewall_catalog::epoch_millis() > 0);
    assert_eq!(
        firewall_catalog::truncate_user_text("alpha beta", 5),
        "alph…"
    );
    let creation = firewall_catalog::firewall_rule_from_connection_creation(
        &conn,
        FirewallRuleCreationSpec {
            allow: false,
            destination: None,
            any_port: false,
            lifetime: snm_core::RuleLifetime::Permanent,
            origin: "coverage fixture".into(),
        },
        &HashSet::new(),
        1,
    );
    assert!(creation.is_ok());
    let mut live_process_conn = conn.clone();
    live_process_conn.key = "cov05-live-process-conn".into();
    live_process_conn.pid = std::process::id();
    if let Ok(exe) = std::fs::read_link("/proc/self/exe") {
        live_process_conn.exe = exe.to_string_lossy().into_owned();
    }
    let live_creation = firewall_catalog::firewall_rule_from_connection_creation(
        &live_process_conn,
        FirewallRuleCreationSpec {
            allow: true,
            destination: Some("192.0.2.53".into()),
            any_port: true,
            lifetime: snm_core::RuleLifetime::UntilAppExits,
            origin: "coverage live-process fixture".into(),
        },
        &HashSet::from(["conn-1".to_string()]),
        1,
    );
    assert!(live_creation.is_ok());
    #[cfg(target_os = "linux")]
    {
        let executable = std::fs::canonicalize("/bin/sh")
            .expect("Linux provides a small shell executable for the hashing fixture")
            .to_string_lossy()
            .into_owned();
        let mut executable_conn = conn.clone();
        executable_conn.pid = 0;
        executable_conn.exe = "/bin/sh".into();
        let executable_creation = firewall_catalog::firewall_rule_from_connection_creation(
            &executable_conn,
            FirewallRuleCreationSpec {
                allow: true,
                destination: Some("192.0.2.53".into()),
                any_port: false,
                lifetime: snm_core::RuleLifetime::Permanent,
                origin: "coverage executable pinning fixture".into(),
            },
            &HashSet::new(),
            2,
        )
        .expect("an existing executable can be canonicalized and pinned");
        assert_eq!(
            executable_creation.program.as_deref(),
            Some(executable.as_str())
        );
        assert!(executable_creation.program_sha256.is_some());
    }

    let state_rc = Rc::clone(state);
    {
        let mut state = state_rc.borrow_mut();
        assert_eq!(
            firewall_catalog::render_signature(&state),
            firewall_catalog::render_signature(&state)
        );
        let _ = details_panel::lookup_connection_capture_bytes(&state, &conn.key);
        let _ = details_panel::lookup_connection_capture_metadata(&state, &conn.key);
        assert!(details_panel::cached_domain_lookup(&mut state, "COV05.EXAMPLE").is_none());
        assert!(details_panel::cached_domain_lookup(&mut state, "COV05.EXAMPLE").is_none());
        let mut catalog_icon_conn = conn.clone();
        catalog_icon_conn.app = "firefox".into();
        catalog_icon_conn.exe = "/usr/bin/firefox".into();
        catalog_icon_conn.remote_host = "firefox.com".into();
        let category_icon = details_panel::connection_category_icon(&mut state, &catalog_icon_conn);
        assert!(category_icon.size().width > 0);
        assert!(
            details_panel::identity_cache_key(false, 4242, "/usr/bin/cov05-browser")
                .starts_with("fast:4242:")
        );
        let identity = details_panel::cached_identity_fast(
            &state,
            4242,
            "cov05-browser",
            "/usr/bin/cov05-browser",
        );
        assert_eq!(identity.pid, 4242);
        details_panel::schedule_full_identity(
            &state,
            4242,
            "cov05-browser",
            "/usr/bin/cov05-browser",
        );
        let _ = details_panel::cached_detail_identity(
            &state,
            4242,
            "cov05-browser",
            "/usr/bin/cov05-browser",
        );
        let _ = details_panel::cached_catalog_identity(
            &state,
            4242,
            "cov05-browser",
            "/usr/bin/cov05-browser",
        );
        let _ = details_panel::lookup_process_catalog_match(
            &state,
            4242,
            "cov05-browser",
            "/usr/bin/cov05-browser",
        );
        let _ = details_panel::lookup_port_catalog_match(&state, 443, "tcp");
        let _ = details_panel::uncataloged_process_metadata(&state, "/usr/bin/cov05-browser");
        let _ = details_panel::firewall_prompt_metadata_fallback(
            &state,
            "exe_path:/usr/bin/cov05-browser",
            "/usr/bin/cov05-browser",
            false,
        );
        assert!(
            details_panel::observed_hosts_for_conn(&state, &conn)
                .iter()
                .any(|host| host == "cov05.example")
        );
        assert_eq!(
            firewall_catalog::catalog_process_display_label(
                &state,
                4242,
                "cov05-browser",
                "/usr/bin/cov05-browser"
            ),
            "cov05-browser"
        );
        assert_eq!(
            firewall_catalog::catalog_process_notification_label(
                &state,
                4242,
                "cov05-browser",
                "/usr/bin/cov05-browser"
            ),
            "cov05-browser"
        );
        assert_eq!(
            firewall_catalog::catalog_app_display_label(&state, "cov05-browser"),
            "cov05-browser"
        );
        assert_eq!(
            firewall_catalog::catalog_process_notification_label(
                &state,
                std::process::id(),
                "firefox",
                "/usr/bin/firefox"
            ),
            "Firefox (firefox)"
        );
        assert_eq!(
            firewall_catalog::catalog_process_display_label(
                &state,
                std::process::id(),
                "firefox",
                "/usr/bin/firefox"
            ),
            "Firefox"
        );
        let query = snm_core::AdblockQueryLogEntry {
            time_unix_ms: 1_700_000_100_000,
            name: "cov05.example".into(),
            query_type: "A".into(),
            result: "forwarded".into(),
            matched_pattern: None,
            list_id: None,
            client_addr: Some("127.0.0.1:53000".into()),
            client_pid: Some(4242),
            client_process_name: Some("cov05-browser".into()),
            client_exe: Some("/usr/bin/cov05-browser".into()),
        };
        assert_eq!(
            firewall_catalog::adblock_query_client_label(&state, &query),
            "cov05-browser"
        );
        let _ = firewall_catalog::firewall_rule_user_annotation(
            &state,
            &cov05_firewall_status().rules[0],
        );
        let generic_rule = snm_core::FirewallRule {
            enabled: true,
            direction: snm_core::RuleDirection::Outbound,
            remote_host: None,
            remote_ports: vec![snm_core::PortRange::single(443)],
            protocol: Some("TCP".into()),
            ..Default::default()
        };
        assert!(firewall_catalog::connection_firewall_rule_matches(
            &generic_rule,
            &conn
        ));
        for rule in [
            snm_core::FirewallRule {
                remote_host: Some(conn.remote_ip.clone()),
                ..generic_rule.clone()
            },
            snm_core::FirewallRule {
                remote_host: Some("192.0.2.0/24".into()),
                ..generic_rule.clone()
            },
        ] {
            assert!(firewall_catalog::connection_firewall_rule_matches(
                &rule, &conn
            ));
        }
        for rule in [
            snm_core::FirewallRule {
                enabled: false,
                ..generic_rule.clone()
            },
            snm_core::FirewallRule {
                direction: snm_core::RuleDirection::Inbound,
                ..generic_rule.clone()
            },
            snm_core::FirewallRule {
                remote_host: Some("198.51.100.0/24".into()),
                ..generic_rule.clone()
            },
            snm_core::FirewallRule {
                protocol: Some("udp".into()),
                ..generic_rule.clone()
            },
            snm_core::FirewallRule {
                remote_ports: vec![snm_core::PortRange::single(80)],
                ..generic_rule.clone()
            },
        ] {
            assert!(!firewall_catalog::connection_firewall_rule_matches(
                &rule, &conn
            ));
        }
        #[cfg(target_os = "linux")]
        {
            let _ = firewall_catalog::observed_program_identity(1, "/usr/bin/cov05-browser");
            let live_identity = firewall_catalog::observed_program_identity(
                std::process::id(),
                &live_process_conn.exe,
            );
            assert!(live_identity.is_some());
        }
        let (firewall_notice_tx, _firewall_notice_rx) = crossbeam_channel::bounded(4);
        firewall_catalog::explain_connection_firewall_decision(&conn, firewall_notice_tx.clone());
        firewall_catalog::create_firewall_rule_from_connection(&conn, true, firewall_notice_tx);
        let (adblock_notice_tx, _adblock_notice_rx) = crossbeam_channel::bounded(4);
        assert!(firewall_catalog::add_connection_domain_to_adblock(
            &conn,
            adblock_notice_tx
        ));
        state.group_index = 0;
        assert_eq!(
            details_panel::group_label(&state, "fallback", std::slice::from_ref(&conn)),
            conn.app
        );
        assert_eq!(
            details_panel::group_label(&state, "fallback", &[]),
            "fallback"
        );
        assert_eq!(
            details_panel::count_app_names(std::slice::from_ref(&conn), "cov05"),
            1
        );
        let _ = details_panel::connection_last_seen(&state, &conn);
        let _ = details_panel::group_last_seen(&state, std::slice::from_ref(&conn));
    }
    assert_eq!(
        firewall_catalog::selected_detail_connection(app, &state_rc).is_some(),
        app.get_details_context_kind().as_str() == "connection"
    );

    assert!(
        scorecard_panel::scorecard_mark_expiry_for_index(0)
            == scorecard::ScorecardMarkExpiry::ThirtyDays
    );
    assert!(matches!(
        scorecard_panel::scorecard_sort_from_index(1),
        scorecard::ScoreSort::Name
    ));
    assert!(assistant_panel::executable_path_fact(
        "/usr/bin/cov05-browser"
    ));
    assert!(!assistant_panel::executable_path_fact("cov05-browser"));
    assert!(assistant_panel::network_device_has_address(
        &device,
        "192.0.2.99"
    ));
    assert_eq!(
        assistant_panel::forwarded_device_ips(Some(&device), ""),
        vec!["192.0.2.99".to_string()]
    );
    assert!(assistant_panel::assistant_navigation_status("coverage").contains("coverage"));
    assistant_panel::prefill_new_firewall_rule_form(
        app,
        &assistant::adjust::FirewallRulePrefill {
            destination: Some("*.assistant.cov05.example".into()),
            port: Some("443,8443".into()),
            protocol: Some("icmp".into()),
            direction: Some("both".into()),
            action: Some("prompt".into()),
            app: Some("cov05-browser".into()),
            interface: Some("cov05if".into()),
            ..Default::default()
        },
    );
    assistant_panel::prefill_new_firewall_rule_form(
        app,
        &assistant::adjust::FirewallRulePrefill {
            app: Some("/usr/bin/cov05-browser".into()),
            create_inbound_block_rule: true,
            ..Default::default()
        },
    );
    let (assistant_review_tx, _assistant_review_rx) = crossbeam_channel::bounded(1);
    assert!(
        !assistant_panel::assistant_followup_review_message(
            &mut state_rc.borrow_mut(),
            &assistant_review_tx
        )
        .is_empty()
    );

    assert_eq!(
        notifications_reports::notification_pref_default("notify_favorites"),
        Some(true)
    );
    assert_eq!(
        notifications_reports::notification_pref_default("sound_alerts"),
        Some(false)
    );
    assert_eq!(
        notifications_reports::notification_pref_default("cov05-unknown"),
        None
    );
    assert!(notifications_reports::notification_pref_enabled(
        &memory_db,
        "notify_favorites"
    ));
    notifications_reports::set_network_device_notifications_enabled(&memory_db, true);
    assert!(notifications_reports::network_device_notifications_enabled(
        &memory_db
    ));
    assert_eq!(
        notifications_reports::notification_body(
            &memory_db,
            "open https://example.invalid/now",
            "hidden details"
        ),
        "open [link]"
    );
    assert_eq!(
        notifications_reports::harmful_domain_notification_key("cov05.example"),
        "adblock-harmful-domain:cov05.example"
    );
    assert_eq!(
        notifications_reports::adblock_list_update_failed_key("COV05 list"),
        "adblock-list-update-failed:COV05 list"
    );
    assert_eq!(
        notifications_reports::program_changed_notification_key("cov05-browser"),
        "program-changed:cov05-browser"
    );
    assert_eq!(
        notifications_reports::firewall_timeout_notification_key("cov05-browser"),
        "firewall-timeout:cov05-browser"
    );
    assert!(notifications_reports::instant_to_unix(std::time::Instant::now()) > 0);

    assert_eq!(
        network_graph_view::expansion_band_label(Some(2)),
        "High attention"
    );
    assert_eq!(network_graph_view::expansion_band_label(None), "not scored");
    assert_eq!(network_graph_view::compact_connection_count(1), "1 conn");
    assert_eq!(network_graph_view::compact_connection_count(7), "7 conn");
    assert!(
        network_graph_view::network_graph_cluster_values(std::slice::from_ref(&device))
            .iter()
            .any(|cluster| cluster == "LAN")
    );

    assert_eq!(
        firewall_catalog::adblock_client_label_text(Some(&catalog_match), "cov05-browser"),
        "COV05 Browser (cov05-browser) · web"
    );
    assert_eq!(
        firewall_catalog::append_catalog_prompt_note("base".into(), " coverage   note "),
        "base · your note: coverage note"
    );

    let score_detail = scorecard::ScoreDetailRow {
        is_section: false,
        label: "coverage".into(),
        value: "42".into(),
        history: vec![scorecard::ScoreHistoryPoint {
            day: 19_000,
            score: 42,
            band: scorecard::band(42),
        }],
    };
    let converted = scorecard_panel::detail_rows_from_score(vec![score_detail]);
    assert_eq!(converted.len(), 1);
    assert_eq!(converted[0].history_heights.row_count(), 1);
    assert!(scorecard_panel::active_scorecard_marks(&memory_db).is_empty());

    assert!(
        adblock_ui::suggested_category_rank("Security")
            < adblock_ui::suggested_category_rank("Regional")
    );
    assert!(!adblock_ui::suggested_adblock_rows().is_empty());

    let parsed_servers = feed_config::parse_encrypted_custom_servers(
        "Custom | dns.example | 192.0.2.53:853 | /dns-query",
    )
    .expect("valid encrypted resolver fixture");
    assert_eq!(parsed_servers.len(), 1);

    let capabilities = tray::tray_firewall_capabilities();
    assert!(matches!(
        tray::next_firewall_mode_for_capabilities("ask", capabilities),
        "ask" | "silent_allow" | "silent_deny"
    ));
    assert!(matches!(
        tray::next_input_policy_for_capabilities("allow", capabilities),
        "allow_all" | "drop" | "reject"
    ));

    assert!(tray_status::local_day_start_unix_ms() <= firewall_catalog::epoch_millis());
    let tray_adblock = cov05_adblock_status();
    let tray_firewall = cov05_firewall_status();
    assert_eq!(
        tray_status::tray_protection_state_for(
            Some(&tray_adblock),
            Some(&tray_firewall),
            1_700_000_100_000
        ),
        tray::TrayProtectionState::Normal
    );
    let mut paused_adblock = tray_adblock.clone();
    paused_adblock.paused_until_unix_ms = 1_700_000_200_000;
    assert_eq!(
        tray_status::tray_protection_state_for(
            Some(&paused_adblock),
            Some(&tray_firewall),
            1_700_000_100_000
        ),
        tray::TrayProtectionState::Paused
    );
    assert_eq!(
        tray_status::tray_protection_state_for(None, None, 0),
        tray::TrayProtectionState::Unknown
    );
    assert_eq!(
        tray_status::encrypted_dns_protocol_display(EncryptedDnsProtocol::Tls),
        "DoT"
    );
    assert_eq!(
        tray_status::encrypted_dns_configured_summary(&EncryptedDnsConfig::default()),
        "Cloudflare primary · DoT · +1 backup"
    );
    let mut no_encrypted_resolver = EncryptedDnsConfig::default();
    no_encrypted_resolver.servers.clear();
    assert_eq!(
        tray_status::encrypted_dns_configured_summary(&no_encrypted_resolver),
        "no encrypted resolver · DoT"
    );
    assert_eq!(
        tray_status::count_text(1, "failure", "failures"),
        "1 failure"
    );
    assert_eq!(
        tray_status::count_text(2, "failure", "failures"),
        "2 failures"
    );
    assert_eq!(
        tray_status::encrypted_dns_test_result_message(&Ok("lookup succeeded".into())),
        "Encrypted DNS test succeeded: lookup succeeded"
    );
    let mut encrypted_off = tray_adblock.clone();
    encrypted_off.encrypted_dns.enabled = false;
    assert_eq!(
        tray_status::encrypted_dns_status_text(&encrypted_off),
        "Encrypted DNS off"
    );
    let menu_text = tray_status::current_tray_menu_text_state();
    assert!(menu_text.protection_title.starts_with("Space Net Monitor"));
    let _ = tray_status::current_encrypted_dns_config();

    let anchor = tray::TrayAnchor {
        x: 5.0,
        y: 5.0,
        screen: Some((0.0, 0.0, 800.0, 700.0)),
    };
    let (menu_x, menu_y) = tray_popover::tray_menu_position(anchor, 1.0, false);
    assert!(menu_x >= 0 && menu_y >= 0);
    let (panel_x, panel_y) = tray_popover::tray_popover_position(anchor, 1.0);
    assert!(panel_x >= 0 && panel_y >= 0);

    let simple = help_format::simple_row(&state_rc.borrow(), "app", "cov05-browser", "COV05", 3);
    assert_eq!(simple.count.as_str(), "3");
    assert!(help_format::flag_coordinates("us").0 >= 0);
    assert_eq!(help_format::flag_coordinates("--"), (-1, -1));
    let chart_start = std::time::Instant::now();
    let mut volume_history = History::new();
    volume_history.push_back(chart::TrafficSample {
        rx: 100.0,
        tx: 50.0,
        at: chart_start,
    });
    volume_history.push_back(chart::TrafficSample {
        rx: 100.0,
        tx: 50.0,
        at: chart_start + Duration::from_secs(10),
    });
    let (rx_volume, tx_volume) = help_format::traffic_volume_totals(&volume_history);
    assert!((rx_volume - 1000.0).abs() < 0.001);
    assert!((tx_volume - 500.0).abs() < 0.001);
    assert_eq!(help_format::fmt_volume(1024.0), "1.0 KB");
    assert_eq!(
        help_format::format_duration(Duration::from_secs(61)),
        "1 min"
    );
    assert_eq!(
        help_format::format_duration(Duration::from_secs(120)),
        "2 min"
    );
    assert!(!help_format::format_instant_clock(chart_start).is_empty());
    help_format::update_time_axis(app, &state_rc.borrow());

    assert!(connections_view::selection_matches(
        &conn,
        "app",
        "cov05-browser"
    ));
    assert!(connections_view::selection_matches(
        &conn,
        "host",
        "192.0.2.53"
    ));
    assert!(!connections_view::database_size_text().is_empty());
    {
        let state = state_rc.borrow();
        assert_eq!(
            connections_view::connection_group(&state, &conn).0,
            "app::cov05-browser"
        );
        let signature = connections_view::chart_visual_signature(&volume_history, true);
        assert_eq!(
            signature,
            connections_view::chart_visual_signature(&volume_history, true)
        );
    }
    let filtered = connections_view::filter_connections_by_interface(
        vec![conn.clone()],
        &state_rc.borrow(),
        &memory_db,
    );
    assert_eq!(filtered.len(), 1);
    {
        let mut state = state_rc.borrow_mut();
        let now = std::time::Instant::now();
        state.last_history_persist = now.checked_sub(Duration::from_secs(10)).unwrap_or(now);
        let connections = state.rows.values().cloned().collect::<Vec<_>>();
        connections_view::ingest_scorecard_activity(
            &mut state,
            &memory_db,
            &connections,
            connections_view::now_unix(),
        );
        connections_view::persist_history_if_due(&mut state, &memory_db);
        connections_view::load_persisted_history(&mut state, &memory_db);
        let rows = state.rows.clone();
        connections_view::update_connection_activity(&mut state, &rows);
        state.zoom_range = state
            .zoom_range
            .or_else(|| connections_view::chart_time_domain(&state));
        assert!(connections_view::connection_active_in_zoom(&state, &conn));
        for range_index in [1, 2, 3] {
            let _ = connections_view::longterm_chart_history(&memory_db, range_index);
        }
        let _ = connections_view::instant_from_unix(connections_view::now_unix());
        connections_view::queue_jump(
            app,
            &mut state,
            &memory_db,
            "app",
            "cov05-browser",
            "connections",
        );
        connections_view::apply_pending_selection(&mut state);
        let inventory_snapshot = cov05_snapshot();
        assert!(
            !connections_view::network_inventory_signature(
                &inventory_snapshot.neighbor_entries,
                &inventory_snapshot.gateways,
                &inventory_snapshot.interfaces,
                &[],
                &[],
            )
            .is_empty()
        );

        let mut identity_conn = conn.clone();
        identity_conn.key = "cov05-live-process".into();
        identity_conn.pid = std::process::id();
        if let Ok(exe) = std::fs::read_link("/proc/self/exe") {
            identity_conn.exe = exe.to_string_lossy().into_owned();
        }
        let live_identity = firewall_ui::reliable_ask_offer_identity(&identity_conn);
        assert!(live_identity.is_some());
        let now_seen = connections_view::now_unix();
        let activity = vec![
            models::StoredConnectionActivity {
                first_seen: now_seen - 5,
                last_seen: now_seen,
                conn: identity_conn.clone(),
            },
            models::StoredConnectionActivity {
                first_seen: now_seen - 4,
                last_seen: now_seen,
                conn: identity_conn,
            },
            models::StoredConnectionActivity {
                first_seen: now_seen - 3,
                last_seen: now_seen,
                conn: conn.clone(),
            },
        ];
        let ask_status = cov05_firewall_status();
        let enabled_groups = ask_status
            .rule_groups
            .iter()
            .filter(|group| group.enabled)
            .map(|group| group.name.clone())
            .collect::<HashSet<_>>();
        let offers =
            firewall_ui::build_ask_mode_offers(activity, &ask_status.rules, &enabled_groups, 8);
        assert!(!offers.is_empty());
        assert!(firewall_ui::ask_mode_cancelled_status("silent_allow").contains("Ask mode"));
        state.filter = "cov05-browser".into();
    }

    exercise_cov05_detail_presentations(app, &state_rc);
    exercise_cov05_firewall_catalog_helpers(app, &state_rc);
    {
        let mut state = state_rc.borrow_mut();
        let export_count = scorecard_panel::scorecard_export_items(app, &state).len();
        assert!(export_count > 0);
        if let Some(item) = state.scorecard_items.first().cloned() {
            scorecard_panel::open_scorecard_item_details(app, &mut state, &item);
            network_graph_view::open_scorecard_item_from_graph(
                app,
                &mut state,
                &item.item_key,
                true,
            );
        }
        network_graph_view::open_scorecard_item_from_graph(
            app,
            &mut state,
            "missing-cov05-scorecard-item",
            true,
        );
        scorecard_panel::update_scorecard_selection_rows(&state);
        scorecard_panel::schedule_scorecard_publication_continuation(&mut state);
    }
    let (warmup_tx, _warmup_rx) = crossbeam_channel::bounded(1);
    scorecard_panel::submit_scorecard_resource_warmup(&warmup_tx);
    exercise_cov05_firewall_status_variants(app, &state_rc);
    exercise_cov05_assistant_deep_actions(app, &state_rc, &device);
}

fn exercise_cov05_firewall_catalog_helpers(app: &AppWindow, state: &Rc<RefCell<AppState>>) {
    let mut live_conn = cov05_connection();
    live_conn.pid = std::process::id();
    if let Ok(exe) = std::fs::read_link("/proc/self/exe") {
        live_conn.exe = exe.to_string_lossy().into_owned();
    }
    let mut missing_conn = live_conn.clone();
    missing_conn.remote_ip.clear();
    missing_conn.remote_host.clear();
    missing_conn.exe = "/tmp/cov05-script.py".into();
    let mut icmp_conn = live_conn.clone();
    icmp_conn.proto = "icmp".into();
    icmp_conn.remote_port = 0;
    let spec = |allow, destination, any_port, lifetime| FirewallRuleCreationSpec {
        allow,
        destination,
        any_port,
        lifetime,
        origin: "COV05 direct".into(),
    };
    for (conn, creation_spec) in [
        (
            live_conn.clone(),
            spec(
                true,
                Some("192.0.2.53".into()),
                false,
                snm_core::RuleLifetime::Permanent,
            ),
        ),
        (
            live_conn.clone(),
            spec(false, None, true, snm_core::RuleLifetime::UntilReboot),
        ),
        (
            icmp_conn.clone(),
            spec(
                true,
                Some("192.0.2.53".into()),
                true,
                snm_core::RuleLifetime::Once,
            ),
        ),
        (
            missing_conn.clone(),
            spec(
                false,
                Some("cov05.example".into()),
                false,
                snm_core::RuleLifetime::Permanent,
            ),
        ),
    ] {
        let existing = HashSet::from(["conn-2a".to_string()]);
        if let Ok(rule) = firewall_catalog::firewall_rule_from_connection_creation(
            &conn,
            creation_spec,
            &existing,
            42,
        ) {
            assert_eq!(rule.direction, snm_core::RuleDirection::Outbound);
        }
    }
    assert!(
        firewall_catalog::firewall_rule_from_connection_creation(
            &missing_conn,
            spec(true, None, false, snm_core::RuleLifetime::Permanent),
            &HashSet::new(),
            42,
        )
        .is_err()
    );

    for args in [
        vec![],
        vec!["python3".to_string()],
        vec![
            "python3".to_string(),
            "-c".to_string(),
            "print(1)".to_string(),
        ],
        vec![
            "python3".to_string(),
            "-I".to_string(),
            "script.py".to_string(),
        ],
    ] {
        let _ = firewall_catalog::interpreter_script_argument(&args);
    }
    for path in [
        "script.py",
        "script.JS",
        "program",
        "script.ps1",
        "script.lua",
    ] {
        let _ = firewall_catalog::path_looks_interpreted_script(path);
    }
    let _ = firewall_catalog::observed_program_identity(std::process::id(), &live_conn.exe);
    let _ = firewall_catalog::observed_program_identity(0, &live_conn.exe);

    // A real interpreter subprocess exercising script resolution/hashing in
    // the observed-identity paths is the same shape a user script produces.
    #[cfg(target_os = "linux")]
    {
        let script_path =
            std::env::temp_dir().join(format!("cov05-interpreter-{}.py", std::process::id()));
        std::fs::write(&script_path, "import time\ntime.sleep(60)\n")
            .expect("COV05 interpreter script writes");
        let canonical_script = std::fs::canonicalize(&script_path)
            .expect("COV05 interpreter script canonicalizes")
            .to_string_lossy()
            .into_owned();
        if let Ok(mut child) = std::process::Command::new("python3")
            .arg(&canonical_script)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            std::thread::sleep(Duration::from_millis(50));
            let mut interpreter_conn = live_conn.clone();
            interpreter_conn.key = "cov05-interpreter-conn".into();
            interpreter_conn.pid = child.id();
            interpreter_conn.exe = canonical_script.clone();
            let identity =
                firewall_catalog::observed_program_identity(child.id(), &interpreter_conn.exe);
            if let Some(identity) = identity {
                assert_eq!(identity.script.as_deref(), Some(canonical_script.as_str()));
                assert!(identity.script_sha256.is_some());
            }
            let ask_identity = firewall_ui::reliable_ask_offer_identity(&interpreter_conn);
            if let Some(ask_identity) = ask_identity {
                assert_eq!(
                    ask_identity.script.as_deref(),
                    Some(canonical_script.as_str())
                );
            }
            let interpreter_creation = firewall_catalog::firewall_rule_from_connection_creation(
                &interpreter_conn,
                spec(
                    true,
                    Some("192.0.2.53".into()),
                    false,
                    snm_core::RuleLifetime::Permanent,
                ),
                &HashSet::new(),
                43,
            );
            if let Ok(rule) = interpreter_creation {
                assert!(rule.program.is_some());
            }
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = std::fs::remove_file(&script_path);
    }

    let mut rule = cov05_firewall_status().rules[0].clone();
    for (enabled, direction, host, protocol, ports) in [
        (false, snm_core::RuleDirection::Outbound, None, None, vec![]),
        (true, snm_core::RuleDirection::Inbound, None, None, vec![]),
        (
            true,
            snm_core::RuleDirection::Outbound,
            Some("198.51.100.0/24".into()),
            Some("tcp".into()),
            vec![snm_core::PortRange {
                start: 80,
                end: 443,
            }],
        ),
        (
            true,
            snm_core::RuleDirection::Outbound,
            Some("192.0.2.53".into()),
            Some("udp".into()),
            vec![],
        ),
    ] {
        rule.enabled = enabled;
        rule.direction = direction;
        rule.remote_host = host;
        rule.protocol = protocol;
        rule.remote_ports = ports;
        rule.program = None;
        rule.program_sha256 = None;
        rule.user = None;
        let _ = firewall_catalog::connection_firewall_rule_matches(&rule, &live_conn);
    }

    let query = snm_core::AdblockQueryLogEntry {
        client_process_name: Some("cov05-browser".into()),
        client_exe: Some("/usr/bin/cov05-browser".into()),
        client_pid: Some(live_conn.pid),
        ..cov05_adblock_status().recent_queries[0].clone()
    };
    let mut found = cov05_catalog_match();
    let _ = firewall_catalog::catalog_process_display_label(
        &state.borrow(),
        live_conn.pid,
        &live_conn.app,
        &live_conn.exe,
    );
    let _ = firewall_catalog::catalog_process_notification_label(
        &state.borrow(),
        live_conn.pid,
        &live_conn.app,
        &live_conn.exe,
    );
    let _ = firewall_catalog::adblock_query_client_label(&state.borrow(), &query);
    for confidence in ["exact", "probable", "protected_path"] {
        found.confidence = confidence.into();
        for label in ["Application", "Destination", "Port"] {
            let _ = firewall_catalog::catalog_prompt_confidence(label, &found);
            let _ = firewall_catalog::catalog_prompt_line(label, Some(found.clone()));
        }
    }
    found.category = "cloud CDN".into();
    found.summary.clear();
    found.publisher.clear();
    found.recommendation.clear();
    found.user_overridden = true;
    let _ = firewall_catalog::catalog_prompt_line("Destination", Some(found.clone()));
    let _ = firewall_catalog::catalog_prompt_line("Application", None);
    let _ = firewall_catalog::catalog_prompt_line_with_note(
        "Application",
        Some(found),
        "  deterministic\n user note  ",
    );
    let _ = firewall_catalog::catalog_prompt_line_with_note("Application", None, "   ");
    let _ = firewall_catalog::catalog_app_display_label(&state.borrow(), "cov05-browser");

    app.set_details_context_kind("connection".into());
    {
        let mut state_mut = state.borrow_mut();
        state_mut
            .rows
            .insert(live_conn.key.clone(), live_conn.clone());
        state_mut.selected_conn_key = Some(live_conn.key.clone());
    }
    assert!(firewall_catalog::selected_detail_connection(app, state).is_some());
    app.set_details_context_kind(String::new().into());
    assert!(firewall_catalog::selected_detail_connection(app, state).is_none());
}

fn exercise_cov05_detail_presentations(app: &AppWindow, state: &Rc<RefCell<AppState>>) {
    let conn = cov05_connection();
    {
        let mut state = state.borrow_mut();
        let now = std::time::Instant::now();
        state.activity.insert(
            conn.key.clone(),
            ConnectionActivity {
                first_seen: now.checked_sub(Duration::from_secs(120)).unwrap_or(now),
                last_seen: now,
                conn: conn.clone(),
            },
        );
        {
            let mut capture = state
                .capture_state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            capture.status = "Capture active".into();
            capture.capture_active = Some(true);
            capture.kernel_stats_available = true;
            capture.conn_bytes.insert(
                conn.key.clone(),
                crate::capture::ByteCounts { rx: 2048, tx: 1024 },
            );
            capture.conn_metadata.insert(
                conn.key.clone(),
                crate::capture::FlowMetadata {
                    http_host: "cov05.example".into(),
                    user_agent: "cov05-agent".into(),
                    tls_sni: "cov05.example".into(),
                },
            );
            capture.conn_minute_activity.insert(
                conn.key.clone(),
                std::collections::HashMap::from([(
                    1_700_000u64,
                    crate::capture::ByteCounts { rx: 20, tx: 10 },
                )]),
            );
        }

        let seen_hosts = details_panel::observed_hosts_for_conn(&state, &conn);
        let catalog_rows = details_panel::catalog_detail_rows(
            &state,
            &conn.app,
            &conn.exe,
            conn.pid,
            &conn.remote_host,
            &seen_hosts,
            conn.remote_port,
            &conn.proto,
        );
        assert!(catalog_rows.has_match || !catalog_rows.rows.is_empty());
        let score_details = scorecard_panel::score_details_for_conn(&mut state, &conn, 1, true);
        assert!(score_details.score_visible);
        let observation = details_panel::connection_observation(&state, &conn);
        assert!(observation.measurement.contains("exact packet capture"));
        let geo = state.geo_lookup_profiled(&conn.remote_ip);
        let capture_bytes = details_panel::lookup_connection_capture_bytes(&state, &conn.key);
        let capture_metadata = details_panel::lookup_connection_capture_metadata(&state, &conn.key);
        let security_indicator = cov05_blacklist_snapshot().matcher.match_entry(&conn);
        details_panel::show_connection_details(
            app,
            &conn,
            slint::Image::default(),
            geo,
            capture_bytes.clone(),
            capture_metadata.clone(),
            observation,
            catalog_rows,
            security_indicator,
            score_details,
        );
        assert!(app.get_details_visible());

        let mut catalog_conn = conn.clone();
        catalog_conn.key = "cov05-catalog-connection".into();
        catalog_conn.app = "firefox".into();
        catalog_conn.exe = "/usr/bin/firefox".into();
        catalog_conn.remote_host = "firefox.com".into();
        catalog_conn.remote_ip = "192.0.2.54".into();
        state
            .rows
            .insert(catalog_conn.key.clone(), catalog_conn.clone());
        let catalog_seen_hosts = details_panel::observed_hosts_for_conn(&state, &catalog_conn);
        let catalog_match_rows = details_panel::catalog_detail_rows(
            &state,
            &catalog_conn.app,
            &catalog_conn.exe,
            catalog_conn.pid,
            &catalog_conn.remote_host,
            &catalog_seen_hosts,
            catalog_conn.remote_port,
            &catalog_conn.proto,
        );
        assert!(catalog_match_rows.has_match);
        let catalog_score_details =
            scorecard_panel::score_details_for_conn(&mut state, &catalog_conn, 1, true);
        let catalog_observation = details_panel::connection_observation(&state, &catalog_conn);
        let catalog_geo = state.geo_lookup_profiled(&catalog_conn.remote_ip);
        details_panel::show_connection_details(
            app,
            &catalog_conn,
            slint::Image::default(),
            catalog_geo,
            capture_bytes,
            capture_metadata,
            catalog_observation,
            catalog_match_rows,
            None,
            catalog_score_details,
        );

        details_panel::show_app_details(app, &mut state, "cov05-browser", slint::Image::default());
        assert_eq!(app.get_details_title().as_str(), "cov05-browser");
        state.filter.clear();
        state.group_index = 1;
        details_panel::show_group_details(
            app,
            &state,
            "domain::cov05.example",
            "cov05.example",
            1,
            slint::Image::default(),
        );
        assert_eq!(app.get_details_title().as_str(), "cov05.example");
        state.group_index = 2;
        details_panel::show_group_details(
            app,
            &state,
            "country::Unknown country",
            "Unknown country",
            2,
            slint::Image::default(),
        );
        assert_eq!(app.get_details_title().as_str(), "Unknown country");
        state.group_index = 0;
    }
}

fn exercise_cov05_firewall_status_variants(app: &AppWindow, state: &Rc<RefCell<AppState>>) {
    let base = cov05_firewall_status();
    let state = state.borrow();
    let threat_sources = Arc::clone(&state.threat_indicator_sources);
    let icon_preferences = state.icon_preferences;
    let catalog = &state.catalog;

    app.set_details_context_kind("network-device".into());
    app.set_details_item_key("ip:192.0.2.99".into());
    firewall_ui::apply_status(app, &base, catalog, &threat_sources, icon_preferences);
    assert!(app.get_network_device_rule_rows().row_count() > 0);

    let mut sparse = base.clone();
    let mut inbound_without_pid = sparse.blocked[0].clone();
    inbound_without_pid.id = "cov05-blocked-no-pid".into();
    inbound_without_pid.pid = None;
    inbound_without_pid.process_path = None;
    inbound_without_pid.direction = "inbound".into();
    sparse.blocked.push(inbound_without_pid);
    let mut forwarded_without_pid = sparse.blocked[0].clone();
    forwarded_without_pid.id = "cov05-forwarded-blocked".into();
    forwarded_without_pid.pid = None;
    forwarded_without_pid.process_path = None;
    forwarded_without_pid.direction = "forwarded".into();
    sparse.blocked.push(forwarded_without_pid);

    let mut sparse_rule = sparse.rules[0].clone();
    sparse_rule.id = "cov05-sparse-rule".into();
    sparse_rule.enabled = false;
    sparse_rule.program = None;
    sparse_rule.program_script = None;
    sparse_rule.program_sha256 = None;
    sparse_rule.program_script_sha256 = None;
    sparse_rule.remote_host = None;
    sparse_rule.remote_ports.clear();
    sparse_rule.protocol = None;
    sparse_rule.user = None;
    sparse_rule.interface = None;
    sparse_rule.group = "Sparse group".into();
    sparse_rule.note.clear();
    sparse_rule.hit_count = 0;
    sparse_rule.last_hit_unix_ms = 0;
    sparse.rules.push(sparse_rule);
    sparse.rule_groups.push(snm_core::FirewallRuleGroup {
        name: "System updates".into(),
        enabled: true,
        built_in: true,
        protected: true,
        note: "coverage built-in group".into(),
    });
    sparse.inbound_services.push(snm_core::InboundService {
        id: "custom-cov05-empty".into(),
        name: "COV05 portless service".into(),
        enabled: false,
        protocol: "tcp".into(),
        ports: Vec::new(),
        source: snm_core::InboundSource::Lan,
        interface: None,
    });

    app.set_firewall_group_delete_confirm("User rules".into());
    app.set_firewall_rule_filter("cov05".into());
    firewall_ui::apply_status(app, &sparse, catalog, &threat_sources, icon_preferences);
    app.set_firewall_rule_filter(String::new().into());
    for sort_index in [1, 2, 3, 0] {
        app.set_firewall_rule_sort_index(sort_index);
        firewall_ui::apply_status(app, &sparse, catalog, &threat_sources, icon_preferences);
    }

    let mut shadowed = base.clone();
    if let Some(lower) = shadowed.forwarding.device_rules.first().cloned() {
        let mut broad = lower.clone();
        broad.id = "cov05-broad-device-rule".into();
        broad.destination = None;
        broad.protocol = None;
        broad.remote_ports.clear();
        broad.interface = None;
        broad.zone_id = None;
        broad.direction = snm_core::ForwardedDeviceRuleDirection::Both;
        broad.action = snm_core::ForwardedDeviceRuleAction::Drop;
        shadowed.forwarding.device_rules.insert(0, broad);
    }
    shadowed.warnings.push("COV05 firewall warning".into());
    shadowed.install_path_insecure = true;
    firewall_ui::apply_status(app, &shadowed, catalog, &threat_sources, icon_preferences);

    let mut unavailable_traffic = base.clone();
    unavailable_traffic.forwarding_traffic.available = false;
    unavailable_traffic.forwarding_traffic.detail.clear();
    unavailable_traffic.forwarding_traffic.top_talkers.clear();
    firewall_ui::apply_status(
        app,
        &unavailable_traffic,
        catalog,
        &threat_sources,
        icon_preferences,
    );

    let mut pending_full_traffic = base.clone();
    pending_full_traffic.forwarding_traffic.sample_pending = true;
    pending_full_traffic.forwarding_traffic.detail = "COV05 kernel sample".into();
    pending_full_traffic.forwarding_traffic.top_talker_set_full = true;
    firewall_ui::apply_status(
        app,
        &pending_full_traffic,
        catalog,
        &threat_sources,
        icon_preferences,
    );

    let mut inactive = sparse.clone();
    inactive.enabled = false;
    inactive.active = false;
    inactive.forwarding_detected = false;
    inactive.forwarding.enabled = false;
    inactive.last_error = "COV05 deterministic firewall error".into();
    inactive.blocked.clear();
    inactive.threat_indicator_hits.clear();
    firewall_ui::apply_status(app, &inactive, catalog, &threat_sources, icon_preferences);

    app.invoke_firewall_make_device_rule_from_blocked("cov05-forwarded-blocked".into());
    app.set_firewall_group_delete_confirm(String::new().into());
    app.set_details_context_kind(String::new().into());
    app.set_details_item_key(String::new().into());
    firewall_ui::apply_status(app, &shadowed, catalog, &threat_sources, icon_preferences);
    // Editing the broad first device rule while the shadowed status is cached
    // exercises the deterministic shadowing preview against the narrower later
    // rule, and saving it back hits the existing-rule replacement branch.
    app.invoke_firewall_edit_device_rule("cov05-broad-device-rule".into());
    app.invoke_firewall_preview_device_rule();
    app.invoke_firewall_save_device_rule();
    app.invoke_firewall_clear_device_rule_form();
    firewall_ui::apply_status(app, &base, catalog, &threat_sources, icon_preferences);
    // With the populated base status cached, the forwarded blocked event drives
    // the real device-rule prefill and allow-blocked rule construction paths.
    app.invoke_firewall_make_device_rule_from_blocked("cov05-forwarded-blocked".into());
    app.invoke_firewall_allow_blocked("cov05-forwarded-blocked".into());
    // Editing an unchanged /bin/sh-pinned rule preserves the script pin fields
    // through the edit-save round trip validation.
    let mut pinned = base.clone();
    pinned.rules[0].program = Some("/bin/sh".into());
    firewall_ui::apply_status(app, &pinned, catalog, &threat_sources, icon_preferences);
    app.invoke_firewall_edit_rule("cov05-rule".into());
    app.invoke_firewall_save_rule();
    app.invoke_firewall_clear_rule_form();
    #[cfg(unix)]
    {
        // A canonical but unreadable executable exercises the SHA-256 pinning
        // read-error validation branch without requiring any system path.
        use std::os::unix::fs::PermissionsExt;
        let pin_path =
            std::env::temp_dir().join(format!("cov05-unreadable-pin-{}", std::process::id()));
        std::fs::write(&pin_path, b"cov05-unreadable").expect("COV05 pin fixture writes");
        std::fs::set_permissions(&pin_path, std::fs::Permissions::from_mode(0))
            .expect("COV05 pin fixture permission change");
        app.set_firewall_rule_edit_id(String::new().into());
        app.set_firewall_rule_action_index(0);
        app.set_firewall_rule_direction_index(0);
        app.set_firewall_rule_protocol_index(1);
        app.set_firewall_rule_destination("cov05.example".into());
        app.set_firewall_rule_ports("443".into());
        app.set_firewall_rule_program(pin_path.to_string_lossy().into_owned().into());
        app.set_firewall_rule_program_pinned(true);
        app.set_firewall_rule_lifetime_index(0);
        app.invoke_firewall_save_rule();
        app.invoke_firewall_clear_rule_form();
        let _ = std::fs::set_permissions(&pin_path, std::fs::Permissions::from_mode(0o600));
        let _ = std::fs::remove_file(&pin_path);
    }
    firewall_ui::apply_status(app, &base, catalog, &threat_sources, icon_preferences);

    let mut tls = cov05_tls_status();
    tls.lan_proxy_endpoints.clear();
    tls.recent_http[0].detail = "allowed".into();
    firewall_ui::apply_tls_status(app, &tls);
    let mut unavailable_tls = cov05_tls_status();
    unavailable_tls.implementation_available = false;
    unavailable_tls.enabled = false;
    unavailable_tls.proxy_running = false;
    unavailable_tls.ca_present = false;
    unavailable_tls.config.lan_proxy.enabled = false;
    firewall_ui::apply_tls_status(app, &unavailable_tls);
    firewall_ui::apply_tls_status(app, &cov05_tls_status());
}

fn exercise_cov05_assistant_deep_actions(
    app: &AppWindow,
    state: &Rc<RefCell<AppState>>,
    device: &network::NetworkDevice,
) {
    let (tx, _rx) = crossbeam_channel::bounded(32);
    let mut second_device = device.clone();
    second_device.id = "cov05-device-2".into();
    second_device.ipv4_addresses = vec!["192.0.2.100".into()];
    second_device.ipv6_addresses = vec!["2001:db8::100".into()];

    {
        let mut state = state.borrow_mut();
        state.network_devices = vec![device.clone(), second_device];
        network_graph_view::show_network_device_details(app, &mut state, device);
        state.assistant_review_enabled = true;
        state.assistant_firewall_status_available = true;
        state.assistant_adblock_status_available = true;
        state.assistant_visible_rows = 20;
        state.assistant_result = Some(cov05_assistant_result());
        assistant_panel::refresh_assistant_panel(app, &mut state);
    }
    assert!(app.get_assistant_rows().row_count() >= 8);

    app.set_network_device_edit_name("Coverage router".into());
    app.set_network_device_edit_kind_index(1);
    cov05_action(app, || app.invoke_network_device_save());
    cov05_action(app, || app.invoke_network_device_copy_ip());
    cov05_action(app, || app.invoke_network_device_copy_mac());
    cov05_action(app, || app.invoke_network_device_show_connections());
    {
        let mut state = state.borrow_mut();
        network_graph_view::show_network_device_details(app, &mut state, device);
    }
    cov05_action(app, || app.invoke_network_device_forwarding_rule());
    {
        let mut state = state.borrow_mut();
        network_graph_view::show_network_device_details(app, &mut state, device);
    }
    cov05_action(app, || app.invoke_network_device_quarantine());
    {
        let mut state = state.borrow_mut();
        network_graph_view::show_network_device_details(app, &mut state, device);
    }
    cov05_action(app, || {
        app.invoke_network_device_rule_toggled("cov05-device-rule".into(), true)
    });
    cov05_action(app, || {
        app.invoke_network_device_rule_edit("cov05-device-rule".into())
    });
    cov05_action(app, || {
        app.invoke_network_device_rule_remove("cov05-device-rule".into())
    });

    let fixture = cov05_assistant_result();
    {
        let mut state = state.borrow_mut();
        state.scorecard_review_published = true;
        let mut catalog_conn = cov05_connection();
        catalog_conn.key = "cov05-catalog-firefox".into();
        catalog_conn.app = "firefox".into();
        catalog_conn.exe = "/usr/bin/firefox".into();
        catalog_conn.remote_host = "firefox.com".into();
        catalog_conn.remote_ip = "firefox.com".into();
        catalog_conn.remote_port = 443;
        catalog_conn.proto = "tcp".into();
        catalog_conn.service = "https".into();
        state
            .rows
            .insert(catalog_conn.key.clone(), catalog_conn.clone());
        let mut listen_conn = catalog_conn.clone();
        listen_conn.key = "cov05-catalog-listen".into();
        listen_conn.state = "LISTEN".into();
        state.rows.insert(listen_conn.key.clone(), listen_conn);
        let mut review_adblock = cov05_adblock_status();
        review_adblock.recent_queries[0].name = "firefox.com".into();
        review_adblock.recent_queries[0].client_process_name = Some("firefox".into());
        review_adblock.recent_queries[0].client_exe = Some("/usr/bin/firefox".into());
        // Daemon-offline answers interleaved with earlier callbacks flip the
        // availability flag off again; the review request must observe the
        // populated deterministic status as available.
        state.assistant_adblock_status_available = true;
        state.assistant_firewall_status_available = true;
        adblock_ui::apply_adblock_status(app, &review_adblock, false, Some(&mut state));
        let review_request = assistant_panel::assistant_review_request(
            &state,
            assistant::ui_glue::AssistantReviewTrigger::Manual,
        );
        let port_metadata = review_request
            .catalog_port_metadata
            .as_ref()
            .expect("catalog port metadata is available");
        assert!(
            !port_metadata.rows.is_empty(),
            "the real catalog contributes at least one relevant port row"
        );
        let dns_metadata = review_request
            .catalog_dns_metadata
            .as_ref()
            .expect("catalog DNS metadata is available");
        assert!(
            dns_metadata
                .apps
                .values()
                .any(|app| app.catalog_matched && !app.expected_domain_suffixes.is_empty()),
            "the real catalog resolves Firefox DNS metadata with expected domains"
        );
        assert!(assistant_panel::send_assistant_review(
            &mut state,
            &tx,
            assistant::ui_glue::AssistantReviewTrigger::Manual,
        ));
        let _ = assistant_panel::assistant_styled_text("**coverage**", "coverage");
        for key in [
            "firewall_control_settings",
            "firewall_default_policy_settings",
            "threat_intelligence_settings",
            "adblock_list_settings",
            "encrypted_dns_settings",
            "tls_inspection_settings",
            "unknown-cov05-target",
        ] {
            assistant_panel::handle_assistant_protection_open(app, key);
        }
        assistant_panel::open_assistant_case(app, &mut state, "missing-cov05-case");
        assistant_panel::open_assistant_case(app, &mut state, &fixture.findings[0].stable_key);
        state.assistant_review_enabled = false;
        assert!(
            assistant_panel::assistant_followup_review_message(&mut state, &tx).contains("off")
        );
        state.assistant_review_enabled = true;
        let _ = assistant_panel::assistant_followup_review_message(&mut state, &tx);
    }

    for (index, action) in ["allow", "reject", "prompt", "udp", "icmp", "both"]
        .into_iter()
        .enumerate()
    {
        let prefill = assistant::adjust::FirewallRulePrefill {
            destination: Some(format!("{}.cov05.example", index + 1)),
            port: Some(format!("{}", 440 + index)),
            protocol: index.is_multiple_of(2).then(|| action.to_string()),
            direction: index.is_multiple_of(3).then(|| action.to_string()),
            action: (index % 2 == 1).then(|| action.to_string()),
            app: Some(if index.is_multiple_of(2) {
                "/usr/bin/firefox".into()
            } else {
                "firefox contextual name".into()
            }),
            interface: Some("cov05if".into()),
            create_block_rule: index == 4,
            create_inbound_block_rule: index == 5,
            ..Default::default()
        };
        assistant_panel::prefill_new_firewall_rule_form(app, &prefill);
    }

    {
        let state = state.borrow();
        for prefill in [
            assistant::adjust::NetworkDevicePrefill {
                device_id: Some("cov05-device".into()),
                other_device_id: Some("cov05-device-2".into()),
                address: None,
                device_name: None,
                mac: None,
            },
            assistant::adjust::NetworkDevicePrefill {
                device_id: None,
                other_device_id: None,
                address: Some("192.0.2.99".into()),
                device_name: None,
                mac: None,
            },
            assistant::adjust::NetworkDevicePrefill {
                device_id: None,
                other_device_id: None,
                address: None,
                device_name: Some("Coverage router".into()),
                mac: Some("02:00:00:00:00:99".into()),
            },
            assistant::adjust::NetworkDevicePrefill {
                device_id: Some("missing".into()),
                other_device_id: None,
                address: Some("198.51.100.99".into()),
                device_name: Some("missing".into()),
                mac: Some("missing".into()),
            },
        ] {
            let _ = assistant_panel::resolve_assistant_network_devices(&state, &prefill);
        }
        assert!(
            !assistant_panel::forwarded_device_ips(state.network_devices.first(), "192.0.2.99",)
                .is_empty()
        );
        assert_eq!(
            assistant_panel::forwarded_device_ips(None, "192.0.2.101"),
            vec!["192.0.2.101".to_string()]
        );
        for finding in &fixture.findings {
            for adjust in &finding.adjusts {
                let _ = assistant_panel::assistant_adjust_runtime_unavailable(&state, adjust);
            }
        }
    }

    for row in 0..fixture.findings.len() {
        for slot in 0..4 {
            let mut state = state.borrow_mut();
            state.assistant_result = Some(fixture.clone());
            assistant_panel::handle_assistant_adjust_request(app, &mut state, row as i32, slot);
        }
    }

    {
        let mut state = state.borrow_mut();
        let db = state.db.clone();
        state.assistant_pending_mute_key = Some("cov05-browser".into());
        state.assistant_pending_mute_display = None;
        assistant_panel::handle_assistant_pending_mute_confirm(app, &mut state, &db, &tx);
        assert!(!app.get_assistant_pending_mute_visible());
    }

    for slot in 0..3 {
        let mut state = state.borrow_mut();
        state.assistant_result = Some(fixture.clone());
        let db = state.db.clone();
        assistant_panel::handle_assistant_suggestion_request(app, &mut state, &db, &tx, 0, slot);
    }
    for scope in 0..4 {
        let mut state = state.borrow_mut();
        state.assistant_result = Some(fixture.clone());
        let db = state.db.clone();
        assistant_panel::handle_assistant_dismiss_request(app, &mut state, &db, &tx, 0, scope);
    }

    {
        let mut state = state.borrow_mut();
        state.assistant_result = Some(fixture.clone());
        let finding = fixture.findings[0].clone();
        let db = state.db.clone();
        assistant_panel::handle_assistant_mute_request(app, &mut state, &db, &tx, &finding);
        assistant_panel::refresh_assistant_muted_list(app, &db);
        assistant_panel::refresh_assistant_local_data_status(app, &db);
        assert!(
            assistant::store::app_mutes(&db)
                .map(|mutes| !mutes.is_empty())
                .unwrap_or(false),
            "the isolated assistant store records the exercised app mute"
        );
        state.assistant_result = Some(fixture.clone());
        assistant_panel::refresh_assistant_panel(app, &mut state);
    }
}

fn exercise_cov05_rendering_variants(
    app: &AppWindow,
    state: &Rc<RefCell<AppState>>,
    tray: &tray::AppTray,
    tray_panel: &TrayPanel,
) {
    let db = state.borrow().db.clone();
    db.log_event("alert", "blacklist match: cov05 rendering fixture");
    db.log_event("alert", "known trojan port cov05 rendering fixture");
    {
        let mut state_mut = state.borrow_mut();
        let base = cov05_connection();
        let now = std::time::Instant::now();
        for index in 0..7 {
            let mut conn = base.clone();
            conn.key = format!("cov05-render-{index}");
            conn.remote_port = 443 + index as u16;
            conn.local_port = 40_000 + index as u16;
            conn.remote_ip = format!("192.0.2.{}", 60 + index);
            conn.remote_host = match index {
                0 | 1 => "cov05.example".into(),
                2 => "www.firefox.com".into(),
                3 => "firefox.com".into(),
                4 => "other.cov05.example".into(),
                5 => "192.168.99.20".into(),
                _ => "service-cov05.example".into(),
            };
            conn.app = match index {
                2 | 3 => "firefox".into(),
                4 => "cov05-helper".into(),
                _ => "cov05-browser".into(),
            };
            conn.exe = if conn.app == "firefox" {
                "/usr/bin/firefox".into()
            } else if conn.app == "cov05-helper" {
                String::new()
            } else {
                "/usr/bin/cov05-browser".into()
            };
            conn.pid = 4242 + index as u32;
            conn.is_local = index == 5;
            conn.service = match index {
                1 => "https-alt".into(),
                4 => String::new(),
                6 => "cov05-service".into(),
                _ => "https".into(),
            };
            conn.service_category = if index == 4 {
                "trojan".into()
            } else {
                "web".into()
            };
            state_mut.rows.insert(conn.key.clone(), conn.clone());
            state_mut.activity.insert(
                conn.key.clone(),
                ConnectionActivity {
                    first_seen: now
                        .checked_sub(Duration::from_secs(300 + index as u64))
                        .unwrap_or(now),
                    last_seen: now
                        .checked_sub(Duration::from_secs(index as u64))
                        .unwrap_or(now),
                    conn,
                },
            );
        }
        state_mut.filter.clear();
        state_mut.group_index = 0;
        state_mut.selected_app = Some("cov05-browser".into());
        state_mut.expanded_apps.insert("cov05-browser".into());
        state_mut.connection_log.push_front((
            connections_view::now_unix(),
            "cov05 deterministic connection event".into(),
        ));
    }
    for group_index in 0..=2 {
        for sort_index in 0..=2 {
            let mut state = state.borrow_mut();
            state.filter.clear();
            state.group_index = group_index;
            state.sort_index = sort_index;
            state.force_render = true;
            rendering::render(app, &mut state, &db, tray, tray_panel);
        }
    }
    {
        let mut state = state.borrow_mut();
        state.country_filter = Some("LAN".into());
        state.selected_map_country = Some("LAN".into());
        state.force_render = true;
        rendering::render(app, &mut state, &db, tray, tray_panel);
        state.country_filter = None;
        state.selected_map_country = None;
        state.filter = "cov05".into();
        state.force_render = true;
        rendering::render(app, &mut state, &db, tray, tray_panel);
        state.filter = "cov05-browser".into();
    }
}

fn finish_cov05_headless_run(app: &AppWindow, tray_panel: &TrayPanel, tray_menu: &TrayMenu) {
    // Both quit paths are user-visible behavior. Quitting is idempotent in the
    // headless platform, so exercise them after every other assertion/callback.
    drain_cov05_ui(app);
    tray_menu.invoke_update_lists();
    tray_panel.invoke_quit_app();
    tray_menu.invoke_quit_stop_protection();
    tray_menu.invoke_quit_app();
    app.invoke_quit_requested();
}

pub(crate) fn exercise_main_ui_before_event_loop(
    app: &AppWindow,
    tray: &tray::AppTray,
    tray_panel: &TrayPanel,
    tray_menu: &TrayMenu,
    firewall_prompt_window: &FirewallPromptWindow,
    state: &Rc<RefCell<AppState>>,
    channels: Cov05WorkerChannels,
) {
    // Drain startup workers' host-dependent initial messages before enqueueing
    // the deterministic fixture batch. This keeps the bounded event channels
    // from being full merely because startup completed before the test hook.
    drain_cov05_ui(app);
    // Scorecard table publication is intentionally visibility-aware. Select
    // its real tab before the fixture result arrives so the row assertion tests
    // the same path a user sees. Opening that tab legitimately starts one
    // production scoring run; let that run finish first, then inject the
    // deterministic fixture with the same current run id and suppress further
    // automatic rescoring for the remainder of this bounded harness. Without
    // this ordering the real empty startup result can overwrite the fixture in
    // a race, while a zero fixture run id is correctly discarded as stale.
    app.set_current_tab(scorecard::SCORECARD_TAB_ID);
    drain_cov05_ui(app);
    for _ in 0..100 {
        if !state.borrow().scorecard_in_flight {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
        drain_cov05_ui(app);
    }
    let scorecard_run_id = {
        let mut state_mut = state.borrow_mut();
        state_mut.scorecard_last_submitted_at = Some(std::time::Instant::now());
        state_mut.scorecard_run_counter
    };
    mark_cov05_stage("queueing deterministic worker fixtures");
    queue_cov05_worker_messages(app, &channels, scorecard_run_id);
    drain_cov05_ui(app);

    mark_cov05_stage("checking initial fixture models");
    assert!(
        app.get_conn_rows().row_count() > 0,
        "fixture connection is rendered"
    );
    assert!(
        app.get_blacklist_rows().row_count() > 0,
        "fixture blacklist rows are rendered"
    );
    assert!(
        app.get_scorecard_rows().row_count() > 0,
        "fixture scorecard row is rendered"
    );
    assert!(
        app.get_assistant_rows().row_count() > 0,
        "fixture assistant case is rendered"
    );
    assert!(
        app.get_firewall_rule_rows().row_count() > 0,
        "fixture firewall rule is rendered"
    );
    assert!(
        app.get_adblock_list_rows().row_count() > 0,
        "fixture adblock list is rendered"
    );
    assert_eq!(app.get_adblock_blocked_text().as_str(), "5");

    app.set_blacklist_url_text(cov05_loopback_url("/indicators.txt").into());
    app.set_adblock_url_text("https://example.invalid/cov05-adblock.txt".into());
    mark_cov05_stage("connection overview and detail callbacks");
    invoke_connection_overview_and_detail_callbacks(app);
    mark_cov05_stage("settings security and adblock callbacks");
    invoke_settings_security_and_adblock_callbacks(app);
    mark_cov05_stage("firewall and TLS callbacks");
    invoke_firewall_and_tls_callbacks(app);
    mark_cov05_stage("scorecard network and assistant callbacks");
    invoke_scorecard_network_and_assistant_callbacks(app);
    mark_cov05_stage("miscellaneous settings callbacks");
    invoke_misc_settings_callbacks(app);
    mark_cov05_stage("tray and firewall prompt callbacks");
    invoke_tray_and_prompt_callbacks(app, tray_panel, tray_menu, firewall_prompt_window, state);
    mark_cov05_stage("state and detail helper coverage");
    exercise_cov05_state_helpers(app, state);
    mark_cov05_stage("main window closure coverage");
    exercise_cov05_main_window_closure_paths(app, state);
    mark_cov05_stage("geo intelligence and ingest coverage");
    exercise_cov05_geo_and_ingest_paths(app, state);
    mark_cov05_stage("additional production paths");
    exercise_cov05_additional_production_paths(app, state, tray_panel);
    mark_cov05_stage("rendering variants");
    exercise_cov05_rendering_variants(app, state, tray, tray_panel);
    // Let every production one-shot/repeated Slint timer become due once. The
    // custom platform pumps Slint's timer queue explicitly, so this single
    // bounded wait is deterministic and also gives already-spawned detached
    // callback workers enough time to enter their error paths.
    mark_cov05_stage("waiting for one-shot and housekeeping timers");
    std::thread::sleep(Duration::from_millis(10_400));
    drain_cov05_ui(app);
    app.set_blacklist_url_text(cov05_loopback_url("/indicators.txt").into());
    app.set_adblock_url_text("https://example.invalid/cov05-adblock.txt".into());
    invoke_connection_overview_and_detail_callbacks(app);
    invoke_settings_security_and_adblock_callbacks(app);
    invoke_scorecard_network_and_assistant_callbacks(app);
    invoke_misc_settings_callbacks(app);
    drain_cov05_ui(app);
    mark_cov05_stage("finishing through real quit callbacks");
    finish_cov05_headless_run(app, tray_panel, tray_menu);
}

struct EnvVarRestore {
    key: &'static str,
    previous: Option<std::ffi::OsString>,
}

impl EnvVarRestore {
    fn set(key: &'static str, value: &std::path::Path) -> Self {
        let previous = std::env::var_os(key);
        unsafe { std::env::set_var(key, value) };
        Self { key, previous }
    }

    fn set_text(key: &'static str, value: &str) -> Self {
        let previous = std::env::var_os(key);
        unsafe { std::env::set_var(key, value) };
        Self { key, previous }
    }

    fn remove(key: &'static str) -> Self {
        let previous = std::env::var_os(key);
        unsafe { std::env::remove_var(key) };
        Self { key, previous }
    }
}

impl Drop for EnvVarRestore {
    fn drop(&mut self) {
        unsafe {
            if let Some(previous) = &self.previous {
                std::env::set_var(self.key, previous);
            } else {
                std::env::remove_var(self.key);
            }
        }
    }
}

#[test]
fn cov05_headless_main_exercises_binary_ui_behavior() {
    let _watchdog = start_cov05_watchdog();
    install_headless_platform();
    let tempdir = tempfile::tempdir().expect("temporary COV05 data dir");
    let xdg_data_home_path = tempdir.path().join("xdg-data-home");
    let xdg_data_dirs_path = tempdir.path().join("xdg-data-dirs");
    std::fs::create_dir_all(&xdg_data_home_path).expect("COV05 XDG data home creates");
    std::fs::create_dir_all(&xdg_data_dirs_path).expect("COV05 XDG data dir creates");
    let _data_dir = EnvVarRestore::set("SPACENETMON_DATA_DIR", tempdir.path());
    let _xdg_data_home = EnvVarRestore::set("XDG_DATA_HOME", &xdg_data_home_path);
    let _xdg_data_dirs = EnvVarRestore::set("XDG_DATA_DIRS", &xdg_data_dirs_path);
    let namespace = format!("cov05-{}", std::process::id());
    let _cov05_headless = EnvVarRestore::set_text("SPACENETMON_COV05_HEADLESS", "1");
    let _ipc_namespace = EnvVarRestore::set_text("SNM_IPC_NAMESPACE", &namespace);
    let _display = EnvVarRestore::remove("DISPLAY");
    let _wayland_display = EnvVarRestore::remove("WAYLAND_DISPLAY");
    let _dbus = EnvVarRestore::remove("DBUS_SESSION_BUS_ADDRESS");
    let _slint_backend = EnvVarRestore::remove("SLINT_BACKEND");
    let _benchmark_timings = EnvVarRestore::set_text("SPACENETMON_BENCHMARK_TIMINGS", "1");
    let _phase_profile = EnvVarRestore::set_text("SPACENETMON_PHASE_PROFILE", "1");
    // Stage the pinned GeoIP fixture databases into the isolated data directory
    // so the real resolver produces deterministic country/ASN answers for
    // well-known public fixture addresses without any download.
    for database in ["dbip-country-lite.mmdb", "dbip-asn-lite.mmdb"] {
        let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(".devin/verification/pf10-geo-input")
            .join(database);
        if source.is_file() {
            std::fs::copy(&source, tempdir.path().join(database))
                .expect("COV05 GeoIP fixture database copies into the isolated data dir");
        }
    }
    {
        let db = Db::open().expect("preseeded test database opens");
        db.set_setting("geo_auto_downloaded", "1");
        db.set_setting("capture_enabled", "0");
        db.set_setting("lan_discovery_enabled", "0");
        db.set_setting("filter", "cov05-browser");
        db.set_setting("refresh_index", "3");
        db.set_setting("seen_countries", "[\"XX\"]");
        db.set_setting("lan_discovery_interfaces", "cov05if\n\ncov05second");
        db.set_setting("seeded_default_feeds", "1");
        db.set_setting("seeded_default_feeds_version", DEFAULT_FEED_SEED_VERSION);
        db.set_setting("security_update_index", "0");
        db.set_setting("adblock_update_index", "0");
        db.add_favorite("app", "cov05-browser", "coverage fixture");
        db.add_favorite("host", "cov05.example", "coverage fixture");
        db.add_favorite("host", "aus5.mozilla.org", "coverage fixture");
        db.add_blacklist_entries(
            &[("domain", "seeded.cov05.example")],
            "https://example.invalid/cov05-indicators.txt",
        );
        let mut ask_conn = cov05_connection();
        ask_conn.pid = std::process::id();
        if let Ok(exe) = std::fs::read_link("/proc/self/exe") {
            ask_conn.exe = exe.to_string_lossy().into_owned();
        }
        db.record_connection_activity(
            &[cov05_connection(), ask_conn],
            connections_view::now_unix(),
            86_400,
        );
        for key in [
            "notify_favorites",
            "notify_malware",
            "notify_blacklist",
            "notify_adblock",
            "notify_firewall",
            "notify_dns",
            "notify_protection",
            "notify_connection_timeouts",
            "notify_program_changed",
            "notify_firewall_rollback",
            "notify_forwarded_device",
            "notify_connection_waiting",
            "notify_inbound_blocked",
            "notify_list_update_failed",
            "notify_adblock_pause",
        ] {
            db.set_setting(key, "0");
        }
    }

    crate::main().expect("headless COV05 application run exits cleanly");
    assert!(
        HEADLESS_QUIT.load(Ordering::SeqCst),
        "the exercised quit callback reached the headless platform"
    );
}
