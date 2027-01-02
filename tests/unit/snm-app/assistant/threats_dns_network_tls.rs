use super::*;
use crate::assistant::facts::{
    FactCollectorInput, LiveConnectionReviewBatch, LiveConnectionReviewRow, collect_facts,
};
use crate::assistant::network_history::{
    NetworkHistoryActiveConnection, NetworkHistoryApp, NetworkHistoryCountry, NetworkHistoryDevice,
    NetworkHistoryDeviceTransition, NetworkHistoryPort, NetworkHistorySnapshot,
};
use crate::assistant::rolling_windows::{RollingAppDestinationSummary, RollingWindowsSnapshot};
use crate::assistant::status_history::test_support::status_history_snapshot_for_test;
use crate::assistant::status_history::{
    StatusHistoryRow, StatusHistorySource, StatusHistoryState, StatusReasonCode,
};
use crate::network::{NetworkDevice, NetworkInventory};
use crate::scorecard::{
    FactorHit, PREFERENCE_FEATURE_COUNT, ScoreBand, ScoreHistoryPoint, ScoreResult,
    ScorecardFeedbackDecision, ScorecardFeedbackSource, ScorecardMark, ScorecardMarkScope,
    ScoredItem,
};
use snm_core::{
    AdblockListInfo, AdblockStatus, FirewallDaemonStatus, FirewallRule, ForwardedDeviceRule,
    PortRange, RuleAction, RuleDirection,
};

const NOW: i64 = 100 * DAY_MS;
const NOW_U64: u64 = NOW as u64;

fn fact_text(finding: &Finding, name: &str) -> Option<String> {
    let key = FactKey::new(name).ok()?;
    match finding.facts.get(&key) {
        Some(FactValue::Text(value)) => Some(value.clone()),
        _ => None,
    }
}

fn fact_bool(finding: &Finding, name: &str) -> Option<bool> {
    let key = FactKey::new(name).ok()?;
    match finding.facts.get(&key) {
        Some(FactValue::Boolean(value)) => Some(*value),
        _ => None,
    }
}

fn fact_integer(finding: &Finding, name: &str) -> Option<i64> {
    let key = FactKey::new(name).ok()?;
    match finding.facts.get(&key) {
        Some(FactValue::Integer(value) | FactValue::TimestampUnixMs(value)) => Some(*value),
        Some(FactValue::DurationMs(value)) => Some((*value).min(i64::MAX as u64) as i64),
        _ => None,
    }
}

fn finding<'a>(evaluation: &'a ThreatsDnsNetworkTlsEvaluation, kind: &str) -> Option<&'a Finding> {
    evaluation
        .findings
        .iter()
        .find(|finding| finding.kind.as_str() == kind)
}

fn evaluate_snapshot(snapshot: &FactSnapshot) -> ThreatsDnsNetworkTlsEvaluation {
    evaluate_threats_dns_network_tls(snapshot, ThreatsDnsNetworkTlsContext::default())
}

fn adblock_status(lists: Vec<AdblockListInfo>, personal_allow_content: &str) -> AdblockStatus {
    AdblockStatus {
        enabled: true,
        resolver_running: true,
        paused_until_unix_ms: 0,
        listen_port: 53,
        bound_addresses: vec!["127.0.0.1".into()],
        upstreams: vec!["192.0.2.53".into()],
        blocked_answer: "refused".into(),
        query_log_mode: "Full".into(),
        encrypted_dns: snm_core::EncryptedDnsConfig::default(),
        encrypted_dns_status: snm_core::EncryptedDnsRuntimeStatus::default(),
        lan_dns: snm_core::LanDnsRuntimeStatus::default(),
        domain_rule_count: 1,
        network_rule_count: 0,
        unsupported_lines: 0,
        lists,
        stats: snm_core::AdblockStats::default(),
        recent_queries: Vec::new(),
        personal_allow_content: personal_allow_content.into(),
        personal_block_content: String::new(),
        last_error: None,
    }
}

fn adblock_list(
    list_id: u32,
    category: &str,
    enabled: bool,
    updated_unix_ms: u64,
    unsupported_lines: u32,
) -> AdblockListInfo {
    AdblockListInfo {
        list_id,
        name: format!("List {list_id}"),
        license: "CC0".into(),
        category: category.into(),
        enabled,
        url: Some("https://example.com/list.txt".into()),
        domain_rules: 10,
        network_rules: 0,
        unsupported_lines,
        updated_unix_ms,
    }
}

fn evaluate_adblock(status: &AdblockStatus) -> ThreatsDnsNetworkTlsEvaluation {
    let snapshot = collect_facts(
        FactCollectorInput {
            adblock_status: Some(status),
            ..FactCollectorInput::default()
        },
        UnixMillis(NOW),
    );
    evaluate_snapshot(&snapshot)
}

fn scored_item(band: ScoreBand, decision: i32, hits: Vec<FactorHit>) -> ScoredItem {
    ScoredItem {
        item_key: "risky.app|bad.example".into(),
        app_key: "risky.app".into(),
        host_key: "bad.example".into(),
        app_name: "Risky App".into(),
        exe: "/opt/risky".into(),
        destination: "bad.example".into(),
        remote_ip: "192.0.2.99".into(),
        proto: "tcp".into(),
        ports: vec![443],
        country: "US".into(),
        asn: "Example ASN".into(),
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
        first_seen: NOW / 1000 - 100,
        last_seen: NOW / 1000,
        conn: crate::models::Connection::default(),
        result: ScoreResult {
            rule_score: 70,
            attention_score: 70,
            band,
            hits,
            not_checked: Vec::new(),
            unusualness: None,
        },
        learning_status: "ready".into(),
        decision,
        decision_source: None,
        mark_not_applied_text: String::new(),
        suggestion: String::new(),
        features: [0.0; PREFERENCE_FEATURE_COUNT],
        context_facts: crate::scorecard::ContextFacts::default(),
        history: Vec::new(),
    }
}

fn factor_hit(id: &'static str, points: i32) -> FactorHit {
    FactorHit {
        id,
        points,
        text: format!("factor {id}"),
        link: None,
        inactive: false,
    }
}

fn evaluate_scorecard(items: &[ScoredItem]) -> ThreatsDnsNetworkTlsEvaluation {
    let snapshot = collect_facts(
        FactCollectorInput {
            scorecard_items: Some(items),
            ..FactCollectorInput::default()
        },
        UnixMillis(NOW),
    );
    evaluate_snapshot(&snapshot)
}

fn network_history_snapshot(
    app_first_seen_ms: i64,
    exe_mtime_ms: Option<i64>,
    ports: Vec<(u16, i64, u64)>,
    history_since_ms: i64,
) -> NetworkHistorySnapshot {
    let app_key = "risky.app".to_string();
    let mut snapshot = NetworkHistorySnapshot {
        history_since_ms: Some(history_since_ms),
        ..NetworkHistorySnapshot::default()
    };
    snapshot.apps.insert(
        app_key.clone(),
        NetworkHistoryApp {
            app_key: app_key.clone(),
            first_seen_ms: app_first_seen_ms,
            last_seen_ms: NOW,
            days_seen: 1,
            exe_mtime_ms,
        },
    );
    for (port, first_seen_ms, count) in ports {
        snapshot.ports.insert(
            (app_key.clone(), "tcp".to_string(), port),
            NetworkHistoryPort {
                app_key: app_key.clone(),
                proto: "tcp".into(),
                port,
                first_seen_ms,
                last_seen_ms: NOW,
                count,
            },
        );
    }
    snapshot
}

fn mark_network_port_reuse(
    history: &mut NetworkHistorySnapshot,
    port: u16,
    prior_last_seen_ms: i64,
    reuse_first_seen_ms: i64,
) {
    history.port_reuse_observations.insert(
        ("risky.app".to_string(), "tcp".to_string(), port),
        crate::assistant::network_history::NetworkHistoryPortReuse {
            prior_last_seen_ms,
            reused_first_seen_ms: reuse_first_seen_ms,
        },
    );
}

fn firewall_status_with_rules(rules: Vec<FirewallRule>) -> FirewallDaemonStatus {
    FirewallDaemonStatus {
        enabled: true,
        active: true,
        backend: "test".into(),
        input_policy: "drop".into(),
        mode: "silent_deny".into(),
        rules,
        ..FirewallDaemonStatus::default()
    }
}

fn active_scorecard_item(port: u16) -> ScoredItem {
    let mut item = scored_item(ScoreBand::Low, -1, Vec::new());
    item.active_now = true;
    item.active_leaves_computer = true;
    item.active_outbound_initiation_observed = true;
    item.ports = vec![port];
    item
}

fn evaluate_scorecard_history(
    item: &ScoredItem,
    history: &NetworkHistorySnapshot,
    firewall_status: Option<&FirewallDaemonStatus>,
    sensitivity: AssistantSensitivity,
) -> ThreatsDnsNetworkTlsEvaluation {
    let items = std::slice::from_ref(item);
    let snapshot = collect_facts(
        FactCollectorInput {
            firewall_status,
            scorecard_items: Some(items),
            network_history: Some(history),
            ..FactCollectorInput::default()
        },
        UnixMillis(NOW),
    );
    evaluate_threats_dns_network_tls(
        &snapshot,
        ThreatsDnsNetworkTlsContext {
            sensitivity,
            ..ThreatsDnsNetworkTlsContext::default()
        },
    )
}

#[test]
fn low_scorecard_positive_negative_and_trusted_not_when() {
    let item = scored_item(ScoreBand::HighAttention, -1, vec![factor_hit("S04", 70)]);
    let evaluation = evaluate_scorecard(std::slice::from_ref(&item));
    let low = finding(&evaluation, "PB-T03").expect("high-attention item fires");
    assert_eq!(low.severity, Severity::Medium);
    assert_eq!(
        fact_text(low, "item"),
        Some("Risky App to bad.example".into())
    );
    assert_eq!(fact_integer(low, "score"), Some(70));
    assert_eq!(
        fact_text(low, "factor"),
        Some("New destination for this application".into())
    );

    let review = scored_item(ScoreBand::Review, -1, vec![factor_hit("S04", 30)]);
    assert!(finding(&evaluate_scorecard(&[review]), "PB-T03").is_none());

    let trusted = scored_item(ScoreBand::HighAttention, 0, vec![factor_hit("S04", 70)]);
    assert!(
        finding(&evaluate_scorecard(&[trusted]), "PB-T03").is_none(),
        "an explicit looks-fine decision implements the trusted not_when clause"
    );

    let no_main_factor = scored_item(ScoreBand::HighAttention, -1, Vec::new());
    assert!(finding(&evaluate_scorecard(&[no_main_factor]), "PB-T03").is_none());
}

#[test]
fn low_scorecard_prior_first_seen_is_reused() {
    let item = scored_item(ScoreBand::HighAttention, -1, vec![factor_hit("S04", 70)]);
    let items = [item];
    let snapshot = collect_facts(
        FactCollectorInput {
            scorecard_items: Some(&items),
            ..FactCollectorInput::default()
        },
        UnixMillis(NOW),
    );
    let first = evaluate_snapshot(&snapshot);
    let low = finding(&first, "PB-T03").expect("finding exists");
    let prior_seen = UnixMillis(1234);
    let prior = BTreeMap::from([(low.stable_key(), prior_seen)]);
    let with_prior = evaluate_threats_dns_network_tls(
        &snapshot,
        ThreatsDnsNetworkTlsContext {
            prior_first_seen: Some(&prior),
            ..ThreatsDnsNetworkTlsContext::default()
        },
    );
    assert_eq!(
        finding(&with_prior, "PB-T03")
            .expect("finding remains")
            .first_seen,
        prior_seen
    );
}

#[test]
fn stale_list_positive_boundary_and_disabled_negative() {
    let stale = adblock_list(
        7,
        "Ads",
        true,
        NOW_U64 - STALE_LIST_OLDER_THAN_MS as u64 - 1,
        0,
    );
    let status = adblock_status(vec![stale], "");
    let evaluation = evaluate_adblock(&status);
    let stale_finding = finding(&evaluation, "PB-D01").expect("older than 14 days fires");
    assert_eq!(fact_text(stale_finding, "list_name"), Some("List 7".into()));
    assert_eq!(fact_integer(stale_finding, "days"), Some(14));
    assert_eq!(
        fact_bool(stale_finding, "automatic_update_preference_available"),
        Some(false),
        "the missing per-list automatic-update intent is explicit rather than inferred"
    );

    for (enabled, age_adjustment, label) in [
        (
            true,
            0_i64,
            "exactly 14 days is not older than the threshold",
        ),
        (true, 24 * 60 * 60 * 1000, "a fresh list does not fire"),
        (false, -1_i64, "a disabled stale list does not fire"),
    ] {
        let updated = (NOW_U64 as i64 - STALE_LIST_OLDER_THAN_MS + age_adjustment) as u64;
        let list = adblock_list(8, "Ads", enabled, updated, 0);
        let status = adblock_status(vec![list], "");
        assert!(
            finding(&evaluate_adblock(&status), "PB-D01").is_none(),
            "{label}"
        );
    }
}

#[test]
fn broad_allow_positive_negative_and_full_domain_not_when() {
    let status = adblock_status(Vec::new(), "*.x.io\nx.io\nexample.com\n0.0.0.0 a.io\n");
    let evaluation = evaluate_adblock(&status);
    let broad = finding(&evaluation, "PB-D06").expect("short wildcard suffix fires");
    assert_eq!(fact_text(broad, "pattern"), Some("*.x.io".into()));
    assert_eq!(fact_text(broad, "effective_pattern"), Some("x.io".into()));
    assert_eq!(
        evaluation
            .findings
            .iter()
            .filter(|item| item.kind.as_str() == "PB-D06")
            .count(),
        1,
        "plain x.io is a single full domain and the hosts-file exact entry is not a broad suffix"
    );
    assert!(broad_suffix_assessment("x.io").is_none());
    assert!(broad_suffix_assessment("example.com").is_none());
    assert!(broad_suffix_assessment("not a supported domain entry").is_none());
}

#[test]
fn custom_list_problems_positive_boundary_category_and_empty_not_when() {
    let broken = adblock_list(9, "Custom", true, NOW_U64, 6);
    let status = adblock_status(vec![broken], "");
    let evaluation = evaluate_adblock(&status);
    let broken_finding = finding(&evaluation, "PB-D07").expect("more than five bad lines fires");
    assert_eq!(fact_integer(broken_finding, "bad_lines"), Some(6));

    for (category, bad_lines, label) in [
        (
            "Custom",
            5,
            "exactly five bad lines does not exceed the threshold",
        ),
        ("Ads", 6, "a non-custom list is outside this card"),
        ("Custom", 0, "an empty/readable custom list does not fire"),
    ] {
        let list = adblock_list(10, category, true, NOW_U64, bad_lines);
        let status = adblock_status(vec![list], "");
        assert!(
            finding(&evaluate_adblock(&status), "PB-D07").is_none(),
            "{label}"
        );
    }
}

fn network_device(id: &str, mac: &str, ip: &str) -> NetworkDevice {
    NetworkDevice {
        id: id.into(),
        ipv4_addresses: vec![ip.into()],
        mac: mac.into(),
        vendor: "Example Vendor".into(),
        hostname: format!("{id}.lan"),
        first_seen: NOW / 1000 - 48 * 60 * 60,
        last_seen: NOW / 1000 - 10,
        online: true,
        ..NetworkDevice::default()
    }
}

fn inventory(devices: Vec<NetworkDevice>) -> NetworkInventory {
    let observed_ids = devices.iter().map(|device| device.id.clone()).collect();
    NetworkInventory {
        devices,
        observed_ids,
        ..NetworkInventory::default()
    }
}

fn evaluate_inventory(inventory: &NetworkInventory) -> ThreatsDnsNetworkTlsEvaluation {
    let snapshot = collect_facts(
        FactCollectorInput {
            network_inventory: Some(inventory),
            ..FactCollectorInput::default()
        },
        UnixMillis(NOW),
    );
    evaluate_snapshot(&snapshot)
}

#[test]
fn new_device_positive_negative_and_prior_address_not_when() {
    let mut recent = network_device("mac:02:00:00:00:00:01", "02:00:00:00:00:01", "192.0.2.11");
    recent.first_seen = (NOW - 60 * 60 * 1000) / 1000;
    let recent_inventory = inventory(vec![recent]);
    let evaluation = evaluate_inventory(&recent_inventory);
    let new = finding(&evaluation, "PB-N01").expect("recent inventory first-seen fires");
    assert_eq!(fact_text(new, "ip"), Some("192.0.2.11".into()));
    assert_eq!(fact_text(new, "vendor"), Some("Example Vendor".into()));

    let mut old = network_device("mac:02:00:00:00:00:02", "02:00:00:00:00:02", "192.0.2.12");
    old.first_seen = (NOW - NEW_DEVICE_INVENTORY_WINDOW_MS - 1) / 1000;
    assert!(
        finding(&evaluate_inventory(&inventory(vec![old])), "PB-N01").is_none(),
        "an old inventory first-seen, including a device approved under an earlier address, does not fire"
    );

    let mut computer = network_device(
        crate::network::THIS_COMPUTER_ID,
        "02:00:00:00:00:03",
        "192.0.2.13",
    );
    computer.first_seen = (NOW - 60 * 1000) / 1000;
    assert!(
        finding(&evaluate_inventory(&inventory(vec![computer])), "PB-N01").is_none(),
        "this computer is not a newly joined network device"
    );
}

#[test]
fn many_open_services_positive_boundary_and_user_kind_not_when() {
    let mut many = network_device("mac:02:00:00:00:00:11", "02:00:00:00:00:11", "192.0.2.21");
    many.open_ports = vec![22, 80, 443, 631, 5000, 9000];
    let evaluation = evaluate_inventory(&inventory(vec![many]));
    let open = finding(&evaluation, "PB-N02").expect("more than five open ports fires");
    assert_eq!(fact_integer(open, "count"), Some(6));

    let mut boundary = network_device("mac:02:00:00:00:00:12", "02:00:00:00:00:12", "192.0.2.22");
    boundary.open_ports = vec![22, 80, 443, 631, 5000];
    assert!(
        finding(&evaluate_inventory(&inventory(vec![boundary])), "PB-N02").is_none(),
        "exactly five open service ports does not exceed the threshold"
    );

    for kind in [
        crate::network::DeviceKind::Router,
        crate::network::DeviceKind::Nas,
    ] {
        let mut infrastructure =
            network_device("mac:02:00:00:00:00:13", "02:00:00:00:00:13", "192.0.2.23");
        infrastructure.open_ports = vec![22, 80, 443, 631, 5000, 9000];
        infrastructure.user_kind = Some(kind);
        assert!(
            finding(
                &evaluate_inventory(&inventory(vec![infrastructure])),
                "PB-N02"
            )
            .is_none(),
            "a user-marked router/NAS implements the not_when clause"
        );
    }
}

fn forwarded_status(device_rules: Vec<ForwardedDeviceRule>) -> FirewallDaemonStatus {
    let mut status = FirewallDaemonStatus {
        enabled: true,
        active: true,
        input_policy: "drop".into(),
        mode: "silent_deny".into(),
        ..FirewallDaemonStatus::default()
    };
    status.forwarding.enabled = true;
    status.forwarding.policy = snm_core::ForwardingPolicy::Drop;
    status.forwarding.device_rules = device_rules;
    status.forwarding_traffic.available = true;
    status.forwarding_traffic.top_talkers = vec![snm_core::ForwardedDeviceTrafficCounter {
        address: "192.168.1.20".into(),
        family: "ipv4".into(),
        packets: 3,
        bytes: 300,
        expires_seconds: 60,
    }];
    status
}

fn evaluate_forwarded(
    status: &FirewallDaemonStatus,
    inventory: &NetworkInventory,
) -> ThreatsDnsNetworkTlsEvaluation {
    let snapshot = collect_facts(
        FactCollectorInput {
            firewall_status: Some(status),
            network_inventory: Some(inventory),
            ..FactCollectorInput::default()
        },
        UnixMillis(NOW),
    );
    evaluate_snapshot(&snapshot)
}

#[test]
fn unmanaged_forwarded_device_positive_covered_negative_and_forwarding_not_when() {
    let inventory = inventory(Vec::new());
    let evaluation = evaluate_forwarded(&forwarded_status(Vec::new()), &inventory);
    let unmanaged = finding(&evaluation, "PB-N03").expect("uncovered forwarded device fires");
    assert_eq!(
        fact_text(unmanaged, "device_name"),
        Some("192.168.1.20".into())
    );

    let covered_rule = ForwardedDeviceRule {
        id: "device-rule".into(),
        device_ips: vec!["192.168.1.20".into()],
        enabled: true,
        expiry: snm_core::ForwardedDeviceRuleExpiry::Never,
        ..ForwardedDeviceRule::default()
    };
    assert!(
        finding(
            &evaluate_forwarded(&forwarded_status(vec![covered_rule]), &inventory),
            "PB-N03"
        )
        .is_none(),
        "an enabled exact-IP managed-device rule covers the forwarded source"
    );

    let mut off = forwarded_status(Vec::new());
    off.forwarding.enabled = false;
    assert!(
        finding(&evaluate_forwarded(&off, &inventory), "PB-N03").is_none(),
        "forwarding off implements the card not_when clause"
    );

    let truncated_status = forwarded_status(Vec::new());
    let mut snapshot = collect_facts(
        FactCollectorInput {
            firewall_status: Some(&truncated_status),
            network_inventory: Some(&inventory),
            ..FactCollectorInput::default()
        },
        UnixMillis(NOW),
    );
    let truncated_key = FactKey::new("firewall.status.forwarded_rule_rows_truncated")
        .expect("valid truncation key");
    for fact in &mut snapshot.facts {
        if fact.key == truncated_key {
            fact.value = FactValue::Integer(1);
        }
    }
    assert!(
        finding(&evaluate_snapshot(&snapshot), "PB-N03").is_none(),
        "a truncated managed-rule inventory cannot prove that the device is unmanaged"
    );
}

#[test]
fn unmanaged_forwarded_subject_case_merges_with_rules_policy_card() {
    let status = forwarded_status(Vec::new());
    let inventory = inventory(Vec::new());
    let snapshot = collect_facts(
        FactCollectorInput {
            firewall_status: Some(&status),
            network_inventory: Some(&inventory),
            ..FactCollectorInput::default()
        },
        UnixMillis(NOW),
    );
    let network_evaluation = evaluate_snapshot(&snapshot);
    let rules_evaluation = crate::assistant::rules_policy::evaluate_rules_policy(
        &snapshot,
        crate::assistant::rules_policy::RulesPolicyContext::default(),
    );
    let cases = crate::assistant::review::review_cases(
        network_evaluation
            .findings
            .into_iter()
            .chain(rules_evaluation.findings),
    )
    .expect("same forwarded-device subject merges");
    assert_eq!(cases.len(), 1);
    assert_eq!(
        cases[0]
            .findings
            .iter()
            .map(|finding| finding.kind.as_str())
            .collect::<Vec<_>>(),
        vec!["PB-N03", "PB-R15"]
    );
}

fn conflict_device(id: &str, mac: &str) -> NetworkDevice {
    network_device(id, mac, "192.0.2.77")
}

#[test]
fn shared_address_positive_negative_and_stale_not_when() {
    let left = conflict_device("mac:02:00:00:00:00:21", "02:00:00:00:00:21");
    let right = conflict_device("mac:02:00:00:00:00:22", "02:00:00:00:00:22");
    let evaluation = evaluate_inventory(&inventory(vec![left, right]));
    let conflict =
        finding(&evaluation, "PB-N04").expect("two recent online MACs sharing an IP fire");
    assert_eq!(fact_text(conflict, "ip"), Some("192.0.2.77".into()));

    let first = conflict_device("mac:02:00:00:00:00:23", "02:00:00:00:00:23");
    let same_mac = conflict_device("mac:02:00:00:00:00:23:clone", "02:00:00:00:00:23");
    assert!(
        finding(
            &evaluate_inventory(&inventory(vec![first, same_mac])),
            "PB-N04"
        )
        .is_none(),
        "the same hardware address is not two different hardware addresses"
    );

    let stale = conflict_device("mac:02:00:00:00:00:24", "02:00:00:00:00:24");
    let mut recent = conflict_device("mac:02:00:00:00:00:25", "02:00:00:00:00:25");
    let mut stale = stale;
    stale.last_seen = (NOW - SHARED_ADDRESS_RECENT_WINDOW_MS - 1) / 1000;
    recent.last_seen = NOW / 1000;
    assert!(
        finding(
            &evaluate_inventory(&inventory(vec![stale, recent])),
            "PB-N04"
        )
        .is_none(),
        "the stale-device not_when clause suppresses the conflict"
    );

    let offline = conflict_device("mac:02:00:00:00:00:26", "02:00:00:00:00:26");
    let mut online = conflict_device("mac:02:00:00:00:00:27", "02:00:00:00:00:27");
    let mut offline = offline;
    offline.online = false;
    online.online = true;
    assert!(
        finding(
            &evaluate_inventory(&inventory(vec![offline, online])),
            "PB-N04"
        )
        .is_none(),
        "offline inventory rows cannot prove simultaneous use"
    );
}

#[test]
fn unknown_vendor_positive_negative_and_private_address_not_when() {
    let mut unknown = network_device("mac:02:00:00:00:00:31", "02:00:00:00:00:31", "192.0.2.31");
    unknown.vendor.clear();
    unknown.user_label.clear();
    let evaluation = evaluate_inventory(&inventory(vec![unknown]));
    let unknown_finding = finding(&evaluation, "PB-N05").expect("unknown non-private vendor fires");
    assert_eq!(
        fact_text(unknown_finding, "mac"),
        Some("02:00:00:00:00:31".into())
    );

    let mut private = network_device("mac:02:00:00:00:00:32", "02:00:00:00:00:32", "192.0.2.32");
    private.vendor = "Private address".into();
    private.user_label.clear();
    assert!(
        finding(&evaluate_inventory(&inventory(vec![private])), "PB-N05").is_none(),
        "the explicit private/randomized-MAC label implements the not_when clause"
    );

    let mut named = network_device("mac:02:00:00:00:00:33", "02:00:00:00:00:33", "192.0.2.33");
    named.vendor.clear();
    named.user_label = "Known device".into();
    assert!(finding(&evaluate_inventory(&inventory(vec![named])), "PB-N05").is_none());

    let mut no_mac = network_device("ip:192.0.2.34", "", "192.0.2.34");
    no_mac.vendor.clear();
    no_mac.user_label.clear();
    assert!(
        finding(&evaluate_inventory(&inventory(vec![no_mac])), "PB-N05").is_none(),
        "without a MAC the app cannot fill the card's hardware-address variable"
    );
}

#[test]
fn batch2_scorecard_factor_cards_positive_negative_and_exact_facts() {
    let cases = [
        ("S01", "PB-T13", Severity::High),
        ("S02", "PB-T14", Severity::High),
        ("S03", "PB-T15", Severity::Medium),
        ("S04", "PB-T16", Severity::Medium),
        ("S05", "PB-T17", Severity::Medium),
        ("S06", "PB-T18", Severity::Low),
        ("S07", "PB-T19", Severity::Medium),
        ("S08", "PB-T20", Severity::High),
        ("S09", "PB-T21", Severity::Medium),
        ("S10", "PB-T22", Severity::High),
        ("S11", "PB-T23", Severity::Medium),
        ("S12", "PB-T24", Severity::High),
        ("R03", "PB-T25", Severity::Medium),
        ("U01", "PB-T26", Severity::Medium),
    ];
    for (factor_id, kind, severity) in cases {
        let item = scored_item(
            ScoreBand::HighAttention,
            -1,
            vec![factor_hit(factor_id, 20)],
        );
        let evaluation = evaluate_scorecard(std::slice::from_ref(&item));
        let factor_finding = finding(&evaluation, kind)
            .unwrap_or_else(|| panic!("active factor {factor_id} must fire {kind}"));
        assert_eq!(factor_finding.severity, severity);
        assert_eq!(factor_finding.subject.id, "risky.app|bad.example");
        assert_eq!(
            fact_text(factor_finding, "item_key"),
            Some("risky.app|bad.example".into())
        );
        assert_eq!(fact_integer(factor_finding, "score"), Some(70));
        assert_eq!(fact_integer(factor_finding, "decision"), Some(-1));
        assert_eq!(
            fact_text(factor_finding, "exe"),
            Some("/opt/risky".to_string())
        );
        assert!(
            fact_text(factor_finding, "factor").is_some_and(|value| !value.is_empty()),
            "factor title fallback must always be non-empty"
        );

        let unrelated = scored_item(ScoreBand::HighAttention, -1, vec![factor_hit("S99", 20)]);
        assert!(
            finding(&evaluate_scorecard(&[unrelated]), kind).is_none(),
            "{kind} must not fire without {factor_id}"
        );

        let looks_fine = scored_item(ScoreBand::HighAttention, 0, vec![factor_hit(factor_id, 20)]);
        assert!(
            finding(&evaluate_scorecard(&[looks_fine]), kind).is_none(),
            "an explicit looks-fine decision suppresses {kind}"
        );
    }
}

fn expected_catalog_item(host: &str, suffixes: &[&str]) -> ScoredItem {
    let mut item = scored_item(
        ScoreBand::HighAttention,
        -1,
        vec![
            factor_hit("S04", 20),
            factor_hit("S05", 20),
            factor_hit("S06", 20),
        ],
    );
    item.item_key = format!("risky.app|{host}");
    item.host_key = host.into();
    item.destination = host.into();
    item.catalog_entry_name = "risky-entry".into();
    item.catalog_expected_domain_suffixes = suffixes
        .iter()
        .map(|suffix| (*suffix).to_string())
        .collect();
    item
}

#[test]
fn expected_domain_suffix_matching_is_exact_dot_bounded_and_case_normalized() {
    for (destination, suffix) in [
        ("example.com", "example.com"),
        ("cdn.example.com", "example.com"),
        ("deep.cdn.example.com", "example.com"),
        ("CDN.EXAMPLE.COM", "example.com"),
        ("cdn.example.com", "EXAMPLE.COM"),
        ("cdn.example.com.", "example.com"),
    ] {
        assert!(
            host_matches_exact_or_dot_boundary(destination, suffix),
            "{destination} must match expected suffix {suffix}"
        );
    }
    for (destination, suffix) in [
        ("badexample.com", "example.com"),
        ("example.com.evil", "example.com"),
        ("example.com", "cdn.example.com"),
        ("192.0.2.0/24", "example.com"),
        ("", "example.com"),
        ("example.com", ""),
    ] {
        assert!(
            !host_matches_exact_or_dot_boundary(destination, suffix),
            "{destination} must not match expected suffix {suffix}"
        );
    }

    let suffixes = vec!["example.com".to_string()];
    for kind in ["PB-T08", "PB-T16", "PB-T17", "PB-T18"] {
        assert!(
            expected_destination_suppression_matches(
                kind,
                "risky-entry",
                "cdn.example.com",
                &suffixes,
            ),
            "{kind} is in the owner-approved suppression set"
        );
    }
    assert!(
        !expected_destination_suppression_matches(
            "PB-T19",
            "risky-entry",
            "cdn.example.com",
            &suffixes,
        ),
        "the suppression set does not widen to other threat cards"
    );
}

#[test]
fn expected_destination_suppresses_t16_t17_t18_for_exact_subdomain_and_case_variants() {
    for host in [
        "example.com",
        "cdn.example.com",
        "deep.cdn.example.com",
        "CDN.EXAMPLE.COM",
    ] {
        let item = expected_catalog_item(host, &["ExAmple.COM"]);
        let evaluation = evaluate_scorecard(std::slice::from_ref(&item));
        for kind in ["PB-T16", "PB-T17", "PB-T18"] {
            assert!(
                finding(&evaluation, kind).is_none(),
                "{kind} must be suppressed for expected destination {host}"
            );
        }
    }
}

#[test]
fn expected_destination_does_not_suppress_unknown_listless_or_nonmatching_apps() {
    let mut unknown = expected_catalog_item("cdn.example.com", &["example.com"]);
    unknown.catalog_entry_name.clear();
    let without_list = expected_catalog_item("cdn.example.com", &[]);
    let cases = [
        ("unknown catalog application", unknown),
        ("known application without an expected list", without_list),
        (
            "suffix text without a dot boundary",
            expected_catalog_item("badexample.com", &["example.com"]),
        ),
        (
            "expected suffix as a parent of a different domain",
            expected_catalog_item("example.com.evil", &["example.com"]),
        ),
        (
            "completely different destination",
            expected_catalog_item("unrelated.test", &["example.com"]),
        ),
    ];
    for (label, item) in cases {
        let evaluation = evaluate_scorecard(std::slice::from_ref(&item));
        for kind in ["PB-T16", "PB-T17", "PB-T18"] {
            assert!(
                finding(&evaluation, kind).is_some(),
                "{kind} must still fire for {label}"
            );
        }
    }
}

#[test]
fn scorecard_factor_findings_carry_suggestion_context_facts() {
    let mut item = scored_item(ScoreBand::HighAttention, 1, vec![factor_hit("S01", 20)]);
    item.catalog_category = "security".into();
    item.catalog_protected_path = true;
    let evaluation = evaluate_scorecard(std::slice::from_ref(&item));
    let finding = finding(&evaluation, "PB-T13").expect("active factor fires");
    assert_eq!(fact_integer(finding, "decision"), Some(1));
    assert_eq!(fact_text(finding, "exe"), Some("/opt/risky".to_string()));
    assert_eq!(
        fact_text(finding, "catalog_category"),
        Some("security".to_string())
    );
    assert_eq!(fact_bool(finding, "catalog_protected_path"), Some(true));
}

#[test]
fn batch2_scorecard_incomplete_and_truncation_visibility() {
    let mut inactive_hit = factor_hit("S01", 0);
    inactive_hit.inactive = true;
    let mut item = scored_item(ScoreBand::Review, -1, Vec::new());
    item.result.not_checked = vec![inactive_hit];
    let evaluation = evaluate_scorecard(std::slice::from_ref(&item));
    let incomplete = finding(&evaluation, "PB-T27").expect("inactive checks fire");
    assert_eq!(fact_integer(incomplete, "unavailable_check_count"), Some(1));
    assert_eq!(fact_integer(incomplete, "decision"), Some(-1));
    assert_eq!(
        fact_text(incomplete, "item_key"),
        Some("risky.app|bad.example".into())
    );

    let complete = scored_item(ScoreBand::Review, -1, Vec::new());
    assert!(
        finding(&evaluate_scorecard(&[complete]), "PB-T27").is_none(),
        "no inactive factor rows means no incomplete-check finding"
    );

    let truncated_item = scored_item(ScoreBand::HighAttention, -1, vec![factor_hit("S04", 70)]);
    let truncated_items = vec![truncated_item; 1001];
    let truncated_evaluation = evaluate_scorecard(&truncated_items);
    let truncated = finding(&truncated_evaluation, "PB-T28")
        .expect("one row beyond the bounded inventory fires");
    assert_eq!(
        fact_integer(truncated, "omitted_scorecard_row_count"),
        Some(1)
    );
    assert_eq!(
        fact_text(truncated, "item_key"),
        Some("risky.app|bad.example".into()),
        "the approved card requires a deterministic scorecard detail key"
    );

    let untruncated = scored_item(ScoreBand::HighAttention, -1, vec![factor_hit("S04", 70)]);
    assert!(
        finding(&evaluate_scorecard(&[untruncated]), "PB-T28").is_none(),
        "a complete scorecard inventory does not fire"
    );
}

fn visibility_firewall_status() -> FirewallDaemonStatus {
    FirewallDaemonStatus {
        enabled: true,
        active: true,
        backend: "linux-nftables".into(),
        input_policy: "drop".into(),
        mode: "silent_deny".into(),
        ..FirewallDaemonStatus::default()
    }
}

fn blocked_connection(id: &str) -> snm_core::FirewallBlockedConnection {
    snm_core::FirewallBlockedConnection {
        id: id.into(),
        time_unix_ms: NOW_U64 - 1_000,
        process_name: String::new(),
        pid: None,
        process_path: None,
        source: "prompt".into(),
        source_port: None,
        destination: "198.51.100.10".into(),
        destination_port: Some(443),
        protocol: "tcp".into(),
        direction: "outbound".into(),
        rule_id: None,
        reason: "blocked".into(),
        decision_source: "test".into(),
        decision_kind: "rule".into(),
        decision_subject: "test-rule".into(),
        decision_rule_action: "block".into(),
        decision_rule_group: String::new(),
        count: 1,
    }
}

fn evaluate_visibility_firewall(status: &FirewallDaemonStatus) -> ThreatsDnsNetworkTlsEvaluation {
    let snapshot = collect_facts(
        FactCollectorInput {
            firewall_status: Some(status),
            ..FactCollectorInput::default()
        },
        UnixMillis(NOW),
    );
    evaluate_snapshot(&snapshot)
}

#[test]
fn batch2_blocked_history_capacity_and_process_visibility_are_platform_honest() {
    let mut full = visibility_firewall_status();
    full.blocked = (0..snm_core::MAX_FIREWALL_BLOCKED_HISTORY_ENTRIES)
        .map(|index| blocked_connection(&format!("blocked-{index}")))
        .collect();
    let full_evaluation = evaluate_visibility_firewall(&full);
    let capacity = finding(&full_evaluation, "PB-T29").expect("exact capacity fires");
    assert_eq!(
        fact_integer(capacity, "retained_blocked_row_count"),
        Some(snm_core::MAX_FIREWALL_BLOCKED_HISTORY_ENTRIES as i64)
    );

    let mut below = visibility_firewall_status();
    below.blocked = (0..snm_core::MAX_FIREWALL_BLOCKED_HISTORY_ENTRIES - 1)
        .map(|index| blocked_connection(&format!("blocked-{index}")))
        .collect();
    assert!(
        finding(&evaluate_visibility_firewall(&below), "PB-T29").is_none(),
        "one row below capacity does not fire"
    );

    let mut unattributed = visibility_firewall_status();
    unattributed.blocked = vec![blocked_connection("blocked-no-process")];
    let unattributed_evaluation = evaluate_visibility_firewall(&unattributed);
    let no_process = finding(&unattributed_evaluation, "PB-T30")
        .expect("Linux outbound row without process identity fires");
    assert_eq!(
        fact_text(no_process, "destination"),
        Some("198.51.100.10".into())
    );

    let mut attributed_row = blocked_connection("blocked-with-process");
    attributed_row.pid = Some(123);
    attributed_row.process_name = "example-app".into();
    let mut attributed = visibility_firewall_status();
    attributed.blocked = vec![attributed_row];
    assert!(
        finding(&evaluate_visibility_firewall(&attributed), "PB-T30").is_none(),
        "pid plus process display is process identity"
    );

    let mut inbound_row = blocked_connection("blocked-inbound");
    inbound_row.direction = "inbound".into();
    let mut inbound = visibility_firewall_status();
    inbound.blocked = vec![inbound_row];
    assert!(
        finding(&evaluate_visibility_firewall(&inbound), "PB-T30").is_none(),
        "the approved card explicitly excludes inbound traffic"
    );

    let mut other_platform = visibility_firewall_status();
    other_platform.backend = "windows-wfp".into();
    other_platform.blocked = vec![blocked_connection("blocked-no-process")];
    assert!(
        finding(&evaluate_visibility_firewall(&other_platform), "PB-T30").is_none(),
        "platforms without implemented attribution are honestly excluded"
    );
}

#[test]
fn batch2_threat_hit_truncation_and_positive_hit_facts() {
    let hit = |index: usize, count: u64| snm_core::ThreatIndicatorHit {
        kind: "ip".into(),
        value: format!("198.51.100.{index}"),
        count,
        last_unix_ms: NOW_U64 - 1_000,
    };

    let mut truncated = visibility_firewall_status();
    truncated.threat_indicator_hits = (0..=1024).map(|index| hit(index, 0)).collect();
    let truncated_evaluation = evaluate_visibility_firewall(&truncated);
    let omitted = finding(&truncated_evaluation, "PB-T31")
        .expect("one hit row beyond the collection bound fires");
    assert_eq!(
        fact_integer(omitted, "omitted_threat_hit_row_count"),
        Some(1)
    );

    let mut untruncated = visibility_firewall_status();
    untruncated.threat_indicator_hits = (0..1024).map(|index| hit(index, 0)).collect();
    assert!(
        finding(&evaluate_visibility_firewall(&untruncated), "PB-T31").is_none(),
        "exactly fitting the collection bound is not truncation"
    );

    let mut positive = visibility_firewall_status();
    positive.threat_indicator_hits = vec![hit(1, 3)];
    let positive_evaluation = evaluate_visibility_firewall(&positive);
    let threat_hit = finding(&positive_evaluation, "PB-T32").expect("positive hit delta fires");
    assert_eq!(fact_text(threat_hit, "threat_kind"), Some("ip".into()));
    assert_eq!(fact_text(threat_hit, "value"), Some("198.51.100.1".into()));
    assert_eq!(fact_integer(threat_hit, "hit_count"), Some(3));
    assert_eq!(
        fact_integer(threat_hit, "last"),
        Some(NOW - 1_000),
        "the exact last-hit timestamp is typed evidence"
    );

    let mut zero = visibility_firewall_status();
    zero.threat_indicator_hits = vec![hit(1, 0)];
    assert!(
        finding(&evaluate_visibility_firewall(&zero), "PB-T32").is_none(),
        "a zero delta does not fire"
    );
}

fn batch2_dns_base() -> AdblockStatus {
    adblock_status(
        vec![adblock_list(100, "Ads", true, NOW_U64, 0)],
        "example.com\n",
    )
}

#[test]
fn batch2_dns_resolver_state_positive_and_negative_cases() {
    let mut resolver_down = batch2_dns_base();
    resolver_down.resolver_running = false;
    assert!(
        finding(&evaluate_adblock(&resolver_down), "PB-D09").is_some(),
        "enabled filtering with a stopped resolver fires"
    );
    let mut disabled = resolver_down.clone();
    disabled.enabled = false;
    assert!(
        finding(&evaluate_adblock(&disabled), "PB-D09").is_none(),
        "disabled filtering implements the negative case"
    );
    assert!(
        finding(&evaluate_adblock(&batch2_dns_base()), "PB-D09").is_none(),
        "a running resolver does not fire"
    );

    let mut error = batch2_dns_base();
    error.last_error = Some("resolver bind failed".into());
    let error_evaluation = evaluate_adblock(&error);
    let error_finding = finding(&error_evaluation, "PB-D10").expect("DNS error fires");
    assert_eq!(
        fact_text(error_finding, "error"),
        Some("resolver bind failed".into())
    );
    assert!(finding(&evaluate_adblock(&batch2_dns_base()), "PB-D10").is_none());

    let mut encrypted_inactive = batch2_dns_base();
    encrypted_inactive.encrypted_dns.enabled = true;
    encrypted_inactive.encrypted_dns_status.active = false;
    assert!(
        finding(&evaluate_adblock(&encrypted_inactive), "PB-D11").is_some(),
        "enabled but inactive encrypted DNS fires"
    );
    let mut encrypted_active = encrypted_inactive.clone();
    encrypted_active.encrypted_dns_status.active = true;
    assert!(
        finding(&evaluate_adblock(&encrypted_active), "PB-D11").is_none(),
        "active encrypted DNS does not fire"
    );
    assert!(
        finding(&evaluate_adblock(&batch2_dns_base()), "PB-D11").is_none(),
        "disabled encrypted DNS does not fire"
    );

    let mut encrypted_error = batch2_dns_base();
    encrypted_error.encrypted_dns_status.last_error = "upstream handshake failed".into();
    let encrypted_error_evaluation = evaluate_adblock(&encrypted_error);
    let encrypted_error_finding =
        finding(&encrypted_error_evaluation, "PB-D12").expect("encrypted-DNS error fires");
    assert_eq!(
        fact_text(encrypted_error_finding, "error"),
        Some("upstream handshake failed".into())
    );
    assert!(finding(&evaluate_adblock(&batch2_dns_base()), "PB-D12").is_none());

    let mut failures = batch2_dns_base();
    failures.encrypted_dns_status.encrypted_failures_total = 2;
    let failure_evaluation = evaluate_adblock(&failures);
    let failure_finding = finding(&failure_evaluation, "PB-D13").expect("failure counter fires");
    assert_eq!(
        fact_integer(failure_finding, "encrypted_dns_failure_count"),
        Some(2)
    );
    assert!(finding(&evaluate_adblock(&batch2_dns_base()), "PB-D13").is_none());

    let mut upstream_errors = batch2_dns_base();
    upstream_errors.stats.upstream_errors_total = 3;
    let upstream_evaluation = evaluate_adblock(&upstream_errors);
    let upstream_finding =
        finding(&upstream_evaluation, "PB-D14").expect("upstream error counter fires");
    assert_eq!(
        fact_integer(upstream_finding, "upstream_error_count"),
        Some(3)
    );
    assert!(finding(&evaluate_adblock(&batch2_dns_base()), "PB-D14").is_none());

    let mut no_upstreams = batch2_dns_base();
    no_upstreams.upstreams.clear();
    assert!(
        finding(&evaluate_adblock(&no_upstreams), "PB-D15").is_some(),
        "an empty upstream list fires while encrypted DNS is inactive"
    );
    let mut encrypted_active = no_upstreams.clone();
    encrypted_active.encrypted_dns_status.active = true;
    assert!(
        finding(&evaluate_adblock(&encrypted_active), "PB-D15").is_none(),
        "active encrypted DNS implements the card not_when clause"
    );
    assert!(
        finding(&evaluate_adblock(&batch2_dns_base()), "PB-D15").is_none(),
        "one configured upstream is the negative case"
    );

    let mut reduced_logging = batch2_dns_base();
    reduced_logging.query_log_mode = "BlockedOnly".into();
    let logging_evaluation = evaluate_adblock(&reduced_logging);
    let logging = finding(&logging_evaluation, "PB-D16").expect("non-Full query logging fires");
    assert_eq!(fact_text(logging, "mode"), Some("BlockedOnly".into()));
    assert!(
        finding(&evaluate_adblock(&batch2_dns_base()), "PB-D16").is_none(),
        "the exact runtime spelling Full is the negative case"
    );

    let mut paused = batch2_dns_base();
    paused.paused_until_unix_ms = NOW_U64 + 60_000;
    let paused_evaluation = evaluate_adblock(&paused);
    let paused_finding = finding(&paused_evaluation, "PB-D18").expect("future pause fires");
    assert!(fact_text(paused_finding, "until").is_some());
    let mut expired = batch2_dns_base();
    expired.paused_until_unix_ms = NOW_U64 - 1;
    assert!(finding(&evaluate_adblock(&expired), "PB-D18").is_none());
}

fn adblock_query(
    name: &str,
    result: &str,
    time_unix_ms: u64,
    process_name: Option<&str>,
) -> snm_core::AdblockQueryLogEntry {
    snm_core::AdblockQueryLogEntry {
        time_unix_ms,
        name: name.into(),
        query_type: "A".into(),
        result: result.into(),
        matched_pattern: (result == "blocked").then(|| "blocked.example".into()),
        list_id: (result == "blocked").then_some(1),
        client_addr: Some("127.0.0.1".into()),
        client_pid: process_name.map(|_| 1234),
        client_process_name: process_name.map(str::to_string),
        client_exe: process_name.map(|name| format!("/usr/bin/{name}")),
    }
}

fn dns_behavior_query(
    name: &str,
    query_type: &str,
    result: &str,
    age_ms: u64,
    process_name: Option<&str>,
) -> snm_core::AdblockQueryLogEntry {
    let mut row = adblock_query(name, result, NOW_U64 - age_ms, process_name);
    row.query_type = query_type.into();
    row
}

fn dns_catalog_metadata(
    apps: &[(&str, &str, &[&str])],
    lookalike_domains: &[&str],
) -> crate::assistant::facts::CatalogDnsMetadataBatch {
    let apps = apps
        .iter()
        .map(|(app_key, category, expected)| {
            (
                (*app_key).to_string(),
                crate::assistant::facts::CatalogDnsAppMetadata {
                    app_key: (*app_key).to_string(),
                    process_name: (*app_key).to_string(),
                    exe: format!("/usr/bin/{app_key}"),
                    display_name: (*app_key).to_string(),
                    catalog_matched: !category.is_empty() || !expected.is_empty(),
                    catalog_entry_name: if !category.is_empty() || !expected.is_empty() {
                        format!("{app_key}-entry")
                    } else {
                        String::new()
                    },
                    catalog_category: (*category).to_string(),
                    catalog_background_class: String::new(),
                    expected_domain_suffixes: expected
                        .iter()
                        .map(|domain| (*domain).to_string())
                        .collect(),
                    expected_domain_suffixes_truncated: false,
                },
            )
        })
        .collect();
    crate::assistant::facts::CatalogDnsMetadataBatch {
        apps,
        omitted_app_count: 0,
        lookalike_services: std::sync::Arc::new(
            crate::assistant::dns_detectors::DnsLookAlikeServiceIndex::new(
                lookalike_domains
                    .iter()
                    .map(|domain| (*domain).to_string())
                    .collect::<Vec<_>>(),
            ),
        ),
    }
}

fn default_dns_catalog_metadata() -> crate::assistant::facts::CatalogDnsMetadataBatch {
    dns_catalog_metadata(&[("sample", "", &[])], &["microsoft.com"])
}

fn evaluate_adblock_dns(
    status: &AdblockStatus,
    metadata: Option<&crate::assistant::facts::CatalogDnsMetadataBatch>,
    sensitivity: AssistantSensitivity,
) -> ThreatsDnsNetworkTlsEvaluation {
    let snapshot = collect_facts(
        FactCollectorInput {
            adblock_status: Some(status),
            catalog_dns_metadata: metadata,
            ..FactCollectorInput::default()
        },
        UnixMillis(NOW),
    );
    evaluate_threats_dns_network_tls(
        &snapshot,
        ThreatsDnsNetworkTlsContext {
            sensitivity,
            ..ThreatsDnsNetworkTlsContext::default()
        },
    )
}

fn distinct_count(evaluation: &ThreatsDnsNetworkTlsEvaluation, kind: &str) -> usize {
    evaluation
        .findings
        .iter()
        .filter(|finding| finding.kind.as_str() == kind)
        .count()
}

#[test]
fn dt26b_y01_long_names_fire_boundary_exclusions_and_missing_attribution() {
    let metadata = default_dns_catalog_metadata();
    let mut status = batch2_dns_base();
    status.recent_queries = (0..20)
        .map(|index| {
            dns_behavior_query(
                &format!("{}{}.example", "a".repeat(58), index),
                "A",
                "forwarded",
                1_000,
                Some("sample"),
            )
        })
        .collect();
    let evaluation = evaluate_adblock_dns(&status, Some(&metadata), AssistantSensitivity::Normal);
    let long_name_finding = finding(&evaluation, "PB-Y01").expect("20 distinct long names fire");
    assert_eq!(long_name_finding.severity, Severity::Medium);
    assert_eq!(fact_text(long_name_finding, "app"), Some("sample".into()));
    assert_eq!(fact_integer(long_name_finding, "count"), Some(20));
    assert_eq!(fact_integer(long_name_finding, "minutes"), Some(10));

    assert!(
        finding(
            &evaluate_adblock_dns(&status, None, AssistantSensitivity::Normal),
            "PB-Y01"
        )
        .is_none(),
        "unknown catalog exclusion facts suppress rather than guessing"
    );

    status.recent_queries.pop();
    assert!(
        finding(
            &evaluate_adblock_dns(&status, Some(&metadata), AssistantSensitivity::Normal),
            "PB-Y01"
        )
        .is_none(),
        "19 distinct names are below the Normal boundary"
    );

    let mut outside = batch2_dns_base();
    outside.recent_queries = (0..20)
        .map(|index| {
            dns_behavior_query(
                &format!("{}{}.example", "a".repeat(58), index),
                "A",
                "forwarded",
                10 * 60 * 1000 + 1,
                Some("sample"),
            )
        })
        .collect();
    assert!(
        finding(
            &evaluate_adblock_dns(&outside, Some(&metadata), AssistantSensitivity::Normal),
            "PB-Y01"
        )
        .is_none(),
        "rows outside the fixed ten-minute window do not count"
    );

    let mut unattributed = batch2_dns_base();
    unattributed.recent_queries = (0..20)
        .map(|index| {
            dns_behavior_query(
                &format!("{}{}.example", "a".repeat(58), index),
                "A",
                "forwarded",
                1_000,
                None,
            )
        })
        .collect();
    assert!(
        finding(
            &evaluate_adblock_dns(&unattributed, Some(&metadata), AssistantSensitivity::Normal),
            "PB-Y01"
        )
        .is_none(),
        "per-app cards never fire without process attribution"
    );
}

#[test]
fn dt26b_y01_expected_domain_and_sensitivity_scaling() {
    let mut status = batch2_dns_base();
    status.recent_queries = (0..20)
        .map(|index| {
            dns_behavior_query(
                &format!("{}{}.expected.example", "a".repeat(52), index),
                "A",
                "forwarded",
                1_000,
                Some("sample"),
            )
        })
        .collect();
    let excluded = dns_catalog_metadata(&[("sample", "", &["expected.example"])], &[]);
    assert!(
        finding(
            &evaluate_adblock_dns(&status, Some(&excluded), AssistantSensitivity::Normal),
            "PB-Y01"
        )
        .is_none(),
        "catalog expected domains implement the card exclusion"
    );

    let metadata = default_dns_catalog_metadata();
    assert!(
        finding(
            &evaluate_adblock_dns(&status, Some(&metadata), AssistantSensitivity::Low),
            "PB-Y01"
        )
        .is_none(),
        "Low sensitivity doubles the count threshold"
    );
    status.recent_queries.truncate(10);
    assert!(
        finding(
            &evaluate_adblock_dns(&status, Some(&metadata), AssistantSensitivity::High),
            "PB-Y01"
        )
        .is_some(),
        "High sensitivity halves the count threshold"
    );
}

#[test]
fn dt26b_y02_unusual_types_count_lookups_and_mail_txt_exclusion() {
    let metadata = default_dns_catalog_metadata();
    let mut status = batch2_dns_base();
    status.recent_queries = (0..20)
        .map(|index| {
            dns_behavior_query(
                "same.example",
                ["TXT", "NULL", "ANY"][index % 3],
                "forwarded",
                1_000,
                Some("sample"),
            )
        })
        .collect();
    let evaluation = evaluate_adblock_dns(&status, Some(&metadata), AssistantSensitivity::Normal);
    let unusual_type_finding = finding(&evaluation, "PB-Y02").expect("20 unusual lookups fire");
    assert_eq!(fact_integer(unusual_type_finding, "count"), Some(20));
    status.recent_queries.pop();
    assert!(
        finding(
            &evaluate_adblock_dns(&status, Some(&metadata), AssistantSensitivity::Normal),
            "PB-Y02"
        )
        .is_none(),
        "19 unusual lookups do not fire"
    );

    let mut txt_only = batch2_dns_base();
    txt_only.recent_queries = (0..20)
        .map(|_| dns_behavior_query("same.example", "TXT", "forwarded", 1_000, Some("sample")))
        .collect();
    let mail = dns_catalog_metadata(&[("sample", "email", &[])], &[]);
    assert!(
        finding(
            &evaluate_adblock_dns(&txt_only, Some(&mail), AssistantSensitivity::Normal),
            "PB-Y02"
        )
        .is_none(),
        "mail applications are excluded for TXT only"
    );
    txt_only.recent_queries[0].query_type = "NULL".into();
    assert!(
        finding(
            &evaluate_adblock_dns(&txt_only, Some(&mail), AssistantSensitivity::Normal),
            "PB-Y02"
        )
        .is_none(),
        "the remaining 19 TXT rows are still excluded for a mail app"
    );

    let mut null_only = batch2_dns_base();
    null_only.recent_queries = (0..20)
        .map(|_| dns_behavior_query("same.example", "NULL", "forwarded", 1_000, Some("sample")))
        .collect();
    assert!(
        finding(
            &evaluate_adblock_dns(&null_only, Some(&mail), AssistantSensitivity::Normal),
            "PB-Y02"
        )
        .is_some(),
        "the mail exclusion is limited to TXT rows"
    );

    let mut sensitivity_rows = batch2_dns_base();
    sensitivity_rows.recent_queries = (0..20)
        .map(|index| {
            dns_behavior_query(
                "same.example",
                ["TXT", "NULL", "ANY"][index % 3],
                "forwarded",
                1_000,
                Some("sample"),
            )
        })
        .collect();
    assert!(
        finding(
            &evaluate_adblock_dns(
                &sensitivity_rows,
                Some(&metadata),
                AssistantSensitivity::Low
            ),
            "PB-Y02"
        )
        .is_none(),
        "Low sensitivity doubles the unusual-query count threshold"
    );
    sensitivity_rows.recent_queries.truncate(10);
    assert!(
        finding(
            &evaluate_adblock_dns(
                &sensitivity_rows,
                Some(&metadata),
                AssistantSensitivity::High
            ),
            "PB-Y02"
        )
        .is_some(),
        "High sensitivity halves the unusual-query count threshold"
    );
}

#[test]
fn dt26b_y03_nxdomain_app_or_computer_scope_and_boundaries() {
    let mut metadata = default_dns_catalog_metadata();
    metadata
        .apps
        .get_mut("sample")
        .expect("sample metadata")
        .display_name = "Sample App".into();
    let mut status = batch2_dns_base();
    status.recent_queries = (0..30)
        .map(|index| {
            dns_behavior_query(
                &format!("missing-{index}.example"),
                "A",
                "NXDOMAIN",
                1_000,
                Some("sample"),
            )
        })
        .collect();
    let evaluation = evaluate_adblock_dns(&status, Some(&metadata), AssistantSensitivity::Normal);
    let failing_name_finding =
        finding(&evaluation, "PB-Y03").expect("30 distinct NXDOMAIN names fire");
    assert_eq!(failing_name_finding.severity, Severity::Low);
    assert_eq!(
        fact_text(failing_name_finding, "scope"),
        Some("Sample App".into())
    );
    assert_eq!(fact_integer(failing_name_finding, "count"), Some(30));
    assert_eq!(
        distinct_count(&evaluation, "PB-Y03"),
        1,
        "fully attributed evidence emits one app-scoped row"
    );

    status.recent_queries.pop();
    assert!(
        finding(
            &evaluate_adblock_dns(&status, Some(&metadata), AssistantSensitivity::Normal),
            "PB-Y03"
        )
        .is_none(),
        "29 distinct failing names do not fire"
    );

    let mut computer = batch2_dns_base();
    computer.recent_queries = (0..30)
        .map(|index| {
            dns_behavior_query(
                &format!("missing-{index}.example"),
                "A",
                "nxdomain",
                1_000,
                None,
            )
        })
        .collect();
    let evaluation = evaluate_adblock_dns(&computer, Some(&metadata), AssistantSensitivity::Normal);
    let computer_finding =
        finding(&evaluation, "PB-Y03").expect("unattributed rows may use computer scope");
    assert_eq!(
        fact_text(computer_finding, "scope"),
        Some("this computer".into())
    );
    assert!(
        finding(
            &evaluate_adblock_dns(&computer, None, AssistantSensitivity::Normal),
            "PB-Y03"
        )
        .is_some(),
        "computer-scope failing lookups do not depend on catalog exclusions"
    );

    let mut forwarded = batch2_dns_base();
    forwarded.recent_queries = (0..30)
        .map(|index| {
            dns_behavior_query(
                &format!("missing-{index}.example"),
                "A",
                "forwarded",
                1_000,
                Some("sample"),
            )
        })
        .collect();
    assert!(
        finding(
            &evaluate_adblock_dns(&forwarded, Some(&metadata), AssistantSensitivity::Normal),
            "PB-Y03"
        )
        .is_none(),
        "the verified production blocked/forwarded result strings never satisfy NXDOMAIN"
    );

    let mut sensitivity_rows = batch2_dns_base();
    sensitivity_rows.recent_queries = (0..30)
        .map(|index| {
            dns_behavior_query(
                &format!("missing-{index}.example"),
                "A",
                "NXDOMAIN",
                1_000,
                Some("sample"),
            )
        })
        .collect();
    assert!(
        finding(
            &evaluate_adblock_dns(
                &sensitivity_rows,
                Some(&metadata),
                AssistantSensitivity::Low
            ),
            "PB-Y03"
        )
        .is_none(),
        "Low sensitivity doubles the failing-name count threshold"
    );
    sensitivity_rows.recent_queries.truncate(15);
    assert!(
        finding(
            &evaluate_adblock_dns(
                &sensitivity_rows,
                Some(&metadata),
                AssistantSensitivity::High
            ),
            "PB-Y03"
        )
        .is_some(),
        "High sensitivity halves the failing-name count threshold"
    );
}

#[test]
fn dt26b_y04_random_names_entropy_window_exclusions_and_sensitivity() {
    let metadata = default_dns_catalog_metadata();
    let alphabet = "abcdefghijklmn".chars().collect::<Vec<_>>();
    let random_name = |shift: usize| {
        alphabet
            .iter()
            .cycle()
            .skip(shift)
            .take(14)
            .collect::<String>()
            + ".test"
    };
    let mut status = batch2_dns_base();
    status.recent_queries = (0..10)
        .map(|index| {
            dns_behavior_query(&random_name(index), "A", "forwarded", 1_000, Some("sample"))
        })
        .collect();
    let evaluation = evaluate_adblock_dns(&status, Some(&metadata), AssistantSensitivity::Normal);
    let random_name_finding =
        finding(&evaluation, "PB-Y04").expect("10 random-looking distinct names fire");
    assert_eq!(fact_integer(random_name_finding, "count"), Some(10));
    assert_eq!(fact_integer(random_name_finding, "minutes"), Some(10));
    status.recent_queries.pop();
    assert!(
        finding(
            &evaluate_adblock_dns(&status, Some(&metadata), AssistantSensitivity::Normal),
            "PB-Y04"
        )
        .is_none(),
        "9 distinct random-looking names do not fire"
    );

    let excluded = dns_catalog_metadata(&[("sample", "", &["test"])], &[]);
    let mut status = batch2_dns_base();
    status.recent_queries = (0..10)
        .map(|index| {
            dns_behavior_query(&random_name(index), "A", "forwarded", 1_000, Some("sample"))
        })
        .collect();
    assert!(
        finding(
            &evaluate_adblock_dns(&status, Some(&excluded), AssistantSensitivity::Normal),
            "PB-Y04"
        )
        .is_none(),
        "catalog expected domains suppress random-name counting"
    );

    let mut content_network = batch2_dns_base();
    content_network.recent_queries = (0..10)
        .map(|index| {
            dns_behavior_query(
                &(random_name(index).replace(".test", ".fastly.net")),
                "A",
                "forwarded",
                1_000,
                Some("sample"),
            )
        })
        .collect();
    assert!(
        finding(
            &evaluate_adblock_dns(
                &content_network,
                Some(&metadata),
                AssistantSensitivity::Normal
            ),
            "PB-Y04"
        )
        .is_none(),
        "the fixed built-in content-network suffix list suppresses random-name counting"
    );
    assert!(
        finding(
            &evaluate_adblock_dns(&status, Some(&metadata), AssistantSensitivity::Low),
            "PB-Y04"
        )
        .is_none(),
        "Low sensitivity doubles the distinct-name threshold"
    );
    status.recent_queries.truncate(5);
    assert!(
        finding(
            &evaluate_adblock_dns(&status, Some(&metadata), AssistantSensitivity::High),
            "PB-Y04"
        )
        .is_some(),
        "High sensitivity halves the distinct-name threshold"
    );
}

#[test]
fn dt26b_y05_lookalike_is_high_only_exact_match_safe_and_attributed() {
    let metadata = default_dns_catalog_metadata();
    let mut status = batch2_dns_base();
    status.recent_queries = vec![dns_behavior_query(
        "microsft.com",
        "A",
        "forwarded",
        1_000,
        Some("sample"),
    )];
    let high = evaluate_adblock_dns(&status, Some(&metadata), AssistantSensitivity::High);
    let lookalike_finding =
        finding(&high, "PB-Y05").expect("edit-distance-one catalog domain fires at High");
    assert_eq!(lookalike_finding.severity, Severity::Low);
    assert_eq!(fact_text(lookalike_finding, "app"), Some("sample".into()));
    assert_eq!(
        fact_text(lookalike_finding, "domain"),
        Some("microsft.com".into())
    );
    assert_eq!(
        fact_text(lookalike_finding, "similar_to"),
        Some("microsoft.com".into())
    );
    for sensitivity in [AssistantSensitivity::Normal, AssistantSensitivity::Low] {
        assert!(
            finding(
                &evaluate_adblock_dns(&status, Some(&metadata), sensitivity),
                "PB-Y05"
            )
            .is_none(),
            "Y05 never fires outside High sensitivity"
        );
    }

    for safe_name in ["microsoft.com", "login.microsoft.com"] {
        let mut safe = batch2_dns_base();
        safe.recent_queries = vec![dns_behavior_query(
            safe_name,
            "A",
            "forwarded",
            1_000,
            Some("sample"),
        )];
        assert!(
            finding(
                &evaluate_adblock_dns(&safe, Some(&metadata), AssistantSensitivity::High),
                "PB-Y05"
            )
            .is_none(),
            "{safe_name} is exact or a subdomain and cannot fire"
        );
    }
    let mut unattributed = batch2_dns_base();
    unattributed.recent_queries = vec![dns_behavior_query(
        "microsft.com",
        "A",
        "forwarded",
        1_000,
        None,
    )];
    assert!(
        finding(
            &evaluate_adblock_dns(&unattributed, Some(&metadata), AssistantSensitivity::High),
            "PB-Y05"
        )
        .is_none(),
        "the program variable cannot be filled without attribution"
    );
}

#[test]
fn dt26b_y06_mostly_blocked_requires_full_log_and_exact_ratio() {
    let metadata = default_dns_catalog_metadata();
    let mut status = batch2_dns_base();
    status.recent_queries = (0..50)
        .map(|index| {
            dns_behavior_query(
                &format!("name-{index}.example"),
                "A",
                if index < 40 { "blocked" } else { "forwarded" },
                1_000,
                Some("sample"),
            )
        })
        .collect();
    let evaluation = evaluate_adblock_dns(&status, Some(&metadata), AssistantSensitivity::Normal);
    let mostly_blocked_finding =
        finding(&evaluation, "PB-Y06").expect("exactly 40 of 50 blocked fires");
    assert_eq!(fact_integer(mostly_blocked_finding, "blocked"), Some(40));
    assert_eq!(fact_integer(mostly_blocked_finding, "total"), Some(50));
    assert!(
        finding(
            &evaluate_adblock_dns(&status, None, AssistantSensitivity::Normal),
            "PB-Y06"
        )
        .is_some(),
        "mostly-blocked evidence has no catalog exclusion dependency"
    );

    status.recent_queries[40].result = "blocked".into();
    status.recent_queries[41].result = "blocked".into();
    status.recent_queries.pop();
    assert!(
        finding(
            &evaluate_adblock_dns(&status, Some(&metadata), AssistantSensitivity::Normal),
            "PB-Y06"
        )
        .is_none(),
        "fewer than 50 total lookups do not fire"
    );

    let mut ratio_below = batch2_dns_base();
    ratio_below.recent_queries = (0..50)
        .map(|index| {
            dns_behavior_query(
                &format!("name-{index}.example"),
                "A",
                if index < 39 { "blocked" } else { "forwarded" },
                1_000,
                Some("sample"),
            )
        })
        .collect();
    assert!(
        finding(
            &evaluate_adblock_dns(&ratio_below, Some(&metadata), AssistantSensitivity::Normal),
            "PB-Y06"
        )
        .is_none(),
        "39 of 50 is below the exact 80 percent boundary"
    );

    let mut blocked_only = batch2_dns_base();
    blocked_only.query_log_mode = "BlockedOnly".into();
    blocked_only.recent_queries = (0..50)
        .map(|index| {
            dns_behavior_query(
                &format!("name-{index}.example"),
                "A",
                "blocked",
                1_000,
                Some("sample"),
            )
        })
        .collect();
    assert!(
        finding(
            &evaluate_adblock_dns(&blocked_only, Some(&metadata), AssistantSensitivity::Normal),
            "PB-Y06"
        )
        .is_none(),
        "BlockedOnly logging cannot prove the denominator"
    );

    let mut high_fixture = batch2_dns_base();
    high_fixture.recent_queries = (0..25)
        .map(|index| {
            dns_behavior_query(
                &format!("name-{index}.example"),
                "A",
                if index < 10 { "blocked" } else { "forwarded" },
                1_000,
                Some("sample"),
            )
        })
        .collect();
    assert!(
        finding(
            &evaluate_adblock_dns(&high_fixture, Some(&metadata), AssistantSensitivity::High),
            "PB-Y06"
        )
        .is_some(),
        "High sensitivity halves the lookup-count and share thresholds"
    );
    assert!(
        finding(
            &evaluate_adblock_dns(&high_fixture, Some(&metadata), AssistantSensitivity::Low),
            "PB-Y06"
        )
        .is_none(),
        "Low sensitivity doubles those thresholds"
    );
}

#[test]
fn batch2_dns_query_log_capacity_uses_raw_retained_rows() {
    let mut full = batch2_dns_base();
    full.recent_queries = (0..snm_core::MAX_DNS_QUERY_LOG_ENTRIES)
        .map(|_| adblock_query("same.example", "allowed", NOW_U64 - 1_000, None))
        .collect();
    let evaluation = evaluate_adblock(&full);
    let capacity = finding(&evaluation, "PB-D17")
        .expect("500 raw rows fire even when they aggregate to one row");
    assert_eq!(
        fact_integer(capacity, "retained_query_row_count"),
        Some(snm_core::MAX_DNS_QUERY_LOG_ENTRIES as i64)
    );

    let mut below = batch2_dns_base();
    below.recent_queries = (0..snm_core::MAX_DNS_QUERY_LOG_ENTRIES - 1)
        .map(|_| adblock_query("same.example", "allowed", NOW_U64 - 1_000, None))
        .collect();
    assert!(
        finding(&evaluate_adblock(&below), "PB-D17").is_none(),
        "499 raw rows do not fire"
    );
}

#[test]
fn batch2_dns_list_state_quality_and_truncation_cases() {
    let empty_lists = adblock_status(Vec::new(), "");
    assert!(
        finding(&evaluate_adblock(&empty_lists), "PB-D19").is_some(),
        "enabled filtering without an enabled list fires"
    );
    let mut filtering_disabled = empty_lists.clone();
    filtering_disabled.enabled = false;
    assert!(
        finding(&evaluate_adblock(&filtering_disabled), "PB-D19").is_none(),
        "disabled filtering is the explicit negative case"
    );
    assert!(finding(&evaluate_adblock(&batch2_dns_base()), "PB-D19").is_none());
    let many_disabled_lists = (0..257)
        .map(|index| adblock_list(400 + index, "Ads", false, NOW_U64, 0))
        .collect::<Vec<_>>();
    assert!(
        finding(
            &evaluate_adblock(&adblock_status(many_disabled_lists, "")),
            "PB-D19"
        )
        .is_none(),
        "truncated list inventory cannot prove that no enabled list exists"
    );

    let mut empty_rule_list = adblock_list(101, "Ads", true, NOW_U64, 0);
    empty_rule_list.domain_rules = 0;
    empty_rule_list.network_rules = 0;
    let empty_rule_status = adblock_status(vec![empty_rule_list], "");
    let empty_rule_evaluation = evaluate_adblock(&empty_rule_status);
    let no_rules = finding(&empty_rule_evaluation, "PB-D20").expect("enabled zero-rule list fires");
    assert_eq!(fact_text(no_rules, "list_name"), Some("List 101".into()));

    let mut network_rule_list = adblock_list(102, "Ads", true, NOW_U64, 0);
    network_rule_list.domain_rules = 0;
    network_rule_list.network_rules = 1;
    assert!(
        finding(
            &evaluate_adblock(&adblock_status(vec![network_rule_list], "")),
            "PB-D20"
        )
        .is_none(),
        "any positive rule count is negative evidence"
    );
    let mut disabled_empty = adblock_list(103, "Ads", false, NOW_U64, 0);
    disabled_empty.domain_rules = 0;
    disabled_empty.network_rules = 0;
    assert!(
        finding(
            &evaluate_adblock(&adblock_status(vec![disabled_empty], "")),
            "PB-D20"
        )
        .is_none(),
        "disabled zero-rule lists do not fire"
    );

    let many_lists = (0..257)
        .map(|index| adblock_list(200 + index, "Ads", true, NOW_U64, 0))
        .collect::<Vec<_>>();
    let truncated_lists = adblock_status(many_lists, "");
    let truncated_lists_evaluation = evaluate_adblock(&truncated_lists);
    let omitted_lists = finding(&truncated_lists_evaluation, "PB-D21")
        .expect("one list beyond the collector bound fires");
    assert_eq!(
        fact_integer(omitted_lists, "omitted_list_row_count"),
        Some(1)
    );
    let exact_lists = (0..256)
        .map(|index| adblock_list(200 + index, "Ads", true, NOW_U64, 0))
        .collect::<Vec<_>>();
    assert!(
        finding(
            &evaluate_adblock(&adblock_status(exact_lists, "")),
            "PB-D21"
        )
        .is_none(),
        "exactly fitting the collection bound is not truncation"
    );

    let long_allow = (0..1025)
        .map(|index| format!("allow{index}.example"))
        .collect::<Vec<_>>()
        .join("\n");
    let truncated_allow = adblock_status(
        vec![adblock_list(300, "Ads", true, NOW_U64, 0)],
        &long_allow,
    );
    let truncated_allow_evaluation = evaluate_adblock(&truncated_allow);
    let omitted_allow = finding(&truncated_allow_evaluation, "PB-D22")
        .expect("one personal allow row beyond the collector bound fires");
    assert_eq!(
        fact_text(omitted_allow, "list_name"),
        Some("allow list".into())
    );
    assert_eq!(
        fact_integer(omitted_allow, "omitted_personal_entry_count"),
        Some(1)
    );

    let mut truncated_block = batch2_dns_base();
    truncated_block.personal_block_content = (0..1025)
        .map(|index| format!("block{index}.example"))
        .collect::<Vec<_>>()
        .join("\n");
    let truncated_block_evaluation = evaluate_adblock(&truncated_block);
    let omitted_block =
        finding(&truncated_block_evaluation, "PB-D22").expect("block-list truncation also fires");
    assert_eq!(
        fact_text(omitted_block, "list_name"),
        Some("block list".into())
    );
    assert!(
        finding(&evaluate_adblock(&batch2_dns_base()), "PB-D22").is_none(),
        "short personal lists are complete"
    );
}

#[test]
fn batch2_dns_bounded_query_evidence_thresholds_and_attribution() {
    let mut heavily_blocked = batch2_dns_base();
    heavily_blocked.recent_queries = (0..200)
        .map(|_| adblock_query("heavy.example", "blocked", NOW_U64 - 2_000, Some("app")))
        .collect();
    let heavy_evaluation = evaluate_adblock(&heavily_blocked);
    let heavy = finding(&heavy_evaluation, "PB-D23").expect("200 retained blocks fire");
    assert_eq!(fact_integer(heavy, "blocked_count_24h"), Some(200));
    assert_eq!(fact_integer(heavy, "hours"), Some(24));

    let mut below_heavy = batch2_dns_base();
    below_heavy.recent_queries = (0..199)
        .map(|_| adblock_query("heavy.example", "blocked", NOW_U64 - 2_000, Some("app")))
        .collect();
    assert!(finding(&evaluate_adblock(&below_heavy), "PB-D23").is_none());

    let mut conflict = batch2_dns_base();
    conflict.recent_queries = vec![
        adblock_query("conflict.example", "blocked", NOW_U64 - 2_000, Some("app")),
        adblock_query("conflict.example", "allowed", NOW_U64 - 1_000, Some("app")),
    ];
    assert!(
        finding(&evaluate_adblock(&conflict), "PB-D24").is_some(),
        "blocked and non-blocked rows for one normalized domain conflict"
    );
    let mut one_outcome = batch2_dns_base();
    one_outcome.recent_queries = vec![adblock_query(
        "conflict.example",
        "blocked",
        NOW_U64 - 2_000,
        Some("app"),
    )];
    assert!(finding(&evaluate_adblock(&one_outcome), "PB-D24").is_none());

    let mut unattributed = batch2_dns_base();
    unattributed.recent_queries = vec![adblock_query(
        "unattributed.example",
        "blocked",
        NOW_U64 - 1_000,
        None,
    )];
    assert!(
        finding(&evaluate_adblock(&unattributed), "PB-D25").is_some(),
        "a blocked row without process names fires"
    );
    let mut attributed = batch2_dns_base();
    attributed.recent_queries = vec![adblock_query(
        "attributed.example",
        "blocked",
        NOW_U64 - 1_000,
        Some("one-app"),
    )];
    let attributed_evaluation = evaluate_adblock(&attributed);
    assert!(finding(&attributed_evaluation, "PB-D25").is_none());
    assert!(finding(&attributed_evaluation, "PB-D26").is_none());

    let mut ambiguous = batch2_dns_base();
    ambiguous.recent_queries = vec![
        adblock_query(
            "ambiguous.example",
            "blocked",
            NOW_U64 - 1_000,
            Some("one-app"),
        ),
        adblock_query(
            "ambiguous.example",
            "blocked",
            NOW_U64 - 900,
            Some("two-app"),
        ),
    ];
    let ambiguous_evaluation = evaluate_adblock(&ambiguous);
    let ambiguous_finding =
        finding(&ambiguous_evaluation, "PB-D26").expect("two process names are ambiguous");
    assert_eq!(
        fact_text(ambiguous_finding, "processes"),
        None,
        "processes is a typed text list rather than display text"
    );

    let mut split_attribution = batch2_dns_base();
    let mut split_one = adblock_query("split.example", "blocked", NOW_U64 - 1_000, Some("one-app"));
    split_one.matched_pattern = Some("one.example".into());
    let mut split_two = adblock_query("split.example", "blocked", NOW_U64 - 900, Some("two-app"));
    split_two.matched_pattern = Some("two.example".into());
    split_attribution.recent_queries = vec![split_one, split_two];
    assert!(
        finding(&evaluate_adblock(&split_attribution), "PB-D26").is_none(),
        "different one-process aggregates must not be unioned into an ambiguity finding"
    );

    let mut mixed_attribution = batch2_dns_base();
    let mut mixed_attributed =
        adblock_query("mixed.example", "blocked", NOW_U64 - 1_000, Some("one-app"));
    mixed_attributed.matched_pattern = Some("attributed.example".into());
    let mut mixed_unattributed = adblock_query("mixed.example", "blocked", NOW_U64 - 900, None);
    mixed_unattributed.matched_pattern = Some("unattributed.example".into());
    mixed_attribution.recent_queries = vec![mixed_attributed, mixed_unattributed];
    assert!(
        finding(&evaluate_adblock(&mixed_attribution), "PB-D25").is_some(),
        "one unattributed blocked aggregate fires even when another aggregate has a process"
    );

    let mut repeated = batch2_dns_base();
    repeated.recent_queries = (0..20)
        .map(|_| adblock_query("retry.example", "blocked", NOW_U64 - 30_000, Some("app")))
        .collect();
    let repeated_evaluation = evaluate_adblock(&repeated);
    let retry =
        finding(&repeated_evaluation, "PB-D27").expect("20 blocked queries inside one hour fire");
    assert_eq!(fact_integer(retry, "blocked_count_hour"), Some(20));
    assert_eq!(fact_integer(retry, "window_minutes"), Some(60));
    let mut below_repeated = batch2_dns_base();
    below_repeated.recent_queries = (0..19)
        .map(|_| adblock_query("retry.example", "blocked", NOW_U64 - 30_000, Some("app")))
        .collect();
    assert!(finding(&evaluate_adblock(&below_repeated), "PB-D27").is_none());
}

#[test]
fn batch2_dns_distinct_count_share_and_broad_block_entry_cases() {
    let mut distinct = batch2_dns_base();
    distinct.recent_queries = (0..50)
        .map(|index| {
            adblock_query(
                &format!("blocked{index}.example"),
                "blocked",
                NOW_U64 - 1_000,
                Some("app"),
            )
        })
        .collect();
    let distinct_evaluation = evaluate_adblock(&distinct);
    let many = finding(&distinct_evaluation, "PB-D28").expect("50 distinct domains fire");
    assert_eq!(
        fact_integer(many, "distinct_blocked_domain_count"),
        Some(50)
    );

    let mut below_distinct = batch2_dns_base();
    below_distinct.recent_queries = (0..49)
        .map(|index| {
            adblock_query(
                &format!("blocked{index}.example"),
                "blocked",
                NOW_U64 - 1_000,
                Some("app"),
            )
        })
        .collect();
    assert!(finding(&evaluate_adblock(&below_distinct), "PB-D28").is_none());

    let mut large_share = batch2_dns_base();
    large_share.recent_queries = (0..25)
        .map(|_| {
            adblock_query(
                "blocked-share.example",
                "blocked",
                NOW_U64 - 1_000,
                Some("app"),
            )
        })
        .chain((0..25).map(|_| {
            adblock_query(
                "allowed-share.example",
                "allowed",
                NOW_U64 - 1_000,
                Some("app"),
            )
        }))
        .collect();
    let share_evaluation = evaluate_adblock(&large_share);
    let share = finding(&share_evaluation, "PB-D29").expect("50 percent blocked share fires");
    assert_eq!(fact_integer(share, "blocked_percent"), Some(50));
    assert_eq!(fact_integer(share, "retained_query_count"), Some(50));

    let mut lower_share = batch2_dns_base();
    lower_share.recent_queries = (0..19)
        .map(|_| {
            adblock_query(
                "blocked-share.example",
                "blocked",
                NOW_U64 - 1_000,
                Some("app"),
            )
        })
        .chain((0..31).map(|_| {
            adblock_query(
                "allowed-share.example",
                "allowed",
                NOW_U64 - 1_000,
                Some("app"),
            )
        }))
        .collect();
    assert!(
        finding(&evaluate_adblock(&lower_share), "PB-D29").is_none(),
        "38 percent is below the 40 percent threshold"
    );

    for pattern in ["*", "com", "*.com"] {
        let mut broad = batch2_dns_base();
        broad.personal_block_content = format!("{pattern}\n");
        let broad_evaluation = evaluate_adblock(&broad);
        let broad_finding = finding(&broad_evaluation, "PB-D30")
            .unwrap_or_else(|| panic!("broad pattern {pattern} must fire"));
        assert_eq!(fact_text(broad_finding, "pattern"), Some(pattern.into()));
        assert_eq!(fact_text(broad_finding, "domain"), Some(pattern.into()));
    }
    let mut narrow = batch2_dns_base();
    narrow.personal_block_content = "*.example.com\n".into();
    assert!(
        finding(&evaluate_adblock(&narrow), "PB-D30").is_none(),
        "a full wildcarded domain suffix is narrower than the deterministic broadness rule"
    );
    assert!(broad_block_entry("*.x.io"));
    assert!(broad_block_entry("||com^"));
    assert!(!broad_block_entry("x.io"));
    assert!(!broad_block_entry("0.0.0.0 com"));
}

#[test]
fn batch2_gateway_inventory_quality_positive_and_negative_cases() {
    let mut unknown_gateway =
        network_device("mac:02:00:00:00:01:01", "02:00:00:00:01:01", "192.0.2.1");
    unknown_gateway.gateway = true;
    unknown_gateway.vendor.clear();
    unknown_gateway.kind = crate::network::DeviceKind::Router;
    unknown_gateway.confidence = 80;
    let evaluation = evaluate_inventory(&inventory(vec![unknown_gateway]));
    let vendor = finding(&evaluation, "PB-N06").expect("empty gateway vendor fires");
    assert_eq!(fact_text(vendor, "mac"), Some("02:00:00:00:01:01".into()));

    let mut meaningful = network_device("mac:02:00:00:00:01:02", "02:00:00:00:01:02", "192.0.2.2");
    meaningful.gateway = true;
    meaningful.kind = crate::network::DeviceKind::Router;
    meaningful.confidence = 80;
    assert!(
        finding(
            &evaluate_inventory(&inventory(vec![meaningful.clone()])),
            "PB-N06"
        )
        .is_none(),
        "a meaningful gateway vendor does not fire"
    );
    let mut private = meaningful.clone();
    private.id = "mac:02:00:00:00:01:02".into();
    private.vendor = crate::oui::PRIVATE_ADDRESS_LABEL.into();
    assert!(
        finding(&evaluate_inventory(&inventory(vec![private])), "PB-N06").is_none(),
        "a private/randomized gateway address implements the explicit not_when clause"
    );

    let mut low_confidence = meaningful.clone();
    low_confidence.id = "mac:02:00:00:00:01:03".into();
    low_confidence.confidence = 49;
    let low_evaluation = evaluate_inventory(&inventory(vec![low_confidence]));
    let uncertain = finding(&low_evaluation, "PB-N07").expect("router confidence below 50 fires");
    assert_eq!(fact_integer(uncertain, "confidence"), Some(49));
    assert_eq!(fact_text(uncertain, "device_kind"), Some("router".into()));

    let mut wrong_kind = meaningful.clone();
    wrong_kind.id = "mac:02:00:00:00:01:04".into();
    wrong_kind.kind = crate::network::DeviceKind::Unknown;
    wrong_kind.confidence = 90;
    assert!(
        finding(&evaluate_inventory(&inventory(vec![wrong_kind])), "PB-N07").is_some(),
        "a non-router gateway kind fires even at high confidence"
    );

    let mut confident = meaningful.clone();
    confident.id = "mac:02:00:00:00:01:05".into();
    confident.kind = crate::network::DeviceKind::Router;
    confident.confidence = 50;
    assert!(
        finding(&evaluate_inventory(&inventory(vec![confident])), "PB-N07").is_none(),
        "exactly 50 percent router confidence is the negative boundary"
    );
}

#[test]
fn batch2_gateway_count_presence_cases() {
    let mut first = network_device("mac:02:00:00:00:01:11", "02:00:00:00:01:11", "192.0.2.11");
    first.gateway = true;
    first.kind = crate::network::DeviceKind::Router;
    first.confidence = 90;
    let mut second = network_device("mac:02:00:00:00:01:12", "02:00:00:00:01:12", "192.0.2.12");
    second.gateway = true;
    second.kind = crate::network::DeviceKind::Router;
    second.confidence = 90;
    let multiple = evaluate_inventory(&inventory(vec![first.clone(), second]));
    let gateways = finding(&multiple, "PB-N08").expect("two gateway rows fire");
    assert_eq!(fact_integer(gateways, "gateway_count"), Some(2));
    assert!(
        fact_text(gateways, "device_id").is_some(),
        "the graph highlight target receives a deterministic device key"
    );

    assert!(
        finding(
            &evaluate_inventory(&inventory(vec![first.clone()])),
            "PB-N08"
        )
        .is_none(),
        "one gateway does not fire"
    );
    assert!(
        finding(&evaluate_inventory(&inventory(vec![first])), "PB-N09").is_none(),
        "a visible gateway suppresses the no-gateway card"
    );

    let device = network_device("mac:02:00:00:00:01:13", "02:00:00:00:01:13", "192.0.2.13");
    let no_gateway = evaluate_inventory(&inventory(vec![device]));
    let missing = finding(&no_gateway, "PB-N09").expect("devices without a gateway fire");
    assert!(fact_text(missing, "device_id").is_some());
    assert!(
        finding(&evaluate_inventory(&inventory(Vec::new())), "PB-N09").is_none(),
        "empty inventory cannot prove that a network has no gateway"
    );
}

#[test]
fn batch2_device_identity_quality_positive_and_negative_cases() {
    let mut no_mac = network_device("ip:192.0.2.21", "", "192.0.2.21");
    no_mac.gateway = false;
    let evaluation = evaluate_inventory(&inventory(vec![no_mac]));
    let missing_mac = finding(&evaluation, "PB-N10").expect("online address-only device fires");
    assert_eq!(fact_text(missing_mac, "address"), Some("192.0.2.21".into()));
    let mut with_mac = network_device("mac:02:00:00:00:01:21", "02:00:00:00:01:21", "192.0.2.21");
    assert!(
        finding(
            &evaluate_inventory(&inventory(vec![with_mac.clone()])),
            "PB-N10"
        )
        .is_none(),
        "MAC evidence suppresses the card"
    );
    with_mac.online = false;
    assert!(
        finding(&evaluate_inventory(&inventory(vec![with_mac])), "PB-N10").is_none(),
        "offline rows do not fire"
    );

    let mut unnamed = network_device("mac:02:00:00:00:01:22", "02:00:00:00:01:22", "192.0.2.22");
    unnamed.hostname.clear();
    unnamed.mdns_name.clear();
    assert!(
        finding(&evaluate_inventory(&inventory(vec![unnamed])), "PB-N11").is_some(),
        "no hostname or mDNS name fires"
    );
    let mut mdns_named = network_device("mac:02:00:00:00:01:23", "02:00:00:00:01:23", "192.0.2.23");
    mdns_named.hostname.clear();
    mdns_named.mdns_name = "printer.local".into();
    assert!(
        finding(&evaluate_inventory(&inventory(vec![mdns_named])), "PB-N11").is_none(),
        "either name source is sufficient negative evidence"
    );

    let mut unknown = network_device("mac:02:00:00:00:01:24", "02:00:00:00:01:24", "192.0.2.24");
    unknown.kind = crate::network::DeviceKind::Unknown;
    unknown.user_label.clear();
    assert!(
        finding(&evaluate_inventory(&inventory(vec![unknown])), "PB-N12").is_some(),
        "unknown online kind without a user label fires"
    );
    let mut labeled = network_device("mac:02:00:00:00:01:25", "02:00:00:00:01:25", "192.0.2.25");
    labeled.kind = crate::network::DeviceKind::Unknown;
    labeled.user_label = "Known device".into();
    assert!(
        finding(&evaluate_inventory(&inventory(vec![labeled])), "PB-N12").is_none(),
        "a user label suppresses the card"
    );

    let mut low_confidence =
        network_device("mac:02:00:00:00:01:26", "02:00:00:00:01:26", "192.0.2.26");
    low_confidence.kind = crate::network::DeviceKind::Laptop;
    low_confidence.confidence = 39;
    let low_evaluation = evaluate_inventory(&inventory(vec![low_confidence]));
    let low = finding(&low_evaluation, "PB-N13").expect("confidence below 40 fires");
    assert_eq!(fact_integer(low, "confidence"), Some(39));
    let mut boundary = network_device("mac:02:00:00:00:01:27", "02:00:00:00:01:27", "192.0.2.27");
    boundary.kind = crate::network::DeviceKind::Laptop;
    boundary.confidence = 40;
    assert!(
        finding(&evaluate_inventory(&inventory(vec![boundary])), "PB-N13").is_none(),
        "exactly 40 is the negative boundary"
    );
    let mut overridden = network_device("mac:02:00:00:00:01:28", "02:00:00:00:01:28", "192.0.2.28");
    overridden.confidence = 0;
    overridden.user_kind = Some(crate::network::DeviceKind::Printer);
    assert!(
        finding(&evaluate_inventory(&inventory(vec![overridden])), "PB-N13").is_none(),
        "a user kind override suppresses low automatic confidence"
    );
}

#[test]
fn batch2_shared_hostname_positive_negative_and_stable_facts() {
    let mut left = network_device("mac:02:00:00:00:01:31", "02:00:00:00:01:31", "192.0.2.31");
    left.hostname = "Printer.LAN.".into();
    let mut right = network_device("mac:02:00:00:00:01:32", "02:00:00:00:01:32", "192.0.2.32");
    right.hostname = "printer.lan".into();
    let evaluation = evaluate_inventory(&inventory(vec![left, right]));
    let shared = finding(&evaluation, "PB-N14").expect("normalized duplicate hostname fires");
    assert_eq!(fact_text(shared, "hostname"), Some("printer.lan".into()));
    assert!(fact_text(shared, "device_id").is_some());
    assert!(fact_text(shared, "other_device_id").is_some());

    let mut distinct_left =
        network_device("mac:02:00:00:00:01:33", "02:00:00:00:01:33", "192.0.2.33");
    distinct_left.hostname = "one.lan".into();
    let mut distinct_right =
        network_device("mac:02:00:00:00:01:34", "02:00:00:00:01:34", "192.0.2.34");
    distinct_right.hostname = "two.lan".into();
    assert!(
        finding(
            &evaluate_inventory(&inventory(vec![distinct_left, distinct_right])),
            "PB-N14"
        )
        .is_none(),
        "distinct hostnames do not fire"
    );

    let mut offline_left =
        network_device("mac:02:00:00:00:01:35", "02:00:00:00:01:35", "192.0.2.35");
    offline_left.hostname = "same.lan".into();
    offline_left.online = false;
    let mut online_right =
        network_device("mac:02:00:00:00:01:36", "02:00:00:00:01:36", "192.0.2.36");
    online_right.hostname = "same.lan".into();
    assert!(
        finding(
            &evaluate_inventory(&inventory(vec![offline_left, online_right])),
            "PB-N14"
        )
        .is_none(),
        "both devices must be online"
    );
}

#[test]
fn batch2_positive_service_port_cards_have_required_device_prefill() {
    let cases = [
        (22_u16, "PB-N15", Severity::Medium),
        (80, "PB-N16", Severity::Medium),
        (443, "PB-N17", Severity::Low),
        (445, "PB-N18", Severity::Medium),
        (548, "PB-N19", Severity::Medium),
        (631, "PB-N20", Severity::Low),
        (9100, "PB-N21", Severity::Medium),
        (554, "PB-N22", Severity::Medium),
    ];
    for (port, kind, severity) in cases {
        let mut device =
            network_device("mac:02:00:00:00:02:01", "02:00:00:00:02:01", "192.0.2.101");
        device.open_ports = vec![port];
        let evaluation = evaluate_inventory(&inventory(vec![device]));
        let service =
            finding(&evaluation, kind).unwrap_or_else(|| panic!("port {port} must fire {kind}"));
        assert_eq!(service.severity, severity);
        for key in ["device_id", "device_name", "address", "mac"] {
            assert!(
                fact_text(service, key).is_some_and(|value| !value.is_empty()),
                "{kind} must carry non-empty prefill fact {key}"
            );
        }

        let mut closed =
            network_device("mac:02:00:00:00:02:02", "02:00:00:00:02:02", "192.0.2.102");
        closed.open_ports.clear();
        assert!(
            finding(&evaluate_inventory(&inventory(vec![closed])), kind).is_none(),
            "{kind} must not fire without port {port}"
        );
    }
}

#[test]
fn batch2_mdns_inventory_capacity_and_multiple_ipv4_cases() {
    let mut many_services =
        network_device("mac:02:00:00:00:02:11", "02:00:00:00:02:11", "192.0.2.111");
    many_services.mdns_services = (0..5)
        .map(|index| format!("_service{index}._tcp.local"))
        .collect();
    let evaluation = evaluate_inventory(&inventory(vec![many_services]));
    let services = finding(&evaluation, "PB-N23").expect("five mDNS services fire");
    assert_eq!(fact_integer(services, "mdns_service_count"), Some(5));

    let mut fewer_services =
        network_device("mac:02:00:00:00:02:12", "02:00:00:00:02:12", "192.0.2.112");
    fewer_services.mdns_services = (0..4)
        .map(|index| format!("_service{index}._tcp.local"))
        .collect();
    assert!(
        finding(
            &evaluate_inventory(&inventory(vec![fewer_services])),
            "PB-N23"
        )
        .is_none(),
        "four services do not meet the threshold"
    );

    let make_inventory_device = |index: usize| {
        let mut device = network_device(
            &format!(
                "mac:02:00:00:{:02x}:{:02x}:{:02x}",
                index >> 8,
                index & 0xff,
                0x99
            ),
            &format!(
                "02:00:00:{:02x}:{:02x}:{:02x}",
                index >> 8,
                index & 0xff,
                0x99
            ),
            &format!("10.0.{}.{}", index / 256, index % 256),
        );
        device.hostname = format!("device{index}.lan");
        device
    };
    let full_devices = (0..snm_core::MAX_NETWORK_INVENTORY_DEVICES)
        .map(make_inventory_device)
        .collect::<Vec<_>>();
    let full_evaluation = evaluate_inventory(&inventory(full_devices));
    let capacity = finding(&full_evaluation, "PB-N24").expect("exact inventory capacity fires");
    assert_eq!(
        fact_integer(capacity, "network_device_count"),
        Some(snm_core::MAX_NETWORK_INVENTORY_DEVICES as i64)
    );
    let below_devices = (0..snm_core::MAX_NETWORK_INVENTORY_DEVICES - 1)
        .map(make_inventory_device)
        .collect::<Vec<_>>();
    assert!(
        finding(&evaluate_inventory(&inventory(below_devices)), "PB-N24").is_none(),
        "one below inventory capacity does not fire"
    );

    let mut multiple_addresses =
        network_device("mac:02:00:00:00:02:13", "02:00:00:00:02:13", "192.0.2.113");
    multiple_addresses.ipv4_addresses = vec!["192.0.2.113".into(), "192.0.2.114".into()];
    let multiple_evaluation = evaluate_inventory(&inventory(vec![multiple_addresses]));
    let multiple = finding(&multiple_evaluation, "PB-N25").expect("two IPv4 addresses fire");
    assert_eq!(fact_integer(multiple, "ipv4_address_count"), Some(2));

    let one_address = network_device("mac:02:00:00:00:02:14", "02:00:00:00:02:14", "192.0.2.115");
    assert!(
        finding(&evaluate_inventory(&inventory(vec![one_address])), "PB-N25").is_none(),
        "one IPv4 address does not fire"
    );
}

fn tls_base_status() -> snm_core::TlsInspectionStatus {
    snm_core::TlsInspectionStatus {
        enabled: true,
        implementation_available: true,
        proxy_running: true,
        ca_present: true,
        ca_days_remaining: 365,
        ..snm_core::TlsInspectionStatus::default()
    }
}

fn evaluate_tls_status(status: &snm_core::TlsInspectionStatus) -> ThreatsDnsNetworkTlsEvaluation {
    let snapshot = collect_facts(
        FactCollectorInput {
            tls_status: Some(status),
            ..FactCollectorInput::default()
        },
        UnixMillis(NOW),
    );
    evaluate_snapshot(&snapshot)
}

fn tls_scope(
    id: &str,
    action: snm_core::TlsInspectionAction,
    value: &str,
    ports: Vec<PortRange>,
) -> snm_core::TlsInspectionScopeEntry {
    snm_core::TlsInspectionScopeEntry {
        id: id.into(),
        enabled: true,
        kind: snm_core::TlsInspectionScopeKind::Domain,
        action,
        value: value.into(),
        ports,
        ..snm_core::TlsInspectionScopeEntry::default()
    }
}

#[test]
fn batch2_tls_service_state_positive_and_negative_cases() {
    let mut unavailable = tls_base_status();
    unavailable.implementation_available = false;
    assert!(finding(&evaluate_tls_status(&unavailable), "PB-L04").is_some());
    assert!(finding(&evaluate_tls_status(&tls_base_status()), "PB-L04").is_none());
    let mut disabled = unavailable.clone();
    disabled.enabled = false;
    assert!(finding(&evaluate_tls_status(&disabled), "PB-L04").is_none());

    let mut proxy_down = tls_base_status();
    proxy_down.proxy_running = false;
    assert!(finding(&evaluate_tls_status(&proxy_down), "PB-L05").is_some());
    assert!(finding(&evaluate_tls_status(&tls_base_status()), "PB-L05").is_none());

    let mut missing_ca = tls_base_status();
    missing_ca.ca_present = false;
    assert!(finding(&evaluate_tls_status(&missing_ca), "PB-L06").is_some());
    assert!(finding(&evaluate_tls_status(&tls_base_status()), "PB-L06").is_none());

    let mut expired = tls_base_status();
    expired.ca_days_remaining = -2;
    let expired_evaluation = evaluate_tls_status(&expired);
    let expired_finding =
        finding(&expired_evaluation, "PB-L07").expect("negative remaining days mean expired");
    assert_eq!(fact_integer(expired_finding, "days"), Some(2));
    assert!(finding(&evaluate_tls_status(&tls_base_status()), "PB-L07").is_none());

    let mut expires_soon = tls_base_status();
    expires_soon.ca_days_remaining = 29;
    let expires_soon_evaluation = evaluate_tls_status(&expires_soon);
    let soon = finding(&expires_soon_evaluation, "PB-L08").expect("29 remaining days fire");
    assert_eq!(fact_integer(soon, "days"), Some(29));
    let mut boundary = tls_base_status();
    boundary.ca_days_remaining = 30;
    assert!(
        finding(&evaluate_tls_status(&boundary), "PB-L08").is_none(),
        "exactly 30 days is outside the under-30-day window"
    );
    assert!(finding(&evaluate_tls_status(&expired), "PB-L08").is_none());

    let mut error = tls_base_status();
    error.last_error = "proxy bind failed".into();
    let tls_error_evaluation = evaluate_tls_status(&error);
    let error_finding = finding(&tls_error_evaluation, "PB-L09").expect("TLS error fires");
    assert_eq!(
        fact_text(error_finding, "error"),
        Some("proxy bind failed".into())
    );
    assert!(finding(&evaluate_tls_status(&tls_base_status()), "PB-L09").is_none());
}

#[test]
fn batch2_tls_scope_quality_overlap_capacity_and_flow_truncation() {
    let mut all_ports = tls_base_status();
    all_ports.config.scope = vec![tls_scope(
        "inspect-all",
        snm_core::TlsInspectionAction::Inspect,
        "example.com",
        Vec::new(),
    )];
    let all_ports_evaluation = evaluate_tls_status(&all_ports);
    let broad = finding(&all_ports_evaluation, "PB-L10").expect("empty inspect ports fire");
    assert_eq!(fact_text(broad, "domain"), Some("example.com".into()));

    let mut explicit_ports = tls_base_status();
    explicit_ports.config.scope = vec![tls_scope(
        "inspect-443",
        snm_core::TlsInspectionAction::Inspect,
        "example.com",
        vec![PortRange::single(443)],
    )];
    assert!(
        finding(&evaluate_tls_status(&explicit_ports), "PB-L10").is_none(),
        "explicit ports are the negative case"
    );

    let mut overlap = tls_base_status();
    overlap.config.scope = vec![
        tls_scope(
            "pass-parent",
            snm_core::TlsInspectionAction::PassThrough,
            "example.com",
            vec![PortRange::single(443)],
        ),
        tls_scope(
            "inspect-child",
            snm_core::TlsInspectionAction::Inspect,
            "shop.example.com",
            vec![PortRange::single(443)],
        ),
    ];
    let overlap_evaluation = evaluate_tls_status(&overlap);
    let overlapping = finding(&overlap_evaluation, "PB-L11").expect("domain overlap fires");
    assert_eq!(fact_text(overlapping, "domain"), Some("example.com".into()));
    assert_eq!(
        fact_text(overlapping, "inspect_domain"),
        Some("shop.example.com".into())
    );

    let mut distinct = tls_base_status();
    distinct.config.scope = vec![
        tls_scope(
            "pass-one",
            snm_core::TlsInspectionAction::PassThrough,
            "one.example",
            vec![PortRange::single(443)],
        ),
        tls_scope(
            "inspect-two",
            snm_core::TlsInspectionAction::Inspect,
            "two.example",
            vec![PortRange::single(443)],
        ),
    ];
    assert!(finding(&evaluate_tls_status(&distinct), "PB-L11").is_none());

    let mut full_scopes = tls_base_status();
    full_scopes.config.scope = (0..snm_core::MAX_TLS_INSPECTION_SCOPE_ENTRIES)
        .map(|index| {
            tls_scope(
                &format!("scope-{index:03}"),
                snm_core::TlsInspectionAction::PassThrough,
                &format!("scope{index}.example"),
                vec![PortRange::single(443)],
            )
        })
        .collect();
    let full_evaluation = evaluate_tls_status(&full_scopes);
    let capacity = finding(&full_evaluation, "PB-L12").expect("exact scope capacity fires");
    assert_eq!(
        fact_integer(capacity, "tls_scope_count"),
        Some(snm_core::MAX_TLS_INSPECTION_SCOPE_ENTRIES as i64)
    );

    let mut below_scopes = tls_base_status();
    below_scopes.config.scope = full_scopes.config.scope[..255].to_vec();
    assert!(
        finding(&evaluate_tls_status(&below_scopes), "PB-L12").is_none(),
        "255 scopes do not fire"
    );

    let mut truncated_flows = tls_base_status();
    truncated_flows.recent_flows = (0..257)
        .map(|index| snm_core::TlsFlowDecision {
            remote: format!("192.0.2.{index}:443"),
            host: format!("flow{index}.example"),
            port: 443,
            state: "inspected".into(),
            detail: "test".into(),
            time_unix_ms: NOW_U64 - index as u64,
        })
        .collect();
    let flow_evaluation = evaluate_tls_status(&truncated_flows);
    let truncated =
        finding(&flow_evaluation, "PB-L13").expect("one TLS flow beyond the collector bound fires");
    assert_eq!(
        fact_integer(truncated, "omitted_tls_flow_row_count"),
        Some(1)
    );

    let mut exact_flows = tls_base_status();
    exact_flows.recent_flows = truncated_flows.recent_flows[..256].to_vec();
    assert!(
        finding(&evaluate_tls_status(&exact_flows), "PB-L13").is_none(),
        "exactly fitting the flow bound is not truncation"
    );
}

#[test]
fn golden_fixture_is_deterministic_across_all_supported_groups() {
    let mut new = network_device("mac:02:00:00:00:00:41", "02:00:00:00:00:41", "192.0.2.41");
    new.first_seen = (NOW - 30 * 60 * 1000) / 1000;

    let mut open = network_device("mac:02:00:00:00:00:42", "02:00:00:00:00:42", "192.0.2.42");
    open.open_ports = vec![5000, 9000, 10000, 10001, 10002, 10003];

    let mut conflict_left = conflict_device("mac:02:00:00:00:00:43", "02:00:00:00:00:43");
    let mut conflict_right = conflict_device("mac:02:00:00:00:00:44", "02:00:00:00:00:44");

    let mut unknown = network_device("mac:02:00:00:00:00:45", "02:00:00:00:00:45", "192.0.2.45");
    unknown.vendor.clear();
    unknown.user_label.clear();

    for device in [
        &mut new,
        &mut open,
        &mut conflict_left,
        &mut conflict_right,
        &mut unknown,
    ] {
        device.kind = crate::network::DeviceKind::Laptop;
        device.confidence = 90;
    }
    let mut gateway = network_device("mac:02:00:00:00:00:46", "02:00:00:00:00:46", "192.0.2.1");
    gateway.gateway = true;
    gateway.kind = crate::network::DeviceKind::Router;
    gateway.confidence = 90;

    let inventory = inventory(vec![
        new,
        open,
        conflict_left,
        conflict_right,
        unknown,
        gateway,
    ]);
    let firewall = forwarded_status(Vec::new());
    let adblock = adblock_status(
        vec![
            adblock_list(
                70,
                "Ads",
                true,
                NOW_U64 - STALE_LIST_OLDER_THAN_MS as u64 - 1,
                0,
            ),
            adblock_list(71, "Custom", true, NOW_U64, 6),
        ],
        "*.x.io\n",
    );
    let scorecard = [scored_item(
        ScoreBand::HighAttention,
        -1,
        vec![factor_hit("S04", 70)],
    )];
    let snapshot = collect_facts(
        FactCollectorInput {
            firewall_status: Some(&firewall),
            adblock_status: Some(&adblock),
            scorecard_items: Some(&scorecard),
            network_inventory: Some(&inventory),
            ..FactCollectorInput::default()
        },
        UnixMillis(NOW),
    );

    let first = evaluate_snapshot(&snapshot);
    let second = evaluate_snapshot(&snapshot);
    assert_eq!(
        first, second,
        "the same facts must produce byte-identical findings"
    );
    assert_eq!(
        first
            .findings
            .iter()
            .map(|finding| finding.kind.as_str())
            .collect::<Vec<_>>(),
        vec![
            "PB-D06", "PB-N01", "PB-N02", "PB-N03", "PB-N04", "PB-T03", "PB-T16", "PB-D01",
            "PB-D07", "PB-N05",
        ]
    );
    assert_eq!(first.findings.len(), 10);
    assert!(
        first
            .findings
            .iter()
            .all(|finding| finding.first_seen == UnixMillis(NOW))
    );
    assert_eq!(
        fact_text(
            first
                .findings
                .iter()
                .find(|finding| finding.kind.as_str() == "PB-T03")
                .expect("golden threat finding"),
            "factor"
        ),
        Some("New destination for this application".into())
    );
    assert_eq!(
        fact_integer(
            first
                .findings
                .iter()
                .find(|finding| finding.kind.as_str() == "PB-N02")
                .expect("golden network finding"),
            "count"
        ),
        Some(6)
    );
}

fn list_update_failure_rows(list_id: u32, reasons: &[StatusReasonCode]) -> Vec<StatusHistoryRow> {
    reasons
        .iter()
        .enumerate()
        .map(|(index, reason)| StatusHistoryRow {
            ts_ms: NOW - 10_000 + index as i64,
            source: StatusHistorySource::ListUpdate,
            subject: list_id.to_string(),
            state: StatusHistoryState::Fail,
            reason_code: *reason,
            detail_int: Some(index as i64 + 1),
        })
        .collect()
}

fn evaluate_adblock_with_status_history(
    status: &AdblockStatus,
    rows: Option<Vec<StatusHistoryRow>>,
    sensitivity: AssistantSensitivity,
) -> ThreatsDnsNetworkTlsEvaluation {
    let history = rows.map(status_history_snapshot_for_test);
    let snapshot = collect_facts(
        FactCollectorInput {
            adblock_status: Some(status),
            status_history: history.as_ref(),
            app_uptime_ms: Some(120_000),
            ..FactCollectorInput::default()
        },
        UnixMillis(NOW),
    );
    evaluate_threats_dns_network_tls(
        &snapshot,
        ThreatsDnsNetworkTlsContext {
            sensitivity,
            ..ThreatsDnsNetworkTlsContext::default()
        },
    )
}

#[test]
fn d02_list_update_failures_positive_boundary_reasons_missing_and_sensitivity() {
    let status = adblock_status(vec![adblock_list(7, "Custom", true, NOW_U64, 0)], "");
    let three_http = list_update_failure_rows(
        7,
        &[
            StatusReasonCode::HttpStatus,
            StatusReasonCode::HttpStatus,
            StatusReasonCode::HttpStatus,
        ],
    );
    let evaluation = evaluate_adblock_with_status_history(
        &status,
        Some(three_http),
        AssistantSensitivity::Normal,
    );
    let fires = finding(&evaluation, "PB-D02").expect("exactly three countable failures fires");
    assert_eq!(fact_text(fires, "list_name"), Some("List 7".into()));
    assert_eq!(fact_text(fires, "reason"), Some("http_status".into()));
    assert_eq!(fact_integer(fires, "attempts"), Some(3));

    let two_failures =
        list_update_failure_rows(7, &[StatusReasonCode::Timeout, StatusReasonCode::Timeout]);
    assert!(
        finding(
            &evaluate_adblock_with_status_history(
                &status,
                Some(two_failures),
                AssistantSensitivity::Normal,
            ),
            "PB-D02"
        )
        .is_none(),
        "two failures is below the Normal boundary"
    );

    let network_only = list_update_failure_rows(
        7,
        &[
            StatusReasonCode::Network,
            StatusReasonCode::Network,
            StatusReasonCode::Network,
        ],
    );
    assert!(
        finding(
            &evaluate_adblock_with_status_history(
                &status,
                Some(network_only),
                AssistantSensitivity::Normal,
            ),
            "PB-D02"
        )
        .is_none(),
        "the owner-approved no-network fallback excludes network failures"
    );
    let mixed = list_update_failure_rows(
        7,
        &[
            StatusReasonCode::HttpStatus,
            StatusReasonCode::Network,
            StatusReasonCode::Timeout,
        ],
    );
    assert!(
        finding(
            &evaluate_adblock_with_status_history(
                &status,
                Some(mixed),
                AssistantSensitivity::Normal,
            ),
            "PB-D02"
        )
        .is_none(),
        "a network failure breaks the countable offline-excluded streak"
    );

    assert!(
        finding(
            &evaluate_adblock_with_status_history(&status, None, AssistantSensitivity::Normal),
            "PB-D02"
        )
        .is_none(),
        "missing list-update history does not guess failures"
    );

    let low = evaluate_adblock_with_status_history(
        &status,
        Some(list_update_failure_rows(
            7,
            &[
                StatusReasonCode::Parse,
                StatusReasonCode::Parse,
                StatusReasonCode::Parse,
            ],
        )),
        AssistantSensitivity::Low,
    );
    assert!(
        finding(&low, "PB-D02").is_none(),
        "Low sensitivity doubles the consecutive-failure threshold to six"
    );
    let high = evaluate_adblock_with_status_history(
        &status,
        Some(list_update_failure_rows(7, &[StatusReasonCode::Parse])),
        AssistantSensitivity::High,
    );
    assert!(
        finding(&high, "PB-D02").is_some(),
        "High sensitivity halves the threshold to one without reaching zero"
    );

    let disabled = adblock_status(vec![adblock_list(7, "Custom", false, NOW_U64, 0)], "");
    let disabled_evaluation = evaluate_adblock_with_status_history(
        &disabled,
        Some(list_update_failure_rows(
            7,
            &[
                StatusReasonCode::HttpStatus,
                StatusReasonCode::HttpStatus,
                StatusReasonCode::HttpStatus,
            ],
        )),
        AssistantSensitivity::Normal,
    );
    assert!(
        finding(&disabled_evaluation, "PB-D02").is_none(),
        "the approved card is limited to an enabled list"
    );
}

#[test]
fn t05_first_network_use_fires_at_boundaries_and_respects_missing_facts() {
    let item = active_scorecard_item(443);
    let history = network_history_snapshot(
        NOW - NEW_APP_FIRST_USE_WINDOW_MS,
        None,
        vec![(443, NOW - NEW_APP_FIRST_USE_WINDOW_MS, 1)],
        NOW - NETWORK_HISTORY_MIN_AGE_MS,
    );
    let evaluation =
        evaluate_scorecard_history(&item, &history, None, AssistantSensitivity::Normal);
    let first_use = finding(&evaluation, "PB-T05").expect("boundary first use fires");
    assert_eq!(fact_text(first_use, "app"), Some("Risky App".into()));
    assert_eq!(
        fact_text(first_use, "destination"),
        Some("bad.example".into())
    );
    assert_eq!(
        fact_integer(first_use, "first_ever_seen_ms"),
        Some(NOW - NEW_APP_FIRST_USE_WINDOW_MS)
    );

    let mut old_history = history.clone();
    old_history
        .apps
        .get_mut("risky.app")
        .expect("app fixture")
        .first_seen_ms = NOW - NEW_APP_FIRST_USE_WINDOW_MS - 1;
    let evaluation =
        evaluate_scorecard_history(&item, &old_history, None, AssistantSensitivity::Normal);
    assert!(finding(&evaluation, "PB-T05").is_none());

    let mut young_store = history.clone();
    young_store.history_since_ms = Some(NOW - NETWORK_HISTORY_MIN_AGE_MS + 1);
    let evaluation =
        evaluate_scorecard_history(&item, &young_store, None, AssistantSensitivity::Normal);
    assert!(finding(&evaluation, "PB-T05").is_none());

    let missing = NetworkHistorySnapshot {
        history_since_ms: Some(NOW - NETWORK_HISTORY_MIN_AGE_MS),
        ..NetworkHistorySnapshot::default()
    };
    let evaluation =
        evaluate_scorecard_history(&item, &missing, None, AssistantSensitivity::Normal);
    assert!(finding(&evaluation, "PB-T05").is_none());

    let mut unproven_direction_item = item.clone();
    unproven_direction_item.active_outbound_initiation_observed = false;
    let evaluation = evaluate_scorecard_history(
        &unproven_direction_item,
        &history,
        None,
        AssistantSensitivity::Normal,
    );
    assert!(
        finding(&evaluation, "PB-T05").is_none(),
        "off-computer socket evidence without positive outbound initiation does not fire"
    );
}

#[test]
fn t05_catalog_identified_recent_install_suppresses_and_sensitivity_scales_store_age() {
    let mut item = active_scorecard_item(443);
    item.catalog_entry_name = "catalog-entry".into();
    let first_seen = NOW - 60_000;
    let suppressing = network_history_snapshot(
        first_seen,
        Some(first_seen + APP_INSTALL_OR_UPDATE_SUPPRESSION_WINDOW_MS),
        vec![(443, first_seen, 1)],
        NOW - NETWORK_HISTORY_MIN_AGE_MS,
    );
    let evaluation =
        evaluate_scorecard_history(&item, &suppressing, None, AssistantSensitivity::Normal);
    assert!(finding(&evaluation, "PB-T05").is_none());

    let older_install = network_history_snapshot(
        first_seen,
        Some(first_seen + APP_INSTALL_OR_UPDATE_SUPPRESSION_WINDOW_MS + 1),
        vec![(443, first_seen, 1)],
        NOW - NETWORK_HISTORY_MIN_AGE_MS,
    );
    let evaluation =
        evaluate_scorecard_history(&item, &older_install, None, AssistantSensitivity::Normal);
    assert!(finding(&evaluation, "PB-T05").is_some());

    let high_half_window = network_history_snapshot(
        first_seen,
        Some(first_seen + APP_INSTALL_OR_UPDATE_SUPPRESSION_WINDOW_MS / 2 + 1),
        vec![(443, first_seen, 1)],
        NOW - NETWORK_HISTORY_MIN_AGE_MS,
    );
    let evaluation =
        evaluate_scorecard_history(&item, &high_half_window, None, AssistantSensitivity::High);
    assert!(
        finding(&evaluation, "PB-T05").is_some(),
        "High sensitivity halves the install/update suppression window"
    );
    let low_double_window = network_history_snapshot(
        first_seen,
        Some(
            first_seen
                + APP_INSTALL_OR_UPDATE_SUPPRESSION_WINDOW_MS
                + APP_INSTALL_OR_UPDATE_SUPPRESSION_WINDOW_MS / 2,
        ),
        vec![(443, first_seen, 1)],
        NOW - NETWORK_HISTORY_MIN_AGE_MS,
    );
    let evaluation =
        evaluate_scorecard_history(&item, &low_double_window, None, AssistantSensitivity::Low);
    assert!(
        finding(&evaluation, "PB-T05").is_none(),
        "Low sensitivity doubles the install/update suppression window"
    );

    let eight_day_store = network_history_snapshot(
        first_seen,
        Some(first_seen - 10 * DAY_MS),
        vec![(443, first_seen, 1)],
        NOW - 8 * DAY_MS,
    );
    let low = evaluate_scorecard_history(&item, &eight_day_store, None, AssistantSensitivity::Low);
    assert!(finding(&low, "PB-T05").is_none());
    let four_day_store = network_history_snapshot(
        first_seen,
        Some(first_seen - 10 * DAY_MS),
        vec![(443, first_seen, 1)],
        NOW - 4 * DAY_MS,
    );
    let high = evaluate_scorecard_history(&item, &four_day_store, None, AssistantSensitivity::High);
    assert!(finding(&high, "PB-T05").is_some());
}

#[test]
fn t06_first_recorded_port_use_fires_at_app_history_boundary_and_respects_missing_facts() {
    let item = active_scorecard_item(8443);
    let status = firewall_status_with_rules(Vec::new());
    let history = network_history_snapshot(
        NOW - APP_PORT_HISTORY_MIN_AGE_MS,
        None,
        vec![(8443, NOW, 5)],
        NOW - 30 * DAY_MS,
    );
    let evaluation =
        evaluate_scorecard_history(&item, &history, Some(&status), AssistantSensitivity::Normal);
    let unusual = finding(&evaluation, "PB-T06").expect("boundary app history fires");
    assert_eq!(fact_integer(unusual, "port"), Some(8443));
    assert_eq!(fact_text(unusual, "proto"), Some("tcp".into()));
    assert_eq!(fact_integer(unusual, "port_use_count"), Some(5));
    assert_eq!(
        fact_text(unusual, "port_first_use_evidence"),
        Some("first_recorded_use".into())
    );
    assert_eq!(
        fact_bool(unusual, "catalog_expected_ports_available"),
        Some(false)
    );

    let mut young_app = history.clone();
    young_app
        .apps
        .get_mut("risky.app")
        .expect("app fixture")
        .first_seen_ms = NOW - APP_PORT_HISTORY_MIN_AGE_MS + 1;
    let evaluation = evaluate_scorecard_history(
        &item,
        &young_app,
        Some(&status),
        AssistantSensitivity::Normal,
    );
    assert!(finding(&evaluation, "PB-T06").is_none());

    let missing_port = network_history_snapshot(
        NOW - APP_PORT_HISTORY_MIN_AGE_MS,
        None,
        Vec::new(),
        NOW - 30 * DAY_MS,
    );
    let evaluation = evaluate_scorecard_history(
        &item,
        &missing_port,
        Some(&status),
        AssistantSensitivity::Normal,
    );
    assert!(finding(&evaluation, "PB-T06").is_none());

    let exact_first_use_window = network_history_snapshot(
        NOW - 40 * DAY_MS,
        None,
        vec![(8443, NOW - APP_PORT_FIRST_USE_WINDOW_MS, 5)],
        NOW - 40 * DAY_MS,
    );
    let evaluation = evaluate_scorecard_history(
        &item,
        &exact_first_use_window,
        Some(&status),
        AssistantSensitivity::Normal,
    );
    assert!(
        finding(&evaluation, "PB-T06").is_some(),
        "the exact 24-hour first-recorded-use boundary fires even after repeated starts"
    );
    let outside_first_use_window = network_history_snapshot(
        NOW - 40 * DAY_MS,
        None,
        vec![(8443, NOW - APP_PORT_FIRST_USE_WINDOW_MS - 1, 5)],
        NOW - 40 * DAY_MS,
    );
    let evaluation = evaluate_scorecard_history(
        &item,
        &outside_first_use_window,
        Some(&status),
        AssistantSensitivity::Normal,
    );
    assert!(
        finding(&evaluation, "PB-T06").is_none(),
        "a first use one millisecond outside the recency window does not fire"
    );
}

#[test]
fn t06_reused_port_after_thirty_day_gap_fires_without_count_proxy() {
    let item = active_scorecard_item(8443);
    let status = firewall_status_with_rules(Vec::new());
    let mut history = network_history_snapshot(
        NOW - 80 * DAY_MS,
        None,
        vec![(8443, NOW - 70 * DAY_MS, 3)],
        NOW - 90 * DAY_MS,
    );
    mark_network_port_reuse(&mut history, 8443, NOW - APP_PORT_INACTIVITY_WINDOW_MS, NOW);
    let evaluation =
        evaluate_scorecard_history(&item, &history, Some(&status), AssistantSensitivity::Normal);
    let unusual = finding(&evaluation, "PB-T06").expect("exact reuse gap fires");
    assert_eq!(
        fact_text(unusual, "port_first_use_evidence"),
        Some("reuse_after_gap".into())
    );
    assert_eq!(
        fact_integer(unusual, "port_reuse_gap_ms"),
        Some(APP_PORT_INACTIVITY_WINDOW_MS)
    );

    let repeated_without_gap = network_history_snapshot(
        NOW - 80 * DAY_MS,
        None,
        vec![(8443, NOW - 70 * DAY_MS, 3)],
        NOW - 90 * DAY_MS,
    );
    let evaluation = evaluate_scorecard_history(
        &item,
        &repeated_without_gap,
        Some(&status),
        AssistantSensitivity::Normal,
    );
    assert!(
        finding(&evaluation, "PB-T06").is_none(),
        "an old port with no qualifying reuse gap does not fire merely because count is greater than one"
    );

    let mut inside_reuse_window = history.clone();
    mark_network_port_reuse(
        &mut inside_reuse_window,
        8443,
        NOW - APP_PORT_INACTIVITY_WINDOW_MS + 1,
        NOW,
    );
    let evaluation = evaluate_scorecard_history(
        &item,
        &inside_reuse_window,
        Some(&status),
        AssistantSensitivity::Normal,
    );
    assert!(
        finding(&evaluation, "PB-T06").is_none(),
        "a gap one millisecond shorter than thirty days does not fire"
    );

    let mut stale_reuse = network_history_snapshot(
        NOW - 90 * DAY_MS,
        None,
        vec![(8443, NOW - 85 * DAY_MS, 3)],
        NOW - 95 * DAY_MS,
    );
    mark_network_port_reuse(&mut stale_reuse, 8443, NOW - 61 * DAY_MS, NOW - 31 * DAY_MS);
    let evaluation = evaluate_scorecard_history(
        &item,
        &stale_reuse,
        Some(&status),
        AssistantSensitivity::Normal,
    );
    assert!(
        finding(&evaluation, "PB-T06").is_none(),
        "a qualifying reuse outside the 24-hour recency window is stale evidence"
    );
}

#[test]
fn t06_reuse_gap_scales_with_sensitivity() {
    let item = active_scorecard_item(8443);
    let status = firewall_status_with_rules(Vec::new());
    let mut history = network_history_snapshot(
        NOW - 90 * DAY_MS,
        None,
        vec![(8443, NOW - 85 * DAY_MS, 2)],
        NOW - 95 * DAY_MS,
    );
    mark_network_port_reuse(&mut history, 8443, NOW - 20 * DAY_MS, NOW);
    for (sensitivity, expected) in [
        (AssistantSensitivity::Low, false),
        (AssistantSensitivity::Normal, false),
        (AssistantSensitivity::High, true),
    ] {
        let evaluation = evaluate_scorecard_history(&item, &history, Some(&status), sensitivity);
        assert_eq!(
            finding(&evaluation, "PB-T06").is_some(),
            expected,
            "twenty-day reuse gap at {sensitivity:?}"
        );
    }

    let mut wide_gap = network_history_snapshot(
        NOW - 90 * DAY_MS,
        None,
        vec![(8443, NOW - 85 * DAY_MS, 2)],
        NOW - 95 * DAY_MS,
    );
    mark_network_port_reuse(&mut wide_gap, 8443, NOW - 60 * DAY_MS, NOW);
    for sensitivity in [
        AssistantSensitivity::Low,
        AssistantSensitivity::Normal,
        AssistantSensitivity::High,
    ] {
        let evaluation = evaluate_scorecard_history(&item, &wide_gap, Some(&status), sensitivity);
        assert!(
            finding(&evaluation, "PB-T06").is_some(),
            "sixty-day reuse gap at {sensitivity:?}"
        );
    }

    let mut recent_but_too_old_for_low = wide_gap.clone();
    let reused_at_ms = NOW - 20 * 60 * 60 * 1000;
    mark_network_port_reuse(
        &mut recent_but_too_old_for_low,
        8443,
        reused_at_ms - 60 * DAY_MS,
        reused_at_ms,
    );
    for (sensitivity, expected) in [
        (AssistantSensitivity::Low, false),
        (AssistantSensitivity::Normal, true),
        (AssistantSensitivity::High, true),
    ] {
        let evaluation = evaluate_scorecard_history(
            &item,
            &recent_but_too_old_for_low,
            Some(&status),
            sensitivity,
        );
        assert_eq!(
            finding(&evaluation, "PB-T06").is_some(),
            expected,
            "twenty-hour-old reuse evidence at {sensitivity:?}"
        );
    }
}

#[test]
fn t06_user_allow_rule_suppresses_exact_port_and_sensitivity_scales_app_history() {
    let item = active_scorecard_item(8443);
    let history = network_history_snapshot(
        NOW - 20 * DAY_MS,
        None,
        vec![(8443, NOW, 2)],
        NOW - 30 * DAY_MS,
    );
    let allowed = FirewallRule {
        id: "allow-risky-8443".into(),
        enabled: true,
        action: RuleAction::Allow,
        direction: RuleDirection::Outbound,
        program: Some("/opt/risky".into()),
        remote_port: Some(8443),
        protocol: Some("tcp".into()),
        ..FirewallRule::default()
    };
    let status = firewall_status_with_rules(vec![allowed]);
    let evaluation =
        evaluate_scorecard_history(&item, &history, Some(&status), AssistantSensitivity::Normal);
    assert!(finding(&evaluation, "PB-T06").is_none());

    let tcp_udp_status = firewall_status_with_rules(vec![FirewallRule {
        id: "allow-risky-tcp-udp".into(),
        enabled: true,
        action: RuleAction::Allow,
        direction: RuleDirection::Outbound,
        program: Some("/opt/risky".into()),
        remote_port: Some(8443),
        protocol: Some("tcp_udp".into()),
        ..FirewallRule::default()
    }]);
    let evaluation = evaluate_scorecard_history(
        &item,
        &history,
        Some(&tcp_udp_status),
        AssistantSensitivity::Normal,
    );
    assert!(
        finding(&evaluation, "PB-T06").is_none(),
        "the existing tcp_udp rule protocol value covers a tcp port"
    );

    let mut wrong_program_status = firewall_status_with_rules(Vec::new());
    wrong_program_status.rules.push(FirewallRule {
        id: "allow-other-8443".into(),
        enabled: true,
        action: RuleAction::Allow,
        direction: RuleDirection::Outbound,
        program: Some("/opt/other".into()),
        remote_port: Some(8443),
        protocol: Some("tcp".into()),
        ..FirewallRule::default()
    });
    let evaluation = evaluate_scorecard_history(
        &item,
        &history,
        Some(&wrong_program_status),
        AssistantSensitivity::Normal,
    );
    assert!(finding(&evaluation, "PB-T06").is_some());

    let empty_status = firewall_status_with_rules(Vec::new());
    let low = evaluate_scorecard_history(
        &item,
        &history,
        Some(&empty_status),
        AssistantSensitivity::Low,
    );
    assert!(finding(&low, "PB-T06").is_none());
    let high = evaluate_scorecard_history(
        &item,
        &history,
        Some(&empty_status),
        AssistantSensitivity::High,
    );
    assert!(finding(&high, "PB-T06").is_some());
}

#[test]
fn t06_does_not_fire_when_firewall_rule_facts_are_unavailable() {
    let item = active_scorecard_item(8443);
    let history = network_history_snapshot(
        NOW - 20 * DAY_MS,
        None,
        vec![(8443, NOW, 2)],
        NOW - 30 * DAY_MS,
    );
    let evaluation =
        evaluate_scorecard_history(&item, &history, None, AssistantSensitivity::Normal);
    assert!(finding(&evaluation, "PB-T06").is_none());

    let mut unproven_direction_item = item.clone();
    unproven_direction_item.active_outbound_initiation_observed = false;
    let empty_status = firewall_status_with_rules(Vec::new());
    let evaluation = evaluate_scorecard_history(
        &unproven_direction_item,
        &history,
        Some(&empty_status),
        AssistantSensitivity::Normal,
    );
    assert!(
        finding(&evaluation, "PB-T06").is_none(),
        "off-computer socket evidence without positive outbound initiation does not fire"
    );

    let mut multi_port_item = item.clone();
    multi_port_item.ports = vec![8443, 9443];
    let evaluation = evaluate_scorecard_history(
        &multi_port_item,
        &history,
        Some(&empty_status),
        AssistantSensitivity::Normal,
    );
    assert!(
        finding(&evaluation, "PB-T06").is_none(),
        "item-level initiation evidence cannot be attributed exactly across multiple ports"
    );

    let mut udp_item = item.clone();
    udp_item.proto = "udp".into();
    let mut udp_history = history.clone();
    if let Some(mut row) =
        udp_history
            .ports
            .remove(&("risky.app".to_string(), "tcp".to_string(), 8443))
    {
        row.proto = "udp".into();
        udp_history
            .ports
            .insert(("risky.app".to_string(), "udp".to_string(), 8443), row);
    }
    let evaluation = evaluate_scorecard_history(
        &udp_item,
        &udp_history,
        Some(&empty_status),
        AssistantSensitivity::Normal,
    );
    assert!(
        finding(&evaluation, "PB-T06").is_none(),
        "the ordinary socket table does not positively prove UDP initiation"
    );
}

#[test]
fn dt20_upgrade_empty_store_one_thousand_apps_do_not_fire_before_store_min_age() {
    let mut items = Vec::new();
    let mut history = NetworkHistorySnapshot {
        history_since_ms: Some(NOW - NETWORK_HISTORY_MIN_AGE_MS + 1),
        ..NetworkHistorySnapshot::default()
    };
    for index in 0..1000_u32 {
        let app_key = format!("upgrade{index:04}.app");
        let mut item = active_scorecard_item(5900);
        item.item_key = format!("{app_key}|endpoint{index}.example.test");
        item.app_key = app_key.clone();
        item.host_key = format!("endpoint{index}.example.test");
        item.app_name = format!("Upgrade {index}");
        item.destination = item.host_key.clone();
        item.exe = format!("/opt/{app_key}");
        items.push(item);
        history.apps.insert(
            app_key.clone(),
            NetworkHistoryApp {
                app_key: app_key.clone(),
                first_seen_ms: NOW,
                last_seen_ms: NOW,
                days_seen: 1,
                exe_mtime_ms: None,
            },
        );
        history.ports.insert(
            (app_key.clone(), "tcp".into(), 5900),
            NetworkHistoryPort {
                app_key,
                proto: "tcp".into(),
                port: 5900,
                first_seen_ms: NOW,
                last_seen_ms: NOW,
                count: 1,
            },
        );
    }
    let firewall = firewall_status_with_rules(Vec::new());
    let snapshot = collect_facts(
        FactCollectorInput {
            firewall_status: Some(&firewall),
            scorecard_items: Some(items.as_slice()),
            network_history: Some(&history),
            ..FactCollectorInput::default()
        },
        UnixMillis(NOW),
    );
    let evaluation = evaluate_snapshot(&snapshot);
    assert!(
        finding(&evaluation, "PB-T05").is_none(),
        "1000 newly observed upgrade apps must not produce T05 during the first seven store days"
    );
    assert!(
        finding(&evaluation, "PB-T06").is_none(),
        "1000 newly observed upgrade apps must not produce T06 during the first seven store days"
    );
}

fn rolling_window_snapshot(count: usize, coverage_ms: i64) -> RollingWindowsSnapshot {
    let mut apps = BTreeMap::new();
    apps.insert(
        "risky.app".to_string(),
        RollingAppDestinationSummary {
            app_key: "risky.app".into(),
            app_display: "Risky App".into(),
            distinct_destinations: count,
            ring_entries: count,
            oldest_event_ms: Some(NOW - 9 * 60 * 1000),
            newest_event_ms: Some(NOW - 1_000),
        },
    );
    RollingWindowsSnapshot {
        started_ms: Some(NOW - coverage_ms),
        collected_at_ms: NOW,
        window_covered_ms: coverage_ms.max(0) as u64,
        active_connection_overflow_recent: false,
        evicted_apps: 0,
        apps,
    }
}

fn evaluate_rolling_window(
    rolling: &RollingWindowsSnapshot,
    items: &[ScoredItem],
    sensitivity: AssistantSensitivity,
) -> ThreatsDnsNetworkTlsEvaluation {
    let snapshot = collect_facts(
        FactCollectorInput {
            rolling_windows: Some(rolling),
            scorecard_items: (!items.is_empty()).then_some(items),
            ..FactCollectorInput::default()
        },
        UnixMillis(NOW),
    );
    evaluate_threats_dns_network_tls(
        &snapshot,
        ThreatsDnsNetworkTlsContext {
            sensitivity,
            ..ThreatsDnsNetworkTlsContext::default()
        },
    )
}

#[test]
fn t07_many_destinations_fires_at_boundary_with_window_facts() {
    let rolling = rolling_window_snapshot(40, 10 * 60 * 1000);
    let evaluation = evaluate_rolling_window(&rolling, &[], AssistantSensitivity::Normal);
    let finding = finding(&evaluation, "PB-T07").expect("40 distinct destinations fires");
    assert_eq!(fact_integer(finding, "count"), Some(40));
    assert_eq!(fact_integer(finding, "minutes"), Some(10));
    assert_eq!(
        fact_integer(finding, "window_covered_ms"),
        Some(10 * 60 * 1000)
    );
    assert_eq!(
        fact_integer(finding, "window_length_ms"),
        Some(10 * 60 * 1000)
    );
    assert_eq!(fact_text(finding, "app").as_deref(), Some("Risky App"));
    assert_eq!(fact_text(finding, "app_key").as_deref(), Some("risky.app"));
}

#[test]
fn t07_many_destinations_does_not_fire_below_boundary_or_without_full_coverage() {
    for (count, coverage) in [(39, 10 * 60 * 1000), (40, 10 * 60 * 1000 - 1)] {
        let rolling = rolling_window_snapshot(count, coverage);
        let evaluation = evaluate_rolling_window(&rolling, &[], AssistantSensitivity::Normal);
        assert!(
            finding(&evaluation, "PB-T07").is_none(),
            "count={count} coverage={coverage} must not fire"
        );
    }
}

#[test]
fn t07_missing_rolling_source_or_active_overflow_does_not_fire() {
    let snapshot = collect_facts(FactCollectorInput::default(), UnixMillis(NOW));
    assert!(finding(&evaluate_snapshot(&snapshot), "PB-T07").is_none());

    let mut rolling = rolling_window_snapshot(40, 10 * 60 * 1000);
    rolling.active_connection_overflow_recent = true;
    let evaluation = evaluate_rolling_window(&rolling, &[], AssistantSensitivity::Normal);
    assert!(finding(&evaluation, "PB-T07").is_none());
}

#[test]
fn t07_sensitivity_scales_only_the_destination_count_threshold() {
    for (sensitivity, count, expected) in [
        (AssistantSensitivity::Low, 40, false),
        (AssistantSensitivity::Low, 80, true),
        (AssistantSensitivity::Normal, 40, true),
        (AssistantSensitivity::High, 19, false),
        (AssistantSensitivity::High, 20, true),
    ] {
        let rolling = rolling_window_snapshot(count, 10 * 60 * 1000);
        let evaluation = evaluate_rolling_window(&rolling, &[], sensitivity);
        assert_eq!(
            finding(&evaluation, "PB-T07").is_some(),
            expected,
            "{sensitivity:?} count={count}"
        );
    }
}

#[test]
fn t07_exact_catalog_application_kinds_are_suppressed() {
    for (category, background_class) in [
        ("web-browser", ""),
        ("email", ""),
        ("cloud-sync", ""),
        ("update", ""),
        ("", "updater"),
    ] {
        let mut item = scored_item(ScoreBand::Review, 1, Vec::new());
        item.catalog_category = category.into();
        item.catalog_background_class = background_class.into();
        let rolling = rolling_window_snapshot(40, 10 * 60 * 1000);
        let evaluation = evaluate_rolling_window(&rolling, &[item], AssistantSensitivity::Normal);
        assert!(
            finding(&evaluation, "PB-T07").is_none(),
            "category={category} background={background_class} suppresses T07"
        );
    }
}

#[test]
fn t07_uncatalogued_or_non_excluded_catalog_apps_still_fire() {
    for (category, background_class) in [("", ""), ("security", ""), ("", "interactive")] {
        let mut item = scored_item(ScoreBand::Review, 1, Vec::new());
        item.catalog_category = category.into();
        item.catalog_background_class = background_class.into();
        let rolling = rolling_window_snapshot(40, 10 * 60 * 1000);
        let evaluation = evaluate_rolling_window(&rolling, &[item], AssistantSensitivity::Normal);
        let finding = finding(&evaluation, "PB-T07").unwrap_or_else(|| {
            panic!("category={category} background={background_class} does not suppress T07")
        });
        assert_eq!(
            fact_text(finding, "catalog_category").as_deref(),
            Some(category)
        );
        assert_eq!(
            fact_text(finding, "catalog_background_class").as_deref(),
            Some(background_class)
        );
    }
}

fn evaluate_daily_counter_fixture(
    status: &AdblockStatus,
    counters: &crate::assistant::daily_counters::DailyCounterSnapshot,
    sensitivity: AssistantSensitivity,
) -> ThreatsDnsNetworkTlsEvaluation {
    evaluate_daily_counter_fixture_with_firewall(status, counters, sensitivity, None)
}

fn evaluate_daily_counter_fixture_with_firewall(
    status: &AdblockStatus,
    counters: &crate::assistant::daily_counters::DailyCounterSnapshot,
    sensitivity: AssistantSensitivity,
    firewall_status: Option<&FirewallDaemonStatus>,
) -> ThreatsDnsNetworkTlsEvaluation {
    let snapshot = collect_facts(
        FactCollectorInput {
            firewall_status,
            adblock_status: Some(status),
            daily_counters: Some(counters),
            ..FactCollectorInput::default()
        },
        UnixMillis(NOW),
    );
    evaluate_threats_dns_network_tls(
        &snapshot,
        ThreatsDnsNetworkTlsContext {
            sensitivity,
            ..ThreatsDnsNetworkTlsContext::default()
        },
    )
}

fn daily_counter_fixture(
    history_age_ms: i64,
    domains: Vec<crate::assistant::daily_counters::DailyDomainCounter>,
    threats: Vec<crate::assistant::daily_counters::DailyThreatCounter>,
) -> crate::assistant::daily_counters::DailyCounterSnapshot {
    crate::assistant::daily_counters::DailyCounterSnapshot {
        history_since_ms: Some(NOW - history_age_ms),
        domains,
        threats,
        domain_rows_truncated: 0,
        threat_rows_truncated: 0,
    }
}

#[test]
fn d03_exact_daily_count_sensitivity_missing_history_and_allowlist() {
    let mut status = adblock_status(vec![adblock_list(1, "security", true, NOW_U64, 0)], "");
    status.recent_queries = vec![adblock_query("heavy.example", "blocked", NOW_U64 - 1, None)];
    let counters = daily_counter_fixture(
        8 * DAY_MS,
        vec![crate::assistant::daily_counters::DailyDomainCounter {
            domain: "heavy.example".into(),
            total_7d: 600,
            blocked_24h: 600,
            listed_7d: 600,
        }],
        Vec::new(),
    );
    let evaluation =
        evaluate_daily_counter_fixture(&status, &counters, AssistantSensitivity::Normal);
    let card = finding(&evaluation, "PB-D03").expect("500+ exact blocked lookups fires");
    assert_eq!(fact_integer(card, "count"), Some(600));
    assert_eq!(fact_integer(card, "hours"), Some(24));

    let mut boundary = counters.clone();
    boundary.domains[0].blocked_24h = 500;
    assert!(
        finding(
            &evaluate_daily_counter_fixture(&status, &boundary, AssistantSensitivity::Normal),
            "PB-D03"
        )
        .is_some(),
        "exact 500 boundary fires"
    );
    boundary.domains[0].blocked_24h = 499;
    assert!(
        finding(
            &evaluate_daily_counter_fixture(&status, &boundary, AssistantSensitivity::Normal),
            "PB-D03"
        )
        .is_none(),
        "499 does not fire"
    );

    let low = evaluate_daily_counter_fixture(&status, &counters, AssistantSensitivity::Low);
    assert!(
        finding(&low, "PB-D03").is_none(),
        "Low doubles the 500 threshold"
    );
    let high = evaluate_daily_counter_fixture(&status, &counters, AssistantSensitivity::High);
    assert!(
        finding(&high, "PB-D03").is_some(),
        "High halves the 500 threshold"
    );

    let young = daily_counter_fixture(DAY_MS - 1, counters.domains.clone(), Vec::new());
    assert!(
        finding(
            &evaluate_daily_counter_fixture(&status, &young, AssistantSensitivity::Normal),
            "PB-D03"
        )
        .is_none()
    );
    let missing = daily_counter_fixture(0, counters.domains.clone(), Vec::new());
    let mut missing = missing;
    missing.history_since_ms = None;
    assert!(
        finding(
            &evaluate_daily_counter_fixture(&status, &missing, AssistantSensitivity::Normal),
            "PB-D03"
        )
        .is_none()
    );

    let allowed_status = adblock_status(
        vec![adblock_list(1, "security", true, NOW_U64, 0)],
        "@@||heavy.example^\n",
    );
    assert!(
        finding(
            &evaluate_daily_counter_fixture(
                &allowed_status,
                &counters,
                AssistantSensitivity::Normal
            ),
            "PB-D03"
        )
        .is_none()
    );
}

#[test]
fn t02_requires_exact_list_name_and_seven_day_history() {
    let mut status = adblock_status(vec![adblock_list(1, "security", true, NOW_U64, 0)], "");
    status.recent_queries = vec![adblock_query(
        "listed.example",
        "blocked",
        NOW_U64 - 1,
        None,
    )];
    let counters = daily_counter_fixture(
        8 * DAY_MS,
        vec![crate::assistant::daily_counters::DailyDomainCounter {
            domain: "listed.example".into(),
            total_7d: 4,
            blocked_24h: 1,
            listed_7d: 4,
        }],
        Vec::new(),
    );
    let evaluation =
        evaluate_daily_counter_fixture(&status, &counters, AssistantSensitivity::Normal);
    let card = finding(&evaluation, "PB-T02").expect("listed exact count fires");
    assert_eq!(fact_integer(card, "count"), Some(4));
    assert_eq!(fact_integer(card, "days"), Some(7));
    assert_eq!(fact_text(card, "list_name"), Some("List 1".into()));

    let mut boundary = counters.clone();
    boundary.domains[0].listed_7d = 1;
    assert!(
        finding(
            &evaluate_daily_counter_fixture(&status, &boundary, AssistantSensitivity::Normal),
            "PB-T02"
        )
        .is_some(),
        "exact one-listing boundary fires at Normal"
    );
    assert!(
        finding(
            &evaluate_daily_counter_fixture(&status, &boundary, AssistantSensitivity::Low),
            "PB-T02"
        )
        .is_none(),
        "Low doubles the one-listing threshold"
    );
    assert!(
        finding(
            &evaluate_daily_counter_fixture(&status, &boundary, AssistantSensitivity::High),
            "PB-T02"
        )
        .is_some(),
        "High halves the threshold without dropping below one"
    );

    let young = daily_counter_fixture(6 * DAY_MS, counters.domains.clone(), Vec::new());
    assert!(
        finding(
            &evaluate_daily_counter_fixture(&status, &young, AssistantSensitivity::Normal),
            "PB-T02"
        )
        .is_none()
    );
    let mut no_list = status.clone();
    no_list.recent_queries[0].list_id = None;
    assert!(
        finding(
            &evaluate_daily_counter_fixture(&no_list, &counters, AssistantSensitivity::Normal),
            "PB-T02"
        )
        .is_none()
    );
    let mut allowed_status = adblock_status(
        vec![adblock_list(1, "security", true, NOW_U64, 0)],
        "@@||listed.example^
",
    );
    allowed_status.recent_queries = status.recent_queries.clone();
    assert!(
        finding(
            &evaluate_daily_counter_fixture(
                &allowed_status,
                &counters,
                AssistantSensitivity::Normal
            ),
            "PB-T02"
        )
        .is_none(),
        "an exact user adblock allow rule suppresses T02"
    );
}

#[test]
fn t01_and_t10_use_direction_specific_exact_daily_counters() {
    let status = adblock_status(Vec::new(), "");
    let counters = daily_counter_fixture(
        8 * DAY_MS,
        Vec::new(),
        vec![
            crate::assistant::daily_counters::DailyThreatCounter {
                direction: "out".into(),
                kind: "ip".into(),
                list_name: "Threat List".into(),
                subject: "browser".into(),
                target: "192.0.2.8".into(),
                count_24h: 1,
                count_7d: 1,
            },
            crate::assistant::daily_counters::DailyThreatCounter {
                direction: "in".into(),
                kind: "ip".into(),
                list_name: "Threat List".into(),
                subject: String::new(),
                target: "198.51.100.8".into(),
                count_24h: 3,
                count_7d: 3,
            },
        ],
    );
    let evaluation =
        evaluate_daily_counter_fixture(&status, &counters, AssistantSensitivity::Normal);
    let outbound = finding(&evaluation, "PB-T01").expect("positive outbound evidence fires");
    assert_eq!(fact_text(outbound, "ip"), Some("192.0.2.8".into()));
    assert_eq!(fact_text(outbound, "list_name"), Some("Threat List".into()));
    let inbound = finding(&evaluation, "PB-T10").expect("three inbound attempts fire");
    assert_eq!(fact_integer(inbound, "count"), Some(3));
    assert_eq!(fact_integer(inbound, "hours"), Some(24));

    let low = evaluate_daily_counter_fixture(&status, &counters, AssistantSensitivity::Low);
    assert!(
        finding(&low, "PB-T01").is_none() && finding(&low, "PB-T10").is_none(),
        "Low doubles the outbound and inbound count thresholds"
    );
    let high = evaluate_daily_counter_fixture(&status, &counters, AssistantSensitivity::High);
    assert!(
        finding(&high, "PB-T01").is_some() && finding(&high, "PB-T10").is_some(),
        "High halves the outbound and inbound count thresholds"
    );
    let mut below = counters.clone();
    below.threats[1].count_24h = 2;
    assert!(
        finding(
            &evaluate_daily_counter_fixture(&status, &below, AssistantSensitivity::Normal),
            "PB-T10"
        )
        .is_none(),
        "two inbound attempts are below the exact three-attempt boundary"
    );
}

#[test]
fn t01_unscoped_exact_firewall_allow_suppresses_but_scoped_rules_do_not() {
    let status = adblock_status(Vec::new(), "");
    let counters = daily_counter_fixture(
        8 * DAY_MS,
        Vec::new(),
        vec![crate::assistant::daily_counters::DailyThreatCounter {
            direction: "out".into(),
            kind: "ip".into(),
            list_name: "Threat List".into(),
            subject: "browser".into(),
            target: "192.0.2.8".into(),
            count_24h: 1,
            count_7d: 1,
        }],
    );
    let exact_unscoped = firewall_status_with_rules(vec![FirewallRule {
        id: "allow-exact".into(),
        enabled: true,
        action: RuleAction::Allow,
        direction: RuleDirection::Outbound,
        remote_host: Some("192.0.2.8".into()),
        ..FirewallRule::default()
    }]);
    let evaluation = evaluate_daily_counter_fixture_with_firewall(
        &status,
        &counters,
        AssistantSensitivity::Normal,
        Some(&exact_unscoped),
    );
    assert!(finding(&evaluation, "PB-T01").is_none());

    let port_scoped = firewall_status_with_rules(vec![FirewallRule {
        id: "allow-exact-port".into(),
        enabled: true,
        action: RuleAction::Allow,
        direction: RuleDirection::Outbound,
        remote_host: Some("192.0.2.8".into()),
        remote_port: Some(443),
        ..FirewallRule::default()
    }]);
    let evaluation = evaluate_daily_counter_fixture_with_firewall(
        &status,
        &counters,
        AssistantSensitivity::Normal,
        Some(&port_scoped),
    );
    assert!(
        finding(&evaluation, "PB-T01").is_some(),
        "the owner-shaped counters have no port column, so scoped allows cannot suppress"
    );
}

fn catalog_port_batch(
    port: u16,
    protocols: &str,
    cleartext: bool,
) -> crate::assistant::facts::CatalogPortMetadataBatch {
    let mut rows = BTreeMap::new();
    rows.insert(
        port,
        crate::catalog::CatalogPortMetadata {
            port,
            protocols: protocols.into(),
            purpose: "test-service".into(),
            cleartext,
            usually_internal: false,
            note: "fixture".into(),
            source_type: "fixture".into(),
            source_ref: "fixture".into(),
        },
    );
    crate::assistant::facts::CatalogPortMetadataBatch {
        rows,
        omitted_port_count: 0,
    }
}

fn evaluate_scorecard_catalog(
    item: &ScoredItem,
    catalog: Option<&crate::assistant::facts::CatalogPortMetadataBatch>,
) -> ThreatsDnsNetworkTlsEvaluation {
    let items = std::slice::from_ref(item);
    let snapshot = collect_facts(
        FactCollectorInput {
            scorecard_items: Some(items),
            catalog_port_metadata: catalog,
            ..FactCollectorInput::default()
        },
        UnixMillis(NOW),
    );
    evaluate_snapshot(&snapshot)
}

#[test]
fn t09_plaintext_positive_exact_negatives_updater_local_and_missing_catalog() {
    let catalog = catalog_port_batch(80, "tcp", true);
    let item = active_scorecard_item(80);
    let evaluation = evaluate_scorecard_catalog(&item, Some(&catalog));
    let card = finding(&evaluation, "PB-T09").expect("cleartext external catalog row fires");
    assert_eq!(card.severity, Severity::Medium);
    assert_eq!(fact_text(card, "app"), Some("Risky App".into()));
    assert_eq!(fact_text(card, "destination"), Some("bad.example".into()));
    assert_eq!(fact_integer(card, "port"), Some(80));
    assert_eq!(
        fact_text(card, "catalog_service_name"),
        Some("test-service".into())
    );

    let encrypted = catalog_port_batch(80, "tcp", false);
    assert!(
        finding(
            &evaluate_scorecard_catalog(&item, Some(&encrypted)),
            "PB-T09"
        )
        .is_none(),
        "the port alone is not plaintext evidence"
    );
    let no_row = crate::assistant::facts::CatalogPortMetadataBatch::default();
    assert!(
        finding(&evaluate_scorecard_catalog(&item, Some(&no_row)), "PB-T09").is_none(),
        "no catalog row means no firing"
    );
    let udp_only = catalog_port_batch(80, "udp", true);
    assert!(
        finding(
            &evaluate_scorecard_catalog(&item, Some(&udp_only)),
            "PB-T09"
        )
        .is_none(),
        "the curated row must cover the observed transport"
    );
    assert!(
        finding(&evaluate_scorecard_catalog(&item, None), "PB-T09").is_none(),
        "missing catalog facts make the evaluator unavailable rather than guessed"
    );
    let mut unknown_transport = active_scorecard_item(80);
    unknown_transport.proto.clear();
    assert!(
        finding(
            &evaluate_scorecard_catalog(&unknown_transport, Some(&catalog)),
            "PB-T09"
        )
        .is_none(),
        "an empty observed transport is not exact transport evidence"
    );

    let mut local = active_scorecard_item(80);
    local.is_local = true;
    assert!(
        finding(
            &evaluate_scorecard_catalog(&local, Some(&catalog)),
            "PB-T09"
        )
        .is_none(),
        "the existing local/private/loopback classification suppresses local destinations"
    );
    let mut private_ip = active_scorecard_item(80);
    private_ip.remote_ip = "192.168.1.20".into();
    assert!(
        finding(
            &evaluate_scorecard_catalog(&private_ip, Some(&catalog)),
            "PB-T09"
        )
        .is_none(),
        "a directly classified private remote address is not external plaintext evidence"
    );

    for (category, background) in [("update", ""), ("", "updater")] {
        let mut updater = active_scorecard_item(80);
        updater.catalog_category = category.into();
        updater.catalog_background_class = background.into();
        assert!(
            finding(
                &evaluate_scorecard_catalog(&updater, Some(&catalog)),
                "PB-T09"
            )
            .is_none(),
            "exact updater catalog classes implement the updater exclusion"
        );
    }

    for sensitivity in [
        AssistantSensitivity::Low,
        AssistantSensitivity::Normal,
        AssistantSensitivity::High,
    ] {
        let evaluation = evaluate_threats_dns_network_tls(
            &collect_facts(
                FactCollectorInput {
                    scorecard_items: Some(std::slice::from_ref(&item)),
                    catalog_port_metadata: Some(&catalog),
                    ..FactCollectorInput::default()
                },
                UnixMillis(NOW),
            ),
            ThreatsDnsNetworkTlsContext {
                sensitivity,
                ..ThreatsDnsNetworkTlsContext::default()
            },
        );
        assert!(
            finding(&evaluation, "PB-T09").is_some(),
            "T09 has no numeric detection threshold to scale"
        );
    }
}

fn evaluate_score_history_fixture(
    item: &ScoredItem,
    feedback: Option<&std::collections::HashMap<String, ScorecardFeedbackDecision>>,
    marks: Option<&[ScorecardMark]>,
    sensitivity: AssistantSensitivity,
) -> ThreatsDnsNetworkTlsEvaluation {
    let snapshot = collect_facts(
        FactCollectorInput {
            scorecard_items: Some(std::slice::from_ref(item)),
            scorecard_feedback: feedback,
            scorecard_marks: marks,
            ..FactCollectorInput::default()
        },
        UnixMillis(NOW),
    );
    evaluate_threats_dns_network_tls(
        &snapshot,
        ThreatsDnsNetworkTlsContext {
            sensitivity,
            ..ThreatsDnsNetworkTlsContext::default()
        },
    )
}

fn t12_item(history_day: i64, previous_band: ScoreBand, current_band: ScoreBand) -> ScoredItem {
    let mut item = scored_item(current_band, -1, Vec::new());
    item.history = vec![ScoreHistoryPoint {
        day: history_day,
        score: 20,
        band: previous_band,
    }];
    item
}

#[test]
fn t12_score_worse_positive_band_direction_age_boundary_and_sensitivity() {
    let feedback = std::collections::HashMap::new();
    let marks = Vec::new();
    let item = t12_item(98, ScoreBand::Low, ScoreBand::Review);
    let evaluation = evaluate_score_history_fixture(
        &item,
        Some(&feedback),
        Some(&marks),
        AssistantSensitivity::Normal,
    );
    let card = finding(&evaluation, "PB-T12").expect("low-to-review worsening fires");
    assert_eq!(card.severity, Severity::Low);
    assert_eq!(fact_integer(card, "old_score"), Some(20));
    assert_eq!(fact_integer(card, "new_score"), Some(70));
    assert_eq!(fact_text(card, "previous_band"), Some("low".into()));
    assert_eq!(fact_text(card, "new_band"), Some("review".into()));
    assert_eq!(
        fact_integer(card, "previous_ts_ms"),
        Some(98 * DAY_MS),
        "the exposed timestamp is the honest UTC-day start representation"
    );

    let flat = t12_item(98, ScoreBand::Review, ScoreBand::Review);
    assert!(
        finding(
            &evaluate_score_history_fixture(
                &flat,
                Some(&feedback),
                Some(&marks),
                AssistantSensitivity::Normal
            ),
            "PB-T12"
        )
        .is_none()
    );
    let improved = t12_item(98, ScoreBand::HighAttention, ScoreBand::Review);
    assert!(
        finding(
            &evaluate_score_history_fixture(
                &improved,
                Some(&feedback),
                Some(&marks),
                AssistantSensitivity::Normal
            ),
            "PB-T12"
        )
        .is_none(),
        "improving bands do not fire"
    );
    let too_new = t12_item(99, ScoreBand::Low, ScoreBand::Review);
    assert!(
        finding(
            &evaluate_score_history_fixture(
                &too_new,
                Some(&feedback),
                Some(&marks),
                AssistantSensitivity::Normal
            ),
            "PB-T12"
        )
        .is_none(),
        "UTC-day-end proof keeps a less-than-24-hour entry unavailable"
    );

    let low_boundary = t12_item(98, ScoreBand::Low, ScoreBand::Review);
    assert!(
        finding(
            &evaluate_score_history_fixture(
                &low_boundary,
                Some(&feedback),
                Some(&marks),
                AssistantSensitivity::Low
            ),
            "PB-T12"
        )
        .is_none(),
        "Low doubles the minimum entry age"
    );
    let low_old_enough = t12_item(97, ScoreBand::Low, ScoreBand::Review);
    assert!(
        finding(
            &evaluate_score_history_fixture(
                &low_old_enough,
                Some(&feedback),
                Some(&marks),
                AssistantSensitivity::Low
            ),
            "PB-T12"
        )
        .is_some()
    );
    assert!(
        finding(
            &evaluate_score_history_fixture(
                &item,
                Some(&feedback),
                Some(&marks),
                AssistantSensitivity::High
            ),
            "PB-T12"
        )
        .is_some(),
        "High halves the minimum entry age and this row is far outside it"
    );

    let no_history = scored_item(ScoreBand::Review, -1, Vec::new());
    assert!(
        finding(
            &evaluate_score_history_fixture(
                &no_history,
                Some(&feedback),
                Some(&marks),
                AssistantSensitivity::Normal
            ),
            "PB-T12"
        )
        .is_none(),
        "missing score history does not invent a previous band"
    );
    assert!(
        finding(
            &evaluate_score_history_fixture(
                &item,
                None,
                Some(&marks),
                AssistantSensitivity::Normal
            ),
            "PB-T12"
        )
        .is_none(),
        "missing feedback timestamps make the suppression fact unavailable"
    );

    let mut acknowledged_without_timestamp = t12_item(98, ScoreBand::Low, ScoreBand::Review);
    acknowledged_without_timestamp.decision = 0;
    acknowledged_without_timestamp.decision_source = Some(ScorecardFeedbackSource::Item);
    assert!(
        finding(
            &evaluate_score_history_fixture(
                &acknowledged_without_timestamp,
                Some(&feedback),
                Some(&marks),
                AssistantSensitivity::Normal
            ),
            "PB-T12"
        )
        .is_none(),
        "an effective looks-fine state without an exact timestamp is not treated as unacknowledged"
    );
}

#[test]
fn t12_looks_fine_after_history_entry_suppresses_item_and_scoped_marks() {
    let empty_feedback = std::collections::HashMap::new();
    let empty_marks = Vec::new();
    let mut item = t12_item(98, ScoreBand::Low, ScoreBand::Review);
    item.decision = 0;
    item.decision_source = Some(ScorecardFeedbackSource::Item);
    let mut feedback = std::collections::HashMap::new();
    feedback.insert(
        item.item_key.clone(),
        ScorecardFeedbackDecision {
            label: 0,
            ts: 98 * 86_400 + 3_600,
        },
    );
    assert!(
        finding(
            &evaluate_score_history_fixture(
                &item,
                Some(&feedback),
                Some(&empty_marks),
                AssistantSensitivity::Normal
            ),
            "PB-T12"
        )
        .is_none(),
        "a looks-fine item decision inside the UTC history day is conservatively treated as potentially after the imprecise entry"
    );

    feedback.insert(
        item.item_key.clone(),
        ScorecardFeedbackDecision {
            label: 0,
            ts: 98 * 86_400 - 1,
        },
    );
    assert!(
        finding(
            &evaluate_score_history_fixture(
                &item,
                Some(&feedback),
                Some(&empty_marks),
                AssistantSensitivity::Normal
            ),
            "PB-T12"
        )
        .is_some(),
        "a looks-fine decision before the history day does not acknowledge the later worsening"
    );

    let mut scoped = t12_item(98, ScoreBand::Low, ScoreBand::Review);
    scoped.decision = 0;
    scoped.decision_source = Some(ScorecardFeedbackSource::App);
    let marks = vec![ScorecardMark {
        scope: ScorecardMarkScope::App,
        key: scoped.app_key.clone(),
        decision: 0,
        expires_at: None,
        created_at: 98 * 86_400 + 60,
    }];
    assert!(
        finding(
            &evaluate_score_history_fixture(
                &scoped,
                Some(&empty_feedback),
                Some(&marks),
                AssistantSensitivity::Normal
            ),
            "PB-T12"
        )
        .is_none(),
        "an active scoped looks-fine mark uses its exact stored creation timestamp"
    );
}

fn dt27b_live_row(
    key: &str,
    app_key: &str,
    destination: &str,
    port: u16,
    start_time_unix_ms: Option<i64>,
) -> LiveConnectionReviewRow {
    LiveConnectionReviewRow {
        connection_key: key.into(),
        app_key: app_key.into(),
        app: "Risky App".into(),
        exe: "/opt/risky".into(),
        proto: "tcp".into(),
        destination: destination.into(),
        port,
        exact_start_time_unix_ms: start_time_unix_ms,
    }
}

fn dt27b_evaluate(
    live: &LiveConnectionReviewBatch,
    history: &NetworkHistorySnapshot,
    dns_cache_ips: &BTreeSet<String>,
    network_inventory: Option<&NetworkInventory>,
    firewall_status: Option<&FirewallDaemonStatus>,
    scorecard_items: Option<&[ScoredItem]>,
    sensitivity: AssistantSensitivity,
) -> ThreatsDnsNetworkTlsEvaluation {
    let snapshot = collect_facts(
        FactCollectorInput {
            firewall_status,
            scorecard_items,
            network_inventory,
            network_history: Some(history),
            live_connections: Some(live),
            dns_cache_ips: Some(dns_cache_ips),
            ..FactCollectorInput::default()
        },
        UnixMillis(NOW),
    );
    evaluate_threats_dns_network_tls(
        &snapshot,
        ThreatsDnsNetworkTlsContext {
            sensitivity,
            ..ThreatsDnsNetworkTlsContext::default()
        },
    )
}

fn dt27b_empty_eval_inputs() -> (
    LiveConnectionReviewBatch,
    NetworkHistorySnapshot,
    BTreeSet<String>,
) {
    (
        LiveConnectionReviewBatch::default(),
        NetworkHistorySnapshot::default(),
        BTreeSet::new(),
    )
}

#[test]
fn dt27b_k01_exact_start_boundary_unknown_start_exclusion_and_sensitivity() {
    let threshold = LONG_OPEN_CONNECTION_THRESHOLD_MS;
    let live = LiveConnectionReviewBatch {
        connections: vec![dt27b_live_row(
            "conn-long",
            "risky.app",
            "192.0.2.10",
            443,
            Some(NOW - threshold),
        )],
        omitted_connection_count: 0,
    };
    let (_, history, dns) = dt27b_empty_eval_inputs();
    let normal_items = [active_scorecard_item(443)];
    let evaluation = dt27b_evaluate(
        &live,
        &history,
        &dns,
        None,
        None,
        Some(&normal_items),
        AssistantSensitivity::Normal,
    );
    let card = finding(&evaluation, "PB-K01").expect("exact 24-hour boundary fires");
    assert_eq!(fact_text(card, "app"), Some("Risky App".into()));
    assert_eq!(fact_text(card, "destination"), Some("192.0.2.10".into()));
    assert_eq!(fact_integer(card, "duration"), Some(threshold));

    let below = LiveConnectionReviewBatch {
        connections: vec![dt27b_live_row(
            "conn-short",
            "risky.app",
            "192.0.2.10",
            443,
            Some(NOW - threshold + 1),
        )],
        omitted_connection_count: 0,
    };
    assert!(
        finding(
            &dt27b_evaluate(
                &below,
                &history,
                &dns,
                None,
                None,
                Some(&normal_items),
                AssistantSensitivity::Normal
            ),
            "PB-K01"
        )
        .is_none(),
        "one millisecond below the boundary does not fire"
    );

    let unknown = LiveConnectionReviewBatch {
        connections: vec![dt27b_live_row(
            "conn-unknown",
            "risky.app",
            "192.0.2.10",
            443,
            None,
        )],
        omitted_connection_count: 0,
    };
    assert!(
        finding(
            &dt27b_evaluate(
                &unknown,
                &history,
                &dns,
                None,
                None,
                Some(&normal_items),
                AssistantSensitivity::Normal
            ),
            "PB-K01"
        )
        .is_none(),
        "unknown exact socket start time is unavailable rather than guessed"
    );

    let mut always_on = active_scorecard_item(443);
    always_on.catalog_background_class = "always-on".into();
    let items = [always_on];
    assert!(
        finding(
            &dt27b_evaluate(
                &live,
                &history,
                &dns,
                None,
                None,
                Some(&items),
                AssistantSensitivity::Normal
            ),
            "PB-K01"
        )
        .is_none(),
        "verified catalog always-on applications are excluded"
    );

    let truncated_items = vec![
        active_scorecard_item(443);
        crate::assistant::facts::MAX_COLLECTED_SCORECARD_ITEMS + 1
    ];
    assert!(
        finding(
            &dt27b_evaluate(
                &live,
                &history,
                &dns,
                None,
                None,
                Some(&truncated_items),
                AssistantSensitivity::Normal
            ),
            "PB-K01"
        )
        .is_none(),
        "truncated scorecard metadata cannot verify the always-on exclusion"
    );

    let half_elapsed = LiveConnectionReviewBatch {
        connections: vec![dt27b_live_row(
            "conn-half",
            "risky.app",
            "192.0.2.10",
            443,
            Some(NOW - threshold / 2),
        )],
        omitted_connection_count: 0,
    };
    assert!(
        finding(
            &dt27b_evaluate(
                &half_elapsed,
                &history,
                &dns,
                None,
                None,
                Some(&normal_items),
                AssistantSensitivity::High
            ),
            "PB-K01"
        )
        .is_some(),
        "High halves the duration threshold"
    );
    assert!(
        finding(
            &dt27b_evaluate(
                &live,
                &history,
                &dns,
                None,
                None,
                Some(&normal_items),
                AssistantSensitivity::Low
            ),
            "PB-K01"
        )
        .is_none(),
        "Low doubles the duration threshold"
    );
}

#[test]
fn dt27b_k02_parallel_count_boundary_truncation_and_sensitivity() {
    let rows = (0..100)
        .map(|index| {
            dt27b_live_row(
                &format!("conn-{index}"),
                "risky.app",
                "192.0.2.10",
                443,
                None,
            )
        })
        .collect::<Vec<_>>();
    let live = LiveConnectionReviewBatch {
        connections: rows,
        omitted_connection_count: 0,
    };
    let (_, history, dns) = dt27b_empty_eval_inputs();
    let evaluation = dt27b_evaluate(
        &live,
        &history,
        &dns,
        None,
        None,
        None,
        AssistantSensitivity::Normal,
    );
    let card = finding(&evaluation, "PB-K02").expect("exact 100-connection boundary fires");
    assert_eq!(fact_integer(card, "count"), Some(100));
    assert_eq!(fact_text(card, "destination"), Some("192.0.2.10".into()));

    let mut below = live.clone();
    below.connections.pop();
    assert!(
        finding(
            &dt27b_evaluate(
                &below,
                &history,
                &dns,
                None,
                None,
                None,
                AssistantSensitivity::Normal
            ),
            "PB-K02"
        )
        .is_none(),
        "99 rows do not fire the Normal threshold"
    );

    let mut truncated = live.clone();
    truncated.omitted_connection_count = 1;
    assert!(
        finding(
            &dt27b_evaluate(
                &truncated,
                &history,
                &dns,
                None,
                None,
                None,
                AssistantSensitivity::Normal
            ),
            "PB-K02"
        )
        .is_none(),
        "an incomplete connection-table projection cannot prove an exact count"
    );

    let rows_150 = (0..150)
        .map(|index| {
            dt27b_live_row(
                &format!("conn-low-{index}"),
                "risky.app",
                "192.0.2.10",
                443,
                None,
            )
        })
        .collect::<Vec<_>>();
    let live_150 = LiveConnectionReviewBatch {
        connections: rows_150,
        omitted_connection_count: 0,
    };
    assert!(
        finding(
            &dt27b_evaluate(
                &live_150,
                &history,
                &dns,
                None,
                None,
                None,
                AssistantSensitivity::Low
            ),
            "PB-K02"
        )
        .is_none(),
        "Low doubles the count threshold"
    );
    assert!(
        finding(
            &dt27b_evaluate(
                &live_150,
                &history,
                &dns,
                None,
                None,
                None,
                AssistantSensitivity::High
            ),
            "PB-K02"
        )
        .is_some(),
        "High halves the count threshold"
    );
}

fn dt27b_country_fixture(
    app_first_seen_ms: i64,
    history_since_ms: i64,
    country_first_seen_ms: i64,
) -> NetworkHistorySnapshot {
    let mut history = NetworkHistorySnapshot {
        history_since_ms: Some(history_since_ms),
        ..NetworkHistorySnapshot::default()
    };
    history.apps.insert(
        "risky.app".into(),
        NetworkHistoryApp {
            app_key: "risky.app".into(),
            first_seen_ms: app_first_seen_ms,
            last_seen_ms: NOW,
            days_seen: 8,
            exe_mtime_ms: None,
        },
    );
    history.countries.insert(
        "NL".into(),
        NetworkHistoryCountry {
            country: "NL".into(),
            first_seen_ms: country_first_seen_ms,
            last_seen_ms: NOW,
        },
    );
    history
        .active_connections
        .push(NetworkHistoryActiveConnection {
            connection_key: "conn-nl".into(),
            first_observed_ms: NOW - 1_000,
            app_key: "risky.app".into(),
            exe_path: "/opt/risky".into(),
            proto: "tcp".into(),
            remote_ip: "192.0.2.44".into(),
            remote_port: 443,
            country: "NL".into(),
        });
    history
}

#[test]
fn dt27b_k03_first_country_history_boundary_and_old_country_not_when() {
    let (live, _, dns) = dt27b_empty_eval_inputs();
    let first_observed = NOW - 1_000;
    let history = dt27b_country_fixture(
        NOW - NETWORK_HISTORY_MIN_AGE_MS,
        NOW - NETWORK_HISTORY_MIN_AGE_MS,
        first_observed,
    );
    let item = active_scorecard_item(443);
    let items = [item];
    let evaluation = dt27b_evaluate(
        &live,
        &history,
        &dns,
        None,
        None,
        Some(&items),
        AssistantSensitivity::Normal,
    );
    let card = finding(&evaluation, "PB-K03").expect("first observed country fires");
    assert_eq!(fact_text(card, "country"), Some("NL".into()));
    assert_eq!(fact_text(card, "app"), Some("Risky App".into()));

    let already_seen = dt27b_country_fixture(
        NOW - NETWORK_HISTORY_MIN_AGE_MS,
        NOW - NETWORK_HISTORY_MIN_AGE_MS,
        first_observed - 1,
    );
    assert!(
        finding(
            &dt27b_evaluate(
                &live,
                &already_seen,
                &dns,
                None,
                None,
                None,
                AssistantSensitivity::Normal
            ),
            "PB-K03"
        )
        .is_none(),
        "an older country-history row proves the country is not new"
    );

    let young_store = dt27b_country_fixture(
        NOW - NETWORK_HISTORY_MIN_AGE_MS,
        NOW - NETWORK_HISTORY_MIN_AGE_MS + 1,
        first_observed,
    );
    assert!(
        finding(
            &dt27b_evaluate(
                &live,
                &young_store,
                &dns,
                None,
                None,
                None,
                AssistantSensitivity::Normal
            ),
            "PB-K03"
        )
        .is_none(),
        "one millisecond insufficient Store B history does not fire"
    );

    let young_app = dt27b_country_fixture(
        NOW - NETWORK_HISTORY_MIN_AGE_MS + 1,
        NOW - NETWORK_HISTORY_MIN_AGE_MS,
        first_observed,
    );
    assert!(
        finding(
            &dt27b_evaluate(
                &live,
                &young_app,
                &dns,
                None,
                None,
                None,
                AssistantSensitivity::Normal
            ),
            "PB-K03"
        )
        .is_none(),
        "the approved card requires at least seven days of app history"
    );
}

#[test]
fn dt27b_k04_high_only_dns_cache_absence_and_cache_hit_not_when() {
    let rows = (0..5)
        .map(|index| {
            dt27b_live_row(
                &format!("conn-nameless-{index}"),
                "risky.app",
                &format!("192.0.2.{index}"),
                443,
                None,
            )
        })
        .collect::<Vec<_>>();
    let live = LiveConnectionReviewBatch {
        connections: rows,
        omitted_connection_count: 0,
    };
    let (_, history, dns) = dt27b_empty_eval_inputs();
    for sensitivity in [AssistantSensitivity::Low, AssistantSensitivity::Normal] {
        assert!(
            finding(
                &dt27b_evaluate(&live, &history, &dns, None, None, None, sensitivity),
                "PB-K04"
            )
            .is_none(),
            "K04 is High-sensitivity-only"
        );
    }
    let evaluation = dt27b_evaluate(
        &live,
        &history,
        &dns,
        None,
        None,
        None,
        AssistantSensitivity::High,
    );
    let card = finding(&evaluation, "PB-K04").expect("five cache-absent destinations fire");
    assert_eq!(fact_integer(card, "count"), Some(5));

    let mut two_rows = live.clone();
    two_rows.connections.truncate(2);
    assert!(
        finding(
            &dt27b_evaluate(
                &two_rows,
                &history,
                &dns,
                None,
                None,
                None,
                AssistantSensitivity::High
            ),
            "PB-K04"
        )
        .is_some(),
        "High halves the centralized distinct-destination threshold"
    );

    let mut truncated_live = live.clone();
    truncated_live.omitted_connection_count = 1;
    assert!(
        finding(
            &dt27b_evaluate(
                &truncated_live,
                &history,
                &dns,
                None,
                None,
                None,
                AssistantSensitivity::High
            ),
            "PB-K04"
        )
        .is_none(),
        "an incomplete live-connection projection cannot prove distinct cache absence"
    );

    let truncated_dns = (0..=crate::assistant::facts::MAX_COLLECTED_DNS_CACHE_IPS)
        .map(|index| format!("192.0.{}.{}", index / 256, index % 256))
        .collect::<BTreeSet<_>>();
    assert!(
        finding(
            &dt27b_evaluate(
                &live,
                &history,
                &truncated_dns,
                None,
                None,
                None,
                AssistantSensitivity::High
            ),
            "PB-K04"
        )
        .is_none(),
        "a truncated DNS-cache projection cannot prove cache absence"
    );

    let mut mostly_named = BTreeSet::new();
    for index in 1..5 {
        mostly_named.insert(format!("192.0.2.{index}"));
    }
    assert!(
        finding(
            &dt27b_evaluate(
                &live,
                &history,
                &mostly_named,
                None,
                None,
                None,
                AssistantSensitivity::High
            ),
            "PB-K04"
        )
        .is_none(),
        "reverse-cache entries are positive recorded-name evidence"
    );
}

fn dt27b_transition(
    previous_ip: &str,
    current_ip: &str,
    previous_ports: &[u16],
    current_ports: &[u16],
) -> NetworkHistoryDeviceTransition {
    NetworkHistoryDeviceTransition {
        mac: "aa:bb:cc:00:00:01".into(),
        previous_ip: previous_ip.into(),
        current_ip: current_ip.into(),
        previous_ports: previous_ports.to_vec(),
        current_ports: current_ports.to_vec(),
        observed_ms: NOW,
    }
}

fn dt27b_history_with_transition(
    transition: NetworkHistoryDeviceTransition,
) -> NetworkHistorySnapshot {
    let mut history = NetworkHistorySnapshot::default();
    history
        .device_transitions
        .insert(transition.mac.clone(), transition);
    history
}

#[test]
fn dt27b_n26_added_port_fires_and_unchanged_or_missing_transition_does_not() {
    let (live, _, dns) = dt27b_empty_eval_inputs();
    let history = dt27b_history_with_transition(dt27b_transition(
        "192.168.1.20",
        "192.168.1.20",
        &[80],
        &[80, 443],
    ));
    let mut device = network_device("mac:aa:bb:cc:00:00:01", "aa:bb:cc:00:00:01", "192.168.1.20");
    device.open_ports = vec![80, 443];
    let inventory = inventory(vec![device]);
    let evaluation = dt27b_evaluate(
        &live,
        &history,
        &dns,
        Some(&inventory),
        None,
        None,
        AssistantSensitivity::Normal,
    );
    let card = finding(&evaluation, "PB-N26").expect("newly open port fires");
    assert_eq!(fact_integer(card, "port"), Some(443));
    assert_eq!(fact_text(card, "service"), Some("https".into()));

    let unchanged = dt27b_history_with_transition(dt27b_transition(
        "192.168.1.20",
        "192.168.1.20",
        &[80, 443],
        &[80, 443],
    ));
    assert!(
        finding(
            &dt27b_evaluate(
                &live,
                &unchanged,
                &dns,
                Some(&inventory),
                None,
                None,
                AssistantSensitivity::Normal
            ),
            "PB-N26"
        )
        .is_none(),
        "no added port means no N26 finding"
    );
    assert!(
        finding(
            &dt27b_evaluate(
                &live,
                &NetworkHistorySnapshot::default(),
                &dns,
                Some(&inventory),
                None,
                None,
                AssistantSensitivity::Normal
            ),
            "PB-N26"
        )
        .is_none(),
        "no earlier transition record is unavailable evidence, not a finding"
    );
}

#[test]
fn dt27b_n27_device_ip_change_stale_rule_and_negative_fixtures() {
    let (live, _, dns) = dt27b_empty_eval_inputs();
    let history = dt27b_history_with_transition(dt27b_transition(
        "192.168.1.20",
        "192.168.1.30",
        &[80],
        &[80],
    ));
    let device = network_device("mac:aa:bb:cc:00:00:01", "aa:bb:cc:00:00:01", "192.168.1.30");
    let inventory = inventory(vec![device]);
    let stale_rule = ForwardedDeviceRule {
        id: "forward-old".into(),
        label: "Old console rule".into(),
        device_ips: vec!["192.168.1.20".into()],
        match_by: snm_core::ForwardedDeviceMatchBy::Ip,
        direction: snm_core::ForwardedDeviceRuleDirection::Both,
        enabled: true,
        expiry: snm_core::ForwardedDeviceRuleExpiry::Never,
        ..ForwardedDeviceRule::default()
    };
    let status = forwarded_status(vec![stale_rule]);
    let evaluation = dt27b_evaluate(
        &live,
        &history,
        &dns,
        Some(&inventory),
        Some(&status),
        None,
        AssistantSensitivity::Normal,
    );
    let card = finding(&evaluation, "PB-N27").expect("stale device-address rule fires");
    assert_eq!(fact_text(card, "old_ip"), Some("192.168.1.20".into()));
    assert_eq!(fact_text(card, "new_ip"), Some("192.168.1.30".into()));
    assert_eq!(fact_text(card, "rule"), Some("Old console rule".into()));
    assert_eq!(fact_text(card, "address"), Some("192.168.1.30".into()));

    let no_rule_status = forwarded_status(Vec::new());
    assert!(
        finding(
            &dt27b_evaluate(
                &live,
                &history,
                &dns,
                Some(&inventory),
                Some(&no_rule_status),
                None,
                AssistantSensitivity::Normal
            ),
            "PB-N27"
        )
        .is_none(),
        "no stale rule means no N27 finding"
    );
    let new_only_rule = ForwardedDeviceRule {
        id: "forward-new".into(),
        device_ips: vec!["192.168.1.30".into()],
        enabled: true,
        expiry: snm_core::ForwardedDeviceRuleExpiry::Never,
        ..ForwardedDeviceRule::default()
    };
    let new_only_status = forwarded_status(vec![new_only_rule]);
    assert!(
        finding(
            &dt27b_evaluate(
                &live,
                &history,
                &dns,
                Some(&inventory),
                Some(&new_only_status),
                None,
                AssistantSensitivity::Normal
            ),
            "PB-N27"
        )
        .is_none(),
        "a rule naming only the new address does not fire"
    );

    let mac_snapshot_rule = ForwardedDeviceRule {
        id: "forward-mac".into(),
        device_mac: Some("aa:bb:cc:00:00:01".into()),
        device_ips: vec!["192.168.1.20".into()],
        match_by: snm_core::ForwardedDeviceMatchBy::Mac,
        enabled: true,
        expiry: snm_core::ForwardedDeviceRuleExpiry::Never,
        ..ForwardedDeviceRule::default()
    };
    let mac_status = forwarded_status(vec![mac_snapshot_rule]);
    assert!(
        finding(
            &dt27b_evaluate(
                &live,
                &history,
                &dns,
                Some(&inventory),
                Some(&mac_status),
                None,
                AssistantSensitivity::Normal
            ),
            "PB-N27"
        )
        .is_none(),
        "a MAC-matched rule still applies after the address change and does not fire"
    );
}

#[test]
fn dt27b_n28_unseen_device_boundary_current_inventory_and_sensitivity() {
    let (live, _, dns) = dt27b_empty_eval_inputs();
    let empty_inventory = inventory(Vec::new());
    let mut history = NetworkHistorySnapshot::default();
    history.devices.insert(
        "aa:bb:cc:00:00:01".into(),
        NetworkHistoryDevice {
            mac: "aa:bb:cc:00:00:01".into(),
            first_ip: "192.168.1.20".into(),
            last_ip: "192.168.1.20".into(),
            last_ports: "80".into(),
            first_seen_ms: NOW - 90 * DAY_MS,
            last_seen_ms: NOW - DEVICE_NOT_SEEN_THRESHOLD_MS,
        },
    );
    let evaluation = dt27b_evaluate(
        &live,
        &history,
        &dns,
        Some(&empty_inventory),
        None,
        None,
        AssistantSensitivity::Normal,
    );
    let card = finding(&evaluation, "PB-N28").expect("exact 30-day boundary fires");
    assert_eq!(fact_integer(card, "days"), Some(30));

    assert!(
        finding(
            &dt27b_evaluate(
                &live,
                &history,
                &dns,
                None,
                None,
                None,
                AssistantSensitivity::Normal
            ),
            "PB-N28"
        )
        .is_none(),
        "missing current inventory is unavailable evidence rather than proof of absence"
    );

    let truncated_devices = (0..=crate::assistant::facts::MAX_COLLECTED_NETWORK_DEVICES)
        .map(|index| {
            let id = format!("mac:aa:bb:cc:01:{:02x}:{:02x}", index / 256, index % 256);
            network_device(&id, &id[4..], "192.168.1.30")
        })
        .collect::<Vec<_>>();
    let truncated_inventory = inventory(truncated_devices);
    assert!(
        finding(
            &dt27b_evaluate(
                &live,
                &history,
                &dns,
                Some(&truncated_inventory),
                None,
                None,
                AssistantSensitivity::Normal
            ),
            "PB-N28"
        )
        .is_none(),
        "truncated current inventory cannot prove that the device is absent"
    );

    let capacity_devices = (0..snm_core::MAX_NETWORK_INVENTORY_DEVICES)
        .map(|index| {
            let id = format!("mac:aa:bb:cc:02:{:02x}:{:02x}", index / 256, index % 256);
            network_device(&id, &id[4..], "192.168.1.40")
        })
        .collect::<Vec<_>>();
    let capacity_inventory = inventory(capacity_devices);
    assert!(
        finding(
            &dt27b_evaluate(
                &live,
                &history,
                &dns,
                Some(&capacity_inventory),
                None,
                None,
                AssistantSensitivity::Normal
            ),
            "PB-N28"
        )
        .is_none(),
        "an inventory exactly at capacity may have omitted rows and cannot prove absence"
    );

    let mut too_recent = history.clone();
    too_recent
        .devices
        .values_mut()
        .for_each(|device| device.last_seen_ms += 1);
    assert!(
        finding(
            &dt27b_evaluate(
                &live,
                &too_recent,
                &dns,
                Some(&empty_inventory),
                None,
                None,
                AssistantSensitivity::Normal
            ),
            "PB-N28"
        )
        .is_none(),
        "one millisecond below thirty days does not fire"
    );

    let device = network_device("mac:aa:bb:cc:00:00:01", "aa:bb:cc:00:00:01", "192.168.1.20");
    let current_inventory = inventory(vec![device]);
    assert!(
        finding(
            &dt27b_evaluate(
                &live,
                &history,
                &dns,
                Some(&current_inventory),
                None,
                None,
                AssistantSensitivity::Normal
            ),
            "PB-N28"
        )
        .is_none(),
        "current inventory is explicit evidence that the device is not silent"
    );
    assert!(
        finding(
            &dt27b_evaluate(
                &live,
                &history,
                &dns,
                Some(&empty_inventory),
                None,
                None,
                AssistantSensitivity::Low
            ),
            "PB-N28"
        )
        .is_none(),
        "Low doubles the silent-device threshold"
    );
    assert!(
        finding(
            &dt27b_evaluate(
                &live,
                &too_recent,
                &dns,
                Some(&empty_inventory),
                None,
                None,
                AssistantSensitivity::High
            ),
            "PB-N28"
        )
        .is_some(),
        "High halves the silent-device threshold"
    );
}

#[test]
fn deferred_inventory_contains_exactly_the_fact_blocked_cards() {
    let deferred = deferred_threats_dns_network_tls_cards();
    assert_eq!(
        deferred
            .iter()
            .map(|card| card.playbook_id.as_str())
            .collect::<Vec<_>>(),
        vec![
            "PB-T04", "PB-D04", "PB-D05", "PB-D08", "PB-L01", "PB-L02", "PB-L03",
        ]
    );
    assert_eq!(deferred.len(), 7);
    assert!(deferred.iter().all(|card| !card.missing_facts.is_empty()));
}

#[test]
fn cidr_and_local_ip_classifiers_cover_ipv4_ipv6_and_mixed_family_boundaries() {
    assert!(ipv4_in_cidr(
        "192.168.1.20".parse().expect("IPv4 fixture"),
        "192.168.1.0".parse().expect("IPv4 fixture"),
        24
    ));
    assert!(!ipv4_in_cidr(
        "192.168.2.20".parse().expect("IPv4 fixture"),
        "192.168.1.0".parse().expect("IPv4 fixture"),
        24
    ));
    assert!(ipv6_in_cidr(
        "2001:db8::20".parse().expect("IPv6 fixture"),
        "2001:db8::".parse().expect("IPv6 fixture"),
        32
    ));
    assert!(!ipv6_in_cidr(
        "2001:db9::20".parse().expect("IPv6 fixture"),
        "2001:db8::".parse().expect("IPv6 fixture"),
        32
    ));

    let ip: std::net::IpAddr = "192.168.1.20".parse().expect("IP fixture");
    assert!(ip_in_cidr(ip, "192.168.1.0/24"));
    assert!(!ip_in_cidr(ip, "2001:db8::/32"));
    assert!(!ip_in_cidr(ip, "not-a-cidr"));
    assert!(local_or_private_ip(ip));
    let public: std::net::IpAddr = "192.0.2.20".parse().expect("IP fixture");
    assert!(!local_or_private_ip(public));
}

#[test]
fn app_display_falls_back_to_the_stable_key_when_no_display_exists() {
    assert_eq!(
        display_for_app(&BTreeMap::new(), "stable.app", ""),
        "stable.app"
    );
}
