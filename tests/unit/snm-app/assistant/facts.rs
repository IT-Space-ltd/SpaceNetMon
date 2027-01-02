use super::*;
use std::collections::HashMap;

#[test]
fn typed_fact_map_serializes_deterministically() {
    let mut facts = FactMap::new();
    facts.insert(
        FactKey::new("rule_age_days").expect("valid fact key"),
        FactValue::Integer(15),
    );
    facts.insert(
        FactKey::new("allows_any").expect("valid fact key"),
        FactValue::Boolean(true),
    );

    let first = serde_json::to_string(&facts).expect("typed facts serialize");
    let second = serde_json::to_string(&facts).expect("typed facts serialize again");
    assert_eq!(first, second);
    assert_eq!(
        first,
        "{\"allows_any\":{\"type\":\"boolean\",\"value\":true},\"rule_age_days\":{\"type\":\"integer\",\"value\":15}}"
    );

    let decoded: FactMap = serde_json::from_str(&first).expect("typed facts deserialize");
    assert_eq!(decoded, facts);
}

#[test]
fn fact_keys_reject_untyped_or_unbounded_identifiers() {
    assert!(FactKey::new("rule_age_days").is_ok());
    assert!(FactKey::new("").is_err());
    assert!(FactKey::new("Rule Age").is_err());
    assert!(FactKey::new("x".repeat(129)).is_err());
}

#[test]
fn fact_snapshot_normalizes_input_order_deterministically() {
    let fact = Fact::new(
        FactKey::new("daemon_running").expect("valid fact key"),
        FactValue::Boolean(true),
        FactSource::DaemonStatus,
        UnixMillis(10),
    );
    let first = FactSnapshot::new(
        UnixMillis(20),
        vec![fact.clone(), fact.clone()],
        vec![FactSource::DaemonAudit, FactSource::DaemonAudit],
    );
    let second = FactSnapshot::new(
        UnixMillis(20),
        vec![fact.clone()],
        vec![FactSource::DaemonAudit],
    );
    assert_eq!(first, second);
    assert_eq!(first.facts, vec![fact]);
    assert_eq!(first.unavailable_sources, vec![FactSource::DaemonAudit]);
}

fn entity_value<'a>(
    snapshot: &'a FactSnapshot,
    collection: &str,
    identity: &str,
    field: &str,
) -> Option<&'a FactValue> {
    let key = scoped_fact_key(collection, identity, field).expect("valid scoped fact key");
    snapshot
        .facts
        .iter()
        .find(|fact| fact.key == key)
        .map(|fact| &fact.value)
}

fn singleton_value<'a>(
    snapshot: &'a FactSnapshot,
    collection: &str,
    field: &str,
) -> Option<&'a FactValue> {
    let key = FactKey::new(format!("{collection}.status.{field}")).expect("valid fact key");
    snapshot
        .facts
        .iter()
        .find(|fact| fact.key == key)
        .map(|fact| &fact.value)
}

#[test]
fn sanitization_strips_controls_collapses_whitespace_and_caps_length() {
    assert_eq!(
        sanitize_fact_text("  line\nwith \u{7}control\tcharacters  "),
        "line with control characters"
    );
    let long = sanitize_fact_text(&"x".repeat(MAX_FACT_TEXT_CHARS + 20));
    assert_eq!(long.chars().count(), MAX_FACT_TEXT_CHARS);
    assert!(long.ends_with("..."));
    let exact = sanitize_fact_text(&"x".repeat(MAX_FACT_TEXT_CHARS));
    assert_eq!(exact.chars().count(), MAX_FACT_TEXT_CHARS);
    assert!(!exact.ends_with("..."));
    let whitespace_boundary = sanitize_fact_text(&format!("{} y", "x".repeat(255)));
    assert_eq!(whitespace_boundary.chars().count(), MAX_FACT_TEXT_CHARS);
    assert!(whitespace_boundary.ends_with("..."));
}

#[test]
fn empty_input_marks_every_fact_source_unavailable() {
    let snapshot = collect_facts(FactCollectorInput::default(), UnixMillis(1));
    assert!(snapshot.facts.is_empty());
    assert_eq!(
        snapshot.unavailable_sources,
        vec![
            FactSource::FirewallRules,
            FactSource::FirewallStatus,
            FactSource::AdblockStatus,
            FactSource::AdblockRecentQueries,
            FactSource::DaemonStatus,
            FactSource::TlsInspectionStatus,
            FactSource::DnsBypassConfig,
            FactSource::ForwardedDeviceRules,
            FactSource::Scorecard,
            FactSource::ThreatIndicatorHits,
            FactSource::NetworkInventory,
            FactSource::DaemonAudit,
            FactSource::Baseline,
            FactSource::CatalogPurpose,
            FactSource::StatusHistory,
            FactSource::NetworkHistory,
            FactSource::DailyCounters,
            FactSource::RollingWindows,
            FactSource::CatalogPortMetadata,
            FactSource::CatalogDnsMetadata,
            FactSource::ScorecardFeedback,
            FactSource::LiveConnections,
            FactSource::DnsCache,
            FactSource::AppHealth,
        ]
    );
    const {
        assert!(!DAEMON_AUDIT_IPC_AVAILABLE);
    }
}

fn collector_rule(id: &str, priority: RulePriority, note: &str) -> FirewallRule {
    FirewallRule {
        id: id.into(),
        enabled: true,
        action: RuleAction::Allow,
        direction: RuleDirection::Outbound,
        remote_host: Some("example.com".into()),
        remote_ports: vec![snm_core::PortRange::single(443)],
        protocol: Some("tcp".into()),
        lifetime: RuleLifetime::Permanent,
        priority,
        group: "User rules".into(),
        note: note.into(),
        created_unix_ms: 100,
        hit_count: 0,
        ..FirewallRule::default()
    }
}

#[test]
fn effective_rule_ports_include_legacy_single_port_once() {
    let mut rule = collector_rule("rule-legacy", RulePriority::Normal, "");
    rule.remote_ports.clear();
    rule.remote_port = Some(443);
    assert_eq!(
        effective_rule_ports(&rule).as_slice(),
        &[snm_core::PortRange::single(443)]
    );
    rule.remote_ports = vec![snm_core::PortRange::single(443)];
    assert_eq!(
        effective_rule_ports(&rule).as_slice(),
        &[snm_core::PortRange::single(443)]
    );
}

#[test]
fn covered_port_count_unions_overlapping_ranges() {
    let ranges = [
        snm_core::PortRange { start: 80, end: 90 },
        snm_core::PortRange { start: 85, end: 95 },
        snm_core::PortRange {
            start: 100,
            end: 100,
        },
    ];
    assert_eq!(covered_port_count(&ranges), 17);
}

#[test]
fn firewall_collection_is_deterministic_sanitized_and_scoped() {
    let first_status = FirewallDaemonStatus {
        enabled: true,
        active: true,
        rules: vec![
            collector_rule("rule-b", RulePriority::Normal, "second"),
            collector_rule("rule-a", RulePriority::High, "line\nwith \u{7}control"),
        ],
        ..FirewallDaemonStatus::default()
    };
    let mut second_status = first_status.clone();
    second_status.rules.reverse();

    let first = collect_facts(
        FactCollectorInput {
            firewall_status: Some(&first_status),
            ..FactCollectorInput::default()
        },
        UnixMillis(10_000),
    );
    let second = collect_facts(
        FactCollectorInput {
            firewall_status: Some(&second_status),
            ..FactCollectorInput::default()
        },
        UnixMillis(10_000),
    );

    assert_eq!(first, second);
    assert_eq!(
        singleton_value(&first, "firewall", "enabled"),
        Some(&FactValue::Boolean(true))
    );
    assert_eq!(
        entity_value(&first, "firewall_rule", "rule-a", "note"),
        Some(&FactValue::Text("line with control".into()))
    );
    assert_eq!(
        entity_value(&first, "firewall_rule", "rule-a", "precedence_index"),
        Some(&FactValue::Integer(0))
    );
    assert_eq!(
        entity_value(&first, "firewall_rule", "rule-b", "precedence_index"),
        Some(&FactValue::Integer(1))
    );
    assert_eq!(
        entity_value(&first, "firewall_rule", "rule-a", "has_remote_host"),
        Some(&FactValue::Boolean(true))
    );
    assert_eq!(
        entity_value(
            &first,
            "firewall_rule",
            "rule-a",
            "remote_port_covered_count"
        ),
        Some(&FactValue::Integer(1))
    );
    assert!(
        !first
            .unavailable_sources
            .contains(&FactSource::FirewallRules)
    );
    assert!(first.unavailable_sources.contains(&FactSource::DaemonAudit));
}

#[test]
fn firewall_catalog_service_facts_treat_any_as_a_rule_transport_wildcard() {
    let mut rule = collector_rule("rule-any", RulePriority::Normal, "");
    rule.remote_ports = vec![snm_core::PortRange::single(80)];
    rule.protocol = Some("any".into());
    let status = FirewallDaemonStatus {
        enabled: true,
        active: true,
        rules: vec![rule],
        ..FirewallDaemonStatus::default()
    };
    let mut rows = BTreeMap::new();
    rows.insert(
        80,
        crate::catalog::CatalogPortMetadata {
            port: 80,
            protocols: "tcp".into(),
            purpose: "web".into(),
            cleartext: true,
            usually_internal: false,
            note: "fixture".into(),
            source_type: "fixture".into(),
            source_ref: "fixture".into(),
        },
    );
    let catalog = CatalogPortMetadataBatch {
        rows,
        omitted_port_count: 0,
    };
    let snapshot = collect_facts(
        FactCollectorInput {
            firewall_status: Some(&status),
            catalog_port_metadata: Some(&catalog),
            ..FactCollectorInput::default()
        },
        UnixMillis(10_000),
    );
    let port_identity = length_encoded_identity(&["rule-any", "any", "80"]);
    assert_eq!(
        entity_value(
            &snapshot,
            "firewall_rule_port",
            &port_identity,
            "catalog_protocol_matches"
        ),
        Some(&FactValue::Boolean(true))
    );
    assert_eq!(
        entity_value(
            &snapshot,
            "firewall_rule_port",
            &port_identity,
            "service_name"
        ),
        Some(&FactValue::Text("web".into()))
    );
    assert_eq!(
        entity_value(&snapshot, "firewall_rule", "rule-any", "service_name"),
        Some(&FactValue::Text("web".into()))
    );
}

fn adblock_status_with_queries(
    recent_queries: Vec<snm_core::AdblockQueryLogEntry>,
) -> AdblockStatus {
    AdblockStatus {
        enabled: true,
        resolver_running: true,
        paused_until_unix_ms: 0,
        listen_port: 53,
        bound_addresses: vec!["127.0.0.1".into()],
        upstreams: vec!["192.0.2.53".into()],
        blocked_answer: "refused".into(),
        query_log_mode: "full".into(),
        encrypted_dns: snm_core::EncryptedDnsConfig::default(),
        encrypted_dns_status: snm_core::EncryptedDnsRuntimeStatus::default(),
        lan_dns: snm_core::LanDnsRuntimeStatus::default(),
        domain_rule_count: 1,
        network_rule_count: 0,
        unsupported_lines: 0,
        lists: Vec::new(),
        stats: snm_core::AdblockStats::default(),
        recent_queries,
        personal_allow_content: "@@||broad.example^\n! comment\n".into(),
        personal_block_content: String::new(),
        last_error: None,
    }
}

#[test]
fn adblock_queries_aggregate_bounded_process_evidence_and_windows() {
    let observed_at = UnixMillis(2_000_000_000);
    let query = |time_unix_ms| snm_core::AdblockQueryLogEntry {
        time_unix_ms,
        name: "Tracker.Example.".into(),
        query_type: "A".into(),
        result: "blocked".into(),
        matched_pattern: Some("||tracker.example^".into()),
        list_id: Some(2),
        client_addr: Some("127.0.0.1:5353".into()),
        client_pid: Some(4242),
        client_process_name: Some("browser\ninjected".into()),
        client_exe: Some("/usr/bin/browser".into()),
    };
    let status = adblock_status_with_queries(vec![
        query(1_999_000_000),
        query(1_970_000_000),
        query(1_000),
    ]);
    let snapshot = collect_facts(
        FactCollectorInput {
            adblock_status: Some(&status),
            ..FactCollectorInput::default()
        },
        observed_at,
    );
    let key = QueryAggregateKey {
        domain: "tracker.example".into(),
        result: "blocked".into(),
        list_id: Some(2),
        pattern: "||tracker.example^".into(),
    };
    let identity = key.identity();

    assert_eq!(
        entity_value(&snapshot, "adblock_query", &identity, "count"),
        Some(&FactValue::Integer(3))
    );
    assert_eq!(
        entity_value(&snapshot, "adblock_query", &identity, "count_last_hour"),
        Some(&FactValue::Integer(1))
    );
    assert_eq!(
        entity_value(&snapshot, "adblock_query", &identity, "count_last_24h"),
        Some(&FactValue::Integer(2))
    );
    assert_eq!(
        entity_value(
            &snapshot,
            "adblock_query",
            &identity,
            "client_process_names"
        ),
        Some(&FactValue::TextList(vec!["browser injected".into()]))
    );
    assert_eq!(
        entity_value(&snapshot, "adblock_query", &identity, "client_exe_present"),
        Some(&FactValue::Boolean(true))
    );
    assert!(
        !snapshot
            .unavailable_sources
            .contains(&FactSource::AdblockRecentQueries)
    );
}

#[test]
fn adblock_query_events_emit_bounded_attribution_catalog_and_lookalike_facts() {
    let observed_at = UnixMillis(2_000_000_000);
    let attributed = snm_core::AdblockQueryLogEntry {
        time_unix_ms: 1_999_000_000,
        name: "Microsft.Com.".into(),
        query_type: "A".into(),
        result: "forwarded".into(),
        matched_pattern: None,
        list_id: None,
        client_addr: Some("127.0.0.1".into()),
        client_pid: Some(4242),
        client_process_name: Some("sample".into()),
        client_exe: Some("/usr/bin/sample".into()),
    };
    let mut unattributed = attributed.clone();
    unattributed.time_unix_ms = 1_998_000_000;
    unattributed.client_process_name = None;
    unattributed.client_exe = None;
    unattributed.client_pid = None;
    let status = adblock_status_with_queries(vec![unattributed, attributed]);
    let metadata = CatalogDnsMetadataBatch {
        apps: BTreeMap::from([(
            "sample".to_string(),
            CatalogDnsAppMetadata {
                app_key: "sample".into(),
                process_name: "sample".into(),
                exe: "/usr/bin/sample".into(),
                display_name: "Sample App".into(),
                catalog_matched: true,
                catalog_entry_name: "sample-entry".into(),
                catalog_category: "email".into(),
                catalog_background_class: "interactive".into(),
                expected_domain_suffixes: vec!["sample.example".into()],
                expected_domain_suffixes_truncated: false,
            },
        )]),
        omitted_app_count: 0,
        lookalike_services: std::sync::Arc::new(
            crate::assistant::dns_detectors::DnsLookAlikeServiceIndex::new(vec![
                "microsoft.com".to_string(),
            ]),
        ),
    };
    let snapshot = collect_facts(
        FactCollectorInput {
            adblock_status: Some(&status),
            catalog_dns_metadata: Some(&metadata),
            ..FactCollectorInput::default()
        },
        observed_at,
    );

    assert_eq!(
        entity_value(&snapshot, "adblock_query_event", "0000", "name"),
        Some(&FactValue::Text("Microsft.Com".into()))
    );
    assert_eq!(
        entity_value(&snapshot, "adblock_query_event", "0000", "app_key"),
        Some(&FactValue::Text("sample".into()))
    );
    assert_eq!(
        entity_value(&snapshot, "adblock_query_event", "0000", "attributed"),
        Some(&FactValue::Boolean(true))
    );
    assert_eq!(
        entity_value(
            &snapshot,
            "adblock_query_event",
            "0000",
            "lookalike_catalog_checked"
        ),
        Some(&FactValue::Boolean(true))
    );
    assert_eq!(
        entity_value(
            &snapshot,
            "adblock_query_event",
            "0000",
            "lookalike_catalog_domain"
        ),
        Some(&FactValue::Text("microsoft.com".into()))
    );
    assert_eq!(
        entity_value(&snapshot, "adblock_query_event", "0001", "app_key"),
        Some(&FactValue::Text(String::new()))
    );
    assert_eq!(
        entity_value(
            &snapshot,
            "adblock_query_event",
            "0001",
            "lookalike_catalog_checked"
        ),
        Some(&FactValue::Boolean(false))
    );
    assert_eq!(
        entity_value(&snapshot, "dns_app_catalog", "sample", "display"),
        Some(&FactValue::Text("Sample App".into()))
    );
    assert_eq!(
        entity_value(&snapshot, "dns_app_catalog", "sample", "catalog_category"),
        Some(&FactValue::Text("email".into()))
    );
    assert_eq!(
        entity_value(
            &snapshot,
            "dns_app_catalog",
            "sample",
            "expected_domain_suffixes"
        ),
        Some(&FactValue::TextList(vec!["sample.example".into()]))
    );
    assert!(
        !snapshot
            .unavailable_sources
            .contains(&FactSource::CatalogDnsMetadata)
    );
}

#[test]
fn daemon_tls_and_network_collectors_emit_typed_sanitized_rows() {
    let daemon = DaemonStatus {
        protocol_version: 1,
        daemon_version: "test-daemon".into(),
        started_unix_ms: 1_000,
        uptime_seconds: 42,
        protection: FeatureState::Enabled,
        dns: snm_core::CapabilityStatus {
            name: "dns".into(),
            state: FeatureState::Enabled,
            detail: String::new(),
        },
        firewall: snm_core::CapabilityStatus {
            name: "firewall".into(),
            state: FeatureState::Degraded("backend\nwarning".into()),
            detail: "detail".into(),
        },
        pid: 1234,
        install_path_insecure: false,
    };
    let mut tls_config = snm_core::TlsInspectionConfig::default();
    tls_config.scope.push(snm_core::TlsInspectionScopeEntry {
        id: "scope-a".into(),
        enabled: true,
        kind: TlsInspectionScopeKind::Domain,
        action: TlsInspectionAction::Inspect,
        value: "example.com".into(),
        ..snm_core::TlsInspectionScopeEntry::default()
    });
    let tls = TlsInspectionStatus {
        enabled: true,
        config: tls_config,
        recent_flows: vec![snm_core::TlsFlowDecision {
            remote: "192.0.2.10:4444".into(),
            host: "example.com".into(),
            port: 443,
            state: "inspected".into(),
            detail: "line\nbreak".into(),
            time_unix_ms: 2_000,
        }],
        ..TlsInspectionStatus::default()
    };
    let inventory = crate::network::NetworkInventory {
        devices: vec![crate::network::NetworkDevice {
            id: "mac:aa:bb:cc:dd:ee:ff".into(),
            ipv4_addresses: vec!["192.0.2.20".into()],
            user_label: "Kitchen\nTV".into(),
            open_ports: vec![80, 443],
            first_seen: 50,
            last_seen: 100,
            online: true,
            ..crate::network::NetworkDevice::default()
        }],
        ..crate::network::NetworkInventory::default()
    };

    let snapshot = collect_facts(
        FactCollectorInput {
            daemon_status: Some(&daemon),
            tls_status: Some(&tls),
            network_inventory: Some(&inventory),
            ..FactCollectorInput::default()
        },
        UnixMillis(100_000),
    );

    assert_eq!(
        singleton_value(&snapshot, "daemon", "uptime_seconds"),
        Some(&FactValue::Integer(42))
    );
    assert_eq!(
        entity_value(&snapshot, "tls_scope", "scope-a", "action"),
        Some(&FactValue::Text("inspect".into()))
    );
    let flow_identity = "2000|192.0.2.10:4444|example.com|443|inspected";
    assert_eq!(
        entity_value(&snapshot, "tls_flow", flow_identity, "detail"),
        Some(&FactValue::Text("line break".into()))
    );
    assert_eq!(
        entity_value(
            &snapshot,
            "network_device",
            "mac:aa:bb:cc:dd:ee:ff",
            "display"
        ),
        Some(&FactValue::Text("Kitchen TV".into()))
    );
    assert_eq!(
        entity_value(
            &snapshot,
            "network_device",
            "mac:aa:bb:cc:dd:ee:ff",
            "open_port_count"
        ),
        Some(&FactValue::Integer(2))
    );
}

#[test]
fn rolling_window_facts_include_window_coverage_and_bounded_rows() {
    let mut apps = BTreeMap::new();
    apps.insert(
        "example".to_string(),
        super::super::rolling_windows::RollingAppDestinationSummary {
            app_key: "example".into(),
            app_display: "Example App".into(),
            distinct_destinations: 40,
            ring_entries: 41,
            oldest_event_ms: Some(90_000),
            newest_event_ms: Some(99_000),
        },
    );
    let rolling = super::super::rolling_windows::RollingWindowsSnapshot {
        started_ms: Some(0),
        collected_at_ms: 100_000,
        window_covered_ms: 100_000,
        active_connection_overflow_recent: false,
        evicted_apps: 2,
        apps,
    };
    let snapshot = collect_facts(
        FactCollectorInput {
            rolling_windows: Some(&rolling),
            ..FactCollectorInput::default()
        },
        UnixMillis(100_000),
    );
    assert!(
        !snapshot
            .unavailable_sources
            .contains(&FactSource::RollingWindows)
    );
    assert_eq!(
        singleton_value(&snapshot, "rolling", "window_covered_ms"),
        Some(&FactValue::Integer(100_000))
    );
    assert_eq!(
        entity_value(&snapshot, "rolling_app", "example", "window_covered_ms"),
        Some(&FactValue::Integer(100_000))
    );
    assert_eq!(
        entity_value(
            &snapshot,
            "rolling_app",
            "example",
            "distinct_destination_count"
        ),
        Some(&FactValue::Integer(40))
    );
    assert_eq!(
        entity_value(&snapshot, "rolling_app", "example", "window_length_ms"),
        Some(&FactValue::Integer(10 * 60 * 1000))
    );
}

#[test]
fn tls_flow_cap_keeps_newest_rows_and_reports_omission_count() {
    let tls = TlsInspectionStatus {
        recent_flows: (0..(MAX_COLLECTED_TLS_FLOWS + 4))
            .map(|index| snm_core::TlsFlowDecision {
                remote: "192.0.2.10:4444".into(),
                host: format!("host-{index}.example"),
                port: 443,
                state: "inspected".into(),
                detail: String::new(),
                time_unix_ms: index as u64,
            })
            .collect(),
        ..TlsInspectionStatus::default()
    };
    let snapshot = collect_facts(
        FactCollectorInput {
            tls_status: Some(&tls),
            ..FactCollectorInput::default()
        },
        UnixMillis(100_000),
    );
    let newest_time = (MAX_COLLECTED_TLS_FLOWS + 3) as u64;
    let newest_identity = format!(
        "{}|192.0.2.10:4444|host-{}.example|443|inspected",
        newest_time,
        MAX_COLLECTED_TLS_FLOWS + 3
    );

    assert_eq!(
        singleton_value(&snapshot, "tls", "flow_rows_truncated"),
        Some(&FactValue::Integer(4))
    );
    assert_eq!(
        entity_value(&snapshot, "tls_flow", &newest_identity, "host"),
        Some(&FactValue::Text(format!(
            "host-{}.example",
            MAX_COLLECTED_TLS_FLOWS + 3
        )))
    );
}

#[test]
fn scorecard_items_expose_typed_factor_and_decision_facts() {
    let item = crate::scorecard::ScoredItem {
        item_key: "app|host".into(),
        app_key: "app".into(),
        host_key: "host".into(),
        app_name: "Example App".into(),
        exe: "/opt/example".into(),
        destination: "host.example".into(),
        remote_ip: "192.0.2.10".into(),
        proto: "tcp".into(),
        ports: vec![443],
        country: "US".into(),
        asn: "Example ASN".into(),
        service: "https".into(),
        catalog_category: "security".into(),
        catalog_entry_name: "example-entry".into(),
        catalog_expected_domain_suffixes: vec!["Example.COM".into(), "example.com".into()],
        catalog_linked_service_domain_suffixes: vec!["HOST".into()].into(),
        catalog_protected_path: true,
        catalog_file_name_match: true,
        catalog_dual_use: true,
        catalog_install_folders: vec!["/opt/example".into()],
        catalog_location_hint_count: 1,
        catalog_unresolved_location_hint_count: 0,
        catalog_background_class: String::new(),
        catalog_domain_purpose_tags: Vec::new(),
        active_now: true,
        active_leaves_computer: true,
        active_outbound_initiation_observed: true,
        is_local: false,
        first_seen: 90,
        last_seen: 100,
        conn: crate::models::Connection::default(),
        result: crate::scorecard::ScoreResult {
            rule_score: 40,
            attention_score: 55,
            band: crate::scorecard::ScoreBand::Review,
            hits: vec![crate::scorecard::FactorHit {
                id: "S04",
                points: 10,
                text: "new destination".into(),
                link: None,
                inactive: false,
            }],
            not_checked: Vec::new(),
            unusualness: None,
        },
        learning_status: "ready".into(),
        decision: 1,
        decision_source: None,
        mark_not_applied_text: String::new(),
        suggestion: String::new(),
        features: [0.0; crate::scorecard::PREFERENCE_FEATURE_COUNT],
        context_facts: crate::scorecard::ContextFacts::default(),
        history: Vec::new(),
    };
    let items = [item.clone()];
    let snapshot = collect_facts(
        FactCollectorInput {
            scorecard_items: Some(&items),
            ..FactCollectorInput::default()
        },
        UnixMillis(100_000),
    );

    assert_eq!(
        entity_value(&snapshot, "scorecard_item", "app|host", "band"),
        Some(&FactValue::Text("review".into()))
    );
    assert_eq!(
        entity_value(&snapshot, "scorecard_item", "app|host", "main_factor_id"),
        Some(&FactValue::Text("S04".into()))
    );
    assert_eq!(
        entity_value(&snapshot, "scorecard_item", "app|host", "decision"),
        Some(&FactValue::Integer(1))
    );
    assert_eq!(
        entity_value(&snapshot, "scorecard_item", "app|host", "catalog_category"),
        Some(&FactValue::Text("security".into()))
    );
    assert_eq!(
        entity_value(
            &snapshot,
            "scorecard_item",
            "app|host",
            "catalog_entry_name"
        ),
        Some(&FactValue::Text("example-entry".into()))
    );
    assert_eq!(
        entity_value(
            &snapshot,
            "scorecard_item",
            "app|host",
            "catalog_expected_domain_suffixes"
        ),
        Some(&FactValue::TextList(vec!["example.com".into()])),
        "expected suffix facts are lowercase-normalized by the evaluator boundary and deduplicated"
    );
    assert_eq!(
        entity_value(
            &snapshot,
            "scorecard_item",
            "app|host",
            "catalog_linked_service_domain_matches_destination"
        ),
        Some(&FactValue::Boolean(true)),
        "the linked-service match fact is derived with case-normalized exact/dot-boundary matching"
    );
    assert_eq!(
        entity_value(
            &snapshot,
            "scorecard_item",
            "app|host",
            "catalog_protected_path"
        ),
        Some(&FactValue::Boolean(true))
    );
    assert_eq!(
        entity_value(
            &snapshot,
            "scorecard_item",
            "app|host",
            "catalog_file_name_match"
        ),
        Some(&FactValue::Boolean(true))
    );
    assert_eq!(
        entity_value(&snapshot, "scorecard_item", "app|host", "catalog_dual_use"),
        Some(&FactValue::Boolean(true))
    );
    assert_eq!(
        entity_value(
            &snapshot,
            "scorecard_item",
            "app|host",
            "catalog_install_folders"
        ),
        Some(&FactValue::TextList(vec!["/opt/example".into()]))
    );
    assert_eq!(
        entity_value(
            &snapshot,
            "scorecard_item",
            "app|host",
            "catalog_location_hint_count"
        ),
        Some(&FactValue::Integer(1))
    );
    assert_eq!(
        entity_value(
            &snapshot,
            "scorecard_item",
            "app|host",
            "catalog_unresolved_location_hint_count"
        ),
        Some(&FactValue::Integer(0))
    );
    assert_eq!(
        entity_value(&snapshot, "scorecard_item", "app|host", "active_now"),
        Some(&FactValue::Boolean(true))
    );
    assert_eq!(
        entity_value(
            &snapshot,
            "scorecard_item",
            "app|host",
            "active_leaves_computer"
        ),
        Some(&FactValue::Boolean(true))
    );
    assert_eq!(
        entity_value(
            &snapshot,
            "scorecard_item",
            "app|host",
            "active_outbound_initiation_observed"
        ),
        Some(&FactValue::Boolean(true))
    );
    assert_eq!(
        entity_value(&snapshot, "scorecard_item", "app|host", "is_local"),
        Some(&FactValue::Boolean(false))
    );
    assert!(
        !snapshot
            .unavailable_sources
            .contains(&FactSource::Scorecard)
    );
    assert!(
        snapshot
            .unavailable_sources
            .contains(&FactSource::ScorecardFeedback)
    );

    let mut dt23_item = item;
    dt23_item.decision = 0;
    dt23_item.decision_source = Some(crate::scorecard::ScorecardFeedbackSource::Item);
    dt23_item.ports = vec![80];
    dt23_item.history = vec![crate::scorecard::ScoreHistoryPoint {
        day: 10,
        score: 20,
        band: crate::scorecard::ScoreBand::Low,
    }];
    let items = [dt23_item];
    let mut catalog_rows = BTreeMap::new();
    catalog_rows.insert(
        80,
        crate::catalog::CatalogPortMetadata {
            port: 80,
            protocols: "tcp".into(),
            purpose: "web".into(),
            cleartext: true,
            usually_internal: false,
            note: "fixture".into(),
            source_type: "fixture".into(),
            source_ref: "fixture".into(),
        },
    );
    let catalog = CatalogPortMetadataBatch {
        rows: catalog_rows,
        omitted_port_count: 0,
    };
    let mut feedback = HashMap::new();
    feedback.insert(
        "app|host".to_string(),
        crate::scorecard::ScorecardFeedbackDecision { label: 0, ts: 200 },
    );
    let marks = Vec::new();
    let dt23_snapshot = collect_facts(
        FactCollectorInput {
            scorecard_items: Some(&items),
            catalog_port_metadata: Some(&catalog),
            scorecard_feedback: Some(&feedback),
            scorecard_marks: Some(&marks),
            ..FactCollectorInput::default()
        },
        UnixMillis(100_000),
    );
    assert_eq!(
        entity_value(
            &dt23_snapshot,
            "scorecard_item",
            "app|host",
            "looks_fine_ts"
        ),
        Some(&FactValue::TimestampUnixMs(200_000))
    );
    let history_identity = length_encoded_identity(&["app|host", "10"]);
    assert_eq!(
        entity_value(
            &dt23_snapshot,
            "scorecard_score_history",
            &history_identity,
            "day_start"
        ),
        Some(&FactValue::TimestampUnixMs(10 * 24 * 60 * 60 * 1000))
    );
    assert_eq!(
        entity_value(
            &dt23_snapshot,
            "scorecard_score_history",
            &history_identity,
            "timestamp_precision"
        ),
        Some(&FactValue::Text("utc_day".into()))
    );
    let port_identity = length_encoded_identity(&["app|host", "tcp", "80"]);
    assert_eq!(
        entity_value(
            &dt23_snapshot,
            "scorecard_item_port",
            &port_identity,
            "catalog_cleartext"
        ),
        Some(&FactValue::Boolean(true))
    );
    assert_eq!(
        entity_value(
            &dt23_snapshot,
            "scorecard_item_port",
            &port_identity,
            "happened_in_review_window"
        ),
        Some(&FactValue::Boolean(true))
    );
    assert!(
        !dt23_snapshot
            .unavailable_sources
            .contains(&FactSource::CatalogPortMetadata)
    );
    assert!(
        !dt23_snapshot
            .unavailable_sources
            .contains(&FactSource::ScorecardFeedback)
    );
}

#[test]
fn scorecard_items_expose_baseline_and_domain_purpose_post_scoring_facts() {
    let mut item = crate::scorecard::ScoredItem {
        item_key: "app|update.example.com".into(),
        app_key: "app".into(),
        host_key: "update.example.com".into(),
        app_name: "Example App".into(),
        exe: "/opt/example".into(),
        destination: "update.example.com".into(),
        remote_ip: "192.0.2.10".into(),
        proto: "tcp".into(),
        ports: vec![443],
        country: String::new(),
        asn: String::new(),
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
        catalog_background_class: "interactive".into(),
        catalog_domain_purpose_tags: vec![
            crate::catalog::CatalogDomainPurposeTag {
                domain_suffix: "example.com".into(),
                purpose: "update".into(),
                source_type: "test".into(),
                source_ref: "fixture".into(),
            },
            crate::catalog::CatalogDomainPurposeTag {
                domain_suffix: "example.com".into(),
                purpose: "update".into(),
                source_type: "test".into(),
                source_ref: "fixture".into(),
            },
        ],
        active_now: false,
        active_leaves_computer: false,
        active_outbound_initiation_observed: false,
        is_local: false,
        first_seen: 90,
        last_seen: 100,
        conn: crate::models::Connection::default(),
        result: crate::scorecard::ScoreResult {
            rule_score: 0,
            attention_score: 0,
            band: crate::scorecard::ScoreBand::Low,
            hits: Vec::new(),
            not_checked: Vec::new(),
            unusualness: None,
        },
        learning_status: "ready".into(),
        decision: -1,
        decision_source: None,
        mark_not_applied_text: String::new(),
        suggestion: String::new(),
        features: [0.0; crate::scorecard::PREFERENCE_FEATURE_COUNT],
        context_facts: crate::scorecard::ContextFacts::default(),
        history: Vec::new(),
    };
    item.catalog_domain_purpose_tags[1].source_ref = "duplicate-fixture".into();
    let items = [item];
    let baseline = crate::assistant::baseline::AssistantBaselineApp {
        app_key: "app".into(),
        first_seen: 0,
        last_seen: 100,
        total_connections: 200,
        exe_path: "/opt/example".into(),
        file_size: Some(101),
        file_modified_unix_ns: Some(2_000),
        file_observed: Some(100),
        file_change_conn_key: "proving-connection".into(),
        file_change_item_key: "app|update.example.com".into(),
        file_change_previous_size: Some(100),
        file_change_previous_modified_unix_ns: Some(1_000),
        file_change_detected: Some(90),
    };
    let baselines = HashMap::from([("app".to_string(), baseline)]);
    let snapshot = collect_facts(
        FactCollectorInput {
            scorecard_items: Some(&items),
            baseline_apps: Some(&baselines),
            ..FactCollectorInput::default()
        },
        UnixMillis(700_000_000),
    );

    assert_eq!(
        entity_value(
            &snapshot,
            "scorecard_item",
            "app|update.example.com",
            "catalog_background_class"
        ),
        Some(&FactValue::Text("interactive".into()))
    );
    assert_eq!(
        entity_value(
            &snapshot,
            "scorecard_item",
            "app|update.example.com",
            "catalog_domain_purpose_tags"
        ),
        Some(&FactValue::TextList(vec!["update@example.com".into()]))
    );
    assert_eq!(
        entity_value(
            &snapshot,
            "scorecard_item",
            "app|update.example.com",
            "baseline_ready"
        ),
        Some(&FactValue::Boolean(true))
    );
    assert_eq!(
        entity_value(
            &snapshot,
            "scorecard_item",
            "app|update.example.com",
            "baseline_file_change_conn_key"
        ),
        Some(&FactValue::Text("proving-connection".into()))
    );
    assert_eq!(
        entity_value(
            &snapshot,
            "scorecard_item",
            "app|update.example.com",
            "baseline_file_change_item_key"
        ),
        Some(&FactValue::Text("app|update.example.com".into()))
    );
    assert_eq!(
        entity_value(
            &snapshot,
            "scorecard_item",
            "app|update.example.com",
            "baseline_file_change_detected"
        ),
        Some(&FactValue::TimestampUnixMs(90_000))
    );
    for (field, source) in [
        ("catalog_domain_purpose_tags", FactSource::CatalogPurpose),
        ("baseline_ready", FactSource::Baseline),
    ] {
        let key = scoped_fact_key("scorecard_item", "app|update.example.com", field)
            .expect("valid scoped key");
        assert_eq!(
            snapshot
                .facts
                .iter()
                .find(|fact| fact.key == key)
                .map(|fact| fact.source),
            Some(source)
        );
    }
    assert!(!snapshot.unavailable_sources.contains(&FactSource::Baseline));
}

#[test]
fn network_history_facts_expose_exact_app_port_and_store_age_evidence() {
    use crate::assistant::network_history::{
        NetworkHistoryApp, NetworkHistoryPort, NetworkHistoryPortReuse, NetworkHistorySnapshot,
    };
    let app_key = "example.app";
    let mut history = NetworkHistorySnapshot {
        history_since_ms: Some(10_000),
        ..NetworkHistorySnapshot::default()
    };
    history.apps.insert(
        app_key.into(),
        NetworkHistoryApp {
            app_key: app_key.into(),
            first_seen_ms: 20_000,
            last_seen_ms: 30_000,
            days_seen: 2,
            exe_mtime_ms: Some(15_000),
        },
    );
    history.ports.insert(
        (app_key.into(), "tcp".into(), 443),
        NetworkHistoryPort {
            app_key: app_key.into(),
            proto: "tcp".into(),
            port: 443,
            first_seen_ms: 20_000,
            last_seen_ms: 30_000,
            count: 1,
        },
    );
    history.port_reuse_observations.insert(
        (app_key.into(), "tcp".into(), 443),
        NetworkHistoryPortReuse {
            prior_last_seen_ms: 20_000,
            reused_first_seen_ms: 25_000,
        },
    );
    let snapshot = collect_facts(
        FactCollectorInput {
            network_history: Some(&history),
            ..FactCollectorInput::default()
        },
        UnixMillis(40_000),
    );
    assert_eq!(
        snapshot
            .facts
            .iter()
            .find(|fact| fact.key.as_str() == "history_since_ms")
            .map(|fact| &fact.value),
        Some(&FactValue::TimestampUnixMs(10_000))
    );
    assert_eq!(
        entity_value(&snapshot, "network_app", app_key, "first_ever_seen_ms"),
        Some(&FactValue::TimestampUnixMs(20_000))
    );
    assert_eq!(
        entity_value(&snapshot, "network_app", app_key, "install_or_update_ms"),
        Some(&FactValue::TimestampUnixMs(15_000))
    );
    assert_eq!(
        entity_value(&snapshot, "network_app", app_key, "ports_seen"),
        Some(&FactValue::IntegerList(vec![443]))
    );
    let port_identity = format!("{app_key}\0tcp\u{0}443");
    assert_eq!(
        entity_value(&snapshot, "network_app_port", &port_identity, "count"),
        Some(&FactValue::Integer(1))
    );
    assert_eq!(
        entity_value(
            &snapshot,
            "network_app_port",
            &port_identity,
            "reuse_prior_last_seen_ms"
        ),
        Some(&FactValue::TimestampUnixMs(20_000))
    );
    assert_eq!(
        entity_value(
            &snapshot,
            "network_app_port",
            &port_identity,
            "reuse_gap_ms"
        ),
        Some(&FactValue::DurationMs(5_000))
    );
    assert!(
        !snapshot
            .unavailable_sources
            .contains(&FactSource::NetworkHistory)
    );
}

#[test]
fn daily_counter_facts_use_scoped_exact_values_and_store_age_evidence() {
    use crate::assistant::daily_counters::{
        DailyCounterSnapshot, DailyDomainCounter, DailyThreatCounter,
    };
    let counters = DailyCounterSnapshot {
        history_since_ms: Some(10_000),
        domains: vec![DailyDomainCounter {
            domain: "Example.COM".into(),
            total_7d: 9,
            blocked_24h: 5,
            listed_7d: 7,
        }],
        threats: vec![DailyThreatCounter {
            direction: "out".into(),
            kind: "ip".into(),
            list_name: "Threat List".into(),
            subject: "browser".into(),
            target: "192.0.2.10".into(),
            count_24h: 2,
            count_7d: 3,
        }],
        domain_rows_truncated: 4,
        threat_rows_truncated: 2,
    };
    let snapshot = collect_facts(
        FactCollectorInput {
            daily_counters: Some(&counters),
            ..FactCollectorInput::default()
        },
        UnixMillis(40_000),
    );
    assert_eq!(
        snapshot
            .facts
            .iter()
            .find(|fact| fact.key.as_str() == "daily_counter_history_since_ms")
            .map(|fact| &fact.value),
        Some(&FactValue::TimestampUnixMs(10_000))
    );
    assert_eq!(
        entity_value(&snapshot, "daily_dns_domain", "Example.COM", "blocked_24h"),
        Some(&FactValue::Integer(5))
    );
    assert_eq!(
        entity_value(&snapshot, "daily_dns_domain", "Example.COM", "listed_7d"),
        Some(&FactValue::Integer(7))
    );
    let threat_identity = "out\0ip\0Threat List\0browser\u{0}192.0.2.10";
    assert_eq!(
        entity_value(&snapshot, "daily_threat", threat_identity, "count_24h"),
        Some(&FactValue::Integer(2))
    );
    assert_eq!(
        entity_value(&snapshot, "daily_threat", threat_identity, "list_name"),
        Some(&FactValue::Text("Threat List".into()))
    );
    assert!(
        !snapshot
            .unavailable_sources
            .contains(&FactSource::DailyCounters)
    );
}

#[test]
fn dt27b_live_dns_cache_and_network_runtime_facts_are_bounded_and_explicit() {
    let live = LiveConnectionReviewBatch {
        connections: vec![LiveConnectionReviewRow {
            connection_key: "conn-a".into(),
            app_key: "sample".into(),
            app: "Sample App".into(),
            exe: "/usr/bin/sample".into(),
            proto: "tcp".into(),
            destination: "192.0.2.10".into(),
            port: 443,
            exact_start_time_unix_ms: None,
        }],
        omitted_connection_count: 2,
    };
    let dns_cache = BTreeSet::from(["192.0.2.20".to_string()]);
    let mut history = crate::assistant::network_history::NetworkHistorySnapshot::default();
    history.active_connections.push(
        crate::assistant::network_history::NetworkHistoryActiveConnection {
            connection_key: "conn-a".into(),
            first_observed_ms: 10_000,
            app_key: "sample".into(),
            exe_path: "/usr/bin/sample".into(),
            proto: "tcp".into(),
            remote_ip: "192.0.2.10".into(),
            remote_port: 443,
            country: "NL".into(),
        },
    );
    history.device_transitions.insert(
        "aa:bb:cc:00:00:01".into(),
        crate::assistant::network_history::NetworkHistoryDeviceTransition {
            mac: "aa:bb:cc:00:00:01".into(),
            previous_ip: "192.168.1.20".into(),
            current_ip: "192.168.1.30".into(),
            previous_ports: vec![80],
            current_ports: vec![80, 443],
            observed_ms: 20_000,
        },
    );
    let snapshot = collect_facts(
        FactCollectorInput {
            network_history: Some(&history),
            live_connections: Some(&live),
            dns_cache_ips: Some(&dns_cache),
            ..FactCollectorInput::default()
        },
        UnixMillis(30_000),
    );
    assert_eq!(
        entity_value(&snapshot, "live_connection", "conn-a", "start_time_known"),
        Some(&FactValue::Boolean(false))
    );
    assert_eq!(
        singleton_value(&snapshot, "live_connection", "omitted_connection_count"),
        Some(&FactValue::Integer(2))
    );
    assert_eq!(
        entity_value(&snapshot, "dns_cache_entry", "192.0.2.20", "present"),
        Some(&FactValue::Boolean(true))
    );
    assert_eq!(
        entity_value(
            &snapshot,
            "network_active_connection",
            "conn-a",
            "first_observed_ms"
        ),
        Some(&FactValue::TimestampUnixMs(10_000))
    );
    assert_eq!(
        entity_value(
            &snapshot,
            "network_device_transition",
            "aa:bb:cc:00:00:01",
            "current_ip"
        ),
        Some(&FactValue::Text("192.168.1.30".into()))
    );
    assert!(
        !snapshot
            .unavailable_sources
            .contains(&FactSource::LiveConnections)
    );
    assert!(!snapshot.unavailable_sources.contains(&FactSource::DnsCache));

    let over_dns = (0..=MAX_COLLECTED_DNS_CACHE_IPS)
        .map(|index| format!("192.0.2.{index:04}"))
        .collect::<BTreeSet<_>>();
    let over_dns_snapshot = collect_facts(
        FactCollectorInput {
            dns_cache_ips: Some(&over_dns),
            ..FactCollectorInput::default()
        },
        UnixMillis(30_000),
    );
    assert_eq!(
        singleton_value(&over_dns_snapshot, "dns_cache", "row_count"),
        Some(&FactValue::Integer(MAX_COLLECTED_DNS_CACHE_IPS as i64))
    );
    assert_eq!(
        singleton_value(&over_dns_snapshot, "dns_cache", "rows_truncated"),
        Some(&FactValue::Integer(1))
    );

    let over_live = LiveConnectionReviewBatch {
        connections: (0..=MAX_COLLECTED_LIVE_CONNECTIONS)
            .map(|index| LiveConnectionReviewRow {
                connection_key: format!("conn-{index}"),
                app_key: "sample".into(),
                app: "Sample".into(),
                exe: "/usr/bin/sample".into(),
                proto: "tcp".into(),
                destination: "192.0.2.10".into(),
                port: 443,
                exact_start_time_unix_ms: None,
            })
            .collect(),
        omitted_connection_count: 0,
    };
    let over_live_snapshot = collect_facts(
        FactCollectorInput {
            live_connections: Some(&over_live),
            ..FactCollectorInput::default()
        },
        UnixMillis(30_000),
    );
    assert_eq!(
        singleton_value(&over_live_snapshot, "live_connection", "rows_truncated"),
        Some(&FactValue::Integer(1))
    );
}

#[test]
fn status_history_facts_use_owner_visible_keys_and_bounded_lists() {
    use crate::assistant::status_history::test_support::status_history_snapshot_for_test;
    use crate::assistant::status_history::{
        StatusHistoryRow, StatusHistorySource, StatusHistoryState, StatusReasonCode,
    };
    fn history_row(
        ts_ms: i64,
        source: StatusHistorySource,
        subject: &str,
        state: StatusHistoryState,
        reason: StatusReasonCode,
        detail: Option<i64>,
    ) -> StatusHistoryRow {
        StatusHistoryRow {
            ts_ms,
            source,
            subject: subject.into(),
            state,
            reason_code: reason,
            detail_int: detail,
        }
    }
    let history = status_history_snapshot_for_test(vec![
        history_row(
            40_000,
            StatusHistorySource::FirewallEnabled,
            "",
            StatusHistoryState::Off,
            StatusReasonCode::Observed,
            None,
        ),
        history_row(
            41_000,
            StatusHistorySource::DaemonReachable,
            "",
            StatusHistoryState::Fail,
            StatusReasonCode::IpcError,
            None,
        ),
        history_row(
            42_000,
            StatusHistorySource::RuleExpiry,
            "temporary-browser",
            StatusHistoryState::Expired,
            StatusReasonCode::LifetimeExpired,
            None,
        ),
        history_row(
            41_500,
            StatusHistorySource::ListUpdate,
            "7",
            StatusHistoryState::Fail,
            StatusReasonCode::Timeout,
            Some(1),
        ),
        history_row(
            42_500,
            StatusHistorySource::ListUpdate,
            "7",
            StatusHistoryState::Fail,
            StatusReasonCode::Timeout,
            Some(2),
        ),
        history_row(
            43_000,
            StatusHistorySource::ListUpdate,
            "7",
            StatusHistoryState::Fail,
            StatusReasonCode::Timeout,
            Some(3),
        ),
    ]);
    let snapshot = collect_facts(
        FactCollectorInput {
            status_history: Some(&history),
            app_uptime_ms: Some(30_000),
            ..FactCollectorInput::default()
        },
        UnixMillis(50_000),
    );
    assert_eq!(
        snapshot
            .facts
            .iter()
            .find(|fact| fact.key.as_str() == "status.firewall.off_since_ms")
            .map(|fact| &fact.value),
        Some(&FactValue::TimestampUnixMs(40_000))
    );
    assert_eq!(
        snapshot
            .facts
            .iter()
            .find(|fact| fact.key.as_str() == "status.daemon.unreachable_since_ms")
            .map(|fact| &fact.value),
        Some(&FactValue::TimestampUnixMs(41_000))
    );
    assert!(
        snapshot.facts.iter().any(|fact| {
            fact.key.as_str() == "status.rules.expired_recent"
                && fact.value == FactValue::TextList(vec!["temporary-browser".into()])
        }),
        "expired rule ids are exposed as a bounded text list"
    );
    for (key, value) in [
        ("status.list.7.consecutive_failures", FactValue::Integer(3)),
        (
            "status.list.7.last_failure_ms",
            FactValue::TimestampUnixMs(43_000),
        ),
        (
            "status.list.7.last_reason",
            FactValue::Text("timeout".into()),
        ),
    ] {
        assert!(
            snapshot
                .facts
                .iter()
                .any(|fact| fact.key.as_str() == key && fact.value == value),
            "missing status fact {key}"
        );
    }
    assert!(
        snapshot.facts.iter().any(|fact| {
            fact.key.as_str() == "status.app.startup_grace"
                && fact.value == FactValue::Boolean(true)
        }),
        "startup grace is exposed as a boolean fact"
    );
}

#[test]
fn fact_key_display_unix_millis_conversion_and_empty_input_are_explicit() {
    let key = FactKey::new("daemon_running").expect("valid fact key");
    assert_eq!(key.to_string(), "daemon_running");
    let converted: UnixMillis = 42_i64.into();
    assert_eq!(converted, UnixMillis(42));
    assert!(FactCollectorInput::default().is_empty());
    let input = FactCollectorInput {
        scorecard_items: Some(&[]),
        ..Default::default()
    };
    assert!(!input.is_empty());
}

#[test]
fn unix_time_format_falls_back_to_raw_milliseconds_when_out_of_range() {
    assert_eq!(format_unix_ms_minutes(i64::MAX), i64::MAX.to_string());
    let valid = format_unix_ms_minutes(0);
    assert!(valid.contains("1970-01-01"), "{valid}");
}
