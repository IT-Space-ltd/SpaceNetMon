use super::*;
use snm_core::{ForwardedDeviceObservation, ForwardedDeviceRule, ForwardedDeviceTrafficCounter};

fn device(id: &str) -> NetworkDevice {
    NetworkDevice {
        id: id.to_string(),
        ipv4_addresses: vec!["192.0.2.8".to_string()],
        mac: "aa:bb:cc:dd:ee:ff".to_string(),
        interface: "eth0".to_string(),
        ..NetworkDevice::default()
    }
}

fn findings(count: usize, max_severity: Severity) -> ItemFindingsSummary {
    ItemFindingsSummary {
        count,
        max_severity,
        first_case_id: "case".to_string(),
        case_ids: vec!["case".to_string()],
    }
}

#[test]
fn legend_strings_are_exact_and_upload_direction_requires_more_upload() {
    assert_eq!(LEGEND_NEW, "New: first seen in the last 24 hours");
    assert_eq!(
        LEGEND_UNMANAGED,
        "Unmanaged: forwarded device without rules"
    );
    assert_eq!(
        LEGEND_DASHED,
        "Dashed line: some connections were blocked or are waiting for a decision"
    );
    assert_eq!(LEGEND_THICKNESS, "Line thickness: amount of traffic");
    assert!(TrafficVolume { rx: 10, tx: 11 }.upload_dominant());
    assert!(!TrafficVolume { rx: 10, tx: 10 }.upload_dominant());
    assert!(!TrafficVolume { rx: 11, tx: 10 }.upload_dominant());
}

#[test]
fn badge_rules_cover_findings_threat_new_unmanaged_and_services() {
    let now = 1_704_153_600_i64;
    let mut test_device = device("mac:aa:bb:cc:dd:ee:ff");
    test_device.first_seen = now - (NEW_DEVICE_HOURS - 1) * 60 * 60;
    test_device.open_ports = vec![22, 443];
    let mut ctx = GraphInfoContext {
        now_unix: now,
        ..GraphInfoContext::default()
    };
    ctx.device_findings
        .insert(test_device.id.clone(), findings(2, Severity::High));
    ctx.evidence.insert(
        test_device.id.clone(),
        DeviceGraphEvidence {
            forwarded: true,
            managed: false,
            threat_hit: true,
            ..DeviceGraphEvidence::default()
        },
    );
    let badges = node_badges(&test_device, &ctx);
    assert_eq!(badges.findings, 2);
    assert_eq!(badges.severity, 3);
    assert!(badges.threat);
    assert!(badges.is_new);
    assert!(badges.unmanaged);
    assert_eq!(badges.services, 2);

    test_device.first_seen = now - (NEW_DEVICE_HOURS + 1) * 60 * 60;
    ctx.evidence
        .get_mut(&test_device.id)
        .expect("evidence inserted")
        .managed = true;
    let badges = node_badges(&test_device, &ctx);
    assert!(!badges.is_new);
    assert!(!badges.unmanaged);
}

#[test]
fn full_hover_text_has_six_bounded_lines_and_exact_required_content() {
    let mut test_device = device("mac:aa:bb:cc:dd:ee:ff");
    test_device.user_label = "Living room TV".to_string();
    test_device.vendor = "Example vendor".to_string();
    test_device.first_seen = 1_704_067_200;
    test_device.last_seen = 1_704_153_600;
    test_device.open_ports = vec![22, 443];
    let mut ctx = GraphInfoContext::default();
    ctx.evidence.insert(
        test_device.id.clone(),
        DeviceGraphEvidence {
            traffic_last_hour: Some(TrafficVolume { rx: 1024, tx: 2048 }),
            ..DeviceGraphEvidence::default()
        },
    );
    let text = hover_text(&test_device, &ctx);
    let lines = text.lines().collect::<Vec<_>>();
    assert_eq!(lines.len(), 6);
    assert_eq!(lines[0], "Living room TV");
    assert_eq!(lines[1], "IP 192.0.2.8 · MAC aa:bb:cc:dd:ee:ff");
    assert_eq!(lines[2], "Vendor Example vendor · interface eth0");
    assert_eq!(
        lines[3],
        "First seen 2024-01-01 00:00 UTC, last seen 2024-01-02 00:00 UTC"
    );
    assert_eq!(lines[4], "2 open services");
    assert_eq!(lines[5], "Traffic last hour: 2.0 KiB up, 1.0 KiB down");
    assert!(text.chars().count() <= HOVER_MAX_CHARS);
}

#[test]
fn sparse_hover_uses_unknown_vendor_interface_and_omits_traffic() {
    let mut test_device = device("mac:aa:bb:cc:dd:ee:ff");
    test_device.vendor.clear();
    test_device.interface.clear();
    test_device.mac.clear();
    let text = hover_text(&test_device, &GraphInfoContext::default());
    let lines = text.lines().collect::<Vec<_>>();
    assert_eq!(lines.len(), 5);
    assert_eq!(lines[1], "IP 192.0.2.8 · MAC unknown");
    assert_eq!(lines[2], "Vendor unknown · interface unknown");
    assert!(lines[3].starts_with("First seen unknown, last seen unknown"));
    assert_eq!(lines[4], "0 open services");
    assert!(!text.contains("Traffic last hour:"));
}

#[test]
fn hover_text_is_sanitized_and_hard_capped() {
    let mut test_device = device("mac:aa:bb:cc:dd:ee:ff");
    test_device.user_label = format!("bad\nname{}", "x".repeat(400));
    test_device.vendor = "evil\nvendor".to_string();
    let text = hover_text(&test_device, &GraphInfoContext::default());
    assert!(text.chars().count() <= HOVER_MAX_CHARS);
    assert!(text.lines().count() <= HOVER_MAX_LINES);
    assert!(!text.contains("evil\nvendor"));
}

#[test]
fn evidence_projection_uses_forwarded_rule_blocked_prompt_and_threat_rows() {
    let test_device = device("mac:aa:bb:cc:dd:ee:ff");
    let mut status = FirewallDaemonStatus::default();
    status.forwarding.enabled = true;
    status.forwarding_traffic.top_talkers = vec![ForwardedDeviceTrafficCounter {
        address: "192.0.2.8".to_string(),
        family: "ipv4".to_string(),
        packets: 2,
        bytes: 100,
        expires_seconds: 30,
    }];
    status.new_forwarded_devices = vec![ForwardedDeviceObservation {
        address: "192.0.2.8".to_string(),
        family: "ipv4".to_string(),
        first_seen_unix_ms: 1,
    }];
    status.blocked = vec![FirewallBlockedConnection {
        id: "blocked".to_string(),
        time_unix_ms: 1,
        process_name: "forwarded packet".to_string(),
        pid: None,
        process_path: None,
        source: "192.0.2.8".to_string(),
        source_port: Some(1234),
        destination: "198.51.100.9".to_string(),
        destination_port: Some(443),
        protocol: "tcp".to_string(),
        direction: "forwarded".to_string(),
        rule_id: None,
        reason: "forwarded connection blocked by threat indicator ip:198.51.100.9".to_string(),
        decision_source: "test".to_string(),
        decision_kind: "threat_indicator".to_string(),
        decision_subject: "ip:198.51.100.9".to_string(),
        decision_rule_action: String::new(),
        decision_rule_group: String::new(),
        count: 1,
    }];
    status.threat_indicator_hits = vec![ThreatIndicatorHit {
        kind: "ip".to_string(),
        value: "192.0.2.8".to_string(),
        count: 1,
        last_unix_ms: 1,
    }];
    let prompt = FirewallPrompt {
        id: "prompt".to_string(),
        flow_key: "flow".to_string(),
        process_name: "app".to_string(),
        pid: None,
        parent_name: None,
        process_path: None,
        process_sha256: None,
        process_script_path: None,
        process_script_sha256: None,
        user: None,
        destination: "192.0.2.8".to_string(),
        destination_port: Some(443),
        protocol: "tcp".to_string(),
        interface: None,
        created_unix_ms: 1,
        expires_unix_ms: 2,
        detail: String::new(),
    };
    let mut evidence = collect_device_evidence(
        std::slice::from_ref(&test_device),
        Some(&status),
        std::slice::from_ref(&prompt),
        &BTreeMap::new(),
    );
    let row = evidence
        .remove(&test_device.id)
        .expect("device evidence exists");
    assert!(row.forwarded);
    assert!(!row.managed);
    assert!(row.threat_hit);
    assert!(row.blocked_or_prompt);

    let canonical = canonical_ip_list(&["192.0.2.8".to_string(), "not-an-ip".to_string()]);
    let addresses = BTreeSet::from(["192.0.2.8".to_string()]);
    assert_eq!(canonical, addresses);
    assert!(prompt_references_addresses(&prompt, &addresses));
    let address = "192.0.2.8".parse::<IpAddr>().expect("test IP parses");
    assert!(cidr_or_single_ip_contains("192.0.2.0/24", address));
    assert!(cidr_or_single_ip_contains("192.0.2.8", address));
    assert!(!cidr_or_single_ip_contains("192.0.2.9", address));
    for (kind, value) in [
        ("ip", "192.0.2.8"),
        ("cidr", "192.0.2.0/24"),
        ("ipport", "192.0.2.8:443"),
    ] {
        assert!(threat_indicator_hit_matches(
            &ThreatIndicatorHit {
                kind: kind.to_string(),
                value: value.to_string(),
                count: 1,
                last_unix_ms: 1,
            },
            &addresses
        ));
    }
    assert!(!threat_indicator_hit_matches(
        &ThreatIndicatorHit {
            kind: "cidr".to_string(),
            value: "192.0.2.0/24".to_string(),
            count: 0,
            last_unix_ms: 1,
        },
        &addresses
    ));

    status.forwarding.device_rules = vec![ForwardedDeviceRule {
        device_ref: test_device.id.clone(),
        ..ForwardedDeviceRule::default()
    }];
    let evidence = collect_device_evidence(
        std::slice::from_ref(&test_device),
        Some(&status),
        &[],
        &BTreeMap::new(),
    );
    assert!(evidence[&test_device.id].managed);
}

#[test]
fn collector_key_remote_ip_requires_the_exact_five_field_shape() {
    assert_eq!(
        connection_key_remote_ip("10|tcp|44332|192.0.2.8|443"),
        Some("192.0.2.8")
    );
    assert_eq!(
        connection_key_remote_ip("10|udp|53|2001:db8::8|53"),
        Some("2001:db8::8")
    );
    assert_eq!(connection_key_remote_ip("10|tcp|44332"), None);
    assert_eq!(connection_key_remote_ip("10|tcp|44332|host|443"), None);
}

#[test]
fn layout_device_signature_fixture_is_unchanged() {
    let mut test_device = device("mac:aa:bb:cc:dd:ee:ff");
    test_device.cluster = "physical:eth0".to_string();
    test_device.online = true;
    assert_eq!(
        super::super::graph::layout_device_signature(&[test_device], true),
        "d:mac:aa:bb:cc:dd:ee:ff:physical:eth0:false:true;"
    );
}

#[test]
fn hover_text_is_constructed_only_in_the_hover_callback() {
    let main_source = include_str!("../../../../crates/snm-app/src/main.rs");
    let graph_view_source = include_str!("../../../../crates/snm-app/src/network_graph_view.rs");
    assert!(main_source.contains("on_network_graph_node_hover_changed"));
    assert!(main_source.contains("graph_info::hover_text"));
    let start = graph_view_source
        .find("fn update_network_graph_model")
        .expect("graph model updater exists");
    let rest = &graph_view_source[start..];
    let end = rest
        .find("fn prune_network_graph_manual_positions")
        .expect("graph model updater end exists");
    let updater = &rest[..end];
    assert!(!updater.contains("hover_text"));

    let tab_source = include_str!("../../../../crates/snm-app/src/network_graph_tab.slint");
    assert!(tab_source.contains("callback node_hover_changed(string, bool)"));
    assert!(tab_source.contains("hover_card_text"));
}

#[test]
fn hover_fallbacks_cover_ipv6_missing_addresses_and_unrepresentable_times() {
    assert_eq!(format_hover_time(i64::MAX), "unknown");

    let mut ipv6_only = device("mac:aa:bb:cc:dd:ee:ff");
    ipv6_only.ipv4_addresses.clear();
    ipv6_only.ipv6_addresses = vec!["2001:db8::8".into()];
    let text = hover_text(&ipv6_only, &GraphInfoContext::default());
    assert!(
        text.lines()
            .any(|line| line.starts_with("IP 2001:db8::8 ·"))
    );

    let mut no_address = device("mac:aa:bb:cc:dd:ee:ff");
    no_address.ipv4_addresses.clear();
    let text = hover_text(&no_address, &GraphInfoContext::default());
    assert!(text.lines().any(|line| line.starts_with("IP unknown ·")));
}

#[test]
fn forwarded_rule_identity_matches_mac_and_ip_snapshots() {
    let test_device = device("mac:aa:bb:cc:dd:ee:ff");
    let mac_rule = ForwardedDeviceRule {
        device_ref: "unrelated".into(),
        device_mac: Some("aa:bb:cc:dd:ee:ff".into()),
        match_by: snm_core::ForwardedDeviceMatchBy::Mac,
        ..ForwardedDeviceRule::default()
    };
    assert!(forwarded_rule_references_device(&mac_rule, &test_device));

    let ip_rule = ForwardedDeviceRule {
        device_ref: "unrelated".into(),
        device_ips: vec!["192.0.2.8".into()],
        match_by: snm_core::ForwardedDeviceMatchBy::Ip,
        ..ForwardedDeviceRule::default()
    };
    assert!(forwarded_rule_references_device(&ip_rule, &test_device));
}

#[test]
fn evidence_projection_uses_prompts_and_hit_rows_not_masked_by_blocked_events() {
    let test_device = device("mac:aa:bb:cc:dd:ee:ff");
    let prompt = FirewallPrompt {
        id: "prompt-only".to_string(),
        flow_key: "flow".to_string(),
        process_name: "app".to_string(),
        pid: None,
        parent_name: None,
        process_path: None,
        process_sha256: None,
        process_script_path: None,
        process_script_sha256: None,
        user: None,
        destination: "192.0.2.8".to_string(),
        destination_port: Some(443),
        protocol: "tcp".to_string(),
        interface: None,
        created_unix_ms: 1,
        expires_unix_ms: 2,
        detail: String::new(),
    };
    let evidence = collect_device_evidence(
        std::slice::from_ref(&test_device),
        None,
        std::slice::from_ref(&prompt),
        &BTreeMap::new(),
    );
    assert!(evidence[&test_device.id].blocked_or_prompt);
    assert!(!evidence[&test_device.id].threat_hit);

    let mut status = FirewallDaemonStatus::default();
    status.threat_indicator_hits = vec![ThreatIndicatorHit {
        kind: "ip".to_string(),
        value: "192.0.2.8".to_string(),
        count: 1,
        last_unix_ms: 1,
    }];
    let evidence = collect_device_evidence(
        std::slice::from_ref(&test_device),
        Some(&status),
        &[],
        &BTreeMap::new(),
    );
    assert!(evidence[&test_device.id].threat_hit);
    assert!(!evidence[&test_device.id].blocked_or_prompt);
}
