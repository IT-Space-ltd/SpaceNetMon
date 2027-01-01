use super::*;

fn threat(
    ips: &[&str],
    cidrs: &[&str],
    ipports: &[&str],
    exceptions: &[&str],
) -> ThreatFirewallConfig {
    ThreatFirewallConfig {
        enabled: true,
        revision: 1,
        ips: ips.iter().map(|v| v.to_string()).collect(),
        cidrs: cidrs.iter().map(|v| v.to_string()).collect(),
        ipports: ipports.iter().map(|v| v.to_string()).collect(),
        domains: Vec::new(),
        domain_indicators: 0,
        forward_exceptions: exceptions.iter().map(|v| v.to_string()).collect(),
    }
}

fn accept_forwarding() -> FirewallForwardingConfig {
    FirewallForwardingConfig {
        enabled: true,
        policy: ForwardingPolicy::Accept,
        zones: Vec::new(),
        device_rules: Vec::new(),
    }
}

#[test]
fn disabled_or_empty_threat_config_plans_no_filters() {
    let plan = plan_windows_threat_enforcement(
        &ThreatFirewallConfig::default(),
        &FirewallForwardingConfig::default(),
    )
    .unwrap();
    assert!(plan.filters.is_empty());
    let plan = plan_windows_threat_enforcement(
        &threat(&[], &[], &[], &[]),
        &FirewallForwardingConfig::default(),
    )
    .unwrap();
    assert!(plan.filters.is_empty());
}

#[test]
fn ips_and_cidrs_aggregate_into_direction_triples() {
    // 192.0.2.1 and 192.0.2.2/31 overlap; aggregation yields
    // {192.0.2.0/31, 2001:db8::1} — two networks, three filters each.
    let plan = plan_windows_threat_enforcement(
        &threat(&["192.0.2.1", "2001:db8::1"], &["192.0.2.0/31"], &[], &[]),
        &accept_forwarding(),
    )
    .unwrap();
    assert_eq!(plan.enforced_entries, 2);
    assert_eq!(plan.filters.len(), 6);
    let v4_forward = plan
        .filters
        .iter()
        .find(|f| {
            matches!(f.layer, WindowsFilterLayer::IpForwardV4) && f.name.contains("192.0.2.0/31")
        })
        .unwrap();
    assert!(!v4_forward.permit);
    assert_eq!(
        v4_forward.conditions,
        vec![WindowsPlannedCondition::DestinationAddress(
            "192.0.2.0/31".parse().unwrap()
        )]
    );
    let v6_outbound = plan
        .filters
        .iter()
        .find(|f| {
            matches!(f.layer, WindowsFilterLayer::AleAuthConnectV6)
                && f.name.contains("2001:db8::1")
        })
        .unwrap();
    assert_eq!(
        v6_outbound.conditions,
        vec![WindowsPlannedCondition::RemoteAddress(
            "2001:db8::1".parse::<IpAddr>().unwrap().into()
        )]
    );
    let v6_inbound = plan
        .filters
        .iter()
        .find(|f| {
            matches!(f.layer, WindowsFilterLayer::AleAuthRecvAcceptV6)
                && f.name.contains("2001:db8::1")
        })
        .unwrap();
    assert_eq!(
        v6_inbound.conditions,
        vec![WindowsPlannedCondition::RemoteAddress(
            "2001:db8::1".parse::<IpAddr>().unwrap().into()
        )]
    );
    // Inbound threat drops sit below user rules but above the default
    // inbound block; outbound drops sit between high- and normal-band
    // user rules.
    assert!(v6_inbound.weight > WFP_WEIGHT_SERVICE && v6_inbound.weight < WFP_WEIGHT_RULE_NORMAL);
    assert!(
        v6_outbound.weight > WFP_WEIGHT_RULE_NORMAL && v6_outbound.weight < WFP_WEIGHT_RULE_HIGH
    );
}

#[test]
fn ipport_indicators_match_peer_port_at_ale_and_destination_at_forward() {
    let plan = plan_windows_threat_enforcement(
        &threat(&[], &[], &["203.0.113.7:4444", "[2001:db8::7]:53"], &[]),
        &accept_forwarding(),
    )
    .unwrap();
    assert_eq!(plan.filters.len(), 6);
    let outbound = plan
        .filters
        .iter()
        .find(|f| {
            matches!(f.layer, WindowsFilterLayer::AleAuthConnectV4)
                && f.name.contains("203.0.113.7:4444")
        })
        .unwrap();
    assert_eq!(
        outbound.conditions,
        vec![
            WindowsPlannedCondition::RemoteAddress("203.0.113.7".parse::<IpAddr>().unwrap().into()),
            WindowsPlannedCondition::RemotePort(4444),
        ]
    );
    let forward = plan
        .filters
        .iter()
        .find(|f| {
            matches!(f.layer, WindowsFilterLayer::IpForwardV6)
                && f.name.contains("[2001:db8::7]:53")
        })
        .unwrap();
    assert_eq!(
        forward.conditions,
        vec![
            WindowsPlannedCondition::DestinationAddress(
                "2001:db8::7".parse::<IpAddr>().unwrap().into()
            ),
            WindowsPlannedCondition::DestinationPort(53),
        ]
    );
}

#[test]
fn exceptions_render_only_when_the_forward_tail_accepts() {
    let entry = "192.0.2.0/24 | if=lan0";
    let accepting = plan_windows_threat_enforcement(
        &threat(&["198.51.100.9"], &[], &[], &[entry]),
        &accept_forwarding(),
    )
    .unwrap();
    let permit = accepting
        .filters
        .iter()
        .find(|f| f.permit)
        .expect("exception permit filter");
    assert!(matches!(permit.layer, WindowsFilterLayer::IpForwardV4));
    assert_eq!(
        permit.conditions,
        vec![
            WindowsPlannedCondition::SourceAddress("192.0.2.0/24".parse().unwrap()),
            WindowsPlannedCondition::IngressInterface("lan0".into()),
        ]
    );
    // Exception permits must outrank threat forward drops.
    let drop_weight = accepting
        .filters
        .iter()
        .find(|f| !f.permit && matches!(f.layer, WindowsFilterLayer::IpForwardV4))
        .unwrap()
        .weight;
    assert!(permit.weight > drop_weight);

    // Under the Drop forwarding policy an exception PERMIT would wrongly
    // bypass the policy drop: it is skipped and reported instead.
    let dropping = plan_windows_threat_enforcement(
        &threat(&["198.51.100.9"], &[], &[], &[entry]),
        &FirewallForwardingConfig {
            enabled: true,
            policy: ForwardingPolicy::Drop,
            zones: Vec::new(),
            device_rules: Vec::new(),
        },
    )
    .unwrap();
    assert!(dropping.filters.iter().all(|f| !f.permit));
    assert_eq!(dropping.skipped_exceptions.len(), 1);
    assert!(dropping.skipped_exceptions[0].contains("Drop forwarding policy"));
}

#[test]
fn mac_pinned_exceptions_are_skipped_fail_closed() {
    let plan = plan_windows_threat_enforcement(
        &threat(
            &["198.51.100.9"],
            &[],
            &[],
            &["10.0.0.0/8 | mac=02:11:22:33:44:55"],
        ),
        &accept_forwarding(),
    )
    .unwrap();
    assert!(plan.filters.iter().all(|f| !f.permit));
    assert_eq!(plan.skipped_exceptions.len(), 1);
    assert!(plan.skipped_exceptions[0].contains("MAC pins"));
    // The threat drops are still rendered.
    assert!(
        plan.filters
            .iter()
            .any(|f| { !f.permit && matches!(f.layer, WindowsFilterLayer::IpForwardV4) })
    );
}

#[test]
fn enforcement_is_bounded_and_truncation_is_reported() {
    // Distinct /32s spaced 32 addresses apart so aggregation cannot merge
    // them into covering prefixes.
    let ips: Vec<String> = (0..MAX_WINDOWS_THREAT_INDICATORS + 4)
        .map(|index| {
            format!(
                "203.{}.{}.{}",
                index / 2048,
                (index / 8) % 256,
                (index % 8) * 32
            )
        })
        .collect();
    let mut config = ThreatFirewallConfig {
        enabled: true,
        ..Default::default()
    };
    config.ips = ips;
    config.ips.push("198.51.100.99".into());
    let plan = plan_windows_threat_enforcement(&config, &accept_forwarding()).unwrap();
    assert_eq!(plan.enforced_entries, MAX_WINDOWS_THREAT_INDICATORS);
    assert_eq!(plan.truncated_entries, 5);
    assert_eq!(plan.filters.len(), MAX_WINDOWS_THREAT_INDICATORS * 3);
}

#[test]
fn invalid_configs_fail_instead_of_planning() {
    let mut config = threat(&["not-an-ip"], &[], &[], &[]);
    assert!(plan_windows_threat_enforcement(&config, &accept_forwarding()).is_err());
    config.ips.clear();
    config.forward_exceptions = vec!["10.0.0.0/8 | mac=gg:11:22:33:44:55".into()];
    assert!(plan_windows_threat_enforcement(&config, &accept_forwarding()).is_err());
}

#[test]
fn filter_keys_are_deterministic_and_direction_unique() {
    let key_a = windows_filter_key("threat|outbound|192.0.2.0/31");
    assert_eq!(key_a, windows_filter_key("threat|outbound|192.0.2.0/31"));
    assert_ne!(key_a, windows_filter_key("threat|inbound|192.0.2.0/31"));
    assert_ne!(key_a, windows_filter_key("threat|outbound|192.0.2.1/32"));
    // RFC 4122 variant (10xx) and version-5 nibble.
    assert_eq!((key_a >> 62) & 0b11, 0b10);
    assert_eq!((key_a >> 76) & 0xF, 5);
}

fn rule(action: RuleAction, direction: RuleDirection) -> FirewallRule {
    FirewallRule {
        id: "rule".into(),
        enabled: true,
        action,
        direction,
        ..Default::default()
    }
}

#[test]
fn outbound_reject_resolves_to_ale_block_but_inbound_reject_fails() {
    assert_eq!(
        windows_rule_support(&rule(RuleAction::Reject, RuleDirection::Outbound)).unwrap(),
        WindowsRuleAction::Block
    );
    for direction in [RuleDirection::Inbound, RuleDirection::Both] {
        let error = windows_rule_support(&rule(RuleAction::Reject, direction)).unwrap_err();
        assert!(error.contains("inbound Reject"), "{error}");
    }
    assert_eq!(
        windows_rule_support(&rule(RuleAction::Allow, RuleDirection::Both)).unwrap(),
        WindowsRuleAction::Permit
    );
    assert_eq!(
        windows_rule_support(&rule(RuleAction::Block, RuleDirection::Inbound)).unwrap(),
        WindowsRuleAction::Block
    );
}

#[test]
fn unexpressible_rule_forms_fail_with_precise_reasons() {
    let mut prompt = rule(RuleAction::Prompt, RuleDirection::Outbound);
    assert!(
        windows_rule_support(&prompt)
            .unwrap_err()
            .contains("pend packets")
    );
    prompt.action = RuleAction::Allow;
    prompt.lifetime = RuleLifetime::Once;
    assert!(windows_rule_support(&prompt).unwrap_err().contains("once"));
    prompt.lifetime = RuleLifetime::UntilAppExits;
    assert!(
        windows_rule_support(&prompt)
            .unwrap_err()
            .contains("until-app-exits")
    );
    prompt.lifetime = RuleLifetime::Permanent;
    prompt.program = Some("C:\\Tools\\python.exe".into());
    prompt.program_script = Some("C:\\Tools\\agent.py".into());
    assert!(
        windows_rule_support(&prompt)
            .unwrap_err()
            .contains("interpreted-script")
    );
    prompt.program_script = None;
    prompt.program_script_sha256 = Some("ab".repeat(32));
    assert!(
        windows_rule_support(&prompt)
            .unwrap_err()
            .contains("interpreted-script")
    );
    // A plain executable hash pin is not a support failure: the pin is
    // verified at apply time by windows_program_pin_error instead.
    prompt.program_script_sha256 = None;
    prompt.program_sha256 = Some("ab".repeat(32));
    assert!(windows_rule_support(&prompt).is_ok());
}

#[test]
fn program_sha256_pins_verify_against_executable_content() {
    use sha2::Digest;
    let directory = tempfile::tempdir().unwrap();
    let program = directory.path().join("tool.exe");
    std::fs::write(&program, b"portable executable bytes").unwrap();
    let program = program.to_string_lossy().to_string();
    let expected = snm_core::hex_lower(sha2::Sha256::digest(b"portable executable bytes"));
    let mut pinned = rule(RuleAction::Block, RuleDirection::Outbound);
    pinned.program = Some(program.clone());
    assert!(windows_program_pin_error(&pinned).is_none());
    pinned.program_sha256 = Some(expected.clone());
    assert!(windows_program_pin_error(&pinned).is_none());
    pinned.program_sha256 = Some(expected.to_uppercase());
    assert!(windows_program_pin_error(&pinned).is_none());
    pinned.program_sha256 = Some("ab".repeat(32));
    assert!(
        windows_program_pin_error(&pinned)
            .unwrap()
            .contains("no longer matches")
    );
    pinned.program = Some(format!("{program}.missing"));
    assert!(
        windows_program_pin_error(&pinned)
            .unwrap()
            .contains("cannot be read")
    );
}

#[test]
fn classification_drop_correlates_aggregated_network_to_original_indicators() {
    let config = threat(&["192.0.2.0", "192.0.2.1"], &["192.0.2.0/24"], &[], &[]);
    let index = snm_core::ThreatIndicatorIndex::build(&config);
    let result = correlate_windows_classification_drop(
        "threat:outbound:network:192.0.2.0/31",
        &index,
        Some("10.0.0.8".parse().unwrap()),
        Some("192.0.2.1".parse().unwrap()),
        None,
        None,
    );
    assert_eq!(
        result,
        WindowsThreatCorrelation::Hits(vec![
            ("ip".into(), "192.0.2.1".into()),
            ("cidr".into(), "192.0.2.0/24".into()),
        ])
    );
    let unresolved = correlate_windows_classification_drop(
        "threat:outbound:network:192.0.2.0/31",
        &index,
        Some("10.0.0.8".parse().unwrap()),
        None,
        None,
        None,
    );
    assert!(matches!(
        unresolved,
        WindowsThreatCorrelation::Unresolved(_)
    ));
}

#[test]
fn classification_drop_correlates_ipport_and_covering_indicators() {
    let config = threat(
        &["2001:db8::7"],
        &["2001:db8::/64"],
        &["[2001:db8::7]:443"],
        &[],
    );
    let index = snm_core::ThreatIndicatorIndex::build(&config);
    let result = correlate_windows_classification_drop(
        "threat:inbound:ipport:[2001:db8::7]:443",
        &index,
        Some("2001:db8::7".parse().unwrap()),
        None,
        None,
        None,
    );
    assert_eq!(
        result,
        WindowsThreatCorrelation::Hits(vec![
            ("ipport".into(), "[2001:db8::7]:443".into()),
            ("ip".into(), "2001:db8::7".into()),
            ("cidr".into(), "2001:db8::/64".into()),
        ])
    );
}

#[test]
fn classification_drop_uses_local_address_only_as_forward_fallback() {
    let config = threat(&["192.0.2.44"], &[], &[], &[]);
    let index = snm_core::ThreatIndicatorIndex::build(&config);
    let result = correlate_windows_classification_drop(
        "threat:forward:network:192.0.2.44",
        &index,
        Some("192.0.2.44".parse().unwrap()),
        Some("10.0.0.8".parse().unwrap()),
        None,
        None,
    );
    assert_eq!(
        result,
        WindowsThreatCorrelation::Hits(vec![("ip".into(), "192.0.2.44".into())])
    );
    let outbound = correlate_windows_classification_drop(
        "threat:outbound:network:192.0.2.44",
        &index,
        Some("192.0.2.44".parse().unwrap()),
        Some("10.0.0.8".parse().unwrap()),
        None,
        None,
    );
    assert!(matches!(outbound, WindowsThreatCorrelation::Unresolved(_)));
}

#[test]
fn classification_drop_ignores_non_drops_and_non_threat_owners() {
    let index = snm_core::ThreatIndicatorIndex::default();
    assert_eq!(
        correlate_windows_classification_drop(
            "rule:abc",
            &index,
            None,
            Some("192.0.2.1".parse().unwrap()),
            None,
            None,
        ),
        WindowsThreatCorrelation::NotThreat
    );
    assert_eq!(
        correlate_windows_classification_drop(
            "threat:forward:exception:10.0.0.0/8",
            &index,
            None,
            Some("192.0.2.1".parse().unwrap()),
            None,
            None,
        ),
        WindowsThreatCorrelation::NotDrop
    );
}

#[test]
fn classification_network_drop_uses_event_port_for_all_covering_indicators() {
    let config = threat(&["192.0.2.10"], &["192.0.2.0/24"], &["192.0.2.10:443"], &[]);
    let index = snm_core::ThreatIndicatorIndex::build(&config);
    // Even when WFP reports the broad network filter as the arbitration
    // winner, the event tuple proves the exact IP:port indicator also
    // covers the flow. Attribute all covering synchronized rows like the
    // Linux NFQUEUE path instead of only the single reported filter.
    let result = correlate_windows_classification_drop(
        "threat:outbound:network:192.0.2.0/24",
        &index,
        Some("10.0.0.8".parse().unwrap()),
        Some("192.0.2.10".parse().unwrap()),
        Some(44_444),
        Some(443),
    );
    assert_eq!(
        result,
        WindowsThreatCorrelation::Hits(vec![
            ("ipport".into(), "192.0.2.10:443".into()),
            ("ip".into(), "192.0.2.10".into()),
            ("cidr".into(), "192.0.2.0/24".into()),
        ])
    );
}
fn device_rule(
    id: &str,
    direction: snm_core::ForwardedDeviceRuleDirection,
) -> snm_core::ForwardedDeviceRule {
    snm_core::ForwardedDeviceRule {
        id: id.into(),
        device_ref: format!("device-{id}"),
        label: format!("Device {id}"),
        device_mac: None,
        device_ips: vec!["192.0.2.10".into()],
        match_by: snm_core::ForwardedDeviceMatchBy::Ip,
        direction,
        action: snm_core::ForwardedDeviceRuleAction::Drop,
        destination: None,
        protocol: None,
        remote_ports: Vec::new(),
        interface: Some("Ethernet".into()),
        zone_id: None,
        group: "Devices".into(),
        expiry: snm_core::ForwardedDeviceRuleExpiry::Never,
        enabled: true,
        created_by: "tester".into(),
        created_unix_ms: 1,
        note: String::new(),
        hit_count: 0,
        last_hit_unix_ms: 0,
    }
}

#[test]
fn forwarded_device_from_rule_plans_one_source_filter_per_interface() {
    let rule = device_rule("one", snm_core::ForwardedDeviceRuleDirection::From);
    let filters = plan_windows_forwarded_device_rule_filters(&rule, &[], 0).unwrap();
    assert_eq!(filters.len(), 1, "{filters:?}");
    assert!(filters[0].conditions.iter().any(|condition| matches!(
        condition,
        WindowsPlannedCondition::SourceAddress(network)
            if network.network().to_string() == "192.0.2.10"
    )));
    assert!(filters[0].conditions.iter().any(|condition| matches!(
        condition,
        WindowsPlannedCondition::SourceInterface(interface) if interface == "Ethernet"
    )));
    assert!(!filters[0].permit);
}

#[test]
fn forwarded_device_both_rule_plans_distinct_directions_and_ordered_weights() {
    let first = device_rule("first", snm_core::ForwardedDeviceRuleDirection::Both);
    let second = device_rule("second", snm_core::ForwardedDeviceRuleDirection::Both);
    let first = plan_windows_forwarded_device_rule_filters(&first, &[], 0).unwrap();
    let second = plan_windows_forwarded_device_rule_filters(&second, &[], 1).unwrap();
    assert_eq!(first.len(), 2, "{first:?}");
    assert!(first.iter().any(|filter| {
        filter
            .conditions
            .iter()
            .any(|condition| matches!(condition, WindowsPlannedCondition::SourceAddress(_)))
    }));
    assert!(
        first
            .iter()
            .any(|filter| filter.conditions.iter().any(|condition| {
                matches!(condition, WindowsPlannedCondition::DestinationAddress(network)
            if network.network().to_string() == "192.0.2.10")
            }))
    );
    assert!(first[0].weight > second[0].weight);
    assert!(first.iter().all(|filter| filter.weight == first[0].weight));
}

#[test]
fn forwarded_device_windows_support_rejects_unavailable_match_forms() {
    let mut mac = device_rule("mac", snm_core::ForwardedDeviceRuleDirection::From);
    mac.match_by = snm_core::ForwardedDeviceMatchBy::Mac;
    mac.device_mac = Some("3c:22:fb:11:22:33".into());
    assert!(
        windows_forwarded_device_rule_support(&mac)
            .unwrap_err()
            .contains("MAC")
    );

    let mut reject = device_rule("reject", snm_core::ForwardedDeviceRuleDirection::From);
    reject.action = snm_core::ForwardedDeviceRuleAction::Reject;
    assert!(
        windows_forwarded_device_rule_support(&reject)
            .unwrap_err()
            .contains("Drop")
    );

    let mut tcp = device_rule("tcp", snm_core::ForwardedDeviceRuleDirection::From);
    tcp.protocol = Some("tcp".into());
    assert!(
        windows_forwarded_device_rule_support(&tcp)
            .unwrap_err()
            .contains("protocol or port")
    );
}

#[test]
fn forwarded_device_zone_interfaces_expand_and_missing_zones_fail_closed() {
    let zone = snm_core::ForwardingZone {
        id: "lan".into(),
        name: "LAN".into(),
        enabled: true,
        interfaces: vec!["Ethernet".into(), "Wi-Fi".into()],
        note: String::new(),
    };
    let mut rule = device_rule("zone", snm_core::ForwardedDeviceRuleDirection::From);
    rule.interface = None;
    rule.zone_id = Some("lan".into());
    let filters =
        plan_windows_forwarded_device_rule_filters(&rule, std::slice::from_ref(&zone), 0).unwrap();
    assert_eq!(filters.len(), 2, "{filters:?}");
    assert!(filters.iter().any(|filter| filter.conditions.iter().any(
        |condition| matches!(condition, WindowsPlannedCondition::SourceInterface(interface) if interface == "Wi-Fi")
    )));

    rule.zone_id = Some("missing".into());
    let error = plan_windows_forwarded_device_rule_filters(&rule, &[], 0).unwrap_err();
    assert!(error.contains("references missing zone"), "{error}");
}

#[test]
fn forwarded_device_without_interface_or_zone_uses_the_any_interface_seed() {
    let mut rule = device_rule("anyif", snm_core::ForwardedDeviceRuleDirection::From);
    rule.interface = None;
    rule.zone_id = None;
    let filters = plan_windows_forwarded_device_rule_filters(&rule, &[], 0).unwrap();
    assert_eq!(filters.len(), 1);
    assert!(filters[0].key_seed.ends_with("|any"), "{filters:?}");
    assert!(!filters[0].conditions.iter().any(|condition| matches!(
        condition,
        WindowsPlannedCondition::SourceInterface(_)
            | WindowsPlannedCondition::DestinationInterface(_)
    )));
}
