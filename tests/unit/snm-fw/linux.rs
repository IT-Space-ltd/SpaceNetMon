use super::*;
use snm_core::RulePriority;

#[test]
fn generated_script_is_scoped_to_own_table() {
    let script = render_nftables_script(LINUX_NFT_TABLE, &[]).unwrap();
    assert!(script.contains("destroy table inet spacenetmon"));
    assert!(script.contains("table inet spacenetmon"));
    assert!(!script.contains("table inet filter"));
}

#[test]
fn unowned_ruleset_display_removes_only_the_owned_table() {
    let input = "table inet filter {\n chain input {\n drop\n }\n}\n\ntable inet spacenetmon {\n chain output {\n accept\n }\n}\n\ntable ip nat {\n chain postrouting {\n masquerade\n }\n}\n";
    let stripped = strip_owned_table_from_ruleset(input, LINUX_NFT_TABLE);
    assert!(stripped.contains("table inet filter"));
    assert!(stripped.contains("table ip nat"));
    assert!(!stripped.contains("table inet spacenetmon"));
    assert!(!stripped.contains("chain output"));
    assert!(stripped.contains("masquerade"));
}

#[test]
fn ip_cidr_protocol_and_port_rules_are_rendered() {
    let rule = FirewallRule {
        id: "1".into(),
        enabled: true,
        action: RuleAction::Block,
        direction: RuleDirection::Outbound,
        program: None,
        remote_host: Some("192.0.2.0/24".into()),
        remote_port: Some(443),
        protocol: Some("tcp".into()),
        ..Default::default()
    };
    let mark = block_rule_log_marks(std::slice::from_ref(&rule))["1"];
    let script = render_nftables_script(LINUX_NFT_TABLE, &[rule]).unwrap();
    assert!(script.contains(&format!(
        "ip daddr 192.0.2.0/24 meta l4proto tcp tcp dport 443 meta mark set {mark:#x} counter queue num 101"
    )));
}

#[test]
fn block_log_marks_are_stable_across_rule_ordering() {
    let make = |id: &str| FirewallRule {
        id: id.into(),
        enabled: true,
        action: RuleAction::Block,
        direction: RuleDirection::Outbound,
        ..Default::default()
    };
    let first = make("first");
    let second = make("second");
    let forward = block_rule_log_marks(&[first.clone(), second.clone()]);
    let reverse = block_rule_log_marks(&[second, first]);
    assert_eq!(forward, reverse);
    assert_ne!(forward["first"], forward["second"]);
    assert!(forward.values().all(|mark| {
        (*mark >= FIREWALL_RULE_LOG_MARK_BASE)
            && (*mark < FIREWALL_RULE_LOG_MARK_BASE + FIREWALL_RULE_LOG_MARK_LIMIT as u32)
    }));
}

#[test]
fn inbound_block_rules_use_the_inbound_logging_queue() {
    let rule = FirewallRule {
        id: "inbound-block".into(),
        enabled: true,
        action: RuleAction::Block,
        direction: RuleDirection::Inbound,
        remote_host: Some("192.0.2.0/24".into()),
        remote_port: Some(22),
        protocol: Some("tcp".into()),
        ..Default::default()
    };
    let mark = block_rule_log_marks(std::slice::from_ref(&rule))["inbound-block"];
    let script = render_nftables_script(LINUX_NFT_TABLE, &[rule]).unwrap();
    assert!(script.contains(&format!(
        "ip saddr 192.0.2.0/24 meta l4proto tcp tcp dport 22 meta mark set {mark:#x} counter queue num 102"
    )));
}

#[test]
fn input_policies_are_rendered_inside_owned_chain() {
    let drop_script =
        render_nftables_script_with_policy(LINUX_NFT_TABLE, &[], FirewallInputPolicy::Drop)
            .unwrap();
    assert!(drop_script.contains("hook input priority filter; policy accept;"));
    assert!(drop_script.contains("counter queue num 102"));
    let reject_script =
        render_nftables_script_with_policy(LINUX_NFT_TABLE, &[], FirewallInputPolicy::Reject)
            .unwrap();
    assert!(reject_script.contains("hook input priority filter; policy accept;"));
    assert!(reject_script.contains("counter reject"));
}

#[test]
fn inbound_service_presets_render_lan_ipv4_ipv6_and_port_ranges() {
    let mut services = snm_core::inbound_service_presets();
    for service in &mut services {
        if matches!(service.id.as_str(), "ssh" | "kde-connect" | "ping") {
            service.enabled = true;
        }
    }
    let script =
        render_nftables_script_full(LINUX_NFT_TABLE, &[], FirewallInputPolicy::Drop, &services)
            .unwrap();
    assert!(script.contains("tcp dport 22 counter accept"));
    assert!(script.contains("tcp dport 1714-1764 counter accept"));
    assert!(script.contains("udp dport 1714-1764 counter accept"));
    assert!(script.contains("meta l4proto icmp counter accept"));
    assert!(script.contains("meta l4proto ipv6-icmp counter accept"));
    assert!(script.contains("10.0.0.0/8"));
    assert!(script.contains("fc00::/7"));
}

#[test]
fn applying_owned_table_in_namespace_leaves_other_tables_unchanged() {
    let probe = std::process::Command::new("unshare")
        .args(["-Urn", "true"])
        .status();
    if !probe.is_ok_and(|status| status.success()) {
        eprintln!("skipping nftables namespace test: user/network namespaces unavailable");
        return;
    }
    let mut services = snm_core::inbound_service_presets();
    services
        .iter_mut()
        .find(|service| service.id == "ssh")
        .unwrap()
        .enabled = true;
    let block_rule = FirewallRule {
        id: "exact-block".into(),
        enabled: true,
        action: RuleAction::Block,
        direction: RuleDirection::Both,
        remote_host: Some("192.0.2.0/24".into()),
        remote_port: Some(443),
        protocol: Some("tcp".into()),
        ..Default::default()
    };
    let rendered = render_nftables_script_full(
        LINUX_NFT_TABLE,
        &[block_rule],
        FirewallInputPolicy::Drop,
        &services,
    )
    .unwrap();
    assert!(rendered.contains("meta mark set 0x"));
    let baseline = "table inet filter {
  chain input {
    type filter hook input priority filter; policy accept;
  }
}
";
    let dir = tempfile::tempdir().unwrap();
    let rendered_path = dir.path().join("rendered.nft");
    let baseline_path = dir.path().join("baseline.nft");
    std::fs::write(&rendered_path, rendered).unwrap();
    std::fs::write(&baseline_path, baseline).unwrap();
    let script = format!(
        "nft -f '{}' && nft -f '{}' && nft list table inet filter",
        baseline_path.display(),
        rendered_path.display()
    );
    let output = std::process::Command::new("unshare")
        .args(["-Urn", "sh", "-c", &script])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "namespace nft command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let filter = String::from_utf8_lossy(&output.stdout);
    assert!(filter.contains("table inet filter"));
    assert!(filter.contains("policy accept"));
    assert!(!filter.contains("spacenetmon"));
}

#[test]
fn nft_json_counters_are_read_from_live_namespace_ruleset() {
    let probe = std::process::Command::new("unshare")
        .args(["-Urn", "true"])
        .status();
    if !probe.is_ok_and(|status| status.success()) {
        eprintln!("skipping nftables counter namespace test: user/network namespaces unavailable");
        return;
    }
    let rule = FirewallRule {
        id: "counter-live".into(),
        enabled: true,
        action: RuleAction::Allow,
        direction: RuleDirection::Outbound,
        remote_host: Some("192.0.2.10".into()),
        ..Default::default()
    };
    let rendered = render_nftables_script(LINUX_NFT_TABLE, &[rule]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let rendered_path = dir.path().join("rendered.nft");
    std::fs::write(&rendered_path, rendered).unwrap();
    let script = format!(
        "nft -f '{}' && nft --json list table inet {LINUX_NFT_TABLE}",
        rendered_path.display()
    );
    let output = std::process::Command::new("unshare")
        .args(["-Urn", "sh", "-c", &script])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "namespace nft counter command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json = String::from_utf8_lossy(&output.stdout);
    let counters = parse_nftables_rule_counters(&json).unwrap();
    let tag = firewall_rule_counter_tag("counter-live");
    assert!(counters.contains_key(&tag), "missing counter tag in {json}");
}

#[test]
fn essential_dns_upstreams_are_accepted_before_fallbacks() {
    let upstreams = vec![
        snm_core::EssentialDnsUpstream {
            address: std::net::SocketAddr::from(([1, 1, 1, 1], 853)),
            protocol: "tcp".into(),
        },
        snm_core::EssentialDnsUpstream {
            address: std::net::SocketAddr::from(([192, 168, 1, 1], 53)),
            protocol: "tcp_udp".into(),
        },
    ];
    let script = render_nftables_script_request(NftRenderRequest {
        table: LINUX_NFT_TABLE,
        input_policy: FirewallInputPolicy::AllowAll,
        prompt_fail_open: true,
        mode: FirewallMode::SilentDeny,
        essential_dns_upstreams: &upstreams,
        ..Default::default()
    })
    .unwrap();
    assert!(script.contains("ip daddr 1.1.1.1 tcp dport 853 counter accept"));
    assert!(script.contains("ip daddr 192.168.1.1 tcp dport 53 counter accept"));
    assert!(script.contains("ip daddr 192.168.1.1 udp dport 53 counter accept"));
    assert!(script.contains("udp sport 68 udp dport 67 counter accept"));
    assert!(script.contains("udp sport 546 udp dport 547 counter accept"));
    assert!(
        script.find("tcp dport 853").unwrap()
            < script
                .find("ct state new meta mark set 0 counter queue num 101")
                .unwrap()
    );
}

#[test]
fn invalid_inbound_services_are_rejected() {
    let mut service = snm_core::inbound_service_presets()
        .into_iter()
        .find(|service| service.id == "ssh")
        .unwrap();
    service.enabled = true;
    service.ports[0] = snm_core::PortRange { start: 90, end: 22 };
    assert!(
        render_nftables_script_full(
            LINUX_NFT_TABLE,
            &[],
            FirewallInputPolicy::Drop,
            std::slice::from_ref(&service),
        )
        .is_err()
    );
    service.ports[0] = snm_core::PortRange::single(22);
    service.interface = Some("bad\"name".into());
    assert!(
        render_nftables_script_full(LINUX_NFT_TABLE, &[], FirewallInputPolicy::Drop, &[service],)
            .is_err()
    );
}

#[test]
fn prompt_rules_render_to_the_bounded_userspace_queue() {
    let mut rule = FirewallRule {
        id: "ask".into(),
        enabled: true,
        action: RuleAction::Prompt,
        direction: RuleDirection::Outbound,
        program: None,
        remote_host: None,
        remote_port: None,
        protocol: None,
        ..Default::default()
    };
    let script = render_nftables_script(LINUX_NFT_TABLE, std::slice::from_ref(&rule)).unwrap();
    assert!(script.contains("ct state new"));
    assert!(script.contains("counter queue num 100 bypass"));
    let mark = block_rule_log_marks(std::slice::from_ref(&rule))["ask"];
    assert!(
        script.contains(&format!("meta mark set {mark:#x}")),
        "non-application Ask rules need exact prompt attribution marks:\n{script}"
    );
    rule.direction = RuleDirection::Inbound;
    assert!(render_nftables_script(LINUX_NFT_TABLE, &[rule]).is_err());
}

#[test]
fn outbound_modes_render_fallback_behavior_and_verdicts_precede_prompts() {
    let ask = render_nftables_script_full_with_mode(
        LINUX_NFT_TABLE,
        &[],
        FirewallInputPolicy::AllowAll,
        &[],
        true,
        FirewallMode::Ask,
    )
    .unwrap();
    assert!(ask.contains("ct state new counter queue num 100 bypass"));
    let deny = render_nftables_script_full_with_mode(
        LINUX_NFT_TABLE,
        &[],
        FirewallInputPolicy::AllowAll,
        &[],
        true,
        FirewallMode::SilentDeny,
    )
    .unwrap();
    assert!(deny.contains("ct state new meta mark set 0 counter queue num 101"));

    let prompt = FirewallRule {
        id: "prompt".into(),
        enabled: true,
        action: RuleAction::Prompt,
        direction: RuleDirection::Outbound,
        ..Default::default()
    };
    let allow = FirewallRule {
        id: "allow".into(),
        enabled: true,
        action: RuleAction::Allow,
        direction: RuleDirection::Outbound,
        remote_host: Some("192.0.2.10".into()),
        protocol: Some("tcp".into()),
        remote_ports: vec![snm_core::PortRange::single(443)],
        ..Default::default()
    };
    let script = render_nftables_script(LINUX_NFT_TABLE, &[prompt, allow]).unwrap();
    let allow_pos = script.find("ip daddr 192.0.2.10").unwrap();
    let prompt_pos = script.find("counter queue num 100 bypass").unwrap();
    assert!(allow_pos < prompt_pos);
}

#[test]
fn documented_destination_and_deny_precedence_is_rendered() {
    let make = |id: &str, host: Option<&str>, action: RuleAction| FirewallRule {
        id: id.into(),
        enabled: true,
        action,
        direction: RuleDirection::Outbound,
        remote_host: host.map(str::to_string),
        ..Default::default()
    };
    let rules = vec![
        make("broad-allow", None, RuleAction::Allow),
        make("domain", Some("*.example.com"), RuleAction::Allow),
        make("hostname", Some("www.example.com"), RuleAction::Allow),
        make("short-cidr", Some("192.0.2.0/24"), RuleAction::Allow),
        make("long-cidr", Some("192.0.2.0/28"), RuleAction::Allow),
        make("exact-ip", Some("192.0.2.10"), RuleAction::Allow),
        make("tie-allow", Some("198.51.100.10"), RuleAction::Allow),
        make("tie-block", Some("198.51.100.10"), RuleAction::Block),
    ];
    let mut answers = snm_core::DnsAnswerSnapshot::new();
    answers.insert(
        "www.example.com".into(),
        vec!["203.0.113.10".parse().unwrap()],
    );
    answers.insert(
        "api.example.com".into(),
        vec!["203.0.113.20".parse().unwrap()],
    );
    let script = render_nftables_script_request(NftRenderRequest {
        table: LINUX_NFT_TABLE,
        rules: &rules,
        input_policy: FirewallInputPolicy::AllowAll,
        prompt_fail_open: true,
        dns_answers: Some(&answers),
        ..Default::default()
    })
    .unwrap();
    let pos = |needle: &str| script.find(needle).unwrap_or(usize::MAX);
    assert!(pos("ip daddr 192.0.2.10") < pos("ip daddr 192.0.2.0/28"));
    assert!(pos("ip daddr 192.0.2.0/28") < pos("ip daddr 192.0.2.0/24"));
    assert!(pos("ip daddr 192.0.2.0/24") < pos("ip daddr 203.0.113.10"));
    assert!(pos("ip daddr 203.0.113.10") < pos("ip daddr 203.0.113.20"));
    assert!(pos("tie-block") == usize::MAX); // ids are not rendered into rules
    let tie_allow = pos("ip daddr 198.51.100.10 counter accept");
    let tie_block = pos("ip daddr 198.51.100.10 meta mark set");
    assert!(tie_block < tie_allow);
}

#[test]
fn unobserved_hostnames_are_dormant_and_program_rules_use_the_userspace_queue() {
    let mut rule = FirewallRule {
        id: "1".into(),
        enabled: true,
        action: RuleAction::Block,
        direction: RuleDirection::Outbound,
        program: None,
        remote_host: Some("example.com".into()),
        remote_port: None,
        protocol: None,
        ..Default::default()
    };
    let dormant = render_nftables_script(LINUX_NFT_TABLE, std::slice::from_ref(&rule)).unwrap();
    assert!(!dormant.contains("queue num 101"));
    rule.remote_host = None;
    rule.program = Some("/usr/bin/test".into());
    rule.protocol = Some("tcp".into());
    let program_script =
        render_nftables_script(LINUX_NFT_TABLE, std::slice::from_ref(&rule)).unwrap();
    assert!(program_script.contains("ct state new"));
    assert!(program_script.contains("meta mark set"));
    assert!(program_script.contains("queue num 103"));
    rule.direction = RuleDirection::Both;
    assert!(render_nftables_script(LINUX_NFT_TABLE, std::slice::from_ref(&rule)).is_err());
}

#[test]
fn program_scoped_reject_uses_the_userspace_queue_and_icmp_still_fails() {
    // The queue verdict is identical for every program-scoped action: the
    // daemon attributes the first packet and applies the verdict itself.
    // Reject additionally tears down the exact attributed socket through
    // inet_diag SOCK_DESTROY, so it needs no different kernel rule.
    let mut rule = FirewallRule {
        id: "program-reject".into(),
        enabled: true,
        action: RuleAction::Reject,
        direction: RuleDirection::Outbound,
        program: Some("/usr/bin/test".into()),
        protocol: Some("tcp".into()),
        ..Default::default()
    };
    let script = render_nftables_script(LINUX_NFT_TABLE, std::slice::from_ref(&rule)).unwrap();
    assert!(script.contains("queue num 103"));
    rule.protocol = Some("icmp".into());
    let error = render_nftables_script(LINUX_NFT_TABLE, std::slice::from_ref(&rule)).unwrap_err();
    assert!(error.contains("TCP or UDP"), "{error}");
}

#[test]
fn lifetime_validation_allows_once_and_requires_program_scope_for_until_app_exits() {
    let mut rule = FirewallRule {
        id: "lifetime".into(),
        enabled: true,
        action: RuleAction::Block,
        direction: RuleDirection::Outbound,
        remote_host: Some("192.0.2.10".into()),
        protocol: Some("tcp".into()),
        lifetime: snm_core::RuleLifetime::Once,
        ..Default::default()
    };
    render_nftables_script(LINUX_NFT_TABLE, std::slice::from_ref(&rule))
        .expect("once rules are statelessly renderable and expire after attribution");

    rule.lifetime = snm_core::RuleLifetime::UntilAppExits;
    let error = render_nftables_script(LINUX_NFT_TABLE, std::slice::from_ref(&rule)).unwrap_err();
    assert!(error.contains("require an exact application"));
    rule.program = Some("/usr/bin/test".into());
    render_nftables_script(LINUX_NFT_TABLE, std::slice::from_ref(&rule))
        .expect("program-scoped until-app-exits rules must render");
}

#[test]
fn dns_observed_hostnames_expand_exactly_and_wildcards_include_subdomains() {
    let mut answers = snm_core::DnsAnswerSnapshot::new();
    answers.insert(
        "www.example.com".into(),
        vec![std::net::IpAddr::from([192, 0, 2, 10])],
    );
    answers.insert(
        "api.example.com".into(),
        vec![std::net::IpAddr::from([192, 0, 2, 11])],
    );
    let mut rule = FirewallRule {
        id: "host".into(),
        enabled: true,
        action: RuleAction::Block,
        direction: RuleDirection::Outbound,
        remote_host: Some("www.example.com".into()),
        ..Default::default()
    };
    let exact = render_nftables_script_request(NftRenderRequest {
        table: LINUX_NFT_TABLE,
        rules: std::slice::from_ref(&rule),
        input_policy: FirewallInputPolicy::AllowAll,
        prompt_fail_open: true,
        dns_answers: Some(&answers),
        ..Default::default()
    })
    .unwrap();
    assert!(exact.contains("ip daddr 192.0.2.10"));
    assert!(!exact.contains("ip daddr 192.0.2.11"));
    rule.remote_host = Some("*.example.com".into());
    let wildcard = render_nftables_script_request(NftRenderRequest {
        table: LINUX_NFT_TABLE,
        rules: &[rule],
        input_policy: FirewallInputPolicy::AllowAll,
        prompt_fail_open: true,
        dns_answers: Some(&answers),
        ..Default::default()
    })
    .unwrap();
    assert!(wildcard.contains("ip daddr 192.0.2.10"));
    assert!(wildcard.contains("ip daddr 192.0.2.11"));
}
#[test]
fn reject_port_sets_interfaces_and_high_priority_are_rendered() {
    let normal = FirewallRule {
        id: "normal".into(),
        enabled: true,
        action: RuleAction::Block,
        direction: RuleDirection::Outbound,
        remote_host: Some("192.0.2.0/24".into()),
        protocol: Some("tcp".into()),
        ..Default::default()
    };
    let high = FirewallRule {
        id: "high".into(),
        enabled: true,
        action: RuleAction::Reject,
        direction: RuleDirection::Outbound,
        remote_host: Some("192.0.2.10".into()),
        remote_ports: vec![
            snm_core::PortRange::single(443),
            snm_core::PortRange {
                start: 8000,
                end: 8010,
            },
        ],
        protocol: Some("tcp".into()),
        interface: Some("wlp2s0".into()),
        priority: RulePriority::High,
        ..Default::default()
    };
    let script = render_nftables_script(LINUX_NFT_TABLE, &[normal, high]).unwrap();
    let high_pos = script
        .find("oifname \"wlp2s0\" ip daddr 192.0.2.10")
        .unwrap();
    let normal_pos = script.find("ip daddr 192.0.2.0/24").unwrap();
    assert!(high_pos < normal_pos);
    assert!(script.contains("tcp dport { 443, 8000-8010 } counter reject"));
}

#[test]
fn invalid_rule_port_ranges_are_rejected() {
    let rule = FirewallRule {
        id: "bad-ports".into(),
        enabled: true,
        action: RuleAction::Block,
        direction: RuleDirection::Outbound,
        remote_ports: vec![snm_core::PortRange { start: 90, end: 80 }],
        protocol: Some("tcp".into()),
        ..Default::default()
    };
    assert!(render_nftables_script(LINUX_NFT_TABLE, &[rule]).is_err());
}

#[test]
fn outbound_numeric_user_scope_renders_owner_match() {
    let outbound = FirewallRule {
        id: "owner".into(),
        enabled: true,
        action: RuleAction::Block,
        direction: RuleDirection::Outbound,
        user: Some("0".into()),
        ..Default::default()
    };
    let script = render_nftables_script(LINUX_NFT_TABLE, std::slice::from_ref(&outbound)).unwrap();
    assert!(script.contains("meta skuid 0"));
    let inbound = FirewallRule {
        direction: RuleDirection::Inbound,
        ..outbound
    };
    assert!(render_nftables_script(LINUX_NFT_TABLE, &[inbound]).is_err());
}
#[test]
fn forwarding_zones_render_locked_established_icmpv6_and_default_policy() {
    let forwarding = FirewallForwardingConfig {
        enabled: true,
        policy: ForwardingPolicy::Drop,
        zones: vec![snm_core::ForwardingZone {
            id: "lan".into(),
            name: "LAN".into(),
            enabled: true,
            interfaces: vec!["eth0".into(), "wlan0".into()],
            note: String::new(),
        }],
        device_rules: Vec::new(),
    };
    let script = render_nftables_script_request(NftRenderRequest {
        table: LINUX_NFT_TABLE,
        input_policy: FirewallInputPolicy::AllowAll,
        prompt_fail_open: true,
        forwarding: Some(&forwarding),
        ..Default::default()
    })
    .unwrap();
    assert!(script.contains("chain forward"));
    assert!(script.contains("type filter hook forward priority filter - 1"));
    assert!(script.contains("ct state established,related accept"));
    assert!(script.contains("meta l4proto ipv6-icmp accept"));
    assert!(script.contains("iifname { \"eth0\", \"wlan0\" } counter"));
    assert!(script.contains("oifname { \"eth0\", \"wlan0\" } counter"));
    assert!(script.contains("counter drop"));

    forwarding.validate().unwrap();
    let empty = FirewallForwardingConfig {
        zones: vec![snm_core::ForwardingZone {
            id: "empty".into(),
            name: "Empty".into(),
            enabled: true,
            interfaces: vec![],
            note: String::new(),
        }],
        ..Default::default()
    };
    assert!(
        render_nftables_script_request(NftRenderRequest {
            table: LINUX_NFT_TABLE,
            input_policy: FirewallInputPolicy::AllowAll,
            prompt_fail_open: true,
            forwarding: Some(&empty),
            ..Default::default()
        })
        .is_err()
    );
}

#[test]
fn forwarding_accounting_renders_bounded_dynamic_sets_and_named_zone_counters() {
    let forwarding = FirewallForwardingConfig {
        enabled: true,
        policy: ForwardingPolicy::Accept,
        zones: vec![snm_core::ForwardingZone {
            id: "lan".into(),
            name: "LAN".into(),
            enabled: true,
            interfaces: vec!["eth0".into()],
            note: String::new(),
        }],
        device_rules: Vec::new(),
    };
    let script = render_nftables_script_request(NftRenderRequest {
        table: LINUX_NFT_TABLE,
        input_policy: FirewallInputPolicy::AllowAll,
        prompt_fail_open: true,
        forwarding: Some(&forwarding),
        ..Default::default()
    })
    .unwrap();
    assert!(script.contains(&format!(
        "set {FORWARDING_TALKER_SET_IPV4} {{\n    type ipv4_addr\n    size {FORWARDING_TALKER_SET_LIMIT_PER_FAMILY}\n    flags dynamic,timeout\n    timeout {FORWARDING_TALKER_IDLE_TIMEOUT_SECONDS}s\n    counter"
    )));
    assert!(script.contains(&format!(
        "set {FORWARDING_TALKER_SET_IPV6} {{\n    type ipv6_addr"
    )));
    assert!(script.contains(&format!(
        "iifname \"eth0\" ip saddr != 0.0.0.0 update @{FORWARDING_TALKER_SET_IPV4} {{ ip saddr counter }}"
    )));
    assert!(script.contains(&format!(
        "oifname \"eth0\" ip daddr != 0.0.0.0 update @{FORWARDING_TALKER_SET_IPV4} {{ ip daddr counter }}"
    )));
    assert!(script.contains(&format!(
        "iifname \"eth0\" ip6 saddr != :: update @{FORWARDING_TALKER_SET_IPV6} {{ ip6 saddr counter }}"
    )));
    assert!(script.contains(&format!(
        "oifname \"eth0\" ip6 daddr != :: update @{FORWARDING_TALKER_SET_IPV6} {{ ip6 daddr counter }}"
    )));
    let ingress_comment = forwarding_zone_counter_comment("lan", true);
    let egress_comment = forwarding_zone_counter_comment("lan", false);
    assert!(script.contains(&format!(
        "iifname \"eth0\" counter comment \"{ingress_comment}\""
    )));
    assert!(script.contains(&format!(
        "oifname \"eth0\" counter comment \"{egress_comment}\""
    )));
    let forward_start = script.find("  chain forward {").unwrap();
    let forward_script = &script[forward_start..];
    let talker_pos = forward_script
        .find(&format!("update @{FORWARDING_TALKER_SET_IPV4}"))
        .unwrap();
    let zone_pos = forward_script.find(&ingress_comment).unwrap();
    let established_pos = forward_script
        .find("ct state established,related accept")
        .unwrap();
    assert!(
        talker_pos < zone_pos && zone_pos < established_pos,
        "accounting must run before the forward chain established/related accept so volume counters include established flows:\n{script}"
    );
}

#[test]
fn forwarding_counter_parsers_read_zone_packets_bytes_and_talker_elements() {
    let forwarding = FirewallForwardingConfig {
        enabled: true,
        policy: ForwardingPolicy::Accept,
        zones: vec![snm_core::ForwardingZone {
            id: "lan".into(),
            name: "LAN".into(),
            enabled: true,
            interfaces: vec!["eth0".into()],
            note: String::new(),
        }],
        device_rules: Vec::new(),
    };
    let ingress = forwarding_zone_counter_comment("lan", true);
    let egress = forwarding_zone_counter_comment("lan", false);
    let chain_json = format!(
        r#"{{"nftables":[{{"rule":{{"family":"inet","table":"spacenetmon","chain":"forward","handle":1,"comment":"{ingress}","expr":[{{"counter":{{"packets":11,"bytes":1100}}}}]}}}},{{"rule":{{"family":"inet","table":"spacenetmon","chain":"forward","handle":2,"comment":"{egress}","expr":[{{"counter":{{"packets":13,"bytes":1300}}}}]}}}}]}}"#
    );
    let zones = parse_nftables_forwarding_zone_counters(&chain_json, &forwarding).unwrap();
    assert_eq!(zones.len(), 1);
    assert_eq!(zones[0].zone_id, "lan");
    assert_eq!(zones[0].ingress_packets, 11);
    assert_eq!(zones[0].ingress_bytes, 1100);
    assert_eq!(zones[0].egress_packets, 13);
    assert_eq!(zones[0].egress_bytes, 1300);

    let set_json = r#"{"nftables":[{"set":{"family":"inet","name":"snm_forward_talkers_ipv4","table":"spacenetmon","type":"ipv4_addr","handle":2,"size":1024,"flags":["timeout","dynamic"],"timeout":900,"elem":[{"elem":{"val":"192.0.2.10","expires":879,"counter":{"packets":7,"bytes":700}}},{"elem":{"val":"192.0.2.11","expires":880,"counter":{"packets":3,"bytes":1200}}}],"stmt":[{"counter":null}]}}]}"#;
    let (rows, size, count) = parse_nftables_talker_set(set_json, "IPv4").unwrap();
    assert_eq!(size, 1024);
    assert_eq!(count, 2);
    assert_eq!(rows[0].address, "192.0.2.10");
    assert_eq!(rows[0].family, "IPv4");
    assert_eq!(rows[0].packets, 7);
    assert_eq!(rows[0].bytes, 700);
    assert_eq!(rows[0].expires_seconds, 879);
    assert_eq!(rows[1].bytes, 1200);
}

#[test]
fn external_nftables_inventory_detects_virtualization_rules_and_forward_flowtable() {
    let input = r#"table inet offload {
	flowtable fastpath {
		hook ingress priority filter
		devices = { eth0, eth1 }
		counter
	}
	chain forward {
		type filter hook forward priority filter; policy accept;
		ct state established,related flow add @fastpath accept
	}
}
table inet docker {
	chain DOCKER-USER {
		type filter hook forward priority filter - 1; policy accept;
		iifname "docker0" counter accept
	}
}
table ip nat {
	chain POSTROUTING {
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr 172.17.0.0/16 oifname != "docker0" masquerade
	}
	chain DOCKER {
		iifname "docker0" counter return
	}
	chain KUBE-POSTROUTING {
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr 10.244.0.0/16 masquerade
	}
}
table inet libvirt {
	chain LIBVIRT_FWD {
		type filter hook forward priority filter; policy accept;
		iifname "virbr0" counter accept
	}
}
table inet lxd {
	chain lxd-forward {
		type filter hook forward priority filter; policy accept;
		iifname "lxdbr0" counter accept
	}
}
table inet netavark {
	chain NETAVARK_FORWARD {
		type filter hook forward priority filter; policy accept;
		iifname "podman0" counter accept
	}
	chain NETAVARK_POSTROUTING {
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr 10.88.0.0/16 masquerade
	}
}
table inet firewalld {
	chain filter_FORWARD {
		type filter hook forward priority filter + 10; policy accept;
		iifname "virbr1" counter accept
	}
}
table ip filter {
	chain ufw-user-forward {
		iifname "lxdbr1" counter accept
	}
}
"#;
    let report = analyze_unowned_nftables_ruleset(input);
    for implementation in [
        "Docker",
        "libvirt",
        "LXD",
        "Podman",
        "Kubernetes/container CNI",
        "firewalld",
        "ufw",
    ] {
        assert!(
            report
                .objects
                .iter()
                .any(|object| object.implementation == implementation),
            "missing {implementation} inventory object: {report:?}"
        );
    }
    assert!(
        report
            .objects
            .iter()
            .any(|object| object.implementation == "Docker" && object.kind == "NAT chain")
    );
    for (implementation, interface) in [
        ("Docker", "docker0"),
        ("libvirt", "virbr0"),
        ("LXD", "lxdbr0"),
        ("Podman", "podman0"),
    ] {
        assert!(
            report.objects.iter().any(|object| {
                object.implementation == implementation && object.detail.contains(interface)
            }),
            "missing virtual-interface evidence {interface} for {implementation}: {report:?}"
        );
    }
    assert_eq!(report.flowtables.len(), 1);
    let flowtable = &report.flowtables[0];
    assert_eq!(flowtable.name, "fastpath");
    assert_eq!(flowtable.devices, vec!["eth0", "eth1"]);
    assert_eq!(
        flowtable.forward_chains,
        vec!["inet offload chain forward".to_string()]
    );
    assert!(
        report
            .objects
            .iter()
            .any(|object| object.kind == "flowtable offload")
    );
}

#[test]
fn forwarding_accounting_objects_are_accepted_in_live_namespace() {
    let probe = std::process::Command::new("unshare")
        .args(["-Urn", "true"])
        .status();
    if !probe.is_ok_and(|status| status.success()) {
        eprintln!(
            "skipping forwarding accounting namespace test: user/network namespaces unavailable"
        );
        return;
    }
    if std::process::Command::new("ping").output().is_err() {
        eprintln!("skipping forwarding accounting namespace test: ping is unavailable");
        return;
    }
    let forwarding = FirewallForwardingConfig {
        enabled: true,
        policy: ForwardingPolicy::Accept,
        zones: vec![snm_core::ForwardingZone {
            id: "lan".into(),
            name: "LAN".into(),
            enabled: true,
            interfaces: vec!["veth-rcli".into()],
            note: String::new(),
        }],
        device_rules: Vec::new(),
    };
    let rendered = render_nftables_script_request(NftRenderRequest {
        table: LINUX_NFT_TABLE,
        input_policy: FirewallInputPolicy::AllowAll,
        prompt_fail_open: true,
        forwarding: Some(&forwarding),
        ..Default::default()
    })
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let rendered_path = dir.path().join("forwarding.nft");
    std::fs::write(&rendered_path, rendered).unwrap();
    // Build a tiny client/router/server topology inside the disposable
    // network namespace and send real IPv4+IPv6 ping traffic through the
    // router. Besides proving the rendered objects are accepted, this
    // proves the packet path itself populates the dynamic per-device sets
    // and the named per-zone counters used by the daemon.
    let script = format!(
        r#"set -eu
ip link set lo up
unshare -n sleep 20 & C=$!
unshare -n sleep 20 & S=$!
trap 'kill "$C" "$S" 2>/dev/null || true' EXIT
parent_ns=$(readlink /proc/self/ns/net)
i=0
while [ "$i" -lt 100 ]; do
    client_ns=$(readlink "/proc/$C/ns/net" 2>/dev/null || echo missing)
    server_ns=$(readlink "/proc/$S/ns/net" 2>/dev/null || echo missing)
    if [ "$client_ns" != "$parent_ns" ] && [ "$server_ns" != "$parent_ns" ]; then
        break
    fi
    sleep 0.02
    i=$((i + 1))
done
ip link add veth-rcli type veth peer name veth-cli
ip link add veth-rsrv type veth peer name veth-srv
ip link set veth-cli netns "$C"
ip link set veth-srv netns "$S"
ip addr add 192.0.2.1/24 dev veth-rcli
ip addr add 203.0.113.1/24 dev veth-rsrv
ip -6 addr add 2001:db8:1::1/64 dev veth-rcli nodad
ip -6 addr add 2001:db8:2::1/64 dev veth-rsrv nodad
ip link set veth-rcli up
ip link set veth-rsrv up
echo 1 >/proc/sys/net/ipv4/ip_forward
echo 1 >/proc/sys/net/ipv6/conf/all/forwarding
nsenter -t "$C" -n ip link set lo up
nsenter -t "$C" -n ip addr add 192.0.2.10/24 dev veth-cli
nsenter -t "$C" -n ip -6 addr add 2001:db8:1::10/64 dev veth-cli nodad
nsenter -t "$C" -n ip link set veth-cli up
nsenter -t "$C" -n ip route add default via 192.0.2.1
nsenter -t "$C" -n ip -6 route add default via 2001:db8:1::1
nsenter -t "$S" -n ip link set lo up
nsenter -t "$S" -n ip addr add 203.0.113.20/24 dev veth-srv
nsenter -t "$S" -n ip -6 addr add 2001:db8:2::20/64 dev veth-srv nodad
nsenter -t "$S" -n ip link set veth-srv up
nsenter -t "$S" -n ip route add default via 203.0.113.1
nsenter -t "$S" -n ip -6 route add default via 2001:db8:2::1
nft -f "$1"
sleep 0.1
nsenter -t "$C" -n ping -c 2 -W 1 203.0.113.20 >/dev/null
nsenter -t "$C" -n ping -6 -c 2 -W 1 2001:db8:2::20 >/dev/null
printf '%s\n' CHAIN
nft --json list chain inet {LINUX_NFT_TABLE} forward
printf '%s\n' SET4
nft --json list set inet {LINUX_NFT_TABLE} {FORWARDING_TALKER_SET_IPV4}
printf '%s\n' SET6
nft --json list set inet {LINUX_NFT_TABLE} {FORWARDING_TALKER_SET_IPV6}
"#
    );
    let output = std::process::Command::new("unshare")
        .args(["-Urn", "sh", "-c", &script, "sh"])
        .arg(&rendered_path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "namespace forwarding accounting command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut parts = stdout.split("SET4\n");
    let chain_part = parts.next().unwrap_or_default().replace("CHAIN\n", "");
    let rest = parts.next().expect("SET4 marker");
    let mut parts = rest.split("SET6\n");
    let set4_json = parts.next().unwrap_or_default();
    let set6_json = parts.next().unwrap_or_default();
    let zones = parse_nftables_forwarding_zone_counters(&chain_part, &forwarding).unwrap();
    assert_eq!(zones.len(), 1, "zone counter not parsed from {stdout}");
    assert!(
        zones[0].ingress_packets > 0 && zones[0].ingress_bytes > 0,
        "forwarded client packets did not increment the ingress zone counter: {stdout}"
    );
    assert!(
        zones[0].egress_packets > 0 && zones[0].egress_bytes > 0,
        "forwarded replies did not increment the egress zone counter: {stdout}"
    );
    let (v4, size4, count4) = parse_nftables_talker_set(set4_json, "IPv4").unwrap();
    let (v6, _, count6) = parse_nftables_talker_set(set6_json, "IPv6").unwrap();
    assert_eq!(size4, FORWARDING_TALKER_SET_LIMIT_PER_FAMILY);
    assert_eq!(
        count4, 1,
        "IPv4 forwarding did not populate the dynamic set"
    );
    assert_eq!(
        count6, 1,
        "IPv6 forwarding did not populate the dynamic set"
    );
    assert_eq!(v4[0].address, "192.0.2.10");
    assert!(v4[0].packets > 0 && v4[0].bytes > 0);
    assert!(v4[0].expires_seconds > 0);
    assert_eq!(v6[0].address, "2001:db8:1::10");
    assert!(v6[0].packets > 0 && v6[0].bytes > 0);
}

#[test]
fn rendered_rule_lines_have_stable_counter_comments() {
    let rule = FirewallRule {
        id: "counter-test".into(),
        enabled: true,
        action: RuleAction::Allow,
        direction: RuleDirection::Outbound,
        remote_host: Some("192.0.2.10".into()),
        ..Default::default()
    };
    let script = render_nftables_script(LINUX_NFT_TABLE, &[rule]).unwrap();
    let tag = firewall_rule_counter_tag("counter-test");
    assert!(
        script.contains(&format!(
            "counter accept comment \"{FIREWALL_RULE_COUNTER_COMMENT_PREFIX}{tag}\""
        )),
        "rendered rule should carry a stable counter comment: {script}"
    );
}

#[test]
fn parses_json_rule_counter_packets_and_aggregates_expanded_rules() {
    let tag = firewall_rule_counter_tag("counter-test");
    let comment = format!("{FIREWALL_RULE_COUNTER_COMMENT_PREFIX}{tag}");
    let json = format!(
        r#"{{"nftables":[
                {{"metainfo":{{"version":"1.0.9"}}}},
                {{"rule":{{"family":"inet","table":"spacenetmon","chain":"output","handle":10,"expr":[{{"counter":{{"packets":2,"bytes":120}}}},{{"accept":null}}],"comment":"{comment}"}}}},
                {{"rule":{{"family":"inet","table":"spacenetmon","chain":"input","handle":11,"expr":[{{"counter":{{"packets":7,"bytes":500}}}},{{"drop":null}}],"comment":"{comment}"}}}},
                {{"rule":{{"family":"inet","table":"spacenetmon","chain":"output","handle":12,"expr":[{{"counter":{{"packets":99,"bytes":900}}}},{{"accept":null}}],"comment":"unrelated"}}}}
            ]}}"#
    );
    let counters = parse_nftables_rule_counters(&json).unwrap();
    assert_eq!(counters.get(&tag), Some(&9));
    assert_eq!(counters.len(), 1);
}

#[test]
fn numeric_threat_indicators_render_as_bounded_sets_with_exception_precedence() {
    let threat = ThreatFirewallConfig {
        enabled: true,
        revision: 7,
        ips: vec![
            "192.0.2.10".into(),
            "198.51.100.7".into(),
            "2001:db8::10".into(),
        ],
        cidrs: vec![
            "198.51.100.0/24".into(),
            "192.0.2.30".into(),
            "2001:db8:1::/48".into(),
            "2001:db8::30".into(),
        ],
        ipports: vec!["192.0.2.20:443".into(), "[2001:db8::20]:8443".into()],
        domains: Vec::new(),
        domain_indicators: 3,
        forward_exceptions: Vec::new(),
    };
    let rule = FirewallRule {
        id: "ordinary".into(),
        enabled: true,
        action: RuleAction::Allow,
        direction: RuleDirection::Outbound,
        ..Default::default()
    };
    let high_exception = FirewallRule {
        id: "high-exception".into(),
        enabled: true,
        action: RuleAction::Allow,
        direction: RuleDirection::Outbound,
        priority: RulePriority::High,
        ..Default::default()
    };
    let script = render_nftables_script_request(NftRenderRequest {
        table: LINUX_NFT_TABLE,
        rules: &[rule, high_exception],
        input_policy: FirewallInputPolicy::AllowAll,
        prompt_fail_open: true,
        threat: Some(&threat),
        ..Default::default()
    })
    .unwrap();
    assert!(script.contains("set snm_threat_ipv4"));
    assert!(script.contains("type ipv4_addr\n"));
    assert!(script.contains("192.0.2.10"));
    assert!(script.contains("198.51.100.0/24"));
    assert!(script.contains("192.0.2.30"));
    assert!(script.contains("set snm_threat_ipv6"));
    assert!(script.contains("2001:db8::10"));
    assert!(script.contains("2001:db8:1::/48"));
    assert!(script.contains("2001:db8::30"));
    assert!(script.contains("type ipv4_addr . inet_service"));
    assert!(script.contains("192.0.2.20 . 443"));
    assert!(script.contains("type ipv6_addr . inet_service"));
    assert!(script.contains("2001:db8::20 . 8443"));
    // Threat drops queue to the bounded per-direction attribution
    // workers; with no listener bound the kernel drops queued packets,
    // so enforcement stays fail-closed.
    assert!(script.contains(&format!(
        "ip daddr @snm_threat_ipv4 counter queue num {THREAT_OUTPUT_QUEUE_NUM}"
    )));
    assert!(script.contains(&format!(
        "ip6 daddr @snm_threat_ipv6 counter queue num {THREAT_OUTPUT_QUEUE_NUM}"
    )));
    assert!(script.contains(&format!(
        "meta l4proto tcp ip daddr . tcp dport @snm_threat_ipv4_port counter queue num {THREAT_OUTPUT_QUEUE_NUM}"
    )));
    assert!(script.contains(&format!(
        "meta l4proto udp ip6 daddr . udp dport @snm_threat_ipv6_port counter queue num {THREAT_OUTPUT_QUEUE_NUM}"
    )));
    assert!(script.contains(&format!(
        "ip saddr @snm_threat_ipv4 counter queue num {THREAT_INPUT_QUEUE_NUM}"
    )));
    assert!(script.contains(&format!(
        "ip6 saddr @snm_threat_ipv6 counter queue num {THREAT_INPUT_QUEUE_NUM}"
    )));
    assert!(script.contains(&format!(
        "tcp sport @snm_threat_ipv4_port counter queue num {THREAT_INPUT_QUEUE_NUM}"
    )));
    assert!(!script.contains("@snm_threat_ipv4 counter drop"));
    let threat_pos = script.find("ip daddr @snm_threat_ipv4").unwrap();
    let user_pos = script
        .find(&firewall_rule_counter_tag("ordinary"))
        .expect("ordinary user rule should be rendered");
    assert!(
        threat_pos < user_pos,
        "threat drop should precede ordinary user rules"
    );
    let high_pos = script
        .find(&firewall_rule_counter_tag("high-exception"))
        .expect("high-priority user exception should be rendered");
    assert!(
        high_pos < threat_pos,
        "high-priority user exceptions should precede threat drops"
    );

    let disabled = ThreatFirewallConfig {
        enabled: false,
        ..threat
    };
    let script = render_nftables_script_request(NftRenderRequest {
        table: LINUX_NFT_TABLE,
        input_policy: FirewallInputPolicy::AllowAll,
        prompt_fail_open: true,
        threat: Some(&disabled),
        ..Default::default()
    })
    .unwrap();
    assert!(!script.contains("snm_threat_ipv4"));
}

#[test]
fn numeric_threat_indicators_are_enforced_in_forward_chain_without_host_exceptions() {
    let threat = ThreatFirewallConfig {
        enabled: true,
        revision: 8,
        ips: vec!["192.0.2.10".into(), "2001:db8::10".into()],
        ipports: vec!["192.0.2.20:443".into()],
        ..Default::default()
    };
    let render = |forwarding: &FirewallForwardingConfig| {
        render_nftables_script_request(NftRenderRequest {
            table: LINUX_NFT_TABLE,
            input_policy: FirewallInputPolicy::AllowAll,
            prompt_fail_open: true,
            forwarding: Some(forwarding),
            threat: Some(&threat),
            ..Default::default()
        })
        .unwrap()
    };
    fn chain_section<'a>(script: &'a str, name: &str) -> &'a str {
        let start = script
            .find(&format!("  chain {name} {{"))
            .unwrap_or_else(|| panic!("chain {name}"));
        let rest = &script[start..];
        let end = rest.find("\n  }\n").expect("chain end") + "\n  }\n".len();
        &rest[..end]
    }

    // Routed threat enforcement does not depend on enabling the separate
    // forwarding accounting/policy feature, but that feature's terminal
    // policy must not become active merely because threat sets exist.
    let script = render(&FirewallForwardingConfig::default());
    let forward = chain_section(&script, "forward");
    assert!(forward.contains("counter jump snm_threat_forward"));
    let threat_forward = chain_section(&script, "snm_threat_forward");
    assert!(threat_forward.contains(&format!(
        "ip daddr @snm_threat_ipv4 counter queue num {THREAT_FORWARD_QUEUE_NUM}"
    )));
    assert!(threat_forward.contains(&format!(
        "ip6 daddr @snm_threat_ipv6 counter queue num {THREAT_FORWARD_QUEUE_NUM}"
    )));
    assert!(threat_forward.contains(&format!(
        "tcp dport @snm_threat_ipv4_port counter queue num {THREAT_FORWARD_QUEUE_NUM}"
    )));
    assert!(!forward.lines().any(|line| line == "    counter drop"));
    assert!(!forward.lines().any(|line| line == "    counter reject"));
    assert!(!threat_forward.lines().any(|line| line.contains("return")));

    let forwarding = FirewallForwardingConfig {
        enabled: true,
        policy: ForwardingPolicy::Drop,
        zones: vec![snm_core::ForwardingZone {
            id: "lan".into(),
            name: "LAN".into(),
            enabled: true,
            interfaces: vec!["eth0".into()],
            note: String::new(),
        }],
        device_rules: Vec::new(),
    };
    let script = render(&forwarding);
    let forward = chain_section(&script, "forward");
    let zone_pos = forward.find("iifname \"eth0\" counter").unwrap();
    let threat_pos = forward.find("counter jump snm_threat_forward").unwrap();
    let icmp_pos = forward.find("meta l4proto ipv6-icmp accept").unwrap();
    let policy_byte_pos = forward.find("\n    counter drop\n").unwrap();
    assert!(zone_pos < threat_pos);
    assert!(threat_pos < icmp_pos);
    assert!(icmp_pos < policy_byte_pos);
}

#[test]
fn routed_threat_forward_exceptions_return_before_drops_and_keep_the_policy_tail() {
    let threat = ThreatFirewallConfig {
        enabled: true,
        revision: 9,
        ips: vec!["203.0.113.20".into()],
        ipports: vec!["203.0.113.30:443".into()],
        forward_exceptions: vec![
            "192.0.2.10".into(),
            "10.9.0.0/16 | if=lan0".into(),
            "2001:db8:9::/48 | if=uplink | mac=02:00:00:00:00:09".into(),
            "198.51.100.0/24 | mac=02:00:00:00:00:08".into(),
        ],
        ..Default::default()
    };
    let forwarding = FirewallForwardingConfig {
        enabled: true,
        policy: ForwardingPolicy::Drop,
        zones: vec![snm_core::ForwardingZone {
            id: "lan".into(),
            name: "LAN".into(),
            enabled: true,
            interfaces: vec!["eth0".into()],
            note: String::new(),
        }],
        device_rules: Vec::new(),
    };
    let script = render_nftables_script_request(NftRenderRequest {
        table: LINUX_NFT_TABLE,
        input_policy: FirewallInputPolicy::AllowAll,
        prompt_fail_open: true,
        forwarding: Some(&forwarding),
        threat: Some(&threat),
        ..Default::default()
    })
    .unwrap();
    let start = script
        .find("  chain snm_threat_forward {")
        .expect("threat forward chain");
    let rest = &script[start..];
    let end = rest.find("\n  }\n").expect("chain end") + "\n  }\n".len();
    let chain = &rest[..end];
    // Exception `return` rules resume the forward base chain after the
    // jump, so they skip only the threat drops and never bypass the
    // configured forwarding Drop policy tail.
    let last_exception = chain
        .rfind("counter return")
        .expect("at least one routed exception");
    let first_drop = chain
        .find(&format!("queue num {THREAT_FORWARD_QUEUE_NUM}"))
        .expect("threat forward drop");
    assert!(last_exception < first_drop);
    for expected in [
        "    ip saddr 192.0.2.10 counter return",
        "    meta iifname \"lan0\" ip saddr 10.9.0.0/16 counter return",
        "    meta iifname \"uplink\" ether saddr 02:00:00:00:00:09 ip6 saddr 2001:db8:9::/48 counter return",
        "    ether saddr 02:00:00:00:00:08 ip saddr 198.51.100.0/24 counter return",
    ] {
        assert!(chain.contains(expected), "missing {expected:?}:\n{chain}");
    }
    assert!(!chain.contains("accept"));
    assert!(!chain.contains(" drop\n"));

    // Local outbound/inbound threat enforcement is unaffected by routed
    // exceptions: no exception addresses appear outside the jumped chain.
    let output_start = script.find("  chain output {").expect("output chain");
    let output_rest = &script[output_start..];
    let output_end = output_rest.find("\n  }\n").expect("output chain end") + "\n  }\n".len();
    let output = &output_rest[..output_end];
    assert!(output.contains(&format!(
        "ip daddr @snm_threat_ipv4 counter queue num {THREAT_OUTPUT_QUEUE_NUM}"
    )));
    assert!(!output.contains("192.0.2.10"));
    assert!(!output.contains("counter return"));

    // Invalid exception entries are rejected at render validation.
    let invalid = ThreatFirewallConfig {
        forward_exceptions: vec!["192.0.2.10/24".into()],
        ..threat
    };
    assert!(
        render_nftables_script_request(NftRenderRequest {
            table: LINUX_NFT_TABLE,
            input_policy: FirewallInputPolicy::AllowAll,
            prompt_fail_open: true,
            forwarding: Some(&forwarding),
            threat: Some(&invalid),
            ..Default::default()
        })
        .is_err()
    );
}

#[test]
fn malformed_or_oversized_threat_snapshots_are_rejected() {
    let mut malformed = ThreatFirewallConfig {
        enabled: true,
        ipports: vec!["2001:db8::1:443".into()],
        ..Default::default()
    };
    assert!(
        render_nftables_script_request(NftRenderRequest {
            table: LINUX_NFT_TABLE,
            input_policy: FirewallInputPolicy::AllowAll,
            prompt_fail_open: true,
            threat: Some(&malformed),
            ..Default::default()
        })
        .is_err()
    );
    malformed.ipports.clear();
    malformed.ips = vec!["192.0.2.1".into(); snm_core::MAX_THREAT_FIREWALL_INDICATORS + 1];
    assert!(malformed.validate().is_err());
}

fn dns_bypass_render_request(
    enabled: bool,
    local_dns_ready: bool,
    exceptions: &[&str],
    upstreams: &[snm_core::EssentialDnsUpstream],
) -> Result<String, String> {
    let config = snm_core::DnsBypassConfig {
        enabled,
        block_public_doh: true,
        exceptions: exceptions
            .iter()
            .map(|value| (*value).to_string())
            .collect(),
    };
    render_nftables_script_request(NftRenderRequest {
        table: LINUX_NFT_TABLE,
        input_policy: FirewallInputPolicy::AllowAll,
        prompt_fail_open: true,
        mode: FirewallMode::SilentAllow,
        essential_dns_upstreams: upstreams,
        dns_bypass: Some(&config),
        dns_bypass_local_dns_ready: local_dns_ready,
        ..Default::default()
    })
}

#[test]
fn dns_bypass_rules_render_only_while_enabled_and_local_dns_is_verified() {
    // The stored opt-in alone never renders rejects: they are installed
    // only while the daemon resolver provably owns system DNS, so the
    // feature can never lock clients out of name resolution.
    for (enabled, ready) in [(false, false), (false, true), (true, false)] {
        let script = dns_bypass_render_request(enabled, ready, &["192.0.3.0/24"], &[]).unwrap();
        assert!(
            !script.contains("dport { 53, 853 }"),
            "enabled={enabled} ready={ready} must not render bypass rules:\n{script}"
        );
        assert!(!script.contains("snm_doh_ipv4"));
        assert!(!script.contains("0x53444e53"));
    }
    let enforced = dns_bypass_render_request(true, true, &["192.0.3.0/24"], &[]).unwrap();
    assert!(enforced.contains("    tcp dport { 53, 853 } counter reject"));
    assert!(enforced.contains("    udp dport { 53, 853 } counter reject"));
    assert!(enforced.contains("meta mark 0x53444e53 counter accept"));
    assert!(enforced.contains("set snm_doh_ipv4"));
    assert!(enforced.contains("set snm_doh_ipv6"));
    assert!(enforced.contains("ip daddr @snm_doh_ipv4 tcp dport 443 counter reject"));
    assert!(enforced.contains("ip6 daddr @snm_doh_ipv6 udp dport 443 counter reject"));
    // Dedicated resolver destinations are aggregated, never arbitrary
    // websites sharing the provider's other address space.
    assert!(enforced.contains("1.1.1.1"));
    assert!(!enforced.contains("1.1.1.0/24\n"));
}

#[test]
fn dns_bypass_accepts_precede_rejects_and_suppress_upstream_port_accepts() {
    let upstreams = vec![
        snm_core::EssentialDnsUpstream {
            address: std::net::SocketAddr::from(([192, 0, 2, 9], 53)),
            protocol: "tcp_udp".into(),
        },
        snm_core::EssentialDnsUpstream {
            address: std::net::SocketAddr::from(([192, 0, 2, 10], 443)),
            protocol: "tcp".into(),
        },
    ];
    let script =
        dns_bypass_render_request(true, true, &["192.0.3.0/24", "fd00:9::/64"], &upstreams)
            .unwrap();
    // Port-53/853 upstream destination accepts are suppressed while
    // enforcement is active — the daemon's own sockets are exempted via
    // the packet mark instead. Other upstream ports stay accepted.
    assert!(!script.contains("192.0.2.9 tcp dport 53 counter accept"));
    assert!(!script.contains("192.0.2.9 udp dport 53 counter accept"));
    assert!(script.contains("ip daddr 192.0.2.10 tcp dport 443 counter accept"));

    let mark_accept = script.find("meta mark 0x53444e53 counter accept").unwrap();
    let v4_exception = script
        .find("    ip daddr 192.0.3.0/24 tcp dport { 53, 853 } counter accept")
        .unwrap();
    let v6_exception = script
        .find("    ip6 daddr fd00:9::/64 udp dport { 53, 853 } counter accept")
        .unwrap();
    let doh_reject = script.find("ip daddr @snm_doh_ipv4").unwrap();
    let blanket_reject = script
        .find("    tcp dport { 53, 853 } counter reject")
        .unwrap();
    assert!(mark_accept < v4_exception);
    assert!(v4_exception < doh_reject);
    assert!(v6_exception < blanket_reject);
    assert!(doh_reject < blanket_reject);

    // Bypass rules precede normal-priority user rules and the terminal
    // verdict so they cannot be shadowed by broad allows.
    let normal_rule = FirewallRule {
        id: "allow-all".into(),
        enabled: true,
        action: RuleAction::Allow,
        direction: RuleDirection::Outbound,
        ..Default::default()
    };
    let config = snm_core::DnsBypassConfig {
        enabled: true,
        ..Default::default()
    };
    let script = render_nftables_script_request(NftRenderRequest {
        table: LINUX_NFT_TABLE,
        rules: std::slice::from_ref(&normal_rule),
        input_policy: FirewallInputPolicy::AllowAll,
        prompt_fail_open: true,
        mode: FirewallMode::SilentDeny,
        dns_bypass: Some(&config),
        dns_bypass_local_dns_ready: true,
        ..Default::default()
    })
    .unwrap();
    let blanket_reject = script
        .find("    tcp dport { 53, 853 } counter reject")
        .unwrap();
    let normal_allow = script.find("    counter accept").unwrap();
    let fallback = script.find("queue num 101").unwrap();
    assert!(blanket_reject < normal_allow && normal_allow < fallback);
}

#[test]
fn dns_bypass_rejects_invalid_and_unbounded_exceptions() {
    for value in ["not-an-address", "0.0.0.0/0", "::/0", "192.0.2.1/24"] {
        assert!(
            dns_bypass_render_request(true, true, &[value], &[]).is_err(),
            "exception {value:?} must be rejected"
        );
    }
    // More than the documented bound is refused as well.
    let config = snm_core::DnsBypassConfig {
        enabled: true,
        exceptions: (0..=snm_core::MAX_DNS_BYPASS_EXCEPTIONS)
            .map(|n| format!("192.0.2.{n}"))
            .collect(),
        ..Default::default()
    };
    assert!(config.validate().is_err());
}

#[test]
fn dns_bypass_netns_rules_refuse_unmarked_dns_and_exempt_marked_traffic() {
    if std::env::var_os("SNM_FW_DNS_BYPASS_NETNS_INNER").is_some() {
        dns_bypass_netns_inner();
        return;
    }
    let probe = std::process::Command::new("unshare")
        .args(["-Urn", "true"])
        .status();
    if !probe.is_ok_and(|status| status.success()) {
        eprintln!("skipping DNS-bypass namespace test: user/network namespaces unavailable");
        return;
    }
    let upstreams = [snm_core::EssentialDnsUpstream {
        address: std::net::SocketAddr::from(([192, 0, 2, 9], 53)),
        protocol: "tcp_udp".into(),
    }];
    let rendered = dns_bypass_render_request(true, true, &["192.0.3.0/24"], &upstreams).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let script_path = dir.path().join("bypass.nft");
    std::fs::write(&script_path, rendered).unwrap();
    // Re-execute this test inside a fresh user+network namespace so the
    // probes can create real sockets with CAP_NET_ADMIN.
    let status = std::process::Command::new("unshare")
        .arg("-Urn")
        .arg(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "tests::dns_bypass_netns_rules_refuse_unmarked_dns_and_exempt_marked_traffic",
            "--test-threads=1",
        ])
        .env("SNM_FW_DNS_BYPASS_NETNS_INNER", &script_path)
        .status()
        .unwrap();
    assert!(status.success(), "inner DNS-bypass namespace test failed");
}

fn dns_bypass_netns_inner() {
    let script_path = std::env::var_os("SNM_FW_DNS_BYPASS_NETNS_INNER").unwrap();
    let run = |program: &str, args: &[&str]| {
        let output = std::process::Command::new(program)
            .args(args)
            .output()
            .unwrap_or_else(|err| panic!("failed to run {program}: {err}"));
        assert!(
            output.status.success(),
            "{program} {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output
    };
    run("ip", &["link", "set", "lo", "up"]);
    run("ip", &["link", "add", "dummydb0", "type", "dummy"]);
    for address in ["192.0.2.1/24", "192.0.3.1/24", "192.0.4.1/24"] {
        run("ip", &["addr", "add", address, "dev", "dummydb0"]);
    }
    run("ip", &["link", "set", "dummydb0", "up"]);
    // Cloudflare's DoH endpoint must route inside the namespace so the
    // reject is what terminates the connect, not a missing route.
    run("ip", &["route", "add", "1.1.1.0/24", "dev", "dummydb0"]);
    run("nft", &["-f", script_path.to_str().unwrap()]);

    // A refused connection fails fast through the ICMP/RST reject; an
    // accepted-but-unreachable probe burns the full connect timeout.
    let refused = |addr: std::net::SocketAddr| -> bool {
        let started = std::time::Instant::now();
        std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(1500)).is_err()
            && started.elapsed() < std::time::Duration::from_secs(1)
    };
    for addr in [
        std::net::SocketAddr::from(([192, 0, 2, 2], 53)),
        std::net::SocketAddr::from(([192, 0, 2, 2], 853)),
        // The bundled well-known DoH endpoint set rejects port 443.
        std::net::SocketAddr::from(([1, 1, 1, 1], 443)),
    ] {
        assert!(refused(addr), "{addr} must be refused promptly");
    }
    // Plain HTTPS to a non-DoH destination and the configured port-53
    // exception stay reachable (ARP/connect timeout, not a reject).
    for addr in [
        std::net::SocketAddr::from(([192, 0, 2, 2], 443)),
        std::net::SocketAddr::from(([192, 0, 3, 7], 53)),
    ] {
        assert!(!refused(addr), "{addr} must not be refused");
    }
    // The daemon-side upstream accept for port 53 was suppressed, so the
    // same destination is refused for unmarked clients too.
    assert!(refused(std::net::SocketAddr::from(([192, 0, 2, 9], 53))));

    // A UDP client probe increments the blanket UDP reject counter.
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    socket.connect("192.0.2.2:53").unwrap();
    let _ = socket.send(b"dns-bypass-probe");
    let chain = run("nft", &["list", "chain", "inet", "spacenetmon", "output"]);
    let chain_text = String::from_utf8_lossy(&chain.stdout);
    let udp_line = chain_text
        .lines()
        .find(|line| line.contains("udp dport { 53, 853 }"))
        .expect("udp reject rule");
    assert!(
        !udp_line.contains("packets 0 "),
        "udp reject counter did not count the probe: {udp_line}"
    );

    // Packets carrying the daemon resolver's upstream mark bypass the
    // rejects entirely (the mark is what keeps daemon upstreams alive).
    run("nft", &["add", "table", "inet", "bypassmark"]);
    run(
        "nft",
        &[
            "add",
            "chain",
            "inet",
            "bypassmark",
            "markset",
            "{ type filter hook output priority filter - 1; policy accept; }",
        ],
    );
    run(
        "nft",
        &[
            "add",
            "rule",
            "inet",
            "bypassmark",
            "markset",
            "ip",
            "daddr",
            "192.0.4.0/24",
            "meta",
            "mark",
            "set",
            "0x53444e53",
        ],
    );
    assert!(!refused(std::net::SocketAddr::from(([192, 0, 4, 7], 53))));

    // Clearing the owned table removes every DNS-bypass artifact.
    LinuxNftablesFirewall::default().clear_all().unwrap();
    assert!(!refused(std::net::SocketAddr::from(([192, 0, 2, 2], 53))));
    let missing = std::process::Command::new("nft")
        .args(["list", "table", "inet", "spacenetmon"])
        .output()
        .unwrap();
    assert!(!missing.status.success());
}

fn test_device_rule(id: &str) -> snm_core::ForwardedDeviceRule {
    snm_core::ForwardedDeviceRule {
        id: id.into(),
        device_ref: format!("device-{id}"),
        label: format!("Device {id}"),
        device_mac: Some("3c:22:fb:11:22:33".into()),
        device_ips: vec!["192.0.2.10".into(), "2001:db8:1::10".into()],
        match_by: snm_core::ForwardedDeviceMatchBy::Mac,
        direction: snm_core::ForwardedDeviceRuleDirection::Both,
        action: snm_core::ForwardedDeviceRuleAction::Drop,
        destination: Some("198.51.100.0/24".into()),
        protocol: Some("tcp".into()),
        remote_ports: vec![snm_core::PortRange {
            start: 443,
            end: 444,
        }],
        interface: Some("lan0".into()),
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
fn forwarded_device_mac_rule_renders_source_mac_and_destination_sets() {
    let lines = render_forwarded_device_rule_lines(&test_device_rule("rule1"), &[]).unwrap();
    let text = lines.join("");
    assert!(
        text.contains("iifname \"lan0\" ether saddr 3c:22:fb:11:22:33"),
        "{text}"
    );
    assert!(text.contains("ip daddr @snm_dev4_rule1"), "{text}");
    assert!(!text.contains("ip6 daddr @snm_dev6_rule1"), "{text}");
    // For traffic towards the device, port scope intentionally describes
    // the remote source endpoint, not the device itself.
    assert!(text.contains("tcp sport 443-444"), "{text}");
    assert!(text.contains("tcp dport 443-444"), "{text}");
    let tag = forwarded_device_rule_counter_tag("rule1");
    assert!(text.contains(&format!("snm-rule-v1-{tag}")), "{text}");

    // The IPv6 destination-set line is omitted for an IPv4-only scope;
    // with no remote scope both per-rule address-set families render.
    assert!(
        !lines.iter().any(|line| {
            line.contains("ip6 daddr @snm_dev6_rule1") && line.contains("198.51.100.0/24")
        }),
        "{text}"
    );
    let mut unscoped = test_device_rule("rule1");
    unscoped.destination = None;
    let unscoped_text = render_forwarded_device_rule_lines(&unscoped, &[])
        .unwrap()
        .join("");
    assert!(
        unscoped_text.contains("ip6 daddr @snm_dev6_rule1"),
        "{unscoped_text}"
    );
}

#[test]
fn forwarded_device_ip_rule_renders_each_snapshot_address() {
    let mut rule = test_device_rule("iprule");
    rule.match_by = snm_core::ForwardedDeviceMatchBy::Ip;
    rule.direction = snm_core::ForwardedDeviceRuleDirection::From;
    rule.destination = None;
    rule.protocol = Some("icmp".into());
    rule.remote_ports.clear();
    let lines = render_forwarded_device_rule_lines(&rule, &[]).unwrap();
    let v4 = lines
        .iter()
        .find(|line| line.contains("ip saddr 192.0.2.10"))
        .expect("missing IPv4 line");
    let v6 = lines
        .iter()
        .find(|line| line.contains("ip6 saddr 2001:db8:1::10"))
        .expect("missing IPv6 line");
    assert!(v4.contains("meta l4proto icmp "), "{v4}");
    assert!(v6.contains("meta l4proto ipv6-icmp "), "{v6}");
}

#[test]
fn forwarding_script_defines_empty_neighbour_sets_and_ordered_rules() {
    let mut first = test_device_rule("first");
    first.destination = None;
    first.protocol = None;
    first.remote_ports.clear();
    let mut second = test_device_rule("second");
    second.match_by = snm_core::ForwardedDeviceMatchBy::Ip;
    let forwarding = FirewallForwardingConfig {
        enabled: true,
        policy: ForwardingPolicy::Drop,
        zones: Vec::new(),
        device_rules: vec![first, second],
    };
    let script = render_nftables_script_request(NftRenderRequest {
        table: LINUX_NFT_TABLE,
        rules: &[],
        input_policy: snm_core::FirewallInputPolicy::AllowAll,
        inbound_services: &[],
        forwarding: Some(&forwarding),
        ..Default::default()
    })
    .unwrap();
    assert!(
        script.contains("set snm_dev4_first {\n    type ipv4_addr\n  }"),
        "{script}"
    );
    assert!(!script.contains("elements ="), "{script}");
    let first_pos = script.find("ether saddr 3c:22:fb:11:22:33").unwrap();
    let second_pos = script.find("ip saddr 192.0.2.10").unwrap();
    let policy_pos = script.rfind("counter drop").unwrap();
    assert!(
        first_pos < second_pos && second_pos < policy_pos,
        "{script}"
    );
}

#[test]
fn forwarded_device_set_update_script_flushes_without_reloading_chain() {
    let mut updates = std::collections::BTreeMap::new();
    updates.insert(
        "snm_dev4_rule".to_string(),
        std::collections::BTreeSet::from([
            "192.0.2.10".parse::<IpAddr>().unwrap(),
            "192.0.2.11".parse::<IpAddr>().unwrap(),
        ]),
    );
    updates.insert(
        "snm_dev6_rule".to_string(),
        std::collections::BTreeSet::new(),
    );
    let script =
        render_forwarded_device_address_set_update_script("spacenetmon", &updates).unwrap();
    assert!(
        script.contains("flush set inet spacenetmon snm_dev4_rule"),
        "{script}"
    );
    assert!(
        script.contains("add element inet spacenetmon snm_dev4_rule { 192.0.2.10, 192.0.2.11 }"),
        "{script}"
    );
    assert!(
        script.contains("flush set inet spacenetmon snm_dev6_rule"),
        "{script}"
    );
    assert!(!script.contains("chain forward"), "{script}");
}

#[test]
#[ignore = "release-build PF11 performance measurement"]
fn pf11_release_performance_firewall_render_workload() {
    let rules = (0..128u32)
        .map(|index| {
            let remote_host = match index % 4 {
                0 => Some(format!("198.51.100.{}", index % 250 + 1)),
                1 => Some(format!("2001:db8::{index:x}")),
                2 => Some("192.0.2.0/24".to_string()),
                _ => None,
            };
            FirewallRule {
                id: format!("pf11-rule-{index}"),
                enabled: true,
                action: match index % 3 {
                    0 => RuleAction::Block,
                    1 => RuleAction::Allow,
                    _ => RuleAction::Reject,
                },
                direction: match index % 5 {
                    0 => RuleDirection::Both,
                    1 | 3 => RuleDirection::Inbound,
                    _ => RuleDirection::Outbound,
                },
                remote_host,
                remote_ports: vec![
                    snm_core::PortRange::single(443),
                    snm_core::PortRange {
                        start: 10_000 + (index as u16 % 128),
                        end: 10_000 + (index as u16 % 128) + 3,
                    },
                ],
                protocol: Some(
                    if index.is_multiple_of(2) {
                        "tcp"
                    } else {
                        "udp"
                    }
                    .into(),
                ),
                priority: if index.is_multiple_of(7) {
                    RulePriority::High
                } else {
                    RulePriority::Normal
                },
                group: if index.is_multiple_of(7) {
                    "Essentials".into()
                } else {
                    "User rules".into()
                },
                ..Default::default()
            }
        })
        .collect::<Vec<_>>();
    let threat = ThreatFirewallConfig {
        enabled: true,
        revision: 1,
        ips: (0..256u32).map(|index| format!("10.0.0.{index}")).collect(),
        cidrs: (0..64u32)
            .map(|index| format!("10.{}.0.0/16", index + 1))
            .collect(),
        ipports: (0..64u32)
            .map(|index| format!("203.0.113.{}:443", index + 1))
            .collect(),
        ..Default::default()
    };
    let iterations = 200usize;
    let started = std::time::Instant::now();
    let mut checksum = 0u64;
    let mut rendered_bytes = 0usize;
    for _ in 0..iterations {
        let script = render_nftables_script_request(NftRenderRequest {
            table: LINUX_NFT_TABLE,
            rules: &rules,
            input_policy: FirewallInputPolicy::Drop,
            inbound_services: &[],
            threat: Some(&threat),
            ..Default::default()
        })
        .expect("synthetic firewall workload renders");
        rendered_bytes = script.len();
        checksum = checksum
            .rotate_left(1)
            .wrapping_add(script.len() as u64)
            .wrapping_add(u64::from(*script.as_bytes().first().unwrap_or(&0)))
            .wrapping_add(u64::from(*script.as_bytes().last().unwrap_or(&0)));
    }
    let elapsed = started.elapsed();
    assert_ne!(checksum, 0);
    assert!(rendered_bytes > 1024);
    eprintln!(
        "pf11-benchmark workload=firewall-render iterations={} total_ms={:.3} mean_us={:.3} rendered_bytes={} checksum={}",
        iterations,
        elapsed.as_secs_f64() * 1000.0,
        elapsed.as_secs_f64() * 1_000_000.0 / iterations as f64,
        rendered_bytes,
        checksum
    );
}

#[test]
fn linux_backend_default_status_and_name_are_explicit() {
    let fw = LinuxNftablesFirewall::default();
    assert_eq!(fw.table, LINUX_NFT_TABLE);
    assert!(!fw.active);
    let status = fw.status();
    assert!(!status.active);
    assert_eq!(status.backend, "linux-nftables");
    assert_eq!(status.detail, "own table inet spacenetmon");
    assert_eq!(FirewallBackend::backend_name(&fw), "linux-nftables");
}

#[test]
fn malformed_cidr_parts_are_rejected_with_precise_errors() {
    assert!(
        parse_ip_or_cidr("bad/24")
            .unwrap_err()
            .contains("unsupported address or CIDR")
    );
    assert!(
        parse_ip_or_cidr("192.0.2.1/not-a-number")
            .unwrap_err()
            .contains("invalid CIDR length")
    );
    assert!(
        parse_ip_or_cidr("192.0.2.1/33")
            .unwrap_err()
            .contains("invalid CIDR length")
    );
}

#[test]
fn hostname_destination_clause_fails_closed_until_dns_correlation() {
    let rule = FirewallRule {
        remote_host: Some("www.example.test".into()),
        ..Default::default()
    };
    let error = destination_clause(&rule).unwrap_err();
    assert!(
        error.contains("destination hostnames are correlated through DNS"),
        "{error}"
    );
}

#[test]
fn duplicate_legacy_single_port_is_not_rendered_twice() {
    let rule = FirewallRule {
        remote_port: Some(443),
        remote_ports: vec![snm_core::PortRange::single(443)],
        protocol: Some("tcp".into()),
        ..Default::default()
    };
    let clause = protocol_clause(&rule).unwrap();
    assert_eq!(clause.matches("443").count(), 1, "{clause}");
}

#[test]
fn lan_and_localhost_destinations_expand_to_explicit_networks() {
    let lan = FirewallRule {
        remote_host: Some("lan".into()),
        ..Default::default()
    };
    let localhost = FirewallRule {
        remote_host: Some("localhost.".into()),
        ..Default::default()
    };
    let rules = [&lan, &localhost];
    let expanded = expand_destination_rules(&rules, &Default::default()).unwrap();
    assert_eq!(expanded.len(), 8);
    assert!(
        expanded
            .iter()
            .any(|rule| rule.remote_host.as_deref() == Some("192.168.0.0/16"))
    );
    assert!(
        expanded
            .iter()
            .any(|rule| rule.remote_host.as_deref() == Some("127.0.0.1"))
    );
    assert!(
        expanded
            .iter()
            .any(|rule| rule.remote_host.as_deref() == Some("::1"))
    );
}

#[test]
fn local_user_names_resolve_through_passwd_and_missing_users_fail() {
    assert_eq!(resolve_user_uid("0").unwrap(), 0);
    assert_eq!(resolve_user_uid("root").unwrap(), 0);
    let error = resolve_user_uid("snm-missing-test-user").unwrap_err();
    assert!(error.contains("was not found"), "{error}");
}

#[test]
fn forwarded_device_zone_interfaces_are_expanded_and_missing_zones_fail() {
    let zone = snm_core::ForwardingZone {
        id: "lan".into(),
        name: "LAN".into(),
        enabled: true,
        interfaces: vec!["lan0".into(), "lan1".into()],
        note: String::new(),
    };
    let mut rule = snm_core::ForwardedDeviceRule {
        id: "rule".into(),
        zone_id: Some("lan".into()),
        ..Default::default()
    };
    let expr = forwarded_device_interface_expr(&rule, &[zone], false).unwrap();
    assert_eq!(expr, "iifname { \"lan0\", \"lan1\" } ");
    rule.zone_id = Some("missing".into());
    let error = forwarded_device_interface_expr(&rule, &[], true).unwrap_err();
    assert!(error.contains("references missing zone"), "{error}");
}

#[test]
fn forwarded_device_port_ranges_render_as_one_bounded_set() {
    let expr = forwarded_device_port_expr(
        Some("tcp"),
        &[
            snm_core::PortRange::single(80),
            snm_core::PortRange {
                start: 1000,
                end: 1002,
            },
        ],
        false,
    )
    .unwrap();
    assert!(expr.contains("tcp dport { 80, 1000-1002 }"), "{expr}");
}

#[test]
fn forwarded_device_scope_rejects_malformed_destination_networks() {
    let error = forwarded_device_scope_expr(Some("not-a-network"), false).unwrap_err();
    assert!(
        error.contains("invalid forwarded-device rule destination"),
        "{error}"
    );
}

#[test]
fn nft_json_numbers_accept_decimal_strings_and_report_malformed_json() {
    assert_eq!(nft_json_u64(Some(&serde_json::json!("42"))), Some(42));
    assert!(
        parse_nft_json("not json", "fixture output")
            .unwrap_err()
            .contains("could not parse nftables JSON fixture output")
    );
    assert!(
        parse_nftables_rule_counters("not json")
            .unwrap_err()
            .contains("could not parse nftables JSON counter output")
    );
}

#[test]
fn nftables_rule_counter_parser_aggregates_counter_rows() {
    let input = serde_json::json!({
        "nftables": [
            {"rule": {
                "comment": format!("{}0123456789abcdef", FIREWALL_RULE_COUNTER_COMMENT_PREFIX),
                "expr": [{"counter": {"packets": "7", "bytes": "70"}}]
            }},
            {"rule": {
                "comment": "unrelated",
                "expr": [{"counter": {"packets": 99, "bytes": 990}}]
            }}
        ]
    })
    .to_string();
    let counters = parse_nftables_rule_counters(&input).unwrap();
    assert_eq!(counters.get("0123456789abcdef"), Some(&7));
    assert_eq!(counters.len(), 1);
}

#[test]
fn nftables_read_only_status_helpers_report_missing_table_or_tool_errors() {
    let error = read_nftables_rule_counters("snm_missing_test_table").unwrap_err();
    assert!(!error.is_empty());
    let error = read_nftables_forwarding_traffic(
        "snm_missing_test_table",
        &FirewallForwardingConfig::default(),
    )
    .unwrap_err();
    assert!(!error.is_empty());
    match read_unowned_nftables_ruleset() {
        Ok(text) => assert!(!text.is_empty()),
        Err(error) => assert!(!error.is_empty()),
    }
}

#[cfg(target_os = "linux")]
#[test]
fn forwarding_traffic_reader_combines_zone_and_talker_counters_in_stable_order() {
    let forwarding = FirewallForwardingConfig {
        enabled: true,
        policy: ForwardingPolicy::Accept,
        zones: vec![snm_core::ForwardingZone {
            id: "lan".into(),
            name: "LAN".into(),
            enabled: true,
            interfaces: vec!["eth0".into()],
            note: String::new(),
        }],
        device_rules: Vec::new(),
    };
    let ingress = forwarding_zone_counter_comment("lan", true);
    let egress = forwarding_zone_counter_comment("lan", false);
    let chain_json = format!(
        r#"{{"nftables":[{{"rule":{{"chain":"forward","comment":"{ingress}","expr":[{{"counter":{{"packets":11,"bytes":1100}}}}]}}}},{{"rule":{{"chain":"forward","comment":"{egress}","expr":[{{"counter":{{"packets":13,"bytes":1300}}}}]}}}}]}}"#
    );
    let set4_json = r#"{"nftables":[{"set":{"name":"snm_forward_talkers_ipv4","size":2,"elem":[{"elem":{"val":"192.0.2.11","expires":880,"counter":{"packets":7,"bytes":300}}},{"elem":{"val":"192.0.2.10","expires":879,"counter":{"packets":7,"bytes":300}}}],"stmt":[{"counter":null}]}}]}"#;
    let set6_json = r#"{"nftables":[{"set":{"name":"snm_forward_talkers_ipv6","size":1024,"elem":[{"elem":{"val":"2001:db8::10","expires":870,"counter":{"packets":5,"bytes":500}}}],"stmt":[{"counter":null}]}}]}"#;
    let invocations = std::cell::RefCell::new(Vec::new());
    let mut nft = |args: &[&str]| -> Result<String, String> {
        invocations.borrow_mut().push(args.join(" "));
        match args.get(2).copied() {
            Some("chain") => Ok(chain_json.clone()),
            Some("set") => match args.get(5).copied() {
                Some("snm_forward_talkers_ipv4") => Ok(set4_json.to_string()),
                Some("snm_forward_talkers_ipv6") => Ok(set6_json.to_string()),
                _ => Err(format!("unexpected nft set invocation: {}", args.join(" "))),
            },
            _ => Err(format!(
                "unexpected nft forwarding invocation: {}",
                args.join(" ")
            )),
        }
    };

    let status =
        read_nftables_forwarding_traffic_with_runner(LINUX_NFT_TABLE, &forwarding, &mut nft)
            .unwrap();
    assert_eq!(
        invocations.borrow().clone(),
        vec![
            "--json list chain inet spacenetmon forward".to_string(),
            "--json list set inet spacenetmon snm_forward_talkers_ipv4".to_string(),
            "--json list set inet spacenetmon snm_forward_talkers_ipv6".to_string(),
        ]
    );
    assert!(status.available);
    assert_eq!(status.zone_counters.len(), 1);
    assert_eq!(status.zone_counters[0].ingress_packets, 11);
    assert_eq!(status.zone_counters[0].ingress_bytes, 1100);
    assert_eq!(status.zone_counters[0].egress_packets, 13);
    assert_eq!(status.zone_counters[0].egress_bytes, 1300);
    assert_eq!(status.tracked_devices, 3);
    assert!(status.top_talker_set_full);
    assert_eq!(
        status
            .top_talkers
            .iter()
            .map(|talker| talker.address.as_str())
            .collect::<Vec<_>>(),
        vec!["2001:db8::10", "192.0.2.10", "192.0.2.11"]
    );
    assert_eq!(
        status.observed_device_keys,
        vec![
            "IPv4|192.0.2.10".to_string(),
            "IPv4|192.0.2.11".to_string(),
            "IPv6|2001:db8::10".to_string()
        ]
    );
}

#[cfg(target_os = "linux")]
#[test]
fn empty_forwarded_device_address_set_update_is_an_explicit_noop() {
    let updates = std::collections::BTreeMap::new();
    update_forwarded_device_address_sets(LINUX_NFT_TABLE, &updates).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn linux_clear_all_delegates_only_the_owned_table_clear() {
    let invocations = std::cell::RefCell::new(Vec::new());
    let mut nft = |args: &[&str]| -> Result<String, String> {
        invocations.borrow_mut().push(args.join(" "));
        if args.len() == 4
            && args[0] == "delete"
            && args[1] == "table"
            && args[2] == "inet"
            && args[3] == LINUX_NFT_TABLE
        {
            Ok(String::new())
        } else {
            Err(format!(
                "unexpected nft cleanup invocation: {}",
                args.join(" ")
            ))
        }
    };
    let mut fw = LinuxNftablesFirewall::default();
    fw.active = true;

    fw.clear_all_with_runner(&mut nft).unwrap();
    assert!(!fw.active);
    assert_eq!(
        invocations.borrow().clone(),
        vec!["delete table inet spacenetmon".to_string()]
    );
}

#[cfg(target_os = "linux")]
#[test]
fn linux_apply_rules_writes_the_rendered_ruleset_to_one_scoped_nft_file_invocation() {
    let invocations = std::cell::RefCell::new(Vec::new());
    let captured = std::cell::RefCell::new(None);
    let mut nft = |args: &[&str]| -> Result<String, String> {
        invocations.borrow_mut().push(args.join(" "));
        if args.len() == 2 && args[0] == "-f" {
            let rendered = std::fs::read_to_string(args[1])
                .map_err(|error| format!("cannot read captured nft script: {error}"))?;
            *captured.borrow_mut() = Some(rendered);
            Ok(String::new())
        } else {
            Err(format!(
                "unexpected nft apply invocation: {}",
                args.join(" ")
            ))
        }
    };

    let mut fw = LinuxNftablesFirewall::default();
    fw.apply_rules_with_runner(&[], &mut nft).unwrap();
    assert!(fw.active);
    assert_eq!(fw.status().backend, "linux-nftables");
    let recorded = invocations.borrow().clone();
    assert_eq!(recorded.len(), 1);
    assert!(recorded[0].starts_with("-f /"), "{recorded:?}");
    let rendered = captured.borrow().clone().unwrap();
    assert!(rendered.contains("destroy table inet spacenetmon"));
    assert!(rendered.contains("table inet spacenetmon"));
}
