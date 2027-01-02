use super::*;

fn disabled_test_manager() -> AdblockManager {
    let runtime = FilterRuntime::default();
    runtime.set_filtering_enabled(false);
    AdblockManager {
        runtime,
        enabled: false,
        resolver_config: DnsResolverConfig::default(),
        resolver: None,
        last_error: None,
        lists: Vec::new(),
        network_rule_count: 0,
        unsupported_lines: 0,
        lan_interface_valid: None,
        mapped_current_path: None,
        mapped_previous_path: None,
    }
}

fn replacement(list_id: u32, content: &str) -> AdblockListReplacement {
    AdblockListReplacement {
        list_id,
        name: format!("Test list {list_id}"),
        license: "test license".into(),
        category: String::new(),
        url: None,
        content: content.into(),
    }
}

#[test]
fn list_lifecycle_persists_metadata_and_drives_domain_decisions() {
    let (_guard, dir) = state::test_support::isolated_state_dir("adblock-list-lifecycle");
    let mut manager = disabled_test_manager();
    manager
        .replace_list(
            replacement(9, "blocked.example\n@@||allowed.example^\n"),
            state::local_cli_actor(),
        )
        .unwrap();
    let status = manager.status();
    assert_eq!(status.lists.len(), 1);
    assert_eq!(status.lists[0].list_id, 9);
    assert_eq!(status.lists[0].category, "Custom");
    assert_eq!(status.lists[0].domain_rules, 2);
    assert_eq!(
        manager.test_domain("www.blocked.example".into()).decision,
        "blocked"
    );
    assert_eq!(
        manager.test_domain("allowed.example".into()).decision,
        "allowed"
    );

    manager
        .set_list_enabled(9, false, state::local_cli_actor())
        .unwrap();
    assert_eq!(
        manager.test_domain("www.blocked.example".into()).decision,
        "forwarded"
    );
    assert!(!manager.status().lists[0].enabled);
    manager
        .set_list_enabled(9, true, state::local_cli_actor())
        .unwrap();
    assert_eq!(
        manager.test_domain("blocked.example".into()).decision,
        "blocked"
    );
    manager.remove_list(9, state::local_cli_actor()).unwrap();
    assert!(manager.status().lists.is_empty());
    assert!(state::adblock_lists().unwrap().is_empty());
    let error = manager
        .set_list_enabled(9, true, state::local_cli_actor())
        .unwrap_err();
    assert!(error.contains("does not exist"), "{error}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn list_replacement_rejects_insecure_empty_and_collapsing_updates() {
    let (_guard, dir) = state::test_support::isolated_state_dir("adblock-list-validation");
    let mut manager = disabled_test_manager();
    let mut insecure = replacement(1, "blocked.example\n");
    insecure.url = Some("http://example.test/list.txt".into());
    assert!(
        manager
            .replace_list(insecure, state::local_cli_actor())
            .unwrap_err()
            .contains("HTTPS")
    );
    assert!(
        manager
            .replace_list(
                replacement(1, "! only a comment\n"),
                state::local_cli_actor()
            )
            .unwrap_err()
            .contains("no supported entries")
    );

    manager
            .replace_list(
                replacement(
                    1,
                    "one.example\ntwo.example\nthree.example\nfour.example\nfive.example\nsix.example\n",
                ),
                state::local_cli_actor(),
            )
            .unwrap();
    let error = manager
        .replace_list(replacement(1, "one.example\n"), state::local_cli_actor())
        .unwrap_err();
    assert!(error.contains("shrank"), "{error}");
    assert_eq!(manager.status().lists[0].domain_rules, 6);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn personal_lists_pause_and_resolver_options_are_reported() {
    let (_guard, dir) = state::test_support::isolated_state_dir("adblock-options");
    let mut manager = disabled_test_manager();
    manager
        .set_personal_list(true, "allowed.example\n".into(), state::local_cli_actor())
        .unwrap();
    manager
        .set_personal_list(false, "blocked.example\n".into(), state::local_cli_actor())
        .unwrap();
    manager
        .set_paused_until(u64::MAX, state::local_cli_actor())
        .unwrap();
    assert_eq!(manager.status().paused_until_unix_ms, u64::MAX);
    manager
        .set_paused_until(0, state::local_cli_actor())
        .unwrap();
    manager
        .set_resolver_options(
            Some("nxdomain".into()),
            Some("blocked_only".into()),
            state::local_cli_actor(),
        )
        .unwrap();
    let status = manager.status();
    assert_eq!(status.blocked_answer, "Nxdomain");
    assert_eq!(status.query_log_mode, "BlockedOnly");
    assert_eq!(status.personal_allow_content, "allowed.example\n");
    assert_eq!(status.personal_block_content, "blocked.example\n");
    assert_eq!(
        manager.test_domain("blocked.example".into()).decision,
        "blocked"
    );
    assert_eq!(
        manager.test_domain("allowed.example".into()).decision,
        "allowed"
    );
    assert!(
        manager
            .set_resolver_options(Some("invalid".into()), None, state::local_cli_actor())
            .unwrap_err()
            .contains("unsupported blocked answer")
    );
    assert!(
        manager
            .set_resolver_options(None, Some("invalid".into()), state::local_cli_actor())
            .unwrap_err()
            .contains("unsupported query log mode")
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn disabled_dns_modes_persist_without_binding_resolver_or_claiming_system_dns() {
    let (_guard, dir) = state::test_support::isolated_state_dir("adblock-dns-disabled");
    let mut manager = disabled_test_manager();
    assert!(!manager.owns_system_dns());
    manager
        .set_enabled(false, state::local_cli_actor())
        .unwrap();
    manager
        .set_encrypted_dns_config(
            snm_core::EncryptedDnsConfig::default(),
            state::local_cli_actor(),
        )
        .unwrap();
    manager
        .set_lan_dns_config(snm_core::LanDnsConfig::default(), state::local_cli_actor())
        .unwrap();
    manager.recovery_disable().unwrap();
    assert!(!manager.resolver_running());
    assert!(manager.status().bound_addresses.is_empty());
    assert!(!manager.status().lan_dns.active);
    assert!(manager.status().lan_dns.detail.contains("LAN DNS is off"));
    assert!(
        manager
            .set_encrypted_captive_portal(true, state::local_cli_actor())
            .unwrap_err()
            .contains("encrypted DNS must be enabled")
    );
    assert_eq!(
        manager.test_encrypted_dns().unwrap_err(),
        "encrypted DNS is disabled"
    );
    manager.maintain_lan_dns();
    assert_eq!(manager.lan_interface_valid, None);
    let (revision, snapshot) = manager.dns_answer_snapshot();
    assert_eq!(revision, manager.dns_answer_revision());
    assert!(snapshot.is_empty());
    manager.set_dns_bypass_upstream_mark(0);
    let _ = manager.filter_runtime();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn threat_and_doh_indexes_have_explicit_blocking_origins() {
    let (_guard, dir) = state::test_support::isolated_state_dir("adblock-indexes");
    let mut manager = disabled_test_manager();
    manager.replace_threat_domains(&["threat.example".into()]);
    manager.replace_doh_bypass_domains(&["doh.example".into()]);
    let threat = manager.test_domain("sub.threat.example".into());
    assert_eq!(threat.decision, "blocked");
    assert_eq!(threat.list_id, Some(u32::MAX));
    assert_eq!(threat.origin.as_deref(), Some("ThreatIntel"));
    let doh = manager.test_domain("doh.example".into());
    assert_eq!(doh.decision, "blocked");
    assert_eq!(doh.list_id, Some(u32::MAX - 1));
    assert_eq!(doh.origin.as_deref(), Some("DnsBypass"));
    let invalid = manager.test_domain("not a domain".into());
    assert_eq!(invalid.decision, "invalid");
    assert_eq!(invalid.normalized_domain, None);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn mapped_cache_key_is_stable_and_input_sensitive() {
    let rule = |name: &str, line| DomainFilterRule {
        name: name.into(),
        kind: DomainPatternKind::DomainSuffix,
        action: FilterRuleAction::Block,
        origin: FilterRuleOrigin::Subscription,
        list_id: 1,
        line,
    };
    let rules = vec![rule("example.com", 1), rule("under_score.example", 2)];
    assert_eq!(
        adblock_rules_fingerprint(&rules),
        adblock_rules_fingerprint(&rules)
    );
    let mut changed = rules.clone();
    changed[1].name = "other.example".into();
    assert_ne!(
        adblock_rules_fingerprint(&rules),
        adblock_rules_fingerprint(&changed)
    );
}

#[test]
fn mapped_cache_reuses_only_matching_fingerprinted_artifacts() {
    let rules = vec![DomainFilterRule {
        name: "example.com".into(),
        kind: DomainPatternKind::DomainSuffix,
        action: FilterRuleAction::Block,
        origin: FilterRuleOrigin::Subscription,
        list_id: 1,
        line: 1,
    }];
    let fingerprint = adblock_rules_fingerprint(&rules);
    let directory =
        std::env::temp_dir().join(format!("snm-adblock-cache-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    let (_index, artifact) =
        CompiledDomainIndex::compile_mapped_with_fingerprint(&rules, &directory, fingerprint)
            .expect("compile cache artifact");
    assert_eq!(
        find_cached_mapped_index(&directory, fingerprint).map(|(_, path)| path),
        Some(artifact)
    );
    assert!(find_cached_mapped_index(&directory, fingerprint ^ 1).is_none());
    let _ = std::fs::remove_dir_all(&directory);
}
#[test]
fn load_uses_persisted_state_and_invalid_metadata_fallbacks() {
    let (_guard, dir) = state::test_support::isolated_state_dir("adblock-load-fallbacks");
    state::write_setting(ENABLED_KEY, "true").unwrap();
    state::write_setting(RESOLVER_CONFIG_KEY, "not-json").unwrap();
    state::replace_adblock_list(
        4,
        "not-json",
        "blocked.example
",
    )
    .unwrap();
    let manager = AdblockManager::load();
    assert!(manager.enabled);
    assert!(manager.resolver_config.upstreams.len() >= 2);
    assert_eq!(manager.lists.len(), 1);
    assert_eq!(manager.lists[0].name, "List 4");
    assert!(manager.lists[0].enabled);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn disabled_recovery_and_lan_status_are_explicit_noops() {
    let (_guard, dir) = state::test_support::isolated_state_dir("adblock-recovery-noop");
    let mut manager = disabled_test_manager();
    manager.ensure_system_dns();
    assert_eq!(manager.last_error, None);
    manager.resolver_config.lan_dns.enabled = true;
    let status = manager.lan_dns_status();
    assert!(!status.active);
    assert!(status.detail.contains("LAN DNS requires"), "{status:?}");
    manager.recovery_disable().unwrap();
    assert!(!manager.enabled);
    assert!(!manager.resolver_config.lan_dns.enabled);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn replacing_an_existing_list_without_category_preserves_the_previous_category() {
    let (_guard, dir) = state::test_support::isolated_state_dir("adblock-category-preserved");
    let mut manager = disabled_test_manager();
    manager
        .replace_list(replacement(4, "one.example\n"), state::local_cli_actor())
        .unwrap();
    manager.lists[0].category = "Operator category".into();
    state::update_adblock_list_metadata(4, &serde_json::to_string(&manager.lists[0]).unwrap())
        .unwrap();
    manager
        .replace_list(
            replacement(4, "one.example\ntwo.example\n"),
            state::local_cli_actor(),
        )
        .unwrap();
    assert_eq!(manager.status().lists[0].category, "Operator category");
    let _ = std::fs::remove_dir_all(dir);
}

fn dns_query_packet(id: u16, domain: &str) -> Vec<u8> {
    let mut packet = Vec::new();
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&0x0100u16.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    for label in domain.trim_end_matches('.').split('.') {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet
}

#[cfg(unix)]
#[test]
fn lan_dns_exact_listener_status_maintenance_and_query_attribution_are_explicit() {
    let Some((interface, address)) = state::test_support::first_private_ipv4_interface() else {
        return;
    };
    let Some(port) = state::test_support::unused_tcp_udp_port() else {
        return;
    };
    if std::net::UdpSocket::bind((address, port)).is_err()
        || std::net::TcpListener::bind((address, port)).is_err()
    {
        return;
    }
    let (_guard, dir) = state::test_support::isolated_state_dir("adblock-lan-dns-runtime");
    let mut manager = disabled_test_manager();
    manager.replace_threat_domains(&["lan-threat.example".to_string()]);
    manager.resolver_config.listen_port = port;
    manager.resolver_config.lan_dns = snm_core::LanDnsConfig {
        enabled: true,
        interface: interface.clone(),
        listen_address: address.to_string(),
        allowed_subnets: vec![format!("{address}/32")],
    };
    manager.start_resolver();
    assert!(
        manager.resolver.is_some(),
        "test resolver did not start: {:?}",
        manager.last_error
    );

    manager.maintain_lan_dns();
    assert_eq!(manager.lan_interface_valid, Some(true));
    let lan = manager.lan_dns_status();
    let desired = format!("{address}:{port}");
    assert!(
        lan.bound_addresses.iter().any(|bound| bound == &desired),
        "expected exact LAN binding {desired}: {:?}",
        lan.bound_addresses
    );
    assert!(lan.active, "LAN DNS status was not active: {}", lan.detail);
    assert!(lan.detail.contains("bound only to exact UDP/TCP endpoint"));

    let socket = std::net::UdpSocket::bind((address, 0)).unwrap();
    socket
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();
    socket
        .send_to(
            &dns_query_packet(0x42, "lan-threat.example"),
            (address, port),
        )
        .unwrap();
    let mut response = [0u8; 512];
    let _ = socket.recv(&mut response);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        let status = manager.status();
        if let Some(entry) = status
            .recent_queries
            .iter()
            .find(|entry| entry.name == "lan-threat.example")
        {
            assert_eq!(entry.result, "blocked");
            assert!(
                entry.client_addr.is_some(),
                "query client address missing: {entry:?}"
            );
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "blocked LAN query was not logged"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    manager.shutdown();
    assert!(manager.resolver.is_none());
    let _ = std::fs::remove_dir_all(dir);
}
