use super::*;
use crate::state::test_support::StateDirTestGuard;
use std::sync::{Arc, Mutex};

struct FakeExecutor {
    calls: Arc<Mutex<Vec<String>>>,
    answer_snapshots: Arc<Mutex<Vec<snm_core::DnsAnswerSnapshot>>>,
}

impl FirewallExecutor for FakeExecutor {
    fn apply(
        &mut self,
        _config: &FirewallConfigState,
        dns_answers: &snm_core::DnsAnswerSnapshot,
        _local_dns_ready: bool,
    ) -> Result<(), String> {
        self.calls.lock().unwrap().push("apply".into());
        self.answer_snapshots
            .lock()
            .unwrap()
            .push(dns_answers.clone());
        Ok(())
    }

    fn clear(&mut self) -> Result<(), String> {
        self.calls.lock().unwrap().push("clear".into());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn forwarding_traffic(
        &self,
        _forwarding: &FirewallForwardingConfig,
    ) -> Result<snm_core::FirewallForwardingTrafficStatus, String> {
        self.calls.lock().unwrap().push("forwarding-traffic".into());
        Ok(snm_core::FirewallForwardingTrafficStatus {
            available: true,
            detail: "fake forwarding counters".into(),
            ..Default::default()
        })
    }
}

#[test]
fn safe_apply_rolls_back_expired_changes_and_confirm_keeps_them() {
    let dir = std::env::temp_dir().join(format!(
        "snm-firewall-manager-test-{}-{}",
        std::process::id(),
        state::now_unix_ms()
    ));
    let _state_dir_test_guard = StateDirTestGuard::set(&dir);
    let calls = Arc::new(Mutex::new(Vec::new()));
    let mut manager = FirewallManager::load_with_executor_and_engine_support(
        Box::new(FakeExecutor {
            calls: Arc::clone(&calls),
            answer_snapshots: Arc::new(Mutex::new(Vec::new())),
        }),
        false,
    );
    let actor = state::local_cli_actor();

    manager
        .set_input_policy(FirewallInputPolicy::Drop, actor.clone())
        .unwrap();
    assert!(!manager.status().pending_confirmation);
    manager.set_enabled(true, actor.clone()).unwrap();
    let status = manager.status();
    assert!(status.enabled);
    assert!(status.active);
    assert!(status.pending_confirmation);
    assert!(status.pending_seconds_remaining <= 30);

    manager
        .pending
        .as_mut()
        .expect("pending rollback")
        .rollback_unix_ms = state::now_unix_ms() - 1;
    manager.tick();
    let status = manager.status();
    assert!(!status.enabled);
    assert!(!status.active);
    assert!(!status.pending_confirmation);
    assert_eq!(status.rollback_count, 1);
    assert_eq!(calls.lock().unwrap().as_slice(), &["apply", "clear"]);

    manager.set_enabled(true, actor.clone()).unwrap();
    assert!(manager.status().pending_confirmation);
    manager.confirm_apply(actor.clone()).unwrap();
    assert!(!manager.status().pending_confirmation);
    assert!(manager.status().enabled);
    assert!(manager.status().active);
    assert_eq!(manager.status().rollback_count, 1);

    manager
        .set_input_policy(FirewallInputPolicy::Reject, actor.clone())
        .unwrap();
    assert!(manager.status().pending_confirmation);
    manager.rollback_apply(actor).unwrap();
    let status = manager.status();
    assert!(!status.pending_confirmation);
    assert_eq!(status.input_policy, "drop");
    assert_eq!(status.rollback_count, 2);
    assert!(status.enabled);

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn prompt_timeout_is_bounded_and_defaults_to_thirty_seconds() {
    let mut config = FirewallConfigState::default();
    assert_eq!(config.prompt_timeout_seconds, 30);
    FirewallManager::validate(&config).unwrap();
    config.prompt_timeout_seconds = 4;
    assert!(
        FirewallManager::validate(&config)
            .unwrap_err()
            .contains("5-300")
    );
    config.prompt_timeout_seconds = 301;
    assert!(
        FirewallManager::validate(&config)
            .unwrap_err()
            .contains("5-300")
    );
    config.prompt_timeout_seconds = 300;
    FirewallManager::validate(&config).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn first_forwarding_sample_baselines_then_reports_only_new_device_keys_once() {
    let dir = std::env::temp_dir().join(format!(
        "snm-firewall-device-test-{}-{}",
        std::process::id(),
        state::now_unix_ms()
    ));
    let _state_dir_test_guard = StateDirTestGuard::set(&dir);
    let calls = Arc::new(Mutex::new(Vec::new()));
    let mut manager = FirewallManager::load_with_executor_and_engine_support(
        Box::new(FakeExecutor {
            calls,
            answer_snapshots: Arc::new(Mutex::new(Vec::new())),
        }),
        false,
    );
    manager.note_forwarded_devices(&["IPv4|192.0.2.10".to_string()], 1_000);
    assert!(manager.status().new_forwarded_devices.is_empty());

    manager.note_forwarded_devices(
        &[
            "IPv4|192.0.2.10".to_string(),
            "IPv4|192.0.2.11".to_string(),
            "IPv6|2001:db8::11".to_string(),
        ],
        2_000,
    );
    let events = manager.status().new_forwarded_devices;
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].address, "192.0.2.11");
    assert_eq!(events[0].family, "IPv4");
    assert_eq!(events[0].first_seen_unix_ms, 2_000);
    assert_eq!(events[1].address, "2001:db8::11");
    assert!(manager.status().new_forwarded_devices.is_empty());

    manager.note_forwarded_devices(&["IPv4|192.0.2.11".to_string()], 3_000);
    assert!(manager.status().new_forwarded_devices.is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(target_os = "linux")]
#[test]
fn forwarding_counter_reads_keep_the_post_apply_rate_floor() {
    let dir = std::env::temp_dir().join(format!(
        "snm-firewall-forwarding-test-{}-{}",
        std::process::id(),
        state::now_unix_ms()
    ));
    let _state_dir_test_guard = StateDirTestGuard::set(&dir);
    let calls = Arc::new(Mutex::new(Vec::new()));
    let mut manager = FirewallManager::load_with_executor_and_engine_support(
        Box::new(FakeExecutor {
            calls: Arc::clone(&calls),
            answer_snapshots: Arc::new(Mutex::new(Vec::new())),
        }),
        false,
    );
    let read_count = || {
        calls
            .lock()
            .unwrap()
            .iter()
            .filter(|call| call.as_str() == "forwarding-traffic")
            .count()
    };

    manager.active = true;
    manager.config.enabled = true;
    manager.config.forwarding.enabled = true;
    manager.harvest_forwarding_traffic(false);
    assert_eq!(read_count(), 1);
    assert!(manager.forwarding_traffic.available);
    manager.harvest_forwarding_traffic(false);
    assert_eq!(
        read_count(),
        1,
        "ordinary ticks must wait for the periodic forwarding-counter interval"
    );

    manager.mark_forwarding_traffic_reset_by_apply();
    assert!(manager.forwarding_traffic.sample_pending);
    assert!(!manager.forwarding_traffic.available);
    assert!(manager.forwarding_traffic.detail.contains("reset"));
    manager.harvest_forwarding_traffic(true);
    assert_eq!(
        read_count(),
        1,
        "a ruleset application must not cause counter reads closer than the post-apply floor"
    );
    let deadline = Instant::now() + Duration::from_secs(2);
    while read_count() == 1 {
        assert!(
            Instant::now() < deadline,
            "post-apply forwarding counter sample was not refreshed"
        );
        std::thread::sleep(Duration::from_millis(20));
        manager.harvest_forwarding_traffic(true);
    }
    assert_eq!(read_count(), 2);
    assert!(manager.forwarding_traffic.available);
    assert!(!manager.forwarding_traffic.sample_pending);

    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(target_os = "linux")]
#[test]
fn forward_referenced_flowtables_surface_readonly_offload_warnings() {
    let dir = std::env::temp_dir().join(format!(
        "snm-firewall-flowtable-test-{}-{}",
        std::process::id(),
        state::now_unix_ms()
    ));
    let _state_dir_test_guard = StateDirTestGuard::set(&dir);
    let mut manager = FirewallManager::load_with_executor_and_engine_support(
        Box::new(FakeExecutor {
            calls: Arc::new(Mutex::new(Vec::new())),
            answer_snapshots: Arc::new(Mutex::new(Vec::new())),
        }),
        false,
    );
    manager.external_firewall = snm_core::ExternalFirewallReport {
        flowtables: vec![snm_core::NftFlowtableOffload {
            family: "inet".into(),
            table: "offload".into(),
            name: "fastpath".into(),
            devices: vec!["eth0".into(), "eth1".into()],
            forward_chains: vec!["inet offload chain forward".into()],
        }],
        truncated: true,
        ..Default::default()
    };
    let status = manager.status();
    assert!(
        status.warnings.iter().any(|warning| {
            warning.contains("nftables flowtable inet offload fastpath")
                && warning.contains("devices eth0, eth1")
                && warning.contains("may bypass")
                && warning.contains("read-only")
        }),
        "missing flowtable offload warning: {:?}",
        status.warnings
    );
    assert!(
        status
            .warnings
            .iter()
            .any(|warning| warning.contains("external nftables inventory was truncated")),
        "missing truncation warning: {:?}",
        status.warnings
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn duplicate_matches_are_rejected_and_shadowing_is_warned() {
    let broad = FirewallRule {
        id: "broad".into(),
        enabled: true,
        action: RuleAction::Block,
        direction: RuleDirection::Outbound,
        protocol: Some("tcp".into()),
        ..Default::default()
    };
    let mut narrow = FirewallRule {
        id: "narrow".into(),
        enabled: true,
        action: RuleAction::Allow,
        direction: RuleDirection::Outbound,
        remote_host: Some("192.0.2.10".into()),
        remote_ports: vec![snm_core::PortRange::single(443)],
        protocol: Some("tcp".into()),
        ..Default::default()
    };
    assert_eq!(
        firewall_rule_warnings(&[broad.clone(), narrow.clone()]).len(),
        1
    );
    narrow.remote_host = None;
    narrow.remote_ports.clear();
    let config = FirewallConfigState {
        enabled: false,
        input_policy: FirewallInputPolicy::AllowAll,
        mode: FirewallMode::SilentAllow,
        prompt_fail_open: true,
        prompt_timeout_seconds: default_prompt_timeout_seconds(),
        rules: vec![broad, narrow],
        groups: default_rule_groups(),
        boot_id: current_boot_id(),
        builtin_rules_seed_version: 1,
        services: Vec::new(),
        forwarding: FirewallForwardingConfig::default(),
        threat_firewall: snm_core::ThreatFirewallConfig::default(),
        dns_bypass: snm_core::DnsBypassConfig::default(),
    };
    let error = FirewallManager::validate(&config).unwrap_err();
    assert!(error.contains("duplicate or conflicting"));
}

#[test]
fn builtin_catalog_rules_are_seeded_once_and_renderable() {
    let mut config = FirewallConfigState::default();
    assert!(migrate_builtin_catalog_rules(&mut config));
    let count = config.rules.len();
    assert!(count > 0);
    assert!(
        config.rules.iter().any(|rule| {
            rule.group == "System updates" && rule.note.contains("catalog service")
        })
    );
    assert!(config.rules.iter().any(|rule| rule.group == "Time sync"));
    assert!(
        config
            .rules
            .iter()
            .any(|rule| rule.group == "Local network")
    );
    assert!(!migrate_builtin_catalog_rules(&mut config));
    assert_eq!(config.rules.len(), count);

    let removable = config.rules[0].id.clone();
    config.rules.retain(|rule| rule.id != removable);
    assert!(!migrate_builtin_catalog_rules(&mut config));
    assert!(!config.rules.iter().any(|rule| rule.id == removable));

    snm_fw::linux::render_nftables_script_full_with_mode(
        snm_fw::LINUX_NFT_TABLE,
        &config.rules,
        FirewallInputPolicy::AllowAll,
        &config.services,
        true,
        FirewallMode::SilentAllow,
    )
    .expect("built-in catalog rules must render");
}

/// A rule already covering a seed's destination under a different id —
/// such as the positional `builtin-update-apple-0` ids produced by seed
/// version 1 on macOS — must not receive a renamed duplicate.
#[test]
fn builtin_seed_migration_skips_existing_coverage_under_other_ids() {
    let mut config = FirewallConfigState::default();
    let seed = snm_core::builtin_service_rule_seeds(std::env::consts::OS)
        .into_iter()
        .find(|seed| seed.group == "System updates")
        .expect("an update seed exists");
    config.rules.push(builtin_allow_rule(
        "legacy-positional-id",
        "System updates",
        Some(seed.domain),
        seed.ports,
        seed.protocol,
        "Built-in catalog service destination: legacy",
        state::now_unix_ms(),
    ));
    assert!(migrate_builtin_catalog_rules(&mut config));
    let covering = config
        .rules
        .iter()
        .filter(|rule| {
            rule.remote_host.as_deref() == Some(seed.domain) && rule.group == "System updates"
        })
        .count();
    assert_eq!(covering, 1, "seed destination must not be duplicated");
    assert!(
        !config.rules.iter().any(|rule| rule.id == seed.id),
        "renamed seed id must not be added next to the legacy rule"
    );
}

#[test]
fn persisted_firewall_config_supports_counter_baseline_and_legacy_format() {
    let mut config = FirewallConfigState::default();
    config.rules.push(FirewallRule {
        id: "counted".into(),
        hit_count: 7,
        ..Default::default()
    });
    let mut samples = std::collections::HashMap::new();
    samples.insert("counted".to_string(), 42_u64);
    let mut lifetime_seen = HashSet::new();
    lifetime_seen.insert("counted".to_string());
    let persisted = PersistedFirewallConfig {
        config: config.clone(),
        kernel_counter_samples: samples.clone(),
        lifetime_process_seen: lifetime_seen,
    };
    let encoded = serde_json::to_string(&persisted).unwrap();
    assert!(
        encoded.contains("\"enabled\""),
        "counter metadata must remain a flattened optional sibling so older builds can still read the policy: {encoded}"
    );
    let legacy_compatible: FirewallConfigState = serde_json::from_str(&encoded).unwrap();
    assert_eq!(legacy_compatible.rules[0].id, "counted");
    let (decoded, decoded_samples, decoded_seen) =
        parse_persisted_firewall_config(&encoded).unwrap();
    assert_eq!(decoded.rules[0].hit_count, 7);
    assert_eq!(decoded_samples.get("counted"), Some(&42));
    assert!(decoded_seen.contains("counted"));

    let legacy = serde_json::to_string(&config).unwrap();
    let (decoded, decoded_samples, decoded_seen) =
        parse_persisted_firewall_config(&legacy).unwrap();
    assert_eq!(decoded.rules[0].id, "counted");
    assert!(decoded_samples.is_empty());
    assert!(decoded_seen.is_empty());
}

#[test]
fn once_lifetime_expires_only_after_a_verified_hit() {
    let mut rule = FirewallRule {
        id: "once".into(),
        enabled: true,
        action: RuleAction::Block,
        direction: RuleDirection::Outbound,
        lifetime: snm_core::RuleLifetime::Once,
        ..Default::default()
    };
    assert!(!rule_lifetime_expired(&rule, state::now_unix_ms()));
    rule.hit_count = 1;
    assert!(rule_lifetime_expired(&rule, state::now_unix_ms()));

    let permanent = FirewallRule {
        hit_count: 1,
        ..Default::default()
    };
    assert!(!rule_lifetime_expired(&permanent, state::now_unix_ms()));
}

#[cfg(target_os = "linux")]
#[test]
fn changing_until_app_identity_resets_process_lifetime_state() {
    let previous = vec![FirewallRule {
        id: "until".into(),
        program: Some("/usr/bin/a".into()),
        lifetime: snm_core::RuleLifetime::UntilAppExits,
        ..Default::default()
    }];
    let mut changed = previous.clone();
    changed[0].program = Some("/usr/bin/b".into());
    let mut seen = HashSet::from(["until".to_string()]);
    let mut running = HashSet::from(["until".to_string()]);
    reset_until_app_tracking_for_changed_rules(&previous, &changed, &mut seen, &mut running);
    assert!(seen.is_empty());
    assert!(running.is_empty());

    let mut seen = HashSet::from(["until".to_string()]);
    let mut running = HashSet::from(["until".to_string()]);
    reset_until_app_tracking_for_changed_rules(&previous, &previous, &mut seen, &mut running);
    assert!(seen.contains("until"));
    assert!(running.contains("until"));
}

#[test]
fn once_hit_counting_starts_when_the_lifetime_is_adopted() {
    let previous = vec![FirewallRule {
        id: "counted".into(),
        hit_count: 10,
        last_hit_unix_ms: 900,
        ..Default::default()
    }];
    let mut replacement = vec![FirewallRule {
        id: "counted".into(),
        hit_count: 10,
        last_hit_unix_ms: 900,
        lifetime: snm_core::RuleLifetime::Once,
        ..Default::default()
    }];
    prepare_lifetime_hit_baselines(&previous, &mut replacement);
    assert_eq!(replacement[0].lifetime_hit_baseline, 10);
    assert!(!rule_lifetime_expired(&replacement[0], 1_000));
    replacement[0].hit_count = 11;
    replacement[0].last_hit_unix_ms = 0;
    assert!(rule_lifetime_expired(&replacement[0], 1_000));

    let mut continued = replacement.clone();
    continued[0].lifetime_hit_baseline = 0;
    prepare_lifetime_hit_baselines(&replacement, &mut continued);
    assert_eq!(
        continued[0].lifetime_hit_baseline, 10,
        "editing an existing Once rule must not reset its lifetime baseline"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn until_app_exits_requires_a_seen_process_to_stop() {
    let rule = FirewallRule {
        id: "app-rule".into(),
        enabled: true,
        action: RuleAction::Block,
        direction: RuleDirection::Outbound,
        program: Some("/usr/bin/example".into()),
        protocol: Some("tcp".into()),
        lifetime: snm_core::RuleLifetime::UntilAppExits,
        ..Default::default()
    };
    let mut seen = HashSet::new();
    let mut running = HashSet::new();
    assert!(!until_app_exits_rule_expired(&rule, &seen, &running));
    running.insert("app-rule".to_string());
    assert!(!until_app_exits_rule_expired(&rule, &seen, &running));
    seen.insert("app-rule".to_string());
    assert!(!until_app_exits_rule_expired(&rule, &seen, &running));
    running.clear();
    assert!(until_app_exits_rule_expired(&rule, &seen, &running));

    let mut permanent = rule.clone();
    permanent.lifetime = snm_core::RuleLifetime::Permanent;
    assert!(!until_app_exits_rule_expired(&permanent, &seen, &running));
}

#[test]
fn exact_rule_hits_update_hit_metadata() {
    let mut config = FirewallConfigState::default();
    config.rules.push(FirewallRule {
        id: "block-test".into(),
        hit_count: 2,
        last_hit_unix_ms: 10,
        ..Default::default()
    });
    assert!(record_firewall_rule_hit_parts(
        &mut config,
        "block-test",
        3,
        99
    ));
    assert_eq!(config.rules[0].hit_count, 5);
    assert_eq!(config.rules[0].last_hit_unix_ms, 99);
}

#[test]
fn kernel_counter_samples_merge_once_and_handle_counter_reset() {
    let mut config = FirewallConfigState::default();
    config.rules.push(FirewallRule {
        id: "counted".into(),
        enabled: true,
        hit_count: 10,
        last_hit_unix_ms: 5,
        ..Default::default()
    });
    config.rules.push(FirewallRule {
        id: "program".into(),
        enabled: true,
        program: Some("/usr/bin/example".into()),
        ..Default::default()
    });
    let tag = snm_fw::linux::firewall_rule_counter_tag("counted");
    let program_tag = snm_fw::linux::firewall_rule_counter_tag("program");
    let mut samples = std::collections::HashMap::new();
    let mut counters = std::collections::HashMap::new();
    counters.insert(tag.clone(), 3_u64);
    counters.insert(program_tag, 99_u64);
    assert!(merge_kernel_counter_samples(
        &mut config,
        &mut samples,
        &counters,
        1_000
    ));
    assert_eq!(config.rules[0].hit_count, 13);
    assert_eq!(config.rules[0].last_hit_unix_ms, 1_000);
    assert_eq!(config.rules[1].hit_count, 0);
    assert!(!merge_kernel_counter_samples(
        &mut config,
        &mut samples,
        &counters,
        1_100
    ));
    counters.insert(tag.clone(), 2);
    assert!(merge_kernel_counter_samples(
        &mut config,
        &mut samples,
        &counters,
        1_200
    ));
    assert_eq!(config.rules[0].hit_count, 15);
    config.rules[0].enabled = false;
    counters.insert(tag.clone(), 5);
    assert!(merge_kernel_counter_samples(
        &mut config,
        &mut samples,
        &counters,
        1_300
    ));
    assert_eq!(
        config.rules[0].hit_count, 18,
        "hits already present before a disable/reapply must remain cumulative"
    );

    samples.insert("counted".into(), 100);
    counters.insert(tag.clone(), 120);
    assert!(merge_kernel_counter_samples(
        &mut config,
        &mut samples,
        &counters,
        1_400
    ));
    assert_eq!(config.rules[0].hit_count, 38);
}

#[cfg(target_os = "linux")]
#[test]
fn tick_removes_hit_once_rules_and_exited_until_app_rules() {
    let dir = std::env::temp_dir().join(format!(
        "snm-firewall-lifetime-test-{}-{}",
        std::process::id(),
        state::now_unix_ms()
    ));
    let _state_dir_test_guard = StateDirTestGuard::set(&dir);
    let calls = Arc::new(Mutex::new(Vec::new()));
    let mut manager = FirewallManager::load_with_executor_and_engine_support(
        Box::new(FakeExecutor {
            calls: Arc::clone(&calls),
            answer_snapshots: Arc::new(Mutex::new(Vec::new())),
        }),
        false,
    );
    let once = FirewallRule {
        id: "once-static".into(),
        enabled: true,
        action: RuleAction::Block,
        direction: RuleDirection::Outbound,
        remote_host: Some("192.0.2.10".into()),
        protocol: Some("tcp".into()),
        lifetime: snm_core::RuleLifetime::Once,
        ..Default::default()
    };
    let until = FirewallRule {
        id: "until-program".into(),
        enabled: true,
        action: RuleAction::Block,
        direction: RuleDirection::Outbound,
        program: Some("/definitely/not/a/spacenetmon-test-binary".into()),
        protocol: Some("tcp".into()),
        lifetime: snm_core::RuleLifetime::UntilAppExits,
        ..Default::default()
    };
    let mut invalid_until = until.clone();
    invalid_until.id = "invalid-until".into();
    invalid_until.program = None;
    assert!(
        manager
            .set_rules(vec![invalid_until], state::local_cli_actor())
            .unwrap_err()
            .contains("requires an exact application")
    );
    manager
        .set_rules(vec![once, until], state::local_cli_actor())
        .unwrap();
    assert_eq!(manager.config.rules.len(), 2);
    manager.tick();
    assert_eq!(
        manager.config.rules.len(),
        2,
        "unhit once rules and never-seen until-app-exits rules must remain active"
    );

    manager
        .config
        .rules
        .iter_mut()
        .find(|rule| rule.id == "once-static")
        .unwrap()
        .hit_count = 1;
    manager
        .lifetime_process_seen
        .insert("until-program".to_string());
    manager.tick();
    assert!(
        manager.config.rules.is_empty(),
        "hit once rules and seen-then-exited application rules must be removed: {:?}",
        manager.config.rules
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn replacement_rules_cannot_rewind_hit_metadata() {
    let existing = vec![FirewallRule {
        id: "counted".into(),
        hit_count: 10,
        last_hit_unix_ms: 1_000,
        ..Default::default()
    }];
    let mut replacement = vec![FirewallRule {
        id: "counted".into(),
        hit_count: 4,
        last_hit_unix_ms: 900,
        ..Default::default()
    }];
    preserve_monotonic_hit_metadata(&existing, &mut replacement);
    assert_eq!(replacement[0].hit_count, 10);
    assert_eq!(replacement[0].last_hit_unix_ms, 1_000);
}

#[test]
fn protected_groups_cannot_be_disabled_and_expired_rules_are_not_enforced() {
    let mut config = FirewallConfigState {
        enabled: false,
        input_policy: FirewallInputPolicy::AllowAll,
        mode: FirewallMode::SilentAllow,
        prompt_fail_open: true,
        prompt_timeout_seconds: default_prompt_timeout_seconds(),
        rules: vec![FirewallRule {
            id: "expired".into(),
            enabled: true,
            action: RuleAction::Block,
            direction: RuleDirection::Outbound,
            lifetime: snm_core::RuleLifetime::Timed { seconds: 1 },
            created_unix_ms: 1,
            ..Default::default()
        }],
        groups: default_rule_groups(),
        boot_id: current_boot_id(),
        builtin_rules_seed_version: 1,
        services: Vec::new(),
        forwarding: FirewallForwardingConfig::default(),
        threat_firewall: snm_core::ThreatFirewallConfig::default(),
        dns_bypass: snm_core::DnsBypassConfig::default(),
    };
    assert!(config_with_enforceable_rules(&config).rules.is_empty());
    config
        .groups
        .iter_mut()
        .find(|group| group.name == "Essentials")
        .unwrap()
        .enabled = false;
    let error = FirewallManager::validate(&config).unwrap_err();
    assert!(error.contains("protected"));
}
fn blocked_event(id: &str, count: u32) -> FirewallBlockedConnection {
    FirewallBlockedConnection {
        id: id.into(),
        time_unix_ms: 1_000,
        process_name: "example".into(),
        pid: Some(10),
        process_path: Some("/usr/bin/example".into()),
        source: "192.0.2.1".into(),
        source_port: Some(40000),
        destination: "192.0.2.10".into(),
        destination_port: Some(443),
        protocol: "tcp".into(),
        direction: "outbound".into(),
        rule_id: None,
        reason: "blocked".into(),
        decision_source: "test".into(),
        decision_kind: "test".into(),
        decision_subject: "test".into(),
        decision_rule_action: String::new(),
        decision_rule_group: String::new(),
        count,
    }
}

#[test]
fn blocked_history_aggregates_repeated_flows_and_stays_bounded() {
    let mut history = Vec::new();
    append_blocked_history(&mut history, vec![blocked_event("one", 1)]);
    append_blocked_history(&mut history, vec![blocked_event("two", 2)]);
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].count, 3);
    let mut inbound = blocked_event("three", 1);
    inbound.direction = "inbound".into();
    append_blocked_history(&mut history, vec![inbound]);
    assert_eq!(history.len(), 2);
    for index in 0..150 {
        let mut event = blocked_event(&format!("event-{index}"), 1);
        event.destination = format!("192.0.2.{index}");
        append_blocked_history(&mut history, vec![event]);
    }
    assert_eq!(history.len(), MAX_BLOCKED_HISTORY);
    assert_eq!(history[0].destination, "192.0.2.149");
}

#[test]
fn dns_correlation_applies_synchronously_and_coalesces_bursts() {
    let dir = std::env::temp_dir().join(format!(
        "snm-firewall-dns-correlation-test-{}-{}",
        std::process::id(),
        state::now_unix_ms()
    ));
    let _state_dir_test_guard = StateDirTestGuard::set(&dir);
    let calls = Arc::new(Mutex::new(Vec::new()));
    let snapshots = Arc::new(Mutex::new(Vec::new()));
    let mut manager = FirewallManager::load_with_executor_and_engine_support(
        Box::new(FakeExecutor {
            calls: Arc::clone(&calls),
            answer_snapshots: Arc::clone(&snapshots),
        }),
        false,
    );
    let actor = state::local_cli_actor();
    manager.set_enabled(true, actor.clone()).unwrap();
    manager
        .set_rules(
            vec![FirewallRule {
                id: "host".into(),
                enabled: true,
                action: RuleAction::Block,
                direction: RuleDirection::Outbound,
                remote_host: Some("blocked.example.test".into()),
                ..Default::default()
            }],
            actor,
        )
        .unwrap();
    let baseline = calls.lock().unwrap().len();

    // The first changed snapshot applies immediately — this is the call
    // the correlation observer makes before the DNS response or
    // validated TLS plaintext proceeds, so the client's first connection
    // after the answer is already covered by the kernel ruleset.
    let mut answers = snm_core::DnsAnswerSnapshot::new();
    answers.insert(
        "blocked.example.test".into(),
        vec![std::net::IpAddr::from([192, 0, 2, 77])],
    );
    manager.update_dns_answers(1, Some(answers.clone()));
    assert_eq!(calls.lock().unwrap().len(), baseline + 1);
    assert_eq!(
        snapshots.lock().unwrap().last().unwrap(),
        &answers,
        "the correlation snapshot must reach the kernel apply path"
    );
    // The observed address expands the dormant hostname rule in the
    // rendered nftables ruleset.
    let script = snm_fw::linux::render_nftables_script_request(snm_fw::linux::NftRenderRequest {
        table: snm_fw::LINUX_NFT_TABLE,
        rules: &manager.config.rules,
        input_policy: manager.config.input_policy,
        inbound_services: &manager.config.services,
        prompt_fail_open: manager.config.prompt_fail_open,
        mode: manager.config.mode,
        essential_dns_upstreams: &crate::adblock::configured_essential_dns_upstreams(),
        dns_answers: Some(&manager.dns_answers),
        ..Default::default()
    })
    .unwrap();
    assert!(script.contains("ip daddr 192.0.2.77"));

    // Bursts coalesce: a second change inside the interval is stored and
    // stays pending rather than spawning another kernel reapply.
    let mut wider = answers.clone();
    wider.insert(
        "blocked.example.test".into(),
        vec![
            std::net::IpAddr::from([192, 0, 2, 77]),
            std::net::IpAddr::from([192, 0, 2, 78]),
        ],
    );
    manager.dns_apply_not_before_unix_ms =
        state::now_unix_ms().saturating_add(DNS_CORRELATION_APPLY_MIN_INTERVAL_MS);
    manager.update_dns_answers(2, Some(wider.clone()));
    assert_eq!(calls.lock().unwrap().len(), baseline + 1);
    assert_eq!(manager.dns_answers, wider);
    // The deferred snapshot is applied by the next observer-driven fast
    // maintenance or one-second fallback call once the interval has
    // elapsed; the revision-gated path passes `None` when no newer
    // snapshot exists, and the pending apply must still advance.
    manager.dns_apply_not_before_unix_ms = 0;
    manager.update_dns_answers(2, None);
    assert_eq!(calls.lock().unwrap().len(), baseline + 2);

    // An unchanged snapshot with nothing pending never reapplies.
    manager.update_dns_answers(2, None);
    assert_eq!(calls.lock().unwrap().len(), baseline + 2);
    manager.update_dns_answers(2, Some(wider));
    assert_eq!(calls.lock().unwrap().len(), baseline + 2);

    // Removing the hostname rule stops correlation-driven applies and
    // drops any pending state.
    manager
        .set_rules(
            vec![FirewallRule {
                id: "plain".into(),
                enabled: true,
                action: RuleAction::Block,
                direction: RuleDirection::Outbound,
                remote_host: Some("192.0.2.10".into()),
                ..Default::default()
            }],
            state::local_cli_actor(),
        )
        .unwrap();
    let settled = calls.lock().unwrap().len();
    let mut removed = snm_core::DnsAnswerSnapshot::new();
    removed.insert(
        "gone.example.test".into(),
        vec![std::net::IpAddr::from([192, 0, 2, 90])],
    );
    manager.update_dns_answers(3, Some(removed));
    assert_eq!(calls.lock().unwrap().len(), settled);
    assert!(!manager.dns_apply_pending);

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn dns_bypass_gate_controls_enforcement_and_doh_domains() {
    let dir = std::env::temp_dir().join(format!(
        "snm-firewall-bypass-test-{}-{}",
        std::process::id(),
        state::now_unix_ms()
    ));
    let _state_dir_test_guard = StateDirTestGuard::set(&dir);
    let calls = Arc::new(Mutex::new(Vec::new()));
    let mut manager = FirewallManager::load_with_executor_and_engine_support(
        Box::new(FakeExecutor {
            calls: Arc::clone(&calls),
            answer_snapshots: Arc::new(Mutex::new(Vec::new())),
        }),
        false,
    );
    let actor = state::local_cli_actor();

    // Invalid or non-canonical exceptions are rejected before any state
    // changes.
    assert!(
        manager
            .set_dns_bypass(
                snm_core::DnsBypassConfig {
                    enabled: true,
                    exceptions: vec!["0.0.0.0/0".into()],
                    ..Default::default()
                },
                actor.clone(),
            )
            .is_err()
    );
    assert!(
        manager
            .set_dns_bypass(
                snm_core::DnsBypassConfig {
                    enabled: true,
                    exceptions: vec!["192.0.2.7/24".into()],
                    ..Default::default()
                },
                actor.clone(),
            )
            .is_err()
    );
    assert!(!manager.status().dns_bypass_enabled);

    // A valid opt-in is stored but stays gated while the runtime
    // resolver-verified flag is false, even with the firewall active.
    manager
        .set_dns_bypass(
            snm_core::DnsBypassConfig {
                enabled: true,
                block_public_doh: true,
                exceptions: vec!["192.0.3.0/24".into()],
            },
            actor.clone(),
        )
        .unwrap();
    manager.set_enabled(true, actor.clone()).unwrap();
    assert!(manager.status().dns_bypass_enabled);
    assert!(!manager.status().dns_bypass_active);
    assert_eq!(manager.status().dns_bypass_exceptions, 1);
    assert!(manager.doh_bypass_runtime_domains().is_empty());
    assert!(manager.dns_bypass_enabled());
    let applies_at_gate_open = calls.lock().unwrap().len();

    // Opening the runtime gate re-renders so the rejects appear exactly
    // when resolution is provably local; the DoH domain index and the
    // sync key follow the gate.
    let key_before = manager.doh_bypass_domain_sync_key();
    manager.set_local_dns_ready(true);
    assert!(manager.dns_bypass_active());
    assert!(manager.status().dns_bypass_active);
    assert_eq!(
        manager.doh_bypass_runtime_domains().len(),
        snm_core::WELL_KNOWN_DOH_DOMAINS.len()
    );
    assert_ne!(manager.doh_bypass_domain_sync_key(), key_before);
    assert_eq!(calls.lock().unwrap().len(), applies_at_gate_open + 1);
    // Re-signaling the same state is a no-op.
    manager.set_local_dns_ready(true);
    assert_eq!(calls.lock().unwrap().len(), applies_at_gate_open + 1);

    // block_public_doh=false keeps the packet rejects but empties the
    // resolver-side domain set.
    manager
        .set_dns_bypass(
            snm_core::DnsBypassConfig {
                enabled: true,
                block_public_doh: false,
                exceptions: vec!["192.0.3.0/24".into()],
            },
            actor.clone(),
        )
        .unwrap();
    assert!(manager.dns_bypass_active());
    assert!(manager.doh_bypass_runtime_domains().is_empty());

    // Closing the gate re-renders again so the ruleset returns to a
    // non-bypass state; the stored opt-in survives.
    manager.set_local_dns_ready(false);
    assert!(!manager.dns_bypass_active());
    assert!(manager.status().dns_bypass_enabled);
    assert!(
        manager.status().warnings.iter().any(|warning| {
            warning.contains("DNS-bypass protection is enabled but not enforcing")
        })
    );

    // Disabling the opt-in syncs a disabled policy into the status.
    manager
        .set_dns_bypass(snm_core::DnsBypassConfig::default(), actor)
        .unwrap();
    assert!(!manager.status().dns_bypass_enabled);
    assert!(!manager.dns_bypass_enabled());

    let _ = std::fs::remove_dir_all(dir);
}

fn test_forwarded_device_rule(id: &str) -> ForwardedDeviceRule {
    ForwardedDeviceRule {
        id: id.into(),
        device_ref: format!("device-{id}"),
        label: format!("Device {id}"),
        device_mac: Some("3c:22:fb:11:22:33".into()),
        device_ips: vec!["192.0.2.10".into()],
        match_by: snm_core::ForwardedDeviceMatchBy::Mac,
        direction: snm_core::ForwardedDeviceRuleDirection::Both,
        action: snm_core::ForwardedDeviceRuleAction::Drop,
        destination: None,
        protocol: None,
        remote_ports: Vec::new(),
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
fn forwarded_device_rule_change_events_cover_create_change_delete_and_order() {
    let first = test_forwarded_device_rule("one");
    let second = test_forwarded_device_rule("two");
    let created = forwarded_device_rule_change_events(&[], std::slice::from_ref(&first));
    assert!(created[0].contains("was created"), "{created:?}");
    let mut changed = first.clone();
    changed.action = snm_core::ForwardedDeviceRuleAction::Allow;
    let events = forwarded_device_rule_change_events(std::slice::from_ref(&first), &[changed]);
    assert!(events[0].contains("was changed"), "{events:?}");
    let events = forwarded_device_rule_change_events(std::slice::from_ref(&first), &[]);
    assert!(events[0].contains("was deleted"), "{events:?}");
    let events =
        forwarded_device_rule_change_events(&[first.clone(), second.clone()], &[second, first]);
    assert_eq!(
        events,
        vec!["Forwarded-device rule order was changed".to_string()]
    );

    // Hit-counter reconciliation metadata alone is not a policy change.
    let mut hit_changed = test_forwarded_device_rule("one");
    hit_changed.hit_count = 42;
    hit_changed.last_hit_unix_ms = 99;
    assert!(
        forwarded_device_rule_change_events(&[test_forwarded_device_rule("one")], &[hit_changed])
            .is_empty()
    );
}

#[test]
fn forwarded_device_rule_replacement_persists_and_expiry_removes_once() {
    let dir = std::env::temp_dir().join(format!(
        "snm-forwarded-device-expiry-test-{}-{}",
        std::process::id(),
        state::now_unix_ms()
    ));
    let _state_dir_test_guard = StateDirTestGuard::set(&dir);
    let calls = Arc::new(Mutex::new(Vec::new()));
    let executor = || FakeExecutor {
        calls: Arc::clone(&calls),
        answer_snapshots: Arc::new(Mutex::new(Vec::new())),
    };
    let actor = state::local_cli_actor();
    let mut manager =
        FirewallManager::load_with_executor_and_engine_support(Box::new(executor()), false);
    let mut rule = test_forwarded_device_rule("expiring");
    rule.match_by = snm_core::ForwardedDeviceMatchBy::Ip;
    rule.expiry = snm_core::ForwardedDeviceRuleExpiry::At {
        unix_ms: state::now_unix_ms() + 60_000,
    };
    manager
        .replace_forwarded_device_rules(vec![rule.clone()], actor)
        .unwrap();

    let mut reloaded =
        FirewallManager::load_with_executor_and_engine_support(Box::new(executor()), false);
    assert_eq!(
        reloaded.config.forwarding.device_rules.len(),
        1,
        "device-rule replacement must be stored in the admin policy database"
    );

    reloaded.config.forwarding.device_rules[0].expiry = snm_core::ForwardedDeviceRuleExpiry::At {
        unix_ms: state::now_unix_ms().saturating_sub(1),
    };
    reloaded.tick();
    assert!(reloaded.config.forwarding.device_rules.is_empty());
    let status = reloaded.status();
    assert!(
        status
            .forwarded_device_rule_events
            .iter()
            .any(|event| event.contains("expired and was removed")),
        "expiry must emit a drained Events-tab message: {:?}",
        status.forwarded_device_rule_events
    );
    assert!(
        reloaded.status().forwarded_device_rule_events.is_empty(),
        "forwarded-device events must drain exactly once"
    );

    let reloaded_after_expiry =
        FirewallManager::load_with_executor_and_engine_support(Box::new(executor()), false);
    assert!(
        reloaded_after_expiry
            .config
            .forwarding
            .device_rules
            .is_empty(),
        "expiry removal must be persisted"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn unconfirmed_forwarded_device_rule_safe_apply_rolls_back_and_reports() {
    let dir = std::env::temp_dir().join(format!(
        "snm-forwarded-device-rollback-test-{}-{}",
        std::process::id(),
        state::now_unix_ms()
    ));
    let _state_dir_test_guard = StateDirTestGuard::set(&dir);
    let calls = Arc::new(Mutex::new(Vec::new()));
    let executor = || FakeExecutor {
        calls: Arc::clone(&calls),
        answer_snapshots: Arc::new(Mutex::new(Vec::new())),
    };
    let actor = state::local_cli_actor();
    let mut manager =
        FirewallManager::load_with_executor_and_engine_support(Box::new(executor()), false);
    let mut rule = test_forwarded_device_rule("rollback-me");
    rule.match_by = snm_core::ForwardedDeviceMatchBy::Ip;
    manager.set_enabled(true, actor.clone()).unwrap();
    assert!(
        manager.pending.is_none(),
        "an empty accept-all firewall does not itself require confirmation"
    );
    manager
        .replace_forwarded_device_rules(vec![rule], actor)
        .unwrap();
    assert!(manager.pending.is_some());
    assert_eq!(manager.config.forwarding.device_rules.len(), 1);
    if let Some(pending) = manager.pending.as_mut() {
        pending.rollback_unix_ms = 0;
    }
    manager.tick();
    assert!(
        manager.config.forwarding.device_rules.is_empty(),
        "unconfirmed safe apply must restore the pre-change device-rule table"
    );
    assert!(
        manager.config.enabled,
        "rollback returns to the pre-change firewall master state"
    );
    let status = manager.status();
    assert!(
        status
            .forwarded_device_rule_events
            .iter()
            .any(|event| event.contains("Safe-apply rollback") && event.contains("was deleted")),
        "rollback must emit a user-visible device-rule event: {:?}",
        status.forwarded_device_rule_events
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn forwarded_device_rules_follow_rule_group_rename_and_delete() {
    let dir = std::env::temp_dir().join(format!(
        "snm-forwarded-device-group-test-{}-{}",
        std::process::id(),
        state::now_unix_ms()
    ));
    let _state_dir_test_guard = StateDirTestGuard::set(&dir);
    let calls = Arc::new(Mutex::new(Vec::new()));
    let executor = || FakeExecutor {
        calls: Arc::clone(&calls),
        answer_snapshots: Arc::new(Mutex::new(Vec::new())),
    };
    let actor = state::local_cli_actor();
    let mut manager =
        FirewallManager::load_with_executor_and_engine_support(Box::new(executor()), false);
    manager
        .create_rule_group("DeviceOps".into(), actor.clone())
        .unwrap();
    let mut rule = test_forwarded_device_rule("grouped");
    rule.group = "DeviceOps".into();
    manager
        .replace_forwarded_device_rules(vec![rule], actor.clone())
        .unwrap();
    manager
        .rename_rule_group("DeviceOps".into(), "DeviceOpsRenamed".into(), actor.clone())
        .unwrap();
    assert_eq!(
        manager.config.forwarding.device_rules[0].group, "DeviceOpsRenamed",
        "renaming a rule group must keep device rules attached instead of orphaning them"
    );
    manager
        .delete_rule_group("DeviceOpsRenamed".into(), actor)
        .unwrap();
    assert!(
        manager.config.forwarding.device_rules.is_empty(),
        "deleting a rule group must remove device rules consistently with host rules"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn enforceable_forwarded_device_rules_exclude_disabled_groups_and_expired_rules() {
    let mut config = FirewallConfigState {
        groups: vec![FirewallRuleGroup {
            name: "Devices".into(),
            enabled: false,
            built_in: true,
            protected: false,
            note: String::new(),
        }],
        forwarding: FirewallForwardingConfig {
            enabled: true,
            policy: ForwardingPolicy::Accept,
            zones: Vec::new(),
            device_rules: vec![test_forwarded_device_rule("grouped")],
        },
        ..Default::default()
    };
    assert!(
        config_with_enforceable_rules(&config)
            .forwarding
            .device_rules
            .is_empty(),
        "a disabled Devices group must suppress rendered device rules"
    );
    config.groups[0].enabled = true;
    config.forwarding.device_rules[0].expiry =
        snm_core::ForwardedDeviceRuleExpiry::At { unix_ms: 1 };
    assert!(
        config_with_enforceable_rules(&config)
            .forwarding
            .device_rules
            .is_empty(),
        "expired device rules must not render while removal is pending"
    );
}

#[test]
fn enabled_forwarded_device_rule_requires_safe_apply() {
    assert!(FirewallManager::requires_safe_apply(&FirewallConfigState {
        forwarding: FirewallForwardingConfig {
            enabled: true,
            policy: ForwardingPolicy::Accept,
            zones: Vec::new(),
            device_rules: vec![test_forwarded_device_rule("safe")],
        },
        ..Default::default()
    }));
    let mut disabled = test_forwarded_device_rule("safe");
    disabled.enabled = false;
    assert!(!FirewallManager::requires_safe_apply(
        &FirewallConfigState {
            forwarding: FirewallForwardingConfig {
                enabled: true,
                policy: ForwardingPolicy::Accept,
                zones: Vec::new(),
                device_rules: vec![disabled],
            },
            ..Default::default()
        }
    ));
}

#[cfg(target_os = "linux")]
#[test]
fn linux_neighbour_desired_device_sets_follow_mac_and_interface() {
    let neighbours = parse_linux_neighbour_output(
        "192.0.2.10 dev lan0 lladdr 3c:22:fb:11:22:33 REACHABLE\n\
             2001:db8:1::10 dev lan0 lladdr 3c:22:fb:11:22:33 STALE\n\
             192.0.2.11 dev other0 lladdr 3c:22:fb:11:22:33 REACHABLE\n\
             192.0.2.12 dev lan0 lladdr 3c:22:fb:11:22:33 FAILED\n\
             192.0.2.13 dev lan0 lladdr 00:11:22:33:44:55 REACHABLE\n",
    );
    let desired = desired_forwarded_device_address_sets(
        &[test_forwarded_device_rule("one")],
        &[],
        &neighbours,
    );
    let v4 = desired.get("snm_dev4_one").expect("missing IPv4 set");
    assert!(v4.contains(&"192.0.2.10".parse().unwrap()));
    assert!(!v4.contains(&"192.0.2.11".parse().unwrap()));
    assert!(!v4.contains(&"192.0.2.12".parse().unwrap()));
    assert!(!v4.contains(&"192.0.2.13".parse().unwrap()));
    let v6 = desired.get("snm_dev6_one").expect("missing IPv6 set");
    assert!(v6.contains(&"2001:db8:1::10".parse().unwrap()));
}

fn fake_manager() -> FirewallManager {
    FirewallManager::load_with_executor_and_engine_support(
        Box::new(FakeExecutor {
            calls: Arc::new(Mutex::new(Vec::new())),
            answer_snapshots: Arc::new(Mutex::new(Vec::new())),
        }),
        false,
    )
}

#[test]
fn configuration_mutations_validate_persist_and_report_without_kernel_enforcement() {
    let dir = std::env::temp_dir().join(format!(
        "snm-firewall-config-mutations-{}-{}",
        std::process::id(),
        state::now_unix_ms()
    ));
    let _state_dir_test_guard = StateDirTestGuard::set(&dir);
    let actor = state::local_cli_actor();
    let mut manager = fake_manager();

    manager.set_mode(FirewallMode::Ask, actor.clone()).unwrap();
    manager
        .set_input_policy(FirewallInputPolicy::Drop, actor.clone())
        .unwrap();
    manager.set_prompt_fail_open(false, actor.clone()).unwrap();
    manager
        .set_prompt_timeout_seconds(10, actor.clone())
        .unwrap();
    assert!(
        manager
            .set_prompt_timeout_seconds(4, actor.clone())
            .unwrap_err()
            .contains("5-300")
    );
    manager
        .set_inbound_services(snm_core::inbound_service_presets(), actor.clone())
        .unwrap();
    manager
        .set_forwarding_config(FirewallForwardingConfig::default(), actor.clone())
        .unwrap();
    let threat = snm_core::ThreatFirewallConfig {
        revision: 7,
        domains: vec!["threat.example".into()],
        ..Default::default()
    };
    manager.set_threat_firewall(threat, actor.clone()).unwrap();
    manager
        .set_dns_bypass(snm_core::DnsBypassConfig::default(), actor.clone())
        .unwrap();
    manager.set_local_dns_ready(true);
    assert!(manager.dns_bypass_enabled() == manager.config.dns_bypass.enabled);
    assert!(!manager.dns_bypass_active());
    manager
        .set_rule_group_enabled("User rules".into(), false, actor.clone())
        .unwrap();
    manager
        .set_rule_group_enabled("User rules".into(), true, actor.clone())
        .unwrap();
    assert!(
        manager
            .set_rule_group_enabled("missing".into(), true, actor.clone())
            .unwrap_err()
            .contains("does not exist")
    );

    let status = manager.status();
    assert_eq!(status.input_policy, "drop");
    assert_eq!(status.prompt_timeout_seconds, 10);
    assert!(!status.prompt_fail_open);
    assert_eq!(manager.config.threat_firewall.revision, 7);
    assert_eq!(
        manager.config.threat_firewall.domains,
        vec!["threat.example"]
    );
    assert!(manager.prompts().is_empty());
    assert!(
        manager
            .decide_prompt(
                "missing".into(),
                snm_core::FirewallPromptDecision::default(),
                actor.clone(),
            )
            .unwrap_err()
            .contains("not active")
    );

    manager.config.enabled = true;
    manager.refresh_derived_rules();
    manager.recovery_disable().unwrap();
    assert!(!manager.config.enabled);
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(target_os = "linux")]
#[test]
fn engine_requirements_and_rule_marks_follow_rule_shape() {
    assert!(default_prompt_fail_open());
    let mut manager = fake_manager();
    assert!(!manager.wants_prompt_engine());
    assert!(!manager.wants_block_log_engine());
    assert!(!manager.wants_inbound_block_log_engine());
    assert!(!manager.wants_threat_hit_engine());

    manager.config.enabled = true;
    manager.config.mode = FirewallMode::Ask;
    assert!(manager.wants_prompt_engine());
    manager.config.mode = FirewallMode::SilentDeny;
    assert!(manager.wants_block_log_engine());
    manager.config.input_policy = FirewallInputPolicy::Drop;
    assert!(manager.wants_inbound_block_log_engine());
    manager.config.threat_firewall.enabled = true;
    manager.config.threat_firewall.domains = vec!["threat.example".into()];
    manager.config.threat_firewall.domain_indicators = 1;
    assert!(!manager.wants_threat_hit_engine());
    manager.config.threat_firewall.ips = vec!["192.0.2.10".into()];
    assert!(manager.wants_threat_hit_engine());

    let mut plain_block = FirewallRule {
        id: "plain-block".into(),
        enabled: true,
        action: RuleAction::Block,
        direction: RuleDirection::Outbound,
        ..Default::default()
    };
    plain_block.remote_port = Some(443);
    let mut program_rule = plain_block.clone();
    program_rule.id = "program-rule".into();
    program_rule.program = Some("/usr/bin/example".into());
    let mut prompt_rule = plain_block.clone();
    prompt_rule.id = "prompt-rule".into();
    prompt_rule.action = RuleAction::Prompt;
    manager.config.rules = vec![plain_block, program_rule, prompt_rule];
    let block_marks = manager.block_log_rule_marks();
    let program_marks = manager.program_rule_marks();
    let prompt_marks = manager.prompt_rule_marks();
    assert!(block_marks.values().any(|rule| rule.id == "plain-block"));
    assert!(!block_marks.values().any(|rule| rule.id == "program-rule"));
    assert!(program_marks.values().any(|rule| rule.id == "program-rule"));
    assert!(prompt_marks.values().any(|rule| rule.id == "prompt-rule"));
}

#[cfg(target_os = "linux")]
#[test]
fn pure_linux_firewall_helpers_cover_ports_threat_notes_and_neighbours() {
    let mut rule = FirewallRule {
        remote_port: Some(443),
        remote_ports: vec![
            snm_core::PortRange::single(443),
            snm_core::PortRange::single(8443),
        ],
        ..Default::default()
    };
    assert_eq!(
        firewall_rule_ports(&rule),
        vec![
            snm_core::PortRange::single(443),
            snm_core::PortRange::single(8443)
        ]
    );
    rule.remote_port = Some(444);
    assert!(firewall_rule_ports(&rule).contains(&snm_core::PortRange::single(444)));
    assert!(firewall_ports_cover(
        &[snm_core::PortRange {
            start: 400,
            end: 500
        }],
        &[snm_core::PortRange::single(443)]
    ));
    assert!(!firewall_ports_cover(
        &[snm_core::PortRange {
            start: 400,
            end: 442
        }],
        &[snm_core::PortRange::single(443)]
    ));

    let notes = routed_threat_exception_notes(&[
        "192.0.2.10".into(),
        "192.0.2.11 | if=snm-missing0".into(),
        "192.0.2.12/31 | mac=02:11:22:33:44:55".into(),
    ]);
    assert!(
        notes
            .iter()
            .any(|note| note.contains("does not currently exist")),
        "{notes:?}"
    );
    assert!(
        notes.iter().any(|note| note.contains("source-address")),
        "{notes:?}"
    );
    let _real_neighbours = read_linux_neighbour_table();
}

#[test]
fn rule_and_group_lifecycle_rewrites_membership_and_preserves_validation() {
    let dir = std::env::temp_dir().join(format!(
        "snm-firewall-rule-group-test-{}-{}",
        std::process::id(),
        state::now_unix_ms()
    ));
    let _state_dir_test_guard = StateDirTestGuard::set(&dir);
    let actor = state::local_cli_actor();
    let mut manager = fake_manager();

    assert!(
        manager
            .create_rule_group("  ".into(), actor.clone())
            .unwrap_err()
            .contains("1-96")
    );
    manager
        .create_rule_group("Testing".into(), actor.clone())
        .unwrap();
    assert!(
        manager
            .create_rule_group("Testing".into(), actor.clone())
            .unwrap_err()
            .contains("already exists")
    );

    let rule = FirewallRule {
        id: "testing-rule".into(),
        enabled: true,
        action: RuleAction::Block,
        direction: RuleDirection::Outbound,
        protocol: Some("tcp".into()),
        remote_host: Some("198.51.100.20".into()),
        remote_ports: vec![snm_core::PortRange::single(443)],
        group: "Testing".into(),
        ..Default::default()
    };
    manager.set_rules(vec![rule], actor.clone()).unwrap();
    assert_eq!(manager.config.rules[0].group, "Testing");
    manager
        .rename_rule_group("Testing".into(), "Renamed".into(), actor.clone())
        .unwrap();
    assert_eq!(manager.config.rules[0].group, "Renamed");
    assert!(
        manager
            .rename_rule_group("Renamed".into(), "User rules".into(), actor.clone())
            .unwrap_err()
            .contains("already exists")
    );
    assert!(
        manager
            .rename_rule_group("missing".into(), "Other".into(), actor.clone())
            .unwrap_err()
            .contains("does not exist")
    );
    manager
        .set_rule_group_enabled("Renamed".into(), false, actor.clone())
        .unwrap();
    assert!(
        !manager
            .config
            .groups
            .iter()
            .find(|group| group.name == "Renamed")
            .unwrap()
            .enabled
    );
    manager
        .delete_rule_group("Renamed".into(), actor.clone())
        .unwrap();
    assert!(manager.config.rules.is_empty());
    assert!(
        !manager
            .config
            .groups
            .iter()
            .any(|group| group.name == "Renamed")
    );
    assert!(
        manager
            .delete_rule_group("Essentials".into(), actor.clone())
            .unwrap_err()
            .contains("built-in")
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn dns_answer_snapshots_reapply_only_hostname_backed_enabled_firewalls() {
    let dir = std::env::temp_dir().join(format!(
        "snm-firewall-dns-answers-test-{}-{}",
        std::process::id(),
        state::now_unix_ms()
    ));
    let _state_dir_test_guard = StateDirTestGuard::set(&dir);
    let calls = Arc::new(Mutex::new(Vec::new()));
    let snapshots = Arc::new(Mutex::new(Vec::new()));
    let mut manager = FirewallManager::load_with_executor_and_engine_support(
        Box::new(FakeExecutor {
            calls: Arc::clone(&calls),
            answer_snapshots: Arc::clone(&snapshots),
        }),
        false,
    );
    let mut answers = snm_core::DnsAnswerSnapshot::new();
    answers.insert("host.example".into(), vec!["192.0.2.10".parse().unwrap()]);
    manager.update_dns_answers(1, Some(answers.clone()));
    assert!(
        calls.lock().unwrap().is_empty(),
        "disabled firewall must not reapply"
    );

    manager.config.enabled = true;
    manager.active = true;
    manager.update_dns_answers(1, Some(answers.clone()));
    assert!(
        calls.lock().unwrap().is_empty(),
        "numeric-only firewall must not reapply"
    );

    manager.config.rules = vec![FirewallRule {
        id: "host-rule".into(),
        enabled: true,
        action: RuleAction::Block,
        direction: RuleDirection::Outbound,
        remote_host: Some("host.example".into()),
        ..Default::default()
    }];
    answers.insert("other.example".into(), vec!["192.0.2.11".parse().unwrap()]);
    manager.update_dns_answers(2, Some(answers.clone()));
    assert_eq!(calls.lock().unwrap().as_slice(), &["apply"]);
    assert_eq!(snapshots.lock().unwrap().len(), 1);
    manager.update_dns_answers(2, Some(answers.clone()));
    assert_eq!(
        calls.lock().unwrap().as_slice(),
        &["apply"],
        "unchanged snapshot must not reapply"
    );
    assert_eq!(manager.threat_domain_sync_key(), (true, false, 0, 0));
    assert!(manager.threat_runtime_domains().is_empty());
    manager.config.dns_bypass.block_public_doh = false;
    assert_eq!(
        manager.doh_bypass_domain_sync_key(),
        (true, false, false, false)
    );
    assert!(manager.doh_bypass_runtime_domains().is_empty());
    let _ = std::fs::remove_dir_all(dir);
}
#[test]
fn validation_rejects_control_bytes_and_nonhex_identity_pins() {
    let mut config = FirewallConfigState {
        rules: vec![FirewallRule {
            id: "bad-program".into(),
            program: Some("/usr/bin/bad\npath".into()),
            ..Default::default()
        }],
        ..Default::default()
    };
    assert!(
        FirewallManager::validate(&config)
            .unwrap_err()
            .contains("invalid executable path")
    );

    config.rules[0].program = Some("/usr/bin/example".into());
    config.rules[0].program_sha256 = Some("z".repeat(64));
    assert!(
        FirewallManager::validate(&config)
            .unwrap_err()
            .contains("invalid executable SHA-256")
    );

    config.rules[0].program_sha256 = None;
    config.rules[0].program_script = Some("/opt/script.py".into());
    config.rules[0].program_script_sha256 = Some("z".repeat(64));
    assert!(
        FirewallManager::validate(&config)
            .unwrap_err()
            .contains("invalid interpreter script SHA-256")
    );
}

#[test]
fn rule_shapes_drive_engine_requirements_without_mode_short_circuit() {
    let mut manager = fake_manager();
    manager.config.enabled = true;
    manager.config.mode = FirewallMode::SilentAllow;
    manager.config.input_policy = FirewallInputPolicy::AllowAll;
    manager.config.rules = vec![FirewallRule {
        id: "shapes".into(),
        enabled: true,
        action: RuleAction::Block,
        direction: RuleDirection::Outbound,
        program: Some("/usr/bin/example".into()),
        ..Default::default()
    }];
    assert!(manager.wants_prompt_engine());
    assert!(manager.wants_block_log_engine());
    assert!(!manager.wants_inbound_block_log_engine());
    manager.config.rules[0].direction = RuleDirection::Inbound;
    assert!(manager.wants_inbound_block_log_engine());
}

#[test]
fn hit_metadata_persistence_waits_for_the_throttle_interval() {
    let mut manager = fake_manager();
    manager.kernel_counter_persisted_at = Some(Instant::now());
    let before = manager.kernel_counter_persisted_at;
    manager.persist_hit_metadata_if_due(true);
    assert_eq!(manager.kernel_counter_persisted_at, before);
}

struct DefaultOnlyExecutor;

impl FirewallExecutor for DefaultOnlyExecutor {
    fn apply(
        &mut self,
        _config: &FirewallConfigState,
        _dns_answers: &snm_core::DnsAnswerSnapshot,
        _local_dns_ready: bool,
    ) -> Result<(), String> {
        Ok(())
    }

    fn clear(&mut self) -> Result<(), String> {
        Ok(())
    }
}

#[test]
fn executor_default_capability_fallbacks_are_explicit_and_inert() {
    let executor = DefaultOnlyExecutor;
    assert!(executor.backend_warnings().is_empty());
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    assert!(executor.kernel_rule_counters().unwrap().is_empty());
    #[cfg(target_os = "linux")]
    {
        let status = executor
            .forwarding_traffic(&FirewallForwardingConfig::default())
            .unwrap();
        assert!(!status.available);
        assert!(status.detail.contains("not implemented by this executor"));
    }
}

#[test]
fn corrupt_blocked_history_falls_back_to_empty_instead_of_failing_manager_load() {
    let (_guard, dir) = crate::state::test_support::isolated_state_dir("firewall-corrupt-history");
    state::write_setting(BLOCKED_HISTORY_KEY, "not json").unwrap();
    assert!(load_blocked_history().is_empty());
    let manager = fake_manager();
    assert!(manager.status().blocked.is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(target_os = "linux")]
#[test]
fn forwarded_device_zone_interfaces_are_resolved_and_missing_zones_are_empty() {
    let zone = snm_core::ForwardingZone {
        id: "trusted".into(),
        name: "Trusted LAN".into(),
        enabled: true,
        interfaces: vec!["lan0".into(), "lan1".into()],
        note: String::new(),
    };
    let mut rule = test_forwarded_device_rule("zone");
    rule.interface = None;
    rule.zone_id = Some("trusted".into());
    let interfaces = forwarded_device_rule_interfaces(&rule, std::slice::from_ref(&zone));
    assert!(interfaces.contains("lan0"));
    assert!(interfaces.contains("lan1"));
    rule.zone_id = Some("missing".into());
    assert!(forwarded_device_rule_interfaces(&rule, std::slice::from_ref(&zone)).is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn boot_id_change_evicts_until_reboot_host_and_device_rules_on_load() {
    let (_guard, dir) =
        crate::state::test_support::isolated_state_dir("firewall-until-reboot-load");
    let mut config = FirewallConfigState::default();
    config.boot_id = "not-the-current-test-boot".into();
    config.builtin_rules_seed_version = u32::MAX;
    config.rules = vec![
        FirewallRule {
            id: "reboot-host".into(),
            lifetime: snm_core::RuleLifetime::UntilReboot,
            ..Default::default()
        },
        FirewallRule {
            id: "permanent-host".into(),
            ..Default::default()
        },
    ];
    let mut reboot_device = test_forwarded_device_rule("reboot-device");
    reboot_device.expiry = snm_core::ForwardedDeviceRuleExpiry::UntilReboot;
    let permanent_device = test_forwarded_device_rule("permanent-device");
    config.forwarding.device_rules = vec![reboot_device, permanent_device];
    let persisted = PersistedFirewallConfig {
        config,
        kernel_counter_samples: Default::default(),
        lifetime_process_seen: Default::default(),
    };
    state::write_setting(CONFIG_KEY, &serde_json::to_string(&persisted).unwrap()).unwrap();

    let manager = fake_manager();
    assert_eq!(manager.config.rules.len(), 1);
    assert_eq!(manager.config.rules[0].id, "permanent-host");
    assert_eq!(manager.config.forwarding.device_rules.len(), 1);
    assert_eq!(
        manager.config.forwarding.device_rules[0].id,
        "permanent-device"
    );
    let _ = std::fs::remove_dir_all(dir);
}

struct CountingExecutor {
    kernel_counter_calls: Arc<Mutex<usize>>,
}

impl FirewallExecutor for CountingExecutor {
    fn apply(
        &mut self,
        _config: &FirewallConfigState,
        _dns_answers: &snm_core::DnsAnswerSnapshot,
        _local_dns_ready: bool,
    ) -> Result<(), String> {
        Ok(())
    }

    fn clear(&mut self) -> Result<(), String> {
        Ok(())
    }

    fn kernel_rule_counters(&self) -> Result<std::collections::HashMap<String, u64>, String> {
        *self.kernel_counter_calls.lock().unwrap() += 1;
        Ok(std::collections::HashMap::new())
    }
}

#[cfg(target_os = "linux")]
#[test]
fn kernel_counter_harvest_respects_the_configured_scan_interval() {
    let (_guard, dir) = crate::state::test_support::isolated_state_dir("firewall-counter-throttle");
    let calls = Arc::new(Mutex::new(0usize));
    let mut manager = FirewallManager::load_with_executor_and_engine_support(
        Box::new(CountingExecutor {
            kernel_counter_calls: Arc::clone(&calls),
        }),
        false,
    );
    manager.active = true;
    manager.config.enabled = true;
    manager.config.rules = vec![FirewallRule {
        id: "countered".into(),
        enabled: true,
        ..Default::default()
    }];
    manager.kernel_counter_scanned_at = Some(Instant::now());
    manager.harvest_kernel_counters(false);
    assert_eq!(*calls.lock().unwrap(), 0);
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(target_os = "linux")]
#[test]
fn forwarded_device_sync_throttles_and_neighbour_mismatch_is_warning_without_mutation() {
    let (_guard, dir) =
        crate::state::test_support::isolated_state_dir("firewall-device-sync-throttle");
    let mut manager = fake_manager();
    manager.active = true;
    manager.config.enabled = true;
    manager.config.forwarding.enabled = true;
    let mut rule = test_forwarded_device_rule("synced");
    rule.interface = Some("snm-missing-test0".into());
    rule.zone_id = None;
    if let Ok(neighbours) = read_linux_neighbour_table()
        && let Some(entry) = neighbours.first()
    {
        rule.device_mac = Some(entry.mac.clone());
    }
    manager.config.forwarding.device_rules = vec![rule.clone()];

    manager.forwarded_device_sets_scanned_at = Some(Instant::now());
    let scanned_at = manager.forwarded_device_sets_scanned_at;
    manager.sync_forwarded_device_address_sets(false);
    assert_eq!(manager.forwarded_device_sets_scanned_at, scanned_at);

    manager.forwarded_device_sets_scanned_at = None;
    let v4 = snm_fw::linux::forwarded_device_address_set_name(&rule.id, false);
    let v6 = snm_fw::linux::forwarded_device_address_set_name(&rule.id, true);
    manager
        .forwarded_device_set_elements
        .insert(v4, std::collections::BTreeSet::<std::net::IpAddr>::new());
    manager
        .forwarded_device_set_elements
        .insert(v6, std::collections::BTreeSet::<std::net::IpAddr>::new());
    manager.sync_forwarded_device_address_sets(false);
    assert!(manager.forwarded_device_set_error.is_none());
    if read_linux_neighbour_table()
        .ok()
        .and_then(|neighbours| neighbours.first().cloned())
        .is_some_and(|entry| entry.mac == rule.device_mac.clone().unwrap_or_default())
    {
        assert!(
            manager
                .forwarded_device_interface_warnings
                .iter()
                .any(|warning| warning.contains("seen on another interface")),
            "missing cross-interface warning: {:?}",
            manager.forwarded_device_interface_warnings
        );
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(target_os = "linux")]
#[test]
fn persistence_prunes_until_app_process_state_to_live_rule_ids() {
    let (_guard, dir) = crate::state::test_support::isolated_state_dir("firewall-persist-prune");
    let mut manager = fake_manager();
    manager.config.rules = vec![FirewallRule {
        id: "live".into(),
        enabled: true,
        lifetime: snm_core::RuleLifetime::UntilAppExits,
        ..Default::default()
    }];
    manager.lifetime_process_seen = HashSet::from(["live".to_string(), "stale".to_string()]);
    manager.persist().unwrap();
    let stored = state::read_setting(CONFIG_KEY).unwrap().unwrap();
    let persisted: PersistedFirewallConfig = serde_json::from_str(&stored).unwrap();
    assert_eq!(
        persisted.lifetime_process_seen,
        HashSet::from(["live".to_string()])
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn safe_apply_replacement_preserves_the_original_pending_rollback_target() {
    let (_guard, dir) = crate::state::test_support::isolated_state_dir("firewall-pending-target");
    let mut manager = fake_manager();
    manager.config.enabled = true;
    manager.active = true;
    let original = FirewallConfigState {
        input_policy: FirewallInputPolicy::AllowAll,
        ..Default::default()
    };
    manager.pending = Some(PendingApply {
        previous: original.clone(),
        rollback_unix_ms: state::now_unix_ms() + SAFE_APPLY_MS,
    });
    let next = FirewallConfigState {
        input_policy: FirewallInputPolicy::Drop,
        ..Default::default()
    };
    manager
        .replace_config(next, state::local_cli_actor(), "test_replace")
        .unwrap();
    assert_eq!(
        manager.pending.as_ref().unwrap().previous.input_policy,
        original.input_policy
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn enabling_with_existing_pending_change_preserves_the_original_rollback_target() {
    let (_guard, dir) = crate::state::test_support::isolated_state_dir("firewall-enable-target");
    let mut manager = fake_manager();
    manager.config.input_policy = FirewallInputPolicy::Drop;
    let original = FirewallConfigState {
        input_policy: FirewallInputPolicy::AllowAll,
        ..Default::default()
    };
    manager.pending = Some(PendingApply {
        previous: original.clone(),
        rollback_unix_ms: state::now_unix_ms() + SAFE_APPLY_MS,
    });
    manager.set_enabled(true, state::local_cli_actor()).unwrap();
    assert_eq!(
        manager.pending.as_ref().unwrap().previous.input_policy,
        original.input_policy
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn manual_rollback_reports_forwarded_device_rule_changes_with_safe_apply_context() {
    let (_guard, dir) =
        crate::state::test_support::isolated_state_dir("firewall-rollback-device-event");
    let mut manager = fake_manager();
    manager.config.forwarding.device_rules = vec![test_forwarded_device_rule("rollbacked")];
    manager.pending = Some(PendingApply {
        previous: FirewallConfigState::default(),
        rollback_unix_ms: state::now_unix_ms() + SAFE_APPLY_MS,
    });
    manager.rollback_apply(state::local_cli_actor()).unwrap();
    let events = manager.status().forwarded_device_rule_events;
    assert!(
        events
            .iter()
            .any(|event| event.starts_with("Safe-apply rollback:")
                && event.contains("was deleted")),
        "{events:?}"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(target_os = "linux")]
#[test]
fn until_app_exits_tracking_prunes_state_for_removed_rules_before_scanning() {
    let mut manager = fake_manager();
    manager.config.rules = vec![FirewallRule {
        id: "live-until".into(),
        enabled: true,
        lifetime: snm_core::RuleLifetime::UntilAppExits,
        ..Default::default()
    }];
    manager.lifetime_process_seen =
        HashSet::from(["live-until".to_string(), "removed-until".to_string()]);
    manager.lifetime_process_running =
        HashSet::from(["live-until".to_string(), "removed-until".to_string()]);
    manager.update_until_app_exits_process_state();
    assert!(
        manager.lifetime_process_seen.contains("live-until")
            || manager.lifetime_process_seen.is_empty()
    );
    assert!(!manager.lifetime_process_seen.contains("removed-until"));
    assert!(!manager.lifetime_process_running.contains("removed-until"));
}
