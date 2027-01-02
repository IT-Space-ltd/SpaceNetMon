use super::*;

fn values(entries: &[(&str, &str)]) -> AssistantPrefill {
    entries
        .iter()
        .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
        .collect()
}

#[test]
fn every_playbook_target_has_a_typed_mapping() {
    assert!(all_known_targets_have_typed_mappings());
}

#[test]
fn empty_firewall_rule_prefill_is_detected_without_note_prefill() {
    assert!(FirewallRulePrefill::default().is_empty_draft());
    for prefill in [
        FirewallRulePrefill {
            destination: Some("example.com".to_string()),
            ..FirewallRulePrefill::default()
        },
        FirewallRulePrefill {
            app: Some("Example App".to_string()),
            ..FirewallRulePrefill::default()
        },
        FirewallRulePrefill {
            create_block_rule: true,
            ..FirewallRulePrefill::default()
        },
    ] {
        assert!(!prefill.is_empty_draft());
    }
}

#[test]
fn unknown_adjust_target_is_rejected_honestly() {
    let error = plan_adjustment("generated_target", &AssistantPrefill::new(), &[])
        .expect_err("unknown target must not be routed");
    assert!(matches!(error, AssistantAdjustError::UnknownTarget(_)));
    assert!(error.user_message().contains("not registered"));
}

#[test]
fn every_supported_target_plans_with_complete_deterministic_prefill() {
    let values = values(&[
        ("rule_id", "rule-1"),
        ("other_rule_id", "rule-2"),
        ("shadow_rule_id", "rule-3"),
        ("destination", "example.com"),
        ("ip", "192.0.2.10"),
        ("port", "443"),
        ("protocol", "tcp"),
        ("direction", "outbound"),
        ("action", "block"),
        ("app", "Example App"),
        ("interface", "wlan0"),
        ("device_id", "device-1"),
        ("other_device_id", "device-2"),
        ("device_name", "Tablet"),
        ("address", "192.0.2.20"),
        ("mac", "02:11:22:33:44:55"),
        ("domain", "example.com"),
        ("pattern", "*.example.com"),
        ("list_id", "1"),
        ("list_name", "Example list"),
        ("item_key", "app:host"),
        ("group", "Network"),
    ]);
    for target in KNOWN_ADJUST_TARGETS {
        assert!(
            plan_adjustment(target, &values, &["create_device_rule".to_string()]).is_ok(),
            "target {target} should produce a typed plan"
        );
    }
}

#[test]
fn every_supported_target_maps_to_its_editor_family() {
    let values = values(&[
        ("rule_id", "rule-1"),
        ("other_rule_id", "rule-2"),
        ("shadow_rule_id", "rule-3"),
        ("destination", "example.com"),
        ("ip", "192.0.2.10"),
        ("port", "443"),
        ("protocol", "tcp"),
        ("direction", "outbound"),
        ("action", "block"),
        ("app", "Example App"),
        ("interface", "wlan0"),
        ("device_id", "device-1"),
        ("other_device_id", "device-2"),
        ("device_name", "Tablet"),
        ("address", "192.0.2.20"),
        ("mac", "02:11:22:33:44:55"),
        ("domain", "example.com"),
        ("pattern", "*.example.com"),
        ("list_id", "1"),
        ("list_name", "Example list"),
        ("resolver", "192.0.2.53"),
        ("item_key", "app:host"),
        ("group", "Network"),
    ]);
    let actions = [
        "create_device_rule".to_string(),
        "add_allow_entry".to_string(),
        "add_block_entry".to_string(),
    ];
    for (target, family) in [
        ("adblock_allow_list", "personal-list"),
        ("adblock_custom_block_list", "personal-list"),
        ("adblock_list_settings", "adblock-list"),
        ("app_details", "app"),
        ("assistant_settings", "assistant-settings"),
        ("dns_bypass_settings", "dns"),
        ("encrypted_dns_settings", "dns"),
        ("firewall_control_settings", "firewall-control"),
        ("firewall_default_policy_settings", "default-policy"),
        ("firewall_rule_editor", "rule"),
        ("firewall_rule_group_assignment", "group-assignment"),
        ("firewall_rule_list_expired", "expired-list"),
        ("firewall_service_status_settings", "service-status"),
        ("forwarded_device_rule_editor", "forwarded-device"),
        ("network_device_details", "network-device"),
        ("network_graph_highlight_devices", "network-graph"),
        ("resolver_settings", "dns"),
        ("scorecard_details", "scorecard"),
        ("tls_inspection_exclusions", "tls-exclusions"),
        ("tls_inspection_settings", "tls-settings"),
    ] {
        let plan = plan_adjustment(target, &values, &actions).expect("typed plan");
        let matched = matches!(
            (family, plan),
            ("personal-list", AssistantAdjustPlan::AdblockPersonalList(_))
                | (
                    "adblock-list",
                    AssistantAdjustPlan::AdblockListSettings { .. }
                )
                | ("app", AssistantAdjustPlan::AppDetails { .. })
                | (
                    "assistant-settings",
                    AssistantAdjustPlan::AssistantSettings { .. }
                )
                | ("dns", AssistantAdjustPlan::DnsSettings { .. })
                | (
                    "firewall-control",
                    AssistantAdjustPlan::FirewallControlSettings
                )
                | (
                    "default-policy",
                    AssistantAdjustPlan::FirewallDefaultPolicySettings { .. }
                )
                | ("rule", AssistantAdjustPlan::FirewallRuleEditor(_))
                | (
                    "group-assignment",
                    AssistantAdjustPlan::FirewallRuleGroupAssignment
                )
                | ("expired-list", AssistantAdjustPlan::FirewallRuleListExpired)
                | (
                    "service-status",
                    AssistantAdjustPlan::FirewallServiceStatusSettings
                )
                | (
                    "forwarded-device",
                    AssistantAdjustPlan::ForwardedDeviceRuleEditor(_)
                )
                | (
                    "network-device",
                    AssistantAdjustPlan::NetworkDeviceDetails(_)
                )
                | (
                    "network-graph",
                    AssistantAdjustPlan::NetworkGraphHighlightDevices(_)
                )
                | ("scorecard", AssistantAdjustPlan::ScorecardDetails { .. })
                | (
                    "tls-exclusions",
                    AssistantAdjustPlan::TlsInspectionExclusions { .. }
                )
                | ("tls-settings", AssistantAdjustPlan::TlsInspectionSettings)
        );
        assert!(matched, "target {target} mapped to the wrong editor family");
    }
}

#[test]
fn settings_and_network_plans_retain_deterministic_context() {
    let values = values(&[
        ("direction", "outbound"),
        ("resolver", "192.0.2.53"),
        ("app", "Example App"),
        ("device_id", "device-1"),
        ("address", "192.0.2.20"),
        ("mac", "02:11:22:33:44:55"),
    ]);
    let AssistantAdjustPlan::FirewallDefaultPolicySettings { direction } =
        plan_adjustment("firewall_default_policy_settings", &values, &[]).expect("policy plan")
    else {
        panic!("wrong plan")
    };
    assert_eq!(direction.as_deref(), Some("outbound"));
    let AssistantAdjustPlan::DnsSettings {
        target,
        resolver,
        app,
    } = plan_adjustment("resolver_settings", &values, &[]).expect("resolver plan")
    else {
        panic!("wrong plan")
    };
    assert_eq!(target, DnsSettingsTarget::Resolver);
    assert_eq!(resolver.as_deref(), Some("192.0.2.53"));
    assert_eq!(app.as_deref(), Some("Example App"));
    let AssistantAdjustPlan::NetworkDeviceDetails(device) =
        plan_adjustment("network_device_details", &values, &[]).expect("device plan")
    else {
        panic!("wrong plan")
    };
    assert_eq!(device.device_id.as_deref(), Some("device-1"));
    assert_eq!(device.address.as_deref(), Some("192.0.2.20"));
    assert_eq!(device.mac.as_deref(), Some("02:11:22:33:44:55"));
}

#[test]
fn firewall_rule_plan_uses_only_prefill_facts_and_actions() {
    let values = values(&[
        ("rule_id", "rule-1"),
        ("other_rule_id", "rule-2"),
        ("destination", "example.com"),
        ("port", "443"),
        ("interface", "wlan0"),
    ]);
    let plan = plan_adjustment(
        "firewall_rule_editor",
        &values,
        &["create_block_rule".to_string()],
    )
    .expect("rule plan");
    let AssistantAdjustPlan::FirewallRuleEditor(rule) = plan else {
        panic!("wrong plan")
    };
    assert_eq!(rule.rule_id.as_deref(), Some("rule-1"));
    assert_eq!(rule.other_rule_id.as_deref(), Some("rule-2"));
    assert_eq!(rule.destination.as_deref(), Some("example.com"));
    assert_eq!(rule.port.as_deref(), Some("443"));
    assert_eq!(rule.interface.as_deref(), Some("wlan0"));
    assert!(rule.create_block_rule);
}

#[test]
fn existing_rule_actions_require_rule_id_instead_of_creating_a_draft() {
    let error = plan_adjustment(
        "firewall_rule_editor",
        &values(&[("rule_name", "Example rule")]),
        &["disable".to_string()],
    )
    .expect_err("existing-rule action without an id must be unavailable");
    assert!(matches!(
        error,
        AssistantAdjustError::MissingFact { key: "rule_id", .. }
    ));
}

#[test]
fn forwarded_device_plan_requires_an_address() {
    let error = plan_adjustment(
        "forwarded_device_rule_editor",
        &values(&[("device_name", "Tablet")]),
        &[],
    )
    .expect_err("missing address must be unavailable");
    assert!(matches!(
        error,
        AssistantAdjustError::MissingFact { key: "address", .. }
    ));
}

#[test]
fn personal_allow_entry_is_appended_only_for_add_actions() {
    let values = values(&[("domain", "example.com")]);
    let AssistantAdjustPlan::AdblockPersonalList(plan) = plan_adjustment(
        "adblock_allow_list",
        &values,
        &["add_allow_entry".to_string()],
    )
    .expect("allow plan") else {
        panic!("wrong plan")
    };
    assert!(plan.allow_list);
    assert!(plan.add_if_missing);
    assert_eq!(
        prefill_personal_list_draft("one.test\n", &plan.entry, true).unwrap(),
        "one.test\nexample.com\n"
    );
    assert!(prefill_personal_list_draft("one.test\n", &plan.entry, false).is_err());
}

#[test]
fn existing_personal_entry_is_moved_to_top_without_changing_rules() {
    assert_eq!(
        prefill_personal_list_draft(
            "one.test\n*.broad.example\nthree.test\n",
            "*.broad.example",
            false
        )
        .unwrap(),
        "*.broad.example\none.test\nthree.test\n"
    );
}

#[test]
fn comma_prefill_deduplicates_without_applying() {
    assert_eq!(
        prefill_comma_list_draft("bank.example", "health.example").unwrap(),
        "bank.example, health.example"
    );
    assert_eq!(
        prefill_comma_list_draft("Bank.example", "bank.example").unwrap(),
        "Bank.example"
    );
}

#[test]
fn scorecard_plan_requires_stable_item_key() {
    assert!(plan_adjustment("scorecard_details", &AssistantPrefill::new(), &[]).is_err());
    let plan = plan_adjustment(
        "scorecard_details",
        &values(&[("item_key", "app:host")]),
        &[],
    )
    .expect("scorecard plan");
    assert_eq!(
        plan,
        AssistantAdjustPlan::ScorecardDetails {
            item_key: "app:host".into()
        }
    );
}
#[test]
fn assistant_settings_actions_plan_focus_without_applying_changes() {
    let values = values(&[("app", "Example App"), ("group", "Network")]);
    let AssistantAdjustPlan::AssistantSettings {
        focus,
        group,
        mute_app,
    } = plan_adjustment(
        "assistant_settings",
        &values,
        &["edit_sensitivity".to_string()],
    )
    .expect("assistant sensitivity plan")
    else {
        panic!("wrong plan")
    };
    assert_eq!(focus, AssistantSettingsFocus::Sensitivity);
    assert_eq!(group, None);
    assert_eq!(mute_app, None);

    let AssistantAdjustPlan::AssistantSettings {
        focus,
        group,
        mute_app,
    } = plan_adjustment(
        "assistant_settings",
        &values,
        &["mute_application".to_string()],
    )
    .expect("assistant mute plan")
    else {
        panic!("wrong plan")
    };
    assert_eq!(focus, AssistantSettingsFocus::MutedApplications);
    assert_eq!(group, None);
    assert_eq!(mute_app.as_deref(), Some("Example App"));

    let AssistantAdjustPlan::AssistantSettings { focus, group, .. } = plan_adjustment(
        "assistant_settings",
        &values,
        &["edit_assistant_group".to_string()],
    )
    .expect("assistant group plan") else {
        panic!("wrong plan")
    };
    assert_eq!(focus, AssistantSettingsFocus::FindingGroups);
    assert_eq!(group.as_deref(), Some("Network"));
}

#[test]
fn assistant_settings_click_action_selection_never_stages_unchosen_mute() {
    let declared = vec![
        "mute_application".to_string(),
        "edit_sensitivity".to_string(),
    ];
    assert_eq!(
        assistant_settings_click_actions(&declared, Some("mute_application")),
        Some(vec!["mute_application".to_string()])
    );
    assert_eq!(
        assistant_settings_click_actions(&declared, Some("edit_sensitivity")),
        Some(vec!["edit_sensitivity".to_string()])
    );
    assert_eq!(
        assistant_settings_click_actions(&declared, None),
        Some(vec!["edit_sensitivity".to_string()])
    );
    assert_eq!(
        assistant_settings_click_actions(&declared, Some("delete")),
        None
    );

    let mute_only = vec!["mute_application".to_string()];
    assert_eq!(
        assistant_settings_click_actions(&mute_only, None),
        Some(vec!["mute_application".to_string()])
    );
}

#[test]
fn assistant_settings_rejects_missing_or_invalid_deterministic_prefill() {
    let error = plan_adjustment(
        "assistant_settings",
        &AssistantPrefill::new(),
        &["mute_application".to_string()],
    )
    .expect_err("mute without an application fact must be unavailable");
    assert!(matches!(
        error,
        AssistantAdjustError::MissingFact { key: "app", .. }
    ));

    let error = plan_adjustment(
        "assistant_settings",
        &values(&[("group", "Everything")]),
        &["edit_assistant_group".to_string()],
    )
    .expect_err("unknown assistant group must be unavailable");
    assert!(matches!(
        error,
        AssistantAdjustError::InvalidFact { key: "group", .. }
    ));
}
