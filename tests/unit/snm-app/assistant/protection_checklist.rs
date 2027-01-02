use super::*;
use snm_core::{EncryptedDnsConfig, EncryptedDnsRuntimeStatus};

fn adblock_status() -> AdblockStatus {
    AdblockStatus {
        enabled: true,
        resolver_running: true,
        paused_until_unix_ms: 0,
        listen_port: 53,
        bound_addresses: vec!["127.0.0.1:53".into()],
        upstreams: vec!["192.0.2.53:53".into()],
        blocked_answer: "zero".into(),
        query_log_mode: "Full".into(),
        encrypted_dns: EncryptedDnsConfig {
            enabled: true,
            ..Default::default()
        },
        encrypted_dns_status: EncryptedDnsRuntimeStatus {
            active: true,
            ..Default::default()
        },
        lan_dns: Default::default(),
        domain_rule_count: 0,
        network_rule_count: 0,
        unsupported_lines: 0,
        lists: Vec::new(),
        stats: Default::default(),
        recent_queries: Vec::new(),
        personal_allow_content: String::new(),
        personal_block_content: String::new(),
        last_error: None,
    }
}

fn active_firewall_status() -> FirewallDaemonStatus {
    FirewallDaemonStatus {
        enabled: true,
        active: true,
        input_policy: "drop".into(),
        mode: "silent_deny".into(),
        threat_firewall_enabled: true,
        threat_firewall_active: true,
        threat_firewall_indicators: 1,
        ..Default::default()
    }
}

fn active_tls_status() -> TlsInspectionStatus {
    TlsInspectionStatus {
        enabled: true,
        proxy_running: true,
        ..Default::default()
    }
}

#[test]
fn missing_statuses_are_explicitly_not_available() {
    let rows = evaluate_protection_checklist(None, None, None);
    assert_eq!(rows.len(), PROTECTION_CHECKLIST_ROW_COUNT);
    assert!(
        rows.iter()
            .all(|row| row.state == ProtectionChecklistState::NotAvailable)
    );
    assert!(rows.iter().all(|row| row.state_label == "Not available"));
}

#[test]
fn active_statuses_produce_the_exact_ordered_keyed_rows() {
    let firewall = active_firewall_status();
    let adblock = adblock_status();
    let tls = active_tls_status();
    let rows = evaluate_protection_checklist(Some(&firewall), Some(&adblock), Some(&tls));
    let keys = rows.clone().map(|row| (row.row_key, row.label, row.state));
    assert_eq!(
        keys,
        [
            (ROW_FIREWALL_KEY, "Firewall", ProtectionChecklistState::On),
            (
                ROW_DEFAULT_POLICY_KEY,
                "Default policy",
                ProtectionChecklistState::On
            ),
            (
                ROW_THREAT_BLOCKING_KEY,
                "Threat blocking",
                ProtectionChecklistState::On
            ),
            (
                ROW_AD_BLOCKING_KEY,
                "Ad blocking",
                ProtectionChecklistState::On
            ),
            (
                ROW_ENCRYPTED_DNS_KEY,
                "Encrypted DNS",
                ProtectionChecklistState::On
            ),
            (
                ROW_CONNECTION_INSPECTION_KEY,
                "Connection inspection",
                ProtectionChecklistState::On
            ),
        ]
    );
    assert!(rows.iter().all(|row| row.state_key == STATE_ON_KEY));
    assert!(rows.iter().all(|row| row.state_rank == 2));
    assert!(rows.iter().all(|row| row.action_label == "Open controls"));
}

#[test]
fn inactive_runtime_parts_are_off_not_not_available() {
    let mut firewall = active_firewall_status();
    firewall.active = false;
    firewall.threat_firewall_active = false;
    let mut adblock = adblock_status();
    adblock.resolver_running = false;
    adblock.encrypted_dns_status.active = false;
    let mut tls = active_tls_status();
    tls.proxy_running = false;
    let rows = evaluate_protection_checklist(Some(&firewall), Some(&adblock), Some(&tls));
    assert_eq!(rows[0].state, ProtectionChecklistState::Off);
    assert_eq!(rows[2].state, ProtectionChecklistState::Off);
    assert_eq!(rows[3].state, ProtectionChecklistState::Off);
    assert_eq!(rows[4].state, ProtectionChecklistState::Off);
    assert_eq!(rows[5].state, ProtectionChecklistState::Off);
}

#[test]
fn restrictive_default_policy_requires_both_directions() {
    assert_eq!(
        default_policy_state("drop", "silent_deny"),
        Some(ProtectionChecklistState::On)
    );
    assert_eq!(
        default_policy_state("reject", "ask"),
        Some(ProtectionChecklistState::On)
    );
    assert_eq!(
        default_policy_state("allow_all", "silent_deny"),
        Some(ProtectionChecklistState::Off)
    );
    assert_eq!(
        default_policy_state("drop", "silent_allow"),
        Some(ProtectionChecklistState::Off)
    );
}

#[test]
fn unrecognized_future_policy_values_are_not_guessed() {
    assert_eq!(default_policy_state("future_policy", "silent_deny"), None);
    assert_eq!(default_policy_state("drop", "future_mode"), None);
}

#[test]
fn threat_blocking_requires_enabled_active_enforcement_and_an_enabled_indicator() {
    let mut status = active_firewall_status();
    assert!(threat_blocking_active(&status));
    status.threat_firewall_indicators = 0;
    assert!(!threat_blocking_active(&status));
    status.threat_firewall_domain_indicators = 1;
    assert!(threat_blocking_active(&status));
    status.threat_firewall_enabled = false;
    assert!(!threat_blocking_active(&status));
}

#[test]
fn paused_adblock_is_not_on() {
    let mut status = adblock_status();
    status.paused_until_unix_ms = 1;
    let rows = evaluate_protection_checklist(None, Some(&status), None);
    assert_eq!(rows[3].state, ProtectionChecklistState::Off);
}

#[test]
fn missing_tls_implementation_is_explicitly_not_available() {
    let mut status = active_tls_status();
    status.implementation_available = false;
    let rows = evaluate_protection_checklist(None, None, Some(&status));
    assert_eq!(rows[5].state, ProtectionChecklistState::NotAvailable);
}

#[test]
fn keyed_text_registry_is_complete_and_uses_no_forbidden_verdict_words() {
    let keys = [
        TITLE_KEY,
        ACTION_OPEN_CONTROLS_KEY,
        STATE_ON_KEY,
        STATE_OFF_KEY,
        STATE_NOT_AVAILABLE_KEY,
        LABEL_FIREWALL_KEY,
        LABEL_DEFAULT_POLICY_KEY,
        LABEL_THREAT_BLOCKING_KEY,
        LABEL_AD_BLOCKING_KEY,
        LABEL_ENCRYPTED_DNS_KEY,
        LABEL_CONNECTION_INSPECTION_KEY,
    ];
    for key in keys {
        let value = checklist_text(key).expect("registered key");
        let lower = value.to_ascii_lowercase();
        for forbidden in ["safe", "trusted", "malware", "malicious"] {
            assert!(!lower.contains(forbidden), "{key} contains {forbidden}");
        }
    }
    assert_eq!(
        checklist_text("assistant.protection_checklist.unknown"),
        None
    );
}

#[test]
fn navigation_keys_are_stable_and_row_ordered() {
    assert_eq!(
        ProtectionChecklistRowKey::ALL.map(|row| row.navigation_key()),
        [
            TARGET_FIREWALL_CONTROL_SETTINGS,
            TARGET_FIREWALL_DEFAULT_POLICY_SETTINGS,
            TARGET_THREAT_INTELLIGENCE_SETTINGS,
            TARGET_ADBLOCK_LIST_SETTINGS,
            TARGET_ENCRYPTED_DNS_SETTINGS,
            TARGET_TLS_INSPECTION_SETTINGS,
        ]
    );
}

#[test]
fn checklist_state_array_preserves_row_order() {
    let firewall = active_firewall_status();
    let adblock = adblock_status();
    let tls = active_tls_status();
    let rows = evaluate_protection_checklist(Some(&firewall), Some(&adblock), Some(&tls));
    assert_eq!(
        protection_checklist_states(&rows),
        [ProtectionChecklistState::On; PROTECTION_CHECKLIST_ROW_COUNT]
    );
}
