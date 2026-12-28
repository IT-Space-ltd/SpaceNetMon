//! Deterministic Protection checklist projection for the Assistant panel.
//!
//! This module only reclassifies status objects the UI already receives. It
//! does not collect facts, create findings, score anything, perform IPC, or
//! access storage, threads, the filesystem, or the network.

use snm_core::{
    AdblockStatus, FirewallDaemonStatus, FirewallInputPolicy, FirewallMode, TlsInspectionStatus,
};

pub const PROTECTION_CHECKLIST_ROW_COUNT: usize = 6;

pub const TITLE_KEY: &str = "assistant.protection_checklist.title";
pub const ACTION_OPEN_CONTROLS_KEY: &str = "assistant.protection_checklist.action.open_controls";
pub const STATE_ON_KEY: &str = "assistant.protection_checklist.state.on";
pub const STATE_OFF_KEY: &str = "assistant.protection_checklist.state.off";
pub const STATE_NOT_AVAILABLE_KEY: &str = "assistant.protection_checklist.state.not_available";

pub const ROW_FIREWALL_KEY: &str = "assistant.protection_checklist.row.firewall";
pub const ROW_DEFAULT_POLICY_KEY: &str = "assistant.protection_checklist.row.default_policy";
pub const ROW_THREAT_BLOCKING_KEY: &str = "assistant.protection_checklist.row.threat_blocking";
pub const ROW_AD_BLOCKING_KEY: &str = "assistant.protection_checklist.row.ad_blocking";
pub const ROW_ENCRYPTED_DNS_KEY: &str = "assistant.protection_checklist.row.encrypted_dns";
pub const ROW_CONNECTION_INSPECTION_KEY: &str =
    "assistant.protection_checklist.row.connection_inspection";

pub const LABEL_FIREWALL_KEY: &str = "assistant.protection_checklist.label.firewall";
pub const LABEL_DEFAULT_POLICY_KEY: &str = "assistant.protection_checklist.label.default_policy";
pub const LABEL_THREAT_BLOCKING_KEY: &str = "assistant.protection_checklist.label.threat_blocking";
pub const LABEL_AD_BLOCKING_KEY: &str = "assistant.protection_checklist.label.ad_blocking";
pub const LABEL_ENCRYPTED_DNS_KEY: &str = "assistant.protection_checklist.label.encrypted_dns";
pub const LABEL_CONNECTION_INSPECTION_KEY: &str =
    "assistant.protection_checklist.label.connection_inspection";

pub const TARGET_FIREWALL_CONTROL_SETTINGS: &str = "firewall_control_settings";
pub const TARGET_FIREWALL_DEFAULT_POLICY_SETTINGS: &str = "firewall_default_policy_settings";
pub const TARGET_THREAT_INTELLIGENCE_SETTINGS: &str = "threat_intelligence_settings";
pub const TARGET_ADBLOCK_LIST_SETTINGS: &str = "adblock_list_settings";
pub const TARGET_ENCRYPTED_DNS_SETTINGS: &str = "encrypted_dns_settings";
pub const TARGET_TLS_INSPECTION_SETTINGS: &str = "tls_inspection_settings";

/// Returns the English text for a stable interface string key. Hungarian or
/// another translation can later replace the lookup body without changing the
/// row model, tests, or Slint property names.
pub fn checklist_text(key: &str) -> Option<&'static str> {
    match key {
        TITLE_KEY => Some("Protection checklist"),
        ACTION_OPEN_CONTROLS_KEY => Some("Open controls"),
        STATE_ON_KEY => Some("On"),
        STATE_OFF_KEY => Some("Off"),
        STATE_NOT_AVAILABLE_KEY => Some("Not available"),
        LABEL_FIREWALL_KEY => Some("Firewall"),
        LABEL_DEFAULT_POLICY_KEY => Some("Default policy"),
        LABEL_THREAT_BLOCKING_KEY => Some("Threat blocking"),
        LABEL_AD_BLOCKING_KEY => Some("Ad blocking"),
        LABEL_ENCRYPTED_DNS_KEY => Some("Encrypted DNS"),
        LABEL_CONNECTION_INSPECTION_KEY => Some("Connection inspection"),
        _ => None,
    }
}

fn text(key: &'static str) -> &'static str {
    checklist_text(key).expect("registered protection checklist string key")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtectionChecklistState {
    On,
    Off,
    NotAvailable,
}

impl ProtectionChecklistState {
    pub fn key(self) -> &'static str {
        match self {
            Self::On => STATE_ON_KEY,
            Self::Off => STATE_OFF_KEY,
            Self::NotAvailable => STATE_NOT_AVAILABLE_KEY,
        }
    }

    pub fn label(self) -> &'static str {
        text(self.key())
    }

    /// Slint color/tone rank: 2 on, 1 off, 0 not available.
    pub fn rank(self) -> i32 {
        match self {
            Self::On => 2,
            Self::Off => 1,
            Self::NotAvailable => 0,
        }
    }
}

fn on_off(active: bool) -> ProtectionChecklistState {
    if active {
        ProtectionChecklistState::On
    } else {
        ProtectionChecklistState::Off
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtectionChecklistRowKey {
    Firewall,
    DefaultPolicy,
    ThreatBlocking,
    AdBlocking,
    EncryptedDns,
    ConnectionInspection,
}

impl ProtectionChecklistRowKey {
    pub const ALL: [Self; PROTECTION_CHECKLIST_ROW_COUNT] = [
        Self::Firewall,
        Self::DefaultPolicy,
        Self::ThreatBlocking,
        Self::AdBlocking,
        Self::EncryptedDns,
        Self::ConnectionInspection,
    ];

    pub fn key(self) -> &'static str {
        match self {
            Self::Firewall => ROW_FIREWALL_KEY,
            Self::DefaultPolicy => ROW_DEFAULT_POLICY_KEY,
            Self::ThreatBlocking => ROW_THREAT_BLOCKING_KEY,
            Self::AdBlocking => ROW_AD_BLOCKING_KEY,
            Self::EncryptedDns => ROW_ENCRYPTED_DNS_KEY,
            Self::ConnectionInspection => ROW_CONNECTION_INSPECTION_KEY,
        }
    }

    pub fn label_key(self) -> &'static str {
        match self {
            Self::Firewall => LABEL_FIREWALL_KEY,
            Self::DefaultPolicy => LABEL_DEFAULT_POLICY_KEY,
            Self::ThreatBlocking => LABEL_THREAT_BLOCKING_KEY,
            Self::AdBlocking => LABEL_AD_BLOCKING_KEY,
            Self::EncryptedDns => LABEL_ENCRYPTED_DNS_KEY,
            Self::ConnectionInspection => LABEL_CONNECTION_INSPECTION_KEY,
        }
    }

    pub fn navigation_key(self) -> &'static str {
        match self {
            Self::Firewall => TARGET_FIREWALL_CONTROL_SETTINGS,
            Self::DefaultPolicy => TARGET_FIREWALL_DEFAULT_POLICY_SETTINGS,
            Self::ThreatBlocking => TARGET_THREAT_INTELLIGENCE_SETTINGS,
            Self::AdBlocking => TARGET_ADBLOCK_LIST_SETTINGS,
            Self::EncryptedDns => TARGET_ENCRYPTED_DNS_SETTINGS,
            Self::ConnectionInspection => TARGET_TLS_INSPECTION_SETTINGS,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtectionChecklistRow {
    pub row_key: &'static str,
    pub label_key: &'static str,
    pub label: &'static str,
    pub state: ProtectionChecklistState,
    pub state_key: &'static str,
    pub state_label: &'static str,
    pub state_rank: i32,
    pub action_key: &'static str,
    pub action_label: &'static str,
    pub navigation_key: &'static str,
}

fn row(
    row_key: ProtectionChecklistRowKey,
    state: ProtectionChecklistState,
) -> ProtectionChecklistRow {
    ProtectionChecklistRow {
        row_key: row_key.key(),
        label_key: row_key.label_key(),
        label: text(row_key.label_key()),
        state,
        state_key: state.key(),
        state_label: state.label(),
        state_rank: state.rank(),
        action_key: ACTION_OPEN_CONTROLS_KEY,
        action_label: text(ACTION_OPEN_CONTROLS_KEY),
        navigation_key: row_key.navigation_key(),
    }
}

fn default_policy_state(input_policy: &str, mode: &str) -> Option<ProtectionChecklistState> {
    let input_policy = FirewallInputPolicy::parse(input_policy).ok()?;
    let mode = FirewallMode::parse(mode).ok()?;
    let inbound_allows_by_default = input_policy == FirewallInputPolicy::AllowAll;
    let outbound_allows_by_default = mode == FirewallMode::SilentAllow;
    Some(on_off(
        !inbound_allows_by_default && !outbound_allows_by_default,
    ))
}

fn threat_blocking_active(status: &FirewallDaemonStatus) -> bool {
    status.threat_firewall_enabled
        && status.threat_firewall_active
        && (status.threat_firewall_indicators > 0 || status.threat_firewall_domain_indicators > 0)
}

/// Projects the six read-only checklist rows from already received daemon
/// status objects. `None` means the corresponding current status is genuinely
/// unavailable; stale cached statuses must be filtered out by the caller.
pub fn evaluate_protection_checklist(
    firewall_status: Option<&FirewallDaemonStatus>,
    adblock_status: Option<&AdblockStatus>,
    tls_status: Option<&TlsInspectionStatus>,
) -> [ProtectionChecklistRow; PROTECTION_CHECKLIST_ROW_COUNT] {
    let firewall_state = firewall_status.map_or(ProtectionChecklistState::NotAvailable, |status| {
        on_off(status.enabled && status.active)
    });
    let policy_state = firewall_status.map_or(ProtectionChecklistState::NotAvailable, |status| {
        default_policy_state(&status.input_policy, &status.mode)
            .unwrap_or(ProtectionChecklistState::NotAvailable)
    });
    let threat_state = firewall_status.map_or(ProtectionChecklistState::NotAvailable, |status| {
        on_off(threat_blocking_active(status))
    });
    let adblock_state = adblock_status.map_or(ProtectionChecklistState::NotAvailable, |status| {
        on_off(status.enabled && status.resolver_running && status.paused_until_unix_ms == 0)
    });
    let encrypted_dns_state = adblock_status
        .map_or(ProtectionChecklistState::NotAvailable, |status| {
            on_off(status.encrypted_dns.enabled && status.encrypted_dns_status.active)
        });
    let tls_state = tls_status.map_or(ProtectionChecklistState::NotAvailable, |status| {
        if !status.implementation_available {
            ProtectionChecklistState::NotAvailable
        } else {
            on_off(status.enabled && status.proxy_running)
        }
    });

    [
        row(ProtectionChecklistRowKey::Firewall, firewall_state),
        row(ProtectionChecklistRowKey::DefaultPolicy, policy_state),
        row(ProtectionChecklistRowKey::ThreatBlocking, threat_state),
        row(ProtectionChecklistRowKey::AdBlocking, adblock_state),
        row(ProtectionChecklistRowKey::EncryptedDns, encrypted_dns_state),
        row(ProtectionChecklistRowKey::ConnectionInspection, tls_state),
    ]
}

pub fn protection_checklist_states(
    rows: &[ProtectionChecklistRow; PROTECTION_CHECKLIST_ROW_COUNT],
) -> [ProtectionChecklistState; PROTECTION_CHECKLIST_ROW_COUNT] {
    std::array::from_fn(|index| rows[index].state)
}

#[cfg(test)]
mod tests {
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
}
