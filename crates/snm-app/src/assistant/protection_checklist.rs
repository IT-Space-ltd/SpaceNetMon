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
#[path = "../../../../tests/unit/snm-app/assistant/protection_checklist.rs"]
mod tests;
