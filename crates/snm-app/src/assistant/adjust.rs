use std::collections::BTreeMap;

use super::playbooks::KNOWN_ADJUST_TARGETS;

/// Typed registry for Assistant adjust deep links.
///
/// Playbooks intentionally name targets as strings. This module is the single
/// place where those stable registry names become typed plans consumed by the
/// UI callback. Rendering supplies only deterministic fact values; no part of a
/// plan is derived from generated or model-authored text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AssistantAdjustTarget {
    AdblockAllowList,
    AdblockCustomBlockList,
    AdblockListSettings,
    AppDetails,
    AssistantSettings,
    DnsBypassSettings,
    EncryptedDnsSettings,
    FirewallControlSettings,
    FirewallDefaultPolicySettings,
    FirewallRuleEditor,
    FirewallRuleGroupAssignment,
    FirewallRuleListExpired,
    FirewallServiceStatusSettings,
    ForwardedDeviceRuleEditor,
    NetworkDeviceDetails,
    NetworkGraphHighlightDevices,
    ResolverSettings,
    ScorecardDetails,
    TlsInspectionExclusions,
    TlsInspectionSettings,
}

impl AssistantAdjustTarget {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "adblock_allow_list" => Some(Self::AdblockAllowList),
            "adblock_custom_block_list" => Some(Self::AdblockCustomBlockList),
            "adblock_list_settings" => Some(Self::AdblockListSettings),
            "app_details" => Some(Self::AppDetails),
            "assistant_settings" => Some(Self::AssistantSettings),
            "dns_bypass_settings" => Some(Self::DnsBypassSettings),
            "encrypted_dns_settings" => Some(Self::EncryptedDnsSettings),
            "firewall_control_settings" => Some(Self::FirewallControlSettings),
            "firewall_default_policy_settings" => Some(Self::FirewallDefaultPolicySettings),
            "firewall_rule_editor" => Some(Self::FirewallRuleEditor),
            "firewall_rule_group_assignment" => Some(Self::FirewallRuleGroupAssignment),
            "firewall_rule_list_expired" => Some(Self::FirewallRuleListExpired),
            "firewall_service_status_settings" => Some(Self::FirewallServiceStatusSettings),
            "forwarded_device_rule_editor" => Some(Self::ForwardedDeviceRuleEditor),
            "network_device_details" => Some(Self::NetworkDeviceDetails),
            "network_graph_highlight_devices" => Some(Self::NetworkGraphHighlightDevices),
            "resolver_settings" => Some(Self::ResolverSettings),
            "scorecard_details" => Some(Self::ScorecardDetails),
            "tls_inspection_exclusions" => Some(Self::TlsInspectionExclusions),
            "tls_inspection_settings" => Some(Self::TlsInspectionSettings),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::AdblockAllowList => "adblock_allow_list",
            Self::AdblockCustomBlockList => "adblock_custom_block_list",
            Self::AdblockListSettings => "adblock_list_settings",
            Self::AppDetails => "app_details",
            Self::AssistantSettings => "assistant_settings",
            Self::DnsBypassSettings => "dns_bypass_settings",
            Self::EncryptedDnsSettings => "encrypted_dns_settings",
            Self::FirewallControlSettings => "firewall_control_settings",
            Self::FirewallDefaultPolicySettings => "firewall_default_policy_settings",
            Self::FirewallRuleEditor => "firewall_rule_editor",
            Self::FirewallRuleGroupAssignment => "firewall_rule_group_assignment",
            Self::FirewallRuleListExpired => "firewall_rule_list_expired",
            Self::FirewallServiceStatusSettings => "firewall_service_status_settings",
            Self::ForwardedDeviceRuleEditor => "forwarded_device_rule_editor",
            Self::NetworkDeviceDetails => "network_device_details",
            Self::NetworkGraphHighlightDevices => "network_graph_highlight_devices",
            Self::ResolverSettings => "resolver_settings",
            Self::ScorecardDetails => "scorecard_details",
            Self::TlsInspectionExclusions => "tls_inspection_exclusions",
            Self::TlsInspectionSettings => "tls_inspection_settings",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AssistantAdjustError {
    UnknownTarget(String),
    MissingFact {
        target: &'static str,
        key: &'static str,
    },
    InvalidFact {
        target: &'static str,
        key: &'static str,
        value: String,
    },
}

impl AssistantAdjustError {
    pub fn user_message(&self) -> String {
        match self {
            Self::UnknownTarget(target) => {
                format!("Assistant target {target:?} is not registered; no editor was opened")
            }
            Self::MissingFact { target, key } => format!(
                "Assistant target {target:?} is missing deterministic fact {key:?}; no editor was opened"
            ),
            Self::InvalidFact { target, key, value } => format!(
                "Assistant target {target:?} has invalid deterministic fact {key:?} value {value:?}; no editor was opened"
            ),
        }
    }
}

pub type AssistantPrefill = BTreeMap<String, String>;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FirewallRulePrefill {
    pub rule_id: Option<String>,
    pub other_rule_id: Option<String>,
    pub shadow_rule_id: Option<String>,
    pub destination: Option<String>,
    pub port: Option<String>,
    pub protocol: Option<String>,
    pub direction: Option<String>,
    pub action: Option<String>,
    pub app: Option<String>,
    pub interface: Option<String>,
    pub create_block_rule: bool,
    pub create_inbound_block_rule: bool,
}

impl FirewallRulePrefill {
    pub fn is_empty_draft(&self) -> bool {
        self.rule_id.is_none()
            && self.other_rule_id.is_none()
            && self.shadow_rule_id.is_none()
            && self.destination.is_none()
            && self.port.is_none()
            && self.protocol.is_none()
            && self.direction.is_none()
            && self.action.is_none()
            && self.app.is_none()
            && self.interface.is_none()
            && !self.create_block_rule
            && !self.create_inbound_block_rule
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdblockPersonalListPrefill {
    pub allow_list: bool,
    pub entry: String,
    pub add_if_missing: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceRulePrefill {
    pub device_id: Option<String>,
    pub device_name: Option<String>,
    pub address: String,
    pub mac: Option<String>,
    pub interface: Option<String>,
    pub quarantine: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkDevicePrefill {
    pub device_id: Option<String>,
    pub other_device_id: Option<String>,
    pub address: Option<String>,
    pub device_name: Option<String>,
    pub mac: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DnsSettingsTarget {
    Bypass,
    Encrypted,
    Resolver,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AssistantSettingsFocus {
    Sensitivity,
    FindingGroups,
    MutedApplications,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AssistantAdjustPlan {
    FirewallRuleEditor(FirewallRulePrefill),
    FirewallRuleGroupAssignment,
    FirewallRuleListExpired,
    FirewallControlSettings,
    FirewallDefaultPolicySettings {
        direction: Option<String>,
    },
    FirewallServiceStatusSettings,
    ForwardedDeviceRuleEditor(DeviceRulePrefill),
    AdblockPersonalList(AdblockPersonalListPrefill),
    AdblockListSettings {
        list_id: Option<String>,
        list_name: Option<String>,
    },
    DnsSettings {
        target: DnsSettingsTarget,
        resolver: Option<String>,
        app: Option<String>,
    },
    TlsInspectionExclusions {
        domain: Option<String>,
    },
    TlsInspectionSettings,
    NetworkDeviceDetails(NetworkDevicePrefill),
    NetworkGraphHighlightDevices(NetworkDevicePrefill),
    ScorecardDetails {
        item_key: String,
    },
    AppDetails {
        app: String,
    },
    AssistantSettings {
        focus: AssistantSettingsFocus,
        group: Option<String>,
        mute_app: Option<String>,
    },
}

fn nonempty(values: &AssistantPrefill, key: &str) -> Option<String> {
    values
        .get(key)
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

fn required<'a>(
    values: &'a AssistantPrefill,
    key: &'static str,
    target: AssistantAdjustTarget,
) -> Result<&'a str, AssistantAdjustError> {
    values
        .get(key)
        .map(String::as_str)
        .filter(|value| !value.trim().is_empty())
        .ok_or(AssistantAdjustError::MissingFact {
            target: target.name(),
            key,
        })
}

fn has_action(actions: &[String], action: &str) -> bool {
    actions.iter().any(|candidate| candidate == action)
}

fn has_any_action(actions: &[String], candidates: &[&str]) -> bool {
    actions
        .iter()
        .any(|action| candidates.contains(&action.as_str()))
}

/// Resolve which declared `assistant_settings` action a click means. Suggested
/// next steps pass their exact action id; the generic Adjust button has no
/// action id and deliberately prefers the first declared non-mutating action so
/// opening it cannot stage an application mute the user did not choose.
pub fn assistant_settings_click_actions(
    declared_actions: &[String],
    selected_action: Option<&str>,
) -> Option<Vec<String>> {
    if let Some(action) = selected_action {
        return declared_actions
            .iter()
            .any(|candidate| candidate == action)
            .then(|| vec![action.to_string()]);
    }
    declared_actions
        .iter()
        .find(|action| action.as_str() != "mute_application")
        .or_else(|| declared_actions.first())
        .map(|action| vec![action.clone()])
}

/// Convert the registry target plus deterministic fact-derived key/value data
/// into a typed navigation/prefill plan. This function performs no UI or daemon
/// work and never applies configuration.
pub fn plan_adjustment(
    target_name: &str,
    values: &AssistantPrefill,
    actions: &[String],
) -> Result<AssistantAdjustPlan, AssistantAdjustError> {
    let target = AssistantAdjustTarget::from_name(target_name)
        .ok_or_else(|| AssistantAdjustError::UnknownTarget(target_name.to_string()))?;
    match target {
        AssistantAdjustTarget::FirewallRuleEditor => {
            let rule_id = nonempty(values, "rule_id");
            let existing_rule_action = has_any_action(
                actions,
                &[
                    "disable",
                    "delete",
                    "compare",
                    "edit_scope",
                    "edit_interface",
                    "edit_source",
                    "edit_path",
                    "focus_note",
                    "focus_ports",
                    "show_priority_controls",
                ],
            );
            if existing_rule_action && rule_id.is_none() {
                return Err(AssistantAdjustError::MissingFact {
                    target: target.name(),
                    key: "rule_id",
                });
            }
            Ok(AssistantAdjustPlan::FirewallRuleEditor(
                FirewallRulePrefill {
                    rule_id,
                    other_rule_id: nonempty(values, "other_rule_id"),
                    shadow_rule_id: nonempty(values, "shadow_rule_id"),
                    destination: nonempty(values, "destination").or_else(|| nonempty(values, "ip")),
                    port: nonempty(values, "port"),
                    protocol: nonempty(values, "protocol"),
                    direction: nonempty(values, "direction"),
                    action: nonempty(values, "action"),
                    app: nonempty(values, "app"),
                    interface: nonempty(values, "interface"),
                    create_block_rule: has_action(actions, "create_block_rule"),
                    create_inbound_block_rule: has_action(actions, "create_inbound_block_rule"),
                },
            ))
        }
        AssistantAdjustTarget::FirewallRuleGroupAssignment => {
            Ok(AssistantAdjustPlan::FirewallRuleGroupAssignment)
        }
        AssistantAdjustTarget::FirewallRuleListExpired => {
            Ok(AssistantAdjustPlan::FirewallRuleListExpired)
        }
        AssistantAdjustTarget::FirewallControlSettings => {
            Ok(AssistantAdjustPlan::FirewallControlSettings)
        }
        AssistantAdjustTarget::FirewallDefaultPolicySettings => {
            Ok(AssistantAdjustPlan::FirewallDefaultPolicySettings {
                direction: nonempty(values, "direction"),
            })
        }
        AssistantAdjustTarget::FirewallServiceStatusSettings => {
            Ok(AssistantAdjustPlan::FirewallServiceStatusSettings)
        }
        AssistantAdjustTarget::ForwardedDeviceRuleEditor => {
            let address = nonempty(values, "address")
                .or_else(|| nonempty(values, "ip"))
                .ok_or(AssistantAdjustError::MissingFact {
                    target: target.name(),
                    key: "address",
                })?;
            Ok(AssistantAdjustPlan::ForwardedDeviceRuleEditor(
                DeviceRulePrefill {
                    device_id: nonempty(values, "device_id"),
                    device_name: nonempty(values, "device_name"),
                    address,
                    mac: nonempty(values, "mac"),
                    interface: nonempty(values, "interface"),
                    quarantine: has_action(actions, "quarantine_device"),
                },
            ))
        }
        AssistantAdjustTarget::AdblockAllowList => {
            let entry = required(values, "domain", target)
                .or_else(|_| required(values, "pattern", target))?
                .trim()
                .to_string();
            Ok(AssistantAdjustPlan::AdblockPersonalList(
                AdblockPersonalListPrefill {
                    allow_list: true,
                    entry,
                    add_if_missing: has_action(actions, "add_allow_entry"),
                },
            ))
        }
        AssistantAdjustTarget::AdblockCustomBlockList => {
            let entry = required(values, "domain", target)?.trim().to_string();
            Ok(AssistantAdjustPlan::AdblockPersonalList(
                AdblockPersonalListPrefill {
                    allow_list: false,
                    entry,
                    add_if_missing: has_action(actions, "add_block_entry"),
                },
            ))
        }
        AssistantAdjustTarget::AdblockListSettings => {
            Ok(AssistantAdjustPlan::AdblockListSettings {
                list_id: nonempty(values, "list_id"),
                list_name: nonempty(values, "list_name"),
            })
        }
        AssistantAdjustTarget::DnsBypassSettings => Ok(AssistantAdjustPlan::DnsSettings {
            target: DnsSettingsTarget::Bypass,
            resolver: nonempty(values, "resolver"),
            app: nonempty(values, "app"),
        }),
        AssistantAdjustTarget::EncryptedDnsSettings => Ok(AssistantAdjustPlan::DnsSettings {
            target: DnsSettingsTarget::Encrypted,
            resolver: nonempty(values, "resolver"),
            app: nonempty(values, "app"),
        }),
        AssistantAdjustTarget::ResolverSettings => Ok(AssistantAdjustPlan::DnsSettings {
            target: DnsSettingsTarget::Resolver,
            resolver: nonempty(values, "resolver"),
            app: nonempty(values, "app"),
        }),
        AssistantAdjustTarget::TlsInspectionExclusions => {
            Ok(AssistantAdjustPlan::TlsInspectionExclusions {
                domain: nonempty(values, "domain"),
            })
        }
        AssistantAdjustTarget::TlsInspectionSettings => {
            Ok(AssistantAdjustPlan::TlsInspectionSettings)
        }
        AssistantAdjustTarget::NetworkDeviceDetails => Ok(
            AssistantAdjustPlan::NetworkDeviceDetails(NetworkDevicePrefill {
                device_id: nonempty(values, "device_id"),
                other_device_id: nonempty(values, "other_device_id"),
                address: nonempty(values, "address").or_else(|| nonempty(values, "ip")),
                device_name: nonempty(values, "device_name"),
                mac: nonempty(values, "mac"),
            }),
        ),
        AssistantAdjustTarget::NetworkGraphHighlightDevices => Ok(
            AssistantAdjustPlan::NetworkGraphHighlightDevices(NetworkDevicePrefill {
                device_id: nonempty(values, "device_id"),
                other_device_id: nonempty(values, "other_device_id"),
                address: nonempty(values, "address").or_else(|| nonempty(values, "ip")),
                device_name: nonempty(values, "device_name"),
                mac: nonempty(values, "mac"),
            }),
        ),
        AssistantAdjustTarget::ScorecardDetails => {
            let item_key = required(values, "item_key", target)?.trim().to_string();
            Ok(AssistantAdjustPlan::ScorecardDetails { item_key })
        }
        AssistantAdjustTarget::AppDetails => {
            let app = required(values, "app", target)?.trim().to_string();
            Ok(AssistantAdjustPlan::AppDetails { app })
        }
        AssistantAdjustTarget::AssistantSettings => {
            let edit_sensitivity = has_action(actions, "edit_sensitivity");
            let edit_group = has_action(actions, "edit_assistant_group");
            let mute = has_action(actions, "mute_application");
            let group = if edit_group {
                let group = required(values, "group", target)?.trim().to_string();
                if !matches!(
                    group.as_str(),
                    "Rules"
                        | "Threats"
                        | "DNS"
                        | "Network"
                        | "TLS"
                        | "Catalog"
                        | "Protocol"
                        | "Baseline"
                        | "Purpose"
                        | "Hygiene"
                ) {
                    return Err(AssistantAdjustError::InvalidFact {
                        target: target.name(),
                        key: "group",
                        value: group,
                    });
                }
                Some(group)
            } else {
                None
            };
            let mute_app = if mute {
                Some(required(values, "app", target)?.trim().to_string())
            } else {
                None
            };
            let focus = if edit_sensitivity {
                AssistantSettingsFocus::Sensitivity
            } else if edit_group {
                AssistantSettingsFocus::FindingGroups
            } else {
                AssistantSettingsFocus::MutedApplications
            };
            Ok(AssistantAdjustPlan::AssistantSettings {
                focus,
                group,
                mute_app,
            })
        }
    }
}

/// Move an existing personal-list entry to the top so it is visibly presented,
/// or append it when the deterministic action is explicitly an addition.
/// The returned string is only an editor draft; saving remains a separate user
/// action in the existing Adblock settings UI.
pub fn prefill_personal_list_draft(
    existing: &str,
    entry: &str,
    add_if_missing: bool,
) -> Result<String, String> {
    let entry = entry.trim();
    if entry.is_empty() || entry.len() > 512 || entry.contains(['\n', '\r']) {
        return Err("the deterministic list entry is empty or invalid".into());
    }
    let mut lines = existing
        .lines()
        .map(str::trim_end)
        .map(str::to_string)
        .collect::<Vec<_>>();
    if let Some(position) = lines.iter().position(|line| line.trim() == entry) {
        let line = lines.remove(position);
        lines.insert(0, line);
        return Ok(format!("{}\n", lines.join("\n")));
    }
    if !add_if_missing {
        return Err(format!(
            "the existing personal list no longer contains {entry:?}; no replacement was written"
        ));
    }
    if existing.trim().is_empty() {
        return Ok(format!("{entry}\n"));
    }
    let mut draft = existing.trim_end_matches(['\n', '\r']).to_string();
    draft.push('\n');
    draft.push_str(entry);
    draft.push('\n');
    Ok(draft)
}

/// Add a comma-separated editor value without duplicates. The editor still
/// requires its normal Apply/confirmation action before the daemon sees it.
pub fn prefill_comma_list_draft(existing: &str, entry: &str) -> Result<String, String> {
    let entry = entry.trim();
    if entry.is_empty() || entry.len() > 512 || entry.contains([',', '\n', '\r']) {
        return Err("the deterministic comma-list entry is empty or invalid".into());
    }
    if existing
        .split(',')
        .map(str::trim)
        .any(|candidate| candidate.eq_ignore_ascii_case(entry))
    {
        return Ok(existing.to_string());
    }
    if existing.trim().is_empty() {
        Ok(entry.to_string())
    } else {
        Ok(format!("{}, {}", existing.trim_end(), entry))
    }
}

/// Returns true when every registry name used by playbooks has a typed mapping.
/// Kept as a function so the invariant is directly testable.
pub fn all_known_targets_have_typed_mappings() -> bool {
    KNOWN_ADJUST_TARGETS
        .iter()
        .all(|target| AssistantAdjustTarget::from_name(target).is_some())
}

#[cfg(test)]
#[path = "../../../../tests/unit/snm-app/assistant/adjust.rs"]
mod tests;
