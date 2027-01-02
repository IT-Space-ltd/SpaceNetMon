use snm_core::{
    DnsBypassConfig, FirewallDaemonStatus, FirewallForwardingConfig, FirewallPrompt,
    FirewallPromptDecision, FirewallRule, InboundService, LanDnsConfig, ThreatFirewallConfig,
    TlsInspectionConfig, TlsInspectionStatus,
};
use snm_ipc::{IpcCommand, IpcResult};

fn request(command: IpcCommand) -> Result<IpcResult, String> {
    snm_ipc::request(command).map_err(|e| format!("cannot connect to spacenetmond: {e}"))
}

fn firewall_status(result: IpcResult) -> Result<FirewallDaemonStatus, String> {
    match result {
        IpcResult::FirewallStatus(status) => Ok(*status),
        IpcResult::Error { code, message } => Err(format!("{code}: {message}")),
        other => Err(format!("unexpected daemon response: {other:?}")),
    }
}

pub fn status() -> Result<Box<FirewallDaemonStatus>, String> {
    firewall_status(request(IpcCommand::FirewallStatus)?).map(Box::new)
}

pub fn set_enabled(enabled: bool) -> Result<FirewallDaemonStatus, String> {
    let result = firewall_status(request(IpcCommand::SetFirewallEnabled { enabled })?);
    if result.is_ok() {
        crate::notify_firewall_state_changed();
    }
    result
}

pub fn set_input_policy(policy: &str) -> Result<FirewallDaemonStatus, String> {
    firewall_status(request(IpcCommand::SetFirewallInputPolicy {
        policy: policy.into(),
    })?)
}

pub fn set_mode(mode: &str) -> Result<FirewallDaemonStatus, String> {
    let result = firewall_status(request(IpcCommand::SetFirewallMode { mode: mode.into() })?);
    if result.is_ok() {
        crate::notify_firewall_state_changed();
    }
    result
}

pub fn set_prompt_fail_open(fail_open: bool) -> Result<FirewallDaemonStatus, String> {
    firewall_status(request(IpcCommand::SetFirewallPromptFailOpen {
        fail_open,
    })?)
}

pub fn set_prompt_timeout_seconds(seconds: u32) -> Result<FirewallDaemonStatus, String> {
    firewall_status(request(IpcCommand::SetFirewallPromptTimeout { seconds })?)
}

pub fn create_rule_group(name: String) -> Result<FirewallDaemonStatus, String> {
    firewall_status(request(IpcCommand::CreateFirewallRuleGroup { name })?)
}

pub fn rename_rule_group(
    old_name: String,
    new_name: String,
) -> Result<FirewallDaemonStatus, String> {
    firewall_status(request(IpcCommand::RenameFirewallRuleGroup {
        old_name,
        new_name,
    })?)
}

pub fn set_rule_group_enabled(name: String, enabled: bool) -> Result<FirewallDaemonStatus, String> {
    firewall_status(request(IpcCommand::SetFirewallRuleGroupEnabled {
        name,
        enabled,
    })?)
}

pub fn delete_rule_group(name: String) -> Result<FirewallDaemonStatus, String> {
    firewall_status(request(IpcCommand::DeleteFirewallRuleGroup { name })?)
}

pub fn replace_inbound_services(
    services: Vec<InboundService>,
) -> Result<FirewallDaemonStatus, String> {
    firewall_status(request(IpcCommand::ReplaceFirewallInboundServices {
        services,
    })?)
}

pub fn replace_rules(rules: Vec<FirewallRule>) -> Result<FirewallDaemonStatus, String> {
    firewall_status(request(IpcCommand::ReplaceFirewallRules { rules })?)
}

pub fn set_forwarding_config(
    config: FirewallForwardingConfig,
) -> Result<FirewallDaemonStatus, String> {
    firewall_status(request(IpcCommand::SetFirewallForwardingConfig { config })?)
}

pub fn replace_forwarded_device_rules(
    rules: Vec<snm_core::ForwardedDeviceRule>,
) -> Result<FirewallDaemonStatus, String> {
    firewall_status(request(IpcCommand::ReplaceForwardedDeviceRules { rules })?)
}

pub fn set_threat_intel(config: ThreatFirewallConfig) -> Result<FirewallDaemonStatus, String> {
    firewall_status(request(IpcCommand::SetFirewallThreatIntel { config })?)
}

pub fn set_dns_bypass(config: DnsBypassConfig) -> Result<FirewallDaemonStatus, String> {
    firewall_status(request(IpcCommand::SetFirewallDnsBypass { config })?)
}

pub fn set_lan_dns_config(config: LanDnsConfig) -> Result<FirewallDaemonStatus, String> {
    firewall_status(request(IpcCommand::SetFirewallLanDnsConfig { config })?)
}

pub fn confirm_apply() -> Result<FirewallDaemonStatus, String> {
    firewall_status(request(IpcCommand::ConfirmFirewallApply)?)
}

pub fn rollback_apply() -> Result<FirewallDaemonStatus, String> {
    firewall_status(request(IpcCommand::RollbackFirewallApply)?)
}

pub fn disable_all() -> Result<snm_core::DisableReport, String> {
    match request(IpcCommand::DisableAll)? {
        IpcResult::DisableReport(report) => Ok(*report),
        IpcResult::Error { code, message } => Err(format!("{code}: {message}")),
        other => Err(format!("unexpected daemon response: {other:?}")),
    }
}

pub fn prompts() -> Result<Vec<FirewallPrompt>, String> {
    match request(IpcCommand::FirewallPrompts)? {
        IpcResult::FirewallPrompts { prompts } => Ok(prompts),
        IpcResult::Error { code, message } => Err(format!("{code}: {message}")),
        other => Err(format!("unexpected daemon response: {other:?}")),
    }
}

pub fn decide_prompt(id: String, decision: FirewallPromptDecision) -> Result<(), String> {
    match request(IpcCommand::DecideFirewallPrompt { id, decision })? {
        IpcResult::Ack => Ok(()),
        IpcResult::Error { code, message } => Err(format!("{code}: {message}")),
        other => Err(format!("unexpected daemon response: {other:?}")),
    }
}

fn tls_status_result(result: IpcResult) -> Result<TlsInspectionStatus, String> {
    match result {
        IpcResult::TlsInspectionStatus(status) => Ok(*status),
        IpcResult::Error { code, message } => Err(format!("{code}: {message}")),
        other => Err(format!("unexpected daemon response: {other:?}")),
    }
}

pub fn tls_status() -> Result<Box<TlsInspectionStatus>, String> {
    tls_status_result(request(IpcCommand::TlsInspectionStatus)?).map(Box::new)
}

pub fn set_tls_config(config: TlsInspectionConfig) -> Result<TlsInspectionStatus, String> {
    tls_status_result(request(IpcCommand::SetTlsInspectionConfig { config })?)
}

pub fn rotate_tls_ca() -> Result<TlsInspectionStatus, String> {
    tls_status_result(request(IpcCommand::RotateTlsInspectionCa)?)
}

pub fn export_tls_ca() -> Result<String, String> {
    match request(IpcCommand::ExportTlsInspectionCa)? {
        IpcResult::TlsInspectionCa { pem } => Ok(pem),
        IpcResult::Error { code, message } => Err(format!("{code}: {message}")),
        other => Err(format!("unexpected daemon response: {other:?}")),
    }
}
#[cfg(test)]
#[path = "../../../tests/unit/snm-app/firewall_client.rs"]
mod tests;
