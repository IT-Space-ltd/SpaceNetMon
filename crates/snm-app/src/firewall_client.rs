use snm_core::{
    FirewallDaemonStatus, FirewallPrompt, FirewallPromptDecision, FirewallRule, InboundService,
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

pub fn status() -> Result<FirewallDaemonStatus, String> {
    firewall_status(request(IpcCommand::FirewallStatus)?)
}

pub fn set_enabled(enabled: bool) -> Result<FirewallDaemonStatus, String> {
    firewall_status(request(IpcCommand::SetFirewallEnabled { enabled })?)
}

pub fn set_input_policy(policy: &str) -> Result<FirewallDaemonStatus, String> {
    firewall_status(request(IpcCommand::SetFirewallInputPolicy {
        policy: policy.into(),
    })?)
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

pub fn confirm_apply() -> Result<FirewallDaemonStatus, String> {
    firewall_status(request(IpcCommand::ConfirmFirewallApply)?)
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
