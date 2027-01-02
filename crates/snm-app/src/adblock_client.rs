use snm_core::{AdblockStatus, DomainTestResult, EncryptedDnsConfig};
use snm_ipc::{IpcCommand, IpcResult};
use std::sync::{LazyLock, Mutex};

static REPLACE_LIST_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

fn request(command: IpcCommand) -> Result<IpcResult, String> {
    snm_ipc::request(command).map_err(|e| format!("cannot connect to spacenetmond: {e}"))
}

fn ack(result: IpcResult) -> Result<(), String> {
    match result {
        IpcResult::Ack => Ok(()),
        IpcResult::Error { code, message } => Err(format!("{code}: {message}")),
        other => Err(format!("unexpected daemon response: {other:?}")),
    }
}

pub fn status() -> Result<AdblockStatus, String> {
    match request(IpcCommand::AdblockStatus)? {
        IpcResult::AdblockStatus(status) => Ok(*status),
        IpcResult::Error { code, message } => Err(format!("{code}: {message}")),
        other => Err(format!("unexpected daemon response: {other:?}")),
    }
}

pub fn set_enabled(enabled: bool) -> Result<(), String> {
    ack(request(IpcCommand::SetAdblockEnabled { enabled })?)
}

pub fn test_domain(domain: String) -> Result<DomainTestResult, String> {
    match request(IpcCommand::TestDomain { domain })? {
        IpcResult::DomainTest(result) => Ok(*result),
        IpcResult::Error { code, message } => Err(format!("{code}: {message}")),
        other => Err(format!("unexpected daemon response: {other:?}")),
    }
}

pub fn replace_list(
    list_id: u32,
    name: &str,
    license: &str,
    category: &str,
    url: Option<String>,
    content: String,
) -> Result<(), String> {
    let _guard = REPLACE_LIST_LOCK
        .lock()
        .map_err(|_| "adblock list update lock is poisoned".to_string())?;
    ack(request(IpcCommand::ReplaceAdblockList {
        list_id,
        name: name.into(),
        license: license.into(),
        category: category.into(),
        url,
        content,
    })?)
}

pub fn remove_list(list_id: u32) -> Result<(), String> {
    ack(request(IpcCommand::RemoveAdblockList { list_id })?)
}

pub fn set_list_enabled(list_id: u32, enabled: bool) -> Result<(), String> {
    ack(request(IpcCommand::SetAdblockListEnabled {
        list_id,
        enabled,
    })?)
}

pub fn set_encrypted_dns_config(config: EncryptedDnsConfig) -> Result<(), String> {
    ack(request(IpcCommand::SetEncryptedDnsConfig { config })?)
}

pub fn set_encrypted_captive_portal(active: bool) -> Result<(), String> {
    ack(request(IpcCommand::SetEncryptedDnsCaptivePortal {
        active,
    })?)
}

pub fn test_encrypted_dns() -> Result<String, String> {
    match request(IpcCommand::TestEncryptedDns)
        .map_err(|e| format!("cannot connect to spacenetmond: {e}"))?
    {
        IpcResult::EncryptedDnsTest { message } => Ok(message),
        IpcResult::Error { message, .. } => Err(message),
        other => Err(format!("unexpected daemon response: {other:?}")),
    }
}

pub fn set_resolver_options(
    blocked_answer: Option<String>,
    query_log_mode: Option<String>,
) -> Result<(), String> {
    ack(request(IpcCommand::SetAdblockResolverOptions {
        blocked_answer,
        query_log_mode,
    })?)
}

pub fn set_paused_until(paused_until_unix_ms: u64) -> Result<(), String> {
    ack(request(IpcCommand::SetAdblockPaused {
        paused_until_unix_ms,
    })?)
}

pub fn set_personal_list(allow: bool, content: String) -> Result<(), String> {
    ack(request(IpcCommand::SetPersonalAdblockList {
        allow,
        content,
    })?)
}
#[cfg(test)]
#[path = "../../../tests/unit/snm-app/adblock_client.rs"]
mod tests;
