use interprocess::local_socket::{GenericFilePath, GenericNamespaced, Name, prelude::*};
use serde::{Deserialize, Serialize};
use snm_core::{
    AdblockStatus, DaemonStatus, DisableReport, DnsBypassConfig, DomainTestResult,
    EncryptedDnsConfig, FirewallDaemonStatus, FirewallForwardingConfig, FirewallPrompt,
    FirewallPromptDecision, FirewallRule, ForwardedDeviceRule, IPC_PROTOCOL_VERSION,
    InboundService, LanDnsConfig, ThreatFirewallConfig, TlsInspectionConfig, TlsInspectionStatus,
};
use std::io::{self, Read, Write};
use std::time::Duration;

pub const MAX_FRAME_BYTES: u32 = 64 * 1024 * 1024;
pub const SOCKET_BASENAME: &str = "spacenetmon-daemon";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum IpcCommand {
    Hello {
        client: String,
    },
    Status,
    SetProtectionEnabled {
        enabled: bool,
    },
    AdblockStatus,
    SetAdblockEnabled {
        enabled: bool,
    },
    TestDomain {
        domain: String,
    },
    ReplaceAdblockList {
        list_id: u32,
        name: String,
        license: String,
        #[serde(default)]
        category: String,
        url: Option<String>,
        content: String,
    },
    RemoveAdblockList {
        list_id: u32,
    },
    SetAdblockListEnabled {
        list_id: u32,
        enabled: bool,
    },
    SetAdblockResolverOptions {
        blocked_answer: Option<String>,
        query_log_mode: Option<String>,
    },
    SetEncryptedDnsConfig {
        config: EncryptedDnsConfig,
    },
    SetEncryptedDnsCaptivePortal {
        active: bool,
    },
    TestEncryptedDns,
    FirewallStatus,
    SetFirewallEnabled {
        enabled: bool,
    },
    ReplaceFirewallRules {
        rules: Vec<FirewallRule>,
    },
    CreateFirewallRuleGroup {
        name: String,
    },
    RenameFirewallRuleGroup {
        old_name: String,
        new_name: String,
    },
    SetFirewallRuleGroupEnabled {
        name: String,
        enabled: bool,
    },
    DeleteFirewallRuleGroup {
        name: String,
    },
    SetFirewallInputPolicy {
        policy: String,
    },
    SetFirewallMode {
        mode: String,
    },
    SetFirewallPromptFailOpen {
        fail_open: bool,
    },
    SetFirewallPromptTimeout {
        seconds: u32,
    },
    ReplaceFirewallInboundServices {
        services: Vec<InboundService>,
    },
    SetFirewallForwardingConfig {
        config: FirewallForwardingConfig,
    },
    ReplaceForwardedDeviceRules {
        rules: Vec<ForwardedDeviceRule>,
    },
    SetFirewallThreatIntel {
        config: ThreatFirewallConfig,
    },
    SetFirewallDnsBypass {
        config: DnsBypassConfig,
    },
    SetFirewallLanDnsConfig {
        config: LanDnsConfig,
    },
    TlsInspectionStatus,
    SetTlsInspectionConfig {
        config: TlsInspectionConfig,
    },
    ExportTlsInspectionCa,
    RotateTlsInspectionCa,
    ConfirmFirewallApply,
    RollbackFirewallApply,
    FirewallPrompts,
    DecideFirewallPrompt {
        id: String,
        decision: FirewallPromptDecision,
    },
    SetAdblockPaused {
        paused_until_unix_ms: u64,
    },
    SetPersonalAdblockList {
        allow: bool,
        content: String,
    },
    DisableAll,
    Shutdown,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WireRequest {
    pub version: u16,
    #[serde(flatten)]
    pub command: IpcCommand,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum IpcResult {
    HelloOk {
        server: String,
        protocol_version: u16,
    },
    Status(Box<DaemonStatus>),
    AdblockStatus(Box<AdblockStatus>),
    DomainTest(Box<DomainTestResult>),
    EncryptedDnsTest {
        message: String,
    },
    FirewallStatus(Box<FirewallDaemonStatus>),
    FirewallPrompts {
        prompts: Vec<FirewallPrompt>,
    },
    TlsInspectionStatus(Box<TlsInspectionStatus>),
    TlsInspectionCa {
        pem: String,
    },
    Ack,
    DisableReport(Box<DisableReport>),
    Error {
        code: String,
        message: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WireResponse {
    pub version: u16,
    #[serde(flatten)]
    pub result: IpcResult,
}

pub fn endpoint_name() -> io::Result<Name<'static>> {
    let namespace = std::env::var("SNM_IPC_NAMESPACE").unwrap_or_else(|_| SOCKET_BASENAME.into());
    endpoint_name_for(&namespace)
}

pub fn endpoint_name_for(namespace: &str) -> io::Result<Name<'static>> {
    if GenericNamespaced::is_supported() {
        namespace
            .to_ns_name::<GenericNamespaced>()
            .map(Name::into_owned)
    } else {
        endpoint_path_for(namespace)
            .to_string_lossy()
            .as_ref()
            .to_fs_name::<GenericFilePath>()
            .map(Name::into_owned)
    }
}

#[cfg(unix)]
pub fn endpoint_path() -> std::path::PathBuf {
    let namespace = std::env::var("SNM_IPC_NAMESPACE").unwrap_or_else(|_| SOCKET_BASENAME.into());
    endpoint_path_for(&namespace)
}

#[cfg(unix)]
pub fn endpoint_path_for(namespace: &str) -> std::path::PathBuf {
    let file_name = format!("{namespace}.sock");
    if let Ok(dir) = std::env::var("SNM_IPC_DIR") {
        return std::path::PathBuf::from(dir).join(file_name);
    }
    std::path::PathBuf::from("/var/run/spacenetmon").join(file_name)
}

#[cfg(windows)]
pub fn endpoint_path() -> std::path::PathBuf {
    let namespace = std::env::var("SNM_IPC_NAMESPACE").unwrap_or_else(|_| SOCKET_BASENAME.into());
    endpoint_path_for(&namespace)
}

#[cfg(windows)]
pub fn endpoint_path_for(namespace: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(format!(r"\\.\pipe\{namespace}"))
}

pub fn write_frame<W: Write, T: Serialize>(mut writer: W, value: &T) -> io::Result<()> {
    let payload =
        serde_json::to_vec(value).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "IPC frame too large"))?;
    if len > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "IPC frame too large",
        ));
    }
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(&payload)?;
    writer.flush()
}

pub fn read_frame<R: Read, T: for<'de> Deserialize<'de>>(mut reader: R) -> io::Result<T> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf);
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid IPC frame length",
        ));
    }
    let mut payload = vec![0u8; len as usize];
    reader.read_exact(&mut payload)?;
    serde_json::from_slice(&payload).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

pub fn request(command: IpcCommand) -> io::Result<IpcResult> {
    let namespace = std::env::var("SNM_IPC_NAMESPACE").unwrap_or_else(|_| SOCKET_BASENAME.into());
    request_with_namespace(&namespace, command)
}

pub fn request_with_namespace(namespace: &str, command: IpcCommand) -> io::Result<IpcResult> {
    use interprocess::local_socket::{ConnectOptions, Stream};
    let stream = ConnectOptions::new()
        .name(endpoint_name_for(namespace)?)
        .connect_sync_as::<Stream>()?;
    let _ = stream.set_recv_timeout(Some(Duration::from_secs(60)));
    let _ = stream.set_send_timeout(Some(Duration::from_secs(60)));
    write_frame(
        &stream,
        &WireRequest {
            version: IPC_PROTOCOL_VERSION,
            command,
        },
    )?;
    let response: WireResponse = read_frame(&stream)?;
    if response.version != IPC_PROTOCOL_VERSION {
        return Ok(IpcResult::Error {
            code: "protocol_mismatch".into(),
            message: format!("unsupported daemon IPC protocol {}", response.version),
        });
    }
    Ok(response.result)
}

pub fn error_result(code: &str, message: impl Into<String>) -> IpcResult {
    IpcResult::Error {
        code: code.into(),
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_envelope_roundtrip() {
        let req = WireRequest {
            version: IPC_PROTOCOL_VERSION,
            command: IpcCommand::Status,
        };
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &req).unwrap();
        let decoded: WireRequest = read_frame(&bytes[..]).unwrap();
        assert_eq!(decoded.version, IPC_PROTOCOL_VERSION);
        assert!(matches!(decoded.command, IpcCommand::Status));
    }

    #[test]
    fn oversized_length_is_rejected() {
        let bytes = (MAX_FRAME_BYTES + 1).to_le_bytes();
        let err = read_frame::<_, WireRequest>(&bytes[..]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
