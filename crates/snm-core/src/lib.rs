pub mod filter;

use serde::{Deserialize, Serialize};

pub const IPC_PROTOCOL_VERSION: u16 = 1;
pub const DAEMON_CONFIG_SCHEMA: u32 = 1;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum FeatureState {
    Disabled,
    Enabled,
    Degraded(String),
    Failed(String),
}

impl FeatureState {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Enabled => "enabled",
            Self::Degraded(_) => "degraded",
            Self::Failed(_) => "failed",
        }
    }
}

impl Default for FeatureState {
    fn default() -> Self {
        Self::Disabled
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CapabilityStatus {
    pub name: String,
    pub state: FeatureState,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub protocol_version: u16,
    pub daemon_version: String,
    pub started_unix_ms: u64,
    pub uptime_seconds: u64,
    pub protection: FeatureState,
    pub dns: CapabilityStatus,
    pub firewall: CapabilityStatus,
    pub pid: u32,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AdblockStats {
    pub queries_total: u64,
    pub blocked_total: u64,
    pub forwarded_total: u64,
    pub upstream_errors_total: u64,
    pub dropped_overload_total: u64,
    pub active_unique_domains: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdblockQueryLogEntry {
    pub time_unix_ms: u64,
    pub name: String,
    pub query_type: String,
    pub result: String,
    pub matched_pattern: Option<String>,
    pub list_id: Option<u32>,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdblockListInfo {
    pub list_id: u32,
    pub name: String,
    pub license: String,
    #[serde(default)]
    pub category: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub url: Option<String>,
    pub domain_rules: u32,
    pub network_rules: u32,
    pub unsupported_lines: u32,
    pub updated_unix_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdblockStatus {
    pub enabled: bool,
    pub resolver_running: bool,
    pub paused_until_unix_ms: u64,
    pub listen_port: u16,
    pub bound_addresses: Vec<String>,
    pub upstreams: Vec<String>,
    pub blocked_answer: String,
    pub query_log_mode: String,
    pub domain_rule_count: usize,
    pub network_rule_count: usize,
    pub unsupported_lines: u32,
    pub lists: Vec<AdblockListInfo>,
    pub stats: AdblockStats,
    pub recent_queries: Vec<AdblockQueryLogEntry>,
    pub personal_allow_content: String,
    pub personal_block_content: String,
    pub last_error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DomainTestResult {
    pub input: String,
    pub normalized_domain: Option<String>,
    pub decision: String,
    pub matched_pattern: Option<String>,
    pub list_id: Option<u32>,
    pub line: Option<u32>,
    pub origin: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DisableReport {
    pub dns_removed: bool,
    pub firewall_removed: bool,
    pub kernel_objects_removed: bool,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DaemonConfig {
    pub schema_version: u32,
    pub protection_enabled: bool,
    /// Unix user IDs explicitly authorized when the daemon was installed with sudo/pkexec.
    /// The peer's own uid is additionally accepted for unprivileged development daemons.
    #[serde(default)]
    pub authorized_unix_uids: Vec<u32>,
    /// Windows SIDs explicitly authorized at installation time. The named-pipe
    /// ACL is derived from this list; administrators and LocalSystem are always allowed.
    #[serde(default)]
    pub authorized_windows_sids: Vec<String>,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            schema_version: DAEMON_CONFIG_SCHEMA,
            protection_enabled: false,
            authorized_unix_uids: Vec::new(),
            authorized_windows_sids: Vec::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum RuleAction {
    Allow,
    Block,
    Prompt,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum RuleDirection {
    Outbound,
    Inbound,
    Both,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FirewallRule {
    pub id: String,
    pub enabled: bool,
    pub action: RuleAction,
    pub direction: RuleDirection,
    pub program: Option<String>,
    pub remote_host: Option<String>,
    pub remote_port: Option<u16>,
    pub protocol: Option<String>,
}
