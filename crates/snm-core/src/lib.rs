pub mod filter;

use serde::{Deserialize, Serialize};

pub const IPC_PROTOCOL_VERSION: u16 = 3;
pub const DAEMON_CONFIG_SCHEMA: u32 = 1;

/// DNS answer correlations collected by the local resolver. Names are normalized
/// lower-case ASCII names and values are unexpired A/AAAA answers.
pub type DnsAnswerSnapshot = std::collections::BTreeMap<String, Vec<std::net::IpAddr>>;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum FeatureState {
    #[default]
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

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum EncryptedDnsProtocol {
    #[default]
    Tls,
    Https,
}

impl EncryptedDnsProtocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Tls => "tls",
            Self::Https => "https",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EncryptedDnsServer {
    pub name: String,
    pub server_name: String,
    pub address: std::net::SocketAddr,
    #[serde(default = "default_doh_path")]
    pub path: String,
}

fn default_doh_path() -> String {
    "/dns-query".into()
}

pub fn cloudflare_encrypted_dns_servers() -> Vec<EncryptedDnsServer> {
    vec![
        EncryptedDnsServer {
            name: "Cloudflare primary".into(),
            server_name: "cloudflare-dns.com".into(),
            address: std::net::SocketAddr::from(([1, 1, 1, 1], 853)),
            path: default_doh_path(),
        },
        EncryptedDnsServer {
            name: "Cloudflare secondary".into(),
            server_name: "cloudflare-dns.com".into(),
            address: std::net::SocketAddr::from(([1, 0, 0, 1], 853)),
            path: default_doh_path(),
        },
    ]
}

pub fn quad9_encrypted_dns_servers() -> Vec<EncryptedDnsServer> {
    vec![
        EncryptedDnsServer {
            name: "Quad9 primary".into(),
            server_name: "dns.quad9.net".into(),
            address: std::net::SocketAddr::from(([9, 9, 9, 9], 853)),
            path: default_doh_path(),
        },
        EncryptedDnsServer {
            name: "Quad9 secondary".into(),
            server_name: "dns.quad9.net".into(),
            address: std::net::SocketAddr::from(([149, 112, 112, 112], 853)),
            path: default_doh_path(),
        },
    ]
}

fn default_encrypted_servers() -> Vec<EncryptedDnsServer> {
    cloudflare_encrypted_dns_servers()
}

fn default_encrypted_timeout() -> u32 {
    1800
}

fn default_encrypted_exceptions() -> Vec<String> {
    vec![
        "local".into(),
        "lan".into(),
        "home.arpa".into(),
        "internal".into(),
        "corp".into(),
    ]
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EncryptedDnsConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub protocol: EncryptedDnsProtocol,
    #[serde(default = "default_encrypted_servers")]
    pub servers: Vec<EncryptedDnsServer>,
    #[serde(default = "default_encrypted_timeout")]
    pub failover_timeout_ms: u32,
    #[serde(default = "default_encrypted_exceptions")]
    pub exceptions: Vec<String>,
    #[serde(default)]
    pub allow_plain_fallback: bool,
    #[serde(default)]
    pub captive_portal_until_unix_ms: u64,
}

impl Default for EncryptedDnsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            protocol: EncryptedDnsProtocol::Tls,
            servers: default_encrypted_servers(),
            failover_timeout_ms: default_encrypted_timeout(),
            exceptions: default_encrypted_exceptions(),
            allow_plain_fallback: false,
            captive_portal_until_unix_ms: 0,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct EncryptedDnsRuntimeStatus {
    pub active: bool,
    pub last_server: String,
    pub last_protocol: String,
    pub last_latency_ms: u64,
    pub encrypted_queries_total: u64,
    pub encrypted_failures_total: u64,
    pub plain_fallback_total: u64,
    pub last_error: String,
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
    #[serde(default)]
    pub encrypted_dns: EncryptedDnsConfig,
    #[serde(default)]
    pub encrypted_dns_status: EncryptedDnsRuntimeStatus,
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

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum FirewallInputPolicy {
    #[default]
    AllowAll,
    Drop,
    Reject,
}

impl FirewallInputPolicy {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AllowAll => "allow_all",
            Self::Drop => "drop",
            Self::Reject => "reject",
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "allow_all" | "allow" => Ok(Self::AllowAll),
            "drop" | "block" => Ok(Self::Drop),
            "reject" => Ok(Self::Reject),
            _ => Err(format!("unsupported input policy {value:?}")),
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum FirewallMode {
    Ask,
    #[default]
    SilentAllow,
    SilentDeny,
}

impl FirewallMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ask => "ask",
            Self::SilentAllow => "silent_allow",
            Self::SilentDeny => "silent_deny",
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "ask" | "prompt" => Ok(Self::Ask),
            "silent_allow" | "allow" => Ok(Self::SilentAllow),
            "silent_deny" | "deny" | "block" => Ok(Self::SilentDeny),
            _ => Err(format!("unsupported firewall mode {value:?}")),
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub fn single(port: u16) -> Self {
        Self {
            start: port,
            end: port,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[derive(Default)]
pub enum InboundSource {
    Anyone,
    #[default]
    Lan,
    Cidr {
        cidr: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct InboundService {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub ports: Vec<PortRange>,
    /// tcp, udp, tcp_udp, or icmp.
    pub protocol: String,
    #[serde(default)]
    pub source: InboundSource,
    #[serde(default)]
    pub interface: Option<String>,
}

pub fn inbound_service_presets() -> Vec<InboundService> {
    let service =
        |id: &str, name: &str, ports: Vec<PortRange>, protocol: &str, interface: Option<String>| {
            InboundService {
                id: id.into(),
                name: name.into(),
                enabled: false,
                ports,
                protocol: protocol.into(),
                source: InboundSource::Lan,
                interface,
            }
        };
    vec![
        service("ssh", "SSH", vec![PortRange::single(22)], "tcp", None),
        service("http", "HTTP", vec![PortRange::single(80)], "tcp", None),
        service("https", "HTTPS", vec![PortRange::single(443)], "tcp", None),
        service("mdns", "mDNS", vec![PortRange::single(5353)], "udp", None),
        service("smb", "SMB", vec![PortRange::single(445)], "tcp", None),
        service(
            "kde-connect",
            "KDE Connect",
            vec![PortRange {
                start: 1714,
                end: 1764,
            }],
            "tcp_udp",
            None,
        ),
        service("ping", "ICMP ping", Vec::new(), "icmp", None),
    ]
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PromptDuration {
    #[default]
    Once,
    UntilAppExits,
    FiveMinutes,
    OneHour,
    UntilReboot,
    Forever,
}

impl PromptDuration {
    pub fn seconds(self) -> Option<u64> {
        match self {
            Self::FiveMinutes => Some(5 * 60),
            Self::OneHour => Some(60 * 60),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PromptDestinationScope {
    #[default]
    ThisHost,
    WholeDomain,
    ThisIp,
    AnyDestination,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PromptPortScope {
    #[default]
    ThisPort,
    AnyPort,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FirewallPromptDecision {
    pub allow: bool,
    #[serde(default)]
    pub duration: PromptDuration,
    #[serde(default)]
    pub destination_scope: PromptDestinationScope,
    #[serde(default)]
    pub port_scope: PromptPortScope,
    #[serde(default = "default_rule_group")]
    pub group: String,
}

impl Default for FirewallPromptDecision {
    fn default() -> Self {
        Self {
            allow: false,
            duration: PromptDuration::Once,
            destination_scope: PromptDestinationScope::ThisHost,
            port_scope: PromptPortScope::ThisPort,
            group: default_rule_group(),
        }
    }
}

impl FirewallPromptDecision {
    pub fn once(allow: bool) -> Self {
        Self {
            allow,
            ..Default::default()
        }
    }
}

fn default_blocked_count() -> u32 {
    1
}

fn default_blocked_direction() -> String {
    "outbound".into()
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FirewallBlockedConnection {
    pub id: String,
    pub time_unix_ms: u64,
    pub process_name: String,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub process_path: Option<String>,
    #[serde(default)]
    pub source: String,
    pub destination: String,
    #[serde(default)]
    pub destination_port: Option<u16>,
    pub protocol: String,
    #[serde(default = "default_blocked_direction")]
    pub direction: String,
    #[serde(default)]
    pub rule_id: Option<String>,
    pub reason: String,
    pub decision_source: String,
    #[serde(default = "default_blocked_count")]
    pub count: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FirewallPrompt {
    pub id: String,
    pub flow_key: String,
    pub process_name: String,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub parent_name: Option<String>,
    pub process_path: Option<String>,
    pub process_sha256: Option<String>,
    /// Script path when the executable is a supported interpreter. Rules must
    /// match both the interpreter executable and this script identity; a
    /// display alias is never a security identity.
    #[serde(default)]
    pub process_script_path: Option<String>,
    #[serde(default)]
    pub process_script_sha256: Option<String>,
    pub user: Option<String>,
    pub destination: String,
    pub destination_port: Option<u16>,
    pub protocol: String,
    pub interface: Option<String>,
    pub created_unix_ms: u64,
    pub expires_unix_ms: u64,
    pub detail: String,
}

fn default_prompt_fail_open() -> bool {
    true
}

pub fn default_prompt_timeout_seconds() -> u32 {
    30
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FirewallDaemonStatus {
    pub enabled: bool,
    pub active: bool,
    pub backend: String,
    pub input_policy: String,
    #[serde(default)]
    pub mode: String,
    #[serde(default = "default_prompt_fail_open")]
    pub prompt_fail_open: bool,
    #[serde(default = "default_prompt_timeout_seconds")]
    pub prompt_timeout_seconds: u32,
    #[serde(default)]
    pub prompt_overflow_count: usize,
    pub rule_count: usize,
    pub inbound_service_count: usize,
    #[serde(default)]
    pub inbound_services: Vec<InboundService>,
    #[serde(default)]
    pub rules: Vec<FirewallRule>,
    #[serde(default)]
    pub rule_groups: Vec<FirewallRuleGroup>,
    #[serde(default)]
    pub blocked: Vec<FirewallBlockedConnection>,
    #[serde(default)]
    pub rollback_count: u64,
    pub pending_confirmation: bool,
    pub pending_seconds_remaining: u64,
    pub last_error: String,
    #[serde(default)]
    pub warnings: Vec<String>,
    /// Read-only host firewall rules outside the project-owned table. This is
    /// informational only and is never modified by SpaceNetMon.
    #[serde(default)]
    pub other_ruleset: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct EssentialDnsUpstream {
    pub address: std::net::SocketAddr,
    /// `tcp`, `udp`, or `tcp_udp`.
    pub protocol: String,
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

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum RuleAction {
    #[default]
    Allow,
    Block,
    Reject,
    Prompt,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum RuleDirection {
    #[default]
    Outbound,
    Inbound,
    Both,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub enum RulePriority {
    #[default]
    Normal,
    High,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[derive(Default)]
pub enum RuleLifetime {
    #[default]
    Permanent,
    Once,
    UntilAppExits,
    UntilReboot,
    Timed {
        seconds: u64,
    },
}

fn default_rule_group() -> String {
    "User rules".into()
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FirewallRuleGroup {
    pub name: String,
    pub enabled: bool,
    pub built_in: bool,
    pub protected: bool,
    #[serde(default)]
    pub note: String,
}

fn builtin_group(name: &str, protected: bool, note: &str) -> FirewallRuleGroup {
    FirewallRuleGroup {
        name: name.into(),
        enabled: true,
        built_in: true,
        protected,
        note: note.into(),
    }
}

/// Required built-in firewall groups. `Essentials` is protected because it
/// contains connectivity rules that must not be disabled as a group.
pub fn builtin_firewall_rule_group_definitions() -> Vec<FirewallRuleGroup> {
    vec![
        builtin_group(
            "Essentials",
            true,
            "Protected loopback, established-traffic, DHCP, IPv6 neighbour-discovery and resolver essentials",
        ),
        builtin_group(
            "System updates",
            false,
            "Operating-system update service rules",
        ),
        builtin_group("Time sync", false, "Network time synchronization rules"),
        builtin_group(
            "Local network",
            false,
            "Local-network discovery and service rules",
        ),
    ]
}

/// Groups offered by prompts and the rule editor. The first four are the
/// protected/built-in organizational groups; User rules is the default home
/// for interactive decisions.
pub fn builtin_firewall_rule_groups() -> &'static [&'static str] {
    &[
        "Essentials",
        "System updates",
        "Time sync",
        "Local network",
        "User rules",
        "Uncategorized",
    ]
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FirewallRule {
    pub id: String,
    pub enabled: bool,
    pub action: RuleAction,
    pub direction: RuleDirection,
    /// Executable path when per-application enforcement is available. Never
    /// treat a display name alone as a security identity.
    pub program: Option<String>,
    #[serde(default)]
    pub program_sha256: Option<String>,
    /// Script path for interpreter-run programs. When present, enforcement
    /// requires both the interpreter executable and this script to match.
    #[serde(default)]
    pub program_script: Option<String>,
    #[serde(default)]
    pub program_script_sha256: Option<String>,
    /// Any, IP, CIDR, hostname/domain, LAN, localhost, or a catalog-service
    /// reference. Backends reject forms they cannot enforce yet.
    pub remote_host: Option<String>,
    /// Legacy single-port form retained for IPC/state compatibility.
    pub remote_port: Option<u16>,
    #[serde(default)]
    pub remote_ports: Vec<PortRange>,
    pub protocol: Option<String>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub interface: Option<String>,
    #[serde(default)]
    pub lifetime: RuleLifetime,
    #[serde(default)]
    pub priority: RulePriority,
    #[serde(default = "default_rule_group")]
    pub group: String,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub created_unix_ms: u64,
    #[serde(default)]
    pub hit_count: u64,
    #[serde(default)]
    pub last_hit_unix_ms: u64,
}
