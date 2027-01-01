pub mod cache;
pub mod catalog_path;
pub mod catalog_publisher;
pub mod filter;

use serde::{Deserialize, Serialize};

pub const IPC_PROTOCOL_VERSION: u16 = 11;
pub const DAEMON_CONFIG_SCHEMA: u32 = 1;

/// DNS answer correlations collected by the local resolver. Names are normalized
/// lower-case ASCII names and values are unexpired A/AAAA answers.
pub type DnsAnswerSnapshot = std::collections::BTreeMap<String, Vec<std::net::IpAddr>>;

pub fn hex_lower(bytes: impl AsRef<[u8]>) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let bytes = bytes.as_ref();
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    out
}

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
    /// macOS startup self-check result for the root-launched daemon binary.
    /// It is additive and serde-defaulted so older/newer peers remain compatible.
    #[serde(default)]
    pub install_path_insecure: bool,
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
    /// Loopback client socket address that sent the query, when captured.
    #[serde(default)]
    pub client_addr: Option<String>,
    /// Loopback client process id captured from socket credentials
    /// (Linux `SO_PASSCRED`/`SO_PEERCRED`); absent on other platforms.
    #[serde(default)]
    pub client_pid: Option<u32>,
    /// Process name derived from the client's executable path, when the
    /// daemon could read it (Linux `/proc`). Raw fact, not a catalog label.
    #[serde(default)]
    pub client_process_name: Option<String>,
    /// Executable path of the client process, when resolvable.
    #[serde(default)]
    pub client_exe: Option<String>,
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
    /// Optional LAN-facing listener state. This service is independent of
    /// loopback system-DNS ownership and is inactive unless explicitly bound.
    #[serde(default)]
    pub lan_dns: LanDnsRuntimeStatus,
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

/// Build the durable firewall rule promised by a prompt decision, when the
/// selected duration is durable. `Once` and `UntilAppExits` intentionally
/// return `None`: those decisions are held only in the live prompt/decision
/// cache and must not silently become permanent policy.
///
/// This pure mapping is shared core behaviour rather than UI glue. The Linux
/// daemon uses it after a person answers a prompt, and behaviour tests can
/// exercise the same production mapping without requiring kernel NFQUEUE
/// ownership.
pub fn firewall_prompt_persistent_rule(
    prompt: &FirewallPrompt,
    decision: &FirewallPromptDecision,
    now_unix_ms: u64,
) -> Option<FirewallRule> {
    let lifetime = match decision.duration {
        PromptDuration::Forever => RuleLifetime::Permanent,
        PromptDuration::FiveMinutes => RuleLifetime::Timed { seconds: 5 * 60 },
        PromptDuration::OneHour => RuleLifetime::Timed { seconds: 60 * 60 },
        PromptDuration::UntilReboot => RuleLifetime::UntilReboot,
        PromptDuration::Once | PromptDuration::UntilAppExits => return None,
    };
    let action = if decision.allow {
        RuleAction::Allow
    } else {
        RuleAction::Block
    };
    let process = prompt
        .process_path
        .as_deref()
        .unwrap_or(&prompt.process_name);
    let destination_is_ip = prompt.destination.parse::<std::net::IpAddr>().is_ok();
    let remote_host = match decision.destination_scope {
        PromptDestinationScope::AnyDestination => None,
        PromptDestinationScope::WholeDomain if !destination_is_ip => {
            let host = prompt.destination.trim_end_matches('.').to_lowercase();
            let mut parts = host.split('.').collect::<Vec<_>>();
            if parts.len() > 2 {
                parts.remove(0);
            }
            Some(format!("*.{}", parts.join(".")))
        }
        _ => Some(prompt.destination.clone()),
    };
    let remote_ports = match decision.port_scope {
        PromptPortScope::ThisPort => prompt
            .destination_port
            .map(PortRange::single)
            .into_iter()
            .collect(),
        PromptPortScope::AnyPort => Vec::new(),
    };
    Some(FirewallRule {
        id: format!("prompt-{}-{now_unix_ms:x}", prompt.id),
        enabled: true,
        action,
        direction: RuleDirection::Outbound,
        program: prompt.process_path.clone(),
        program_sha256: prompt.process_sha256.clone(),
        program_script: prompt.process_script_path.clone(),
        program_script_sha256: prompt.process_script_sha256.clone(),
        remote_host,
        remote_port: None,
        remote_ports,
        protocol: matches!(prompt.protocol.as_str(), "tcp" | "udp")
            .then_some(prompt.protocol.clone()),
        user: None,
        interface: None,
        lifetime,
        priority: RulePriority::Normal,
        group: decision.group.clone(),
        note: format!(
            "Created from a connection prompt for {process}{}",
            if prompt.process_path.is_some() {
                "; scoped to the pinned observed executable"
            } else {
                "; application identity unavailable, so destination-scoped"
            }
        ),
        created_unix_ms: now_unix_ms,
        hit_count: 0,
        lifetime_hit_baseline: 0,
        last_hit_unix_ms: 0,
    })
}

fn default_blocked_count() -> u32 {
    1
}

fn default_blocked_direction() -> String {
    "outbound".into()
}

/// Per-indicator kernel-enforcement hits attributed by the Linux NFQUEUE
/// threat-correlation worker. Counts are deltas since the previous status
/// drain; `value` is the canonical synchronized indicator string so the
/// application can map the hit back to enabled blacklist rows of `kind`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThreatIndicatorHit {
    pub kind: String,
    pub value: String,
    pub count: u64,
    pub last_unix_ms: u64,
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
    #[serde(default)]
    pub source_port: Option<u16>,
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
    /// Stable machine-readable decision taxonomy used by every user-visible
    /// explanation surface. Empty means legacy/unavailable evidence.
    #[serde(default)]
    pub decision_kind: String,
    /// Taxonomy-specific exact subject: rule id, mode/policy name, fallback
    /// seconds/scope, or comma-separated canonical threat indicators.
    #[serde(default)]
    pub decision_subject: String,
    /// Decision-time action for rule decisions. Rule configuration may be
    /// edited or deleted later, so current configuration is not evidence of
    /// what this historical event decided.
    #[serde(default)]
    pub decision_rule_action: String,
    /// Decision-time group name for rule decisions; empty when unavailable.
    #[serde(default)]
    pub decision_rule_group: String,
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

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PfNotEnforcingReason {
    AnchorReferenceMissing,
    PfDisabled,
    AnchorEmpty,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum PfEnforcementState {
    Enforcing,
    NotEnforcing(PfNotEnforcingReason),
    #[default]
    Unknown,
}

/// Runtime macOS pf enforcement evidence checked by the privileged daemon.
/// `repair_exhausted` distinguishes a missing anchor reference that is still
/// inside the bounded automatic-repair budget from one whose three hourly
/// repair attempts have already been used.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct PfEnforcementStatus {
    #[serde(default)]
    pub state: PfEnforcementState,
    #[serde(default)]
    pub repair_exhausted: bool,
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
    #[serde(default)]
    pub forwarding_detected: bool,
    #[serde(default)]
    pub forwarding: FirewallForwardingConfig,
    /// Linux kernel forwarding counters and bounded recent top-talker data.
    /// Empty/unavailable on other backends and before the first counter read.
    #[serde(default)]
    pub forwarding_traffic: FirewallForwardingTrafficStatus,
    /// Read-only inventory of external forwarding/NAT/offload objects. These
    /// are never modified or managed by SpaceNetMon.
    #[serde(default)]
    pub external_firewall: ExternalFirewallReport,
    #[serde(default)]
    pub threat_firewall_enabled: bool,
    #[serde(default)]
    pub threat_firewall_active: bool,
    #[serde(default)]
    pub threat_firewall_indicators: usize,
    #[serde(default)]
    pub threat_firewall_domain_indicators: usize,
    #[serde(default)]
    pub threat_firewall_domains: usize,
    /// Number of configured routed/forwarded source exceptions that skip
    /// numeric threat drops in the forward chain only (Linux nftables return
    /// lines; Windows higher-weight IPFORWARD permits while the forwarding
    /// tail accepts). Zero when none are configured; entries are stored but
    /// unenforced on other backends.
    #[serde(default)]
    pub threat_firewall_forward_exceptions: usize,
    /// Kernel-attributed per-indicator hit deltas since the previous status
    /// read (Linux NFQUEUE correlation). Empty when threat enforcement is
    /// off, when the attribution engine is unavailable, or on backends
    /// without hit attribution (Windows enforces numeric indicators but has
    /// no per-indicator hit counters).
    #[serde(default)]
    pub threat_indicator_hits: Vec<ThreatIndicatorHit>,
    /// Opt-in DNS-bypass protection setting as configured (off by default).
    #[serde(default)]
    pub dns_bypass_enabled: bool,
    /// Whether DNS-bypass packet rules are currently installed. On Linux this
    /// additionally requires the firewall to be active and the daemon
    /// resolver to be bound on loopback with system DNS verified to point at
    /// it; otherwise the setting stays stored-but-unenforced so client DNS
    /// can never be cut off.
    #[serde(default)]
    pub dns_bypass_active: bool,
    /// Configured DNS-bypass destination exceptions permitted on ports
    /// 53/853.
    #[serde(default)]
    pub dns_bypass_exceptions: usize,
    /// Full DNS-bypass configuration as persisted by the daemon; carried so
    /// consumers (for example the ruleset preview) can render exactly what
    /// the daemon would install.
    #[serde(default)]
    pub dns_bypass: DnsBypassConfig,
    #[serde(default)]
    pub essential_dns_upstreams: Vec<EssentialDnsUpstream>,
    /// Optional LAN-facing DNS service state reported by the daemon resolver.
    /// It is not part of baseline forwarding and `--disable-all` turns it off.
    #[serde(default)]
    pub lan_dns: LanDnsRuntimeStatus,
    /// Forwarded-device source addresses first observed since the previous
    /// status read. These are network-layer identifiers only, never
    /// spoof-proof device identity.
    #[serde(default)]
    pub new_forwarded_devices: Vec<ForwardedDeviceObservation>,
    /// One-shot forwarded-device rule lifecycle messages drained by the
    /// firewall-status poll. The admin audit database remains the durable
    /// audit record; these strings let the GUI mirror expiry/enforcement
    /// lifecycle events into its user-visible Events tab exactly once.
    #[serde(default)]
    pub forwarded_device_rule_events: Vec<String>,
    pub last_error: String,
    /// macOS startup self-check result for the root-launched daemon binary.
    /// The daemon deliberately keeps running when this is true so protection
    /// is not silently removed; the desktop warning text explains the risk.
    #[serde(default)]
    pub install_path_insecure: bool,
    /// macOS pf enforcement self-check evidence. `None` means the check is
    /// not applicable to this backend or the firewall is disabled; it is
    /// additive and serde-defaulted so mixed-version peers remain compatible.
    #[serde(default)]
    pub pf_enforcement: Option<PfEnforcementStatus>,
    #[serde(default)]
    pub warnings: Vec<String>,
    /// Read-only host firewall rules outside the project-owned table. This is
    /// informational only and is never modified by SpaceNetMon.
    #[serde(default)]
    pub other_ruleset: String,
}

pub const MAX_THREAT_FIREWALL_INDICATORS: usize = 100_000;
pub const MAX_THREAT_FIREWALL_DOMAINS: usize = 500_000;
pub const MAX_THREAT_FIREWALL_DOMAIN_BYTES: usize = 24 * 1024 * 1024;
pub const MAX_THREAT_FORWARD_EXCEPTIONS: usize = 64;

/// Threat-intelligence indicators synchronized explicitly from the application
/// into the privileged daemon. Numeric indicators are firewall-enforced; domain
/// indicators are enforced on the daemon-controlled DNS/TLS inspection paths
/// when those paths are active.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThreatFirewallConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub ips: Vec<String>,
    #[serde(default)]
    pub cidrs: Vec<String>,
    #[serde(default)]
    pub ipports: Vec<String>,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub domain_indicators: usize,
    /// Opt-in routed/forwarded source exceptions. Each entry uses the
    /// forwarded-source grammar `network [| if=<interface>]
    /// [| mac=<aa:bb:cc:dd:ee:ff>]` and exempts only traffic forwarded through
    /// the host from matching numeric threat drops. Local outbound and
    /// inbound threat enforcement is unaffected, and exceptions never bypass
    /// the configured forwarding policy tail. They cannot weaken blocking
    /// silently: entries are user-configured, bounded, and status-visible.
    #[serde(default)]
    pub forward_exceptions: Vec<String>,
}

pub fn parse_threat_ipport(value: &str) -> Result<(std::net::IpAddr, u16), String> {
    let value = value.trim();
    if value.len() > 128 {
        return Err("threat IP/port indicator is too long".into());
    }
    if let Some(rest) = value.strip_prefix('[') {
        let (host, port) = rest
            .split_once("]:")
            .ok_or_else(|| format!("invalid threat IPv6/port indicator {value:?}"))?;
        let ip = host
            .parse::<std::net::IpAddr>()
            .map_err(|_| format!("invalid threat IPv6/port indicator {value:?}"))?;
        let port = port
            .parse::<u16>()
            .map_err(|_| format!("invalid threat indicator port in {value:?}"))?;
        return Ok((ip, port));
    }
    let (host, port) = value
        .rsplit_once(':')
        .ok_or_else(|| format!("invalid threat IP/port indicator {value:?}"))?;
    if host.contains(':') {
        return Err(format!(
            "threat IPv6/port indicator {value:?} must use [address]:port form"
        ));
    }
    let ip = host
        .parse::<std::net::IpAddr>()
        .map_err(|_| format!("invalid threat IP/port indicator {value:?}"))?;
    let port = port
        .parse::<u16>()
        .map_err(|_| format!("invalid threat indicator port in {value:?}"))?;
    Ok((ip, port))
}

pub fn parse_threat_cidr(value: &str) -> Result<ipnet::IpNet, String> {
    let value = value.trim();
    if let Ok(ip) = value.parse::<std::net::IpAddr>() {
        return Ok(ipnet::IpNet::from(ip));
    }
    value
        .parse::<ipnet::IpNet>()
        .map(|network| network.trunc())
        .map_err(|_| format!("invalid threat CIDR indicator {value:?}"))
}

pub fn normalize_threat_cidr(value: &str) -> Result<String, String> {
    let network = parse_threat_cidr(value)?;
    if network.prefix_len() == network.max_prefix_len() {
        Ok(network.network().to_string())
    } else {
        Ok(format!("{}/{}", network.network(), network.prefix_len()))
    }
}

/// Userspace covering-index over synchronized numeric threat indicators.
/// Exact addresses and IP:port tuples are hash lookups; CIDR coverage is
/// resolved by probing every masked prefix length, bounded at 33/129 probes
/// per packet or event. The index is pure domain logic so Linux NFQUEUE,
/// Windows WFP net-event correlation, and host-independent planner tests all
/// use the same canonical attribution semantics.
#[derive(Clone, Debug, Default)]
pub struct ThreatIndicatorIndex {
    ips: std::collections::HashMap<std::net::IpAddr, String>,
    ipports: std::collections::HashMap<(std::net::IpAddr, u16), String>,
    cidrs4: std::collections::HashMap<(u32, u8), String>,
    cidrs6: std::collections::HashMap<(u128, u8), String>,
}

impl ThreatIndicatorIndex {
    pub fn build(threat: &ThreatFirewallConfig) -> Self {
        let mut index = Self::default();
        for value in &threat.ips {
            if let Ok(ip) = value.trim().parse::<std::net::IpAddr>() {
                index.ips.insert(ip, ip.to_string());
            }
        }
        for value in &threat.cidrs {
            let Ok(canonical) = normalize_threat_cidr(value) else {
                continue;
            };
            let Ok(network) = parse_threat_cidr(value) else {
                continue;
            };
            let prefix_len = network.prefix_len();
            match network.network() {
                std::net::IpAddr::V4(addr) => {
                    index
                        .cidrs4
                        .insert((u32::from(addr), prefix_len), canonical);
                }
                std::net::IpAddr::V6(addr) => {
                    index
                        .cidrs6
                        .insert((u128::from(addr), prefix_len), canonical);
                }
            }
        }
        for value in &threat.ipports {
            if let Ok((ip, port)) = parse_threat_ipport(value) {
                let canonical = if ip.is_ipv6() {
                    format!("[{ip}]:{port}")
                } else {
                    format!("{ip}:{port}")
                };
                index.ipports.insert((ip, port), canonical);
            }
        }
        index
    }

    /// All indicators covering the given peer address/port, most specific
    /// first: an IP:port tuple, then an exact address, then covering CIDRs in
    /// descending prefix length. `port` is ignored when zero (for example an
    /// ICMP packet or a network-only WFP classification event).
    pub fn covering(&self, ip: std::net::IpAddr, port: u16) -> Vec<(&'static str, String)> {
        let mut found = Vec::new();
        if port != 0
            && let Some(value) = self.ipports.get(&(ip, port))
        {
            found.push(("ipport", value.clone()));
        }
        if let Some(value) = self.ips.get(&ip) {
            found.push(("ip", value.clone()));
        }
        match ip {
            std::net::IpAddr::V4(addr) => {
                let bits = u32::from(addr);
                for len in (0..=32_u8).rev() {
                    let masked = if len == 0 {
                        0
                    } else {
                        bits & (u32::MAX << (32 - len))
                    };
                    if let Some(value) = self.cidrs4.get(&(masked, len)) {
                        found.push(("cidr", value.clone()));
                    }
                }
            }
            std::net::IpAddr::V6(addr) => {
                let bits = u128::from(addr);
                for len in (0..=128_u8).rev() {
                    let masked = if len == 0 {
                        0
                    } else {
                        bits & (u128::MAX << (128 - len))
                    };
                    if let Some(value) = self.cidrs6.get(&(masked, len)) {
                        found.push(("cidr", value.clone()));
                    }
                }
            }
        }
        found
    }
}

/// Canonicalize a threat-feed domain using the same suffix semantics as the
/// application-side detection matcher: exact name plus subdomains. Wildcard
/// prefixes and trailing root dots are input conveniences, not distinct rule
/// types. Single-label names remain detection-only because they are too
/// ambiguous for enforcement.
pub fn normalize_threat_domain(value: &str) -> Result<String, String> {
    let normalized = value
        .trim()
        .trim_end_matches('.')
        .trim_start_matches("*.")
        .to_ascii_lowercase();
    let valid = !normalized.is_empty()
        && normalized.len() <= 253
        && normalized.contains('.')
        && normalized
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        && normalized.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.as_bytes()[0].is_ascii_alphanumeric()
                && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
        });
    if valid {
        Ok(normalized)
    } else {
        Err(format!("invalid threat domain indicator {value:?}"))
    }
}

impl ThreatFirewallConfig {
    pub fn indicator_count(&self) -> usize {
        self.ips.len() + self.cidrs.len() + self.ipports.len()
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.indicator_count() > MAX_THREAT_FIREWALL_INDICATORS {
            return Err(format!(
                "at most {MAX_THREAT_FIREWALL_INDICATORS} numeric threat firewall indicators are supported"
            ));
        }
        for value in &self.ips {
            if value.len() > 64 || value.trim().parse::<std::net::IpAddr>().is_err() {
                return Err(format!("invalid threat IP indicator {value:?}"));
            }
        }
        for value in &self.cidrs {
            if value.len() > 64 {
                return Err(format!("invalid threat CIDR indicator {value:?}"));
            }
            normalize_threat_cidr(value)?;
        }
        for value in &self.ipports {
            parse_threat_ipport(value)?;
        }
        if self.domains.len() > MAX_THREAT_FIREWALL_DOMAINS {
            return Err(format!(
                "at most {MAX_THREAT_FIREWALL_DOMAINS} threat firewall domain indicators are supported"
            ));
        }
        let domain_bytes = self
            .domains
            .iter()
            .map(|domain| domain.len())
            .sum::<usize>();
        if domain_bytes > MAX_THREAT_FIREWALL_DOMAIN_BYTES {
            return Err(format!(
                "threat firewall domains exceed the {MAX_THREAT_FIREWALL_DOMAIN_BYTES}-byte synchronization budget"
            ));
        }
        for value in &self.domains {
            let normalized = normalize_threat_domain(value)?;
            if normalized != *value {
                return Err(format!(
                    "threat domain indicator {value:?} is not canonical (expected {normalized:?})"
                ));
            }
        }
        if self.forward_exceptions.len() > MAX_THREAT_FORWARD_EXCEPTIONS {
            return Err(format!(
                "at most {MAX_THREAT_FORWARD_EXCEPTIONS} routed threat forward exceptions are supported"
            ));
        }
        let mut exception_networks = std::collections::BTreeSet::new();
        for value in &self.forward_exceptions {
            let entry = parse_threat_forward_exception(value)?;
            let normalized = entry.network.to_string();
            if !exception_networks.insert(normalized) {
                return Err(format!(
                    "routed threat exception network {} is enrolled more than once; combine `| if=`/`| mac=` pins on a single entry",
                    entry.network
                ));
            }
        }
        Ok(())
    }
}

/// Maximum number of explicit DNS-bypass destination exceptions (exact IP
/// addresses or CIDR networks that keep answering TCP/UDP port 53/853 traffic).
/// Keeps the rendered ruleset and the audited setting bounded.
pub const MAX_DNS_BYPASS_EXCEPTIONS: usize = 32;

/// Packet mark applied to upstream DNS sockets opened by the daemon resolver
/// while DNS-bypass enforcement is active on Linux. The nftables output chain
/// accepts marked packets before the port-53/853 rejects, so the daemon's own
/// upstream queries keep working while unmarked client traffic is refused.
/// The value is outside the firewall rule/program mark ranges
/// (0x534e_0000..0x5350_0000) and the TLS upstream mark (0x534e544c).
pub const DNS_BYPASS_UPSTREAM_MARK: u32 = 0x5344_4e53;

fn dns_bypass_public_doh_default() -> bool {
    true
}

/// Opt-in DNS-bypass protection configuration. `enabled` defaults to off and
/// is deliberately separate from the firewall master switch. On Linux the
/// nftables output chain rejects unmarked local TCP/UDP traffic to remote
/// destination ports 53 and 853 and, when `block_public_doh` is set, TCP and
/// UDP port 443 traffic to the bounded [`WELL_KNOWN_DOH_ENDPOINTS`] address
/// set. The daemon resolver additionally refuses the bounded
/// [`WELL_KNOWN_DOH_DOMAINS`] bootstrap hostnames while the option is on.
/// `exceptions` holds canonical exact-IP or network-base CIDR destinations
/// that remain reachable on ports 53/853 (for example a LAN resolver);
/// they are user-configured, bounded, and status-visible. Other backends
/// store the configuration but do not enforce the packet-level rules.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsBypassConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Block the bounded bundled set of well-known public DNS-over-HTTPS
    /// endpoints (IP-level port-443 rules plus resolver hostname blocks).
    #[serde(default = "dns_bypass_public_doh_default")]
    pub block_public_doh: bool,
    /// Canonical exact-IP or CIDR destinations exempt from the port 53/853
    /// reject rules. Entries must already be canonical
    /// (`normalize_threat_cidr` output), matching how threat indicators are
    /// synchronized.
    #[serde(default)]
    pub exceptions: Vec<String>,
}

impl Default for DnsBypassConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            block_public_doh: true,
            exceptions: Vec::new(),
        }
    }
}

impl DnsBypassConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.exceptions.len() > MAX_DNS_BYPASS_EXCEPTIONS {
            return Err(format!(
                "at most {MAX_DNS_BYPASS_EXCEPTIONS} DNS bypass exceptions are supported"
            ));
        }
        for value in &self.exceptions {
            let network = parse_threat_cidr(value)?;
            if network.prefix_len() == 0 {
                return Err(format!(
                    "DNS bypass exception {value:?} would exempt every destination; use a narrower network"
                ));
            }
            let normalized = normalize_threat_cidr(value)?;
            if normalized != *value {
                return Err(format!(
                    "DNS bypass exception {value:?} is not canonical (expected {normalized:?})"
                ));
            }
        }
        Ok(())
    }
}

/// Bounded, documented set of dedicated public DNS-over-HTTPS service
/// addresses enforced when [`DnsBypassConfig::block_public_doh`] is enabled.
/// Each entry parses with [`parse_threat_cidr`]; only dedicated resolver
/// ranges are listed so unrelated websites are not blocked. This list is
/// intentionally not comprehensive — providers change addresses and countless
/// smaller DoH endpoints exist — so it is a best-effort reduction, never a
/// completeness claim.
pub const WELL_KNOWN_DOH_ENDPOINTS: &[&str] = &[
    // Cloudflare (1.1.1.1 family incl. security/family variants)
    "1.1.1.1",
    "1.0.0.1",
    "1.1.1.2",
    "1.0.0.2",
    "1.1.1.3",
    "1.0.0.3",
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
    "2606:4700:4700::1112",
    "2606:4700:4700::1002",
    "2606:4700:4700::1113",
    "2606:4700:4700::1003",
    // Google Public DNS
    "8.8.8.8",
    "8.8.4.4",
    "2001:4860:4860::8888",
    "2001:4860:4860::8844",
    "2001:4860:4860::6464",
    "2001:4860:4860::64",
    // Quad9 (filtered, unfiltered, secured variants)
    "9.9.9.9",
    "149.112.112.112",
    "9.9.9.10",
    "149.112.112.10",
    "9.9.9.11",
    "149.112.112.11",
    "9.9.9.12",
    "149.112.112.12",
    "2620:fe::fe",
    "2620:fe::9",
    "2620:fe::10",
    "2620:fe::fe:10",
    "2620:fe::11",
    "2620:fe::fe:11",
    "2620:fe::12",
    "2620:fe::fe:12",
    // AdGuard DNS (default, family, unfiltered)
    "94.140.14.14",
    "94.140.15.15",
    "94.140.14.15",
    "94.140.15.16",
    "94.140.14.140",
    "94.140.14.141",
    "2a10:50c0::ad1:ff",
    "2a10:50c0::ad2:ff",
    "2a10:50c0::bad1:ff",
    "2a10:50c0::bad2:ff",
    "2a10:50c0::1:ff",
    "2a10:50c0::2:ff",
    // Cisco OpenDNS / Umbrella
    "208.67.222.222",
    "208.67.220.220",
    "208.67.222.220",
    "208.67.220.222",
    "208.67.222.123",
    "208.67.220.123",
    "2620:119:35::35",
    "2620:119:53::53",
    "2620:119:35::123",
    "2620:119:53::123",
    // CleanBrowsing (security/adult/family filters)
    "185.228.168.9",
    "185.228.169.9",
    "185.228.168.10",
    "185.228.169.11",
    "185.228.168.168",
    "185.228.169.168",
    "2a0d:2a00:1::2",
    "2a0d:2a00:2::2",
    "2a0d:2a00:1::1",
    "2a0d:2a00:2::1",
    "2a0d:2a00:1::",
    "2a0d:2a00:2::",
    // Mullvad public DNS
    "194.242.2.2",
    "194.242.2.3",
    "194.242.2.4",
    "194.242.2.5",
    "194.242.2.9",
    "2a07:e340::2",
    "2a07:e340::3",
    "2a07:e340::4",
    "2a07:e340::5",
    "2a07:e340::9",
    // dns0.eu
    "193.110.81.0",
    "185.253.5.0",
    "2a0f:fc80::",
    "2a0f:fc81::",
    // NextDNS anycast ranges (dedicated DNS prefixes)
    "45.90.28.0/24",
    "45.90.30.0/24",
    "2a07:a8c0::/48",
    "2a07:a8c1::/48",
    // ControlD free resolvers (dedicated DNS prefixes)
    "76.76.2.0/24",
    "76.76.10.0/24",
    "2606:1a40::/32",
    // Comcast/Xfinity public DNS
    "75.75.75.75",
    "75.75.76.76",
    "2001:558:feed::1",
    "2001:558:feed::2",
    // DNS.SB
    "185.222.222.222",
    "45.11.45.11",
    "2a09::",
    "2a11::",
    // Digitale Gesellschaft (CH)
    "185.95.218.42",
    "185.95.218.43",
    "2a05:fc84::42",
    "2a05:fc84::43",
    // dnsforge.de
    "176.9.93.198",
    "176.9.1.117",
    "2a01:4f8:151:34aa::198",
    "2a01:4f8:141:316d::117",
    // CZ.NIC ODVR
    "193.17.47.1",
    "185.43.135.1",
    "2001:148f:ffff::1",
    "2001:148f:fffe::1",
    // UncensoredDNS
    "91.239.100.100",
    "89.233.43.71",
    "2001:67c:28a4::",
    "2a01:3a0:53:53::",
    // SWITCH (CH)
    "130.59.31.248",
    "130.59.31.251",
    "2001:620:0:ff::2",
    "2001:620:0:ff::3",
    // AliDNS
    "223.5.5.5",
    "223.6.6.6",
    "2400:3200::1",
    "2400:3200:baba::1",
    // DNSPod (doh.pub)
    "1.12.12.12",
    "120.53.53.53",
    // TWNIC Quad101
    "101.101.101.101",
    "2001:de4::101",
    "2001:de4::102",
    // Hurricane Electric ordns
    "74.82.42.42",
    "2001:470:20::2",
];

/// Bounded, documented set of well-known public DNS-over-HTTPS bootstrap
/// hostnames refused by the daemon resolver while
/// [`DnsBypassConfig::block_public_doh`] is enabled. Suffix semantics match
/// threat-intelligence domains: each entry covers the exact name and its
/// subdomains. The list is a best-effort reduction, not a completeness claim;
/// the IP-level [`WELL_KNOWN_DOH_ENDPOINTS`] set remains the primary control.
pub const WELL_KNOWN_DOH_DOMAINS: &[&str] = &[
    "dns.google",
    "cloudflare-dns.com",
    "dns.quad9.net",
    "dns9.quad9.net",
    "dns10.quad9.net",
    "dns11.quad9.net",
    "dns.adguard-dns.com",
    "dns-family.adguard-dns.com",
    "dns-unfiltered.adguard-dns.com",
    "doh.opendns.com",
    "doh.familyshield.opendns.com",
    "doh.cleanbrowsing.org",
    "dns.mullvad.net",
    "dns.nextdns.io",
    "dns0.eu",
    "freedns.controld.com",
    "dns.controld.com",
    "doh.dns.sb",
    "dns.switch.ch",
    "doh.xfinity.com",
    "dnsforge.de",
    "dns.digitale-gesellschaft.ch",
    "odvr.nic.cz",
    "uncensoreddns.org",
    "doh.alidns.com",
    "doh.pub",
    "dns.twnic.tw",
    "ordns.he.net",
];

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct EssentialDnsUpstream {
    pub address: std::net::SocketAddr,
    /// `tcp`, `udp`, or `tcp_udp`.
    pub protocol: String,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ForwardingPolicy {
    #[default]
    Accept,
    Drop,
    Reject,
}

impl ForwardingPolicy {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::Drop => "drop",
            Self::Reject => "reject",
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "accept" | "allow" | "allow_all" => Ok(Self::Accept),
            "drop" | "block" => Ok(Self::Drop),
            "reject" => Ok(Self::Reject),
            _ => Err(format!("unsupported forwarding policy {value:?}")),
        }
    }
}

/// A named interface group used by router/forward-chain rules. Zone membership
/// is explicit interface names; host network discovery is a GUI concern and is
/// never required by the daemon hot path.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ForwardingZone {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub interfaces: Vec<String>,
    #[serde(default)]
    pub note: String,
}

fn valid_forwarding_interface_name(interface: &str) -> bool {
    !interface.is_empty()
        && interface.len() <= 32
        && interface
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

impl ForwardingZone {
    pub fn validate(&self) -> Result<(), String> {
        if self.id.trim().is_empty() || self.id.len() > 64 {
            return Err(format!("invalid forwarding zone id {:?}", self.id));
        }
        if self.name.trim().len() < 2 || self.name.len() > 64 {
            return Err(format!(
                "forwarding zone names must be 2-64 characters, got {:?}",
                self.name
            ));
        }
        if self.note.len() > 240 {
            return Err(format!(
                "forwarding zone {:?} has a note longer than 240 characters",
                self.name
            ));
        }
        if self.interfaces.len() > 32 {
            return Err(format!(
                "forwarding zone {:?} has more than 32 interfaces",
                self.name
            ));
        }
        if self.enabled && self.interfaces.is_empty() {
            return Err(format!(
                "enabled forwarding zone {:?} needs at least one interface",
                self.name
            ));
        }
        let mut interfaces = std::collections::HashSet::new();
        for interface in &self.interfaces {
            if !valid_forwarding_interface_name(interface) {
                return Err(format!(
                    "unsafe or unsupported interface name {interface:?} in forwarding zone {:?}",
                    self.name
                ));
            }
            if !interfaces.insert(interface.clone()) {
                return Err(format!(
                    "interface {interface:?} is repeated in forwarding zone {:?}",
                    self.name
                ));
            }
        }
        Ok(())
    }
}

pub const MAX_FORWARDED_DEVICE_RULES: usize = 256;
pub const MAX_FORWARDED_DEVICE_IPS: usize = 16;
pub const MAX_FIREWALL_BLOCKED_HISTORY_ENTRIES: usize = 100;
pub const MAX_DNS_QUERY_LOG_ENTRIES: usize = 500;
pub const MAX_NETWORK_INVENTORY_DEVICES: usize = 512;
pub const MAX_TLS_INSPECTION_SCOPE_ENTRIES: usize = 256;

fn default_forwarded_device_group() -> String {
    "Devices".into()
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ForwardedDeviceMatchBy {
    #[default]
    Ip,
    Mac,
}

impl ForwardedDeviceMatchBy {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ip => "ip",
            Self::Mac => "mac",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ForwardedDeviceRuleDirection {
    #[default]
    From,
    To,
    Both,
}

impl ForwardedDeviceRuleDirection {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::From => "from",
            Self::To => "to",
            Self::Both => "both",
        }
    }

    pub fn includes_from(&self) -> bool {
        matches!(self, Self::From | Self::Both)
    }

    pub fn includes_to(&self) -> bool {
        matches!(self, Self::To | Self::Both)
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ForwardedDeviceRuleAction {
    Allow,
    #[default]
    Drop,
    Reject,
}

impl ForwardedDeviceRuleAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Drop => "drop",
            Self::Reject => "reject",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ForwardedDeviceRuleExpiry {
    #[default]
    Never,
    UntilReboot,
    At {
        unix_ms: u64,
    },
}

impl ForwardedDeviceRuleExpiry {
    pub fn expired(&self, now_unix_ms: u64) -> bool {
        matches!(self, Self::At { unix_ms } if *unix_ms <= now_unix_ms)
    }
}

/// Parse and validate a lowercase colon-separated unicast MAC address. The
/// address is network evidence only; it is never a spoof-proof identity.
pub fn normalize_forwarded_device_mac(value: &str) -> Result<String, String> {
    let value = value.trim().to_ascii_lowercase().replace('-', ":");
    let parts = value.split(':').collect::<Vec<_>>();
    if parts.len() != 6
        || parts
            .iter()
            .any(|part| part.len() != 2 || !part.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        return Err(format!("invalid MAC address {value:?}"));
    }
    let first = u8::from_str_radix(parts[0], 16).unwrap_or(0xff);
    if first & 1 != 0 {
        return Err(format!(
            "multicast MAC address {value:?} cannot identify one device"
        ));
    }
    Ok(parts.join(":"))
}

pub fn forwarded_device_mac_is_locally_administered(mac: &str) -> bool {
    normalize_forwarded_device_mac(mac)
        .ok()
        .and_then(|normalized| u8::from_str_radix(&normalized[..2], 16).ok())
        .is_some_and(|first| first & 0x02 != 0)
}

fn valid_forwarded_device_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn validate_forwarded_device_network(value: &str) -> Result<(), String> {
    let network = value
        .parse::<ipnet::IpNet>()
        .map_err(|_| format!("invalid destination address or subnet {value:?}"))?;
    if network != network.trunc() {
        return Err(format!(
            "destination subnet {value:?} must use its network base address"
        ));
    }
    Ok(())
}

fn validate_forwarded_device_interface(interface: &str) -> Result<(), String> {
    if valid_forwarding_interface_name(interface) {
        Ok(())
    } else {
        Err(format!(
            "unsafe or unsupported device-rule interface name {interface:?}"
        ))
    }
}

/// A forwarded-device firewall rule. It is deliberately independent from
/// normal host outbound/inbound `FirewallRule`s: it is evaluated only in the
/// forward chain for traffic routed, shared or bridged through this computer.
/// `device_ref` is the stable Network-graph device id; the MAC/IP snapshot is
/// retained inside the rule so forgetting the passive device record never
/// silently changes or deletes enforcement.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ForwardedDeviceRule {
    pub id: String,
    #[serde(default)]
    pub device_ref: String,
    /// Display label captured at creation. Renaming a device never changes
    /// matching because identity comes only from the MAC/IP snapshot below.
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub device_mac: Option<String>,
    #[serde(default)]
    pub device_ips: Vec<String>,
    #[serde(default)]
    pub match_by: ForwardedDeviceMatchBy,
    #[serde(default)]
    pub direction: ForwardedDeviceRuleDirection,
    #[serde(default)]
    pub action: ForwardedDeviceRuleAction,
    /// Optional endpoint network. For `from` traffic this is the remote
    /// destination; for traffic forwarded `to` the device it constrains the
    /// remote source. Empty means every remote endpoint.
    #[serde(default)]
    pub destination: Option<String>,
    /// `tcp`, `udp`, `icmp` or empty/`any`.
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub remote_ports: Vec<PortRange>,
    /// Device-side interface where the device was seen. For `from` traffic it
    /// renders as input interface; for `to` traffic as output interface.
    #[serde(default)]
    pub interface: Option<String>,
    /// Device-side forwarding-zone alternative to `interface`.
    #[serde(default)]
    pub zone_id: Option<String>,
    #[serde(default = "default_forwarded_device_group")]
    pub group: String,
    #[serde(default)]
    pub expiry: ForwardedDeviceRuleExpiry,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub created_by: String,
    #[serde(default)]
    pub created_unix_ms: u64,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub hit_count: u64,
    #[serde(default)]
    pub last_hit_unix_ms: u64,
}

impl ForwardedDeviceRule {
    pub fn normalize(&mut self) {
        self.id = self.id.trim().to_string();
        self.device_ref = self.device_ref.trim().to_string();
        self.label = self.label.trim().to_string();
        self.device_mac = self
            .device_mac
            .as_deref()
            .and_then(|mac| normalize_forwarded_device_mac(mac).ok());
        let mut ips = Vec::new();
        for ip in &self.device_ips {
            let trimmed = ip.trim();
            if trimmed.is_empty() {
                continue;
            }
            // Canonicalize valid addresses but retain malformed entries for
            // validation to reject. Dropping a typo here would silently narrow
            // the stored enforcement snapshot instead of failing closed at
            // edit/apply time.
            let normalized = trimmed
                .parse::<std::net::IpAddr>()
                .map(|ip| ip.to_string())
                .unwrap_or_else(|_| trimmed.to_string());
            if !ips.contains(&normalized) {
                ips.push(normalized);
            }
        }
        self.device_ips = ips;
        self.destination = self
            .destination
            .as_deref()
            .map(str::trim)
            .and_then(|value| {
                if value.is_empty() || value.eq_ignore_ascii_case("any") {
                    None
                } else {
                    Some(value.to_ascii_lowercase())
                }
            });
        self.protocol = self.protocol.as_deref().map(str::trim).and_then(|value| {
            if value.is_empty() || value.eq_ignore_ascii_case("any") {
                None
            } else {
                Some(value.to_ascii_lowercase())
            }
        });
        self.interface = self.interface.as_deref().map(str::trim).and_then(|value| {
            (!value.is_empty() && !value.eq_ignore_ascii_case("any")).then(|| value.to_string())
        });
        self.zone_id = self
            .zone_id
            .as_deref()
            .map(str::trim)
            .and_then(|value| (!value.is_empty()).then(|| value.to_string()));
        self.group = self.group.trim().to_string();
        if self.group.is_empty() {
            self.group = default_forwarded_device_group();
        }
        self.created_by = self.created_by.trim().to_string();
        self.note = self.note.trim().to_string();
    }

    pub fn validate(&self) -> Result<(), String> {
        if !valid_forwarded_device_id(&self.id) {
            return Err(format!("invalid forwarded-device rule id {:?}", self.id));
        }
        if self.device_ref.is_empty() || self.device_ref.len() > 256 {
            return Err(format!(
                "forwarded-device rule {:?} needs a device reference of 1-256 characters",
                self.id
            ));
        }
        if self.label.is_empty() || self.label.chars().count() > 96 {
            return Err(format!(
                "forwarded-device rule {:?} needs a display label of 1-96 characters",
                self.id
            ));
        }
        if self.created_by.chars().count() > 96 || self.note.chars().count() > 240 {
            return Err(format!(
                "forwarded-device rule {:?} audit fields are too long",
                self.id
            ));
        }
        if self.group.is_empty() || self.group.chars().count() > 96 {
            return Err(format!(
                "forwarded-device rule {:?} has an invalid rule group",
                self.id
            ));
        }
        if self.device_ips.len() > MAX_FORWARDED_DEVICE_IPS {
            return Err(format!(
                "forwarded-device rule {:?} snapshots more than {MAX_FORWARDED_DEVICE_IPS} IP addresses",
                self.id
            ));
        }
        let mut ips = std::collections::HashSet::new();
        for ip in &self.device_ips {
            let parsed = ip
                .parse::<std::net::IpAddr>()
                .map_err(|_| format!("invalid device IP snapshot {ip:?}"))?;
            if parsed.is_unspecified() || parsed.is_multicast() {
                return Err(format!(
                    "device IP snapshot {ip:?} cannot be unspecified or multicast"
                ));
            }
            if !ips.insert(parsed) {
                return Err(format!("device IP snapshot {ip:?} is repeated"));
            }
        }
        if let Some(mac) = self.device_mac.as_deref() {
            normalize_forwarded_device_mac(mac)?;
        }
        match self.match_by {
            ForwardedDeviceMatchBy::Mac => {
                let Some(mac) = self.device_mac.as_deref() else {
                    return Err(format!(
                        "MAC-matched forwarded-device rule {:?} has no MAC snapshot",
                        self.id
                    ));
                };
                if forwarded_device_mac_is_locally_administered(mac) {
                    return Err(format!(
                        "MAC-matched forwarded-device rule {:?} uses a locally administered/randomised MAC; use IP matching instead",
                        self.id
                    ));
                }
            }
            ForwardedDeviceMatchBy::Ip => {
                if self.device_ips.is_empty() {
                    return Err(format!(
                        "IP-matched forwarded-device rule {:?} has no IP address snapshot",
                        self.id
                    ));
                }
            }
        }
        if let Some(destination) = self.destination.as_deref() {
            validate_forwarded_device_network(destination)?;
        }
        if let Some(protocol) = self.protocol.as_deref()
            && !matches!(protocol, "tcp" | "udp" | "icmp")
        {
            return Err(format!(
                "forwarded-device rule {:?} protocol must be tcp, udp, icmp or any",
                self.id
            ));
        }
        if self.remote_ports.len() > 32 {
            return Err(format!(
                "forwarded-device rule {:?} has more than 32 port entries",
                self.id
            ));
        }
        for range in &self.remote_ports {
            if range.start == 0 || range.end < range.start {
                return Err(format!(
                    "forwarded-device rule {:?} has an invalid port range {}-{}",
                    self.id, range.start, range.end
                ));
            }
        }
        if !self.remote_ports.is_empty() && !matches!(self.protocol.as_deref(), Some("tcp" | "udp"))
        {
            return Err(format!(
                "forwarded-device rule {:?} ports require tcp or udp protocol scope",
                self.id
            ));
        }
        if let Some(interface) = self.interface.as_deref() {
            validate_forwarded_device_interface(interface)?;
        }
        if self.interface.is_some() && self.zone_id.is_some() {
            return Err(format!(
                "forwarded-device rule {:?} cannot pin both an interface and a zone; choose the wider zone or exact interface",
                self.id
            ));
        }
        Ok(())
    }

    pub fn is_mac_matched(&self) -> bool {
        matches!(self.match_by, ForwardedDeviceMatchBy::Mac)
    }

    pub fn needs_device_address_set(&self) -> bool {
        self.enabled && self.is_mac_matched() && self.direction.includes_to()
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FirewallForwardingConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub policy: ForwardingPolicy,
    #[serde(default)]
    pub zones: Vec<ForwardingZone>,
    /// Ordered per-device forward-chain rules. First match wins after the
    /// fixed established/ICMPv6 accepts and before zone/default forwarding
    /// policy handling.
    #[serde(default)]
    pub device_rules: Vec<ForwardedDeviceRule>,
}

fn protocol_covers(upper: Option<&str>, lower: Option<&str>) -> bool {
    upper.is_none() || upper == lower
}

fn port_ranges_cover(upper: &[PortRange], lower: &[PortRange]) -> bool {
    if upper.is_empty() {
        return true;
    }
    lower.iter().all(|needed| {
        upper
            .iter()
            .any(|offered| offered.start <= needed.start && offered.end >= needed.end)
    })
}

fn network_contains(upper: &str, lower: &str) -> bool {
    let Ok(upper) = upper.parse::<ipnet::IpNet>() else {
        return false;
    };
    let Ok(lower) = lower.parse::<ipnet::IpNet>() else {
        return false;
    };
    if upper.network().is_ipv4() != lower.network().is_ipv4()
        || upper.prefix_len() > lower.prefix_len()
    {
        return false;
    }
    upper.contains(&lower.network())
}

fn scope_covers(upper: Option<&str>, lower: Option<&str>) -> bool {
    match (upper, lower) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(upper), Some(lower)) => upper == lower || network_contains(upper, lower),
    }
}

fn direction_covers(
    upper: ForwardedDeviceRuleDirection,
    lower: ForwardedDeviceRuleDirection,
) -> bool {
    upper == lower || matches!(upper, ForwardedDeviceRuleDirection::Both)
}

fn interface_covers(
    upper: &ForwardedDeviceRule,
    lower: &ForwardedDeviceRule,
    zones: &[ForwardingZone],
) -> bool {
    if upper.interface.is_none() && upper.zone_id.is_none() {
        return true;
    }
    if upper.interface == lower.interface && upper.zone_id == lower.zone_id {
        return true;
    }
    if let (Some(zone_id), Some(interface)) = (&upper.zone_id, &lower.interface) {
        return zones.iter().any(|zone| {
            zone.id == *zone_id && zone.interfaces.iter().any(|member| member == interface)
        });
    }
    false
}

fn identity_covers(upper: &ForwardedDeviceRule, lower: &ForwardedDeviceRule) -> bool {
    upper.device_ref == lower.device_ref
        || match (upper.match_by, lower.match_by) {
            (ForwardedDeviceMatchBy::Mac, ForwardedDeviceMatchBy::Mac) => {
                upper.device_mac.is_some() && upper.device_mac == lower.device_mac
            }
            (ForwardedDeviceMatchBy::Ip, ForwardedDeviceMatchBy::Ip) => {
                lower
                    .device_ips
                    .iter()
                    .all(|ip| upper.device_ips.contains(ip))
                    && !lower.device_ips.is_empty()
            }
            _ => false,
        }
}

/// Conservative shadow detection for ordered device rules. It reports only
/// cases where an earlier enabled rule is proved to cover every packet of a
/// later rule for the same device identity. Overlaps that depend on live DHCP
/// or neighbour state are intentionally not called deterministic shadows.
pub fn shadowed_forwarded_device_rule_ids(
    rules: &[ForwardedDeviceRule],
    zones: &[ForwardingZone],
) -> Vec<String> {
    let mut shadowed = Vec::new();
    for (index, lower) in rules.iter().enumerate() {
        if !lower.enabled {
            continue;
        }
        let covered = rules[..index]
            .iter()
            .filter(|upper| upper.enabled)
            .any(|upper| {
                identity_covers(upper, lower)
                    && direction_covers(upper.direction, lower.direction)
                    && interface_covers(upper, lower, zones)
                    && scope_covers(upper.destination.as_deref(), lower.destination.as_deref())
                    && protocol_covers(upper.protocol.as_deref(), lower.protocol.as_deref())
                    && port_ranges_cover(&upper.remote_ports, &lower.remote_ports)
            });
        if covered {
            shadowed.push(lower.id.clone());
        }
    }
    shadowed
}

/// Kernel-reported packet/byte counters for one configured forwarding zone.
/// On Linux these are live nftables counters for the currently applied
/// ruleset, not cumulative historical totals across firewall reapplications.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ForwardingZoneTrafficCounter {
    pub zone_id: String,
    #[serde(default)]
    pub ingress_packets: u64,
    #[serde(default)]
    pub ingress_bytes: u64,
    #[serde(default)]
    pub egress_packets: u64,
    #[serde(default)]
    pub egress_bytes: u64,
}

/// Kernel-accounted recent traffic for one forwarded source address. Linux
/// stores these in bounded dynamic nftables sets; entries expire after the
/// idle timeout reported by `FirewallForwardingTrafficStatus`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ForwardedDeviceTrafficCounter {
    pub address: String,
    #[serde(default)]
    pub family: String,
    #[serde(default)]
    pub packets: u64,
    #[serde(default)]
    pub bytes: u64,
    #[serde(default)]
    pub expires_seconds: u64,
}

/// Read-only forwarding traffic accounting status. The daemon refreshes this
/// on a bounded kernel-counter cadence; no packets are copied to userspace for
/// accounting. Counter reads are never more frequent than five seconds apart,
/// including refreshes requested after a ruleset application resets kernel
/// counters.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FirewallForwardingTrafficStatus {
    #[serde(default)]
    pub available: bool,
    /// True after an atomic ruleset replacement reset the kernel accounting
    /// objects but before the rate-limited post-apply sample has been read.
    /// Consumers must not treat stale pre-replacement values as current.
    #[serde(default)]
    pub sample_pending: bool,
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub scanned_unix_ms: u64,
    #[serde(default)]
    pub zone_counters: Vec<ForwardingZoneTrafficCounter>,
    #[serde(default)]
    pub top_talkers: Vec<ForwardedDeviceTrafficCounter>,
    #[serde(default)]
    pub tracked_devices: usize,
    #[serde(default)]
    pub top_talker_limit: usize,
    #[serde(default)]
    pub top_talker_idle_timeout_seconds: u32,
    #[serde(default)]
    pub top_talker_set_limit_per_family: usize,
    /// True when either kernel dynamic set is at its configured capacity. In
    /// that state additional devices may be absent from the recent-talker
    /// inventory; existing entries remain bounded and expire normally.
    #[serde(default)]
    pub top_talker_set_full: bool,
    /// Complete bounded device-key inventory read from the kernel dynamic
    /// sets before top-talker truncation. This is daemon-internal metadata
    /// used for newly-seen-device detection and is deliberately not carried
    /// over IPC on every status poll.
    #[serde(skip)]
    pub observed_device_keys: Vec<String>,
}

/// A forwarded source address first observed by the daemon since the
/// previous status read. Network addresses are identifiers of convenience
/// only: they can be spoofed and are never proof of physical device identity.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ForwardedDeviceObservation {
    pub address: String,
    #[serde(default)]
    pub family: String,
    #[serde(default)]
    pub first_seen_unix_ms: u64,
}

/// Optional LAN-facing DNS listener configuration. The listener is off by
/// default, binds only the exact configured interface address, and answers
/// only clients whose source address is inside one of these configured
/// network-base subnets. It never binds a wildcard address.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LanDnsConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub interface: String,
    #[serde(default)]
    pub listen_address: String,
    #[serde(default)]
    pub allowed_subnets: Vec<String>,
}

/// Runtime state of the optional LAN-facing DNS listener. `active` is true
/// only when the requested non-loopback UDP/TCP endpoint is actually bound;
/// validation or bind failures are explicit in `detail` and never fall back
/// to a broader listener.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LanDnsRuntimeStatus {
    #[serde(default)]
    pub config: LanDnsConfig,
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub bound_addresses: Vec<String>,
    #[serde(default)]
    pub detail: String,
}

/// Compiled LAN-DNS client source-network ACL. Parsing is done once when the
/// resolver starts so the per-query hot path performs only address-family
/// containment checks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LanDnsClientFilter {
    networks: Vec<ipnet::IpNet>,
}

impl LanDnsClientFilter {
    pub fn allows(&self, ip: std::net::IpAddr) -> bool {
        self.networks.iter().any(|network| network.contains(&ip))
    }
}

fn lan_dns_networks_overlap(a: &ipnet::IpNet, b: &ipnet::IpNet) -> bool {
    match (a, b) {
        (ipnet::IpNet::V4(a), ipnet::IpNet::V4(b)) => {
            a.contains(&b.network()) || b.contains(&a.network())
        }
        (ipnet::IpNet::V6(a), ipnet::IpNet::V6(b)) => {
            a.contains(&b.network()) || b.contains(&a.network())
        }
        _ => false,
    }
}

impl LanDnsConfig {
    /// Validate all stored fields even while disabled so a bad persisted or
    /// typed configuration cannot silently become valid later. Interface
    /// existence/address assignment is runtime state and is checked by the
    /// daemon before binding.
    pub fn validate(&self) -> Result<Vec<ipnet::IpNet>, String> {
        if self.enabled {
            if self.interface.trim().is_empty() {
                return Err("LAN DNS requires an explicit interface name".into());
            }
            if self.listen_address.trim().is_empty() {
                return Err("LAN DNS requires an explicit interface listen address".into());
            }
            if self.allowed_subnets.is_empty() {
                return Err("LAN DNS requires at least one explicit allowed client subnet".into());
            }
        }
        if !self.interface.is_empty() && !valid_forwarding_interface_name(&self.interface) {
            return Err(format!(
                "unsafe or unsupported LAN DNS interface name {:?}",
                self.interface
            ));
        }
        let listen_ip = if self.listen_address.is_empty() {
            None
        } else {
            Some(
                self.listen_address
                    .parse::<std::net::IpAddr>()
                    .map_err(|_| {
                        format!(
                            "LAN DNS listen address {:?} must be an exact IPv4 or IPv6 address",
                            self.listen_address
                        )
                    })?,
            )
        };
        if let Some(ip) = listen_ip {
            if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
                return Err(format!(
                    "LAN DNS listen address {ip} must be a non-loopback unicast interface address"
                ));
            }
            if let std::net::IpAddr::V6(v6) = ip {
                let segment = v6.segments()[0];
                if (segment & 0xffc0) == 0xfe80 {
                    return Err(
                        "LAN DNS IPv6 link-local listen addresses are not supported yet; use a routable or unique-local interface address"
                            .into(),
                    );
                }
            }
        }
        if self.allowed_subnets.len() > 32 {
            return Err("at most 32 LAN DNS client subnets are supported".into());
        }
        let mut networks = Vec::new();
        for subnet in &self.allowed_subnets {
            let network = parse_forwarded_source_network(subnet, "LAN DNS client subnet")?;
            if network.prefix_len() == 0 {
                return Err(format!(
                    "LAN DNS client subnet {subnet:?} is too broad; default-route prefixes are not allowed"
                ));
            }
            if network.network().is_loopback() {
                return Err(format!(
                    "LAN DNS client subnet {subnet:?} must not be loopback"
                ));
            }
            if let Some(ip) = listen_ip {
                let same_family = matches!(
                    (&ip, &network),
                    (std::net::IpAddr::V4(_), ipnet::IpNet::V4(_))
                        | (std::net::IpAddr::V6(_), ipnet::IpNet::V6(_))
                );
                if !same_family {
                    return Err(format!(
                        "LAN DNS client subnet {subnet:?} does not match the listen-address family"
                    ));
                }
            }
            if networks
                .iter()
                .any(|existing| lan_dns_networks_overlap(existing, &network))
            {
                return Err(format!(
                    "LAN DNS client subnet {subnet:?} overlaps another configured subnet"
                ));
            }
            networks.push(network);
        }
        Ok(networks)
    }

    pub fn client_filter(&self) -> Result<LanDnsClientFilter, String> {
        Ok(LanDnsClientFilter {
            networks: self.validate()?,
        })
    }
}

/// One read-only external firewall object relevant to forwarding or NAT.
/// These objects are discovered for display only and are never managed by
/// SpaceNetMon.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExternalFirewallObject {
    pub implementation: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub object: String,
    #[serde(default)]
    pub detail: String,
}

/// A Linux nftables flowtable definition plus the forward chains observed to
/// reference it. Offloaded flows may bypass later netfilter/NFQUEUE paths.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NftFlowtableOffload {
    pub family: String,
    pub table: String,
    pub name: String,
    #[serde(default)]
    pub devices: Vec<String>,
    #[serde(default)]
    pub forward_chains: Vec<String>,
}

/// Bounded read-only inventory of non-SpaceNetMon forwarding/NAT constructs.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExternalFirewallReport {
    #[serde(default)]
    pub objects: Vec<ExternalFirewallObject>,
    #[serde(default)]
    pub flowtables: Vec<NftFlowtableOffload>,
    /// The source ruleset display is capped before analysis. When true, the
    /// inventory is best-effort and may miss objects after the cap.
    #[serde(default)]
    pub truncated: bool,
}

impl FirewallForwardingConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.zones.len() > 64 {
            return Err("at most 64 forwarding zones are supported".into());
        }
        let mut ids = std::collections::HashSet::new();
        let mut names = std::collections::HashSet::new();
        let mut interface_owner = std::collections::HashMap::<String, String>::new();
        for zone in &self.zones {
            zone.validate()?;
            if !ids.insert(zone.id.clone()) {
                return Err(format!("duplicate forwarding zone id {:?}", zone.id));
            }
            if !names.insert(zone.name.clone()) {
                return Err(format!("duplicate forwarding zone name {:?}", zone.name));
            }
            if zone.enabled {
                for interface in &zone.interfaces {
                    if let Some(owner) =
                        interface_owner.insert(interface.clone(), zone.name.clone())
                    {
                        return Err(format!(
                            "interface {interface:?} belongs to both forwarding zones {owner:?} and {:?}",
                            zone.name
                        ));
                    }
                }
            }
        }
        if self.device_rules.len() > MAX_FORWARDED_DEVICE_RULES {
            return Err(format!(
                "at most {MAX_FORWARDED_DEVICE_RULES} forwarded-device rules are supported"
            ));
        }
        let mut rule_ids = std::collections::HashSet::new();
        for rule in &self.device_rules {
            rule.validate()?;
            if !rule_ids.insert(rule.id.clone()) {
                return Err(format!("duplicate forwarded-device rule id {:?}", rule.id));
            }
            if let Some(zone_id) = rule.zone_id.as_deref() {
                let Some(zone) = self.zones.iter().find(|zone| zone.id == zone_id) else {
                    return Err(format!(
                        "forwarded-device rule {:?} references missing forwarding zone {zone_id:?}",
                        rule.id
                    ));
                };
                if rule.enabled && !zone.enabled {
                    return Err(format!(
                        "enabled forwarded-device rule {:?} references disabled forwarding zone {:?}",
                        rule.id, zone.name
                    ));
                }
            }
        }
        Ok(())
    }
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

/// A built-in connectivity rule destination backed by a bundled catalog
/// service entry. The daemon never reads the catalog (CAT-01), so this table
/// is the shared source of truth: the daemon renders the rules, the GUI
/// shows each group's covered domains from the catalog, and a snm-app test
/// keeps the listed domains aligned with the catalog entry's identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuiltinServiceSeed {
    /// Stable rule id; seeded once and then user-managed.
    pub id: &'static str,
    /// Target operating system: `std::env::consts::OS` values.
    pub os: &'static str,
    /// Built-in rule group that owns the rule.
    pub group: &'static str,
    /// Bundled catalog service-entry name documenting this destination.
    pub catalog_entry: &'static str,
    /// Hostname destination pattern (`*.suffix` covers subdomains and the
    /// bare name, matching `domain_suffix` catalog identifiers).
    pub domain: &'static str,
    pub ports: &'static [u16],
    pub protocol: &'static str,
}

/// Catalog-derived built-in connectivity destinations for `os`
/// (`std::env::consts::OS`: `linux`, `windows`, `macos`).
pub fn builtin_service_rule_seeds(os: &str) -> Vec<BuiltinServiceSeed> {
    BUILTIN_SERVICE_RULE_SEEDS
        .iter()
        .copied()
        .filter(|seed| seed.os == os)
        .collect()
}

static BUILTIN_SERVICE_RULE_SEEDS: &[BuiltinServiceSeed] = &[
    BuiltinServiceSeed {
        id: "builtin-update-ubuntu-archive",
        os: "linux",
        group: "System updates",
        catalog_entry: "ubuntu-package-updates",
        domain: "*.archive.ubuntu.com",
        ports: &[80, 443],
        protocol: "tcp",
    },
    BuiltinServiceSeed {
        id: "builtin-update-ubuntu-security",
        os: "linux",
        group: "System updates",
        catalog_entry: "ubuntu-package-updates",
        domain: "*.security.ubuntu.com",
        ports: &[80, 443],
        protocol: "tcp",
    },
    BuiltinServiceSeed {
        id: "builtin-update-ubuntu-ports",
        os: "linux",
        group: "System updates",
        catalog_entry: "ubuntu-package-updates",
        domain: "*.ports.ubuntu.com",
        ports: &[80, 443],
        protocol: "tcp",
    },
    BuiltinServiceSeed {
        id: "builtin-update-debian",
        os: "linux",
        group: "System updates",
        catalog_entry: "debian-package-updates",
        domain: "*.deb.debian.org",
        ports: &[80, 443],
        protocol: "tcp",
    },
    BuiltinServiceSeed {
        id: "builtin-update-debian-security",
        os: "linux",
        group: "System updates",
        catalog_entry: "debian-package-updates",
        domain: "*.security.debian.org",
        ports: &[80, 443],
        protocol: "tcp",
    },
    BuiltinServiceSeed {
        id: "builtin-update-fedora-download",
        os: "linux",
        group: "System updates",
        catalog_entry: "fedora-package-updates",
        domain: "*.download.fedoraproject.org",
        ports: &[80, 443],
        protocol: "tcp",
    },
    BuiltinServiceSeed {
        id: "builtin-update-fedora-mirrors",
        os: "linux",
        group: "System updates",
        catalog_entry: "fedora-package-updates",
        domain: "*.mirrors.fedoraproject.org",
        ports: &[80, 443],
        protocol: "tcp",
    },
    BuiltinServiceSeed {
        id: "builtin-update-fedora-dl",
        os: "linux",
        group: "System updates",
        catalog_entry: "fedora-package-updates",
        domain: "*.dl.fedoraproject.org",
        ports: &[80, 443],
        protocol: "tcp",
    },
    BuiltinServiceSeed {
        id: "builtin-update-windows",
        os: "windows",
        group: "System updates",
        catalog_entry: "microsoft-update",
        domain: "*.windowsupdate.com",
        ports: &[80, 443],
        protocol: "tcp",
    },
    BuiltinServiceSeed {
        id: "builtin-update-microsoft",
        os: "windows",
        group: "System updates",
        catalog_entry: "microsoft-update",
        domain: "*.update.microsoft.com",
        ports: &[80, 443],
        protocol: "tcp",
    },
    BuiltinServiceSeed {
        id: "builtin-update-windows-delivery",
        os: "windows",
        group: "System updates",
        catalog_entry: "microsoft-update",
        domain: "*.delivery.mp.microsoft.com",
        ports: &[80, 443],
        protocol: "tcp",
    },
    BuiltinServiceSeed {
        id: "builtin-update-apple-swscan",
        os: "macos",
        group: "System updates",
        catalog_entry: "apple-update",
        domain: "*.swscan.apple.com",
        ports: &[80, 443],
        protocol: "tcp",
    },
    BuiltinServiceSeed {
        id: "builtin-update-apple-swdownload",
        os: "macos",
        group: "System updates",
        catalog_entry: "apple-update",
        domain: "*.swdownload.apple.com",
        ports: &[80, 443],
        protocol: "tcp",
    },
    BuiltinServiceSeed {
        id: "builtin-update-apple-swcdn",
        os: "macos",
        group: "System updates",
        catalog_entry: "apple-update",
        domain: "*.swcdn.apple.com",
        ports: &[80, 443],
        protocol: "tcp",
    },
    BuiltinServiceSeed {
        id: "builtin-update-apple-cdn",
        os: "macos",
        group: "System updates",
        catalog_entry: "apple-update",
        domain: "*.updates.cdn-apple.com",
        ports: &[80, 443],
        protocol: "tcp",
    },
    BuiltinServiceSeed {
        id: "builtin-update-apple-mesu",
        os: "macos",
        group: "System updates",
        catalog_entry: "apple-update",
        domain: "*.mesu.apple.com",
        ports: &[80, 443],
        protocol: "tcp",
    },
    BuiltinServiceSeed {
        id: "builtin-update-apple-gdmf",
        os: "macos",
        group: "System updates",
        catalog_entry: "apple-update",
        domain: "*.gdmf.apple.com",
        ports: &[80, 443],
        protocol: "tcp",
    },
    BuiltinServiceSeed {
        id: "builtin-time-ntp-pool",
        os: "linux",
        group: "Time sync",
        catalog_entry: "ntp-pool",
        domain: "*.pool.ntp.org",
        ports: &[123],
        protocol: "udp",
    },
    BuiltinServiceSeed {
        id: "builtin-time-windows",
        os: "windows",
        group: "Time sync",
        catalog_entry: "windows-time",
        domain: "*.time.windows.com",
        ports: &[123],
        protocol: "udp",
    },
    BuiltinServiceSeed {
        id: "builtin-time-apple",
        os: "macos",
        group: "Time sync",
        catalog_entry: "apple-time",
        domain: "*.time.apple.com",
        ports: &[123],
        protocol: "udp",
    },
];

/// Distinct bundled catalog service-entry names backing a built-in rule
/// group on `os`, in seed order. The GUI uses this to display which domains
/// each built-in group covers from the offline catalog.
pub fn builtin_group_catalog_entries(os: &str, group: &str) -> Vec<&'static str> {
    let mut entries = Vec::new();
    for seed in BUILTIN_SERVICE_RULE_SEEDS
        .iter()
        .filter(|seed| seed.os == os && seed.group == group)
    {
        if !entries.contains(&seed.catalog_entry) {
            entries.push(seed.catalog_entry);
        }
    }
    entries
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
    pub lifetime_hit_baseline: u64,
    #[serde(default)]
    pub last_hit_unix_ms: u64,
}

/// Order rules using the documented firewall precedence: high priority,
/// destination specificity, application specificity, narrower port sets,
/// protocol specificity, then deny before less restrictive outcomes. Stable
/// ordering preserves administrator/rule-list order inside an exact tie.
pub fn ordered_firewall_rules(rules: &[FirewallRule]) -> Vec<&FirewallRule> {
    fn cidr_prefix_len(host: &str) -> Option<(u8, u8)> {
        let (address, bits) = host.split_once('/')?;
        let address = address.parse::<std::net::IpAddr>().ok()?;
        let bits = bits.parse::<u8>().ok()?;
        let maximum = if address.is_ipv4() { 32 } else { 128 };
        (bits <= maximum).then_some((bits, maximum))
    }

    fn destination_rank(rule: &FirewallRule) -> (u8, u16) {
        let Some(raw) = rule.remote_host.as_deref().map(str::trim) else {
            return (5, 0);
        };
        if raw.is_empty() || raw.eq_ignore_ascii_case("any") {
            return (5, 0);
        }
        let host = raw.trim_end_matches('.').to_ascii_lowercase();
        if host.parse::<std::net::IpAddr>().is_ok() {
            return (0, 0);
        }
        if let Some((bits, maximum)) = cidr_prefix_len(&host) {
            // Longer prefixes are more specific. Exact-address CIDRs sort with
            // exact IPs, followed by /31, /30 and so on.
            return (1, u16::from(maximum - bits));
        }
        if matches!(host.as_str(), "lan" | "localhost") {
            return (2, 500);
        }
        if host.starts_with("*.") {
            return (4, u16::try_from(host.len()).unwrap_or(u16::MAX));
        }
        // Hostnames are less specific than numeric addresses/CIDRs, but more
        // specific than a wildcard/domain-with-subdomains rule.
        (3, u16::try_from(host.len()).unwrap_or(u16::MAX))
    }

    fn port_extent(rule: &FirewallRule) -> u64 {
        let mut extent = 0_u64;
        for range in &rule.remote_ports {
            extent = extent.saturating_add(u64::from(range.end.saturating_sub(range.start)) + 1);
        }
        if let Some(port) = rule.remote_port
            && !rule
                .remote_ports
                .iter()
                .any(|range| range.start <= port && port <= range.end)
        {
            extent = extent.saturating_add(1);
        }
        if extent == 0 { u64::MAX } else { extent }
    }

    fn action_tie_rank(rule: &FirewallRule) -> u8 {
        match rule.action {
            RuleAction::Block => 0,
            RuleAction::Prompt => 1,
            RuleAction::Reject => 2,
            RuleAction::Allow => 3,
        }
    }

    let mut ordered_rules = rules.iter().collect::<Vec<_>>();
    // Stable sorting preserves administrator/rule-list order inside an exact
    // tie. The keys implement the documented precedence: high priority,
    // destination specificity, application specificity, narrower port sets,
    // protocol specificity, then deny before less restrictive outcomes.
    ordered_rules.sort_by_key(|rule| {
        let destination = destination_rank(rule);
        (
            usize::from(rule.priority != RulePriority::High),
            usize::from(destination.0 == 5),
            usize::from(rule.program.is_none()),
            destination,
            port_extent(rule),
            usize::from(rule.protocol.is_none()),
            action_tie_rank(rule),
        )
    });
    ordered_rules
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TlsInspectionScopeKind {
    #[default]
    Domain,
    Application,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TlsInspectionAction {
    #[default]
    Inspect,
    PassThrough,
    Block,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TlsQuicMode {
    /// Do not interfere with QUIC/HTTP3. Such traffic is not inspected.
    #[default]
    PassThrough,
    /// Domain-scoped QUIC/HTTP3 control on UDP/443. On Linux, long-header
    /// packets of new UDP/443 flows are diverted to a bounded NFQUEUE where
    /// the daemon decrypts QUIC Initial packets (public-by-design RFC 9001
    /// initial keys), reassembles the ClientHello, and drops the flow only
    /// when the extracted SNI resolves to an Inspect/Block TLS scope entry or
    /// an adblock/threat block. Flows whose verified SNI is never-intercepted,
    /// pass-through scoped, or out of scope keep working over HTTP/3.
    /// QUIC Initials that cannot be classified (unsupported version,
    /// undecryptable, or incomplete ClientHello) are dropped fail-safe; when
    /// the userspace classifier is unavailable, fail-closed configuration
    /// aborts TLS setup while fail-open configuration degrades to the legacy
    /// broad UDP/443 reject and reports the degradation. On other platforms
    /// this mode remains stored but unenforced. This is not HTTP/3 payload
    /// inspection: QUIC application data is never decrypted or proxied.
    Block,
}

/// Locally attributed process identity used for TLS application-scope
/// matching. Platform attribution builds this once per accepted connection:
/// Linux procfs/socket-table correlation, or the explicit-proxy-only
/// Windows/macOS socket/process helpers. All paths are canonical. Hash fields
/// are populated only when a configured scope entry requires them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TlsApplicationIdentity {
    /// Canonical executable path (`/proc/<pid>/exe` on Linux). For interpreted
    /// programs this is the interpreter, not the script.
    pub executable_path: String,
    /// Canonical script path when the executable is a recognized interpreter
    /// running a script file. `None` for direct binaries and for interpreter
    /// invocations that do not name a pinnable script (`-m`, `-c`, `-e`).
    pub script_path: Option<String>,
    /// SHA-256 of the executing executable image.
    pub executable_sha256: Option<String>,
    /// SHA-256 of the interpreted script file.
    pub script_sha256: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TlsInspectionScopeEntry {
    pub id: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub kind: TlsInspectionScopeKind,
    #[serde(default)]
    pub action: TlsInspectionAction,
    /// Domain name for domain scope, or executable path for application scope.
    pub value: String,
    /// Interpreted-script identity for application scope. When set, the
    /// attributed process must resolve to this exact canonical script path in
    /// addition to `value` matching its interpreter executable. Meaningless
    /// for domain scope and rejected there.
    #[serde(default)]
    pub application_script: Option<String>,
    /// Optional SHA-256 pin for `application_script` content. A script whose
    /// content no longer matches simply falls outside this scope entry; there
    /// is no prompt path in TLS inspection.
    #[serde(default)]
    pub application_script_sha256: Option<String>,
    /// Optional SHA-256 pin for the `value` executable image itself.
    #[serde(default)]
    pub application_sha256: Option<String>,
    #[serde(default)]
    pub ports: Vec<PortRange>,
    #[serde(default)]
    pub note: String,
}

fn validate_tls_sha256_pin(id: &str, field: &str, hash: &str) -> Result<(), String> {
    if hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(format!(
            "TLS application scope {id:?} has an invalid {field} SHA-256 pin"
        ))
    }
}

impl TlsInspectionScopeEntry {
    pub fn validate(&self) -> Result<(), String> {
        if self.id.trim().is_empty() || self.id.len() > 96 {
            return Err("TLS scope entries need a non-empty id of at most 96 characters".into());
        }
        if self
            .ports
            .iter()
            .any(|range| range.start == 0 || range.start > range.end)
        {
            return Err(format!(
                "TLS scope entry {:?} has an invalid port range",
                self.id
            ));
        }
        if self.kind != TlsInspectionScopeKind::Application
            && (self.application_script.is_some()
                || self.application_script_sha256.is_some()
                || self.application_sha256.is_some())
        {
            return Err(format!(
                "TLS scope entry {:?} carries application-identity fields but is not an application scope",
                self.id
            ));
        }
        match self.kind {
            TlsInspectionScopeKind::Domain => validate_tls_domain_name(&self.value),
            TlsInspectionScopeKind::Application => {
                if self.value.trim().is_empty()
                    || self.value.len() > 1024
                    || self.value.contains('\0')
                {
                    return Err(format!(
                        "TLS application scope {:?} has an invalid executable path",
                        self.id
                    ));
                }
                if let Some(script) = self.application_script.as_deref()
                    && (script.trim().is_empty() || script.len() > 1024 || script.contains('\0'))
                {
                    return Err(format!(
                        "TLS application scope {:?} has an invalid script path",
                        self.id
                    ));
                }
                if self.application_script_sha256.is_some() && self.application_script.is_none() {
                    return Err(format!(
                        "TLS application scope {:?} pins a script hash without a script path",
                        self.id
                    ));
                }
                if let Some(hash) = self.application_sha256.as_deref() {
                    validate_tls_sha256_pin(&self.id, "executable", hash)?;
                }
                if let Some(hash) = self.application_script_sha256.as_deref() {
                    validate_tls_sha256_pin(&self.id, "script", hash)?;
                }
                Ok(())
            }
        }
    }
}

fn validate_tls_domain_name(value: &str) -> Result<(), String> {
    let name = value
        .trim()
        .trim_end_matches('.')
        .trim_start_matches("*.")
        .to_ascii_lowercase();
    let valid = !name.is_empty()
        && name.len() <= 253
        && !name.contains(char::is_whitespace)
        && !name.contains('/')
        && !name.contains('*')
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        });
    if valid {
        Ok(())
    } else {
        Err(format!("invalid TLS inspection domain {value:?}"))
    }
}

/// A parsed routed/forwarded source selector: an exact IPv4/IPv6 source
/// address or network-base CIDR, optionally pinned to an inbound interface
/// name and/or the on-link source MAC forwarded traffic must arrive with.
/// Pins are enforced only by the Linux nftables renderers; they tighten
/// identity beyond spoofable source-address matching but are not proof of
/// device identity. The same grammar serves TLS `forwarded_devices` entries
/// and routed threat-firewall exception entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForwardedSourceEntry {
    pub network: ipnet::IpNet,
    /// Inbound interface the traffic must arrive on (nftables `iifname`).
    pub interface: Option<String>,
    /// On-link source MAC the frame must carry (nftables `ether saddr`). For
    /// multi-hop routed entries this is the last-hop router's MAC, not the
    /// originating device's.
    pub mac: Option<[u8; 6]>,
}

impl ForwardedSourceEntry {
    /// Canonical `network | if=name | mac=aa:bb:cc:dd:ee:ff` form.
    pub fn canonical(&self) -> String {
        let mut out = if self.network.prefix_len() == self.network.max_prefix_len() {
            self.network.network().to_string()
        } else {
            format!("{}/{}", self.network.network(), self.network.prefix_len())
        };
        if let Some(interface) = &self.interface {
            out.push_str(" | if=");
            out.push_str(interface);
        }
        if let Some(mac) = &self.mac {
            out.push_str(" | mac=");
            out.push_str(&format_forwarded_source_mac(mac));
        }
        out
    }

    pub fn mac_string(&self) -> Option<String> {
        self.mac.as_ref().map(format_forwarded_source_mac)
    }
}

pub fn format_forwarded_source_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

fn parse_forwarded_source_network(value: &str, kind: &str) -> Result<ipnet::IpNet, String> {
    let value = value.trim();
    if value.is_empty() || value.len() > 64 {
        return Err(format!(
            "{kind} must be a non-empty IP address or CIDR network of at most 64 characters"
        ));
    }
    if let Ok(ip) = value.parse::<std::net::IpAddr>() {
        return Ok(match ip {
            std::net::IpAddr::V4(ip) => ipnet::Ipv4Net::new(ip, 32).unwrap().into(),
            std::net::IpAddr::V6(ip) => ipnet::Ipv6Net::new(ip, 128).unwrap().into(),
        });
    }
    let network = value.parse::<ipnet::IpNet>().map_err(|_| {
        format!("{kind} {value:?} must be an exact IPv4/IPv6 address or CIDR network")
    })?;
    if network != network.trunc() {
        return Err(format!(
            "{kind} network {value:?} must use the network base address"
        ));
    }
    Ok(network)
}

fn parse_forwarded_source_interface(value: &str, kind: &str) -> Result<String, String> {
    let valid = !value.is_empty()
        && value.len() <= 15
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if valid {
        Ok(value.to_string())
    } else {
        Err(format!(
            "{kind} interface {value:?} must be a Linux interface name of at most 15 characters (letters, digits, '.', '_' or '-')"
        ))
    }
}

fn parse_forwarded_source_mac(value: &str, kind: &str) -> Result<[u8; 6], String> {
    let invalid = || format!("{kind} MAC {value:?} must be a unicast address aa:bb:cc:dd:ee:ff");
    let octets: Vec<&str> = value.split(':').collect();
    if octets.len() != 6
        || octets
            .iter()
            .any(|octet| octet.len() != 2 || !octet.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(invalid());
    }
    let mut mac = [0u8; 6];
    for (slot, octet) in mac.iter_mut().zip(octets.iter()) {
        *slot = u8::from_str_radix(octet, 16).map_err(|_| invalid())?;
    }
    if mac == [0u8; 6] || mac[0] & 0x01 != 0 {
        return Err(invalid());
    }
    Ok(mac)
}

/// Parse a routed-source entry of the form
/// `network [| if=<interface>] [| mac=<aa:bb:cc:dd:ee:ff>]` (qualifiers in any
/// order). `kind` is the lowercase singular noun used in validation errors
/// ("forwarded TLS device", "routed threat exception"). Plain address/CIDR
/// entries remain valid and are source-address scoped only.
fn parse_forwarded_source_entry(value: &str, kind: &str) -> Result<ForwardedSourceEntry, String> {
    let value = value.trim();
    if value.is_empty() || value.len() > 128 {
        return Err(format!(
            "{kind} must be a non-empty entry of at most 128 characters"
        ));
    }
    let mut parts = value.split('|');
    let network = parse_forwarded_source_network(parts.next().unwrap_or_default(), kind)?;
    let mut interface = None;
    let mut mac = None;
    for part in parts {
        let part = part.trim();
        let Some((key, qualifier)) = part.split_once('=') else {
            return Err(format!(
                "{kind} qualifier {part:?} must be `if=<interface>` or `mac=<aa:bb:cc:dd:ee:ff>`"
            ));
        };
        match key.trim().to_ascii_lowercase().as_str() {
            "if" | "iif" | "interface" => {
                if interface.is_some() {
                    return Err(format!("{kind} {value:?} pins more than one interface"));
                }
                interface = Some(parse_forwarded_source_interface(qualifier.trim(), kind)?);
            }
            "mac" | "ether" | "hwaddr" => {
                if mac.is_some() {
                    return Err(format!("{kind} {value:?} pins more than one MAC address"));
                }
                mac = Some(parse_forwarded_source_mac(qualifier.trim(), kind)?);
            }
            other => {
                return Err(format!(
                    "unknown {kind} qualifier {other:?}; expected `if=` or `mac=`"
                ));
            }
        }
    }
    Ok(ForwardedSourceEntry {
        network,
        interface,
        mac,
    })
}

/// Parse a `forwarded_devices` entry of the form
/// `network [| if=<interface>] [| mac=<aa:bb:cc:dd:ee:ff>]` (qualifiers in any
/// order). Plain address/CIDR entries remain valid and are source-address
/// scoped only.
pub fn parse_tls_forwarded_device_entry(value: &str) -> Result<ForwardedSourceEntry, String> {
    parse_forwarded_source_entry(value, "forwarded TLS device")
}

/// Parse a routed threat-firewall exception entry using the forwarded-source
/// grammar `network [| if=<interface>] [| mac=<aa:bb:cc:dd:ee:ff>]`.
pub fn parse_threat_forward_exception(value: &str) -> Result<ForwardedSourceEntry, String> {
    parse_forwarded_source_entry(value, "routed threat exception")
}

/// Validate a `forwarded_devices` entry (including any `if=`/`mac=` pins) and
/// return its source network.
pub fn parse_tls_forwarded_device(value: &str) -> Result<ipnet::IpNet, String> {
    Ok(parse_tls_forwarded_device_entry(value)?.network)
}

/// Platform boundary for routed/forwarded transparent TLS enforcement. This
/// is a static capability assessment used for honest status text; it is not a
/// claim that the Linux implementation was validated on the current host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsForwardedDevicePlatform {
    Linux,
    Windows,
    Macos,
    Other,
}

/// Why configured forwarded-device TLS entries cannot be enforced on a
/// platform, or `None` on Linux where the nftables implementation exists.
/// Keep these reasons aligned with the documented platform assessment: they
/// are deliberately architectural boundaries, not transient runtime errors.
pub fn tls_forwarded_device_unenforced_reason(
    platform: TlsForwardedDevicePlatform,
) -> Option<&'static str> {
    match platform {
        TlsForwardedDevicePlatform::Linux => None,
        TlsForwardedDevicePlatform::Windows => Some(
            "forwarded-device TLS inspection entries are stored but not enforced on Windows: transparent redirection of routed traffic requires a kernel-mode WFP callout driver to modify and reinject forwarding-path packets; user-mode WFP filters cannot do this and SpaceNetMon does not install a kernel driver",
        ),
        TlsForwardedDevicePlatform::Macos => Some(
            "forwarded-device TLS inspection entries are stored but not enforced on macOS: pf can express only the source/interface subset (not `mac=` link-layer pins), and a translated socket does not expose its original destination through a public bounded API — the pf NAT lookup ioctl is a private kernel interface, while scraping `pfctl` state for every accepted connection is not a safe low-resource enforcement data path",
        ),
        TlsForwardedDevicePlatform::Other => Some(
            "forwarded-device TLS inspection entries are stored but not enforced on this platform",
        ),
    }
}

pub fn default_tls_proxy_port() -> u16 {
    18080
}

pub fn default_tls_lan_proxy_port() -> u16 {
    18081
}

pub const MAX_TLS_LAN_PROXY_BINDINGS: usize = 8;
pub const MAX_TLS_LAN_PROXY_SOURCES: usize = 64;

/// One exact interface/address pair for the opt-in LAN-facing explicit
/// CONNECT proxy. `interface` is the operator-selected operating-system
/// interface name and `address` is one exact private address currently
/// expected on that interface. The daemon must never reinterpret this as a
/// wildcard bind.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TlsLanProxyBinding {
    #[serde(default)]
    pub interface: String,
    #[serde(default)]
    pub address: String,
}

/// Configuration for the opt-in LAN-facing explicit CONNECT proxy. This is
/// deliberately separate from the loopback-only proxy endpoint: remote LAN
/// clients must explicitly configure this proxy, are source-ACL filtered, and
/// are never treated as local application-scope identities.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TlsLanProxyConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Explicit TCP port shared by all exact LAN address bindings. Unlike the
    /// test-only loopback proxy, zero is never valid here: the operator must
    /// choose the exposed endpoint port.
    #[serde(default = "default_tls_lan_proxy_port")]
    pub port: u16,
    /// Exact interface/address pairs to bind. Bounded so an accidental large
    /// configuration cannot turn the daemon into a broad listener farm.
    #[serde(default)]
    pub bindings: Vec<TlsLanProxyBinding>,
    /// Exact private client addresses or network-base private CIDRs in
    /// canonical text form. No hostnames, wildcards, or public ranges.
    #[serde(default)]
    pub allowed_sources: Vec<String>,
    /// Independently opt-in forwarded UDP/443 blocking for the configured
    /// proxy source ranges. This is not HTTP/3 inspection; it makes QUIC fail
    /// so explicitly proxied clients fall back to TCP instead of bypassing
    /// the proxy.
    #[serde(default)]
    pub block_udp443_fallback: bool,
    /// Operator acknowledgement recorded with the opt-in configuration. The
    /// UI explains the exposure before setting this flag; a missing/old field
    /// deserializes false and therefore cannot enable the LAN listener.
    #[serde(default)]
    pub exposure_acknowledged: bool,
}

impl Default for TlsLanProxyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            port: default_tls_lan_proxy_port(),
            bindings: Vec::new(),
            allowed_sources: Vec::new(),
            block_udp443_fallback: false,
            exposure_acknowledged: false,
        }
    }
}

/// True only for unicast private LAN addressing accepted by the explicit LAN
/// proxy: RFC1918 or IPv4 link-local exact interface addresses, and IPv6 ULA
/// or unicast link-local addressing. Loopback, unspecified, multicast,
/// documentation, and public addresses are intentionally outside this set.
pub fn tls_lan_proxy_ip_is_private(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(ip) => {
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && (ip.is_private() || ip.is_link_local())
        }
        std::net::IpAddr::V6(ip) => {
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && (ip.is_unique_local() || ip.is_unicast_link_local())
        }
    }
}

fn private_lan_network_containers() -> Vec<ipnet::IpNet> {
    vec![
        ipnet::Ipv4Net::new(std::net::Ipv4Addr::new(10, 0, 0, 0), 8)
            .unwrap()
            .into(),
        ipnet::Ipv4Net::new(std::net::Ipv4Addr::new(172, 16, 0, 0), 12)
            .unwrap()
            .into(),
        ipnet::Ipv4Net::new(std::net::Ipv4Addr::new(192, 168, 0, 0), 16)
            .unwrap()
            .into(),
        ipnet::Ipv4Net::new(std::net::Ipv4Addr::new(169, 254, 0, 0), 16)
            .unwrap()
            .into(),
        ipnet::Ipv6Net::new(std::net::Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7)
            .unwrap()
            .into(),
        ipnet::Ipv6Net::new(std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10)
            .unwrap()
            .into(),
    ]
}

/// Parse an exact private client address or network-base private CIDR for
/// the LAN explicit-proxy ACL. The entire resulting network must remain
/// inside RFC1918/IPv4 link-local/ULA/IPv6-link-local space; a shorter
/// overlapping prefix such as `10.0.0.0/7` is rejected because it would
/// silently include public addresses.
pub fn parse_tls_lan_proxy_source(value: &str) -> Result<ipnet::IpNet, String> {
    let value = value.trim();
    if value.is_empty() || value.len() > 64 {
        return Err(
            "LAN proxy sources must be non-empty IP addresses or CIDR networks of at most 64 characters"
                .into(),
        );
    }
    let network = if let Ok(ip) = value.parse::<std::net::IpAddr>() {
        match ip {
            std::net::IpAddr::V4(ip) => ipnet::Ipv4Net::new(ip, 32).unwrap().into(),
            std::net::IpAddr::V6(ip) => ipnet::Ipv6Net::new(ip, 128).unwrap().into(),
        }
    } else {
        value.parse::<ipnet::IpNet>().map_err(|_| {
            format!(
                "LAN proxy source {value:?} must be an exact IPv4/IPv6 address or CIDR network; hostnames and wildcards are not allowed"
            )
        })?
    };
    if network != network.trunc() {
        return Err(format!(
            "LAN proxy source network {value:?} must use the network base address"
        ));
    }
    if !private_lan_network_containers()
        .iter()
        .any(|container| container.contains(&network))
    {
        return Err(format!(
            "LAN proxy source {value:?} is not entirely inside private LAN address space"
        ));
    }
    Ok(network)
}

/// Canonical LAN ACL text: exact addresses have no redundant host prefix,
/// while real networks retain their network-base/prefix form.
pub fn canonical_tls_lan_proxy_source(value: &str) -> Result<String, String> {
    let network = parse_tls_lan_proxy_source(value)?;
    Ok(if network.prefix_len() == network.max_prefix_len() {
        network.network().to_string()
    } else {
        format!("{}/{}", network.network(), network.prefix_len())
    })
}

/// Parse the UI/editor form `interface=address` into a binding struct.
pub fn parse_tls_lan_proxy_binding_text(value: &str) -> Result<TlsLanProxyBinding, String> {
    let value = value.trim();
    let Some((interface, address)) = value.split_once('=') else {
        return Err(format!(
            "LAN proxy binding {value:?} must use `interface=address` form"
        ));
    };
    let binding = TlsLanProxyBinding {
        interface: interface.trim().to_string(),
        address: address.trim().to_string(),
    };
    validate_tls_lan_proxy_binding(&binding)?;
    Ok(binding)
}

fn validate_tls_lan_proxy_binding(binding: &TlsLanProxyBinding) -> Result<(), String> {
    let interface = binding.interface.trim();
    if interface.is_empty()
        || interface.len() > 128
        || interface.chars().any(char::is_control)
        || interface == "*"
        || interface.eq_ignore_ascii_case("any")
    {
        return Err(
            "LAN proxy bindings need an explicit interface name of at most 128 non-control characters"
                .into(),
        );
    }
    let address = binding
        .address
        .trim()
        .parse::<std::net::IpAddr>()
        .map_err(|_| "LAN proxy binding address must be an exact IPv4/IPv6 address".to_string())?;
    if !tls_lan_proxy_ip_is_private(address) {
        return Err(format!(
            "LAN proxy binding address {address} is not a private unicast LAN interface address"
        ));
    }
    Ok(())
}

impl TlsLanProxyConfig {
    /// Normalize binding/interface whitespace, binding IP text, and ACL text
    /// without weakening duplicate detection. Validation still runs after
    /// canonicalization and rejects exact duplicates rather than silently
    /// collapsing operator entries.
    pub fn canonicalize(&mut self) -> Result<(), String> {
        for binding in &mut self.bindings {
            binding.interface = binding.interface.trim().to_string();
            let address = binding
                .address
                .trim()
                .parse::<std::net::IpAddr>()
                .map_err(|_| {
                    "LAN proxy binding address must be an exact IPv4/IPv6 address".to_string()
                })?;
            binding.address = address.to_string();
        }
        let mut canonical_sources = Vec::with_capacity(self.allowed_sources.len());
        for source in &self.allowed_sources {
            canonical_sources.push(canonical_tls_lan_proxy_source(source)?);
        }
        self.allowed_sources = canonical_sources;
        Ok(())
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.port < 1024 {
            return Err("LAN explicit proxy port must be between 1024 and 65535".into());
        }
        if self.bindings.len() > MAX_TLS_LAN_PROXY_BINDINGS {
            return Err(format!(
                "at most {MAX_TLS_LAN_PROXY_BINDINGS} LAN explicit proxy interface/address bindings are supported"
            ));
        }
        if self.allowed_sources.len() > MAX_TLS_LAN_PROXY_SOURCES {
            return Err(format!(
                "at most {MAX_TLS_LAN_PROXY_SOURCES} LAN explicit proxy allowed-source entries are supported"
            ));
        }
        let mut bindings = std::collections::BTreeSet::new();
        for binding in &self.bindings {
            validate_tls_lan_proxy_binding(binding)?;
            let canonical_address = binding
                .address
                .trim()
                .parse::<std::net::IpAddr>()
                .map_err(|_| "invalid LAN proxy binding address".to_string())?
                .to_string();
            let key = (
                binding.interface.trim().to_lowercase(),
                canonical_address.clone(),
            );
            if !bindings.insert(key) {
                return Err(format!(
                    "LAN explicit proxy interface/address binding {}={canonical_address} is configured more than once",
                    binding.interface.trim()
                ));
            }
        }
        let mut sources = std::collections::BTreeSet::new();
        for source in &self.allowed_sources {
            let canonical = canonical_tls_lan_proxy_source(source)?;
            if !sources.insert(canonical.clone()) {
                return Err(format!(
                    "LAN explicit proxy allowed source {canonical} is configured more than once"
                ));
            }
        }
        if self.enabled {
            if self.bindings.is_empty() {
                return Err(
                    "enabling the LAN explicit proxy requires at least one exact interface/address binding"
                        .into(),
                );
            }
            if self.allowed_sources.is_empty() {
                return Err(
                    "enabling the LAN explicit proxy requires at least one private allowed source"
                        .into(),
                );
            }
            if !self.exposure_acknowledged {
                return Err(
                    "enabling the LAN explicit proxy requires explicit acknowledgement of the LAN exposure"
                        .into(),
                );
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TlsInspectionConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Fail closed removes connectivity for in-scope flows when the proxy is
    /// unavailable. The safe default is pass-through/fail open.
    #[serde(default)]
    pub fail_closed: bool,
    #[serde(default)]
    pub store_headers: bool,
    /// Loopback TCP port for the explicit proxy endpoint. Zero selects an
    /// ephemeral port and is primarily useful for isolated tests.
    #[serde(default = "default_tls_proxy_port")]
    pub proxy_port: u16,
    /// Opt-in transparent packet redirection. The proxy still works as an
    /// explicit CONNECT endpoint when this is false.
    #[serde(default)]
    pub transparent_enabled: bool,
    #[serde(default)]
    pub quic_mode: TlsQuicMode,
    #[serde(default)]
    pub scope: Vec<TlsInspectionScopeEntry>,
    #[serde(default)]
    pub extra_never_intercept: Vec<String>,
    /// Expert-only escape hatch. The UI must display a strong warning before
    /// setting this; when false, entries in removed_default_never_intercept
    /// are ignored.
    #[serde(default)]
    pub expert_never_intercept_override: bool,
    #[serde(default)]
    pub removed_default_never_intercept: Vec<String>,
    #[serde(default)]
    pub forwarded_devices: Vec<String>,
    /// Opt-in LAN-facing explicit CONNECT proxy. Missing in older daemon
    /// configurations means the safe disabled default.
    #[serde(default)]
    pub lan_proxy: TlsLanProxyConfig,
}

impl Default for TlsInspectionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            fail_closed: false,
            store_headers: false,
            proxy_port: default_tls_proxy_port(),
            transparent_enabled: false,
            quic_mode: TlsQuicMode::PassThrough,
            scope: Vec::new(),
            extra_never_intercept: Vec::new(),
            expert_never_intercept_override: false,
            removed_default_never_intercept: Vec::new(),
            forwarded_devices: Vec::new(),
            lan_proxy: TlsLanProxyConfig::default(),
        }
    }
}

impl TlsInspectionConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.scope.len() > MAX_TLS_INSPECTION_SCOPE_ENTRIES {
            return Err(format!(
                "at most {MAX_TLS_INSPECTION_SCOPE_ENTRIES} TLS inspection scope entries are supported"
            ));
        }
        let mut ids = std::collections::BTreeSet::new();
        for entry in &self.scope {
            entry.validate()?;
            if !ids.insert(entry.id.to_ascii_lowercase()) {
                return Err(format!("duplicate TLS inspection scope id {:?}", entry.id));
            }
        }
        for domain in self
            .extra_never_intercept
            .iter()
            .chain(self.removed_default_never_intercept.iter())
        {
            validate_tls_domain_name(domain)?;
        }
        if self.forwarded_devices.len() > 64 {
            return Err("at most 64 forwarded TLS-inspected devices are supported".into());
        }
        let mut forwarded_networks = std::collections::BTreeSet::new();
        for device in &self.forwarded_devices {
            let entry = parse_tls_forwarded_device_entry(device)?;
            let normalized = entry.network.to_string();
            if !forwarded_networks.insert(normalized) {
                return Err(format!(
                    "forwarded TLS-inspected device/network {} is enrolled more than once; combine `| if=`/`| mac=` pins on a single entry",
                    entry.network
                ));
            }
        }
        self.lan_proxy.validate()?;
        if self.lan_proxy.enabled
            && self.transparent_enabled
            && tls_scope_covers_port(self, self.lan_proxy.port)
        {
            return Err(
                "the LAN explicit proxy port must not overlap transparently redirected TLS scope ports"
                    .into(),
            );
        }
        if self.transparent_enabled {
            let mut ranges = std::collections::BTreeSet::new();
            for entry in self.scope.iter().filter(|entry| entry.enabled) {
                if entry.ports.is_empty() {
                    return Err(format!(
                        "TLS scope {:?} needs explicit TCP ports when transparent redirection is enabled",
                        entry.id
                    ));
                }
                ranges.extend(entry.ports.iter().map(|range| (range.start, range.end)));
            }
            if ranges.is_empty() {
                return Err("transparent TLS redirection needs at least one enabled scope".into());
            }
            if ranges.len() > 64 {
                return Err(
                    "transparent TLS redirection supports at most 64 distinct port ranges".into(),
                );
            }
            if self.proxy_port != 0 && tls_scope_covers_port(self, self.proxy_port) {
                return Err(
                    "the TLS proxy port must not overlap transparently redirected scope ports"
                        .into(),
                );
            }
        }
        Ok(())
    }

    pub fn effective_never_intercept(&self) -> Vec<String> {
        let mut out = Vec::new();
        for domain in builtin_tls_never_intercept_domains() {
            let normalized = normalize_tls_domain(domain);
            if self.expert_never_intercept_override
                && self
                    .removed_default_never_intercept
                    .iter()
                    .map(|v| normalize_tls_domain(v))
                    .any(|removed| removed == normalized)
            {
                continue;
            }
            out.push(normalized);
        }
        for domain in &self.extra_never_intercept {
            let normalized = normalize_tls_domain(domain);
            if !out.contains(&normalized) {
                out.push(normalized);
            }
        }
        out
    }
}

pub fn normalize_tls_domain(value: &str) -> String {
    value
        .trim()
        .trim_end_matches('.')
        .trim_start_matches("*.")
        .to_ascii_lowercase()
}

/// Conservative built-in sensitive destinations. Exact matching also covers
/// subdomains. This list is intentionally compiled in and is always enforced
/// unless the explicit expert override is used.
pub fn builtin_tls_never_intercept_domains() -> &'static [&'static str] {
    &[
        "1password.com",
        "appleid.apple.com",
        "bankofamerica.com",
        "barclays.co.uk",
        "bitwarden.com",
        "chase.com",
        "citibank.com",
        "dashlane.com",
        "europa.eu",
        "gov",
        "gov.uk",
        "healthcare.gov",
        "lastpass.com",
        "mastercard.com",
        "medicare.gov",
        "nhs.uk",
        "paypal.com",
        "proton.me",
        "stripe.com",
        "swedbank.se",
        "visa.com",
        "wellsfargo.com",
        "wise.com",
        "ocsp.apple.com",
        "ocsp.microsoft.com",
        "swscan.apple.com",
        "windowsupdate.com",
        "security.ubuntu.com",
        "github.com",
        "raw.githubusercontent.com",
        "objects.githubusercontent.com",
    ]
}

pub fn tls_scope_covers_port(config: &TlsInspectionConfig, port: u16) -> bool {
    config.scope.iter().any(|entry| {
        entry.enabled
            && (entry.ports.is_empty()
                || entry
                    .ports
                    .iter()
                    .any(|range| range.start <= port && port <= range.end))
    })
}

fn tls_application_scope_matches(
    entry: &TlsInspectionScopeEntry,
    application: Option<&TlsApplicationIdentity>,
) -> bool {
    let Some(identity) = application else {
        return false;
    };
    if identity.executable_path != entry.value {
        return false;
    }
    // A pinned executable that changed, or whose content cannot be hashed,
    // never inherits the scope entry. TLS inspection has no re-prompt path, so
    // the flow simply falls outside this entry.
    if let Some(expected) = entry.application_sha256.as_deref()
        && !identity
            .executable_sha256
            .as_deref()
            .is_some_and(|actual| actual.eq_ignore_ascii_case(expected))
    {
        return false;
    }
    match (
        entry.application_script.as_deref(),
        identity.script_path.as_deref(),
    ) {
        // Path-only application entries keep their existing meaning: the
        // interpreter executable matches every program it runs, including
        // direct binaries and unresolvable interpreter invocations.
        (None, _) => true,
        (Some(expected), Some(actual)) if expected == actual => entry
            .application_script_sha256
            .as_deref()
            .is_none_or(|expected| {
                identity
                    .script_sha256
                    .as_deref()
                    .is_some_and(|actual| actual.eq_ignore_ascii_case(expected))
            }),
        (Some(_), _) => false,
    }
}

pub fn tls_scope_entry_matches(
    entry: &TlsInspectionScopeEntry,
    host: &str,
    port: u16,
    application: Option<&TlsApplicationIdentity>,
) -> bool {
    if !entry.enabled
        || (!entry.ports.is_empty()
            && !entry
                .ports
                .iter()
                .any(|range| range.start <= port && port <= range.end))
    {
        return false;
    }
    match entry.kind {
        TlsInspectionScopeKind::Domain => tls_domain_matches(&entry.value, host),
        TlsInspectionScopeKind::Application => tls_application_scope_matches(entry, application),
    }
}

/// Resolve the inspection action for a TLS connection destination. A matching
/// Block entry wins immediately; otherwise the last matching enabled entry
/// decides, and flows outside every entry default to pass-through.
pub fn tls_scope_action(
    config: &TlsInspectionConfig,
    host: &str,
    port: u16,
    application: Option<&TlsApplicationIdentity>,
) -> TlsInspectionAction {
    let mut selected = TlsInspectionAction::PassThrough;
    for entry in &config.scope {
        if !tls_scope_entry_matches(entry, host, port, application) {
            continue;
        }
        if entry.action == TlsInspectionAction::Block {
            return TlsInspectionAction::Block;
        }
        selected = entry.action;
    }
    selected
}

pub fn tls_domain_matches(rule: &str, host: &str) -> bool {
    let rule = normalize_tls_domain(rule);
    let host = normalize_tls_domain(host);
    !rule.is_empty()
        && (host == rule
            || host
                .strip_suffix(&rule)
                .is_some_and(|prefix| prefix.ends_with('.')))
}

pub fn tls_never_intercept_matches(host: &str, never_intercept: &[String]) -> bool {
    never_intercept
        .iter()
        .any(|domain| tls_domain_matches(domain, host))
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TlsHttpMetadataEntry {
    pub time_unix_ms: u64,
    pub connect_host: String,
    pub method: String,
    pub host: String,
    pub target: String,
    pub decision: String,
    pub detail: String,
    /// Redacted header metadata. This is memory-only and remains empty unless
    /// store_headers is explicitly enabled in the TLS inspection configuration.
    #[serde(default)]
    pub headers: String,
}

/// One bounded, memory-only record of the decision the TLS proxy applied to
/// a single flow. Rows exist so the unprivileged UI can label a socket-table
/// connection with its real inspection state instead of a generic disclaimer.
/// `remote` is the canonical `ip:port` the socket table keys on when the
/// daemon knows it (transparent redirection always; CONNECT flows once the
/// upstream dial resolves); it stays empty for CONNECT flows that never
/// dialed. `host` is the CONNECT target or observed ClientHello SNI,
/// normalized like scope entries; it may be empty when no name was seen.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TlsFlowDecision {
    #[serde(default)]
    pub remote: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub port: u16,
    /// `inspected`, `passed-through`, or `blocked`.
    #[serde(default)]
    pub state: String,
    /// Short human-readable reason such as "outside inspection scope",
    /// "never-intercept list", or "upstream connect or certificate
    /// validation failed (fail open)".
    #[serde(default)]
    pub detail: String,
    #[serde(default)]
    pub time_unix_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TlsInspectionStatus {
    #[serde(default)]
    pub config: TlsInspectionConfig,
    /// Whether this daemon binary contains the TLS inspection/proxy
    /// implementation. Missing in older IPC peers means the historical
    /// always-compiled behavior, so deserialization defaults to true.
    #[serde(default = "default_true")]
    pub implementation_available: bool,
    pub enabled: bool,
    pub proxy_running: bool,
    pub proxy_endpoint: String,
    #[serde(default)]
    pub transparent_active: bool,
    #[serde(default)]
    pub forwarded_active: bool,
    /// Exact LAN explicit-proxy endpoints currently bound, formatted as
    /// `interface ip:port` / `interface [ipv6]:port` display strings. Empty
    /// means no LAN listener is active.
    #[serde(default)]
    pub lan_proxy_endpoints: Vec<String>,
    /// Short aggregate runtime status for missing interfaces, bind failures,
    /// or inactive configuration. It deliberately does not expose client
    /// identifiers.
    #[serde(default)]
    pub lan_proxy_status: String,
    /// Aggregate count of TCP peers closed before CONNECT because they were
    /// outside the configured private source ACL. No per-peer oracle data is
    /// exported.
    #[serde(default)]
    pub lan_proxy_rejected_total: u64,
    #[serde(default)]
    pub lan_proxy_udp443_fallback_active: bool,
    pub ca_present: bool,
    pub ca_subject: String,
    pub ca_created_unix_ms: u64,
    pub ca_expires_unix_ms: u64,
    pub ca_days_remaining: i64,
    pub active_inspected_connections: u32,
    pub inspected_total: u64,
    pub passed_through_total: u64,
    pub blocked_total: u64,
    pub never_intercept_total: u64,
    #[serde(default)]
    pub http_requests_total: u64,
    #[serde(default)]
    pub http_blocked_total: u64,
    /// Long-header UDP/443 packets handed to the scoped QUIC classifier.
    #[serde(default)]
    pub quic_packets_queued: u64,
    /// QUIC flows allowed because their verified SNI is outside the inspected
    /// and blocked scope (including never-intercepted domains).
    #[serde(default)]
    pub quic_flows_allowed: u64,
    /// QUIC flows dropped because their verified SNI is Inspect/Block scoped
    /// or adblock/threat blocked, forcing a fall back to inspectable TCP.
    #[serde(default)]
    pub quic_flows_blocked: u64,
    /// Long-header packets dropped because the QUIC flow could not be
    /// classified fail-safely (undecryptable/unsupported/incomplete).
    #[serde(default)]
    pub quic_packets_dropped: u64,
    #[serde(default)]
    pub recent_http: Vec<TlsHttpMetadataEntry>,
    /// Most recent per-flow proxy decisions, newest first. Bounded; covers
    /// only flows that actually reached the proxy/classifier, so a missing
    /// entry means "no recorded decision", never proof of inspection state.
    #[serde(default)]
    pub recent_flows: Vec<TlsFlowDecision>,
    pub last_error: String,
}

impl Default for TlsInspectionStatus {
    fn default() -> Self {
        Self {
            config: TlsInspectionConfig::default(),
            // Match IPC backward compatibility: peers old enough not to send
            // the field predate the compile-time feature and always contained
            // the implementation.
            implementation_available: true,
            enabled: false,
            proxy_running: false,
            proxy_endpoint: String::new(),
            transparent_active: false,
            forwarded_active: false,
            lan_proxy_endpoints: Vec::new(),
            lan_proxy_status: String::new(),
            lan_proxy_rejected_total: 0,
            lan_proxy_udp443_fallback_active: false,
            ca_present: false,
            ca_subject: String::new(),
            ca_created_unix_ms: 0,
            ca_expires_unix_ms: 0,
            ca_days_remaining: 0,
            active_inspected_connections: 0,
            inspected_total: 0,
            passed_through_total: 0,
            blocked_total: 0,
            never_intercept_total: 0,
            http_requests_total: 0,
            http_blocked_total: 0,
            quic_packets_queued: 0,
            quic_flows_allowed: 0,
            quic_flows_blocked: 0,
            quic_packets_dropped: 0,
            recent_http: Vec::new(),
            recent_flows: Vec::new(),
            last_error: String::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        FirewallForwardingConfig, FirewallInputPolicy, ForwardedDeviceMatchBy, ForwardedDeviceRule,
        ForwardedDeviceRuleAction, ForwardedDeviceRuleDirection, ForwardedDeviceRuleExpiry,
        ForwardingPolicy, ForwardingZone, InboundSource, TlsInspectionConfig,
        TlsInspectionScopeEntry, inbound_service_presets, shadowed_forwarded_device_rule_ids,
        tls_never_intercept_matches,
    };

    #[test]
    fn input_policy_supports_exactly_the_three_documented_forms() {
        assert_eq!(
            FirewallInputPolicy::parse("allow_all").unwrap(),
            FirewallInputPolicy::AllowAll
        );
        assert_eq!(
            FirewallInputPolicy::parse("drop").unwrap(),
            FirewallInputPolicy::Drop
        );
        assert_eq!(
            FirewallInputPolicy::parse("reject").unwrap(),
            FirewallInputPolicy::Reject
        );
        assert!(FirewallInputPolicy::parse("block_most").is_err());
    }

    #[test]
    fn inbound_presets_are_disabled_lan_scoped_and_cover_the_documented_services() {
        let services = inbound_service_presets();
        assert_eq!(services.len(), 7);
        assert!(services.iter().all(|service| !service.enabled));
        assert!(
            services
                .iter()
                .all(|service| matches!(&service.source, InboundSource::Lan))
        );
        let by_id = |id: &str| services.iter().find(|service| service.id == id).unwrap();
        assert_eq!(by_id("ssh").ports[0].start, 22);
        assert_eq!(by_id("http").ports[0].start, 80);
        assert_eq!(by_id("https").ports[0].start, 443);
        assert_eq!(by_id("mdns").ports[0].start, 5353);
        assert_eq!(by_id("smb").ports[0].start, 445);
        let kde = by_id("kde-connect");
        assert_eq!(kde.protocol, "tcp_udp");
        assert_eq!(kde.ports[0].start, 1714);
        assert_eq!(kde.ports[0].end, 1764);
        assert_eq!(by_id("ping").protocol, "icmp");
    }

    #[test]
    fn tls_status_missing_implementation_field_defaults_to_legacy_available() {
        let json = serde_json::json!({
            "enabled": false,
            "proxy_running": false,
            "proxy_endpoint": "",
            "ca_present": false,
            "ca_subject": "",
            "ca_created_unix_ms": 0,
            "ca_expires_unix_ms": 0,
            "ca_days_remaining": 0,
            "active_inspected_connections": 0,
            "inspected_total": 0,
            "passed_through_total": 0,
            "blocked_total": 0,
            "never_intercept_total": 0,
            "last_error": ""
        });
        let status: crate::TlsInspectionStatus = serde_json::from_value(json).unwrap();
        assert!(status.implementation_available);
        assert!(crate::TlsInspectionStatus::default().implementation_available);
    }

    #[test]
    fn tls_lan_proxy_sources_are_private_canonical_and_bounded() {
        assert_eq!(
            crate::canonical_tls_lan_proxy_source("192.168.10.20").unwrap(),
            "192.168.10.20"
        );
        assert_eq!(
            crate::canonical_tls_lan_proxy_source("192.168.10.0/24").unwrap(),
            "192.168.10.0/24"
        );
        assert_eq!(
            crate::canonical_tls_lan_proxy_source("FD00:0:0:0::/64").unwrap(),
            "fd00::/64"
        );
        assert!(crate::canonical_tls_lan_proxy_source("169.254.0.0/16").is_ok());
        assert!(crate::canonical_tls_lan_proxy_source("fe80::/10").is_ok());
        assert!(crate::canonical_tls_lan_proxy_source("fc00::/7").is_ok());

        for bad in [
            "",
            "lan.example",
            "*",
            "0.0.0.0/0",
            "::/0",
            "8.8.8.8",
            "8.8.8.0/24",
            "192.0.2.0/24",
            "10.0.0.0/7",
            "fc00::/6",
            "192.168.10.1/24",
            "127.0.0.1",
            "224.0.0.1",
        ] {
            assert!(
                crate::parse_tls_lan_proxy_source(bad).is_err(),
                "source {bad:?} must be rejected"
            );
        }

        let valid = crate::TlsLanProxyConfig {
            enabled: true,
            exposure_acknowledged: true,
            bindings: vec![crate::TlsLanProxyBinding {
                interface: "lan0".into(),
                address: "192.168.10.1".into(),
            }],
            allowed_sources: vec!["192.168.10.0/24".into(), "fd00::/64".into()],
            ..Default::default()
        };
        assert!(valid.validate().is_ok());

        let mut duplicate = valid.clone();
        duplicate.allowed_sources.push("192.168.10.2".into());
        duplicate.allowed_sources.push("192.168.10.2/32".into());
        assert!(duplicate.validate().is_err());

        let mut too_many_sources = valid.clone();
        too_many_sources.allowed_sources = (0..=crate::MAX_TLS_LAN_PROXY_SOURCES)
            .map(|index| format!("10.99.{}.0/24", index % 250))
            .collect();
        assert!(too_many_sources.validate().is_err());

        let mut too_many_bindings = valid.clone();
        too_many_bindings.bindings = (0..=crate::MAX_TLS_LAN_PROXY_BINDINGS)
            .map(|index| crate::TlsLanProxyBinding {
                interface: format!("lan{index}"),
                address: format!("10.80.{}.1", index + 1),
            })
            .collect();
        assert!(too_many_bindings.validate().is_err());
    }

    #[test]
    fn tls_lan_proxy_enablement_requires_exact_private_bindings_sources_and_acknowledgement() {
        let mut config = crate::TlsLanProxyConfig {
            enabled: true,
            exposure_acknowledged: true,
            bindings: vec![crate::TlsLanProxyBinding {
                interface: "lan0".into(),
                address: "192.168.20.1".into(),
            }],
            allowed_sources: vec!["192.168.20.0/24".into()],
            ..Default::default()
        };
        assert!(config.validate().is_ok());

        config.exposure_acknowledged = false;
        assert!(config.validate().is_err());
        config.exposure_acknowledged = true;
        config.bindings.clear();
        assert!(config.validate().is_err());
        config.bindings = vec![crate::TlsLanProxyBinding {
            interface: "lan0".into(),
            address: "192.168.20.1".into(),
        }];
        config.allowed_sources.clear();
        assert!(config.validate().is_err());
        config.allowed_sources = vec!["192.168.20.0/24".into()];

        for bad_address in [
            "0.0.0.0",
            "::",
            "127.0.0.1",
            "::1",
            "8.8.8.8",
            "192.0.2.1",
            "224.0.0.1",
        ] {
            config.bindings[0].address = bad_address.into();
            assert!(
                config.validate().is_err(),
                "binding address {bad_address} must be rejected"
            );
        }
        config.bindings[0].address = "192.168.20.1".into();
        config.bindings.push(config.bindings[0].clone());
        assert!(config.validate().is_err());
        config.bindings.pop();

        assert_eq!(
            crate::parse_tls_lan_proxy_binding_text("lan0=192.168.20.1")
                .unwrap()
                .address,
            "192.168.20.1"
        );
        assert!(crate::parse_tls_lan_proxy_binding_text("lan0").is_err());
        assert!(crate::parse_tls_lan_proxy_binding_text("any=192.168.20.1").is_err());

        config.port = 0;
        assert!(config.validate().is_err());
        config.port = 1023;
        assert!(config.validate().is_err());
    }

    #[test]
    fn tls_lan_proxy_config_defaults_for_old_peers_and_rejects_transparent_port_overlap() {
        let config: TlsInspectionConfig = serde_json::from_str("{}").unwrap();
        assert!(!config.lan_proxy.enabled);
        assert_eq!(config.lan_proxy.port, crate::default_tls_lan_proxy_port());
        assert!(config.lan_proxy.bindings.is_empty());
        assert!(config.lan_proxy.allowed_sources.is_empty());
        assert!(!config.lan_proxy.block_udp443_fallback);
        assert!(!config.lan_proxy.exposure_acknowledged);
        assert!(config.validate().is_ok());

        let mut config = TlsInspectionConfig {
            transparent_enabled: true,
            ..Default::default()
        };
        config.scope.push(TlsInspectionScopeEntry {
            id: "example".into(),
            enabled: true,
            value: "example.com".into(),
            ports: vec![crate::PortRange::single(443)],
            ..Default::default()
        });
        config.lan_proxy = crate::TlsLanProxyConfig {
            enabled: true,
            port: 443,
            exposure_acknowledged: true,
            bindings: vec![crate::TlsLanProxyBinding {
                interface: "lan0".into(),
                address: "192.168.30.1".into(),
            }],
            allowed_sources: vec!["192.168.30.0/24".into()],
            ..Default::default()
        };
        assert!(config.validate().is_err());
        config.lan_proxy.port = 18081;
        assert!(config.validate().is_ok());
    }

    fn zone(id: &str, interfaces: &[&str], enabled: bool) -> ForwardingZone {
        ForwardingZone {
            id: id.into(),
            name: format!("Zone {id}"),
            enabled,
            interfaces: interfaces
                .iter()
                .map(|interface| interface.to_string())
                .collect(),
            note: String::new(),
        }
    }

    #[test]
    fn forwarding_zone_validation_rejects_empty_enabled_zone_and_duplicate_interfaces() {
        assert!(zone("lan", &[], true).validate().is_err());
        assert!(zone("lan", &["eth0"], true).validate().is_ok());

        let config = FirewallForwardingConfig {
            enabled: true,
            policy: ForwardingPolicy::Accept,
            zones: vec![zone("lan", &["eth0"], true), zone("guest", &["eth0"], true)],
            device_rules: Vec::new(),
        };
        assert!(config.validate().is_err());

        let config = FirewallForwardingConfig {
            enabled: true,
            policy: ForwardingPolicy::Accept,
            zones: vec![
                zone("lan", &["eth0"], true),
                zone("guest", &["eth0"], false),
            ],
            device_rules: Vec::new(),
        };
        assert!(config.validate().is_ok());
    }

    #[test]
    fn forwarding_zone_validation_rejects_bad_names_and_duplicate_names() {
        assert!(zone("bad", &["bad interface"], true).validate().is_err());
        let mut first = zone("one", &["eth0"], true);
        let mut second = zone("two", &["eth1"], true);
        first.name = "LAN".into();
        second.name = "LAN".into();
        let config = FirewallForwardingConfig {
            enabled: true,
            policy: ForwardingPolicy::Drop,
            zones: vec![first, second],
            device_rules: Vec::new(),
        };
        assert!(config.validate().is_err());
    }

    fn device_rule(id: &str) -> ForwardedDeviceRule {
        ForwardedDeviceRule {
            id: id.into(),
            device_ref: format!("device-{id}"),
            label: format!("Device {id}"),
            device_mac: Some("3c:22:fb:11:22:33".into()),
            device_ips: vec!["192.0.2.10".into(), "2001:db8:1::10".into()],
            match_by: ForwardedDeviceMatchBy::Ip,
            direction: ForwardedDeviceRuleDirection::From,
            action: ForwardedDeviceRuleAction::Drop,
            destination: None,
            protocol: None,
            remote_ports: Vec::new(),
            interface: Some("lan0".into()),
            zone_id: None,
            group: "Devices".into(),
            expiry: ForwardedDeviceRuleExpiry::Never,
            enabled: true,
            created_by: "tester".into(),
            created_unix_ms: 1,
            note: String::new(),
            hit_count: 0,
            last_hit_unix_ms: 0,
        }
    }

    #[test]
    fn forwarded_device_rule_validation_is_explicit_about_identity_and_scope() {
        let mut rule = device_rule("valid");
        assert!(rule.validate().is_ok());

        rule.match_by = ForwardedDeviceMatchBy::Mac;
        assert!(rule.validate().is_ok());
        rule.device_mac = Some("02:11:22:33:44:55".into());
        let error = rule.validate().unwrap_err();
        assert!(error.contains("locally administered"), "{error}");
        rule.device_mac = Some("ff:11:22:33:44:55".into());
        assert!(rule.validate().is_err());
        rule.device_mac = Some("3c:22:fb:11:22:33".into());
        assert!(rule.validate().is_ok());

        rule.match_by = ForwardedDeviceMatchBy::Ip;
        rule.device_ips.clear();
        assert!(rule.validate().is_err());
        rule.device_ips = vec!["0.0.0.0".into()];
        assert!(rule.validate().is_err());
        rule.device_ips = vec!["192.0.2.10".into(), "192.0.2.10".into()];
        assert!(rule.validate().is_err());
        rule.device_ips = vec!["192.0.2.10".into()];
        rule.device_ips = (0..=crate::MAX_FORWARDED_DEVICE_IPS)
            .map(|index| format!("192.0.2.{}", index + 1))
            .collect();
        assert!(rule.validate().is_err());
        rule.device_ips = vec!["192.0.2.10".into()];

        rule.destination = Some("192.0.2.1/24".into());
        assert!(rule.validate().is_err());
        rule.destination = Some("192.0.2.0/24".into());
        assert!(rule.validate().is_ok());
        rule.protocol = Some("icmp".into());
        rule.remote_ports = vec![crate::PortRange::single(53)];
        assert!(rule.validate().is_err());
        rule.protocol = Some("tcp".into());
        assert!(rule.validate().is_ok());
        rule.zone_id = Some("lan".into());
        assert!(rule.validate().is_err());
    }

    #[test]
    fn forwarded_device_rule_normalize_preserves_snapshot_and_defaults_devices_group() {
        let mut rule = device_rule("norm");
        rule.device_mac = Some("3C-22-FB-11-22-33".into());
        rule.device_ips = vec!["192.0.2.10".into(), "192.0.2.10".into()];
        rule.group = "   ".into();
        rule.destination = Some(" ANY ".into());
        rule.protocol = Some(" TCP ".into());
        rule.normalize();
        assert_eq!(rule.device_mac.as_deref(), Some("3c:22:fb:11:22:33"));
        assert_eq!(rule.device_ips, vec!["192.0.2.10"]);
        assert_eq!(rule.group, "Devices");
        assert_eq!(rule.destination, None);
        assert_eq!(rule.protocol.as_deref(), Some("tcp"));

        let mut invalid = device_rule("invalid-ip-normalize");
        invalid.device_ips = vec!["192.0.2.10".into(), "not-an-ip".into()];
        invalid.normalize();
        assert_eq!(
            invalid.device_ips,
            vec!["192.0.2.10", "not-an-ip"],
            "normalization must not silently drop malformed snapshot evidence"
        );
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn forwarded_device_shadow_detection_is_conservative_and_ordered() {
        let zones = vec![zone("lan", &["lan0"], true)];
        let broad = device_rule("broad");
        let mut narrow = device_rule("narrow");
        narrow.destination = Some("198.51.100.0/24".into());
        narrow.protocol = Some("tcp".into());
        narrow.remote_ports = vec![crate::PortRange::single(443)];
        assert_eq!(
            shadowed_forwarded_device_rule_ids(&[broad.clone(), narrow.clone()], &zones),
            vec!["narrow".to_string()]
        );

        // A rule below a narrower rule is not a deterministic shadow.
        assert!(
            shadowed_forwarded_device_rule_ids(&[narrow.clone(), broad.clone()], &zones).is_empty()
        );

        // An any-interface upper rule covers the exact interface, but a rule
        // pinned to a different interface does not.
        let mut any_interface = broad.clone();
        any_interface.interface = None;
        assert_eq!(
            shadowed_forwarded_device_rule_ids(&[any_interface, narrow.clone()], &zones),
            vec!["narrow".to_string()]
        );
        let mut wrong_interface = broad;
        wrong_interface.interface = Some("wan0".into());
        assert!(shadowed_forwarded_device_rule_ids(&[wrong_interface, narrow], &zones).is_empty());
    }

    #[test]
    fn forwarding_config_rejects_duplicate_or_missing_device_rule_references() {
        let mut first = device_rule("one");
        first.zone_id = Some("lan".into());
        first.interface = None;
        let config = FirewallForwardingConfig {
            enabled: true,
            policy: ForwardingPolicy::Accept,
            zones: vec![zone("lan", &["lan0"], true)],
            device_rules: vec![first.clone()],
        };
        assert!(config.validate().is_ok());

        let mut duplicate = config.clone();
        duplicate.device_rules.push(first.clone());
        assert!(duplicate.validate().is_err());

        first.zone_id = Some("missing".into());
        let mut missing = config.clone();
        missing.device_rules = vec![first.clone()];
        assert!(missing.validate().is_err());

        first.zone_id = Some("lan".into());
        let mut disabled_zone = config.clone();
        disabled_zone.zones[0].enabled = false;
        disabled_zone.device_rules = vec![first];
        assert!(disabled_zone.validate().is_err());
    }

    #[test]
    fn tls_config_validation_and_never_intercept_matching() {
        let mut config = TlsInspectionConfig::default();
        config.scope.push(TlsInspectionScopeEntry {
            id: "example".into(),
            enabled: true,
            value: "example.com".into(),
            ..Default::default()
        });
        assert!(config.validate().is_ok());
        config.scope[0].value = "not a domain/".into();
        assert!(config.validate().is_err());
        config.scope[0].value = "example.com".into();
        assert!(config.validate().is_ok());
        config.transparent_enabled = true;
        config.scope[0].ports = vec![crate::PortRange::single(443)];
        assert!(config.validate().is_ok());
        config.scope[0].ports = vec![crate::PortRange {
            start: 18000,
            end: 19000,
        }];
        assert!(config.validate().is_err());
        config.scope[0].ports = vec![crate::PortRange::single(443)];
        assert!(config.validate().is_ok());
        config.transparent_enabled = false;
        let never = config.effective_never_intercept();
        assert!(tls_never_intercept_matches("login.paypal.com", &never));
        assert!(!tls_never_intercept_matches("example.com", &never));
    }
    #[test]
    fn transparent_tls_validation_accepts_explicitly_ported_application_scope() {
        let mut config = TlsInspectionConfig {
            transparent_enabled: true,
            proxy_port: 18080,
            ..Default::default()
        };
        config.scope.push(TlsInspectionScopeEntry {
            id: "app".into(),
            enabled: true,
            kind: crate::TlsInspectionScopeKind::Application,
            value: "/usr/bin/example".into(),
            ports: vec![crate::PortRange::single(443)],
            ..Default::default()
        });
        assert!(config.validate().is_ok());
        assert!(crate::tls_scope_covers_port(&config, 443));
        assert!(!crate::tls_scope_covers_port(&config, 444));

        config.scope[0].ports.clear();
        assert!(config.validate().is_err());
    }

    #[test]
    fn forwarded_tls_devices_are_exact_ip_networks() {
        let v4 = crate::parse_tls_forwarded_device("192.0.2.10").unwrap();
        assert_eq!(v4.network().to_string(), "192.0.2.10");
        assert_eq!(v4.prefix_len(), 32);
        let v6 = crate::parse_tls_forwarded_device("2001:db8:2::/48").unwrap();
        assert_eq!(v6.network().to_string(), "2001:db8:2::");
        assert_eq!(v6.prefix_len(), 48);
        assert!(crate::parse_tls_forwarded_device("router.example").is_err());
        assert!(crate::parse_tls_forwarded_device("192.0.2.10/33").is_err());
        assert!(crate::parse_tls_forwarded_device("192.0.2.10/24").is_err());
        assert!(crate::parse_tls_forwarded_device("2001:db8::1/48").is_err());

        let mut config = TlsInspectionConfig {
            forwarded_devices: vec!["192.0.2.10".into(), "2001:db8:2::/48".into()],
            ..Default::default()
        };
        assert!(config.validate().is_ok());
        config.forwarded_devices.push("192.0.2.10/32".into());
        assert!(config.validate().is_err());
    }

    #[test]
    fn forwarded_tls_device_entries_accept_interface_and_mac_pins() {
        let entry = crate::parse_tls_forwarded_device_entry(
            " 192.0.2.10 | if=lan0.10 | MAC=0E:4D:27:E7:09:6F ",
        )
        .unwrap();
        assert_eq!(entry.network.network().to_string(), "192.0.2.10");
        assert_eq!(entry.interface.as_deref(), Some("lan0.10"));
        assert_eq!(entry.mac, Some([0x0e, 0x4d, 0x27, 0xe7, 0x09, 0x6f]));
        assert_eq!(
            entry.canonical(),
            "192.0.2.10 | if=lan0.10 | mac=0e:4d:27:e7:09:6f"
        );
        assert_eq!(entry.mac_string().as_deref(), Some("0e:4d:27:e7:09:6f"));

        // Qualifiers are accepted in either order and with alias keys.
        let entry = crate::parse_tls_forwarded_device_entry(
            "2001:db8:2::/48|ether=02:00:00:00:00:10|interface=uplink",
        )
        .unwrap();
        assert_eq!(
            entry.canonical(),
            "2001:db8:2::/48 | if=uplink | mac=02:00:00:00:00:10"
        );

        let plain = crate::parse_tls_forwarded_device_entry("198.51.100.7").unwrap();
        assert_eq!(plain.canonical(), "198.51.100.7");
        assert!(plain.interface.is_none() && plain.mac.is_none());

        // Invalid forms fail validation explicitly.
        for bad in [
            "192.0.2.10 | if=",
            "192.0.2.10 | if=this-name-is-far-too-long",
            "192.0.2.10 | if=bad name",
            "192.0.2.10 | if=bad/name",
            "192.0.2.10 | mac=zz:00:00:00:00:10",
            "192.0.2.10 | mac=00:00:00:00:00:00",
            "192.0.2.10 | mac=01:00:00:00:00:10",
            "192.0.2.10 | mac=02:00:00:00:10",
            "192.0.2.10 | vlan=10",
            "192.0.2.10 | if=eth0 | if=eth1",
            "192.0.2.10 | mac=02:00:00:00:00:10 | ether=02:00:00:00:00:11",
            "192.0.2.10 | eth0",
            "192.0.2.10 |",
            "| if=eth0",
        ] {
            assert!(
                crate::parse_tls_forwarded_device_entry(bad).is_err(),
                "entry {bad:?} must be rejected"
            );
        }

        // The network-only helper still validates the full entry.
        assert_eq!(
            crate::parse_tls_forwarded_device("192.0.2.10 | if=lan0")
                .unwrap()
                .to_string(),
            "192.0.2.10/32"
        );
        assert!(crate::parse_tls_forwarded_device("192.0.2.10 | if=bad name").is_err());

        // The same network cannot be enrolled twice even with different pins;
        // the looser entry would silently shadow the stricter one.
        let mut config = TlsInspectionConfig {
            forwarded_devices: vec![
                "192.0.2.10 | if=lan0".into(),
                "192.0.2.0/24 | mac=02:00:00:00:00:10".into(),
                "2001:db8:2::/48".into(),
            ],
            ..Default::default()
        };
        assert!(config.validate().is_ok());
        config.forwarded_devices.push("192.0.2.10".into());
        assert!(config.validate().is_err());
    }

    #[test]
    fn forwarded_tls_platform_boundaries_are_explicit_and_host_independent() {
        assert_eq!(
            crate::tls_forwarded_device_unenforced_reason(crate::TlsForwardedDevicePlatform::Linux),
            None
        );
        let windows = crate::tls_forwarded_device_unenforced_reason(
            crate::TlsForwardedDevicePlatform::Windows,
        )
        .expect("Windows must explain the boundary");
        assert!(windows.contains("stored but not enforced"));
        assert!(windows.contains("kernel-mode WFP callout driver"));
        assert!(windows.contains("user-mode WFP filters cannot"));
        assert!(windows.contains("does not install a kernel driver"));

        let macos =
            crate::tls_forwarded_device_unenforced_reason(crate::TlsForwardedDevicePlatform::Macos)
                .expect("macOS must explain the boundary");
        assert!(macos.contains("stored but not enforced"));
        assert!(macos.contains("not `mac=` link-layer pins"));
        assert!(macos.contains("private kernel interface"));
        assert!(macos.contains("scraping `pfctl` state"));
        assert!(macos.contains("not a safe low-resource enforcement data path"));

        let other =
            crate::tls_forwarded_device_unenforced_reason(crate::TlsForwardedDevicePlatform::Other)
                .expect("other platforms need an explicit stored-unenforced reason");
        assert!(other.contains("stored but not enforced"));
    }

    #[test]
    fn tls_scope_entry_matching_uses_domain_or_exact_application_identity() {
        let app = TlsInspectionScopeEntry {
            id: "app".into(),
            enabled: true,
            kind: crate::TlsInspectionScopeKind::Application,
            value: "/usr/bin/example".into(),
            ports: vec![crate::PortRange::single(443)],
            ..Default::default()
        };
        let identity = |path: &str| crate::TlsApplicationIdentity {
            executable_path: path.into(),
            ..Default::default()
        };
        assert!(crate::tls_scope_entry_matches(
            &app,
            "anything.example",
            443,
            Some(&identity("/usr/bin/example"))
        ));
        assert!(!crate::tls_scope_entry_matches(
            &app,
            "anything.example",
            443,
            Some(&identity("/usr/bin/other"))
        ));
        assert!(!crate::tls_scope_entry_matches(
            &app,
            "anything.example",
            443,
            None
        ));
        assert!(!crate::tls_scope_entry_matches(
            &app,
            "anything.example",
            444,
            Some(&identity("/usr/bin/example"))
        ));
    }

    #[test]
    fn tls_application_scope_can_pin_interpreted_script_identity() {
        let entry = TlsInspectionScopeEntry {
            id: "script".into(),
            enabled: true,
            kind: crate::TlsInspectionScopeKind::Application,
            value: "/usr/bin/python3".into(),
            application_script: Some("/opt/app/main.py".into()),
            ports: vec![crate::PortRange::single(443)],
            ..Default::default()
        };
        let python = |script: Option<&str>| crate::TlsApplicationIdentity {
            executable_path: "/usr/bin/python3".into(),
            script_path: script.map(str::to_string),
            ..Default::default()
        };
        assert!(crate::tls_scope_entry_matches(
            &entry,
            "anything.example",
            443,
            Some(&python(Some("/opt/app/main.py")))
        ));
        assert!(!crate::tls_scope_entry_matches(
            &entry,
            "anything.example",
            443,
            Some(&python(Some("/opt/app/other.py")))
        ));
        assert!(!crate::tls_scope_entry_matches(
            &entry,
            "anything.example",
            443,
            Some(&python(None))
        ));
        let other = crate::TlsApplicationIdentity {
            executable_path: "/usr/bin/python2".into(),
            script_path: Some("/opt/app/main.py".into()),
            ..Default::default()
        };
        assert!(!crate::tls_scope_entry_matches(
            &entry,
            "anything.example",
            443,
            Some(&other)
        ));

        // Path-only entries keep matching interpreted processes so existing
        // configurations are not weakened by script-aware identity.
        let interpreter_only = TlsInspectionScopeEntry {
            id: "interpreter".into(),
            enabled: true,
            kind: crate::TlsInspectionScopeKind::Application,
            value: "/usr/bin/python3".into(),
            ports: vec![crate::PortRange::single(443)],
            ..Default::default()
        };
        assert!(crate::tls_scope_entry_matches(
            &interpreter_only,
            "anything.example",
            443,
            Some(&python(Some("/opt/app/other.py")))
        ));
    }

    #[test]
    fn tls_application_scope_hash_pins_must_match_exactly() {
        let mut entry = TlsInspectionScopeEntry {
            id: "pinned".into(),
            enabled: true,
            kind: crate::TlsInspectionScopeKind::Application,
            value: "/usr/bin/python3".into(),
            application_script: Some("/opt/app/main.py".into()),
            application_script_sha256: Some("b".repeat(64)),
            application_sha256: Some("a".repeat(64)),
            ports: vec![crate::PortRange::single(443)],
            ..Default::default()
        };
        let identity = crate::TlsApplicationIdentity {
            executable_path: "/usr/bin/python3".into(),
            script_path: Some("/opt/app/main.py".into()),
            executable_sha256: Some("a".repeat(64)),
            script_sha256: Some("b".repeat(64)),
        };
        assert!(crate::tls_scope_entry_matches(
            &entry,
            "anything.example",
            443,
            Some(&identity)
        ));
        entry.application_script_sha256 = Some("B".repeat(64));
        assert!(crate::tls_scope_entry_matches(
            &entry,
            "anything.example",
            443,
            Some(&identity)
        ));
        let mut changed = identity.clone();
        changed.script_sha256 = Some("c".repeat(64));
        assert!(!crate::tls_scope_entry_matches(
            &entry,
            "anything.example",
            443,
            Some(&changed)
        ));
        let mut unhashed = identity.clone();
        unhashed.script_sha256 = None;
        entry.application_script_sha256 = Some("b".repeat(64));
        assert!(!crate::tls_scope_entry_matches(
            &entry,
            "anything.example",
            443,
            Some(&unhashed)
        ));
        let mut changed_exe = identity;
        changed_exe.executable_sha256 = Some("d".repeat(64));
        assert!(!crate::tls_scope_entry_matches(
            &entry,
            "anything.example",
            443,
            Some(&changed_exe)
        ));
    }

    #[test]
    fn tls_application_identity_fields_are_validated() {
        let mut entry = TlsInspectionScopeEntry {
            id: "app".into(),
            enabled: true,
            kind: crate::TlsInspectionScopeKind::Application,
            value: "/usr/bin/example".into(),
            ..Default::default()
        };
        assert!(entry.validate().is_ok());
        entry.application_script = Some("/opt/app/main.py".into());
        assert!(entry.validate().is_ok());
        entry.application_script_sha256 = Some("f".repeat(64));
        assert!(entry.validate().is_ok());
        entry.application_sha256 = Some("e".repeat(64));
        assert!(entry.validate().is_ok());
        entry.application_script_sha256 = Some("not-a-hash".into());
        assert!(entry.validate().is_err());
        entry.application_script_sha256 = Some("f".repeat(64));
        entry.application_script = None;
        assert!(entry.validate().is_err());
        entry.application_script_sha256 = None;
        entry.application_script = Some(" ".into());
        assert!(entry.validate().is_err());
        let mut domain = TlsInspectionScopeEntry {
            id: "domain".into(),
            enabled: true,
            kind: crate::TlsInspectionScopeKind::Domain,
            value: "example.com".into(),
            application_script: Some("/opt/app/main.py".into()),
            ..Default::default()
        };
        assert!(domain.validate().is_err());
        domain.application_script = None;
        assert!(domain.validate().is_ok());
    }
    #[test]
    fn threat_firewall_validation_and_canonicalization_are_bounded() {
        let config = crate::ThreatFirewallConfig {
            enabled: true,
            revision: 3,
            ips: vec!["192.0.2.1".into(), "2001:db8::1".into()],
            cidrs: vec!["198.51.100.0/24".into()],
            ipports: vec!["192.0.2.2:443".into(), "[2001:db8::2]:8443".into()],
            domains: vec!["evil.test".into()],
            domain_indicators: 2,
            forward_exceptions: Vec::new(),
        };
        assert_eq!(config.indicator_count(), 5);
        config.validate().unwrap();
        assert_eq!(
            crate::parse_threat_ipport("192.0.2.2:443").unwrap(),
            (std::net::IpAddr::from([192, 0, 2, 2]), 443)
        );
        assert_eq!(
            crate::parse_threat_ipport("[2001:db8::2]:8443").unwrap(),
            ("2001:db8::2".parse::<std::net::IpAddr>().unwrap(), 8443)
        );
        assert!(crate::parse_threat_ipport("2001:db8::2:8443").is_err());
        assert_eq!(
            crate::normalize_threat_cidr("192.0.2.129/24").unwrap(),
            "192.0.2.0/24"
        );
        assert_eq!(
            crate::normalize_threat_cidr("192.0.2.129/32").unwrap(),
            "192.0.2.129"
        );
        let canonical_host_cidr = crate::ThreatFirewallConfig {
            cidrs: vec!["192.0.2.129".into(), "2001:db8::129".into()],
            ..Default::default()
        };
        canonical_host_cidr.validate().unwrap();
        assert!(crate::normalize_threat_cidr("192.0.2.1/33").is_err());
        assert_eq!(
            crate::normalize_threat_domain("*.Example.TEST.").unwrap(),
            "example.test"
        );
        assert!(crate::normalize_threat_domain("localhost").is_err());
        let noncanonical_domain = crate::ThreatFirewallConfig {
            domains: vec!["Example.TEST".into()],
            ..Default::default()
        };
        assert!(noncanonical_domain.validate().is_err());

        let oversized = crate::ThreatFirewallConfig {
            enabled: true,
            ips: vec!["192.0.2.1".into(); crate::MAX_THREAT_FIREWALL_INDICATORS + 1],
            ..Default::default()
        };
        assert!(oversized.validate().is_err());
        let oversized_domains = crate::ThreatFirewallConfig {
            enabled: true,
            domains: vec!["evil.test".into(); crate::MAX_THREAT_FIREWALL_DOMAINS + 1],
            ..Default::default()
        };
        assert!(oversized_domains.validate().is_err());
        let long_domain = format!(
            "{}.example",
            (0..3).map(|_| "a".repeat(63)).collect::<Vec<_>>().join(".")
        );
        assert!(long_domain.len() <= 253);
        let byte_oversized_domains = crate::ThreatFirewallConfig {
            domains: vec![long_domain; 130_000],
            ..Default::default()
        };
        assert!(byte_oversized_domains.validate().is_err());
    }

    #[test]
    fn install_path_insecure_status_fields_are_additive_and_serde_defaulted() {
        let mut value = serde_json::to_value(crate::FirewallDaemonStatus::default()).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .remove("install_path_insecure");
        let decoded: crate::FirewallDaemonStatus = serde_json::from_value(value).unwrap();
        assert!(!decoded.install_path_insecure);

        let mut forward_compatible =
            serde_json::to_value(crate::FirewallDaemonStatus::default()).unwrap();
        forward_compatible["future_additive_field"] = serde_json::Value::Bool(true);
        assert!(
            serde_json::from_value::<crate::FirewallDaemonStatus>(forward_compatible).is_ok(),
            "unknown additive status fields must remain ignorable"
        );

        let mut flagged = serde_json::to_value(crate::FirewallDaemonStatus::default()).unwrap();
        flagged["install_path_insecure"] = serde_json::Value::Bool(true);
        let decoded: crate::FirewallDaemonStatus = serde_json::from_value(flagged).unwrap();
        assert!(decoded.install_path_insecure);

        let mut daemon_status_without_field = serde_json::json!({
            "protocol_version": crate::IPC_PROTOCOL_VERSION,
            "daemon_version": "test",
            "started_unix_ms": 1,
            "uptime_seconds": 2,
            "protection": "Enabled",
            "dns": {"name": "dns", "state": "Enabled", "detail": ""},
            "firewall": {"name": "firewall", "state": "Enabled", "detail": ""},
            "pid": 123
        });
        let decoded: crate::DaemonStatus =
            serde_json::from_value(daemon_status_without_field.clone()).unwrap();
        assert!(!decoded.install_path_insecure);
        daemon_status_without_field["install_path_insecure"] = serde_json::Value::Bool(true);
        daemon_status_without_field["future_additive_field"] = serde_json::Value::Bool(true);
        let decoded: crate::DaemonStatus =
            serde_json::from_value(daemon_status_without_field).unwrap();
        assert!(decoded.install_path_insecure);
    }

    #[test]
    fn pf_enforcement_status_is_additive_serde_defaulted_and_versioned() {
        let mut value = serde_json::to_value(crate::FirewallDaemonStatus::default()).unwrap();
        value.as_object_mut().unwrap().remove("pf_enforcement");
        let decoded: crate::FirewallDaemonStatus = serde_json::from_value(value).unwrap();
        assert_eq!(decoded.pf_enforcement, None);

        let mut forward_compatible =
            serde_json::to_value(crate::FirewallDaemonStatus::default()).unwrap();
        forward_compatible["pf_enforcement"] = serde_json::json!({
            "state": {"not_enforcing": "anchor_reference_missing"},
            "repair_exhausted": true,
            "future_additive_field": true
        });
        forward_compatible["future_additive_field"] = serde_json::Value::Bool(true);
        let decoded: crate::FirewallDaemonStatus =
            serde_json::from_value(forward_compatible).unwrap();
        assert_eq!(
            decoded.pf_enforcement,
            Some(crate::PfEnforcementStatus {
                state: crate::PfEnforcementState::NotEnforcing(
                    crate::PfNotEnforcingReason::AnchorReferenceMissing
                ),
                repair_exhausted: true,
            })
        );

        let minimal_state = serde_json::json!({"state": "enforcing"});
        let decoded: crate::PfEnforcementStatus = serde_json::from_value(minimal_state).unwrap();
        assert_eq!(decoded.state, crate::PfEnforcementState::Enforcing);
        assert!(!decoded.repair_exhausted);
    }

    #[test]
    fn threat_forward_exceptions_use_the_pinned_forwarded_source_grammar() {
        let entry =
            crate::parse_threat_forward_exception("192.0.2.0/24 | if=lan0 | mac=02:11:22:33:44:55")
                .unwrap();
        assert_eq!(entry.network.to_string(), "192.0.2.0/24");
        assert_eq!(entry.interface.as_deref(), Some("lan0"));
        assert_eq!(entry.mac_string().as_deref(), Some("02:11:22:33:44:55"));
        assert_eq!(
            entry.canonical(),
            "192.0.2.0/24 | if=lan0 | mac=02:11:22:33:44:55"
        );
        let host = crate::parse_threat_forward_exception("2001:db8::10").unwrap();
        assert_eq!(host.canonical(), "2001:db8::10");
        assert!(crate::parse_threat_forward_exception("192.0.2.10/24").is_err());
        assert!(crate::parse_threat_forward_exception("192.0.2.10 | zone=lan").is_err());
        assert!(crate::parse_threat_forward_exception("router.example").is_err());

        let config = crate::ThreatFirewallConfig {
            enabled: true,
            forward_exceptions: vec![
                "192.0.2.10".into(),
                "10.0.0.0/8 | if=lan0".into(),
                "2001:db8:2::/48 | mac=02:11:22:33:44:55".into(),
            ],
            ..Default::default()
        };
        config.validate().unwrap();

        let mut duplicated = config.clone();
        duplicated
            .forward_exceptions
            .push("192.0.2.10 | if=wan0".into());
        assert!(duplicated.validate().is_err());

        let oversized = crate::ThreatFirewallConfig {
            forward_exceptions: vec!["192.0.2.10".into(); crate::MAX_THREAT_FORWARD_EXCEPTIONS + 1],
            ..Default::default()
        };
        assert!(oversized.validate().is_err());
    }

    #[test]
    fn lan_dns_validation_rejects_open_and_overlapping_configuration() {
        let valid = crate::LanDnsConfig {
            enabled: true,
            interface: "lan0".into(),
            listen_address: "192.0.2.1".into(),
            allowed_subnets: vec!["192.0.2.0/24".into()],
        };
        let networks = valid.validate().unwrap();
        assert_eq!(networks.len(), 1);
        let filter = valid.client_filter().unwrap();
        assert!(filter.allows("192.0.2.44".parse().unwrap()));
        assert!(!filter.allows("198.51.100.44".parse().unwrap()));
        assert!(!filter.allows("2001:db8::44".parse().unwrap()));

        for (field, value) in [
            ("interface", ""),
            ("listen_address", ""),
            ("allowed_subnets", ""),
        ] {
            let mut invalid = valid.clone();
            match field {
                "interface" => invalid.interface = value.into(),
                "listen_address" => invalid.listen_address = value.into(),
                _ => invalid.allowed_subnets.clear(),
            }
            assert!(invalid.validate().is_err(), "{field} must be explicit");
        }

        for bad_address in ["0.0.0.0", "127.0.0.1", "224.0.0.1", "fe80::1"] {
            let mut invalid = valid.clone();
            invalid.listen_address = bad_address.into();
            if bad_address == "fe80::1" {
                invalid.allowed_subnets = vec!["2001:db8::/64".into()];
            }
            assert!(
                invalid.validate().is_err(),
                "{bad_address} must be rejected"
            );
        }
        for bad_subnet in ["0.0.0.0/0", "192.0.2.10/24", "127.0.0.0/8", "2001:db8::/64"] {
            let mut invalid = valid.clone();
            invalid.allowed_subnets = vec![bad_subnet.into()];
            assert!(invalid.validate().is_err(), "{bad_subnet} must be rejected");
        }
        let mut overlap = valid.clone();
        overlap.allowed_subnets = vec!["192.0.2.0/25".into(), "192.0.2.64/26".into()];
        assert!(overlap.validate().is_err());
        let mut duplicate = valid.clone();
        duplicate.allowed_subnets.push("192.0.2.0/24".into());
        assert!(duplicate.validate().is_err());
        let mut bad_interface = valid.clone();
        bad_interface.interface = "bad name".into();
        assert!(bad_interface.validate().is_err());
    }
}
