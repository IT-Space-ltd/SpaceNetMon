use crate::state::{self, Actor, ErrorContextExt};
#[cfg(any(target_os = "windows", target_os = "macos"))]
use snm_core::ThreatIndicatorHit;
use snm_core::{
    FirewallBlockedConnection, FirewallDaemonStatus, FirewallForwardingConfig, FirewallInputPolicy,
    FirewallMode, FirewallRule, FirewallRuleGroup, ForwardedDeviceRule, ForwardingPolicy,
    InboundService, RuleAction, RuleDirection,
};
#[cfg(target_os = "linux")]
use snm_fw::FirewallBackend;
use std::collections::HashSet;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const CONFIG_KEY: &str = "firewall_config_v1";
const PENDING_KEY: &str = "firewall_pending_apply_v1";
const BLOCKED_HISTORY_KEY: &str = "firewall_blocked_history_v1";
const MAX_BLOCKED_HISTORY: usize = snm_core::MAX_FIREWALL_BLOCKED_HISTORY_ENTRIES;
const SAFE_APPLY_MS: u64 = 30_000;
const ONCE_KERNEL_HIT_EXPIRY_GRACE_MS: u64 = 1_000;
/// Minimum spacing between DNS-correlation-driven kernel reapplies. The
/// first changed snapshot applies synchronously; further changes inside the
/// interval stay pending for observer-driven or fallback maintenance, bounding `nft` churn.
const DNS_CORRELATION_APPLY_MIN_INTERVAL_MS: u64 = 100;

fn default_prompt_fail_open() -> bool {
    true
}

fn default_prompt_timeout_seconds() -> u32 {
    snm_core::default_prompt_timeout_seconds()
}

fn valid_prompt_timeout_seconds(seconds: u32) -> bool {
    (5..=300).contains(&seconds)
}

fn default_rule_groups() -> Vec<FirewallRuleGroup> {
    let mut groups = snm_core::builtin_firewall_rule_group_definitions();
    groups.push(FirewallRuleGroup {
        name: "User rules".into(),
        enabled: true,
        built_in: false,
        protected: false,
        note: "Default group for interactive user decisions".into(),
    });
    groups.push(FirewallRuleGroup {
        name: "Devices".into(),
        enabled: true,
        built_in: true,
        protected: false,
        note: "Default group for forwarded-device rules".into(),
    });
    groups
}

fn normalized_rule_groups(groups: Vec<FirewallRuleGroup>) -> Vec<FirewallRuleGroup> {
    let mut output = Vec::<FirewallRuleGroup>::new();
    for mut group in groups {
        group.name = group.name.trim().to_string();
        if group.name.is_empty()
            || group.name.len() > 96
            || output.iter().any(|existing| existing.name == group.name)
        {
            continue;
        }
        if let Some(builtin) = snm_core::builtin_firewall_rule_group_definitions()
            .into_iter()
            .find(|builtin| builtin.name == group.name)
        {
            group.built_in = true;
            group.protected = builtin.protected;
            if builtin.protected {
                group.enabled = true;
            }
        }
        output.push(group);
    }
    for required in default_rule_groups() {
        if let Some(existing) = output.iter_mut().find(|group| group.name == required.name) {
            existing.built_in = required.built_in;
            existing.protected = required.protected;
            if required.protected {
                existing.enabled = true;
            }
        } else {
            output.push(required);
        }
    }
    output
}

fn current_boot_id() -> String {
    #[cfg(target_os = "linux")]
    if let Ok(id) = std::fs::read_to_string("/proc/sys/kernel/random/boot_id") {
        return id.trim().to_string();
    }
    String::new()
}

fn rule_lifetime_expired(rule: &FirewallRule, now_unix_ms: u64) -> bool {
    match rule.lifetime {
        snm_core::RuleLifetime::Timed { seconds } => {
            rule.created_unix_ms
                .saturating_add(seconds.saturating_mul(1000))
                <= now_unix_ms
        }
        snm_core::RuleLifetime::Once => {
            if rule.hit_count <= rule.lifetime_hit_baseline {
                return false;
            }
            let userspace_attributed = rule.program.is_some()
                || rule.program_sha256.is_some()
                || rule.program_script.is_some()
                || rule.program_script_sha256.is_some();
            userspace_attributed
                || rule.last_hit_unix_ms == 0
                || rule
                    .last_hit_unix_ms
                    .saturating_add(ONCE_KERNEL_HIT_EXPIRY_GRACE_MS)
                    <= now_unix_ms
        }
        _ => false,
    }
}

#[cfg(target_os = "linux")]
fn until_app_exits_rule_expired(
    rule: &FirewallRule,
    process_seen: &HashSet<String>,
    process_running: &HashSet<String>,
) -> bool {
    matches!(rule.lifetime, snm_core::RuleLifetime::UntilAppExits)
        && process_seen.contains(&rule.id)
        && !process_running.contains(&rule.id)
}

fn config_with_enforceable_rules(config: &FirewallConfigState) -> FirewallConfigState {
    let mut effective = config.clone();
    let now_unix_ms = state::now_unix_ms();
    effective.rules.retain(|rule| {
        !rule_lifetime_expired(rule, now_unix_ms)
            && config
                .groups
                .iter()
                .find(|group| group.name == rule.group)
                .is_none_or(|group| group.enabled)
    });
    effective.forwarding.device_rules.retain(|rule| {
        !rule.expiry.expired(now_unix_ms)
            && config
                .groups
                .iter()
                .find(|group| group.name == rule.group)
                .is_none_or(|group| group.enabled)
    });
    effective
}

fn builtin_allow_rule(
    id: &str,
    group: &str,
    destination: Option<&str>,
    ports: &[u16],
    protocol: &str,
    note: &str,
    created_unix_ms: u64,
) -> FirewallRule {
    FirewallRule {
        id: id.into(),
        enabled: true,
        action: RuleAction::Allow,
        direction: RuleDirection::Outbound,
        remote_host: destination.map(str::to_string),
        remote_ports: ports
            .iter()
            .copied()
            .map(snm_core::PortRange::single)
            .collect(),
        protocol: Some(protocol.into()),
        lifetime: snm_core::RuleLifetime::Permanent,
        priority: snm_core::RulePriority::Normal,
        group: group.into(),
        note: note.into(),
        created_unix_ms,
        ..Default::default()
    }
}

/// Built-in connectivity rules curated from catalog service entries and
/// fixed local-network protocol endpoints. They are seeded once; users may
/// delete individual rules or disable the non-protected groups afterward.
///
/// The System updates and Time sync destinations come from the shared
/// `snm_core::builtin_service_rule_seeds` table, which names the bundled
/// catalog service entry backing each domain. The daemon cannot read the
/// catalog itself; the GUI expands the same entries to show which domains
/// each group covers, and an app-side test keeps the table aligned with the
/// catalog identifiers.
fn catalog_builtin_rules(created_unix_ms: u64) -> Vec<FirewallRule> {
    let mut rules = Vec::new();
    for seed in snm_core::builtin_service_rule_seeds(std::env::consts::OS) {
        rules.push(builtin_allow_rule(
            seed.id,
            seed.group,
            Some(seed.domain),
            seed.ports,
            seed.protocol,
            &format!(
                "Built-in catalog service destination: {}",
                seed.catalog_entry
            ),
            created_unix_ms,
        ));
    }

    for (id, destination, port, name) in [
        (
            "builtin-local-mdns-ipv4",
            "224.0.0.251",
            5353,
            "mDNS IPv4 multicast",
        ),
        (
            "builtin-local-mdns-ipv6",
            "ff02::fb",
            5353,
            "mDNS IPv6 multicast",
        ),
        (
            "builtin-local-ssdp-ipv4",
            "239.255.255.250",
            1900,
            "SSDP IPv4 multicast",
        ),
        (
            "builtin-local-ssdp-ipv6",
            "ff02::c",
            1900,
            "SSDP IPv6 multicast",
        ),
    ] {
        rules.push(builtin_allow_rule(
            id,
            "Local network",
            Some(destination),
            &[port],
            "udp",
            name,
            created_unix_ms,
        ));
    }
    rules
}

fn migrate_builtin_catalog_rules(config: &mut FirewallConfigState) -> bool {
    // Version 2 adds ports.ubuntu.com / dl.fedoraproject.org on Linux and
    // switches the seed source to the shared snm_core table.
    const SEED_VERSION: u32 = 2;
    if config.builtin_rules_seed_version >= SEED_VERSION {
        return false;
    }
    let now = state::now_unix_ms();
    for rule in catalog_builtin_rules(now) {
        // Skip ids already present, and also skip a seed whose destination
        // is already covered by an existing rule with a different id —
        // earlier seed versions used positional macOS ids such as
        // `builtin-update-apple-0`, which must not produce a duplicate rule
        // alongside the renamed seed covering the same domain.
        let already_covered = config.rules.iter().any(|existing| {
            existing.id == rule.id
                || (existing.group == rule.group
                    && existing.remote_host == rule.remote_host
                    && existing.remote_ports == rule.remote_ports
                    && existing.protocol == rule.protocol)
        });
        if !already_covered {
            config.rules.push(rule);
        }
    }
    config.builtin_rules_seed_version = SEED_VERSION;
    true
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct FirewallConfigState {
    enabled: bool,
    #[serde(default)]
    input_policy: FirewallInputPolicy,
    #[serde(default)]
    mode: FirewallMode,
    #[serde(default = "default_prompt_fail_open")]
    prompt_fail_open: bool,
    #[serde(default = "default_prompt_timeout_seconds")]
    prompt_timeout_seconds: u32,
    #[serde(default)]
    rules: Vec<FirewallRule>,
    #[serde(default = "default_rule_groups")]
    groups: Vec<FirewallRuleGroup>,
    #[serde(default = "current_boot_id")]
    boot_id: String,
    #[serde(default)]
    builtin_rules_seed_version: u32,
    #[serde(default = "snm_core::inbound_service_presets")]
    services: Vec<InboundService>,
    #[serde(default)]
    forwarding: FirewallForwardingConfig,
    #[serde(default)]
    threat_firewall: snm_core::ThreatFirewallConfig,
    #[serde(default)]
    dns_bypass: snm_core::DnsBypassConfig,
}

impl Default for FirewallConfigState {
    fn default() -> Self {
        Self {
            enabled: false,
            input_policy: FirewallInputPolicy::AllowAll,
            mode: FirewallMode::SilentAllow,
            prompt_fail_open: true,
            prompt_timeout_seconds: default_prompt_timeout_seconds(),
            rules: Vec::new(),
            groups: default_rule_groups(),
            boot_id: current_boot_id(),
            builtin_rules_seed_version: 0,
            services: snm_core::inbound_service_presets(),
            forwarding: FirewallForwardingConfig::default(),
            threat_firewall: snm_core::ThreatFirewallConfig::default(),
            dns_bypass: snm_core::DnsBypassConfig::default(),
        }
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct PersistedFirewallConfig {
    #[serde(flatten)]
    config: FirewallConfigState,
    #[serde(default)]
    kernel_counter_samples: std::collections::HashMap<String, u64>,
    #[serde(default)]
    lifetime_process_seen: HashSet<String>,
}

fn parse_persisted_firewall_config(
    text: &str,
) -> Option<(
    FirewallConfigState,
    std::collections::HashMap<String, u64>,
    HashSet<String>,
)> {
    serde_json::from_str::<PersistedFirewallConfig>(text)
        .ok()
        .map(|persisted| {
            (
                persisted.config,
                persisted.kernel_counter_samples,
                persisted.lifetime_process_seen,
            )
        })
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct PendingApply {
    previous: FirewallConfigState,
    rollback_unix_ms: u64,
}

trait FirewallExecutor: Send {
    fn apply(
        &mut self,
        config: &FirewallConfigState,
        dns_answers: &snm_core::DnsAnswerSnapshot,
        local_dns_ready: bool,
    ) -> Result<(), String>;
    fn clear(&mut self) -> Result<(), String>;
    /// Extra backend enforcement diagnostics surfaced as status warnings
    /// (for example bounded/truncated enforcement reports from the WFP
    /// backend). The platform executor overrides this where applicable.
    fn backend_warnings(&self) -> Vec<String> {
        Vec::new()
    }
    /// Newly observed numeric threat-indicator hits since the previous
    /// status drain. Linux uses its NFQUEUE worker outside this trait;
    /// Windows/macOS executors override their event/table implementations.
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    fn threat_indicator_hits(&self) -> Vec<ThreatIndicatorHit> {
        Vec::new()
    }
    /// Kernel-side per-rule hit counters keyed by the shared
    /// `firewall_rule_counter_tag` namespace (nftables counters on Linux, pf
    /// label counters on macOS). Backends without readable counters return an
    /// empty map.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn kernel_rule_counters(&self) -> Result<std::collections::HashMap<String, u64>, String> {
        Ok(std::collections::HashMap::new())
    }
    /// Read-only macOS pf enforcement evidence. Test executors and backends
    /// without pf evidence intentionally report Unknown rather than guessing.
    #[cfg(target_os = "macos")]
    fn pf_enforcement_state(&self) -> snm_core::PfEnforcementState {
        snm_core::PfEnforcementState::Unknown
    }
    /// Linux forwarding zone/top-talker kernel counters. The fake executor
    /// used by unit tests deliberately gets an explicit unavailable result
    /// rather than probing the host nftables ruleset.
    #[cfg(target_os = "linux")]
    fn forwarding_traffic(
        &self,
        _forwarding: &FirewallForwardingConfig,
    ) -> Result<snm_core::FirewallForwardingTrafficStatus, String> {
        Ok(snm_core::FirewallForwardingTrafficStatus {
            detail: "forwarding traffic counters are not implemented by this executor".into(),
            ..Default::default()
        })
    }
}

#[derive(Default)]
struct PlatformFirewallExecutor {
    #[cfg(target_os = "windows")]
    windows: snm_fw::windows::WindowsWfpFirewall,
    #[cfg(target_os = "macos")]
    macos: snm_fw::macos::MacosPfFirewall,
}

impl FirewallExecutor for PlatformFirewallExecutor {
    fn apply(
        &mut self,
        config: &FirewallConfigState,
        dns_answers: &snm_core::DnsAnswerSnapshot,
        #[cfg_attr(not(target_os = "linux"), allow(unused_variables))] local_dns_ready: bool,
    ) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        {
            let effective = config_with_enforceable_rules(config);
            let script =
                snm_fw::linux::render_nftables_script_request(snm_fw::linux::NftRenderRequest {
                    table: snm_fw::LINUX_NFT_TABLE,
                    rules: &effective.rules,
                    input_policy: config.input_policy,
                    inbound_services: &config.services,
                    prompt_fail_open: config.prompt_fail_open,
                    mode: config.mode,
                    essential_dns_upstreams: &crate::adblock::configured_essential_dns_upstreams(),
                    dns_answers: Some(dns_answers),
                    forwarding: Some(&effective.forwarding),
                    threat: Some(&config.threat_firewall),
                    dns_bypass: Some(&config.dns_bypass),
                    dns_bypass_local_dns_ready: local_dns_ready,
                })?;
            snm_fw::linux::LinuxNftablesFirewall::default().apply_script(&script)
        }
        #[cfg(target_os = "macos")]
        {
            let effective = config_with_enforceable_rules(config);
            self.macos.apply_config(
                &effective.rules,
                &config.services,
                config.input_policy,
                config.mode,
                &crate::adblock::configured_essential_dns_upstreams(),
                dns_answers,
                &effective.forwarding,
                &config.threat_firewall,
            )
        }
        #[cfg(target_os = "windows")]
        {
            let effective = config_with_enforceable_rules(config);
            self.windows.apply_config(
                &effective.rules,
                &config.services,
                config.input_policy,
                config.mode,
                &crate::adblock::configured_essential_dns_upstreams(),
                dns_answers,
                &effective.forwarding,
                &config.threat_firewall,
            )
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            let _ = config;
            Err("firewall enforcement is not implemented on this platform yet".into())
        }
    }

    fn clear(&mut self) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        return snm_fw::linux::LinuxNftablesFirewall::default().clear_all();
        #[cfg(target_os = "macos")]
        return self.macos.clear_anchor();
        #[cfg(target_os = "windows")]
        return self.windows.clear_all();
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn kernel_rule_counters(&self) -> Result<std::collections::HashMap<String, u64>, String> {
        snm_fw::linux::read_nftables_rule_counters(snm_fw::LINUX_NFT_TABLE)
    }

    #[cfg(target_os = "linux")]
    fn forwarding_traffic(
        &self,
        forwarding: &FirewallForwardingConfig,
    ) -> Result<snm_core::FirewallForwardingTrafficStatus, String> {
        snm_fw::linux::read_nftables_forwarding_traffic(snm_fw::LINUX_NFT_TABLE, forwarding)
    }

    #[cfg(target_os = "macos")]
    fn kernel_rule_counters(&self) -> Result<std::collections::HashMap<String, u64>, String> {
        self.macos.rule_label_counters()
    }

    #[cfg(target_os = "macos")]
    fn pf_enforcement_state(&self) -> snm_core::PfEnforcementState {
        self.macos.enforcement_state()
    }

    #[cfg(target_os = "macos")]
    fn threat_indicator_hits(&self) -> Vec<ThreatIndicatorHit> {
        self.macos
            .threat_indicator_hits(state::now_unix_ms())
            .unwrap_or_default()
    }

    #[cfg(target_os = "windows")]
    fn threat_indicator_hits(&self) -> Vec<ThreatIndicatorHit> {
        self.windows.threat_indicator_hits()
    }

    fn backend_warnings(&self) -> Vec<String> {
        #[cfg(target_os = "macos")]
        {
            let mut warnings = Vec::new();
            if let Some(diagnostics) = self.macos.threat_diagnostics() {
                if diagnostics.truncated_entries > 0 {
                    warnings.push(format!(
                        "macOS numeric threat enforcement renders at most {} distinct ip:port destination ports as pf tables; {} synchronized indicator(s) are stored but not firewall-enforced and remain covered by detection and the daemon DNS/TLS paths",
                        snm_fw::macos::MAX_MACOS_THREAT_IPPORT_PORTS,
                        diagnostics.truncated_entries
                    ));
                }
                for entry in &diagnostics.skipped_exceptions {
                    warnings.push(format!("routed threat exception is not enforced: {entry}"));
                }
                if diagnostics.zones_stored_unenforced > 0 {
                    warnings.push(format!(
                        "{} enabled forwarding zone(s) are stored for configuration compatibility, but pf zone traffic counters are not implemented; only the global forwarding policy is enforced",
                        diagnostics.zones_stored_unenforced
                    ));
                }
            }
            if let Some(error) = self.macos.threat_hit_error() {
                warnings.push(format!(
                    "numeric threat drops are enforced, but macOS pf per-entry hit attribution is temporarily unavailable: {error}"
                ));
            }
            warnings
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        return Vec::new();
        #[cfg(target_os = "windows")]
        {
            let mut warnings = Vec::new();
            if let Some(diagnostics) = self.windows.threat_diagnostics() {
                if diagnostics.truncated_entries > 0 {
                    warnings.push(format!(
                        "Windows WFP numeric threat enforcement is bounded to {} aggregated entries per apply; {} synchronized indicator(s) are stored but not firewall-enforced and remain covered by detection and the daemon DNS/TLS paths",
                        snm_fw::windows_plan::MAX_WINDOWS_THREAT_INDICATORS,
                        diagnostics.truncated_entries
                    ));
                }
                for entry in &diagnostics.skipped_exceptions {
                    warnings.push(format!("routed threat exception is not enforced: {entry}"));
                }
                for entry in &diagnostics.dropped_filters {
                    warnings.push(format!("planned WFP filter was not installed: {entry}"));
                }
            }
            warnings.extend(self.windows.rule_warnings().iter().cloned());
            warnings.extend(self.windows.net_event_attribution_warnings());
            warnings
        }
    }
}

fn firewall_backend_name() -> &'static str {
    if cfg!(target_os = "linux") {
        "linux-nftables"
    } else if cfg!(target_os = "macos") {
        "macos-pf"
    } else if cfg!(target_os = "windows") {
        "windows-wfp"
    } else {
        "unsupported"
    }
}

fn firewall_rule_ports(rule: &FirewallRule) -> Vec<snm_core::PortRange> {
    let mut ports = rule.remote_ports.clone();
    if let Some(port) = rule.remote_port
        && !ports
            .iter()
            .any(|range| range.start == port && range.end == port)
    {
        ports.push(snm_core::PortRange::single(port));
    }
    ports
}

fn firewall_match_signature(rule: &FirewallRule) -> String {
    format!(
        "{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}",
        rule.direction,
        rule.program,
        rule.remote_host,
        firewall_rule_ports(rule),
        rule.protocol.as_deref().unwrap_or("any"),
        rule.user,
        rule.interface
    )
}

fn firewall_directions_overlap(a: RuleDirection, b: RuleDirection) -> bool {
    a == b || a == RuleDirection::Both || b == RuleDirection::Both
}

fn firewall_optional_text_covers(outer: Option<&str>, inner: Option<&str>) -> bool {
    outer.is_none() || outer == inner
}

fn firewall_ports_cover(outer: &[snm_core::PortRange], inner: &[snm_core::PortRange]) -> bool {
    outer.is_empty()
        || (!inner.is_empty()
            && inner.iter().all(|inner_range| {
                outer.iter().any(|outer_range| {
                    inner_range.start >= outer_range.start && inner_range.end <= outer_range.end
                })
            }))
}

fn firewall_rule_covers(outer: &FirewallRule, inner: &FirewallRule) -> bool {
    firewall_directions_overlap(outer.direction, inner.direction)
        && outer.program == inner.program
        && firewall_optional_text_covers(outer.remote_host.as_deref(), inner.remote_host.as_deref())
        && firewall_optional_text_covers(outer.protocol.as_deref(), inner.protocol.as_deref())
        && firewall_optional_text_covers(outer.user.as_deref(), inner.user.as_deref())
        && firewall_optional_text_covers(outer.interface.as_deref(), inner.interface.as_deref())
        && firewall_ports_cover(&firewall_rule_ports(outer), &firewall_rule_ports(inner))
}

#[cfg(target_os = "linux")]
fn firewall_coexistence_warnings() -> Vec<String> {
    let mut warnings = Vec::new();
    for (program, label) in [
        ("ufw", "ufw"),
        ("firewall-cmd", "firewalld"),
        ("docker", "Docker"),
    ] {
        let present = std::process::Command::new(program)
            .arg("--version")
            .output()
            .is_ok_and(|output| output.status.success());
        if present {
            warnings.push(format!(
                "{label} is installed; its rules are separate and remain authoritative"
            ));
        }
    }
    if let Ok(output) = std::process::Command::new("nft")
        .arg("list tables")
        .output()
        && output.status.success()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        let tables = text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.contains("inet spacenetmon"))
            .take(6)
            .map(str::to_string)
            .collect::<Vec<_>>();
        if !tables.is_empty() {
            warnings.push(format!(
                "other nftables tables are present ({}); they are shown as external context and are never modified. A drop there stays final even when SpaceNetMon allows traffic",
                tables.join(", ")
            ));
        }
    }
    warnings
}

#[cfg(not(target_os = "linux"))]
fn firewall_coexistence_warnings() -> Vec<String> {
    Vec::new()
}

fn ordered_enabled_rules(rules: &[FirewallRule]) -> Vec<&FirewallRule> {
    rules
        .iter()
        .filter(|rule| rule.enabled && rule.priority == snm_core::RulePriority::High)
        .chain(
            rules
                .iter()
                .filter(|rule| rule.enabled && rule.priority != snm_core::RulePriority::High),
        )
        .collect()
}

fn firewall_rule_warnings(rules: &[FirewallRule]) -> Vec<String> {
    let ordered = ordered_enabled_rules(rules);
    let mut warnings = Vec::new();
    for (index, inner) in ordered.iter().enumerate() {
        for outer in &ordered[..index] {
            if outer != inner && firewall_rule_covers(outer, inner) {
                warnings.push(format!(
                    "rule {:?} is shadowed by earlier broader rule {:?}",
                    inner.id, outer.id
                ));
                break;
            }
        }
    }
    warnings
}

/// Linux advisory notes for routed threat-exception identity pins, mirroring
/// the forwarded-TLS-device advisory model: unpinned entries are source-
/// address scope only (spoofable on a shared segment), `if=` pins match
/// nothing while the interface is absent, and a `mac=` pin on a multi-host
/// network matches only the immediate link-layer sender. These surface
/// misconfiguration risk without changing enforcement.
#[cfg(target_os = "linux")]
fn routed_threat_exception_notes(exceptions: &[String]) -> Vec<String> {
    let mut notes = Vec::new();
    let mut unpinned = 0_usize;
    for value in exceptions {
        let Ok(entry) = snm_core::parse_threat_forward_exception(value) else {
            continue;
        };
        if entry.interface.is_none() && entry.mac.is_none() {
            unpinned += 1;
        }
        if let Some(interface) = &entry.interface
            && !std::path::Path::new("/sys/class/net")
                .join(interface)
                .exists()
        {
            notes.push(format!(
                "routed threat exception {value:?} pins interface {interface:?}, which does not currently exist; the entry matches nothing until the interface appears"
            ));
        }
        if entry.mac.is_some() && entry.network.prefix_len() != entry.network.max_prefix_len() {
            notes.push(format!(
                "routed threat exception network {} pins an on-link MAC; this matches the immediate link-layer sender (the last-hop router for routed traffic), not each device behind it",
                entry.network
            ));
        }
    }
    if unpinned > 0 {
        notes.push(format!(
            "{unpinned} routed threat exception(s) have no `if=`/`mac=` pin and are source-address scope only — not spoof-proof device identity"
        ));
    }
    notes
}

fn blocked_history_key(event: &FirewallBlockedConnection) -> String {
    format!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        event.direction,
        event.source,
        event.source_port.unwrap_or(0),
        event.process_path.as_deref().unwrap_or(&event.process_name),
        event.destination,
        event.destination_port.unwrap_or(0),
        event.protocol,
        event.reason,
        event.decision_source,
        event.decision_kind,
        event.decision_subject,
        event.decision_rule_action,
        event.decision_rule_group
    )
}

fn append_blocked_history(
    history: &mut Vec<FirewallBlockedConnection>,
    events: Vec<FirewallBlockedConnection>,
) {
    for event in events {
        let key = blocked_history_key(&event);
        if let Some(index) = history
            .iter()
            .position(|existing| blocked_history_key(existing) == key)
        {
            let mut existing = history.remove(index);
            existing.count = existing.count.saturating_add(event.count);
            existing.time_unix_ms = existing.time_unix_ms.max(event.time_unix_ms);
            history.insert(0, existing);
        } else {
            history.insert(0, event);
        }
    }
    history.truncate(MAX_BLOCKED_HISTORY);
}

fn load_blocked_history() -> Vec<FirewallBlockedConnection> {
    state::read_setting(BLOCKED_HISTORY_KEY)
        .ok()
        .flatten()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

#[cfg(target_os = "linux")]
const MAX_KNOWN_FORWARDED_DEVICES: usize = 4096;
#[cfg(target_os = "linux")]
const MAX_PENDING_FORWARDED_DEVICE_EVENTS: usize = 128;
const MAX_PENDING_FORWARDED_DEVICE_RULE_EVENTS: usize = 128;

pub struct FirewallManager {
    config: FirewallConfigState,
    pending: Option<PendingApply>,
    active: bool,
    last_error: String,
    blocked_history: Mutex<Vec<FirewallBlockedConnection>>,
    rollback_count: u64,
    dns_answers: snm_core::DnsAnswerSnapshot,
    dns_answer_revision: u64,
    dns_apply_pending: bool,
    dns_apply_not_before_unix_ms: u64,
    /// Runtime gate (never persisted): true only while the daemon resolver is
    /// bound on loopback *and* system DNS was verified to point at it. The
    /// port-53/853 DNS-bypass rejects render only in that state so an enabled
    /// setting can never lock out client DNS. `DaemonState` drives it from
    /// resolver/probe state.
    local_dns_ready: bool,
    other_ruleset: String,
    other_ruleset_scanned_at: Option<Instant>,
    external_firewall: snm_core::ExternalFirewallReport,
    forwarding_traffic: snm_core::FirewallForwardingTrafficStatus,
    #[cfg(target_os = "linux")]
    forwarding_traffic_scanned_at: Option<Instant>,
    /// A ruleset application resets the kernel accounting objects. While this
    /// is set, ticks use the shorter post-apply floor (still at least five
    /// seconds between reads in production) instead of waiting for the normal
    /// ten-second periodic scan.
    #[cfg(target_os = "linux")]
    forwarding_traffic_refresh_requested: bool,
    /// Daemon-lifetime inventory of forwarded device keys already used as the
    /// notification baseline. Keys deliberately remain known for the daemon
    /// lifetime even after they expire from the kernel dynamic sets; this
    /// avoids repeat notification bursts for intermittently quiet devices.
    #[cfg(target_os = "linux")]
    known_forwarded_devices: HashSet<String>,
    #[cfg(target_os = "linux")]
    forwarded_devices_initialized: bool,
    #[cfg(target_os = "linux")]
    new_forwarded_devices: Mutex<Vec<snm_core::ForwardedDeviceObservation>>,
    forwarded_device_rule_events: Mutex<Vec<String>>,
    #[cfg(target_os = "linux")]
    forwarded_device_sets_scanned_at: Option<Instant>,
    #[cfg(target_os = "linux")]
    forwarded_device_set_elements:
        std::collections::BTreeMap<String, std::collections::BTreeSet<std::net::IpAddr>>,
    #[cfg(target_os = "linux")]
    forwarded_device_set_error: Option<String>,
    #[cfg(target_os = "linux")]
    forwarded_device_interface_warnings: Vec<String>,
    /// Latest read-only pf enforcement evidence. `None` means disabled or not
    /// yet checked; the macOS slow maintenance tick refreshes it without any
    /// additional thread or timer.
    #[cfg(target_os = "macos")]
    pf_enforcement: Option<snm_core::PfEnforcementStatus>,
    #[cfg(target_os = "macos")]
    pf_anchor_repair_rate_limit: snm_fw::macos::PfAnchorRepairRateLimit,
    #[cfg(target_os = "macos")]
    pf_anchor_repair_clock_start: Instant,
    executor: Box<dyn FirewallExecutor>,
    #[cfg(target_os = "linux")]
    engine_support: bool,
    #[cfg(target_os = "linux")]
    prompt_engine: Option<crate::firewall_prompt::FirewallPromptEngine>,
    #[cfg(target_os = "linux")]
    block_log_engine: Option<crate::firewall_prompt::FirewallBlockLogEngine>,
    #[cfg(target_os = "linux")]
    inbound_block_log_engine: Option<crate::firewall_prompt::FirewallBlockLogEngine>,
    #[cfg(target_os = "linux")]
    threat_hit_engine: Option<crate::threat_hits::ThreatHitEngine>,
    #[cfg(target_os = "linux")]
    threat_hit_error: Option<String>,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    kernel_counter_samples: std::collections::HashMap<String, u64>,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    kernel_counter_scanned_at: Option<Instant>,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    kernel_counter_persisted_at: Option<Instant>,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    kernel_counter_error: Option<String>,
    #[cfg(target_os = "linux")]
    lifetime_process_seen: HashSet<String>,
    #[cfg(target_os = "linux")]
    lifetime_process_running: HashSet<String>,
    #[cfg(target_os = "linux")]
    lifetime_process_scanned_at: Option<Instant>,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, PartialEq, Eq)]
struct LinuxNeighborEntry {
    address: std::net::IpAddr,
    interface: String,
    mac: String,
    state: String,
}

#[cfg(target_os = "linux")]
fn parse_linux_neighbour_output(input: &str) -> Vec<LinuxNeighborEntry> {
    let mut entries = Vec::new();
    for line in input.lines().take(8192) {
        let tokens = line.split_whitespace().collect::<Vec<_>>();
        if tokens.len() < 5 {
            continue;
        }
        let Ok(address) = tokens[0].parse::<std::net::IpAddr>() else {
            continue;
        };
        let interface = tokens
            .windows(2)
            .find(|pair| pair[0] == "dev")
            .map(|pair| pair[1].to_string());
        let mac = tokens
            .windows(2)
            .find(|pair| pair[0] == "lladdr")
            .map(|pair| pair[1].to_string());
        let (Some(interface), Some(mac)) = (interface, mac) else {
            continue;
        };
        let Ok(mac) = snm_core::normalize_forwarded_device_mac(&mac) else {
            continue;
        };
        let state = tokens
            .last()
            .copied()
            .unwrap_or_default()
            .to_ascii_uppercase();
        if matches!(state.as_str(), "FAILED" | "INCOMPLETE") {
            continue;
        }
        entries.push(LinuxNeighborEntry {
            address,
            interface,
            mac,
            state,
        });
    }
    entries
}

#[cfg(target_os = "linux")]
fn read_linux_neighbour_table() -> Result<Vec<LinuxNeighborEntry>, String> {
    let output = std::process::Command::new("ip")
        .args(["neigh", "show"])
        .output()
        .err_context("cannot run ip neigh show")?;
    if !output.status.success() {
        return Err(format!(
            "ip neigh show failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(parse_linux_neighbour_output(&String::from_utf8_lossy(
        &output.stdout,
    )))
}

#[cfg(target_os = "linux")]
fn forwarded_device_rule_interfaces(
    rule: &ForwardedDeviceRule,
    zones: &[snm_core::ForwardingZone],
) -> HashSet<String> {
    if let Some(interface) = &rule.interface {
        return HashSet::from([interface.clone()]);
    }
    if let Some(zone_id) = &rule.zone_id {
        return zones
            .iter()
            .find(|zone| &zone.id == zone_id)
            .map(|zone| zone.interfaces.iter().cloned().collect())
            .unwrap_or_default();
    }
    HashSet::new()
}

#[cfg(target_os = "linux")]
fn desired_forwarded_device_address_sets(
    rules: &[ForwardedDeviceRule],
    zones: &[snm_core::ForwardingZone],
    neighbours: &[LinuxNeighborEntry],
) -> std::collections::BTreeMap<String, std::collections::BTreeSet<std::net::IpAddr>> {
    let mut desired = std::collections::BTreeMap::new();
    for rule in rules.iter().filter(|rule| rule.needs_device_address_set()) {
        let Some(mac) = rule.device_mac.as_deref() else {
            continue;
        };
        let interfaces = forwarded_device_rule_interfaces(rule, zones);
        for ipv6 in [false, true] {
            let set_name = snm_fw::linux::forwarded_device_address_set_name(&rule.id, ipv6);
            let addresses = neighbours
                .iter()
                .filter(|entry| {
                    entry.mac == mac
                        && entry.address.is_ipv6() == ipv6
                        && (interfaces.is_empty() || interfaces.contains(&entry.interface))
                })
                .map(|entry| entry.address)
                .collect::<std::collections::BTreeSet<_>>();
            desired.insert(set_name, addresses);
        }
    }
    desired
}

fn forwarding_detected() -> bool {
    #[cfg(target_os = "linux")]
    {
        for path in [
            "/proc/sys/net/ipv4/conf/all/forwarding",
            "/proc/sys/net/ipv6/conf/all/forwarding",
        ] {
            if std::fs::read_to_string(path)
                .map(|value| value.trim() == "1")
                .unwrap_or(false)
            {
                return true;
            }
        }
        false
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("sysctl")
            .args(["-n", "net.inet.ip.forwarding"])
            .output()
            .is_ok_and(|output| {
                output.status.success() && String::from_utf8_lossy(&output.stdout).trim() == "1"
            })
    }
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::Foundation::ERROR_SUCCESS;
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            FreeMibTable, GetIpInterfaceTable, MIB_IPINTERFACE_TABLE,
        };
        use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;
        use windows_sys::Win32::System::Registry::{
            HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, RegCloseKey, RegOpenKeyExW,
            RegQueryValueExW,
        };
        use windows_sys::Win32::System::Services::{
            CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus,
            SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS,
        };

        fn wide(text: &str) -> Vec<u16> {
            text.encode_utf16().chain(std::iter::once(0)).collect()
        }

        // Per-interface forwarding is the authoritative modern netsh state;
        // the registry DWORD and SharedAccess service cover classic RRAS and
        // Internet Connection Sharing configurations. Detection is read-only
        // and never enables routing itself.
        fn any_ip_interface_forwarding_enabled() -> bool {
            let mut table: *mut MIB_IPINTERFACE_TABLE = std::ptr::null_mut();
            let result = unsafe { GetIpInterfaceTable(AF_UNSPEC, &mut table) };
            if result != ERROR_SUCCESS || table.is_null() {
                return false;
            }
            let enabled = unsafe {
                let count = (*table).NumEntries as usize;
                let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), count);
                rows.iter().any(|row| row.ForwardingEnabled != 0)
            };
            unsafe {
                FreeMibTable(table.cast());
            }
            enabled
        }

        fn ip_router_registry_enabled() -> bool {
            let path = wide("SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters");
            let value_name = wide("IPEnableRouter");
            let mut key: HKEY = std::ptr::null_mut();
            let opened =
                unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.as_ptr(), 0, KEY_READ, &mut key) };
            if opened != ERROR_SUCCESS {
                return false;
            }
            let mut value = 0_u32;
            let mut value_type = 0_u32;
            let mut value_len = std::mem::size_of::<u32>() as u32;
            let queried = unsafe {
                RegQueryValueExW(
                    key,
                    value_name.as_ptr(),
                    std::ptr::null(),
                    &mut value_type,
                    (&mut value as *mut u32).cast::<u8>(),
                    &mut value_len,
                )
            };
            unsafe {
                let _ = RegCloseKey(key);
            }
            queried == ERROR_SUCCESS && value_type == REG_DWORD && value != 0
        }

        fn shared_access_service_running() -> bool {
            let service_name = wide("SharedAccess");
            let manager =
                unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
            if manager.is_null() {
                return false;
            }
            let service =
                unsafe { OpenServiceW(manager, service_name.as_ptr(), SERVICE_QUERY_STATUS) };
            if service.is_null() {
                unsafe {
                    let _ = CloseServiceHandle(manager);
                }
                return false;
            }
            let mut status = SERVICE_STATUS::default();
            let running = unsafe { QueryServiceStatus(service, &mut status) } != 0
                && status.dwCurrentState == SERVICE_RUNNING;
            unsafe {
                let _ = CloseServiceHandle(service);
                let _ = CloseServiceHandle(manager);
            }
            running
        }

        any_ip_interface_forwarding_enabled()
            || ip_router_registry_enabled()
            || shared_access_service_running()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        false
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn firewall_rule_program_scoped(rule: &FirewallRule) -> bool {
    rule.program.is_some()
        || rule.program_sha256.is_some()
        || rule.program_script.is_some()
        || rule.program_script_sha256.is_some()
}

#[cfg(target_os = "linux")]
fn record_firewall_rule_hit_parts(
    config: &mut FirewallConfigState,
    rule_id: &str,
    count: u64,
    time_unix_ms: u64,
) -> bool {
    let Some(rule) = config.rules.iter_mut().find(|rule| rule.id == rule_id) else {
        return false;
    };
    rule.hit_count = rule.hit_count.saturating_add(count.max(1));
    rule.last_hit_unix_ms = rule.last_hit_unix_ms.max(time_unix_ms);
    true
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn merge_kernel_counter_samples(
    config: &mut FirewallConfigState,
    samples: &mut std::collections::HashMap<String, u64>,
    counters: &std::collections::HashMap<String, u64>,
    now_unix_ms: u64,
) -> bool {
    let mut changed = false;
    let mut live_ids = std::collections::HashSet::new();
    for rule in &mut config.rules {
        if firewall_rule_program_scoped(rule) {
            continue;
        }
        live_ids.insert(rule.id.clone());
        let tag = snm_fw::linux::firewall_rule_counter_tag(&rule.id);
        let raw = counters.get(&tag).copied().unwrap_or(0);
        let previous = samples.get(&rule.id).copied().unwrap_or(0);
        let delta = raw.checked_sub(previous).unwrap_or(raw);
        samples.insert(rule.id.clone(), raw);
        if delta > 0 {
            rule.hit_count = rule.hit_count.saturating_add(delta);
            rule.last_hit_unix_ms = rule.last_hit_unix_ms.max(now_unix_ms);
            changed = true;
        }
    }
    for rule in &mut config.forwarding.device_rules {
        let sample_key = format!("forwarded-device:{}", rule.id);
        live_ids.insert(sample_key.clone());
        let tag = snm_fw::linux::forwarded_device_rule_counter_tag(&rule.id);
        let raw = counters.get(&tag).copied().unwrap_or(0);
        let previous = samples.get(&sample_key).copied().unwrap_or(0);
        let delta = raw.checked_sub(previous).unwrap_or(raw);
        samples.insert(sample_key, raw);
        if delta > 0 {
            rule.hit_count = rule.hit_count.saturating_add(delta);
            rule.last_hit_unix_ms = rule.last_hit_unix_ms.max(now_unix_ms);
            changed = true;
        }
    }
    samples.retain(|rule_id, _| live_ids.contains(rule_id));
    changed
}

fn preserve_monotonic_hit_metadata(existing: &[FirewallRule], rules: &mut [FirewallRule]) {
    let previous = existing
        .iter()
        .map(|rule| (rule.id.as_str(), (rule.hit_count, rule.last_hit_unix_ms)))
        .collect::<std::collections::HashMap<_, _>>();
    for rule in rules {
        if let Some((hit_count, last_hit_unix_ms)) = previous.get(rule.id.as_str()) {
            rule.hit_count = rule.hit_count.max(*hit_count);
            rule.last_hit_unix_ms = rule.last_hit_unix_ms.max(*last_hit_unix_ms);
        }
    }
}

fn preserve_monotonic_forwarded_device_hit_metadata(
    existing: &[ForwardedDeviceRule],
    rules: &mut [ForwardedDeviceRule],
) {
    let previous = existing
        .iter()
        .map(|rule| (rule.id.as_str(), (rule.hit_count, rule.last_hit_unix_ms)))
        .collect::<std::collections::HashMap<_, _>>();
    for rule in rules {
        if let Some((hit_count, last_hit_unix_ms)) = previous.get(rule.id.as_str()) {
            rule.hit_count = rule.hit_count.max(*hit_count);
            rule.last_hit_unix_ms = rule.last_hit_unix_ms.max(*last_hit_unix_ms);
        }
    }
}

#[cfg(target_os = "linux")]
fn same_until_app_identity(a: &FirewallRule, b: &FirewallRule) -> bool {
    matches!(a.lifetime, snm_core::RuleLifetime::UntilAppExits)
        && matches!(b.lifetime, snm_core::RuleLifetime::UntilAppExits)
        && a.program == b.program
        && a.program_sha256 == b.program_sha256
        && a.program_script == b.program_script
        && a.program_script_sha256 == b.program_script_sha256
}

#[cfg(target_os = "linux")]
fn reset_until_app_tracking_for_changed_rules(
    previous: &[FirewallRule],
    next: &[FirewallRule],
    process_seen: &mut HashSet<String>,
    process_running: &mut HashSet<String>,
) {
    for rule in next {
        if !matches!(rule.lifetime, snm_core::RuleLifetime::UntilAppExits) {
            continue;
        }
        let unchanged = previous
            .iter()
            .find(|existing| existing.id == rule.id)
            .is_some_and(|existing| same_until_app_identity(existing, rule));
        if !unchanged {
            process_seen.remove(&rule.id);
            process_running.remove(&rule.id);
        }
    }
}

fn prepare_lifetime_hit_baselines(previous: &[FirewallRule], rules: &mut [FirewallRule]) {
    for rule in rules {
        if matches!(
            rule.lifetime,
            snm_core::RuleLifetime::Once | snm_core::RuleLifetime::UntilAppExits
        ) {
            if let Some(existing) = previous
                .iter()
                .find(|existing| existing.id == rule.id && existing.lifetime == rule.lifetime)
            {
                rule.lifetime_hit_baseline = existing.lifetime_hit_baseline;
            } else {
                rule.lifetime_hit_baseline = rule.hit_count;
            }
        } else {
            rule.lifetime_hit_baseline = 0;
        }
    }
}

fn rollback_config_preserving_hit_metadata(
    current: &FirewallConfigState,
    mut rollback: FirewallConfigState,
) -> FirewallConfigState {
    preserve_monotonic_hit_metadata(&current.rules, &mut rollback.rules);
    preserve_monotonic_forwarded_device_hit_metadata(
        &current.forwarding.device_rules,
        &mut rollback.forwarding.device_rules,
    );
    rollback
}

fn forwarded_device_rule_change_events(
    previous: &[ForwardedDeviceRule],
    next: &[ForwardedDeviceRule],
) -> Vec<String> {
    fn comparable(rule: &ForwardedDeviceRule) -> ForwardedDeviceRule {
        let mut rule = rule.clone();
        rule.hit_count = 0;
        rule.last_hit_unix_ms = 0;
        rule
    }

    let mut events = Vec::new();
    for rule in next {
        match previous.iter().find(|existing| existing.id == rule.id) {
            None => events.push(format!(
                "Forwarded-device rule \"{}\" ({}) was created",
                rule.label, rule.id
            )),
            Some(existing) if comparable(existing) != comparable(rule) => events.push(format!(
                "Forwarded-device rule \"{}\" ({}) was changed",
                rule.label, rule.id
            )),
            _ => {}
        }
    }
    for rule in previous {
        if !next.iter().any(|existing| existing.id == rule.id) {
            events.push(format!(
                "Forwarded-device rule \"{}\" ({}) was deleted",
                rule.label, rule.id
            ));
        }
    }
    if events.is_empty()
        && previous
            .iter()
            .map(|rule| rule.id.as_str())
            .ne(next.iter().map(|rule| rule.id.as_str()))
    {
        events.push("Forwarded-device rule order was changed".into());
    }
    events.truncate(16);
    events
}

fn queue_forwarded_device_rule_events(
    pending: &Mutex<Vec<String>>,
    events: impl IntoIterator<Item = String>,
) {
    if let Ok(mut pending) = pending.lock() {
        for event in events {
            if pending.len() < MAX_PENDING_FORWARDED_DEVICE_RULE_EVENTS {
                pending.push(event);
            }
        }
    }
}

impl FirewallManager {
    pub fn load() -> Self {
        Self::load_with_executor(Box::new(PlatformFirewallExecutor::default()))
    }

    fn load_with_executor(executor: Box<dyn FirewallExecutor>) -> Self {
        Self::load_with_executor_and_engine_support(executor, true)
    }

    fn load_with_executor_and_engine_support(
        executor: Box<dyn FirewallExecutor>,
        #[cfg(target_os = "linux")] engine_support: bool,
        #[cfg(not(target_os = "linux"))] _engine_support: bool,
    ) -> Self {
        let (mut config, persisted_kernel_counter_samples, persisted_lifetime_process_seen) =
            state::read_setting(CONFIG_KEY)
                .ok()
                .flatten()
                .and_then(|text| parse_persisted_firewall_config(&text))
                .unwrap_or_default();
        #[cfg(target_os = "macos")]
        let _ = persisted_lifetime_process_seen;
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let _ = (
            persisted_kernel_counter_samples,
            persisted_lifetime_process_seen,
        );
        config.groups = normalized_rule_groups(config.groups);
        let builtin_rules_changed = migrate_builtin_catalog_rules(&mut config);
        let boot_id = current_boot_id();
        if !boot_id.is_empty() && config.boot_id != boot_id {
            config
                .rules
                .retain(|rule| !matches!(rule.lifetime, snm_core::RuleLifetime::UntilReboot));
            config.forwarding.device_rules.retain(|rule| {
                !matches!(
                    rule.expiry,
                    snm_core::ForwardedDeviceRuleExpiry::UntilReboot
                )
            });
            config.boot_id = boot_id;
        }
        let pending = state::read_setting(PENDING_KEY)
            .ok()
            .flatten()
            .and_then(|text| serde_json::from_str(&text).ok());
        let mut manager = Self {
            config,
            pending,
            active: false,
            last_error: String::new(),
            blocked_history: Mutex::new(load_blocked_history()),
            rollback_count: 0,
            dns_answers: snm_core::DnsAnswerSnapshot::new(),
            dns_answer_revision: 0,
            dns_apply_pending: false,
            dns_apply_not_before_unix_ms: 0,
            local_dns_ready: false,
            other_ruleset: String::new(),
            other_ruleset_scanned_at: None,
            external_firewall: snm_core::ExternalFirewallReport::default(),
            forwarding_traffic: snm_core::FirewallForwardingTrafficStatus::default(),
            #[cfg(target_os = "linux")]
            forwarding_traffic_scanned_at: None,
            #[cfg(target_os = "linux")]
            forwarding_traffic_refresh_requested: false,
            #[cfg(target_os = "linux")]
            known_forwarded_devices: HashSet::new(),
            #[cfg(target_os = "linux")]
            forwarded_devices_initialized: false,
            #[cfg(target_os = "linux")]
            new_forwarded_devices: Mutex::new(Vec::new()),
            forwarded_device_rule_events: Mutex::new(Vec::new()),
            #[cfg(target_os = "linux")]
            forwarded_device_sets_scanned_at: None,
            #[cfg(target_os = "linux")]
            forwarded_device_set_elements: std::collections::BTreeMap::new(),
            #[cfg(target_os = "linux")]
            forwarded_device_set_error: None,
            #[cfg(target_os = "linux")]
            forwarded_device_interface_warnings: Vec::new(),
            #[cfg(target_os = "macos")]
            pf_enforcement: None,
            #[cfg(target_os = "macos")]
            pf_anchor_repair_rate_limit: snm_fw::macos::PfAnchorRepairRateLimit::default(),
            #[cfg(target_os = "macos")]
            pf_anchor_repair_clock_start: Instant::now(),
            executor,
            #[cfg(target_os = "linux")]
            engine_support,
            #[cfg(target_os = "linux")]
            prompt_engine: None,
            #[cfg(target_os = "linux")]
            block_log_engine: None,
            #[cfg(target_os = "linux")]
            inbound_block_log_engine: None,
            #[cfg(target_os = "linux")]
            threat_hit_engine: None,
            #[cfg(target_os = "linux")]
            threat_hit_error: None,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            kernel_counter_samples: persisted_kernel_counter_samples,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            kernel_counter_scanned_at: None,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            kernel_counter_persisted_at: None,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            kernel_counter_error: None,
            #[cfg(target_os = "linux")]
            lifetime_process_seen: persisted_lifetime_process_seen,
            #[cfg(target_os = "linux")]
            lifetime_process_running: HashSet::new(),
            #[cfg(target_os = "linux")]
            lifetime_process_scanned_at: None,
        };
        #[cfg(not(target_os = "linux"))]
        {
            manager.forwarding_traffic.detail = "forwarding traffic counters and forwarded-device top talkers are not implemented on this backend; Linux reads kernel nftables counters without copying packets to userspace".into();
        }
        if builtin_rules_changed && let Err(e) = manager.persist() {
            eprintln!("spacenetmond: could not persist built-in firewall rules: {e}");
        }
        if manager.config.enabled
            && let Err(e) = manager.apply_current()
        {
            manager.last_error = e;
        }
        manager.tick();
        manager
    }

    fn validate(config: &FirewallConfigState) -> Result<(), String> {
        let mut ids = std::collections::HashSet::new();
        for rule in &config.rules {
            if rule.id.trim().is_empty() || rule.id.len() > 96 || !ids.insert(rule.id.clone()) {
                return Err(format!(
                    "invalid or duplicate firewall rule id {:?}",
                    rule.id
                ));
            }
        }
        let mut match_signatures = std::collections::HashMap::new();
        for rule in config.rules.iter().filter(|rule| rule.enabled) {
            let signature = firewall_match_signature(rule);
            if let Some(previous) = match_signatures.insert(signature, rule.id.clone()) {
                return Err(format!(
                    "duplicate or conflicting firewall rule match between {previous:?} and {:?}",
                    rule.id
                ));
            }
        }
        let mut service_ids = std::collections::HashSet::new();
        for service in &config.services {
            if service.id.trim().is_empty() || !service_ids.insert(service.id.clone()) {
                return Err(format!(
                    "invalid or duplicate inbound service id {:?}",
                    service.id
                ));
            }
        }
        let mut group_names = std::collections::HashSet::new();
        for group in &config.groups {
            if group.name.trim().is_empty()
                || group.name.len() > 96
                || !group_names.insert(group.name.clone())
            {
                return Err(format!(
                    "invalid or duplicate firewall rule group {:?}",
                    group.name
                ));
            }
            if group.protected && !group.enabled {
                return Err(format!(
                    "protected firewall rule group {:?} cannot be disabled",
                    group.name
                ));
            }
        }
        if !valid_prompt_timeout_seconds(config.prompt_timeout_seconds) {
            return Err(format!(
                "firewall prompt timeout must be 5-300 seconds, got {}",
                config.prompt_timeout_seconds
            ));
        }
        for rule in &config.rules {
            if let Some(program) = rule.program.as_deref()
                && (program.is_empty()
                    || program.len() > 4096
                    || program.bytes().any(|byte| byte < 0x20))
            {
                return Err(format!(
                    "invalid executable path in firewall rule {:?}",
                    rule.id
                ));
            }
            if let Some(hash) = rule.program_sha256.as_deref() {
                if hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    return Err(format!(
                        "invalid executable SHA-256 pin in firewall rule {:?}",
                        rule.id
                    ));
                }
                if rule.program.is_none() {
                    return Err(format!(
                        "firewall rule {:?} has an executable hash without an executable path",
                        rule.id
                    ));
                }
            }
            if let Some(script) = rule.program_script.as_deref() {
                if script.is_empty()
                    || script.len() > 4096
                    || script.bytes().any(|byte| byte < 0x20)
                {
                    return Err(format!(
                        "invalid interpreter script path in firewall rule {:?}",
                        rule.id
                    ));
                }
                if rule.program.is_none() {
                    return Err(format!(
                        "firewall rule {:?} has a script identity without an interpreter path",
                        rule.id
                    ));
                }
            }
            if let Some(hash) = rule.program_script_sha256.as_deref() {
                if hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    return Err(format!(
                        "invalid interpreter script SHA-256 pin in firewall rule {:?}",
                        rule.id
                    ));
                }
                if rule.program_script.is_none() {
                    return Err(format!(
                        "firewall rule {:?} has a script hash without a script path",
                        rule.id
                    ));
                }
            }
        }
        #[cfg(target_os = "linux")]
        for rule in &config.rules {
            if matches!(rule.lifetime, snm_core::RuleLifetime::UntilAppExits)
                && !firewall_rule_program_scoped(rule)
            {
                return Err(format!(
                    "until-app-exits firewall rule {:?} requires an exact application executable or script pin",
                    rule.id
                ));
            }
        }
        #[cfg(target_os = "macos")]
        for rule in &config.rules {
            if matches!(rule.lifetime, snm_core::RuleLifetime::UntilAppExits) {
                return Err(
                    "until-app-exits firewall rule lifetimes need per-process tracking that is implemented only on Linux"
                        .into(),
                );
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        for rule in &config.rules {
            if matches!(
                rule.lifetime,
                snm_core::RuleLifetime::Once | snm_core::RuleLifetime::UntilAppExits
            ) {
                return Err(
                    "once and until-app-exits firewall rule lifetimes are currently implemented only on Linux"
                        .into(),
                );
            }
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let mut counter_tags = std::collections::HashMap::new();
            for rule in config
                .rules
                .iter()
                .filter(|rule| rule.enabled && !firewall_rule_program_scoped(rule))
            {
                let tag = snm_fw::linux::firewall_rule_counter_tag(&rule.id);
                if let Some(previous) = counter_tags.insert(tag, format!("host:{}", rule.id))
                    && previous != format!("host:{}", rule.id)
                {
                    return Err(format!(
                        "firewall rule ids {} and {:?} collide in the kernel hit-counter namespace; rename one rule",
                        previous.trim_start_matches("host:"),
                        rule.id
                    ));
                }
            }
            for rule in config
                .forwarding
                .device_rules
                .iter()
                .filter(|rule| rule.enabled)
            {
                let tag = snm_fw::linux::forwarded_device_rule_counter_tag(&rule.id);
                if let Some(previous) = counter_tags.insert(tag, format!("device:{}", rule.id))
                    && previous != format!("device:{}", rule.id)
                {
                    return Err(format!(
                        "forwarded-device rule ids {} and {:?} collide in the kernel hit-counter namespace; rename one rule",
                        previous.trim_start_matches("device:"),
                        rule.id
                    ));
                }
            }
        }
        for rule in &config.forwarding.device_rules {
            if !config.groups.iter().any(|group| group.name == rule.group) {
                return Err(format!(
                    "forwarded-device rule {:?} references missing firewall rule group {:?}",
                    rule.id, rule.group
                ));
            }
        }
        config.forwarding.validate()?;
        config.threat_firewall.validate()?;
        config.dns_bypass.validate()?;
        #[cfg(target_os = "linux")]
        {
            let effective = config_with_enforceable_rules(config);
            snm_fw::linux::render_nftables_script_request(snm_fw::linux::NftRenderRequest {
                table: snm_fw::LINUX_NFT_TABLE,
                rules: &effective.rules,
                input_policy: config.input_policy,
                inbound_services: &config.services,
                prompt_fail_open: config.prompt_fail_open,
                mode: config.mode,
                essential_dns_upstreams: &crate::adblock::configured_essential_dns_upstreams(),
                forwarding: Some(&effective.forwarding),
                threat: Some(&config.threat_firewall),
                // Edit-time validation renders the bypass section with the
                // runtime gate assumed satisfied so malformed exception/DoH set
                // output is caught here rather than at the next apply.
                dns_bypass: Some(&config.dns_bypass),
                dns_bypass_local_dns_ready: true,
                ..Default::default()
            })?;
        }
        #[cfg(target_os = "macos")]
        {
            let effective = config_with_enforceable_rules(config);
            // Rule forms the pf backend cannot express are rejected at edit
            // time with precise reasons rather than failing the next apply;
            // forwarding and threat configuration are render-validated the
            // same way.
            for rule in effective.rules.iter().filter(|rule| rule.enabled) {
                if let Err(error) = snm_fw::macos::macos_rule_support(rule) {
                    return Err(format!(
                        "firewall rule {:?} cannot be enforced on macOS: {error}",
                        rule.id
                    ));
                }
            }
            snm_fw::macos::render_pf_anchor_full(
                &effective.rules,
                config.input_policy,
                &config.services,
                config.mode,
                &crate::adblock::configured_essential_dns_upstreams(),
                &snm_core::DnsAnswerSnapshot::new(),
                &effective.forwarding,
                &config.threat_firewall,
            )?;
        }
        #[cfg(target_os = "windows")]
        {
            let effective = config_with_enforceable_rules(config);
            if matches!(config.mode, FirewallMode::Ask) {
                return Err(
                    "Windows Ask mode is unsupported: userspace WFP filters cannot hold pending packets like Linux NFQUEUE — prompting needs a kernel callout driver that SpaceNetMon does not install; use SilentDeny to refuse unmatched outbound traffic"
                        .into(),
                );
            }
            // Rule forms the WFP backend cannot express are rejected at edit
            // time with precise reasons rather than failing the next apply.
            // Only rules that would actually render (enabled, in an enabled
            // group, unexpired) are checked.
            for rule in effective.rules.iter().filter(|rule| rule.enabled) {
                if let Err(error) = snm_fw::windows_plan::windows_rule_support(rule) {
                    return Err(format!(
                        "firewall rule {:?} cannot be enforced on Windows: {error}",
                        rule.id
                    ));
                }
            }
            if matches!(config.input_policy, FirewallInputPolicy::Reject) {
                return Err(
                    "Windows WFP cannot emit TCP resets/ICMP unreachable responses at ALE layers; input Reject policy is unsupported"
                        .into(),
                );
            }
            // The threat filter plan is host-independent: validate it here so
            // invalid or unenforceable indicator/exception configuration fails
            // at edit time rather than inside the WFP transaction. Interface
            // resolution and object creation remain validated by apply itself.
            for (index, rule) in effective
                .forwarding
                .device_rules
                .iter()
                .filter(|rule| rule.enabled)
                .enumerate()
            {
                snm_fw::windows_plan::plan_windows_forwarded_device_rule_filters(
                    rule,
                    &effective.forwarding.zones,
                    index,
                )
                .map_err(|error| {
                    format!(
                        "forwarded-device rule {:?} cannot be enforced on Windows: {error}",
                        rule.id
                    )
                })?;
            }
            snm_fw::windows_plan::plan_windows_threat_enforcement(
                &config.threat_firewall,
                &effective.forwarding,
            )?;
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        return Err("firewall enforcement is not implemented on this platform yet".into());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn wants_prompt_engine(&self) -> bool {
        self.config.enabled
            && (matches!(self.config.mode, FirewallMode::Ask)
                || self.config.rules.iter().any(|rule| {
                    rule.enabled
                        && (matches!(rule.action, RuleAction::Prompt) || rule.program.is_some())
                        && !matches!(rule.direction, RuleDirection::Inbound)
                }))
    }

    #[cfg(target_os = "linux")]
    fn wants_block_log_engine(&self) -> bool {
        self.config.enabled
            && (matches!(self.config.mode, FirewallMode::SilentDeny)
                || self.config.rules.iter().any(|rule| {
                    rule.enabled
                        && matches!(rule.action, RuleAction::Block)
                        && !matches!(rule.direction, RuleDirection::Inbound)
                }))
    }

    #[cfg(target_os = "linux")]
    fn wants_inbound_block_log_engine(&self) -> bool {
        self.config.enabled
            && (matches!(self.config.input_policy, FirewallInputPolicy::Drop)
                || self.config.rules.iter().any(|rule| {
                    rule.enabled
                        && matches!(rule.action, RuleAction::Block)
                        && matches!(rule.direction, RuleDirection::Inbound | RuleDirection::Both)
                }))
    }

    #[cfg(target_os = "linux")]
    fn wants_threat_hit_engine(&self) -> bool {
        self.config.enabled
            && self.config.threat_firewall.enabled
            && self.config.threat_firewall.indicator_count() > 0
    }

    #[cfg(target_os = "linux")]
    fn block_log_rule_marks(&self) -> std::collections::HashMap<u32, FirewallRule> {
        let effective = config_with_enforceable_rules(&self.config);
        let marks = snm_fw::linux::block_rule_log_marks(&effective.rules);
        effective
            .rules
            .into_iter()
            .filter(|rule| {
                matches!(rule.action, snm_core::RuleAction::Block)
                    && rule.program.is_none()
                    && rule.program_sha256.is_none()
                    && rule.program_script.is_none()
                    && rule.program_script_sha256.is_none()
            })
            .filter_map(|rule| marks.get(&rule.id).map(|mark| (*mark, rule)))
            .collect()
    }

    #[cfg(target_os = "linux")]
    fn program_rule_marks(&self) -> std::collections::HashMap<u32, FirewallRule> {
        let effective = config_with_enforceable_rules(&self.config);
        let marks = snm_fw::linux::program_rule_marks(&effective.rules);
        effective
            .rules
            .into_iter()
            .filter(|rule| rule.program.is_some())
            .filter_map(|rule| marks.get(&rule.id).map(|mark| (*mark, rule)))
            .collect()
    }

    #[cfg(target_os = "linux")]
    fn prompt_rule_marks(&self) -> std::collections::HashMap<u32, FirewallRule> {
        let effective = config_with_enforceable_rules(&self.config);
        let marks = snm_fw::linux::block_rule_log_marks(&effective.rules);
        effective
            .rules
            .into_iter()
            .filter(|rule| {
                matches!(rule.action, snm_core::RuleAction::Prompt)
                    && rule.program.is_none()
                    && rule.program_sha256.is_none()
                    && rule.program_script.is_none()
                    && rule.program_script_sha256.is_none()
            })
            .filter_map(|rule| marks.get(&rule.id).map(|mark| (*mark, rule)))
            .collect()
    }

    #[cfg(target_os = "linux")]
    fn sync_prompt_engine(&mut self) -> Result<(), String> {
        if !self.engine_support {
            return Ok(());
        }
        if self.wants_prompt_engine() {
            if self.prompt_engine.is_none() {
                self.prompt_engine = Some(crate::firewall_prompt::FirewallPromptEngine::start(
                    self.config.prompt_fail_open,
                    self.config.prompt_timeout_seconds,
                )?);
            }
            if let Some(engine) = &self.prompt_engine {
                engine.set_fail_open(self.config.prompt_fail_open);
                engine.set_timeout_seconds(self.config.prompt_timeout_seconds);
                engine.update_program_rules(
                    self.program_rule_marks(),
                    self.config.prompt_fail_open,
                )?;
                engine.update_prompt_rules(self.prompt_rule_marks());
            }
        } else if let Some(mut engine) = self.prompt_engine.take() {
            engine.shutdown();
        }
        let rule_marks = self.block_log_rule_marks();
        if self.wants_block_log_engine() {
            if self.block_log_engine.is_none() {
                self.block_log_engine =
                    Some(crate::firewall_prompt::FirewallBlockLogEngine::start(
                        crate::firewall_prompt::OUTBOUND_BLOCK_LOG_QUEUE_NUM,
                        false,
                        rule_marks.clone(),
                    )?);
            }
            if let Some(engine) = &self.block_log_engine {
                engine.update_rule_marks(rule_marks.clone());
            }
        } else if let Some(mut engine) = self.block_log_engine.take() {
            engine.shutdown();
        }
        if self.wants_inbound_block_log_engine() {
            if self.inbound_block_log_engine.is_none() {
                self.inbound_block_log_engine =
                    Some(crate::firewall_prompt::FirewallBlockLogEngine::start(
                        crate::firewall_prompt::INBOUND_BLOCK_LOG_QUEUE_NUM,
                        true,
                        rule_marks.clone(),
                    )?);
            }
            if let Some(engine) = &self.inbound_block_log_engine {
                engine.update_rule_marks(rule_marks);
            }
        } else if let Some(mut engine) = self.inbound_block_log_engine.take() {
            engine.shutdown();
        }
        // The threat-correlation worker is deliberately not fatal: the
        // rendered queue verdict is fail-closed, so a bind failure only loses
        // per-indicator attribution while kernel enforcement continues.
        if self.wants_threat_hit_engine() {
            if self.threat_hit_engine.is_none() {
                match crate::threat_hits::ThreatHitEngine::start() {
                    Ok(engine) => self.threat_hit_engine = Some(engine),
                    Err(e) => self.threat_hit_error = Some(e),
                }
            }
            if let Some(engine) = &self.threat_hit_engine {
                engine.update_indicators(&self.config.threat_firewall);
                self.threat_hit_error = None;
            }
        } else {
            if let Some(mut engine) = self.threat_hit_engine.take() {
                engine.shutdown();
            }
            self.threat_hit_error = None;
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    fn sync_prompt_engine(&mut self) -> Result<(), String> {
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn persist_hit_metadata_if_due(&mut self, changed: bool) {
        if !changed {
            return;
        }
        let due = self
            .kernel_counter_persisted_at
            .is_none_or(|at| at.elapsed() >= Duration::from_secs(30));
        if !due {
            return;
        }
        match self.persist() {
            Ok(()) => self.kernel_counter_persisted_at = Some(Instant::now()),
            Err(e) => eprintln!("spacenetmond: could not persist firewall rule hit metadata: {e}"),
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn harvest_kernel_counters(&mut self, force: bool) {
        if !force {
            if !self.active || !self.config.enabled {
                return;
            }
            let scan_interval = if self.config.rules.iter().any(|rule| {
                rule.enabled
                    && matches!(rule.lifetime, snm_core::RuleLifetime::Once)
                    && !firewall_rule_program_scoped(rule)
            }) {
                Duration::from_secs(1)
            } else {
                Duration::from_secs(10)
            };
            if self
                .kernel_counter_scanned_at
                .is_some_and(|at| at.elapsed() < scan_interval)
            {
                return;
            }
        }
        let has_countered_host_rule = self
            .config
            .rules
            .iter()
            .any(|rule| rule.enabled && !firewall_rule_program_scoped(rule));
        let has_countered_device_rule = self
            .config
            .forwarding
            .device_rules
            .iter()
            .any(|rule| rule.enabled);
        if !has_countered_host_rule && !has_countered_device_rule {
            self.kernel_counter_error = None;
            return;
        }
        self.kernel_counter_scanned_at = Some(Instant::now());
        match self.executor.kernel_rule_counters() {
            Ok(counters) => {
                self.kernel_counter_error = None;
                let changed = merge_kernel_counter_samples(
                    &mut self.config,
                    &mut self.kernel_counter_samples,
                    &counters,
                    state::now_unix_ms(),
                );
                self.persist_hit_metadata_if_due(changed);
            }
            Err(e) => {
                if self.active {
                    self.kernel_counter_error = Some(e);
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn sync_forwarded_device_address_sets(&mut self, force: bool) {
        #[cfg(not(test))]
        const NEIGHBOUR_SCAN_INTERVAL: Duration = Duration::from_secs(2);
        #[cfg(test)]
        const NEIGHBOUR_SCAN_INTERVAL: Duration = Duration::from_millis(50);

        let expected = self.active && self.config.enabled && self.config.forwarding.enabled;
        let effective = config_with_enforceable_rules(&self.config);
        // Scan for every effective MAC-matched rule, including from-only
        // rules: the neighbour table is also the evidence used for the
        // explicit seen-on-another-interface warning. Only rules with a `to`
        // component contribute dynamic address sets below.
        let rules = effective
            .forwarding
            .device_rules
            .iter()
            .filter(|rule| rule.enabled && rule.is_mac_matched())
            .cloned()
            .collect::<Vec<_>>();
        if !expected || rules.is_empty() {
            self.forwarded_device_sets_scanned_at = None;
            self.forwarded_device_set_elements.clear();
            self.forwarded_device_interface_warnings.clear();
            if !expected {
                self.forwarded_device_set_error = None;
            }
            return;
        }
        if !force
            && self
                .forwarded_device_sets_scanned_at
                .is_some_and(|at| at.elapsed() < NEIGHBOUR_SCAN_INTERVAL)
        {
            return;
        }
        self.forwarded_device_sets_scanned_at = Some(Instant::now());
        let neighbours = match read_linux_neighbour_table() {
            Ok(neighbours) => neighbours,
            Err(e) => {
                self.forwarded_device_set_error = Some(e);
                return;
            }
        };
        self.forwarded_device_interface_warnings = rules
            .iter()
            .filter_map(|rule| {
                let mac = rule.device_mac.as_deref()?;
                let interfaces = forwarded_device_rule_interfaces(rule, &effective.forwarding.zones);
                if interfaces.is_empty() {
                    return None;
                }
                let matching = neighbours
                    .iter()
                    .filter(|entry| entry.mac == mac)
                    .collect::<Vec<_>>();
                if matching.is_empty()
                    || matching
                        .iter()
                        .any(|entry| interfaces.contains(&entry.interface))
                {
                    return None;
                }
                let seen = matching
                    .iter()
                    .map(|entry| entry.interface.as_str())
                    .collect::<HashSet<_>>()
                    .into_iter()
                    .collect::<Vec<_>>()
                    .join(", ");
                Some(format!(
                    "forwarded-device rule {:?} matches MAC {mac}, but that MAC is seen on another interface ({seen}), outside the rule interface/zone; widen the rule only if that is the same physical device path",
                    rule.id
                ))
            })
            .collect();
        let desired =
            desired_forwarded_device_address_sets(&rules, &effective.forwarding.zones, &neighbours);
        let updates = desired
            .iter()
            .filter(|(name, addresses)| {
                self.forwarded_device_set_elements
                    .get(*name)
                    .is_none_or(|current| current != *addresses)
            })
            .map(|(name, addresses)| (name.clone(), addresses.clone()))
            .collect::<std::collections::BTreeMap<_, _>>();
        if updates.is_empty() {
            self.forwarded_device_set_error = None;
            return;
        }
        match snm_fw::linux::update_forwarded_device_address_sets(snm_fw::LINUX_NFT_TABLE, &updates)
        {
            Ok(()) => {
                self.forwarded_device_set_elements = desired;
                self.forwarded_device_set_error = None;
            }
            Err(e) => {
                self.forwarded_device_set_error = Some(e);
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn mark_forwarding_traffic_reset_by_apply(&mut self) {
        let expected = self.active && self.config.enabled && self.config.forwarding.enabled;
        if !expected {
            return;
        }
        self.forwarding_traffic_refresh_requested = true;
        self.forwarding_traffic = snm_core::FirewallForwardingTrafficStatus {
            sample_pending: true,
            detail: "the atomically reapplied nftables ruleset reset forwarding counters and recent-talker dynamic sets; a fresh kernel sample is pending so counter reads stay at least five seconds apart".into(),
            top_talker_limit: snm_fw::linux::FORWARDING_TOP_TALKER_LIMIT,
            top_talker_idle_timeout_seconds:
                snm_fw::linux::FORWARDING_TALKER_IDLE_TIMEOUT_SECONDS,
            top_talker_set_limit_per_family:
                snm_fw::linux::FORWARDING_TALKER_SET_LIMIT_PER_FAMILY,
            ..Default::default()
        };
    }

    #[cfg(target_os = "linux")]
    fn note_forwarded_devices(&mut self, keys: &[String], now_unix_ms: u64) {
        if !self.forwarded_devices_initialized {
            // The first successful kernel sample is a baseline, not a batch of
            // newly-arrived devices. This avoids a notification burst for the
            // devices already using the router when accounting first starts.
            self.known_forwarded_devices
                .extend(keys.iter().take(MAX_KNOWN_FORWARDED_DEVICES).cloned());
            self.forwarded_devices_initialized = true;
            return;
        }
        for key in keys {
            if self.known_forwarded_devices.contains(key) {
                continue;
            }
            if self.known_forwarded_devices.len() >= MAX_KNOWN_FORWARDED_DEVICES {
                break;
            }
            self.known_forwarded_devices.insert(key.clone());
            let (family, address) = key.split_once('|').unwrap_or(("", key.as_str()));
            if let Ok(mut pending) = self.new_forwarded_devices.lock()
                && pending.len() < MAX_PENDING_FORWARDED_DEVICE_EVENTS
                && !pending
                    .iter()
                    .any(|event| event.address == address && event.family == family)
            {
                pending.push(snm_core::ForwardedDeviceObservation {
                    address: address.to_string(),
                    family: family.to_string(),
                    first_seen_unix_ms: now_unix_ms,
                });
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn harvest_forwarding_traffic(&mut self, post_apply_refresh: bool) {
        #[cfg(not(test))]
        const FORWARDING_TRAFFIC_SCAN_INTERVAL: Duration = Duration::from_secs(10);
        #[cfg(not(test))]
        const FORWARDING_TRAFFIC_POST_APPLY_MIN_INTERVAL: Duration = Duration::from_secs(5);
        #[cfg(test)]
        const FORWARDING_TRAFFIC_SCAN_INTERVAL: Duration = Duration::from_millis(500);
        #[cfg(test)]
        const FORWARDING_TRAFFIC_POST_APPLY_MIN_INTERVAL: Duration = Duration::from_millis(150);

        let expected = self.active && self.config.enabled && self.config.forwarding.enabled;
        if !expected {
            let had_state = self.forwarding_traffic.available
                || self.forwarding_traffic.sample_pending
                || !self.forwarding_traffic.detail.is_empty()
                || !self.forwarding_traffic.zone_counters.is_empty()
                || !self.forwarding_traffic.top_talkers.is_empty();
            // Keep the last-read timestamp while inactive: disabling and
            // re-enabling accounting must not become a way to bypass the
            // five-second minimum interval between kernel counter reads.
            self.forwarding_traffic_refresh_requested = false;
            if had_state {
                self.forwarding_traffic = snm_core::FirewallForwardingTrafficStatus {
                    detail: "forwarding traffic accounting is not active because Linux forwarding enforcement/accounting is disabled or inactive".into(),
                    ..Default::default()
                };
            }
            return;
        }
        let interval = if post_apply_refresh {
            FORWARDING_TRAFFIC_POST_APPLY_MIN_INTERVAL
        } else {
            FORWARDING_TRAFFIC_SCAN_INTERVAL
        };
        if self
            .forwarding_traffic_scanned_at
            .is_some_and(|at| at.elapsed() < interval)
        {
            return;
        }
        self.forwarding_traffic_scanned_at = Some(Instant::now());
        if post_apply_refresh {
            self.forwarding_traffic_refresh_requested = false;
        }
        let now = state::now_unix_ms();
        match self.executor.forwarding_traffic(&self.config.forwarding) {
            Ok(mut traffic) => {
                traffic.scanned_unix_ms = now;
                traffic.sample_pending = false;
                self.note_forwarded_devices(&traffic.observed_device_keys, now);
                self.forwarding_traffic = traffic;
            }
            Err(e) => {
                self.forwarding_traffic = snm_core::FirewallForwardingTrafficStatus {
                    detail: format!(
                        "Linux forwarding traffic counters are currently unavailable: {e}"
                    ),
                    scanned_unix_ms: now,
                    ..Default::default()
                };
            }
        }
    }

    fn apply_current(&mut self) -> Result<(), String> {
        Self::validate(&self.config)?;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        self.harvest_kernel_counters(true);
        let apply_result =
            self.executor
                .apply(&self.config, &self.dns_answers, self.local_dns_ready);
        match apply_result {
            Ok(()) => {
                if let Err(e) = self.sync_prompt_engine() {
                    let _ = self.executor.clear();
                    self.active = false;
                    self.last_error = e.clone();
                    return Err(e);
                }
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                {
                    self.kernel_counter_samples.clear();
                    self.kernel_counter_scanned_at = None;
                    match self.persist() {
                        Ok(()) => self.kernel_counter_persisted_at = Some(Instant::now()),
                        Err(e) => eprintln!(
                            "spacenetmond: could not persist firewall hit-counter baseline: {e}"
                        ),
                    }
                }
                self.active = true;
                #[cfg(target_os = "linux")]
                {
                    self.forwarded_device_set_elements.clear();
                    self.forwarded_device_sets_scanned_at = None;
                    self.mark_forwarding_traffic_reset_by_apply();
                    self.harvest_forwarding_traffic(true);
                    self.sync_forwarded_device_address_sets(true);
                }
                self.last_error.clear();
                Ok(())
            }
            Err(e) => {
                self.active = false;
                self.last_error = e.clone();
                Err(e)
            }
        }
    }

    fn persist(&self) -> Result<(), String> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let kernel_counter_samples = self.kernel_counter_samples.clone();
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let kernel_counter_samples = std::collections::HashMap::new();
        #[cfg(target_os = "linux")]
        let lifetime_process_seen = {
            let rule_ids = self
                .config
                .rules
                .iter()
                .map(|rule| rule.id.as_str())
                .collect::<HashSet<_>>();
            self.lifetime_process_seen
                .iter()
                .filter(|id| rule_ids.contains(id.as_str()))
                .cloned()
                .collect::<HashSet<_>>()
        };
        #[cfg(not(target_os = "linux"))]
        let lifetime_process_seen = HashSet::new();
        let persisted = PersistedFirewallConfig {
            config: self.config.clone(),
            kernel_counter_samples,
            lifetime_process_seen,
        };
        let serialized = serde_json::to_string(&persisted).err_to_string()?;
        state::write_setting(CONFIG_KEY, &serialized)
            .err_context("could not persist firewall configuration")?;
        match &self.pending {
            Some(pending) => {
                let serialized = serde_json::to_string(pending).err_to_string()?;
                state::write_setting(PENDING_KEY, &serialized)
                    .err_context("could not persist firewall rollback state")?;
            }
            None => clear_pending_key()?,
        }
        Ok(())
    }

    fn requires_safe_apply(config: &FirewallConfigState) -> bool {
        config.input_policy != FirewallInputPolicy::AllowAll
            || !matches!(config.mode, FirewallMode::SilentAllow)
            || (config.forwarding.enabled
                && !matches!(config.forwarding.policy, ForwardingPolicy::Accept))
            || config.dns_bypass.enabled
            || config
                .forwarding
                .device_rules
                .iter()
                .any(|rule| rule.enabled)
            || config.rules.iter().any(|rule| {
                rule.enabled
                    && ((matches!(rule.action, RuleAction::Block | RuleAction::Reject)
                        && matches!(rule.direction, RuleDirection::Inbound | RuleDirection::Both))
                        || matches!(rule.action, RuleAction::Prompt))
            })
    }

    fn replace_config(
        &mut self,
        next: FirewallConfigState,
        actor: Actor,
        action: &str,
    ) -> Result<(), String> {
        self.replace_config_with_safe_apply(next, actor, action, true)
    }

    fn replace_config_with_safe_apply(
        &mut self,
        mut next: FirewallConfigState,
        actor: Actor,
        action: &str,
        safe_apply: bool,
    ) -> Result<(), String> {
        next.groups = normalized_rule_groups(next.groups);
        for rule in &mut next.forwarding.device_rules {
            rule.normalize();
        }
        let previous = self.config.clone();
        prepare_lifetime_hit_baselines(&previous.rules, &mut next.rules);
        preserve_monotonic_forwarded_device_hit_metadata(
            &previous.forwarding.device_rules,
            &mut next.forwarding.device_rules,
        );
        Self::validate(&next)?;
        let previous_pending = self.pending.clone();
        let was_enabled = previous.enabled;
        next.enabled = was_enabled;
        self.config = next;
        #[cfg(target_os = "linux")]
        reset_until_app_tracking_for_changed_rules(
            &previous.rules,
            &self.config.rules,
            &mut self.lifetime_process_seen,
            &mut self.lifetime_process_running,
        );
        if was_enabled && safe_apply && Self::requires_safe_apply(&self.config) {
            let rollback_target = previous_pending
                .as_ref()
                .map(|pending| pending.previous.clone())
                .unwrap_or(previous.clone());
            self.pending = Some(PendingApply {
                previous: rollback_target,
                rollback_unix_ms: state::now_unix_ms() + SAFE_APPLY_MS,
            });
        } else if !safe_apply {
            // Synchronized threat revisions are derived from an explicit
            // opt-in policy. They must not create a fresh confirmation
            // countdown for every feed refresh, but they also must not erase
            // an unrelated manual rollback that is already pending.
            self.pending = previous_pending.clone();
        } else {
            self.pending = None;
        }

        // Persist the rollback state before touching the kernel. If the disk
        // write fails, no restrictive ruleset has been installed yet; if the
        // daemon crashes after kernel application, restart recovery can still
        // roll the change back.
        if let Err(e) = self.persist() {
            self.config = previous;
            self.pending = previous_pending;
            return Err(e);
        }
        if was_enabled && let Err(e) = self.apply_current() {
            let mut restored = previous.clone();
            preserve_monotonic_hit_metadata(&self.config.rules, &mut restored.rules);
            preserve_monotonic_forwarded_device_hit_metadata(
                &self.config.forwarding.device_rules,
                &mut restored.forwarding.device_rules,
            );
            self.config = restored;
            self.pending = previous_pending;
            if let Err(pe) = self.persist() {
                return Err(format!(
                    "{e}; additionally could not restore persisted firewall configuration: {pe}"
                ));
            }
            return Err(e);
        }
        state::write_config_with_audit(
            &state::read_config().unwrap_or_default(),
            actor,
            action,
            if self.pending.is_some() {
                "pending_confirmation"
            } else {
                "applied"
            },
        )
        .err_context("could not audit firewall change")?;
        Ok(())
    }

    pub fn set_rules(&mut self, mut rules: Vec<FirewallRule>, actor: Actor) -> Result<(), String> {
        preserve_monotonic_hit_metadata(&self.config.rules, &mut rules);
        let mut next = self.config.clone();
        next.rules = rules;
        self.replace_config(next, actor, "replace_firewall_rules")
    }

    pub fn create_rule_group(&mut self, name: String, actor: Actor) -> Result<(), String> {
        let name = name.trim().to_string();
        if name.is_empty() || name.len() > 96 {
            return Err("firewall rule group names must be 1-96 characters".into());
        }
        if self.config.groups.iter().any(|group| group.name == name) {
            return Err(format!("firewall rule group {name:?} already exists"));
        }
        let mut next = self.config.clone();
        next.groups.push(FirewallRuleGroup {
            name,
            enabled: true,
            built_in: false,
            protected: false,
            note: String::new(),
        });
        self.replace_config(next, actor, "create_firewall_rule_group")
    }

    pub fn rename_rule_group(
        &mut self,
        old_name: String,
        new_name: String,
        actor: Actor,
    ) -> Result<(), String> {
        let new_name = new_name.trim().to_string();
        if new_name.is_empty() || new_name.len() > 96 {
            return Err("firewall rule group names must be 1-96 characters".into());
        }
        let Some(existing) = self
            .config
            .groups
            .iter()
            .find(|group| group.name == old_name)
            .cloned()
        else {
            return Err(format!("firewall rule group {old_name:?} does not exist"));
        };
        if existing.built_in {
            return Err("built-in firewall rule groups cannot be renamed".into());
        }
        if self
            .config
            .groups
            .iter()
            .any(|group| group.name == new_name)
        {
            return Err(format!("firewall rule group {new_name:?} already exists"));
        }
        let mut next = self.config.clone();
        for group in &mut next.groups {
            if group.name == old_name {
                group.name = new_name.clone();
            }
        }
        for rule in &mut next.rules {
            if rule.group == old_name {
                rule.group = new_name.clone();
            }
        }
        for rule in &mut next.forwarding.device_rules {
            if rule.group == old_name {
                rule.group = new_name.clone();
            }
        }
        self.replace_config(next, actor, "rename_firewall_rule_group")
    }

    pub fn set_rule_group_enabled(
        &mut self,
        name: String,
        enabled: bool,
        actor: Actor,
    ) -> Result<(), String> {
        let mut next = self.config.clone();
        let Some(group) = next.groups.iter_mut().find(|group| group.name == name) else {
            return Err(format!("firewall rule group {name:?} does not exist"));
        };
        if group.protected && !enabled {
            return Err("the protected Essentials group cannot be disabled".into());
        }
        group.enabled = enabled;
        self.replace_config(next, actor, "set_firewall_rule_group_enabled")
    }

    pub fn delete_rule_group(&mut self, name: String, actor: Actor) -> Result<(), String> {
        let Some(group) = self
            .config
            .groups
            .iter()
            .find(|group| group.name == name)
            .cloned()
        else {
            return Err(format!("firewall rule group {name:?} does not exist"));
        };
        if group.built_in {
            return Err("built-in firewall rule groups cannot be deleted".into());
        }
        let mut next = self.config.clone();
        next.groups.retain(|group| group.name != name);
        next.rules.retain(|rule| rule.group != name);
        next.forwarding
            .device_rules
            .retain(|rule| rule.group != name);
        self.replace_config(next, actor, "delete_firewall_rule_group")
    }

    pub fn set_input_policy(
        &mut self,
        policy: FirewallInputPolicy,
        actor: Actor,
    ) -> Result<(), String> {
        let mut next = self.config.clone();
        next.input_policy = policy;
        self.replace_config(next, actor, "set_firewall_input_policy")
    }

    pub fn set_mode(&mut self, mode: FirewallMode, actor: Actor) -> Result<(), String> {
        let mut next = self.config.clone();
        next.mode = mode;
        self.replace_config(next, actor, "set_firewall_mode")
    }

    pub fn set_forwarding_config(
        &mut self,
        forwarding: FirewallForwardingConfig,
        actor: Actor,
    ) -> Result<(), String> {
        forwarding.validate()?;
        let mut next = self.config.clone();
        next.forwarding = forwarding;
        self.replace_config(next, actor, "set_firewall_forwarding")
    }

    pub fn replace_forwarded_device_rules(
        &mut self,
        rules: Vec<ForwardedDeviceRule>,
        actor: Actor,
    ) -> Result<(), String> {
        let events =
            forwarded_device_rule_change_events(&self.config.forwarding.device_rules, &rules);
        let mut next = self.config.clone();
        next.forwarding.device_rules = rules;
        self.replace_config(next, actor.clone(), "replace_forwarded_device_rules")?;
        if !events.is_empty() {
            let detail = events.join("; ");
            let _ = state::write_config_with_audit(
                &state::read_config().unwrap_or_default(),
                actor,
                "forwarded_device_rules_changed",
                &detail,
            );
            if let Ok(mut pending) = self.forwarded_device_rule_events.lock() {
                for event in events {
                    if pending.len() < MAX_PENDING_FORWARDED_DEVICE_RULE_EVENTS {
                        pending.push(event);
                    }
                }
            }
        }
        Ok(())
    }

    pub fn set_prompt_fail_open(&mut self, fail_open: bool, actor: Actor) -> Result<(), String> {
        let mut next = self.config.clone();
        next.prompt_fail_open = fail_open;
        self.replace_config(next, actor, "set_firewall_prompt_fail_open")
    }

    pub fn set_prompt_timeout_seconds(&mut self, seconds: u32, actor: Actor) -> Result<(), String> {
        if !valid_prompt_timeout_seconds(seconds) {
            return Err(format!(
                "firewall prompt timeout must be 5-300 seconds, got {seconds}"
            ));
        }
        let mut next = self.config.clone();
        next.prompt_timeout_seconds = seconds;
        self.replace_config(next, actor, "set_firewall_prompt_timeout")
    }

    pub fn set_inbound_services(
        &mut self,
        services: Vec<InboundService>,
        actor: Actor,
    ) -> Result<(), String> {
        let mut next = self.config.clone();
        next.services = services;
        self.replace_config(next, actor, "replace_firewall_inbound_services")
    }

    pub fn set_threat_firewall(
        &mut self,
        threat_firewall: snm_core::ThreatFirewallConfig,
        actor: Actor,
    ) -> Result<(), String> {
        threat_firewall.validate()?;
        let mut next = self.config.clone();
        next.threat_firewall = threat_firewall;
        self.replace_config_with_safe_apply(next, actor, "set_firewall_threat_intel", false)
    }

    pub fn set_dns_bypass(
        &mut self,
        dns_bypass: snm_core::DnsBypassConfig,
        actor: Actor,
    ) -> Result<(), String> {
        dns_bypass.validate()?;
        let mut next = self.config.clone();
        next.dns_bypass = dns_bypass;
        self.replace_config_with_safe_apply(next, actor, "set_firewall_dns_bypass", false)
    }

    /// Whether bypass policy would render given the persisted config and the
    /// runtime resolver gate — independent of whether the last apply
    /// succeeded.
    fn dns_bypass_would_enforce(&self) -> bool {
        self.config.enabled && self.config.dns_bypass.enabled && self.local_dns_ready
    }

    /// Whether the configured DNS-bypass rules would actually render given the
    /// runtime loopback-resolver gate.
    pub fn dns_bypass_active(&self) -> bool {
        self.active && self.dns_bypass_would_enforce()
    }

    /// Runtime gate driven by `DaemonState`: true only while the daemon
    /// resolver is bound on loopback and system DNS is verified to point at
    /// it. A transition re-renders the ruleset so the port-53/853 rejects
    /// appear exactly when resolution is provably local.
    pub fn set_local_dns_ready(&mut self, ready: bool) {
        if self.local_dns_ready == ready {
            return;
        }
        self.local_dns_ready = ready;
        if self.active
            && self.config.dns_bypass.enabled
            && let Err(e) = self.apply_current()
        {
            eprintln!(
                "spacenetmond: could not refresh DNS-bypass rules on resolver-state change: {e}"
            );
        }
    }

    pub fn set_enabled(&mut self, enabled: bool, actor: Actor) -> Result<(), String> {
        let previous = self.config.clone();
        let previous_pending = self.pending.clone();
        self.config.enabled = enabled;
        if enabled {
            if Self::requires_safe_apply(&self.config) {
                let rollback_target = previous_pending
                    .as_ref()
                    .map(|pending| pending.previous.clone())
                    .unwrap_or(previous.clone());
                self.pending = Some(PendingApply {
                    previous: rollback_target,
                    rollback_unix_ms: state::now_unix_ms() + SAFE_APPLY_MS,
                });
            } else {
                self.pending = None;
            }
            if let Err(e) = self.persist() {
                self.config = previous;
                self.pending = previous_pending;
                return Err(e);
            }
            if let Err(e) = self.apply_current() {
                let mut restored = previous.clone();
                preserve_monotonic_hit_metadata(&self.config.rules, &mut restored.rules);
                self.config = restored;
                self.pending = previous_pending;
                if let Err(pe) = self.persist() {
                    return Err(format!(
                        "{e}; additionally could not restore persisted firewall configuration: {pe}"
                    ));
                }
                return Err(e);
            }
        } else {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            self.harvest_kernel_counters(true);
            if let Err(e) = self.executor.clear() {
                let mut restored = previous;
                preserve_monotonic_hit_metadata(&self.config.rules, &mut restored.rules);
                self.config = restored;
                return Err(e);
            }
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            {
                self.kernel_counter_samples.clear();
                self.kernel_counter_scanned_at = None;
            }
            #[cfg(target_os = "linux")]
            {
                if let Some(mut engine) = self.prompt_engine.take() {
                    engine.shutdown();
                }
                if let Some(mut engine) = self.threat_hit_engine.take() {
                    engine.shutdown();
                }
            }
            self.active = false;
            self.pending = None;
            self.persist()?;
        }
        state::write_config_with_audit(
            &state::read_config().unwrap_or_default(),
            actor,
            "set_firewall_enabled",
            if enabled { "enabled" } else { "disabled" },
        )
        .err_context("could not audit firewall state")?;
        Ok(())
    }

    pub fn confirm_apply(&mut self, actor: Actor) -> Result<(), String> {
        if self.pending.is_none() {
            return Err("no firewall safe-apply confirmation is pending".into());
        }
        self.pending = None;
        self.persist()?;
        state::write_config_with_audit(
            &state::read_config().unwrap_or_default(),
            actor,
            "confirm_firewall_apply",
            "confirmed",
        )
        .err_context("could not audit firewall confirmation")?;
        Ok(())
    }

    pub fn rollback_apply(&mut self, actor: Actor) -> Result<(), String> {
        let Some(pending) = self.pending.take() else {
            return Err("no firewall safe-apply change is pending".into());
        };
        self.rollback_count = self.rollback_count.saturating_add(1);
        let device_events = forwarded_device_rule_change_events(
            &self.config.forwarding.device_rules,
            &pending.previous.forwarding.device_rules,
        )
        .into_iter()
        .map(|event| format!("Safe-apply rollback: {event}"))
        .collect::<Vec<_>>();
        self.config = rollback_config_preserving_hit_metadata(&self.config, pending.previous);
        if self.config.enabled {
            self.apply_current()
                .err_context("firewall rollback apply failed")?;
        } else {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            self.harvest_kernel_counters(true);
            #[cfg(target_os = "linux")]
            {
                if let Some(mut engine) = self.prompt_engine.take() {
                    engine.shutdown();
                }
                if let Some(mut engine) = self.threat_hit_engine.take() {
                    engine.shutdown();
                }
            }
            self.active = false;
            self.executor
                .clear()
                .err_context("firewall rollback cleanup failed")?;
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            {
                self.kernel_counter_samples.clear();
                self.kernel_counter_scanned_at = None;
            }
        }
        queue_forwarded_device_rule_events(&self.forwarded_device_rule_events, device_events);
        self.persist()
            .err_context("firewall rollback persistence failed")?;
        state::write_config_with_audit(
            &state::read_config().unwrap_or_default(),
            actor,
            "rollback_firewall_apply",
            "manual",
        )
        .err_context("could not audit firewall rollback")?;
        Ok(())
    }

    fn collect_blocked_events(&mut self) {
        #[cfg(target_os = "linux")]
        let events = {
            let mut events = self
                .prompt_engine
                .as_ref()
                .map(crate::firewall_prompt::FirewallPromptEngine::drain_blocked_events)
                .unwrap_or_default();
            events.extend(
                self.block_log_engine
                    .as_ref()
                    .map(crate::firewall_prompt::FirewallBlockLogEngine::drain_blocked_events)
                    .unwrap_or_default(),
            );
            events.extend(
                self.inbound_block_log_engine
                    .as_ref()
                    .map(crate::firewall_prompt::FirewallBlockLogEngine::drain_blocked_events)
                    .unwrap_or_default(),
            );
            events.extend(
                self.threat_hit_engine
                    .as_ref()
                    .map(crate::threat_hits::ThreatHitEngine::drain_blocked_events)
                    .unwrap_or_default(),
            );
            events
        };
        #[cfg(not(target_os = "linux"))]
        let events = Vec::new();
        #[cfg(target_os = "linux")]
        let rule_hits = self
            .prompt_engine
            .as_ref()
            .map(crate::firewall_prompt::FirewallPromptEngine::drain_rule_hits)
            .unwrap_or_default();
        #[cfg(target_os = "linux")]
        let has_work = !events.is_empty() || !rule_hits.is_empty();
        #[cfg(not(target_os = "linux"))]
        let has_work = !events.is_empty();
        if !has_work {
            return;
        }
        #[cfg(target_os = "linux")]
        {
            let mut rule_hits_changed = false;
            for hit in rule_hits {
                rule_hits_changed |= record_firewall_rule_hit_parts(
                    &mut self.config,
                    &hit.rule_id,
                    hit.count,
                    hit.time_unix_ms,
                );
            }
            self.persist_hit_metadata_if_due(rule_hits_changed);
        }
        let serialized = {
            let Ok(mut history) = self.blocked_history.lock() else {
                return;
            };
            append_blocked_history(&mut history, events);
            serde_json::to_string(&*history).ok()
        };
        if let Some(serialized) = serialized
            && let Err(e) = state::write_setting(BLOCKED_HISTORY_KEY, &serialized)
        {
            eprintln!("spacenetmond: could not persist blocked firewall history: {e}");
        }
    }

    #[cfg(target_os = "linux")]
    fn update_until_app_exits_process_state(&mut self) {
        let until_rule_ids = self
            .config
            .rules
            .iter()
            .filter(|rule| matches!(rule.lifetime, snm_core::RuleLifetime::UntilAppExits))
            .map(|rule| rule.id.clone())
            .collect::<HashSet<_>>();
        self.lifetime_process_seen
            .retain(|id| until_rule_ids.contains(id));
        self.lifetime_process_running
            .retain(|id| until_rule_ids.contains(id));
        if until_rule_ids.is_empty() {
            self.lifetime_process_scanned_at = None;
            return;
        }
        if self
            .lifetime_process_scanned_at
            .is_some_and(|at| at.elapsed() < Duration::from_secs(1))
        {
            return;
        }
        self.lifetime_process_scanned_at = Some(Instant::now());
        let rules = self
            .config
            .rules
            .iter()
            .filter(|rule| matches!(rule.lifetime, snm_core::RuleLifetime::UntilAppExits))
            .cloned()
            .collect::<Vec<_>>();
        let Some(running) = crate::firewall_prompt::scan_processes_matching_rules(&rules) else {
            return;
        };
        let mut newly_seen = false;
        for rule in &rules {
            if rule.hit_count > rule.lifetime_hit_baseline {
                newly_seen |= self.lifetime_process_seen.insert(rule.id.clone());
            }
        }
        for id in &running {
            newly_seen |= self.lifetime_process_seen.insert(id.clone());
        }
        self.lifetime_process_running = running;
        if newly_seen && let Err(e) = self.persist() {
            self.last_error = format!("until-app-exits process tracking persistence failed: {e}");
        }
    }

    #[cfg(target_os = "linux")]
    fn lifetime_expired(&self, rule: &FirewallRule, now_unix_ms: u64) -> bool {
        rule_lifetime_expired(rule, now_unix_ms)
            || until_app_exits_rule_expired(
                rule,
                &self.lifetime_process_seen,
                &self.lifetime_process_running,
            )
    }

    #[cfg(not(target_os = "linux"))]
    fn lifetime_expired(&self, rule: &FirewallRule, now_unix_ms: u64) -> bool {
        rule_lifetime_expired(rule, now_unix_ms)
    }

    fn refresh_other_ruleset(&mut self) {
        // Reading the host ruleset spawns `nft list ruleset`. Ten seconds is
        // reasonable while this daemon is actively enforcing, but in the
        // common stored-but-disabled state that would fork a process every
        // ten seconds forever only to refresh an informational preview, so
        // it slows to once a minute until enforcement is active again.
        let interval = if self.active && self.config.enabled {
            Duration::from_secs(10)
        } else {
            Duration::from_secs(60)
        };
        if self
            .other_ruleset_scanned_at
            .is_some_and(|at| at.elapsed() < interval)
        {
            return;
        }
        self.other_ruleset_scanned_at = Some(Instant::now());
        #[cfg(target_os = "linux")]
        {
            self.other_ruleset = match snm_fw::linux::read_unowned_nftables_ruleset() {
                Ok(text) => text,
                Err(e) => format!("# other nftables tables could not be read: {e}"),
            };
            self.external_firewall =
                snm_fw::linux::analyze_unowned_nftables_ruleset(&self.other_ruleset);
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.other_ruleset.clear();
            self.external_firewall = snm_core::ExternalFirewallReport::default();
        }
    }

    pub fn tick(&mut self) {
        self.refresh_other_ruleset();
        #[cfg(target_os = "linux")]
        {
            let post_apply_refresh = self.forwarding_traffic_refresh_requested;
            self.harvest_forwarding_traffic(post_apply_refresh);
            self.sync_forwarded_device_address_sets(false);
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        self.harvest_kernel_counters(false);
        self.collect_blocked_events();
        #[cfg(target_os = "linux")]
        self.update_until_app_exits_process_state();
        let now = state::now_unix_ms();
        let expired_rule_ids = self
            .config
            .rules
            .iter()
            .filter(|rule| self.lifetime_expired(rule, now))
            .map(|rule| rule.id.clone())
            .collect::<HashSet<_>>();
        let expired_rules = expired_rule_ids.len();
        if expired_rules > 0 {
            self.config
                .rules
                .retain(|rule| !expired_rule_ids.contains(&rule.id));
            #[cfg(target_os = "linux")]
            {
                for id in &expired_rule_ids {
                    self.lifetime_process_seen.remove(id);
                    self.lifetime_process_running.remove(id);
                }
            }
            if self.config.enabled
                && let Err(e) = self.apply_current()
            {
                self.last_error = format!("expired firewall rule removal failed: {e}");
            }
            if let Err(e) = self.persist() {
                self.last_error = format!("expired firewall rule persistence failed: {e}");
            }
            let _ = state::write_config_with_audit(
                &state::read_config().unwrap_or_default(),
                state::local_cli_actor(),
                "firewall_rule_lifetime_expired",
                &format!("removed {expired_rules} expired rule(s)"),
            );
        }
        let expired_device_rules = self
            .config
            .forwarding
            .device_rules
            .iter()
            .filter(|rule| rule.expiry.expired(now))
            .cloned()
            .collect::<Vec<_>>();
        if !expired_device_rules.is_empty() {
            let expired_ids = expired_device_rules
                .iter()
                .map(|rule| rule.id.as_str())
                .collect::<HashSet<_>>();
            self.config
                .forwarding
                .device_rules
                .retain(|rule| !expired_ids.contains(rule.id.as_str()));
            if self.config.enabled
                && let Err(e) = self.apply_current()
            {
                self.last_error = format!("expired forwarded-device rule removal failed: {e}");
            }
            if let Err(e) = self.persist() {
                self.last_error = format!("expired forwarded-device rule persistence failed: {e}");
            }
            let detail = format!(
                "removed {} expired forwarded-device rule(s): {}",
                expired_device_rules.len(),
                expired_device_rules
                    .iter()
                    .map(|rule| format!("{} ({})", rule.label, rule.id))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            let _ = state::write_config_with_audit(
                &state::read_config().unwrap_or_default(),
                state::local_cli_actor(),
                "forwarded_device_rule_expired",
                &detail,
            );
            if let Ok(mut pending) = self.forwarded_device_rule_events.lock() {
                for rule in &expired_device_rules {
                    if pending.len() < MAX_PENDING_FORWARDED_DEVICE_RULE_EVENTS {
                        pending.push(format!(
                            "Forwarded-device rule \"{}\" expired and was removed",
                            rule.label
                        ));
                    }
                }
            }
        }
        let expired = self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.rollback_unix_ms <= state::now_unix_ms());
        if !expired {
            return;
        }
        let Some(pending) = self.pending.take() else {
            return;
        };
        self.rollback_count = self.rollback_count.saturating_add(1);
        let device_events = forwarded_device_rule_change_events(
            &self.config.forwarding.device_rules,
            &pending.previous.forwarding.device_rules,
        )
        .into_iter()
        .map(|event| format!("Safe-apply rollback: {event}"))
        .collect::<Vec<_>>();
        self.config = rollback_config_preserving_hit_metadata(&self.config, pending.previous);
        if self.config.enabled {
            if let Err(e) = self.apply_current() {
                self.last_error = format!("firewall rollback applied with error: {e}");
            }
        } else {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            self.harvest_kernel_counters(true);
            #[cfg(target_os = "linux")]
            {
                if let Some(mut engine) = self.prompt_engine.take() {
                    engine.shutdown();
                }
                if let Some(mut engine) = self.threat_hit_engine.take() {
                    engine.shutdown();
                }
            }
            self.active = false;
            if let Err(e) = self.executor.clear() {
                self.last_error = format!("firewall rollback cleanup failed: {e}");
            } else {
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                {
                    self.kernel_counter_samples.clear();
                    self.kernel_counter_scanned_at = None;
                }
            }
        }
        queue_forwarded_device_rule_events(&self.forwarded_device_rule_events, device_events);
        if let Err(e) = self.persist() {
            self.last_error = format!("firewall rollback persistence failed: {e}");
        }
        let _ = state::write_config_with_audit(
            &state::read_config().unwrap_or_default(),
            state::local_cli_actor(),
            "firewall_safe_apply_rollback",
            "automatic_timeout",
        );
    }

    pub fn recovery_disable(&mut self) -> Result<(), String> {
        self.config.enabled = false;
        self.pending = None;
        #[cfg(target_os = "linux")]
        {
            if let Some(mut engine) = self.prompt_engine.take() {
                engine.shutdown();
            }
            if let Some(mut engine) = self.threat_hit_engine.take() {
                engine.shutdown();
            }
        }
        self.active = false;
        self.persist().err_to_string()
    }

    pub fn prompts(&self) -> Vec<snm_core::FirewallPrompt> {
        #[cfg(target_os = "linux")]
        if let Some(engine) = &self.prompt_engine {
            return engine.list();
        }
        Vec::new()
    }

    pub fn decide_prompt(
        &mut self,
        id: String,
        decision: snm_core::FirewallPromptDecision,
        actor: Actor,
    ) -> Result<(), String> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (id, decision, actor);
            Err("firewall prompts are not implemented on this platform".into())
        }
        #[cfg(target_os = "linux")]
        {
            let Some(engine) = &self.prompt_engine else {
                return Err("firewall prompt engine is not active".into());
            };
            let prompt = engine
                .get_prompt(&id)
                .ok_or_else(|| "firewall prompt no longer exists or has timed out".to_string())?;
            let persistent_lifetime = match decision.duration {
                snm_core::PromptDuration::Forever => Some(snm_core::RuleLifetime::Permanent),
                snm_core::PromptDuration::FiveMinutes => {
                    Some(snm_core::RuleLifetime::Timed { seconds: 5 * 60 })
                }
                snm_core::PromptDuration::OneHour => {
                    Some(snm_core::RuleLifetime::Timed { seconds: 60 * 60 })
                }
                snm_core::PromptDuration::UntilReboot => Some(snm_core::RuleLifetime::UntilReboot),
                snm_core::PromptDuration::Once | snm_core::PromptDuration::UntilAppExits => None,
            };
            if let Some(lifetime) = persistent_lifetime {
                let action = if decision.allow {
                    RuleAction::Allow
                } else {
                    RuleAction::Block
                };
                let mut rules = self.config.rules.clone();
                let now = state::now_unix_ms();
                let process = prompt
                    .process_path
                    .as_deref()
                    .unwrap_or(&prompt.process_name);
                let destination_is_ip = prompt.destination.parse::<std::net::IpAddr>().is_ok();
                let remote_host = match decision.destination_scope {
                    snm_core::PromptDestinationScope::AnyDestination => None,
                    snm_core::PromptDestinationScope::WholeDomain if !destination_is_ip => {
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
                    snm_core::PromptPortScope::ThisPort => prompt
                        .destination_port
                        .map(snm_core::PortRange::single)
                        .into_iter()
                        .collect(),
                    snm_core::PromptPortScope::AnyPort => Vec::new(),
                };
                rules.push(FirewallRule {
                    id: format!("prompt-{}-{now:x}", prompt.id),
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
                    priority: snm_core::RulePriority::Normal,
                    group: decision.group.clone(),
                    note: format!(
                        "Created from a connection prompt for {process}{}",
                        if prompt.process_path.is_some() {
                            "; scoped to the pinned observed executable"
                        } else {
                            "; application identity unavailable, so destination-scoped"
                        }
                    ),
                    created_unix_ms: now,
                    hit_count: 0,
                    lifetime_hit_baseline: 0,
                    last_hit_unix_ms: 0,
                });
                self.set_rules(rules, actor)?;
            }
            let Some(engine) = &self.prompt_engine else {
                return Err("firewall prompt engine is not active".into());
            };
            engine.decide(&id, decision).map(|_| ())
        }
    }

    fn uses_dns_correlated_rules(&self) -> bool {
        self.config.rules.iter().any(|rule| {
            rule.enabled
                && rule.remote_host.as_deref().is_some_and(|host| {
                    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
                    !host.is_empty()
                        && host != "any"
                        && host != "lan"
                        && host != "localhost"
                        && host.parse::<std::net::IpAddr>().is_err()
                        && !host.contains('/')
                })
        })
    }

    pub fn threat_domain_sync_key(&self) -> (bool, bool, u64, usize) {
        (
            self.config.enabled,
            self.config.threat_firewall.enabled,
            self.config.threat_firewall.revision,
            self.config.threat_firewall.domains.len(),
        )
    }

    /// Domains selected for daemon-controlled DNS/TLS enforcement. They are
    /// tied to the firewall master switch so recovery/disable-all cannot leave
    /// domain protection active after numeric firewall enforcement is removed.
    pub fn threat_runtime_domains(&self) -> Vec<String> {
        if self.config.enabled && self.config.threat_firewall.enabled {
            self.config.threat_firewall.domains.clone()
        } else {
            Vec::new()
        }
    }

    /// Sync key covering every input that changes the resolver-side DoH
    /// bypass domain index or the upstream socket mark: the firewall master
    /// switch, the opt-in flags, and the loopback-resolver gate.
    pub fn doh_bypass_domain_sync_key(&self) -> (bool, bool, bool, bool) {
        (
            self.config.enabled,
            self.config.dns_bypass.enabled,
            self.config.dns_bypass.block_public_doh,
            self.local_dns_ready,
        )
    }

    /// Whether the opt-in is stored as enabled, regardless of the runtime
    /// gate. The resolver upstream socket mark keys off this (not the
    /// enforced state) so marked sockets exist before the nftables rejects
    /// appear — otherwise the mark-accept rule would be installed against
    /// still-unmarked upstream sockets.
    pub fn dns_bypass_enabled(&self) -> bool {
        self.config.dns_bypass.enabled
    }

    /// Well-known DoH endpoint hostnames selected for resolver blocking while
    /// DNS-bypass enforcement is installed. Emptied through the same gate as
    /// the numeric rejects so recovery/disable-all cannot leave resolver
    /// blocks behind, and so these names are never black-holed while bypass
    /// is off or the local resolver is not provably in use.
    pub fn doh_bypass_runtime_domains(&self) -> Vec<String> {
        if self.dns_bypass_would_enforce() && self.config.dns_bypass.block_public_doh {
            snm_core::WELL_KNOWN_DOH_DOMAINS
                .iter()
                .map(|domain| (*domain).to_string())
                .collect()
        } else {
            Vec::new()
        }
    }

    /// Receives fresh address correlations from the local DNS resolver and
    /// certificate-validated TLS observations. Only hostname-backed rules
    /// trigger a kernel reapply; ordinary numeric rules are completely
    /// unaffected by resolver traffic.
    ///
    /// `None` means "no new snapshot since the last delivery" — maintenance
    /// passes it after comparing revisions so unchanged answer maps are not
    /// cloned every tick. Pending deferred reapplies still advance on `None`
    /// calls so a queued correlation is never stranded.
    ///
    /// The first changed snapshot applies immediately so the correlation is
    /// in the kernel before the triggering DNS response/TLS flow proceeds.
    /// Bursts coalesce to at most one reapply per
    /// `DNS_CORRELATION_APPLY_MIN_INTERVAL_MS`; deferred snapshots stay
    /// pending and are picked up by the next observer-driven fast-maintenance
    /// or one-second fallback call once the interval elapses, keeping the
    /// apply rate bounded under hostile or pathological resolver churn.
    pub fn update_dns_answers(
        &mut self,
        revision: u64,
        answers: Option<snm_core::DnsAnswerSnapshot>,
    ) {
        if let Some(answers) = answers
            && !(revision == self.dns_answer_revision && answers == self.dns_answers)
        {
            self.dns_answer_revision = revision;
            self.dns_answers = answers;
            self.dns_apply_pending = true;
        }
        if !self.dns_apply_pending {
            return;
        }
        if !(self.config.enabled && self.uses_dns_correlated_rules()) {
            self.dns_apply_pending = false;
            return;
        }
        let now = state::now_unix_ms();
        if now < self.dns_apply_not_before_unix_ms {
            return;
        }
        self.dns_apply_not_before_unix_ms =
            now.saturating_add(DNS_CORRELATION_APPLY_MIN_INTERVAL_MS);
        match self.apply_current() {
            Ok(()) => self.dns_apply_pending = false,
            Err(e) => self.last_error = e,
        }
    }

    /// Reapply derived allow rules after DNS resolver settings change. This
    /// does not alter user policy and therefore does not need an audit entry.
    pub fn refresh_derived_rules(&mut self) {
        if self.config.enabled
            && let Err(e) = self.apply_current()
        {
            self.last_error = e;
        }
    }

    /// Refresh macOS pf enforcement evidence from the daemon's existing slow
    /// maintenance cadence. A missing owned anchor reference reruns the normal
    /// apply path at most once; the pure rate-limit policy bounds repeated
    /// repairs to one per minute and three per hour. Successful repairs are
    /// reprobed immediately so the status does not claim recovery merely
    /// because a mutating pfctl command exited successfully.
    #[cfg(target_os = "macos")]
    pub fn maintain_pf_enforcement(&mut self) {
        if !self.config.enabled {
            self.pf_enforcement = None;
            return;
        }

        let probed = self.executor.pf_enforcement_state();
        let repair_clock_ms = self.pf_anchor_repair_clock_start.elapsed().as_millis() as u64;
        let plan = snm_fw::macos::pf_anchor_repair_decision(
            probed,
            repair_clock_ms,
            self.pf_anchor_repair_rate_limit,
        );
        self.pf_anchor_repair_rate_limit = plan.rate_limit;
        self.pf_enforcement = Some(snm_core::PfEnforcementStatus {
            state: probed,
            repair_exhausted: plan.exhausted,
        });

        if plan.decision != snm_fw::macos::PfAnchorRepairDecision::Apply {
            return;
        }
        eprintln!(
            "spacenetmond: SpaceNetMon pf anchor reference is missing; running one bounded repair apply"
        );
        if self.apply_current().is_ok() {
            let after = self.executor.pf_enforcement_state();
            self.pf_enforcement = Some(snm_core::PfEnforcementStatus {
                state: after,
                repair_exhausted: plan.exhausted,
            });
        }
    }

    pub fn status(&self) -> FirewallDaemonStatus {
        #[cfg(target_os = "linux")]
        let prompt_overflow_count = self
            .prompt_engine
            .as_ref()
            .map(crate::firewall_prompt::FirewallPromptEngine::overflow_count)
            .unwrap_or(0);
        #[cfg(not(target_os = "linux"))]
        let prompt_overflow_count = 0;
        let remaining = self
            .pending
            .as_ref()
            .map(|pending| {
                pending
                    .rollback_unix_ms
                    .saturating_sub(state::now_unix_ms())
                    / 1000
            })
            .unwrap_or(0);
        FirewallDaemonStatus {
            enabled: self.config.enabled,
            active: self.active,
            backend: firewall_backend_name().into(),
            input_policy: self.config.input_policy.as_str().into(),
            mode: self.config.mode.as_str().into(),
            prompt_fail_open: self.config.prompt_fail_open,
            prompt_timeout_seconds: self.config.prompt_timeout_seconds,
            prompt_overflow_count,
            rule_count: self.config.rules.len(),
            inbound_service_count: self
                .config
                .services
                .iter()
                .filter(|service| service.enabled)
                .count(),
            inbound_services: self.config.services.clone(),
            rules: self.config.rules.clone(),
            rule_groups: self.config.groups.clone(),
            blocked: self
                .blocked_history
                .lock()
                .map(|history| history.clone())
                .unwrap_or_default(),
            rollback_count: self.rollback_count,
            pending_confirmation: self.pending.is_some(),
            pending_seconds_remaining: remaining,
            forwarding_detected: forwarding_detected(),
            forwarding: self.config.forwarding.clone(),
            forwarding_traffic: self.forwarding_traffic.clone(),
            external_firewall: self.external_firewall.clone(),
            threat_firewall_enabled: self.config.threat_firewall.enabled,
            threat_firewall_active: self.active
                && cfg!(any(
                    target_os = "linux",
                    target_os = "windows",
                    target_os = "macos"
                ))
                && self.config.threat_firewall.enabled
                && self.config.threat_firewall.indicator_count() > 0,
            threat_firewall_indicators: self.config.threat_firewall.indicator_count(),
            threat_firewall_domain_indicators: self.config.threat_firewall.domain_indicators,
            threat_firewall_domains: self.config.threat_firewall.domains.len(),
            threat_firewall_forward_exceptions: self
                .config
                .threat_firewall
                .forward_exceptions
                .len(),
            dns_bypass_enabled: self.config.dns_bypass.enabled,
            dns_bypass_active: self.dns_bypass_active(),
            dns_bypass_exceptions: self.config.dns_bypass.exceptions.len(),
            dns_bypass: self.config.dns_bypass.clone(),
            threat_indicator_hits: {
                #[cfg(target_os = "linux")]
                {
                    self.threat_hit_engine
                        .as_ref()
                        .map(crate::threat_hits::ThreatHitEngine::drain_indicator_hits)
                        .unwrap_or_default()
                }
                #[cfg(any(target_os = "windows", target_os = "macos"))]
                {
                    self.executor.threat_indicator_hits()
                }
                #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
                {
                    Vec::new()
                }
            },
            essential_dns_upstreams: {
                #[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
                {
                    crate::adblock::configured_essential_dns_upstreams()
                }
                #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
                {
                    Vec::new()
                }
            },
            // Filled by the IPC server, which coordinates the separate
            // resolver manager. Direct FirewallManager users see the explicit
            // disabled default rather than a misleading partial status.
            lan_dns: snm_core::LanDnsRuntimeStatus::default(),
            new_forwarded_devices: {
                #[cfg(target_os = "linux")]
                {
                    self.new_forwarded_devices
                        .lock()
                        .map(|mut pending| std::mem::take(&mut *pending))
                        .unwrap_or_default()
                }
                #[cfg(not(target_os = "linux"))]
                {
                    Vec::new()
                }
            },
            forwarded_device_rule_events: self
                .forwarded_device_rule_events
                .lock()
                .map(|mut pending| std::mem::take(&mut *pending))
                .unwrap_or_default(),
            last_error: self.last_error.clone(),
            // Filled by the IPC server, which owns process-start install-path
            // evidence. Direct FirewallManager users see the secure default.
            install_path_insecure: false,
            pf_enforcement: {
                #[cfg(target_os = "macos")]
                {
                    self.pf_enforcement
                }
                #[cfg(not(target_os = "macos"))]
                {
                    None
                }
            },
            other_ruleset: self.other_ruleset.clone(),
            warnings: {
                let mut warnings = firewall_coexistence_warnings();
                warnings.extend(firewall_rule_warnings(&self.config.rules));
                #[cfg(target_os = "linux")]
                {
                    for flowtable in self
                        .external_firewall
                        .flowtables
                        .iter()
                        .filter(|flowtable| !flowtable.forward_chains.is_empty())
                    {
                        let devices = if flowtable.devices.is_empty() {
                            "devices not shown".to_string()
                        } else {
                            format!("devices {}", flowtable.devices.join(", "))
                        };
                        warnings.push(format!(
                            "nftables flowtable {} {} {} ({devices}) is used by {}; hardware/software-offloaded forwarded flows may bypass SpaceNetMon userspace/NFQUEUE observability and enforcement after their initial packets. Detection is read-only and SpaceNetMon does not disable or modify the offload configuration",
                            flowtable.family,
                            flowtable.table,
                            flowtable.name,
                            flowtable.forward_chains.join(", ")
                        ));
                    }
                    if self.external_firewall.truncated {
                        warnings.push(
                            "the external nftables inventory was truncated at its bounded display cap; additional forwarding, NAT, or flowtable objects may exist beyond the analyzed prefix"
                                .into(),
                        );
                    }
                    if self.config.forwarding.enabled && self.active {
                        if let Some(error) = &self.forwarded_device_set_error {
                            warnings.push(format!(
                                "forwarded-device neighbour address sets are temporarily stale: {error}"
                            ));
                        }
                        warnings.extend(self.forwarded_device_interface_warnings.iter().cloned());
                        if self.forwarding_traffic.available {
                            if self.forwarding_traffic.top_talker_set_full {
                                warnings.push(format!(
                                    "a forwarded-device top-talker dynamic set is at its bounded capacity of {} entries per address family; additional devices may be absent until idle entries expire",
                                    self.forwarding_traffic.top_talker_set_limit_per_family
                                ));
                            }
                        } else if !self.forwarding_traffic.sample_pending
                            && !self.forwarding_traffic.detail.is_empty()
                        {
                            warnings.push(self.forwarding_traffic.detail.clone());
                        }
                        if self.known_forwarded_devices.len() >= MAX_KNOWN_FORWARDED_DEVICES {
                            warnings.push(format!(
                                "the daemon-lifetime forwarded-device notification inventory is at its bounded capacity of {MAX_KNOWN_FORWARDED_DEVICES} entries; additional device addresses will not produce new-device notifications until the daemon restarts"
                            ));
                        }
                    }
                }
                #[cfg(target_os = "linux")]
                if prompt_overflow_count > 0 {
                    warnings.push(format!(
                        "{prompt_overflow_count} connection(s) were blocked because the firewall prompt queue was full"
                    ));
                }
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                if let Some(error) = &self.kernel_counter_error {
                    warnings.push(format!(
                        "kernel firewall rule hit counters are temporarily unavailable: {error}"
                    ));
                }
                #[cfg(target_os = "linux")]
                if self
                    .config
                    .rules
                    .iter()
                    .any(|rule| rule.enabled && firewall_rule_program_scoped(rule))
                {
                    warnings.push(
                        "per-application rule hit counters count only userspace-attributed outbound TCP/UDP connection attempts"
                            .into(),
                    );
                }
                #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                if self.config.rules.iter().any(|rule| rule.enabled) {
                    warnings.push(
                        "per-rule hit counters are not implemented by this firewall backend yet"
                            .into(),
                    );
                }
                #[cfg(target_os = "macos")]
                if self.config.rules.iter().any(|rule| rule.enabled) {
                    warnings.push(
                        "per-rule hit counters are read from pf rule labels; the pfctl label-counter parsing is compile-checked but not runtime-validated"
                            .into(),
                    );
                }
                #[cfg(target_os = "linux")]
                if self.config.dns_bypass.enabled {
                    if self.dns_bypass_active() {
                        if self.config.dns_bypass.block_public_doh {
                            warnings.push(
                                "DNS-bypass protection refuses remote TCP/UDP ports 53 and 853 and a bounded built-in list of well-known public DNS-over-HTTPS endpoints; other DoH providers on port 443 are not comprehensively covered, and encrypted-DNS relays or VPN tunnels can still carry external DNS"
                                    .into(),
                            );
                        } else {
                            warnings.push(
                                "DNS-bypass protection refuses remote TCP/UDP ports 53 and 853; public DNS-over-HTTPS blocking is disabled, so clients can still bypass the resolver through any DoH provider"
                                    .into(),
                            );
                        }
                    } else if self.active {
                        warnings.push(
                            "DNS-bypass protection is enabled but not enforcing: the port-53/853 rules install only while the daemon resolver is bound on loopback and system DNS is verified to point at it"
                                .into(),
                        );
                    }
                }
                #[cfg(not(target_os = "linux"))]
                if self.config.dns_bypass.enabled {
                    warnings.push(
                        "DNS-bypass protection is stored but not enforced by this firewall backend yet"
                            .into(),
                    );
                }
                if self.config.threat_firewall.enabled {
                    if self.config.threat_firewall.domain_indicators > 0 {
                        warnings.push(
                            "domain threat indicators are enforced only when the daemon resolver or TLS-inspection path is active; direct-IP connections, clients using other DNS resolvers, and traffic outside TLS inspection remain covered only by numeric indicators or detection"
                                .into(),
                        );
                    }
                    #[cfg(target_os = "linux")]
                    if self.config.threat_firewall.indicator_count() > 0 {
                        warnings.push(
                            "numeric threat firewall entries are local outbound, new inbound, and routed/forwarded drop rules attributed to covering indicators on Linux; user inbound rules are inbound exceptions, host high-priority user exceptions do not apply to routed traffic, and already-established connections are not covered"
                                .into(),
                        );
                    }
                    #[cfg(target_os = "windows")]
                    if self.config.threat_firewall.indicator_count() > 0 {
                        warnings.push(format!(
                            "numeric threat firewall entries are enforced on Windows as bounded per-indicator WFP drop filters (at most {} aggregated entries) for local outbound, inbound, and routed/forwarded traffic; high-priority user rules outrank outbound drops while all user rules outrank inbound drops, ALE-layer drops classify new flows so already-established local connections are not covered while IPFORWARD drops classify every routed packet, per-indicator hit attribution uses a bounded classification-drop net-event queue correlated back to covering synchronized indicators when event tuples are exposed (overflow/unresolvable events are reported rather than guessed, and drops before daemon subscription/restart are never replayed), and the backend is compile-checked but not runtime-validated",
                            snm_fw::windows_plan::MAX_WINDOWS_THREAT_INDICATORS
                        ));
                    }
                    #[cfg(target_os = "macos")]
                    if self.config.threat_firewall.indicator_count() > 0 {
                        warnings.push(format!(
                            "numeric threat firewall entries are enforced on macOS as counter-enabled pf tables in the SpaceNetMon anchor for local outbound, inbound, and routed/forwarded traffic; ip:port indicators render as at most {} per-port tables with excess stored but not enforced, per-indicator hit attribution polls per-table-entry pf counters in bounded round-robin table slices (nested network rows reconstruct Linux-style covering-CIDR counts, but overlaps split across separate pf tables (notably network vs IP:port rows) cannot all be recovered, and per-entry counters add linear kernel-memory overhead), and the backend is compile-checked but not runtime-validated",
                            snm_fw::macos::MAX_MACOS_THREAT_IPPORT_PORTS
                        ));
                    }
                    #[cfg(not(any(
                        target_os = "linux",
                        target_os = "windows",
                        target_os = "macos"
                    )))]
                    if self.config.threat_firewall.indicator_count() > 0 {
                        warnings.push(
                            "numeric threat firewall enforcement is currently implemented only on Linux, Windows, and macOS; synchronized indicators are stored but not enforced by this backend"
                                .into(),
                        );
                    }
                    if !self.config.threat_firewall.forward_exceptions.is_empty() {
                        let count = self.config.threat_firewall.forward_exceptions.len();
                        warnings.push(format!(
                            "{count} routed threat exception(s) are configured: forwarded traffic from those explicit source entries skips numeric threat drops only; local outbound/inbound enforcement and the configured forwarding policy still apply"
                        ));
                        #[cfg(target_os = "linux")]
                        warnings.extend(routed_threat_exception_notes(
                            &self.config.threat_firewall.forward_exceptions,
                        ));
                        #[cfg(target_os = "windows")]
                        warnings.push(
                            "routed threat exceptions are enforced as higher-weight WFP permit filters at forward layers only while the forwarding tail accepts traffic; `if=` pins match the ingress interface index, `mac=` pins cannot be matched at Windows forward layers and those entries are skipped fail-closed"
                                .into(),
                        );
                        #[cfg(target_os = "macos")]
                        warnings.push(
                            "routed threat exceptions are enforced as `pass in ... to ! self` pf rules only while the forwarding tail accepts traffic; under a Drop or Reject forwarding policy they are skipped fail-closed, `if=` pins match the ingress interface, and `mac=` pins cannot be matched by pf and are skipped fail-closed"
                                .into(),
                        );
                        #[cfg(not(any(
                            target_os = "linux",
                            target_os = "windows",
                            target_os = "macos"
                        )))]
                        warnings.push(
                            "routed threat exceptions are stored but not enforced by this backend; numeric threat enforcement itself is not implemented on this platform"
                                .into(),
                        );
                    }
                    #[cfg(target_os = "linux")]
                    if self.config.enabled
                        && self.config.threat_firewall.indicator_count() > 0
                        && let Some(error) = &self.threat_hit_error
                    {
                        warnings.push(format!(
                            "numeric threat drops are enforced, but per-indicator hit attribution is temporarily unavailable: {error}"
                        ));
                    }
                }
                #[cfg(target_os = "windows")]
                if self.config.forwarding.enabled && !self.config.forwarding.zones.is_empty() {
                    warnings.push(
                        "Windows forwarding zones are accepted for configuration compatibility, but zone traffic counters are not implemented; the global forwarding drop policy is enforced"
                            .into(),
                    );
                }
                #[cfg(target_os = "macos")]
                if self.config.forwarding.enabled && !self.config.forwarding.zones.is_empty() {
                    warnings.push(
                        "macOS forwarding zones are accepted for configuration compatibility, but pf zone traffic counters are not implemented; the global forwarding policy is enforced"
                            .into(),
                    );
                }
                warnings.extend(self.executor.backend_warnings());
                warnings
            },
        }
    }
}

fn clear_pending_key() -> Result<(), String> {
    state::write_setting(PENDING_KEY, "").err_to_string()
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::state::StateDirTestGuard;
    use std::sync::{Arc, Mutex};

    struct FakeExecutor {
        calls: Arc<Mutex<Vec<String>>>,
        answer_snapshots: Arc<Mutex<Vec<snm_core::DnsAnswerSnapshot>>>,
    }

    impl FirewallExecutor for FakeExecutor {
        fn apply(
            &mut self,
            _config: &FirewallConfigState,
            dns_answers: &snm_core::DnsAnswerSnapshot,
            _local_dns_ready: bool,
        ) -> Result<(), String> {
            self.calls.lock().unwrap().push("apply".into());
            self.answer_snapshots
                .lock()
                .unwrap()
                .push(dns_answers.clone());
            Ok(())
        }

        fn clear(&mut self) -> Result<(), String> {
            self.calls.lock().unwrap().push("clear".into());
            Ok(())
        }

        #[cfg(target_os = "linux")]
        fn forwarding_traffic(
            &self,
            _forwarding: &FirewallForwardingConfig,
        ) -> Result<snm_core::FirewallForwardingTrafficStatus, String> {
            self.calls.lock().unwrap().push("forwarding-traffic".into());
            Ok(snm_core::FirewallForwardingTrafficStatus {
                available: true,
                detail: "fake forwarding counters".into(),
                ..Default::default()
            })
        }
    }

    #[test]
    fn safe_apply_rolls_back_expired_changes_and_confirm_keeps_them() {
        let dir = std::env::temp_dir().join(format!(
            "snm-firewall-manager-test-{}-{}",
            std::process::id(),
            state::now_unix_ms()
        ));
        let _state_dir_test_guard = StateDirTestGuard::set(&dir);
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut manager = FirewallManager::load_with_executor_and_engine_support(
            Box::new(FakeExecutor {
                calls: Arc::clone(&calls),
                answer_snapshots: Arc::new(Mutex::new(Vec::new())),
            }),
            false,
        );
        let actor = state::local_cli_actor();

        manager
            .set_input_policy(FirewallInputPolicy::Drop, actor.clone())
            .unwrap();
        assert!(!manager.status().pending_confirmation);
        manager.set_enabled(true, actor.clone()).unwrap();
        let status = manager.status();
        assert!(status.enabled);
        assert!(status.active);
        assert!(status.pending_confirmation);
        assert!(status.pending_seconds_remaining <= 30);

        manager
            .pending
            .as_mut()
            .expect("pending rollback")
            .rollback_unix_ms = state::now_unix_ms() - 1;
        manager.tick();
        let status = manager.status();
        assert!(!status.enabled);
        assert!(!status.active);
        assert!(!status.pending_confirmation);
        assert_eq!(status.rollback_count, 1);
        assert_eq!(calls.lock().unwrap().as_slice(), &["apply", "clear"]);

        manager.set_enabled(true, actor.clone()).unwrap();
        assert!(manager.status().pending_confirmation);
        manager.confirm_apply(actor.clone()).unwrap();
        assert!(!manager.status().pending_confirmation);
        assert!(manager.status().enabled);
        assert!(manager.status().active);
        assert_eq!(manager.status().rollback_count, 1);

        manager
            .set_input_policy(FirewallInputPolicy::Reject, actor.clone())
            .unwrap();
        assert!(manager.status().pending_confirmation);
        manager.rollback_apply(actor).unwrap();
        let status = manager.status();
        assert!(!status.pending_confirmation);
        assert_eq!(status.input_policy, "drop");
        assert_eq!(status.rollback_count, 2);
        assert!(status.enabled);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn prompt_timeout_is_bounded_and_defaults_to_thirty_seconds() {
        let mut config = FirewallConfigState::default();
        assert_eq!(config.prompt_timeout_seconds, 30);
        FirewallManager::validate(&config).unwrap();
        config.prompt_timeout_seconds = 4;
        assert!(
            FirewallManager::validate(&config)
                .unwrap_err()
                .contains("5-300")
        );
        config.prompt_timeout_seconds = 301;
        assert!(
            FirewallManager::validate(&config)
                .unwrap_err()
                .contains("5-300")
        );
        config.prompt_timeout_seconds = 300;
        FirewallManager::validate(&config).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn first_forwarding_sample_baselines_then_reports_only_new_device_keys_once() {
        let dir = std::env::temp_dir().join(format!(
            "snm-firewall-device-test-{}-{}",
            std::process::id(),
            state::now_unix_ms()
        ));
        let _state_dir_test_guard = StateDirTestGuard::set(&dir);
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut manager = FirewallManager::load_with_executor_and_engine_support(
            Box::new(FakeExecutor {
                calls,
                answer_snapshots: Arc::new(Mutex::new(Vec::new())),
            }),
            false,
        );
        manager.note_forwarded_devices(&["IPv4|192.0.2.10".to_string()], 1_000);
        assert!(manager.status().new_forwarded_devices.is_empty());

        manager.note_forwarded_devices(
            &[
                "IPv4|192.0.2.10".to_string(),
                "IPv4|192.0.2.11".to_string(),
                "IPv6|2001:db8::11".to_string(),
            ],
            2_000,
        );
        let events = manager.status().new_forwarded_devices;
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].address, "192.0.2.11");
        assert_eq!(events[0].family, "IPv4");
        assert_eq!(events[0].first_seen_unix_ms, 2_000);
        assert_eq!(events[1].address, "2001:db8::11");
        assert!(manager.status().new_forwarded_devices.is_empty());

        manager.note_forwarded_devices(&["IPv4|192.0.2.11".to_string()], 3_000);
        assert!(manager.status().new_forwarded_devices.is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn forwarding_counter_reads_keep_the_post_apply_rate_floor() {
        let dir = std::env::temp_dir().join(format!(
            "snm-firewall-forwarding-test-{}-{}",
            std::process::id(),
            state::now_unix_ms()
        ));
        let _state_dir_test_guard = StateDirTestGuard::set(&dir);
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut manager = FirewallManager::load_with_executor_and_engine_support(
            Box::new(FakeExecutor {
                calls: Arc::clone(&calls),
                answer_snapshots: Arc::new(Mutex::new(Vec::new())),
            }),
            false,
        );
        let read_count = || {
            calls
                .lock()
                .unwrap()
                .iter()
                .filter(|call| call.as_str() == "forwarding-traffic")
                .count()
        };

        manager.active = true;
        manager.config.enabled = true;
        manager.config.forwarding.enabled = true;
        manager.harvest_forwarding_traffic(false);
        assert_eq!(read_count(), 1);
        assert!(manager.forwarding_traffic.available);
        manager.harvest_forwarding_traffic(false);
        assert_eq!(
            read_count(),
            1,
            "ordinary ticks must wait for the periodic forwarding-counter interval"
        );

        manager.mark_forwarding_traffic_reset_by_apply();
        assert!(manager.forwarding_traffic.sample_pending);
        assert!(!manager.forwarding_traffic.available);
        assert!(manager.forwarding_traffic.detail.contains("reset"));
        manager.harvest_forwarding_traffic(true);
        assert_eq!(
            read_count(),
            1,
            "a ruleset application must not cause counter reads closer than the post-apply floor"
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        while read_count() == 1 {
            assert!(
                Instant::now() < deadline,
                "post-apply forwarding counter sample was not refreshed"
            );
            std::thread::sleep(Duration::from_millis(20));
            manager.harvest_forwarding_traffic(true);
        }
        assert_eq!(read_count(), 2);
        assert!(manager.forwarding_traffic.available);
        assert!(!manager.forwarding_traffic.sample_pending);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn forward_referenced_flowtables_surface_readonly_offload_warnings() {
        let dir = std::env::temp_dir().join(format!(
            "snm-firewall-flowtable-test-{}-{}",
            std::process::id(),
            state::now_unix_ms()
        ));
        let _state_dir_test_guard = StateDirTestGuard::set(&dir);
        let mut manager = FirewallManager::load_with_executor_and_engine_support(
            Box::new(FakeExecutor {
                calls: Arc::new(Mutex::new(Vec::new())),
                answer_snapshots: Arc::new(Mutex::new(Vec::new())),
            }),
            false,
        );
        manager.external_firewall = snm_core::ExternalFirewallReport {
            flowtables: vec![snm_core::NftFlowtableOffload {
                family: "inet".into(),
                table: "offload".into(),
                name: "fastpath".into(),
                devices: vec!["eth0".into(), "eth1".into()],
                forward_chains: vec!["inet offload chain forward".into()],
            }],
            truncated: true,
            ..Default::default()
        };
        let status = manager.status();
        assert!(
            status.warnings.iter().any(|warning| {
                warning.contains("nftables flowtable inet offload fastpath")
                    && warning.contains("devices eth0, eth1")
                    && warning.contains("may bypass")
                    && warning.contains("read-only")
            }),
            "missing flowtable offload warning: {:?}",
            status.warnings
        );
        assert!(
            status
                .warnings
                .iter()
                .any(|warning| warning.contains("external nftables inventory was truncated")),
            "missing truncation warning: {:?}",
            status.warnings
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn duplicate_matches_are_rejected_and_shadowing_is_warned() {
        let broad = FirewallRule {
            id: "broad".into(),
            enabled: true,
            action: RuleAction::Block,
            direction: RuleDirection::Outbound,
            protocol: Some("tcp".into()),
            ..Default::default()
        };
        let mut narrow = FirewallRule {
            id: "narrow".into(),
            enabled: true,
            action: RuleAction::Allow,
            direction: RuleDirection::Outbound,
            remote_host: Some("192.0.2.10".into()),
            remote_ports: vec![snm_core::PortRange::single(443)],
            protocol: Some("tcp".into()),
            ..Default::default()
        };
        assert_eq!(
            firewall_rule_warnings(&[broad.clone(), narrow.clone()]).len(),
            1
        );
        narrow.remote_host = None;
        narrow.remote_ports.clear();
        let config = FirewallConfigState {
            enabled: false,
            input_policy: FirewallInputPolicy::AllowAll,
            mode: FirewallMode::SilentAllow,
            prompt_fail_open: true,
            prompt_timeout_seconds: default_prompt_timeout_seconds(),
            rules: vec![broad, narrow],
            groups: default_rule_groups(),
            boot_id: current_boot_id(),
            builtin_rules_seed_version: 1,
            services: Vec::new(),
            forwarding: FirewallForwardingConfig::default(),
            threat_firewall: snm_core::ThreatFirewallConfig::default(),
            dns_bypass: snm_core::DnsBypassConfig::default(),
        };
        let error = FirewallManager::validate(&config).unwrap_err();
        assert!(error.contains("duplicate or conflicting"));
    }

    #[test]
    fn builtin_catalog_rules_are_seeded_once_and_renderable() {
        let mut config = FirewallConfigState::default();
        assert!(migrate_builtin_catalog_rules(&mut config));
        let count = config.rules.len();
        assert!(count > 0);
        assert!(config.rules.iter().any(|rule| {
            rule.group == "System updates" && rule.note.contains("catalog service")
        }));
        assert!(config.rules.iter().any(|rule| rule.group == "Time sync"));
        assert!(
            config
                .rules
                .iter()
                .any(|rule| rule.group == "Local network")
        );
        assert!(!migrate_builtin_catalog_rules(&mut config));
        assert_eq!(config.rules.len(), count);

        let removable = config.rules[0].id.clone();
        config.rules.retain(|rule| rule.id != removable);
        assert!(!migrate_builtin_catalog_rules(&mut config));
        assert!(!config.rules.iter().any(|rule| rule.id == removable));

        snm_fw::linux::render_nftables_script_full_with_mode(
            snm_fw::LINUX_NFT_TABLE,
            &config.rules,
            FirewallInputPolicy::AllowAll,
            &config.services,
            true,
            FirewallMode::SilentAllow,
        )
        .expect("built-in catalog rules must render");
    }

    /// A rule already covering a seed's destination under a different id —
    /// such as the positional `builtin-update-apple-0` ids produced by seed
    /// version 1 on macOS — must not receive a renamed duplicate.
    #[test]
    fn builtin_seed_migration_skips_existing_coverage_under_other_ids() {
        let mut config = FirewallConfigState::default();
        let seed = snm_core::builtin_service_rule_seeds(std::env::consts::OS)
            .into_iter()
            .find(|seed| seed.group == "System updates")
            .expect("an update seed exists");
        config.rules.push(builtin_allow_rule(
            "legacy-positional-id",
            "System updates",
            Some(seed.domain),
            seed.ports,
            seed.protocol,
            "Built-in catalog service destination: legacy",
            state::now_unix_ms(),
        ));
        assert!(migrate_builtin_catalog_rules(&mut config));
        let covering = config
            .rules
            .iter()
            .filter(|rule| {
                rule.remote_host.as_deref() == Some(seed.domain) && rule.group == "System updates"
            })
            .count();
        assert_eq!(covering, 1, "seed destination must not be duplicated");
        assert!(
            !config.rules.iter().any(|rule| rule.id == seed.id),
            "renamed seed id must not be added next to the legacy rule"
        );
    }

    #[test]
    fn persisted_firewall_config_supports_counter_baseline_and_legacy_format() {
        let mut config = FirewallConfigState::default();
        config.rules.push(FirewallRule {
            id: "counted".into(),
            hit_count: 7,
            ..Default::default()
        });
        let mut samples = std::collections::HashMap::new();
        samples.insert("counted".to_string(), 42_u64);
        let mut lifetime_seen = HashSet::new();
        lifetime_seen.insert("counted".to_string());
        let persisted = PersistedFirewallConfig {
            config: config.clone(),
            kernel_counter_samples: samples.clone(),
            lifetime_process_seen: lifetime_seen,
        };
        let encoded = serde_json::to_string(&persisted).unwrap();
        assert!(
            encoded.contains("\"enabled\""),
            "counter metadata must remain a flattened optional sibling so older builds can still read the policy: {encoded}"
        );
        let legacy_compatible: FirewallConfigState = serde_json::from_str(&encoded).unwrap();
        assert_eq!(legacy_compatible.rules[0].id, "counted");
        let (decoded, decoded_samples, decoded_seen) =
            parse_persisted_firewall_config(&encoded).unwrap();
        assert_eq!(decoded.rules[0].hit_count, 7);
        assert_eq!(decoded_samples.get("counted"), Some(&42));
        assert!(decoded_seen.contains("counted"));

        let legacy = serde_json::to_string(&config).unwrap();
        let (decoded, decoded_samples, decoded_seen) =
            parse_persisted_firewall_config(&legacy).unwrap();
        assert_eq!(decoded.rules[0].id, "counted");
        assert!(decoded_samples.is_empty());
        assert!(decoded_seen.is_empty());
    }

    #[test]
    fn once_lifetime_expires_only_after_a_verified_hit() {
        let mut rule = FirewallRule {
            id: "once".into(),
            enabled: true,
            action: RuleAction::Block,
            direction: RuleDirection::Outbound,
            lifetime: snm_core::RuleLifetime::Once,
            ..Default::default()
        };
        assert!(!rule_lifetime_expired(&rule, state::now_unix_ms()));
        rule.hit_count = 1;
        assert!(rule_lifetime_expired(&rule, state::now_unix_ms()));

        let permanent = FirewallRule {
            hit_count: 1,
            ..Default::default()
        };
        assert!(!rule_lifetime_expired(&permanent, state::now_unix_ms()));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn changing_until_app_identity_resets_process_lifetime_state() {
        let previous = vec![FirewallRule {
            id: "until".into(),
            program: Some("/usr/bin/a".into()),
            lifetime: snm_core::RuleLifetime::UntilAppExits,
            ..Default::default()
        }];
        let mut changed = previous.clone();
        changed[0].program = Some("/usr/bin/b".into());
        let mut seen = HashSet::from(["until".to_string()]);
        let mut running = HashSet::from(["until".to_string()]);
        reset_until_app_tracking_for_changed_rules(&previous, &changed, &mut seen, &mut running);
        assert!(seen.is_empty());
        assert!(running.is_empty());

        let mut seen = HashSet::from(["until".to_string()]);
        let mut running = HashSet::from(["until".to_string()]);
        reset_until_app_tracking_for_changed_rules(&previous, &previous, &mut seen, &mut running);
        assert!(seen.contains("until"));
        assert!(running.contains("until"));
    }

    #[test]
    fn once_hit_counting_starts_when_the_lifetime_is_adopted() {
        let previous = vec![FirewallRule {
            id: "counted".into(),
            hit_count: 10,
            last_hit_unix_ms: 900,
            ..Default::default()
        }];
        let mut replacement = vec![FirewallRule {
            id: "counted".into(),
            hit_count: 10,
            last_hit_unix_ms: 900,
            lifetime: snm_core::RuleLifetime::Once,
            ..Default::default()
        }];
        prepare_lifetime_hit_baselines(&previous, &mut replacement);
        assert_eq!(replacement[0].lifetime_hit_baseline, 10);
        assert!(!rule_lifetime_expired(&replacement[0], 1_000));
        replacement[0].hit_count = 11;
        replacement[0].last_hit_unix_ms = 0;
        assert!(rule_lifetime_expired(&replacement[0], 1_000));

        let mut continued = replacement.clone();
        continued[0].lifetime_hit_baseline = 0;
        prepare_lifetime_hit_baselines(&replacement, &mut continued);
        assert_eq!(
            continued[0].lifetime_hit_baseline, 10,
            "editing an existing Once rule must not reset its lifetime baseline"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn until_app_exits_requires_a_seen_process_to_stop() {
        let rule = FirewallRule {
            id: "app-rule".into(),
            enabled: true,
            action: RuleAction::Block,
            direction: RuleDirection::Outbound,
            program: Some("/usr/bin/example".into()),
            protocol: Some("tcp".into()),
            lifetime: snm_core::RuleLifetime::UntilAppExits,
            ..Default::default()
        };
        let mut seen = HashSet::new();
        let mut running = HashSet::new();
        assert!(!until_app_exits_rule_expired(&rule, &seen, &running));
        running.insert("app-rule".to_string());
        assert!(!until_app_exits_rule_expired(&rule, &seen, &running));
        seen.insert("app-rule".to_string());
        assert!(!until_app_exits_rule_expired(&rule, &seen, &running));
        running.clear();
        assert!(until_app_exits_rule_expired(&rule, &seen, &running));

        let mut permanent = rule.clone();
        permanent.lifetime = snm_core::RuleLifetime::Permanent;
        assert!(!until_app_exits_rule_expired(&permanent, &seen, &running));
    }

    #[test]
    fn exact_rule_hits_update_hit_metadata() {
        let mut config = FirewallConfigState::default();
        config.rules.push(FirewallRule {
            id: "block-test".into(),
            hit_count: 2,
            last_hit_unix_ms: 10,
            ..Default::default()
        });
        assert!(record_firewall_rule_hit_parts(
            &mut config,
            "block-test",
            3,
            99
        ));
        assert_eq!(config.rules[0].hit_count, 5);
        assert_eq!(config.rules[0].last_hit_unix_ms, 99);
    }

    #[test]
    fn kernel_counter_samples_merge_once_and_handle_counter_reset() {
        let mut config = FirewallConfigState::default();
        config.rules.push(FirewallRule {
            id: "counted".into(),
            enabled: true,
            hit_count: 10,
            last_hit_unix_ms: 5,
            ..Default::default()
        });
        config.rules.push(FirewallRule {
            id: "program".into(),
            enabled: true,
            program: Some("/usr/bin/example".into()),
            ..Default::default()
        });
        let tag = snm_fw::linux::firewall_rule_counter_tag("counted");
        let program_tag = snm_fw::linux::firewall_rule_counter_tag("program");
        let mut samples = std::collections::HashMap::new();
        let mut counters = std::collections::HashMap::new();
        counters.insert(tag.clone(), 3_u64);
        counters.insert(program_tag, 99_u64);
        assert!(merge_kernel_counter_samples(
            &mut config,
            &mut samples,
            &counters,
            1_000
        ));
        assert_eq!(config.rules[0].hit_count, 13);
        assert_eq!(config.rules[0].last_hit_unix_ms, 1_000);
        assert_eq!(config.rules[1].hit_count, 0);
        assert!(!merge_kernel_counter_samples(
            &mut config,
            &mut samples,
            &counters,
            1_100
        ));
        counters.insert(tag.clone(), 2);
        assert!(merge_kernel_counter_samples(
            &mut config,
            &mut samples,
            &counters,
            1_200
        ));
        assert_eq!(config.rules[0].hit_count, 15);
        config.rules[0].enabled = false;
        counters.insert(tag.clone(), 5);
        assert!(merge_kernel_counter_samples(
            &mut config,
            &mut samples,
            &counters,
            1_300
        ));
        assert_eq!(
            config.rules[0].hit_count, 18,
            "hits already present before a disable/reapply must remain cumulative"
        );

        samples.insert("counted".into(), 100);
        counters.insert(tag.clone(), 120);
        assert!(merge_kernel_counter_samples(
            &mut config,
            &mut samples,
            &counters,
            1_400
        ));
        assert_eq!(config.rules[0].hit_count, 38);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tick_removes_hit_once_rules_and_exited_until_app_rules() {
        let dir = std::env::temp_dir().join(format!(
            "snm-firewall-lifetime-test-{}-{}",
            std::process::id(),
            state::now_unix_ms()
        ));
        let _state_dir_test_guard = StateDirTestGuard::set(&dir);
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut manager = FirewallManager::load_with_executor_and_engine_support(
            Box::new(FakeExecutor {
                calls: Arc::clone(&calls),
                answer_snapshots: Arc::new(Mutex::new(Vec::new())),
            }),
            false,
        );
        let once = FirewallRule {
            id: "once-static".into(),
            enabled: true,
            action: RuleAction::Block,
            direction: RuleDirection::Outbound,
            remote_host: Some("192.0.2.10".into()),
            protocol: Some("tcp".into()),
            lifetime: snm_core::RuleLifetime::Once,
            ..Default::default()
        };
        let until = FirewallRule {
            id: "until-program".into(),
            enabled: true,
            action: RuleAction::Block,
            direction: RuleDirection::Outbound,
            program: Some("/definitely/not/a/spacenetmon-test-binary".into()),
            protocol: Some("tcp".into()),
            lifetime: snm_core::RuleLifetime::UntilAppExits,
            ..Default::default()
        };
        let mut invalid_until = until.clone();
        invalid_until.id = "invalid-until".into();
        invalid_until.program = None;
        assert!(
            manager
                .set_rules(vec![invalid_until], state::local_cli_actor())
                .unwrap_err()
                .contains("requires an exact application")
        );
        manager
            .set_rules(vec![once, until], state::local_cli_actor())
            .unwrap();
        assert_eq!(manager.config.rules.len(), 2);
        manager.tick();
        assert_eq!(
            manager.config.rules.len(),
            2,
            "unhit once rules and never-seen until-app-exits rules must remain active"
        );

        manager
            .config
            .rules
            .iter_mut()
            .find(|rule| rule.id == "once-static")
            .unwrap()
            .hit_count = 1;
        manager
            .lifetime_process_seen
            .insert("until-program".to_string());
        manager.tick();
        assert!(
            manager.config.rules.is_empty(),
            "hit once rules and seen-then-exited application rules must be removed: {:?}",
            manager.config.rules
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn replacement_rules_cannot_rewind_hit_metadata() {
        let existing = vec![FirewallRule {
            id: "counted".into(),
            hit_count: 10,
            last_hit_unix_ms: 1_000,
            ..Default::default()
        }];
        let mut replacement = vec![FirewallRule {
            id: "counted".into(),
            hit_count: 4,
            last_hit_unix_ms: 900,
            ..Default::default()
        }];
        preserve_monotonic_hit_metadata(&existing, &mut replacement);
        assert_eq!(replacement[0].hit_count, 10);
        assert_eq!(replacement[0].last_hit_unix_ms, 1_000);
    }

    #[test]
    fn protected_groups_cannot_be_disabled_and_expired_rules_are_not_enforced() {
        let mut config = FirewallConfigState {
            enabled: false,
            input_policy: FirewallInputPolicy::AllowAll,
            mode: FirewallMode::SilentAllow,
            prompt_fail_open: true,
            prompt_timeout_seconds: default_prompt_timeout_seconds(),
            rules: vec![FirewallRule {
                id: "expired".into(),
                enabled: true,
                action: RuleAction::Block,
                direction: RuleDirection::Outbound,
                lifetime: snm_core::RuleLifetime::Timed { seconds: 1 },
                created_unix_ms: 1,
                ..Default::default()
            }],
            groups: default_rule_groups(),
            boot_id: current_boot_id(),
            builtin_rules_seed_version: 1,
            services: Vec::new(),
            forwarding: FirewallForwardingConfig::default(),
            threat_firewall: snm_core::ThreatFirewallConfig::default(),
            dns_bypass: snm_core::DnsBypassConfig::default(),
        };
        assert!(config_with_enforceable_rules(&config).rules.is_empty());
        config
            .groups
            .iter_mut()
            .find(|group| group.name == "Essentials")
            .unwrap()
            .enabled = false;
        let error = FirewallManager::validate(&config).unwrap_err();
        assert!(error.contains("protected"));
    }
    fn blocked_event(id: &str, count: u32) -> FirewallBlockedConnection {
        FirewallBlockedConnection {
            id: id.into(),
            time_unix_ms: 1_000,
            process_name: "example".into(),
            pid: Some(10),
            process_path: Some("/usr/bin/example".into()),
            source: "192.0.2.1".into(),
            source_port: Some(40000),
            destination: "192.0.2.10".into(),
            destination_port: Some(443),
            protocol: "tcp".into(),
            direction: "outbound".into(),
            rule_id: None,
            reason: "blocked".into(),
            decision_source: "test".into(),
            decision_kind: "test".into(),
            decision_subject: "test".into(),
            decision_rule_action: String::new(),
            decision_rule_group: String::new(),
            count,
        }
    }

    #[test]
    fn blocked_history_aggregates_repeated_flows_and_stays_bounded() {
        let mut history = Vec::new();
        append_blocked_history(&mut history, vec![blocked_event("one", 1)]);
        append_blocked_history(&mut history, vec![blocked_event("two", 2)]);
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].count, 3);
        let mut inbound = blocked_event("three", 1);
        inbound.direction = "inbound".into();
        append_blocked_history(&mut history, vec![inbound]);
        assert_eq!(history.len(), 2);
        for index in 0..150 {
            let mut event = blocked_event(&format!("event-{index}"), 1);
            event.destination = format!("192.0.2.{index}");
            append_blocked_history(&mut history, vec![event]);
        }
        assert_eq!(history.len(), MAX_BLOCKED_HISTORY);
        assert_eq!(history[0].destination, "192.0.2.149");
    }

    #[test]
    fn dns_correlation_applies_synchronously_and_coalesces_bursts() {
        let dir = std::env::temp_dir().join(format!(
            "snm-firewall-dns-correlation-test-{}-{}",
            std::process::id(),
            state::now_unix_ms()
        ));
        let _state_dir_test_guard = StateDirTestGuard::set(&dir);
        let calls = Arc::new(Mutex::new(Vec::new()));
        let snapshots = Arc::new(Mutex::new(Vec::new()));
        let mut manager = FirewallManager::load_with_executor_and_engine_support(
            Box::new(FakeExecutor {
                calls: Arc::clone(&calls),
                answer_snapshots: Arc::clone(&snapshots),
            }),
            false,
        );
        let actor = state::local_cli_actor();
        manager.set_enabled(true, actor.clone()).unwrap();
        manager
            .set_rules(
                vec![FirewallRule {
                    id: "host".into(),
                    enabled: true,
                    action: RuleAction::Block,
                    direction: RuleDirection::Outbound,
                    remote_host: Some("blocked.example.test".into()),
                    ..Default::default()
                }],
                actor,
            )
            .unwrap();
        let baseline = calls.lock().unwrap().len();

        // The first changed snapshot applies immediately — this is the call
        // the correlation observer makes before the DNS response or
        // validated TLS plaintext proceeds, so the client's first connection
        // after the answer is already covered by the kernel ruleset.
        let mut answers = snm_core::DnsAnswerSnapshot::new();
        answers.insert(
            "blocked.example.test".into(),
            vec![std::net::IpAddr::from([192, 0, 2, 77])],
        );
        manager.update_dns_answers(1, Some(answers.clone()));
        assert_eq!(calls.lock().unwrap().len(), baseline + 1);
        assert_eq!(
            snapshots.lock().unwrap().last().unwrap(),
            &answers,
            "the correlation snapshot must reach the kernel apply path"
        );
        // The observed address expands the dormant hostname rule in the
        // rendered nftables ruleset.
        let script =
            snm_fw::linux::render_nftables_script_request(snm_fw::linux::NftRenderRequest {
                table: snm_fw::LINUX_NFT_TABLE,
                rules: &manager.config.rules,
                input_policy: manager.config.input_policy,
                inbound_services: &manager.config.services,
                prompt_fail_open: manager.config.prompt_fail_open,
                mode: manager.config.mode,
                essential_dns_upstreams: &crate::adblock::configured_essential_dns_upstreams(),
                dns_answers: Some(&manager.dns_answers),
                ..Default::default()
            })
            .unwrap();
        assert!(script.contains("ip daddr 192.0.2.77"));

        // Bursts coalesce: a second change inside the interval is stored and
        // stays pending rather than spawning another kernel reapply.
        let mut wider = answers.clone();
        wider.insert(
            "blocked.example.test".into(),
            vec![
                std::net::IpAddr::from([192, 0, 2, 77]),
                std::net::IpAddr::from([192, 0, 2, 78]),
            ],
        );
        manager.dns_apply_not_before_unix_ms =
            state::now_unix_ms().saturating_add(DNS_CORRELATION_APPLY_MIN_INTERVAL_MS);
        manager.update_dns_answers(2, Some(wider.clone()));
        assert_eq!(calls.lock().unwrap().len(), baseline + 1);
        assert_eq!(manager.dns_answers, wider);
        // The deferred snapshot is applied by the next observer-driven fast
        // maintenance or one-second fallback call once the interval has
        // elapsed; the revision-gated path passes `None` when no newer
        // snapshot exists, and the pending apply must still advance.
        manager.dns_apply_not_before_unix_ms = 0;
        manager.update_dns_answers(2, None);
        assert_eq!(calls.lock().unwrap().len(), baseline + 2);

        // An unchanged snapshot with nothing pending never reapplies.
        manager.update_dns_answers(2, None);
        assert_eq!(calls.lock().unwrap().len(), baseline + 2);
        manager.update_dns_answers(2, Some(wider));
        assert_eq!(calls.lock().unwrap().len(), baseline + 2);

        // Removing the hostname rule stops correlation-driven applies and
        // drops any pending state.
        manager
            .set_rules(
                vec![FirewallRule {
                    id: "plain".into(),
                    enabled: true,
                    action: RuleAction::Block,
                    direction: RuleDirection::Outbound,
                    remote_host: Some("192.0.2.10".into()),
                    ..Default::default()
                }],
                state::local_cli_actor(),
            )
            .unwrap();
        let settled = calls.lock().unwrap().len();
        let mut removed = snm_core::DnsAnswerSnapshot::new();
        removed.insert(
            "gone.example.test".into(),
            vec![std::net::IpAddr::from([192, 0, 2, 90])],
        );
        manager.update_dns_answers(3, Some(removed));
        assert_eq!(calls.lock().unwrap().len(), settled);
        assert!(!manager.dns_apply_pending);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn dns_bypass_gate_controls_enforcement_and_doh_domains() {
        let dir = std::env::temp_dir().join(format!(
            "snm-firewall-bypass-test-{}-{}",
            std::process::id(),
            state::now_unix_ms()
        ));
        let _state_dir_test_guard = StateDirTestGuard::set(&dir);
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut manager = FirewallManager::load_with_executor_and_engine_support(
            Box::new(FakeExecutor {
                calls: Arc::clone(&calls),
                answer_snapshots: Arc::new(Mutex::new(Vec::new())),
            }),
            false,
        );
        let actor = state::local_cli_actor();

        // Invalid or non-canonical exceptions are rejected before any state
        // changes.
        assert!(
            manager
                .set_dns_bypass(
                    snm_core::DnsBypassConfig {
                        enabled: true,
                        exceptions: vec!["0.0.0.0/0".into()],
                        ..Default::default()
                    },
                    actor.clone(),
                )
                .is_err()
        );
        assert!(
            manager
                .set_dns_bypass(
                    snm_core::DnsBypassConfig {
                        enabled: true,
                        exceptions: vec!["192.0.2.7/24".into()],
                        ..Default::default()
                    },
                    actor.clone(),
                )
                .is_err()
        );
        assert!(!manager.status().dns_bypass_enabled);

        // A valid opt-in is stored but stays gated while the runtime
        // resolver-verified flag is false, even with the firewall active.
        manager
            .set_dns_bypass(
                snm_core::DnsBypassConfig {
                    enabled: true,
                    block_public_doh: true,
                    exceptions: vec!["192.0.3.0/24".into()],
                },
                actor.clone(),
            )
            .unwrap();
        manager.set_enabled(true, actor.clone()).unwrap();
        assert!(manager.status().dns_bypass_enabled);
        assert!(!manager.status().dns_bypass_active);
        assert_eq!(manager.status().dns_bypass_exceptions, 1);
        assert!(manager.doh_bypass_runtime_domains().is_empty());
        assert!(manager.dns_bypass_enabled());
        let applies_at_gate_open = calls.lock().unwrap().len();

        // Opening the runtime gate re-renders so the rejects appear exactly
        // when resolution is provably local; the DoH domain index and the
        // sync key follow the gate.
        let key_before = manager.doh_bypass_domain_sync_key();
        manager.set_local_dns_ready(true);
        assert!(manager.dns_bypass_active());
        assert!(manager.status().dns_bypass_active);
        assert_eq!(
            manager.doh_bypass_runtime_domains().len(),
            snm_core::WELL_KNOWN_DOH_DOMAINS.len()
        );
        assert_ne!(manager.doh_bypass_domain_sync_key(), key_before);
        assert_eq!(calls.lock().unwrap().len(), applies_at_gate_open + 1);
        // Re-signaling the same state is a no-op.
        manager.set_local_dns_ready(true);
        assert_eq!(calls.lock().unwrap().len(), applies_at_gate_open + 1);

        // block_public_doh=false keeps the packet rejects but empties the
        // resolver-side domain set.
        manager
            .set_dns_bypass(
                snm_core::DnsBypassConfig {
                    enabled: true,
                    block_public_doh: false,
                    exceptions: vec!["192.0.3.0/24".into()],
                },
                actor.clone(),
            )
            .unwrap();
        assert!(manager.dns_bypass_active());
        assert!(manager.doh_bypass_runtime_domains().is_empty());

        // Closing the gate re-renders again so the ruleset returns to a
        // non-bypass state; the stored opt-in survives.
        manager.set_local_dns_ready(false);
        assert!(!manager.dns_bypass_active());
        assert!(manager.status().dns_bypass_enabled);
        assert!(manager.status().warnings.iter().any(|warning| {
            warning.contains("DNS-bypass protection is enabled but not enforcing")
        }));

        // Disabling the opt-in syncs a disabled policy into the status.
        manager
            .set_dns_bypass(snm_core::DnsBypassConfig::default(), actor)
            .unwrap();
        assert!(!manager.status().dns_bypass_enabled);
        assert!(!manager.dns_bypass_enabled());

        let _ = std::fs::remove_dir_all(dir);
    }

    fn test_forwarded_device_rule(id: &str) -> ForwardedDeviceRule {
        ForwardedDeviceRule {
            id: id.into(),
            device_ref: format!("device-{id}"),
            label: format!("Device {id}"),
            device_mac: Some("3c:22:fb:11:22:33".into()),
            device_ips: vec!["192.0.2.10".into()],
            match_by: snm_core::ForwardedDeviceMatchBy::Mac,
            direction: snm_core::ForwardedDeviceRuleDirection::Both,
            action: snm_core::ForwardedDeviceRuleAction::Drop,
            destination: None,
            protocol: None,
            remote_ports: Vec::new(),
            interface: Some("lan0".into()),
            zone_id: None,
            group: "Devices".into(),
            expiry: snm_core::ForwardedDeviceRuleExpiry::Never,
            enabled: true,
            created_by: "tester".into(),
            created_unix_ms: 1,
            note: String::new(),
            hit_count: 0,
            last_hit_unix_ms: 0,
        }
    }

    #[test]
    fn forwarded_device_rule_change_events_cover_create_change_delete_and_order() {
        let first = test_forwarded_device_rule("one");
        let second = test_forwarded_device_rule("two");
        let created = forwarded_device_rule_change_events(&[], std::slice::from_ref(&first));
        assert!(created[0].contains("was created"), "{created:?}");
        let mut changed = first.clone();
        changed.action = snm_core::ForwardedDeviceRuleAction::Allow;
        let events = forwarded_device_rule_change_events(std::slice::from_ref(&first), &[changed]);
        assert!(events[0].contains("was changed"), "{events:?}");
        let events = forwarded_device_rule_change_events(std::slice::from_ref(&first), &[]);
        assert!(events[0].contains("was deleted"), "{events:?}");
        let events =
            forwarded_device_rule_change_events(&[first.clone(), second.clone()], &[second, first]);
        assert_eq!(
            events,
            vec!["Forwarded-device rule order was changed".to_string()]
        );

        // Hit-counter reconciliation metadata alone is not a policy change.
        let mut hit_changed = test_forwarded_device_rule("one");
        hit_changed.hit_count = 42;
        hit_changed.last_hit_unix_ms = 99;
        assert!(
            forwarded_device_rule_change_events(
                &[test_forwarded_device_rule("one")],
                &[hit_changed]
            )
            .is_empty()
        );
    }

    #[test]
    fn forwarded_device_rule_replacement_persists_and_expiry_removes_once() {
        let dir = std::env::temp_dir().join(format!(
            "snm-forwarded-device-expiry-test-{}-{}",
            std::process::id(),
            state::now_unix_ms()
        ));
        let _state_dir_test_guard = StateDirTestGuard::set(&dir);
        let calls = Arc::new(Mutex::new(Vec::new()));
        let executor = || FakeExecutor {
            calls: Arc::clone(&calls),
            answer_snapshots: Arc::new(Mutex::new(Vec::new())),
        };
        let actor = state::local_cli_actor();
        let mut manager =
            FirewallManager::load_with_executor_and_engine_support(Box::new(executor()), false);
        let mut rule = test_forwarded_device_rule("expiring");
        rule.match_by = snm_core::ForwardedDeviceMatchBy::Ip;
        rule.expiry = snm_core::ForwardedDeviceRuleExpiry::At {
            unix_ms: state::now_unix_ms() + 60_000,
        };
        manager
            .replace_forwarded_device_rules(vec![rule.clone()], actor)
            .unwrap();

        let mut reloaded =
            FirewallManager::load_with_executor_and_engine_support(Box::new(executor()), false);
        assert_eq!(
            reloaded.config.forwarding.device_rules.len(),
            1,
            "device-rule replacement must be stored in the admin policy database"
        );

        reloaded.config.forwarding.device_rules[0].expiry =
            snm_core::ForwardedDeviceRuleExpiry::At {
                unix_ms: state::now_unix_ms().saturating_sub(1),
            };
        reloaded.tick();
        assert!(reloaded.config.forwarding.device_rules.is_empty());
        let status = reloaded.status();
        assert!(
            status
                .forwarded_device_rule_events
                .iter()
                .any(|event| event.contains("expired and was removed")),
            "expiry must emit a drained Events-tab message: {:?}",
            status.forwarded_device_rule_events
        );
        assert!(
            reloaded.status().forwarded_device_rule_events.is_empty(),
            "forwarded-device events must drain exactly once"
        );

        let reloaded_after_expiry =
            FirewallManager::load_with_executor_and_engine_support(Box::new(executor()), false);
        assert!(
            reloaded_after_expiry
                .config
                .forwarding
                .device_rules
                .is_empty(),
            "expiry removal must be persisted"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn unconfirmed_forwarded_device_rule_safe_apply_rolls_back_and_reports() {
        let dir = std::env::temp_dir().join(format!(
            "snm-forwarded-device-rollback-test-{}-{}",
            std::process::id(),
            state::now_unix_ms()
        ));
        let _state_dir_test_guard = StateDirTestGuard::set(&dir);
        let calls = Arc::new(Mutex::new(Vec::new()));
        let executor = || FakeExecutor {
            calls: Arc::clone(&calls),
            answer_snapshots: Arc::new(Mutex::new(Vec::new())),
        };
        let actor = state::local_cli_actor();
        let mut manager =
            FirewallManager::load_with_executor_and_engine_support(Box::new(executor()), false);
        let mut rule = test_forwarded_device_rule("rollback-me");
        rule.match_by = snm_core::ForwardedDeviceMatchBy::Ip;
        manager.set_enabled(true, actor.clone()).unwrap();
        assert!(
            manager.pending.is_none(),
            "an empty accept-all firewall does not itself require confirmation"
        );
        manager
            .replace_forwarded_device_rules(vec![rule], actor)
            .unwrap();
        assert!(manager.pending.is_some());
        assert_eq!(manager.config.forwarding.device_rules.len(), 1);
        if let Some(pending) = manager.pending.as_mut() {
            pending.rollback_unix_ms = 0;
        }
        manager.tick();
        assert!(
            manager.config.forwarding.device_rules.is_empty(),
            "unconfirmed safe apply must restore the pre-change device-rule table"
        );
        assert!(
            manager.config.enabled,
            "rollback returns to the pre-change firewall master state"
        );
        let status = manager.status();
        assert!(
            status
                .forwarded_device_rule_events
                .iter()
                .any(|event| event.contains("Safe-apply rollback") && event.contains("was deleted")),
            "rollback must emit a user-visible device-rule event: {:?}",
            status.forwarded_device_rule_events
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn forwarded_device_rules_follow_rule_group_rename_and_delete() {
        let dir = std::env::temp_dir().join(format!(
            "snm-forwarded-device-group-test-{}-{}",
            std::process::id(),
            state::now_unix_ms()
        ));
        let _state_dir_test_guard = StateDirTestGuard::set(&dir);
        let calls = Arc::new(Mutex::new(Vec::new()));
        let executor = || FakeExecutor {
            calls: Arc::clone(&calls),
            answer_snapshots: Arc::new(Mutex::new(Vec::new())),
        };
        let actor = state::local_cli_actor();
        let mut manager =
            FirewallManager::load_with_executor_and_engine_support(Box::new(executor()), false);
        manager
            .create_rule_group("DeviceOps".into(), actor.clone())
            .unwrap();
        let mut rule = test_forwarded_device_rule("grouped");
        rule.group = "DeviceOps".into();
        manager
            .replace_forwarded_device_rules(vec![rule], actor.clone())
            .unwrap();
        manager
            .rename_rule_group("DeviceOps".into(), "DeviceOpsRenamed".into(), actor.clone())
            .unwrap();
        assert_eq!(
            manager.config.forwarding.device_rules[0].group, "DeviceOpsRenamed",
            "renaming a rule group must keep device rules attached instead of orphaning them"
        );
        manager
            .delete_rule_group("DeviceOpsRenamed".into(), actor)
            .unwrap();
        assert!(
            manager.config.forwarding.device_rules.is_empty(),
            "deleting a rule group must remove device rules consistently with host rules"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn enforceable_forwarded_device_rules_exclude_disabled_groups_and_expired_rules() {
        let mut config = FirewallConfigState {
            groups: vec![FirewallRuleGroup {
                name: "Devices".into(),
                enabled: false,
                built_in: true,
                protected: false,
                note: String::new(),
            }],
            forwarding: FirewallForwardingConfig {
                enabled: true,
                policy: ForwardingPolicy::Accept,
                zones: Vec::new(),
                device_rules: vec![test_forwarded_device_rule("grouped")],
            },
            ..Default::default()
        };
        assert!(
            config_with_enforceable_rules(&config)
                .forwarding
                .device_rules
                .is_empty(),
            "a disabled Devices group must suppress rendered device rules"
        );
        config.groups[0].enabled = true;
        config.forwarding.device_rules[0].expiry =
            snm_core::ForwardedDeviceRuleExpiry::At { unix_ms: 1 };
        assert!(
            config_with_enforceable_rules(&config)
                .forwarding
                .device_rules
                .is_empty(),
            "expired device rules must not render while removal is pending"
        );
    }

    #[test]
    fn enabled_forwarded_device_rule_requires_safe_apply() {
        assert!(FirewallManager::requires_safe_apply(&FirewallConfigState {
            forwarding: FirewallForwardingConfig {
                enabled: true,
                policy: ForwardingPolicy::Accept,
                zones: Vec::new(),
                device_rules: vec![test_forwarded_device_rule("safe")],
            },
            ..Default::default()
        }));
        let mut disabled = test_forwarded_device_rule("safe");
        disabled.enabled = false;
        assert!(!FirewallManager::requires_safe_apply(
            &FirewallConfigState {
                forwarding: FirewallForwardingConfig {
                    enabled: true,
                    policy: ForwardingPolicy::Accept,
                    zones: Vec::new(),
                    device_rules: vec![disabled],
                },
                ..Default::default()
            }
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_neighbour_desired_device_sets_follow_mac_and_interface() {
        let neighbours = parse_linux_neighbour_output(
            "192.0.2.10 dev lan0 lladdr 3c:22:fb:11:22:33 REACHABLE\n\
             2001:db8:1::10 dev lan0 lladdr 3c:22:fb:11:22:33 STALE\n\
             192.0.2.11 dev other0 lladdr 3c:22:fb:11:22:33 REACHABLE\n\
             192.0.2.12 dev lan0 lladdr 3c:22:fb:11:22:33 FAILED\n\
             192.0.2.13 dev lan0 lladdr 00:11:22:33:44:55 REACHABLE\n",
        );
        let desired = desired_forwarded_device_address_sets(
            &[test_forwarded_device_rule("one")],
            &[],
            &neighbours,
        );
        let v4 = desired.get("snm_dev4_one").expect("missing IPv4 set");
        assert!(v4.contains(&"192.0.2.10".parse().unwrap()));
        assert!(!v4.contains(&"192.0.2.11".parse().unwrap()));
        assert!(!v4.contains(&"192.0.2.12".parse().unwrap()));
        assert!(!v4.contains(&"192.0.2.13".parse().unwrap()));
        let v6 = desired.get("snm_dev6_one").expect("missing IPv6 set");
        assert!(v6.contains(&"2001:db8:1::10".parse().unwrap()));
    }

    fn fake_manager() -> FirewallManager {
        FirewallManager::load_with_executor_and_engine_support(
            Box::new(FakeExecutor {
                calls: Arc::new(Mutex::new(Vec::new())),
                answer_snapshots: Arc::new(Mutex::new(Vec::new())),
            }),
            false,
        )
    }

    #[test]
    fn configuration_mutations_validate_persist_and_report_without_kernel_enforcement() {
        let dir = std::env::temp_dir().join(format!(
            "snm-firewall-config-mutations-{}-{}",
            std::process::id(),
            state::now_unix_ms()
        ));
        let _state_dir_test_guard = StateDirTestGuard::set(&dir);
        let actor = state::local_cli_actor();
        let mut manager = fake_manager();

        manager.set_mode(FirewallMode::Ask, actor.clone()).unwrap();
        manager
            .set_input_policy(FirewallInputPolicy::Drop, actor.clone())
            .unwrap();
        manager.set_prompt_fail_open(false, actor.clone()).unwrap();
        manager
            .set_prompt_timeout_seconds(10, actor.clone())
            .unwrap();
        assert!(
            manager
                .set_prompt_timeout_seconds(4, actor.clone())
                .unwrap_err()
                .contains("5-300")
        );
        manager
            .set_inbound_services(snm_core::inbound_service_presets(), actor.clone())
            .unwrap();
        manager
            .set_forwarding_config(FirewallForwardingConfig::default(), actor.clone())
            .unwrap();
        let mut threat = snm_core::ThreatFirewallConfig::default();
        threat.revision = 7;
        threat.domains = vec!["threat.example".into()];
        manager.set_threat_firewall(threat, actor.clone()).unwrap();
        manager
            .set_dns_bypass(snm_core::DnsBypassConfig::default(), actor.clone())
            .unwrap();
        manager.set_local_dns_ready(true);
        assert!(manager.dns_bypass_enabled() == manager.config.dns_bypass.enabled);
        assert!(!manager.dns_bypass_active());
        manager
            .set_rule_group_enabled("User rules".into(), false, actor.clone())
            .unwrap();
        manager
            .set_rule_group_enabled("User rules".into(), true, actor.clone())
            .unwrap();
        assert!(
            manager
                .set_rule_group_enabled("missing".into(), true, actor.clone())
                .unwrap_err()
                .contains("does not exist")
        );

        let status = manager.status();
        assert_eq!(status.input_policy, "drop");
        assert_eq!(status.prompt_timeout_seconds, 10);
        assert!(!status.prompt_fail_open);
        assert_eq!(manager.config.threat_firewall.revision, 7);
        assert_eq!(
            manager.config.threat_firewall.domains,
            vec!["threat.example"]
        );
        assert!(manager.prompts().is_empty());
        assert!(
            manager
                .decide_prompt(
                    "missing".into(),
                    snm_core::FirewallPromptDecision::default(),
                    actor.clone(),
                )
                .unwrap_err()
                .contains("not active")
        );

        manager.config.enabled = true;
        manager.refresh_derived_rules();
        manager.recovery_disable().unwrap();
        assert!(!manager.config.enabled);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn engine_requirements_and_rule_marks_follow_rule_shape() {
        assert!(default_prompt_fail_open());
        let mut manager = fake_manager();
        assert!(!manager.wants_prompt_engine());
        assert!(!manager.wants_block_log_engine());
        assert!(!manager.wants_inbound_block_log_engine());
        assert!(!manager.wants_threat_hit_engine());

        manager.config.enabled = true;
        manager.config.mode = FirewallMode::Ask;
        assert!(manager.wants_prompt_engine());
        manager.config.mode = FirewallMode::SilentDeny;
        assert!(manager.wants_block_log_engine());
        manager.config.input_policy = FirewallInputPolicy::Drop;
        assert!(manager.wants_inbound_block_log_engine());
        manager.config.threat_firewall.enabled = true;
        manager.config.threat_firewall.domains = vec!["threat.example".into()];
        manager.config.threat_firewall.domain_indicators = 1;
        assert!(!manager.wants_threat_hit_engine());
        manager.config.threat_firewall.ips = vec!["192.0.2.10".into()];
        assert!(manager.wants_threat_hit_engine());

        let mut plain_block = FirewallRule {
            id: "plain-block".into(),
            enabled: true,
            action: RuleAction::Block,
            direction: RuleDirection::Outbound,
            ..Default::default()
        };
        plain_block.remote_port = Some(443);
        let mut program_rule = plain_block.clone();
        program_rule.id = "program-rule".into();
        program_rule.program = Some("/usr/bin/example".into());
        let mut prompt_rule = plain_block.clone();
        prompt_rule.id = "prompt-rule".into();
        prompt_rule.action = RuleAction::Prompt;
        manager.config.rules = vec![plain_block, program_rule, prompt_rule];
        let block_marks = manager.block_log_rule_marks();
        let program_marks = manager.program_rule_marks();
        let prompt_marks = manager.prompt_rule_marks();
        assert!(block_marks.values().any(|rule| rule.id == "plain-block"));
        assert!(!block_marks.values().any(|rule| rule.id == "program-rule"));
        assert!(program_marks.values().any(|rule| rule.id == "program-rule"));
        assert!(prompt_marks.values().any(|rule| rule.id == "prompt-rule"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pure_linux_firewall_helpers_cover_ports_threat_notes_and_neighbours() {
        let mut rule = FirewallRule {
            remote_port: Some(443),
            remote_ports: vec![
                snm_core::PortRange::single(443),
                snm_core::PortRange::single(8443),
            ],
            ..Default::default()
        };
        assert_eq!(
            firewall_rule_ports(&rule),
            vec![
                snm_core::PortRange::single(443),
                snm_core::PortRange::single(8443)
            ]
        );
        rule.remote_port = Some(444);
        assert!(firewall_rule_ports(&rule).contains(&snm_core::PortRange::single(444)));
        assert!(firewall_ports_cover(
            &[snm_core::PortRange {
                start: 400,
                end: 500
            }],
            &[snm_core::PortRange::single(443)]
        ));
        assert!(!firewall_ports_cover(
            &[snm_core::PortRange {
                start: 400,
                end: 442
            }],
            &[snm_core::PortRange::single(443)]
        ));

        let notes = routed_threat_exception_notes(&[
            "192.0.2.10".into(),
            "192.0.2.11 | if=snm-missing0".into(),
            "192.0.2.12/31 | mac=02:11:22:33:44:55".into(),
        ]);
        assert!(
            notes
                .iter()
                .any(|note| note.contains("does not currently exist")),
            "{notes:?}"
        );
        assert!(
            notes.iter().any(|note| note.contains("source-address")),
            "{notes:?}"
        );
        let _real_neighbours = read_linux_neighbour_table();
    }

    #[test]
    fn rule_and_group_lifecycle_rewrites_membership_and_preserves_validation() {
        let dir = std::env::temp_dir().join(format!(
            "snm-firewall-rule-group-test-{}-{}",
            std::process::id(),
            state::now_unix_ms()
        ));
        let _state_dir_test_guard = StateDirTestGuard::set(&dir);
        let actor = state::local_cli_actor();
        let mut manager = fake_manager();

        assert!(
            manager
                .create_rule_group("  ".into(), actor.clone())
                .unwrap_err()
                .contains("1-96")
        );
        manager
            .create_rule_group("Testing".into(), actor.clone())
            .unwrap();
        assert!(
            manager
                .create_rule_group("Testing".into(), actor.clone())
                .unwrap_err()
                .contains("already exists")
        );

        let rule = FirewallRule {
            id: "testing-rule".into(),
            enabled: true,
            action: RuleAction::Block,
            direction: RuleDirection::Outbound,
            protocol: Some("tcp".into()),
            remote_host: Some("198.51.100.20".into()),
            remote_ports: vec![snm_core::PortRange::single(443)],
            group: "Testing".into(),
            ..Default::default()
        };
        manager.set_rules(vec![rule], actor.clone()).unwrap();
        assert_eq!(manager.config.rules[0].group, "Testing");
        manager
            .rename_rule_group("Testing".into(), "Renamed".into(), actor.clone())
            .unwrap();
        assert_eq!(manager.config.rules[0].group, "Renamed");
        assert!(
            manager
                .rename_rule_group("Renamed".into(), "User rules".into(), actor.clone())
                .unwrap_err()
                .contains("already exists")
        );
        assert!(
            manager
                .rename_rule_group("missing".into(), "Other".into(), actor.clone())
                .unwrap_err()
                .contains("does not exist")
        );
        manager
            .set_rule_group_enabled("Renamed".into(), false, actor.clone())
            .unwrap();
        assert!(
            !manager
                .config
                .groups
                .iter()
                .find(|group| group.name == "Renamed")
                .unwrap()
                .enabled
        );
        manager
            .delete_rule_group("Renamed".into(), actor.clone())
            .unwrap();
        assert!(manager.config.rules.is_empty());
        assert!(
            !manager
                .config
                .groups
                .iter()
                .any(|group| group.name == "Renamed")
        );
        assert!(
            manager
                .delete_rule_group("Essentials".into(), actor.clone())
                .unwrap_err()
                .contains("built-in")
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn dns_answer_snapshots_reapply_only_hostname_backed_enabled_firewalls() {
        let dir = std::env::temp_dir().join(format!(
            "snm-firewall-dns-answers-test-{}-{}",
            std::process::id(),
            state::now_unix_ms()
        ));
        let _state_dir_test_guard = StateDirTestGuard::set(&dir);
        let calls = Arc::new(Mutex::new(Vec::new()));
        let snapshots = Arc::new(Mutex::new(Vec::new()));
        let mut manager = FirewallManager::load_with_executor_and_engine_support(
            Box::new(FakeExecutor {
                calls: Arc::clone(&calls),
                answer_snapshots: Arc::clone(&snapshots),
            }),
            false,
        );
        let mut answers = snm_core::DnsAnswerSnapshot::new();
        answers.insert("host.example".into(), vec!["192.0.2.10".parse().unwrap()]);
        manager.update_dns_answers(1, Some(answers.clone()));
        assert!(
            calls.lock().unwrap().is_empty(),
            "disabled firewall must not reapply"
        );

        manager.config.enabled = true;
        manager.active = true;
        manager.update_dns_answers(1, Some(answers.clone()));
        assert!(
            calls.lock().unwrap().is_empty(),
            "numeric-only firewall must not reapply"
        );

        manager.config.rules = vec![FirewallRule {
            id: "host-rule".into(),
            enabled: true,
            action: RuleAction::Block,
            direction: RuleDirection::Outbound,
            remote_host: Some("host.example".into()),
            ..Default::default()
        }];
        answers.insert("other.example".into(), vec!["192.0.2.11".parse().unwrap()]);
        manager.update_dns_answers(2, Some(answers.clone()));
        assert_eq!(calls.lock().unwrap().as_slice(), &["apply"]);
        assert_eq!(snapshots.lock().unwrap().len(), 1);
        manager.update_dns_answers(2, Some(answers.clone()));
        assert_eq!(
            calls.lock().unwrap().as_slice(),
            &["apply"],
            "unchanged snapshot must not reapply"
        );
        assert_eq!(manager.threat_domain_sync_key(), (true, false, 0, 0));
        assert!(manager.threat_runtime_domains().is_empty());
        manager.config.dns_bypass.block_public_doh = false;
        assert_eq!(
            manager.doh_bypass_domain_sync_key(),
            (true, false, false, false)
        );
        assert!(manager.doh_bypass_runtime_domains().is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }
    #[test]
    fn validation_rejects_control_bytes_and_nonhex_identity_pins() {
        let mut config = FirewallConfigState::default();
        config.rules = vec![FirewallRule {
            id: "bad-program".into(),
            program: Some("/usr/bin/bad\npath".into()),
            ..Default::default()
        }];
        assert!(
            FirewallManager::validate(&config)
                .unwrap_err()
                .contains("invalid executable path")
        );

        config.rules[0].program = Some("/usr/bin/example".into());
        config.rules[0].program_sha256 = Some("z".repeat(64));
        assert!(
            FirewallManager::validate(&config)
                .unwrap_err()
                .contains("invalid executable SHA-256")
        );

        config.rules[0].program_sha256 = None;
        config.rules[0].program_script = Some("/opt/script.py".into());
        config.rules[0].program_script_sha256 = Some("z".repeat(64));
        assert!(
            FirewallManager::validate(&config)
                .unwrap_err()
                .contains("invalid interpreter script SHA-256")
        );
    }

    #[test]
    fn rule_shapes_drive_engine_requirements_without_mode_short_circuit() {
        let mut manager = fake_manager();
        manager.config.enabled = true;
        manager.config.mode = FirewallMode::SilentAllow;
        manager.config.input_policy = FirewallInputPolicy::AllowAll;
        manager.config.rules = vec![FirewallRule {
            id: "shapes".into(),
            enabled: true,
            action: RuleAction::Block,
            direction: RuleDirection::Outbound,
            program: Some("/usr/bin/example".into()),
            ..Default::default()
        }];
        assert!(manager.wants_prompt_engine());
        assert!(manager.wants_block_log_engine());
        assert!(!manager.wants_inbound_block_log_engine());
        manager.config.rules[0].direction = RuleDirection::Inbound;
        assert!(manager.wants_inbound_block_log_engine());
    }

    #[test]
    fn hit_metadata_persistence_waits_for_the_throttle_interval() {
        let mut manager = fake_manager();
        manager.kernel_counter_persisted_at = Some(Instant::now());
        let before = manager.kernel_counter_persisted_at;
        manager.persist_hit_metadata_if_due(true);
        assert_eq!(manager.kernel_counter_persisted_at, before);
    }
}
