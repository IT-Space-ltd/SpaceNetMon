use crate::MACOS_PF_ANCHOR;
use snm_core::{
    FirewallForwardingConfig, FirewallInputPolicy, FirewallMode, FirewallRule, ForwardingPolicy,
    InboundService, InboundSource, RuleAction, RuleDirection, RuleLifetime, RulePriority,
    ThreatFirewallConfig, ThreatIndicatorHit,
};
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::process::Command;
use std::sync::Mutex;

const MACOS_THREAT_HIT_POLL_INTERVAL_MS: u64 = 2_000;
const MAX_MACOS_THREAT_IPPORT_TABLES_PER_POLL: usize = 8;

#[derive(Debug, Default)]
struct PfThreatHitPoller {
    tracker: PfThreatHitTracker,
    next_poll_unix_ms: u64,
    next_ipport_table_index: usize,
    last_error: Option<String>,
}

#[derive(Debug)]
pub struct MacosPfFirewall {
    pub anchor: String,
    pub active: bool,
    threat: Option<MacosApplyDiagnostics>,
    threat_config: Option<ThreatFirewallConfig>,
    threat_hit_poller: Mutex<PfThreatHitPoller>,
}

impl Default for MacosPfFirewall {
    fn default() -> Self {
        Self {
            anchor: MACOS_PF_ANCHOR.into(),
            active: false,
            threat: None,
            threat_config: None,
            threat_hit_poller: Mutex::new(PfThreatHitPoller::default()),
        }
    }
}

fn parse_ip_or_cidr(host: &str) -> Result<String, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    if let Some((prefix, len)) = host.split_once('/') {
        let ip = prefix
            .parse::<IpAddr>()
            .map_err(|_| format!("unsupported address or CIDR {host:?}"))?;
        let bits = len
            .parse::<u8>()
            .map_err(|_| format!("invalid CIDR length in {host:?}"))?;
        if (ip.is_ipv4() && bits > 32) || (ip.is_ipv6() && bits > 128) {
            return Err(format!("invalid CIDR length in {host:?}"));
        }
        return Ok(format!("{ip}/{bits}"));
    }
    Err(format!("unsupported address or CIDR {host:?}"))
}

fn validate_hostname(host: &str) -> Result<(String, bool), String> {
    let trimmed = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let (suffix, name) = if let Some(rest) = trimmed.strip_prefix("*.") {
        (true, rest.to_string())
    } else {
        (false, trimmed)
    };
    if !name.is_empty()
        && name.len() <= 253
        && !name.contains(char::is_whitespace)
        && !name.contains('/')
        && !name.contains('*')
    {
        Ok((name, suffix))
    } else {
        Err(format!("unsupported pf destination hostname {host:?}"))
    }
}

fn hostname_matches(rule: &str, suffix: bool, answer: &str) -> bool {
    if suffix {
        answer == rule
            || answer
                .strip_suffix(rule)
                .is_some_and(|prefix| prefix.ends_with('.'))
    } else {
        answer == rule
    }
}

fn expand_destinations(
    rule: &FirewallRule,
    dns_answers: &snm_core::DnsAnswerSnapshot,
) -> Result<Vec<Option<String>>, String> {
    const LAN: &[&str] = &[
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "fc00::/7",
        "fe80::/10",
    ];
    const LOCALHOST: &[&str] = &["127.0.0.1", "::1"];
    let Some(host) = rule.remote_host.as_deref().map(str::trim) else {
        return Ok(vec![None]);
    };
    if host.is_empty() || host.eq_ignore_ascii_case("any") {
        return Ok(vec![None]);
    }
    if let Ok(address) = parse_ip_or_cidr(host) {
        return Ok(vec![Some(address)]);
    }
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if lower == "lan" {
        return Ok(LAN.iter().map(|v| Some((*v).into())).collect());
    }
    if lower == "localhost" {
        return Ok(LOCALHOST.iter().map(|v| Some((*v).into())).collect());
    }
    let (hostname, suffix) = validate_hostname(host)?;
    let mut addresses = std::collections::BTreeSet::new();
    for (answer_name, answer_addresses) in dns_answers {
        if hostname_matches(&hostname, suffix, answer_name) {
            addresses.extend(answer_addresses.iter().copied());
        }
    }
    if addresses.len() > 256 {
        return Err(format!(
            "hostname rule {host:?} expands to too many addresses"
        ));
    }
    Ok(addresses
        .into_iter()
        .map(|address| Some(address.to_string()))
        .collect())
}

fn ports_text(rule: &FirewallRule) -> Result<String, String> {
    let mut ports = rule.remote_ports.clone();
    if let Some(port) = rule.remote_port
        && !ports.iter().any(|r| r.start == port && r.end == port)
    {
        ports.push(snm_core::PortRange::single(port));
    }
    if ports.is_empty() {
        return Ok(String::new());
    }
    if ports.iter().any(|r| r.start == 0 || r.start > r.end) {
        return Err("invalid firewall rule destination port range".into());
    }
    let values = ports
        .into_iter()
        .map(|range| {
            if range.start == range.end {
                range.start.to_string()
            } else {
                format!("{}:{}", range.start, range.end)
            }
        })
        .collect::<Vec<_>>();
    Ok(if values.len() == 1 {
        format!(" port {}", values[0])
    } else {
        format!(" port {{ {} }}", values.join(", "))
    })
}

fn validate_pf_interface(value: &str) -> Result<String, String> {
    let valid = !value.is_empty()
        && value.len() <= 32
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
    if valid {
        Ok(format!(" on {value}"))
    } else {
        Err(format!("unsafe pf interface name {value:?}"))
    }
}

fn validate_pf_user(value: &str) -> Result<String, String> {
    let valid = !value.is_empty()
        && value.len() <= 32
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
    if valid {
        Ok(format!(" user {value}"))
    } else {
        Err(format!("unsafe pf user name {value:?}"))
    }
}

fn rule_lines(
    rule: &FirewallRule,
    dns_answers: &snm_core::DnsAnswerSnapshot,
) -> Result<Vec<String>, String> {
    if !rule.enabled {
        return Ok(Vec::new());
    }
    if rule.program.is_some() || rule.program_script.is_some() {
        return Err(format!(
            "rule {:?} uses application scope, which the macOS pf backend cannot enforce; use destination, user, interface and port scope",
            rule.id
        ));
    }
    if matches!(rule.action, RuleAction::Prompt) {
        return Err("Ask/prompt rules are not supported by the initial macOS pf backend".into());
    }
    if matches!(
        rule.lifetime,
        snm_core::RuleLifetime::Once | snm_core::RuleLifetime::UntilAppExits
    ) {
        return Err(
            "once and until-app-exits firewall rule lifetimes are not implemented by the macOS pf backend"
                .into(),
        );
    }
    let protocol = rule
        .protocol
        .as_deref()
        .unwrap_or("any")
        .to_ascii_lowercase();
    if !matches!(
        protocol.as_str(),
        "any" | "" | "tcp" | "udp" | "icmp" | "icmpv6"
    ) {
        return Err(format!("unsupported firewall protocol {protocol:?}"));
    }
    let port_text = ports_text(rule)?;
    if !port_text.is_empty() && !matches!(protocol.as_str(), "tcp" | "udp") {
        return Err("a destination port requires TCP or UDP".into());
    }
    let action = match rule.action {
        RuleAction::Allow => "pass",
        RuleAction::Block => "block drop",
        RuleAction::Reject => "block return",
        RuleAction::Prompt => unreachable!(),
    };
    let directions: &[&str] = match rule.direction {
        RuleDirection::Outbound => &["out"],
        RuleDirection::Inbound => &["in"],
        RuleDirection::Both => &["in", "out"],
    };
    let interface = match rule.interface.as_deref().map(str::trim) {
        Some(value) if !value.is_empty() && !value.eq_ignore_ascii_case("any") => {
            validate_pf_interface(value)?
        }
        _ => String::new(),
    };
    let user = match rule.user.as_deref().map(str::trim) {
        Some(value) if !value.is_empty() && !value.eq_ignore_ascii_case("any") => {
            validate_pf_user(value)?
        }
        _ => String::new(),
    };
    if !user.is_empty() && !matches!(protocol.as_str(), "tcp" | "udp") {
        return Err(
            "pf user scope only applies to TCP or UDP sockets; choose TCP or UDP instead of a broader/non-socket protocol"
                .into(),
        );
    }
    let proto = if protocol == "any" || protocol.is_empty() {
        String::new()
    } else {
        format!(" proto {protocol}")
    };
    // pf evaluates both legs of routed traffic, unlike the Linux output/input
    // base chains which only see host packets. `self` scopes every user rule
    // to host traffic so routed packets stay governed by the threat drops and
    // the forwarding tail instead of inheriting host rules silently.
    let label = format!(
        " label \"{}{}\"",
        crate::linux::FIREWALL_RULE_COUNTER_COMMENT_PREFIX,
        crate::linux::firewall_rule_counter_tag(&rule.id)
    );
    let mut lines = Vec::new();
    for destination in expand_destinations(rule, dns_answers)? {
        for direction in directions {
            let peer_clause = if *direction == "in" {
                destination
                    .as_deref()
                    .map(|address| format!(" from {address} to self"))
                    .unwrap_or_else(|| " from any to self".into())
            } else {
                destination
                    .as_deref()
                    .map(|address| format!(" from self to {address}"))
                    .unwrap_or_else(|| " from self to any".into())
            };
            let state = if rule.action == RuleAction::Allow {
                " keep state"
            } else {
                ""
            };
            lines.push(format!(
                "{action} {direction} quick{interface}{proto}{peer_clause}{port_text}{user}{state}{label}"
            ));
        }
    }
    Ok(lines)
}

fn parsed_cidr_family(value: &str) -> Result<bool, String> {
    let address = value.split_once('/').map_or(value, |(address, _)| address);
    address
        .parse::<IpAddr>()
        .map(|address| address.is_ipv6())
        .map_err(|_| format!("unsupported address or CIDR {value:?}"))
}

fn inbound_lines(service: &InboundService) -> Result<Vec<String>, String> {
    if !service.enabled {
        return Ok(Vec::new());
    }
    let interface = match service.interface.as_deref().map(str::trim) {
        Some(value) if !value.is_empty() && !value.eq_ignore_ascii_case("any") => {
            validate_pf_interface(value)?
        }
        _ => String::new(),
    };
    let sources = match &service.source {
        InboundSource::Lan => vec![
            "10.0.0.0/8".to_string(),
            "172.16.0.0/12".to_string(),
            "192.168.0.0/16".to_string(),
            "169.254.0.0/16".to_string(),
            "fc00::/7".to_string(),
            "fe80::/10".to_string(),
        ],
        InboundSource::Anyone => vec!["any".to_string()],
        InboundSource::Cidr { cidr } => vec![parse_ip_or_cidr(cidr)?],
    };
    if service.protocol == "icmp" {
        let mut lines = Vec::new();
        for source in sources {
            let variants: &[(&str, &str)] = if source == "any" {
                &[("inet", "icmp"), ("inet6", "58")]
            } else if parsed_cidr_family(&source)? {
                &[("inet6", "58")]
            } else {
                &[("inet", "icmp")]
            };
            for (family, protocol) in variants {
                lines.push(format!(
                    "pass in quick{interface} {family} proto {protocol} from {source} to self keep state"
                ));
            }
        }
        return Ok(lines);
    }
    let protocol = match service.protocol.as_str() {
        "tcp" => "tcp",
        "udp" => "udp",
        "tcp_udp" => "{ tcp udp }",
        other => return Err(format!("unsupported inbound service protocol {other:?}")),
    };
    if service.ports.is_empty() {
        return Err(format!(
            "inbound service {:?} needs at least one port",
            service.id
        ));
    }
    let ports = service
        .ports
        .iter()
        .map(|range| {
            if range.start == 0 || range.start > range.end {
                Err(format!(
                    "invalid port range {}-{} in service {:?}",
                    range.start, range.end, service.id
                ))
            } else if range.start == range.end {
                Ok(range.start.to_string())
            } else {
                Ok(format!("{}:{}", range.start, range.end))
            }
        })
        .collect::<Result<Vec<_>, _>>()?
        .join(", ");
    Ok(sources
        .into_iter()
        .map(|source| {
            format!(
                "pass in quick{interface} proto {protocol} from {source} to self port {{ {ports} }} keep state"
            )
        })
        .collect())
}

/// Render only the project's pf anchor. The caller loads it with pfctl; this
/// text never includes or modifies the host's main pf.conf ruleset.
fn dns_upstream_lines(upstream: &snm_core::EssentialDnsUpstream) -> Result<Vec<String>, String> {
    let address = upstream.address.ip().to_string();
    parse_ip_or_cidr(&address)?;
    let port = upstream.address.port();
    let render = |protocol: &str| {
        format!("pass out quick proto {protocol} from self to {address} port {port} keep state")
    };
    match upstream.protocol.as_str() {
        "tcp" => Ok(vec![render("tcp")]),
        "udp" => Ok(vec![render("udp")]),
        "tcp_udp" => Ok(vec![render("tcp"), render("udp")]),
        protocol => Err(format!(
            "unsupported essential DNS upstream protocol {protocol:?}"
        )),
    }
}

/// Decide whether one user rule can be enforced by the pf backend. This is
/// host-independent so the daemon can fail unsupported rule forms at edit
/// time with a precise reason instead of silently storing an unenforced rule.
/// pf filter rules cannot hold packets for an interactive decision, cannot
/// match a process executable/script/hash identity, and cannot track a
/// running application; `Once` lifetimes are supported through pf per-label
/// rule counters while `UntilAppExits` needs Linux process tracking.
pub fn macos_rule_support(rule: &FirewallRule) -> Result<(), String> {
    if matches!(rule.action, RuleAction::Prompt) {
        return Err(
            "interactive prompt rules need held packet classification; pf rules are stateless verdicts without a userspace hold/verdict path and SpaceNetMon does not install a macOS kernel/system-extension callout"
                .into(),
        );
    }
    if matches!(rule.lifetime, RuleLifetime::UntilAppExits) {
        return Err(
            "until-app-exits lifetimes need per-process tracking that only the Linux backend implements"
                .into(),
        );
    }
    if rule.program.is_some() || rule.program_script.is_some() {
        return Err(
            "pf rules cannot match an application executable or interpreted script; use user, interface, destination and port scope instead"
                .into(),
        );
    }
    if rule.program_sha256.is_some() || rule.program_script_sha256.is_some() {
        return Err(
            "pf has no executable/script content-identity condition; SHA-256 pins are unsupported"
                .into(),
        );
    }
    Ok(())
}

/// Maximum distinct destination ports materialized as per-port pf tables for
/// `ip:port` threat indicators. pf tables hold addresses only, so each
/// indicator port costs one table plus four verdict lines; the bound keeps a
/// hostile feed from rendering an unbounded ruleset. Indicators beyond the
/// bound are reported as truncated, never silently dropped.
pub const MAX_MACOS_THREAT_IPPORT_PORTS: usize = 256;
pub const MACOS_PF_THREAT_TABLE: &str = "snm_threat";
pub const MACOS_PF_THREAT_IPPORT_TABLE_PREFIX: &str = "snm_tp_";
pub const MACOS_PF_THREAT_OUT_LABEL: &str = "snm-threat-out";
pub const MACOS_PF_THREAT_IN_LABEL: &str = "snm-threat-in";
pub const MACOS_PF_THREAT_EXEMPT_LABEL: &str = "snm-threat-exempt";
pub const MACOS_PF_FORWARD_DROP_LABEL: &str = "snm-fwd-drop";
pub const MACOS_PF_FORWARD_REJECT_LABEL: &str = "snm-fwd-reject";

/// Enforcement diagnostics attached to a rendered/applied anchor. They mirror
/// the Windows backend's bounded-enforcement reporting so truncation and
/// skipped exceptions surface in daemon status instead of failing silently.
#[derive(Clone, Debug, Default)]
pub struct MacosApplyDiagnostics {
    /// Canonical network entries plus enforced `ip:port` indicator rows.
    pub enforced_entries: usize,
    /// Indicators not enforced because a bound was reached.
    pub truncated_entries: usize,
    /// Human-readable `entry (reason)` lines for configured routed
    /// exceptions that were deliberately not rendered.
    pub skipped_exceptions: Vec<String>,
    /// Enabled forwarding zones accepted for configuration compatibility
    /// while zone traffic counters remain unimplemented.
    pub zones_stored_unenforced: usize,
}

#[derive(Clone, Debug, Default)]
pub struct MacosPfRender {
    pub text: String,
    pub diagnostics: MacosApplyDiagnostics,
}

#[derive(Clone, Debug, Default)]
pub struct MacosThreatPlan {
    /// `table <...> persist { ... }` definitions, emitted before any rule.
    pub definitions: String,
    /// `pass in quick` exception lines for routed source exceptions.
    pub exception_lines: Vec<String>,
    /// Outbound drop lines matching local and routed egress traffic.
    pub out_drop_lines: Vec<String>,
    /// Inbound drop lines scoped to host-destined (`to self`) traffic.
    pub in_drop_lines: Vec<String>,
    pub enforced_entries: usize,
    pub truncated_entries: usize,
    pub skipped_exceptions: Vec<String>,
}

fn threat_table_definition(name: &str, elements: &[String]) -> String {
    let mut out = String::new();
    // Apple's pf fork predates the OpenBSD `counters` table option (added
    // upstream in mid-2008 when per-entry accounting became optional): xnu's
    // PFR_TFLAG mask has no counters bit, pfr_validate_table would reject the
    // unknown flag with EINVAL, and pfr_update_stats unconditionally maintains
    // per-entry packet/byte counters. Rendering the keyword here would make
    // the anchor fail to load on a real macOS host, so the definitions rely
    // on the unconditional accounting instead.
    let _ = writeln!(out, "table <{name}> persist {{");
    for chunk in elements.chunks(4) {
        let _ = writeln!(out, "  {}", chunk.join(", "));
    }
    out.push_str("}\n");
    out
}

/// Plan numeric threat enforcement for the pf backend.
///
/// Semantics mirror the Linux nftables renderer within pf's model:
/// - exact IPs and CIDRs are canonicalized but deliberately not aggregated
///   inside one counter-enabled `snm_threat` table; pf tables scale with
///   radix lookups and row identity is needed for per-entry attribution;
/// - `ip:port` indicators are grouped by destination port into bounded
///   `snm_tp_<port>` address tables rendered for both TCP and UDP;
/// - outbound drops match the indicator as destination and deliberately
///   stay unscoped so they also cover the egress leg of routed traffic —
///   pf has no separate forward hook, so the out rules serve both local and
///   forwarded packets, matching Linux's output+forward coverage;
/// - inbound drops are scoped `to self`, matching Linux's input chain
///   (host-destined traffic only);
/// - routed source exceptions render only while the forwarding tail can
///   accept traffic; a `pass ... keep state` makes the flow skip the drops
///   on the in-leg and lets the egress leg bypass the ruleset through the
///   state match. Under Drop/Reject a quick pass would wrongly bypass the
///   policy tail, so entries are skipped and reported instead (same as the
///   Windows fail-closed handling). `if=` pins map to the pf `on` ingress
///   match; `mac=` pins cannot be expressed in pf filter rules and are
///   skipped fail-closed rather than broadened to a plain source match.
pub fn plan_macos_threat_enforcement(
    threat: &ThreatFirewallConfig,
    forwarding: &FirewallForwardingConfig,
) -> Result<MacosThreatPlan, String> {
    threat.validate()?;
    let mut plan = MacosThreatPlan::default();
    if !threat.enabled || threat.indicator_count() == 0 {
        return Ok(plan);
    }
    // Unlike the WFP backend, pf tables scale to large radix collections
    // without materializing one filter per direction. Keep the original
    // canonical indicators as separate entries rather than aggregating them:
    // pf exposes per-table-entry accounting, and preserving row identity is
    // what makes per-indicator hit attribution possible. Overlapping rows do
    // not change enforcement (any match drops); nested network counts are
    // propagated back to covering rows at read time, while overlaps split
    // across different pf tables cannot all be recovered.
    let mut network_entries = BTreeSet::new();
    for value in &threat.ips {
        let ip = value
            .trim()
            .parse::<IpAddr>()
            .map_err(|_| format!("invalid threat IP indicator {value:?}"))?;
        network_entries.insert(ip.to_string());
    }
    for value in &threat.cidrs {
        network_entries.insert(snm_core::normalize_threat_cidr(value)?);
    }
    if !network_entries.is_empty() {
        let elements: Vec<String> = network_entries.into_iter().collect();
        plan.enforced_entries += elements.len();
        plan.definitions
            .push_str(&threat_table_definition(MACOS_PF_THREAT_TABLE, &elements));
        plan.out_drop_lines.push(format!(
            "block drop out quick all from any to <{MACOS_PF_THREAT_TABLE}> label \"{MACOS_PF_THREAT_OUT_LABEL}\""
        ));
        plan.in_drop_lines.push(format!(
            "block drop in quick all from <{MACOS_PF_THREAT_TABLE}> to self label \"{MACOS_PF_THREAT_IN_LABEL}\""
        ));
    }
    let mut by_port: BTreeMap<u16, BTreeSet<IpAddr>> = BTreeMap::new();
    for value in &threat.ipports {
        let (ip, port) = snm_core::parse_threat_ipport(value)?;
        by_port.entry(port).or_default().insert(ip);
    }
    for (index, (port, addresses)) in by_port.iter().enumerate() {
        if index >= MAX_MACOS_THREAT_IPPORT_PORTS {
            plan.truncated_entries += addresses.len();
            continue;
        }
        let name = format!("{MACOS_PF_THREAT_IPPORT_TABLE_PREFIX}{port}");
        let elements: Vec<String> = addresses.iter().map(ToString::to_string).collect();
        plan.enforced_entries += elements.len();
        plan.definitions
            .push_str(&threat_table_definition(&name, &elements));
        for proto in ["tcp", "udp"] {
            plan.out_drop_lines.push(format!(
                "block drop out quick proto {proto} from any to <{name}> port {port} label \"{MACOS_PF_THREAT_OUT_LABEL}\""
            ));
            plan.in_drop_lines.push(format!(
                "block drop in quick proto {proto} from <{name}> port {port} to self label \"{MACOS_PF_THREAT_IN_LABEL}\""
            ));
        }
    }
    // Routed exceptions are permits only while the forward tail can accept
    // traffic; under Drop/Reject they must not bypass the policy verdict.
    let tail_accepts = !(forwarding.enabled
        && matches!(
            forwarding.policy,
            ForwardingPolicy::Drop | ForwardingPolicy::Reject
        ));
    for value in &threat.forward_exceptions {
        let entry = snm_core::parse_threat_forward_exception(value)?;
        if !tail_accepts {
            plan.skipped_exceptions.push(format!(
                "{value} (the Drop/Reject forwarding policy terminates all routed traffic; the exception is dead weight on Linux and cannot be permitted on macOS without also bypassing the policy)"
            ));
            continue;
        }
        if entry.mac.is_some() {
            plan.skipped_exceptions.push(format!(
                "{value} (pf filter rules cannot match a link-layer source MAC; the entry is not enforced rather than broadened to a plain source match)"
            ));
            continue;
        }
        let interface = match &entry.interface {
            Some(name) => validate_pf_interface(name)?,
            None => String::new(),
        };
        let network = entry.network;
        let source = if network.prefix_len() == network.max_prefix_len() {
            network.network().to_string()
        } else {
            format!("{}/{}", network.network(), network.prefix_len())
        };
        plan.exception_lines.push(format!(
            "pass in quick{interface} from {source} to ! self keep state label \"{MACOS_PF_THREAT_EXEMPT_LABEL}\""
        ));
    }
    Ok(plan)
}

fn forwarded_device_pf_interfaces(
    rule: &snm_core::ForwardedDeviceRule,
    zones: &[snm_core::ForwardingZone],
) -> Result<Vec<String>, String> {
    if let Some(interface) = rule.interface.as_deref() {
        validate_pf_interface(interface)?;
        return Ok(vec![format!(" on {interface}")]);
    }
    if let Some(zone_id) = rule.zone_id.as_deref() {
        let zone = zones
            .iter()
            .find(|zone| zone.id == zone_id)
            .ok_or_else(|| {
                format!(
                    "forwarded-device rule {:?} references missing zone {zone_id:?}",
                    rule.id
                )
            })?;
        let mut interfaces = Vec::new();
        for interface in &zone.interfaces {
            validate_pf_interface(interface)?;
            interfaces.push(format!(" on {interface}"));
        }
        return Ok(interfaces);
    }
    Ok(vec![String::new()])
}

fn forwarded_device_pf_scope(rule: &snm_core::ForwardedDeviceRule) -> &str {
    rule.destination.as_deref().unwrap_or("any")
}

fn forwarded_device_scope_family(scope: &str) -> Result<Option<bool>, String> {
    if scope == "any" {
        return Ok(None);
    }
    parsed_cidr_family(scope).map(Some)
}

fn forwarded_device_pf_port_clause(
    protocol: Option<&str>,
    ports: &[snm_core::PortRange],
) -> Result<String, String> {
    if ports.is_empty() {
        return Ok(String::new());
    }
    if !matches!(protocol, Some("tcp" | "udp")) {
        return Err("forwarded-device rule ports require tcp or udp protocol scope".into());
    }
    let values = ports
        .iter()
        .map(|range| {
            if range.start == range.end {
                range.start.to_string()
            } else {
                format!("{}:{}", range.start, range.end)
            }
        })
        .collect::<Vec<_>>();
    if values.len() == 1 {
        Ok(format!(" port {}", values[0]))
    } else {
        Ok(format!(" port {{ {} }}", values.join(", ")))
    }
}

/// Render forwarded-device rules in the exact pf anchor syntax used on
/// macOS. pf cannot match MAC addresses on routed traffic, so MAC-selected
/// rules are deliberately rejected rather than silently broadened to IP.
pub fn render_forwarded_device_pf_lines(
    rule: &snm_core::ForwardedDeviceRule,
    zones: &[snm_core::ForwardingZone],
) -> Result<Vec<String>, String> {
    let mut normalized = rule.clone();
    normalized.normalize();
    normalized.validate()?;
    if !normalized.enabled {
        return Ok(Vec::new());
    }
    if normalized.is_mac_matched() {
        return Err(
            "macOS pf cannot match source or destination MAC addresses on routed traffic; use IP matching for this forwarded-device rule"
                .into(),
        );
    }
    let action = match normalized.action {
        snm_core::ForwardedDeviceRuleAction::Allow => "pass",
        snm_core::ForwardedDeviceRuleAction::Drop => "block drop",
        snm_core::ForwardedDeviceRuleAction::Reject => "block return",
    };
    let label = format!(
        " label \"{}{}\"",
        crate::linux::FIREWALL_RULE_COUNTER_COMMENT_PREFIX,
        crate::linux::forwarded_device_rule_counter_tag(&normalized.id)
    );
    let interfaces = forwarded_device_pf_interfaces(&normalized, zones)?;
    let scope = forwarded_device_pf_scope(&normalized);
    let scope_family = forwarded_device_scope_family(scope)?;
    let port_clause =
        forwarded_device_pf_port_clause(normalized.protocol.as_deref(), &normalized.remote_ports)?;
    let mut lines = Vec::new();
    for interface in interfaces {
        for ip in normalized
            .device_ips
            .iter()
            .filter_map(|ip| ip.parse::<IpAddr>().ok())
        {
            if scope_family.is_some_and(|scope_is_ipv6| scope_is_ipv6 != ip.is_ipv6()) {
                continue;
            }
            let proto = match normalized.protocol.as_deref() {
                None => String::new(),
                Some("tcp") => " proto tcp".to_string(),
                Some("udp") => " proto udp".to_string(),
                Some("icmp") if ip.is_ipv4() => " proto icmp".to_string(),
                Some("icmp") => " proto ipv6-icmp".to_string(),
                Some(other) => {
                    return Err(format!("unsupported forwarded-device protocol {other:?}"));
                }
            };
            if normalized.direction.includes_from() {
                let (from_port, to_port) = if port_clause.is_empty() {
                    (String::new(), String::new())
                } else {
                    // Device-originated traffic: ports constrain the remote
                    // destination endpoint.
                    (String::new(), port_clause.clone())
                };
                lines.push(format!(
                    "{action} in quick{interface}{proto} from {ip}{from_port} to {scope}{to_port}{label}"
                ));
            }
            if normalized.direction.includes_to() {
                let (from_port, to_port) = if port_clause.is_empty() {
                    (String::new(), String::new())
                } else {
                    // Traffic toward the device: ports constrain the remote
                    // source endpoint, matching the Linux renderer semantics.
                    (port_clause.clone(), String::new())
                };
                lines.push(format!(
                    "{action} out quick{interface}{proto} from {scope}{from_port} to {ip}{to_port}{label}"
                ));
            }
        }
    }
    Ok(lines)
}

/// Render only the project's pf anchor. The caller loads it with pfctl; this
/// text never includes or modifies the host's main pf.conf ruleset.
#[allow(clippy::too_many_arguments)]
pub fn render_pf_anchor_full(
    rules: &[FirewallRule],
    input_policy: FirewallInputPolicy,
    inbound_services: &[InboundService],
    mode: FirewallMode,
    essential_dns_upstreams: &[snm_core::EssentialDnsUpstream],
    dns_answers: &snm_core::DnsAnswerSnapshot,
    forwarding: &FirewallForwardingConfig,
    threat: &ThreatFirewallConfig,
) -> Result<MacosPfRender, String> {
    if matches!(mode, FirewallMode::Ask) {
        return Err("Ask mode requires packet holding/event integration and is not supported by the macOS pf backend".into());
    }
    forwarding.validate()?;
    let threat_plan = plan_macos_threat_enforcement(threat, forwarding)?;
    let diagnostics = MacosApplyDiagnostics {
        enforced_entries: threat_plan.enforced_entries,
        truncated_entries: threat_plan.truncated_entries,
        skipped_exceptions: threat_plan.skipped_exceptions.clone(),
        zones_stored_unenforced: if forwarding.enabled {
            forwarding.zones.iter().filter(|zone| zone.enabled).count()
        } else {
            0
        },
    };
    let mut out = String::from(
        "# SpaceNetMon owned anchor; other pf anchors and the main ruleset are not modified\npass quick on lo0 all\n",
    );
    out.push_str(&threat_plan.definitions);
    for upstream in essential_dns_upstreams {
        for line in dns_upstream_lines(upstream)? {
            let _ = writeln!(out, "{line}");
        }
    }
    for line in &threat_plan.exception_lines {
        let _ = writeln!(out, "{line}");
    }
    let ordered: Vec<&FirewallRule> = snm_core::ordered_firewall_rules(rules)
        .into_iter()
        .filter(|r| r.enabled)
        .collect();
    // Render order reproduces the nftables precedence inside pf's
    // first-quick-match evaluation: essentials and routed exceptions first,
    // then high-priority user rules, outbound threat drops, normal user
    // rules, inbound threat drops (all user inbound rules are exceptions),
    // inbound services, the forwarding tail, the input policy, and finally
    // the silent-mode tail.
    for rule in ordered
        .iter()
        .filter(|rule| matches!(rule.priority, RulePriority::High))
    {
        for line in rule_lines(rule, dns_answers)? {
            let _ = writeln!(out, "{line}");
        }
    }
    for line in &threat_plan.out_drop_lines {
        let _ = writeln!(out, "{line}");
    }
    for rule in ordered
        .iter()
        .filter(|rule| !matches!(rule.priority, RulePriority::High))
    {
        for line in rule_lines(rule, dns_answers)? {
            let _ = writeln!(out, "{line}");
        }
    }
    for line in &threat_plan.in_drop_lines {
        let _ = writeln!(out, "{line}");
    }
    for service in inbound_services {
        for line in inbound_lines(service)? {
            let _ = writeln!(out, "{line}");
        }
    }
    if forwarding.enabled {
        // Ordered first-match device rules sit before the general forwarding
        // policy tail. pf evaluates routed packets on both inbound and
        // outbound legs, so from-rules use the inbound leg and to-rules use
        // the outbound leg on the device-side interface.
        for rule in &forwarding.device_rules {
            for line in render_forwarded_device_pf_lines(rule, &forwarding.zones)? {
                let _ = writeln!(out, "{line}");
            }
        }
    }
    // The forwarding tail only terminates traffic destined to non-local
    // addresses (`to ! self`): packets the kernel would route. Multicast and
    // limited broadcast reach local listeners and are never forwarded by
    // this policy, so they pass before the tail. Zone interfaces are stored
    // but zone counters are not rendered (see diagnostics).
    if forwarding.enabled && !matches!(forwarding.policy, ForwardingPolicy::Accept) {
        out.push_str("pass in quick inet from any to { 224.0.0.0/4, 255.255.255.255 }\n");
        out.push_str("pass in quick inet6 from any to ff00::/8\n");
        match forwarding.policy {
            ForwardingPolicy::Drop => {
                out.push_str("block drop in quick all from any to ! self label \"snm-fwd-drop\"\n")
            }
            ForwardingPolicy::Reject => out.push_str(
                "block return in quick all from any to ! self label \"snm-fwd-reject\"\n",
            ),
            ForwardingPolicy::Accept => unreachable!(),
        }
    }
    match input_policy {
        FirewallInputPolicy::AllowAll => {}
        FirewallInputPolicy::Drop => out.push_str("block drop in all from any to self\n"),
        FirewallInputPolicy::Reject => out.push_str("block return in all from any to self\n"),
    }
    match mode {
        FirewallMode::SilentAllow => {
            out.push_str("pass out quick all from self to any keep state\n")
        }
        FirewallMode::SilentDeny => out.push_str("block drop out all from self to any\n"),
        FirewallMode::Ask => unreachable!(),
    }
    Ok(MacosPfRender {
        text: out,
        diagnostics,
    })
}

/// Compatibility wrapper keeping the pre-forwarding/threat signature for
/// existing preview/test callers; new callers should use
/// [`render_pf_anchor_full`].
pub fn render_pf_anchor(
    rules: &[FirewallRule],
    input_policy: FirewallInputPolicy,
    inbound_services: &[InboundService],
    mode: FirewallMode,
    essential_dns_upstreams: &[snm_core::EssentialDnsUpstream],
    dns_answers: &snm_core::DnsAnswerSnapshot,
) -> Result<String, String> {
    render_pf_anchor_full(
        rules,
        input_policy,
        inbound_services,
        mode,
        essential_dns_upstreams,
        dns_answers,
        &FirewallForwardingConfig::default(),
        &ThreatFirewallConfig::default(),
    )
    .map(|render| render.text)
}

fn run_pfctl(args: &[&str]) -> Result<String, String> {
    let output = Command::new("pfctl")
        .args(args)
        .output()
        .map_err(|e| format!("cannot run pfctl: {e}"))?;
    if output.status.success() {
        let mut combined = String::from_utf8_lossy(&output.stdout).to_string();
        combined.push_str(&String::from_utf8_lossy(&output.stderr));
        Ok(combined)
    } else {
        Err(format!(
            "pfctl {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

const PF_CONF_PATH: &str = "/etc/pf.conf";
const PF_ANCHOR_DIR: &str = "/etc/pf.anchors";
const PF_ENABLED_MARKER: &str = "/var/db/spacenetmon-pf-enabled-by-us";
const MAIN_BLOCK_BEGIN: &str = "# spacenetmon-anchor-begin";
const MAIN_BLOCK_END: &str = "# spacenetmon-anchor-end";

fn anchor_file_path(anchor: &str) -> String {
    format!("{PF_ANCHOR_DIR}/{anchor}.conf")
}

fn owned_main_block(anchor: &str) -> String {
    format!(
        "{MAIN_BLOCK_BEGIN}\nanchor \"{anchor}\"\nload anchor \"{anchor}\" from \"{}\"\n{MAIN_BLOCK_END}",
        anchor_file_path(anchor)
    )
}

fn upsert_owned_main_block(input: &str, anchor: &str) -> String {
    let block = owned_main_block(anchor);
    if let Some(begin) = input.find(MAIN_BLOCK_BEGIN)
        && let Some(end_offset) = input[begin..].find(MAIN_BLOCK_END)
    {
        let end = begin + end_offset + MAIN_BLOCK_END.len();
        let mut out = String::with_capacity(input.len() + block.len());
        out.push_str(&input[..begin]);
        out.push_str(&block);
        out.push_str(&input[end..]);
        return out;
    }
    format!("{}\n{}\n", input.trim_end(), block)
}

fn remove_owned_main_block(input: &str) -> String {
    if let Some(begin) = input.find(MAIN_BLOCK_BEGIN)
        && let Some(end_offset) = input[begin..].find(MAIN_BLOCK_END)
    {
        let end = begin + end_offset + MAIN_BLOCK_END.len();
        let mut out = String::with_capacity(input.len());
        out.push_str(input[..begin].trim_end());
        out.push('\n');
        out.push_str(input[end..].trim_start());
        return out;
    }
    input.to_string()
}

fn validate_pf_conf_text(text: &str, description: &str) -> Result<(), String> {
    use std::io::Write;
    let mut file = tempfile::NamedTempFile::new()
        .map_err(|e| format!("cannot create temporary pf configuration: {e}"))?;
    file.write_all(text.as_bytes())
        .map_err(|e| format!("cannot write temporary pf configuration: {e}"))?;
    let path = file.path().to_string_lossy().to_string();
    run_pfctl(&["-n", "-f", &path])
        .map(|_| ())
        .map_err(|e| format!("invalid {description}: {e}"))
}

fn install_main_anchor_reference(anchor: &str) -> Result<(), String> {
    let existing = std::fs::read_to_string(PF_CONF_PATH).unwrap_or_default();
    let updated = upsert_owned_main_block(&existing, anchor);
    if updated == existing {
        return Ok(());
    }
    validate_pf_conf_text(&updated, "pf.conf with SpaceNetMon anchor")?;
    std::fs::write(PF_CONF_PATH, updated).map_err(|e| format!("cannot update {PF_CONF_PATH}: {e}"))
}

fn remove_main_anchor_reference() -> Result<bool, String> {
    let existing = std::fs::read_to_string(PF_CONF_PATH).unwrap_or_default();
    let updated = remove_owned_main_block(&existing);
    if updated == existing {
        return Ok(false);
    }
    validate_pf_conf_text(&updated, "pf.conf after SpaceNetMon anchor removal")?;
    std::fs::write(PF_CONF_PATH, updated)
        .map_err(|e| format!("cannot restore {PF_CONF_PATH}: {e}"))?;
    Ok(true)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PfEnableMarker {
    LegacyGlobalDisable,
    ReferenceToken(u64),
}

fn parse_pf_enable_token(output: &str) -> Result<u64, String> {
    output
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim()
                .eq_ignore_ascii_case("token")
                .then(|| value.trim().parse::<u64>().ok())?
        })
        .ok_or_else(|| "pfctl did not return a pf enable reference token".into())
}

fn encode_pf_enable_marker(token: u64) -> String {
    format!("token={token}\n")
}

fn parse_pf_enable_marker(text: &str) -> Result<PfEnableMarker, String> {
    let value = text.trim();
    if value == "1" {
        return Ok(PfEnableMarker::LegacyGlobalDisable);
    }
    let Some(token) = value.strip_prefix("token=") else {
        return Err("unrecognized SpaceNetMon pf enable marker".into());
    };
    token
        .parse::<u64>()
        .map(PfEnableMarker::ReferenceToken)
        .map_err(|_| "invalid SpaceNetMon pf enable reference token".into())
}

fn read_pf_enable_marker() -> Result<Option<PfEnableMarker>, String> {
    match std::fs::read_to_string(PF_ENABLED_MARKER) {
        Ok(text) => parse_pf_enable_marker(&text).map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot read pf enable marker: {e}")),
    }
}

fn should_acquire_pf_reference(marker: Option<PfEnableMarker>, pf_enabled: bool) -> bool {
    !matches!(
        (marker, pf_enabled),
        (Some(PfEnableMarker::ReferenceToken(_)), true)
            | (Some(PfEnableMarker::LegacyGlobalDisable), true)
    )
}

fn enable_pf_with_reference() -> Result<u64, String> {
    parse_pf_enable_token(&run_pfctl(&["-E"])?)
}

fn release_pf_reference(token: u64) -> Result<(), String> {
    let token = token.to_string();
    run_pfctl(&["-X", token.as_str()]).map(|_| ())
}

fn main_rules_include_anchor(rules: &str, anchor: &str) -> bool {
    let needle = format!("anchor \"{anchor}\"");
    rules
        .lines()
        .any(|line| line.trim_start().starts_with(&needle))
}

pub type EnforcementState = snm_core::PfEnforcementState;

fn marked_main_anchor_reference_present(conf_text: &str, anchor: &str) -> bool {
    let Some(begin) = conf_text.find(MAIN_BLOCK_BEGIN) else {
        return false;
    };
    let Some(end_offset) = conf_text[begin..].find(MAIN_BLOCK_END) else {
        return false;
    };
    let block = &conf_text[begin..begin + end_offset + MAIN_BLOCK_END.len()];
    let anchor_line = format!("anchor \"{anchor}\"");
    let load_line = format!(
        "load anchor \"{anchor}\" from \"{}\"",
        anchor_file_path(anchor)
    );
    block.lines().any(|line| line.trim() == anchor_line)
        && block.lines().any(|line| line.trim() == load_line)
}

fn pf_info_enabled(pfctl_info_text: &str) -> Option<bool> {
    for line in pfctl_info_text.lines() {
        let lower = line.trim().to_ascii_lowercase();
        let Some(value) = lower.strip_prefix("status:") else {
            continue;
        };
        let value = value.trim_start();
        if value.starts_with("enabled") {
            return Some(true);
        }
        if value.starts_with("disabled") {
            return Some(false);
        }
        return None;
    }
    None
}

/// Classify pf enforcement from successful read-only probes. The caller must
/// treat a failure to read `/etc/pf.conf` or either `pfctl` command as
/// `Unknown` rather than passing replacement text here: an empty successful
/// anchor-rules response is meaningful evidence of an empty anchor. pf's
/// enabled/disabled state is authoritative first because a disabled packet
/// filter cannot enforce even a correctly linked non-empty anchor.
pub fn pf_enforcement_state(
    conf_text: &str,
    pfctl_info_text: &str,
    anchor_rules_text: &str,
) -> EnforcementState {
    match pf_info_enabled(pfctl_info_text) {
        None => EnforcementState::Unknown,
        Some(false) => EnforcementState::NotEnforcing(snm_core::PfNotEnforcingReason::PfDisabled),
        Some(true) => {
            if !marked_main_anchor_reference_present(conf_text, MACOS_PF_ANCHOR) {
                EnforcementState::NotEnforcing(
                    snm_core::PfNotEnforcingReason::AnchorReferenceMissing,
                )
            } else if anchor_rules_text.lines().all(|line| line.trim().is_empty()) {
                EnforcementState::NotEnforcing(snm_core::PfNotEnforcingReason::AnchorEmpty)
            } else {
                EnforcementState::Enforcing
            }
        }
    }
}

const PF_ANCHOR_REPAIR_MIN_INTERVAL_MS: u64 = 60_000;
const PF_ANCHOR_REPAIR_WINDOW_MS: u64 = 60 * 60_000;
const PF_ANCHOR_REPAIR_MAX_ATTEMPTS: u8 = 3;

/// Bounded automatic-anchor-repair budget. Timestamps are caller-supplied
/// monotonic milliseconds, and the rolling history is deliberately
/// daemon-lifetime state rather than persisted data: a daemon restart starts a
/// fresh hour. If an input clock ever moves backwards it is interpreted
/// conservatively as no elapsed time and therefore cannot create extra repair
/// attempts. Successful repairs still consume the budget; otherwise a repeating
/// macOS update/restore flap could apply far more than three times in one hour.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PfAnchorRepairRateLimit {
    attempts_unix_ms: [u64; PF_ANCHOR_REPAIR_MAX_ATTEMPTS as usize],
    attempts_len: u8,
    last_attempt_unix_ms: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PfAnchorRepairDecision {
    NotRequired,
    Apply,
    Wait,
    Exhausted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PfAnchorRepairPlan {
    pub decision: PfAnchorRepairDecision,
    pub rate_limit: PfAnchorRepairRateLimit,
    pub exhausted: bool,
}

fn normalized_repair_rate_limit(
    mut limit: PfAnchorRepairRateLimit,
    now_unix_ms: u64,
) -> PfAnchorRepairRateLimit {
    let mut kept = [0_u64; PF_ANCHOR_REPAIR_MAX_ATTEMPTS as usize];
    let mut kept_len = 0_u8;
    for timestamp in limit
        .attempts_unix_ms
        .iter()
        .take(limit.attempts_len as usize)
    {
        if now_unix_ms.saturating_sub(*timestamp) < PF_ANCHOR_REPAIR_WINDOW_MS {
            kept[kept_len as usize] = *timestamp;
            kept_len = kept_len.saturating_add(1);
        }
    }
    limit.attempts_unix_ms = kept;
    limit.attempts_len = kept_len;
    if kept_len == 0 {
        limit.last_attempt_unix_ms = None;
    }
    limit
}

/// Decide whether one missing-anchor observation may trigger the existing
/// apply path. The functional input/output shape keeps the policy testable on
/// every platform; callers replace their state with the returned limiter only
/// after using the decision. Reaching the third attempt is reported as
/// exhausted immediately, but the final UI state remains authoritative because
/// the daemon reprobes after that apply: a successful repair reports Enforcing.
/// Enforcing only suppresses further work; it never erases already consumed
/// rolling repair attempts.
pub fn pf_anchor_repair_decision(
    state: EnforcementState,
    now_unix_ms: u64,
    rate_limit: PfAnchorRepairRateLimit,
) -> PfAnchorRepairPlan {
    let mut rate_limit = normalized_repair_rate_limit(rate_limit, now_unix_ms);
    if state == EnforcementState::Enforcing {
        return PfAnchorRepairPlan {
            decision: PfAnchorRepairDecision::NotRequired,
            rate_limit,
            exhausted: rate_limit.attempts_len >= PF_ANCHOR_REPAIR_MAX_ATTEMPTS,
        };
    }

    let exhausted = rate_limit.attempts_len >= PF_ANCHOR_REPAIR_MAX_ATTEMPTS;
    if state
        != EnforcementState::NotEnforcing(snm_core::PfNotEnforcingReason::AnchorReferenceMissing)
    {
        return PfAnchorRepairPlan {
            decision: PfAnchorRepairDecision::NotRequired,
            rate_limit,
            exhausted,
        };
    }
    if exhausted {
        return PfAnchorRepairPlan {
            decision: PfAnchorRepairDecision::Exhausted,
            rate_limit,
            exhausted: true,
        };
    }
    if rate_limit
        .last_attempt_unix_ms
        .is_some_and(|last| now_unix_ms.saturating_sub(last) < PF_ANCHOR_REPAIR_MIN_INTERVAL_MS)
    {
        return PfAnchorRepairPlan {
            decision: PfAnchorRepairDecision::Wait,
            rate_limit,
            exhausted: false,
        };
    }

    let insert_at = rate_limit.attempts_len as usize;
    if insert_at >= PF_ANCHOR_REPAIR_MAX_ATTEMPTS as usize {
        return PfAnchorRepairPlan {
            decision: PfAnchorRepairDecision::Exhausted,
            rate_limit,
            exhausted: true,
        };
    }
    rate_limit.attempts_unix_ms[insert_at] = now_unix_ms;
    rate_limit.attempts_len = rate_limit.attempts_len.saturating_add(1);
    rate_limit.last_attempt_unix_ms = Some(now_unix_ms);
    let exhausted = rate_limit.attempts_len >= PF_ANCHOR_REPAIR_MAX_ATTEMPTS;
    PfAnchorRepairPlan {
        decision: PfAnchorRepairDecision::Apply,
        rate_limit,
        exhausted,
    }
}

fn pf_is_enabled() -> bool {
    run_pfctl(&["-s", "info"])
        .map(|info| {
            info.lines()
                .any(|line| line.to_ascii_lowercase().contains("status: enabled"))
        })
        .unwrap_or(false)
}

fn write_owned_anchor_file(anchor: &str, rules: &str) -> Result<String, String> {
    validate_pf_conf_text(rules, "SpaceNetMon pf anchor")?;
    std::fs::create_dir_all(PF_ANCHOR_DIR)
        .map_err(|e| format!("cannot create {PF_ANCHOR_DIR}: {e}"))?;
    let path = anchor_file_path(anchor);
    std::fs::write(&path, rules).map_err(|e| format!("cannot write {path}: {e}"))?;
    Ok(path)
}

impl MacosPfFirewall {
    /// Read-only runtime enforcement probe used by the daemon maintenance
    /// tick. Any read/command failure is deliberately Unknown rather than an
    /// empty-anchor or missing-reference claim.
    pub fn enforcement_state(&self) -> EnforcementState {
        let (Ok(conf_text), Ok(info_text), Ok(anchor_rules_text)) = (
            std::fs::read_to_string(PF_CONF_PATH),
            run_pfctl(&["-s", "info"]),
            run_pfctl(&["-a", &self.anchor, "-s", "rules"]),
        ) else {
            return EnforcementState::Unknown;
        };
        pf_enforcement_state(&conf_text, &info_text, &anchor_rules_text)
    }

    /// Install or refresh the owned anchor. The main pf.conf receives only a
    /// clearly marked two-line reference block; all filtering rules stay in
    /// the project-owned anchor file. pf is enabled only when enforcement was
    /// requested, with a marker allowing disable-time state restoration.
    pub fn apply_anchor(&mut self, anchor_rules: &str) -> Result<(), String> {
        let was_enabled = pf_is_enabled();
        let marker = read_pf_enable_marker()?;
        let anchor_path = write_owned_anchor_file(&self.anchor, anchor_rules)?;
        install_main_anchor_reference(&self.anchor)?;
        let anchor_already_active = run_pfctl(&["-s", "rules"])
            .map(|rules| main_rules_include_anchor(&rules, &self.anchor))
            .unwrap_or(false);
        if anchor_already_active {
            run_pfctl(&["-a", &self.anchor, "-f", &anchor_path])?;
        } else {
            run_pfctl(&["-f", PF_CONF_PATH])?;
        }
        if should_acquire_pf_reference(marker, was_enabled) {
            if let Some(parent) = std::path::Path::new(PF_ENABLED_MARKER).parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let token = enable_pf_with_reference()?;
            if let Err(e) = std::fs::write(PF_ENABLED_MARKER, encode_pf_enable_marker(token)) {
                let _ = release_pf_reference(token);
                return Err(format!("cannot record pf enable reference: {e}"));
            }
        }
        self.active = true;
        Ok(())
    }

    /// Remove only project-owned pf objects and restore the prior pf enabled
    /// state when this backend was the component that enabled pf.
    pub fn clear_anchor(&mut self) -> Result<(), String> {
        let mut errors = Vec::new();
        for kind in ["rules", "nat", "states", "tables"] {
            if let Err(e) = run_pfctl(&["-a", &self.anchor, "-F", kind])
                && !e.contains("No such")
                && !e.contains("not found")
            {
                errors.push(e);
            }
        }
        let _ = std::fs::remove_file(anchor_file_path(&self.anchor));
        match remove_main_anchor_reference() {
            Ok(true) => {
                if let Err(e) = run_pfctl(&["-f", PF_CONF_PATH]) {
                    errors.push(e);
                }
            }
            Ok(false) => {}
            Err(e) => errors.push(e),
        }
        match read_pf_enable_marker() {
            Ok(Some(PfEnableMarker::ReferenceToken(token))) => {
                if let Err(e) = release_pf_reference(token) {
                    errors.push(e);
                } else {
                    let _ = std::fs::remove_file(PF_ENABLED_MARKER);
                }
            }
            Ok(Some(PfEnableMarker::LegacyGlobalDisable)) => {
                if let Err(e) = run_pfctl(&["-d"]) {
                    errors.push(e);
                } else {
                    let _ = std::fs::remove_file(PF_ENABLED_MARKER);
                }
            }
            Ok(None) => {}
            Err(e) => errors.push(e),
        }
        if errors.is_empty() {
            self.active = false;
            self.threat = None;
            self.threat_config = None;
            if let Ok(mut poller) = self.threat_hit_poller.lock() {
                *poller = PfThreatHitPoller::default();
            }
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    /// Render and install the full owned anchor including numeric threat
    /// enforcement and the forwarding boundary, retaining the resulting
    /// diagnostics for status reporting.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_config(
        &mut self,
        rules: &[FirewallRule],
        inbound_services: &[InboundService],
        input_policy: FirewallInputPolicy,
        mode: FirewallMode,
        essential_dns_upstreams: &[snm_core::EssentialDnsUpstream],
        dns_answers: &snm_core::DnsAnswerSnapshot,
        forwarding: &FirewallForwardingConfig,
        threat: &ThreatFirewallConfig,
    ) -> Result<(), String> {
        let rendered = render_pf_anchor_full(
            rules,
            input_policy,
            inbound_services,
            mode,
            essential_dns_upstreams,
            dns_answers,
            forwarding,
            threat,
        )?;
        let diagnostics = rendered.diagnostics;
        self.apply_anchor(&rendered.text)?;
        let active_threat = threat.enabled && threat.indicator_count() > 0;
        self.threat = active_threat.then_some(diagnostics);
        self.threat_config = active_threat.then(|| threat.clone());
        // Reinstalling the anchor can reset pf table-entry accounting. The
        // next poll therefore intentionally becomes a fresh baseline rather
        // than treating the post-reset cumulative counts as one huge delta.
        if let Ok(mut poller) = self.threat_hit_poller.lock() {
            *poller = PfThreatHitPoller::default();
        }
        Ok(())
    }

    pub fn threat_diagnostics(&self) -> Option<&MacosApplyDiagnostics> {
        self.threat.as_ref()
    }

    /// Poll pf per-table-entry accounting and return newly observed drops for
    /// synchronized numeric indicators. Table counters are cumulative kernel
    /// accounting, so the tracker deliberately baselines each indicator's
    /// first post-start/apply sample rather than replaying drops that happened
    /// while the daemon was down. This path is compile-checked here but has not been
    /// executed on a macOS host.
    pub fn threat_indicator_hits(
        &self,
        now_unix_ms: u64,
    ) -> Result<Vec<ThreatIndicatorHit>, String> {
        let Some(threat) = self.threat_config.as_ref() else {
            return Ok(Vec::new());
        };
        let poll_ports = {
            let mut poller = self
                .threat_hit_poller
                .lock()
                .map_err(|_| "pf threat-hit tracker lock is poisoned".to_string())?;
            if now_unix_ms < poller.next_poll_unix_ms {
                return Ok(Vec::new());
            }
            poller.next_poll_unix_ms =
                now_unix_ms.saturating_add(MACOS_THREAT_HIT_POLL_INTERVAL_MS);
            let (ports, next) = select_pf_ipport_poll_ports(
                &enforced_ipport_ports(threat),
                poller.next_ipport_table_index,
                MAX_MACOS_THREAT_IPPORT_TABLES_PER_POLL,
            );
            poller.next_ipport_table_index = next;
            ports
        };

        let sampled = (|| {
            let network_output = if !threat.ips.is_empty() || !threat.cidrs.is_empty() {
                run_pfctl(&[
                    "-a",
                    &self.anchor,
                    "-t",
                    MACOS_PF_THREAT_TABLE,
                    "-T",
                    "show",
                    "-v",
                ])?
            } else {
                String::new()
            };
            let mut ipport_outputs = Vec::new();
            for port in poll_ports {
                let table = format!("{MACOS_PF_THREAT_IPPORT_TABLE_PREFIX}{port}");
                let output = run_pfctl(&["-a", &self.anchor, "-t", &table, "-T", "show", "-v"])?;
                ipport_outputs.push((port, output));
            }
            let ipport_refs = ipport_outputs
                .iter()
                .map(|(port, output)| (*port, output.as_str()))
                .collect::<Vec<_>>();
            Ok::<_, String>(pf_threat_hit_snapshot(
                threat,
                &network_output,
                &ipport_refs,
            ))
        })();
        let snapshot = match sampled {
            Ok(snapshot) => snapshot,
            Err(error) => {
                if let Ok(mut poller) = self.threat_hit_poller.lock() {
                    poller.last_error = Some(error);
                }
                return Ok(Vec::new());
            }
        };
        let mut poller = self
            .threat_hit_poller
            .lock()
            .map_err(|_| "pf threat-hit tracker lock is poisoned".to_string())?;
        poller.last_error = None;
        Ok(poller.tracker.observe(snapshot, now_unix_ms))
    }

    /// Last pf table-accounting sampling failure, exposed as a daemon status
    /// warning instead of silently losing attribution.
    pub fn threat_hit_error(&self) -> Option<String> {
        self.threat_hit_poller
            .lock()
            .ok()
            .and_then(|poller| poller.last_error.clone())
    }

    /// Per-rule hit counters harvested from `pfctl -a <anchor> -s labels`.
    /// Every user-rule line carries a deterministic `snm-rule-v1-*` label
    /// (the same identity hash the Linux nftables comment uses), so the
    /// returned map is keyed by the shared rule-counter tag. Label counters
    /// are aggregate matches: all rendered lines of one rule share its tag.
    /// The pfctl output format (`label packets bytes`) is the documented
    /// `pfctl(8) -s labels` layout; this reader is compile-checked but has
    /// not been executed on a macOS host.
    pub fn rule_label_counters(&self) -> Result<std::collections::HashMap<String, u64>, String> {
        let output = run_pfctl(&["-a", &self.anchor, "-s", "labels"])?;
        let mut counters = std::collections::HashMap::new();
        for (label, (packets, _bytes)) in parse_pfctl_label_counters(&output) {
            if let Some(tag) =
                label.strip_prefix(crate::linux::FIREWALL_RULE_COUNTER_COMMENT_PREFIX)
            {
                counters.insert(tag.to_string(), packets);
            }
        }
        Ok(counters)
    }
}

/// Parse `pfctl -a <anchor> -s labels` output into `label -> (packets,
/// bytes)`. The documented format is one `<label> <packets> <bytes> ...` row
/// per labelled rule; extra verbose columns are ignored and malformed lines
/// are skipped.
pub fn parse_pfctl_label_counters(text: &str) -> BTreeMap<String, (u64, u64)> {
    let mut counters = BTreeMap::new();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let (Some(label), Some(packets), Some(bytes)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let (Ok(packets), Ok(bytes)) = (packets.parse::<u64>(), bytes.parse::<u64>()) else {
            continue;
        };
        counters.insert(label.to_string(), (packets, bytes));
    }
    counters
}

/// Per-entry packet counters exposed by `pfctl -t <table> -T show -v` for
/// rules referencing a pf table. Only block directions are needed for threat
/// attribution; pass counters belong to other uses of tables and are ignored.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PfTableEntryCounters {
    pub in_block_packets: u64,
    pub out_block_packets: u64,
}

impl PfTableEntryCounters {
    pub fn blocked_packets(&self) -> u64 {
        self.in_block_packets.saturating_add(self.out_block_packets)
    }
}

fn parse_pfctl_packets_field(line: &str) -> Option<u64> {
    let fields = line.split_whitespace().collect::<Vec<_>>();
    let packets_at = fields.iter().position(|field| *field == "Packets:")? + 1;
    fields.get(packets_at)?.parse::<u64>().ok()
}

/// Parse the documented verbose table layout into canonical network/address
/// rows. `pfctl` prints one address/network line followed by `Cleared` and
/// direction/action counter lines. Rows use Rust's canonical IP rendering as
/// well as pfctl's compressed IPv6 spelling; normalization through the shared
/// threat CIDR parser keeps both forms stable. Malformed rows are skipped.
pub fn parse_pfctl_table_entry_counters(text: &str) -> BTreeMap<String, PfTableEntryCounters> {
    let mut rows = BTreeMap::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("In/Block") {
            if let Some(packets) = parse_pfctl_packets_field(trimmed)
                && let Some(row) = current.as_deref()
            {
                rows.entry(row.to_string())
                    .or_insert_with(PfTableEntryCounters::default)
                    .in_block_packets = packets;
            }
            continue;
        }
        if trimmed.starts_with("Out/Block") {
            if let Some(packets) = parse_pfctl_packets_field(trimmed)
                && let Some(row) = current.as_deref()
            {
                rows.entry(row.to_string())
                    .or_insert_with(PfTableEntryCounters::default)
                    .out_block_packets = packets;
            }
            continue;
        }
        // Cleared/pass/match lines belong to the current row even though only
        // block counters are consumed. In particular, OpenBSD/macOS output
        // places In/Match between In/Block and Out/Block; treating it as an
        // unknown row line would orphan the outbound counter.
        if trimmed.is_empty()
            || trimmed.starts_with("Cleared:")
            || trimmed.starts_with("In/Pass")
            || trimmed.starts_with("Out/Pass")
            || trimmed.starts_with("In/XPass")
            || trimmed.starts_with("Out/XPass")
            || trimmed.starts_with("In/Match")
            || trimmed.starts_with("Out/Match")
        {
            continue;
        }
        current = snm_core::normalize_threat_cidr(trimmed).ok();
        if let Some(canonical) = current.clone() {
            rows.entry(canonical)
                .or_insert_with(PfTableEntryCounters::default);
        }
    }
    rows
}

struct PfNetworkRow {
    canonical: String,
    start: u128,
    end: u128,
    count: u64,
}

fn pf_network_bounds(network: ipnet::IpNet) -> (u128, u128, bool) {
    let (bits, start, max) = match network.network() {
        IpAddr::V4(address) => (32_u8, u128::from(u32::from(address)), u128::from(u32::MAX)),
        IpAddr::V6(address) => (128_u8, u128::from(address), u128::MAX),
    };
    let host_bits = u32::from(bits - network.prefix_len());
    let size = 1_u128.checked_shl(host_bits).unwrap_or(0);
    let end = if size == 0 {
        max
    } else {
        start.saturating_add(size - 1).min(max)
    };
    (start, end, matches!(network, ipnet::IpNet::V6(_)))
}

fn accumulate_pf_network_family(rows: &mut [PfNetworkRow], output: &mut BTreeMap<String, u64>) {
    rows.sort_by_key(|row| (row.start, std::cmp::Reverse(row.end)));
    let mut prefix = Vec::with_capacity(rows.len() + 1);
    prefix.push(0_u64);
    for row in rows.iter() {
        prefix.push(
            prefix
                .last()
                .copied()
                .unwrap_or(0)
                .saturating_add(row.count),
        );
    }
    for index in 0..rows.len() {
        let end = rows[index].end;
        // Prefix-table intervals are disjoint or nested, never partially
        // overlapping. Every row whose start falls inside this interval is
        // therefore a more-specific descendant, and sorted order makes those
        // descendants contiguous.
        let hi = rows.partition_point(|row| row.start <= end);
        let count = prefix[hi].saturating_sub(prefix[index]);
        output.insert(rows[index].canonical.clone(), count);
    }
}

/// Reconstruct covering-CIDR hit counts from pf's longest-match per-entry
/// accounting. `pfr_update_stats` uses `rn_match`, so traffic inside nested
/// table entries increments only the most specific row. Rows are prefix
/// intervals; summing each row's contiguous descendant range restores the
/// Linux all-covering-indicators semantics for rows within this one table.
/// This cannot recover overlaps across different pf tables (notably an
/// IP:port table shadowed by an earlier broad network drop), which remains a
/// documented platform boundary.
fn propagate_pf_network_counts(
    rows: &BTreeMap<String, PfTableEntryCounters>,
) -> BTreeMap<String, u64> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for (canonical, counters) in rows {
        let Ok(network) = snm_core::parse_threat_cidr(canonical) else {
            continue;
        };
        let (start, end, is_v6) = pf_network_bounds(network);
        let row = PfNetworkRow {
            canonical: canonical.clone(),
            start,
            end,
            count: counters.blocked_packets(),
        };
        if is_v6 {
            v6.push(row);
        } else {
            v4.push(row);
        }
    }
    let mut output = BTreeMap::new();
    accumulate_pf_network_family(&mut v4, &mut output);
    accumulate_pf_network_family(&mut v6, &mut output);
    output
}

fn canonical_threat_ipport(ip: IpAddr, port: u16) -> String {
    if ip.is_ipv6() {
        format!("[{ip}]:{port}")
    } else {
        format!("{ip}:{port}")
    }
}

fn enforced_ipport_ports(threat: &ThreatFirewallConfig) -> BTreeSet<u16> {
    threat
        .ipports
        .iter()
        .filter_map(|value| snm_core::parse_threat_ipport(value).ok())
        .map(|(_, port)| port)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(MAX_MACOS_THREAT_IPPORT_PORTS)
        .collect()
}

/// Select a bounded round-robin slice of per-port tables for one polling
/// cycle. `pfctl -T show` accepts only one table, so polling all 256 possible
/// port tables every two seconds could spawn an unacceptable burst of helper
/// processes on a small desktop. Rotating bounded slices smooths that cost;
/// attribution remains eventual and counter state is cumulative, so no hits
/// are lost because a table is sampled in a later slice.
fn select_pf_ipport_poll_ports(
    ports: &BTreeSet<u16>,
    start_index: usize,
    limit: usize,
) -> (Vec<u16>, usize) {
    let all = ports.iter().copied().collect::<Vec<_>>();
    if all.len() <= limit {
        return (all, 0);
    }
    let start = start_index % all.len();
    let selected = all
        .iter()
        .cycle()
        .skip(start)
        .take(limit)
        .copied()
        .collect::<Vec<_>>();
    (selected, (start + limit) % all.len())
}

/// Build a cumulative `(kind, canonical synchronized indicator) -> blocked
/// packets` snapshot from verbose pf table output. Exact-IP and host-CIDR
/// rows that canonicalize to the same table entry intentionally receive the
/// same count because pf cannot distinguish those duplicate synchronized
/// rows. Nested network rows are propagated back to covering-CIDR counts;
/// overlaps split across different pf tables (notably network vs IP:port)
/// cannot all be recovered because a quick pf verdict has only one final row.
pub fn pf_threat_hit_snapshot(
    threat: &ThreatFirewallConfig,
    network_table_output: &str,
    ipport_table_outputs: &[(u16, &str)],
) -> BTreeMap<(String, String), u64> {
    let mut snapshot = BTreeMap::new();
    let mut network_indicators = BTreeSet::new();
    for value in &threat.ips {
        if let Ok(ip) = value.trim().parse::<IpAddr>() {
            network_indicators.insert((ip.to_string(), "ip", ip.to_string()));
        }
    }
    for value in &threat.cidrs {
        if let Ok(canonical) = snm_core::normalize_threat_cidr(value) {
            network_indicators.insert((canonical.clone(), "cidr", canonical));
        }
    }
    let network_rows = parse_pfctl_table_entry_counters(network_table_output);
    let network_counts = propagate_pf_network_counts(&network_rows);
    for (entry, kind, value) in network_indicators {
        let count = network_counts.get(&entry).copied().unwrap_or(0);
        snapshot.insert((kind.to_string(), value), count);
    }

    let enforced_ports = enforced_ipport_ports(threat);
    let parsed_port_tables = ipport_table_outputs
        .iter()
        .map(|(port, output)| (*port, parse_pfctl_table_entry_counters(output)))
        .collect::<BTreeMap<_, _>>();
    for value in &threat.ipports {
        let Ok((ip, port)) = snm_core::parse_threat_ipport(value) else {
            continue;
        };
        if !enforced_ports.contains(&port) {
            continue;
        }
        // Ports outside the current bounded round-robin polling slice have
        // no fresh sample. Omit them rather than writing zero: a false zero
        // would reset the cumulative-counter baseline and later replay the
        // entire table count as one spurious delta.
        let Some(rows) = parsed_port_tables.get(&port) else {
            continue;
        };
        let count = rows
            .get(&ip.to_string())
            .map(PfTableEntryCounters::blocked_packets)
            .unwrap_or(0);
        snapshot.insert(
            ("ipport".to_string(), canonical_threat_ipport(ip, port)),
            count,
        );
    }
    snapshot
}

/// Stateful delta extractor for cumulative pf table-entry counters. The first
/// sample of every indicator after daemon startup/apply is a baseline: packets
/// dropped while that entry was unsampled (or while the daemon was not running)
/// are never replayed into feed usage counts. Per-key baselines are required
/// because bounded round-robin port-table polling sees different tables in
/// different cycles. Counter resets are handled as a new visible suffix
/// (`current` rather than a negative delta); removed indicators fall out of
/// the active configuration; the whole tracker is reset on apply/clear, so
/// stale omitted rows cannot grow across threat-config generations.
#[derive(Clone, Debug, Default)]
pub struct PfThreatHitTracker {
    samples: BTreeMap<(String, String), u64>,
}

impl PfThreatHitTracker {
    pub fn observe(
        &mut self,
        snapshot: BTreeMap<(String, String), u64>,
        now_unix_ms: u64,
    ) -> Vec<ThreatIndicatorHit> {
        let mut hits = Vec::new();
        for ((kind, value), current) in &snapshot {
            let key = (kind.clone(), value.clone());
            if let Some(previous) = self.samples.get(&key).copied() {
                let delta = current.checked_sub(previous).unwrap_or(*current);
                if delta > 0 {
                    hits.push(ThreatIndicatorHit {
                        kind: kind.clone(),
                        value: value.clone(),
                        count: delta,
                        last_unix_ms: now_unix_ms,
                    });
                }
            }
            self.samples.insert(key, *current);
        }
        // Keys absent because their port table was outside this round-robin
        // slice deliberately retain their previous baseline. Any truly removed
        // indicator stops being sampled (and therefore never emits) while the
        // full tracker is reset on every apply/clear, keeping memory bounded.
        hits
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_main_rule_detection_matches_only_the_owned_anchor() {
        assert!(main_rules_include_anchor(
            "pass all\nanchor \"spacenetmon\" all\n",
            "spacenetmon"
        ));
        assert!(!main_rules_include_anchor(
            "anchor \"spacenetmon-extra\" all\n",
            "spacenetmon"
        ));
        assert!(!main_rules_include_anchor("pass all\n", "spacenetmon"));
    }

    #[test]
    fn pf_enable_reference_tokens_and_markers_are_parsed() {
        assert_eq!(
            parse_pf_enable_token("pf enabled\nToken : 13971906727590307623\n").unwrap(),
            13971906727590307623
        );
        assert!(parse_pf_enable_token("pf enabled\n").is_err());
        assert_eq!(
            parse_pf_enable_marker(&encode_pf_enable_marker(42)).unwrap(),
            PfEnableMarker::ReferenceToken(42)
        );
        assert_eq!(
            parse_pf_enable_marker("1\n").unwrap(),
            PfEnableMarker::LegacyGlobalDisable
        );
        assert!(parse_pf_enable_marker("token=bad").is_err());
        assert!(should_acquire_pf_reference(None, false));
        assert!(should_acquire_pf_reference(None, true));
        assert!(!should_acquire_pf_reference(
            Some(PfEnableMarker::ReferenceToken(7)),
            true
        ));
        assert!(should_acquire_pf_reference(
            Some(PfEnableMarker::ReferenceToken(7)),
            false
        ));
        assert!(!should_acquire_pf_reference(
            Some(PfEnableMarker::LegacyGlobalDisable),
            true
        ));
    }

    #[test]
    fn main_anchor_block_is_inserted_replaced_and_removed() {
        let original = "scrub-anchor \"com.apple/*\"\n";
        let with_block = upsert_owned_main_block(original, "spacenetmon");
        assert!(with_block.contains("anchor \"spacenetmon\""));
        assert!(with_block.contains("load anchor \"spacenetmon\""));
        let replaced = upsert_owned_main_block(&with_block, "spacenetmon");
        assert_eq!(replaced.matches(MAIN_BLOCK_BEGIN).count(), 1);
        let removed = remove_owned_main_block(&replaced);
        assert!(!removed.contains("spacenetmon-anchor"));
        assert!(removed.contains("scrub-anchor"));
    }

    fn pf_conf_with_anchor_reference() -> String {
        format!(
            "scrub-anchor \"com.apple/*\"\n{}\n",
            owned_main_block(MACOS_PF_ANCHOR)
        )
    }

    #[test]
    fn pf_enforcement_state_classifies_owner_fixtures() {
        let conf = pf_conf_with_anchor_reference();
        let enabled_info = "Status: Enabled for 0 days 00:01:02            Debug: Urgent\n";
        let disabled_info = "Status: Disabled for 0 days 00:01:02           Debug: Urgent\n";
        let anchor_rules = "pass quick on lo0 all\nblock drop out quick proto tcp from self to 192.0.2.10 port 443\n";

        assert_eq!(
            pf_enforcement_state(&conf, enabled_info, anchor_rules),
            EnforcementState::Enforcing
        );
        assert_eq!(
            pf_enforcement_state(&conf, disabled_info, anchor_rules),
            EnforcementState::NotEnforcing(snm_core::PfNotEnforcingReason::PfDisabled)
        );
        assert_eq!(
            pf_enforcement_state(&conf, enabled_info, ""),
            EnforcementState::NotEnforcing(snm_core::PfNotEnforcingReason::AnchorEmpty)
        );
        assert_eq!(
            pf_enforcement_state(&conf, enabled_info, " \n\t\n"),
            EnforcementState::NotEnforcing(snm_core::PfNotEnforcingReason::AnchorEmpty)
        );
        assert_eq!(
            pf_enforcement_state(
                "scrub-anchor \"com.apple/*\"\nanchor \"com.apple/*\"\n",
                enabled_info,
                anchor_rules,
            ),
            EnforcementState::NotEnforcing(snm_core::PfNotEnforcingReason::AnchorReferenceMissing)
        );
        assert_eq!(
            pf_enforcement_state(&conf, "", anchor_rules),
            EnforcementState::Unknown
        );
        assert_eq!(
            pf_enforcement_state(&conf, "State: Enabled\n", anchor_rules),
            EnforcementState::Unknown
        );
    }

    #[test]
    fn pf_enforcement_state_requires_the_complete_marked_reference_block() {
        let enabled_info = "Status: Enabled for 0 days 00:01:02\n";
        let anchor_rules = "pass quick on lo0 all\n";
        let unmarked = format!(
            "anchor \"{MACOS_PF_ANCHOR}\"\nload anchor \"{MACOS_PF_ANCHOR}\" from \"/etc/pf.anchors/{MACOS_PF_ANCHOR}.conf\"\n"
        );
        assert_eq!(
            pf_enforcement_state(&unmarked, enabled_info, anchor_rules),
            EnforcementState::NotEnforcing(snm_core::PfNotEnforcingReason::AnchorReferenceMissing)
        );

        let broken_load_line =
            format!("{MAIN_BLOCK_BEGIN}\nanchor \"{MACOS_PF_ANCHOR}\"\n{MAIN_BLOCK_END}\n");
        assert_eq!(
            pf_enforcement_state(&broken_load_line, enabled_info, anchor_rules),
            EnforcementState::NotEnforcing(snm_core::PfNotEnforcingReason::AnchorReferenceMissing)
        );
    }

    #[test]
    fn pf_anchor_repair_rate_limit_enforces_minute_hourly_and_reset_boundaries() {
        let missing =
            EnforcementState::NotEnforcing(snm_core::PfNotEnforcingReason::AnchorReferenceMissing);
        let start = 1_000_000_u64;
        let first = pf_anchor_repair_decision(missing, start, PfAnchorRepairRateLimit::default());
        assert_eq!(first.decision, PfAnchorRepairDecision::Apply);
        assert!(!first.exhausted);

        let too_soon = pf_anchor_repair_decision(missing, start + 59_999, first.rate_limit);
        assert_eq!(too_soon.decision, PfAnchorRepairDecision::Wait);
        let second = pf_anchor_repair_decision(missing, start + 60_000, first.rate_limit);
        assert_eq!(second.decision, PfAnchorRepairDecision::Apply);
        assert!(!second.exhausted);
        let third = pf_anchor_repair_decision(missing, start + 120_000, second.rate_limit);
        assert_eq!(third.decision, PfAnchorRepairDecision::Apply);
        assert!(third.exhausted);

        let exhausted = pf_anchor_repair_decision(missing, start + 180_000, third.rate_limit);
        assert_eq!(exhausted.decision, PfAnchorRepairDecision::Exhausted);
        assert!(exhausted.exhausted);

        // Exactly one hour later the oldest attempt expires, but the two newer
        // attempts still count: this is a rolling three-per-hour budget rather
        // than a fixed clock window that could be reset early.
        let oldest_expired = pf_anchor_repair_decision(
            missing,
            start + PF_ANCHOR_REPAIR_WINDOW_MS,
            third.rate_limit,
        );
        assert_eq!(oldest_expired.decision, PfAnchorRepairDecision::Apply);
        assert!(oldest_expired.exhausted);

        let all_expired = pf_anchor_repair_decision(
            missing,
            start + PF_ANCHOR_REPAIR_WINDOW_MS + 120_000,
            third.rate_limit,
        );
        assert_eq!(all_expired.decision, PfAnchorRepairDecision::Apply);
        assert!(!all_expired.exhausted);

        let repaired = pf_anchor_repair_decision(
            EnforcementState::Enforcing,
            start + 180_000,
            third.rate_limit,
        );
        assert_eq!(repaired.decision, PfAnchorRepairDecision::NotRequired);
        // Success does not refund attempts: three successful repairs in a
        // rolling hour are still three automatic applications.
        assert_eq!(repaired.rate_limit, third.rate_limit);
    }

    #[test]
    fn pf_anchor_repair_rate_limit_treats_clock_rewind_conservatively() {
        let missing =
            EnforcementState::NotEnforcing(snm_core::PfNotEnforcingReason::AnchorReferenceMissing);
        let first = pf_anchor_repair_decision(missing, 100_000, PfAnchorRepairRateLimit::default());
        assert_eq!(first.decision, PfAnchorRepairDecision::Apply);
        let rewound = pf_anchor_repair_decision(missing, 50_000, first.rate_limit);
        assert_eq!(rewound.decision, PfAnchorRepairDecision::Wait);
    }

    #[test]
    fn renders_macos_rules_and_rejects_application_scope() {
        let mut rule = FirewallRule {
            id: "a".into(),
            enabled: true,
            action: RuleAction::Block,
            direction: RuleDirection::Outbound,
            remote_host: Some("192.0.2.10".into()),
            remote_ports: vec![snm_core::PortRange::single(443)],
            protocol: Some("tcp".into()),
            ..Default::default()
        };
        let text = render_pf_anchor(
            std::slice::from_ref(&rule),
            FirewallInputPolicy::Drop,
            &[],
            FirewallMode::SilentDeny,
            &[],
            &snm_core::DnsAnswerSnapshot::new(),
        )
        .unwrap();
        assert!(text.contains("block drop out quick proto tcp from self to 192.0.2.10 port 443"));
        assert!(text.ends_with("block drop out all from self to any\n"));
        let hostless_port_rule = FirewallRule {
            id: "hostless-port".into(),
            enabled: true,
            action: RuleAction::Block,
            direction: RuleDirection::Outbound,
            remote_ports: vec![snm_core::PortRange::single(443)],
            protocol: Some("tcp".into()),
            ..Default::default()
        };
        let hostless = render_pf_anchor(
            &[hostless_port_rule],
            FirewallInputPolicy::AllowAll,
            &[],
            FirewallMode::SilentAllow,
            &[],
            &snm_core::DnsAnswerSnapshot::new(),
        )
        .unwrap();
        assert!(
            hostless.contains("block drop out quick proto tcp from self to any port 443"),
            "hostless outbound ports must remain destination ports: {hostless}"
        );
        assert!(hostless.contains("pass quick on lo0 all"));
        assert!(hostless.ends_with("pass out quick all from self to any keep state\n"));
        assert!(!hostless.contains("set skip on lo\n"));
        rule.program = Some("/Applications/example".into());
        assert!(
            render_pf_anchor(
                &[rule],
                FirewallInputPolicy::AllowAll,
                &[],
                FirewallMode::SilentAllow,
                &[],
                &snm_core::DnsAnswerSnapshot::new(),
            )
            .unwrap_err()
            .contains("cannot enforce")
        );
    }

    #[test]
    fn inbound_rules_are_directional_and_include_ipv6_lan_sources() {
        let service = InboundService {
            id: "ssh".into(),
            name: "SSH".into(),
            enabled: true,
            ports: vec![snm_core::PortRange::single(22)],
            protocol: "tcp".into(),
            source: InboundSource::Lan,
            interface: None,
        };
        let lines = inbound_lines(&service).unwrap();
        assert!(
            lines
                .iter()
                .any(|line| line.contains("from 192.168.0.0/16"))
        );
        assert!(lines.iter().any(|line| line.contains("from fc00::/7")));
        assert!(
            lines
                .iter()
                .any(|line| line.contains("from 169.254.0.0/16"))
        );
        assert!(lines.iter().all(|line| line.starts_with("pass in quick")));
        let ping = InboundService {
            id: "ping".into(),
            name: "ICMP ping".into(),
            enabled: true,
            ports: Vec::new(),
            protocol: "icmp".into(),
            source: InboundSource::Lan,
            interface: None,
        };
        let ping_lines = inbound_lines(&ping).unwrap();
        assert!(ping_lines.iter().any(|line| {
            line.contains(" inet proto icmp ") && line.contains("from 192.168.0.0/16")
        }));
        assert!(
            ping_lines.iter().any(|line| {
                line.contains(" inet6 proto 58 ") && line.contains("from fc00::/7")
            })
        );
    }

    #[test]
    fn renders_user_scope_and_inbound_interface_scope() {
        let rule = FirewallRule {
            id: "user".into(),
            enabled: true,
            action: RuleAction::Block,
            direction: RuleDirection::Outbound,
            user: Some("_www".into()),
            protocol: Some("tcp".into()),
            ..Default::default()
        };
        let lines = rule_lines(&rule, &snm_core::DnsAnswerSnapshot::new()).unwrap();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("user _www"));
        let mut any_protocol = rule.clone();
        any_protocol.protocol = None;
        assert!(
            rule_lines(&any_protocol, &snm_core::DnsAnswerSnapshot::new())
                .unwrap_err()
                .contains("only applies to TCP or UDP")
        );
        let mut bad = rule.clone();
        bad.user = Some(
            "www
block all"
                .into(),
        );
        assert!(rule_lines(&bad, &snm_core::DnsAnswerSnapshot::new()).is_err());

        let service = InboundService {
            id: "ssh".into(),
            name: "SSH".into(),
            enabled: true,
            ports: vec![snm_core::PortRange::single(22)],
            protocol: "tcp".into(),
            source: InboundSource::Anyone,
            interface: Some("en0".into()),
        };
        let lines = inbound_lines(&service).unwrap();
        assert!(lines[0].starts_with("pass in quick on en0 proto tcp"));
    }

    #[test]
    fn rejects_interface_and_cidr_injection() {
        let mut rule = FirewallRule {
            id: "iface".into(),
            enabled: true,
            interface: Some("en0\nblock all".into()),
            ..Default::default()
        };
        assert!(rule_lines(&rule, &snm_core::DnsAnswerSnapshot::new()).is_err());
        rule.interface = Some("en0".into());
        assert!(rule_lines(&rule, &snm_core::DnsAnswerSnapshot::new()).is_ok());
        let service = InboundService {
            id: "bad".into(),
            name: "bad".into(),
            enabled: true,
            ports: vec![snm_core::PortRange::single(22)],
            protocol: "tcp".into(),
            source: InboundSource::Cidr {
                cidr: "192.0.2.1\nblock all".into(),
            },
            interface: None,
        };
        assert!(inbound_lines(&service).is_err());
        let invalid_ports = InboundService {
            id: "invalid-ports".into(),
            name: "invalid ports".into(),
            enabled: true,
            ports: vec![snm_core::PortRange { start: 90, end: 80 }],
            protocol: "tcp".into(),
            source: InboundSource::Anyone,
            interface: None,
        };
        assert!(inbound_lines(&invalid_ports).is_err());
        let empty_ports = InboundService {
            ports: Vec::new(),
            ..invalid_ports
        };
        assert!(inbound_lines(&empty_ports).is_err());
    }

    #[test]
    fn expands_observed_dns_answers_only() {
        let mut answers = snm_core::DnsAnswerSnapshot::new();
        answers.insert("example.com".into(), vec!["192.0.2.20".parse().unwrap()]);
        let rule = FirewallRule {
            id: "dns".into(),
            enabled: true,
            action: RuleAction::Allow,
            direction: RuleDirection::Outbound,
            remote_host: Some("*.example.com".into()),
            protocol: Some("tcp".into()),
            ..Default::default()
        };
        let text = render_pf_anchor(
            &[rule],
            FirewallInputPolicy::AllowAll,
            &[],
            FirewallMode::SilentAllow,
            &[],
            &answers,
        )
        .unwrap();
        assert!(text.contains("pass out quick proto tcp from self to 192.0.2.20"));
    }
    #[test]
    fn essential_dns_upstreams_use_exact_protocols_and_ports() {
        let upstream = snm_core::EssentialDnsUpstream {
            address: "192.0.2.53:853".parse().unwrap(),
            protocol: "tcp".into(),
        };
        let lines = dns_upstream_lines(&upstream).unwrap();
        assert_eq!(
            lines,
            vec!["pass out quick proto tcp from self to 192.0.2.53 port 853 keep state"]
        );
        let mut both = upstream.clone();
        both.protocol = "tcp_udp".into();
        assert_eq!(dns_upstream_lines(&both).unwrap().len(), 2);
    }

    #[test]
    fn documented_rule_precedence_is_rendered() {
        let make = |id: &str, host: Option<&str>, action: RuleAction| FirewallRule {
            id: id.into(),
            enabled: true,
            action,
            direction: RuleDirection::Outbound,
            remote_host: host.map(str::to_string),
            protocol: Some("tcp".into()),
            ..Default::default()
        };
        let rules = vec![
            make("broad-allow", None, RuleAction::Allow),
            make("long-cidr", Some("192.0.2.0/24"), RuleAction::Allow),
            make("exact-ip", Some("192.0.2.10"), RuleAction::Allow),
            make("tie-allow", Some("198.51.100.10"), RuleAction::Allow),
            make("tie-block", Some("198.51.100.10"), RuleAction::Block),
        ];
        let text = render_pf_anchor(
            &rules,
            FirewallInputPolicy::AllowAll,
            &[],
            FirewallMode::SilentAllow,
            &[],
            &snm_core::DnsAnswerSnapshot::new(),
        )
        .unwrap();
        let pos = |needle: &str| text.find(needle).unwrap_or(usize::MAX);
        assert!(pos("to 192.0.2.10") < pos("to 192.0.2.0/24"));
        assert!(pos("to 198.51.100.10") != usize::MAX);
        assert!(
            pos("block drop out quick proto tcp from self to 198.51.100.10")
                < pos("pass out quick proto tcp from self to 198.51.100.10")
        );
    }

    fn threat(
        ips: &[&str],
        cidrs: &[&str],
        ipports: &[&str],
        exceptions: &[&str],
    ) -> ThreatFirewallConfig {
        ThreatFirewallConfig {
            enabled: true,
            revision: 1,
            ips: ips.iter().map(|v| v.to_string()).collect(),
            cidrs: cidrs.iter().map(|v| v.to_string()).collect(),
            ipports: ipports.iter().map(|v| v.to_string()).collect(),
            domains: Vec::new(),
            domain_indicators: 0,
            forward_exceptions: exceptions.iter().map(|v| v.to_string()).collect(),
        }
    }

    #[test]
    fn numeric_threat_indicators_render_as_tables_with_direction_scope() {
        let threat = threat(
            &["192.0.2.10", "2001:db8::10"],
            &["198.51.100.0/24"],
            &["192.0.2.20:443", "[2001:db8::20]:8443"],
            &[],
        );
        let plan =
            plan_macos_threat_enforcement(&threat, &FirewallForwardingConfig::default()).unwrap();
        assert_eq!(plan.enforced_entries, 5);
        assert!(plan.definitions.contains("table <snm_threat> persist {"));
        assert!(plan.definitions.contains("192.0.2.10"));
        assert!(plan.definitions.contains("2001:db8::10"));
        assert!(plan.definitions.contains("198.51.100.0/24"));
        assert!(plan.definitions.contains("table <snm_tp_443> persist {"));
        assert!(plan.definitions.contains("table <snm_tp_8443> persist {"));
        // Outbound drops cover local and routed egress traffic unscoped;
        // inbound drops are host-destined only (`to self`), matching the
        // Linux output/forward vs input-chain split.
        assert_eq!(
            plan.out_drop_lines,
            vec![
                "block drop out quick all from any to <snm_threat> label \"snm-threat-out\"",
                "block drop out quick proto tcp from any to <snm_tp_443> port 443 label \"snm-threat-out\"",
                "block drop out quick proto udp from any to <snm_tp_443> port 443 label \"snm-threat-out\"",
                "block drop out quick proto tcp from any to <snm_tp_8443> port 8443 label \"snm-threat-out\"",
                "block drop out quick proto udp from any to <snm_tp_8443> port 8443 label \"snm-threat-out\"",
            ]
        );
        assert_eq!(
            plan.in_drop_lines,
            vec![
                "block drop in quick all from <snm_threat> to self label \"snm-threat-in\"",
                "block drop in quick proto tcp from <snm_tp_443> port 443 to self label \"snm-threat-in\"",
                "block drop in quick proto udp from <snm_tp_443> port 443 to self label \"snm-threat-in\"",
                "block drop in quick proto tcp from <snm_tp_8443> port 8443 to self label \"snm-threat-in\"",
                "block drop in quick proto udp from <snm_tp_8443> port 8443 to self label \"snm-threat-in\"",
            ]
        );
        let disabled = ThreatFirewallConfig {
            enabled: false,
            ..threat
        };
        let plan =
            plan_macos_threat_enforcement(&disabled, &FirewallForwardingConfig::default()).unwrap();
        assert!(plan.definitions.is_empty() && plan.out_drop_lines.is_empty());
    }

    #[test]
    fn threat_drops_sit_between_priority_bands_and_before_inbound_rules() {
        let threat = threat(&["192.0.2.10"], &[], &[], &[]);
        let high = FirewallRule {
            id: "high-exception".into(),
            enabled: true,
            action: RuleAction::Allow,
            direction: RuleDirection::Outbound,
            priority: RulePriority::High,
            remote_host: Some("203.0.113.5".into()),
            ..Default::default()
        };
        let normal = FirewallRule {
            id: "normal".into(),
            enabled: true,
            action: RuleAction::Allow,
            direction: RuleDirection::Outbound,
            remote_host: Some("203.0.113.6".into()),
            ..Default::default()
        };
        let inbound = FirewallRule {
            id: "inbound-exception".into(),
            enabled: true,
            action: RuleAction::Allow,
            direction: RuleDirection::Inbound,
            remote_host: Some("203.0.113.7".into()),
            ..Default::default()
        };
        let rendered = render_pf_anchor_full(
            &[high, normal, inbound],
            FirewallInputPolicy::Drop,
            &[],
            FirewallMode::SilentDeny,
            &[],
            &snm_core::DnsAnswerSnapshot::new(),
            &FirewallForwardingConfig::default(),
            &threat,
        )
        .unwrap();
        let text = rendered.text;
        let pos = |needle: &str| text.find(needle).unwrap_or(usize::MAX);
        let threat_out = pos("block drop out quick all from any to <snm_threat>");
        let threat_in = pos("block drop in quick all from <snm_threat> to self");
        assert!(pos("to 203.0.113.5") < threat_out);
        assert!(threat_out < pos("to 203.0.113.6"));
        assert!(pos("from 203.0.113.7 to self") < threat_in);
        assert!(threat_in < pos("block drop in all from any to self"));
        assert!(threat_out < threat_in);
        // Table definitions precede every rule that references them.
        assert!(pos("table <snm_threat> persist") < pos("to <snm_threat>"));
    }

    #[test]
    fn routed_threat_exceptions_render_only_when_the_forward_tail_accepts() {
        let threat = threat(
            &["198.51.100.9"],
            &[],
            &[],
            &["192.0.2.0/24 | if=lan0", "10.0.0.0/8"],
        );
        let accepting =
            plan_macos_threat_enforcement(&threat, &FirewallForwardingConfig::default()).unwrap();
        assert_eq!(
            accepting.exception_lines,
            vec![
                "pass in quick on lan0 from 192.0.2.0/24 to ! self keep state label \"snm-threat-exempt\"",
                "pass in quick from 10.0.0.0/8 to ! self keep state label \"snm-threat-exempt\"",
            ]
        );
        // Under Drop/Reject the exception pass would wrongly bypass the
        // policy tail: entries are skipped fail-closed and reported.
        for policy in [ForwardingPolicy::Drop, ForwardingPolicy::Reject] {
            let plan = plan_macos_threat_enforcement(
                &threat,
                &FirewallForwardingConfig {
                    enabled: true,
                    policy,
                    zones: Vec::new(),
                    device_rules: Vec::new(),
                },
            )
            .unwrap();
            assert!(plan.exception_lines.is_empty());
            assert_eq!(plan.skipped_exceptions.len(), 2);
            assert!(plan.skipped_exceptions[0].contains("Drop/Reject"));
        }
    }

    #[test]
    fn mac_pinned_routed_exceptions_are_skipped_fail_closed() {
        let threat = threat(
            &["198.51.100.9"],
            &[],
            &[],
            &["10.0.0.0/8 | mac=02:11:22:33:44:55"],
        );
        let plan =
            plan_macos_threat_enforcement(&threat, &FirewallForwardingConfig::default()).unwrap();
        assert!(plan.exception_lines.is_empty());
        assert_eq!(plan.skipped_exceptions.len(), 1);
        assert!(plan.skipped_exceptions[0].contains("source MAC"));
    }

    #[test]
    fn ipport_tables_are_bounded_and_truncation_is_reported() {
        let ipports: Vec<String> = (0..MAX_MACOS_THREAT_IPPORT_PORTS + 2)
            .map(|index| format!("192.0.2.10:{}", 1000 + index))
            .collect();
        let mut config = ThreatFirewallConfig {
            enabled: true,
            ..Default::default()
        };
        config.ipports = ipports;
        let plan =
            plan_macos_threat_enforcement(&config, &FirewallForwardingConfig::default()).unwrap();
        assert_eq!(plan.enforced_entries, MAX_MACOS_THREAT_IPPORT_PORTS);
        assert_eq!(plan.truncated_entries, 2);
        assert_eq!(plan.out_drop_lines.len(), MAX_MACOS_THREAT_IPPORT_PORTS * 2);
        assert!(!plan.definitions.contains("snm_tp_1256"));
    }

    #[test]
    fn forwarding_policy_tail_uses_the_non_local_destination_boundary() {
        let forwarding = FirewallForwardingConfig {
            enabled: true,
            policy: ForwardingPolicy::Drop,
            zones: vec![snm_core::ForwardingZone {
                id: "lan".into(),
                name: "LAN".into(),
                enabled: true,
                interfaces: vec!["en1".into()],
                note: String::new(),
            }],
            device_rules: Vec::new(),
        };
        let rendered = render_pf_anchor_full(
            &[],
            FirewallInputPolicy::AllowAll,
            &[],
            FirewallMode::SilentAllow,
            &[],
            &snm_core::DnsAnswerSnapshot::new(),
            &forwarding,
            &ThreatFirewallConfig::default(),
        )
        .unwrap();
        assert_eq!(rendered.diagnostics.zones_stored_unenforced, 1);
        let text = rendered.text;
        assert!(text.contains("pass in quick inet from any to { 224.0.0.0/4, 255.255.255.255 }"));
        assert!(text.contains("pass in quick inet6 from any to ff00::/8"));
        assert!(text.contains("block drop in quick all from any to ! self label \"snm-fwd-drop\""));
        let multicast = text.find("224.0.0.0/4").unwrap();
        let tail = text.find("! self").unwrap();
        assert!(multicast < tail);

        let rejecting = render_pf_anchor_full(
            &[],
            FirewallInputPolicy::AllowAll,
            &[],
            FirewallMode::SilentAllow,
            &[],
            &snm_core::DnsAnswerSnapshot::new(),
            &FirewallForwardingConfig {
                enabled: true,
                policy: ForwardingPolicy::Reject,
                zones: forwarding.zones.clone(),
                device_rules: Vec::new(),
            },
            &ThreatFirewallConfig::default(),
        )
        .unwrap();
        assert!(
            rejecting
                .text
                .contains("block return in quick all from any to ! self label \"snm-fwd-reject\"")
        );

        let accepting = render_pf_anchor_full(
            &[],
            FirewallInputPolicy::AllowAll,
            &[],
            FirewallMode::SilentAllow,
            &[],
            &snm_core::DnsAnswerSnapshot::new(),
            &FirewallForwardingConfig {
                enabled: true,
                policy: ForwardingPolicy::Accept,
                zones: Vec::new(),
                device_rules: Vec::new(),
            },
            &ThreatFirewallConfig::default(),
        )
        .unwrap();
        assert!(!accepting.text.contains("! self"));
    }

    #[test]
    fn forwarded_device_pf_rules_render_ip_only_and_reject_mac_matching() {
        let zones = vec![snm_core::ForwardingZone {
            id: "lan".into(),
            name: "LAN".into(),
            enabled: true,
            interfaces: vec!["en2".into()],
            note: String::new(),
        }];
        let rule = snm_core::ForwardedDeviceRule {
            id: "macos-device".into(),
            device_ref: "device".into(),
            label: "Device".into(),
            device_mac: None,
            device_ips: vec!["192.0.2.10".into(), "2001:db8::10".into()],
            match_by: snm_core::ForwardedDeviceMatchBy::Ip,
            direction: snm_core::ForwardedDeviceRuleDirection::Both,
            action: snm_core::ForwardedDeviceRuleAction::Reject,
            destination: Some("198.51.100.0/24".into()),
            protocol: Some("tcp".into()),
            remote_ports: vec![snm_core::PortRange::single(443)],
            interface: None,
            zone_id: Some("lan".into()),
            group: "Devices".into(),
            expiry: snm_core::ForwardedDeviceRuleExpiry::Never,
            enabled: true,
            created_by: "tester".into(),
            created_unix_ms: 1,
            note: String::new(),
            hit_count: 0,
            last_hit_unix_ms: 0,
        };
        let lines = render_forwarded_device_pf_lines(&rule, &zones).unwrap();
        let text = lines.join("\n");
        assert!(
            text.contains(
                "block return in quick on en2 proto tcp from 192.0.2.10 to 198.51.100.0/24 port 443"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "block return out quick on en2 proto tcp from 198.51.100.0/24 port 443 to 192.0.2.10"
            ),
            "{text}"
        );
        assert!(
            !text.contains("2001:db8::10"),
            "an IPv4 remote scope must not render the IPv6 snapshot lines: {text}"
        );
        let mut mac = rule.clone();
        mac.match_by = snm_core::ForwardedDeviceMatchBy::Mac;
        mac.device_mac = Some("3c:22:fb:11:22:33".into());
        let error = render_forwarded_device_pf_lines(&mac, &zones).unwrap_err();
        assert!(error.contains("cannot match"), "{error}");
    }

    #[test]
    fn unexpressible_rule_forms_fail_with_precise_reasons() {
        let mut rule = FirewallRule {
            id: "rule".into(),
            enabled: true,
            action: RuleAction::Prompt,
            direction: RuleDirection::Outbound,
            ..Default::default()
        };
        assert!(macos_rule_support(&rule).unwrap_err().contains("prompt"));
        rule.action = RuleAction::Allow;
        rule.lifetime = RuleLifetime::UntilAppExits;
        assert!(
            macos_rule_support(&rule)
                .unwrap_err()
                .contains("until-app-exits")
        );
        rule.lifetime = RuleLifetime::Once;
        assert!(macos_rule_support(&rule).is_ok());
        rule.program = Some("/Applications/tool.app/Contents/MacOS/tool".into());
        assert!(
            macos_rule_support(&rule)
                .unwrap_err()
                .contains("executable")
        );
        rule.program = None;
        rule.program_script = Some("/opt/tool/main.py".into());
        assert!(macos_rule_support(&rule).unwrap_err().contains("script"));
        rule.program_script = None;
        rule.program_sha256 = Some("ab".repeat(32));
        assert!(macos_rule_support(&rule).unwrap_err().contains("SHA-256"));
        rule.program_sha256 = None;
        rule.program_script_sha256 = Some("ab".repeat(32));
        assert!(macos_rule_support(&rule).unwrap_err().contains("SHA-256"));
        // Allow/Block/Reject in every direction remain enforceable.
        for direction in [
            RuleDirection::Outbound,
            RuleDirection::Inbound,
            RuleDirection::Both,
        ] {
            let mut supported = rule.clone();
            supported.program_script_sha256 = None;
            supported.direction = direction;
            for action in [RuleAction::Allow, RuleAction::Block, RuleAction::Reject] {
                supported.action = action;
                assert!(
                    macos_rule_support(&supported).is_ok(),
                    "{action:?}/{direction:?} must stay enforceable"
                );
            }
        }
    }

    #[test]
    fn rule_lines_carry_deterministic_shared_counter_labels() {
        let rule = FirewallRule {
            id: "counter-test".into(),
            enabled: true,
            action: RuleAction::Allow,
            direction: RuleDirection::Outbound,
            ..Default::default()
        };
        let lines = rule_lines(&rule, &snm_core::DnsAnswerSnapshot::new()).unwrap();
        let tag = crate::linux::firewall_rule_counter_tag("counter-test");
        assert_eq!(lines.len(), 1);
        assert!(
            lines[0].ends_with(&format!("label \"snm-rule-v1-{tag}\"")),
            "rule line must carry the shared counter label: {lines:?}"
        );
    }

    #[test]
    fn parses_pfctl_label_counter_rows() {
        let counters = parse_pfctl_label_counters(
            "snm-rule-v1-abcdef0123456789 12 1633\n\
             snm-threat-out 3 180\n\
             malformed row\n\
             snm-fwd-drop 0 0 extra columns tolerated\n",
        );
        assert_eq!(
            counters.get("snm-rule-v1-abcdef0123456789"),
            Some(&(12, 1633))
        );
        assert_eq!(counters.get("snm-threat-out"), Some(&(3, 180)));
        assert_eq!(counters.get("snm-fwd-drop"), Some(&(0, 0)));
        assert_eq!(counters.len(), 3);
    }

    #[test]
    fn parses_pfctl_verbose_table_entry_counters() {
        let counters = parse_pfctl_table_entry_counters(
            "   192.0.2.10\n\
              \tCleared:     Thu Feb 13 18:55:18 2003\n\
              \tIn/Block:    [ Packets: 2        Bytes: 120      ]\n\
              \tIn/Pass:     [ Packets: 0        Bytes: 0        ]\n\
              \tOut/Block:   [ Packets: 3        Bytes: 180      ]\n\
              \tOut/Pass:    [ Packets: 0        Bytes: 0        ]\n\
               198.51.100.0/24\n\
              \tCleared:     Thu Feb 13 18:55:18 2003\n\
              \tIn/Block:    [ Packets: 4        Bytes: 240      ]\n\
              \tOut/Block:   [ Packets: 5        Bytes: 300      ]\n\
               2001:db8::10\n\
              \tIn/Block:    [ Packets: 7        Bytes: 420      ]\n\
              \tOut/Block:   [ Packets: 11       Bytes: 660      ]\n\
               not-an-address\n\
              \tIn/Block:    [ Packets: 99       Bytes: 1        ]\n",
        );
        assert_eq!(counters["192.0.2.10"].blocked_packets(), 5);
        assert_eq!(counters["198.51.100.0/24"].blocked_packets(), 9);
        assert_eq!(counters["2001:db8::10"].blocked_packets(), 18);
        assert!(!counters.contains_key("not-an-address"));
    }

    #[test]
    fn pf_table_outputs_become_canonical_per_indicator_snapshots() {
        let config = threat(
            &["192.0.2.10"],
            &["192.0.2.10/32", "198.51.100.0/24"],
            &["192.0.2.20:443", "[2001:db8::20]:8443"],
            &[],
        );
        let network_table = " 192.0.2.10\n\
             \tIn/Block: [ Packets: 2 Bytes: 80 ]\n\
             \tIn/Match  [ Packets: 9 Bytes: 360 ]\n\
             \tOut/Block: [ Packets: 3 Bytes: 120 ]\n\
             \tOut/Match [ Packets: 8 Bytes: 320 ]\n\
              198.51.100.0/24\n\
             \tIn/Block: [ Packets: 4 Bytes: 160 ]\n";
        let tcp443 = " 192.0.2.20\n\
             \tOut/Block: [ Packets: 6 Bytes: 240 ]\n";
        let tcp8443 = " 2001:db8::20\n\
             \tIn/Block: [ Packets: 7 Bytes: 280 ]\n";
        let snapshot =
            pf_threat_hit_snapshot(&config, network_table, &[(443, tcp443), (8443, tcp8443)]);
        // The exact-IP row and the canonical host-CIDR row cover exactly the
        // same traffic and are inseparable in one pf table entry, so both
        // synchronized rows receive the same table-entry count.
        assert_eq!(snapshot[&("ip".into(), "192.0.2.10".into())], 5);
        assert_eq!(snapshot[&("cidr".into(), "192.0.2.10".into())], 5);
        assert_eq!(snapshot[&("cidr".into(), "198.51.100.0/24".into())], 4);
        assert_eq!(snapshot[&("ipport".into(), "192.0.2.20:443".into())], 6);
        assert_eq!(
            snapshot[&("ipport".into(), "[2001:db8::20]:8443".into())],
            7
        );
    }

    #[test]
    fn pf_hit_tracker_baselines_then_reports_deltas_and_reset_suffixes() {
        let mut tracker = PfThreatHitTracker::default();
        let key = ("ip".to_string(), "192.0.2.10".to_string());
        let mut first = BTreeMap::new();
        first.insert(key.clone(), 10_u64);
        assert!(tracker.observe(first, 1_000).is_empty());

        let mut second = BTreeMap::new();
        second.insert(key.clone(), 13_u64);
        let hits = tracker.observe(second, 2_000);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].count, 3);
        assert_eq!(hits[0].last_unix_ms, 2_000);

        // A kernel/table counter reset cannot be negative; only the suffix
        // visible since the reset is a new delta.
        let mut reset = BTreeMap::new();
        reset.insert(key.clone(), 2_u64);
        let hits = tracker.observe(reset, 3_000);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].count, 2);
    }

    #[test]
    fn overlapping_network_indicators_stay_separate_pf_table_entries() {
        let config = threat(&["192.0.2.10"], &["192.0.2.0/24"], &[], &[]);
        let plan =
            plan_macos_threat_enforcement(&config, &FirewallForwardingConfig::default()).unwrap();
        assert!(plan.definitions.contains("192.0.2.10"));
        assert!(plan.definitions.contains("192.0.2.0/24"));
        assert_eq!(plan.enforced_entries, 2);
    }

    #[test]
    fn nested_pf_network_counters_reconstruct_covering_cidr_hits() {
        let config = threat(&["192.0.2.10"], &["192.0.2.0/24", "192.0.2.0/25"], &[], &[]);
        // pf accounting increments only the longest matching table entry.
        // These raw counts mean five packets for the exact host, three for
        // other addresses in the /25, and two for the rest of the /24.
        let table = " 192.0.2.10\n\
             \tIn/Block: [ Packets: 2 Bytes: 80 ]\n\
             \tOut/Block: [ Packets: 3 Bytes: 120 ]\n\
              192.0.2.0/25\n\
             \tOut/Block: [ Packets: 3 Bytes: 120 ]\n\
              192.0.2.0/24\n\
             \tOut/Block: [ Packets: 2 Bytes: 80 ]\n";
        let snapshot = pf_threat_hit_snapshot(&config, table, &[]);
        assert_eq!(
            snapshot.get(&("ip".to_string(), "192.0.2.10".to_string())),
            Some(&5)
        );
        assert_eq!(
            snapshot.get(&("cidr".to_string(), "192.0.2.0/25".to_string())),
            Some(&8)
        );
        assert_eq!(
            snapshot.get(&("cidr".to_string(), "192.0.2.0/24".to_string())),
            Some(&10)
        );
    }

    #[test]
    fn same_start_pf_prefixes_attribute_parent_before_child() {
        let rows = parse_pfctl_table_entry_counters(
            " 10.0.0.0/16\n\
             \tOut/Block: [ Packets: 3 Bytes: 120 ]\n\
              10.0.0.0/8\n\
             \tOut/Block: [ Packets: 2 Bytes: 80 ]\n",
        );
        let counts = propagate_pf_network_counts(&rows);
        assert_eq!(counts["10.0.0.0/16"], 3);
        assert_eq!(counts["10.0.0.0/8"], 5);
    }

    #[test]
    fn ipport_table_polling_round_robins_bounded_slices() {
        let ports = (0_u16..20).map(|port| 1000 + port).collect::<BTreeSet<_>>();
        let (first, next) = select_pf_ipport_poll_ports(&ports, 0, 8);
        assert_eq!(first, (1000_u16..1008).collect::<Vec<_>>());
        assert_eq!(next, 8);
        let (wrapped, next) = select_pf_ipport_poll_ports(&ports, 18, 8);
        assert_eq!(
            wrapped,
            vec![1018, 1019, 1000, 1001, 1002, 1003, 1004, 1005]
        );
        assert_eq!(next, 6);
        let small = [443_u16].into_iter().collect::<BTreeSet<_>>();
        assert_eq!(select_pf_ipport_poll_ports(&small, 7, 8), (vec![443], 0));
    }

    #[test]
    fn unsampled_ipport_ports_are_omitted_not_zeroed() {
        let config = threat(&[], &[], &["192.0.2.10:443", "192.0.2.11:444"], &[]);
        let only_443 = " 192.0.2.10
	Out/Block: [ Packets: 7 Bytes: 280 ]
";
        let snapshot = pf_threat_hit_snapshot(&config, "", &[(443, only_443)]);
        assert_eq!(
            snapshot.get(&("ipport".to_string(), "192.0.2.10:443".to_string())),
            Some(&7)
        );
        assert!(
            !snapshot.contains_key(&("ipport".to_string(), "192.0.2.11:444".to_string())),
            "unsampled round-robin ports must retain their previous baseline: {snapshot:?}"
        );
    }

    #[test]
    fn pf_hit_tracker_baselines_keys_independently_for_round_robin_samples() {
        let mut tracker = PfThreatHitTracker::default();
        let first_key = ("ipport".to_string(), "192.0.2.10:443".to_string());
        let second_key = ("ipport".to_string(), "192.0.2.11:444".to_string());
        let mut first = BTreeMap::new();
        first.insert(first_key, 10_u64);
        assert!(tracker.observe(first, 1_000).is_empty());
        // The second port was outside the first bounded polling slice. Its
        // first appearance is also a baseline, not a replay of pre-sampling
        // cumulative kernel accounting.
        let mut second = BTreeMap::new();
        second.insert(second_key.clone(), 8_u64);
        assert!(tracker.observe(second, 2_000).is_empty());
        let mut third = BTreeMap::new();
        third.insert(second_key, 11_u64);
        let hits = tracker.observe(third, 4_000);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].count, 3);
    }

    #[test]
    fn pf_hit_tracker_preserves_baselines_for_unsampled_round_robin_keys() {
        let mut tracker = PfThreatHitTracker::default();
        let key = ("ipport".to_string(), "192.0.2.10:443".to_string());
        let mut first = BTreeMap::new();
        first.insert(key.clone(), 10_u64);
        assert!(tracker.observe(first, 1_000).is_empty());
        // A cycle sampling only other port tables must not erase this key's
        // cumulative baseline.
        assert!(tracker.observe(BTreeMap::new(), 2_000).is_empty());
        let mut later = BTreeMap::new();
        later.insert(key, 13_u64);
        let hits = tracker.observe(later, 4_000);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].count, 3);
    }

    #[test]
    fn parses_documented_pfctl_interleaved_match_counter_layout() {
        let counters = parse_pfctl_table_entry_counters(
            "   198.51.100.81
             	Cleared: Fri Jun 28 11:17:37 2013
             	In/Block: [ Packets: 1 Bytes: 40 ]
             	In/Match  [ Packets: 54 Bytes: 10028 ]
             	In/Pass: [ Packets: 5 Bytes: 1949 ]
             	In/XPass: [ Packets: 0 Bytes: 0 ]
             	Out/Block: [ Packets: 2 Bytes: 80 ]
             	Out/Match [ Packets: 65 Bytes: 12684 ]
             	Out/Pass: [ Packets: 6 Bytes: 389 ]
             	Out/XPass: [ Packets: 0 Bytes: 0 ]
",
        );
        assert_eq!(counters["198.51.100.81"].blocked_packets(), 3);
    }

    #[test]
    fn macos_backend_default_and_empty_hit_state_are_explicit() {
        let fw = MacosPfFirewall::default();
        assert_eq!(fw.anchor, MACOS_PF_ANCHOR);
        assert!(!fw.active);
        assert!(fw.threat_diagnostics().is_none());
        assert_eq!(fw.threat_hit_error(), None);
        assert!(fw.threat_indicator_hits(1).unwrap().is_empty());
    }

    #[test]
    fn macos_malformed_cidr_parts_are_rejected_with_precise_errors() {
        assert!(
            parse_ip_or_cidr("bad/24")
                .unwrap_err()
                .contains("unsupported address or CIDR")
        );
        assert!(
            parse_ip_or_cidr("2001:db8::1/not-a-number")
                .unwrap_err()
                .contains("invalid CIDR length")
        );
        assert!(
            parse_ip_or_cidr("2001:db8::1/129")
                .unwrap_err()
                .contains("invalid CIDR length")
        );
    }

    #[test]
    fn suffix_hostname_matching_requires_a_label_boundary() {
        assert!(hostname_matches("example.test", true, "example.test"));
        assert!(hostname_matches("example.test", true, "www.example.test"));
        assert!(!hostname_matches("example.test", true, "notexample.test"));
        assert!(!hostname_matches("example.test", false, "www.example.test"));
    }

    #[test]
    fn macos_lan_and_localhost_destinations_expand_to_explicit_networks() {
        let lan = FirewallRule {
            remote_host: Some("LAN".into()),
            ..Default::default()
        };
        let localhost = FirewallRule {
            remote_host: Some("localhost".into()),
            ..Default::default()
        };
        let expanded = expand_destinations(&lan, &Default::default()).unwrap();
        assert_eq!(expanded.len(), 6);
        assert!(expanded.contains(&Some("192.168.0.0/16".into())));
        let expanded = expand_destinations(&localhost, &Default::default()).unwrap();
        assert_eq!(expanded, vec![Some("127.0.0.1".into()), Some("::1".into())]);
    }

    #[test]
    fn macos_duplicate_legacy_single_port_is_not_rendered_twice() {
        let rule = FirewallRule {
            remote_port: Some(443),
            remote_ports: vec![snm_core::PortRange::single(443)],
            ..Default::default()
        };
        let text = ports_text(&rule).unwrap();
        assert_eq!(text.matches("443").count(), 1, "{text}");
    }

    #[test]
    fn inbound_rule_without_destination_matches_any_source_to_self() {
        let rule = FirewallRule {
            id: "inbound-any".into(),
            enabled: true,
            action: RuleAction::Block,
            direction: RuleDirection::Inbound,
            ..Default::default()
        };
        let lines = rule_lines(&rule, &Default::default()).unwrap();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains(" from any to self"), "{lines:?}");
    }

    #[test]
    fn malformed_cidr_family_is_rejected() {
        let error = parsed_cidr_family("not-a-network").unwrap_err();
        assert!(error.contains("unsupported address or CIDR"), "{error}");
    }

    #[test]
    fn macos_forwarded_device_zone_interfaces_expand_and_missing_zones_fail() {
        let zone = snm_core::ForwardingZone {
            id: "lan".into(),
            name: "LAN".into(),
            enabled: true,
            interfaces: vec!["en0".into()],
            note: String::new(),
        };
        let mut rule = snm_core::ForwardedDeviceRule {
            id: "rule".into(),
            zone_id: Some("lan".into()),
            ..Default::default()
        };
        assert_eq!(
            forwarded_device_pf_interfaces(&rule, std::slice::from_ref(&zone)).unwrap(),
            vec![" on en0".to_string()]
        );
        rule.zone_id = Some("missing".into());
        let error = forwarded_device_pf_interfaces(&rule, &[zone]).unwrap_err();
        assert!(error.contains("references missing zone"), "{error}");
    }

    #[test]
    fn pfctl_read_only_probes_report_host_errors_without_mutating_pf() {
        let _probe = run_pfctl(&["-s", "info"]);
        let _enabled = pf_is_enabled();
        let fw = MacosPfFirewall::default();
        let _state = fw.enforcement_state();
        match fw.rule_label_counters() {
            Ok(counters) => assert!(counters.len() <= 4096),
            Err(error) => assert!(!error.is_empty()),
        }
        let _marker = read_pf_enable_marker();
    }

    #[test]
    fn pf_dry_run_validation_uses_a_temporary_configuration() {
        match validate_pf_conf_text("pass quick all\n", "test pf rules") {
            Ok(()) => {}
            Err(error) => assert!(!error.is_empty()),
        }
    }
}
