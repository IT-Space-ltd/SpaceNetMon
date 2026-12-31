use crate::{FirewallBackend, FirewallStatus, LINUX_NFT_TABLE};
#[cfg(test)]
use snm_core::RulePriority;
use snm_core::{
    ExternalFirewallObject, ExternalFirewallReport, FirewallForwardingConfig,
    FirewallForwardingTrafficStatus, FirewallInputPolicy, FirewallMode, FirewallRule,
    ForwardedDeviceTrafficCounter, ForwardingPolicy, ForwardingZoneTrafficCounter, InboundService,
    InboundSource, NftFlowtableOffload, RuleAction, RuleDirection, RuleLifetime,
    ThreatFirewallConfig,
};
use std::fmt::Write as _;
use std::net::IpAddr;
use std::process::Command;

#[derive(Clone, Debug)]
pub struct LinuxNftablesFirewall {
    pub table: String,
    pub active: bool,
}

impl Default for LinuxNftablesFirewall {
    fn default() -> Self {
        Self {
            table: LINUX_NFT_TABLE.into(),
            active: false,
        }
    }
}

fn nft_identifier(value: &str) -> Result<&str, String> {
    if value.is_empty()
        || value.len() > 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
    {
        return Err(format!("unsafe nftables identifier: {value:?}"));
    }
    Ok(value)
}

fn parse_ip_or_cidr(host: &str) -> Result<(String, &'static str), String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok((ip.to_string(), if ip.is_ipv4() { "ip" } else { "ip6" }));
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
        return Ok((
            format!("{ip}/{bits}"),
            if ip.is_ipv4() { "ip" } else { "ip6" },
        ));
    }
    Err(format!("unsupported address or CIDR {host:?}"))
}

fn destination_clause(rule: &FirewallRule) -> Result<String, String> {
    let Some(host) = rule.remote_host.as_deref().map(str::trim) else {
        return Ok(String::new());
    };
    if host.eq_ignore_ascii_case("any") || host.is_empty() {
        return Ok(String::new());
    }
    let (addr, family) = parse_ip_or_cidr(host).map_err(|_| {
        format!("destination hostnames are correlated through DNS in a later phase: {host:?}")
    })?;
    Ok(format!(" {family} daddr {addr}"))
}

fn port_range_text(range: snm_core::PortRange) -> String {
    if range.start == range.end {
        range.start.to_string()
    } else {
        format!("{}-{}", range.start, range.end)
    }
}

fn protocol_clause(rule: &FirewallRule) -> Result<String, String> {
    let protocol = rule
        .protocol
        .as_deref()
        .unwrap_or("any")
        .trim()
        .to_ascii_lowercase();
    let mut out = match protocol.as_str() {
        "any" | "" => String::new(),
        "tcp" | "udp" => format!(" meta l4proto {protocol}"),
        "icmp" => " ip protocol icmp".into(),
        "icmpv6" | "icmp6" => " ip6 nexthdr icmpv6".into(),
        other => return Err(format!("unsupported firewall protocol {other:?}")),
    };
    let mut ports = rule.remote_ports.clone();
    if let Some(port) = rule.remote_port
        && !ports
            .iter()
            .any(|range| range.start == port && range.end == port)
    {
        ports.push(snm_core::PortRange::single(port));
    }
    if !ports.is_empty() {
        if !matches!(protocol.as_str(), "tcp" | "udp") {
            return Err("a destination port requires TCP or UDP".into());
        }
        if ports
            .iter()
            .any(|range| range.start == 0 || range.start > range.end)
        {
            return Err("invalid firewall rule destination port range".into());
        }
        let port_text = if ports.len() == 1 {
            port_range_text(ports[0])
        } else {
            format!(
                "{{ {} }}",
                ports
                    .into_iter()
                    .map(port_range_text)
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };
        let _ = write!(out, " {protocol} dport {port_text}");
    }
    Ok(out)
}

pub const FIREWALL_RULE_LOG_MARK_BASE: u32 = 0x534e_0000;
pub const FIREWALL_RULE_LOG_MARK_LIMIT: usize = 0x1_0000;
pub const FIREWALL_RULE_COUNTER_COMMENT_PREFIX: &str = "snm-rule-v1-";
pub const FORWARDING_ZONE_COUNTER_COMMENT_PREFIX: &str = "snm-fwdzone-v1-";
pub const FORWARDING_TALKER_SET_IPV4: &str = "snm_forward_talkers_ipv4";
pub const FORWARDING_TALKER_SET_IPV6: &str = "snm_forward_talkers_ipv6";
pub const FORWARDING_TALKER_SET_LIMIT_PER_FAMILY: usize = 1024;
pub const FORWARDING_TALKER_IDLE_TIMEOUT_SECONDS: u32 = 15 * 60;
pub const FORWARDING_TOP_TALKER_LIMIT: usize = 16;

fn stable_fnv16(text: &str) -> String {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in text.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

pub fn firewall_rule_counter_tag(rule_id: &str) -> String {
    stable_fnv16(rule_id)
}

/// Forwarded-device rules have their own identity namespace so a device rule
/// can never collide with a host outbound/inbound rule that happens to reuse
/// the same administrator-visible id.
pub fn forwarded_device_rule_counter_tag(rule_id: &str) -> String {
    stable_fnv16(&format!("forwarded-device\0{rule_id}"))
}

pub fn forwarding_zone_counter_comment(zone_id: &str, ingress: bool) -> String {
    let direction = if ingress { "in" } else { "out" };
    format!(
        "{FORWARDING_ZONE_COUNTER_COMMENT_PREFIX}{direction}-{}",
        stable_fnv16(&format!("{direction}\0{zone_id}"))
    )
}

fn validate_hostname_rule(host: &str) -> Result<(String, bool), String> {
    let trimmed = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let (suffix, name) = if let Some(rest) = trimmed.strip_prefix("*.") {
        (true, rest.to_string())
    } else {
        (false, trimmed)
    };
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
        Ok((name, suffix))
    } else {
        Err(format!(
            "unsupported firewall destination hostname {host:?}"
        ))
    }
}

fn hostname_answer_matches(rule_host: &str, suffix: bool, answer_name: &str) -> bool {
    if suffix {
        answer_name == rule_host
            || answer_name
                .strip_suffix(rule_host)
                .is_some_and(|prefix| prefix.ends_with('.'))
    } else {
        answer_name == rule_host
    }
}

fn clone_rule_for_destination(rule: &FirewallRule, destination: &str) -> FirewallRule {
    let mut cloned = rule.clone();
    cloned.remote_host = Some(destination.to_string());
    cloned
}

/// Expands symbolic destinations into numeric/static nftables matches before
/// rendering. DNS names are intentionally correlated only with addresses the
/// local resolver actually observed; unobserved names are dormant rather than
/// resolved independently or silently broadened.
fn expand_destination_rules(
    rules: &[&FirewallRule],
    dns_answers: &snm_core::DnsAnswerSnapshot,
) -> Result<Vec<FirewallRule>, String> {
    const LAN_DESTINATIONS: &[&str] = &[
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "fc00::/7",
        "fe80::/10",
    ];
    const LOCALHOST_DESTINATIONS: &[&str] = &["127.0.0.1", "::1"];
    const MAX_DNS_EXPANDED_ADDRESSES: usize = 256;
    let mut expanded = Vec::new();
    for rule in rules {
        let Some(host) = rule.remote_host.as_deref().map(str::trim) else {
            expanded.push((*rule).clone());
            continue;
        };
        if host.is_empty() || host.eq_ignore_ascii_case("any") || parse_ip_or_cidr(host).is_ok() {
            expanded.push((*rule).clone());
            continue;
        }
        let lower = host.trim_end_matches('.').to_ascii_lowercase();
        if lower == "lan" {
            expanded.extend(
                LAN_DESTINATIONS
                    .iter()
                    .map(|destination| clone_rule_for_destination(rule, destination)),
            );
            continue;
        }
        if lower == "localhost" {
            expanded.extend(
                LOCALHOST_DESTINATIONS
                    .iter()
                    .map(|destination| clone_rule_for_destination(rule, destination)),
            );
            continue;
        }
        let (hostname, suffix) = validate_hostname_rule(host)?;
        let mut addresses = std::collections::BTreeSet::new();
        for (answer_name, answer_addresses) in dns_answers {
            if hostname_answer_matches(&hostname, suffix, answer_name) {
                addresses.extend(answer_addresses.iter().copied());
            }
        }
        if addresses.len() > MAX_DNS_EXPANDED_ADDRESSES {
            return Err(format!(
                "hostname rule {host:?} expands to more than {MAX_DNS_EXPANDED_ADDRESSES} observed addresses"
            ));
        }
        // A hostname with no observed answer is intentionally dormant. The
        // daemon reapplies the ruleset when resolver answers arrive or expire.
        expanded.extend(
            addresses
                .into_iter()
                .map(|address| clone_rule_for_destination(rule, &address.to_string())),
        );
    }
    Ok(expanded)
}

fn ordered_render_rules(rules: &[FirewallRule]) -> Vec<&FirewallRule> {
    snm_core::ordered_firewall_rules(rules)
}

/// Deterministic packet marks used only inside the terminal logging-queue
/// verdict. They let the daemon attribute a kernel-observed block to the exact
/// rendered rule without sending rule text or raw nftables input over IPC.
pub fn block_rule_log_marks(rules: &[FirewallRule]) -> std::collections::HashMap<String, u32> {
    // Use a stable hash of the rule id rather than the row index. Reordering
    // or editing an unrelated rule therefore does not renumber every active
    // rule while the kernel and userspace logger are updated. Collisions are
    // resolved deterministically in lexical id order.
    stable_rule_marks(
        rules,
        |rule| {
            matches!(rule.action, RuleAction::Block)
                || (matches!(rule.action, RuleAction::Prompt)
                    && rule.program.is_none()
                    && rule.program_sha256.is_none()
                    && rule.program_script.is_none()
                    && rule.program_script_sha256.is_none())
        },
        FIREWALL_RULE_LOG_MARK_BASE,
        FIREWALL_RULE_LOG_MARK_LIMIT,
    )
}

pub const PROGRAM_RULE_MARK_BASE: u32 = 0x534f_0000;
pub const PROGRAM_RULE_MARK_LIMIT: usize = 0x1_0000;
pub const PROGRAM_RULE_QUEUE_NUM: u16 = 103;

fn stable_rule_marks(
    rules: &[FirewallRule],
    include: impl Fn(&FirewallRule) -> bool,
    base: u32,
    limit: usize,
) -> std::collections::HashMap<String, u32> {
    let ids = rules
        .iter()
        .filter(|rule| rule.enabled && include(rule))
        .map(|rule| rule.id.clone())
        .collect::<std::collections::BTreeSet<_>>();
    let mut used = std::collections::HashSet::new();
    let mut assigned = std::collections::HashMap::new();
    for id in ids.into_iter().take(limit) {
        let mut hash = 0xcbf2_9ce4_8422_2325_u64;
        for byte in id.as_bytes() {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        let mut offset = u32::from(hash as u16);
        loop {
            let mark = base + offset;
            if used.insert(mark) {
                assigned.insert(id.clone(), mark);
                break;
            }
            offset = (offset + 1) % limit as u32;
        }
    }
    assigned
}

/// Stable packet marks for outbound rules whose executable identity must be
/// evaluated in userspace. nftables cannot match a process by executable path;
/// these rules therefore queue only the first packet of candidate flows. The
/// daemon either applies the rule or returns NF_REPEAT so ordinary rules
/// continue to be evaluated.
pub fn program_rule_marks(rules: &[FirewallRule]) -> std::collections::HashMap<String, u32> {
    stable_rule_marks(
        rules,
        |rule| {
            rule.program.is_some()
                || rule.program_sha256.is_some()
                || rule.program_script.is_some()
                || rule.program_script_sha256.is_some()
        },
        PROGRAM_RULE_MARK_BASE,
        PROGRAM_RULE_MARK_LIMIT,
    )
}

fn rule_line(
    rule: &FirewallRule,
    chain: &str,
    prompt_fail_open: bool,
    log_mark: Option<u32>,
    program_mark: Option<u32>,
) -> Result<Option<String>, String> {
    if !rule.enabled {
        return Ok(None);
    }
    if matches!(rule.action, RuleAction::Prompt) && matches!(rule.direction, RuleDirection::Inbound)
    {
        return Err("inbound prompt rules are not supported; use outbound prompts".into());
    }
    let outbound = chain == "output";
    let applies = match rule.direction {
        RuleDirection::Both => true,
        RuleDirection::Outbound => outbound,
        RuleDirection::Inbound => !outbound,
    };
    if !applies {
        return Ok(None);
    }
    let program_scoped = rule.program.is_some()
        || rule.program_sha256.is_some()
        || rule.program_script.is_some()
        || rule.program_script_sha256.is_some();
    if matches!(rule.lifetime, RuleLifetime::UntilAppExits) && !program_scoped {
        return Err(
            "until-app-exits firewall rules require an exact application executable or script pin"
                .into(),
        );
    }
    if program_scoped {
        if !outbound || matches!(rule.direction, RuleDirection::Inbound | RuleDirection::Both) {
            return Err(
                "per-application rules are currently enforceable for outbound TCP/UDP only".into(),
            );
        }
        if rule.program.as_deref().is_none_or(str::is_empty) {
            return Err("a pinned executable hash needs an executable path".into());
        }
        if !rule
            .protocol
            .as_deref()
            .is_some_and(|protocol| matches!(protocol.to_ascii_lowercase().as_str(), "tcp" | "udp"))
        {
            return Err(
                "per-application rules currently require TCP or UDP because ICMP/raw sockets cannot be attributed through socket diagnostics"
                    .into(),
            );
        }
    }
    let user_clause = if let Some(user) = rule.user.as_deref() {
        if !outbound {
            return Err("user-scoped rules are enforceable only for outbound traffic".into());
        }
        format!(" meta skuid {}", resolve_user_uid(user)?)
    } else {
        String::new()
    };
    let verdict = if program_scoped {
        if prompt_fail_open {
            format!("queue num {PROGRAM_RULE_QUEUE_NUM} bypass")
        } else {
            format!("queue num {PROGRAM_RULE_QUEUE_NUM}")
        }
    } else {
        match rule.action {
            RuleAction::Allow => "accept".to_string(),
            RuleAction::Block if outbound => "queue num 101".to_string(),
            RuleAction::Block => "queue num 102".to_string(),
            RuleAction::Reject => "reject".to_string(),
            RuleAction::Prompt => {
                if prompt_fail_open {
                    "queue num 100 bypass".to_string()
                } else {
                    "queue num 100".to_string()
                }
            }
        }
    };
    let address_family = if outbound { "daddr" } else { "saddr" };
    let mut dest = destination_clause(rule)?;
    if chain == "input" {
        dest = dest.replace(" daddr ", &format!(" {address_family} "));
    }
    let interface = if let Some(interface) = rule.interface.as_deref() {
        validate_interface(interface)?;
        format!(
            " {}ifname \"{}\"",
            if outbound { "o" } else { "i" },
            interface
        )
    } else {
        String::new()
    };
    let prompt_state = if program_scoped || matches!(rule.action, RuleAction::Prompt) {
        " ct state new"
    } else {
        ""
    };
    let mark_clause = if program_scoped {
        program_mark
            .map(|mark| format!(" meta mark set {mark:#x}"))
            .unwrap_or_default()
    } else if matches!(rule.action, RuleAction::Block) || matches!(rule.action, RuleAction::Prompt)
    {
        log_mark
            .map(|mark| format!(" meta mark set {mark:#x}"))
            .unwrap_or_default()
    } else {
        String::new()
    };
    let counter_comment = format!(
        " comment \"{}{}\"",
        FIREWALL_RULE_COUNTER_COMMENT_PREFIX,
        firewall_rule_counter_tag(&rule.id)
    );
    Ok(Some(format!(
        "    {}{}{}{}{}{} counter {verdict}{counter_comment}\n",
        interface,
        user_clause,
        prompt_state,
        dest,
        protocol_clause(rule)?,
        mark_clause
    )))
}

fn resolve_user_uid(user: &str) -> Result<u32, String> {
    if user.is_empty()
        || user.len() > 32
        || !user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(format!("unsafe or unsupported user name {user:?}"));
    }
    if let Ok(uid) = user.parse::<u32>() {
        return Ok(uid);
    }
    let passwd = std::fs::read_to_string("/etc/passwd")
        .map_err(|e| format!("cannot read local account database: {e}"))?;
    passwd
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(':');
            let name = fields.next()?;
            fields.next()?;
            let uid = fields.next()?.parse::<u32>().ok()?;
            (name == user).then_some(uid)
        })
        .next()
        .ok_or_else(|| format!("firewall user {user:?} was not found in /etc/passwd"))
}

fn validate_interface(interface: &str) -> Result<(), String> {
    if interface.is_empty()
        || interface.len() > 32
        || !interface
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(format!(
            "unsafe or unsupported interface name {interface:?}"
        ));
    }
    Ok(())
}

fn service_match(service: &InboundService, protocol: &str) -> Result<String, String> {
    let mut out = String::new();
    if let Some(interface) = service.interface.as_deref() {
        validate_interface(interface)?;
        let _ = write!(out, "iifname \"{interface}\" ");
    }
    if protocol == "icmp" {
        out.push_str("meta l4proto icmp");
        return Ok(out);
    }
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
                Ok(format!("{}-{}", range.start, range.end))
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    let port_match = if ports.len() == 1 {
        ports[0].clone()
    } else {
        format!("{{ {} }}", ports.join(", "))
    };
    let _ = write!(out, "{protocol} dport {port_match}");
    Ok(out)
}

fn inbound_service_lines(service: &InboundService) -> Result<Vec<String>, String> {
    if !service.enabled {
        return Ok(Vec::new());
    }
    if service.id.trim().is_empty() || service.id.len() > 96 || service.name.trim().is_empty() {
        return Err(format!(
            "invalid inbound service id or name {:?}",
            service.id
        ));
    }
    let protocols: Vec<&str> = match service.protocol.as_str() {
        "tcp" => vec!["tcp"],
        "udp" => vec!["udp"],
        "tcp_udp" => vec!["tcp", "udp"],
        "icmp" => vec!["icmp"],
        other => return Err(format!("unsupported inbound service protocol {other:?}")),
    };
    let interface = if let Some(interface) = service.interface.as_deref() {
        validate_interface(interface)?;
        format!("iifname \"{interface}\" ")
    } else {
        String::new()
    };
    const LAN4: &str = "ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } ";
    const LAN6: &str = "ip6 saddr { fc00::/7, fe80::/10 } ";
    let mut lines = Vec::new();
    for protocol in protocols {
        if protocol == "icmp" {
            match &service.source {
                InboundSource::Anyone => {
                    lines.push(format!("    {interface}meta l4proto icmp counter accept\n"));
                    lines.push(format!(
                        "    {interface}meta l4proto ipv6-icmp counter accept\n"
                    ));
                }
                InboundSource::Lan => {
                    lines.push(format!(
                        "    {LAN4}{interface}meta l4proto icmp counter accept\n"
                    ));
                    lines.push(format!(
                        "    {LAN6}{interface}meta l4proto ipv6-icmp counter accept\n"
                    ));
                }
                InboundSource::Cidr { cidr } => {
                    let (addr, family) = parse_ip_or_cidr(cidr.trim())?;
                    let icmp = if family == "ip" { "icmp" } else { "ipv6-icmp" };
                    lines.push(format!(
                        "    {family} saddr {addr} {interface}meta l4proto {icmp} counter accept\n"
                    ));
                }
            }
            continue;
        }
        let service_match = service_match(service, protocol)?;
        match &service.source {
            InboundSource::Anyone => {
                lines.push(format!("    {service_match} counter accept\n"));
            }
            InboundSource::Lan => {
                lines.push(format!("    {LAN4}{service_match} counter accept\n"));
                lines.push(format!("    {LAN6}{service_match} counter accept\n"));
            }
            InboundSource::Cidr { cidr } => {
                let (addr, family) = parse_ip_or_cidr(cidr.trim())?;
                lines.push(format!(
                    "    {family} saddr {addr} {service_match} counter accept\n"
                ));
            }
        }
    }
    Ok(lines)
}

pub fn render_nftables_script(table: &str, rules: &[FirewallRule]) -> Result<String, String> {
    render_nftables_script_with_policy(table, rules, FirewallInputPolicy::AllowAll)
}

pub fn render_nftables_script_with_policy(
    table: &str,
    rules: &[FirewallRule],
    input_policy: FirewallInputPolicy,
) -> Result<String, String> {
    render_nftables_script_full(table, rules, input_policy, &[])
}

pub fn render_nftables_script_full(
    table: &str,
    rules: &[FirewallRule],
    input_policy: FirewallInputPolicy,
    inbound_services: &[InboundService],
) -> Result<String, String> {
    render_nftables_script_full_with_prompt_policy(
        table,
        rules,
        input_policy,
        inbound_services,
        true,
    )
}

pub fn render_nftables_script_full_with_prompt_policy(
    table: &str,
    rules: &[FirewallRule],
    input_policy: FirewallInputPolicy,
    inbound_services: &[InboundService],
    prompt_fail_open: bool,
) -> Result<String, String> {
    render_nftables_script_full_with_mode(
        table,
        rules,
        input_policy,
        inbound_services,
        prompt_fail_open,
        FirewallMode::SilentAllow,
    )
}

pub fn render_nftables_script_full_with_mode(
    table: &str,
    rules: &[FirewallRule],
    input_policy: FirewallInputPolicy,
    inbound_services: &[InboundService],
    prompt_fail_open: bool,
    mode: FirewallMode,
) -> Result<String, String> {
    render_nftables_script_request(NftRenderRequest {
        table,
        rules,
        input_policy,
        inbound_services,
        prompt_fail_open,
        mode,
        ..Default::default()
    })
}

/// Bundled inputs for the full nftables renderer. New enforcement inputs
/// extend this request instead of growing another `render_nftables_script_*`
/// wrapper with an ever-longer argument list. `Default` renders the minimal
/// historical ruleset: allow-all input policy, no inbound services,
/// fail-closed prompting, silent-allow mode, and no optional inputs.
#[derive(Clone, Copy, Default)]
pub struct NftRenderRequest<'a> {
    /// Owned nftables table name (normally [`LINUX_NFT_TABLE`]).
    pub table: &'a str,
    /// User firewall rules to render.
    pub rules: &'a [FirewallRule],
    /// Terminal input policy rendered after user rules and inbound services.
    pub input_policy: FirewallInputPolicy,
    /// Enabled inbound services accepted after user rules and threat drops.
    pub inbound_services: &'a [InboundService],
    /// Whether the Ask-mode NFQUEUE verdict carries the kernel `bypass` flag.
    pub prompt_fail_open: bool,
    /// Fallback verdict mode rendered at the end of the output chain.
    pub mode: FirewallMode,
    /// Resolver upstreams accepted before user rules and the fallback verdict.
    pub essential_dns_upstreams: &'a [snm_core::EssentialDnsUpstream],
    /// Observed DNS/TLS answers used to expand hostname-scoped rules.
    pub dns_answers: Option<&'a snm_core::DnsAnswerSnapshot>,
    /// Forwarding zones/policy; `None` renders no forward hook chain.
    pub forwarding: Option<&'a FirewallForwardingConfig>,
    /// Numeric threat enforcement; `None` or disabled renders no threat sets.
    pub threat: Option<&'a ThreatFirewallConfig>,
    /// Opt-in DNS-bypass enforcement; `None` or disabled renders no bypass
    /// rules.
    pub dns_bypass: Option<&'a snm_core::DnsBypassConfig>,
    /// Whether the daemon resolver is bound on loopback *and* system DNS was
    /// verified to point at it. The port-53/853 reject rules are rendered
    /// only while this holds: dropping external DNS without a working local
    /// resolver would lock out all client resolution.
    pub dns_bypass_local_dns_ready: bool,
}

fn dns_upstream_lines(
    upstream: &snm_core::EssentialDnsUpstream,
    suppress_bypass_ports: bool,
) -> Result<Vec<String>, String> {
    let ip = upstream.address.ip();
    let port = upstream.address.port();
    if port == 0 || ip.is_unspecified() || ip.is_multicast() {
        return Err(format!(
            "invalid essential DNS upstream {}",
            upstream.address
        ));
    }
    let family = if ip.is_ipv4() { "ip" } else { "ip6" };
    let mut lines = Vec::new();
    let protocols: &[&str] = match upstream.protocol.as_str() {
        "tcp" => &["tcp"],
        "udp" => &["udp"],
        "tcp_udp" => &["tcp", "udp"],
        other => return Err(format!("invalid essential DNS protocol {other:?}")),
    };
    for protocol in protocols {
        // While DNS-bypass enforcement is installed, upstream sockets on the
        // blocked ports are exempted through the packet mark instead of a
        // destination accept: keeping destination accepts would reopen the
        // same port to every local client.
        if suppress_bypass_ports && matches!(port, 53 | 853) {
            continue;
        }
        lines.push(format!(
            "    {family} daddr {ip} {protocol} dport {port} counter accept\n"
        ));
    }
    Ok(lines)
}

fn nft_set_elements(elements: &std::collections::BTreeSet<String>) -> String {
    let values = elements.iter().collect::<Vec<_>>();
    let chunks = values.chunks(12).collect::<Vec<_>>();
    let mut out = String::new();
    for (index, chunk) in chunks.iter().enumerate() {
        out.push_str("      ");
        out.push_str(
            &chunk
                .iter()
                .map(|value| value.as_str())
                .collect::<Vec<_>>()
                .join(", "),
        );
        if index + 1 < chunks.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out
}

/// NFQUEUE numbers for per-indicator threat-drop attribution. The daemon's
/// bounded correlation worker binds all three, attributes each queued packet
/// to covering synchronized indicators, and always issues a Drop verdict.
/// With no bound listener the kernel drops queued packets, so these rules
/// stay fail-closed and enforce identically to a plain `drop` verdict.
pub const THREAT_OUTPUT_QUEUE_NUM: u16 = 105;
pub const THREAT_INPUT_QUEUE_NUM: u16 = 106;
pub const THREAT_FORWARD_QUEUE_NUM: u16 = 107;

/// nftables chain jumped from the forward hook that holds routed/forwarded
/// numeric threat drops. User-configured source exceptions render as early
/// `return` rules inside it, so they skip only the threat verdicts and still
/// fall back into the forward base chain's ICMPv6 acceptance and forwarding
/// policy tail.
pub const THREAT_FORWARD_CHAIN: &str = "snm_threat_forward";

fn render_threat_firewall(
    threat: &ThreatFirewallConfig,
) -> Result<(String, Vec<String>, Vec<String>, String), String> {
    threat.validate()?;
    if !threat.enabled || threat.indicator_count() == 0 {
        return Ok((String::new(), Vec::new(), Vec::new(), String::new()));
    }
    let mut ipv4 = std::collections::BTreeSet::new();
    let mut ipv6 = std::collections::BTreeSet::new();
    let mut ipv4_ports = std::collections::BTreeSet::new();
    let mut ipv6_ports = std::collections::BTreeSet::new();
    // nftables interval sets reject overlapping exact/network elements. Feed
    // sources commonly contain both, so canonicalize exact addresses as host
    // networks and aggregate the union before rendering. Aggregation preserves
    // the exact covered address set while producing valid non-overlapping
    // interval elements.
    let mut networks = Vec::new();
    for value in &threat.ips {
        let ip = value
            .trim()
            .parse::<IpAddr>()
            .map_err(|_| format!("invalid threat IP indicator {value:?}"))?;
        networks.push(ipnet::IpNet::from(ip));
    }
    for value in &threat.cidrs {
        networks.push(snm_core::parse_threat_cidr(value)?);
    }
    for network in ipnet::IpNet::aggregate(&networks) {
        let text = if network.prefix_len() == network.max_prefix_len() {
            network.network().to_string()
        } else {
            format!("{}/{}", network.network(), network.prefix_len())
        };
        match network {
            ipnet::IpNet::V4(_) => {
                ipv4.insert(text);
            }
            ipnet::IpNet::V6(_) => {
                ipv6.insert(text);
            }
        }
    }
    for value in &threat.ipports {
        let (ip, port) = snm_core::parse_threat_ipport(value)?;
        let element = format!("{} . {port}", ip);
        if ip.is_ipv4() {
            ipv4_ports.insert(element);
        } else {
            ipv6_ports.insert(element);
        }
    }

    let mut definitions = String::new();
    let mut output_rules = Vec::new();
    let mut input_rules = Vec::new();
    let mut forward_rules = Vec::new();
    let address_set = |name: &str,
                       family: &str,
                       address_type: &str,
                       elements: &std::collections::BTreeSet<String>,
                       definitions: &mut String,
                       output_rules: &mut Vec<String>,
                       input_rules: &mut Vec<String>,
                       forward_rules: &mut Vec<String>| {
        if elements.is_empty() {
            return;
        }
        let _ = writeln!(
            definitions,
            "  set {name} {{\n    type {address_type}\n    flags interval\n    elements = {{\n{}    }}\n  }}\n",
            nft_set_elements(elements)
        );
        output_rules.push(format!(
            "    {family} daddr @{name} counter queue num {THREAT_OUTPUT_QUEUE_NUM}\n"
        ));
        input_rules.push(format!(
            "    {family} saddr @{name} counter queue num {THREAT_INPUT_QUEUE_NUM}\n"
        ));
        forward_rules.push(format!(
            "    {family} daddr @{name} counter queue num {THREAT_FORWARD_QUEUE_NUM}\n"
        ));
    };
    address_set(
        "snm_threat_ipv4",
        "ip",
        "ipv4_addr",
        &ipv4,
        &mut definitions,
        &mut output_rules,
        &mut input_rules,
        &mut forward_rules,
    );
    address_set(
        "snm_threat_ipv6",
        "ip6",
        "ipv6_addr",
        &ipv6,
        &mut definitions,
        &mut output_rules,
        &mut input_rules,
        &mut forward_rules,
    );

    let port_set = |name: &str,
                    family: &str,
                    addr_type: &str,
                    elements: &std::collections::BTreeSet<String>,
                    definitions: &mut String,
                    output_rules: &mut Vec<String>,
                    input_rules: &mut Vec<String>,
                    forward_rules: &mut Vec<String>| {
        if elements.is_empty() {
            return;
        }
        let _ = writeln!(
            definitions,
            "  set {name} {{\n    type {addr_type} . inet_service\n    flags interval\n    elements = {{\n{}    }}\n  }}\n",
            nft_set_elements(elements)
        );
        for (proto, port_expr_out, port_expr_in) in [
            ("tcp", "tcp dport", "tcp sport"),
            ("udp", "udp dport", "udp sport"),
        ] {
            output_rules.push(format!(
                "    meta l4proto {proto} {family} daddr . {port_expr_out} @{name} counter queue num {THREAT_OUTPUT_QUEUE_NUM}\n"
            ));
            input_rules.push(format!(
                "    meta l4proto {proto} {family} saddr . {port_expr_in} @{name} counter queue num {THREAT_INPUT_QUEUE_NUM}\n"
            ));
            forward_rules.push(format!(
                "    meta l4proto {proto} {family} daddr . {port_expr_out} @{name} counter queue num {THREAT_FORWARD_QUEUE_NUM}\n"
            ));
        }
    };
    port_set(
        "snm_threat_ipv4_port",
        "ip",
        "ipv4_addr",
        &ipv4_ports,
        &mut definitions,
        &mut output_rules,
        &mut input_rules,
        &mut forward_rules,
    );
    port_set(
        "snm_threat_ipv6_port",
        "ip6",
        "ipv6_addr",
        &ipv6_ports,
        &mut definitions,
        &mut output_rules,
        &mut input_rules,
        &mut forward_rules,
    );

    // Routed threat enforcement lives in a dedicated jumped chain so explicit
    // per-source exceptions can `return` before the drops: an exception skips
    // only the threat verdicts and the packet continues through the forward
    // base chain's remaining rules and configured forwarding policy. This
    // cannot silently weaken the forwarding policy the way a terminal
    // `accept` in the base chain would.
    let mut forward_chain = String::new();
    forward_chain.push_str("  chain snm_threat_forward {\n");
    for value in &threat.forward_exceptions {
        let entry = snm_core::parse_threat_forward_exception(value)?;
        forward_chain.push_str(&threat_forward_exception_line(&entry)?);
    }
    for line in &forward_rules {
        forward_chain.push_str(line);
    }
    forward_chain.push_str("  }\n");
    Ok((definitions, output_rules, input_rules, forward_chain))
}

fn threat_forward_exception_line(entry: &snm_core::ForwardedSourceEntry) -> Result<String, String> {
    let mut line = String::from("    ");
    if let Some(interface) = &entry.interface {
        validate_interface(interface)?;
        let _ = write!(line, "meta iifname \"{interface}\" ");
    }
    if let Some(mac) = &entry.mac {
        let _ = write!(
            line,
            "ether saddr {} ",
            snm_core::format_forwarded_source_mac(mac)
        );
    }
    let family = match entry.network {
        ipnet::IpNet::V4(_) => "ip",
        ipnet::IpNet::V6(_) => "ip6",
    };
    let network = entry.network;
    let source = if network.prefix_len() == network.max_prefix_len() {
        network.network().to_string()
    } else {
        format!("{}/{}", network.network(), network.prefix_len())
    };
    let _ = writeln!(line, "{family} saddr {source} counter return");
    Ok(line)
}

/// Opt-in DNS-bypass output rules and their set definitions. Order inside the
/// returned rule list is significant: bounded user destination exceptions are
/// accepted first, then TCP/UDP 443 to the bundled well-known public DoH
/// address set is refused, and finally remote TCP/UDP ports 53 and 853 are
/// rejected so local clients cannot bypass the daemon resolver. Loopback,
/// already-established flows, and the daemon's marked upstream sockets are
/// accepted earlier in the chain. `reject` (not a silent drop) makes clients
/// fail over to the working loopback resolver immediately instead of hanging
/// on a timeout, and keeps a hard-blocked app visibly broken rather than
/// mysteriously slow.
fn render_dns_bypass_firewall(
    dns_bypass: &snm_core::DnsBypassConfig,
) -> Result<(String, Vec<String>), String> {
    let mut definitions = String::new();
    let mut output_rules = Vec::new();
    for value in &dns_bypass.exceptions {
        let network = snm_core::parse_threat_cidr(value)?;
        let family = match network {
            ipnet::IpNet::V4(_) => "ip",
            ipnet::IpNet::V6(_) => "ip6",
        };
        let destination = if network.prefix_len() == network.max_prefix_len() {
            network.network().to_string()
        } else {
            format!("{}/{}", network.network(), network.prefix_len())
        };
        for protocol in ["tcp", "udp"] {
            output_rules.push(format!(
                "    {family} daddr {destination} {protocol} dport {{ 53, 853 }} counter accept\n"
            ));
        }
    }
    if dns_bypass.block_public_doh {
        // Interval sets reject overlapping elements; aggregation canonicalizes
        // the bundled endpoint list the same way threat indicators are
        // canonicalized.
        let networks = snm_core::WELL_KNOWN_DOH_ENDPOINTS
            .iter()
            .map(|value| snm_core::parse_threat_cidr(value))
            .collect::<Result<Vec<_>, _>>()?;
        let mut ipv4 = std::collections::BTreeSet::new();
        let mut ipv6 = std::collections::BTreeSet::new();
        for network in ipnet::IpNet::aggregate(&networks) {
            let text = if network.prefix_len() == network.max_prefix_len() {
                network.network().to_string()
            } else {
                format!("{}/{}", network.network(), network.prefix_len())
            };
            match network {
                ipnet::IpNet::V4(_) => {
                    ipv4.insert(text);
                }
                ipnet::IpNet::V6(_) => {
                    ipv6.insert(text);
                }
            }
        }
        for (name, family, address_type, elements) in [
            ("snm_doh_ipv4", "ip", "ipv4_addr", &ipv4),
            ("snm_doh_ipv6", "ip6", "ipv6_addr", &ipv6),
        ] {
            if elements.is_empty() {
                continue;
            }
            let _ = writeln!(
                definitions,
                "  set {name} {{\n    type {address_type}\n    flags interval\n    elements = {{\n{}    }}\n  }}\n",
                nft_set_elements(elements)
            );
            for protocol in ["tcp", "udp"] {
                output_rules.push(format!(
                    "    meta l4proto {protocol} {family} daddr @{name} {protocol} dport 443 counter reject\n"
                ));
            }
        }
    }
    output_rules.push("    tcp dport { 53, 853 } counter reject\n".into());
    output_rules.push("    udp dport { 53, 853 } counter reject\n".into());
    Ok((definitions, output_rules))
}

fn forwarding_interface_match(zone: &snm_core::ForwardingZone) -> Result<String, String> {
    if zone.interfaces.is_empty() {
        return Err(format!(
            "enabled forwarding zone {:?} needs at least one interface",
            zone.name
        ));
    }
    for interface in &zone.interfaces {
        validate_interface(interface)?;
    }
    if zone.interfaces.len() == 1 {
        Ok(format!("\"{}\"", zone.interfaces[0]))
    } else {
        Ok(format!(
            "{{ {} }}",
            zone.interfaces
                .iter()
                .map(|interface| format!("\"{interface}\""))
                .collect::<Vec<_>>()
                .join(", ")
        ))
    }
}

fn forwarded_device_interface_expr(
    rule: &snm_core::ForwardedDeviceRule,
    zones: &[snm_core::ForwardingZone],
    toward_device: bool,
) -> Result<String, String> {
    let direction = if toward_device { "oifname" } else { "iifname" };
    if let Some(interface) = rule.interface.as_deref() {
        validate_interface(interface)?;
        return Ok(format!("{direction} \"{interface}\" "));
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
        let interfaces = forwarding_interface_match(zone)?;
        return Ok(format!("{direction} {interfaces} "));
    }
    Ok(String::new())
}

pub fn forwarded_device_address_set_name(rule_id: &str, ipv6: bool) -> String {
    let family = if ipv6 { "6" } else { "4" };
    format!("snm_dev{family}_{rule_id}")
}

fn forwarded_device_port_expr(
    protocol: Option<&str>,
    ports: &[snm_core::PortRange],
    toward_device: bool,
) -> Result<String, String> {
    let mut out = String::new();
    if let Some(protocol) = protocol {
        if protocol != "icmp" {
            let _ = write!(out, "meta l4proto {protocol} ");
        } else {
            // inet-family `icmpv6` is selected by ipv6-icmp; plain `icmp` is
            // IPv4 ICMP. A device-wide ICMP rule needs both forms, handled by
            // the caller through family-specific lines.
        }
    }
    if ports.is_empty() {
        return Ok(out);
    }
    let Some(protocol) = protocol.filter(|protocol| matches!(*protocol, "tcp" | "udp")) else {
        return Err("forwarded-device rule ports require tcp or udp protocol scope".into());
    };
    let port_text = if ports.len() == 1 {
        port_range_text(ports[0])
    } else {
        format!(
            "{{ {} }}",
            ports
                .iter()
                .map(|range| port_range_text(*range))
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    let side = if toward_device { "sport" } else { "dport" };
    let _ = write!(out, "{protocol} {side} {port_text} ");
    Ok(out)
}

fn forwarded_device_scope_expr(
    destination: Option<&str>,
    toward_device: bool,
) -> Result<(Option<bool>, String), String> {
    let Some(destination) = destination else {
        return Ok((None, String::new()));
    };
    let network = destination
        .parse::<ipnet::IpNet>()
        .map_err(|_| format!("invalid forwarded-device rule destination {destination:?}"))?;
    let line_is_ipv4 = matches!(network, ipnet::IpNet::V4(_));
    let family_keyword = if line_is_ipv4 { "ip" } else { "ip6" };
    let side = if toward_device { "saddr" } else { "daddr" };
    let network_text = if network.prefix_len() == network.max_prefix_len() {
        network.network().to_string()
    } else {
        format!("{}/{}", network.network(), network.prefix_len())
    };
    Ok((
        Some(line_is_ipv4),
        format!("{family_keyword} {side} {network_text} "),
    ))
}

fn forwarded_device_line(
    rule: &snm_core::ForwardedDeviceRule,
    interface: String,
    device_match: String,
    line_is_ipv4: Option<bool>,
    toward_device: bool,
) -> Result<String, String> {
    let (scope_family, scope) =
        forwarded_device_scope_expr(rule.destination.as_deref(), toward_device)?;
    if let (Some(scope_family), Some(line_family)) = (scope_family, line_is_ipv4)
        && scope_family != line_family
    {
        return Ok(String::new());
    }
    let protocol = rule.protocol.as_deref();
    let mut port_expr = forwarded_device_port_expr(protocol, &rule.remote_ports, toward_device)?;
    if matches!(protocol, Some("icmp")) {
        // Express ICMP as two family-specific alternatives. Familyless MAC
        // lines cannot use both protocol names in one nftables expression.
        let icmp_family = line_is_ipv4.or(scope_family);
        match icmp_family {
            Some(true) => port_expr.push_str("meta l4proto icmp "),
            Some(false) => port_expr.push_str("meta l4proto ipv6-icmp "),
            None => port_expr.push_str("meta l4proto { icmp, ipv6-icmp } "),
        }
    }
    let verdict = match rule.action {
        snm_core::ForwardedDeviceRuleAction::Allow => "accept",
        snm_core::ForwardedDeviceRuleAction::Drop => "drop",
        snm_core::ForwardedDeviceRuleAction::Reject => "reject",
    };
    let comment = format!(
        "{}{}",
        FIREWALL_RULE_COUNTER_COMMENT_PREFIX,
        forwarded_device_rule_counter_tag(&rule.id)
    );
    Ok(format!(
        "    {interface}{device_match}{scope}{port_expr}counter {verdict} comment \"{comment}\"\n"
    ))
}

/// Render one ordered forwarded-device rule into the exact Linux nftables
/// forward-chain lines used both by the daemon and by the edit preview. A
/// MAC `from` match covers IPv4 and IPv6. Destination MAC is unavailable in
/// routed packets, so MAC `to` matching uses the per-rule address sets that
/// the daemon refreshes from the neighbour table.
pub fn render_forwarded_device_rule_lines(
    rule: &snm_core::ForwardedDeviceRule,
    zones: &[snm_core::ForwardingZone],
) -> Result<Vec<String>, String> {
    let mut normalized = rule.clone();
    normalized.normalize();
    normalized.validate()?;
    if !normalized.enabled {
        return Ok(Vec::new());
    }
    let mut lines = Vec::new();
    if normalized.direction.includes_from() {
        let interface = forwarded_device_interface_expr(&normalized, zones, false)?;
        match normalized.match_by {
            snm_core::ForwardedDeviceMatchBy::Mac => {
                let mac = normalized.device_mac.as_deref().unwrap_or_default();
                let line = forwarded_device_line(
                    &normalized,
                    interface,
                    format!("ether saddr {mac} "),
                    None,
                    false,
                )?;
                if !line.is_empty() {
                    lines.push(line);
                }
            }
            snm_core::ForwardedDeviceMatchBy::Ip => {
                for ip in normalized
                    .device_ips
                    .iter()
                    .filter_map(|ip| ip.parse::<IpAddr>().ok())
                {
                    let family_keyword = if ip.is_ipv4() { "ip" } else { "ip6" };
                    let line = forwarded_device_line(
                        &normalized,
                        interface.clone(),
                        format!("{family_keyword} saddr {ip} "),
                        Some(ip.is_ipv4()),
                        false,
                    )?;
                    if !line.is_empty() {
                        lines.push(line);
                    }
                }
            }
        }
    }
    if normalized.direction.includes_to() {
        let interface = forwarded_device_interface_expr(&normalized, zones, true)?;
        match normalized.match_by {
            snm_core::ForwardedDeviceMatchBy::Mac => {
                for ipv6 in [false, true] {
                    let set = forwarded_device_address_set_name(&normalized.id, ipv6);
                    let family_keyword = if ipv6 { "ip6" } else { "ip" };
                    let line = forwarded_device_line(
                        &normalized,
                        interface.clone(),
                        format!("{family_keyword} daddr @{set} "),
                        Some(!ipv6),
                        true,
                    )?;
                    if !line.is_empty() {
                        lines.push(line);
                    }
                }
            }
            snm_core::ForwardedDeviceMatchBy::Ip => {
                for ip in normalized
                    .device_ips
                    .iter()
                    .filter_map(|ip| ip.parse::<IpAddr>().ok())
                {
                    let family_keyword = if ip.is_ipv4() { "ip" } else { "ip6" };
                    let line = forwarded_device_line(
                        &normalized,
                        interface.clone(),
                        format!("{family_keyword} daddr {ip} "),
                        Some(ip.is_ipv4()),
                        true,
                    )?;
                    if !line.is_empty() {
                        lines.push(line);
                    }
                }
            }
        }
    }
    Ok(lines)
}

fn render_forwarded_device_rule_definitions(
    forwarding: &FirewallForwardingConfig,
    out: &mut String,
) -> Result<(), String> {
    for rule in forwarding
        .device_rules
        .iter()
        .filter(|rule| rule.needs_device_address_set())
    {
        // The sets start empty and are filled only from live neighbour-table
        // MAC/IP associations immediately after the atomic apply. Seeding
        // stale snapshot addresses here could temporarily match an address
        // that DHCP has already given to a different device.
        for ipv6 in [false, true] {
            let name = forwarded_device_address_set_name(&rule.id, ipv6);
            let address_type = if ipv6 { "ipv6_addr" } else { "ipv4_addr" };
            let _ = writeln!(out, "  set {name} {{\n    type {address_type}\n  }}");
        }
    }
    Ok(())
}

fn append_forwarding_chain(
    out: &mut String,
    forwarding: &FirewallForwardingConfig,
    threat_forward_chain: &str,
) -> Result<(), String> {
    // Threat enforcement is independent of the configurable forwarding
    // policy: when the host routes traffic, numeric indicators must not become
    // effective only because the user also enabled SpaceNetMon's forwarding
    // accounting/policy feature. Without that feature the chain still ends in
    // accept after the threat drops.
    if !forwarding.enabled && threat_forward_chain.is_empty() {
        return Ok(());
    }
    forwarding.validate()?;
    if forwarding.enabled {
        // Bounded kernel-side aggregation for forwarded-device visibility.
        // Updating the dynamic set in the packet path creates/refreshes one
        // counter per device address seen on configured zone interfaces;
        // entries expire after fifteen idle minutes and each family is
        // capped, so memory does not grow with the number of devices seen
        // over time. Userspace only reads the resulting counters on a slow
        // interval.
        let _ = writeln!(
            out,
            "  set {FORWARDING_TALKER_SET_IPV4} {{
    type ipv4_addr
    size {FORWARDING_TALKER_SET_LIMIT_PER_FAMILY}
    flags dynamic,timeout
    timeout {FORWARDING_TALKER_IDLE_TIMEOUT_SECONDS}s
    counter
  }}
  set {FORWARDING_TALKER_SET_IPV6} {{
    type ipv6_addr
    size {FORWARDING_TALKER_SET_LIMIT_PER_FAMILY}
    flags dynamic,timeout
    timeout {FORWARDING_TALKER_IDLE_TIMEOUT_SECONDS}s
    counter
  }}"
        );
    }
    if forwarding.enabled {
        render_forwarded_device_rule_definitions(forwarding, out)?;
    }
    out.push_str(
        "  chain forward {
    type filter hook forward priority filter - 1; policy accept;
",
    );
    if forwarding.enabled {
        // Accounting intentionally precedes the established/related accept:
        // counters describe forwarded traffic volume, not only new-flow setup
        // packets. All work stays in the kernel nftables path. Device entries
        // are keyed on the configured zone-interface side of the flow: source
        // for packets entering from the zone and destination for replies
        // leaving toward it. Without that direction split, Internet replies
        // would pollute the bounded top-talker sets with remote endpoints.
        for zone in forwarding.zones.iter().filter(|zone| zone.enabled) {
            let interfaces = forwarding_interface_match(zone)?;
            let ingress_comment = forwarding_zone_counter_comment(&zone.id, true);
            let egress_comment = forwarding_zone_counter_comment(&zone.id, false);
            let _ = writeln!(
                out,
                "    iifname {interfaces} ip saddr != 0.0.0.0 update @{FORWARDING_TALKER_SET_IPV4} {{ ip saddr counter }}"
            );
            let _ = writeln!(
                out,
                "    oifname {interfaces} ip daddr != 0.0.0.0 update @{FORWARDING_TALKER_SET_IPV4} {{ ip daddr counter }}"
            );
            let _ = writeln!(
                out,
                "    iifname {interfaces} ip6 saddr != :: update @{FORWARDING_TALKER_SET_IPV6} {{ ip6 saddr counter }}"
            );
            let _ = writeln!(
                out,
                "    oifname {interfaces} ip6 daddr != :: update @{FORWARDING_TALKER_SET_IPV6} {{ ip6 daddr counter }}"
            );
            let _ = writeln!(
                out,
                "    iifname {interfaces} counter comment \"{ingress_comment}\""
            );
            let _ = writeln!(
                out,
                "    oifname {interfaces} counter comment \"{egress_comment}\""
            );
        }
    }
    out.push_str("    ct state established,related accept\n");
    if !threat_forward_chain.is_empty() {
        let _ = writeln!(out, "    counter jump {THREAT_FORWARD_CHAIN}");
    }
    out.push_str(
        "    meta l4proto ipv6-icmp accept
",
    );
    if forwarding.enabled {
        // Ordered device rules are first-match-wins. They deliberately come
        // after established traffic and required IPv6 neighbour-discovery
        // accepts, and before the zone/general forwarding policy tail.
        for rule in &forwarding.device_rules {
            for line in render_forwarded_device_rule_lines(rule, &forwarding.zones)? {
                out.push_str(&line);
            }
        }
        match forwarding.policy {
            ForwardingPolicy::Accept => {}
            ForwardingPolicy::Drop => out.push_str(
                "    counter drop
",
            ),
            ForwardingPolicy::Reject => out.push_str(
                "    counter reject
",
            ),
        }
    }
    out.push_str(
        "  }
",
    );
    out.push_str(threat_forward_chain);
    Ok(())
}

pub fn render_nftables_script_request(request: NftRenderRequest<'_>) -> Result<String, String> {
    let NftRenderRequest {
        table,
        rules,
        input_policy,
        inbound_services,
        prompt_fail_open,
        mode,
        essential_dns_upstreams,
        dns_answers,
        forwarding,
        threat,
        dns_bypass,
        dns_bypass_local_dns_ready,
    } = request;
    let default_answers = snm_core::DnsAnswerSnapshot::new();
    let default_forwarding = FirewallForwardingConfig::default();
    let default_threat = ThreatFirewallConfig::default();
    let default_bypass = snm_core::DnsBypassConfig::default();
    let dns_answers = dns_answers.unwrap_or(&default_answers);
    let forwarding = forwarding.unwrap_or(&default_forwarding);
    let threat = threat.unwrap_or(&default_threat);
    let dns_bypass = dns_bypass.unwrap_or(&default_bypass);
    forwarding.validate()?;
    dns_bypass.validate()?;
    // The DNS-bypass rejects are installed only while the daemon resolver is
    // bound and system DNS is verified to point at loopback; otherwise they
    // would sever client resolution outright. The opt-in setting then stays
    // stored-but-unenforced and the status surface explains why.
    let dns_bypass_enforced = dns_bypass.enabled && dns_bypass_local_dns_ready;
    let (dns_bypass_definitions, dns_bypass_rules) = if dns_bypass_enforced {
        render_dns_bypass_firewall(dns_bypass)?
    } else {
        (String::new(), Vec::new())
    };
    let table_name = nft_identifier(table)?;
    // The input base-chain policy stays accept because a terminal verdict is
    // always rendered for Drop/Reject. For Drop that verdict is a non-bypassing
    // userspace logging queue; if no listener exists the kernel drops the
    // packet, preserving the restrictive policy while allowing attribution.
    let (threat_definitions, threat_rules, threat_input_rules, threat_forward_chain) =
        render_threat_firewall(threat)?;
    let mut out = format!(
        "# generated by SpaceNetMon; other nftables tables are not touched
         destroy table inet {table_name}
         table inet {table_name} {{
"
    );
    out.push_str(&threat_definitions);
    out.push_str(&dns_bypass_definitions);
    out.push_str(
        "  chain input {
    type filter hook input priority filter; policy accept;
    ct state established,related accept
    iifname \"lo\" accept
    meta l4proto ipv6-icmp accept
",
    );
    let ordered_input_rules = ordered_render_rules(rules);
    let expanded_rules = expand_destination_rules(&ordered_input_rules, dns_answers)?;
    // Expansion preserves the ordering of the original symbolic rules. Do not
    // sort again here: expanded addresses would otherwise lose whether they
    // came from an exact hostname or a broader domain rule.
    let ordered_rules = expanded_rules.iter().collect::<Vec<_>>();
    let block_log_marks = block_rule_log_marks(&expanded_rules);
    let program_marks = program_rule_marks(&expanded_rules);
    if ordered_rules
        .iter()
        .filter(|rule| {
            rule.enabled
                && (matches!(rule.action, RuleAction::Block)
                    || (matches!(rule.action, RuleAction::Prompt)
                        && rule.program.is_none()
                        && rule.program_sha256.is_none()
                        && rule.program_script.is_none()
                        && rule.program_script_sha256.is_none()))
        })
        .map(|rule| rule.id.as_str())
        .collect::<std::collections::BTreeSet<_>>()
        .len()
        > FIREWALL_RULE_LOG_MARK_LIMIT
    {
        return Err(format!(
            "at most {FIREWALL_RULE_LOG_MARK_LIMIT} enabled block or non-application Ask rules are supported for exact kernel attribution"
        ));
    }
    for rule in &ordered_rules {
        if let Some(line) = rule_line(
            rule,
            "input",
            prompt_fail_open,
            block_log_marks.get(&rule.id).copied(),
            program_marks.get(&rule.id).copied(),
        )? {
            out.push_str(&line);
        }
    }
    for line in &threat_input_rules {
        out.push_str(line);
    }
    for service in inbound_services {
        for line in inbound_service_lines(service)? {
            out.push_str(&line);
        }
    }
    match input_policy {
        FirewallInputPolicy::Drop => out.push_str("    meta mark set 0 counter queue num 102\n"),
        FirewallInputPolicy::Reject => out.push_str("    counter reject\n"),
        FirewallInputPolicy::AllowAll => {}
    }
    out.push_str(
        "  }\n  chain output {\n    type filter hook output priority filter; policy accept;\n    ct state established,related accept\n    oifname \"lo\" accept\n    udp sport 68 udp dport 67 counter accept\n    udp sport 546 udp dport 547 counter accept\n",
    );
    // DNS upstreams are connectivity essentials. They are accepted before user
    // rules and before the final silent-deny/Ask fallback so enabling the
    // firewall cannot accidentally sever the resolver path it depends on.
    // While DNS-bypass enforcement is active their port-53/853 accepts are
    // suppressed: the daemon exempts its own upstream sockets through the
    // packet mark instead so the same destination+port stays refused for
    // unmarked clients.
    for upstream in essential_dns_upstreams {
        for line in dns_upstream_lines(upstream, dns_bypass_enforced)? {
            out.push_str(&line);
        }
    }
    if dns_bypass_enforced {
        let _ = writeln!(
            out,
            "    meta mark {:#010x} counter accept",
            snm_core::DNS_BYPASS_UPSTREAM_MARK
        );
    }
    // High-priority user rules remain explicit exceptions. Numeric threat
    // intelligence is then enforced before normal-priority user rules, so a
    // broad ordinary allow cannot silently bypass the synchronized blocklist.
    for rule in ordered_rules
        .iter()
        .filter(|rule| matches!(rule.priority, snm_core::RulePriority::High))
    {
        if let Some(line) = rule_line(
            rule,
            "output",
            prompt_fail_open,
            block_log_marks.get(&rule.id).copied(),
            program_marks.get(&rule.id).copied(),
        )? {
            out.push_str(&line);
        }
    }
    for line in &threat_rules {
        out.push_str(line);
    }
    // Opt-in DNS-bypass enforcement sits in the same band as threat drops:
    // after high-priority user exceptions, before normal-priority user rules.
    for line in &dns_bypass_rules {
        out.push_str(line);
    }
    for rule in ordered_rules
        .iter()
        .filter(|rule| !matches!(rule.priority, snm_core::RulePriority::High))
    {
        if let Some(line) = rule_line(
            rule,
            "output",
            prompt_fail_open,
            block_log_marks.get(&rule.id).copied(),
            program_marks.get(&rule.id).copied(),
        )? {
            out.push_str(&line);
        }
    }
    match mode {
        FirewallMode::SilentAllow => {}
        FirewallMode::SilentDeny => {
            out.push_str("    ct state new meta mark set 0 counter queue num 101\n");
        }
        FirewallMode::Ask => {
            out.push_str(if prompt_fail_open {
                "    ct state new counter queue num 100 bypass\n"
            } else {
                "    ct state new counter queue num 100\n"
            });
        }
    }
    out.push_str("  }\n");
    append_forwarding_chain(&mut out, forwarding, &threat_forward_chain)?;
    out.push_str("}\n");
    Ok(out)
}

fn nft_json_u64(value: Option<&serde_json::Value>) -> Option<u64> {
    value.and_then(|value| {
        value
            .as_u64()
            .or_else(|| value.as_str()?.parse::<u64>().ok())
    })
}

fn parse_nftables_rule_counters(
    input: &str,
) -> Result<std::collections::HashMap<String, u64>, String> {
    let value: serde_json::Value = serde_json::from_str(input)
        .map_err(|e| format!("could not parse nftables JSON counter output: {e}"))?;
    let Some(entries) = value.get("nftables").and_then(|entries| entries.as_array()) else {
        return Err("nftables JSON counter output did not contain a nftables array".into());
    };
    let mut counters = std::collections::HashMap::new();
    for entry in entries {
        let Some(rule) = entry.get("rule") else {
            continue;
        };
        let Some(comment) = rule.get("comment").and_then(|comment| comment.as_str()) else {
            continue;
        };
        let Some(tag) = comment.strip_prefix(FIREWALL_RULE_COUNTER_COMMENT_PREFIX) else {
            continue;
        };
        if tag.len() != 16 || !tag.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            continue;
        }
        let packets = rule
            .get("expr")
            .and_then(|expr| expr.as_array())
            .into_iter()
            .flatten()
            .filter_map(|expr| expr.get("counter"))
            .filter_map(|counter| nft_json_u64(counter.get("packets")))
            .sum::<u64>();
        let entry = counters.entry(tag.to_string()).or_insert(0_u64);
        *entry = entry.saturating_add(packets);
    }
    Ok(counters)
}

#[derive(Clone, Copy, Debug, Default)]
struct NftCounterSample {
    packets: u64,
    bytes: u64,
}

fn parse_nft_json(input: &str, description: &str) -> Result<serde_json::Value, String> {
    serde_json::from_str(input)
        .map_err(|e| format!("could not parse nftables JSON {description}: {e}"))
}

fn nft_rule_counter_sample(rule: &serde_json::Value) -> NftCounterSample {
    rule.get("expr")
        .and_then(|expr| expr.as_array())
        .into_iter()
        .flatten()
        .filter_map(|expr| expr.get("counter"))
        .fold(NftCounterSample::default(), |mut total, counter| {
            total.packets = total
                .packets
                .saturating_add(nft_json_u64(counter.get("packets")).unwrap_or(0));
            total.bytes = total
                .bytes
                .saturating_add(nft_json_u64(counter.get("bytes")).unwrap_or(0));
            total
        })
}

fn parse_nftables_forwarding_zone_counters(
    input: &str,
    forwarding: &FirewallForwardingConfig,
) -> Result<Vec<ForwardingZoneTrafficCounter>, String> {
    let value = parse_nft_json(input, "forward-chain counter output")?;
    let Some(entries) = value.get("nftables").and_then(|entries| entries.as_array()) else {
        return Err("nftables JSON forward-chain output did not contain a nftables array".into());
    };
    let zones = forwarding
        .zones
        .iter()
        .filter(|zone| zone.enabled)
        .collect::<Vec<_>>();
    let mut results = zones
        .iter()
        .map(|zone| ForwardingZoneTrafficCounter {
            zone_id: zone.id.clone(),
            ..Default::default()
        })
        .collect::<Vec<_>>();
    for entry in entries {
        let Some(rule) = entry.get("rule") else {
            continue;
        };
        if rule.get("chain").and_then(|chain| chain.as_str()) != Some("forward") {
            continue;
        }
        let Some(comment) = rule.get("comment").and_then(|comment| comment.as_str()) else {
            continue;
        };
        if !comment.starts_with(FORWARDING_ZONE_COUNTER_COMMENT_PREFIX) {
            continue;
        }
        let sample = nft_rule_counter_sample(rule);
        for (index, zone) in zones.iter().enumerate() {
            if comment == forwarding_zone_counter_comment(&zone.id, true) {
                results[index].ingress_packets = results[index]
                    .ingress_packets
                    .saturating_add(sample.packets);
                results[index].ingress_bytes =
                    results[index].ingress_bytes.saturating_add(sample.bytes);
            } else if comment == forwarding_zone_counter_comment(&zone.id, false) {
                results[index].egress_packets =
                    results[index].egress_packets.saturating_add(sample.packets);
                results[index].egress_bytes =
                    results[index].egress_bytes.saturating_add(sample.bytes);
            }
        }
    }
    Ok(results)
}

fn parse_nftables_talker_set(
    input: &str,
    family: &str,
) -> Result<(Vec<ForwardedDeviceTrafficCounter>, usize, usize), String> {
    let value = parse_nft_json(input, "forwarded-device counter set output")?;
    let Some(entries) = value.get("nftables").and_then(|entries| entries.as_array()) else {
        return Err("nftables JSON set output did not contain a nftables array".into());
    };
    let Some(set) = entries.iter().find_map(|entry| entry.get("set")) else {
        return Err("nftables JSON set output did not contain a set object".into());
    };
    let size = nft_json_u64(set.get("size"))
        .unwrap_or(FORWARDING_TALKER_SET_LIMIT_PER_FAMILY as u64) as usize;
    let mut rows = Vec::new();
    let mut element_count = 0_usize;
    if let Some(elements) = set.get("elem").and_then(|elements| elements.as_array()) {
        element_count = elements.len();
        for wrapper in elements {
            let element = wrapper.get("elem").unwrap_or(wrapper);
            let Some(address) = element.get("val").and_then(|value| value.as_str()) else {
                continue;
            };
            let counter = element.get("counter");
            rows.push(ForwardedDeviceTrafficCounter {
                address: address.to_string(),
                family: family.into(),
                packets: counter
                    .and_then(|counter| nft_json_u64(counter.get("packets")))
                    .unwrap_or(0),
                bytes: counter
                    .and_then(|counter| nft_json_u64(counter.get("bytes")))
                    .unwrap_or(0),
                expires_seconds: nft_json_u64(element.get("expires")).unwrap_or(0),
            });
        }
    }
    Ok((rows, size, element_count))
}

/// Read Linux forwarding accounting state without touching the packet path.
/// This intentionally queries only the small forward chain and the two bounded
/// dynamic talker sets, never the potentially large threat-intelligence sets.
pub fn read_nftables_forwarding_traffic(
    table: &str,
    forwarding: &FirewallForwardingConfig,
) -> Result<FirewallForwardingTrafficStatus, String> {
    nft_identifier(table)?;
    let chain_json = run_nft(&["--json", "list", "chain", "inet", table, "forward"])?;
    let zone_counters = parse_nftables_forwarding_zone_counters(&chain_json, forwarding)?;
    let mut talkers = Vec::new();
    let mut tracked_devices = 0_usize;
    let mut set_full = false;
    for (set_name, family) in [
        (FORWARDING_TALKER_SET_IPV4, "IPv4"),
        (FORWARDING_TALKER_SET_IPV6, "IPv6"),
    ] {
        let set_json = run_nft(&["--json", "list", "set", "inet", table, set_name])?;
        let (rows, size, element_count) = parse_nftables_talker_set(&set_json, family)?;
        tracked_devices = tracked_devices.saturating_add(element_count);
        set_full |= size > 0 && element_count >= size;
        talkers.extend(rows);
    }
    talkers.sort_by(|a, b| {
        b.bytes
            .cmp(&a.bytes)
            .then_with(|| b.packets.cmp(&a.packets))
            .then_with(|| a.address.cmp(&b.address))
    });
    let mut observed_device_keys = talkers
        .iter()
        .map(|talker| format!("{}|{}", talker.family, talker.address))
        .collect::<Vec<_>>();
    observed_device_keys.sort();
    observed_device_keys.dedup();
    talkers.truncate(FORWARDING_TOP_TALKER_LIMIT);
    Ok(FirewallForwardingTrafficStatus {
        available: true,
        sample_pending: false,
        detail: format!(
            "Linux nftables kernel counters: zone packet/byte values are sampled from the currently applied ruleset and reset when the owned table is atomically reapplied. They count forwarded packets when those packets enter the SpaceNetMon forward chain, before the chain's final accept/drop decision. Top talkers sum both directions for device addresses observed on configured forwarding-zone interfaces and are held in two bounded dynamic sets ({} per family, {}-minute idle timeout). Periodic kernel reads are ten seconds apart, post-apply refresh reads are never closer than five seconds, and no packets are copied to userspace for accounting",
            FORWARDING_TALKER_SET_LIMIT_PER_FAMILY,
            FORWARDING_TALKER_IDLE_TIMEOUT_SECONDS / 60
        ),
        scanned_unix_ms: 0,
        zone_counters,
        top_talkers: talkers,
        tracked_devices,
        top_talker_limit: FORWARDING_TOP_TALKER_LIMIT,
        top_talker_idle_timeout_seconds: FORWARDING_TALKER_IDLE_TIMEOUT_SECONDS,
        top_talker_set_limit_per_family: FORWARDING_TALKER_SET_LIMIT_PER_FAMILY,
        top_talker_set_full: set_full,
        observed_device_keys,
    })
}

pub fn read_nftables_rule_counters(
    table: &str,
) -> Result<std::collections::HashMap<String, u64>, String> {
    nft_identifier(table)?;
    // Query only the chains that can contain user-rule counters. Listing the
    // whole table would also serialize potentially large threat-intelligence
    // sets on every periodic scan even though set elements are irrelevant to
    // hit accounting.
    let mut merged = std::collections::HashMap::new();
    for chain in ["input", "output"] {
        let output = run_nft(&["--json", "list", "chain", "inet", table, chain])?;
        for (tag, packets) in parse_nftables_rule_counters(&output)? {
            let total = merged.entry(tag).or_insert(0_u64);
            *total = total.saturating_add(packets);
        }
    }
    Ok(merged)
}

fn run_nft(args: &[&str]) -> Result<String, String> {
    let output = Command::new("nft")
        .args(args)
        .output()
        .map_err(|e| format!("cannot run nft: {e}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    } else {
        Err(format!(
            "nft {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

fn nft_brace_delta(line: &str) -> i32 {
    let mut delta = 0_i32;
    let mut in_string = false;
    let mut escaped = false;
    for byte in line.bytes() {
        if escaped {
            escaped = false;
            continue;
        }
        match byte {
            b'\\' if in_string => escaped = true,
            b'"' => in_string = !in_string,
            b'{' if !in_string => delta += 1,
            b'}' if !in_string => delta -= 1,
            _ => {}
        }
    }
    delta
}

fn nft_header_name<'a>(line: &'a str, keyword: &str) -> Option<&'a str> {
    let rest = line.strip_prefix(keyword)?.trim_start();
    let name = rest.split_whitespace().next()?;
    Some(name.trim_matches('"'))
}

fn nft_hook_value(line: &str) -> Option<String> {
    let tokens = line.split_whitespace().collect::<Vec<_>>();
    tokens
        .windows(2)
        .find(|pair| pair[0] == "hook")
        .map(|pair| pair[1].trim_end_matches(';').to_string())
}

fn nft_devices_value(line: &str) -> Vec<String> {
    let Some(rest) = line.strip_prefix("devices") else {
        return Vec::new();
    };
    let rest = rest.trim_start().trim_start_matches('=').trim();
    let inner = if let (Some(start), Some(end)) = (rest.find('{'), rest.rfind('}')) {
        if end > start {
            &rest[start + 1..end]
        } else {
            rest
        }
    } else {
        rest
    };
    inner
        .split(',')
        .map(|device| {
            device
                .trim()
                .trim_end_matches(';')
                .trim_matches('"')
                .to_string()
        })
        .filter(|device| !device.is_empty())
        .collect()
}

fn nft_flow_add_references(line: &str) -> Vec<String> {
    let tokens = line.split_whitespace().collect::<Vec<_>>();
    let mut references = Vec::new();
    for window in tokens.windows(3) {
        if window[0] == "flow" && window[1] == "add" && window[2].starts_with('@') {
            let name = window[2][1..]
                .trim_end_matches(|ch: char| {
                    !(ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
                })
                .to_string();
            if !name.is_empty() && !references.contains(&name) {
                references.push(name);
            }
        }
    }
    references
}

fn external_implementation(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    // Firewall-manager/Kubernetes object names are stronger ownership evidence
    // than interface names in rule payloads. In particular a firewalld or ufw
    // forward chain may legitimately mention a libvirt/LXD bridge without
    // becoming a libvirt/LXD-owned chain.
    if lower.contains("firewalld") {
        Some("firewalld")
    } else if lower.contains("ufw") {
        Some("ufw")
    } else if lower.contains("kube") || lower.contains("cni-") || lower.contains("flannel") {
        Some("Kubernetes/container CNI")
    } else if lower.contains("docker") || lower.contains("docker0") {
        Some("Docker")
    } else if lower.contains("libvirt") || lower.contains("virbr") {
        Some("libvirt")
    } else if lower.contains("lxd") || lower.contains("lxdbr") {
        Some("LXD")
    } else if lower.contains("podman") || lower.contains("netavark") {
        Some("Podman")
    } else {
        None
    }
}

fn bounded_evidence_line(line: &str) -> String {
    const CAP: usize = 180;
    let collapsed = line.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() <= CAP {
        collapsed
    } else {
        let mut text = collapsed.chars().take(CAP - 1).collect::<String>();
        text.push('…');
        text
    }
}

fn external_chain_kind(table: &str, name: &str, hook: &str, evidence: &[String]) -> &'static str {
    let object_text = format!("{table} {name} {}", evidence.join(" ")).to_ascii_lowercase();
    if hook == "forward" || name.eq_ignore_ascii_case("forward") {
        "forwarding chain"
    } else if object_text.contains("nat")
        || matches!(hook, "postrouting" | "prerouting")
        || object_text.contains("masquerade")
        || object_text.contains("snat")
        || object_text.contains("dnat")
    {
        "NAT chain"
    } else {
        "related forwarding/filter chain"
    }
}

#[derive(Default)]
struct ParsedNftObject {
    kind: String,
    name: String,
    hook: String,
    devices: Vec<String>,
    evidence: Vec<String>,
    flow_refs: Vec<String>,
}

struct ParsedNftChain {
    family: String,
    table: String,
    name: String,
    hook: String,
    evidence: Vec<String>,
    flow_refs: Vec<String>,
}

/// Analyze the read-only unowned nftables ruleset display for forwarding/NAT
/// coexistence and flowtable offload. This is deliberately a bounded textual
/// inventory parser: it never runs privileged modification commands and it is
/// tolerant of partial output produced by the display cap.
pub fn analyze_unowned_nftables_ruleset(input: &str) -> ExternalFirewallReport {
    const MAX_OBJECTS: usize = 64;
    let mut report = ExternalFirewallReport {
        truncated: input.contains("truncated by SpaceNetMon"),
        ..Default::default()
    };
    let mut chains = Vec::<ParsedNftChain>::new();
    let mut flowtables = Vec::<NftFlowtableOffload>::new();
    let mut current_table: Option<(String, String)> = None;
    let mut current_object: Option<ParsedNftObject> = None;
    let mut depth = 0_i32;

    for raw_line in input.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let depth_before = depth;
        if depth_before == 0 && line.starts_with("table ") {
            let mut parts = line.split_whitespace();
            let _table_keyword = parts.next();
            if let (Some(family), Some(name)) = (parts.next(), parts.next()) {
                current_table = Some((family.to_string(), name.trim_matches('{').to_string()));
            }
        } else if depth_before == 1 && current_table.is_some() && current_object.is_none() {
            if let Some(name) = nft_header_name(line, "chain") {
                current_object = Some(ParsedNftObject {
                    kind: "chain".into(),
                    name: name.into(),
                    ..Default::default()
                });
            } else if let Some(name) = nft_header_name(line, "flowtable") {
                current_object = Some(ParsedNftObject {
                    kind: "flowtable".into(),
                    name: name.into(),
                    ..Default::default()
                });
            }
        }

        if let Some(object) = current_object.as_mut()
            && depth_before >= 2
            && line != "}"
        {
            if object.evidence.len() < 8 {
                object.evidence.push(bounded_evidence_line(line));
            }
            if object.hook.is_empty()
                && let Some(hook) = nft_hook_value(line)
            {
                object.hook = hook;
            }
            if object.kind == "flowtable" && object.devices.is_empty() {
                object.devices = nft_devices_value(line);
            }
            if object.kind == "chain" {
                for reference in nft_flow_add_references(line) {
                    if !object.flow_refs.contains(&reference) {
                        object.flow_refs.push(reference);
                    }
                }
            }
        }

        depth += nft_brace_delta(line);
        if depth <= 1
            && let Some(object) = current_object.take()
            && let Some((family, table)) = &current_table
        {
            if object.kind == "chain" {
                chains.push(ParsedNftChain {
                    family: family.clone(),
                    table: table.clone(),
                    name: object.name,
                    hook: object.hook,
                    evidence: object.evidence,
                    flow_refs: object.flow_refs,
                });
            } else if object.kind == "flowtable" {
                flowtables.push(NftFlowtableOffload {
                    family: family.clone(),
                    table: table.clone(),
                    name: object.name,
                    devices: object.devices,
                    forward_chains: Vec::new(),
                });
            }
        }
        if depth <= 0 {
            current_table = None;
        }
    }

    for chain in &chains {
        if chain.hook != "forward" && !chain.name.eq_ignore_ascii_case("forward") {
            continue;
        }
        for flow_name in &chain.flow_refs {
            let index = flowtables.iter().position(|flowtable| {
                flowtable.family == chain.family
                    && flowtable.table == chain.table
                    && &flowtable.name == flow_name
            });
            let chain_name = format!("{} {} chain {}", chain.family, chain.table, chain.name);
            if let Some(index) = index {
                if !flowtables[index].forward_chains.contains(&chain_name) {
                    flowtables[index].forward_chains.push(chain_name);
                }
            } else {
                flowtables.push(NftFlowtableOffload {
                    family: chain.family.clone(),
                    table: chain.table.clone(),
                    name: flow_name.clone(),
                    devices: Vec::new(),
                    forward_chains: vec![chain_name],
                });
            }
        }
    }

    for chain in &chains {
        let evidence_text = chain.evidence.join(" ");
        let identity = format!(
            "{} {} {} {}",
            chain.family, chain.table, chain.name, evidence_text
        );
        let Some(implementation) = external_implementation(&identity) else {
            continue;
        };
        let object = format!("{} {} chain {}", chain.family, chain.table, chain.name);
        let kind = external_chain_kind(&chain.table, &chain.name, &chain.hook, &chain.evidence);
        // Prefer rule evidence that exposes the virtual interfaces and NAT
        // behavior. The first line of a base chain is normally only its type
        // declaration, which would hide docker0/virbr0/lxdbr0/podman* from
        // the inventory row even though those names were what made the chain
        // detectable.
        let relevant_evidence = chain
            .evidence
            .iter()
            .filter(|line| {
                line.contains("iifname")
                    || line.contains("oifname")
                    || line.contains("masquerade")
                    || line.contains("snat")
                    || line.contains("dnat")
            })
            .take(2)
            .cloned()
            .collect::<Vec<_>>()
            .join("; ");
        let detail = match (chain.hook.is_empty(), relevant_evidence.is_empty()) {
            (false, false) => format!("{} hook; {relevant_evidence}", chain.hook),
            (false, true) => format!("{} hook", chain.hook),
            (true, false) => relevant_evidence,
            (true, true) => "external chain referenced by the host ruleset".into(),
        };
        report.objects.push(ExternalFirewallObject {
            implementation: implementation.into(),
            kind: kind.into(),
            object,
            detail: bounded_evidence_line(&detail),
        });
    }

    const MAX_FLOWTABLES: usize = 32;
    if flowtables.len() > MAX_FLOWTABLES {
        report.truncated = true;
        flowtables.truncate(MAX_FLOWTABLES);
    }

    for flowtable in &flowtables {
        let devices = if flowtable.devices.is_empty() {
            "devices not shown".to_string()
        } else {
            format!("devices {}", flowtable.devices.join(", "))
        };
        let use_text = if flowtable.forward_chains.is_empty() {
            "; no forward-chain reference observed in the analyzed ruleset".to_string()
        } else {
            format!("; referenced by {}", flowtable.forward_chains.join(", "))
        };
        report.objects.push(ExternalFirewallObject {
            implementation: "external nftables".into(),
            kind: "flowtable offload".into(),
            object: format!(
                "{} {} flowtable {}",
                flowtable.family, flowtable.table, flowtable.name
            ),
            detail: bounded_evidence_line(&format!("{devices}{use_text}")),
        });
    }
    report.flowtables = flowtables;
    if report.objects.len() > MAX_OBJECTS {
        report.truncated = true;
        report.objects.truncate(MAX_OBJECTS);
    }
    report
}

fn strip_owned_table_from_ruleset(input: &str, table: &str) -> String {
    let owned_header = format!("table inet {table} {{");
    let mut output = Vec::new();
    let mut skip_depth = 0_i32;
    for line in input.lines() {
        if skip_depth == 0 && line.trim_start().starts_with(&owned_header) {
            skip_depth = line.matches('{').count() as i32 - line.matches('}').count() as i32;
            continue;
        }
        if skip_depth > 0 {
            skip_depth += line.matches('{').count() as i32 - line.matches('}').count() as i32;
            continue;
        }
        output.push(line);
    }
    output.join("\n")
}

/// Read the active nftables ruleset without modifying it and remove the
/// project-owned table from the display. The command is fixed (no user input
/// or shell), and output is capped so an unusually large host ruleset cannot
/// grow daemon memory without bound.
pub fn read_unowned_nftables_ruleset() -> Result<String, String> {
    let output = run_nft(&["list", "ruleset"])?;
    let mut text = strip_owned_table_from_ruleset(&output, LINUX_NFT_TABLE)
        .trim()
        .to_string();
    const CAP: usize = 96 * 1024;
    if text.len() > CAP {
        text.truncate(CAP);
        text.push_str(
            "\n# … truncated by SpaceNetMon; inspect the host firewall with nft list ruleset …",
        );
    }
    if text.is_empty() {
        text = "# no other nftables rules are present".into();
    }
    Ok(text)
}

fn validate_nft_object_name(name: &str) -> Result<(), String> {
    if !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        Ok(())
    } else {
        Err(format!("unsafe nftables object name {name:?}"))
    }
}

/// Render an atomic neighbour-table reconciliation for per-rule device
/// address sets. Each set is flushed and refilled in one `nft -f` transaction;
/// the forward chain itself and its rule handles are not reloaded.
pub fn render_forwarded_device_address_set_update_script(
    table: &str,
    updates: &std::collections::BTreeMap<String, std::collections::BTreeSet<IpAddr>>,
) -> Result<String, String> {
    let table = nft_identifier(table)?;
    let mut script = String::new();
    for (set, addresses) in updates {
        validate_nft_object_name(set)?;
        let _ = writeln!(script, "flush set inet {table} {set}");
        if addresses.is_empty() {
            continue;
        }
        let elements = addresses
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(script, "add element inet {table} {set} {{ {elements} }}");
    }
    Ok(script)
}

#[cfg(target_os = "linux")]
pub fn update_forwarded_device_address_sets(
    table: &str,
    updates: &std::collections::BTreeMap<String, std::collections::BTreeSet<IpAddr>>,
) -> Result<(), String> {
    if updates.is_empty() {
        return Ok(());
    }
    let script = render_forwarded_device_address_set_update_script(table, updates)?;
    use std::io::Write;
    let mut file = tempfile::NamedTempFile::new()
        .map_err(|e| format!("cannot create nftables set-update script: {e}"))?;
    file.write_all(script.as_bytes())
        .map_err(|e| format!("cannot write nftables set-update script: {e}"))?;
    let path = file.path().to_string_lossy().to_string();
    run_nft(&["-f", &path]).map(|_| ())
}

impl LinuxNftablesFirewall {
    pub fn apply_script(&mut self, script: &str) -> Result<(), String> {
        use std::io::Write;
        let mut file = tempfile::NamedTempFile::new()
            .map_err(|e| format!("cannot create nftables script: {e}"))?;
        file.write_all(script.as_bytes())
            .map_err(|e| format!("cannot write nftables script: {e}"))?;
        let path = file.path().to_string_lossy().to_string();
        run_nft(&["-f", &path])?;
        self.active = true;
        Ok(())
    }

    pub fn status(&self) -> FirewallStatus {
        FirewallStatus {
            active: self.active,
            backend: "linux-nftables".into(),
            detail: format!("own table inet {}", self.table),
        }
    }
}

impl FirewallBackend for LinuxNftablesFirewall {
    fn backend_name(&self) -> &'static str {
        "linux-nftables"
    }

    fn apply_rules(&mut self, rules: &[FirewallRule]) -> Result<(), String> {
        let script = render_nftables_script(&self.table, rules)?;
        self.apply_script(&script)
    }

    fn clear_all(&mut self) -> Result<(), String> {
        match run_nft(&["delete", "table", "inet", &self.table]) {
            Ok(_) => {
                self.active = false;
                Ok(())
            }
            Err(e) if e.contains("No such file") || e.contains("does not exist") => {
                self.active = false;
                Ok(())
            }
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_script_is_scoped_to_own_table() {
        let script = render_nftables_script(LINUX_NFT_TABLE, &[]).unwrap();
        assert!(script.contains("destroy table inet spacenetmon"));
        assert!(script.contains("table inet spacenetmon"));
        assert!(!script.contains("table inet filter"));
    }

    #[test]
    fn unowned_ruleset_display_removes_only_the_owned_table() {
        let input = "table inet filter {\n chain input {\n drop\n }\n}\n\ntable inet spacenetmon {\n chain output {\n accept\n }\n}\n\ntable ip nat {\n chain postrouting {\n masquerade\n }\n}\n";
        let stripped = strip_owned_table_from_ruleset(input, LINUX_NFT_TABLE);
        assert!(stripped.contains("table inet filter"));
        assert!(stripped.contains("table ip nat"));
        assert!(!stripped.contains("table inet spacenetmon"));
        assert!(!stripped.contains("chain output"));
        assert!(stripped.contains("masquerade"));
    }

    #[test]
    fn ip_cidr_protocol_and_port_rules_are_rendered() {
        let rule = FirewallRule {
            id: "1".into(),
            enabled: true,
            action: RuleAction::Block,
            direction: RuleDirection::Outbound,
            program: None,
            remote_host: Some("192.0.2.0/24".into()),
            remote_port: Some(443),
            protocol: Some("tcp".into()),
            ..Default::default()
        };
        let mark = block_rule_log_marks(std::slice::from_ref(&rule))["1"];
        let script = render_nftables_script(LINUX_NFT_TABLE, &[rule]).unwrap();
        assert!(script.contains(&format!(
            "ip daddr 192.0.2.0/24 meta l4proto tcp tcp dport 443 meta mark set {mark:#x} counter queue num 101"
        )));
    }

    #[test]
    fn block_log_marks_are_stable_across_rule_ordering() {
        let make = |id: &str| FirewallRule {
            id: id.into(),
            enabled: true,
            action: RuleAction::Block,
            direction: RuleDirection::Outbound,
            ..Default::default()
        };
        let first = make("first");
        let second = make("second");
        let forward = block_rule_log_marks(&[first.clone(), second.clone()]);
        let reverse = block_rule_log_marks(&[second, first]);
        assert_eq!(forward, reverse);
        assert_ne!(forward["first"], forward["second"]);
        assert!(forward.values().all(|mark| {
            (*mark >= FIREWALL_RULE_LOG_MARK_BASE)
                && (*mark < FIREWALL_RULE_LOG_MARK_BASE + FIREWALL_RULE_LOG_MARK_LIMIT as u32)
        }));
    }

    #[test]
    fn inbound_block_rules_use_the_inbound_logging_queue() {
        let rule = FirewallRule {
            id: "inbound-block".into(),
            enabled: true,
            action: RuleAction::Block,
            direction: RuleDirection::Inbound,
            remote_host: Some("192.0.2.0/24".into()),
            remote_port: Some(22),
            protocol: Some("tcp".into()),
            ..Default::default()
        };
        let mark = block_rule_log_marks(std::slice::from_ref(&rule))["inbound-block"];
        let script = render_nftables_script(LINUX_NFT_TABLE, &[rule]).unwrap();
        assert!(script.contains(&format!(
            "ip saddr 192.0.2.0/24 meta l4proto tcp tcp dport 22 meta mark set {mark:#x} counter queue num 102"
        )));
    }

    #[test]
    fn input_policies_are_rendered_inside_owned_chain() {
        let drop_script =
            render_nftables_script_with_policy(LINUX_NFT_TABLE, &[], FirewallInputPolicy::Drop)
                .unwrap();
        assert!(drop_script.contains("hook input priority filter; policy accept;"));
        assert!(drop_script.contains("counter queue num 102"));
        let reject_script =
            render_nftables_script_with_policy(LINUX_NFT_TABLE, &[], FirewallInputPolicy::Reject)
                .unwrap();
        assert!(reject_script.contains("hook input priority filter; policy accept;"));
        assert!(reject_script.contains("counter reject"));
    }

    #[test]
    fn inbound_service_presets_render_lan_ipv4_ipv6_and_port_ranges() {
        let mut services = snm_core::inbound_service_presets();
        for service in &mut services {
            if matches!(service.id.as_str(), "ssh" | "kde-connect" | "ping") {
                service.enabled = true;
            }
        }
        let script =
            render_nftables_script_full(LINUX_NFT_TABLE, &[], FirewallInputPolicy::Drop, &services)
                .unwrap();
        assert!(script.contains("tcp dport 22 counter accept"));
        assert!(script.contains("tcp dport 1714-1764 counter accept"));
        assert!(script.contains("udp dport 1714-1764 counter accept"));
        assert!(script.contains("meta l4proto icmp counter accept"));
        assert!(script.contains("meta l4proto ipv6-icmp counter accept"));
        assert!(script.contains("10.0.0.0/8"));
        assert!(script.contains("fc00::/7"));
    }

    #[test]
    fn applying_owned_table_in_namespace_leaves_other_tables_unchanged() {
        let probe = std::process::Command::new("unshare")
            .args(["-Urn", "true"])
            .status();
        if !probe.is_ok_and(|status| status.success()) {
            eprintln!("skipping nftables namespace test: user/network namespaces unavailable");
            return;
        }
        let mut services = snm_core::inbound_service_presets();
        services
            .iter_mut()
            .find(|service| service.id == "ssh")
            .unwrap()
            .enabled = true;
        let block_rule = FirewallRule {
            id: "exact-block".into(),
            enabled: true,
            action: RuleAction::Block,
            direction: RuleDirection::Both,
            remote_host: Some("192.0.2.0/24".into()),
            remote_port: Some(443),
            protocol: Some("tcp".into()),
            ..Default::default()
        };
        let rendered = render_nftables_script_full(
            LINUX_NFT_TABLE,
            &[block_rule],
            FirewallInputPolicy::Drop,
            &services,
        )
        .unwrap();
        assert!(rendered.contains("meta mark set 0x"));
        let baseline = "table inet filter {
  chain input {
    type filter hook input priority filter; policy accept;
  }
}
";
        let dir = tempfile::tempdir().unwrap();
        let rendered_path = dir.path().join("rendered.nft");
        let baseline_path = dir.path().join("baseline.nft");
        std::fs::write(&rendered_path, rendered).unwrap();
        std::fs::write(&baseline_path, baseline).unwrap();
        let script = format!(
            "nft -f '{}' && nft -f '{}' && nft list table inet filter",
            baseline_path.display(),
            rendered_path.display()
        );
        let output = std::process::Command::new("unshare")
            .args(["-Urn", "sh", "-c", &script])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "namespace nft command failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let filter = String::from_utf8_lossy(&output.stdout);
        assert!(filter.contains("table inet filter"));
        assert!(filter.contains("policy accept"));
        assert!(!filter.contains("spacenetmon"));
    }

    #[test]
    fn nft_json_counters_are_read_from_live_namespace_ruleset() {
        let probe = std::process::Command::new("unshare")
            .args(["-Urn", "true"])
            .status();
        if !probe.is_ok_and(|status| status.success()) {
            eprintln!(
                "skipping nftables counter namespace test: user/network namespaces unavailable"
            );
            return;
        }
        let rule = FirewallRule {
            id: "counter-live".into(),
            enabled: true,
            action: RuleAction::Allow,
            direction: RuleDirection::Outbound,
            remote_host: Some("192.0.2.10".into()),
            ..Default::default()
        };
        let rendered = render_nftables_script(LINUX_NFT_TABLE, &[rule]).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let rendered_path = dir.path().join("rendered.nft");
        std::fs::write(&rendered_path, rendered).unwrap();
        let script = format!(
            "nft -f '{}' && nft --json list table inet {LINUX_NFT_TABLE}",
            rendered_path.display()
        );
        let output = std::process::Command::new("unshare")
            .args(["-Urn", "sh", "-c", &script])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "namespace nft counter command failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let json = String::from_utf8_lossy(&output.stdout);
        let counters = parse_nftables_rule_counters(&json).unwrap();
        let tag = firewall_rule_counter_tag("counter-live");
        assert!(counters.contains_key(&tag), "missing counter tag in {json}");
    }

    #[test]
    fn essential_dns_upstreams_are_accepted_before_fallbacks() {
        let upstreams = vec![
            snm_core::EssentialDnsUpstream {
                address: std::net::SocketAddr::from(([1, 1, 1, 1], 853)),
                protocol: "tcp".into(),
            },
            snm_core::EssentialDnsUpstream {
                address: std::net::SocketAddr::from(([192, 168, 1, 1], 53)),
                protocol: "tcp_udp".into(),
            },
        ];
        let script = render_nftables_script_request(NftRenderRequest {
            table: LINUX_NFT_TABLE,
            input_policy: FirewallInputPolicy::AllowAll,
            prompt_fail_open: true,
            mode: FirewallMode::SilentDeny,
            essential_dns_upstreams: &upstreams,
            ..Default::default()
        })
        .unwrap();
        assert!(script.contains("ip daddr 1.1.1.1 tcp dport 853 counter accept"));
        assert!(script.contains("ip daddr 192.168.1.1 tcp dport 53 counter accept"));
        assert!(script.contains("ip daddr 192.168.1.1 udp dport 53 counter accept"));
        assert!(script.contains("udp sport 68 udp dport 67 counter accept"));
        assert!(script.contains("udp sport 546 udp dport 547 counter accept"));
        assert!(
            script.find("tcp dport 853").unwrap()
                < script
                    .find("ct state new meta mark set 0 counter queue num 101")
                    .unwrap()
        );
    }

    #[test]
    fn invalid_inbound_services_are_rejected() {
        let mut service = snm_core::inbound_service_presets()
            .into_iter()
            .find(|service| service.id == "ssh")
            .unwrap();
        service.enabled = true;
        service.ports[0] = snm_core::PortRange { start: 90, end: 22 };
        assert!(
            render_nftables_script_full(
                LINUX_NFT_TABLE,
                &[],
                FirewallInputPolicy::Drop,
                std::slice::from_ref(&service),
            )
            .is_err()
        );
        service.ports[0] = snm_core::PortRange::single(22);
        service.interface = Some("bad\"name".into());
        assert!(
            render_nftables_script_full(
                LINUX_NFT_TABLE,
                &[],
                FirewallInputPolicy::Drop,
                &[service],
            )
            .is_err()
        );
    }

    #[test]
    fn prompt_rules_render_to_the_bounded_userspace_queue() {
        let mut rule = FirewallRule {
            id: "ask".into(),
            enabled: true,
            action: RuleAction::Prompt,
            direction: RuleDirection::Outbound,
            program: None,
            remote_host: None,
            remote_port: None,
            protocol: None,
            ..Default::default()
        };
        let script = render_nftables_script(LINUX_NFT_TABLE, std::slice::from_ref(&rule)).unwrap();
        assert!(script.contains("ct state new"));
        assert!(script.contains("counter queue num 100 bypass"));
        let mark = block_rule_log_marks(std::slice::from_ref(&rule))["ask"];
        assert!(
            script.contains(&format!("meta mark set {mark:#x}")),
            "non-application Ask rules need exact prompt attribution marks:\n{script}"
        );
        rule.direction = RuleDirection::Inbound;
        assert!(render_nftables_script(LINUX_NFT_TABLE, &[rule]).is_err());
    }

    #[test]
    fn outbound_modes_render_fallback_behavior_and_verdicts_precede_prompts() {
        let ask = render_nftables_script_full_with_mode(
            LINUX_NFT_TABLE,
            &[],
            FirewallInputPolicy::AllowAll,
            &[],
            true,
            FirewallMode::Ask,
        )
        .unwrap();
        assert!(ask.contains("ct state new counter queue num 100 bypass"));
        let deny = render_nftables_script_full_with_mode(
            LINUX_NFT_TABLE,
            &[],
            FirewallInputPolicy::AllowAll,
            &[],
            true,
            FirewallMode::SilentDeny,
        )
        .unwrap();
        assert!(deny.contains("ct state new meta mark set 0 counter queue num 101"));

        let prompt = FirewallRule {
            id: "prompt".into(),
            enabled: true,
            action: RuleAction::Prompt,
            direction: RuleDirection::Outbound,
            ..Default::default()
        };
        let allow = FirewallRule {
            id: "allow".into(),
            enabled: true,
            action: RuleAction::Allow,
            direction: RuleDirection::Outbound,
            remote_host: Some("192.0.2.10".into()),
            protocol: Some("tcp".into()),
            remote_ports: vec![snm_core::PortRange::single(443)],
            ..Default::default()
        };
        let script = render_nftables_script(LINUX_NFT_TABLE, &[prompt, allow]).unwrap();
        let allow_pos = script.find("ip daddr 192.0.2.10").unwrap();
        let prompt_pos = script.find("counter queue num 100 bypass").unwrap();
        assert!(allow_pos < prompt_pos);
    }

    #[test]
    fn documented_destination_and_deny_precedence_is_rendered() {
        let make = |id: &str, host: Option<&str>, action: RuleAction| FirewallRule {
            id: id.into(),
            enabled: true,
            action,
            direction: RuleDirection::Outbound,
            remote_host: host.map(str::to_string),
            ..Default::default()
        };
        let rules = vec![
            make("broad-allow", None, RuleAction::Allow),
            make("domain", Some("*.example.com"), RuleAction::Allow),
            make("hostname", Some("www.example.com"), RuleAction::Allow),
            make("short-cidr", Some("192.0.2.0/24"), RuleAction::Allow),
            make("long-cidr", Some("192.0.2.0/28"), RuleAction::Allow),
            make("exact-ip", Some("192.0.2.10"), RuleAction::Allow),
            make("tie-allow", Some("198.51.100.10"), RuleAction::Allow),
            make("tie-block", Some("198.51.100.10"), RuleAction::Block),
        ];
        let mut answers = snm_core::DnsAnswerSnapshot::new();
        answers.insert(
            "www.example.com".into(),
            vec!["203.0.113.10".parse().unwrap()],
        );
        answers.insert(
            "api.example.com".into(),
            vec!["203.0.113.20".parse().unwrap()],
        );
        let script = render_nftables_script_request(NftRenderRequest {
            table: LINUX_NFT_TABLE,
            rules: &rules,
            input_policy: FirewallInputPolicy::AllowAll,
            prompt_fail_open: true,
            dns_answers: Some(&answers),
            ..Default::default()
        })
        .unwrap();
        let pos = |needle: &str| script.find(needle).unwrap_or(usize::MAX);
        assert!(pos("ip daddr 192.0.2.10") < pos("ip daddr 192.0.2.0/28"));
        assert!(pos("ip daddr 192.0.2.0/28") < pos("ip daddr 192.0.2.0/24"));
        assert!(pos("ip daddr 192.0.2.0/24") < pos("ip daddr 203.0.113.10"));
        assert!(pos("ip daddr 203.0.113.10") < pos("ip daddr 203.0.113.20"));
        assert!(pos("tie-block") == usize::MAX); // ids are not rendered into rules
        let tie_allow = pos("ip daddr 198.51.100.10 counter accept");
        let tie_block = pos("ip daddr 198.51.100.10 meta mark set");
        assert!(tie_block < tie_allow);
    }

    #[test]
    fn unobserved_hostnames_are_dormant_and_program_rules_use_the_userspace_queue() {
        let mut rule = FirewallRule {
            id: "1".into(),
            enabled: true,
            action: RuleAction::Block,
            direction: RuleDirection::Outbound,
            program: None,
            remote_host: Some("example.com".into()),
            remote_port: None,
            protocol: None,
            ..Default::default()
        };
        let dormant = render_nftables_script(LINUX_NFT_TABLE, std::slice::from_ref(&rule)).unwrap();
        assert!(!dormant.contains("queue num 101"));
        rule.remote_host = None;
        rule.program = Some("/usr/bin/test".into());
        rule.protocol = Some("tcp".into());
        let program_script =
            render_nftables_script(LINUX_NFT_TABLE, std::slice::from_ref(&rule)).unwrap();
        assert!(program_script.contains("ct state new"));
        assert!(program_script.contains("meta mark set"));
        assert!(program_script.contains("queue num 103"));
        rule.direction = RuleDirection::Both;
        assert!(render_nftables_script(LINUX_NFT_TABLE, std::slice::from_ref(&rule)).is_err());
    }

    #[test]
    fn program_scoped_reject_uses_the_userspace_queue_and_icmp_still_fails() {
        // The queue verdict is identical for every program-scoped action: the
        // daemon attributes the first packet and applies the verdict itself.
        // Reject additionally tears down the exact attributed socket through
        // inet_diag SOCK_DESTROY, so it needs no different kernel rule.
        let mut rule = FirewallRule {
            id: "program-reject".into(),
            enabled: true,
            action: RuleAction::Reject,
            direction: RuleDirection::Outbound,
            program: Some("/usr/bin/test".into()),
            protocol: Some("tcp".into()),
            ..Default::default()
        };
        let script = render_nftables_script(LINUX_NFT_TABLE, std::slice::from_ref(&rule)).unwrap();
        assert!(script.contains("queue num 103"));
        rule.protocol = Some("icmp".into());
        let error =
            render_nftables_script(LINUX_NFT_TABLE, std::slice::from_ref(&rule)).unwrap_err();
        assert!(error.contains("TCP or UDP"), "{error}");
    }

    #[test]
    fn lifetime_validation_allows_once_and_requires_program_scope_for_until_app_exits() {
        let mut rule = FirewallRule {
            id: "lifetime".into(),
            enabled: true,
            action: RuleAction::Block,
            direction: RuleDirection::Outbound,
            remote_host: Some("192.0.2.10".into()),
            protocol: Some("tcp".into()),
            lifetime: snm_core::RuleLifetime::Once,
            ..Default::default()
        };
        render_nftables_script(LINUX_NFT_TABLE, std::slice::from_ref(&rule))
            .expect("once rules are statelessly renderable and expire after attribution");

        rule.lifetime = snm_core::RuleLifetime::UntilAppExits;
        let error =
            render_nftables_script(LINUX_NFT_TABLE, std::slice::from_ref(&rule)).unwrap_err();
        assert!(error.contains("require an exact application"));
        rule.program = Some("/usr/bin/test".into());
        render_nftables_script(LINUX_NFT_TABLE, std::slice::from_ref(&rule))
            .expect("program-scoped until-app-exits rules must render");
    }

    #[test]
    fn dns_observed_hostnames_expand_exactly_and_wildcards_include_subdomains() {
        let mut answers = snm_core::DnsAnswerSnapshot::new();
        answers.insert(
            "www.example.com".into(),
            vec![std::net::IpAddr::from([192, 0, 2, 10])],
        );
        answers.insert(
            "api.example.com".into(),
            vec![std::net::IpAddr::from([192, 0, 2, 11])],
        );
        let mut rule = FirewallRule {
            id: "host".into(),
            enabled: true,
            action: RuleAction::Block,
            direction: RuleDirection::Outbound,
            remote_host: Some("www.example.com".into()),
            ..Default::default()
        };
        let exact = render_nftables_script_request(NftRenderRequest {
            table: LINUX_NFT_TABLE,
            rules: std::slice::from_ref(&rule),
            input_policy: FirewallInputPolicy::AllowAll,
            prompt_fail_open: true,
            dns_answers: Some(&answers),
            ..Default::default()
        })
        .unwrap();
        assert!(exact.contains("ip daddr 192.0.2.10"));
        assert!(!exact.contains("ip daddr 192.0.2.11"));
        rule.remote_host = Some("*.example.com".into());
        let wildcard = render_nftables_script_request(NftRenderRequest {
            table: LINUX_NFT_TABLE,
            rules: &[rule],
            input_policy: FirewallInputPolicy::AllowAll,
            prompt_fail_open: true,
            dns_answers: Some(&answers),
            ..Default::default()
        })
        .unwrap();
        assert!(wildcard.contains("ip daddr 192.0.2.10"));
        assert!(wildcard.contains("ip daddr 192.0.2.11"));
    }
    #[test]
    fn reject_port_sets_interfaces_and_high_priority_are_rendered() {
        let normal = FirewallRule {
            id: "normal".into(),
            enabled: true,
            action: RuleAction::Block,
            direction: RuleDirection::Outbound,
            remote_host: Some("192.0.2.0/24".into()),
            protocol: Some("tcp".into()),
            ..Default::default()
        };
        let high = FirewallRule {
            id: "high".into(),
            enabled: true,
            action: RuleAction::Reject,
            direction: RuleDirection::Outbound,
            remote_host: Some("192.0.2.10".into()),
            remote_ports: vec![
                snm_core::PortRange::single(443),
                snm_core::PortRange {
                    start: 8000,
                    end: 8010,
                },
            ],
            protocol: Some("tcp".into()),
            interface: Some("wlp2s0".into()),
            priority: RulePriority::High,
            ..Default::default()
        };
        let script = render_nftables_script(LINUX_NFT_TABLE, &[normal, high]).unwrap();
        let high_pos = script
            .find("oifname \"wlp2s0\" ip daddr 192.0.2.10")
            .unwrap();
        let normal_pos = script.find("ip daddr 192.0.2.0/24").unwrap();
        assert!(high_pos < normal_pos);
        assert!(script.contains("tcp dport { 443, 8000-8010 } counter reject"));
    }

    #[test]
    fn invalid_rule_port_ranges_are_rejected() {
        let rule = FirewallRule {
            id: "bad-ports".into(),
            enabled: true,
            action: RuleAction::Block,
            direction: RuleDirection::Outbound,
            remote_ports: vec![snm_core::PortRange { start: 90, end: 80 }],
            protocol: Some("tcp".into()),
            ..Default::default()
        };
        assert!(render_nftables_script(LINUX_NFT_TABLE, &[rule]).is_err());
    }

    #[test]
    fn outbound_numeric_user_scope_renders_owner_match() {
        let outbound = FirewallRule {
            id: "owner".into(),
            enabled: true,
            action: RuleAction::Block,
            direction: RuleDirection::Outbound,
            user: Some("0".into()),
            ..Default::default()
        };
        let script =
            render_nftables_script(LINUX_NFT_TABLE, std::slice::from_ref(&outbound)).unwrap();
        assert!(script.contains("meta skuid 0"));
        let inbound = FirewallRule {
            direction: RuleDirection::Inbound,
            ..outbound
        };
        assert!(render_nftables_script(LINUX_NFT_TABLE, &[inbound]).is_err());
    }
    #[test]
    fn forwarding_zones_render_locked_established_icmpv6_and_default_policy() {
        let forwarding = FirewallForwardingConfig {
            enabled: true,
            policy: ForwardingPolicy::Drop,
            zones: vec![snm_core::ForwardingZone {
                id: "lan".into(),
                name: "LAN".into(),
                enabled: true,
                interfaces: vec!["eth0".into(), "wlan0".into()],
                note: String::new(),
            }],
            device_rules: Vec::new(),
        };
        let script = render_nftables_script_request(NftRenderRequest {
            table: LINUX_NFT_TABLE,
            input_policy: FirewallInputPolicy::AllowAll,
            prompt_fail_open: true,
            forwarding: Some(&forwarding),
            ..Default::default()
        })
        .unwrap();
        assert!(script.contains("chain forward"));
        assert!(script.contains("type filter hook forward priority filter - 1"));
        assert!(script.contains("ct state established,related accept"));
        assert!(script.contains("meta l4proto ipv6-icmp accept"));
        assert!(script.contains("iifname { \"eth0\", \"wlan0\" } counter"));
        assert!(script.contains("oifname { \"eth0\", \"wlan0\" } counter"));
        assert!(script.contains("counter drop"));

        forwarding.validate().unwrap();
        let empty = FirewallForwardingConfig {
            zones: vec![snm_core::ForwardingZone {
                id: "empty".into(),
                name: "Empty".into(),
                enabled: true,
                interfaces: vec![],
                note: String::new(),
            }],
            ..Default::default()
        };
        assert!(
            render_nftables_script_request(NftRenderRequest {
                table: LINUX_NFT_TABLE,
                input_policy: FirewallInputPolicy::AllowAll,
                prompt_fail_open: true,
                forwarding: Some(&empty),
                ..Default::default()
            })
            .is_err()
        );
    }

    #[test]
    fn forwarding_accounting_renders_bounded_dynamic_sets_and_named_zone_counters() {
        let forwarding = FirewallForwardingConfig {
            enabled: true,
            policy: ForwardingPolicy::Accept,
            zones: vec![snm_core::ForwardingZone {
                id: "lan".into(),
                name: "LAN".into(),
                enabled: true,
                interfaces: vec!["eth0".into()],
                note: String::new(),
            }],
            device_rules: Vec::new(),
        };
        let script = render_nftables_script_request(NftRenderRequest {
            table: LINUX_NFT_TABLE,
            input_policy: FirewallInputPolicy::AllowAll,
            prompt_fail_open: true,
            forwarding: Some(&forwarding),
            ..Default::default()
        })
        .unwrap();
        assert!(script.contains(&format!(
            "set {FORWARDING_TALKER_SET_IPV4} {{\n    type ipv4_addr\n    size {FORWARDING_TALKER_SET_LIMIT_PER_FAMILY}\n    flags dynamic,timeout\n    timeout {FORWARDING_TALKER_IDLE_TIMEOUT_SECONDS}s\n    counter"
        )));
        assert!(script.contains(&format!(
            "set {FORWARDING_TALKER_SET_IPV6} {{\n    type ipv6_addr"
        )));
        assert!(script.contains(&format!(
            "iifname \"eth0\" ip saddr != 0.0.0.0 update @{FORWARDING_TALKER_SET_IPV4} {{ ip saddr counter }}"
        )));
        assert!(script.contains(&format!(
            "oifname \"eth0\" ip daddr != 0.0.0.0 update @{FORWARDING_TALKER_SET_IPV4} {{ ip daddr counter }}"
        )));
        assert!(script.contains(&format!(
            "iifname \"eth0\" ip6 saddr != :: update @{FORWARDING_TALKER_SET_IPV6} {{ ip6 saddr counter }}"
        )));
        assert!(script.contains(&format!(
            "oifname \"eth0\" ip6 daddr != :: update @{FORWARDING_TALKER_SET_IPV6} {{ ip6 daddr counter }}"
        )));
        let ingress_comment = forwarding_zone_counter_comment("lan", true);
        let egress_comment = forwarding_zone_counter_comment("lan", false);
        assert!(script.contains(&format!(
            "iifname \"eth0\" counter comment \"{ingress_comment}\""
        )));
        assert!(script.contains(&format!(
            "oifname \"eth0\" counter comment \"{egress_comment}\""
        )));
        let forward_start = script.find("  chain forward {").unwrap();
        let forward_script = &script[forward_start..];
        let talker_pos = forward_script
            .find(&format!("update @{FORWARDING_TALKER_SET_IPV4}"))
            .unwrap();
        let zone_pos = forward_script.find(&ingress_comment).unwrap();
        let established_pos = forward_script
            .find("ct state established,related accept")
            .unwrap();
        assert!(
            talker_pos < zone_pos && zone_pos < established_pos,
            "accounting must run before the forward chain established/related accept so volume counters include established flows:\n{script}"
        );
    }

    #[test]
    fn forwarding_counter_parsers_read_zone_packets_bytes_and_talker_elements() {
        let forwarding = FirewallForwardingConfig {
            enabled: true,
            policy: ForwardingPolicy::Accept,
            zones: vec![snm_core::ForwardingZone {
                id: "lan".into(),
                name: "LAN".into(),
                enabled: true,
                interfaces: vec!["eth0".into()],
                note: String::new(),
            }],
            device_rules: Vec::new(),
        };
        let ingress = forwarding_zone_counter_comment("lan", true);
        let egress = forwarding_zone_counter_comment("lan", false);
        let chain_json = format!(
            r#"{{"nftables":[{{"rule":{{"family":"inet","table":"spacenetmon","chain":"forward","handle":1,"comment":"{ingress}","expr":[{{"counter":{{"packets":11,"bytes":1100}}}}]}}}},{{"rule":{{"family":"inet","table":"spacenetmon","chain":"forward","handle":2,"comment":"{egress}","expr":[{{"counter":{{"packets":13,"bytes":1300}}}}]}}}}]}}"#
        );
        let zones = parse_nftables_forwarding_zone_counters(&chain_json, &forwarding).unwrap();
        assert_eq!(zones.len(), 1);
        assert_eq!(zones[0].zone_id, "lan");
        assert_eq!(zones[0].ingress_packets, 11);
        assert_eq!(zones[0].ingress_bytes, 1100);
        assert_eq!(zones[0].egress_packets, 13);
        assert_eq!(zones[0].egress_bytes, 1300);

        let set_json = r#"{"nftables":[{"set":{"family":"inet","name":"snm_forward_talkers_ipv4","table":"spacenetmon","type":"ipv4_addr","handle":2,"size":1024,"flags":["timeout","dynamic"],"timeout":900,"elem":[{"elem":{"val":"192.0.2.10","expires":879,"counter":{"packets":7,"bytes":700}}},{"elem":{"val":"192.0.2.11","expires":880,"counter":{"packets":3,"bytes":1200}}}],"stmt":[{"counter":null}]}}]}"#;
        let (rows, size, count) = parse_nftables_talker_set(set_json, "IPv4").unwrap();
        assert_eq!(size, 1024);
        assert_eq!(count, 2);
        assert_eq!(rows[0].address, "192.0.2.10");
        assert_eq!(rows[0].family, "IPv4");
        assert_eq!(rows[0].packets, 7);
        assert_eq!(rows[0].bytes, 700);
        assert_eq!(rows[0].expires_seconds, 879);
        assert_eq!(rows[1].bytes, 1200);
    }

    #[test]
    fn external_nftables_inventory_detects_virtualization_rules_and_forward_flowtable() {
        let input = r#"table inet offload {
	flowtable fastpath {
		hook ingress priority filter
		devices = { eth0, eth1 }
		counter
	}
	chain forward {
		type filter hook forward priority filter; policy accept;
		ct state established,related flow add @fastpath accept
	}
}
table inet docker {
	chain DOCKER-USER {
		type filter hook forward priority filter - 1; policy accept;
		iifname "docker0" counter accept
	}
}
table ip nat {
	chain POSTROUTING {
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr 172.17.0.0/16 oifname != "docker0" masquerade
	}
	chain DOCKER {
		iifname "docker0" counter return
	}
	chain KUBE-POSTROUTING {
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr 10.244.0.0/16 masquerade
	}
}
table inet libvirt {
	chain LIBVIRT_FWD {
		type filter hook forward priority filter; policy accept;
		iifname "virbr0" counter accept
	}
}
table inet lxd {
	chain lxd-forward {
		type filter hook forward priority filter; policy accept;
		iifname "lxdbr0" counter accept
	}
}
table inet netavark {
	chain NETAVARK_FORWARD {
		type filter hook forward priority filter; policy accept;
		iifname "podman0" counter accept
	}
	chain NETAVARK_POSTROUTING {
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr 10.88.0.0/16 masquerade
	}
}
table inet firewalld {
	chain filter_FORWARD {
		type filter hook forward priority filter + 10; policy accept;
		iifname "virbr1" counter accept
	}
}
table ip filter {
	chain ufw-user-forward {
		iifname "lxdbr1" counter accept
	}
}
"#;
        let report = analyze_unowned_nftables_ruleset(input);
        for implementation in [
            "Docker",
            "libvirt",
            "LXD",
            "Podman",
            "Kubernetes/container CNI",
            "firewalld",
            "ufw",
        ] {
            assert!(
                report
                    .objects
                    .iter()
                    .any(|object| object.implementation == implementation),
                "missing {implementation} inventory object: {report:?}"
            );
        }
        assert!(
            report
                .objects
                .iter()
                .any(|object| object.implementation == "Docker" && object.kind == "NAT chain")
        );
        for (implementation, interface) in [
            ("Docker", "docker0"),
            ("libvirt", "virbr0"),
            ("LXD", "lxdbr0"),
            ("Podman", "podman0"),
        ] {
            assert!(
                report.objects.iter().any(|object| {
                    object.implementation == implementation && object.detail.contains(interface)
                }),
                "missing virtual-interface evidence {interface} for {implementation}: {report:?}"
            );
        }
        assert_eq!(report.flowtables.len(), 1);
        let flowtable = &report.flowtables[0];
        assert_eq!(flowtable.name, "fastpath");
        assert_eq!(flowtable.devices, vec!["eth0", "eth1"]);
        assert_eq!(
            flowtable.forward_chains,
            vec!["inet offload chain forward".to_string()]
        );
        assert!(
            report
                .objects
                .iter()
                .any(|object| object.kind == "flowtable offload")
        );
    }

    #[test]
    fn forwarding_accounting_objects_are_accepted_in_live_namespace() {
        let probe = std::process::Command::new("unshare")
            .args(["-Urn", "true"])
            .status();
        if !probe.is_ok_and(|status| status.success()) {
            eprintln!(
                "skipping forwarding accounting namespace test: user/network namespaces unavailable"
            );
            return;
        }
        if std::process::Command::new("ping").output().is_err() {
            eprintln!("skipping forwarding accounting namespace test: ping is unavailable");
            return;
        }
        let forwarding = FirewallForwardingConfig {
            enabled: true,
            policy: ForwardingPolicy::Accept,
            zones: vec![snm_core::ForwardingZone {
                id: "lan".into(),
                name: "LAN".into(),
                enabled: true,
                interfaces: vec!["veth-rcli".into()],
                note: String::new(),
            }],
            device_rules: Vec::new(),
        };
        let rendered = render_nftables_script_request(NftRenderRequest {
            table: LINUX_NFT_TABLE,
            input_policy: FirewallInputPolicy::AllowAll,
            prompt_fail_open: true,
            forwarding: Some(&forwarding),
            ..Default::default()
        })
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let rendered_path = dir.path().join("forwarding.nft");
        std::fs::write(&rendered_path, rendered).unwrap();
        // Build a tiny client/router/server topology inside the disposable
        // network namespace and send real IPv4+IPv6 ping traffic through the
        // router. Besides proving the rendered objects are accepted, this
        // proves the packet path itself populates the dynamic per-device sets
        // and the named per-zone counters used by the daemon.
        let script = format!(
            r#"set -eu
ip link set lo up
unshare -n sleep 20 & C=$!
unshare -n sleep 20 & S=$!
trap 'kill "$C" "$S" 2>/dev/null || true' EXIT
parent_ns=$(readlink /proc/self/ns/net)
i=0
while [ "$i" -lt 100 ]; do
    client_ns=$(readlink "/proc/$C/ns/net" 2>/dev/null || echo missing)
    server_ns=$(readlink "/proc/$S/ns/net" 2>/dev/null || echo missing)
    if [ "$client_ns" != "$parent_ns" ] && [ "$server_ns" != "$parent_ns" ]; then
        break
    fi
    sleep 0.02
    i=$((i + 1))
done
ip link add veth-rcli type veth peer name veth-cli
ip link add veth-rsrv type veth peer name veth-srv
ip link set veth-cli netns "$C"
ip link set veth-srv netns "$S"
ip addr add 192.0.2.1/24 dev veth-rcli
ip addr add 203.0.113.1/24 dev veth-rsrv
ip -6 addr add 2001:db8:1::1/64 dev veth-rcli nodad
ip -6 addr add 2001:db8:2::1/64 dev veth-rsrv nodad
ip link set veth-rcli up
ip link set veth-rsrv up
echo 1 >/proc/sys/net/ipv4/ip_forward
echo 1 >/proc/sys/net/ipv6/conf/all/forwarding
nsenter -t "$C" -n ip link set lo up
nsenter -t "$C" -n ip addr add 192.0.2.10/24 dev veth-cli
nsenter -t "$C" -n ip -6 addr add 2001:db8:1::10/64 dev veth-cli nodad
nsenter -t "$C" -n ip link set veth-cli up
nsenter -t "$C" -n ip route add default via 192.0.2.1
nsenter -t "$C" -n ip -6 route add default via 2001:db8:1::1
nsenter -t "$S" -n ip link set lo up
nsenter -t "$S" -n ip addr add 203.0.113.20/24 dev veth-srv
nsenter -t "$S" -n ip -6 addr add 2001:db8:2::20/64 dev veth-srv nodad
nsenter -t "$S" -n ip link set veth-srv up
nsenter -t "$S" -n ip route add default via 203.0.113.1
nsenter -t "$S" -n ip -6 route add default via 2001:db8:2::1
nft -f "$1"
sleep 0.1
nsenter -t "$C" -n ping -c 2 -W 1 203.0.113.20 >/dev/null
nsenter -t "$C" -n ping -6 -c 2 -W 1 2001:db8:2::20 >/dev/null
printf '%s\n' CHAIN
nft --json list chain inet {LINUX_NFT_TABLE} forward
printf '%s\n' SET4
nft --json list set inet {LINUX_NFT_TABLE} {FORWARDING_TALKER_SET_IPV4}
printf '%s\n' SET6
nft --json list set inet {LINUX_NFT_TABLE} {FORWARDING_TALKER_SET_IPV6}
"#
        );
        let output = std::process::Command::new("unshare")
            .args(["-Urn", "sh", "-c", &script, "sh"])
            .arg(&rendered_path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "namespace forwarding accounting command failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        let mut parts = stdout.split("SET4\n");
        let chain_part = parts.next().unwrap_or_default().replace("CHAIN\n", "");
        let rest = parts.next().expect("SET4 marker");
        let mut parts = rest.split("SET6\n");
        let set4_json = parts.next().unwrap_or_default();
        let set6_json = parts.next().unwrap_or_default();
        let zones = parse_nftables_forwarding_zone_counters(&chain_part, &forwarding).unwrap();
        assert_eq!(zones.len(), 1, "zone counter not parsed from {stdout}");
        assert!(
            zones[0].ingress_packets > 0 && zones[0].ingress_bytes > 0,
            "forwarded client packets did not increment the ingress zone counter: {stdout}"
        );
        assert!(
            zones[0].egress_packets > 0 && zones[0].egress_bytes > 0,
            "forwarded replies did not increment the egress zone counter: {stdout}"
        );
        let (v4, size4, count4) = parse_nftables_talker_set(set4_json, "IPv4").unwrap();
        let (v6, _, count6) = parse_nftables_talker_set(set6_json, "IPv6").unwrap();
        assert_eq!(size4, FORWARDING_TALKER_SET_LIMIT_PER_FAMILY);
        assert_eq!(
            count4, 1,
            "IPv4 forwarding did not populate the dynamic set"
        );
        assert_eq!(
            count6, 1,
            "IPv6 forwarding did not populate the dynamic set"
        );
        assert_eq!(v4[0].address, "192.0.2.10");
        assert!(v4[0].packets > 0 && v4[0].bytes > 0);
        assert!(v4[0].expires_seconds > 0);
        assert_eq!(v6[0].address, "2001:db8:1::10");
        assert!(v6[0].packets > 0 && v6[0].bytes > 0);
    }

    #[test]
    fn rendered_rule_lines_have_stable_counter_comments() {
        let rule = FirewallRule {
            id: "counter-test".into(),
            enabled: true,
            action: RuleAction::Allow,
            direction: RuleDirection::Outbound,
            remote_host: Some("192.0.2.10".into()),
            ..Default::default()
        };
        let script = render_nftables_script(LINUX_NFT_TABLE, &[rule]).unwrap();
        let tag = firewall_rule_counter_tag("counter-test");
        assert!(
            script.contains(&format!(
                "counter accept comment \"{FIREWALL_RULE_COUNTER_COMMENT_PREFIX}{tag}\""
            )),
            "rendered rule should carry a stable counter comment: {script}"
        );
    }

    #[test]
    fn parses_json_rule_counter_packets_and_aggregates_expanded_rules() {
        let tag = firewall_rule_counter_tag("counter-test");
        let comment = format!("{FIREWALL_RULE_COUNTER_COMMENT_PREFIX}{tag}");
        let json = format!(
            r#"{{"nftables":[
                {{"metainfo":{{"version":"1.0.9"}}}},
                {{"rule":{{"family":"inet","table":"spacenetmon","chain":"output","handle":10,"expr":[{{"counter":{{"packets":2,"bytes":120}}}},{{"accept":null}}],"comment":"{comment}"}}}},
                {{"rule":{{"family":"inet","table":"spacenetmon","chain":"input","handle":11,"expr":[{{"counter":{{"packets":7,"bytes":500}}}},{{"drop":null}}],"comment":"{comment}"}}}},
                {{"rule":{{"family":"inet","table":"spacenetmon","chain":"output","handle":12,"expr":[{{"counter":{{"packets":99,"bytes":900}}}},{{"accept":null}}],"comment":"unrelated"}}}}
            ]}}"#
        );
        let counters = parse_nftables_rule_counters(&json).unwrap();
        assert_eq!(counters.get(&tag), Some(&9));
        assert_eq!(counters.len(), 1);
    }

    #[test]
    fn numeric_threat_indicators_render_as_bounded_sets_with_exception_precedence() {
        let threat = ThreatFirewallConfig {
            enabled: true,
            revision: 7,
            ips: vec![
                "192.0.2.10".into(),
                "198.51.100.7".into(),
                "2001:db8::10".into(),
            ],
            cidrs: vec![
                "198.51.100.0/24".into(),
                "192.0.2.30".into(),
                "2001:db8:1::/48".into(),
                "2001:db8::30".into(),
            ],
            ipports: vec!["192.0.2.20:443".into(), "[2001:db8::20]:8443".into()],
            domains: Vec::new(),
            domain_indicators: 3,
            forward_exceptions: Vec::new(),
        };
        let rule = FirewallRule {
            id: "ordinary".into(),
            enabled: true,
            action: RuleAction::Allow,
            direction: RuleDirection::Outbound,
            ..Default::default()
        };
        let high_exception = FirewallRule {
            id: "high-exception".into(),
            enabled: true,
            action: RuleAction::Allow,
            direction: RuleDirection::Outbound,
            priority: RulePriority::High,
            ..Default::default()
        };
        let script = render_nftables_script_request(NftRenderRequest {
            table: LINUX_NFT_TABLE,
            rules: &[rule, high_exception],
            input_policy: FirewallInputPolicy::AllowAll,
            prompt_fail_open: true,
            threat: Some(&threat),
            ..Default::default()
        })
        .unwrap();
        assert!(script.contains("set snm_threat_ipv4"));
        assert!(script.contains("type ipv4_addr\n"));
        assert!(script.contains("192.0.2.10"));
        assert!(script.contains("198.51.100.0/24"));
        assert!(script.contains("192.0.2.30"));
        assert!(script.contains("set snm_threat_ipv6"));
        assert!(script.contains("2001:db8::10"));
        assert!(script.contains("2001:db8:1::/48"));
        assert!(script.contains("2001:db8::30"));
        assert!(script.contains("type ipv4_addr . inet_service"));
        assert!(script.contains("192.0.2.20 . 443"));
        assert!(script.contains("type ipv6_addr . inet_service"));
        assert!(script.contains("2001:db8::20 . 8443"));
        // Threat drops queue to the bounded per-direction attribution
        // workers; with no listener bound the kernel drops queued packets,
        // so enforcement stays fail-closed.
        assert!(script.contains(&format!(
            "ip daddr @snm_threat_ipv4 counter queue num {THREAT_OUTPUT_QUEUE_NUM}"
        )));
        assert!(script.contains(&format!(
            "ip6 daddr @snm_threat_ipv6 counter queue num {THREAT_OUTPUT_QUEUE_NUM}"
        )));
        assert!(script.contains(&format!(
            "meta l4proto tcp ip daddr . tcp dport @snm_threat_ipv4_port counter queue num {THREAT_OUTPUT_QUEUE_NUM}"
        )));
        assert!(script.contains(&format!(
            "meta l4proto udp ip6 daddr . udp dport @snm_threat_ipv6_port counter queue num {THREAT_OUTPUT_QUEUE_NUM}"
        )));
        assert!(script.contains(&format!(
            "ip saddr @snm_threat_ipv4 counter queue num {THREAT_INPUT_QUEUE_NUM}"
        )));
        assert!(script.contains(&format!(
            "ip6 saddr @snm_threat_ipv6 counter queue num {THREAT_INPUT_QUEUE_NUM}"
        )));
        assert!(script.contains(&format!(
            "tcp sport @snm_threat_ipv4_port counter queue num {THREAT_INPUT_QUEUE_NUM}"
        )));
        assert!(!script.contains("@snm_threat_ipv4 counter drop"));
        let threat_pos = script.find("ip daddr @snm_threat_ipv4").unwrap();
        let user_pos = script
            .find(&firewall_rule_counter_tag("ordinary"))
            .expect("ordinary user rule should be rendered");
        assert!(
            threat_pos < user_pos,
            "threat drop should precede ordinary user rules"
        );
        let high_pos = script
            .find(&firewall_rule_counter_tag("high-exception"))
            .expect("high-priority user exception should be rendered");
        assert!(
            high_pos < threat_pos,
            "high-priority user exceptions should precede threat drops"
        );

        let disabled = ThreatFirewallConfig {
            enabled: false,
            ..threat
        };
        let script = render_nftables_script_request(NftRenderRequest {
            table: LINUX_NFT_TABLE,
            input_policy: FirewallInputPolicy::AllowAll,
            prompt_fail_open: true,
            threat: Some(&disabled),
            ..Default::default()
        })
        .unwrap();
        assert!(!script.contains("snm_threat_ipv4"));
    }

    #[test]
    fn numeric_threat_indicators_are_enforced_in_forward_chain_without_host_exceptions() {
        let threat = ThreatFirewallConfig {
            enabled: true,
            revision: 8,
            ips: vec!["192.0.2.10".into(), "2001:db8::10".into()],
            ipports: vec!["192.0.2.20:443".into()],
            ..Default::default()
        };
        let render = |forwarding: &FirewallForwardingConfig| {
            render_nftables_script_request(NftRenderRequest {
                table: LINUX_NFT_TABLE,
                input_policy: FirewallInputPolicy::AllowAll,
                prompt_fail_open: true,
                forwarding: Some(forwarding),
                threat: Some(&threat),
                ..Default::default()
            })
            .unwrap()
        };
        fn chain_section<'a>(script: &'a str, name: &str) -> &'a str {
            let start = script
                .find(&format!("  chain {name} {{"))
                .unwrap_or_else(|| panic!("chain {name}"));
            let rest = &script[start..];
            let end = rest.find("\n  }\n").expect("chain end") + "\n  }\n".len();
            &rest[..end]
        }

        // Routed threat enforcement does not depend on enabling the separate
        // forwarding accounting/policy feature, but that feature's terminal
        // policy must not become active merely because threat sets exist.
        let script = render(&FirewallForwardingConfig::default());
        let forward = chain_section(&script, "forward");
        assert!(forward.contains("counter jump snm_threat_forward"));
        let threat_forward = chain_section(&script, "snm_threat_forward");
        assert!(threat_forward.contains(&format!(
            "ip daddr @snm_threat_ipv4 counter queue num {THREAT_FORWARD_QUEUE_NUM}"
        )));
        assert!(threat_forward.contains(&format!(
            "ip6 daddr @snm_threat_ipv6 counter queue num {THREAT_FORWARD_QUEUE_NUM}"
        )));
        assert!(threat_forward.contains(&format!(
            "tcp dport @snm_threat_ipv4_port counter queue num {THREAT_FORWARD_QUEUE_NUM}"
        )));
        assert!(!forward.lines().any(|line| line == "    counter drop"));
        assert!(!forward.lines().any(|line| line == "    counter reject"));
        assert!(!threat_forward.lines().any(|line| line.contains("return")));

        let forwarding = FirewallForwardingConfig {
            enabled: true,
            policy: ForwardingPolicy::Drop,
            zones: vec![snm_core::ForwardingZone {
                id: "lan".into(),
                name: "LAN".into(),
                enabled: true,
                interfaces: vec!["eth0".into()],
                note: String::new(),
            }],
            device_rules: Vec::new(),
        };
        let script = render(&forwarding);
        let forward = chain_section(&script, "forward");
        let zone_pos = forward.find("iifname \"eth0\" counter").unwrap();
        let threat_pos = forward.find("counter jump snm_threat_forward").unwrap();
        let icmp_pos = forward.find("meta l4proto ipv6-icmp accept").unwrap();
        let policy_byte_pos = forward.find("\n    counter drop\n").unwrap();
        assert!(zone_pos < threat_pos);
        assert!(threat_pos < icmp_pos);
        assert!(icmp_pos < policy_byte_pos);
    }

    #[test]
    fn routed_threat_forward_exceptions_return_before_drops_and_keep_the_policy_tail() {
        let threat = ThreatFirewallConfig {
            enabled: true,
            revision: 9,
            ips: vec!["203.0.113.20".into()],
            ipports: vec!["203.0.113.30:443".into()],
            forward_exceptions: vec![
                "192.0.2.10".into(),
                "10.9.0.0/16 | if=lan0".into(),
                "2001:db8:9::/48 | if=uplink | mac=02:00:00:00:00:09".into(),
                "198.51.100.0/24 | mac=02:00:00:00:00:08".into(),
            ],
            ..Default::default()
        };
        let forwarding = FirewallForwardingConfig {
            enabled: true,
            policy: ForwardingPolicy::Drop,
            zones: vec![snm_core::ForwardingZone {
                id: "lan".into(),
                name: "LAN".into(),
                enabled: true,
                interfaces: vec!["eth0".into()],
                note: String::new(),
            }],
            device_rules: Vec::new(),
        };
        let script = render_nftables_script_request(NftRenderRequest {
            table: LINUX_NFT_TABLE,
            input_policy: FirewallInputPolicy::AllowAll,
            prompt_fail_open: true,
            forwarding: Some(&forwarding),
            threat: Some(&threat),
            ..Default::default()
        })
        .unwrap();
        let start = script
            .find("  chain snm_threat_forward {")
            .expect("threat forward chain");
        let rest = &script[start..];
        let end = rest.find("\n  }\n").expect("chain end") + "\n  }\n".len();
        let chain = &rest[..end];
        // Exception `return` rules resume the forward base chain after the
        // jump, so they skip only the threat drops and never bypass the
        // configured forwarding Drop policy tail.
        let last_exception = chain
            .rfind("counter return")
            .expect("at least one routed exception");
        let first_drop = chain
            .find(&format!("queue num {THREAT_FORWARD_QUEUE_NUM}"))
            .expect("threat forward drop");
        assert!(last_exception < first_drop);
        for expected in [
            "    ip saddr 192.0.2.10 counter return",
            "    meta iifname \"lan0\" ip saddr 10.9.0.0/16 counter return",
            "    meta iifname \"uplink\" ether saddr 02:00:00:00:00:09 ip6 saddr 2001:db8:9::/48 counter return",
            "    ether saddr 02:00:00:00:00:08 ip saddr 198.51.100.0/24 counter return",
        ] {
            assert!(chain.contains(expected), "missing {expected:?}:\n{chain}");
        }
        assert!(!chain.contains("accept"));
        assert!(!chain.contains(" drop\n"));

        // Local outbound/inbound threat enforcement is unaffected by routed
        // exceptions: no exception addresses appear outside the jumped chain.
        let output_start = script.find("  chain output {").expect("output chain");
        let output_rest = &script[output_start..];
        let output_end = output_rest.find("\n  }\n").expect("output chain end") + "\n  }\n".len();
        let output = &output_rest[..output_end];
        assert!(output.contains(&format!(
            "ip daddr @snm_threat_ipv4 counter queue num {THREAT_OUTPUT_QUEUE_NUM}"
        )));
        assert!(!output.contains("192.0.2.10"));
        assert!(!output.contains("counter return"));

        // Invalid exception entries are rejected at render validation.
        let invalid = ThreatFirewallConfig {
            forward_exceptions: vec!["192.0.2.10/24".into()],
            ..threat
        };
        assert!(
            render_nftables_script_request(NftRenderRequest {
                table: LINUX_NFT_TABLE,
                input_policy: FirewallInputPolicy::AllowAll,
                prompt_fail_open: true,
                forwarding: Some(&forwarding),
                threat: Some(&invalid),
                ..Default::default()
            })
            .is_err()
        );
    }

    #[test]
    fn malformed_or_oversized_threat_snapshots_are_rejected() {
        let mut malformed = ThreatFirewallConfig {
            enabled: true,
            ipports: vec!["2001:db8::1:443".into()],
            ..Default::default()
        };
        assert!(
            render_nftables_script_request(NftRenderRequest {
                table: LINUX_NFT_TABLE,
                input_policy: FirewallInputPolicy::AllowAll,
                prompt_fail_open: true,
                threat: Some(&malformed),
                ..Default::default()
            })
            .is_err()
        );
        malformed.ipports.clear();
        malformed.ips = vec!["192.0.2.1".into(); snm_core::MAX_THREAT_FIREWALL_INDICATORS + 1];
        assert!(malformed.validate().is_err());
    }

    fn dns_bypass_render_request(
        enabled: bool,
        local_dns_ready: bool,
        exceptions: &[&str],
        upstreams: &[snm_core::EssentialDnsUpstream],
    ) -> Result<String, String> {
        let config = snm_core::DnsBypassConfig {
            enabled,
            block_public_doh: true,
            exceptions: exceptions
                .iter()
                .map(|value| (*value).to_string())
                .collect(),
        };
        render_nftables_script_request(NftRenderRequest {
            table: LINUX_NFT_TABLE,
            input_policy: FirewallInputPolicy::AllowAll,
            prompt_fail_open: true,
            mode: FirewallMode::SilentAllow,
            essential_dns_upstreams: upstreams,
            dns_bypass: Some(&config),
            dns_bypass_local_dns_ready: local_dns_ready,
            ..Default::default()
        })
    }

    #[test]
    fn dns_bypass_rules_render_only_while_enabled_and_local_dns_is_verified() {
        // The stored opt-in alone never renders rejects: they are installed
        // only while the daemon resolver provably owns system DNS, so the
        // feature can never lock clients out of name resolution.
        for (enabled, ready) in [(false, false), (false, true), (true, false)] {
            let script = dns_bypass_render_request(enabled, ready, &["192.0.3.0/24"], &[]).unwrap();
            assert!(
                !script.contains("dport { 53, 853 }"),
                "enabled={enabled} ready={ready} must not render bypass rules:\n{script}"
            );
            assert!(!script.contains("snm_doh_ipv4"));
            assert!(!script.contains("0x53444e53"));
        }
        let enforced = dns_bypass_render_request(true, true, &["192.0.3.0/24"], &[]).unwrap();
        assert!(enforced.contains("    tcp dport { 53, 853 } counter reject"));
        assert!(enforced.contains("    udp dport { 53, 853 } counter reject"));
        assert!(enforced.contains("meta mark 0x53444e53 counter accept"));
        assert!(enforced.contains("set snm_doh_ipv4"));
        assert!(enforced.contains("set snm_doh_ipv6"));
        assert!(enforced.contains("ip daddr @snm_doh_ipv4 tcp dport 443 counter reject"));
        assert!(enforced.contains("ip6 daddr @snm_doh_ipv6 udp dport 443 counter reject"));
        // Dedicated resolver destinations are aggregated, never arbitrary
        // websites sharing the provider's other address space.
        assert!(enforced.contains("1.1.1.1"));
        assert!(!enforced.contains("1.1.1.0/24\n"));
    }

    #[test]
    fn dns_bypass_accepts_precede_rejects_and_suppress_upstream_port_accepts() {
        let upstreams = vec![
            snm_core::EssentialDnsUpstream {
                address: std::net::SocketAddr::from(([192, 0, 2, 9], 53)),
                protocol: "tcp_udp".into(),
            },
            snm_core::EssentialDnsUpstream {
                address: std::net::SocketAddr::from(([192, 0, 2, 10], 443)),
                protocol: "tcp".into(),
            },
        ];
        let script =
            dns_bypass_render_request(true, true, &["192.0.3.0/24", "fd00:9::/64"], &upstreams)
                .unwrap();
        // Port-53/853 upstream destination accepts are suppressed while
        // enforcement is active — the daemon's own sockets are exempted via
        // the packet mark instead. Other upstream ports stay accepted.
        assert!(!script.contains("192.0.2.9 tcp dport 53 counter accept"));
        assert!(!script.contains("192.0.2.9 udp dport 53 counter accept"));
        assert!(script.contains("ip daddr 192.0.2.10 tcp dport 443 counter accept"));

        let mark_accept = script.find("meta mark 0x53444e53 counter accept").unwrap();
        let v4_exception = script
            .find("    ip daddr 192.0.3.0/24 tcp dport { 53, 853 } counter accept")
            .unwrap();
        let v6_exception = script
            .find("    ip6 daddr fd00:9::/64 udp dport { 53, 853 } counter accept")
            .unwrap();
        let doh_reject = script.find("ip daddr @snm_doh_ipv4").unwrap();
        let blanket_reject = script
            .find("    tcp dport { 53, 853 } counter reject")
            .unwrap();
        assert!(mark_accept < v4_exception);
        assert!(v4_exception < doh_reject);
        assert!(v6_exception < blanket_reject);
        assert!(doh_reject < blanket_reject);

        // Bypass rules precede normal-priority user rules and the terminal
        // verdict so they cannot be shadowed by broad allows.
        let normal_rule = FirewallRule {
            id: "allow-all".into(),
            enabled: true,
            action: RuleAction::Allow,
            direction: RuleDirection::Outbound,
            ..Default::default()
        };
        let config = snm_core::DnsBypassConfig {
            enabled: true,
            ..Default::default()
        };
        let script = render_nftables_script_request(NftRenderRequest {
            table: LINUX_NFT_TABLE,
            rules: std::slice::from_ref(&normal_rule),
            input_policy: FirewallInputPolicy::AllowAll,
            prompt_fail_open: true,
            mode: FirewallMode::SilentDeny,
            dns_bypass: Some(&config),
            dns_bypass_local_dns_ready: true,
            ..Default::default()
        })
        .unwrap();
        let blanket_reject = script
            .find("    tcp dport { 53, 853 } counter reject")
            .unwrap();
        let normal_allow = script.find("    counter accept").unwrap();
        let fallback = script.find("queue num 101").unwrap();
        assert!(blanket_reject < normal_allow && normal_allow < fallback);
    }

    #[test]
    fn dns_bypass_rejects_invalid_and_unbounded_exceptions() {
        for value in ["not-an-address", "0.0.0.0/0", "::/0", "192.0.2.1/24"] {
            assert!(
                dns_bypass_render_request(true, true, &[value], &[]).is_err(),
                "exception {value:?} must be rejected"
            );
        }
        // More than the documented bound is refused as well.
        let config = snm_core::DnsBypassConfig {
            enabled: true,
            exceptions: (0..=snm_core::MAX_DNS_BYPASS_EXCEPTIONS)
                .map(|n| format!("192.0.2.{n}"))
                .collect(),
            ..Default::default()
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn dns_bypass_netns_rules_refuse_unmarked_dns_and_exempt_marked_traffic() {
        if std::env::var_os("SNM_FW_DNS_BYPASS_NETNS_INNER").is_some() {
            dns_bypass_netns_inner();
            return;
        }
        let probe = std::process::Command::new("unshare")
            .args(["-Urn", "true"])
            .status();
        if !probe.is_ok_and(|status| status.success()) {
            eprintln!("skipping DNS-bypass namespace test: user/network namespaces unavailable");
            return;
        }
        let upstreams = [snm_core::EssentialDnsUpstream {
            address: std::net::SocketAddr::from(([192, 0, 2, 9], 53)),
            protocol: "tcp_udp".into(),
        }];
        let rendered =
            dns_bypass_render_request(true, true, &["192.0.3.0/24"], &upstreams).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let script_path = dir.path().join("bypass.nft");
        std::fs::write(&script_path, rendered).unwrap();
        // Re-execute this test inside a fresh user+network namespace so the
        // probes can create real sockets with CAP_NET_ADMIN.
        let status = std::process::Command::new("unshare")
            .arg("-Urn")
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::dns_bypass_netns_rules_refuse_unmarked_dns_and_exempt_marked_traffic",
                "--test-threads=1",
            ])
            .env("SNM_FW_DNS_BYPASS_NETNS_INNER", &script_path)
            .status()
            .unwrap();
        assert!(status.success(), "inner DNS-bypass namespace test failed");
    }

    fn dns_bypass_netns_inner() {
        let script_path = std::env::var_os("SNM_FW_DNS_BYPASS_NETNS_INNER").unwrap();
        let run = |program: &str, args: &[&str]| {
            let output = std::process::Command::new(program)
                .args(args)
                .output()
                .unwrap_or_else(|err| panic!("failed to run {program}: {err}"));
            assert!(
                output.status.success(),
                "{program} {args:?} failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            output
        };
        run("ip", &["link", "set", "lo", "up"]);
        run("ip", &["link", "add", "dummydb0", "type", "dummy"]);
        for address in ["192.0.2.1/24", "192.0.3.1/24", "192.0.4.1/24"] {
            run("ip", &["addr", "add", address, "dev", "dummydb0"]);
        }
        run("ip", &["link", "set", "dummydb0", "up"]);
        // Cloudflare's DoH endpoint must route inside the namespace so the
        // reject is what terminates the connect, not a missing route.
        run("ip", &["route", "add", "1.1.1.0/24", "dev", "dummydb0"]);
        run("nft", &["-f", script_path.to_str().unwrap()]);

        // A refused connection fails fast through the ICMP/RST reject; an
        // accepted-but-unreachable probe burns the full connect timeout.
        let refused = |addr: std::net::SocketAddr| -> bool {
            let started = std::time::Instant::now();
            std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(1500))
                .is_err()
                && started.elapsed() < std::time::Duration::from_secs(1)
        };
        for addr in [
            std::net::SocketAddr::from(([192, 0, 2, 2], 53)),
            std::net::SocketAddr::from(([192, 0, 2, 2], 853)),
            // The bundled well-known DoH endpoint set rejects port 443.
            std::net::SocketAddr::from(([1, 1, 1, 1], 443)),
        ] {
            assert!(refused(addr), "{addr} must be refused promptly");
        }
        // Plain HTTPS to a non-DoH destination and the configured port-53
        // exception stay reachable (ARP/connect timeout, not a reject).
        for addr in [
            std::net::SocketAddr::from(([192, 0, 2, 2], 443)),
            std::net::SocketAddr::from(([192, 0, 3, 7], 53)),
        ] {
            assert!(!refused(addr), "{addr} must not be refused");
        }
        // The daemon-side upstream accept for port 53 was suppressed, so the
        // same destination is refused for unmarked clients too.
        assert!(refused(std::net::SocketAddr::from(([192, 0, 2, 9], 53))));

        // A UDP client probe increments the blanket UDP reject counter.
        let socket = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        socket.connect("192.0.2.2:53").unwrap();
        let _ = socket.send(b"dns-bypass-probe");
        let chain = run("nft", &["list", "chain", "inet", "spacenetmon", "output"]);
        let chain_text = String::from_utf8_lossy(&chain.stdout);
        let udp_line = chain_text
            .lines()
            .find(|line| line.contains("udp dport { 53, 853 }"))
            .expect("udp reject rule");
        assert!(
            !udp_line.contains("packets 0 "),
            "udp reject counter did not count the probe: {udp_line}"
        );

        // Packets carrying the daemon resolver's upstream mark bypass the
        // rejects entirely (the mark is what keeps daemon upstreams alive).
        run("nft", &["add", "table", "inet", "bypassmark"]);
        run(
            "nft",
            &[
                "add",
                "chain",
                "inet",
                "bypassmark",
                "markset",
                "{ type filter hook output priority filter - 1; policy accept; }",
            ],
        );
        run(
            "nft",
            &[
                "add",
                "rule",
                "inet",
                "bypassmark",
                "markset",
                "ip",
                "daddr",
                "192.0.4.0/24",
                "meta",
                "mark",
                "set",
                "0x53444e53",
            ],
        );
        assert!(!refused(std::net::SocketAddr::from(([192, 0, 4, 7], 53))));

        // Clearing the owned table removes every DNS-bypass artifact.
        LinuxNftablesFirewall::default().clear_all().unwrap();
        assert!(!refused(std::net::SocketAddr::from(([192, 0, 2, 2], 53))));
        let missing = std::process::Command::new("nft")
            .args(["list", "table", "inet", "spacenetmon"])
            .output()
            .unwrap();
        assert!(!missing.status.success());
    }

    fn test_device_rule(id: &str) -> snm_core::ForwardedDeviceRule {
        snm_core::ForwardedDeviceRule {
            id: id.into(),
            device_ref: format!("device-{id}"),
            label: format!("Device {id}"),
            device_mac: Some("3c:22:fb:11:22:33".into()),
            device_ips: vec!["192.0.2.10".into(), "2001:db8:1::10".into()],
            match_by: snm_core::ForwardedDeviceMatchBy::Mac,
            direction: snm_core::ForwardedDeviceRuleDirection::Both,
            action: snm_core::ForwardedDeviceRuleAction::Drop,
            destination: Some("198.51.100.0/24".into()),
            protocol: Some("tcp".into()),
            remote_ports: vec![snm_core::PortRange {
                start: 443,
                end: 444,
            }],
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
    fn forwarded_device_mac_rule_renders_source_mac_and_destination_sets() {
        let lines = render_forwarded_device_rule_lines(&test_device_rule("rule1"), &[]).unwrap();
        let text = lines.join("");
        assert!(
            text.contains("iifname \"lan0\" ether saddr 3c:22:fb:11:22:33"),
            "{text}"
        );
        assert!(text.contains("ip daddr @snm_dev4_rule1"), "{text}");
        assert!(!text.contains("ip6 daddr @snm_dev6_rule1"), "{text}");
        // For traffic towards the device, port scope intentionally describes
        // the remote source endpoint, not the device itself.
        assert!(text.contains("tcp sport 443-444"), "{text}");
        assert!(text.contains("tcp dport 443-444"), "{text}");
        let tag = forwarded_device_rule_counter_tag("rule1");
        assert!(text.contains(&format!("snm-rule-v1-{tag}")), "{text}");

        // The IPv6 destination-set line is omitted for an IPv4-only scope;
        // with no remote scope both per-rule address-set families render.
        assert!(
            !lines.iter().any(|line| {
                line.contains("ip6 daddr @snm_dev6_rule1") && line.contains("198.51.100.0/24")
            }),
            "{text}"
        );
        let mut unscoped = test_device_rule("rule1");
        unscoped.destination = None;
        let unscoped_text = render_forwarded_device_rule_lines(&unscoped, &[])
            .unwrap()
            .join("");
        assert!(
            unscoped_text.contains("ip6 daddr @snm_dev6_rule1"),
            "{unscoped_text}"
        );
    }

    #[test]
    fn forwarded_device_ip_rule_renders_each_snapshot_address() {
        let mut rule = test_device_rule("iprule");
        rule.match_by = snm_core::ForwardedDeviceMatchBy::Ip;
        rule.direction = snm_core::ForwardedDeviceRuleDirection::From;
        rule.destination = None;
        rule.protocol = Some("icmp".into());
        rule.remote_ports.clear();
        let lines = render_forwarded_device_rule_lines(&rule, &[]).unwrap();
        let v4 = lines
            .iter()
            .find(|line| line.contains("ip saddr 192.0.2.10"))
            .expect("missing IPv4 line");
        let v6 = lines
            .iter()
            .find(|line| line.contains("ip6 saddr 2001:db8:1::10"))
            .expect("missing IPv6 line");
        assert!(v4.contains("meta l4proto icmp "), "{v4}");
        assert!(v6.contains("meta l4proto ipv6-icmp "), "{v6}");
    }

    #[test]
    fn forwarding_script_defines_empty_neighbour_sets_and_ordered_rules() {
        let mut first = test_device_rule("first");
        first.destination = None;
        first.protocol = None;
        first.remote_ports.clear();
        let mut second = test_device_rule("second");
        second.match_by = snm_core::ForwardedDeviceMatchBy::Ip;
        let forwarding = FirewallForwardingConfig {
            enabled: true,
            policy: ForwardingPolicy::Drop,
            zones: Vec::new(),
            device_rules: vec![first, second],
        };
        let script = render_nftables_script_request(NftRenderRequest {
            table: LINUX_NFT_TABLE,
            rules: &[],
            input_policy: snm_core::FirewallInputPolicy::AllowAll,
            inbound_services: &[],
            forwarding: Some(&forwarding),
            ..Default::default()
        })
        .unwrap();
        assert!(
            script.contains("set snm_dev4_first {\n    type ipv4_addr\n  }"),
            "{script}"
        );
        assert!(!script.contains("elements ="), "{script}");
        let first_pos = script.find("ether saddr 3c:22:fb:11:22:33").unwrap();
        let second_pos = script.find("ip saddr 192.0.2.10").unwrap();
        let policy_pos = script.rfind("counter drop").unwrap();
        assert!(
            first_pos < second_pos && second_pos < policy_pos,
            "{script}"
        );
    }

    #[test]
    fn forwarded_device_set_update_script_flushes_without_reloading_chain() {
        let mut updates = std::collections::BTreeMap::new();
        updates.insert(
            "snm_dev4_rule".to_string(),
            std::collections::BTreeSet::from([
                "192.0.2.10".parse::<IpAddr>().unwrap(),
                "192.0.2.11".parse::<IpAddr>().unwrap(),
            ]),
        );
        updates.insert(
            "snm_dev6_rule".to_string(),
            std::collections::BTreeSet::new(),
        );
        let script =
            render_forwarded_device_address_set_update_script("spacenetmon", &updates).unwrap();
        assert!(
            script.contains("flush set inet spacenetmon snm_dev4_rule"),
            "{script}"
        );
        assert!(
            script
                .contains("add element inet spacenetmon snm_dev4_rule { 192.0.2.10, 192.0.2.11 }"),
            "{script}"
        );
        assert!(
            script.contains("flush set inet spacenetmon snm_dev6_rule"),
            "{script}"
        );
        assert!(!script.contains("chain forward"), "{script}");
    }

    #[test]
    #[ignore = "release-build PF11 performance measurement"]
    fn pf11_release_performance_firewall_render_workload() {
        let rules = (0..128u32)
            .map(|index| {
                let remote_host = match index % 4 {
                    0 => Some(format!("198.51.100.{}", index % 250 + 1)),
                    1 => Some(format!("2001:db8::{index:x}")),
                    2 => Some("192.0.2.0/24".to_string()),
                    _ => None,
                };
                FirewallRule {
                    id: format!("pf11-rule-{index}"),
                    enabled: true,
                    action: match index % 3 {
                        0 => RuleAction::Block,
                        1 => RuleAction::Allow,
                        _ => RuleAction::Reject,
                    },
                    direction: match index % 5 {
                        0 => RuleDirection::Both,
                        1 | 3 => RuleDirection::Inbound,
                        _ => RuleDirection::Outbound,
                    },
                    remote_host,
                    remote_ports: vec![
                        snm_core::PortRange::single(443),
                        snm_core::PortRange {
                            start: 10_000 + (index as u16 % 128),
                            end: 10_000 + (index as u16 % 128) + 3,
                        },
                    ],
                    protocol: Some(
                        if index.is_multiple_of(2) {
                            "tcp"
                        } else {
                            "udp"
                        }
                        .into(),
                    ),
                    priority: if index.is_multiple_of(7) {
                        RulePriority::High
                    } else {
                        RulePriority::Normal
                    },
                    group: if index.is_multiple_of(7) {
                        "Essentials".into()
                    } else {
                        "User rules".into()
                    },
                    ..Default::default()
                }
            })
            .collect::<Vec<_>>();
        let threat = ThreatFirewallConfig {
            enabled: true,
            revision: 1,
            ips: (0..256u32).map(|index| format!("10.0.0.{index}")).collect(),
            cidrs: (0..64u32)
                .map(|index| format!("10.{}.0.0/16", index + 1))
                .collect(),
            ipports: (0..64u32)
                .map(|index| format!("203.0.113.{}:443", index + 1))
                .collect(),
            ..Default::default()
        };
        let iterations = 200usize;
        let started = std::time::Instant::now();
        let mut checksum = 0u64;
        let mut rendered_bytes = 0usize;
        for _ in 0..iterations {
            let script = render_nftables_script_request(NftRenderRequest {
                table: LINUX_NFT_TABLE,
                rules: &rules,
                input_policy: FirewallInputPolicy::Drop,
                inbound_services: &[],
                threat: Some(&threat),
                ..Default::default()
            })
            .expect("synthetic firewall workload renders");
            rendered_bytes = script.len();
            checksum = checksum
                .rotate_left(1)
                .wrapping_add(script.len() as u64)
                .wrapping_add(u64::from(*script.as_bytes().first().unwrap_or(&0)))
                .wrapping_add(u64::from(*script.as_bytes().last().unwrap_or(&0)));
        }
        let elapsed = started.elapsed();
        assert_ne!(checksum, 0);
        assert!(rendered_bytes > 1024);
        eprintln!(
            "pf11-benchmark workload=firewall-render iterations={} total_ms={:.3} mean_us={:.3} rendered_bytes={} checksum={}",
            iterations,
            elapsed.as_secs_f64() * 1000.0,
            elapsed.as_secs_f64() * 1_000_000.0 / iterations as f64,
            rendered_bytes,
            checksum
        );
    }

    #[test]
    fn linux_backend_default_status_and_name_are_explicit() {
        let fw = LinuxNftablesFirewall::default();
        assert_eq!(fw.table, LINUX_NFT_TABLE);
        assert!(!fw.active);
        let status = fw.status();
        assert!(!status.active);
        assert_eq!(status.backend, "linux-nftables");
        assert_eq!(status.detail, "own table inet spacenetmon");
        assert_eq!(FirewallBackend::backend_name(&fw), "linux-nftables");
    }

    #[test]
    fn malformed_cidr_parts_are_rejected_with_precise_errors() {
        assert!(
            parse_ip_or_cidr("bad/24")
                .unwrap_err()
                .contains("unsupported address or CIDR")
        );
        assert!(
            parse_ip_or_cidr("192.0.2.1/not-a-number")
                .unwrap_err()
                .contains("invalid CIDR length")
        );
        assert!(
            parse_ip_or_cidr("192.0.2.1/33")
                .unwrap_err()
                .contains("invalid CIDR length")
        );
    }

    #[test]
    fn hostname_destination_clause_fails_closed_until_dns_correlation() {
        let rule = FirewallRule {
            remote_host: Some("www.example.test".into()),
            ..Default::default()
        };
        let error = destination_clause(&rule).unwrap_err();
        assert!(
            error.contains("destination hostnames are correlated through DNS"),
            "{error}"
        );
    }

    #[test]
    fn duplicate_legacy_single_port_is_not_rendered_twice() {
        let rule = FirewallRule {
            remote_port: Some(443),
            remote_ports: vec![snm_core::PortRange::single(443)],
            protocol: Some("tcp".into()),
            ..Default::default()
        };
        let clause = protocol_clause(&rule).unwrap();
        assert_eq!(clause.matches("443").count(), 1, "{clause}");
    }

    #[test]
    fn lan_and_localhost_destinations_expand_to_explicit_networks() {
        let lan = FirewallRule {
            remote_host: Some("lan".into()),
            ..Default::default()
        };
        let localhost = FirewallRule {
            remote_host: Some("localhost.".into()),
            ..Default::default()
        };
        let rules = [&lan, &localhost];
        let expanded = expand_destination_rules(&rules, &Default::default()).unwrap();
        assert_eq!(expanded.len(), 8);
        assert!(
            expanded
                .iter()
                .any(|rule| rule.remote_host.as_deref() == Some("192.168.0.0/16"))
        );
        assert!(
            expanded
                .iter()
                .any(|rule| rule.remote_host.as_deref() == Some("127.0.0.1"))
        );
        assert!(
            expanded
                .iter()
                .any(|rule| rule.remote_host.as_deref() == Some("::1"))
        );
    }

    #[test]
    fn local_user_names_resolve_through_passwd_and_missing_users_fail() {
        assert_eq!(resolve_user_uid("0").unwrap(), 0);
        assert_eq!(resolve_user_uid("root").unwrap(), 0);
        let error = resolve_user_uid("snm-missing-test-user").unwrap_err();
        assert!(error.contains("was not found"), "{error}");
    }

    #[test]
    fn forwarded_device_zone_interfaces_are_expanded_and_missing_zones_fail() {
        let zone = snm_core::ForwardingZone {
            id: "lan".into(),
            name: "LAN".into(),
            enabled: true,
            interfaces: vec!["lan0".into(), "lan1".into()],
            note: String::new(),
        };
        let mut rule = snm_core::ForwardedDeviceRule {
            id: "rule".into(),
            zone_id: Some("lan".into()),
            ..Default::default()
        };
        let expr = forwarded_device_interface_expr(&rule, &[zone], false).unwrap();
        assert_eq!(expr, "iifname { \"lan0\", \"lan1\" } ");
        rule.zone_id = Some("missing".into());
        let error = forwarded_device_interface_expr(&rule, &[], true).unwrap_err();
        assert!(error.contains("references missing zone"), "{error}");
    }

    #[test]
    fn forwarded_device_port_ranges_render_as_one_bounded_set() {
        let expr = forwarded_device_port_expr(
            Some("tcp"),
            &[
                snm_core::PortRange::single(80),
                snm_core::PortRange {
                    start: 1000,
                    end: 1002,
                },
            ],
            false,
        )
        .unwrap();
        assert!(expr.contains("tcp dport { 80, 1000-1002 }"), "{expr}");
    }

    #[test]
    fn forwarded_device_scope_rejects_malformed_destination_networks() {
        let error = forwarded_device_scope_expr(Some("not-a-network"), false).unwrap_err();
        assert!(
            error.contains("invalid forwarded-device rule destination"),
            "{error}"
        );
    }

    #[test]
    fn nft_json_numbers_accept_decimal_strings_and_report_malformed_json() {
        assert_eq!(nft_json_u64(Some(&serde_json::json!("42"))), Some(42));
        assert!(
            parse_nft_json("not json", "fixture output")
                .unwrap_err()
                .contains("could not parse nftables JSON fixture output")
        );
        assert!(
            parse_nftables_rule_counters("not json")
                .unwrap_err()
                .contains("could not parse nftables JSON counter output")
        );
    }

    #[test]
    fn nftables_rule_counter_parser_aggregates_counter_rows() {
        let input = serde_json::json!({
            "nftables": [
                {"rule": {
                    "comment": format!("{}0123456789abcdef", FIREWALL_RULE_COUNTER_COMMENT_PREFIX),
                    "expr": [{"counter": {"packets": "7", "bytes": "70"}}]
                }},
                {"rule": {
                    "comment": "unrelated",
                    "expr": [{"counter": {"packets": 99, "bytes": 990}}]
                }}
            ]
        })
        .to_string();
        let counters = parse_nftables_rule_counters(&input).unwrap();
        assert_eq!(counters.get("0123456789abcdef"), Some(&7));
        assert_eq!(counters.len(), 1);
    }

    #[test]
    fn nftables_read_only_status_helpers_report_missing_table_or_tool_errors() {
        let error = read_nftables_rule_counters("snm_missing_test_table").unwrap_err();
        assert!(!error.is_empty());
        let error = read_nftables_forwarding_traffic(
            "snm_missing_test_table",
            &FirewallForwardingConfig::default(),
        )
        .unwrap_err();
        assert!(!error.is_empty());
        match read_unowned_nftables_ruleset() {
            Ok(text) => assert!(!text.is_empty()),
            Err(error) => assert!(!error.is_empty()),
        }
    }
}
