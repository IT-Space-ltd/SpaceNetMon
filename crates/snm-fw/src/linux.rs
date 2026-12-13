use crate::{FirewallBackend, FirewallStatus, LINUX_NFT_TABLE};
#[cfg(test)]
use snm_core::RulePriority;
use snm_core::{
    FirewallForwardingConfig, FirewallInputPolicy, FirewallMode, FirewallRule, ForwardingPolicy,
    InboundService, InboundSource, RuleAction, RuleDirection, RuleLifetime, ThreatFirewallConfig,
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

pub fn firewall_rule_counter_tag(rule_id: &str) -> String {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in rule_id.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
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
        |rule| matches!(rule.action, RuleAction::Block),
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
    } else if matches!(rule.action, RuleAction::Block) {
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
    out.push_str(
        "  chain forward {
    type filter hook forward priority filter - 1; policy accept;
    ct state established,related accept
",
    );
    if forwarding.enabled {
        for zone in forwarding.zones.iter().filter(|zone| zone.enabled) {
            let interfaces = forwarding_interface_match(zone)?;
            let _ = writeln!(out, "    iifname {interfaces} counter");
            let _ = writeln!(out, "    oifname {interfaces} counter");
        }
    }
    if !threat_forward_chain.is_empty() {
        let _ = writeln!(out, "    counter jump {THREAT_FORWARD_CHAIN}");
    }
    out.push_str(
        "    meta l4proto ipv6-icmp accept
",
    );
    if forwarding.enabled {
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
        .filter(|rule| rule.enabled && matches!(rule.action, RuleAction::Block))
        .count()
        > FIREWALL_RULE_LOG_MARK_LIMIT
    {
        return Err(format!(
            "at most {FIREWALL_RULE_LOG_MARK_LIMIT} enabled block rules are supported for exact kernel attribution"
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
        "  }\n  chain output {\n    type filter hook output priority filter; policy accept;\n    ct state established,related accept\n    oifname \"lo\" accept\n",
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
                &[service.clone()],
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
        let script = render_nftables_script(LINUX_NFT_TABLE, &[rule.clone()]).unwrap();
        assert!(script.contains("ct state new counter queue num 100 bypass"));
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
        let dormant = render_nftables_script(LINUX_NFT_TABLE, &[rule.clone()]).unwrap();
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
}
