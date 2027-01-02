use crate::{FirewallBackend, FirewallStatus, LINUX_NFT_TABLE};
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

type NftCommandRunner<'a> = dyn FnMut(&[&str]) -> Result<String, String> + 'a;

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
    read_nftables_forwarding_traffic_with_runner(table, forwarding, &mut run_nft)
}

fn read_nftables_forwarding_traffic_with_runner(
    table: &str,
    forwarding: &FirewallForwardingConfig,
    runner: &mut NftCommandRunner<'_>,
) -> Result<FirewallForwardingTrafficStatus, String> {
    nft_identifier(table)?;
    let chain_json = runner(&["--json", "list", "chain", "inet", table, "forward"])?;
    let zone_counters = parse_nftables_forwarding_zone_counters(&chain_json, forwarding)?;
    let mut talkers = Vec::new();
    let mut tracked_devices = 0_usize;
    let mut set_full = false;
    for (set_name, family) in [
        (FORWARDING_TALKER_SET_IPV4, "IPv4"),
        (FORWARDING_TALKER_SET_IPV6, "IPv6"),
    ] {
        let set_json = runner(&["--json", "list", "set", "inet", table, set_name])?;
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
        self.apply_script_with_runner(script, &mut run_nft)
    }

    fn apply_script_with_runner(
        &mut self,
        script: &str,
        runner: &mut NftCommandRunner<'_>,
    ) -> Result<(), String> {
        use std::io::Write;
        let mut file = tempfile::NamedTempFile::new()
            .map_err(|e| format!("cannot create nftables script: {e}"))?;
        file.write_all(script.as_bytes())
            .map_err(|e| format!("cannot write nftables script: {e}"))?;
        let path = file.path().to_string_lossy().to_string();
        runner(&["-f", &path])?;
        self.active = true;
        Ok(())
    }

    fn apply_rules_with_runner(
        &mut self,
        rules: &[FirewallRule],
        runner: &mut NftCommandRunner<'_>,
    ) -> Result<(), String> {
        let script = render_nftables_script(&self.table, rules)?;
        self.apply_script_with_runner(&script, runner)
    }

    fn clear_all_with_runner(&mut self, runner: &mut NftCommandRunner<'_>) -> Result<(), String> {
        match runner(&["delete", "table", "inet", &self.table]) {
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
        self.apply_rules_with_runner(rules, &mut run_nft)
    }

    fn clear_all(&mut self) -> Result<(), String> {
        self.clear_all_with_runner(&mut run_nft)
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/snm-fw/linux.rs"]
mod tests;
