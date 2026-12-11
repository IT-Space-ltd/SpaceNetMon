use crate::MACOS_PF_ANCHOR;
use snm_core::{
    FirewallInputPolicy, FirewallMode, FirewallRule, InboundService, InboundSource, RuleAction,
    RuleDirection,
};
use std::fmt::Write as _;
use std::net::IpAddr;
use std::process::Command;

#[derive(Clone, Debug)]
pub struct MacosPfFirewall {
    pub anchor: String,
    pub active: bool,
}

impl Default for MacosPfFirewall {
    fn default() -> Self {
        Self {
            anchor: MACOS_PF_ANCHOR.into(),
            active: false,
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
    let mut lines = Vec::new();
    for destination in expand_destinations(rule, dns_answers)? {
        for direction in directions {
            let peer_clause = if *direction == "in" {
                destination
                    .as_deref()
                    .map(|address| format!(" from {address} to any"))
                    .unwrap_or_else(|| " from any to any".into())
            } else {
                destination
                    .as_deref()
                    .map(|address| format!(" from any to {address}"))
                    .unwrap_or_else(|| " from any to any".into())
            };
            let state = if rule.action == RuleAction::Allow {
                " keep state"
            } else {
                ""
            };
            lines.push(format!(
                "{action} {direction} quick{interface}{proto}{peer_clause}{port_text}{user}{state}"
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
                    "pass in quick{interface} {family} proto {protocol} from {source} to any keep state"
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
                "pass in quick{interface} proto {protocol} from {source} to any port {{ {ports} }} keep state"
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
        format!("pass out quick proto {protocol} from any to {address} port {port} keep state")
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

pub fn render_pf_anchor(
    rules: &[FirewallRule],
    input_policy: FirewallInputPolicy,
    inbound_services: &[InboundService],
    mode: FirewallMode,
    essential_dns_upstreams: &[snm_core::EssentialDnsUpstream],
    dns_answers: &snm_core::DnsAnswerSnapshot,
) -> Result<String, String> {
    if matches!(mode, FirewallMode::Ask) {
        return Err("Ask mode requires packet holding/event integration and is not supported by the initial macOS pf backend".into());
    }
    let mut out = String::from(
        "# SpaceNetMon owned anchor; other pf anchors and the main ruleset are not modified\npass quick on lo0 all\n",
    );
    for upstream in essential_dns_upstreams {
        for line in dns_upstream_lines(upstream)? {
            let _ = writeln!(out, "{line}");
        }
    }
    let ordered = snm_core::ordered_firewall_rules(rules)
        .into_iter()
        .filter(|r| r.enabled);
    for rule in ordered {
        for line in rule_lines(rule, dns_answers)? {
            let _ = writeln!(out, "{line}");
        }
    }
    for service in inbound_services {
        for line in inbound_lines(service)? {
            let _ = writeln!(out, "{line}");
        }
    }
    match input_policy {
        FirewallInputPolicy::AllowAll => {}
        FirewallInputPolicy::Drop => out.push_str("block drop in all\n"),
        FirewallInputPolicy::Reject => out.push_str("block return in all\n"),
    }
    match mode {
        FirewallMode::SilentAllow => out.push_str("pass out quick all keep state\n"),
        FirewallMode::SilentDeny => out.push_str("block drop out all\n"),
        FirewallMode::Ask => unreachable!(),
    }
    Ok(out)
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
    if let Some(begin) = input.find(MAIN_BLOCK_BEGIN) {
        if let Some(end_offset) = input[begin..].find(MAIN_BLOCK_END) {
            let end = begin + end_offset + MAIN_BLOCK_END.len();
            let mut out = String::with_capacity(input.len() + block.len());
            out.push_str(&input[..begin]);
            out.push_str(&block);
            out.push_str(&input[end..]);
            return out;
        }
    }
    format!("{}\n{}\n", input.trim_end(), block)
}

fn remove_owned_main_block(input: &str) -> String {
    if let Some(begin) = input.find(MAIN_BLOCK_BEGIN) {
        if let Some(end_offset) = input[begin..].find(MAIN_BLOCK_END) {
            let end = begin + end_offset + MAIN_BLOCK_END.len();
            let mut out = String::with_capacity(input.len());
            out.push_str(input[..begin].trim_end());
            out.push('\n');
            out.push_str(input[end..].trim_start());
            return out;
        }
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
        for kind in ["rules", "nat", "states"] {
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
            Ok(())
        } else {
            Err(errors.join("; "))
        }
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
            &[rule.clone()],
            FirewallInputPolicy::Drop,
            &[],
            FirewallMode::SilentDeny,
            &[],
            &snm_core::DnsAnswerSnapshot::new(),
        )
        .unwrap();
        assert!(text.contains("block drop out quick proto tcp from any to 192.0.2.10 port 443"));
        assert!(text.ends_with("block drop out all\n"));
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
            hostless.contains("block drop out quick proto tcp from any to any port 443"),
            "hostless outbound ports must remain destination ports: {hostless}"
        );
        assert!(hostless.contains("pass quick on lo0 all"));
        assert!(hostless.ends_with("pass out quick all keep state\n"));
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
        assert!(text.contains("pass out quick proto tcp from any to 192.0.2.20"));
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
            vec!["pass out quick proto tcp from any to 192.0.2.53 port 853 keep state"]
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
            pos("block drop out quick proto tcp from any to 198.51.100.10")
                < pos("pass out quick proto tcp from any to 198.51.100.10")
        );
    }
}
