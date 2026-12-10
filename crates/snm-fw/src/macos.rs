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

fn rule_lines(
    rule: &FirewallRule,
    dns_answers: &snm_core::DnsAnswerSnapshot,
) -> Result<Vec<String>, String> {
    if !rule.enabled {
        return Ok(Vec::new());
    }
    if rule.program.is_some() || rule.program_script.is_some() || rule.user.is_some() {
        return Err(format!(
            "rule {:?} uses application or user scope, which the macOS pf backend cannot enforce; use destination and port scope",
            rule.id
        ));
    }
    if matches!(rule.action, RuleAction::Prompt) {
        return Err("Ask/prompt rules are not supported by the initial macOS pf backend".into());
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
    let interface = rule
        .interface
        .as_deref()
        .filter(|value| !value.trim().is_empty() && !value.eq_ignore_ascii_case("any"))
        .map(|value| format!(" on {value}"))
        .unwrap_or_default();
    let proto = if protocol == "any" || protocol.is_empty() {
        String::new()
    } else {
        format!(" proto {protocol}")
    };
    let mut lines = Vec::new();
    for destination in expand_destinations(rule, dns_answers)? {
        let dest = destination
            .as_deref()
            .map(|address| format!(" to {address}"))
            .unwrap_or_default();
        for direction in directions {
            lines.push(format!(
                "{action} {direction} quick{interface}{proto} from any{dest}{port_text} keep state"
            ));
        }
    }
    Ok(lines)
}

fn inbound_lines(service: &InboundService) -> Result<Vec<String>, String> {
    if !service.enabled {
        return Ok(Vec::new());
    }
    let source = match &service.source {
        InboundSource::Lan => "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16".to_string(),
        InboundSource::Anyone => "any".to_string(),
        InboundSource::Cidr { cidr } => cidr.clone(),
    };
    let protocol = match service.protocol.as_str() {
        "tcp" => "tcp",
        "udp" => "udp",
        "tcp_udp" => "{ tcp udp }",
        other => return Err(format!("unsupported inbound service protocol {other:?}")),
    };
    let ports = service
        .ports
        .iter()
        .map(|range| {
            if range.start == range.end {
                range.start.to_string()
            } else {
                format!("{}:{}", range.start, range.end)
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    Ok(vec![format!(
        "pass in quick proto {protocol} from {{ {source} }} to any port {{ {ports} }} keep state"
    )])
}

/// Render only the project's pf anchor. The caller loads it with pfctl; this
/// text never includes or modifies the host's main pf.conf ruleset.
pub fn render_pf_anchor(
    rules: &[FirewallRule],
    input_policy: FirewallInputPolicy,
    inbound_services: &[InboundService],
    mode: FirewallMode,
    essential_dns_upstreams: &[String],
    dns_answers: &snm_core::DnsAnswerSnapshot,
) -> Result<String, String> {
    if matches!(mode, FirewallMode::Ask) {
        return Err("Ask mode requires packet holding/event integration and is not supported by the initial macOS pf backend".into());
    }
    let mut out = String::from(
        "# SpaceNetMon owned anchor; other pf anchors and the main ruleset are not modified\nset skip on lo\n",
    );
    for upstream in essential_dns_upstreams {
        if let Ok(address) = parse_ip_or_cidr(upstream) {
            let _ = writeln!(
                out,
                "pass out quick proto {{ tcp udp }} from any to {address} port {{ 53 443 853 }} keep state"
            );
        }
    }
    let ordered = rules
        .iter()
        .filter(|r| r.enabled && r.priority == snm_core::RulePriority::High)
        .chain(
            rules
                .iter()
                .filter(|r| r.enabled && r.priority != snm_core::RulePriority::High),
        );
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
    if matches!(mode, FirewallMode::SilentDeny) {
        out.push_str("block drop out all\n");
    }
    Ok(out)
}

fn run_pfctl(args: &[&str]) -> Result<String, String> {
    let output = Command::new("pfctl")
        .args(args)
        .output()
        .map_err(|e| format!("cannot run pfctl: {e}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    } else {
        Err(format!(
            "pfctl {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

impl MacosPfFirewall {
    pub fn apply_anchor(&mut self, anchor_rules: &str) -> Result<(), String> {
        use std::io::Write;
        let mut file = tempfile::NamedTempFile::new()
            .map_err(|e| format!("cannot create pf anchor file: {e}"))?;
        file.write_all(anchor_rules.as_bytes())
            .map_err(|e| format!("cannot write pf anchor file: {e}"))?;
        let path = file.path().to_string_lossy().to_string();
        let anchor = format!("spacenetmon");
        run_pfctl(&["-a", &anchor, "-f", &path])?;
        self.active = true;
        Ok(())
    }

    pub fn clear_anchor(&mut self) -> Result<(), String> {
        for kind in ["rules", "nat", "states"] {
            let anchor = "spacenetmon".to_string();
            match run_pfctl(&["-a", &anchor, "-F", kind]) {
                Ok(_) => {}
                Err(e) if e.contains("No such") || e.contains("not found") => {}
                Err(e) => return Err(e),
            }
        }
        self.active = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
