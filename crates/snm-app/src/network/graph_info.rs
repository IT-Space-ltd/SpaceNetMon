use super::{NetworkDevice, normalize_mac};
use crate::assistant::facts::sanitize_fact_text;
use crate::assistant::findings::Severity;
use crate::assistant::review::ItemFindingsSummary;
use crate::assistant::settings::format_bytes;
use crate::assistant::thresholds::NEW_DEVICE_HOURS;
use ipnet::IpNet;
use snm_core::{
    FirewallBlockedConnection, FirewallDaemonStatus, FirewallPrompt, ForwardedDeviceMatchBy,
    ForwardedDeviceRule, ThreatIndicatorHit,
};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

pub const LEGEND_NEW: &str = "New: first seen in the last 24 hours";
pub const LEGEND_UNMANAGED: &str = "Unmanaged: forwarded device without rules";
pub const LEGEND_DASHED: &str =
    "Dashed line: some connections were blocked or are waiting for a decision";
pub const LEGEND_THICKNESS: &str = "Line thickness: amount of traffic";
pub const HOVER_MAX_LINES: usize = 6;
pub const HOVER_MAX_CHARS: usize = 240;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TrafficVolume {
    pub rx: u64,
    pub tx: u64,
}

impl TrafficVolume {
    pub fn total(self) -> u64 {
        self.rx.saturating_add(self.tx)
    }

    pub fn upload_dominant(self) -> bool {
        self.tx > self.rx
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeviceGraphEvidence {
    pub forwarded: bool,
    pub managed: bool,
    pub threat_hit: bool,
    pub blocked_or_prompt: bool,
    pub traffic_last_hour: Option<TrafficVolume>,
}

#[derive(Clone, Debug, Default)]
pub struct GraphInfoContext {
    pub now_unix: i64,
    pub device_findings: BTreeMap<String, ItemFindingsSummary>,
    pub evidence: BTreeMap<String, DeviceGraphEvidence>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeBadges {
    pub findings: usize,
    /// 0 means no open finding; 1/2/3 are Low/Medium/High.
    pub severity: u8,
    pub threat: bool,
    pub is_new: bool,
    pub unmanaged: bool,
    pub services: usize,
}

fn severity_rank(severity: Severity) -> u8 {
    match severity {
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
    }
}

pub fn node_badges(device: &NetworkDevice, ctx: &GraphInfoContext) -> NodeBadges {
    let findings = ctx.device_findings.get(&device.id);
    let evidence = ctx.evidence.get(&device.id).copied().unwrap_or_default();
    let new_window_seconds = NEW_DEVICE_HOURS.saturating_mul(60 * 60);
    NodeBadges {
        findings: findings.map(|summary| summary.count).unwrap_or(0),
        severity: findings
            .map(|summary| severity_rank(summary.max_severity))
            .unwrap_or(0),
        threat: evidence.threat_hit,
        is_new: device.first_seen > 0
            && device.first_seen.saturating_add(new_window_seconds) >= ctx.now_unix,
        unmanaged: evidence.forwarded && !evidence.managed,
        services: device.open_ports.len(),
    }
}

fn clean_display(value: &str) -> String {
    sanitize_fact_text(value)
}

fn clean_or_unknown(value: &str) -> String {
    let cleaned = clean_display(value);
    if cleaned.is_empty() {
        "unknown".to_string()
    } else {
        cleaned
    }
}

fn format_hover_time(unix: i64) -> String {
    if unix <= 0 {
        return "unknown".to_string();
    }
    let format = time::macros::format_description!("[year]-[month]-[day] [hour]:[minute] UTC");
    time::OffsetDateTime::from_unix_timestamp(unix)
        .ok()
        .and_then(|datetime| datetime.format(&format).ok())
        .unwrap_or_else(|| "unknown".to_string())
}

fn truncate_chars(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        return value.to_string();
    }
    if max_chars <= 3 {
        return value.chars().take(max_chars).collect();
    }
    let mut output = value.chars().take(max_chars - 3).collect::<String>();
    output.push_str("...");
    output
}

fn cap_hover_lines(lines: &[String]) -> String {
    let mut output = String::new();
    for line in lines.iter().take(HOVER_MAX_LINES) {
        let used = output.chars().count();
        let separator = usize::from(!output.is_empty());
        let remaining = HOVER_MAX_CHARS.saturating_sub(used + separator);
        if remaining == 0 {
            break;
        }
        let piece = truncate_chars(line, remaining);
        if piece.is_empty() {
            break;
        }
        if separator == 1 {
            output.push('\n');
        }
        let truncated = piece.chars().count() < line.chars().count();
        output.push_str(&piece);
        if truncated {
            break;
        }
    }
    output
}

/// Builds the complete hover-card text for one device. Callers deliberately
/// invoke this only from the UI hover callback; per-second graph row rebuilds
/// use the cheaper badge fields instead.
pub fn hover_text(device: &NetworkDevice, ctx: &GraphInfoContext) -> String {
    let evidence = ctx.evidence.get(&device.id).copied().unwrap_or_default();
    let name = clean_or_unknown(&device.display_name());
    let ip = device
        .ipv4_addresses
        .first()
        .or_else(|| device.ipv6_addresses.first())
        .map(|value| clean_or_unknown(value))
        .unwrap_or_else(|| "unknown".to_string());
    let mac = if device.mac.trim().is_empty() {
        "unknown".to_string()
    } else {
        let normalized = normalize_mac(&device.mac);
        clean_or_unknown(if normalized.is_empty() {
            &device.mac
        } else {
            normalized.as_str()
        })
    };
    let mut lines = vec![name, format!("IP {ip} · MAC {mac}")];
    let vendor = clean_display(&device.vendor);
    let interface = clean_display(&device.interface);
    lines.push(format!(
        "Vendor {} · interface {}",
        if vendor.is_empty() {
            "unknown"
        } else {
            vendor.as_str()
        },
        if interface.is_empty() {
            "unknown"
        } else {
            interface.as_str()
        }
    ));
    lines.push(format!(
        "First seen {}, last seen {}",
        format_hover_time(device.first_seen),
        format_hover_time(device.last_seen)
    ));
    lines.push(format!("{} open services", device.open_ports.len()));
    if let Some(traffic) = evidence.traffic_last_hour {
        lines.push(format!(
            "Traffic last hour: {} up, {} down",
            format_bytes(traffic.tx),
            format_bytes(traffic.rx)
        ));
    }
    cap_hover_lines(&lines)
}

fn canonical_ip_text(value: &str) -> Option<String> {
    value
        .trim()
        .parse::<IpAddr>()
        .ok()
        .map(|address| address.to_string())
}

fn device_addresses(device: &NetworkDevice) -> BTreeSet<String> {
    device
        .ipv4_addresses
        .iter()
        .chain(device.ipv6_addresses.iter())
        .filter_map(|address| canonical_ip_text(address))
        .collect()
}

fn canonical_ip_list(values: &[String]) -> BTreeSet<String> {
    values
        .iter()
        .filter_map(|value| canonical_ip_text(value))
        .collect()
}

fn forwarded_rule_references_device(rule: &ForwardedDeviceRule, device: &NetworkDevice) -> bool {
    if rule.device_ref == device.id {
        return true;
    }
    match rule.match_by {
        ForwardedDeviceMatchBy::Mac => {
            let device_mac = normalize_mac(&device.mac);
            !device_mac.is_empty()
                && rule
                    .device_mac
                    .as_deref()
                    .map(normalize_mac)
                    .is_some_and(|rule_mac| rule_mac == device_mac)
        }
        ForwardedDeviceMatchBy::Ip => {
            let device_addresses = device_addresses(device);
            canonical_ip_list(&rule.device_ips)
                .iter()
                .any(|address| device_addresses.contains(address))
        }
    }
}

fn forwarded_addresses(status: &FirewallDaemonStatus) -> BTreeSet<String> {
    if !status.forwarding.enabled {
        return BTreeSet::new();
    }
    status
        .forwarding_traffic
        .top_talkers
        .iter()
        .map(|talker| talker.address.clone())
        .chain(
            status
                .new_forwarded_devices
                .iter()
                .map(|observation| observation.address.clone()),
        )
        .filter_map(|address| canonical_ip_text(&address))
        .collect()
}

fn event_references_addresses(
    event: &FirewallBlockedConnection,
    addresses: &BTreeSet<String>,
) -> bool {
    [&event.source, &event.destination]
        .into_iter()
        .filter_map(|value| canonical_ip_text(value))
        .any(|address| addresses.contains(&address))
}

fn prompt_references_addresses(prompt: &FirewallPrompt, addresses: &BTreeSet<String>) -> bool {
    canonical_ip_text(&prompt.destination).is_some_and(|address| addresses.contains(&address))
}

fn cidr_or_single_ip_contains(value: &str, address: IpAddr) -> bool {
    if let Ok(network) = value.trim().parse::<IpNet>() {
        return network.contains(&address);
    }
    value
        .trim()
        .parse::<IpAddr>()
        .is_ok_and(|single| single == address)
}

fn threat_indicator_hit_matches(hit: &ThreatIndicatorHit, addresses: &BTreeSet<String>) -> bool {
    if hit.count == 0 {
        return false;
    }
    addresses
        .iter()
        .filter_map(|address| address.parse::<IpAddr>().ok())
        .any(|address| match hit.kind.as_str() {
            "ip" => canonical_ip_text(&hit.value)
                .and_then(|value| value.parse::<IpAddr>().ok())
                .is_some_and(|indicator| indicator == address),
            "cidr" => cidr_or_single_ip_contains(&hit.value, address),
            "ipport" => snm_core::parse_threat_ipport(&hit.value)
                .ok()
                .is_some_and(|(indicator, _port)| indicator == address),
            _ => false,
        })
}

/// Projects the bounded existing daemon/prompt evidence onto current inventory
/// device ids. Forwarded evidence intentionally uses only the kernel-reported
/// recent talker/observation rows; there is no durable per-device forwarding
/// inventory to invent additional history from.
pub fn collect_device_evidence(
    devices: &[NetworkDevice],
    firewall_status: Option<&FirewallDaemonStatus>,
    prompts: &[FirewallPrompt],
    traffic_last_hour: &BTreeMap<String, TrafficVolume>,
) -> BTreeMap<String, DeviceGraphEvidence> {
    let forwarded = firewall_status.map(forwarded_addresses).unwrap_or_default();
    devices
        .iter()
        .map(|device| {
            let addresses = device_addresses(device);
            let is_forwarded = !forwarded.is_disjoint(&addresses);
            let managed = firewall_status.is_some_and(|status| {
                status
                    .forwarding
                    .device_rules
                    .iter()
                    .any(|rule| forwarded_rule_references_device(rule, device))
            });
            let blocked_or_prompt = firewall_status.is_some_and(|status| {
                status
                    .blocked
                    .iter()
                    .any(|event| event_references_addresses(event, &addresses))
            }) || prompts
                .iter()
                .any(|prompt| prompt_references_addresses(prompt, &addresses));
            let threat_hit = firewall_status.is_some_and(|status| {
                status
                    .blocked
                    .iter()
                    .filter(|event| event.decision_kind == "threat_indicator")
                    .any(|event| event_references_addresses(event, &addresses))
                    || status
                        .threat_indicator_hits
                        .iter()
                        .any(|hit| threat_indicator_hit_matches(hit, &addresses))
            });
            (
                device.id.clone(),
                DeviceGraphEvidence {
                    forwarded: is_forwarded,
                    managed,
                    threat_hit,
                    blocked_or_prompt,
                    traffic_last_hour: traffic_last_hour.get(&device.id).copied(),
                },
            )
        })
        .collect()
}

/// Extracts the remote IP from the collector's stable connection key format
/// `pid|proto|local_port|remote_ip|remote_port` without treating it as a
/// display string or device identity.
pub fn connection_key_remote_ip(key: &str) -> Option<&str> {
    let mut parts = key.split('|');
    let _pid = parts.next()?;
    let _proto = parts.next()?;
    let _local_port = parts.next()?;
    let remote_ip = parts.next()?;
    parts.next()?;
    remote_ip.parse::<IpAddr>().ok()?;
    Some(remote_ip)
}

#[cfg(test)]
#[path = "../../../../tests/unit/snm-app/network/graph_info.rs"]
mod tests;
