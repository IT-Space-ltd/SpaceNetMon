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
mod tests {
    use super::*;
    use snm_core::{
        ForwardedDeviceObservation, ForwardedDeviceRule, ForwardedDeviceTrafficCounter,
    };

    fn device(id: &str) -> NetworkDevice {
        NetworkDevice {
            id: id.to_string(),
            ipv4_addresses: vec!["192.0.2.8".to_string()],
            mac: "aa:bb:cc:dd:ee:ff".to_string(),
            interface: "eth0".to_string(),
            ..NetworkDevice::default()
        }
    }

    fn findings(count: usize, max_severity: Severity) -> ItemFindingsSummary {
        ItemFindingsSummary {
            count,
            max_severity,
            first_case_id: "case".to_string(),
            case_ids: vec!["case".to_string()],
        }
    }

    #[test]
    fn legend_strings_are_exact_and_upload_direction_requires_more_upload() {
        assert_eq!(LEGEND_NEW, "New: first seen in the last 24 hours");
        assert_eq!(
            LEGEND_UNMANAGED,
            "Unmanaged: forwarded device without rules"
        );
        assert_eq!(
            LEGEND_DASHED,
            "Dashed line: some connections were blocked or are waiting for a decision"
        );
        assert_eq!(LEGEND_THICKNESS, "Line thickness: amount of traffic");
        assert!(TrafficVolume { rx: 10, tx: 11 }.upload_dominant());
        assert!(!TrafficVolume { rx: 10, tx: 10 }.upload_dominant());
        assert!(!TrafficVolume { rx: 11, tx: 10 }.upload_dominant());
    }

    #[test]
    fn badge_rules_cover_findings_threat_new_unmanaged_and_services() {
        let now = 1_704_153_600_i64;
        let mut test_device = device("mac:aa:bb:cc:dd:ee:ff");
        test_device.first_seen = now - (NEW_DEVICE_HOURS - 1) * 60 * 60;
        test_device.open_ports = vec![22, 443];
        let mut ctx = GraphInfoContext {
            now_unix: now,
            ..GraphInfoContext::default()
        };
        ctx.device_findings
            .insert(test_device.id.clone(), findings(2, Severity::High));
        ctx.evidence.insert(
            test_device.id.clone(),
            DeviceGraphEvidence {
                forwarded: true,
                managed: false,
                threat_hit: true,
                ..DeviceGraphEvidence::default()
            },
        );
        let badges = node_badges(&test_device, &ctx);
        assert_eq!(badges.findings, 2);
        assert_eq!(badges.severity, 3);
        assert!(badges.threat);
        assert!(badges.is_new);
        assert!(badges.unmanaged);
        assert_eq!(badges.services, 2);

        test_device.first_seen = now - (NEW_DEVICE_HOURS + 1) * 60 * 60;
        ctx.evidence
            .get_mut(&test_device.id)
            .expect("evidence inserted")
            .managed = true;
        let badges = node_badges(&test_device, &ctx);
        assert!(!badges.is_new);
        assert!(!badges.unmanaged);
    }

    #[test]
    fn full_hover_text_has_six_bounded_lines_and_exact_required_content() {
        let mut test_device = device("mac:aa:bb:cc:dd:ee:ff");
        test_device.user_label = "Living room TV".to_string();
        test_device.vendor = "Example vendor".to_string();
        test_device.first_seen = 1_704_067_200;
        test_device.last_seen = 1_704_153_600;
        test_device.open_ports = vec![22, 443];
        let mut ctx = GraphInfoContext::default();
        ctx.evidence.insert(
            test_device.id.clone(),
            DeviceGraphEvidence {
                traffic_last_hour: Some(TrafficVolume { rx: 1024, tx: 2048 }),
                ..DeviceGraphEvidence::default()
            },
        );
        let text = hover_text(&test_device, &ctx);
        let lines = text.lines().collect::<Vec<_>>();
        assert_eq!(lines.len(), 6);
        assert_eq!(lines[0], "Living room TV");
        assert_eq!(lines[1], "IP 192.0.2.8 · MAC aa:bb:cc:dd:ee:ff");
        assert_eq!(lines[2], "Vendor Example vendor · interface eth0");
        assert_eq!(
            lines[3],
            "First seen 2024-01-01 00:00 UTC, last seen 2024-01-02 00:00 UTC"
        );
        assert_eq!(lines[4], "2 open services");
        assert_eq!(lines[5], "Traffic last hour: 2.0 KiB up, 1.0 KiB down");
        assert!(text.chars().count() <= HOVER_MAX_CHARS);
    }

    #[test]
    fn sparse_hover_uses_unknown_vendor_interface_and_omits_traffic() {
        let mut test_device = device("mac:aa:bb:cc:dd:ee:ff");
        test_device.vendor.clear();
        test_device.interface.clear();
        test_device.mac.clear();
        let text = hover_text(&test_device, &GraphInfoContext::default());
        let lines = text.lines().collect::<Vec<_>>();
        assert_eq!(lines.len(), 5);
        assert_eq!(lines[1], "IP 192.0.2.8 · MAC unknown");
        assert_eq!(lines[2], "Vendor unknown · interface unknown");
        assert!(lines[3].starts_with("First seen unknown, last seen unknown"));
        assert_eq!(lines[4], "0 open services");
        assert!(!text.contains("Traffic last hour:"));
    }

    #[test]
    fn hover_text_is_sanitized_and_hard_capped() {
        let mut test_device = device("mac:aa:bb:cc:dd:ee:ff");
        test_device.user_label = format!("bad\nname{}", "x".repeat(400));
        test_device.vendor = "evil\nvendor".to_string();
        let text = hover_text(&test_device, &GraphInfoContext::default());
        assert!(text.chars().count() <= HOVER_MAX_CHARS);
        assert!(text.lines().count() <= HOVER_MAX_LINES);
        assert!(!text.contains("evil\nvendor"));
    }

    #[test]
    fn evidence_projection_uses_forwarded_rule_blocked_prompt_and_threat_rows() {
        let test_device = device("mac:aa:bb:cc:dd:ee:ff");
        let mut status = FirewallDaemonStatus::default();
        status.forwarding.enabled = true;
        status.forwarding_traffic.top_talkers = vec![ForwardedDeviceTrafficCounter {
            address: "192.0.2.8".to_string(),
            family: "ipv4".to_string(),
            packets: 2,
            bytes: 100,
            expires_seconds: 30,
        }];
        status.new_forwarded_devices = vec![ForwardedDeviceObservation {
            address: "192.0.2.8".to_string(),
            family: "ipv4".to_string(),
            first_seen_unix_ms: 1,
        }];
        status.blocked = vec![FirewallBlockedConnection {
            id: "blocked".to_string(),
            time_unix_ms: 1,
            process_name: "forwarded packet".to_string(),
            pid: None,
            process_path: None,
            source: "192.0.2.8".to_string(),
            source_port: Some(1234),
            destination: "198.51.100.9".to_string(),
            destination_port: Some(443),
            protocol: "tcp".to_string(),
            direction: "forwarded".to_string(),
            rule_id: None,
            reason: "forwarded connection blocked by threat indicator ip:198.51.100.9".to_string(),
            decision_source: "test".to_string(),
            decision_kind: "threat_indicator".to_string(),
            decision_subject: "ip:198.51.100.9".to_string(),
            decision_rule_action: String::new(),
            decision_rule_group: String::new(),
            count: 1,
        }];
        status.threat_indicator_hits = vec![ThreatIndicatorHit {
            kind: "ip".to_string(),
            value: "192.0.2.8".to_string(),
            count: 1,
            last_unix_ms: 1,
        }];
        let prompt = FirewallPrompt {
            id: "prompt".to_string(),
            flow_key: "flow".to_string(),
            process_name: "app".to_string(),
            pid: None,
            parent_name: None,
            process_path: None,
            process_sha256: None,
            process_script_path: None,
            process_script_sha256: None,
            user: None,
            destination: "192.0.2.8".to_string(),
            destination_port: Some(443),
            protocol: "tcp".to_string(),
            interface: None,
            created_unix_ms: 1,
            expires_unix_ms: 2,
            detail: String::new(),
        };
        let mut evidence = collect_device_evidence(
            std::slice::from_ref(&test_device),
            Some(&status),
            &[prompt],
            &BTreeMap::new(),
        );
        let row = evidence
            .remove(&test_device.id)
            .expect("device evidence exists");
        assert!(row.forwarded);
        assert!(!row.managed);
        assert!(row.threat_hit);
        assert!(row.blocked_or_prompt);

        status.forwarding.device_rules = vec![ForwardedDeviceRule {
            device_ref: test_device.id.clone(),
            ..ForwardedDeviceRule::default()
        }];
        let evidence = collect_device_evidence(
            std::slice::from_ref(&test_device),
            Some(&status),
            &[],
            &BTreeMap::new(),
        );
        assert!(evidence[&test_device.id].managed);
    }

    #[test]
    fn collector_key_remote_ip_requires_the_exact_five_field_shape() {
        assert_eq!(
            connection_key_remote_ip("10|tcp|44332|192.0.2.8|443"),
            Some("192.0.2.8")
        );
        assert_eq!(
            connection_key_remote_ip("10|udp|53|2001:db8::8|53"),
            Some("2001:db8::8")
        );
        assert_eq!(connection_key_remote_ip("10|tcp|44332"), None);
        assert_eq!(connection_key_remote_ip("10|tcp|44332|host|443"), None);
    }

    #[test]
    fn layout_device_signature_fixture_is_unchanged() {
        let mut test_device = device("mac:aa:bb:cc:dd:ee:ff");
        test_device.cluster = "physical:eth0".to_string();
        test_device.online = true;
        assert_eq!(
            super::super::graph::layout_device_signature(&[test_device], true),
            "d:mac:aa:bb:cc:dd:ee:ff:physical:eth0:false:true;"
        );
    }

    #[test]
    fn hover_text_is_constructed_only_in_the_hover_callback() {
        let main_source = include_str!("../main.rs");
        let graph_view_source = include_str!("../network_graph_view.rs");
        assert!(main_source.contains("on_network_graph_node_hover_changed"));
        assert!(main_source.contains("graph_info::hover_text"));
        let start = graph_view_source
            .find("fn update_network_graph_model")
            .expect("graph model updater exists");
        let rest = &graph_view_source[start..];
        let end = rest
            .find("fn prune_network_graph_manual_positions")
            .expect("graph model updater end exists");
        let updater = &rest[..end];
        assert!(!updater.contains("hover_text"));

        let tab_source = include_str!("../network_graph_tab.slint");
        assert!(tab_source.contains("callback node_hover_changed(string, bool)"));
        assert!(tab_source.contains("hover_card_text"));
    }
}
