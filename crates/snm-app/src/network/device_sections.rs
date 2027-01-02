use super::NetworkDevice;
use crate::assistant::facts::sanitize_fact_text;
use crate::assistant::settings::format_bytes;
use crate::models::{StoredConnectionActivityGroup, StoredDeviceConnectionActivity};
use snm_core::ForwardedDeviceTrafficCounter;
use std::collections::BTreeMap;
use std::net::IpAddr;

pub const TRAFFIC_NOTE: &str = "Connections seen by this computer.";
pub const TRAFFIC_EMPTY: &str = "No connections seen in the last 24 hours.";
pub const SECTION_VISIBLE_LIMIT: usize = 5;
pub const SECTION_EXPANDED_LIMIT: usize = 50;
pub const TOP_TRAFFIC_ENTRIES: usize = 5;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceFindingCase {
    pub open_key: String,
    pub severity_label: String,
    pub title: String,
    pub present_in_review_panel: bool,
}

#[derive(Clone, Debug, Default)]
pub struct DeviceSectionsInput {
    pub activity_groups: StoredDeviceConnectionActivity,
    pub forwarded_talkers: Vec<ForwardedDeviceTrafficCounter>,
    pub forwarded_sample_pending: bool,
    pub forwarded_idle_timeout_seconds: u32,
    pub port_names: BTreeMap<u16, String>,
    pub findings_count: usize,
    pub findings_max_severity: String,
    pub findings: Vec<DeviceFindingCase>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceSectionEntry {
    pub text: String,
    pub assistant_case_key: Option<String>,
}

impl DeviceSectionEntry {
    pub fn plain(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            assistant_case_key: None,
        }
    }

    pub fn assistant(text: impl Into<String>, case_key: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            assistant_case_key: Some(case_key.into()),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceSections {
    pub applications: Vec<DeviceSectionEntry>,
    pub destinations: Vec<DeviceSectionEntry>,
    pub forwarded_summary: Option<String>,
    pub forwarded_limit: Option<String>,
    pub open_ports: Vec<DeviceSectionEntry>,
    pub mdns_services: Vec<DeviceSectionEntry>,
    pub ssdp_server: String,
    pub ssdp_type: String,
    pub first_seen: String,
    pub last_seen: String,
    pub online_offline_since: String,
    pub address_history: String,
    pub findings_summary: Option<String>,
    pub findings: Vec<DeviceSectionEntry>,
}

fn clean(value: &str) -> String {
    sanitize_fact_text(value)
}

fn clean_or_unknown(value: &str, unknown: &str) -> String {
    let cleaned = clean(value);
    if cleaned.is_empty() {
        unknown.to_string()
    } else {
        cleaned
    }
}

fn connection_count_text(count: u64) -> String {
    if count == 1 {
        "1 connection".to_string()
    } else {
        format!("{count} connections")
    }
}

fn sorted_traffic_entries(mut rows: Vec<(String, u64, i64)>) -> Vec<DeviceSectionEntry> {
    rows.sort_by(|left, right| {
        right
            .1
            .cmp(&left.1)
            .then_with(|| right.2.cmp(&left.2))
            .then_with(|| left.0.cmp(&right.0))
    });
    rows.into_iter()
        .take(TOP_TRAFFIC_ENTRIES)
        .map(|(label, count, _)| {
            DeviceSectionEntry::plain(format!("{label} · {}", connection_count_text(count)))
        })
        .collect()
}

fn application_entries(rows: &[StoredConnectionActivityGroup]) -> Vec<DeviceSectionEntry> {
    sorted_traffic_entries(
        rows.iter()
            .map(|row| {
                (
                    clean_or_unknown(&row.app, "unknown application"),
                    row.connections,
                    row.last_seen,
                )
            })
            .collect(),
    )
}

fn endpoint_host(row_ip: &str, remote_host: &str) -> String {
    let host = clean(remote_host);
    if !host.is_empty() && host != "-" {
        return host;
    }
    if row_ip
        .parse::<IpAddr>()
        .is_ok_and(|address| address.is_ipv6())
    {
        return format!("[{row_ip}]");
    }
    row_ip.to_string()
}

fn destination_entries(rows: &[StoredConnectionActivityGroup]) -> Vec<DeviceSectionEntry> {
    sorted_traffic_entries(
        rows.iter()
            .map(|row| {
                let host = endpoint_host(&row.remote_ip, &row.remote_host);
                let proto = clean(&row.proto).to_uppercase();
                let service = clean(&row.service);
                let mut label = format!("{}:{}/{}", host, row.remote_port, proto);
                if !service.is_empty() {
                    label.push_str(" · ");
                    label.push_str(&service);
                }
                (label, row.connections, row.last_seen)
            })
            .collect(),
    )
}

fn canonical_ip(value: &str) -> Option<String> {
    value.trim().parse::<IpAddr>().ok().map(|ip| ip.to_string())
}

fn device_addresses(device: &NetworkDevice) -> std::collections::BTreeSet<String> {
    device
        .ipv4_addresses
        .iter()
        .chain(device.ipv6_addresses.iter())
        .filter_map(|address| canonical_ip(address))
        .collect()
}

fn forwarded_traffic(
    device: &NetworkDevice,
    input: &DeviceSectionsInput,
) -> (Option<String>, Option<String>) {
    let addresses = device_addresses(device);
    if addresses.is_empty() {
        return (None, None);
    }
    let matching = input
        .forwarded_talkers
        .iter()
        .filter(|talker| {
            canonical_ip(&talker.address).is_some_and(|address| addresses.contains(&address))
        })
        .collect::<Vec<_>>();
    if matching.is_empty() {
        return (None, None);
    }
    let packets = matching
        .iter()
        .fold(0_u64, |total, row| total.saturating_add(row.packets));
    let bytes = matching
        .iter()
        .fold(0_u64, |total, row| total.saturating_add(row.bytes));
    let mut summary = format!(
        "{packets} pkt · {} in recent forwarded kernel counters",
        format_bytes(bytes)
    );
    if input.forwarded_sample_pending {
        summary.push_str(" · post-apply sample pending");
    }
    let timeout = if input.forwarded_idle_timeout_seconds == 0 {
        900
    } else {
        input.forwarded_idle_timeout_seconds
    };
    let limit = format!(
        "Forwarded top-talker rows contain only the device address, family, packet/byte counters, and expiry; application and destination breakdowns are unavailable. Entries expire after about {timeout} seconds idle, so they are not 24-hour history."
    );
    (Some(summary), Some(limit))
}

fn service_entries(
    device: &NetworkDevice,
    input: &DeviceSectionsInput,
) -> (Vec<DeviceSectionEntry>, Vec<DeviceSectionEntry>) {
    let open_ports = device
        .open_ports
        .iter()
        .map(|port| {
            let name = input
                .port_names
                .get(port)
                .map(|value| clean(value))
                .filter(|value| !value.is_empty());
            DeviceSectionEntry::plain(match name {
                Some(name) => format!("{port}/TCP · {name}"),
                None => format!("{port}/TCP"),
            })
        })
        .collect();
    let mdns_services = device
        .mdns_services
        .iter()
        .map(|service| clean(service))
        .filter(|service| !service.is_empty())
        .map(DeviceSectionEntry::plain)
        .collect();
    (open_ports, mdns_services)
}

fn format_unix_time(unix: i64) -> String {
    let format =
        time::macros::format_description!("[year]-[month]-[day] [hour]:[minute]:[second] UTC");
    time::OffsetDateTime::from_unix_timestamp(unix)
        .ok()
        .and_then(|datetime| datetime.format(&format).ok())
        .unwrap_or_else(|| unix.to_string())
}

fn presence_since_text(device: &NetworkDevice, last_seen: &str) -> String {
    let state = if device.online { "online" } else { "offline" };
    if device.presence_since > 0 {
        format!("{state} since {}", format_unix_time(device.presence_since))
    } else {
        format!(
            "unknown — currently {state}; exact state-transition time is not stored (last seen {last_seen})"
        )
    }
}

fn finding_entries(input: &DeviceSectionsInput) -> Vec<DeviceSectionEntry> {
    input
        .findings
        .iter()
        .map(|case| {
            let severity = clean_or_unknown(&case.severity_label, "unknown severity");
            let title = if case.present_in_review_panel {
                clean_or_unknown(&case.title, "Assistant finding")
            } else {
                "Assistant case outside the visible review cap".to_string()
            };
            DeviceSectionEntry::assistant(format!("{severity} · {title}"), &case.open_key)
        })
        .collect()
}

pub fn build_device_sections(
    device: &NetworkDevice,
    input: &DeviceSectionsInput,
) -> DeviceSections {
    let (forwarded_summary, forwarded_limit) = forwarded_traffic(device, input);
    let (open_ports, mdns_services) = service_entries(device, input);
    let first_seen = format_unix_time(device.first_seen);
    let last_seen = format_unix_time(device.last_seen);
    let findings_summary = (input.findings_count > 0).then(|| {
        format!(
            "{} open {}, highest severity {}",
            input.findings_count,
            if input.findings_count == 1 {
                "finding"
            } else {
                "findings"
            },
            clean_or_unknown(&input.findings_max_severity, "unknown")
        )
    });
    DeviceSections {
        applications: application_entries(&input.activity_groups.applications),
        destinations: destination_entries(&input.activity_groups.destinations),
        forwarded_summary,
        forwarded_limit,
        open_ports,
        mdns_services,
        ssdp_server: clean(&device.ssdp_server),
        ssdp_type: clean(&device.ssdp_type),
        first_seen,
        last_seen: last_seen.clone(),
        online_offline_since: presence_since_text(device, &last_seen),
        address_history: "not stored — recording address history needs new local storage"
            .to_string(),
        findings_summary,
        findings: finding_entries(input),
    }
}

pub fn visible_entries(
    entries: &[DeviceSectionEntry],
    expanded: bool,
) -> (Vec<DeviceSectionEntry>, usize) {
    let limit = if expanded {
        SECTION_EXPANDED_LIMIT
    } else {
        SECTION_VISIBLE_LIMIT
    };
    let visible = entries.iter().take(limit).cloned().collect::<Vec<_>>();
    let hidden = entries.len().saturating_sub(visible.len());
    (visible, hidden)
}

#[cfg(test)]
#[path = "../../../../tests/unit/snm-app/network/device_sections.rs"]
mod tests;
