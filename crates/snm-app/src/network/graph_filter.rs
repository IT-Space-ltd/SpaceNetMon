use super::graph_info::{GraphInfoContext, TrafficVolume, node_badges};
use super::{DeviceKind, NetworkDevice, normalize_mac};
use std::cmp::Ordering;
use std::collections::BTreeSet;

pub const MAX_GRAPH_LIST_ROWS: usize = 500;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GraphFilter {
    /// Empty means every effective device kind. The current UI chooses at most
    /// one kind, while the set keeps the model deterministic and extensible.
    pub kinds: BTreeSet<DeviceKind>,
    pub online_only: bool,
    pub has_findings: bool,
    pub new_only: bool,
    /// Empty means every cluster; non-empty values are exact cluster keys.
    pub cluster: String,
    /// Case-insensitive substring query over the documented device fields.
    pub query: String,
}

impl GraphFilter {
    pub fn is_empty(&self) -> bool {
        self.kinds.is_empty()
            && !self.online_only
            && !self.has_findings
            && !self.new_only
            && self.cluster.trim().is_empty()
            && self.query.trim().is_empty()
    }

    pub fn matches(&self, device: &NetworkDevice, ctx: &GraphInfoContext) -> bool {
        if !self.kinds.is_empty() && !self.kinds.contains(&device.effective_kind()) {
            return false;
        }
        if self.online_only && !device.online {
            return false;
        }
        let badges = node_badges(device, ctx);
        if self.has_findings && badges.findings == 0 {
            return false;
        }
        if self.new_only && !badges.is_new {
            return false;
        }
        if !self.cluster.trim().is_empty() && device.cluster != self.cluster.trim() {
            return false;
        }
        query_matches(device, &self.query)
    }
}

fn compact_hex(value: &str) -> String {
    value
        .chars()
        .filter(|character| character.is_ascii_hexdigit())
        .collect::<String>()
        .to_ascii_lowercase()
}

fn text_contains(field: &str, query_lower: &str) -> bool {
    field.to_lowercase().contains(query_lower)
}

fn query_matches(device: &NetworkDevice, query: &str) -> bool {
    let query = query.trim();
    if query.is_empty() {
        return true;
    }
    let query_lower = query.to_lowercase();
    let display_name = device.display_name();
    let text_fields = [
        display_name.as_str(),
        device.user_label.as_str(),
        device.hostname.as_str(),
        device.mdns_name.as_str(),
        device.vendor.as_str(),
    ];
    if text_fields
        .iter()
        .any(|field| text_contains(field, &query_lower))
    {
        return true;
    }
    if device
        .ipv4_addresses
        .iter()
        .chain(device.ipv6_addresses.iter())
        .any(|address| text_contains(address, &query_lower))
    {
        return true;
    }
    let mac_like_query = query
        .chars()
        .all(|character| character.is_ascii_hexdigit() || matches!(character, ':' | '-' | '.'));
    if !mac_like_query {
        return false;
    }
    let query_mac = compact_hex(query);
    !query_mac.is_empty() && compact_hex(&device.mac).contains(&query_mac)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GraphListColumn {
    Name,
    Ip,
    Mac,
    Vendor,
    Type,
    Status,
    LastSeen,
    Findings,
    Traffic,
}

impl GraphListColumn {
    pub fn from_index(index: i32) -> Self {
        match index {
            1 => Self::Ip,
            2 => Self::Mac,
            3 => Self::Vendor,
            4 => Self::Type,
            5 => Self::Status,
            6 => Self::LastSeen,
            7 => Self::Findings,
            8 => Self::Traffic,
            _ => Self::Name,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GraphListItem {
    pub id: String,
    pub name: String,
    pub ip: String,
    pub mac: String,
    pub vendor: String,
    pub kind: DeviceKind,
    pub online: bool,
    pub last_seen: i64,
    pub findings: usize,
    pub traffic_last_hour: Option<TrafficVolume>,
}

impl GraphListItem {
    fn traffic_total(&self) -> u64 {
        self.traffic_last_hour
            .map(TrafficVolume::total)
            .unwrap_or(0)
    }
}

/// Projects the current filtered device set into list-sortable data. The
/// caller decides whether exact capture traffic was included in `ctx`; missing
/// traffic remains unknown rather than being fabricated as a zero measurement.
pub fn list_items(
    devices: &[NetworkDevice],
    filter: &GraphFilter,
    ctx: &GraphInfoContext,
) -> Vec<GraphListItem> {
    devices
        .iter()
        .filter(|device| filter.matches(device, ctx))
        .map(|device| {
            let badges = node_badges(device, ctx);
            let normalized_mac = normalize_mac(&device.mac);
            GraphListItem {
                id: device.id.clone(),
                name: device.display_name(),
                ip: device
                    .ipv4_addresses
                    .first()
                    .or_else(|| device.ipv6_addresses.first())
                    .cloned()
                    .unwrap_or_default(),
                mac: if normalized_mac.is_empty() {
                    device.mac.trim().to_string()
                } else {
                    normalized_mac
                },
                vendor: device.vendor.trim().to_string(),
                kind: device.effective_kind(),
                online: device.online,
                last_seen: device.last_seen,
                findings: badges.findings,
                traffic_last_hour: ctx
                    .evidence
                    .get(&device.id)
                    .and_then(|evidence| evidence.traffic_last_hour),
            }
        })
        .collect()
}

fn cmp_text(left: &str, right: &str) -> Ordering {
    left.to_lowercase()
        .cmp(&right.to_lowercase())
        .then_with(|| left.cmp(right))
}

fn status_rank(online: bool) -> u8 {
    if online { 0 } else { 1 }
}

fn compare_primary(
    left: &GraphListItem,
    right: &GraphListItem,
    column: GraphListColumn,
) -> Ordering {
    match column {
        GraphListColumn::Name => cmp_text(&left.name, &right.name),
        GraphListColumn::Ip => cmp_text(&left.ip, &right.ip),
        GraphListColumn::Mac => cmp_text(&left.mac, &right.mac),
        GraphListColumn::Vendor => cmp_text(&left.vendor, &right.vendor),
        GraphListColumn::Type => left.kind.as_str().cmp(right.kind.as_str()),
        GraphListColumn::Status => status_rank(left.online).cmp(&status_rank(right.online)),
        GraphListColumn::LastSeen => left.last_seen.cmp(&right.last_seen),
        GraphListColumn::Findings => left.findings.cmp(&right.findings),
        GraphListColumn::Traffic => left.traffic_total().cmp(&right.traffic_total()),
    }
}

/// Deterministic total ordering for the list presentation. Ascending/descending
/// applies only to the selected column; equal values always fall back to the
/// durable device id in ascending order so rows cannot move nondeterministically.
pub fn sort_list_items(items: &mut [GraphListItem], column: GraphListColumn, ascending: bool) {
    items.sort_by(|left, right| {
        let primary = compare_primary(left, right, column);
        let primary = if ascending {
            primary
        } else {
            primary.reverse()
        };
        primary.then_with(|| left.id.cmp(&right.id))
    });
}

/// Applies the hard presentation cap after sorting and returns the number of
/// matching rows omitted by that cap.
pub fn cap_list_items(items: &mut Vec<GraphListItem>) -> usize {
    let omitted = items.len().saturating_sub(MAX_GRAPH_LIST_ROWS);
    items.truncate(MAX_GRAPH_LIST_ROWS);
    omitted
}

#[cfg(test)]
#[path = "../../../../tests/unit/snm-app/network/graph_filter.rs"]
mod tests;
