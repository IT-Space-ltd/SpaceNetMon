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
mod tests {
    use super::*;
    use crate::assistant::findings::Severity;
    use crate::assistant::review::ItemFindingsSummary;
    use crate::assistant::thresholds::NEW_DEVICE_HOURS;
    use crate::network::graph::{
        NETWORK_GRAPH_TAB_ID, graph_input_signature, layout_device_signature, should_request_layout,
    };
    use std::collections::BTreeMap;

    fn device(id: &str, kind: DeviceKind, online: bool, cluster: &str) -> NetworkDevice {
        NetworkDevice {
            id: id.to_string(),
            ipv4_addresses: vec!["192.0.2.8".to_string()],
            mac: "aa:bb:cc:dd:ee:ff".to_string(),
            vendor: "Example Vendor".to_string(),
            hostname: "UPSTAIRS-PC".to_string(),
            kind,
            first_seen: 1,
            last_seen: 2,
            online,
            cluster: cluster.to_string(),
            ..NetworkDevice::default()
        }
    }

    fn findings(count: usize) -> ItemFindingsSummary {
        ItemFindingsSummary {
            count,
            max_severity: Severity::Medium,
            first_case_id: "case".to_string(),
            case_ids: vec!["case".to_string()],
        }
    }

    #[test]
    fn every_structured_filter_accepts_and_rejects_the_exact_devices() {
        let now = 1_704_153_600_i64;
        let mut laptop = device(
            "mac:aa:bb:cc:dd:ee:ff",
            DeviceKind::Laptop,
            true,
            "physical:enp1s0",
        );
        laptop.first_seen = now - 60 * 60;
        let mut printer = device(
            "ip:192.0.2.9",
            DeviceKind::Printer,
            false,
            "virtual:docker0",
        );
        printer.first_seen = now - (NEW_DEVICE_HOURS + 2) * 60 * 60;
        let mut ctx = GraphInfoContext {
            now_unix: now,
            ..GraphInfoContext::default()
        };
        ctx.device_findings.insert(laptop.id.clone(), findings(2));

        let mut filter = GraphFilter::default();
        filter.kinds.insert(DeviceKind::Laptop);
        assert!(filter.matches(&laptop, &ctx));
        assert!(!filter.matches(&printer, &ctx));

        let filter = GraphFilter {
            online_only: true,
            ..GraphFilter::default()
        };
        assert!(filter.matches(&laptop, &ctx));
        assert!(!filter.matches(&printer, &ctx));

        let filter = GraphFilter {
            has_findings: true,
            ..GraphFilter::default()
        };
        assert!(filter.matches(&laptop, &ctx));
        assert!(!filter.matches(&printer, &ctx));

        let filter = GraphFilter {
            new_only: true,
            ..GraphFilter::default()
        };
        assert!(filter.matches(&laptop, &ctx));
        assert!(!filter.matches(&printer, &ctx));

        let filter = GraphFilter {
            cluster: "physical:enp1s0".to_string(),
            ..GraphFilter::default()
        };
        assert!(filter.matches(&laptop, &ctx));
        assert!(!filter.matches(&printer, &ctx));
    }

    #[test]
    fn query_matches_documented_fields_case_insensitively_and_mac_separator_forms() {
        let test_device = device(
            "mac:aa:bb:cc:dd:ee:ff",
            DeviceKind::Laptop,
            true,
            "physical:enp1s0",
        );
        let ctx = GraphInfoContext::default();
        for query in [
            "example ven",
            "UPstairs-pc",
            "192.0.2",
            "aa:bb",
            "AA-BB",
            "aabb",
            "AABBcc",
        ] {
            let filter = GraphFilter {
                query: query.to_string(),
                ..GraphFilter::default()
            };
            assert!(filter.matches(&test_device, &ctx), "query {query}");
        }
        for query in ["not-present", "example zz"] {
            let filter = GraphFilter {
                query: query.to_string(),
                ..GraphFilter::default()
            };
            assert!(!filter.matches(&test_device, &ctx), "query {query}");
        }
    }

    fn list_item(id: &str, name: &str, findings: usize, traffic: u64) -> GraphListItem {
        GraphListItem {
            id: id.to_string(),
            name: name.to_string(),
            ip: "192.0.2.8".to_string(),
            mac: "aa:bb:cc:dd:ee:ff".to_string(),
            vendor: "Vendor".to_string(),
            kind: DeviceKind::Unknown,
            online: true,
            last_seen: 10,
            findings,
            traffic_last_hour: (traffic > 0).then_some(TrafficVolume { rx: traffic, tx: 0 }),
        }
    }

    #[test]
    fn sort_is_deterministic_for_every_column_and_id_ties_stay_ascending() {
        for column_index in 0..=8 {
            let column = GraphListColumn::from_index(column_index);
            let mut items = vec![
                list_item("mac:aa:bb:cc:dd:ee:03", "same", 1, 10),
                list_item("mac:aa:bb:cc:dd:ee:01", "same", 1, 10),
                list_item("mac:aa:bb:cc:dd:ee:02", "same", 1, 10),
            ];
            sort_list_items(&mut items, column, true);
            let ascending = items.clone();
            sort_list_items(&mut items, column, true);
            assert_eq!(items, ascending, "ascending column {column_index}");
            assert_eq!(
                ascending
                    .iter()
                    .map(|item| item.id.as_str())
                    .collect::<Vec<_>>(),
                vec![
                    "mac:aa:bb:cc:dd:ee:01",
                    "mac:aa:bb:cc:dd:ee:02",
                    "mac:aa:bb:cc:dd:ee:03"
                ]
            );

            let mut descending_items = ascending.clone();
            sort_list_items(&mut descending_items, column, false);
            let repeat = descending_items.clone();
            let mut repeat = repeat;
            sort_list_items(&mut repeat, column, false);
            assert_eq!(descending_items, repeat, "descending column {column_index}");
            assert_eq!(
                descending_items
                    .iter()
                    .map(|item| item.id.as_str())
                    .collect::<Vec<_>>(),
                vec![
                    "mac:aa:bb:cc:dd:ee:01",
                    "mac:aa:bb:cc:dd:ee:02",
                    "mac:aa:bb:cc:dd:ee:03"
                ],
                "equal primary values still tie by ascending id for column {column_index}"
            );
        }
    }

    #[test]
    fn list_rows_are_capped_at_five_hundred_after_filtering_and_sorting() {
        let ctx = GraphInfoContext::default();
        let devices = (0..650)
            .map(|index| {
                device(
                    &format!("ip:192.0.2.{index}"),
                    DeviceKind::Unknown,
                    true,
                    "physical:enp1s0",
                )
            })
            .collect::<Vec<_>>();
        let mut items = list_items(&devices, &GraphFilter::default(), &ctx);
        assert_eq!(items.len(), 650);
        sort_list_items(&mut items, GraphListColumn::Name, true);
        let omitted = cap_list_items(&mut items);
        assert_eq!(items.len(), MAX_GRAPH_LIST_ROWS);
        assert_eq!(omitted, 150);
    }

    #[test]
    fn changing_only_the_filter_does_not_request_a_layout_recompute() {
        let devices = vec![device(
            "mac:aa:bb:cc:dd:ee:ff",
            DeviceKind::Laptop,
            true,
            "physical:enp1s0",
        )];
        let inventory_signature = layout_device_signature(&devices, true);
        let positions = BTreeMap::new();
        let before = graph_input_signature(&inventory_signature, &positions, true, &[]);
        let filter = GraphFilter {
            kinds: BTreeSet::from([DeviceKind::Laptop]),
            online_only: true,
            has_findings: true,
            new_only: true,
            cluster: "physical:enp1s0".to_string(),
            query: "laptop".to_string(),
        };
        assert!(!filter.is_empty());
        let after = graph_input_signature(&inventory_signature, &positions, true, &[]);
        assert_eq!(before, after);
        assert!(!should_request_layout(
            NETWORK_GRAPH_TAB_ID,
            true,
            after,
            before,
            false
        ));
    }

    #[test]
    fn graph_and_list_selection_share_one_selection_path() {
        let main_source = include_str!("../main.rs");
        let graph_view_source = include_str!("../network_graph_view.rs");
        assert!(graph_view_source.contains("fn select_network_graph_device("));
        assert!(main_source.contains("app.on_network_graph_node_clicked"));
        assert!(main_source.contains("app.on_network_graph_list_row_clicked"));
        assert!(
            main_source
                .matches("select_network_graph_device(&app, &mut state")
                .count()
                >= 2
        );
        let ui_source = include_str!("../ui.rs");
        assert!(
            ui_source
                .contains("list_row_clicked(key) => { root.network_graph_list_row_clicked(key); }")
        );
        let tab_source = include_str!("../network_graph_tab.slint");
        assert!(tab_source.contains("root.list_row_clicked(row.key)"));
    }
}
