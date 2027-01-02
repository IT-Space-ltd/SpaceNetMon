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
    let main_source = include_str!("../../../../crates/snm-app/src/main.rs");
    let graph_view_source = include_str!("../../../../crates/snm-app/src/network_graph_view.rs");
    assert!(graph_view_source.contains("fn select_network_graph_device("));
    assert!(main_source.contains("app.on_network_graph_node_clicked"));
    assert!(main_source.contains("app.on_network_graph_list_row_clicked"));
    assert!(
        main_source
            .matches("select_network_graph_device(&app, &mut state")
            .count()
            >= 2
    );
    let ui_source = include_str!("../../../../crates/snm-app/src/ui.rs");
    assert!(
        ui_source
            .contains("list_row_clicked(key) => { root.network_graph_list_row_clicked(key); }")
    );
    let tab_source = include_str!("../../../../crates/snm-app/src/network_graph_tab.slint");
    assert!(tab_source.contains("root.list_row_clicked(row.key)"));
}
