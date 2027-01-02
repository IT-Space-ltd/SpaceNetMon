use super::*;
use crate::network::DeviceKind;

fn device(id: &str, cluster: &str, online: bool) -> NetworkDevice {
    NetworkDevice {
        id: id.to_string(),
        ipv4_addresses: vec![format!("192.168.1.{}", id.len() % 200 + 2)],
        kind: DeviceKind::Unknown,
        last_seen: id.len() as i64,
        online,
        cluster: cluster.to_string(),
        ..Default::default()
    }
}

#[test]
fn layout_is_deterministic_and_bounded() {
    let mut devices = vec![NetworkDevice {
        id: THIS_COMPUTER_ID.to_string(),
        kind: DeviceKind::ThisComputer,
        online: true,
        cluster: "host:this-computer".into(),
        ..Default::default()
    }];
    devices.push(NetworkDevice {
        id: "mac:aa:bb:cc:00:00:01".into(),
        gateway: true,
        online: true,
        cluster: "physical:enp1s0".into(),
        ..Default::default()
    });
    for index in 0_usize..80 {
        devices.push(device(
            &format!("mac:aa:bb:cc:00:01:{index:02x}"),
            if index.is_multiple_of(2) {
                "physical:enp1s0"
            } else {
                "virtual:docker0"
            },
            !index.is_multiple_of(3),
        ));
    }
    let request = GraphLayoutRequest {
        revision: 7,
        devices,
        include_internet: true,
        ..Default::default()
    };
    let first = compute_layout(&request);
    let second = compute_layout(&request);
    assert_eq!(first, second);
    assert_eq!(first.revision, 7);
    assert!(first.nodes.len() <= MAX_GRAPH_NODES);
    assert!(first.nodes.iter().any(|node| node.internet));
    assert!(first.nodes.iter().any(|node| node.this_computer));
    assert!(first.nodes.iter().any(|node| node.gateway));
    for node in &first.nodes {
        assert!(node.x.abs() <= GRAPH_WORLD_LIMIT);
        assert!(node.y.abs() <= GRAPH_WORLD_LIMIT);
    }
}

#[test]
fn layout_caps_to_five_hundred_nodes() {
    let mut devices = Vec::new();
    for index in 0..650 {
        devices.push(device(
            &format!("ip:192.168.2.{index}"),
            "physical:enp1s0",
            true,
        ));
    }
    let result = compute_layout(&GraphLayoutRequest {
        devices,
        include_internet: true,
        ..Default::default()
    });
    assert_eq!(result.nodes.len(), MAX_GRAPH_NODES);
    assert_eq!(result.truncated_devices, 151);
    for node in &result.nodes {
        assert!(node.x.abs() <= GRAPH_WORLD_LIMIT);
        assert!(node.y.abs() <= GRAPH_WORLD_LIMIT);
    }
}

#[test]
fn layout_device_signature_tracks_effective_inventory() {
    let devices = vec![device("mac:aa:bb:cc:00:00:03", "physical:enp1s0", true)];
    let signature = layout_device_signature(&devices, true);
    assert_eq!(signature, layout_device_signature(&devices, true));
    let mut newer = devices.clone();
    newer[0].last_seen += 1;
    assert_eq!(signature, layout_device_signature(&newer, true));
    let mut offline = devices.clone();
    offline[0].online = false;
    assert_ne!(signature, layout_device_signature(&offline, true));
    assert_ne!(signature, layout_device_signature(&[], true));
}

#[test]
fn manual_positions_round_trip_and_win() {
    let mut positions = BTreeMap::new();
    positions.insert(
        "mac:aa:bb:cc:00:00:02".to_string(),
        GraphPosition {
            x: 321.5,
            y: -123.0,
        },
    );
    let encoded = encode_positions(&positions);
    assert_eq!(decode_positions(&encoded), positions);
    assert!(decode_positions("not json").is_empty());
    let mut with_virtual = positions.clone();
    with_virtual.insert(
        "app:transient".to_string(),
        GraphPosition { x: 1.0, y: 2.0 },
    );
    assert!(!encode_positions(&with_virtual).contains("app:transient"));
    assert_eq!(
        decode_positions(&encode_positions(&with_virtual)),
        positions
    );
    let mut test_device = device("mac:aa:bb:cc:00:00:02", "physical:enp1s0", true);
    test_device.gateway = true;
    let result = compute_layout(&GraphLayoutRequest {
        devices: vec![test_device],
        manual_positions: positions,
        ..Default::default()
    });
    let node = result
        .nodes
        .iter()
        .find(|node| node.id == "mac:aa:bb:cc:00:00:02")
        .expect("gateway node");
    assert!((node.x - 321.5).abs() < f32::EPSILON);
    assert!((node.y + 123.0).abs() < f32::EPSILON);

    let mut internet_positions = BTreeMap::new();
    internet_positions.insert(
        INTERNET_NODE_ID.to_string(),
        GraphPosition { x: 44.0, y: -88.0 },
    );
    let internet_result = compute_layout(&GraphLayoutRequest {
        devices: Vec::new(),
        manual_positions: internet_positions,
        include_internet: true,
        ..Default::default()
    });
    let internet = internet_result
        .nodes
        .iter()
        .find(|node| node.internet)
        .expect("internet node");
    assert!((internet.x - 44.0).abs() < f32::EPSILON);
    assert!((internet.y + 88.0).abs() < f32::EPSILON);
}

fn virtual_input(
    id: &str,
    parent: &str,
    kind: GraphVirtualKind,
    rank: u32,
) -> GraphVirtualNodeInput {
    GraphVirtualNodeInput {
        id: id.to_string(),
        parent_id: parent.to_string(),
        kind,
        rank,
    }
}

#[test]
fn virtual_layout_is_deterministic_and_capped_with_more_marker() {
    let mut virtual_nodes = Vec::new();
    for index in 0..48 {
        virtual_nodes.push(virtual_input(
            &format!("app:example{index:02}"),
            INTERNET_NODE_ID,
            GraphVirtualKind::Application,
            index,
        ));
    }
    virtual_nodes.push(virtual_input(
        GRAPH_MORE_NODE_ID,
        INTERNET_NODE_ID,
        GraphVirtualKind::More,
        0,
    ));
    let request = GraphLayoutRequest {
        devices: Vec::new(),
        include_internet: true,
        virtual_nodes,
        ..Default::default()
    };
    let first = compute_layout(&request);
    let second = compute_layout(&request);
    assert_eq!(first, second);
    let virtual_count = first
        .nodes
        .iter()
        .filter(|node| node.virtual_kind != GraphVirtualKind::None)
        .count();
    assert_eq!(virtual_count, MAX_VIRTUAL_GRAPH_NODES);
    assert_eq!(
        first
            .nodes
            .iter()
            .filter(|node| node.virtual_kind == GraphVirtualKind::More)
            .count(),
        1
    );
    assert!(first.nodes.iter().any(|node| node.internet));
    for node in first.nodes.iter().filter(|node| {
        node.virtual_kind == GraphVirtualKind::Application
            || node.virtual_kind == GraphVirtualKind::Destination
    }) {
        assert!(node.cluster == "internet-virtual");
        assert!(!node.parent_id.is_empty());
    }
}

#[test]
fn collapsing_virtual_expansion_restores_exact_physical_layout() {
    let devices = vec![
        NetworkDevice {
            id: THIS_COMPUTER_ID.to_string(),
            kind: DeviceKind::ThisComputer,
            online: true,
            cluster: "host:this-computer".into(),
            ..Default::default()
        },
        NetworkDevice {
            id: "mac:aa:bb:cc:00:00:01".into(),
            gateway: true,
            online: true,
            cluster: "physical:enp1s0".into(),
            ..Default::default()
        },
        device("mac:aa:bb:cc:00:00:02", "physical:enp1s0", true),
    ];
    let base_request = GraphLayoutRequest {
        revision: 10,
        devices: devices.clone(),
        include_internet: true,
        ..Default::default()
    };
    let base = compute_layout(&base_request);
    let expanded = compute_layout(&GraphLayoutRequest {
        virtual_nodes: vec![
            virtual_input(
                "app:browser",
                INTERNET_NODE_ID,
                GraphVirtualKind::Application,
                0,
            ),
            virtual_input("dest:abc", "app:browser", GraphVirtualKind::Destination, 0),
            virtual_input(
                GRAPH_MORE_NODE_ID,
                INTERNET_NODE_ID,
                GraphVirtualKind::More,
                0,
            ),
        ],
        ..base_request.clone()
    });
    assert!(
        expanded
            .nodes
            .iter()
            .any(|node| node.virtual_kind == GraphVirtualKind::Application)
    );
    let collapsed_physical = expanded
        .nodes
        .iter()
        .filter(|node| node.virtual_kind == GraphVirtualKind::None)
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(collapsed_physical, base.nodes);
    let collapsed = compute_layout(&base_request);
    assert_eq!(collapsed.nodes, base.nodes);
}

#[test]
fn virtual_nodes_change_layout_signature_but_are_not_positioned_from_saved_pins() {
    let virtual_nodes = vec![virtual_input(
        "app:browser",
        INTERNET_NODE_ID,
        GraphVirtualKind::Application,
        0,
    )];
    let inventory = layout_device_signature(&[], true);
    let positions = BTreeMap::from([(
        "app:browser".to_string(),
        GraphPosition { x: 999.0, y: 999.0 },
    )]);
    let without = graph_input_signature(&inventory, &BTreeMap::new(), true, &[]);
    let without_with_stray_pin = graph_input_signature(&inventory, &positions, true, &[]);
    let with = graph_input_signature(&inventory, &positions, true, &virtual_nodes);
    assert_eq!(without, without_with_stray_pin);
    assert_ne!(without, with);
    let result = compute_layout(&GraphLayoutRequest {
        devices: Vec::new(),
        manual_positions: positions,
        include_internet: true,
        virtual_nodes,
        ..Default::default()
    });
    let app = result
        .nodes
        .iter()
        .find(|node| node.id == "app:browser")
        .expect("virtual app node");
    assert!((app.x - 999.0).abs() > 1.0 && (app.y - 999.0).abs() > 1.0);
}

#[test]
fn hidden_tab_never_requests_layout() {
    assert!(!should_request_layout(1, true, 2, 1, false));
    assert!(!should_request_layout(
        NETWORK_GRAPH_TAB_ID,
        false,
        2,
        1,
        false
    ));
    assert!(!should_request_layout(
        NETWORK_GRAPH_TAB_ID,
        true,
        2,
        1,
        true
    ));
    assert!(should_request_layout(
        NETWORK_GRAPH_TAB_ID,
        true,
        2,
        1,
        false
    ));
}

#[test]
fn edge_geometry_and_traffic_width_are_bounded() {
    let edge = edge_geometry(0.0, 0.0, 30.0, 40.0);
    assert!((edge.length - 50.0).abs() < f32::EPSILON);
    assert!((edge.angle_degrees - 53.13).abs() < 0.01);
    assert!(traffic_thickness(1, 0) < traffic_thickness(12, 0));
    assert!(traffic_thickness(1, 100) < traffic_thickness(1, 10_000_000));
    assert!(traffic_thickness(100, u64::MAX) <= 7.0);
}

#[test]
fn viewport_culling_and_fit_are_deterministic() {
    let nodes = vec![
        GraphLayoutNode {
            id: "a".into(),
            x: -100.0,
            y: 0.0,
            ..Default::default()
        },
        GraphLayoutNode {
            id: "b".into(),
            x: 100.0,
            y: 50.0,
            ..Default::default()
        },
    ];
    let fit = fit_view(&nodes, 800.0, 600.0);
    let repeat = fit_view(&nodes, 800.0, 600.0);
    assert_eq!(
        (fit.0.to_bits(), fit.1.to_bits(), fit.2.to_bits()),
        (repeat.0.to_bits(), repeat.1.to_bits(), repeat.2.to_bits())
    );
    assert!(node_visible_in_viewport(
        0.0, 0.0, 0.0, 0.0, 1.0, 800.0, 600.0
    ));
    assert!(!node_visible_in_viewport(
        10_000.0, 0.0, 0.0, 0.0, 1.0, 800.0, 600.0
    ));
}

#[test]
fn offline_node_visuals_are_not_color_only() {
    let offline = node_visuals(true);
    let online = node_visuals(false);
    assert_eq!(offline.offline_label, "offline");
    assert!(offline.opacity < online.opacity);
    assert_ne!(offline.corner_radius, online.corner_radius);
    assert_eq!(online.offline_label, "");
}

#[test]
fn network_graph_settings_index_matches_ui() {
    let titles = network_graph_settings_titles();
    assert_eq!(
        titles[NETWORK_GRAPH_SETTINGS_INDEX as usize],
        "Network graph"
    );
    assert_eq!(titles.len(), 9);
    assert_eq!(settings_category_or_zero(-1, titles.len()), 0);
    assert_eq!(settings_category_or_zero(99, titles.len()), 0);
    assert_eq!(
        settings_category_or_zero(NETWORK_GRAPH_SETTINGS_INDEX, titles.len()),
        NETWORK_GRAPH_SETTINGS_INDEX as usize
    );

    // Keep the pure helper honest against the real Slint settings/tab
    // declarations without compiling the UI crate in this library test.
    let ui_source = include_str!("../../../../crates/snm-app/src/ui.rs");
    assert!(ui_source.contains(
            r#"settings_titles: ["General", "Network", "Threat intelligence", "Adblock lists", "Data & storage", "Scorecard", "Network graph", "Assistant", "About"]"#
        ));
    assert!(ui_source.contains("settings_category_safe"));
    assert!(ui_source.contains("if root.settings_category_safe == 7: VerticalLayout"));
    assert!(ui_source.contains("if root.settings_category_safe == 8: VerticalLayout"));
    assert!(ui_source.contains("text: root.about_changelog"));
    assert!(ui_source.contains("selected: root.current_tab == 11"));
    assert!(ui_source.contains("if root.current_tab == 11: NetworkGraphTab"));

    let main_source = include_str!("../../../../crates/snm-app/src/main.rs");
    assert!(main_source.contains("set_about_version(env!(\"CARGO_PKG_VERSION\").into())"));
    assert!(
        main_source.contains("set_about_changelog(include_str!(\"../../../CHANGELOG.md\").into())")
    );
}

#[test]
fn forwarding_off_device_rule_actions_are_visible_but_disabled() {
    // NG-13/FD03 integration is declarative Slint UI. Keep this pure source
    // regression check in the non-UI library so the implementation phase can
    // prove the action cannot silently vanish when forwarding is disabled.
    let ui_source = include_str!("../../../../crates/snm-app/src/ui.rs");
    assert!(ui_source.contains("if root.detail_item_key != \"this-computer\": DetailActionButton"));
    assert!(ui_source.contains("enabled: root.network_forwarding_available"));
    assert!(ui_source.contains(
        "Forwarding is off or unavailable; enable Firewall → Forwarding to create device rules"
    ));
}
