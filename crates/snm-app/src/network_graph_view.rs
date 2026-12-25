use crate::*;

pub(crate) fn is_lan_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            (v4.is_private() || v4.is_link_local())
                && !v4.is_loopback()
                && !v4.is_unspecified()
                && !v4.is_multicast()
        }
        std::net::IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            ((first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80)
                && !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
        }
    }
}

pub(crate) fn is_lan_endpoint(ip: &str) -> bool {
    ip.parse::<std::net::IpAddr>()
        .map(is_lan_ip)
        .unwrap_or(false)
}

pub(crate) fn is_internet_expansion_endpoint(ip: &str) -> bool {
    let Ok(ip) = ip.parse::<std::net::IpAddr>() else {
        return false;
    };
    if is_lan_ip(ip) {
        return false;
    }
    match ip {
        std::net::IpAddr::V4(v4) => !v4.is_loopback() && !v4.is_unspecified() && !v4.is_multicast(),
        std::net::IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unspecified() && !v6.is_multicast(),
    }
}

pub(crate) fn interface_selection_set(raw: &str, all_names: &[String]) -> HashSet<String> {
    if raw == "*" {
        return all_names.iter().cloned().collect();
    }
    raw.lines()
        .filter(|line| !line.is_empty())
        .map(|line| line.to_string())
        .collect()
}

pub(crate) fn encode_interface_selection(
    selected: &HashSet<String>,
    total_interfaces: usize,
) -> String {
    if selected.is_empty() {
        return "<none>".into();
    }
    if total_interfaces > 0 && selected.len() >= total_interfaces {
        return "*".into();
    }
    let mut values = selected.iter().cloned().collect::<Vec<_>>();
    values.sort();
    values.join("\n")
}

pub(crate) fn interface_selection_text(raw: &str) -> String {
    if raw == "*" {
        "All interfaces".into()
    } else if raw == "<none>" {
        "None".into()
    } else if raw.is_empty() {
        "All interfaces".into()
    } else {
        let count = raw.lines().filter(|line| !line.is_empty()).count();
        if count == 1 {
            raw.lines().next().unwrap_or_default().to_string()
        } else {
            format!("{count} interfaces")
        }
    }
}

pub(crate) fn lan_scan_target_summary(interface: &models::NetworkInterfaceInfo) -> (usize, String) {
    let mut targets = BTreeSet::new();
    let mut rejections = Vec::new();
    for part in interface.addresses.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (address_text, prefix_text) = part.split_once('/').unwrap_or((part, ""));
        let Ok(address) = address_text.trim().parse::<std::net::IpAddr>() else {
            continue;
        };
        let prefix = prefix_text.trim().parse::<u8>().unwrap_or(match address {
            std::net::IpAddr::V4(_) => 24,
            std::net::IpAddr::V6(_) => 64,
        });
        match network::discovery::targets_for_network(&interface.name, address, prefix, 0) {
            Ok(found) => targets.extend(found.into_iter().map(|target| target.ip)),
            Err(rejection) => rejections.push(rejection.explanation()),
        }
    }
    let count = targets
        .len()
        .min(network::discovery::MAX_TARGETS_PER_INTERFACE);
    if count == 0 {
        (
            0,
            rejections
                .first()
                .copied()
                .unwrap_or("no directly attached private scan target range")
                .to_string(),
        )
    } else {
        (
            count,
            format!(
                "{count} bounded target(s); RFC1918/ULA/link-local only, public ranges refused"
            ),
        )
    }
}

pub(crate) fn network_graph_kind_label(kind: network::DeviceKind) -> &'static str {
    match kind {
        network::DeviceKind::Laptop => "laptop",
        network::DeviceKind::Desktop => "desktop",
        network::DeviceKind::Phone => "phone",
        network::DeviceKind::Tablet => "tablet",
        network::DeviceKind::Tv => "TV",
        network::DeviceKind::Speaker => "speaker",
        network::DeviceKind::Printer => "printer",
        network::DeviceKind::Router => "router",
        network::DeviceKind::SwitchAccessPoint => "switch/AP",
        network::DeviceKind::Nas => "NAS",
        network::DeviceKind::Camera => "camera",
        network::DeviceKind::GameConsole => "game console",
        network::DeviceKind::SmartHome => "smart home",
        network::DeviceKind::ThisComputer => "this computer",
        network::DeviceKind::Unknown => "unknown",
    }
}

pub(crate) fn network_graph_kind_index(kind: Option<network::DeviceKind>) -> i32 {
    match kind {
        None => 0,
        Some(network::DeviceKind::Unknown) => 1,
        Some(network::DeviceKind::Laptop) => 2,
        Some(network::DeviceKind::Desktop) => 3,
        Some(network::DeviceKind::Phone) => 4,
        Some(network::DeviceKind::Tablet) => 5,
        Some(network::DeviceKind::Tv) => 6,
        Some(network::DeviceKind::Speaker) => 7,
        Some(network::DeviceKind::Printer) => 8,
        Some(network::DeviceKind::Router) => 9,
        Some(network::DeviceKind::SwitchAccessPoint) => 10,
        Some(network::DeviceKind::Nas) => 11,
        Some(network::DeviceKind::Camera) => 12,
        Some(network::DeviceKind::GameConsole) => 13,
        Some(network::DeviceKind::SmartHome) => 14,
        Some(network::DeviceKind::ThisComputer) => 15,
    }
}

pub(crate) fn network_graph_kind_for_index(index: i32) -> Option<network::DeviceKind> {
    match index {
        1 => Some(network::DeviceKind::Unknown),
        2 => Some(network::DeviceKind::Laptop),
        3 => Some(network::DeviceKind::Desktop),
        4 => Some(network::DeviceKind::Phone),
        5 => Some(network::DeviceKind::Tablet),
        6 => Some(network::DeviceKind::Tv),
        7 => Some(network::DeviceKind::Speaker),
        8 => Some(network::DeviceKind::Printer),
        9 => Some(network::DeviceKind::Router),
        10 => Some(network::DeviceKind::SwitchAccessPoint),
        11 => Some(network::DeviceKind::Nas),
        12 => Some(network::DeviceKind::Camera),
        13 => Some(network::DeviceKind::GameConsole),
        14 => Some(network::DeviceKind::SmartHome),
        15 => Some(network::DeviceKind::ThisComputer),
        _ => None,
    }
}

pub(crate) fn network_graph_cluster_values(devices: &[network::NetworkDevice]) -> Vec<String> {
    devices
        .iter()
        .map(|device| device.cluster.trim())
        .filter(|cluster| !cluster.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(str::to_string)
        .collect()
}

pub(crate) fn network_graph_filter_type_index(filter: &network::graph_filter::GraphFilter) -> i32 {
    if filter.kinds.len() == 1 {
        network_graph_kind_index(filter.kinds.iter().next().copied())
    } else {
        0
    }
}

pub(crate) fn network_graph_filter_cluster_index(
    devices: &[network::NetworkDevice],
    filter: &network::graph_filter::GraphFilter,
) -> i32 {
    if filter.cluster.trim().is_empty() {
        return 0;
    }
    network_graph_cluster_values(devices)
        .iter()
        .position(|cluster| cluster == filter.cluster.trim())
        .map(|index| index as i32 + 1)
        .unwrap_or(0)
}

pub(crate) fn sync_network_graph_view_properties(app: &AppWindow, state: &AppState) {
    app.set_network_graph_view_index(state.network_graph_view_index);
    app.set_network_graph_internet_expanded(state.network_graph_internet_expanded);
    app.set_network_graph_search_text(state.network_graph_filter.query.clone().into());
    app.set_network_graph_type_filter_index(network_graph_filter_type_index(
        &state.network_graph_filter,
    ));
    app.set_network_graph_online_only(state.network_graph_filter.online_only);
    app.set_network_graph_findings_only(state.network_graph_filter.has_findings);
    app.set_network_graph_new_only(state.network_graph_filter.new_only);
    app.set_network_graph_cluster_filter_index(network_graph_filter_cluster_index(
        &state.network_devices,
        &state.network_graph_filter,
    ));
    app.set_network_graph_list_sort_column(state.network_graph_list_sort_column);
    app.set_network_graph_list_sort_ascending(state.network_graph_list_sort_ascending);
    let mut cluster_model = vec![SharedString::from("All clusters")];
    cluster_model.extend(
        network_graph_cluster_values(&state.network_devices)
            .into_iter()
            .map(SharedString::from),
    );
    set_model(
        app,
        "network_graph_cluster_filter_model",
        cluster_model,
        AppWindow::set_network_graph_cluster_filter_model,
    );
}

pub(crate) fn network_graph_list_row(
    item: network::graph_filter::GraphListItem,
    selected_id: Option<&str>,
) -> NetworkGraphListRow {
    let traffic = item
        .traffic_last_hour
        .map(|volume| {
            format!(
                "↓ {} · ↑ {}",
                assistant::settings::format_bytes(volume.rx),
                assistant::settings::format_bytes(volume.tx)
            )
        })
        .unwrap_or_else(|| "not measured".to_string());
    NetworkGraphListRow {
        key: item.id.clone().into(),
        name: item.name.into(),
        ip: if item.ip.is_empty() {
            "no IP".into()
        } else {
            item.ip.into()
        },
        mac: if item.mac.is_empty() {
            "unknown".into()
        } else {
            item.mac.into()
        },
        vendor: if item.vendor.is_empty() {
            "unknown".into()
        } else {
            item.vendor.into()
        },
        kind_label: network_graph_kind_label(item.kind).into(),
        status: if item.online { "online" } else { "offline" }.into(),
        last_seen: if item.last_seen > 0 {
            format_ts(item.last_seen).into()
        } else {
            "unknown".into()
        },
        findings: item.findings.to_string().into(),
        traffic: traffic.into(),
        selected: selected_id == Some(item.id.as_str()),
    }
}

pub(crate) fn build_network_graph_list_rows(
    devices: &[network::NetworkDevice],
    filter: &network::graph_filter::GraphFilter,
    graph_info: &network::graph_info::GraphInfoContext,
    sort_column: i32,
    ascending: bool,
    selected_id: Option<&str>,
) -> (Vec<NetworkGraphListRow>, usize, usize) {
    let mut items = network::graph_filter::list_items(devices, filter, graph_info);
    let matched = items.len();
    network::graph_filter::sort_list_items(
        &mut items,
        network::graph_filter::GraphListColumn::from_index(sort_column),
        ascending,
    );
    let omitted = network::graph_filter::cap_list_items(&mut items);
    let rows = items
        .into_iter()
        .map(|item| network_graph_list_row(item, selected_id))
        .collect();
    (rows, matched, omitted)
}

pub(crate) fn select_network_graph_device(app: &AppWindow, state: &mut AppState, key: String) {
    if key == network::graph::INTERNET_NODE_ID {
        show_internet_node_details(app, state);
        return;
    }
    state.network_graph_selected_id = Some(key.clone());
    state.network_graph_assistant_highlights.clear();
    let device = state
        .network_devices
        .iter()
        .find(|device| device.id == key)
        .cloned();
    update_network_graph_model(app, state);
    if let Some(device) = device {
        show_network_device_details(app, state, &device);
    }
}

pub(crate) fn network_graph_traffic_last_hour(
    state: &AppState,
    devices: &[network::NetworkDevice],
) -> BTreeMap<String, network::graph_info::TrafficVolume> {
    let capture = state
        .capture_state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let now_minute = now_unix().max(0) as u64 / 60;
    let oldest_minute = now_minute.saturating_sub(59);
    let mut by_ip = HashMap::<String, network::graph_info::TrafficVolume>::new();
    for (key, minutes) in capture.conn_minute_activity.iter() {
        let Some(remote_ip) = network::graph_info::connection_key_remote_ip(key) else {
            continue;
        };
        let Ok(parsed_ip) = remote_ip.parse::<std::net::IpAddr>() else {
            continue;
        };
        let mut total = network::graph_info::TrafficVolume::default();
        for (minute, bytes) in minutes {
            if *minute < oldest_minute {
                continue;
            }
            total.rx = total.rx.saturating_add(bytes.rx);
            total.tx = total.tx.saturating_add(bytes.tx);
        }
        if total.total() > 0 {
            let entry = by_ip.entry(parsed_ip.to_string()).or_default();
            entry.rx = entry.rx.saturating_add(total.rx);
            entry.tx = entry.tx.saturating_add(total.tx);
        }
    }
    drop(capture);

    let mut by_device = BTreeMap::new();
    for device in devices {
        let mut total = network::graph_info::TrafficVolume::default();
        for address in device
            .ipv4_addresses
            .iter()
            .chain(device.ipv6_addresses.iter())
        {
            let Ok(parsed_ip) = address.parse::<std::net::IpAddr>() else {
                continue;
            };
            if let Some(bytes) = by_ip.get(&parsed_ip.to_string()) {
                total.rx = total.rx.saturating_add(bytes.rx);
                total.tx = total.tx.saturating_add(bytes.tx);
            }
        }
        if total.total() > 0 {
            by_device.insert(device.id.clone(), total);
        }
    }
    by_device
}

pub(crate) fn network_graph_info_context(
    state: &AppState,
    devices: &[network::NetworkDevice],
    include_traffic: bool,
) -> network::graph_info::GraphInfoContext {
    let traffic_last_hour = if include_traffic {
        network_graph_traffic_last_hour(state, devices)
    } else {
        BTreeMap::new()
    };
    let prompts = LAST_FIREWALL_PROMPTS
        .lock()
        .map(|prompts| prompts.clone())
        .unwrap_or_default();
    let evidence = firewall_ui::with_last_firewall_status(|status| {
        network::graph_info::collect_device_evidence(devices, status, &prompts, &traffic_last_hour)
    });
    network::graph_info::GraphInfoContext {
        now_unix: now_unix(),
        device_findings: if state.assistant_review_enabled {
            state
                .assistant_result
                .as_ref()
                .map(|result| result.device_findings.clone())
                .unwrap_or_default()
        } else {
            BTreeMap::new()
        },
        evidence,
    }
}

pub(crate) fn live_internet_expansion_connections(
    state: &AppState,
) -> Vec<network::graph_expand::InternetExpansionConnection> {
    let capture = state
        .capture_state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    state
        .rows
        .values()
        .filter(|conn| {
            !conn.is_local
                && !conn.remote_ip.trim().is_empty()
                && is_internet_expansion_endpoint(&conn.remote_ip)
                && conn.remote_port != 0
                && !conn.state.eq_ignore_ascii_case("LISTEN")
        })
        .filter_map(|conn| {
            let item_key = scorecard::item_key_for_connection(conn)?;
            let app_key = scorecard::app_key(conn);
            if app_key.is_empty() {
                return None;
            }
            let bytes = capture
                .conn_bytes
                .peek(&conn.key)
                .map(|bytes| bytes.rx.saturating_add(bytes.tx))
                .unwrap_or_default();
            let geo = state.geo_lookup_profiled(&conn.remote_ip);
            Some(network::graph_expand::InternetExpansionConnection {
                connection_key: conn.key.clone(),
                app_key,
                app_name: conn.app.clone(),
                exe: conn.exe.clone(),
                pid: conn.pid,
                item_key,
                network_owner: geo.asn_org,
                country: if geo.country_name.is_empty() {
                    geo.country_code
                } else {
                    geo.country_name
                },
                bytes,
            })
        })
        .collect()
}

pub(crate) fn build_current_internet_expansion(
    state: &AppState,
    expanded_app: Option<&str>,
) -> network::graph_expand::InternetExpansion {
    let connections = live_internet_expansion_connections(state);
    let scores = state
        .scorecard_items
        .iter()
        .map(|item| network::graph_expand::InternetExpansionScoreOwned {
            item_key: item.item_key.clone(),
            app_key: item.app_key.clone(),
            band_index: item.band_index(),
            attention_score: item.result.attention_score,
        })
        .collect::<Vec<_>>();
    network::graph_expand::build_internet_expansion(&connections, &scores, expanded_app)
}

pub(crate) fn refresh_network_graph_expansion(app: &AppWindow, state: &mut AppState) {
    if !state.network_graph_internet_expanded || !app.get_network_graph_overlay_enabled() {
        state.network_graph_expansion = network::graph_expand::InternetExpansion::default();
        return;
    }
    let expansion = build_current_internet_expansion(state, state.expanded_app.as_deref());
    if state.expanded_app.is_some() && !expansion.expanded_app_valid {
        // A transient application expansion is meaningful only while that
        // application remains one of the twelve visible live-traffic nodes.
        // Drop the selection instead of retaining a hidden parent forever.
        state.expanded_app = None;
        state.network_graph_expansion = build_current_internet_expansion(state, None);
    } else {
        state.network_graph_expansion = expansion;
    }
}

pub(crate) fn expansion_band_label(band_index: Option<i32>) -> &'static str {
    match band_index {
        Some(2) => "High attention",
        Some(1) => "Review",
        Some(0) => "Low",
        _ => "not scored",
    }
}

pub(crate) fn compact_connection_count(count: u32) -> String {
    if count == 1 {
        "1 conn".to_string()
    } else {
        format!("{count} conn")
    }
}

pub(crate) fn open_scorecard_item_from_graph(
    app: &AppWindow,
    state: &mut AppState,
    item_key: &str,
    score_result_exists: bool,
) {
    state.scorecard_graph_navigation_suppress_once = true;
    app.set_current_tab(scorecard::SCORECARD_TAB_ID);
    let Some(item) = state
        .scorecard_items
        .iter()
        .find(|item| item.item_key == item_key)
        .cloned()
    else {
        let message = if score_result_exists {
            "The Scorecard result referenced by this graph node is stale; the expansion did not start a new scoring run"
        } else {
            "No existing Scorecard result is available for this destination group; the expansion did not start a scoring run"
        };
        app.set_status_text(message.into());
        app.set_scorecard_status_text(message.into());
        return;
    };
    app.set_scorecard_mode_index(1);
    state.scorecard_selected_key = Some(item.item_key.clone());
    refresh_scorecard_table(app, state);
    open_scorecard_item_details(app, state, &item);
    app.set_scorecard_status_text(
        "Opened the existing Scorecard item without starting a scoring run".into(),
    );
}

pub(crate) fn ensure_network_graph_layout(app: &AppWindow, state: &mut AppState) {
    let include_internet = app.get_network_graph_overlay_enabled();
    let inventory_signature =
        network::graph::layout_device_signature(&state.network_devices, include_internet);
    let signature = network::graph::graph_input_signature(
        &inventory_signature,
        &state.network_graph_manual_positions,
        include_internet,
        &state.network_graph_expansion.virtual_nodes,
    );
    if !network::graph::should_request_layout(
        app.get_current_tab(),
        app.window().is_visible(),
        signature,
        state.network_graph_layout_applied_signature,
        state.network_graph_layout_in_flight,
    ) {
        return;
    }
    let request = network::graph::GraphLayoutRequest {
        revision: signature,
        devices: state.network_devices.clone(),
        manual_positions: state.network_graph_manual_positions.clone(),
        include_internet,
        virtual_nodes: state.network_graph_expansion.virtual_nodes.clone(),
    };
    let sender = NETWORK_GRAPH_LAYOUT_TX
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    if let Some(sender) = sender
        && sender.try_send(request).is_ok()
    {
        state.network_graph_layout_in_flight = true;
        app.set_network_graph_status_text(
            "Computing deterministic layout on the worker thread…".into(),
        );
    }
}

pub(crate) fn graph_edge_row(
    geometry: network::graph::GraphEdgeGeometry,
    thickness: f32,
    kind: i32,
    style: i32,
    upload_dominant: bool,
) -> NetworkGraphEdgeRow {
    NetworkGraphEdgeRow {
        x1: geometry.x1,
        y1: geometry.y1,
        x2: geometry.x2,
        y2: geometry.y2,
        center_x: geometry.center_x,
        center_y: geometry.center_y,
        length: geometry.length.max(1.0),
        angle: geometry.angle_degrees,
        thickness,
        kind,
        style,
        upload_dominant,
    }
}

pub(crate) fn refresh_network_graph_if_visible(app: &AppWindow, state: &mut AppState) {
    if app.get_current_tab() == network::graph::NETWORK_GRAPH_TAB_ID && app.window().is_visible() {
        update_network_graph_model(app, state);
    }
}

pub(crate) fn update_network_graph_model(app: &AppWindow, state: &mut AppState) {
    let benchmark_started = snm_app::benchmark::timer();
    refresh_network_graph_expansion(app, state);
    ensure_network_graph_layout(app, state);
    sync_network_graph_view_properties(app, state);
    let devices = state.network_devices.as_slice();
    let include_traffic = state.network_graph_view_index == 1;
    let graph_info = network_graph_info_context(state, devices, include_traffic);
    let (list_rows, matched_devices, omitted_list_rows) = build_network_graph_list_rows(
        devices,
        &state.network_graph_filter,
        &graph_info,
        state.network_graph_list_sort_column,
        state.network_graph_list_sort_ascending,
        state.network_graph_selected_id.as_deref(),
    );
    let list_row_count = list_rows.len();
    set_model(
        app,
        "network_graph_list_rows",
        list_rows,
        AppWindow::set_network_graph_list_rows,
    );
    app.set_network_graph_list_more_text(
        if omitted_list_rows > 0 {
            format!(
                "First {} matching rows shown; {omitted_list_rows} more matches are hidden by the row cap",
                network::graph_filter::MAX_GRAPH_LIST_ROWS
            )
        } else {
            String::new()
        }
        .into(),
    );
    let Some(layout) = state.network_graph_layout.as_ref() else {
        set_model(
            app,
            "network_graph_nodes",
            Vec::<NetworkGraphNodeRow>::new(),
            AppWindow::set_network_graph_nodes,
        );
        set_model(
            app,
            "network_graph_edges",
            Vec::<NetworkGraphEdgeRow>::new(),
            AppWindow::set_network_graph_edges,
        );
        app.set_network_graph_counts_text(
            format!(
                "{matched_devices} of {} devices match · layout pending",
                devices.len()
            )
            .into(),
        );
        snm_app::benchmark::log_elapsed(
            "network_graph_update",
            || format!("nodes=0 edges=0 list_rows={list_row_count} state=layout-pending"),
            benchmark_started,
        );
        return;
    };
    let device_by_id = devices
        .iter()
        .map(|device| (device.id.as_str(), device))
        .collect::<HashMap<_, _>>();
    let expansion = &state.network_graph_expansion;
    let mut rows = Vec::with_capacity(layout.nodes.len());
    for node in &layout.nodes {
        let is_virtual = node.virtual_kind != network::graph::GraphVirtualKind::None;
        if !node.internet && !is_virtual && !device_by_id.contains_key(node.id.as_str()) {
            continue;
        }
        if is_virtual
            && !expansion.applications.contains_key(&node.id)
            && !expansion.destinations.contains_key(&node.id)
            && !(node.id == network::graph::GRAPH_MORE_NODE_ID && expansion.more_count > 0)
        {
            // A layout worker result can be one refresh behind live expansion
            // state. Never render stale transient nodes as fake physical inventory.
            continue;
        }
        let (ip, name, kind, confidence, icon, band): (
            String,
            String,
            String,
            String,
            slint::Image,
            i32,
        ) = if node.internet {
            (
                "outside".to_string(),
                "Internet".to_string(),
                "Internet".to_string(),
                "".to_string(),
                icons::internet_node_icon(),
                -1,
            )
        } else if let Some(application) = expansion.applications.get(&node.id) {
            (
                compact_connection_count(application.connections),
                application.app_name.clone(),
                expansion_band_label(application.band_index).to_string(),
                assistant::settings::format_bytes(application.bytes),
                {
                    let hints = process_icon_hints(
                        state,
                        application.pid,
                        &application.app_name,
                        &application.exe,
                    );
                    state.icon_cache.icon_for_process_with_hints(
                        &application.app_name,
                        &application.exe,
                        application.pid,
                        &hints,
                    )
                },
                application.band_index.unwrap_or(-1),
            )
        } else if let Some(destination) = expansion.destinations.get(&node.id) {
            (
                destination.country.clone(),
                destination.network_owner.clone(),
                compact_connection_count(destination.connections),
                assistant::settings::format_bytes(destination.bytes),
                icons::globe_icon(),
                -1,
            )
        } else if node.virtual_kind == network::graph::GraphVirtualKind::More {
            (
                "cap".to_string(),
                format!("+{} more", expansion.more_count.max(1)),
                "hidden".to_string(),
                "".to_string(),
                icons::letter_tile_icon("+"),
                -1,
            )
        } else if let Some(device) = device_by_id.get(node.id.as_str()) {
            let effective_kind = device.effective_kind();
            (
                device
                    .ipv4_addresses
                    .first()
                    .or_else(|| device.ipv6_addresses.first())
                    .cloned()
                    .unwrap_or_else(|| "no IP".into()),
                device.display_name(),
                network_graph_kind_label(effective_kind).to_string(),
                if device.user_kind.is_some() {
                    "user".to_string()
                } else {
                    format!("{}%", device.confidence)
                },
                icons::network_device_icon(effective_kind),
                -1,
            )
        } else {
            (
                "stale".to_string(),
                node.id.clone(),
                "unknown".to_string(),
                "0%".to_string(),
                icons::network_device_icon(network::DeviceKind::Unknown),
                -1,
            )
        };
        let row_offline = !node.internet
            && !is_virtual
            && device_by_id
                .get(node.id.as_str())
                .is_some_and(|device| !device.online);
        let visuals = network::graph::node_visuals(row_offline);
        let badges = device_by_id
            .get(node.id.as_str())
            .map(|device| network::graph_info::node_badges(device, &graph_info))
            .unwrap_or_default();
        let filtered_out = if node.internet || is_virtual {
            !state.network_graph_filter.is_empty()
        } else {
            device_by_id
                .get(node.id.as_str())
                .is_some_and(|device| !state.network_graph_filter.matches(device, &graph_info))
        };
        let virtual_kind_index = match node.virtual_kind {
            network::graph::GraphVirtualKind::None => 0,
            network::graph::GraphVirtualKind::Application => 1,
            network::graph::GraphVirtualKind::Destination => 2,
            network::graph::GraphVirtualKind::More => 3,
        };
        let visual_opacity = if filtered_out { 0.25 } else { visuals.opacity };
        rows.push(NetworkGraphNodeRow {
            key: node.id.clone().into(),
            ip: ip.into(),
            name: name.into(),
            kind_label: kind.into(),
            confidence: confidence.into(),
            icon,
            x: node.x,
            y: node.y,
            offline: row_offline,
            gateway: node.gateway,
            this_computer: node.this_computer,
            internet: node.internet,
            manual: !is_virtual && state.network_graph_manual_positions.contains_key(&node.id),
            selected: state.network_graph_selected_id.as_deref() == Some(node.id.as_str())
                || state.expanded_app.as_deref() == Some(node.id.as_str()),
            assistant_highlighted: state
                .network_graph_assistant_highlights
                .contains(node.id.as_str()),
            visual_opacity,
            corner_radius: visuals.corner_radius,
            offline_label: visuals.offline_label.into(),
            badge_findings: badges.findings as i32,
            badge_severity: badges.severity as i32,
            badge_threat: badges.threat,
            badge_new: badges.is_new,
            badge_unmanaged: badges.unmanaged,
            badge_services: badges.services as i32,
            virtual_kind: virtual_kind_index,
            band,
        });
    }

    let node_positions = layout
        .nodes
        .iter()
        .filter(|node| {
            node.internet
                || node.virtual_kind != network::graph::GraphVirtualKind::None
                || device_by_id.contains_key(node.id.as_str())
        })
        .map(|node| {
            (
                node.id.as_str(),
                (
                    node.x,
                    node.y,
                    node.gateway,
                    node.this_computer,
                    node.internet,
                ),
            )
        })
        .collect::<HashMap<_, _>>();
    let edge_style = |device_id: &str| -> i32 {
        if graph_info
            .evidence
            .get(device_id)
            .is_some_and(|evidence| evidence.blocked_or_prompt)
        {
            1
        } else {
            0
        }
    };
    let mut edges = Vec::new();
    let gateway_ids = layout
        .nodes
        .iter()
        .filter(|node| node.gateway)
        .map(|node| node.id.as_str())
        .collect::<Vec<_>>();
    let this_position = node_positions.get(network::THIS_COMPUTER_ID).copied();
    if let Some(gateway_id) = gateway_ids.first()
        && let Some((x1, y1, ..)) = node_positions.get(gateway_id).copied()
        && let Some((x2, y2, ..)) = this_position
    {
        edges.push(graph_edge_row(
            network::graph::edge_geometry(x1, y1, x2, y2),
            1.0,
            0,
            edge_style(gateway_id),
            false,
        ));
    }
    for node in &layout.nodes {
        if node.gateway
            || node.this_computer
            || node.internet
            || node.virtual_kind != network::graph::GraphVirtualKind::None
        {
            continue;
        }
        let Some((x2, y2, ..)) = node_positions.get(node.id.as_str()).copied() else {
            continue;
        };
        let matching_gateway = gateway_ids.iter().find(|id| {
            device_by_id
                .get(*id)
                .is_some_and(|gateway| gateway.cluster == node.cluster)
        });
        let gateway_id = matching_gateway.or_else(|| {
            if gateway_ids.len() == 1 {
                gateway_ids.first()
            } else {
                None
            }
        });
        if let Some(gateway_id) = gateway_id
            && let Some((x1, y1, ..)) = node_positions.get(gateway_id).copied()
        {
            edges.push(graph_edge_row(
                network::graph::edge_geometry(x1, y1, x2, y2),
                0.8,
                0,
                edge_style(&node.id),
                false,
            ));
        } else if let Some((x1, y1, ..)) = this_position {
            // Without a gateway the only honest topology statement is that this
            // computer observed the device; the UI text explicitly says these
            // logical lines are not physical wiring.
            edges.push(graph_edge_row(
                network::graph::edge_geometry(x1, y1, x2, y2),
                0.65,
                0,
                edge_style(&node.id),
                false,
            ));
        }
    }
    if app.get_network_graph_overlay_enabled() {
        if let Some((internet_x, internet_y, ..)) = node_positions
            .get(network::graph::INTERNET_NODE_ID)
            .copied()
        {
            let upstream = gateway_ids
                .first()
                .and_then(|id| node_positions.get(id).copied())
                .or(this_position);
            if let Some((x1, y1, ..)) = upstream {
                edges.push(graph_edge_row(
                    network::graph::edge_geometry(x1, y1, internet_x, internet_y),
                    1.25,
                    1,
                    0,
                    false,
                ));
            }
        }
        if let Some((internet_x, internet_y, ..)) = node_positions
            .get(network::graph::INTERNET_NODE_ID)
            .copied()
        {
            for application in expansion.applications.values() {
                if let Some((x2, y2, ..)) =
                    node_positions.get(application.node_id.as_str()).copied()
                {
                    edges.push(graph_edge_row(
                        network::graph::edge_geometry(internet_x, internet_y, x2, y2),
                        network::graph::traffic_thickness(
                            application.connections,
                            application.bytes,
                        ),
                        2,
                        0,
                        false,
                    ));
                }
            }
            for destination in expansion.destinations.values() {
                if let Some((x1, y1, ..)) = node_positions
                    .get(destination.parent_node_id.as_str())
                    .copied()
                    && let Some((x2, y2, ..)) =
                        node_positions.get(destination.node_id.as_str()).copied()
                {
                    edges.push(graph_edge_row(
                        network::graph::edge_geometry(x1, y1, x2, y2),
                        network::graph::traffic_thickness(
                            destination.connections,
                            destination.bytes,
                        ),
                        2,
                        0,
                        false,
                    ));
                }
            }
            if expansion.more_count > 0
                && let Some((x2, y2, ..)) = node_positions
                    .get(network::graph::GRAPH_MORE_NODE_ID)
                    .copied()
            {
                edges.push(graph_edge_row(
                    network::graph::edge_geometry(internet_x, internet_y, x2, y2),
                    0.5,
                    0,
                    0,
                    false,
                ));
            }
        }
        if let Some((this_x, this_y, ..)) = this_position {
            let capture = state
                .capture_state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let mut observations =
                HashMap::<&str, (u32, u64, network::graph_info::TrafficVolume)>::new();
            for conn in state.rows.values() {
                if conn.remote_ip.is_empty() {
                    continue;
                }
                let bytes = capture
                    .conn_bytes
                    .peek(&conn.key)
                    .cloned()
                    .unwrap_or_default();
                let total_bytes = bytes.rx.saturating_add(bytes.tx);
                let entry = observations.entry(conn.remote_ip.as_str()).or_default();
                entry.0 = entry.0.saturating_add(1);
                entry.1 = entry.1.saturating_add(total_bytes);
                entry.2.rx = entry.2.rx.saturating_add(bytes.rx);
                entry.2.tx = entry.2.tx.saturating_add(bytes.tx);
            }
            drop(capture);
            let mut device_traffic =
                BTreeMap::<&str, (u32, u64, network::graph_info::TrafficVolume)>::new();
            for device in devices {
                let mut total = (0_u32, 0_u64, network::graph_info::TrafficVolume::default());
                for address in device
                    .ipv4_addresses
                    .iter()
                    .chain(device.ipv6_addresses.iter())
                {
                    if let Some((connections, bytes, volume)) = observations.get(address.as_str()) {
                        total.0 = total.0.saturating_add(*connections);
                        total.1 = total.1.saturating_add(*bytes);
                        total.2.rx = total.2.rx.saturating_add(volume.rx);
                        total.2.tx = total.2.tx.saturating_add(volume.tx);
                    }
                }
                if total.0 > 0 {
                    device_traffic.insert(device.id.as_str(), total);
                }
            }
            for (device_id, (connections, bytes, volume)) in device_traffic {
                let Some((x2, y2, ..)) = node_positions.get(device_id).copied() else {
                    continue;
                };
                edges.push(graph_edge_row(
                    network::graph::edge_geometry(this_x, this_y, x2, y2),
                    network::graph::traffic_thickness(connections, bytes),
                    2,
                    edge_style(device_id),
                    volume.upload_dominant(),
                ));
            }
        }
    }

    let node_row_count = rows.len();
    let edge_row_count = edges.len();
    set_model(
        app,
        "network_graph_nodes",
        rows,
        AppWindow::set_network_graph_nodes,
    );
    set_model(
        app,
        "network_graph_edges",
        edges,
        AppWindow::set_network_graph_edges,
    );
    let online = devices.iter().filter(|device| device.online).count();
    let mut counts = format!(
        "{matched_devices} of {} devices match · {} nodes · {} online",
        devices.len(),
        layout.nodes.len(),
        online
    );
    if layout.truncated_devices > 0 {
        counts.push_str(&format!(
            " · {} entries omitted at the 500-node cap",
            layout.truncated_devices
        ));
    }
    app.set_network_graph_counts_text(counts.into());
    if !state.network_graph_layout_in_flight {
        app.set_network_graph_status_text(
            "Drag nodes to pin positions locally; Auto layout clears pins. Search/type/online/findings/new/cluster filters dim non-matching nodes at 25 percent without moving them or recomputing layout. Graph/List uses the same filters and selection; list rows are capped at 500. Hover builds the evidence card on demand, and Legend explains badges plus dashed/thickness semantics. Traffic overlay and list traffic use exact captured bytes when measured and otherwise only connection-count or not-measured evidence. Internet details can expand live off-LAN applications and owner/country destination groups; those transient nodes reuse existing Scorecard results without starting scoring and are never saved as pins. Automatic model refreshes are collector-driven at most once per second; no graph timer runs while this tab is hidden."
                .into(),
        );
    }
    snm_app::benchmark::log_elapsed(
        "network_graph_update",
        || {
            format!(
                "nodes={node_row_count} edges={edge_row_count} list_rows={list_row_count} state=visible"
            )
        },
        benchmark_started,
    );
}

pub(crate) fn prune_network_graph_manual_positions(
    positions: &mut BTreeMap<String, network::graph::GraphPosition>,
    devices: &[network::NetworkDevice],
) {
    let valid_count = devices.len().saturating_add(1);
    let mut valid_ids = HashSet::with_capacity(valid_count);
    valid_ids.insert(network::graph::INTERNET_NODE_ID);
    valid_ids.extend(devices.iter().map(|device| device.id.as_str()));
    positions.retain(|id, _| valid_ids.contains(id.as_str()));
}

pub(crate) fn persist_network_graph_positions(db: &Db, state: &AppState) {
    db.set_setting(
        network::graph::GRAPH_POSITIONS_SETTING,
        &network::graph::encode_positions(&state.network_graph_manual_positions),
    );
}

pub(crate) fn show_internet_node_details(app: &AppWindow, state: &AppState) {
    clear_catalog_panel_state(app);
    app.set_network_graph_internet_expanded(state.network_graph_internet_expanded);
    app.set_details_context_kind("internet-node".into());
    app.set_details_item_key(network::graph::INTERNET_NODE_ID.into());
    app.set_details_title("Internet".into());
    app.set_details_subtitle("logical upstream placeholder".into());
    app.set_details_kind("internet".into());
    app.set_details_platform("logical".into());
    app.set_details_stat_left_label("Type".into());
    app.set_details_stat_left_value("Placeholder".into());
    app.set_details_stat_right_label("Topology".into());
    app.set_details_stat_right_value("Not physical".into());
    set_model(
        app,
        "detail_rows",
        vec![
            detail_section("Meaning"),
            detail_row(
                "Node",
                "A single logical Internet placeholder shown behind the observed default gateway when the traffic overlay is enabled. It is not a discovered device.",
            ),
            detail_row(
                "Limits",
                "SpaceNetMon cannot see upstream routers, switches, access-point topology, physical wiring, or other subnets. Only directly attached networks visible to this computer are represented.",
            ),
            detail_row(
                "Expansion",
                "Show applications adds bounded transient cards for live off-LAN remote connections. Cards are grouped deterministically, use existing Scorecard results only, never start a scoring run, and are never saved as node pins.",
            ),
        ],
        AppWindow::set_detail_rows,
    );
    app.set_details_icon(icons::internet_node_icon());
    app.set_details_visible(true);
}

pub(crate) fn detail_network_device(
    app: &AppWindow,
    state: &AppState,
) -> Option<network::NetworkDevice> {
    if app.get_details_context_kind().as_str() != "network-device" {
        return None;
    }
    let id = app.get_details_item_key().to_string();
    state
        .network_devices
        .iter()
        .find(|device| device.id == id)
        .cloned()
}

pub(crate) fn network_device_ip_strings(device: &network::NetworkDevice) -> Vec<String> {
    device
        .ipv4_addresses
        .iter()
        .chain(device.ipv6_addresses.iter())
        .filter_map(|address| {
            address
                .trim()
                .parse::<std::net::IpAddr>()
                .ok()
                .map(|parsed| parsed.to_string())
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

pub(crate) fn assistant_severity_text(severity: assistant::findings::Severity) -> &'static str {
    match severity {
        assistant::findings::Severity::Low => "Low",
        assistant::findings::Severity::Medium => "Medium",
        assistant::findings::Severity::High => "High",
    }
}

pub(crate) fn network_device_finding_input(
    state: &AppState,
    device_id: &str,
) -> (usize, String, Vec<DeviceFindingCase>) {
    if !state.assistant_review_enabled {
        return (0, String::new(), Vec::new());
    }
    let Some(result) = state.assistant_result.as_ref() else {
        return (0, String::new(), Vec::new());
    };
    let Some(summary) = result.device_findings.get(device_id) else {
        return (0, String::new(), Vec::new());
    };
    let severity = assistant_severity_text(summary.max_severity).to_string();
    let case_ids = if summary.case_ids.is_empty() {
        vec![summary.first_case_id.clone()]
    } else {
        summary.case_ids.clone()
    };
    let cases = case_ids
        .into_iter()
        .filter(|case_id| !case_id.is_empty())
        .map(|case_id| {
            if let Some(view) = result.findings.iter().find(|view| {
                view.stable_key == case_id
                    || view
                        .finding_keys
                        .iter()
                        .any(|finding_key| finding_key == &case_id)
            }) {
                DeviceFindingCase {
                    open_key: view.stable_key.clone(),
                    severity_label: view.severity_label.clone(),
                    title: view.title.clone(),
                    present_in_review_panel: true,
                }
            } else {
                DeviceFindingCase {
                    open_key: case_id,
                    severity_label: severity.clone(),
                    title: String::new(),
                    present_in_review_panel: false,
                }
            }
        })
        .collect();
    (summary.count, severity, cases)
}

pub(crate) fn network_device_sections_input(
    state: &AppState,
    device: &network::NetworkDevice,
) -> DeviceSectionsInput {
    let addresses = network_device_ip_strings(device);
    let activity_groups = state.db.connection_activity_groups_for_remote_ips_since(
        &addresses,
        now_unix().saturating_sub(24 * 60 * 60),
    );
    let (forwarded_talkers, forwarded_sample_pending, forwarded_idle_timeout_seconds): (
        Vec<snm_core::ForwardedDeviceTrafficCounter>,
        bool,
        u32,
    ) = firewall_ui::with_last_firewall_status(|status| {
        status
            .map(|status| {
                (
                    status.forwarding_traffic.top_talkers.clone(),
                    status.forwarding_traffic.sample_pending,
                    status.forwarding_traffic.top_talker_idle_timeout_seconds,
                )
            })
            .unwrap_or_default()
    });
    let port_names = device
        .open_ports
        .iter()
        .filter_map(|port| {
            assistant::evidence::port_service_name(*port, "tcp")
                .map(|name| (*port, name.to_string()))
        })
        .collect();
    let (findings_count, findings_max_severity, findings) =
        network_device_finding_input(state, &device.id);
    DeviceSectionsInput {
        activity_groups,
        forwarded_talkers,
        forwarded_sample_pending,
        forwarded_idle_timeout_seconds,
        port_names,
        findings_count,
        findings_max_severity,
        findings,
    }
}

pub(crate) fn network_device_detail_expansion_key(device_id: &str, section: &str) -> String {
    format!("{device_id}\u{1f}{section}")
}

pub(crate) fn append_network_device_section_entries(
    rows: &mut Vec<DetailRow>,
    state: &AppState,
    device_id: &str,
    section: &str,
    label: &str,
    entries: &[DeviceSectionEntry],
    empty_text: &str,
) {
    if entries.is_empty() {
        rows.push(detail_row(label, empty_text));
        return;
    }
    let key = network_device_detail_expansion_key(device_id, section);
    let expanded = state.network_device_detail_expanded.contains(&key);
    let (visible, hidden) = visible_entries(entries, expanded);
    for entry in visible {
        let mut row = detail_row(label, &entry.text);
        if let Some(case_key) = entry.assistant_case_key {
            row.action_url = format!("spacenetmon://assistant/case/{case_key}").into();
            row.action_label = scorecard::OPEN_IN_ASSISTANT_LABEL.into();
        }
        rows.push(row);
    }
    let toggle_url = format!("spacenetmon://network-device-section/{section}");
    if hidden > 0 {
        let value = if expanded {
            format!("{hidden} more outside the 50-entry detail cap")
        } else {
            format!("{hidden} more")
        };
        rows.push(detail_action_row(
            label,
            &value,
            &toggle_url,
            if expanded { "Show less" } else { "Show more" },
        ));
    } else if expanded && entries.len() > 5 {
        rows.push(detail_action_row(
            label,
            &format!("Showing all {} entries", entries.len()),
            &toggle_url,
            "Show less",
        ));
    }
}

pub(crate) fn show_network_device_details(
    app: &AppWindow,
    state: &mut AppState,
    device: &network::NetworkDevice,
) {
    let keep_edit_open = app.get_details_context_kind().as_str() == "network-device"
        && app.get_details_item_key().as_str() == device.id.as_str()
        && app.get_network_device_edit_open();
    clear_catalog_panel_state(app);
    app.set_details_context_kind("network-device".into());
    app.set_details_item_key(device.id.clone().into());
    let effective_kind = device.effective_kind();
    let automatic = format!(
        "{} · {}% confidence",
        network_graph_kind_label(device.kind),
        device.confidence
    );
    let user_kind = device
        .user_kind
        .map(network_graph_kind_label)
        .unwrap_or("automatic");
    let input = network_device_sections_input(state, device);
    let sections = build_device_sections(device, &input);
    let mut rows = vec![
        detail_section("Identity"),
        detail_row("Stable id", &device.id),
        detail_row("IPv4", &device.ipv4_addresses.join("\n")),
        detail_row("IPv6", &device.ipv6_addresses.join("\n")),
        detail_row("MAC", &device.mac),
        detail_row("Vendor", &device.vendor),
        detail_row("Hostname", &device.hostname),
        detail_row("mDNS name", &device.mdns_name),
        detail_row("mDNS model", &device.mdns_model),
        detail_row("Interface", &device.interface),
        detail_row("Cluster", &device.cluster),
        detail_row("Gateway", if device.gateway { "yes" } else { "no" }),
        detail_section("Type evidence"),
        detail_row("Automatic guess", &automatic),
        detail_row("Reason", &device.kind_reason),
        detail_row(
            "User label",
            if device.user_label.trim().is_empty() {
                "automatic"
            } else {
                device.user_label.trim()
            },
        ),
        detail_row("User type", user_kind),
    ];

    rows.push(detail_section("Traffic (24h)"));
    rows.push(detail_row("Scope", TRAFFIC_NOTE));
    rows.push(detail_row(
        "Count basis",
        "Counts group distinct stored local connection rows, not repeated connect attempts.",
    ));
    let history_retention = history_retention_secs_for_index(state.history_index);
    if history_retention < 24 * 60 * 60 {
        rows.push(detail_row(
            "History coverage",
            &format!(
                "Only {} hours of connection history are retained; older activity is unavailable.",
                history_retention / 3600
            ),
        ));
    }
    if let Some(summary) = &sections.forwarded_summary {
        rows.push(detail_row("Forwarded traffic", summary));
    }
    if let Some(limit) = &sections.forwarded_limit {
        rows.push(detail_row("Forwarded limits", limit));
    }
    if sections.applications.is_empty() && sections.destinations.is_empty() {
        rows.push(detail_row("Connections", TRAFFIC_EMPTY));
    } else {
        append_network_device_section_entries(
            &mut rows,
            state,
            &device.id,
            "traffic-applications",
            "Applications",
            &sections.applications,
            "none in local 24-hour connection history",
        );
        append_network_device_section_entries(
            &mut rows,
            state,
            &device.id,
            "traffic-destinations",
            "Destinations",
            &sections.destinations,
            "none in local 24-hour connection history",
        );
    }

    rows.push(detail_section("Services"));
    append_network_device_section_entries(
        &mut rows,
        state,
        &device.id,
        "service-open-ports",
        "Open ports",
        &sections.open_ports,
        "none observed by active discovery",
    );
    append_network_device_section_entries(
        &mut rows,
        state,
        &device.id,
        "service-mdns",
        "mDNS services",
        &sections.mdns_services,
        "none observed",
    );
    rows.push(detail_row("SSDP server", &sections.ssdp_server));
    rows.push(detail_row("SSDP type", &sections.ssdp_type));

    rows.push(detail_section("History"));
    rows.push(detail_row("First seen", &sections.first_seen));
    rows.push(detail_row("Last seen", &sections.last_seen));
    rows.push(detail_row(
        "Online/offline since",
        &sections.online_offline_since,
    ));
    rows.push(detail_row("Address history", &sections.address_history));

    rows.push(detail_section("Findings"));
    if let Some(summary) = &sections.findings_summary {
        rows.push(detail_row("Open findings", summary));
    }
    append_network_device_section_entries(
        &mut rows,
        state,
        &device.id,
        "findings",
        "Assistant cases",
        &sections.findings,
        "No open Assistant findings for this device.",
    );

    rows.push(detail_section("Presence and privacy"));
    rows.push(detail_row(
        "Online",
        if device.online { "yes" } else { "no" },
    ));
    rows.push(detail_row(
        "Limits",
        "Visibility is limited to directly attached networks this computer can observe. The graph cannot show physical wiring, switches, access points, or other subnets. Vendor/type evidence is a guess, not proof of identity; MACs can be randomized or spoofed. Device data remains local.",
    ));
    app.set_details_title(device.display_name().into());
    app.set_details_subtitle(
        format!(
            "{} · {}{}",
            network_graph_kind_label(effective_kind),
            if device.online { "online" } else { "offline" },
            if device.gateway { " · gateway" } else { "" }
        )
        .into(),
    );
    app.set_details_stat_left_label("Presence".into());
    app.set_details_stat_left_value(if device.online { "Online" } else { "Offline" }.into());
    app.set_details_stat_right_label("Type confidence".into());
    app.set_details_stat_right_value(if device.user_kind.is_some() {
        "user".into()
    } else {
        format!("{}%", device.confidence).into()
    });
    app.set_details_kind(network_graph_kind_label(effective_kind).into());
    app.set_details_platform(if device.online { "online" } else { "offline" }.into());
    if !keep_edit_open {
        app.set_network_device_edit_name(device.user_label.clone().into());
        app.set_network_device_edit_kind_index(network_graph_kind_index(device.user_kind));
    }
    app.set_network_device_edit_open(keep_edit_open);
    app.set_network_device_forwarding_available(app.get_firewall_forwarding_enabled());
    set_model(
        app,
        "network_device_rule_rows",
        firewall_ui::forwarded_device_rule_rows_for_device(&device.id),
        AppWindow::set_network_device_rule_rows,
    );
    set_model(app, "detail_rows", rows, AppWindow::set_detail_rows);
    app.set_details_icon(icons::network_device_icon(effective_kind));
    app.set_details_visible(true);
}
