use crate::*;

pub(crate) fn render(
    app: &AppWindow,
    state: &mut AppState,
    db: &Db,
    tray: &tray::AppTray,
    panel: &TrayPanel,
) {
    let profiling = snm_app::profile::phase_enabled();
    if profiling {
        state.profile_geo_lookup_us.set(0);
        state.profile_catalog_lookup_us.set(0);
        state.profile_icon_lookup_us.set(0);
    }
    let started = snm_app::profile::start(profiling);
    render_inner(app, state, db, tray, panel);
    if profiling {
        eprintln!(
            "profile ts_unix_ms={} subject=ui-model total_us={} geo_lookup_us={} catalog_lookup_us={} icon_lookup_us={} visible_connections={}",
            snm_app::profile::unix_millis(),
            snm_app::profile::micros_since(started),
            state.profile_geo_lookup_us.get(),
            state.profile_catalog_lookup_us.get(),
            state.profile_icon_lookup_us.get(),
            state.visible_conns.len(),
        );
    }
}

pub(crate) fn render_inner(
    app: &AppWindow,
    state: &mut AppState,
    db: &Db,
    tray: &tray::AppTray,
    panel: &TrayPanel,
) {
    apply_pending_selection(state);
    state.last_render_signature = render_signature(state);
    let favorites = db.favorites();
    let (blacklists, blacklist_matcher, blacklist_feed_stats, ..) = state.blacklist_data(db);
    let query = state.filter.trim().to_lowercase();
    let source_conns =
        filter_connections_by_interface(visible_source_connections(state), state, db);
    let mut groups: BTreeMap<String, Vec<Connection>> = BTreeMap::new();
    for conn in &source_conns {
        if !query.is_empty() && !matches_filter(conn, &query) {
            continue;
        }
        let (key, _, _) = connection_group(state, conn);
        groups.entry(key).or_default().push(conn.clone());
    }

    let mut conn_rows = Vec::new();
    let mut visible = Vec::new();
    let mut total_connections = 0usize;
    let mut destinations = HashSet::new();
    let ordering_signature = format!("{}:{}", state.group_index, state.sort_index);
    if state.ordering_signature != ordering_signature {
        state.ordering_signature = ordering_signature;
        state.group_order.clear();
        state.child_order.clear();
        state.app_order.clear();
    }

    let mut grouped_entries = groups.into_iter().collect::<Vec<_>>();
    grouped_entries.sort_by(
        |(key_a, conns_a), (key_b, conns_b)| match state.sort_index {
            1 => group_label(state, key_a, conns_a).cmp(&group_label(state, key_b, conns_b)),
            2 => conns_b.len().cmp(&conns_a.len()).then_with(|| {
                group_label(state, key_a, conns_a).cmp(&group_label(state, key_b, conns_b))
            }),
            _ => group_last_seen(state, conns_b)
                .cmp(&group_last_seen(state, conns_a))
                .then_with(|| {
                    group_label(state, key_a, conns_a).cmp(&group_label(state, key_b, conns_b))
                }),
        },
    );
    let current_group_keys = grouped_entries
        .iter()
        .map(|(key, _)| key.clone())
        .collect::<HashSet<_>>();
    state
        .group_order
        .retain(|key| current_group_keys.contains(key));
    for (key, _) in &grouped_entries {
        if !state.group_order.contains(key) {
            state.group_order.push(key.clone());
        }
    }
    state
        .child_order
        .retain(|key, _| current_group_keys.contains(key));
    // Expansion state is useful only while its group still exists. Retiring
    // stale keys here keeps these UI indexes proportional to the visible
    // model instead of accumulating ephemeral destinations indefinitely.
    state
        .collapsed_apps
        .retain(|key| current_group_keys.contains(key));
    let group_positions = state
        .group_order
        .iter()
        .enumerate()
        .map(|(index, key)| (key.clone(), index))
        .collect::<HashMap<_, _>>();
    grouped_entries.sort_by_key(|(key, _)| group_positions.get(key).copied().unwrap_or(usize::MAX));

    for (group_key, mut conns) in grouped_entries {
        conns.sort_by(|a, b| {
            if state.sort_index == 1 {
                a.endpoint_label()
                    .cmp(&b.endpoint_label())
                    .then(a.local_port.cmp(&b.local_port))
            } else {
                connection_last_seen(state, b)
                    .cmp(&connection_last_seen(state, a))
                    .then_with(|| a.endpoint_label().cmp(&b.endpoint_label()))
            }
        });
        let current_child_keys = conns
            .iter()
            .map(|conn| conn.key.clone())
            .collect::<HashSet<_>>();
        let child_order = state.child_order.entry(group_key.clone()).or_default();
        child_order.retain(|key| current_child_keys.contains(key));
        for conn in &conns {
            if !child_order.contains(&conn.key) {
                child_order.push(conn.key.clone());
            }
        }
        let child_positions = child_order
            .iter()
            .enumerate()
            .map(|(index, key)| (key.clone(), index))
            .collect::<HashMap<_, _>>();
        conns.sort_by_key(|conn| {
            child_positions
                .get(&conn.key)
                .copied()
                .unwrap_or(usize::MAX)
        });
        total_connections += conns.len();
        for conn in &conns {
            if !conn.remote_ip.is_empty() {
                destinations.insert(conn.remote_ip.clone());
            }
        }
        let (canonical_key, group_label, group_kind) = connection_group(state, &conns[0]);
        debug_assert_eq!(canonical_key, group_key);
        let group_tone = conns
            .iter()
            .map(|conn| conn_tone(conn, &favorites, &blacklist_matcher))
            .max()
            .unwrap_or(0);
        let expanded = !state.collapsed_apps.contains(&group_key);
        let icon_source = conns
            .iter()
            .find(|conn| !conn.exe.is_empty())
            .or_else(|| conns.first());
        let exe = icon_source.map(|conn| conn.exe.clone()).unwrap_or_default();
        let icon_pid = icon_source.map(|conn| conn.pid).unwrap_or(0);
        let icon = if group_kind == 0 {
            icon_for_process_cataloged(state, &group_label, &exe, icon_pid)
        } else {
            // Domain/country groups have no desktop identity of their own; use
            // the dominant application's icon so rows are visually identifiable.
            let mut app_freq: HashMap<&str, usize> = HashMap::new();
            for conn in &conns {
                *app_freq.entry(conn.app.as_str()).or_default() += 1;
            }
            let dominant = app_freq
                .into_iter()
                .max_by_key(|(_, count)| *count)
                .map(|(name, _)| name)
                .unwrap_or(group_label.as_str());
            let dominant_conn = conns
                .iter()
                .find(|conn| conn.app == dominant && !conn.exe.is_empty())
                .or_else(|| conns.iter().find(|conn| conn.app == dominant));
            let dominant_exe = dominant_conn.map(|conn| conn.exe.as_str()).unwrap_or("");
            let dominant_pid = dominant_conn.map(|conn| conn.pid).unwrap_or(0);
            icon_for_process_cataloged(state, dominant, dominant_exe, dominant_pid)
        };
        let group_category_icon = connection_category_icon(state, &conns[0]);
        let group_selected = state.selected_app.as_deref() == Some(group_label.as_str())
            && state.selected_conn_key.is_none();
        conn_rows.push(ConnRow {
            key: group_key.clone().into(),
            label: group_label.clone().into(),
            proto: "".into(),
            local: "".into(),
            ip: "".into(),
            port: "".into(),
            service: "".into(),
            country: "".into(),
            asn: "".into(),
            state: "".into(),
            depth: 0,
            is_group: true,
            group_kind,
            expanded,
            count: conns.len() as i32,
            tone: group_tone,
            selected: group_selected,
            icon: icon.clone(),
            category_icon: group_category_icon,
        });
        visible.push(VisibleConn {
            is_group: true,
            key: group_key.clone(),
            app: group_label.clone(),
            group_kind,
            conn: None,
        });
        if expanded {
            for conn in conns {
                let key = conn.key.clone();
                let geo = state.geo_lookup_profiled(&conn.remote_ip);
                let country = if conn.is_local {
                    "LAN".to_string()
                } else if geo.country_code.is_empty() {
                    "—".to_string()
                } else {
                    geo.country_code.clone()
                };
                let asn = if conn.is_local || geo.asn_org.is_empty() {
                    "—".to_string()
                } else {
                    geo.asn_org.clone()
                };
                let row_category_icon = connection_category_icon(state, &conn);
                let row_icon = icon_for_process_cataloged(state, &conn.app, &conn.exe, conn.pid);
                let row = ConnRow {
                    key: key.clone().into(),
                    label: conn.endpoint_label().into(),
                    proto: conn.proto.clone().into(),
                    local: conn.local_port.to_string().into(),
                    ip: conn.remote_ip.clone().into(),
                    port: if conn.remote_port == 0 {
                        SharedString::from("")
                    } else {
                        conn.remote_port.to_string().into()
                    },
                    service: conn.service.clone().into(),
                    country: country.into(),
                    asn: asn.into(),
                    state: conn.state.clone().into(),
                    depth: 1,
                    is_group: false,
                    group_kind: -1,
                    expanded: false,
                    count: 0,
                    tone: conn_tone(&conn, &favorites, &blacklist_matcher),
                    selected: state.selected_conn_key.as_deref() == Some(key.as_str()),
                    icon: row_icon,
                    category_icon: row_category_icon,
                };
                conn_rows.push(row);
                visible.push(VisibleConn {
                    is_group: false,
                    key,
                    app: conn.app.clone(),
                    group_kind: -1,
                    conn: Some(conn),
                });
            }
        }
    }
    cap_connection_model_rows(&mut conn_rows, &mut visible);
    state.visible_conns = visible;
    set_model(app, "conn_rows", conn_rows, AppWindow::set_conn_rows);

    let mut grouped_for_apps: BTreeMap<String, Vec<Connection>> = BTreeMap::new();
    for conn in &source_conns {
        if !query.is_empty() && !matches_filter(conn, &query) {
            continue;
        }
        grouped_for_apps
            .entry(conn.app.clone())
            .or_default()
            .push(conn.clone());
    }

    let mut summaries = Vec::new();
    let mut top_apps = Vec::new();
    let mut host_counts: HashMap<String, usize> = HashMap::new();
    let mut host_ips: HashMap<String, String> = HashMap::new();
    let mut service_counts: HashMap<(String, String), usize> = HashMap::new();
    let mut service_reps: HashMap<(String, String), (String, String, u32)> = HashMap::new();
    for (app_name, conns) in grouped_for_apps {
        let dests: HashSet<String> = conns
            .iter()
            .filter(|&c| !c.remote_ip.is_empty())
            .map(|c| c.remote_ip.clone())
            .collect();
        let ports: Vec<String> = conns
            .iter()
            .filter(|c| c.remote_port != 0)
            .map(|c| c.remote_port.to_string())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        for conn in &conns {
            if !conn.remote_host.is_empty() && conn.remote_host != "-" {
                *host_counts.entry(conn.remote_host.clone()).or_default() += 1;
                host_ips
                    .entry(conn.remote_host.clone())
                    .or_insert_with(|| conn.remote_ip.clone());
            }
            let port_key = if conn.remote_port == 0 {
                String::new()
            } else {
                conn.remote_port.to_string()
            };
            let service = if conn.service.is_empty() {
                if conn.remote_port == 0 {
                    "unidentified".into()
                } else {
                    format!("unidentified ({})", conn.remote_port)
                }
            } else {
                format!("{} ({})", conn.service, conn.remote_port)
            };
            *service_counts
                .entry((service.clone(), port_key.clone()))
                .or_default() += 1;
            let rep = service_reps
                .entry((service, port_key))
                .or_insert_with(|| (conn.app.clone(), conn.exe.clone(), conn.pid));
            if rep.1.is_empty() && !conn.exe.is_empty() {
                *rep = (conn.app.clone(), conn.exe.clone(), conn.pid);
            }
        }
        top_apps.push((app_name.clone(), conns.len()));
        let mut ports = ports;
        ports.sort_by_key(|p| p.parse::<u16>().unwrap_or(0));
        let exe = conns
            .iter()
            .find_map(|conn| (!conn.exe.is_empty()).then(|| conn.exe.clone()))
            .unwrap_or_default();
        summaries.push((
            app_name,
            conns.len(),
            dests.len(),
            ports.join(", "),
            exe,
            conns,
        ));
    }
    state.cloud_apps.clear();
    let mut cloud_groups: BTreeMap<String, Vec<Connection>> = BTreeMap::new();
    for conn in &source_conns {
        if !query.is_empty() && !matches_filter(conn, &query) {
            continue;
        }
        if conn.remote_host.is_empty() || conn.remote_host == "-" {
            continue;
        }
        if let Some(found) = cached_domain_lookup(state, &conn.remote_host)
            && found.kind == "cloud_app"
            && !found.name.starts_with("category-")
        {
            let name = if found.display_name.is_empty() {
                found.name.clone()
            } else {
                found.display_name.clone()
            };
            cloud_groups.entry(name).or_default().push(conn.clone());
        }
    }
    for (cloud_name, conns) in cloud_groups {
        let keys = conns
            .iter()
            .map(|conn| conn.key.clone())
            .collect::<Vec<_>>();
        state.cloud_apps.insert(cloud_name.clone(), keys);
        let dests: HashSet<String> = conns
            .iter()
            .filter(|conn| !conn.remote_ip.is_empty())
            .map(|conn| conn.remote_ip.clone())
            .collect();
        let mut ports = conns
            .iter()
            .filter(|conn| conn.remote_port != 0)
            .map(|conn| conn.remote_port)
            .collect::<HashSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        ports.sort_unstable();
        let ports = ports
            .into_iter()
            .map(|port| port.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        summaries.push((
            cloud_name,
            conns.len(),
            dests.len(),
            ports,
            String::new(),
            conns,
        ));
    }
    summaries.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| a.0.to_lowercase().cmp(&b.0.to_lowercase()))
    });
    let current_app_names = summaries
        .iter()
        .map(|item| item.0.clone())
        .collect::<HashSet<_>>();
    state
        .app_order
        .retain(|name| current_app_names.contains(name));
    state
        .expanded_apps
        .retain(|name| current_app_names.contains(name));
    for item in &summaries {
        if !state.app_order.contains(&item.0) {
            state.app_order.push(item.0.clone());
        }
    }
    let app_positions = state
        .app_order
        .iter()
        .enumerate()
        .map(|(index, name)| (name.clone(), index))
        .collect::<HashMap<_, _>>();
    summaries.sort_by_key(|item| app_positions.get(&item.0).copied().unwrap_or(usize::MAX));
    let mut app_rows: Vec<AppRow> = Vec::new();
    let mut visible_app_entries: Vec<String> = Vec::new();
    for (app_name, conn_count, dests, ports, exe, conns) in summaries {
        let icon_pid = conns
            .iter()
            .find(|conn| !conn.exe.is_empty())
            .or_else(|| conns.first())
            .map(|conn| conn.pid)
            .unwrap_or(0);
        let icon = icon_for_process_cataloged(state, &app_name, &exe, icon_pid);
        let capture_bytes = lookup_app_capture_bytes(state, &app_name);
        let expandable = conn_count > 1;
        let expanded = expandable && state.expanded_apps.contains(&app_name);
        app_rows.push(AppRow {
            app: app_name.clone().into(),
            conns: conn_count.to_string().into(),
            dests: dests.to_string().into(),
            ports: ports.clone().into(),
            volume: if capture_bytes.rx == 0 && capture_bytes.tx == 0 {
                "—".into()
            } else {
                format!(
                    "↓{} ↑{}",
                    fmt_volume(capture_bytes.rx as f64),
                    fmt_volume(capture_bytes.tx as f64)
                )
                .into()
            },
            selected: state.selected_app.as_deref() == Some(app_name.as_str()),
            icon,
            is_child: false,
            expandable,
            expanded,
        });
        visible_app_entries.push(app_name.clone());
        if expanded {
            for conn in &conns {
                app_rows.push(AppRow {
                    app: conn.endpoint_label().into(),
                    conns: conn.proto.clone().into(),
                    dests: conn.remote_ip.clone().into(),
                    ports: format!("{} {}", conn.service, conn.state).into(),
                    volume: "".into(),
                    selected: state.selected_conn_key.as_deref() == Some(conn.key.as_str()),
                    icon: icon_for_process_cataloged(state, &conn.app, &conn.exe, conn.pid),
                    is_child: true,
                    expandable: false,
                    expanded: false,
                });
                visible_app_entries.push(format!("child::{}", conn.key));
            }
        }
    }
    cap_app_model_rows(&mut app_rows, &mut visible_app_entries);
    state.visible_apps = visible_app_entries;
    set_model(app, "app_rows", app_rows, AppWindow::set_app_rows);

    state.overview_keys.clear();
    top_apps.sort_by_key(|item| std::cmp::Reverse(item.1));
    let top_app_values = top_apps.into_iter().take(8).collect::<Vec<_>>();
    state.overview_keys.insert(
        "app".into(),
        top_app_values
            .iter()
            .map(|(name, _)| name.clone())
            .collect(),
    );
    let mut top_app_rows = Vec::new();
    for (name, count) in &top_app_values {
        let mut row = simple_row(state, "app", name, name, *count);
        let icon_conn = source_conns
            .iter()
            .find(|conn| conn.app == *name && !conn.exe.is_empty())
            .or_else(|| source_conns.iter().find(|conn| conn.app == *name));
        let exe = icon_conn.map(|conn| conn.exe.clone()).unwrap_or_default();
        row.icon = icon_for_process_cataloged(
            state,
            name,
            &exe,
            icon_conn.map(|conn| conn.pid).unwrap_or(0),
        );
        top_app_rows.push(row);
    }

    let mut top_hosts = host_counts.into_iter().collect::<Vec<_>>();
    top_hosts.sort_by_key(|item| std::cmp::Reverse(item.1));
    let top_host_values = top_hosts.into_iter().take(8).collect::<Vec<_>>();
    state.overview_keys.insert(
        "host".into(),
        top_host_values
            .iter()
            .map(|(name, _)| name.clone())
            .collect(),
    );
    let mut top_host_rows = Vec::new();
    for (name, count) in &top_host_values {
        let mut row = simple_row(state, "host", name, name, *count);
        if let Some(ip) = host_ips.get(name) {
            let geo = state.geo_lookup_profiled(ip);
            let (flag_x, flag_y) = flag_coordinates(&geo.country_code);
            row.flag_x = flag_x;
            row.flag_y = flag_y;
        }
        top_host_rows.push(row);
    }

    let mut top_services = service_counts.into_iter().collect::<Vec<_>>();
    top_services.sort_by_key(|item| std::cmp::Reverse(item.1));
    let top_service_values = top_services.into_iter().take(8).collect::<Vec<_>>();
    state.overview_keys.insert(
        "service".into(),
        top_service_values
            .iter()
            .map(|((_, key), _)| {
                if key.is_empty() {
                    "unidentified".into()
                } else {
                    key.clone()
                }
            })
            .collect(),
    );
    let top_service_rows = top_service_values
        .iter()
        .map(|((name, key), count)| {
            let filter_key = if key.is_empty() { "unidentified" } else { key };
            let mut row = simple_row(state, "service", filter_key, name, *count);
            if let Some((app_name, exe, pid)) = service_reps.get(&(name.clone(), key.clone()))
                && !exe.is_empty()
            {
                row.icon = icon_for_process_cataloged(state, app_name, exe, *pid);
            }
            row
        })
        .collect::<Vec<_>>();

    let panel_top_rows = top_app_rows
        .iter()
        .take(4)
        .map(|row| {
            let mut row = row.clone();
            row.name = catalog_app_display_label(state, row.key.as_str()).into();
            row
        })
        .collect::<Vec<_>>();
    set_model(
        app,
        "top_app_rows",
        top_app_rows,
        AppWindow::set_top_app_rows,
    );
    set_model(
        app,
        "top_host_rows",
        top_host_rows,
        AppWindow::set_top_host_rows,
    );
    set_model(
        app,
        "top_service_rows",
        top_service_rows,
        AppWindow::set_top_service_rows,
    );

    if state.selected_favorite_id.is_none()
        || !favorites
            .iter()
            .any(|favorite| Some(favorite.id) == state.selected_favorite_id)
    {
        state.selected_favorite_id = favorites.first().map(|favorite| favorite.id);
    }
    let mut favorite_rows = Vec::new();
    let mut favorite_conn_rows = Vec::new();
    let mut selected_favorite: Option<&Favorite> = None;
    for favorite in &favorites {
        let mut matches = state
            .rows
            .values()
            .filter(|conn| favorite_matches(favorite, conn))
            .cloned()
            .collect::<Vec<_>>();
        matches.sort_by(|a, b| {
            a.app
                .to_lowercase()
                .cmp(&b.app.to_lowercase())
                .then_with(|| {
                    a.endpoint_label()
                        .to_lowercase()
                        .cmp(&b.endpoint_label().to_lowercase())
                })
        });
        let destinations = matches
            .iter()
            .map(|conn| {
                if conn.remote_host.is_empty() || conn.remote_host == "-" {
                    conn.remote_ip.clone()
                } else {
                    conn.remote_host.clone()
                }
            })
            .collect::<HashSet<_>>()
            .len();
        let mut ports = matches
            .iter()
            .filter(|conn| conn.remote_port != 0)
            .map(|conn| conn.remote_port)
            .collect::<Vec<_>>();
        ports.sort_unstable();
        ports.dedup();
        let (rx, tx) = matches.iter().fold((0_u64, 0_u64), |(rx, tx), conn| {
            let bytes = lookup_connection_capture_bytes(state, &conn.key);
            (rx + bytes.rx, tx + bytes.tx)
        });
        let volume = if rx == 0 && tx == 0 {
            "—".to_string()
        } else {
            format!("↓{} ↑{}", fmt_volume(rx as f64), fmt_volume(tx as f64))
        };
        let icon = if favorite.kind == "app" {
            let icon_conn = matches
                .iter()
                .max_by_key(|conn| u8::from(!conn.exe.is_empty()));
            icon_for_process_cataloged(
                state,
                &favorite.value,
                &icon_conn.map(|conn| conn.exe.clone()).unwrap_or_default(),
                icon_conn.map(|conn| conn.pid).unwrap_or(0),
            )
        } else {
            let catalog_match = cached_domain_lookup(state, &favorite.value);
            let category = catalog_match
                .as_ref()
                .map(|found| found.category.clone())
                .filter(|category| !category.trim().is_empty())
                .unwrap_or_else(|| "domain".into());
            if let Some(found) = catalog_match
                && state.icon_preferences.show_brand_logos
                && !found.icon.trim().is_empty()
            {
                icons::catalog_or_category_icon(&found.icon, &category, state.icon_preferences)
            } else {
                icons::category_icon(&category)
            }
        };
        let selected = state.selected_favorite_id == Some(favorite.id);
        if selected {
            selected_favorite = Some(favorite);
            for conn in &matches {
                let geo = state.geo_lookup_profiled(&conn.remote_ip);
                let bytes = lookup_connection_capture_bytes(state, &conn.key);
                favorite_conn_rows.push(FavoriteConnRow {
                    key: conn.key.clone().into(),
                    endpoint: conn.endpoint_label().into(),
                    app: conn.app.clone().into(),
                    proto: conn.proto.clone().into(),
                    ip: conn.remote_ip.clone().into(),
                    port: if conn.remote_port == 0 {
                        "".into()
                    } else {
                        conn.remote_port.to_string().into()
                    },
                    service: conn.service.clone().into(),
                    country: if conn.is_local {
                        "LAN".into()
                    } else if geo.country_code.is_empty() {
                        "—".into()
                    } else {
                        geo.country_code.clone().into()
                    },
                    asn: if conn.is_local || geo.asn_org.is_empty() {
                        "—".into()
                    } else {
                        geo.asn_org.clone().into()
                    },
                    state: conn.state.clone().into(),
                    volume: if bytes.rx == 0 && bytes.tx == 0 {
                        "—".into()
                    } else {
                        format!(
                            "↓{} ↑{}",
                            fmt_volume(bytes.rx as f64),
                            fmt_volume(bytes.tx as f64)
                        )
                        .into()
                    },
                    icon: icon_for_process_cataloged(state, &conn.app, &conn.exe, conn.pid),
                });
            }
        }
        favorite_rows.push(FavoriteRow {
            id: favorite.id as i32,
            kind: favorite.kind.clone().into(),
            value: favorite.value.clone().into(),
            note: favorite.note.clone().into(),
            icon,
            connections: matches.len().to_string().into(),
            destinations: destinations.to_string().into(),
            ports: if ports.is_empty() {
                "—".into()
            } else {
                ports
                    .iter()
                    .take(8)
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
                    .into()
            },
            volume: volume.into(),
            selected,
        });
    }
    if let Some(favorite) = selected_favorite {
        app.set_favorite_group_title(
            format!("{}  ·  {} favorite", favorite.value, favorite.kind).into(),
        );
        app.set_favorite_group_subtitle("Live matching connections are grouped below; select another favorite above to inspect it.".into());
    } else {
        app.set_favorite_group_title("No favorite selected".into());
        app.set_favorite_group_subtitle(
            "Add favorites from connection or app context menus.".into(),
        );
    }
    set_model(
        app,
        "favorite_rows",
        favorite_rows,
        AppWindow::set_favorite_rows,
    );
    set_model(
        app,
        "favorite_conn_rows",
        favorite_conn_rows,
        AppWindow::set_favorite_conn_rows,
    );

    // Large permissive feeds can contain hundreds of thousands of rows.
    // They are matched through the compiled in-memory index, but rendering
    // every row would make the UI itself the expensive part. Individual-row
    // management is therefore capped; aggregate feed counts remain complete.
    let blacklist_rows = blacklists
        .iter()
        .take(500)
        .map(|entry| BlacklistRow {
            id: entry.id as i32,
            kind: entry.kind.clone().into(),
            value: entry.value.clone().into(),
            source: entry.source.clone().into(),
            enabled: entry.enabled,
            usage: if entry.usage_count == 0 {
                "unused".into()
            } else {
                format!("{}×", entry.usage_count).into()
            },
            last_used: if entry.last_used == 0 {
                "never".into()
            } else {
                format_ts(entry.last_used).into()
            },
        })
        .collect::<Vec<_>>();
    set_model(
        app,
        "blacklist_rows",
        blacklist_rows,
        AppWindow::set_blacklist_rows,
    );

    let security_feed_rows = blacklist_feed_stats
        .iter()
        .map(
            |(source, total, enabled, matches, last_used)| SecurityFeedRow {
                source: source.clone().into(),
                indicators: total.to_string().into(),
                enabled: format!("{enabled}/{total}").into(),
                matches: matches.to_string().into(),
                last_used: if *last_used == 0 {
                    "never".into()
                } else {
                    format_short_ts(*last_used).into()
                },
            },
        )
        .collect::<Vec<_>>();
    set_model(
        app,
        "security_feed_rows",
        security_feed_rows,
        AppWindow::set_security_feed_rows,
    );

    let security_history_rows = db
        .events(120)
        .into_iter()
        .filter(|event| {
            event.kind == "alert"
                && (event.text.contains("blacklist match:")
                    || event.text.contains("known trojan port")
                    || event.text.contains("known worm port"))
        })
        .take(3)
        .map(|event| SecurityHistoryRow {
            time: format_short_ts(event.ts).into(),
            text: event.text.into(),
        })
        .collect::<Vec<_>>();
    set_model(
        app,
        "security_history_rows",
        security_history_rows,
        AppWindow::set_security_history_rows,
    );

    let mut lan_endpoints: BTreeMap<String, (String, usize, HashSet<String>)> = BTreeMap::new();
    for conn in state
        .rows
        .values()
        .filter(|conn| is_lan_endpoint(&conn.remote_ip))
    {
        let entry = lan_endpoints
            .entry(conn.remote_ip.clone())
            .or_insert_with(|| (conn.remote_host.clone(), 0, HashSet::new()));
        entry.1 += 1;
        entry.2.insert(conn.app.clone());
    }
    let lan_rows = lan_endpoints
        .into_iter()
        .take(8)
        .map(|(ip, (host, count, apps))| {
            let display_host = if host.is_empty() || host == "-" || host == ip {
                ip.clone()
            } else {
                host
            };
            let app_text = apps.into_iter().take(2).collect::<Vec<_>>().join(", ");
            SimpleRow {
                key: ip.into(),
                name: display_host.into(),
                count: format!("{} conn", count).into(),
                detail: app_text.into(),
                selected: false,
                ratio: 0.0,
                icon: icons::globe_icon(),
                flag_x: -1,
                flag_y: -1,
            }
        })
        .collect::<Vec<_>>();
    set_model(app, "lan_rows", lan_rows, AppWindow::set_lan_rows);
    let lan_device_rows = state
        .network_devices
        .iter()
        .filter(|device| device.online && device.id != network::THIS_COMPUTER_ID)
        .map(|device| {
            let addresses = device
                .ipv4_addresses
                .iter()
                .chain(device.ipv6_addresses.iter())
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            let kind_label = device.effective_kind().as_str().replace('_', " ");
            let kind_text = if device.user_kind.is_some() {
                format!("{kind_label} (user override)")
            } else if matches!(device.kind, network::DeviceKind::Unknown) {
                "type unknown".to_string()
            } else {
                format!("{kind_label} ({}% confidence)", device.confidence)
            };
            let vendor_text = if device.vendor.is_empty() {
                "vendor unknown"
            } else {
                device.vendor.as_str()
            };
            let mut facts = vec![vendor_text.to_string(), kind_text];
            if device.gateway {
                facts.push("gateway".into());
            }
            if !device.interface.is_empty() {
                facts.push(device.interface.clone());
            }
            if device.user_kind.is_none() && !device.kind_reason.is_empty() {
                facts.push(device.kind_reason.clone());
            }
            if !device.open_ports.is_empty() {
                facts.push(format!(
                    "open TCP {}",
                    device
                        .open_ports
                        .iter()
                        .take(6)
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                ));
            }
            if !device.ssdp_server.is_empty() {
                facts.push(format!("SSDP {}", device.ssdp_server));
            }
            NetworkRow {
                name: device.display_name().into(),
                addresses: if addresses.is_empty() {
                    "no address".into()
                } else {
                    addresses.into()
                },
                mac: if device.mac.is_empty() {
                    "unknown".into()
                } else {
                    device.mac.clone().into()
                },
                mtu: device.interface.clone().into(),
                speed: device.kind.as_str().into(),
                rate: facts.join(" · ").into(),
                selected: false,
            }
        })
        .collect::<Vec<_>>();
    set_model(
        app,
        "lan_device_rows",
        lan_device_rows,
        AppWindow::set_lan_device_rows,
    );

    let selected_interface = db.get_setting("interface", "*");
    let network_rows = state
        .interfaces
        .iter()
        .map(|interface| NetworkRow {
            name: interface.name.clone().into(),
            addresses: if interface.addresses.is_empty() {
                "no address".into()
            } else {
                interface.addresses.clone().into()
            },
            mac: interface.mac.clone().into(),
            mtu: interface.mtu.to_string().into(),
            speed: interface.speed.clone().into(),
            rate: format!(
                "↓ {}  ↑ {}",
                fmt_rate(interface.rx_rate),
                fmt_rate(interface.tx_rate)
            )
            .into(),
            selected: collector::interface_is_selected(&selected_interface, &interface.name),
        })
        .collect::<Vec<_>>();
    set_model(
        app,
        "network_rows",
        network_rows,
        AppWindow::set_network_rows,
    );
    let scan_selection = db.get_setting("lan_discovery_interfaces", "");
    let lan_discovery_interface_rows = state
        .interfaces
        .iter()
        .map(|interface| {
            let (target_count, target_detail) = lan_scan_target_summary(interface);
            NetworkRow {
                name: interface.name.clone().into(),
                addresses: if interface.addresses.is_empty() {
                    "no address".into()
                } else {
                    interface.addresses.clone().into()
                },
                mac: interface.mac.clone().into(),
                mtu: network::interface_cluster_kind(&interface.name).into(),
                speed: if target_count == 0 {
                    "not eligible".into()
                } else {
                    format!(
                        "≤ {} targets",
                        network::discovery::MAX_TARGETS_PER_INTERFACE
                    )
                    .into()
                },
                rate: target_detail.into(),
                selected: network::discovery::scan_interface_enabled(
                    &scan_selection,
                    &interface.name,
                ),
            }
        })
        .collect::<Vec<_>>();
    set_model(
        app,
        "lan_discovery_interface_rows",
        lan_discovery_interface_rows,
        AppWindow::set_lan_discovery_interface_rows,
    );
    let mut security_match_rows = Vec::new();
    state.security_match_keys.clear();
    for conn in &source_conns {
        let indicator_text;
        let source_text;
        if let Some(indicator) = blacklist_matcher.match_entry(conn) {
            indicator_text = format!("{} {}", indicator.kind, indicator.value);
            source_text = indicator.source;
        } else if matches!(conn.service_category.as_str(), "trojan" | "worm") {
            indicator_text = format!("known {} service port", conn.service_category);
            source_text = "built-in service database".to_string();
        } else {
            continue;
        }
        state.security_match_keys.push(conn.key.clone());
        security_match_rows.push(SecurityMatchRow {
            key: conn.key.clone().into(),
            app: conn.app.clone().into(),
            endpoint: conn.endpoint_label().into(),
            indicator: indicator_text.into(),
            source: source_text.into(),
            service: conn.service.clone().into(),
        });
        if security_match_rows.len() >= 200 {
            break;
        }
    }
    let live_matches = security_match_rows.len();
    set_model(
        app,
        "security_match_rows",
        security_match_rows,
        AppWindow::set_security_match_rows,
    );
    app.set_security_indicators_loading(state.blacklist_loading);
    if state.blacklist_loading {
        app.set_security_indicator_count("loading".into());
        app.set_security_match_count("loading".into());
        app.set_security_source_count("loading".into());
    } else {
        let indicator_total = blacklist_feed_stats
            .iter()
            .map(|(_source, total, _enabled, _matches, _last_used)| *total)
            .sum::<usize>();
        app.set_security_indicator_count(indicator_total.to_string().into());
        app.set_security_match_count(live_matches.to_string().into());
        app.set_security_source_count(blacklist_feed_stats.len().to_string().into());
    }
    app.set_geo_country_status(if state.geo.country_available() {
        "Ready".into()
    } else {
        "Missing".into()
    });
    app.set_geo_asn_status(if state.geo.asn_available() {
        "Ready".into()
    } else {
        "Missing".into()
    });
    let public_connections = source_conns
        .iter()
        .filter(|conn| !conn.is_local && !conn.remote_ip.is_empty())
        .collect::<Vec<_>>();
    let enriched_connections = public_connections
        .iter()
        .filter(|conn| {
            let geo = state.geo_lookup_profiled(&conn.remote_ip);
            !geo.country_code.is_empty() || !geo.asn_org.is_empty()
        })
        .count();
    let coverage = if public_connections.is_empty() {
        0
    } else {
        enriched_connections * 100 / public_connections.len()
    };
    app.set_geo_coverage(format!("{coverage}%").into());
    update_intelligence_map(app, state, db, &public_connections, &blacklist_matcher);
    let (traffic_count, connection_count) = db.history_counts();
    app.set_history_sample_count(traffic_count.to_string().into());
    app.set_history_connection_count(connection_count.to_string().into());
    app.set_history_size_text(database_size_text().into());
    if app.get_current_tab() == SETTINGS_TAB_ID
        && app.get_settings_category() == SETTINGS_DATA_STORAGE_CATEGORY
    {
        refresh_catalog_coverage(&state.catalog_coverage, app.as_weak());
    }
    let (catalog_missing, catalog_seen) =
        catalog_coverage_summary(&state.catalog_coverage).unwrap_or((0, 0));
    app.set_catalog_coverage_text(
        format!("{catalog_missing} of {catalog_seen} apps seen have no catalog information").into(),
    );
    let icon_coverage = state.icon_cache.coverage();
    app.set_icon_coverage_value(
        format!(
            "{} platform · {} bundled",
            icon_coverage.platform, icon_coverage.bundled
        )
        .into(),
    );
    let fallback_entries = if icon_coverage.fallback_entries.is_empty() {
        "none".to_string()
    } else {
        let shown = icon_coverage
            .fallback_entries
            .iter()
            .take(4)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        if icon_coverage.fallback_entries.len() > 4 {
            format!(
                "{shown}, +{} more",
                icon_coverage.fallback_entries.len() - 4
            )
        } else {
            shown
        }
    };
    app.set_icon_coverage_text(
        format!(
            "{} letter fallback · {} pending. Fallback entries: {}.",
            icon_coverage.letter_fallback, icon_coverage.pending, fallback_entries
        )
        .into(),
    );

    let mut event_rows = state
        .connection_log
        .iter()
        .map(|(ts, text)| EventRow {
            time: format_ts(*ts).into(),
            kind: "connection".into(),
            text: text.clone().into(),
        })
        .collect::<Vec<_>>();
    event_rows.extend(db.events(300).into_iter().map(|event| EventRow {
        time: format_ts(event.ts).into(),
        kind: event.kind.into(),
        text: event.text.into(),
    }));
    event_rows.sort_by(|a, b| b.time.cmp(&a.time));
    event_rows.truncate(350);
    let panel_event_rows = event_rows.iter().take(3).cloned().collect::<Vec<_>>();
    set_model(app, "event_rows", event_rows, AppWindow::set_event_rows);

    let chart_range_index = db
        .get_setting("chart_range_index", "0")
        .parse::<i32>()
        .unwrap_or(0)
        .clamp(0, 3);
    let chart_history = if chart_range_index > 0 {
        Cow::Owned(longterm_chart_history(db, chart_range_index))
    } else {
        chart_visible_history(state)
    };
    let max_rate = chart_history
        .iter()
        .map(|sample| sample.rx.max(sample.tx))
        .fold(1.0_f64, f64::max);
    app.set_chart_max_text(fmt_rate(max_rate).into());
    app.set_chart_mid_text(fmt_rate(max_rate / 2.0).into());
    let (rx_total, tx_total) = traffic_volume_totals(&chart_history);
    app.set_chart_totals_text(
        format!(
            "total ↓ {}  ↑ {}",
            fmt_volume(rx_total),
            fmt_volume(tx_total)
        )
        .into(),
    );
    app.set_zoom_active(state.zoom_range.is_some());
    if let Some((start, end)) = state.zoom_range {
        app.set_zoom_text(format!(
            "Time filter active: {} – {}. Showing capture-minute activity where packet capture is available, otherwise socket-lifetime observations.",
            format_instant_clock(start),
            format_instant_clock(end)
        ).into());
    } else {
        app.set_zoom_text("".into());
    }
    app.set_chart_range_index(chart_range_index);
    app.set_stats_scope_text(if chart_range_index > 0 {
        format!("Long-term hourly averages · {} — connection statistics still reflect the live snapshot", match chart_range_index { 1 => "last 24 hours", 2 => "last 7 days", _ => "last 30 days" }).into()
    } else if state.zoom_range.is_some() {
        "Statistics are filtered to the selected chart period".into()
    } else {
        "Statistics reflect the current socket snapshot; zoom the chart for a historical period".into()
    });
    if chart_range_index > 0 {
        if let (Some(first), Some(last)) = (chart_history.front(), chart_history.back()) {
            if last.at > first.at {
                let span = last.at.duration_since(first.at);
                app.set_chart_time_left(format_instant_clock(first.at).into());
                app.set_chart_time_mid(format_instant_clock(first.at + span / 2).into());
                app.set_chart_time_right(format_instant_clock(last.at).into());
            }
        } else {
            app.set_chart_time_left("".into());
            app.set_chart_time_mid("no long-term data yet".into());
            app.set_chart_time_right("".into());
        }
    } else {
        update_time_axis(app, state);
    }

    publish_chart_if_changed(
        app,
        panel,
        &state.chart_visual_signature,
        chart_history.as_ref(),
    );
    {
        let (hours, rx_bytes, tx_bytes, oldest) = db.traffic_hourly_summary();
        app.set_history_hourly_count(hours.to_string().into());
        app.set_longterm_stats_text(if hours == 0 {
            "Long-term hourly statistics start accumulating after samples are recorded.".into()
        } else {
            format!(
                "{} hourly buckets since {} · estimated ↓ {} ↑ {} · retained for about 400 days independent of raw-history retention",
                hours,
                format_ts(oldest),
                fmt_volume(rx_bytes),
                fmt_volume(tx_bytes)
            ).into()
        });
    }
    {
        let flow = state
            .flow_state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (stored_records, stored_bytes, stored_packets) = db.flow_summary();
        app.set_flow_status_text(flow.status.clone().into());
        app.set_flow_stats_text(format!(
            "{} datagrams · {} decoded records · {} stored router flows · {} bytes · {} packets",
            flow.datagrams,
            flow.records,
            stored_records,
            fmt_volume(stored_bytes as f64),
            stored_packets
        ).into());
        app.set_flow_recent_text(
            flow.recent
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join("\n")
                .into(),
        );
    }
    {
        let capture = state
            .capture_state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        app.set_capture_status_text(capture.status.clone().into());
        let mut capture_stats = format!(
            "{} packets · {} attributed · {} passive DNS answers · {}",
            capture.packets,
            capture.matched_packets,
            capture.dns_answers,
            if capture.library_version.is_empty() {
                "capture library not loaded".to_string()
            } else {
                capture.library_version.clone()
            }
        );
        if capture.kernel_stats_available {
            capture_stats.push_str(&format!(
                " · pcap {} received / {} dropped / {} interface-dropped",
                capture.kernel_received, capture.kernel_dropped, capture.kernel_interface_dropped
            ));
        }
        app.set_capture_stats_text(capture_stats.into());
    }
    {
        let discovery = state.lan_discovery.status();
        app.set_lan_discovery_status_text(discovery.text.clone().into());
        app.set_lan_discovery_progress_text(
            if discovery.running {
                format!(
                    "running · {}/{} probes · {} in flight · {} targets · caps {} in flight/{} per second",
                    discovery.probes_done,
                    discovery.probes_total,
                    discovery.probes_in_flight,
                    discovery.targets,
                    network::discovery::MAX_PROBES_IN_FLIGHT,
                    network::discovery::MAX_PROBES_PER_SECOND
                )
            } else if discovery.last_finished_at > 0 {
                format!(
                    "not running · last scan {} · {} targets · {} probes",
                    format_ts(discovery.last_finished_at),
                    discovery.targets,
                    discovery.probes_total
                )
            } else {
                "not running · passive neighbour table and mDNS remain the default".to_string()
            }
            .into(),
        );
    }
    let mut status = format!(
        "{} connections · {} apps · {} destinations",
        total_connections,
        count_app_names(&source_conns, &query),
        destinations.len()
    );
    if state.catalog_loading {
        status.push_str(" · offline catalog validating");
    }
    app.set_status_text(status.as_str().into());
    panel.set_status_text(status.as_str().into());
    panel.set_bandwidth_text(app.get_bandwidth_text());
    panel.set_download_rate_text(
        app.get_download_text()
            .trim_start_matches('▼')
            .trim()
            .into(),
    );
    panel.set_upload_rate_text(app.get_upload_text().trim_start_matches('▲').trim().into());
    let max_top_count = panel_top_rows
        .iter()
        .filter_map(|row| row.count.parse::<f32>().ok())
        .fold(0.0f32, f32::max);
    let panel_rows_with_bars = panel_top_rows
        .iter()
        .map(|row| {
            let mut row = row.clone();
            let count = row.count.parse::<f32>().unwrap_or(0.0);
            row.ratio = if max_top_count > 0.0 {
                count / max_top_count
            } else {
                0.0
            };
            row
        })
        .collect::<Vec<_>>();
    panel.set_top_rows(ModelRc::new(VecModel::from(panel_rows_with_bars)));
    panel.set_event_rows(ModelRc::new(VecModel::from(panel_event_rows)));
    panel.set_insight_connections(total_connections.to_string().into());
    panel.set_insight_threats(live_matches.to_string().into());
    {
        let (_, rx_bytes, tx_bytes, _) = db.traffic_hourly_summary();
        panel.set_insight_volume(
            format!("↓{} ↑{}", fmt_volume(rx_bytes), fmt_volume(tx_bytes)).into(),
        );
    }

    refresh_network_graph_if_visible(app, state);
    refresh_scorecard_table(app, state);
    apply_tray_panel_protection(panel, state);
    refresh_tray_protection_state();
    tray.update(&state.history);
}
