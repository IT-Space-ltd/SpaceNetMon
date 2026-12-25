use crate::*;

pub(crate) fn copy_text_to_clipboard(text: &str) -> bool {
    !text.is_empty()
        && arboard::Clipboard::new()
            .and_then(|mut clipboard| clipboard.set_text(text.to_string()))
            .is_ok()
}

pub(crate) fn overview_key(state: &AppState, kind: &str, index: i32) -> Option<String> {
    state.overview_keys.get(kind)?.get(index as usize).cloned()
}

pub(crate) fn queue_jump(
    app: &AppWindow,
    state: &mut AppState,
    db: &Db,
    kind: &str,
    key: &str,
    target: &str,
) {
    state.selected_overview = Some((kind.to_string(), key.to_string()));
    state.pending_selection = Some((kind.to_string(), key.to_string(), target.to_string()));
    if kind == "app" {
        state.group_index = 0;
        app.set_group_index(0);
        db.set_setting("group_index", "0");
    }
    state.filter = key.to_string();
    app.set_filter_text(key.into());
    db.set_setting("filter", key);
    app.set_current_tab(if target == "apps" { 2 } else { 1 });
}

pub(crate) fn apply_pending_selection(state: &mut AppState) {
    let Some((kind, key, _target)) = state.pending_selection.clone() else {
        return;
    };
    if let Some(conn) = state
        .rows
        .values()
        .find(|conn| selection_matches(conn, &kind, &key))
    {
        state.selected_conn_key = Some(conn.key.clone());
        state.selected_app = Some(conn.app.clone());
        state.pending_selection = None;
    }
}

pub(crate) fn selection_matches(conn: &Connection, kind: &str, key: &str) -> bool {
    match kind {
        "app" => conn.app == key,
        "host" => conn.remote_host == key || conn.remote_ip == key,
        "service" => conn.remote_port.to_string() == key || conn.service == key,
        _ => false,
    }
}

pub(crate) fn clamp_fraction(value: f32) -> f64 {
    (value as f64).clamp(0.0, 1.0)
}

pub(crate) fn clamp_zoom_resolution(
    domain_start: std::time::Instant,
    domain_end: std::time::Instant,
    selected_start: std::time::Instant,
    selected_end: std::time::Instant,
) -> (std::time::Instant, std::time::Instant) {
    let domain_span = domain_end.saturating_duration_since(domain_start);
    let minimum = Duration::from_secs(35).min(domain_span);
    if minimum.is_zero() {
        return (domain_start, domain_end);
    }
    let selected_span = selected_end.saturating_duration_since(selected_start);
    if selected_span >= minimum {
        return (selected_start, selected_end);
    }
    let center = selected_start + selected_span.mul_f64(0.5);
    let half = minimum.mul_f64(0.5);
    let mut start = center
        .checked_sub(half)
        .unwrap_or(domain_start)
        .max(domain_start);
    let mut end = start + minimum;
    if end > domain_end {
        end = domain_end;
        start = end.checked_sub(minimum).unwrap_or(domain_start);
    }
    (start, end)
}

pub(crate) fn clear_chart_selection(app: &AppWindow) {
    app.set_chart_select_start(0.0);
    app.set_chart_select_end(-1.0);
}

pub(crate) fn network_inventory_signature(
    neighbor_entries: &[network::NeighborEntry],
    gateways: &[network::GatewayInfo],
    interfaces: &[models::NetworkInterfaceInfo],
    mdns_evidence: &[network::MdnsEvidence],
    active_evidence: &[network::discovery::ActiveEvidence],
) -> String {
    use std::fmt::Write;
    let mut signature = String::new();
    for neighbor in neighbor_entries {
        let _ = write!(
            signature,
            "n:{}:{}:{}:{};",
            neighbor.ip, neighbor.mac, neighbor.interface, neighbor.state
        );
    }
    for gateway in gateways {
        let _ = write!(
            signature,
            "g:{}:{}:{};",
            gateway.address, gateway.interface, gateway.metric
        );
    }
    for interface in interfaces {
        let _ = write!(
            signature,
            "i:{}:{}:{};",
            interface.name, interface.mac, interface.addresses
        );
    }
    for evidence in mdns_evidence {
        let _ = write!(
            signature,
            "m:{}:{}:{}:{};",
            evidence.ip,
            evidence.name,
            evidence.model,
            evidence.services.join(",")
        );
    }
    for evidence in active_evidence {
        let ports = evidence
            .open_ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let _ = write!(
            signature,
            "a:{}:{}:{}:{}:{}:{}:{};",
            evidence.ip,
            evidence.interface,
            ports,
            evidence.tcp_reachable,
            evidence.icmp_reachable,
            evidence.ssdp_server,
            evidence.ssdp_type
        );
    }
    signature
}

pub(crate) fn update_connection_activity(state: &mut AppState, rows: &HashMap<String, Connection>) {
    let now = std::time::Instant::now();
    for conn in rows.values() {
        if let Some(activity) = state.activity.get_mut(&conn.key) {
            activity.last_seen = now;
            activity.conn = conn.clone();
        } else {
            state.activity.insert(
                conn.key.clone(),
                ConnectionActivity {
                    first_seen: now,
                    last_seen: now,
                    conn: conn.clone(),
                },
            );
        }
    }
    let cutoff = std::time::Duration::from_secs(2 * 60 * 60 + 300);
    state
        .activity
        .retain(|_, activity| now.duration_since(activity.last_seen) <= cutoff);
}

pub(crate) fn connection_active_in_zoom(state: &AppState, conn: &Connection) -> bool {
    let Some((start, end)) = state.zoom_range else {
        return true;
    };
    let start_unix = instant_to_unix(start);
    let end_unix = instant_to_unix(end);
    {
        let capture = state
            .capture_state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(minutes) = capture.conn_minute_activity.peek(&conn.key) {
            return minutes.keys().any(|minute| {
                let minute_start = (*minute * 60) as i64;
                minute_start <= end_unix && minute_start + 60 >= start_unix
            });
        }
    }
    state
        .activity
        .peek(&conn.key)
        .is_some_and(|activity| activity.first_seen <= end && activity.last_seen >= start)
}

pub(crate) fn chart_time_domain(
    state: &AppState,
) -> Option<(std::time::Instant, std::time::Instant)> {
    if let Some(range) = state.zoom_range {
        return Some(range);
    }
    let first = state.history.front()?.at;
    let last = state.history.back()?.at;
    (last > first).then_some((first, last))
}

pub(crate) fn longterm_chart_history(db: &Db, range_index: i32) -> History {
    let hours = match range_index {
        1 => 24,
        2 => 24 * 7,
        _ => 24 * 30,
    };
    let now_ts = now_unix();
    let cutoff = now_ts - hours * 3600;
    let now_instant = std::time::Instant::now();
    let mut history = History::new();
    for bucket in db.traffic_hourly_since(cutoff) {
        let age_secs = (now_ts - bucket.hour).max(0) as u64;
        let Some(at) = now_instant.checked_sub(Duration::from_secs(age_secs)) else {
            continue;
        };
        // Buckets store bytes per hour; show average rates so the shape is
        // directly comparable to the live per-second chart.
        history.push_back(crate::chart::TrafficSample {
            at,
            rx: bucket.rx_bytes / 3600.0,
            tx: bucket.tx_bytes / 3600.0,
        });
    }
    history
}

pub(crate) fn chart_visual_signature(history: &History, dark: bool) -> u64 {
    use std::hash::{Hash, Hasher};

    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    dark.hash(&mut hasher);
    if history.len() < 2 {
        0_u8.hash(&mut hasher);
        return hasher.finish();
    }
    let first = history.front().copied().unwrap_or_default();
    let uniform = history.iter().all(|sample| {
        sample.rx.to_bits() == first.rx.to_bits() && sample.tx.to_bits() == first.tx.to_bits()
    });
    if uniform {
        1_u8.hash(&mut hasher);
        first.rx.to_bits().hash(&mut hasher);
        first.tx.to_bits().hash(&mut hasher);
    } else {
        2_u8.hash(&mut hasher);
        history.len().hash(&mut hasher);
        for sample in history {
            sample.rx.to_bits().hash(&mut hasher);
            sample.tx.to_bits().hash(&mut hasher);
        }
    }
    hasher.finish()
}

pub(crate) fn chart_images_equal(left: &slint::Image, right: &slint::Image) -> bool {
    let (Some(left), Some(right)) = (left.to_rgba8(), right.to_rgba8()) else {
        return false;
    };
    left.width() == right.width()
        && left.height() == right.height()
        && left.as_bytes() == right.as_bytes()
}

pub(crate) fn publish_chart_if_changed(
    app: &AppWindow,
    panel: &TrayPanel,
    cached_signature: &Cell<Option<u64>>,
    history: &History,
) {
    let signature = chart_visual_signature(history, app.get_dark_theme());
    if cached_signature.get() == Some(signature) {
        return;
    }
    let chart = render_chart(history, app.get_dark_theme());
    if !chart_images_equal(&app.get_chart_image(), &chart) {
        app.set_chart_image(chart.clone());
    }
    if !chart_images_equal(&panel.get_chart_image(), &chart) {
        panel.set_chart_image(chart);
    }
    cached_signature.set(Some(signature));
}

pub(crate) fn chart_visible_history(state: &AppState) -> Cow<'_, History> {
    if let Some((start, end)) = state.zoom_range {
        let mut history = History::new();
        for sample in state
            .history
            .iter()
            .filter(|sample| sample.at >= start && sample.at <= end)
        {
            history.push_back(*sample);
        }
        if history.len() == 1
            && let Some(sample) = history.front().copied()
        {
            history.push_back(sample);
        }
        Cow::Owned(history)
    } else {
        // The unzoomed live chart can render directly from the canonical
        // bounded ring. Cloning up to ten thousand samples on every UI pass
        // was pure transient allocator churn.
        Cow::Borrowed(&state.history)
    }
}

pub(crate) fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub(crate) fn history_retention_secs_for_index(index: i32) -> i64 {
    match index {
        1 => 24 * 60 * 60,
        2 => 7 * 24 * 60 * 60,
        3 => 30 * 24 * 60 * 60,
        _ => 2 * 60 * 60,
    }
}

pub(crate) fn history_retention_secs(db: &Db) -> i64 {
    let index = db
        .get_setting("history_index", "0")
        .parse::<i32>()
        .unwrap_or(0)
        .clamp(0, 3);
    history_retention_secs_for_index(index)
}

pub(crate) fn instant_from_unix(ts: i64) -> std::time::Instant {
    let age = now_unix().saturating_sub(ts).max(0) as u64;
    std::time::Instant::now()
        .checked_sub(Duration::from_secs(age))
        .unwrap_or_else(std::time::Instant::now)
}

pub(crate) fn load_persisted_history(state: &mut AppState, db: &Db) {
    let retention = history_retention_secs(db);
    let cutoff = now_unix().saturating_sub(retention);
    state.history = History::new();
    // The live in-memory ring is deliberately a two-hour chart cache even
    // when connection/activity persistence retains weeks of samples. Loading
    // the whole retained per-second series here only created a startup spike;
    // the first live push would immediately discard everything older than
    // the ring window. Long-term chart ranges read hourly buckets on demand.
    let live_chart_cutoff = now_unix().saturating_sub(2 * 60 * 60 + 300);
    for sample in db.traffic_samples_since(cutoff.max(live_chart_cutoff)) {
        state.history.push_back(crate::chart::TrafficSample {
            rx: sample.rx,
            tx: sample.tx,
            at: instant_from_unix(sample.ts),
        });
    }
    state.activity.clear();
    for item in db.connection_activity_since(cutoff) {
        state.activity.insert(
            item.conn.key.clone(),
            ConnectionActivity {
                first_seen: instant_from_unix(item.first_seen),
                last_seen: instant_from_unix(item.last_seen),
                conn: item.conn,
            },
        );
    }
}

pub(crate) fn ingest_scorecard_activity(
    state: &mut AppState,
    db: &Db,
    connections: &[Connection],
    ts: i64,
) {
    state.assistant_learn_enabled = assistant::settings::learn_normal_enabled(db);
    let assistant_learn_enabled = state.assistant_learn_enabled;
    let activity = &state.activity;
    let geo = &state.geo;
    let capture_state = &state.capture_state;
    let ingestor = &mut state.scorecard_ingest;
    let capture_bytes = {
        let capture = capture_state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        connections
            .iter()
            .filter_map(|conn| {
                capture
                    .conn_bytes
                    .peek(&conn.key)
                    .map(|bytes| (conn.key.clone(), bytes.clone()))
            })
            .collect::<HashMap<String, crate::capture::ByteCounts>>()
    };
    scorecard::ingest(
        ingestor,
        db,
        connections,
        |key| {
            activity
                .peek(key)
                .map(|item| instant_to_unix(item.first_seen))
        },
        Some(&capture_bytes),
        |ip| {
            let info = geo.lookup(ip);
            (info.country_code, info.asn_org)
        },
        ts,
    );
    scorecard::flush_if_due(ingestor, db);

    let baseline_ingestor = &mut state.assistant_baseline_ingest;
    let network_history_ingestor = &mut state.assistant_network_history_ingest;
    if assistant_learn_enabled {
        assistant::baseline::ingest(
            baseline_ingestor,
            db,
            connections,
            |key| {
                activity
                    .peek(key)
                    .map(|item| instant_to_unix(item.first_seen))
            },
            Some(&capture_bytes),
            assistant::baseline::executable_file_stamp,
            ts,
        );
        assistant::baseline::flush_if_due(baseline_ingestor, db);
        assistant::network_history::observe_connections(
            network_history_ingestor,
            connections,
            assistant_learn_enabled,
            |key| {
                activity
                    .peek(key)
                    .map(|item| instant_to_unix(item.first_seen))
            },
            |ip, country| {
                if let Some(code) = geo.country_code(ip) {
                    country.assign_uppercase_limited(code);
                }
            },
            ts.saturating_mul(1000),
        );
        assistant::network_history::flush_if_due(
            network_history_ingestor,
            db,
            ts.saturating_mul(1000),
        );
    } else {
        baseline_ingestor.discard_pending();
        network_history_ingestor.discard_pending();
    }
}

pub(crate) fn persist_history_if_due(state: &mut AppState, db: &Db) {
    if state.last_history_persist.elapsed() < Duration::from_secs(5) {
        return;
    }
    let ts = now_unix();
    let maintenance_day = ts.div_euclid(86_400);
    if state.scorecard_maintain_day != maintenance_day {
        if let Err(error) = db.optimize_periodic() {
            db.log_event(
                "lifecycle",
                &format!("Could not optimize SQLite statistics during daily maintenance: {error}"),
            );
        }
        scorecard::maintain(db, ts);
        state.scorecard_maintain_day = maintenance_day;
    }
    let retention = history_retention_secs(db);
    if let Some(sample) = state.history.back() {
        db.record_traffic_sample(ts, sample.rx, sample.tx, retention);
    }
    let connections = state.rows.values().cloned().collect::<Vec<_>>();
    db.record_connection_activity(&connections, ts, retention);
    ingest_scorecard_activity(state, db, &connections, ts);
    state.last_history_persist = std::time::Instant::now();
}

pub(crate) fn parse_home_location_text(text: &str) -> Option<(f64, f64)> {
    let parts = text.split(',').map(str::trim).collect::<Vec<_>>();
    if parts.len() != 2 {
        return None;
    }
    let lat = parts[0].parse::<f64>().ok()?;
    let lon = parts[1].parse::<f64>().ok()?;
    ((-90.0..=90.0).contains(&lat) && (-180.0..=180.0).contains(&lon)).then_some((lat, lon))
}

pub(crate) fn home_location(db: &Db) -> Option<(f64, f64)> {
    parse_home_location_text(&db.get_setting("home_location", ""))
}

pub(crate) fn update_intelligence_map(
    app: &AppWindow,
    state: &mut AppState,
    db: &Db,
    public_connections: &[&Connection],
    blacklist_matcher: &BlacklistMatcher,
) {
    let mut countries: HashMap<String, (usize, bool, String, String)> = HashMap::new();
    let mut incoming_countries: HashMap<String, bool> = HashMap::new();
    let mut country_times: HashMap<String, (i64, i64, u64)> = HashMap::new(); // first, last, conn-seconds
    for conn in public_connections {
        let geo = state.geo_lookup_profiled(&conn.remote_ip);
        if geo.country_code.is_empty() || crate::map::country_centroid(&geo.country_code).is_none()
        {
            continue;
        }
        let malicious = blacklist_matcher.match_entry(conn).is_some()
            || matches!(conn.service_category.as_str(), "trojan" | "worm");
        let entry = countries
            .entry(geo.country_code.clone())
            .or_insert_with(|| (0, false, geo.country_name.clone(), geo.asn_org.clone()));
        entry.0 += 1;
        let (first, last) = state
            .activity
            .peek(&conn.key)
            .map(|a| {
                let now_inst = std::time::Instant::now();
                let now_ts = now_unix();
                (
                    now_ts - now_inst.duration_since(a.first_seen).as_secs() as i64,
                    now_ts - now_inst.duration_since(a.last_seen).as_secs() as i64,
                )
            })
            .unwrap_or((0, 0));
        let secs = (last - first).max(1) as u64;
        let times = country_times
            .entry(geo.country_code.clone())
            .or_insert((first, last, 0));
        if first > 0 {
            times.0 = if times.0 == 0 {
                first
            } else {
                times.0.min(first)
            };
        }
        times.1 = times.1.max(last);
        times.2 += secs;
        entry.1 |= malicious;
        // Incoming when the local side carries the service port (we are the
        // server); outgoing when we connect out to a service port.
        if conn.local_port != 0 && conn.local_port <= 1024 && conn.remote_port >= 1024 {
            incoming_countries.insert(geo.country_code.clone(), true);
        }
        if entry.3.is_empty() && !geo.asn_org.is_empty() {
            entry.3 = geo.asn_org.clone();
        }
    }
    let mut home = home_location(db);
    let mut ranked = countries.iter().collect::<Vec<_>>();
    ranked.sort_by(|a, b| b.1.0.cmp(&a.1.0).then_with(|| a.0.cmp(b.0)));
    ranked.truncate(24);
    if home.is_none() {
        // Without a configured home, anchor arcs at the busiest endpoint so
        // the direction visualization still reads correctly; the user can set
        // an exact home location in Settings.
        home = ranked
            .first()
            .and_then(|(code, _)| crate::map::country_centroid(code));
    }
    state.map_points = ranked
        .iter()
        .filter_map(|(code, (count, malicious, name, asn))| {
            crate::map::country_centroid(code)?;
            let mut detail = format!(
                "{} ({}) — {} public connection{}",
                if name.is_empty() { code } else { name },
                code,
                count,
                if *count == 1 { "" } else { "s" }
            );
            if !asn.is_empty() {
                detail.push_str(&format!("\nASN: {asn}"));
            }
            if *malicious {
                detail.push_str("\nSecurity: at least one current endpoint matches the local threat/service intelligence.");
            }
            detail.push_str("\nPosition: country-level centroid, not an exact city. Click empty ocean to return to the summary.");
            Some(MapPointInfo { code: (*code).clone(), detail })
        })
        .collect();
    // The endpoint-country table replaced the raster map; no map image is rendered.

    let detail = if let Some(selected_code) = state.selected_map_country.as_deref() {
        state.map_points
            .iter()
            .find(|point| point.code == selected_code)
            .map(|point| point.detail.clone())
            .unwrap_or_else(|| "Selected country no longer has enriched public endpoints. Click the map to inspect current endpoints.".to_string())
    } else if ranked.is_empty() {
        "No enriched public endpoints yet. Install the GeoIP databases and wait for outbound traffic. Natural Earth map geometry is public domain; positions use country-level centroids.".to_string()
    } else {
        let summary = ranked
            .iter()
            .take(3)
            .map(|(code, (count, malicious, name, asn))| {
                let mut text = format!(
                    "{} ({}) — {} connection{}",
                    if name.is_empty() { code } else { name },
                    code,
                    count,
                    if *count == 1 { "" } else { "s" }
                );
                if !asn.is_empty() {
                    text.push_str(&format!(" · {asn}"));
                }
                if *malicious {
                    text.push_str(" · threat match");
                }
                text
            })
            .collect::<Vec<_>>()
            .join(
                "
",
            );
        if home.is_some() {
            format!(
                "{summary}
Click a blue endpoint for details. Positions use country-level centroids."
            )
        } else {
            format!(
                "{summary}
Click a blue endpoint for details. Positions use country-level centroids, not exact cities."
            )
        }
    };
    app.set_map_detail_text(detail.clone().into());
    app.set_map_popover_visible(false);

    let rows = ranked
        .iter()
        .take(30)
        .map(|(code, (count, _malicious, name, asn))| {
            let country = if name.is_empty() {
                (*code).clone()
            } else {
                format!("{name} ({code})")
            };
            let mut sub = format!("{} connection{}", count, if *count == 1 { "" } else { "s" });
            if !asn.is_empty() {
                sub.push_str(&format!("  ·  {asn}"));
            }
            SimpleRow {
                key: (*code).clone().into(),
                name: country.into(),
                count: sub.into(),
                detail: "".into(),
                selected: state.selected_map_country.as_deref() == Some(code.as_str()),
                ratio: 0.0,
                icon: icons::globe_icon(),
                flag_x: flag_coordinates(code).0,
                flag_y: flag_coordinates(code).1,
            }
        })
        .collect::<Vec<_>>();
    app.set_map_rows(Rc::new(VecModel::from(rows)).into());

    // New-country anomaly detection: countries never contacted before are
    // logged as events (first run seeds silently).
    let current_codes = countries.keys().cloned().collect::<Vec<_>>();
    let stored_raw = db.get_setting("seen_countries", "");
    if stored_raw.is_empty() {
        db.set_setting(
            "seen_countries",
            &serde_json::to_string(&current_codes).unwrap_or_default(),
        );
    } else if let Ok(mut seen) = serde_json::from_str::<Vec<String>>(&stored_raw) {
        let mut changed = false;
        for code in &current_codes {
            if !seen.contains(code) {
                let name = countries.get(code).map(|c| c.2.clone()).unwrap_or_default();
                db.log_event(
                    "new-country",
                    &format!(
                        "New country contacted: {} ({})",
                        if name.is_empty() {
                            code.as_str()
                        } else {
                            &name
                        },
                        code
                    ),
                );
                seen.push(code.clone());
                changed = true;
            }
        }
        if changed {
            db.set_setting(
                "seen_countries",
                &serde_json::to_string(&seen).unwrap_or_default(),
            );
        }
    }

    // Estimated per-country volume: distribute today's measured bytes by each
    // country's share of active connection-seconds (honest estimate, not a
    // measurement — capture mode provides exact per-flow volumes).
    let midnight = (local_day_start_unix_ms() / 1000) as i64;
    let today_bytes = db
        .traffic_hourly_since(midnight)
        .iter()
        .map(|h| (h.rx_bytes + h.tx_bytes) as u64)
        .sum::<u64>();
    let total_secs = country_times.values().map(|t| t.2).sum::<u64>().max(1);
    let fmt_time = |ts: i64| -> String {
        if ts <= 0 {
            return "—".into();
        }
        let offset = local_offset();
        time::OffsetDateTime::from_unix_timestamp(ts)
            .ok()
            .and_then(|d| d.to_offset(offset).format(FMT_LOCAL_HM).ok())
            .unwrap_or_else(|| "—".into())
    };
    let fmt_vol = |bytes: u64| -> String {
        if bytes >= 1_073_741_824 {
            format!("{:.1} GB", bytes as f64 / 1_073_741_824.0)
        } else if bytes >= 1_048_576 {
            format!("{:.1} MB", bytes as f64 / 1_048_576.0)
        } else if bytes >= 1024 {
            format!("{:.0} KB", bytes as f64 / 1024.0)
        } else {
            format!("{} B", bytes)
        }
    };
    let threat_only = app.get_threat_countries_only();
    let mut country_rows = ranked
        .iter()
        .filter(|(_, (_, malicious, _, _))| !threat_only || *malicious)
        .map(|(code, (count, malicious, name, asn))| {
            let incoming = incoming_countries
                .get(code.as_str())
                .copied()
                .unwrap_or(false);
            let (first, last, secs) = country_times
                .get(code.as_str())
                .copied()
                .unwrap_or((0, 0, 0));
            let est = today_bytes.saturating_mul(secs) / total_secs;
            CountryRow {
                key: (*code).clone().into(),
                icon: icons::globe_icon(),
                volume: fmt_vol(est).into(),
                first_seen: fmt_time(first).into(),
                last_seen: fmt_time(last).into(),
                country: if name.is_empty() {
                    (*code).clone().into()
                } else {
                    name.clone().into()
                },
                code: (*code).clone().into(),
                connections: format!("{}", count).into(),
                asn: if asn.is_empty() {
                    "—".into()
                } else {
                    asn.clone().into()
                },
                direction: if incoming {
                    "incoming".into()
                } else {
                    "outgoing".into()
                },
                threat: *malicious,
                selected: state.selected_map_country.as_deref() == Some(code.as_str()),
                flag_x: {
                    let idx = crate::flags::flag_index(code);
                    if idx < 0 {
                        -1
                    } else {
                        (idx % crate::flags::FLAG_COLS) * 24
                    }
                },
                flag_y: {
                    let idx = crate::flags::flag_index(code);
                    if idx < 0 {
                        -1
                    } else {
                        (idx / crate::flags::FLAG_COLS) * 18
                    }
                },
            }
        })
        .collect::<Vec<_>>();

    // LAN pseudo-row: ties local/private destinations into the same view.
    let source = visible_source_connections(state);
    let lan_conns: Vec<_> = source.iter().filter(|c| c.is_local).collect();
    if !lan_conns.is_empty() {
        let now_inst = std::time::Instant::now();
        let now_ts = now_unix();
        let acts: Vec<_> = lan_conns
            .iter()
            .filter_map(|c| state.activity.peek(&c.key))
            .collect();
        let first = acts
            .iter()
            .map(|a| now_ts - now_inst.duration_since(a.first_seen).as_secs() as i64)
            .min()
            .unwrap_or(0);
        let last = acts
            .iter()
            .map(|a| now_ts - now_inst.duration_since(a.last_seen).as_secs() as i64)
            .max()
            .unwrap_or(0);
        country_rows.push(CountryRow {
            key: "LAN".into(),
            icon: icons::globe_icon(),
            flag_x: -1,
            flag_y: -1,
            country: "Local network".into(),
            code: "LAN".into(),
            connections: format!("{}", lan_conns.len()).into(),
            asn: "private / LAN destinations".into(),
            direction: "local".into(),
            volume: "—".into(),
            first_seen: fmt_time(first).into(),
            last_seen: fmt_time(last).into(),
            threat: false,
            selected: state.selected_map_country.as_deref() == Some("LAN"),
        });
    }
    app.set_country_rows(Rc::new(VecModel::from(country_rows)).into());
    app.set_country_filter_text(
        state
            .country_filter
            .as_ref()
            .map(|c| format!("Country: {}", c))
            .unwrap_or_default()
            .into(),
    );
}

pub(crate) fn database_size_text() -> String {
    let path = crate::db::db_path();
    let mut bytes = std::fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0);
    for suffix in ["-wal", "-shm"] {
        let sidecar = path.with_file_name(format!(
            "{}{}",
            path.file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("spacenetmon.db"),
            suffix
        ));
        bytes += std::fs::metadata(sidecar)
            .map(|meta| meta.len())
            .unwrap_or(0);
    }
    let text = fmt_rate(bytes as f64);
    text.trim_end_matches("/s").trim().to_string()
}

pub(crate) fn filter_connections_by_interface(
    conns: Vec<Connection>,
    state: &AppState,
    db: &Db,
) -> Vec<Connection> {
    let raw = db.get_setting("interface", "*");
    if raw == "*" || raw.is_empty() {
        return conns;
    }
    // Map each interface address (without CIDR prefix) to its interface name.
    let mut ip_owner: HashMap<String, String> = HashMap::new();
    for interface in &state.interfaces {
        for address in interface.addresses.split(',') {
            let ip = address.trim().split('/').next().unwrap_or_default();
            if !ip.is_empty() {
                ip_owner.insert(ip.to_string(), interface.name.clone());
            }
        }
    }
    conns
        .into_iter()
        .filter(|conn| {
            let ip = conn.local_ip.trim();
            // Wildcard-bound listeners span every interface, so interface
            // filtering cannot meaningfully exclude them.
            if ip.is_empty() || ip == "0.0.0.0" || ip == "::" {
                return true;
            }
            match ip_owner.get(ip) {
                Some(name) => crate::collector::interface_is_selected(&raw, name),
                // Unknown ownership (unusual binds) stays visible rather than
                // being hidden by a heuristic guess.
                None => true,
            }
        })
        .collect()
}

pub(crate) fn visible_source_connections(state: &AppState) -> Vec<Connection> {
    let country_filter = state.country_filter.clone();
    let base: Vec<Connection> = if state.zoom_range.is_some() {
        state
            .activity
            .values()
            .filter(|activity| connection_active_in_zoom(state, &activity.conn))
            .map(|activity| activity.conn.clone())
            .collect()
    } else {
        state.rows.values().cloned().collect()
    };
    if let Some(filter) = country_filter {
        base.into_iter()
            .filter(|conn| state.geo_lookup_profiled(&conn.remote_ip).country_code == filter)
            .collect()
    } else {
        base
    }
}

pub(crate) fn connection_group(state: &AppState, conn: &Connection) -> (String, String, i32) {
    match state.group_index {
        1 => {
            let label = registrable_domain(&conn.remote_host);
            (format!("domain::{label}"), label, 1)
        }
        2 => {
            let geo = state.geo_lookup_profiled(&conn.remote_ip);
            let label = if conn.is_local {
                "Local/private networks".to_string()
            } else if geo.country_code.is_empty() {
                "Unknown country".to_string()
            } else if geo.country_name.is_empty() {
                geo.country_code
            } else {
                format!("{} ({})", geo.country_name, geo.country_code)
            };
            (format!("country::{label}"), label, 2)
        }
        _ => (format!("app::{}", conn.app), conn.app.clone(), 0),
    }
}

pub(crate) fn registrable_domain(host: &str) -> String {
    let host = host.trim_end_matches('.').trim();
    if host.is_empty() || host == "-" {
        return "Unknown destination".to_string();
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return host.to_string();
    }
    let labels = host
        .split('.')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>();
    if labels.len() <= 2 {
        return host.to_ascii_lowercase();
    }
    let common_second_level = matches!(
        labels[labels.len() - 2],
        "co" | "com" | "org" | "net" | "ac" | "gov" | "edu"
    );
    let take = if labels[labels.len() - 1].len() == 2 && common_second_level && labels.len() >= 3 {
        3
    } else {
        2
    };
    labels[labels.len() - take..].join(".").to_ascii_lowercase()
}
