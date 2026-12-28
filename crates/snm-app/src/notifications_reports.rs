use crate::*;

pub(crate) fn notification_pref_default(key: &str) -> Option<bool> {
    match key {
        "notify_favorites"
        | "notify_malware"
        | "notify_blacklist"
        | "notify_adblock"
        | "notify_firewall"
        | "notify_dns"
        | "notify_protection"
        | "notify_connection_timeouts"
        | "notify_program_changed"
        | "notify_firewall_rollback"
        | "notify_connection_waiting"
        | "notify_list_update_failed"
        | "notify_adblock_pause" => Some(true),
        "notify_ads_summary"
        | "notify_forwarded_device"
        | "notify_network_devices"
        | "notify_inbound_blocked"
        | "notify_hide_names"
        | "sound_alerts" => Some(false),
        _ => None,
    }
}

pub(crate) fn notification_pref_enabled(db: &Db, key: &str) -> bool {
    let Some(default) = notification_pref_default(key) else {
        return false;
    };
    let value = db.get_setting(key, if default { "1" } else { "0" });
    if default { value != "0" } else { value == "1" }
}

pub(crate) fn network_device_notifications_enabled(db: &Db) -> bool {
    notification_pref_enabled(db, network::graph::GRAPH_NOTIFY_SETTING)
        || notification_pref_enabled(db, "notify_forwarded_device")
}

pub(crate) fn set_network_device_notifications_enabled(db: &Db, enabled: bool) {
    let value = if enabled { "1" } else { "0" };
    db.set_setting(network::graph::GRAPH_NOTIFY_SETTING, value);
    db.set_setting("notify_forwarded_device", value);
}

pub(crate) fn strip_notification_urls(text: &str) -> String {
    text.split_whitespace()
        .map(|word| {
            let lower = word.to_ascii_lowercase();
            if lower.contains("http://") || lower.contains("https://") {
                "[link]"
            } else {
                word
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

pub(crate) fn notification_body(db: &Db, message: &str, hidden_message: &str) -> String {
    if notification_pref_enabled(db, "notify_hide_names") {
        strip_notification_urls(hidden_message)
    } else {
        strip_notification_urls(message)
    }
}

pub(crate) fn harmful_domain_notification_key(domain: &str) -> String {
    format!("adblock-harmful-domain:{domain}")
}

pub(crate) fn adblock_list_update_failed_key(name: &str) -> String {
    format!("adblock-list-update-failed:{name}")
}

pub(crate) fn program_changed_notification_key(process: &str) -> String {
    format!("program-changed:{process}")
}

pub(crate) fn firewall_timeout_notification_key(process: &str) -> String {
    format!("firewall-timeout:{process}")
}

pub(crate) fn inbound_blocked_notification_key(port: u16) -> String {
    format!("inbound-blocked:{port}")
}

pub(crate) fn notify_private(
    db: &Db,
    notifier: &Notifier,
    key: &str,
    title: &str,
    message: &str,
    hidden_message: &str,
) -> bool {
    let body = notification_body(db, message, hidden_message);
    let shown = notifier.notify(key, title, &body);
    if shown && notification_pref_enabled(db, "sound_alerts") {
        play_alert_sound();
    }
    shown
}

pub(crate) fn play_alert_sound() {
    std::thread::spawn(|| {
        let Some(path) = ensure_alert_sound() else {
            return;
        };
        #[cfg(target_os = "linux")]
        {
            for command in ["paplay", "aplay"] {
                if std::process::Command::new(command)
                    .arg(&path)
                    .spawn()
                    .is_ok()
                {
                    return;
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            let _ = std::process::Command::new("afplay").arg(&path).spawn();
        }
        #[cfg(target_os = "windows")]
        {
            let script = format!(
                "(New-Object Media.SoundPlayer '{}').PlaySync()",
                path.to_string_lossy().replace('\'', "''")
            );
            let _ = std::process::Command::new("powershell")
                .args(["-NoProfile", "-Command", &script])
                .spawn();
        }
    });
}

pub(crate) fn ensure_alert_sound() -> Option<std::path::PathBuf> {
    let path = crate::db::db_path().parent()?.join("alert.wav");
    if path.exists() {
        return Some(path);
    }
    let sample_rate = 44_100u32;
    let duration = sample_rate as usize / 5;
    let mut samples = Vec::with_capacity(duration * 2);
    for index in 0..duration {
        let t = index as f32 / sample_rate as f32;
        let envelope = (1.0 - index as f32 / duration as f32).min(index as f32 / 900.0);
        let value = ((2.0 * std::f32::consts::PI * 880.0 * t).sin() * envelope * 10_000.0) as i16;
        samples.extend_from_slice(&value.to_le_bytes());
    }
    let data_len = samples.len() as u32;
    let mut wav = Vec::with_capacity(44 + samples.len());
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&(36 + data_len).to_le_bytes());
    wav.extend_from_slice(b"WAVEfmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes());
    wav.extend_from_slice(&sample_rate.to_le_bytes());
    wav.extend_from_slice(&(sample_rate * 2).to_le_bytes());
    wav.extend_from_slice(&2u16.to_le_bytes());
    wav.extend_from_slice(&16u16.to_le_bytes());
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_len.to_le_bytes());
    wav.extend_from_slice(&samples);
    std::fs::write(&path, wav).ok()?;
    Some(path)
}

pub(crate) fn instant_to_unix(instant: std::time::Instant) -> i64 {
    let now_instant = std::time::Instant::now();
    let now = now_unix();
    if instant <= now_instant {
        now.saturating_sub(now_instant.duration_since(instant).as_secs() as i64)
    } else {
        now.saturating_add(instant.duration_since(now_instant).as_secs() as i64)
    }
}

pub(crate) fn firewall_prompt_suppressed(
    environment_suppressed: bool,
    explicit_review: bool,
) -> bool {
    environment_suppressed && !explicit_review
}

pub(crate) fn csv_escape(value: &str) -> String {
    if value.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

pub(crate) fn csv_row(values: &[String]) -> String {
    values
        .iter()
        .map(|value| csv_escape(value))
        .collect::<Vec<_>>()
        .join(",")
}

pub(crate) fn export_csv_report_files(
    db: &Db,
    directory: &std::path::Path,
    zoom_range: Option<(std::time::Instant, std::time::Instant)>,
) -> String {
    let retention_secs = history_retention_secs(db);
    let cutoff = now_unix() - retention_secs;
    let stamp = now_unix();
    let zoom_unix = zoom_range.map(|(start, end)| (instant_to_unix(start), instant_to_unix(end)));
    let suffix = if zoom_unix.is_some() {
        format!("{stamp}-zoomed")
    } else {
        stamp.to_string()
    };
    let traffic_path = directory.join(format!("spacenetmon-traffic-{suffix}.csv"));
    let connections_path = directory.join(format!("spacenetmon-connections-{suffix}.csv"));
    let events_path = directory.join(format!("spacenetmon-events-{suffix}.csv"));
    let hourly_path = directory.join(format!("spacenetmon-hourly-longterm-{suffix}.csv"));
    let flows_path = directory.join(format!("spacenetmon-router-flows-{suffix}.csv"));

    let mut traffic =
        String::from("timestamp,unix_time,download_bytes_per_second,upload_bytes_per_second\n");
    for sample in db
        .traffic_samples_since(cutoff)
        .into_iter()
        .filter(|sample| {
            zoom_unix.is_none_or(|(start, end)| sample.ts >= start && sample.ts <= end)
        })
    {
        traffic.push_str(&csv_row(&[
            format_ts(sample.ts),
            sample.ts.to_string(),
            format!("{:.2}", sample.rx),
            format!("{:.2}", sample.tx),
        ]));
        traffic.push('\n');
    }

    let mut connections = String::from(
        "first_seen,last_seen,duration_seconds,application,executable,pid,protocol,local_ip,local_port,remote_host,remote_ip,remote_port,service,service_category,state,is_local\n",
    );
    for item in db
        .connection_activity_since(cutoff)
        .into_iter()
        .filter(|item| {
            zoom_unix.is_none_or(|(start, end)| item.last_seen >= start && item.first_seen <= end)
        })
    {
        let conn = &item.conn;
        connections.push_str(&csv_row(&[
            format_ts(item.first_seen),
            format_ts(item.last_seen),
            item.last_seen.saturating_sub(item.first_seen).to_string(),
            conn.app.clone(),
            conn.exe.clone(),
            conn.pid.to_string(),
            conn.proto.clone(),
            conn.local_ip.clone(),
            conn.local_port.to_string(),
            conn.remote_host.clone(),
            conn.remote_ip.clone(),
            conn.remote_port.to_string(),
            conn.service.clone(),
            conn.service_category.clone(),
            conn.state.clone(),
            conn.is_local.to_string(),
        ]));
        connections.push('\n');
    }

    let mut events = String::from("timestamp,unix_time,kind,text\n");
    for event in db.events(5000) {
        events.push_str(&csv_row(&[
            format_ts(event.ts),
            event.ts.to_string(),
            event.kind,
            event.text,
        ]));
        events.push('\n');
    }

    let mut hourly = String::from(
        "hour_timestamp,unix_time,estimated_download_bytes,estimated_upload_bytes,samples,peak_download_bytes_per_second,peak_upload_bytes_per_second\n",
    );
    for row in db.traffic_hourly_since(0) {
        hourly.push_str(&csv_row(&[
            format_ts(row.hour),
            row.hour.to_string(),
            format!("{:.0}", row.rx_bytes),
            format!("{:.0}", row.tx_bytes),
            row.samples.to_string(),
            format!("{:.2}", row.peak_rx),
            format!("{:.2}", row.peak_tx),
        ]));
        hourly.push('\n');
    }

    let mut flows = String::from(
        "timestamp,unix_time,exporter,source_ip,source_port,destination_ip,destination_port,protocol,bytes,packets\n",
    );
    for row in db.flow_records_since(cutoff, 20000) {
        flows.push_str(&csv_row(&[
            format_ts(row.ts),
            row.ts.to_string(),
            row.exporter,
            row.src_ip,
            row.src_port.to_string(),
            row.dst_ip,
            row.dst_port.to_string(),
            row.proto,
            row.bytes.to_string(),
            row.packets.to_string(),
        ]));
        flows.push('\n');
    }

    let write_results = [
        std::fs::write(&traffic_path, traffic),
        std::fs::write(&connections_path, connections),
        std::fs::write(&events_path, events),
        std::fs::write(&hourly_path, hourly),
        std::fs::write(&flows_path, flows),
    ];
    if let Some(err) = write_results.into_iter().find_map(|result| result.err()) {
        return format!("Could not write CSV report: {err}");
    }
    format!("CSV report written to {}", directory.display())
}

pub(crate) fn persist_window_geometry(app: &AppWindow, db: &Db) {
    let size = app.window().size();
    let scale = app.window().scale_factor();
    db.set_setting("window_width", &(size.width as f32 / scale).to_string());
    db.set_setting("window_height", &(size.height as f32 / scale).to_string());
}

pub(crate) fn current_platform() -> &'static str {
    if cfg!(windows) {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    }
}

pub(crate) fn user_identifiers_from_text(
    item_key: &str,
    text: &str,
) -> Vec<crate::userdb::UserIdentifier> {
    text.lines()
        .filter_map(|line| {
            let (kind, value) = line.split_once('=')?;
            if matches!(kind, "pid" | "publisher" | "package") || value.trim().is_empty() {
                return None;
            }
            Some(crate::userdb::UserIdentifier {
                item_key: item_key.to_string(),
                id_type: kind.to_string(),
                value: value.trim().to_string(),
                ..Default::default()
            })
        })
        .collect()
}
