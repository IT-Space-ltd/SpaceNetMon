use crate::*;

pub(crate) fn decode_embedded_feed(compressed: &[u8]) -> Result<String, String> {
    use std::io::Read;
    let mut text = String::new();
    flate2::read::GzDecoder::new(compressed)
        .read_to_string(&mut text)
        .map_err(|err| err.to_string())?;
    Ok(text)
}

pub(crate) fn seed_embedded_blacklist_feed(
    db: &Db,
    compressed: &[u8],
    source: &str,
) -> Result<(bool, usize), String> {
    use std::io::BufRead;

    const INSERT_BATCH_ROWS: usize = 8192;

    let mut reader = std::io::BufReader::new(flate2::read::GzDecoder::new(compressed));
    let mut parser = security::IndicatorParser::default();
    let mut line = String::new();
    let mut entries = Vec::with_capacity(INSERT_BATCH_ROWS);
    let mut saw_indicators = false;
    let mut inserted = 0usize;
    loop {
        line.clear();
        let bytes = reader.read_line(&mut line).map_err(|err| err.to_string())?;
        if bytes == 0 {
            break;
        }
        parser.parse_line_unduplicated(&line, &mut entries);
        if entries.len() >= INSERT_BATCH_ROWS {
            saw_indicators = true;
            inserted += db.add_blacklist_entries_deferred_revision(&entries, source);
            entries.clear();
            std::thread::yield_now();
        }
    }
    if !entries.is_empty() {
        saw_indicators = true;
        inserted += db.add_blacklist_entries_deferred_revision(&entries, source);
    }
    Ok((saw_indicators, inserted))
}

pub(crate) fn seed_bundled_default_feeds(db: &Db) -> (Vec<String>, usize) {
    let mut seeded_feeds = Vec::new();
    let mut indicator_count = 0;
    for feed in RECOMMENDED_BLOCKLISTS
        .iter()
        .filter(|feed| PERMISSIVE_FEED_LICENSES.contains(&feed.license))
    {
        let Some(compressed) = feed.bundled else {
            continue;
        };
        match seed_embedded_blacklist_feed(db, compressed, feed.url) {
            Ok((saw_indicators, inserted)) => {
                indicator_count += inserted;
                if !saw_indicators {
                    db.log_event(
                        "security",
                        &format!(
                            "Bundled {} feed contained no supported indicators",
                            feed.name
                        ),
                    );
                    continue;
                }
                seeded_feeds.push(format!("{} ({})", feed.name, feed.license));
            }
            Err(error) => {
                db.log_event(
                    "security",
                    &format!("Could not decode bundled {} feed: {error}", feed.name),
                );
            }
        }
    }
    if indicator_count > 0 {
        db.touch_blacklist_revision();
    }
    (seeded_feeds, indicator_count)
}

pub(crate) fn import_blacklist_text(db: &Db, text: &str, source: &str) -> String {
    let entries = parse_indicators(text);
    if entries.is_empty() {
        return format!("No supported indicators found in {source}");
    }
    let parsed = entries.len();
    let added = db.add_blacklist_entries(&entries, source);
    format!("Imported {added} new indicators from {source} ({parsed} supported entries)")
}

pub(crate) fn parse_indicators_streaming(
    text: &str,
) -> impl Iterator<Item = security::ParsedIndicator> + '_ {
    let mut lines = text.lines();
    let mut parser = security::IndicatorParser::default();
    let mut pending = Vec::new();
    std::iter::from_fn(move || {
        loop {
            if let Some(row) = pending.pop() {
                return Some(row);
            }
            let line = lines.next()?;
            parser.parse_line_unduplicated(line, &mut pending);
            pending.reverse();
        }
    })
}

pub(crate) fn refresh_blacklist_text(db: &Db, text: &str, source: &str) -> String {
    let mut entries = parse_indicators_streaming(text).peekable();
    if entries.peek().is_none() {
        return format!("No supported indicators found in {source}; existing entries were kept");
    }
    let added = db.replace_blacklist_source(entries, source);
    format!("Updated {added} indicators from {source} ({added} supported entries)")
}

pub(crate) fn download_security_feed_text(
    url: &str,
    timeout: std::time::Duration,
) -> Result<String, String> {
    if cov05_offline_download_blocked(url) {
        return Err("network download disabled in the headless offline fixture".into());
    }
    snm_app::http::agent(timeout)
        .get(url)
        .call()
        .map_err(|err| err.to_string())
        .and_then(|response| {
            snm_app::http::read_body_to_string(response).map_err(|err| err.to_string())
        })
}

pub(crate) fn start_blacklist_updates(
    sources: Vec<String>,
    security_tx: &crossbeam_channel::Sender<(String, Result<String, String>)>,
) -> usize {
    let count = sources.len();
    if count == 0 {
        return 0;
    }
    let tx = security_tx.clone();
    std::thread::spawn(move || {
        for url in sources {
            let result = download_security_feed_text(&url, std::time::Duration::from_secs(25));
            let _ = tx.send((url, result));
        }
    });
    count
}

pub(crate) fn blacklist_update_interval(index: i32) -> Option<i64> {
    match index {
        1 => Some(60 * 60),
        2 => Some(24 * 60 * 60),
        3 => Some(7 * 24 * 60 * 60),
        _ => None,
    }
}

pub(crate) fn maybe_schedule_blacklist_updates(
    db: &Db,
    security_tx: &crossbeam_channel::Sender<(String, Result<String, String>)>,
) {
    let index = db
        .get_setting("security_update_index", "2")
        .parse::<i32>()
        .unwrap_or(2);
    let Some(interval) = blacklist_update_interval(index) else {
        return;
    };
    let now = now_unix();
    let last = db
        .get_setting("last_blacklist_update", "0")
        .parse::<i64>()
        .unwrap_or(0);
    if now.saturating_sub(last) < interval {
        return;
    }
    let sources = db.blacklist_url_sources();
    if sources.is_empty() {
        return;
    }
    db.set_setting("last_blacklist_update", &now.to_string());
    start_blacklist_updates(sources, security_tx);
}

pub(crate) fn record_ready_blacklist_indicator_hits(
    state: &AppState,
    db: &Db,
    hits: &[snm_core::ThreatIndicatorHit],
) {
    if hits.is_empty() {
        return;
    }
    let indicator_rows = Arc::clone(&state.threat_indicator_sources);
    let mut uses = Vec::new();
    for hit in hits {
        if let Some(indicator) = indicator_rows.get(&(hit.kind.clone(), hit.value.clone())) {
            for id in &indicator.row_ids {
                uses.push((*id, hit.count, (hit.last_unix_ms / 1000) as i64));
            }
        }
    }
    db.record_blacklist_indicator_uses(&uses);
}

pub(crate) fn record_blacklist_indicator_hits(
    state: &mut AppState,
    db: &Db,
    hits: &[snm_core::ThreatIndicatorHit],
) {
    if hits.is_empty() {
        return;
    }
    if state.blacklist_loading {
        state.defer_threat_indicator_hits(hits);
        return;
    }
    record_ready_blacklist_indicator_hits(state, db, hits);
}

pub(crate) fn flush_pending_blacklist_work(state: &mut AppState, db: &Db, notifier: &Notifier) {
    if state.blacklist_loading {
        return;
    }
    let hits = std::mem::take(&mut state.pending_threat_indicator_hits);
    record_ready_blacklist_indicator_hits(state, db, &hits);
    if state.pending_threat_indicator_hits_dropped > 0 {
        db.log_event(
            "security",
            &format!(
                "Dropped {} kernel threat-hit attribution updates while the indicator index was loading because the bounded queue was full",
                state.pending_threat_indicator_hits_dropped
            ),
        );
        state.pending_threat_indicator_hits_dropped = 0;
    }

    let favorites = db.favorites();
    let matcher = Arc::clone(&state.blacklist_matcher);
    while let Some(conn) = state.deferred_connection_alerts.pop_front() {
        process_connection_alert(state, &conn, &favorites, &matcher, db, notifier);
    }
    if state.deferred_connection_alerts_dropped > 0 {
        db.log_event(
            "security",
            &format!(
                "Dropped {} deferred connection classifications while the indicator index was loading because the bounded queue was full",
                state.deferred_connection_alerts_dropped
            ),
        );
        state.deferred_connection_alerts_dropped = 0;
    }
}

pub(crate) fn process_connection_alert(
    state: &mut AppState,
    conn: &Connection,
    favorites: &[Favorite],
    blacklist_matcher: &BlacklistMatcher,
    db: &Db,
    notifier: &Notifier,
) {
    if !conn.remote_ip.is_empty() {
        let app_label = catalog_process_display_label(state, conn.pid, &conn.app, &conn.exe);
        state.connection_log.push_front((
            now_unix(),
            format!(
                "{} started {} {}:{} ({}/{})",
                app_label, conn.proto, conn.remote_host, conn.remote_port, conn.service, conn.state
            ),
        ));
        while state.connection_log.len() > 200 {
            state.connection_log.pop_back();
        }
    }
    let app_label = catalog_process_display_label(state, conn.pid, &conn.app, &conn.exe);
    let mut hits = Vec::new();
    let mut favorite_hit = false;
    let mut malware_hit = false;
    let mut blacklist_hit = false;
    if favorites
        .iter()
        .any(|f| f.kind == "host" && (f.value == conn.remote_host || f.value == conn.remote_ip))
    {
        favorite_hit = true;
        hits.push(format!("favorite host {}", conn.remote_host));
    }
    if favorites
        .iter()
        .any(|f| f.kind == "app" && f.value == conn.app)
    {
        favorite_hit = true;
        hits.push(format!("favorite app {}", conn.app));
    }
    if matches!(conn.service_category.as_str(), "trojan" | "worm") {
        malware_hit = true;
        hits.push(format!(
            "known {} port {} ({})",
            conn.service_category, conn.remote_port, conn.service
        ));
    }
    if let Some(indicator) = blacklist_matcher.match_entry(conn) {
        blacklist_hit = true;
        db.record_blacklist_use(indicator.id);
        let network_source = if matches!(indicator.kind, "ip" | "cidr" | "ipport") {
            Some(indicator.source.as_str())
        } else {
            blacklist_matcher.network_match_source(conn)
        };
        if state.outbound_initiations.contains(&conn.key)
            && let Some(network_source) = network_source
        {
            let learn_enabled = state.assistant_learn_enabled;
            state
                .assistant_daily_counter_ingest
                .observe_outbound_connection_threat_hit(
                    now_unix().saturating_mul(1000),
                    &conn.exe,
                    &conn.app,
                    assistant::daily_counters::ThreatHitMetadata {
                        target: &conn.remote_ip,
                        kind: "ip",
                        list_name: network_source,
                    },
                    learn_enabled,
                );
        }
        hits.push(format!(
            "blacklist match: {} {} ({})",
            indicator.kind, indicator.value, indicator.source
        ));
    }
    if !hits.is_empty() {
        let text = format!(
            "{} -> {}:{} — {}",
            app_label,
            conn.remote_host,
            conn.remote_port,
            hits.join("; ")
        );
        db.log_event("alert", &text);
        let notify = (favorite_hit && notification_pref_enabled(db, "notify_favorites"))
            || (malware_hit && notification_pref_enabled(db, "notify_malware"))
            || (blacklist_hit && notification_pref_enabled(db, "notify_blacklist"));
        let hidden_text = if malware_hit {
            "A malware-related network destination was detected"
        } else if blacklist_hit {
            "A threat-list network destination was detected"
        } else {
            "A favorite network destination was detected"
        };
        if notify {
            let _ = notify_private(
                db,
                notifier,
                &conn.key,
                "Space Net Monitor alert",
                &text,
                hidden_text,
            );
        }
    }
}

pub(crate) fn detect_events(
    state: &mut AppState,
    rows: &HashMap<String, Connection>,
    db: &Db,
    notifier: &Notifier,
) {
    let new_keys: Vec<String> = rows
        .keys()
        .filter(|key| !state.known_keys.contains(*key))
        .cloned()
        .collect();
    if state.first_pass {
        state.known_keys = rows.keys().cloned().collect();
        state.first_pass = false;
        return;
    }
    if new_keys.is_empty() {
        // Nothing new to classify; only drop tracking for vanished rows so
        // favorites/blacklist tables are not re-queried on every snapshot.
        state.known_keys.retain(|key| rows.contains_key(key));
        return;
    }
    let favorites = db.favorites();
    let (_blacklists, blacklist_matcher, ..) = state.blacklist_data(db);
    for key in new_keys.into_iter().take(20) {
        let Some(conn) = rows.get(&key) else { continue };
        if state.blacklist_loading {
            state.defer_connection_alert(conn);
        } else {
            process_connection_alert(state, conn, &favorites, &blacklist_matcher, db, notifier);
        }
    }
    state.known_keys = rows.keys().cloned().collect();
}
