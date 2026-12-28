use super::settings::learn_normal_enabled;
use crate::capture::ByteCounts;
use crate::db::{Db, analyze_tables_after_clear};
use crate::models::Connection;
use rusqlite::{
    Connection as SqliteConnection, OptionalExtension, Row, Transaction, params, params_from_iter,
};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::time::{Duration, Instant, UNIX_EPOCH};

pub const BASELINE_MAX_DESTINATIONS_PER_APP: usize = 200;
pub const BASELINE_DESTINATION_RETENTION_SECS: i64 = 30 * 24 * 60 * 60;
pub const BASELINE_HOURLY_RETENTION_SECS: i64 = 14 * 24 * 60 * 60;
pub const BASELINE_MIN_AGE_SECS: i64 = 7 * 24 * 60 * 60;
pub const BASELINE_MIN_CONNECTIONS: u64 = 200;
const MAX_ACTIVE_INGEST_CONNECTIONS: usize = 8192;
const MAX_PENDING_APPS: usize = 4096;
const MAX_PENDING_DESTINATIONS: usize = 8192;
const MAX_PENDING_HOURS: usize = 4096;
const MAX_FILE_SCAN_CACHE_ENTRIES: usize = 512;
const MAX_FILE_CHANGE_CONNECTION_KEY_BYTES: usize = 256;
const FILE_SCAN_REFRESH_INTERVAL: Duration = Duration::from_secs(60);
const FLUSH_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BaselineFileStamp {
    pub size: u64,
    pub modified_unix_ns: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssistantBaselineApp {
    pub app_key: String,
    pub first_seen: i64,
    pub last_seen: i64,
    pub total_connections: u64,
    pub exe_path: String,
    pub file_size: Option<u64>,
    pub file_modified_unix_ns: Option<i64>,
    pub file_observed: Option<i64>,
    /// Exact connection key whose event-driven metadata scan first proved a
    /// size/mtime change from the previously stored stamp. Empty means no
    /// event-scoped comparison is available. This is not continuous polling
    /// state and is never used as a network or enforcement input.
    pub file_change_conn_key: String,
    /// Scorecard item identity for the same proving connection, when the
    /// connection shape has one. This correlation key is separate because raw
    /// socket keys contain ephemeral pid/port facts and cannot be reversed.
    pub file_change_item_key: String,
    pub file_change_previous_size: Option<u64>,
    pub file_change_previous_modified_unix_ns: Option<i64>,
    pub file_change_detected: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssistantBaselineDestination {
    pub app_key: String,
    pub destination: String,
    pub count: u64,
    pub last_seen: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssistantBaselineHour {
    pub app_key: String,
    pub hour: i64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub conn_count: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AssistantBaselineClearStats {
    pub apps: usize,
    pub destinations: usize,
    pub hourly_rows: usize,
    pub network_apps: usize,
    pub network_ports: usize,
    pub network_countries: usize,
    pub network_devices: usize,
    pub daily_domain_rows: usize,
    pub daily_threat_rows: usize,
}

#[derive(Clone, Debug, Default)]
struct PendingApp {
    exe_path: String,
    first_seen: i64,
    last_seen: i64,
    connections: u64,
    file_size: Option<u64>,
    file_modified_unix_ns: Option<i64>,
    file_observed: Option<i64>,
    file_scan_conn_key: String,
    file_scan_item_key: String,
}

#[derive(Clone, Copy, Debug, Default)]
struct PendingDestination {
    count: u64,
    last_seen: i64,
}

#[derive(Clone, Copy, Debug, Default)]
struct PendingHour {
    rx_bytes: u64,
    tx_bytes: u64,
    conn_count: u64,
}

#[derive(Default)]
struct PendingBaseline {
    apps: HashMap<String, PendingApp>,
    destinations: HashMap<(String, String), PendingDestination>,
    hours: HashMap<(String, i64), PendingHour>,
}

impl PendingBaseline {
    fn empty(&self) -> bool {
        self.apps.is_empty() && self.destinations.is_empty() && self.hours.is_empty()
    }
}

#[derive(Clone, Debug)]
struct ActiveBaselineConnection {
    app_key: String,
    bytes_initialized: bool,
    rx_seen: u64,
    tx_seen: u64,
}

#[derive(Clone, Debug, Default)]
struct PendingFileScan {
    stamp: Option<BaselineFileStamp>,
    conn_key: String,
    item_key: String,
}

#[derive(Clone, Debug)]
struct FileScanCacheEntry {
    scanned_at: Instant,
    scan: PendingFileScan,
}

pub struct AssistantBaselineIngestor {
    active: HashMap<String, ActiveBaselineConnection>,
    pending: PendingBaseline,
    file_scans: HashMap<String, FileScanCacheEntry>,
    last_flush: Instant,
}

impl Default for AssistantBaselineIngestor {
    fn default() -> Self {
        Self::new()
    }
}

impl AssistantBaselineIngestor {
    pub fn new() -> Self {
        Self {
            active: HashMap::new(),
            pending: PendingBaseline::default(),
            file_scans: HashMap::new(),
            last_flush: Instant::now(),
        }
    }

    pub fn discard_pending(&mut self) {
        self.pending = PendingBaseline::default();
        self.active.clear();
        self.file_scans.clear();
    }
}

pub fn executable_file_stamp(exe_path: &str) -> Option<BaselineFileStamp> {
    let exe_path = sanitize_path(exe_path);
    if exe_path.is_empty() || !Path::new(&exe_path).is_absolute() {
        return None;
    }
    let metadata = std::fs::metadata(exe_path).ok()?;
    if !metadata.is_file() {
        return None;
    }
    let modified = metadata.modified().ok()?;
    let nanos = match modified.duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_nanos() as i128,
        Err(error) => -(error.duration().as_nanos() as i128),
    };
    Some(BaselineFileStamp {
        size: metadata.len(),
        modified_unix_ns: nanos.clamp(i64::MIN as i128, i64::MAX as i128) as i64,
    })
}

pub fn baseline_ready(first_seen: i64, total_connections: u64, now: i64) -> bool {
    now.saturating_sub(first_seen.max(0)) >= BASELINE_MIN_AGE_SECS
        && total_connections >= BASELINE_MIN_CONNECTIONS
}

fn unix_hour(ts: i64) -> i64 {
    ts.div_euclid(3600)
}

fn sql_u64(value: u64) -> i64 {
    value.min(i64::MAX as u64) as i64
}

fn sanitize_limited(value: &str, max_bytes: usize) -> String {
    let cleaned = value
        .trim()
        .chars()
        .filter(|ch| !ch.is_control())
        .collect::<String>();
    let mut end = 0;
    for (index, ch) in cleaned.char_indices() {
        let next = index + ch.len_utf8();
        if next > max_bytes {
            break;
        }
        end = next;
    }
    cleaned[..end].to_string()
}

fn sanitize_path(value: &str) -> String {
    sanitize_limited(value, 1024)
}

fn bounded_exact_key(value: &str, max_bytes: usize) -> String {
    if value.len() <= max_bytes && !value.chars().any(char::is_control) {
        value.to_string()
    } else {
        String::new()
    }
}

fn preferred_exe_path(current: &str, candidate: &str) -> String {
    let candidate = sanitize_path(candidate);
    if candidate.is_empty() {
        return current.to_string();
    }
    if current.is_empty() || candidate.as_str() < current {
        candidate
    } else {
        current.to_string()
    }
}

fn pending_app<'a>(
    pending: &'a mut PendingBaseline,
    app_key: &str,
    exe_path: &str,
    scan: &PendingFileScan,
    first_seen: i64,
    ts: i64,
) -> Option<&'a mut PendingApp> {
    if !pending.apps.contains_key(app_key) && pending.apps.len() >= MAX_PENDING_APPS {
        return None;
    }
    let app = pending
        .apps
        .entry(app_key.to_string())
        .or_insert_with(|| PendingApp {
            first_seen,
            last_seen: ts.max(first_seen),
            ..PendingApp::default()
        });
    app.first_seen = if app.first_seen == 0 {
        first_seen
    } else {
        app.first_seen.min(first_seen)
    };
    app.last_seen = app.last_seen.max(ts).max(first_seen);
    let merged_path = preferred_exe_path(&app.exe_path, exe_path);
    if merged_path != app.exe_path
        || (!exe_path.is_empty() && merged_path == sanitize_path(exe_path))
    {
        app.exe_path = merged_path;
        if let Some(stamp) = scan.stamp {
            app.file_size = Some(stamp.size);
            app.file_modified_unix_ns = Some(stamp.modified_unix_ns);
            app.file_observed = Some(ts);
            app.file_scan_conn_key =
                bounded_exact_key(&scan.conn_key, MAX_FILE_CHANGE_CONNECTION_KEY_BYTES);
            app.file_scan_item_key =
                bounded_exact_key(&scan.item_key, MAX_FILE_CHANGE_CONNECTION_KEY_BYTES);
        }
    }
    Some(app)
}

fn pending_destination<'a>(
    pending: &'a mut PendingBaseline,
    app_key: &str,
    destination: &str,
) -> Option<&'a mut PendingDestination> {
    let key = (app_key.to_string(), destination.to_string());
    if !pending.destinations.contains_key(&key)
        && pending.destinations.len() >= MAX_PENDING_DESTINATIONS
    {
        return None;
    }
    Some(pending.destinations.entry(key).or_default())
}

fn pending_hour<'a>(
    pending: &'a mut PendingBaseline,
    app_key: &str,
    hour: i64,
) -> Option<&'a mut PendingHour> {
    let key = (app_key.to_string(), hour);
    if !pending.hours.contains_key(&key) && pending.hours.len() >= MAX_PENDING_HOURS {
        return None;
    }
    Some(pending.hours.entry(key).or_default())
}

pub fn ingest<FirstSeen, ScanMetadata>(
    ingestor: &mut AssistantBaselineIngestor,
    db: &Db,
    connections: &[Connection],
    first_seen_unix: FirstSeen,
    capture_bytes: Option<&HashMap<String, ByteCounts>>,
    mut scan_metadata: ScanMetadata,
    ts: i64,
) where
    FirstSeen: Fn(&str) -> Option<i64>,
    ScanMetadata: FnMut(&str) -> Option<BaselineFileStamp>,
{
    if !learn_normal_enabled(db) {
        ingestor.discard_pending();
        return;
    }
    let mut present = HashSet::with_capacity(connections.len());
    for conn in connections {
        if conn.key.is_empty() || conn.remote_port == 0 || conn.state.eq_ignore_ascii_case("LISTEN")
        {
            continue;
        }
        let app_key = crate::scorecard::app_key(conn);
        if app_key.is_empty() {
            continue;
        }
        let Some(destination) = crate::scorecard::destination_key(conn) else {
            continue;
        };
        present.insert(conn.key.as_str());
        let first_seen = first_seen_unix(&conn.key).unwrap_or(ts).max(0);
        let exe_path = sanitize_path(&conn.exe);
        let is_new_connection = !ingestor.active.contains_key(&conn.key);
        if is_new_connection && ingestor.active.len() >= MAX_ACTIVE_INGEST_CONNECTIONS {
            continue;
        }
        if !ingestor.pending.apps.contains_key(&app_key)
            && ingestor.pending.apps.len() >= MAX_PENDING_APPS
        {
            continue;
        }
        let current_item_key = crate::scorecard::item_key_for_connection(conn).unwrap_or_default();
        let scan = if is_new_connection && !exe_path.is_empty() {
            let cached = ingestor.file_scans.get(&exe_path);
            if cached.is_some_and(|entry| entry.scanned_at.elapsed() < FILE_SCAN_REFRESH_INTERVAL) {
                let entry = cached.expect("cache entry checked above");
                entry.scan.clone()
            } else {
                if !ingestor.file_scans.contains_key(&exe_path)
                    && ingestor.file_scans.len() >= MAX_FILE_SCAN_CACHE_ENTRIES
                    && let Some(oldest_key) = ingestor
                        .file_scans
                        .iter()
                        .min_by(|(left_key, left), (right_key, right)| {
                            left.scanned_at
                                .cmp(&right.scanned_at)
                                .then_with(|| left_key.cmp(right_key))
                        })
                        .map(|(key, _)| key.clone())
                {
                    ingestor.file_scans.remove(&oldest_key);
                }
                let scan = PendingFileScan {
                    stamp: scan_metadata(&exe_path),
                    conn_key: bounded_exact_key(&conn.key, MAX_FILE_CHANGE_CONNECTION_KEY_BYTES),
                    item_key: bounded_exact_key(
                        &current_item_key,
                        MAX_FILE_CHANGE_CONNECTION_KEY_BYTES,
                    ),
                };
                ingestor.file_scans.insert(
                    exe_path.clone(),
                    FileScanCacheEntry {
                        scanned_at: Instant::now(),
                        scan: scan.clone(),
                    },
                );
                scan
            }
        } else {
            PendingFileScan::default()
        };
        let Some(app) = pending_app(
            &mut ingestor.pending,
            &app_key,
            &exe_path,
            &scan,
            first_seen,
            ts,
        ) else {
            continue;
        };
        app.last_seen = app.last_seen.max(ts);

        if let Some(pending) = pending_destination(&mut ingestor.pending, &app_key, &destination) {
            if is_new_connection {
                pending.count = pending.count.saturating_add(1);
            }
            pending.last_seen = pending.last_seen.max(ts).max(first_seen);
        }
        if is_new_connection {
            if let Some(app) = ingestor.pending.apps.get_mut(&app_key) {
                app.connections = app.connections.saturating_add(1);
            }
            if let Some(pending) =
                pending_hour(&mut ingestor.pending, &app_key, unix_hour(first_seen))
            {
                pending.conn_count = pending.conn_count.saturating_add(1);
            }
            ingestor.active.insert(
                conn.key.clone(),
                ActiveBaselineConnection {
                    app_key,
                    bytes_initialized: false,
                    rx_seen: 0,
                    tx_seen: 0,
                },
            );
        }

        let key = conn.key.clone();
        let Some(active) = ingestor.active.get_mut(&key) else {
            continue;
        };
        if let Some(bytes) = capture_bytes.and_then(|values| values.get(&conn.key)) {
            let (rx_delta, tx_delta, newly_initialized) = if active.bytes_initialized {
                (
                    bytes.rx.saturating_sub(active.rx_seen),
                    bytes.tx.saturating_sub(active.tx_seen),
                    false,
                )
            } else {
                (bytes.rx, bytes.tx, true)
            };
            active.bytes_initialized = true;
            active.rx_seen = bytes.rx;
            active.tx_seen = bytes.tx;
            if (newly_initialized || rx_delta > 0 || tx_delta > 0)
                && let Some(pending) =
                    pending_hour(&mut ingestor.pending, &active.app_key, unix_hour(ts))
            {
                pending.rx_bytes = pending.rx_bytes.saturating_add(rx_delta);
                pending.tx_bytes = pending.tx_bytes.saturating_add(tx_delta);
            }
        }
    }
    ingestor
        .active
        .retain(|key, _| present.contains(key.as_str()));
}

pub fn flush_if_due(ingestor: &mut AssistantBaselineIngestor, db: &Db) {
    if ingestor.last_flush.elapsed() >= FLUSH_INTERVAL {
        flush(ingestor, db);
    }
}

pub fn flush_on_exit(ingestor: &mut AssistantBaselineIngestor, db: &Db) {
    flush(ingestor, db);
}

fn flush(ingestor: &mut AssistantBaselineIngestor, db: &Db) {
    ingestor.last_flush = Instant::now();
    if ingestor.pending.empty() {
        return;
    }
    if !learn_normal_enabled(db) {
        ingestor.discard_pending();
        return;
    }
    let pending = std::mem::take(&mut ingestor.pending);
    let _ = db.with_connection(|conn| flush_transaction(conn, &pending));
}

fn flush_transaction(
    conn: &mut SqliteConnection,
    pending: &PendingBaseline,
) -> rusqlite::Result<()> {
    let tx = conn.transaction()?;
    let mut app_keys = pending.apps.keys().collect::<Vec<_>>();
    app_keys.sort();
    for app_key in app_keys {
        let values = &pending.apps[app_key];
        let existing = tx
            .query_row(
                "SELECT file_size,file_modified_ns,file_change_conn_key,file_change_item_key,file_change_previous_size,file_change_previous_modified_ns,file_change_detected
                 FROM assistant_baseline_apps WHERE app_key=?1",
                params![app_key],
                |row| {
                    Ok((
                        row.get::<_, Option<i64>>(0)?,
                        row.get::<_, Option<i64>>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, Option<i64>>(4)?,
                        row.get::<_, Option<i64>>(5)?,
                        row.get::<_, Option<i64>>(6)?,
                    ))
                },
            )
            .optional()?;
        let scan_size = values.file_size.map(sql_u64);
        let scan_modified = values.file_modified_unix_ns;
        let mut file_change_conn_key = existing
            .as_ref()
            .map(|row| row.2.clone())
            .unwrap_or_default();
        let mut file_change_item_key = existing
            .as_ref()
            .map(|row| row.3.clone())
            .unwrap_or_default();
        let mut file_change_previous_size = existing.as_ref().and_then(|row| row.4);
        let mut file_change_previous_modified_ns = existing.as_ref().and_then(|row| row.5);
        let mut file_change_detected = existing.as_ref().and_then(|row| row.6);
        if let (Some(existing_row), Some(new_size), Some(new_modified)) =
            (existing.as_ref(), scan_size, scan_modified)
            && let (Some(old_size), Some(old_modified)) = (existing_row.0, existing_row.1)
            && (old_size != new_size || old_modified != new_modified)
            && !values.file_scan_conn_key.is_empty()
        {
            file_change_conn_key = values.file_scan_conn_key.clone();
            file_change_item_key = values.file_scan_item_key.clone();
            file_change_previous_size = Some(old_size);
            file_change_previous_modified_ns = Some(old_modified);
            file_change_detected = values.file_observed;
        }
        tx.execute(
            "INSERT INTO assistant_baseline_apps
             (app_key,first_seen,last_seen,total_connections,exe_path,file_size,file_modified_ns,file_observed,file_change_conn_key,file_change_item_key,file_change_previous_size,file_change_previous_modified_ns,file_change_detected)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)
             ON CONFLICT(app_key) DO UPDATE SET
               first_seen=min(assistant_baseline_apps.first_seen,excluded.first_seen),
               last_seen=max(assistant_baseline_apps.last_seen,excluded.last_seen),
               total_connections=assistant_baseline_apps.total_connections+excluded.total_connections,
               exe_path=CASE WHEN excluded.exe_path<>'' THEN excluded.exe_path ELSE assistant_baseline_apps.exe_path END,
               file_size=COALESCE(excluded.file_size,assistant_baseline_apps.file_size),
               file_modified_ns=COALESCE(excluded.file_modified_ns,assistant_baseline_apps.file_modified_ns),
               file_observed=COALESCE(excluded.file_observed,assistant_baseline_apps.file_observed),
               file_change_conn_key=excluded.file_change_conn_key,
               file_change_item_key=excluded.file_change_item_key,
               file_change_previous_size=excluded.file_change_previous_size,
               file_change_previous_modified_ns=excluded.file_change_previous_modified_ns,
               file_change_detected=excluded.file_change_detected",
            params![
                app_key,
                values.first_seen,
                values.last_seen,
                sql_u64(values.connections),
                values.exe_path,
                scan_size,
                scan_modified,
                values.file_observed,
                file_change_conn_key,
                file_change_item_key,
                file_change_previous_size,
                file_change_previous_modified_ns,
                file_change_detected,
            ],
        )?;
    }
    let mut destination_keys = pending.destinations.keys().collect::<Vec<_>>();
    destination_keys.sort();
    for key in destination_keys {
        let values = &pending.destinations[key];
        tx.execute(
            "INSERT INTO assistant_baseline_destinations (app_key,destination,count,last_seen)
             VALUES (?1,?2,?3,?4)
             ON CONFLICT(app_key,destination) DO UPDATE SET
               count=assistant_baseline_destinations.count+excluded.count,
               last_seen=max(assistant_baseline_destinations.last_seen,excluded.last_seen)",
            params![key.0, key.1, sql_u64(values.count), values.last_seen],
        )?;
    }
    let mut hour_keys = pending.hours.keys().collect::<Vec<_>>();
    hour_keys.sort();
    for key in hour_keys {
        let values = &pending.hours[key];
        tx.execute(
            "INSERT INTO assistant_baseline_hourly (app_key,hour,rx_bytes,tx_bytes,conn_count)
             VALUES (?1,?2,?3,?4,?5)
             ON CONFLICT(app_key,hour) DO UPDATE SET
               rx_bytes=assistant_baseline_hourly.rx_bytes+excluded.rx_bytes,
               tx_bytes=assistant_baseline_hourly.tx_bytes+excluded.tx_bytes,
               conn_count=assistant_baseline_hourly.conn_count+excluded.conn_count",
            params![
                key.0,
                key.1,
                sql_u64(values.rx_bytes),
                sql_u64(values.tx_bytes),
                sql_u64(values.conn_count),
            ],
        )?;
    }
    enforce_destination_caps(&tx, pending.apps.keys())?;
    tx.commit()
}

fn enforce_destination_caps<'a>(
    tx: &Transaction<'_>,
    app_keys: impl Iterator<Item = &'a String>,
) -> rusqlite::Result<()> {
    for app_key in app_keys {
        tx.execute(
            "DELETE FROM assistant_baseline_destinations
             WHERE app_key=?1 AND rowid IN (
               SELECT rowid FROM (
                 SELECT rowid,
                   ROW_NUMBER() OVER (
                     ORDER BY last_seen DESC, count DESC, destination ASC
                   ) AS destination_rank
                 FROM assistant_baseline_destinations WHERE app_key=?1
               ) WHERE destination_rank > ?2
             )",
            params![app_key, BASELINE_MAX_DESTINATIONS_PER_APP as i64],
        )?;
    }
    Ok(())
}

pub(crate) fn prune_baseline_retention(
    tx: &Transaction<'_>,
    now: i64,
) -> rusqlite::Result<(usize, usize)> {
    let destination_cutoff = now.saturating_sub(BASELINE_DESTINATION_RETENTION_SECS);
    let destinations = tx.execute(
        "DELETE FROM assistant_baseline_destinations WHERE last_seen < ?1",
        params![destination_cutoff],
    )?;
    let current_hour = unix_hour(now);
    let oldest_retained_hour =
        current_hour.saturating_sub((BASELINE_HOURLY_RETENTION_SECS / 3600) - 1);
    let hourly_rows = tx.execute(
        "DELETE FROM assistant_baseline_hourly WHERE hour < ?1",
        params![oldest_retained_hour],
    )?;
    Ok((destinations, hourly_rows))
}

pub(crate) fn clear_learned_data_transaction(
    tx: &Transaction<'_>,
) -> rusqlite::Result<AssistantBaselineClearStats> {
    super::status_history::clear_status_history_transaction(tx)?;
    let network = super::network_history::clear_network_history_transaction(tx)?;
    let daily = super::daily_counters::clear_daily_counters_transaction(tx)?;
    let stats = AssistantBaselineClearStats {
        destinations: tx.execute("DELETE FROM assistant_baseline_destinations", [])?,
        hourly_rows: tx.execute("DELETE FROM assistant_baseline_hourly", [])?,
        apps: tx.execute("DELETE FROM assistant_baseline_apps", [])?,
        network_apps: network.apps,
        network_ports: network.ports,
        network_countries: network.countries,
        network_devices: network.devices,
        daily_domain_rows: daily.domain_rows,
        daily_threat_rows: daily.threat_rows,
    };
    analyze_tables_after_clear(
        tx,
        &[
            "assistant_status_history",
            "assistant_baseline_destinations",
            "assistant_baseline_hourly",
            "assistant_baseline_apps",
            "assistant_app_seen",
            "assistant_app_port",
            "assistant_country_seen",
            "assistant_device_history",
            "assistant_domain_daily",
            "assistant_threat_daily",
        ],
    )?;
    Ok(stats)
}

pub fn clear_learned_data(db: &Db) -> rusqlite::Result<AssistantBaselineClearStats> {
    let stats = db.with_connection(|conn| -> rusqlite::Result<AssistantBaselineClearStats> {
        let transaction = conn.transaction()?;
        let stats = clear_learned_data_transaction(&transaction)?;
        transaction.commit()?;
        Ok(stats)
    })?;
    super::status_history::clear_status_history_memory(db);
    Ok(stats)
}

const BASELINE_APP_COLUMNS: &str = "app_key,first_seen,last_seen,total_connections,exe_path,file_size,file_modified_ns,file_observed,file_change_conn_key,file_change_item_key,file_change_previous_size,file_change_previous_modified_ns,file_change_detected";

fn baseline_app_from_row(row: &Row<'_>) -> rusqlite::Result<AssistantBaselineApp> {
    Ok(AssistantBaselineApp {
        app_key: row.get(0)?,
        first_seen: row.get(1)?,
        last_seen: row.get(2)?,
        total_connections: row.get::<_, i64>(3)?.max(0) as u64,
        exe_path: row.get(4)?,
        file_size: row
            .get::<_, Option<i64>>(5)?
            .map(|value| value.max(0) as u64),
        file_modified_unix_ns: row.get(6)?,
        file_observed: row.get(7)?,
        file_change_conn_key: row.get(8)?,
        file_change_item_key: row.get(9)?,
        file_change_previous_size: row
            .get::<_, Option<i64>>(10)?
            .map(|value| value.max(0) as u64),
        file_change_previous_modified_unix_ns: row.get(11)?,
        file_change_detected: row.get(12)?,
    })
}

pub fn baseline_app(db: &Db, app_key: &str) -> rusqlite::Result<Option<AssistantBaselineApp>> {
    db.with_connection(|conn| {
        conn.query_row(
            &format!("SELECT {BASELINE_APP_COLUMNS} FROM assistant_baseline_apps WHERE app_key=?1"),
            params![app_key],
            baseline_app_from_row,
        )
        .optional()
    })
}

/// Load baseline application rows for the bounded set of applications already
/// present in one review/scorecard batch. Lookup keys are parameterized and
/// chunking keeps the generated `IN` list small; this helper performs no new
/// polling or filesystem access.
pub fn baseline_apps_for_keys(
    db: &Db,
    app_keys: &BTreeSet<String>,
) -> rusqlite::Result<HashMap<String, AssistantBaselineApp>> {
    db.with_connection(|conn| {
        let mut rows = HashMap::new();
        let keys = app_keys.iter().collect::<Vec<_>>();
        for chunk in keys.chunks(200) {
            if chunk.is_empty() {
                continue;
            }
            let placeholders = vec!["?"; chunk.len()].join(",");
            let sql = format!(
                "SELECT {BASELINE_APP_COLUMNS} FROM assistant_baseline_apps WHERE app_key IN ({placeholders})"
            );
            let mut statement = conn.prepare(&sql)?;
            let rows_iter = statement.query_map(
                params_from_iter(chunk.iter().map(|key| key.as_str())),
                baseline_app_from_row,
            )?;
            for row in rows_iter {
                let row = row?;
                rows.insert(row.app_key.clone(), row);
            }
        }
        Ok(rows)
    })
}

pub fn baseline_destinations(
    db: &Db,
    app_key: &str,
) -> rusqlite::Result<Vec<AssistantBaselineDestination>> {
    db.with_connection(|conn| {
        let mut statement = conn.prepare(
            "SELECT app_key,destination,count,last_seen FROM assistant_baseline_destinations
             WHERE app_key=?1 ORDER BY destination",
        )?;
        statement
            .query_map(params![app_key], |row| {
                Ok(AssistantBaselineDestination {
                    app_key: row.get(0)?,
                    destination: row.get(1)?,
                    count: row.get::<_, i64>(2)?.max(0) as u64,
                    last_seen: row.get(3)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
    })
}

fn baseline_hour_from_row(row: &Row<'_>) -> rusqlite::Result<AssistantBaselineHour> {
    Ok(AssistantBaselineHour {
        app_key: row.get(0)?,
        hour: row.get(1)?,
        rx_bytes: row.get::<_, i64>(2)?.max(0) as u64,
        tx_bytes: row.get::<_, i64>(3)?.max(0) as u64,
        conn_count: row.get::<_, i64>(4)?.max(0) as u64,
    })
}

pub fn baseline_hours(db: &Db, app_key: &str) -> rusqlite::Result<Vec<AssistantBaselineHour>> {
    db.with_connection(|conn| {
        let mut statement = conn.prepare(
            "SELECT app_key,hour,rx_bytes,tx_bytes,conn_count FROM assistant_baseline_hourly
             WHERE app_key=?1 ORDER BY hour",
        )?;
        statement
            .query_map(params![app_key], baseline_hour_from_row)?
            .collect::<rusqlite::Result<Vec<_>>>()
    })
}

/// Load retained hourly rows for a bounded batch of application keys, grouped
/// by application and ordered within each group by hour. The retention cutoff
/// is applied in SQL so stale rows cannot become an unbounded review batch
/// merely because maintenance has not run yet.
pub fn baseline_hours_for_apps(
    db: &Db,
    app_keys: &BTreeSet<String>,
    now: i64,
) -> rusqlite::Result<HashMap<String, Vec<AssistantBaselineHour>>> {
    let oldest_retained_hour = unix_hour(now).saturating_sub(
        BASELINE_HOURLY_RETENTION_SECS
            .div_euclid(3600)
            .saturating_sub(1),
    );
    db.with_connection(|conn| {
        let mut grouped = HashMap::<String, Vec<AssistantBaselineHour>>::new();
        let keys = app_keys.iter().collect::<Vec<_>>();
        for chunk in keys.chunks(200) {
            if chunk.is_empty() {
                continue;
            }
            let placeholders = vec!["?"; chunk.len()].join(",");
            let sql = format!(
                "SELECT app_key,hour,rx_bytes,tx_bytes,conn_count FROM assistant_baseline_hourly WHERE hour >= {oldest_retained_hour} AND app_key IN ({placeholders}) ORDER BY app_key,hour"
            );
            let mut statement = conn.prepare(&sql)?;
            let rows = statement.query_map(
                params_from_iter(chunk.iter().map(|key| key.as_str())),
                baseline_hour_from_row,
            )?;
            for row in rows {
                let row = row?;
                grouped.entry(row.app_key.clone()).or_default().push(row);
            }
        }
        Ok(grouped)
    })
}

pub(crate) fn baseline_table_counts(
    conn: &SqliteConnection,
) -> rusqlite::Result<(usize, usize, usize)> {
    let apps = conn.query_row("SELECT COUNT(*) FROM assistant_baseline_apps", [], |row| {
        row.get::<_, i64>(0)
    })?;
    let destinations = conn.query_row(
        "SELECT COUNT(*) FROM assistant_baseline_destinations",
        [],
        |row| row.get::<_, i64>(0),
    )?;
    let hourly = conn.query_row(
        "SELECT COUNT(*) FROM assistant_baseline_hourly",
        [],
        |row| row.get::<_, i64>(0),
    )?;
    Ok((
        apps.max(0) as usize,
        destinations.max(0) as usize,
        hourly.max(0) as usize,
    ))
}

pub(crate) fn baseline_logical_size_bytes_conn(conn: &SqliteConnection) -> rusqlite::Result<i64> {
    conn.query_row(
        "SELECT
            COALESCE((SELECT SUM(LENGTH(CAST(app_key AS BLOB))+LENGTH(CAST(exe_path AS BLOB))+24+
                (CASE WHEN file_size IS NULL THEN 0 ELSE 8 END)+
                (CASE WHEN file_modified_ns IS NULL THEN 0 ELSE 8 END)+
                (CASE WHEN file_observed IS NULL THEN 0 ELSE 8 END)+
                LENGTH(CAST(file_change_conn_key AS BLOB))+LENGTH(CAST(file_change_item_key AS BLOB))+
                (CASE WHEN file_change_previous_size IS NULL THEN 0 ELSE 8 END)+
                (CASE WHEN file_change_previous_modified_ns IS NULL THEN 0 ELSE 8 END)+
                (CASE WHEN file_change_detected IS NULL THEN 0 ELSE 8 END)) FROM assistant_baseline_apps),0) +
            COALESCE((SELECT SUM(LENGTH(CAST(app_key AS BLOB))+LENGTH(CAST(destination AS BLOB))+16) FROM assistant_baseline_destinations),0) +
            COALESCE((SELECT SUM(LENGTH(CAST(app_key AS BLOB))+40) FROM assistant_baseline_hourly),0)",
        [],
        |row| row.get::<_, i64>(0),
    )
}

pub(crate) fn delete_baseline_size_excess(
    transaction: &Transaction<'_>,
    bytes_to_free: i64,
) -> rusqlite::Result<usize> {
    let rows = {
        let mut statement = transaction.prepare(
            "WITH entries AS (
                SELECT 'destination' AS kind, 3 AS kind_order, rowid, app_key, last_seen AS sort_ts,
                  LENGTH(CAST(app_key AS BLOB))+LENGTH(CAST(destination AS BLOB))+16 AS row_bytes,
                  destination AS tie
                FROM assistant_baseline_destinations
                UNION ALL
                SELECT 'hourly' AS kind, 2 AS kind_order, rowid, app_key, hour*3600 AS sort_ts,
                  LENGTH(CAST(app_key AS BLOB))+40 AS row_bytes,
                  printf('%020d', hour) AS tie
                FROM assistant_baseline_hourly
                UNION ALL
                SELECT 'app' AS kind, 1 AS kind_order, rowid, app_key, last_seen AS sort_ts,
                  LENGTH(CAST(app_key AS BLOB))+LENGTH(CAST(exe_path AS BLOB))+24+
                    (CASE WHEN file_size IS NULL THEN 0 ELSE 8 END)+
                    (CASE WHEN file_modified_ns IS NULL THEN 0 ELSE 8 END)+
                    (CASE WHEN file_observed IS NULL THEN 0 ELSE 8 END)+
                    LENGTH(CAST(file_change_conn_key AS BLOB))+LENGTH(CAST(file_change_item_key AS BLOB))+
                    (CASE WHEN file_change_previous_size IS NULL THEN 0 ELSE 8 END)+
                    (CASE WHEN file_change_previous_modified_ns IS NULL THEN 0 ELSE 8 END)+
                    (CASE WHEN file_change_detected IS NULL THEN 0 ELSE 8 END) AS row_bytes,
                  '' AS tie
                FROM assistant_baseline_apps
            ), ordered AS (
                SELECT kind, kind_order, rowid, app_key, sort_ts, tie, row_bytes,
                  SUM(row_bytes) OVER (
                    ORDER BY sort_ts ASC, kind_order DESC, app_key ASC, tie ASC, rowid ASC
                    ROWS UNBOUNDED PRECEDING
                  ) AS cumulative_bytes
                FROM entries
            )
            SELECT kind, rowid, app_key FROM ordered
            WHERE cumulative_bytes - row_bytes < ?1
            ORDER BY sort_ts ASC, kind_order DESC, app_key ASC, tie ASC, rowid ASC
            LIMIT 4096",
        )?;
        statement
            .query_map(params![bytes_to_free], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    let mut deleted = 0;
    let mut removed_apps = HashSet::new();
    for (kind, rowid, app_key) in rows {
        if removed_apps.contains(&app_key) {
            continue;
        }
        if kind == "app" {
            deleted += transaction.execute(
                "DELETE FROM assistant_baseline_destinations WHERE app_key=?1",
                params![app_key],
            )?;
            deleted += transaction.execute(
                "DELETE FROM assistant_baseline_hourly WHERE app_key=?1",
                params![app_key],
            )?;
            deleted += transaction.execute(
                "DELETE FROM assistant_baseline_apps WHERE rowid=?1",
                params![rowid],
            )?;
            removed_apps.insert(app_key);
        } else if kind == "destination" {
            deleted += transaction.execute(
                "DELETE FROM assistant_baseline_destinations WHERE rowid=?1",
                params![rowid],
            )?;
        } else if kind == "hourly" {
            deleted += transaction.execute(
                "DELETE FROM assistant_baseline_hourly WHERE rowid=?1",
                params![rowid],
            )?;
        }
    }
    Ok(deleted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::collections::BTreeSet;
    use std::collections::HashMap;
    use std::io::Write;
    use std::time::Duration;

    const TS: i64 = 1_800_000_000;

    fn connection(key: &str, host: &str, ip: &str, port: u16) -> Connection {
        Connection {
            key: key.to_string(),
            app: "Example App".to_string(),
            exe: "/usr/bin/example-app".to_string(),
            pid: 42,
            proto: "TCP".to_string(),
            local_ip: "192.0.2.10".to_string(),
            local_port: 51000,
            remote_ip: ip.to_string(),
            remote_port: port,
            remote_host: host.to_string(),
            state: "ESTABLISHED".to_string(),
            is_local: false,
            service: String::new(),
            service_category: String::new(),
        }
    }

    fn no_stamp(_: &str) -> Option<BaselineFileStamp> {
        None
    }

    fn ingest_one(
        db: &Db,
        ingestor: &mut AssistantBaselineIngestor,
        connections: &[Connection],
        ts: i64,
        bytes: Option<&HashMap<String, ByteCounts>>,
    ) {
        ingest(ingestor, db, connections, |_| Some(ts), bytes, no_stamp, ts);
    }

    fn flush_now(ingestor: &mut AssistantBaselineIngestor, db: &Db) {
        flush(ingestor, db);
    }

    #[test]
    fn learning_setting_defaults_on_and_off_discard_pending_without_scanning() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        assert!(super::super::settings::learn_normal_enabled(&db));
        let scans = Cell::new(0);
        let mut ingestor = AssistantBaselineIngestor::new();
        let conn = connection("c1", "example.com", "203.0.113.10", 443);
        ingest(
            &mut ingestor,
            &db,
            std::slice::from_ref(&conn),
            |_| Some(TS),
            None,
            |_| {
                scans.set(scans.get() + 1);
                None
            },
            TS,
        );
        assert_eq!(scans.get(), 1);
        assert!(!ingestor.pending.empty());

        super::super::settings::set_learn_normal_enabled(&db, false);
        assert!(!super::super::settings::learn_normal_enabled(&db));
        ingest(
            &mut ingestor,
            &db,
            std::slice::from_ref(&conn),
            |_| Some(TS),
            None,
            |_| {
                scans.set(scans.get() + 1);
                None
            },
            TS + 5,
        );
        assert_eq!(scans.get(), 1);
        assert!(ingestor.pending.empty());
        assert!(ingestor.active.is_empty());
    }

    #[test]
    fn aggregation_counts_distinct_connections_destinations_hours_and_bytes_once() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let mut ingestor = AssistantBaselineIngestor::new();
        let conn = connection("c1", "Example.COM", "203.0.113.10", 443);
        let mut bytes = HashMap::new();
        bytes.insert("c1".to_string(), ByteCounts { rx: 100, tx: 40 });
        ingest_one(
            &db,
            &mut ingestor,
            std::slice::from_ref(&conn),
            TS,
            Some(&bytes),
        );
        bytes.insert("c1".to_string(), ByteCounts { rx: 160, tx: 55 });
        ingest_one(
            &db,
            &mut ingestor,
            std::slice::from_ref(&conn),
            TS + 3605,
            Some(&bytes),
        );
        flush_now(&mut ingestor, &db);

        let app = baseline_app(&db, "example-app")
            .expect("baseline app loads")
            .expect("baseline app exists");
        assert_eq!(app.first_seen, TS);
        assert_eq!(app.last_seen, TS + 3605);
        assert_eq!(app.total_connections, 1);
        assert_eq!(app.exe_path, "/usr/bin/example-app");
        assert_eq!(
            baseline_destinations(&db, "example-app").expect("destinations load"),
            vec![AssistantBaselineDestination {
                app_key: "example-app".to_string(),
                destination: "example.com".to_string(),
                count: 1,
                last_seen: TS + 3605,
            }]
        );
        assert_eq!(
            baseline_hours(&db, "example-app").expect("hours load"),
            vec![
                AssistantBaselineHour {
                    app_key: "example-app".to_string(),
                    hour: unix_hour(TS),
                    rx_bytes: 100,
                    tx_bytes: 40,
                    conn_count: 1,
                },
                AssistantBaselineHour {
                    app_key: "example-app".to_string(),
                    hour: unix_hour(TS + 3605),
                    rx_bytes: 60,
                    tx_bytes: 15,
                    conn_count: 0,
                },
            ]
        );
    }

    #[test]
    fn executable_metadata_is_sampled_on_new_connection_events_not_continuously() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let mut ingestor = AssistantBaselineIngestor::new();
        let scans = Cell::new(0);
        let conn = connection("c1", "example.com", "203.0.113.10", 443);
        for step in 0..2 {
            ingest(
                &mut ingestor,
                &db,
                std::slice::from_ref(&conn),
                |_| Some(TS),
                None,
                |_| {
                    scans.set(scans.get() + 1);
                    Some(BaselineFileStamp {
                        size: 123,
                        modified_unix_ns: 456,
                    })
                },
                TS + step,
            );
        }
        assert_eq!(scans.get(), 1);

        let mut next_connection = conn.clone();
        next_connection.key = "c2".to_string();
        ingest(
            &mut ingestor,
            &db,
            std::slice::from_ref(&next_connection),
            |_| Some(TS + 10),
            None,
            |_| {
                scans.set(scans.get() + 1);
                Some(BaselineFileStamp {
                    size: 123,
                    modified_unix_ns: 456,
                })
            },
            TS + 10,
        );
        assert_eq!(scans.get(), 1);

        let entry = ingestor
            .file_scans
            .get_mut("/usr/bin/example-app")
            .expect("file scan cache entry exists");
        entry.scanned_at = Instant::now()
            .checked_sub(FILE_SCAN_REFRESH_INTERVAL + Duration::from_millis(1))
            .expect("test instant can move backwards");
        next_connection.key = "c3".to_string();
        ingest(
            &mut ingestor,
            &db,
            std::slice::from_ref(&next_connection),
            |_| Some(TS + 20),
            None,
            |_| {
                scans.set(scans.get() + 1);
                Some(BaselineFileStamp {
                    size: 123,
                    modified_unix_ns: 456,
                })
            },
            TS + 20,
        );
        assert_eq!(scans.get(), 2);
        flush_now(&mut ingestor, &db);
        let app = baseline_app(&db, "example-app")
            .expect("baseline app loads")
            .expect("baseline app exists");
        assert_eq!(app.file_size, Some(123));
        assert_eq!(app.file_modified_unix_ns, Some(456));
    }

    #[test]
    fn executable_change_event_preserves_new_values_and_exact_proving_keys() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let mut ingestor = AssistantBaselineIngestor::new();
        let stamp = Cell::new(BaselineFileStamp {
            size: 100,
            modified_unix_ns: 1_000,
        });
        let scan = |_: &str| Some(stamp.get());
        let first = connection("c1", "example.com", "203.0.113.10", 443);
        ingest(
            &mut ingestor,
            &db,
            std::slice::from_ref(&first),
            |_| Some(TS),
            None,
            &scan,
            TS,
        );
        flush_now(&mut ingestor, &db);
        let initial = baseline_app(&db, "example-app")
            .expect("baseline app loads")
            .expect("baseline app exists");
        assert_eq!(initial.file_size, Some(100));
        assert!(initial.file_change_conn_key.is_empty());
        assert!(initial.file_change_item_key.is_empty());
        assert_eq!(initial.file_change_previous_size, None);

        let expire_scan_cache = |ingestor: &mut AssistantBaselineIngestor| {
            let entry = ingestor
                .file_scans
                .get_mut("/usr/bin/example-app")
                .expect("file scan cache entry exists");
            entry.scanned_at = Instant::now()
                .checked_sub(FILE_SCAN_REFRESH_INTERVAL + Duration::from_millis(1))
                .expect("test instant can move backwards");
        };
        stamp.set(BaselineFileStamp {
            size: 101,
            modified_unix_ns: 2_000,
        });
        expire_scan_cache(&mut ingestor);
        let second = connection("c2", "example.com", "203.0.113.10", 443);
        ingest(
            &mut ingestor,
            &db,
            std::slice::from_ref(&second),
            |_| Some(TS + 20),
            None,
            &scan,
            TS + 20,
        );
        flush_now(&mut ingestor, &db);
        let changed = baseline_app(&db, "example-app")
            .expect("baseline app loads")
            .expect("baseline app exists");
        assert_eq!(changed.file_size, Some(101));
        assert_eq!(changed.file_modified_unix_ns, Some(2_000));
        assert_eq!(changed.file_change_conn_key, "c2");
        assert_eq!(changed.file_change_item_key, "example-app|example.com");
        assert_eq!(changed.file_change_previous_size, Some(100));
        assert_eq!(changed.file_change_previous_modified_unix_ns, Some(1_000));
        assert_eq!(changed.file_change_detected, Some(TS + 20));

        expire_scan_cache(&mut ingestor);
        let third = connection("c3", "example.com", "203.0.113.10", 443);
        ingest(
            &mut ingestor,
            &db,
            std::slice::from_ref(&third),
            |_| Some(TS + 40),
            None,
            &scan,
            TS + 40,
        );
        flush_now(&mut ingestor, &db);
        let unchanged = baseline_app(&db, "example-app")
            .expect("baseline app loads")
            .expect("baseline app exists");
        assert_eq!(unchanged.file_change_conn_key, "c2");
        assert_eq!(unchanged.file_change_item_key, "example-app|example.com");
        assert_eq!(unchanged.file_change_previous_size, Some(100));
        assert_eq!(unchanged.file_change_detected, Some(TS + 20));

        let keys = BTreeSet::from(["example-app".to_string()]);
        let batch = baseline_apps_for_keys(&db, &keys).expect("batched apps load");
        assert_eq!(
            batch.get("example-app"),
            Some(&unchanged),
            "batched app rows preserve file-change provenance"
        );
        let hours = baseline_hours_for_apps(&db, &keys, TS + 40).expect("batched hours load");
        assert!(
            hours
                .get("example-app")
                .is_some_and(|rows| !rows.is_empty()),
            "batched hour rows are grouped by application"
        );
        let expired = baseline_hours_for_apps(&db, &keys, TS + 15 * 24 * 3600)
            .expect("expired batched hours load");
        assert!(
            expired.get("example-app").is_none_or(Vec::is_empty),
            "the batched reader applies the 14-day retention cutoff in SQL"
        );
    }

    #[test]
    fn overlong_file_change_provenance_keys_fail_closed_instead_of_truncating() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let mut ingestor = AssistantBaselineIngestor::new();
        let stamp = Cell::new(BaselineFileStamp {
            size: 100,
            modified_unix_ns: 1_000,
        });
        let scan = |_: &str| Some(stamp.get());
        let mut first = connection("c1", "example.com", "203.0.113.10", 443);
        first.key = "c".repeat(MAX_FILE_CHANGE_CONNECTION_KEY_BYTES + 1);
        ingest(
            &mut ingestor,
            &db,
            std::slice::from_ref(&first),
            |_| Some(TS),
            None,
            &scan,
            TS,
        );
        flush_now(&mut ingestor, &db);
        stamp.set(BaselineFileStamp {
            size: 101,
            modified_unix_ns: 2_000,
        });
        let entry = ingestor
            .file_scans
            .get_mut("/usr/bin/example-app")
            .expect("file scan cache entry exists");
        entry.scanned_at = Instant::now()
            .checked_sub(FILE_SCAN_REFRESH_INTERVAL + Duration::from_millis(1))
            .expect("test instant can move backwards");
        let mut second = connection("c2", "example.com", "203.0.113.10", 443);
        second.key = "d".repeat(MAX_FILE_CHANGE_CONNECTION_KEY_BYTES + 1);
        ingest(
            &mut ingestor,
            &db,
            std::slice::from_ref(&second),
            |_| Some(TS + 20),
            None,
            &scan,
            TS + 20,
        );
        flush_now(&mut ingestor, &db);
        let changed = baseline_app(&db, "example-app")
            .expect("baseline app loads")
            .expect("baseline app exists");
        assert_eq!(changed.file_size, Some(101));
        assert!(changed.file_change_conn_key.is_empty());
        assert!(changed.file_change_item_key.is_empty());
        assert_eq!(changed.file_change_previous_size, None);
        assert_eq!(changed.file_change_detected, None);
    }

    #[test]
    fn executable_file_stamp_reads_size_and_modified_time_without_hashing() {
        let path = std::env::temp_dir().join(format!(
            "snm-baseline-test-{}-{}.bin",
            std::process::id(),
            TS
        ));
        {
            let mut file = std::fs::File::create(&path).expect("test file creates");
            file.write_all(b"abcdef").expect("test file writes");
        }
        let stamp = executable_file_stamp(path.to_str().expect("utf8 test path"))
            .expect("file stamp is readable");
        assert_eq!(stamp.size, 6);
        assert!(stamp.modified_unix_ns > 0);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn destination_cap_keeps_two_hundred_recent_deterministic_rows() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let mut ingestor = AssistantBaselineIngestor::new();
        let connections = (0..BASELINE_MAX_DESTINATIONS_PER_APP + 3)
            .map(|index| {
                connection(
                    &format!("c{index}"),
                    &format!("host-{index}.example"),
                    "203.0.113.10",
                    443,
                )
            })
            .collect::<Vec<_>>();
        for (index, conn) in connections.iter().enumerate() {
            ingest(
                &mut ingestor,
                &db,
                std::slice::from_ref(conn),
                |_| Some(TS + index as i64),
                None,
                no_stamp,
                TS + index as i64,
            );
        }
        flush_now(&mut ingestor, &db);
        let rows = baseline_destinations(&db, "example-app").expect("destinations load");
        assert_eq!(rows.len(), BASELINE_MAX_DESTINATIONS_PER_APP);
        assert!(!rows.iter().any(|row| row.destination == "host-0.example"));
        assert!(rows.iter().any(|row| row.destination == "host-202.example"));
        let app = baseline_app(&db, "example-app")
            .expect("baseline app loads")
            .expect("baseline app exists");
        assert_eq!(
            app.total_connections,
            (BASELINE_MAX_DESTINATIONS_PER_APP + 3) as u64
        );
    }

    #[test]
    fn baseline_maturity_requires_seven_days_and_two_hundred_connections() {
        let first = TS - BASELINE_MIN_AGE_SECS;
        assert!(!baseline_ready(first, BASELINE_MIN_CONNECTIONS - 1, TS));
        assert!(!baseline_ready(
            TS - BASELINE_MIN_AGE_SECS + 1,
            BASELINE_MIN_CONNECTIONS,
            TS
        ));
        assert!(baseline_ready(first, BASELINE_MIN_CONNECTIONS, TS));
    }

    #[test]
    fn clear_learned_data_removes_baseline_tables_and_store_a() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let mut ingestor = AssistantBaselineIngestor::new();
        let conn = connection("c1", "example.com", "203.0.113.10", 443);
        ingest_one(&db, &mut ingestor, std::slice::from_ref(&conn), TS, None);
        flush_now(&mut ingestor, &db);
        crate::assistant::store::save_coverage(
            &db,
            &crate::assistant::store::AssistantCoverage {
                finding_kind: crate::assistant::findings::FindingKind::new("PB-R01")
                    .expect("valid kind"),
                count: 1,
                last_seen: TS,
            },
        )
        .expect("coverage saves");

        db.with_connection(|conn| {
            conn.execute(
                "INSERT INTO assistant_status_history
                 (ts_ms,source,subject,state,reason_code,detail_int)
                 VALUES (1,'firewall_enabled','','off','observed',NULL)",
                [],
            )
        })
        .expect("status history fixture inserts");
        let stats = clear_learned_data(&db).expect("clear succeeds");
        assert_eq!(
            stats,
            AssistantBaselineClearStats {
                apps: 1,
                destinations: 1,
                hourly_rows: 1,
                network_apps: 0,
                network_ports: 0,
                network_countries: 0,
                network_devices: 0,
                daily_domain_rows: 0,
                daily_threat_rows: 0,
            }
        );
        assert!(
            baseline_app(&db, "example-app")
                .expect("app loads")
                .is_none()
        );
        assert!(
            baseline_destinations(&db, "example-app")
                .expect("destinations load")
                .is_empty()
        );
        assert!(
            crate::assistant::store::coverage_entries(&db)
                .expect("coverage loads")
                .len()
                == 1
        );
        let status_rows = db
            .with_connection(|conn| {
                conn.query_row("SELECT COUNT(*) FROM assistant_status_history", [], |row| {
                    row.get::<_, i64>(0)
                })
            })
            .expect("status rows count");
        assert_eq!(status_rows, 0);
    }

    #[test]
    fn pending_state_has_explicit_bounds() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let mut ingestor = AssistantBaselineIngestor::new();
        let connections = (0..MAX_ACTIVE_INGEST_CONNECTIONS + 8)
            .map(|index| {
                let mut conn = connection(
                    &format!("key-{index}"),
                    &format!("host-{index}.example"),
                    "203.0.113.10",
                    443,
                );
                conn.app = format!("App {index}");
                conn.exe = format!("/usr/bin/app-{index}");
                conn
            })
            .collect::<Vec<_>>();
        ingest(
            &mut ingestor,
            &db,
            &connections,
            |_| Some(TS),
            None,
            no_stamp,
            TS,
        );
        assert!(ingestor.active.len() <= MAX_ACTIVE_INGEST_CONNECTIONS);
        assert!(ingestor.pending.apps.len() <= MAX_PENDING_APPS);
        assert!(ingestor.pending.destinations.len() <= MAX_PENDING_DESTINATIONS);
        assert!(ingestor.pending.hours.len() <= MAX_PENDING_HOURS);
        assert!(ingestor.file_scans.len() <= MAX_FILE_SCAN_CACHE_ENTRIES);
    }
}
