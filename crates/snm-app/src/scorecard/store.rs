use super::baseline::Baseline;
use super::history::SCORECARD_HISTORY_DAYS;
use super::model::{
    PreferenceFeatures, PreferenceModel, PreferenceSample, preference_samples_fingerprint,
    train_preference_model,
};
use crate::capture::ByteCounts;
use crate::db::{Db, analyze_tables_after_clear};
use crate::identify::normalize_exe_name_limited;
use crate::models::Connection;
use rusqlite::{
    Connection as SqliteConnection, OptionalExtension, Transaction, params, params_from_iter,
};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

const SETTING_LEARN: &str = "scorecard_learn";
const SETTING_DAYS: &str = "scorecard_days";
const SETTING_LAST_DECAY_DAY: &str = "scorecard_last_decay_day";
const SETTING_MODEL: &str = "scorecard_model_v1";
const SETTING_MODEL_FINGERPRINT: &str = "scorecard_model_fingerprint";
const SETTING_MODEL_RESET_FINGERPRINT: &str = "scorecard_model_reset_fingerprint";
const DEFAULT_RETENTION_DAYS: i64 = 90;
const VALID_RETENTION_DAYS: [i64; 3] = [30, 90, 180];
const MAX_BEHAVIOUR_ROWS: i64 = 300_000;
const MAX_STARTS: usize = 16;
const MAX_ACTIVE_INGEST_CONNECTIONS: usize = 8192;
const MAX_PENDING_DAILY_KEYS: usize = 4096;
const MAX_PENDING_HOUR_KEYS: usize = 4096;
const MAX_PENDING_START_KEYS: usize = 4096;
const HOUR_DECAY: f64 = 0.98;
const FLUSH_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClearLearnedMode {
    IncludeFeedback,
    PreserveFeedback,
}

const MARK_THIRTY_DAYS_SECONDS: i64 = 30 * 86_400;
const MARK_ONE_YEAR_SECONDS: i64 = 365 * 86_400;
const MAX_MARK_KEY_BYTES: usize = 253;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ScorecardMarkScope {
    App,
    Destination,
}

impl ScorecardMarkScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::App => "app",
            Self::Destination => "destination",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::App => "app",
            Self::Destination => "destination",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "app" => Some(Self::App),
            "destination" => Some(Self::Destination),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScorecardMarkExpiry {
    ThirtyDays,
    OneYear,
    Never,
}

impl ScorecardMarkExpiry {
    fn expires_at(self, created_at: i64) -> Option<i64> {
        match self {
            Self::ThirtyDays => Some(created_at.saturating_add(MARK_THIRTY_DAYS_SECONDS)),
            Self::OneYear => Some(created_at.saturating_add(MARK_ONE_YEAR_SECONDS)),
            Self::Never => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScorecardMark {
    pub scope: ScorecardMarkScope,
    pub key: String,
    pub decision: u8,
    pub expires_at: Option<i64>,
    pub created_at: i64,
}

impl ScorecardMark {
    pub fn is_active(&self, now_unix: i64) -> bool {
        self.expires_at
            .is_none_or(|expires_at| expires_at > now_unix)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScorecardFeedbackSource {
    Item,
    App,
    Destination,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScorecardFeedbackDecision {
    pub label: i32,
    pub ts: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScorecardFeedbackResolution {
    pub label: Option<i32>,
    pub source: Option<ScorecardFeedbackSource>,
    pub blocked_security_factor: Option<&'static str>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct DailyKey {
    day: i64,
    app_key: String,
    host_key: String,
    remote_port: u16,
    proto: String,
}

#[derive(Default)]
struct PendingDaily {
    country: String,
    asn_org: String,
    conn_count: u64,
    first_ts: i64,
    last_ts: i64,
    rx_bytes: Option<u64>,
    tx_bytes: Option<u64>,
}

struct ActiveConnection {
    key: DailyKey,
    first_seen: i64,
    bytes_initialized: bool,
    rx_seen: u64,
    tx_seen: u64,
}

type HourKey = (String, u8);
type StartKey = (String, String);

#[derive(Default)]
struct PendingIngest {
    daily: HashMap<DailyKey, PendingDaily>,
    hours: HashMap<HourKey, u32>,
    starts: HashMap<StartKey, Vec<i64>>,
}

pub struct ScorecardIngestor {
    pending: PendingIngest,
    connections: HashMap<String, ActiveConnection>,
    last_flush: Instant,
}

impl Default for ScorecardIngestor {
    fn default() -> Self {
        Self::new()
    }
}

impl ScorecardIngestor {
    pub fn new() -> Self {
        Self {
            pending: PendingIngest::default(),
            connections: HashMap::new(),
            last_flush: Instant::now(),
        }
    }

    pub fn discard_pending(&mut self) {
        self.pending = PendingIngest::default();
        self.connections.clear();
    }

    fn take_pending(&mut self) -> PendingIngest {
        std::mem::take(&mut self.pending)
    }

    fn pending_empty(&self) -> bool {
        self.pending.daily.is_empty()
            && self.pending.hours.is_empty()
            && self.pending.starts.is_empty()
    }
}

pub fn learning_enabled(db: &Db) -> bool {
    db.get_setting(SETTING_LEARN, "0") == "1"
}

pub fn set_learning_enabled(db: &Db, enabled: bool) {
    db.set_setting(SETTING_LEARN, if enabled { "1" } else { "0" });
}

pub fn retention_days(db: &Db) -> i64 {
    let value = db
        .get_setting(SETTING_DAYS, &DEFAULT_RETENTION_DAYS.to_string())
        .parse::<i64>()
        .unwrap_or(DEFAULT_RETENTION_DAYS);
    if VALID_RETENTION_DAYS.contains(&value) {
        value
    } else {
        DEFAULT_RETENTION_DAYS
    }
}

pub fn set_retention_days(db: &Db, days: i64) -> bool {
    if !VALID_RETENTION_DAYS.contains(&days) {
        return false;
    }
    db.set_setting(SETTING_DAYS, &days.to_string());
    true
}

pub fn ingest<FirstSeen, GeoLookup>(
    ingestor: &mut ScorecardIngestor,
    db: &Db,
    connections: &[Connection],
    first_seen_unix: FirstSeen,
    capture_bytes: Option<&HashMap<String, ByteCounts>>,
    mut geo_lookup: GeoLookup,
    ts: i64,
) where
    FirstSeen: Fn(&str) -> Option<i64>,
    GeoLookup: FnMut(&str) -> (String, String),
{
    if !learning_enabled(db) {
        ingestor.discard_pending();
        return;
    }

    let mut present = HashSet::with_capacity(connections.len());
    for conn in connections {
        if conn.remote_port == 0 || conn.state.eq_ignore_ascii_case("LISTEN") {
            continue;
        }
        let Some((app_key, host_key, proto)) = key_parts(conn) else {
            continue;
        };
        present.insert(conn.key.as_str());
        let first_seen = first_seen_unix(&conn.key).unwrap_or(ts).max(0);

        if !ingestor.connections.contains_key(&conn.key) {
            if ingestor.connections.len() >= MAX_ACTIVE_INGEST_CONNECTIONS {
                continue;
            }
            let (country, asn_org) = geo_lookup(&conn.remote_ip);
            let day = unix_day(first_seen);
            let key = DailyKey {
                day,
                app_key: app_key.clone(),
                host_key: host_key.clone(),
                remote_port: conn.remote_port,
                proto,
            };
            let hour = local_hour(first_seen);
            if !ingestor.pending.daily.contains_key(&key)
                && ingestor.pending.daily.len() >= MAX_PENDING_DAILY_KEYS
            {
                continue;
            }
            let pending = ingestor
                .pending
                .daily
                .entry(key.clone())
                .or_insert_with(|| PendingDaily {
                    country: sanitize_network_name(&country),
                    asn_org: sanitize_network_name(&asn_org),
                    first_ts: first_seen,
                    last_ts: ts.max(first_seen),
                    ..PendingDaily::default()
                });
            pending.conn_count = pending.conn_count.saturating_add(1);
            pending.first_ts = pending.first_ts.min(first_seen);
            pending.last_ts = pending.last_ts.max(ts);
            if !country.is_empty() {
                pending.country = sanitize_network_name(&country);
            }
            if !asn_org.is_empty() {
                pending.asn_org = sanitize_network_name(&asn_org);
            }
            let hour_key = (app_key.clone(), hour);
            if ingestor.pending.hours.contains_key(&hour_key)
                || ingestor.pending.hours.len() < MAX_PENDING_HOUR_KEYS
            {
                *ingestor.pending.hours.entry(hour_key).or_insert(0) += 1;
            }
            let starts_key = (app_key, host_key);
            if ingestor.pending.starts.contains_key(&starts_key)
                || ingestor.pending.starts.len() < MAX_PENDING_START_KEYS
            {
                let starts = ingestor.pending.starts.entry(starts_key).or_default();
                if starts.len() >= MAX_STARTS {
                    starts.remove(0);
                }
                starts.push(first_seen);
            }
            ingestor.connections.insert(
                conn.key.clone(),
                ActiveConnection {
                    key,
                    first_seen,
                    bytes_initialized: false,
                    rx_seen: 0,
                    tx_seen: 0,
                },
            );
        }

        if let Some(active) = ingestor.connections.get_mut(&conn.key) {
            let last_ts = ts.max(active.first_seen);
            if !ingestor.pending.daily.contains_key(&active.key)
                && ingestor.pending.daily.len() >= MAX_PENDING_DAILY_KEYS
            {
                continue;
            }
            let pending = ingestor
                .pending
                .daily
                .entry(active.key.clone())
                .or_insert_with(|| PendingDaily {
                    first_ts: active.first_seen,
                    last_ts,
                    ..PendingDaily::default()
                });
            pending.last_ts = pending.last_ts.max(last_ts);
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
                if newly_initialized || rx_delta > 0 || tx_delta > 0 {
                    pending.rx_bytes = Some(
                        pending
                            .rx_bytes
                            .unwrap_or_default()
                            .saturating_add(rx_delta),
                    );
                    pending.tx_bytes = Some(
                        pending
                            .tx_bytes
                            .unwrap_or_default()
                            .saturating_add(tx_delta),
                    );
                }
            }
        }
    }
    ingestor
        .connections
        .retain(|key, _| present.contains(key.as_str()));
}

pub fn flush_if_due(ingestor: &mut ScorecardIngestor, db: &Db) {
    if ingestor.last_flush.elapsed() >= FLUSH_INTERVAL {
        flush(ingestor, db);
    }
}

pub fn flush_on_exit(ingestor: &mut ScorecardIngestor, db: &Db) {
    flush(ingestor, db);
}

fn flush(ingestor: &mut ScorecardIngestor, db: &Db) {
    ingestor.last_flush = Instant::now();
    if ingestor.pending_empty() {
        return;
    }
    if !learning_enabled(db) {
        ingestor.discard_pending();
        return;
    }
    let pending = ingestor.take_pending();
    let _ = db.with_connection(|conn| flush_transaction(conn, &pending));
}

fn flush_transaction(conn: &mut SqliteConnection, pending: &PendingIngest) -> rusqlite::Result<()> {
    let tx = conn.transaction()?;
    for (key, values) in &pending.daily {
        tx.execute(
            "INSERT INTO behaviour_daily (day,app_key,host_key,remote_port,proto,country,asn_org,conn_count,first_ts,last_ts,rx_bytes,tx_bytes)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)
             ON CONFLICT(day,app_key,host_key,remote_port,proto) DO UPDATE SET
               country=CASE WHEN excluded.country<>'' THEN excluded.country ELSE behaviour_daily.country END,
               asn_org=CASE WHEN excluded.asn_org<>'' THEN excluded.asn_org ELSE behaviour_daily.asn_org END,
               conn_count=behaviour_daily.conn_count+excluded.conn_count,
               first_ts=min(behaviour_daily.first_ts,excluded.first_ts),
               last_ts=max(behaviour_daily.last_ts,excluded.last_ts),
               rx_bytes=CASE
                 WHEN excluded.rx_bytes IS NULL THEN behaviour_daily.rx_bytes
                 WHEN behaviour_daily.rx_bytes IS NULL THEN excluded.rx_bytes
                 ELSE behaviour_daily.rx_bytes+excluded.rx_bytes END,
               tx_bytes=CASE
                 WHEN excluded.tx_bytes IS NULL THEN behaviour_daily.tx_bytes
                 WHEN behaviour_daily.tx_bytes IS NULL THEN excluded.tx_bytes
                 ELSE behaviour_daily.tx_bytes+excluded.tx_bytes END",
            params![
                key.day,
                key.app_key,
                key.host_key,
                key.remote_port as i64,
                key.proto,
                values.country,
                values.asn_org,
                sql_u64(values.conn_count),
                values.first_ts,
                values.last_ts,
                values.rx_bytes.map(sql_u64),
                values.tx_bytes.map(sql_u64),
            ],
        )?;
    }
    for ((app_key, hour), count) in &pending.hours {
        tx.execute(
            "INSERT INTO behaviour_app_hour (app_key,hour,count) VALUES (?1,?2,?3)
             ON CONFLICT(app_key,hour) DO UPDATE SET count=behaviour_app_hour.count+excluded.count",
            params![app_key, i64::from(*hour), f64::from(*count)],
        )?;
    }
    for ((app_key, host_key), new_starts) in &pending.starts {
        let existing: Option<String> = tx
            .query_row(
                "SELECT starts FROM behaviour_starts WHERE app_key=?1 AND host_key=?2",
                params![app_key, host_key],
                |row| row.get(0),
            )
            .optional()?;
        let mut starts = parse_starts(existing.as_deref().unwrap_or_default());
        starts.extend(new_starts.iter().copied());
        starts.sort_unstable();
        starts.dedup();
        if starts.len() > MAX_STARTS {
            let excess = starts.len() - MAX_STARTS;
            starts.drain(..excess);
        }
        let encoded = encode_starts(&starts);
        tx.execute(
            "INSERT OR REPLACE INTO behaviour_starts (app_key,host_key,starts) VALUES (?1,?2,?3)",
            params![app_key, host_key, encoded],
        )?;
    }
    tx.commit()
}

pub fn maintain(db: &Db, ts: i64) {
    let days = retention_days(db);
    let enabled = learning_enabled(db);
    let _ = db.with_connection(|conn| maintain_transaction(conn, ts, days, enabled));
}

fn maintain_transaction(
    conn: &mut SqliteConnection,
    ts: i64,
    retention: i64,
    enabled: bool,
) -> rusqlite::Result<()> {
    let today = unix_day(ts);
    prune_history(conn, ts)?;
    prune_marks(conn, ts)?;
    if learned_store_empty(conn)? {
        if enabled {
            conn.execute(
                "INSERT OR REPLACE INTO settings (key,value) VALUES (?1,?2)",
                params![SETTING_LAST_DECAY_DAY, today.to_string()],
            )?;
        }
        return Ok(());
    }
    let tx = conn.transaction()?;
    prune_tables(&tx, ts, retention)?;
    let last_decay: Option<String> = tx
        .query_row(
            "SELECT value FROM settings WHERE key=?1",
            params![SETTING_LAST_DECAY_DAY],
            |row| row.get(0),
        )
        .optional()?;
    if last_decay.and_then(|value| value.parse::<i64>().ok()) != Some(today) {
        tx.execute(
            "UPDATE behaviour_app_hour SET count=count*?1",
            params![HOUR_DECAY],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO settings (key,value) VALUES (?1,?2)",
            params![SETTING_LAST_DECAY_DAY, today.to_string()],
        )?;
    }
    tx.commit()
}

fn learned_store_empty(conn: &SqliteConnection) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT (SELECT COUNT(*) FROM behaviour_daily)+(SELECT COUNT(*) FROM behaviour_app_hour)+(SELECT COUNT(*) FROM behaviour_starts)",
        [],
        |row| row.get::<_, i64>(0),
    )
    .map(|count| count == 0)
}

fn prune_history(conn: &SqliteConnection, ts: i64) -> rusqlite::Result<usize> {
    let cutoff_day = unix_day(ts).saturating_sub(SCORECARD_HISTORY_DAYS.saturating_sub(1));
    conn.execute(
        "DELETE FROM scorecard_history WHERE day < ?1",
        params![cutoff_day],
    )
}

fn prune_marks(conn: &SqliteConnection, ts: i64) -> rusqlite::Result<usize> {
    conn.execute(
        "DELETE FROM scorecard_marks WHERE expires_at IS NOT NULL AND expires_at <= ?1",
        params![ts],
    )
}

fn prune_tables(tx: &Transaction<'_>, ts: i64, retention: i64) -> rusqlite::Result<()> {
    let cutoff_day = unix_day(ts).saturating_sub(retention.saturating_sub(1));
    tx.execute(
        "DELETE FROM behaviour_daily WHERE day < ?1",
        params![cutoff_day],
    )?;
    let cutoff_ts = cutoff_day.saturating_mul(86_400);
    prune_starts(tx, cutoff_ts)?;

    let count: i64 = tx.query_row("SELECT COUNT(*) FROM behaviour_daily", [], |row| row.get(0))?;
    let excess = count.saturating_sub(MAX_BEHAVIOUR_ROWS);
    if excess > 0 {
        tx.execute(
            "DELETE FROM behaviour_daily WHERE rowid IN (SELECT rowid FROM behaviour_daily ORDER BY day ASC, first_ts ASC LIMIT ?1)",
            params![excess],
        )?;
    }
    Ok(())
}

fn prune_starts(tx: &Transaction<'_>, cutoff_ts: i64) -> rusqlite::Result<()> {
    let mut last_rowid = 0_i64;
    loop {
        let batch = {
            let mut stmt = tx.prepare(
                "SELECT rowid,app_key,host_key,starts FROM behaviour_starts WHERE rowid>?1 ORDER BY rowid LIMIT ?2",
            )?;
            stmt.query_map(params![last_rowid, 1024_i64], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
        };
        if batch.is_empty() {
            break;
        }
        last_rowid = batch.last().map(|row| row.0).unwrap_or(last_rowid);
        for (_, app_key, host_key, encoded) in batch {
            let mut starts = parse_starts(&encoded);
            starts.retain(|start| *start >= cutoff_ts);
            if starts.len() > MAX_STARTS {
                let excess = starts.len() - MAX_STARTS;
                starts.drain(..excess);
            }
            if starts.is_empty() {
                tx.execute(
                    "DELETE FROM behaviour_starts WHERE app_key=?1 AND host_key=?2",
                    params![app_key, host_key],
                )?;
            } else {
                tx.execute(
                    "UPDATE behaviour_starts SET starts=?3 WHERE app_key=?1 AND host_key=?2",
                    params![app_key, host_key, encode_starts(&starts)],
                )?;
            }
        }
    }
    Ok(())
}

pub fn load_baselines(db: &Db) -> HashMap<String, Baseline> {
    load_baselines_with_cutoff(db, None)
}

/// Load the baseline evidence available before a UTC day. Scoring uses this
/// form so a destination first learned today remains "new before today" for
/// the whole day instead of disappearing as soon as the ingest batch flushes.
pub fn load_baselines_before_day(db: &Db, before_day: i64) -> HashMap<String, Baseline> {
    load_baselines_with_cutoff(db, Some(before_day))
}

fn load_baselines_with_cutoff(db: &Db, before_day: Option<i64>) -> HashMap<String, Baseline> {
    #[derive(Default)]
    struct Aggregate {
        baseline: Baseline,
        days: HashSet<i64>,
        tx_by_day: HashMap<i64, u64>,
    }

    db.with_connection(|conn| {
        let mut aggregates = HashMap::<String, Aggregate>::new();
        let scan = (|| -> rusqlite::Result<()> {
            let mut stmt = conn.prepare(
                "SELECT app_key,day,host_key,remote_port,country,asn_org,conn_count,tx_bytes FROM behaviour_daily WHERE (?1 IS NULL OR day < ?1)",
            )?;
            let rows = stmt.query_map(params![before_day], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)? as u16,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, i64>(6)?.max(0) as u32,
                    row.get::<_, Option<i64>>(7)?.map(|value| value.max(0) as u64),
                ))
            })?;
            for row in rows {
                let (app_key, day, host_key, port, country, asn_org, count, tx_bytes) = row?;
                let aggregate = aggregates.entry(app_key).or_default();
                aggregate.days.insert(day);
                aggregate.baseline.total_conns = aggregate.baseline.total_conns.saturating_add(count);
                if !host_key.is_empty() {
                    add_count(&mut aggregate.baseline.host_counts, host_key, count);
                }
                add_count(&mut aggregate.baseline.port_counts, port, count);
                if !asn_org.is_empty() {
                    add_count(&mut aggregate.baseline.asn_counts, asn_org, count);
                }
                if !country.is_empty() {
                    add_count(&mut aggregate.baseline.country_counts, country, count);
                }
                if let Some(tx_bytes) = tx_bytes {
                    let day_total = aggregate.tx_by_day.entry(day).or_insert(0);
                    *day_total = day_total.saturating_add(tx_bytes);
                }
            }
            let mut stmt = conn.prepare("SELECT app_key,hour,count FROM behaviour_app_hour")?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?.clamp(0, 23) as usize,
                    row.get::<_, f64>(2)?.max(0.0) as f32,
                ))
            })?;
            for row in rows {
                let (app_key, hour, count) = row?;
                aggregates.entry(app_key).or_default().baseline.hour_counts[hour] += count;
            }
            Ok(())
        })();
        if scan.is_err() {
            return HashMap::new();
        }
        aggregates
            .into_iter()
            .map(|(app_key, mut aggregate)| {
                aggregate.baseline.days_observed = aggregate.days.len().min(u32::MAX as usize) as u32;
                let mut tx_daily = aggregate
                    .tx_by_day
                    .values()
                    .copied()
                    .collect::<Vec<_>>();
                tx_daily.sort_unstable();
                aggregate.baseline.tx_daily = tx_daily;
                (app_key, aggregate.baseline)
            })
            .collect()
    })
}

fn add_count<K>(counts: &mut HashMap<K, u32>, key: K, count: u32)
where
    K: std::hash::Hash + Eq,
{
    let entry = counts.entry(key).or_insert(0);
    *entry = entry.saturating_add(count);
}

pub fn load_start_series_for_items(
    db: &Db,
    items: &HashSet<(String, String)>,
) -> HashMap<String, Vec<i64>> {
    db.with_connection(|conn| {
        let result = (|| -> rusqlite::Result<HashMap<String, Vec<i64>>> {
            let mut stmt = conn
                .prepare("SELECT starts FROM behaviour_starts WHERE app_key=?1 AND host_key=?2")?;
            let mut output = HashMap::new();
            for (app_key, host_key) in items {
                let encoded = stmt
                    .query_row(params![app_key, host_key], |row| row.get::<_, String>(0))
                    .optional()?;
                let Some(encoded) = encoded else { continue };
                let mut starts = parse_starts(&encoded);
                starts.sort_unstable();
                starts.dedup();
                if !starts.is_empty() {
                    output.insert(format!("{app_key}|{host_key}"), starts);
                }
            }
            Ok(output)
        })();
        result.unwrap_or_default()
    })
}

#[derive(Clone, Debug, PartialEq)]
pub enum PreferenceModelState {
    Ready(PreferenceModel),
    Insufficient { decisions: usize },
    Reset { decisions: usize },
}

impl PreferenceModelState {
    pub fn decisions(&self) -> usize {
        match self {
            Self::Ready(model) => model.n,
            Self::Insufficient { decisions } | Self::Reset { decisions } => *decisions,
        }
    }
}

fn encode_features(features: &PreferenceFeatures) -> String {
    serde_json::to_string(features).unwrap_or_else(|_| "[]".to_string())
}

fn decode_features(json: &str) -> Option<PreferenceFeatures> {
    let values = serde_json::from_str::<Vec<f32>>(json).ok()?;
    let features: PreferenceFeatures = values.try_into().ok()?;
    features
        .iter()
        .all(|feature| feature.is_finite())
        .then_some(features)
}

/// Persist one explicit user decision for an item. Re-deciding the same item
/// replaces its label, feature snapshot and timestamp rather than inflating
/// the decision count; undo uses `delete_decision` below.
#[allow(clippy::too_many_arguments)]
pub fn save_decision(
    db: &Db,
    item_key: &str,
    app_key: &str,
    host_key: &str,
    label: u8,
    features: &PreferenceFeatures,
    ts: i64,
) -> bool {
    if label > 1 || item_key.is_empty() || app_key.is_empty() || host_key.is_empty() {
        return false;
    }
    db.with_connection(|conn| {
        conn.execute(
            "INSERT OR REPLACE INTO score_feedback (item_key,app_key,host_key,label,features,ts) VALUES (?1,?2,?3,?4,?5,?6)",
            params![
                item_key,
                app_key,
                host_key,
                i64::from(label),
                encode_features(features),
                ts
            ],
        )
    })
    .is_ok()
}

pub fn delete_decision(db: &Db, item_key: &str) -> bool {
    db.with_connection(|conn| {
        conn.execute(
            "DELETE FROM score_feedback WHERE item_key=?1",
            params![item_key],
        )
    })
    .is_ok()
}

fn valid_mark_key(key: &str) -> bool {
    !key.trim().is_empty()
        && key.trim() == key
        && key.len() <= MAX_MARK_KEY_BYTES
        && !key.chars().any(char::is_control)
}

pub fn save_mark(
    db: &Db,
    scope: ScorecardMarkScope,
    key: &str,
    decision: u8,
    expiry: ScorecardMarkExpiry,
    created_at: i64,
) -> bool {
    if decision > 1 || !valid_mark_key(key) {
        return false;
    }
    db.with_connection(|conn| {
        conn.execute(
            "INSERT OR REPLACE INTO scorecard_marks (scope,key,decision,expires_at,created_at) VALUES (?1,?2,?3,?4,?5)",
            params![
                scope.as_str(),
                key,
                i64::from(decision),
                expiry.expires_at(created_at),
                created_at
            ],
        )
    })
    .is_ok()
}

pub fn remove_mark(db: &Db, scope: ScorecardMarkScope, key: &str) -> bool {
    db.with_connection(|conn| {
        conn.execute(
            "DELETE FROM scorecard_marks WHERE scope=?1 AND key=?2",
            params![scope.as_str(), key],
        )
    })
    .is_ok()
}

pub fn try_load_marks(db: &Db) -> rusqlite::Result<Vec<ScorecardMark>> {
    db.with_connection(|conn| {
        (|| -> rusqlite::Result<Vec<ScorecardMark>> {
            let mut stmt = conn.prepare(
                "SELECT scope,key,decision,expires_at,created_at FROM scorecard_marks ORDER BY scope,key",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Option<i64>>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            })?;
            let mut marks = Vec::new();
            for row in rows {
                let (scope, key, decision, expires_at, created_at) = row?;
                let Some(scope) = ScorecardMarkScope::parse(&scope) else {
                    continue;
                };
                if !(0..=1).contains(&decision) || !valid_mark_key(&key) {
                    continue;
                }
                marks.push(ScorecardMark {
                    scope,
                    key,
                    decision: decision as u8,
                    expires_at,
                    created_at,
                });
            }
            Ok(marks)
        })()
    })
}

pub fn load_marks(db: &Db) -> Vec<ScorecardMark> {
    try_load_marks(db).unwrap_or_default()
}

pub fn try_load_marks_for_keys<'a>(
    db: &Db,
    keys: impl IntoIterator<Item = &'a str>,
) -> rusqlite::Result<Vec<ScorecardMark>> {
    let keys = keys
        .into_iter()
        .filter(|key| !key.is_empty())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    db.with_connection(|conn| {
        (|| -> rusqlite::Result<Vec<ScorecardMark>> {
            let mut marks = Vec::new();
            for chunk in keys.chunks(200) {
                let placeholders = vec!["?"; chunk.len()].join(",");
                let sql = format!(
                    "SELECT scope,key,decision,expires_at,created_at FROM scorecard_marks WHERE key IN ({placeholders}) ORDER BY scope,key"
                );
                let mut stmt = conn.prepare(&sql)?;
                let rows = stmt.query_map(params_from_iter(chunk.iter().copied()), |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, Option<i64>>(3)?,
                        row.get::<_, i64>(4)?,
                    ))
                })?;
                for row in rows {
                    let (scope, key, decision, expires_at, created_at) = row?;
                    let Some(scope) = ScorecardMarkScope::parse(&scope) else {
                        continue;
                    };
                    if !(0..=1).contains(&decision) || !valid_mark_key(&key) {
                        continue;
                    }
                    marks.push(ScorecardMark {
                        scope,
                        key,
                        decision: decision as u8,
                        expires_at,
                        created_at,
                    });
                }
            }
            Ok(marks)
        })()
    })
}

fn valid_feedback_label(label: Option<i32>) -> Option<i32> {
    label.filter(|label| (0..=1).contains(label))
}

/// Resolve item, application, then destination marks. Expired scoped marks are
/// ignored; an expired or security-inapplicable mark does not block a lower
/// precedence mark from being considered. Security exclusion applies only to
/// scoped looks-fine marks, never to item decisions or suspicious marks.
pub fn resolve_feedback_detailed(
    item_feedback: Option<i32>,
    app_mark: Option<&ScorecardMark>,
    destination_mark: Option<&ScorecardMark>,
    now_unix: i64,
    security_factor: Option<&'static str>,
) -> ScorecardFeedbackResolution {
    if let Some(label) = valid_feedback_label(item_feedback) {
        return ScorecardFeedbackResolution {
            label: Some(label),
            source: Some(ScorecardFeedbackSource::Item),
            blocked_security_factor: None,
        };
    }

    let mut blocked_security_factor = None;
    for (source, mark) in [
        (ScorecardFeedbackSource::App, app_mark),
        (ScorecardFeedbackSource::Destination, destination_mark),
    ] {
        let Some(mark) = mark else { continue };
        if !mark.is_active(now_unix) {
            continue;
        }
        if mark.decision == 0 && security_factor.is_some() {
            if blocked_security_factor.is_none() {
                blocked_security_factor = security_factor;
            }
            continue;
        }
        return ScorecardFeedbackResolution {
            label: Some(i32::from(mark.decision)),
            source: Some(source),
            blocked_security_factor,
        };
    }
    ScorecardFeedbackResolution {
        label: None,
        source: None,
        blocked_security_factor,
    }
}

pub fn resolve_feedback(
    item_feedback: Option<i32>,
    app_mark: Option<&ScorecardMark>,
    destination_mark: Option<&ScorecardMark>,
    now_unix: i64,
    security_factor: Option<&'static str>,
) -> Option<i32> {
    resolve_feedback_detailed(
        item_feedback,
        app_mark,
        destination_mark,
        now_unix,
        security_factor,
    )
    .label
}

pub fn load_feedback_samples(db: &Db) -> Vec<PreferenceSample> {
    db.with_connection(|conn| {
        let result = (|| -> rusqlite::Result<Vec<PreferenceSample>> {
            let mut stmt = conn
                .prepare("SELECT item_key,label,features FROM score_feedback ORDER BY item_key")?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?;
            let mut samples = Vec::new();
            for row in rows {
                let (item_key, label, features_json) = row?;
                if !(0..=1).contains(&label) {
                    continue;
                }
                if let Some(features) = decode_features(&features_json) {
                    samples.push(PreferenceSample {
                        item_key,
                        label: label as u8,
                        features,
                    });
                }
            }
            Ok(samples)
        })();
        result.unwrap_or_default()
    })
}

fn save_model(db: &Db, model: &PreferenceModel, fingerprint: &str) {
    db.set_setting(SETTING_MODEL, &model.to_json());
    db.set_setting(SETTING_MODEL_FINGERPRINT, fingerprint);
}

fn delete_model(db: &Db) {
    let _ = db.with_connection(|conn| -> rusqlite::Result<()> {
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM settings WHERE key=?1", params![SETTING_MODEL])?;
        tx.execute(
            "DELETE FROM settings WHERE key=?1",
            params![SETTING_MODEL_FINGERPRINT],
        )?;
        tx.commit()
    });
}

/// Load a valid current model or retrain it on the caller's background
/// thread. A reset records the current training-row fingerprint and suppresses
/// retraining until the decisions themselves change; malformed or stale model
/// JSON is ignored and trained again as required.
pub fn load_or_train_preference_model(db: &Db, trained_at: i64) -> PreferenceModelState {
    let samples = load_feedback_samples(db);
    let fingerprint = preference_samples_fingerprint(&samples);
    let decisions = samples.len();
    let reset_fingerprint = db.get_setting(SETTING_MODEL_RESET_FINGERPRINT, "");
    if !reset_fingerprint.is_empty() && reset_fingerprint == fingerprint {
        delete_model(db);
        return PreferenceModelState::Reset { decisions };
    }

    let stored = db.get_setting(SETTING_MODEL, "");
    let stored_fingerprint = db.get_setting(SETTING_MODEL_FINGERPRINT, "");
    if !stored.is_empty()
        && stored_fingerprint == fingerprint
        && let Some(model) = PreferenceModel::from_json(&stored)
        && model.n == decisions
    {
        return PreferenceModelState::Ready(model);
    }

    match train_preference_model(&samples, trained_at) {
        Ok(model) => {
            save_model(db, &model, &fingerprint);
            PreferenceModelState::Ready(model)
        }
        Err(decisions) => {
            delete_model(db);
            PreferenceModelState::Insufficient { decisions }
        }
    }
}

pub fn try_load_feedback_decisions_for_items<'a>(
    db: &Db,
    item_keys: impl IntoIterator<Item = &'a str>,
) -> rusqlite::Result<HashMap<String, ScorecardFeedbackDecision>> {
    let keys = item_keys
        .into_iter()
        .filter(|key| !key.is_empty())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    if keys.is_empty() {
        return Ok(HashMap::new());
    }
    db.with_connection(|conn| {
        (|| -> rusqlite::Result<HashMap<String, ScorecardFeedbackDecision>> {
            let mut decisions = HashMap::new();
            for chunk in keys.chunks(200) {
                let placeholders = vec!["?"; chunk.len()].join(",");
                let sql = format!(
                    "SELECT item_key,label,ts FROM score_feedback WHERE item_key IN ({placeholders})"
                );
                let mut stmt = conn.prepare(&sql)?;
                let rows = stmt.query_map(params_from_iter(chunk.iter().copied()), |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                })?;
                for row in rows {
                    let (item_key, label, ts) = row?;
                    if (0..=1).contains(&label) {
                        decisions.insert(
                            item_key,
                            ScorecardFeedbackDecision {
                                label: label as i32,
                                ts,
                            },
                        );
                    }
                }
            }
            Ok(decisions)
        })()
    })
}

pub fn try_load_feedback_decisions(
    db: &Db,
) -> rusqlite::Result<HashMap<String, ScorecardFeedbackDecision>> {
    db.with_connection(|conn| {
        (|| -> rusqlite::Result<HashMap<String, ScorecardFeedbackDecision>> {
            let mut stmt = conn.prepare("SELECT item_key,label,ts FROM score_feedback")?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })?;
            let mut decisions = HashMap::new();
            for row in rows {
                let (item_key, label, ts) = row?;
                if (0..=1).contains(&label) {
                    decisions.insert(
                        item_key,
                        ScorecardFeedbackDecision {
                            label: label as i32,
                            ts,
                        },
                    );
                }
            }
            Ok(decisions)
        })()
    })
}

pub fn load_feedback_decisions(db: &Db) -> HashMap<String, ScorecardFeedbackDecision> {
    try_load_feedback_decisions(db).unwrap_or_default()
}

pub fn load_feedback(db: &Db) -> HashMap<String, i32> {
    db.with_connection(|conn| {
        let result = (|| -> rusqlite::Result<HashMap<String, i32>> {
            let mut stmt = conn.prepare("SELECT item_key,label FROM score_feedback")?;
            let rows = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)? as i32))
            })?;
            rows.collect()
        })();
        result.unwrap_or_default()
    })
}

pub fn reset_suggestions(db: &Db) {
    let _ = db.with_connection(|conn| -> rusqlite::Result<()> {
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM scorecard_history", [])?;
        tx.execute("DELETE FROM scorecard_marks", [])?;
        analyze_tables_after_clear(&tx, &["scorecard_history", "scorecard_marks"])?;
        tx.commit()
    });
    let fingerprint = preference_samples_fingerprint(&load_feedback_samples(db));
    db.set_setting(SETTING_MODEL_RESET_FINGERPRINT, &fingerprint);
    delete_model(db);
}

pub fn clear_learned(db: &Db, mode: ClearLearnedMode) {
    let _ = db.with_connection(|conn| -> rusqlite::Result<()> {
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM behaviour_daily", [])?;
        tx.execute("DELETE FROM behaviour_app_hour", [])?;
        tx.execute("DELETE FROM behaviour_starts", [])?;
        tx.execute("DELETE FROM scorecard_history", [])?;
        tx.execute("DELETE FROM scorecard_marks", [])?;
        if mode == ClearLearnedMode::IncludeFeedback {
            tx.execute("DELETE FROM score_feedback", [])?;
        }
        tx.execute("DELETE FROM settings WHERE key=?1", params![SETTING_MODEL])?;
        tx.execute(
            "DELETE FROM settings WHERE key=?1",
            params![SETTING_MODEL_FINGERPRINT],
        )?;
        tx.execute(
            "DELETE FROM settings WHERE key=?1",
            params![SETTING_MODEL_RESET_FINGERPRINT],
        )?;
        tx.execute(
            "DELETE FROM settings WHERE key=?1",
            params![SETTING_LAST_DECAY_DAY],
        )?;
        let statistics_tables: &[&str] = if mode == ClearLearnedMode::IncludeFeedback {
            &[
                "behaviour_daily",
                "behaviour_app_hour",
                "behaviour_starts",
                "scorecard_history",
                "scorecard_marks",
                "score_feedback",
            ]
        } else {
            &[
                "behaviour_daily",
                "behaviour_app_hour",
                "behaviour_starts",
                "scorecard_history",
                "scorecard_marks",
            ]
        };
        analyze_tables_after_clear(&tx, statistics_tables)?;
        tx.commit()
    });
}

fn key_parts(conn: &Connection) -> Option<(String, String, String)> {
    let app_key = app_key(conn);
    let host_key = destination_key(conn)?;
    if app_key.is_empty() {
        return None;
    }
    let proto = sanitize_network_name(&conn.proto.to_lowercase());
    let proto = if proto.is_empty() {
        "unknown".to_string()
    } else {
        proto
    };
    Some((app_key, host_key, proto))
}

pub fn app_key(conn: &Connection) -> String {
    let file_name = conn
        .exe
        .trim()
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default();
    let source = if file_name.is_empty() {
        conn.app.trim()
    } else {
        file_name
    };
    normalize_exe_name_limited(source, 253)
}

#[derive(Default)]
struct IdnaOutputPresence {
    non_empty: bool,
}

impl std::fmt::Write for IdnaOutputPresence {
    fn write_str(&mut self, value: &str) -> std::fmt::Result {
        self.non_empty |= value.chars().any(|ch| !ch.is_whitespace());
        Ok(())
    }
}

fn idna_output_is_non_empty(input: &str) -> bool {
    let mut output = IdnaOutputPresence::default();
    match idna::uts46::Uts46::new().process(
        input.as_bytes(),
        idna::AsciiDenyList::EMPTY,
        idna::uts46::Hyphens::Allow,
        idna::uts46::ErrorPolicy::FailFast,
        |_, _, _| false,
        &mut output,
        None,
    ) {
        Ok(idna::uts46::ProcessingSuccess::Passthrough) => !input.is_empty(),
        Ok(idna::uts46::ProcessingSuccess::WroteToSink) => output.non_empty,
        Err(idna::uts46::ProcessingError::ValidityError) => true,
        Err(idna::uts46::ProcessingError::SinkError) => output.non_empty,
    }
}

fn sanitized_host_destination_key_presence(value: &str) -> Option<bool> {
    let mut bytes = [0_u8; 253];
    let mut len = 0_usize;
    for ch in value.trim().chars() {
        if ch.is_control() {
            continue;
        }
        let ch_len = ch.len_utf8();
        if len + ch_len > bytes.len() {
            break;
        }
        let encoded = ch.encode_utf8(&mut bytes[len..]);
        len += encoded.len();
    }
    let host = std::str::from_utf8(&bytes[..len]).unwrap_or("");
    if host.is_empty() || host == "-" {
        return None;
    }
    let normalized_input = host.trim().trim_end_matches('.');
    if normalized_input.is_empty() {
        return Some(false);
    }
    let mut lowercase_bytes = [0_u8; 4096];
    let mut lowercase_len = 0_usize;
    for ch in normalized_input.chars().flat_map(|ch| ch.to_lowercase()) {
        let mut encoded = [0_u8; 4];
        let encoded = ch.encode_utf8(&mut encoded).as_bytes();
        let end = lowercase_len + encoded.len();
        if end > lowercase_bytes.len() {
            break;
        }
        lowercase_bytes[lowercase_len..end].copy_from_slice(encoded);
        lowercase_len = end;
    }
    let lowercase_input = std::str::from_utf8(&lowercase_bytes[..lowercase_len]).unwrap_or("");
    if lowercase_input
        .bytes()
        .any(|byte| byte.is_ascii() && !byte.is_ascii_whitespace())
    {
        return Some(true);
    }
    Some(idna_output_is_non_empty(lowercase_input))
}

pub(crate) fn has_destination_key(conn: &Connection) -> bool {
    if let Some(present) = sanitized_host_destination_key_presence(&conn.remote_host) {
        return present;
    }
    match conn.remote_ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(address)) => !address.is_unspecified(),
        Ok(IpAddr::V6(address)) => !address.is_unspecified(),
        Err(_) => false,
    }
}

pub(crate) fn destination_key(conn: &Connection) -> Option<String> {
    let host = sanitize_network_name(&conn.remote_host);
    if !host.is_empty() && host != "-" {
        let normalized = crate::identify::normalize_domain(&host);
        return Some(sanitize_network_name(&normalized)).filter(|value| !value.is_empty());
    }
    match conn.remote_ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(address)) if !address.is_unspecified() => {
            let octets = address.octets();
            Some(format!("{}.{}.{}.0/24", octets[0], octets[1], octets[2]))
        }
        Ok(IpAddr::V6(address)) if !address.is_unspecified() => {
            let network = u128::from(address) & (!0_u128 << 80);
            Some(format!("{}/48", std::net::Ipv6Addr::from(network)))
        }
        _ => None,
    }
}

fn unix_day(ts: i64) -> i64 {
    ts.div_euclid(86_400)
}

pub(crate) fn local_hour(ts: i64) -> u8 {
    let offset = time::UtcOffset::current_local_offset().unwrap_or(time::UtcOffset::UTC);
    time::OffsetDateTime::from_unix_timestamp(ts)
        .map(|datetime| datetime.to_offset(offset).hour())
        .unwrap_or(0)
}

fn sql_u64(value: u64) -> i64 {
    value.min(i64::MAX as u64) as i64
}

fn parse_starts(encoded: &str) -> Vec<i64> {
    encoded
        .split(',')
        .filter_map(|part| part.parse::<i64>().ok())
        .collect()
}

fn encode_starts(starts: &[i64]) -> String {
    starts
        .iter()
        .map(i64::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

pub(crate) fn sanitize_network_name(value: &str) -> String {
    let cleaned = value
        .trim()
        .chars()
        .filter(|ch| !ch.is_control())
        .collect::<String>();
    truncate_bytes(&cleaned, 253)
}

fn truncate_bytes(value: &str, max_bytes: usize) -> String {
    let mut end = 0;
    for (index, ch) in value.char_indices() {
        let next = index + ch.len_utf8();
        if next > max_bytes {
            break;
        }
        end = next;
    }
    value[..end].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const TS: i64 = 1_800_000_000;

    fn connection(key: &str, host: &str, ip: &str, port: u16) -> Connection {
        Connection {
            key: key.to_string(),
            app: "Firefox".to_string(),
            exe: "/usr/bin/firefox".to_string(),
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

    fn enable_learning(db: &Db) {
        set_learning_enabled(db, true);
    }

    fn geo(_: &str) -> (String, String) {
        ("DE".to_string(), "AS64500 Example Net".to_string())
    }

    fn ingest_one(
        db: &Db,
        ingestor: &mut ScorecardIngestor,
        connections: &[Connection],
        ts: i64,
        bytes: Option<&HashMap<String, ByteCounts>>,
    ) {
        ingest(ingestor, db, connections, |_| Some(ts), bytes, geo, ts);
    }

    fn row_count(db: &Db, table: &str) -> i64 {
        let sql = match table {
            "behaviour_daily" => "SELECT COUNT(*) FROM behaviour_daily",
            "behaviour_app_hour" => "SELECT COUNT(*) FROM behaviour_app_hour",
            "behaviour_starts" => "SELECT COUNT(*) FROM behaviour_starts",
            "score_feedback" => "SELECT COUNT(*) FROM score_feedback",
            "scorecard_marks" => "SELECT COUNT(*) FROM scorecard_marks",
            _ => unreachable!(),
        };
        db.with_connection(|conn| conn.query_row(sql, [], |row| row.get(0)).unwrap_or(0))
    }

    #[test]
    fn pending_ingest_state_has_explicit_bounds() {
        let db = Db::open_in_memory().unwrap();
        enable_learning(&db);
        let mut ingestor = ScorecardIngestor::new();
        let connections = (0..MAX_PENDING_DAILY_KEYS + 8)
            .map(|index| {
                connection(
                    &format!("c{index}"),
                    &format!("host-{index}.example"),
                    "203.0.113.10",
                    443,
                )
            })
            .collect::<Vec<_>>();
        ingest_one(&db, &mut ingestor, &connections, TS, None);
        assert!(ingestor.pending.daily.len() <= MAX_PENDING_DAILY_KEYS);
        assert!(ingestor.pending.hours.len() <= MAX_PENDING_HOUR_KEYS);
        assert!(ingestor.pending.starts.len() <= MAX_PENDING_START_KEYS);
        assert!(ingestor.connections.len() <= MAX_ACTIVE_INGEST_CONNECTIONS);
        assert!(
            ingestor
                .pending
                .starts
                .values()
                .all(|starts| starts.len() <= MAX_STARTS)
        );
    }

    #[test]
    fn active_ingest_connections_have_hard_cap() {
        let db = Db::open_in_memory().unwrap();
        enable_learning(&db);
        let mut ingestor = ScorecardIngestor::new();
        let connections = (0..MAX_ACTIVE_INGEST_CONNECTIONS + 8)
            .map(|index| {
                connection(
                    &format!("same-flow-{index}"),
                    "repeated.example",
                    "203.0.113.10",
                    443,
                )
            })
            .collect::<Vec<_>>();
        ingest_one(&db, &mut ingestor, &connections, TS, None);
        assert_eq!(ingestor.connections.len(), MAX_ACTIVE_INGEST_CONNECTIONS);
    }

    #[test]
    fn pending_start_vectors_keep_only_recent_bounded_samples() {
        let db = Db::open_in_memory().unwrap();
        enable_learning(&db);
        let mut ingestor = ScorecardIngestor::new();
        let connections = (0..MAX_STARTS + 8)
            .map(|index| {
                connection(
                    &format!("repeat-{index}"),
                    "repeated.example",
                    "203.0.113.10",
                    443,
                )
            })
            .collect::<Vec<_>>();
        ingest_one(&db, &mut ingestor, &connections, TS, None);
        assert!(
            ingestor
                .pending
                .starts
                .values()
                .all(|starts| starts.len() <= MAX_STARTS)
        );
    }

    #[test]
    fn learning_off_writes_nothing() {
        let db = Db::open_in_memory().unwrap();
        let mut ingestor = ScorecardIngestor::new();
        let conn = connection("c1", "example.com", "203.0.113.10", 443);
        ingest_one(&db, &mut ingestor, &[conn], TS, None);
        flush_on_exit(&mut ingestor, &db);
        assert_eq!(row_count(&db, "behaviour_daily"), 0);
        assert_eq!(row_count(&db, "behaviour_app_hour"), 0);
        assert_eq!(row_count(&db, "behaviour_starts"), 0);
    }

    #[test]
    fn disabling_learning_before_flush_writes_nothing() {
        let db = Db::open_in_memory().unwrap();
        enable_learning(&db);
        let mut ingestor = ScorecardIngestor::new();
        let conn = connection("c1", "example.com", "203.0.113.10", 443);
        ingest_one(&db, &mut ingestor, &[conn], TS, None);
        set_learning_enabled(&db, false);
        flush_on_exit(&mut ingestor, &db);
        assert_eq!(row_count(&db, "behaviour_daily"), 0);
        assert_eq!(row_count(&db, "behaviour_app_hour"), 0);
        assert_eq!(row_count(&db, "behaviour_starts"), 0);
    }

    #[test]
    fn disclosure_names_the_stored_data_and_local_boundary() {
        let text = crate::scorecard::text::LEARNING_STORAGE_DISCLOSURE;
        for expected in [
            "normal-behaviour learning is local-only",
            "Scorecard history is stored only when learning is enabled",
            "application name",
            "destination hostname or network",
            "remote port and protocol",
            "country and ASN organisation",
            "connection counts",
            "a daily attention score per item",
            "first/last times",
            "recent start times",
            "hourly use counts",
            "exact byte totals",
            "app and destination Looks fine marks",
            "Nothing leaves this computer",
        ] {
            assert!(text.contains(expected), "{expected}");
        }
    }

    #[test]
    fn learning_on_rows_appear_after_flush() {
        let db = Db::open_in_memory().unwrap();
        enable_learning(&db);
        let mut ingestor = ScorecardIngestor::new();
        let conn = connection("c1", "EXAMPLE.com", "203.0.113.10", 443);
        ingest_one(&db, &mut ingestor, std::slice::from_ref(&conn), TS, None);
        assert_eq!(row_count(&db, "behaviour_daily"), 0);
        flush_if_due(&mut ingestor, &db);
        assert_eq!(row_count(&db, "behaviour_daily"), 0);
        flush_on_exit(&mut ingestor, &db);

        let row = db.with_connection(|conn| {
            conn.query_row(
                "SELECT day,app_key,host_key,remote_port,proto,country,asn_org,conn_count,first_ts,last_ts,rx_bytes,tx_bytes FROM behaviour_daily",
                [],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, i64>(7)?,
                        row.get::<_, i64>(8)?,
                        row.get::<_, i64>(9)?,
                        row.get::<_, Option<i64>>(10)?,
                        row.get::<_, Option<i64>>(11)?,
                    ))
                },
            )
            .unwrap()
        });
        assert_eq!(row.0, unix_day(TS));
        assert_eq!(row.1, "firefox");
        assert_eq!(row.2, "example.com");
        assert_eq!(row.3, 443);
        assert_eq!(row.4, "tcp");
        assert_eq!(row.5, "DE");
        assert_eq!(row.6, "AS64500 Example Net");
        assert_eq!(row.7, 1);
        assert_eq!(row.8, TS);
        assert_eq!(row.9, TS);
        assert_eq!(row.10, None);
        assert_eq!(row.11, None);
        assert_eq!(row_count(&db, "behaviour_app_hour"), 1);
        let starts: String = db.with_connection(|conn| {
            conn.query_row("SELECT starts FROM behaviour_starts", [], |row| row.get(0))
                .unwrap()
        });
        assert_eq!(starts, TS.to_string());
    }

    #[test]
    fn due_flush_and_exit_flush_write_accumulated_rows() {
        let db = Db::open_in_memory().unwrap();
        enable_learning(&db);
        let mut ingestor = ScorecardIngestor::new();
        ingestor.last_flush = Instant::now()
            .checked_sub(FLUSH_INTERVAL + Duration::from_secs(1))
            .unwrap();
        let conn = connection("c1", "example.com", "203.0.113.10", 443);
        ingest_one(&db, &mut ingestor, &[conn], TS, None);
        flush_if_due(&mut ingestor, &db);
        assert_eq!(row_count(&db, "behaviour_daily"), 1);

        let mut second = ScorecardIngestor::new();
        let conn = connection("c2", "exit.example", "203.0.113.11", 443);
        ingest_one(&db, &mut second, &[conn], TS, None);
        flush_on_exit(&mut second, &db);
        assert_eq!(row_count(&db, "behaviour_daily"), 2);
    }

    #[test]
    fn repeated_cycles_count_once_and_add_exact_byte_deltas() {
        let db = Db::open_in_memory().unwrap();
        enable_learning(&db);
        let mut ingestor = ScorecardIngestor::new();
        let conn = connection("c1", "example.com", "203.0.113.10", 443);
        let mut bytes = HashMap::new();
        bytes.insert("c1".to_string(), ByteCounts { rx: 10, tx: 20 });
        ingest_one(
            &db,
            &mut ingestor,
            std::slice::from_ref(&conn),
            TS,
            Some(&bytes),
        );
        bytes.insert("c1".to_string(), ByteCounts { rx: 15, tx: 55 });
        ingest_one(
            &db,
            &mut ingestor,
            std::slice::from_ref(&conn),
            TS + 5,
            Some(&bytes),
        );
        flush_on_exit(&mut ingestor, &db);
        let row = db.with_connection(|conn| {
            conn.query_row(
                "SELECT conn_count,rx_bytes,tx_bytes,last_ts FROM behaviour_daily",
                [],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, Option<i64>>(1)?,
                        row.get::<_, Option<i64>>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )
            .unwrap()
        });
        assert_eq!(row, (1, Some(15), Some(55), TS + 5));
    }

    #[test]
    fn bytes_stay_null_without_exact_capture_attribution() {
        let db = Db::open_in_memory().unwrap();
        enable_learning(&db);
        let mut ingestor = ScorecardIngestor::new();
        let conn = connection("c1", "example.com", "203.0.113.10", 443);
        let empty = HashMap::new();
        ingest_one(&db, &mut ingestor, &[conn], TS, Some(&empty));
        flush_on_exit(&mut ingestor, &db);
        let bytes = db.with_connection(|conn| {
            conn.query_row("SELECT rx_bytes,tx_bytes FROM behaviour_daily", [], |row| {
                Ok((row.get::<_, Option<i64>>(0)?, row.get::<_, Option<i64>>(1)?))
            })
            .unwrap()
        });
        assert_eq!(bytes, (None, None));
    }

    #[test]
    fn starts_are_limited_to_the_newest_sixteen() {
        let db = Db::open_in_memory().unwrap();
        enable_learning(&db);
        let mut ingestor = ScorecardIngestor::new();
        let connections = (0..20)
            .map(|index| connection(&format!("c{index}"), "example.com", "203.0.113.10", 443))
            .collect::<Vec<_>>();
        ingest(
            &mut ingestor,
            &db,
            &connections,
            |key| {
                key.strip_prefix('c')
                    .and_then(|index| index.parse::<i64>().ok())
                    .map(|index| TS + index)
            },
            None,
            geo,
            TS + 19,
        );
        flush_on_exit(&mut ingestor, &db);
        let encoded: String = db.with_connection(|conn| {
            conn.query_row("SELECT starts FROM behaviour_starts", [], |row| row.get(0))
                .unwrap()
        });
        let starts = parse_starts(&encoded);
        assert_eq!(starts.len(), 16);
        assert_eq!(starts.first(), Some(&(TS + 4)));
        assert_eq!(starts.last(), Some(&(TS + 19)));
        let count: i64 = db.with_connection(|conn| {
            conn.query_row("SELECT conn_count FROM behaviour_daily", [], |row| {
                row.get(0)
            })
            .unwrap()
        });
        assert_eq!(count, 20);
    }

    #[test]
    fn pruning_removes_daily_rows_and_starts_outside_retention() {
        let db = Db::open_in_memory().unwrap();
        enable_learning(&db);
        db.set_setting(SETTING_DAYS, "30");
        let mut ingestor = ScorecardIngestor::new();
        let old_ts = TS - 40 * 86_400;
        let conn = connection("old", "old.example", "203.0.113.10", 443);
        ingest_one(&db, &mut ingestor, &[conn], old_ts, None);
        flush_on_exit(&mut ingestor, &db);
        assert_eq!(row_count(&db, "behaviour_daily"), 1);
        assert_eq!(row_count(&db, "behaviour_starts"), 1);
        maintain(&db, TS);
        assert_eq!(row_count(&db, "behaviour_daily"), 0);
        assert_eq!(row_count(&db, "behaviour_starts"), 0);
    }

    #[test]
    fn row_cap_deletes_oldest_days_first() {
        let db = Db::open_in_memory().unwrap();
        enable_learning(&db);
        db.with_connection(|conn| {
            conn.execute(
                "WITH RECURSIVE seq(x) AS (
                   SELECT 1 UNION ALL SELECT x+1 FROM seq WHERE x < 300001
                 )
                 INSERT INTO behaviour_daily (day,app_key,host_key,remote_port,proto,conn_count,first_ts,last_ts)
                 SELECT CASE WHEN x <= 250000 THEN ?1 ELSE ?2 END, 'app', 'h' || x, 443, 'tcp', 1, x, x FROM seq",
                params![unix_day(TS) - 1, unix_day(TS)],
            )
            .unwrap();
        });
        assert_eq!(row_count(&db, "behaviour_daily"), 300001);
        maintain(&db, TS);
        assert_eq!(row_count(&db, "behaviour_daily"), 300000);
        let first_remaining: i64 = db.with_connection(|conn| {
            conn.query_row(
                "SELECT COUNT(*) FROM behaviour_daily WHERE host_key=?1",
                params!["h1"],
                |row| row.get(0),
            )
            .unwrap()
        });
        assert_eq!(first_remaining, 0);
    }

    #[test]
    fn hourly_decay_runs_once_per_day() {
        let db = Db::open_in_memory().unwrap();
        enable_learning(&db);
        maintain(&db, TS);
        db.with_connection(|conn| {
            conn.execute(
                "INSERT INTO behaviour_app_hour (app_key,hour,count) VALUES ('app',12,100.0)",
                [],
            )
            .unwrap();
        });
        maintain(&db, TS + 3600);
        let same_day: f64 = db.with_connection(|conn| {
            conn.query_row("SELECT count FROM behaviour_app_hour", [], |row| row.get(0))
                .unwrap()
        });
        assert!((same_day - 100.0).abs() < 0.0001);
        maintain(&db, TS + 86_400);
        let next_day: f64 = db.with_connection(|conn| {
            conn.query_row("SELECT count FROM behaviour_app_hour", [], |row| row.get(0))
                .unwrap()
        });
        assert!((next_day - 98.0).abs() < 0.0001);
        maintain(&db, TS + 86_400 + 3600);
        let repeated: f64 = db.with_connection(|conn| {
            conn.query_row("SELECT count FROM behaviour_app_hour", [], |row| row.get(0))
                .unwrap()
        });
        assert!((repeated - 98.0).abs() < 0.0001);
    }

    #[test]
    fn load_baselines_ignores_days_without_captured_tx_bytes() {
        let db = Db::open_in_memory().unwrap();
        db.with_connection(|conn| {
            conn.execute(
                "INSERT INTO behaviour_daily (day,app_key,host_key,remote_port,proto,conn_count,first_ts,last_ts,tx_bytes) VALUES (1,'app','one.example',443,'tcp',2,100,200,NULL)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO behaviour_daily (day,app_key,host_key,remote_port,proto,conn_count,first_ts,last_ts,tx_bytes) VALUES (2,'app','two.example',443,'tcp',3,300,400,125)",
                [],
            )
            .unwrap();
        });
        let baselines = load_baselines(&db);
        let baseline = baselines.get("app").unwrap();
        assert_eq!(baseline.days_observed, 2);
        assert_eq!(baseline.total_conns, 5);
        assert_eq!(baseline.tx_daily, vec![125]);
    }

    #[test]
    fn baseline_cutoff_excludes_the_current_day_for_novelty_scoring() {
        let db = Db::open_in_memory().unwrap();
        db.with_connection(|conn| {
            conn.execute(
                "INSERT INTO behaviour_daily (day,app_key,host_key,remote_port,proto,conn_count,first_ts,last_ts) VALUES (1,'app','old.example',443,'tcp',49,100,200)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO behaviour_daily (day,app_key,host_key,remote_port,proto,conn_count,first_ts,last_ts) VALUES (2,'app','new.example',443,'tcp',1,300,400)",
                [],
            )
            .unwrap();
        });
        let all = load_baselines(&db);
        assert_eq!(all.get("app").unwrap().days_observed, 2);
        assert_eq!(all.get("app").unwrap().total_conns, 50);
        let before = load_baselines_before_day(&db, 2);
        let baseline = before.get("app").unwrap();
        assert_eq!(baseline.days_observed, 1);
        assert_eq!(baseline.total_conns, 49);
        assert_eq!(baseline.host_counts.get("old.example"), Some(&49));
        assert!(!baseline.host_counts.contains_key("new.example"));
    }

    #[test]
    fn load_start_series_keys_decoded_starts_by_scorecard_item() {
        let db = Db::open_in_memory().unwrap();
        db.with_connection(|conn| {
            conn.execute(
                "INSERT INTO behaviour_starts (app_key,host_key,starts) VALUES ('app','one.example','400,100,200,200')",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO behaviour_starts (app_key,host_key,starts) VALUES ('app','empty.example','')",
                [],
            )
            .unwrap();
        });
        let series = load_start_series_for_items(
            &db,
            &HashSet::from([
                ("app".to_string(), "one.example".to_string()),
                ("app".to_string(), "empty.example".to_string()),
                ("app".to_string(), "missing.example".to_string()),
            ]),
        );
        assert_eq!(
            series.get("app|one.example").map(Vec::as_slice),
            Some(&[100, 200, 400][..])
        );
        assert!(!series.contains_key("app|empty.example"));
    }

    #[test]
    fn pruning_and_decay_shape_loaded_baseline_together() {
        let db = Db::open_in_memory().unwrap();
        db.set_setting(SETTING_DAYS, "30");
        let today = unix_day(TS);
        db.with_connection(|conn| {
            conn.execute(
                "INSERT INTO behaviour_daily (day,app_key,host_key,remote_port,proto,conn_count,first_ts,last_ts,tx_bytes) VALUES (?1,'app','expired.example',443,'tcp',40,100,200,1000)",
                params![today - 40],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO behaviour_daily (day,app_key,host_key,remote_port,proto,conn_count,first_ts,last_ts,tx_bytes) VALUES (?1,'app','recent.example',443,'tcp',10,300,400,500)",
                params![today - 1],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO behaviour_app_hour (app_key,hour,count) VALUES ('app',12,100.0)",
                [],
            )
            .unwrap();
        });

        maintain(&db, TS);
        let baselines = load_baselines(&db);
        let baseline = baselines.get("app").unwrap();
        assert_eq!(baseline.days_observed, 1);
        assert_eq!(baseline.total_conns, 10);
        assert!(!baseline.host_counts.contains_key("expired.example"));
        assert_eq!(baseline.host_counts.get("recent.example"), Some(&10));
        assert_eq!(baseline.tx_daily, vec![500]);
        assert!((baseline.hour_counts[12] - 98.0).abs() < 0.0001);
    }

    #[test]
    fn clear_learned_removes_behavior_feedback_and_model() {
        let db = Db::open_in_memory().unwrap();
        enable_learning(&db);
        let mut ingestor = ScorecardIngestor::new();
        let conn = connection("c1", "example.com", "203.0.113.10", 443);
        ingest_one(&db, &mut ingestor, &[conn], TS, None);
        flush_on_exit(&mut ingestor, &db);
        db.with_connection(|conn| {
            conn.execute(
                "INSERT INTO score_feedback (item_key,app_key,host_key,label,features,ts) VALUES (?1,?2,?3,?4,?5,?6)",
                params!["firefox|example.com", "firefox", "example.com", 1, "[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1]", TS],
            )
            .unwrap();
        });
        db.set_setting(SETTING_MODEL, "{\"version\":1}");
        clear_learned(&db, ClearLearnedMode::IncludeFeedback);
        assert_eq!(row_count(&db, "behaviour_daily"), 0);
        assert_eq!(row_count(&db, "behaviour_app_hour"), 0);
        assert_eq!(row_count(&db, "behaviour_starts"), 0);
        assert_eq!(row_count(&db, "score_feedback"), 0);
        assert_eq!(db.get_setting(SETTING_MODEL, ""), "");
    }

    #[test]
    fn clear_learned_can_preserve_feedback() {
        let db = Db::open_in_memory().unwrap();
        db.with_connection(|conn| {
            conn.execute(
                "INSERT INTO score_feedback (item_key,app_key,host_key,label,features,ts) VALUES (?1,?2,?3,?4,?5,?6)",
                params!["app|host", "app", "host", 0, "[]", TS],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO behaviour_app_hour (app_key,hour,count) VALUES ('app',1,2.0)",
                [],
            )
            .unwrap();
        });
        clear_learned(&db, ClearLearnedMode::PreserveFeedback);
        assert_eq!(row_count(&db, "score_feedback"), 1);
        assert_eq!(row_count(&db, "behaviour_app_hour"), 0);
    }

    #[test]
    fn hostile_sql_like_names_are_bound_parameters_and_sanitized() {
        let db = Db::open_in_memory().unwrap();
        enable_learning(&db);
        let mut ingestor = ScorecardIngestor::new();
        let hostile = "evil'; DROP TABLE behaviour_daily;--\ncontrol";
        let conn = connection("c1", hostile, "203.0.113.10", 443);
        ingest_one(&db, &mut ingestor, &[conn], TS, None);
        flush_on_exit(&mut ingestor, &db);
        assert_eq!(row_count(&db, "behaviour_daily"), 1);
        let stored: String = db.with_connection(|conn| {
            conn.query_row("SELECT host_key FROM behaviour_daily", [], |row| row.get(0))
                .unwrap()
        });
        assert!(stored.contains("evil'; drop table behaviour_daily;--"));
        assert!(!stored.chars().any(char::is_control));
        assert!(stored.len() <= 253);
    }

    #[test]
    fn network_names_are_limited_to_253_bytes() {
        let long = format!("{}.example", "a".repeat(300));
        let sanitized = sanitize_network_name(&long);
        assert!(sanitized.len() <= 253);
        assert!(sanitized.is_char_boundary(sanitized.len()));
    }

    #[test]
    fn write_failure_is_nonfatal_and_does_not_panic() {
        let db = Db::open_in_memory().unwrap();
        enable_learning(&db);
        db.with_connection(|conn| {
            conn.execute("DROP TABLE behaviour_daily", []).unwrap();
        });
        let mut ingestor = ScorecardIngestor::new();
        let conn = connection("c1", "example.com", "203.0.113.10", 443);
        ingest_one(&db, &mut ingestor, &[conn], TS, None);
        flush_on_exit(&mut ingestor, &db);
        assert!(ingestor.pending_empty());
    }

    #[test]
    fn learned_rows_are_not_in_history_export() {
        let db = Db::open_in_memory().unwrap();
        enable_learning(&db);
        let mut ingestor = ScorecardIngestor::new();
        let conn = connection("c1", "private-scorecard.example", "203.0.113.10", 443);
        ingest_one(&db, &mut ingestor, &[conn], TS, None);
        flush_on_exit(&mut ingestor, &db);
        let exported = db.export_history(30 * 86_400);
        assert!(!exported.contains("private-scorecard.example"));
        assert!(!exported.contains("behaviour_daily"));
    }

    #[test]
    fn retention_days_setting_is_bounded_to_supported_values() {
        let db = Db::open_in_memory().unwrap();
        assert_eq!(retention_days(&db), 90);
        assert!(set_retention_days(&db, 30));
        assert_eq!(retention_days(&db), 30);
        assert!(set_retention_days(&db, 180));
        assert_eq!(retention_days(&db), 180);
        assert!(!set_retention_days(&db, 31));
        assert_eq!(retention_days(&db), 180);
        db.set_setting(SETTING_DAYS, "31");
        assert_eq!(retention_days(&db), 90);
    }

    #[test]
    fn schema_contains_the_scorecard_tables() {
        let db = Db::open_in_memory().unwrap();
        for table in [
            "behaviour_daily",
            "behaviour_app_hour",
            "behaviour_starts",
            "score_feedback",
            "scorecard_marks",
            "scorecard_history",
        ] {
            let count: i64 = db.with_connection(|conn| {
                conn.query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1",
                    params![table],
                    |row| row.get(0),
                )
                .unwrap()
            });
            assert_eq!(count, 1, "{table}");
        }
        let columns = |table: &str| -> Vec<(String, i64)> {
            let sql = match table {
                "behaviour_daily" => "PRAGMA table_info(behaviour_daily)",
                "behaviour_app_hour" => "PRAGMA table_info(behaviour_app_hour)",
                "behaviour_starts" => "PRAGMA table_info(behaviour_starts)",
                "score_feedback" => "PRAGMA table_info(score_feedback)",
                "scorecard_marks" => "PRAGMA table_info(scorecard_marks)",
                "scorecard_history" => "PRAGMA table_info(scorecard_history)",
                _ => unreachable!(),
            };
            db.with_connection(|conn| {
                let mut stmt = conn.prepare(sql).unwrap();
                stmt.query_map([], |row| {
                    Ok((row.get::<_, String>(1)?, row.get::<_, i64>(5)?))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
            })
        };
        let daily = columns("behaviour_daily");
        assert_eq!(
            daily
                .iter()
                .map(|(name, _)| name.as_str())
                .collect::<Vec<_>>(),
            [
                "day",
                "app_key",
                "host_key",
                "remote_port",
                "proto",
                "country",
                "asn_org",
                "conn_count",
                "first_ts",
                "last_ts",
                "rx_bytes",
                "tx_bytes"
            ]
        );
        assert_eq!(
            daily.iter().take(5).map(|(_, pk)| *pk).collect::<Vec<_>>(),
            [1, 2, 3, 4, 5]
        );
        assert!(daily.iter().skip(5).all(|(_, pk)| *pk == 0));
        assert_eq!(
            columns("behaviour_app_hour"),
            [
                ("app_key".to_string(), 1),
                ("hour".to_string(), 2),
                ("count".to_string(), 0)
            ]
        );
        assert_eq!(
            columns("behaviour_starts"),
            [
                ("app_key".to_string(), 1),
                ("host_key".to_string(), 2),
                ("starts".to_string(), 0)
            ]
        );
        assert_eq!(
            columns("score_feedback"),
            [
                ("item_key".to_string(), 1),
                ("app_key".to_string(), 0),
                ("host_key".to_string(), 0),
                ("label".to_string(), 0),
                ("features".to_string(), 0),
                ("ts".to_string(), 0)
            ]
        );
        assert_eq!(
            columns("scorecard_marks"),
            [
                ("scope".to_string(), 1),
                ("key".to_string(), 2),
                ("decision".to_string(), 0),
                ("expires_at".to_string(), 0),
                ("created_at".to_string(), 0)
            ]
        );
        assert_eq!(
            columns("scorecard_history"),
            [
                ("item_key".to_string(), 1),
                ("day".to_string(), 2),
                ("score".to_string(), 0),
                ("band".to_string(), 0)
            ]
        );
    }

    #[test]
    fn ip_destinations_use_network_keys() {
        let ipv4 = connection("v4", "", "203.0.113.10", 443);
        assert_eq!(destination_key(&ipv4).as_deref(), Some("203.0.113.0/24"));
        let ipv6 = connection("v6", "", "2001:db8:abcd:1234:5678::1", 443);
        assert_eq!(
            destination_key(&ipv6).as_deref(),
            Some("2001:db8:abcd::/48")
        );
        let listener = connection("listen", "", "0.0.0.0", 0);
        assert_eq!(destination_key(&listener), None);
    }

    fn decision_features(suspicious: bool) -> PreferenceFeatures {
        let mut features = [0.0; crate::scorecard::PREFERENCE_FEATURE_COUNT];
        if suspicious {
            features[0] = 1.0;
            features[1] = 1.0;
            features[10] = 1.0;
        }
        features[15] = 1.0;
        features
    }

    fn write_decision(db: &Db, index: usize, suspicious: bool) {
        assert!(save_decision(
            db,
            &format!("app|host{index}"),
            "app",
            &format!("host{index}"),
            u8::from(suspicious),
            &decision_features(suspicious),
            TS + index as i64,
        ));
    }

    fn write_training_decisions(db: &Db) {
        for index in 0..15 {
            write_decision(db, index, true);
            write_decision(db, 100 + index, false);
        }
    }

    #[test]
    fn save_replace_load_and_delete_decisions() {
        let db = Db::open_in_memory().unwrap();
        write_decision(&db, 1, true);
        assert_eq!(row_count(&db, "score_feedback"), 1);
        assert!(save_decision(
            &db,
            "app|host1",
            "app",
            "host1",
            0,
            &decision_features(false),
            TS + 10,
        ));
        assert_eq!(row_count(&db, "score_feedback"), 1);
        assert_eq!(load_feedback(&db).get("app|host1"), Some(&0));
        let samples = load_feedback_samples(&db);
        assert_eq!(samples.len(), 1);
        assert_eq!(samples[0].label, 0);
        assert_eq!(samples[0].features[15], 1.0);
        assert!(delete_decision(&db, "app|host1"));
        assert_eq!(row_count(&db, "score_feedback"), 0);
        assert!(load_feedback_samples(&db).is_empty());
    }

    fn scoped_mark(
        scope: ScorecardMarkScope,
        key: &str,
        decision: u8,
        expires_at: Option<i64>,
    ) -> ScorecardMark {
        ScorecardMark {
            scope,
            key: key.to_string(),
            decision,
            expires_at,
            created_at: TS,
        }
    }

    #[test]
    fn resolve_feedback_uses_item_app_destination_precedence() {
        let app = scoped_mark(ScorecardMarkScope::App, "app", 0, None);
        let destination = scoped_mark(ScorecardMarkScope::Destination, "host", 0, None);
        assert_eq!(
            resolve_feedback(Some(1), Some(&app), Some(&destination), TS, None),
            Some(1)
        );
        assert_eq!(
            resolve_feedback(None, Some(&app), Some(&destination), TS, None),
            Some(0)
        );
        assert_eq!(
            resolve_feedback(None, None, Some(&destination), TS, None),
            Some(0)
        );

        let mut suspicious_app = app.clone();
        suspicious_app.decision = 1;
        assert_eq!(
            resolve_feedback(None, Some(&suspicious_app), Some(&destination), TS, None),
            Some(1)
        );
    }

    #[test]
    fn keyed_feedback_and_mark_loading_preserves_exact_timestamps() {
        let db = Db::open_in_memory().unwrap();
        write_decision(&db, 1, false);
        write_decision(&db, 2, true);
        let decisions = try_load_feedback_decisions_for_items(&db, ["app|host1"]).unwrap();
        assert_eq!(decisions.len(), 1);
        assert_eq!(
            decisions.get("app|host1"),
            Some(&ScorecardFeedbackDecision {
                label: 0,
                ts: TS + 1,
            })
        );

        assert!(save_mark(
            &db,
            ScorecardMarkScope::App,
            "keyed.app",
            0,
            ScorecardMarkExpiry::Never,
            TS + 20,
        ));
        assert!(save_mark(
            &db,
            ScorecardMarkScope::Destination,
            "keyed.example",
            0,
            ScorecardMarkExpiry::Never,
            TS + 30,
        ));
        let marks = try_load_marks_for_keys(&db, ["keyed.app"]).unwrap();
        assert_eq!(marks.len(), 1);
        assert_eq!(marks[0].scope, ScorecardMarkScope::App);
        assert_eq!(marks[0].key, "keyed.app");
        assert_eq!(marks[0].created_at, TS + 20);
    }

    #[test]
    fn scoped_mark_expiry_edge_is_inclusive_expired_at_exact_expiry_time() {
        let db = Db::open_in_memory().unwrap();
        assert!(save_mark(
            &db,
            ScorecardMarkScope::App,
            "app",
            0,
            ScorecardMarkExpiry::ThirtyDays,
            TS,
        ));
        let mark = load_marks(&db)
            .into_iter()
            .find(|mark| mark.scope == ScorecardMarkScope::App)
            .expect("saved app mark");
        let expires_at = mark.expires_at.expect("finite expiry");
        assert_eq!(expires_at, TS + 30 * 86_400);
        assert!(mark.is_active(expires_at - 1));
        assert!(!mark.is_active(expires_at));
        assert_eq!(
            resolve_feedback(None, Some(&mark), None, expires_at - 1, None),
            Some(0)
        );
        assert_eq!(
            resolve_feedback(None, Some(&mark), None, expires_at, None),
            None
        );

        maintain(&db, expires_at);
        assert_eq!(row_count(&db, "scorecard_marks"), 0);
    }

    #[test]
    fn resolve_feedback_excludes_scoped_looks_fine_only_when_s01_or_s02_is_active() {
        let fine = scoped_mark(ScorecardMarkScope::App, "app", 0, None);
        let mut suspicious = fine.clone();
        suspicious.decision = 1;
        assert_eq!(
            resolve_feedback(None, Some(&fine), None, TS, Some("S01")),
            None
        );
        assert_eq!(
            resolve_feedback(None, Some(&fine), None, TS, Some("S02")),
            None
        );
        assert_eq!(
            resolve_feedback(None, Some(&suspicious), None, TS, Some("S01")),
            Some(1)
        );
        assert_eq!(
            resolve_feedback(Some(0), Some(&fine), None, TS, Some("S01")),
            Some(0),
            "item-level looks-fine feedback keeps the existing R02 behavior"
        );

        let detailed = resolve_feedback_detailed(None, Some(&fine), None, TS, Some("S02"));
        assert_eq!(detailed.label, None);
        assert_eq!(detailed.blocked_security_factor, Some("S02"));
    }

    #[test]
    fn scoped_marks_save_load_replace_validate_and_remove() {
        let db = Db::open_in_memory().unwrap();
        assert!(save_mark(
            &db,
            ScorecardMarkScope::Destination,
            "example.com",
            0,
            ScorecardMarkExpiry::OneYear,
            TS,
        ));
        assert!(save_mark(
            &db,
            ScorecardMarkScope::Destination,
            "example.com",
            1,
            ScorecardMarkExpiry::Never,
            TS + 5,
        ));
        assert!(!save_mark(
            &db,
            ScorecardMarkScope::Destination,
            "bad\nkey",
            0,
            ScorecardMarkExpiry::Never,
            TS,
        ));
        assert!(!save_mark(
            &db,
            ScorecardMarkScope::Destination,
            "example.com",
            2,
            ScorecardMarkExpiry::Never,
            TS,
        ));
        let marks = load_marks(&db);
        assert_eq!(marks.len(), 1);
        assert_eq!(marks[0].decision, 1);
        assert_eq!(marks[0].expires_at, None);
        assert_eq!(marks[0].created_at, TS + 5);
        assert!(remove_mark(
            &db,
            ScorecardMarkScope::Destination,
            "example.com"
        ));
        assert!(load_marks(&db).is_empty());
    }

    #[test]
    fn clear_learned_and_reset_suggestions_remove_scoped_marks() {
        let db = Db::open_in_memory().unwrap();
        assert!(save_mark(
            &db,
            ScorecardMarkScope::App,
            "app",
            0,
            ScorecardMarkExpiry::Never,
            TS,
        ));
        write_decision(&db, 1, true);
        clear_learned(&db, ClearLearnedMode::PreserveFeedback);
        assert_eq!(row_count(&db, "scorecard_marks"), 0);
        assert_eq!(
            row_count(&db, "score_feedback"),
            1,
            "preserving item feedback does not preserve scoped marks"
        );

        assert!(save_mark(
            &db,
            ScorecardMarkScope::Destination,
            "host1",
            0,
            ScorecardMarkExpiry::Never,
            TS,
        ));
        reset_suggestions(&db);
        assert_eq!(row_count(&db, "scorecard_marks"), 0);
        assert_eq!(row_count(&db, "score_feedback"), 1);
    }

    #[test]
    fn scoped_marks_do_not_change_item_level_training_samples() {
        let db = Db::open_in_memory().unwrap();
        write_training_decisions(&db);
        let before = load_feedback_samples(&db);
        let before_fingerprint = preference_samples_fingerprint(&before);
        assert!(save_mark(
            &db,
            ScorecardMarkScope::App,
            "app",
            0,
            ScorecardMarkExpiry::Never,
            TS,
        ));
        assert!(save_mark(
            &db,
            ScorecardMarkScope::Destination,
            "host1",
            0,
            ScorecardMarkExpiry::Never,
            TS,
        ));
        let after = load_feedback_samples(&db);
        assert_eq!(after.len(), before.len());
        assert_eq!(preference_samples_fingerprint(&after), before_fingerprint);
        assert!(
            after
                .iter()
                .all(|sample| sample.item_key.starts_with("app|"))
        );
    }

    #[test]
    fn malformed_feedback_feature_json_is_ignored() {
        let db = Db::open_in_memory().unwrap();
        db.with_connection(|conn| {
            conn.execute(
                "INSERT INTO score_feedback (item_key,app_key,host_key,label,features,ts) VALUES (?1,?2,?3,?4,?5,?6)",
                params!["app|bad", "app", "bad", 1, "not json", TS],
            )
            .unwrap();
        });
        assert!(load_feedback_samples(&db).is_empty());
        assert_eq!(load_feedback(&db).get("app|bad"), Some(&1));
    }

    #[test]
    fn preference_model_trains_persists_and_reuses_deterministic_json() {
        let db = Db::open_in_memory().unwrap();
        write_training_decisions(&db);
        let first = load_or_train_preference_model(&db, 100);
        let PreferenceModelState::Ready(first_model) = first else {
            panic!("30 balanced decisions should train")
        };
        assert_eq!(first_model.n, 30);
        assert_eq!(first_model.trained_at, 100);
        let stored = db.get_setting(SETTING_MODEL, "");
        let parsed = PreferenceModel::from_json(&stored).expect("valid stored model JSON");
        assert_eq!(parsed, first_model);

        let second = load_or_train_preference_model(&db, 200);
        let PreferenceModelState::Ready(second_model) = second else {
            panic!("valid current stored model should be reused")
        };
        assert_eq!(second_model, first_model);
        assert_eq!(
            second_model.trained_at, 100,
            "unchanged decisions must not retrain"
        );
    }

    #[test]
    fn bad_stored_model_json_is_ignored_and_retrained() {
        let db = Db::open_in_memory().unwrap();
        write_training_decisions(&db);
        let PreferenceModelState::Ready(original) = load_or_train_preference_model(&db, 100) else {
            panic!("initial model")
        };
        db.set_setting(SETTING_MODEL, "bad json");
        let PreferenceModelState::Ready(retrained) = load_or_train_preference_model(&db, 200)
        else {
            panic!("bad stored JSON should retrain")
        };
        assert_eq!(retrained.trained_at, 200);
        assert_eq!(retrained.w, original.w);
        assert!(PreferenceModel::from_json(&db.get_setting(SETTING_MODEL, "")).is_some());
    }

    #[test]
    fn insufficient_decisions_do_not_persist_a_fake_model() {
        let db = Db::open_in_memory().unwrap();
        for index in 0..29 {
            write_decision(&db, index, index.is_multiple_of(2));
        }
        assert_eq!(
            load_or_train_preference_model(&db, 100),
            PreferenceModelState::Insufficient { decisions: 29 }
        );
        assert_eq!(db.get_setting(SETTING_MODEL, ""), "");
    }

    #[test]
    fn reset_suggestions_keeps_decisions_and_waits_for_decision_change() {
        let db = Db::open_in_memory().unwrap();
        write_training_decisions(&db);
        assert!(matches!(
            load_or_train_preference_model(&db, 100),
            PreferenceModelState::Ready(_)
        ));
        reset_suggestions(&db);
        assert_eq!(row_count(&db, "score_feedback"), 30);
        assert_eq!(db.get_setting(SETTING_MODEL, ""), "");
        assert_eq!(
            load_or_train_preference_model(&db, 200),
            PreferenceModelState::Reset { decisions: 30 }
        );
        write_decision(&db, 200, true);
        assert!(matches!(
            load_or_train_preference_model(&db, 300),
            PreferenceModelState::Ready(ref model) if model.n == 31
        ));
    }

    #[test]
    fn clear_learned_data_deletes_decisions_and_model_state() {
        let db = Db::open_in_memory().unwrap();
        write_training_decisions(&db);
        assert!(matches!(
            load_or_train_preference_model(&db, 100),
            PreferenceModelState::Ready(_)
        ));
        clear_learned(&db, ClearLearnedMode::IncludeFeedback);
        assert_eq!(row_count(&db, "score_feedback"), 0);
        assert_eq!(db.get_setting(SETTING_MODEL, ""), "");
        assert_eq!(db.get_setting(SETTING_MODEL_FINGERPRINT, ""), "");
        assert_eq!(db.get_setting(SETTING_MODEL_RESET_FINGERPRINT, ""), "");
    }
}
