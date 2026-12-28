use crate::models::{
    BlacklistEntry, Event, Favorite, HistoryExport, StoredConnectionActivity,
    StoredConnectionActivityGroup, StoredDeviceConnectionActivity, StoredHourlyTraffic,
    StoredTrafficSample,
};
use rusqlite::{Connection, OptionalExtension, params, params_from_iter};
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS dns_cache (ip TEXT PRIMARY KEY, host TEXT, ts INTEGER);
CREATE TABLE IF NOT EXISTS favorites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    note TEXT DEFAULT '',
    created INTEGER DEFAULT (strftime('%s','now')),
    UNIQUE(kind, value));
CREATE TABLE IF NOT EXISTS notify_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    enabled INTEGER DEFAULT 1,
    UNIQUE(kind, value));
CREATE TABLE IF NOT EXISTS services (
    port INTEGER NOT NULL,
    proto TEXT NOT NULL,
    name TEXT,
    descr TEXT DEFAULT '',
    category TEXT DEFAULT '',
    PRIMARY KEY (port, proto, name));
CREATE INDEX IF NOT EXISTS idx_services_port ON services(port);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER DEFAULT (strftime('%s','now')),
    kind TEXT,
    text TEXT);
CREATE TABLE IF NOT EXISTS blacklists (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    source TEXT DEFAULT 'user',
    enabled INTEGER DEFAULT 1,
    usage_count INTEGER DEFAULT 0,
    last_used INTEGER DEFAULT 0,
    created INTEGER DEFAULT (strftime('%s','now')),
    UNIQUE(kind, value, source));
CREATE TABLE IF NOT EXISTS traffic_samples (
    ts INTEGER PRIMARY KEY,
    rx REAL NOT NULL,
    tx REAL NOT NULL);
CREATE INDEX IF NOT EXISTS idx_traffic_ts ON traffic_samples(ts);
CREATE TABLE IF NOT EXISTS traffic_hourly (
    hour INTEGER PRIMARY KEY,
    rx_bytes REAL DEFAULT 0,
    tx_bytes REAL DEFAULT 0,
    samples INTEGER DEFAULT 0,
    peak_rx REAL DEFAULT 0,
    peak_tx REAL DEFAULT 0);
CREATE TABLE IF NOT EXISTS connection_activity (
    key TEXT PRIMARY KEY,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    app TEXT, exe TEXT, pid INTEGER, proto TEXT,
    local_ip TEXT, local_port INTEGER,
    remote_ip TEXT, remote_port INTEGER, remote_host TEXT,
    state TEXT, is_local INTEGER, service TEXT, service_category TEXT);
CREATE INDEX IF NOT EXISTS idx_connection_activity_seen ON connection_activity(last_seen);
CREATE INDEX IF NOT EXISTS idx_connection_activity_remote_seen ON connection_activity(remote_ip,last_seen);
CREATE TABLE IF NOT EXISTS flows (
    ts INTEGER NOT NULL,
    app TEXT NOT NULL,
    host TEXT NOT NULL,
    rx INTEGER DEFAULT 0,
    tx INTEGER DEFAULT 0,
    PRIMARY KEY(ts, app, host));
CREATE TABLE IF NOT EXISTS behaviour_daily (
    day         INTEGER NOT NULL,
    app_key     TEXT    NOT NULL,
    host_key    TEXT    NOT NULL,
    remote_port INTEGER NOT NULL,
    proto       TEXT    NOT NULL,
    country     TEXT    NOT NULL DEFAULT '',
    asn_org     TEXT    NOT NULL DEFAULT '',
    conn_count  INTEGER NOT NULL DEFAULT 0,
    first_ts    INTEGER NOT NULL,
    last_ts     INTEGER NOT NULL,
    rx_bytes    INTEGER,
    tx_bytes    INTEGER,
    PRIMARY KEY (day, app_key, host_key, remote_port, proto));
CREATE INDEX IF NOT EXISTS idx_behaviour_app ON behaviour_daily(app_key, day);
CREATE TABLE IF NOT EXISTS behaviour_app_hour (
    app_key TEXT NOT NULL,
    hour    INTEGER NOT NULL,
    count   REAL    NOT NULL DEFAULT 0,
    PRIMARY KEY (app_key, hour));
CREATE TABLE IF NOT EXISTS behaviour_starts (
    app_key  TEXT NOT NULL,
    host_key TEXT NOT NULL,
    starts   TEXT NOT NULL,
    PRIMARY KEY (app_key, host_key));
CREATE TABLE IF NOT EXISTS score_feedback (
    item_key TEXT PRIMARY KEY,
    app_key  TEXT NOT NULL,
    host_key TEXT NOT NULL,
    label    INTEGER NOT NULL,
    features TEXT NOT NULL,
    ts       INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS scorecard_marks (
    scope      TEXT NOT NULL,
    key        TEXT NOT NULL,
    decision   INTEGER NOT NULL,
    expires_at INTEGER,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (scope, key));
CREATE TABLE IF NOT EXISTS scorecard_history (
    item_key TEXT NOT NULL,
    day      INTEGER NOT NULL,
    score    INTEGER NOT NULL,
    band     INTEGER NOT NULL,
    PRIMARY KEY (item_key, day));
CREATE TABLE IF NOT EXISTS flow_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    exporter TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    src_port INTEGER DEFAULT 0,
    dst_ip TEXT NOT NULL,
    dst_port INTEGER DEFAULT 0,
    proto TEXT NOT NULL,
    bytes INTEGER DEFAULT 0,
    packets INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_flow_records_ts ON flow_records(ts);
CREATE TABLE IF NOT EXISTS assistant_dismissals (
    finding_key TEXT PRIMARY KEY,
    scope TEXT NOT NULL CHECK(scope IN ('once','thirty_days','always_for_item')),
    until INTEGER);
CREATE TABLE IF NOT EXISTS assistant_app_mutes (
    app_key TEXT PRIMARY KEY,
    display TEXT NOT NULL,
    created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS assistant_baseline_apps (
    app_key TEXT PRIMARY KEY,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    total_connections INTEGER NOT NULL DEFAULT 0,
    exe_path TEXT NOT NULL DEFAULT '',
    file_size INTEGER,
    file_modified_ns INTEGER,
    file_observed INTEGER,
    file_change_conn_key TEXT NOT NULL DEFAULT '',
    file_change_item_key TEXT NOT NULL DEFAULT '',
    file_change_previous_size INTEGER,
    file_change_previous_modified_ns INTEGER,
    file_change_detected INTEGER);
CREATE INDEX IF NOT EXISTS idx_assistant_baseline_apps_seen ON assistant_baseline_apps(last_seen);
CREATE TABLE IF NOT EXISTS assistant_baseline_destinations (
    app_key TEXT NOT NULL,
    destination TEXT NOT NULL,
    count INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    PRIMARY KEY(app_key, destination));
CREATE INDEX IF NOT EXISTS idx_assistant_baseline_destinations_seen ON assistant_baseline_destinations(last_seen);
CREATE TABLE IF NOT EXISTS assistant_baseline_hourly (
    app_key TEXT NOT NULL,
    hour INTEGER NOT NULL,
    rx_bytes INTEGER NOT NULL DEFAULT 0,
    tx_bytes INTEGER NOT NULL DEFAULT 0,
    conn_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(app_key, hour));
CREATE INDEX IF NOT EXISTS idx_assistant_baseline_hourly_hour ON assistant_baseline_hourly(hour);
CREATE TABLE IF NOT EXISTS assistant_cache (
    cache_key TEXT PRIMARY KEY,
    text TEXT NOT NULL,
    created INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_assistant_cache_created ON assistant_cache(created);
CREATE TABLE IF NOT EXISTS assistant_feedback (
    finding_key TEXT PRIMARY KEY,
    vote TEXT NOT NULL CHECK(vote IN ('up','down')),
    created INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_assistant_feedback_created ON assistant_feedback(created);
CREATE TABLE IF NOT EXISTS assistant_coverage (
    finding_kind TEXT PRIMARY KEY,
    count INTEGER NOT NULL,
    last_seen INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS assistant_finding_state (
    finding_key TEXT PRIMARY KEY,
    first_seen_ms INTEGER NOT NULL,
    last_seen_ms INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS assistant_status_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_ms INTEGER NOT NULL,
    source TEXT NOT NULL,
    subject TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL,
    reason_code TEXT NOT NULL,
    detail_int INTEGER);
CREATE INDEX IF NOT EXISTS idx_assistant_status_history_source_ts ON assistant_status_history(source,ts_ms);
CREATE TABLE IF NOT EXISTS assistant_app_seen (
    app_key TEXT PRIMARY KEY,
    first_seen_ms INTEGER NOT NULL,
    last_seen_ms INTEGER NOT NULL,
    days_seen INTEGER NOT NULL,
    exe_mtime_ms INTEGER);
CREATE INDEX IF NOT EXISTS idx_assistant_app_seen_last_seen ON assistant_app_seen(last_seen_ms);
CREATE TABLE IF NOT EXISTS assistant_app_port (
    app_key TEXT NOT NULL,
    proto TEXT NOT NULL,
    port INTEGER NOT NULL,
    first_seen_ms INTEGER NOT NULL,
    last_seen_ms INTEGER NOT NULL,
    count INTEGER NOT NULL,
    PRIMARY KEY(app_key,proto,port));
CREATE INDEX IF NOT EXISTS idx_assistant_app_port_last_seen ON assistant_app_port(last_seen_ms);
CREATE TABLE IF NOT EXISTS assistant_country_seen (
    country TEXT PRIMARY KEY,
    first_seen_ms INTEGER NOT NULL,
    last_seen_ms INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_assistant_country_seen_last_seen ON assistant_country_seen(last_seen_ms);
CREATE TABLE IF NOT EXISTS assistant_device_history (
    mac TEXT PRIMARY KEY,
    first_ip TEXT NOT NULL,
    last_ip TEXT NOT NULL,
    last_ports TEXT NOT NULL,
    first_seen_ms INTEGER NOT NULL,
    last_seen_ms INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_assistant_device_history_last_seen ON assistant_device_history(last_seen_ms);
CREATE TABLE IF NOT EXISTS assistant_domain_daily (
    day INTEGER NOT NULL,
    domain TEXT NOT NULL,
    total INTEGER NOT NULL DEFAULT 0 CHECK(total >= 0),
    blocked INTEGER NOT NULL DEFAULT 0 CHECK(blocked >= 0),
    listed INTEGER NOT NULL DEFAULT 0 CHECK(listed >= 0),
    PRIMARY KEY(day,domain));
CREATE INDEX IF NOT EXISTS idx_assistant_domain_daily_domain_day ON assistant_domain_daily(domain,day);
CREATE TABLE IF NOT EXISTS assistant_threat_daily (
    day INTEGER NOT NULL,
    direction TEXT NOT NULL CHECK(direction IN ('out','in')),
    kind TEXT NOT NULL CHECK(kind IN ('ip','domain')),
    list_name TEXT NOT NULL,
    subject TEXT NOT NULL,
    target TEXT NOT NULL,
    count INTEGER NOT NULL DEFAULT 0 CHECK(count >= 0),
    PRIMARY KEY(day,direction,kind,list_name,subject,target));
CREATE INDEX IF NOT EXISTS idx_assistant_threat_daily_target_day ON assistant_threat_daily(target,day);
CREATE INDEX IF NOT EXISTS idx_assistant_threat_daily_direction_day ON assistant_threat_daily(direction,day);
"#;

pub struct Db {
    conn: Mutex<Connection>,
    pub(crate) assistant_status_history: crate::assistant::status_history::StatusHistoryMemory,
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub const BLACKLIST_SCAN_BATCH_ROWS: usize = 8192;

/// Settings whose values are inputs to daemon threat/DNS-bypass policy
/// synchronization. Last-sync bookkeeping is deliberately excluded: writing it
/// is a result of synchronization, not a new user/policy input, and signalling
/// it would create a redundant immediate worker wake cycle.
fn firewall_policy_setting_key(key: &str) -> bool {
    matches!(
        key,
        "threat_firewall_enabled"
            | "threat_forward_exceptions"
            | "blacklist_revision"
            | "dns_bypass_enabled"
            | "dns_bypass_block_doh"
            | "dns_bypass_exceptions"
    )
}

fn apply_additive_migrations(conn: &Connection) {
    let _ = conn.execute(
        "ALTER TABLE blacklists ADD COLUMN usage_count INTEGER DEFAULT 0",
        [],
    );
    let _ = conn.execute(
        "ALTER TABLE blacklists ADD COLUMN last_used INTEGER DEFAULT 0",
        [],
    );
    for migration in [
        "ALTER TABLE assistant_baseline_apps ADD COLUMN file_change_conn_key TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE assistant_baseline_apps ADD COLUMN file_change_item_key TEXT NOT NULL DEFAULT ''",
        "ALTER TABLE assistant_baseline_apps ADD COLUMN file_change_previous_size INTEGER",
        "ALTER TABLE assistant_baseline_apps ADD COLUMN file_change_previous_modified_ns INTEGER",
        "ALTER TABLE assistant_baseline_apps ADD COLUMN file_change_detected INTEGER",
    ] {
        let _ = conn.execute(migration, []);
    }
}

pub(crate) fn analyze_tables_after_clear(
    conn: &Connection,
    tables: &[&str],
) -> rusqlite::Result<()> {
    let statistics_exist = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='sqlite_stat1'",
            [],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    if !statistics_exist {
        return Ok(());
    }
    for table in tables {
        conn.execute_batch(&format!("ANALYZE \"{}\"", table.replace('"', "\"\"")))?;
    }
    Ok(())
}

impl Db {
    pub fn open() -> rusqlite::Result<Self> {
        let path = db_path();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "cache_size", -512)?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.execute_batch(SCHEMA)?;
        apply_additive_migrations(&conn);
        Ok(Self {
            conn: Mutex::new(conn),
            assistant_status_history:
                crate::assistant::status_history::StatusHistoryMemory::default(),
        })
    }

    pub fn open_in_memory() -> rusqlite::Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self {
            conn: Mutex::new(conn),
            assistant_status_history:
                crate::assistant::status_history::StatusHistoryMemory::default(),
        })
    }

    #[cfg(test)]
    pub(crate) fn open_at_path_for_test(path: &std::path::Path) -> rusqlite::Result<Self> {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(SCHEMA)?;
        apply_additive_migrations(&conn);
        Ok(Self {
            conn: Mutex::new(conn),
            assistant_status_history:
                crate::assistant::status_history::StatusHistoryMemory::default(),
        })
    }

    pub fn optimize_startup(&self) -> rusqlite::Result<()> {
        self.with_connection(|conn| conn.execute_batch("PRAGMA optimize=0x10002"))
    }

    pub fn optimize_periodic(&self) -> rusqlite::Result<()> {
        self.with_connection(|conn| conn.execute_batch("PRAGMA optimize"))
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().expect("database mutex poisoned")
    }

    pub(crate) fn with_connection<T>(&self, operation: impl FnOnce(&mut Connection) -> T) -> T {
        let mut conn = self.lock();
        operation(&mut conn)
    }

    pub fn get_setting(&self, key: &str, default: &str) -> String {
        self.lock()
            .query_row(
                "SELECT value FROM settings WHERE key=?1",
                params![key],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten()
            .unwrap_or_else(|| default.to_string())
    }

    pub fn set_setting(&self, key: &str, value: &str) {
        let written = self
            .lock()
            .execute(
                "INSERT OR REPLACE INTO settings VALUES (?1,?2)",
                params![key, value],
            )
            .is_ok();
        if written && firewall_policy_setting_key(key) {
            crate::notify_firewall_state_changed();
        }
    }

    pub fn dns_get_record(&self, ip: &str) -> Option<(String, i64)> {
        self.lock()
            .query_row(
                "SELECT host, ts FROM dns_cache WHERE ip=?1",
                params![ip],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
            )
            .optional()
            .ok()
            .flatten()
    }

    pub fn dns_put(&self, ip: &str, host: &str) {
        let conn = self.lock();
        let _ = conn.execute(
            "INSERT OR REPLACE INTO dns_cache (ip,host,ts) VALUES (?1,?2,?3)",
            params![ip, host, now()],
        );
        let _ = conn.execute(
            "DELETE FROM dns_cache WHERE ip IN (SELECT ip FROM dns_cache ORDER BY ts DESC LIMIT -1 OFFSET 5000)",
            [],
        );
    }

    pub fn service(&self, port: u16, proto: &str) -> Option<(String, String)> {
        self.lock()
            .query_row(
                "SELECT name, category FROM services WHERE port=?1 AND proto=?2 LIMIT 1",
                params![port as i64, proto],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            )
            .optional()
            .ok()
            .flatten()
    }

    pub fn services_count(&self) -> i64 {
        self.lock()
            .query_row("SELECT COUNT(*) FROM services", [], |r| r.get(0))
            .unwrap_or(0)
    }

    pub fn seed_services(&self) -> rusqlite::Result<()> {
        if self.services_count() > 0 {
            return Ok(());
        }
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT OR IGNORE INTO services (port,proto,name,descr,category) VALUES (?1,?2,?3,?4,?5)",
            )?;
            for line in include_str!("../assets/services.tsv").lines() {
                let parts: Vec<&str> = line.split('\t').collect();
                if parts.len() >= 5
                    && let Ok(port) = parts[0].parse::<u16>()
                {
                    let _ = stmt.execute(params![port, parts[1], parts[2], parts[3], parts[4]]);
                }
            }
            for row in crate::services::MALWARE_PORTS {
                let _ = stmt.execute(params![row.0, row.1, row.2, row.3, row.4]);
            }
        }
        tx.commit()
    }

    pub fn favorites(&self) -> Vec<Favorite> {
        let conn = self.lock();
        let mut stmt =
            match conn.prepare("SELECT id,kind,value,note FROM favorites ORDER BY kind,value") {
                Ok(s) => s,
                Err(_) => return Vec::new(),
            };
        stmt.query_map([], |r| {
            Ok(Favorite {
                id: r.get(0)?,
                kind: r.get(1)?,
                value: r.get(2)?,
                note: r.get(3)?,
            })
        })
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default()
    }

    pub fn add_favorite(&self, kind: &str, value: &str, note: &str) {
        if value.trim().is_empty() || value == "-" {
            return;
        }
        let _ = self.lock().execute(
            "INSERT OR IGNORE INTO favorites (kind,value,note) VALUES (?1,?2,?3)",
            params![kind, value, note],
        );
    }

    pub fn delete_favorite(&self, id: i64) {
        let _ = self
            .lock()
            .execute("DELETE FROM favorites WHERE id=?1", params![id]);
    }

    pub fn blacklists(&self) -> Vec<BlacklistEntry> {
        let conn = self.lock();
        let mut stmt = match conn.prepare("SELECT id,kind,value,source,enabled,usage_count,last_used FROM blacklists ORDER BY kind,value") {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        stmt.query_map([], |r| {
            Ok(BlacklistEntry {
                id: r.get(0)?,
                kind: r.get(1)?,
                value: r.get(2)?,
                source: r.get(3)?,
                enabled: r.get::<_, i64>(4)? != 0,
                usage_count: r.get(5)?,
                last_used: r.get(6)?,
            })
        })
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default()
    }

    pub fn blacklists_after_id(&self, after_id: i64, limit: usize) -> Vec<BlacklistEntry> {
        let conn = self.lock();
        let mut stmt = match conn.prepare(
            "SELECT id,kind,value,source,enabled,usage_count,last_used
             FROM blacklists WHERE id>?1 ORDER BY id LIMIT ?2",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        stmt.query_map(params![after_id, limit as i64], |r| {
            Ok(BlacklistEntry {
                id: r.get(0)?,
                kind: r.get(1)?,
                value: r.get(2)?,
                source: r.get(3)?,
                enabled: r.get::<_, i64>(4)? != 0,
                usage_count: r.get(5)?,
                last_used: r.get(6)?,
            })
        })
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default()
    }

    fn bump_blacklist_revision_tx(conn: &rusqlite::Connection) {
        let current = conn
            .query_row(
                "SELECT value FROM settings WHERE key='blacklist_revision'",
                [],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .ok()
            .flatten()
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0);
        let _ = conn.execute(
            "INSERT OR REPLACE INTO settings VALUES ('blacklist_revision', ?1)",
            params![(current + 1).to_string()],
        );
    }

    /// Read the revision and enabled threat indicators while holding the
    /// database mutex, so an enforcement synchronization pass does not mix rows
    /// from different feed updates. Numeric and domain rows use independent
    /// bounded queries so one large category cannot starve the other.
    pub fn enabled_threat_firewall_snapshot(
        &self,
    ) -> (u64, usize, Vec<(String, String)>, Vec<String>) {
        let conn = self.lock();
        let revision = conn
            .query_row(
                "SELECT value FROM settings WHERE key='blacklist_revision'",
                [],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .ok()
            .flatten()
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0);
        let domain_count = conn
            .query_row(
                "SELECT COUNT(*) FROM blacklists WHERE enabled!=0 AND kind='domain'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap_or(0)
            .max(0) as usize;
        let mut stmt = match conn.prepare(
            "SELECT kind,value FROM blacklists
             WHERE enabled!=0 AND kind IN ('ip','cidr','ipport') ORDER BY id LIMIT ?1",
        ) {
            Ok(stmt) => stmt,
            Err(_) => return (revision, domain_count, Vec::new(), Vec::new()),
        };
        let rows = stmt
            .query_map(
                params![(snm_core::MAX_THREAT_FIREWALL_INDICATORS + 1) as u32],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .map(|rows| rows.flatten().collect())
            .unwrap_or_default();
        let mut domain_stmt = match conn.prepare(
            "SELECT value FROM blacklists
             WHERE enabled!=0 AND kind='domain' ORDER BY id LIMIT ?1",
        ) {
            Ok(stmt) => stmt,
            Err(_) => return (revision, domain_count, rows, Vec::new()),
        };
        let domains = domain_stmt
            .query_map(
                params![(snm_core::MAX_THREAT_FIREWALL_DOMAINS + 1) as u32],
                |row| row.get::<_, String>(0),
            )
            .map(|rows| rows.flatten().collect())
            .unwrap_or_default();
        (revision, domain_count, rows, domains)
    }

    pub fn blacklist_revision(&self) -> u64 {
        self.get_setting("blacklist_revision", "0")
            .parse()
            .unwrap_or(0)
    }

    pub fn touch_blacklist_revision(&self) {
        let conn = self.lock();
        Self::bump_blacklist_revision_tx(&conn);
        drop(conn);
        crate::notify_firewall_state_changed();
    }

    pub fn add_blacklist_entries<K, V>(&self, entries: &[(K, V)], source: &str) -> usize
    where
        K: AsRef<str>,
        V: AsRef<str>,
    {
        self.add_blacklist_entries_inner(entries, source, true)
    }

    pub fn add_blacklist_entries_deferred_revision<K, V>(
        &self,
        entries: &[(K, V)],
        source: &str,
    ) -> usize
    where
        K: AsRef<str>,
        V: AsRef<str>,
    {
        self.add_blacklist_entries_inner(entries, source, false)
    }

    fn add_blacklist_entries_inner<K, V>(
        &self,
        entries: &[(K, V)],
        source: &str,
        bump_revision: bool,
    ) -> usize
    where
        K: AsRef<str>,
        V: AsRef<str>,
    {
        const VALUES_ROWS_PER_STATEMENT: usize = 500;

        fn insert_sql(row_count: usize) -> String {
            let mut sql = String::from(
                "INSERT OR IGNORE INTO blacklists (kind,value,source,enabled) VALUES ",
            );
            for row in 0..row_count {
                if row > 0 {
                    sql.push(',');
                }
                sql.push_str("(?,?,?,1)");
            }
            sql
        }

        fn execute_chunk<K, V>(
            stmt: &mut rusqlite::Statement<'_>,
            entries: &[(K, V)],
            source: &str,
        ) -> usize
        where
            K: AsRef<str>,
            V: AsRef<str>,
        {
            let mut values = Vec::with_capacity(entries.len() * 3);
            for (kind, value) in entries {
                values.extend([kind.as_ref(), value.as_ref(), source]);
            }
            stmt.execute(params_from_iter(values)).unwrap_or(0)
        }

        if entries.is_empty() {
            return 0;
        }
        let mut conn = self.lock();
        let Ok(tx) = conn.transaction() else { return 0 };
        let mut added = 0usize;
        let full_sql = insert_sql(VALUES_ROWS_PER_STATEMENT);
        let mut full_stmt = match tx.prepare(&full_sql) {
            Ok(stmt) => stmt,
            Err(_) => return 0,
        };
        for chunk in entries.chunks(VALUES_ROWS_PER_STATEMENT) {
            if chunk.len() == VALUES_ROWS_PER_STATEMENT {
                added += execute_chunk(&mut full_stmt, chunk, source);
            } else {
                let remainder_sql = insert_sql(chunk.len());
                let mut remainder_stmt = match tx.prepare(&remainder_sql) {
                    Ok(stmt) => stmt,
                    Err(_) => return 0,
                };
                added += execute_chunk(&mut remainder_stmt, chunk, source);
            }
        }
        drop(full_stmt);
        if added > 0 && bump_revision {
            Self::bump_blacklist_revision_tx(&tx);
        }
        let committed = tx.commit().is_ok();
        if committed && added > 0 && bump_revision {
            crate::notify_firewall_state_changed();
        }
        added
    }

    pub fn delete_blacklist(&self, id: i64) {
        let conn = self.lock();
        let _ = conn.execute("DELETE FROM blacklists WHERE id=?1", params![id]);
        Self::bump_blacklist_revision_tx(&conn);
        drop(conn);
        crate::notify_firewall_state_changed();
    }

    pub fn set_blacklist_enabled(&self, id: i64, enabled: bool) {
        let conn = self.lock();
        let _ = conn.execute(
            "UPDATE blacklists SET enabled=?2 WHERE id=?1",
            params![id, if enabled { 1 } else { 0 }],
        );
        Self::bump_blacklist_revision_tx(&conn);
        drop(conn);
        crate::notify_firewall_state_changed();
    }

    pub fn record_blacklist_use(&self, id: i64) {
        let _ = self.lock().execute(
            "UPDATE blacklists SET usage_count=usage_count+1,last_used=?2 WHERE id=?1",
            params![id, now()],
        );
    }

    /// Batched kernel-attributed threat-hit deltas: each tuple is a row id,
    /// the number of newly observed blocked packets, and the newest
    /// observation time in unix seconds. One transaction for the whole batch
    /// keeps feed-refresh attribution from amplifying database writes.
    pub fn record_blacklist_indicator_uses(&self, uses: &[(i64, u64, i64)]) {
        if uses.is_empty() {
            return;
        }
        let mut conn = self.lock();
        let Ok(tx) = conn.transaction() else {
            return;
        };
        {
            let mut stmt = match tx.prepare(
                "UPDATE blacklists SET usage_count=usage_count+?2,last_used=MAX(last_used,?3) WHERE id=?1",
            ) {
                Ok(stmt) => stmt,
                Err(_) => return,
            };
            for (id, delta, last_used) in uses {
                let _ = stmt.execute(params![id, *delta as i64, last_used]);
            }
        }
        let _ = tx.commit();
    }

    pub fn blacklist_url_sources(&self) -> Vec<String> {
        let conn = self.lock();
        let mut stmt = match conn.prepare(
            "SELECT DISTINCT source FROM blacklists WHERE source LIKE 'http%' ORDER BY source",
        ) {
            Ok(stmt) => stmt,
            Err(_) => return Vec::new(),
        };
        stmt.query_map([], |row| row.get::<_, String>(0))
            .map(|rows| rows.flatten().collect())
            .unwrap_or_default()
    }

    pub fn replace_blacklist_source<I, K, V>(&self, entries: I, source: &str) -> usize
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        const VALUES_ROWS_PER_STATEMENT: usize = 500;

        fn insert_sql(row_count: usize) -> String {
            let mut sql = String::from("INSERT OR IGNORE INTO temp_blacklist_refresh VALUES ");
            for row in 0..row_count {
                if row > 0 {
                    sql.push(',');
                }
                sql.push_str("(?,?)");
            }
            sql
        }

        fn execute_chunk<K, V>(stmt: &mut rusqlite::Statement<'_>, entries: &[(K, V)]) -> bool
        where
            K: AsRef<str>,
            V: AsRef<str>,
        {
            let mut values = Vec::with_capacity(entries.len() * 2);
            for (kind, value) in entries {
                values.extend([kind.as_ref(), value.as_ref()]);
            }
            stmt.execute(params_from_iter(values)).is_ok()
        }

        let mut conn = self.lock();
        let Ok(tx) = conn.transaction() else { return 0 };
        if tx
            .execute_batch(
                "DROP TABLE IF EXISTS temp_blacklist_refresh;
                 CREATE TEMP TABLE temp_blacklist_refresh (
                     kind TEXT NOT NULL,
                     value TEXT NOT NULL,
                     PRIMARY KEY(kind, value)
                 )",
            )
            .is_err()
        {
            return 0;
        }
        let full_sql = insert_sql(VALUES_ROWS_PER_STATEMENT);
        let mut full_stmt = match tx.prepare(&full_sql) {
            Ok(stmt) => stmt,
            Err(_) => return 0,
        };
        let mut batch = Vec::with_capacity(VALUES_ROWS_PER_STATEMENT);
        for entry in entries {
            batch.push(entry);
            if batch.len() == VALUES_ROWS_PER_STATEMENT {
                if !execute_chunk(&mut full_stmt, &batch) {
                    return 0;
                }
                batch.clear();
            }
        }
        if !batch.is_empty() {
            let remainder_sql = insert_sql(batch.len());
            let mut remainder_stmt = match tx.prepare(&remainder_sql) {
                Ok(stmt) => stmt,
                Err(_) => return 0,
            };
            if !execute_chunk(&mut remainder_stmt, &batch) {
                return 0;
            }
        }
        drop(batch);
        drop(full_stmt);
        let wanted = tx
            .query_row("SELECT COUNT(*) FROM temp_blacklist_refresh", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap_or(0);
        let inserted = match tx.execute(
            "INSERT OR IGNORE INTO blacklists (kind,value,source,enabled)
             SELECT kind,value,?1,1 FROM temp_blacklist_refresh ORDER BY rowid",
            params![source],
        ) {
            Ok(count) => count,
            Err(_) => return 0,
        };
        let reenabled = match tx.execute(
            "UPDATE blacklists SET enabled=1
             WHERE source=?1 AND enabled=0 AND EXISTS (
                 SELECT 1 FROM temp_blacklist_refresh refresh
                 WHERE refresh.kind=blacklists.kind AND refresh.value=blacklists.value
             )",
            params![source],
        ) {
            Ok(count) => count,
            Err(_) => return 0,
        };
        let deleted = match tx.execute(
            "DELETE FROM blacklists
             WHERE source=?1 AND NOT EXISTS (
                 SELECT 1 FROM temp_blacklist_refresh refresh
                 WHERE refresh.kind=blacklists.kind AND refresh.value=blacklists.value
             )",
            params![source],
        ) {
            Ok(count) => count,
            Err(_) => return 0,
        };
        let _ = tx.execute("DROP TABLE temp_blacklist_refresh", []);
        if inserted + reenabled + deleted > 0 {
            Self::bump_blacklist_revision_tx(&tx);
        }
        let committed = tx.commit().is_ok();
        if committed && inserted + reenabled + deleted > 0 {
            crate::notify_firewall_state_changed();
        }
        usize::try_from(wanted).unwrap_or(usize::MAX)
    }

    pub fn record_traffic_sample(&self, ts: i64, rx: f64, tx: f64, retention_secs: i64) {
        let conn = self.lock();
        let _ = conn.execute(
            "INSERT OR REPLACE INTO traffic_samples (ts,rx,tx) VALUES (?1,?2,?3)",
            params![ts, rx, tx],
        );
        let hour = (ts / 3600) * 3600;
        let _ = conn.execute(
            "INSERT INTO traffic_hourly (hour,rx_bytes,tx_bytes,samples,peak_rx,peak_tx) VALUES (?1,?2,?3,1,?4,?5)
             ON CONFLICT(hour) DO UPDATE SET
               rx_bytes=rx_bytes+excluded.rx_bytes,
               tx_bytes=tx_bytes+excluded.tx_bytes,
               samples=samples+1,
               peak_rx=MAX(peak_rx,excluded.peak_rx),
               peak_tx=MAX(peak_tx,excluded.peak_tx)",
            params![hour, rx * 5.0, tx * 5.0, rx, tx],
        );
        let cutoff = ts.saturating_sub(retention_secs);
        let _ = conn.execute("DELETE FROM traffic_samples WHERE ts < ?1", params![cutoff]);
        let hourly_cutoff = ts.saturating_sub(400 * 24 * 60 * 60);
        let _ = conn.execute(
            "DELETE FROM traffic_hourly WHERE hour < ?1",
            params![hourly_cutoff],
        );
    }

    pub fn traffic_samples_since(&self, cutoff: i64) -> Vec<StoredTrafficSample> {
        let conn = self.lock();
        let mut stmt =
            match conn.prepare("SELECT ts,rx,tx FROM traffic_samples WHERE ts >= ?1 ORDER BY ts") {
                Ok(stmt) => stmt,
                Err(_) => return Vec::new(),
            };
        stmt.query_map(params![cutoff], |row| {
            Ok(StoredTrafficSample {
                ts: row.get(0)?,
                rx: row.get(1)?,
                tx: row.get(2)?,
            })
        })
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default()
    }

    pub fn traffic_hourly_since(&self, cutoff: i64) -> Vec<StoredHourlyTraffic> {
        let conn = self.lock();
        let mut stmt = match conn.prepare("SELECT hour,rx_bytes,tx_bytes,samples,peak_rx,peak_tx FROM traffic_hourly WHERE hour >= ?1 ORDER BY hour") {
            Ok(stmt) => stmt,
            Err(_) => return Vec::new(),
        };
        stmt.query_map(params![cutoff], |row| {
            Ok(StoredHourlyTraffic {
                hour: row.get(0)?,
                rx_bytes: row.get(1)?,
                tx_bytes: row.get(2)?,
                samples: row.get(3)?,
                peak_rx: row.get(4)?,
                peak_tx: row.get(5)?,
            })
        })
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default()
    }

    pub fn traffic_hourly_summary(&self) -> (usize, f64, f64, i64) {
        let conn = self.lock();
        conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(rx_bytes),0), COALESCE(SUM(tx_bytes),0), COALESCE(MIN(hour),0) FROM traffic_hourly",
            [],
            |row| Ok((row.get::<_, i64>(0)? as usize, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap_or((0, 0.0, 0.0, 0))
    }

    pub fn record_connection_activity(
        &self,
        connections: &[crate::models::Connection],
        ts: i64,
        retention_secs: i64,
    ) {
        let mut conn = self.lock();
        let Ok(tx) = conn.transaction() else { return };
        for item in connections {
            let _ = tx.execute(
                "INSERT INTO connection_activity (key,first_seen,last_seen,app,exe,pid,proto,local_ip,local_port,remote_ip,remote_port,remote_host,state,is_local,service,service_category)
                 VALUES (?1,?2,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)
                 ON CONFLICT(key) DO UPDATE SET last_seen=excluded.last_seen,app=excluded.app,exe=excluded.exe,pid=excluded.pid,proto=excluded.proto,local_ip=excluded.local_ip,local_port=excluded.local_port,remote_ip=excluded.remote_ip,remote_port=excluded.remote_port,remote_host=excluded.remote_host,state=excluded.state,is_local=excluded.is_local,service=excluded.service,service_category=excluded.service_category",
                params![
                    item.key,
                    ts,
                    item.app,
                    item.exe,
                    item.pid as i64,
                    item.proto,
                    item.local_ip,
                    item.local_port as i64,
                    item.remote_ip,
                    item.remote_port as i64,
                    item.remote_host,
                    item.state,
                    if item.is_local { 1 } else { 0 },
                    item.service,
                    item.service_category
                ],
            );
        }
        let cutoff = ts.saturating_sub(retention_secs);
        let _ = tx.execute(
            "DELETE FROM connection_activity WHERE last_seen < ?1",
            params![cutoff],
        );
        let _ = tx.commit();
    }

    pub fn connection_activity_app_groups(
        &self,
    ) -> Vec<crate::catalog_report::CatalogActivityGroup> {
        let conn = self.lock();
        let mut stmt = match conn.prepare(
            "SELECT app,exe,COUNT(*),MAX(last_seen) FROM connection_activity GROUP BY app,exe",
        ) {
            Ok(stmt) => stmt,
            Err(_) => return Vec::new(),
        };
        stmt.query_map([], |row| {
            Ok(crate::catalog_report::CatalogActivityGroup {
                app_name: row.get::<_, Option<String>>(0)?.unwrap_or_default(),
                executable_path: row.get::<_, Option<String>>(1)?.unwrap_or_default(),
                connection_count: row.get::<_, i64>(2)?.max(0) as u64,
                last_seen: row.get(3)?,
            })
        })
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default()
    }

    pub fn connection_activity_since(&self, cutoff: i64) -> Vec<StoredConnectionActivity> {
        let conn = self.lock();
        let mut stmt = match conn.prepare("SELECT key,first_seen,last_seen,app,exe,pid,proto,local_ip,local_port,remote_ip,remote_port,remote_host,state,is_local,service,service_category FROM connection_activity WHERE last_seen >= ?1") {
            Ok(stmt) => stmt,
            Err(_) => return Vec::new(),
        };
        stmt.query_map(params![cutoff], |row| {
            let conn = crate::models::Connection {
                key: row.get(0)?,
                app: row.get::<_, String>(3)?,
                exe: row.get::<_, String>(4)?,
                pid: row.get::<_, i64>(5)? as u32,
                proto: row.get::<_, String>(6)?,
                local_ip: row.get::<_, String>(7)?,
                local_port: row.get::<_, i64>(8)? as u16,
                remote_ip: row.get::<_, String>(9)?,
                remote_port: row.get::<_, i64>(10)? as u16,
                remote_host: row.get::<_, String>(11)?,
                state: row.get::<_, String>(12)?,
                is_local: row.get::<_, i64>(13)? != 0,
                service: row.get::<_, String>(14)?,
                service_category: row.get::<_, String>(15)?,
            };
            Ok(StoredConnectionActivity {
                first_seen: row.get(1)?,
                last_seen: row.get(2)?,
                conn,
            })
        })
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default()
    }

    pub fn connection_activity_groups_for_remote_ips_since(
        &self,
        remote_ips: &[String],
        cutoff: i64,
    ) -> StoredDeviceConnectionActivity {
        const MAX_DEVICE_ADDRESSES: usize = 64;
        const MAX_TRAFFIC_GROUPS: usize = 5;
        let mut unique = std::collections::BTreeSet::new();
        for address in remote_ips {
            let address = address.trim();
            if !address.is_empty() {
                unique.insert(address.to_string());
            }
        }
        let remote_ips = unique
            .into_iter()
            .take(MAX_DEVICE_ADDRESSES)
            .collect::<Vec<_>>();
        if remote_ips.is_empty() {
            return StoredDeviceConnectionActivity::default();
        }
        let placeholders = vec!["?"; remote_ips.len()].join(",");
        let application_sql = format!(
            "SELECT COALESCE(app,''),'', '', 0, '', '', COUNT(*), MAX(last_seen)
             FROM connection_activity
             WHERE last_seen >= ? AND remote_ip IN ({placeholders})
             GROUP BY COALESCE(app,'')
             ORDER BY COUNT(*) DESC, MAX(last_seen) DESC, COALESCE(app,'') ASC
             LIMIT {MAX_TRAFFIC_GROUPS}"
        );
        let destination_sql = format!(
            "SELECT '', MAX(COALESCE(remote_host,'')), COALESCE(remote_ip,''), COALESCE(remote_port,0), COALESCE(proto,''), MAX(COALESCE(service,'')), COUNT(*), MAX(last_seen)
             FROM connection_activity
             WHERE last_seen >= ? AND remote_ip IN ({placeholders})
             GROUP BY COALESCE(remote_ip,''), COALESCE(remote_port,0), COALESCE(proto,'')
             ORDER BY COUNT(*) DESC, MAX(last_seen) DESC, COALESCE(remote_ip,'') ASC, COALESCE(remote_port,0) ASC, COALESCE(proto,'') ASC
             LIMIT {MAX_TRAFFIC_GROUPS}"
        );
        let conn = self.lock();
        let query_groups = |sql: &str| -> Vec<StoredConnectionActivityGroup> {
            let mut stmt = match conn.prepare(sql) {
                Ok(stmt) => stmt,
                Err(_) => return Vec::new(),
            };
            let mut values = vec![rusqlite::types::Value::Integer(cutoff)];
            values.extend(remote_ips.iter().cloned().map(rusqlite::types::Value::Text));
            stmt.query_map(params_from_iter(values), |row| {
                Ok(StoredConnectionActivityGroup {
                    app: row.get(0)?,
                    remote_host: row.get(1)?,
                    remote_ip: row.get(2)?,
                    remote_port: row.get::<_, i64>(3)?.clamp(0, u16::MAX as i64) as u16,
                    proto: row.get(4)?,
                    service: row.get(5)?,
                    connections: row.get::<_, i64>(6)?.max(0) as u64,
                    last_seen: row.get(7)?,
                })
            })
            .map(|rows| rows.flatten().collect())
            .unwrap_or_default()
        };
        StoredDeviceConnectionActivity {
            applications: query_groups(&application_sql),
            destinations: query_groups(&destination_sql),
        }
    }

    pub fn history_counts(&self) -> (usize, usize) {
        let conn = self.lock();
        let traffic = conn
            .query_row("SELECT COUNT(*) FROM traffic_samples", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap_or(0) as usize;
        let connections = conn
            .query_row("SELECT COUNT(*) FROM connection_activity", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap_or(0) as usize;
        (traffic, connections)
    }

    pub fn prune_history(&self, retention_secs: i64) {
        let cutoff = now().saturating_sub(retention_secs);
        let conn = self.lock();
        let _ = conn.execute("DELETE FROM traffic_samples WHERE ts < ?1", params![cutoff]);
        let _ = conn.execute(
            "DELETE FROM connection_activity WHERE last_seen < ?1",
            params![cutoff],
        );
        let event_cutoff = now().saturating_sub(30 * 24 * 60 * 60);
        let _ = conn.execute("DELETE FROM events WHERE ts < ?1", params![event_cutoff]);
        let _ = conn.execute(
            "DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY id DESC LIMIT 10000)",
            [],
        );
    }

    pub fn clear_history(&self) {
        let conn = self.lock();
        let _ = conn.execute("DELETE FROM traffic_samples", []);
        let _ = conn.execute("DELETE FROM traffic_hourly", []);
        let _ = conn.execute("DELETE FROM connection_activity", []);
        let _ = analyze_tables_after_clear(
            &conn,
            &["traffic_samples", "traffic_hourly", "connection_activity"],
        );
    }

    pub fn export_history(&self, retention_secs: i64) -> String {
        let cutoff = now().saturating_sub(retention_secs);
        let export = HistoryExport {
            version: 1,
            exported_at: now(),
            traffic: self.traffic_samples_since(cutoff),
            connections: self.connection_activity_since(cutoff),
        };
        serde_json::to_string_pretty(&export).unwrap_or_else(|_| "{}".to_string())
    }

    pub fn import_history(&self, text: &str) -> Result<String, String> {
        let export: HistoryExport = serde_json::from_str(text)
            .map_err(|err| format!("Not a valid Space Net Monitor history export: {err}"))?;
        if export.version != 1 {
            return Err(format!(
                "Unsupported history export version {}",
                export.version
            ));
        }
        let mut conn = self.lock();
        let tx = conn.transaction().map_err(|err| err.to_string())?;
        for sample in &export.traffic {
            tx.execute(
                "INSERT OR REPLACE INTO traffic_samples (ts,rx,tx) VALUES (?1,?2,?3)",
                params![sample.ts, sample.rx, sample.tx],
            )
            .map_err(|err| err.to_string())?;
        }
        for item in &export.connections {
            tx.execute(
                "INSERT OR REPLACE INTO connection_activity (key,first_seen,last_seen,app,exe,pid,proto,local_ip,local_port,remote_ip,remote_port,remote_host,state,is_local,service,service_category) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)",
                params![
                    item.conn.key,
                    item.first_seen,
                    item.last_seen,
                    item.conn.app,
                    item.conn.exe,
                    item.conn.pid as i64,
                    item.conn.proto,
                    item.conn.local_ip,
                    item.conn.local_port as i64,
                    item.conn.remote_ip,
                    item.conn.remote_port as i64,
                    item.conn.remote_host,
                    item.conn.state,
                    if item.conn.is_local { 1 } else { 0 },
                    item.conn.service,
                    item.conn.service_category
                ],
            ).map_err(|err| err.to_string())?;
        }
        tx.commit().map_err(|err| err.to_string())?;
        Ok(format!(
            "Imported {} traffic samples and {} connection records",
            export.traffic.len(),
            export.connections.len()
        ))
    }

    pub fn record_flow_records(&self, records: &[crate::flow::FlowRecord]) {
        if records.is_empty() {
            return;
        }
        let mut conn = self.lock();
        let Ok(tx) = conn.transaction() else { return };
        for record in records {
            let _ = tx.execute(
                "INSERT INTO flow_records (ts,exporter,src_ip,src_port,dst_ip,dst_port,proto,bytes,packets) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                params![
                    record.ts,
                    record.exporter,
                    record.src_ip,
                    record.src_port as i64,
                    record.dst_ip,
                    record.dst_port as i64,
                    record.proto,
                    record.bytes as i64,
                    record.packets as i64
                ],
            );
        }
        let cutoff = now().saturating_sub(30 * 24 * 60 * 60);
        let _ = tx.execute("DELETE FROM flow_records WHERE ts < ?1", params![cutoff]);
        let _ = tx.execute(
            "DELETE FROM flow_records WHERE id IN (SELECT id FROM flow_records ORDER BY id DESC LIMIT -1 OFFSET 50000)",
            [],
        );
        let _ = tx.commit();
    }

    pub fn flow_records_since(&self, cutoff: i64, limit: usize) -> Vec<crate::flow::FlowRecord> {
        let conn = self.lock();
        let mut stmt = match conn.prepare(
            "SELECT ts,exporter,src_ip,src_port,dst_ip,dst_port,proto,bytes,packets FROM flow_records WHERE ts >= ?1 ORDER BY ts DESC LIMIT ?2",
        ) {
            Ok(stmt) => stmt,
            Err(_) => return Vec::new(),
        };
        stmt.query_map(params![cutoff, limit as i64], |row| {
            Ok(crate::flow::FlowRecord {
                ts: row.get(0)?,
                exporter: row.get(1)?,
                src_ip: row.get(2)?,
                src_port: row.get::<_, i64>(3)? as u16,
                dst_ip: row.get(4)?,
                dst_port: row.get::<_, i64>(5)? as u16,
                proto: row.get(6)?,
                bytes: row.get::<_, i64>(7)? as u64,
                packets: row.get::<_, i64>(8)? as u64,
            })
        })
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default()
    }

    pub fn flow_summary(&self) -> (usize, u64, u64) {
        let conn = self.lock();
        conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(bytes),0), COALESCE(SUM(packets),0) FROM flow_records",
            [],
            |row| {
                Ok((
                    row.get::<_, i64>(0)? as usize,
                    row.get::<_, i64>(1)? as u64,
                    row.get::<_, i64>(2)? as u64,
                ))
            },
        )
        .unwrap_or((0, 0, 0))
    }

    pub fn log_event(&self, kind: &str, text: &str) {
        let conn = self.lock();
        let _ = conn.execute(
            "INSERT INTO events (kind,text) VALUES (?1,?2)",
            params![kind, text],
        );
        let _ = conn.execute(
            "DELETE FROM events WHERE id IN (SELECT id FROM events ORDER BY id DESC LIMIT -1 OFFSET 2000)",
            [],
        );
    }

    pub fn events(&self, limit: usize) -> Vec<Event> {
        let conn = self.lock();
        let mut stmt =
            match conn.prepare("SELECT ts,kind,text FROM events ORDER BY id DESC LIMIT ?1") {
                Ok(s) => s,
                Err(_) => return Vec::new(),
            };
        stmt.query_map(params![limit as i64], |r| {
            Ok(Event {
                ts: r.get(0)?,
                kind: r.get(1)?,
                text: r.get(2)?,
            })
        })
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default()
    }
}

pub fn db_path() -> PathBuf {
    if let Ok(dir) = std::env::var("SPACENETMON_DATA_DIR") {
        return PathBuf::from(dir).join("spacenetmon.db");
    }
    if let Ok(dir) = std::env::var("PYNETMON_DATA_DIR") {
        return PathBuf::from(dir).join("spacenetmon.db");
    }
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".spacenetmon")
        .join("spacenetmon.db")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grouped_device_activity_filters_addresses_and_cutoff_deterministically() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let mut first = crate::models::Connection {
            key: "first".into(),
            app: "browser".into(),
            proto: "tcp".into(),
            local_port: 41000,
            remote_ip: "192.0.2.20".into(),
            remote_port: 443,
            remote_host: "device.example".into(),
            service: "https".into(),
            ..crate::models::Connection::default()
        };
        first.state = "ESTABLISHED".into();
        let mut second = first.clone();
        second.key = "second".into();
        second.local_port = 41001;
        let mut other_address = first.clone();
        other_address.key = "other".into();
        other_address.remote_ip = "192.0.2.21".into();
        let mut old = first.clone();
        old.key = "old".into();
        old.local_port = 41002;
        db.record_connection_activity(&[old], 500, 1000);
        db.record_connection_activity(&[first, second, other_address], 2000, 1000);

        let rows = db.connection_activity_groups_for_remote_ips_since(
            &["192.0.2.20".to_string(), "192.0.2.20".to_string()],
            1000,
        );
        assert_eq!(rows.applications.len(), 1);
        assert_eq!(rows.applications[0].app, "browser");
        assert_eq!(rows.applications[0].connections, 2);
        assert_eq!(rows.applications[0].last_seen, 2000);
        assert_eq!(rows.destinations.len(), 1);
        assert_eq!(rows.destinations[0].remote_ip, "192.0.2.20");
        assert_eq!(rows.destinations[0].remote_port, 443);
        assert_eq!(rows.destinations[0].service, "https");
        assert_eq!(rows.destinations[0].connections, 2);
        assert_eq!(rows.destinations[0].last_seen, 2000);
        let empty = db.connection_activity_groups_for_remote_ips_since(&[], 1000);
        assert!(empty.applications.is_empty());
        assert!(empty.destinations.is_empty());
    }

    #[test]
    fn schema_migrates_legacy_database_with_assistant_tables() {
        let conn = Connection::open_in_memory().expect("legacy in-memory database opens");
        conn.execute_batch("CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT);")
            .expect("legacy schema is created");
        conn.execute_batch(SCHEMA)
            .expect("schema migration succeeds");

        let mut statement = conn
            .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'assistant_%' ORDER BY name")
            .expect("assistant schema query prepares");
        let tables = statement
            .query_map([], |row| row.get::<_, String>(0))
            .expect("assistant schema query runs")
            .collect::<rusqlite::Result<Vec<_>>>()
            .expect("assistant schema rows collect");
        assert_eq!(
            tables,
            vec![
                "assistant_app_mutes",
                "assistant_app_port",
                "assistant_app_seen",
                "assistant_baseline_apps",
                "assistant_baseline_destinations",
                "assistant_baseline_hourly",
                "assistant_cache",
                "assistant_country_seen",
                "assistant_coverage",
                "assistant_device_history",
                "assistant_dismissals",
                "assistant_domain_daily",
                "assistant_feedback",
                "assistant_finding_state",
                "assistant_status_history",
                "assistant_threat_daily"
            ]
        );
    }

    #[test]
    fn legacy_baseline_schema_gains_file_change_columns_additively() {
        let conn = Connection::open_in_memory().expect("legacy in-memory database opens");
        conn.execute_batch(
            "CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT);
             CREATE TABLE assistant_baseline_apps (
                app_key TEXT PRIMARY KEY,
                first_seen INTEGER NOT NULL,
                last_seen INTEGER NOT NULL,
                total_connections INTEGER NOT NULL DEFAULT 0,
                exe_path TEXT NOT NULL DEFAULT '',
                file_size INTEGER,
                file_modified_ns INTEGER,
                file_observed INTEGER);",
        )
        .expect("legacy baseline schema is created");
        conn.execute_batch(SCHEMA)
            .expect("current additive schema applies");
        apply_additive_migrations(&conn);

        let mut statement = conn
            .prepare("PRAGMA table_info(assistant_baseline_apps)")
            .expect("baseline table info prepares");
        let columns = statement
            .query_map([], |row| row.get::<_, String>(1))
            .expect("baseline table info reads")
            .collect::<rusqlite::Result<Vec<_>>>()
            .expect("baseline table info collects");
        for column in [
            "file_change_conn_key",
            "file_change_item_key",
            "file_change_previous_size",
            "file_change_previous_modified_ns",
            "file_change_detected",
        ] {
            assert!(
                columns.iter().any(|existing| existing == column),
                "missing migrated column {column}: {columns:?}"
            );
        }
        conn.execute(
            "INSERT INTO assistant_baseline_apps (app_key,first_seen,last_seen) VALUES ('app',1,2)",
            [],
        )
        .expect("legacy-shaped row inserts after migration");
        let keys = conn
            .query_row(
                "SELECT file_change_conn_key,file_change_item_key FROM assistant_baseline_apps WHERE app_key='app'",
                [],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .expect("migrated file-change keys read");
        assert_eq!(keys, (String::new(), String::new()));
    }

    #[test]
    fn add_blacklist_entries_batches_and_ignores_duplicates() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let entries = (0..1201)
            .map(|index| ("domain".to_string(), format!("domain{index}.example")))
            .collect::<Vec<_>>();
        assert_eq!(db.add_blacklist_entries(&entries, "test"), 1201);
        assert_eq!(db.add_blacklist_entries(&entries, "test"), 0);
        let rows = db.blacklists_after_id(0, 2000);
        assert_eq!(rows.len(), 1201);
        assert!(rows.windows(2).all(|pair| pair[0].id < pair[1].id));
    }

    #[test]
    fn add_blacklist_entries_bumps_revision_in_same_transactional_write() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let before = db.blacklist_revision();
        assert_eq!(
            db.add_blacklist_entries(
                &[("domain".to_string(), "revision.example".to_string())],
                "test"
            ),
            1
        );
        assert!(db.blacklist_revision() > before);
    }

    #[test]
    fn replace_blacklist_source_replaces_rows_and_reenables_matches() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let initial = vec![
            ("domain".to_string(), "keep.example".to_string()),
            ("domain".to_string(), "stale.example".to_string()),
        ];
        assert_eq!(db.add_blacklist_entries(&initial, "test"), 2);
        let keep_id = db
            .blacklists_after_id(0, 10)
            .into_iter()
            .find(|entry| entry.value == "keep.example")
            .expect("initial keep row exists")
            .id;
        db.set_blacklist_enabled(keep_id, false);

        let replacement = vec![
            ("domain", "keep.example"),
            ("domain", "new.example"),
            ("domain", "new.example"),
        ];
        assert_eq!(db.replace_blacklist_source(replacement, "test"), 2);
        let rows = db.blacklists_after_id(0, 10);
        assert_eq!(rows.len(), 2);
        assert!(
            rows.iter()
                .all(|entry| entry.enabled && entry.value != "stale.example")
        );
        assert!(
            rows.iter()
                .any(|entry| entry.value == "keep.example" && entry.id == keep_id)
        );
        assert!(rows.iter().any(|entry| entry.value == "new.example"));

        let revision = db.blacklist_revision();
        let unchanged = vec![("domain", "keep.example"), ("domain", "new.example")];
        assert_eq!(db.replace_blacklist_source(unchanged, "test"), 2);
        assert_eq!(db.blacklist_revision(), revision);
    }

    #[test]
    fn sqlite_optimize_entry_points_execute_and_preserve_existing_rows() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        db.set_setting("pf13_optimize_test", "kept");
        db.optimize_startup().expect("startup optimize succeeds");
        db.optimize_periodic().expect("periodic optimize succeeds");
        assert_eq!(db.get_setting("pf13_optimize_test", ""), "kept");
        let quick_check = db.with_connection(|conn| {
            conn.query_row("PRAGMA quick_check", [], |row| row.get::<_, String>(0))
        });
        assert_eq!(quick_check.expect("quick_check reads after optimize"), "ok");
    }

    #[test]
    fn clear_history_without_statistics_does_not_create_statistics_tables() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        db.clear_history();
        let statistics_tables = db.with_connection(|conn| {
            conn.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('sqlite_stat1','sqlite_stat4')",
                [],
                |row| row.get::<_, i64>(0),
            )
        });
        assert_eq!(
            statistics_tables.expect("statistics schema query succeeds"),
            0
        );
    }

    #[test]
    fn clear_history_refreshes_sqlite_statistics_for_erased_tables() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let before = db.with_connection(|conn| -> rusqlite::Result<i64> {
            {
                let tx = conn.transaction()?;
                for index in 0..1_000_i64 {
                    tx.execute(
                        "INSERT INTO traffic_samples (ts,rx,tx) VALUES (?1,?2,?3)",
                        params![index, index as f64, 0.0],
                    )?;
                }
                tx.commit()?;
            }
            conn.execute_batch("ANALYZE traffic_samples")?;
            conn.query_row(
                "SELECT COUNT(*) FROM sqlite_stat1 WHERE tbl='traffic_samples'",
                [],
                |row| row.get(0),
            )
        });
        assert!(before.expect("traffic statistics are created") > 0);
        db.clear_history();
        let (stat1_rows, stat4_rows, traffic_rows) = db.with_connection(|conn| {
            let stat1_rows = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_stat1 WHERE tbl IN ('traffic_samples','traffic_hourly','connection_activity')",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap_or(0);
            let stat4_rows = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_stat4 WHERE tbl IN ('traffic_samples','traffic_hourly','connection_activity')",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap_or(0);
            let traffic_rows = conn
                .query_row("SELECT COUNT(*) FROM traffic_samples", [], |row| {
                    row.get::<_, i64>(0)
                })
                .unwrap_or(-1);
            (stat1_rows, stat4_rows, traffic_rows)
        });
        assert_eq!(traffic_rows, 0);
        assert_eq!(stat1_rows, 0);
        assert_eq!(stat4_rows, 0);
    }

    #[test]
    fn pf09_firewall_policy_setting_keys_exclude_sync_bookkeeping() {
        for key in [
            "threat_firewall_enabled",
            "threat_forward_exceptions",
            "blacklist_revision",
            "dns_bypass_enabled",
            "dns_bypass_block_doh",
            "dns_bypass_exceptions",
        ] {
            assert!(firewall_policy_setting_key(key), "{key}");
        }
        for key in [
            "threat_firewall_last_sync",
            "dns_bypass_last_sync",
            "window_width",
            "",
        ] {
            assert!(!firewall_policy_setting_key(key), "{key}");
        }
    }
}
