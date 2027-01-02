use crate::db::{Db, analyze_tables_after_clear};
use rusqlite::{Connection as SqliteConnection, OptionalExtension, Transaction, params};
use std::collections::HashMap;
use std::hash::{Hash, Hasher};

pub const DAILY_COUNTER_FLUSH_INTERVAL_MS: i64 = 60_000;
pub const DAILY_COUNTER_RETENTION_DAYS: i64 = 7;
pub const DAILY_DOMAIN_ROWS_PER_DAY_CAP: usize = 20_000;
pub const DAILY_THREAT_ROWS_PER_DAY_CAP: usize = 5_000;
pub const DAILY_COUNTER_SETTING_SINCE_MS: &str = "assistant_daily_counters_since_ms";
const MAX_PENDING_DOMAIN_ROWS: usize = DAILY_DOMAIN_ROWS_PER_DAY_CAP;
const MAX_PENDING_THREAT_ROWS: usize = DAILY_THREAT_ROWS_PER_DAY_CAP;
const MAX_INBOUND_BASELINE_ROWS: usize = 1_024;
const MAX_SNAPSHOT_ROWS_PER_COLLECTION: usize = 512;
const DAY_SECONDS: i64 = 24 * 60 * 60;

#[derive(Clone, Copy, Debug)]
pub struct FixedText<const N: usize> {
    bytes: [u8; N],
    len: u16,
}

impl<const N: usize> PartialEq for FixedText<N> {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl<const N: usize> Eq for FixedText<N> {}

impl<const N: usize> PartialOrd for FixedText<N> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(std::cmp::Ord::cmp(self, other))
    }
}

impl<const N: usize> Ord for FixedText<N> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.as_slice().cmp(other.as_slice())
    }
}

impl<const N: usize> Hash for FixedText<N> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_slice().hash(state);
    }
}

impl<const N: usize> Default for FixedText<N> {
    fn default() -> Self {
        Self {
            bytes: [0; N],
            len: 0,
        }
    }
}

impl<const N: usize> FixedText<N> {
    fn assign_sanitized(&mut self, value: &str, lowercase: bool, trim_dns_dot: bool) {
        self.len = 0;
        let value = if trim_dns_dot {
            value.trim().trim_end_matches('.')
        } else {
            value.trim()
        };
        for ch in value.chars() {
            if ch.is_control() {
                continue;
            }
            let ch = if lowercase {
                ch.to_ascii_lowercase()
            } else {
                ch
            };
            let mut encoded = [0_u8; 4];
            let encoded = ch.encode_utf8(&mut encoded).as_bytes();
            let end = self.len as usize + encoded.len();
            if end > N || end > u16::MAX as usize {
                break;
            }
            self.bytes[self.len as usize..end].copy_from_slice(encoded);
            self.len = end as u16;
        }
    }

    fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }

    fn as_str(&self) -> &str {
        std::str::from_utf8(self.as_slice()).unwrap_or("")
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }
}

type DomainText = FixedText<253>;
type ThreatKindText = FixedText<16>;
type ThreatListText = FixedText<512>;
type ThreatSubjectText = FixedText<253>;
type ThreatTargetText = FixedText<253>;

fn fixed<const N: usize>(value: &str, lowercase: bool) -> FixedText<N> {
    let mut fixed = FixedText::default();
    fixed.assign_sanitized(value, lowercase, false);
    fixed
}

fn domain_text(value: &str) -> DomainText {
    let mut fixed = DomainText::default();
    let normalized = value.trim().trim_end_matches('.');
    if normalized
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return fixed;
    }
    fixed.assign_sanitized(value, true, true);
    fixed
}

fn app_key_text(exe: &str, app: &str) -> ThreatSubjectText {
    // Mirrors scorecard::app_key without allocating on the connection-alert
    // hot path: basename when available, repeated case-insensitive .exe
    // stripping, Unicode lowercase, and a 253-byte limit.
    let file_name = exe.trim().rsplit(['/', '\\']).next().unwrap_or_default();
    let source = if file_name.is_empty() {
        app.trim()
    } else {
        file_name
    };
    let mut end = source.len();
    while end >= 4
        && source
            .get(end - 4..end)
            .is_some_and(|suffix| suffix.eq_ignore_ascii_case(".exe"))
    {
        end -= 4;
    }
    let mut fixed = ThreatSubjectText::default();
    'lowercase: for ch in source[..end].chars() {
        if ch.is_control() {
            continue;
        }
        for lowercase in ch.to_lowercase() {
            let mut encoded = [0_u8; 4];
            let encoded = lowercase.encode_utf8(&mut encoded).as_bytes();
            let next_end = fixed.len as usize + encoded.len();
            if next_end > 253 {
                break 'lowercase;
            }
            fixed.bytes[fixed.len as usize..next_end].copy_from_slice(encoded);
            fixed.len = next_end as u16;
        }
    }
    fixed
}

pub fn utc_day_key(unix_ms: i64) -> i32 {
    let seconds = unix_ms.div_euclid(1000);
    let Ok(time) = time::OffsetDateTime::from_unix_timestamp(seconds) else {
        return 19700101;
    };
    let date = time.date();
    date.year() * 10_000 + u8::from(date.month()) as i32 * 100 + i32::from(date.day())
}

fn day_key_minus(unix_ms: i64, days: i64) -> i32 {
    utc_day_key(unix_ms.saturating_sub(days.saturating_mul(DAY_SECONDS * 1000)))
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
struct PendingDomainKey {
    day: i32,
    domain: DomainText,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct PendingDomainCount {
    total: u64,
    blocked: u64,
    listed: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct PendingThreatKey {
    day: i32,
    outbound: bool,
    kind: ThreatKindText,
    list_name: ThreatListText,
    subject: ThreatSubjectText,
    target: ThreatTargetText,
}

#[derive(Clone, Copy, Debug)]
pub struct ThreatHitMetadata<'a> {
    pub target: &'a str,
    pub kind: &'a str,
    pub list_name: &'a str,
}

#[derive(Clone, Copy, Debug)]
struct ThreatHitCount<'a> {
    unix_ms: i64,
    outbound: bool,
    subject: &'a str,
    metadata: ThreatHitMetadata<'a>,
    count: u64,
    learning_enabled: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct QueryCursor {
    full_log: bool,
    counter: u64,
}

#[derive(Clone, Debug, Default)]
pub struct AssistantDailyCounterIngestor {
    pending_domains: HashMap<PendingDomainKey, PendingDomainCount>,
    pending_threats: HashMap<PendingThreatKey, u64>,
    query_cursor: Option<QueryCursor>,
    inbound_baseline_started: bool,
    inbound_counts: HashMap<String, u32>,
    inbound_last_observation_ms: Option<i64>,
    last_flush_ms: i64,
    first_observation_ms: Option<i64>,
}

impl AssistantDailyCounterIngestor {
    pub fn discard_pending(&mut self) {
        self.pending_domains.clear();
        self.pending_threats.clear();
        self.query_cursor = None;
        self.inbound_baseline_started = false;
        self.inbound_counts.clear();
        self.inbound_last_observation_ms = None;
        self.first_observation_ms = None;
    }

    pub fn observe_query(
        &mut self,
        unix_ms: i64,
        domain: &str,
        result: &str,
        list_id: Option<u32>,
        learning_enabled: bool,
    ) {
        if !learning_enabled {
            self.discard_pending();
            return;
        }
        let domain = domain_text(domain);
        if domain.is_empty() {
            return;
        }
        let key = PendingDomainKey {
            day: utc_day_key(unix_ms),
            domain,
        };
        if !self.pending_domains.contains_key(&key)
            && self.pending_domains.len() >= MAX_PENDING_DOMAIN_ROWS
        {
            return;
        }
        let row = self.pending_domains.entry(key).or_default();
        row.total = row.total.saturating_add(1);
        if result.eq_ignore_ascii_case("blocked") {
            row.blocked = row.blocked.saturating_add(1);
        }
        if list_id.is_some_and(|id| id != 0 && id < u32::MAX - 1) {
            row.listed = row.listed.saturating_add(1);
        }
        self.first_observation_ms = Some(
            self.first_observation_ms
                .map_or(unix_ms, |first| first.min(unix_ms)),
        );
    }

    pub fn observe_adblock_status(
        &mut self,
        status: &snm_core::AdblockStatus,
        learning_enabled: bool,
    ) {
        if !learning_enabled {
            self.discard_pending();
            return;
        }
        let full_log = if status.query_log_mode.eq_ignore_ascii_case("full") {
            true
        } else if status.query_log_mode.eq_ignore_ascii_case("blockedonly")
            || status.query_log_mode.eq_ignore_ascii_case("blocked_only")
            || status.query_log_mode.eq_ignore_ascii_case("blocked-only")
        {
            false
        } else {
            self.query_cursor = None;
            return;
        };
        let counter = if full_log {
            status.stats.queries_total
        } else {
            status.stats.blocked_total
        };
        let Some(previous) = self.query_cursor else {
            self.query_cursor = Some(QueryCursor { full_log, counter });
            return;
        };
        if previous.full_log != full_log {
            self.query_cursor = Some(QueryCursor { full_log, counter });
            return;
        }
        // The resolver resets its statistics at its own UTC-day boundary and
        // after a daemon restart. A lower counter therefore starts a new epoch
        // rather than representing a negative delta; its current value is still
        // the exact number of post-reset events. The retained tail is counted
        // when complete, while events lost during the reset interval remain an
        // honest unreconstructable gap.
        let delta = if counter < previous.counter {
            counter
        } else {
            counter.saturating_sub(previous.counter)
        };
        self.query_cursor = Some(QueryCursor { full_log, counter });
        if delta == 0 {
            return;
        }
        let available = if full_log {
            status.recent_queries.len()
        } else {
            status
                .recent_queries
                .iter()
                .filter(|query| query.result.eq_ignore_ascii_case("blocked"))
                .count()
        };
        let delta_len = usize::try_from(delta).unwrap_or(usize::MAX);
        if delta_len > available {
            // The bounded daemon log evicted events before this snapshot. Counting
            // the whole retained buffer would duplicate rows already seen, so the
            // interval is conservatively skipped rather than made inexact.
            return;
        }
        if full_log {
            for query in status
                .recent_queries
                .iter()
                .skip(status.recent_queries.len() - delta_len)
            {
                self.observe_query(
                    query.time_unix_ms.min(i64::MAX as u64) as i64,
                    &query.name,
                    &query.result,
                    query.list_id,
                    learning_enabled,
                );
            }
        } else {
            let mut remaining = delta_len;
            for query in status
                .recent_queries
                .iter()
                .rev()
                .filter(|query| query.result.eq_ignore_ascii_case("blocked"))
            {
                if remaining == 0 {
                    break;
                }
                remaining -= 1;
                self.observe_query(
                    query.time_unix_ms.min(i64::MAX as u64) as i64,
                    &query.name,
                    &query.result,
                    query.list_id,
                    learning_enabled,
                );
            }
        }
    }

    pub fn observe_outbound_threat_hit(
        &mut self,
        unix_ms: i64,
        app_key: &str,
        target: &str,
        kind: &str,
        list_name: &str,
        learning_enabled: bool,
    ) {
        self.observe_threat_hit_count(ThreatHitCount {
            unix_ms,
            outbound: true,
            subject: app_key,
            metadata: ThreatHitMetadata {
                target,
                kind,
                list_name,
            },
            count: 1,
            learning_enabled,
        });
    }

    pub fn observe_outbound_connection_threat_hit(
        &mut self,
        unix_ms: i64,
        exe: &str,
        app: &str,
        metadata: ThreatHitMetadata<'_>,
        learning_enabled: bool,
    ) {
        let app_key = app_key_text(exe, app);
        self.observe_threat_hit_count(ThreatHitCount {
            unix_ms,
            outbound: true,
            subject: app_key.as_str(),
            metadata,
            count: 1,
            learning_enabled,
        });
    }

    fn observe_threat_hit_count(&mut self, hit: ThreatHitCount<'_>) {
        if !hit.learning_enabled {
            self.discard_pending();
            return;
        }
        let kind = hit.metadata.kind.trim();
        let table_kind = if kind.eq_ignore_ascii_case("domain") {
            "domain"
        } else if kind.eq_ignore_ascii_case("ip")
            || kind.eq_ignore_ascii_case("cidr")
            || kind.eq_ignore_ascii_case("ipport")
        {
            "ip"
        } else {
            return;
        };
        let key = PendingThreatKey {
            day: utc_day_key(hit.unix_ms),
            outbound: hit.outbound,
            kind: fixed(table_kind, true),
            list_name: fixed(hit.metadata.list_name, false),
            subject: fixed(hit.subject, true),
            target: fixed(hit.metadata.target, true),
        };
        if key.kind.is_empty()
            || key.list_name.is_empty()
            || key.target.is_empty()
            || (hit.outbound && key.subject.is_empty())
        {
            return;
        }
        if !self.pending_threats.contains_key(&key)
            && self.pending_threats.len() >= MAX_PENDING_THREAT_ROWS
        {
            return;
        }
        let row = self.pending_threats.entry(key).or_insert(0);
        *row = row.saturating_add(hit.count);
        self.first_observation_ms = Some(
            self.first_observation_ms
                .map_or(hit.unix_ms, |first| first.min(hit.unix_ms)),
        );
    }

    pub fn observe_inbound_blocked_history(
        &mut self,
        rows: &[snm_core::FirewallBlockedConnection],
        threat_sources: &crate::security::ThreatIndicatorSourceMap,
        learning_enabled: bool,
        observed_ms: i64,
    ) {
        if !learning_enabled {
            self.discard_pending();
            return;
        }
        let mut relevant = rows
            .iter()
            .filter(|row| {
                row.direction.eq_ignore_ascii_case("inbound")
                    && row.decision_kind == "threat_indicator"
                    && !row.id.is_empty()
            })
            .collect::<Vec<_>>();
        relevant.sort_by(|left, right| left.id.cmp(&right.id));
        relevant.truncate(MAX_INBOUND_BASELINE_ROWS);
        if !self.inbound_baseline_started {
            self.inbound_counts.clear();
            for row in relevant {
                self.inbound_counts.insert(row.id.clone(), row.count);
            }
            self.inbound_baseline_started = true;
            self.inbound_last_observation_ms = Some(observed_ms);
            return;
        }
        let previous_observation_ms = self.inbound_last_observation_ms.replace(observed_ms);
        let mut live_ids = std::collections::HashSet::new();
        for row in relevant {
            live_ids.insert(row.id.clone());
            match self.inbound_counts.get(&row.id).copied() {
                None => {
                    self.inbound_counts.insert(row.id.clone(), row.count);
                    let row_time_ms = row.time_unix_ms.min(i64::MAX as u64) as i64;
                    let crosses_utc_day = previous_observation_ms.is_some_and(|previous_ms| {
                        utc_day_key(previous_ms) != utc_day_key(row_time_ms)
                    });
                    if !crosses_utc_day {
                        self.record_inbound_row(row, threat_sources, u64::from(row.count));
                    }
                }
                Some(previous) if row.count > previous => {
                    self.inbound_counts.insert(row.id.clone(), row.count);
                    let row_time_ms = row.time_unix_ms.min(i64::MAX as u64) as i64;
                    let crosses_utc_day = previous_observation_ms.is_some_and(|previous_ms| {
                        utc_day_key(previous_ms) != utc_day_key(row_time_ms)
                    });
                    if !crosses_utc_day {
                        self.record_inbound_row(
                            row,
                            threat_sources,
                            u64::from(row.count.saturating_sub(previous)),
                        );
                    }
                }
                Some(previous) if row.count < previous => {
                    // A daemon restart or aggregate reset cannot be reconstructed.
                    // Re-baseline without claiming the reset interval as exact events.
                    self.inbound_counts.insert(row.id.clone(), row.count);
                }
                _ => {}
            }
        }
        if self.inbound_counts.len() > MAX_INBOUND_BASELINE_ROWS {
            self.inbound_counts.retain(|id, _| live_ids.contains(id));
        }
    }

    fn record_inbound_row(
        &mut self,
        row: &snm_core::FirewallBlockedConnection,
        threat_sources: &crate::security::ThreatIndicatorSourceMap,
        count: u64,
    ) {
        if count == 0 {
            return;
        }
        let mut selected_source: Option<&str> = None;
        for part in row.decision_subject.split(',') {
            let Some((kind, value)) = part.split_once(':') else {
                continue;
            };
            if !matches!(kind, "ip" | "cidr" | "ipport") {
                continue;
            }
            let Some(info) = threat_sources.get(&(kind.to_string(), value.to_string())) else {
                return;
            };
            let Some(first_source) = info.sources.first() else {
                return;
            };
            if info.sources.iter().any(|source| **source != **first_source) {
                // Kernel attribution exposes only kind/value. If synchronized
                // feeds contain the same indicator under different list names,
                // choosing one would invent exact list evidence.
                return;
            }
            match selected_source {
                None => selected_source = Some(first_source.as_ref()),
                Some(existing) if existing == &**first_source => {}
                Some(_) => return,
            }
        }
        if let Some(list_name) = selected_source {
            self.observe_threat_hit_count(ThreatHitCount {
                unix_ms: row.time_unix_ms.min(i64::MAX as u64) as i64,
                outbound: false,
                subject: "",
                metadata: ThreatHitMetadata {
                    target: &row.source,
                    kind: "ip",
                    list_name,
                },
                count,
                learning_enabled: true,
            });
        }
    }

    pub fn flush_if_due(&mut self, db: &Db, now_ms: i64) -> rusqlite::Result<bool> {
        if self.last_flush_ms != 0
            && now_ms.saturating_sub(self.last_flush_ms) < DAILY_COUNTER_FLUSH_INTERVAL_MS
        {
            return Ok(false);
        }
        self.last_flush_ms = now_ms;
        self.flush(db, now_ms).map(|_| true)
    }

    pub fn flush(&mut self, db: &Db, now_ms: i64) -> rusqlite::Result<usize> {
        if !super::settings::learn_normal_enabled(db) {
            self.discard_pending();
            return Ok(0);
        }
        if self.pending_domains.is_empty() && self.pending_threats.is_empty() {
            return Ok(0);
        }
        let first_observation_ms = self.first_observation_ms;
        let result = db.with_connection(|conn| -> rusqlite::Result<usize> {
            let transaction = conn.transaction()?;
            let mut written = 0_usize;
            if let Some(first) = first_observation_ms {
                transaction.execute(
                    "INSERT OR IGNORE INTO settings (key,value) VALUES (?1,?2)",
                    params![DAILY_COUNTER_SETTING_SINCE_MS, first.to_string()],
                )?;
                transaction.execute(
                    "UPDATE settings SET value=?2 WHERE key=?1
                       AND (CAST(value AS INTEGER)<=0 OR CAST(value AS INTEGER)>?3)",
                    params![DAILY_COUNTER_SETTING_SINCE_MS, first.to_string(), first],
                )?;
            }
            for (key, count) in &self.pending_domains {
                transaction.execute(
                    "INSERT INTO assistant_domain_daily (day,domain,total,blocked,listed)
                     VALUES (?1,?2,?3,?4,?5)
                     ON CONFLICT(day,domain) DO UPDATE SET
                       total=MIN(total+excluded.total,9223372036854775807),
                       blocked=MIN(blocked+excluded.blocked,9223372036854775807),
                       listed=MIN(listed+excluded.listed,9223372036854775807)",
                    params![
                        key.day,
                        key.domain.as_str(),
                        count.total.min(i64::MAX as u64) as i64,
                        count.blocked.min(i64::MAX as u64) as i64,
                        count.listed.min(i64::MAX as u64) as i64
                    ],
                )?;
                written += 1;
            }
            for (key, count) in &self.pending_threats {
                transaction.execute(
                    "INSERT INTO assistant_threat_daily (day,direction,kind,list_name,subject,target,count)
                     VALUES (?1,?2,?3,?4,?5,?6,?7)
                     ON CONFLICT(day,direction,kind,list_name,subject,target) DO UPDATE SET
                       count=MIN(count+excluded.count,9223372036854775807)",
                    params![
                        key.day,
                        if key.outbound { "out" } else { "in" },
                        key.kind.as_str(),
                        key.list_name.as_str(),
                        key.subject.as_str(),
                        key.target.as_str(),
                        (*count).min(i64::MAX as u64) as i64
                    ],
                )?;
                written += 1;
            }
            prune_daily_counters_transaction(&transaction, now_ms)?;
            transaction.commit()?;
            Ok(written)
        });
        if result.is_ok() {
            self.pending_domains.clear();
            self.pending_threats.clear();
            self.first_observation_ms = None;
        }
        result
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DailyDomainCounter {
    pub domain: String,
    pub total_7d: u64,
    pub blocked_24h: u64,
    pub listed_7d: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DailyThreatCounter {
    pub direction: String,
    pub kind: String,
    pub list_name: String,
    pub subject: String,
    pub target: String,
    pub count_24h: u64,
    pub count_7d: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DailyCounterSnapshot {
    pub history_since_ms: Option<i64>,
    pub domains: Vec<DailyDomainCounter>,
    pub threats: Vec<DailyThreatCounter>,
    pub domain_rows_truncated: u64,
    pub threat_rows_truncated: u64,
}

fn history_since_conn(conn: &SqliteConnection) -> rusqlite::Result<Option<i64>> {
    conn.query_row(
        "SELECT value FROM settings WHERE key=?1",
        params![DAILY_COUNTER_SETTING_SINCE_MS],
        |row| row.get::<_, String>(0),
    )
    .optional()
    .map(|value| value.and_then(|value| value.parse::<i64>().ok()))
}

pub fn daily_counter_snapshot(db: &Db, now_ms: i64) -> rusqlite::Result<DailyCounterSnapshot> {
    db.with_connection(|conn| {
        let day_24h_start = day_key_minus(now_ms, 1);
        let day_7d_start = day_key_minus(now_ms, 6);
        let mut domains = Vec::new();
        {
            let mut statement = conn.prepare(
                "SELECT domain,
                        SUM(total),SUM(CASE WHEN day>=?1 THEN blocked ELSE 0 END),SUM(listed)
                 FROM assistant_domain_daily WHERE day>=?2
                 GROUP BY domain
                 ORDER BY SUM(CASE WHEN day>=?1 THEN blocked ELSE 0 END) DESC,SUM(listed) DESC,domain ASC
                 LIMIT ?3",
            )?;
            let rows = statement.query_map(
                params![day_24h_start, day_7d_start, (MAX_SNAPSHOT_ROWS_PER_COLLECTION + 1) as i64],
                |row| {
                    Ok(DailyDomainCounter {
                        domain: row.get(0)?,
                        total_7d: row.get::<_, i64>(1)?.max(0) as u64,
                        blocked_24h: row.get::<_, i64>(2)?.max(0) as u64,
                        listed_7d: row.get::<_, i64>(3)?.max(0) as u64,
                    })
                },
            )?;
            for row in rows {
                domains.push(row?);
            }
        }
        let domain_rows_truncated = domains.len().saturating_sub(MAX_SNAPSHOT_ROWS_PER_COLLECTION) as u64;
        domains.truncate(MAX_SNAPSHOT_ROWS_PER_COLLECTION);

        let mut threats = Vec::new();
        {
            let mut statement = conn.prepare(
                "SELECT direction,kind,list_name,subject,target,
                        SUM(CASE WHEN day>=?1 THEN count ELSE 0 END),SUM(count)
                 FROM assistant_threat_daily WHERE day>=?2
                 GROUP BY direction,kind,list_name,subject,target
                 ORDER BY SUM(count) DESC,direction ASC,kind ASC,list_name ASC,subject ASC,target ASC
                 LIMIT ?3",
            )?;
            let rows = statement.query_map(
                params![day_24h_start, day_7d_start, (MAX_SNAPSHOT_ROWS_PER_COLLECTION + 1) as i64],
                |row| {
                    Ok(DailyThreatCounter {
                        direction: row.get(0)?,
                        kind: row.get(1)?,
                        list_name: row.get(2)?,
                        subject: row.get(3)?,
                        target: row.get(4)?,
                        count_24h: row.get::<_, i64>(5)?.max(0) as u64,
                        count_7d: row.get::<_, i64>(6)?.max(0) as u64,
                    })
                },
            )?;
            for row in rows {
                threats.push(row?);
            }
        }
        let threat_rows_truncated = threats.len().saturating_sub(MAX_SNAPSHOT_ROWS_PER_COLLECTION) as u64;
        threats.truncate(MAX_SNAPSHOT_ROWS_PER_COLLECTION);
        Ok(DailyCounterSnapshot {
            history_since_ms: history_since_conn(conn)?,
            domains,
            threats,
            domain_rows_truncated,
            threat_rows_truncated,
        })
    })
}

pub(crate) fn prune_daily_counters_transaction(
    transaction: &Transaction<'_>,
    now_ms: i64,
) -> rusqlite::Result<usize> {
    let oldest = day_key_minus(now_ms, DAILY_COUNTER_RETENTION_DAYS - 1);
    let mut deleted = transaction.execute(
        "DELETE FROM assistant_domain_daily WHERE day<?1",
        params![oldest],
    )?;
    deleted += transaction.execute(
        "DELETE FROM assistant_threat_daily WHERE day<?1",
        params![oldest],
    )?;
    deleted += transaction.execute(
        "WITH ranked AS (
           SELECT rowid, ROW_NUMBER() OVER (
             PARTITION BY day ORDER BY total DESC,blocked DESC,listed DESC,domain ASC
           ) AS rank FROM assistant_domain_daily
         ) DELETE FROM assistant_domain_daily WHERE rowid IN (
           SELECT rowid FROM ranked WHERE rank>?1
         )",
        params![DAILY_DOMAIN_ROWS_PER_DAY_CAP as i64],
    )?;
    deleted += transaction.execute(
        "WITH ranked AS (
           SELECT rowid, ROW_NUMBER() OVER (
             PARTITION BY day ORDER BY count DESC,direction ASC,kind ASC,list_name ASC,subject ASC,target ASC
           ) AS rank FROM assistant_threat_daily
         ) DELETE FROM assistant_threat_daily WHERE rowid IN (
           SELECT rowid FROM ranked WHERE rank>?1
         )",
        params![DAILY_THREAT_ROWS_PER_DAY_CAP as i64],
    )?;
    Ok(deleted)
}

pub fn prune_daily_counters(db: &Db, now_ms: i64) -> rusqlite::Result<usize> {
    db.with_connection(|conn| {
        let transaction = conn.transaction()?;
        let deleted = prune_daily_counters_transaction(&transaction, now_ms)?;
        transaction.commit()?;
        Ok(deleted)
    })
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DailyCounterClearStats {
    pub domain_rows: usize,
    pub threat_rows: usize,
}

pub fn clear_daily_counters_transaction(
    tx: &Transaction<'_>,
) -> rusqlite::Result<DailyCounterClearStats> {
    let stats = DailyCounterClearStats {
        domain_rows: tx.execute("DELETE FROM assistant_domain_daily", [])?,
        threat_rows: tx.execute("DELETE FROM assistant_threat_daily", [])?,
    };
    tx.execute(
        "DELETE FROM settings WHERE key=?1",
        params![DAILY_COUNTER_SETTING_SINCE_MS],
    )?;
    analyze_tables_after_clear(tx, &["assistant_domain_daily", "assistant_threat_daily"])?;
    Ok(stats)
}

pub fn daily_counter_table_counts(conn: &SqliteConnection) -> rusqlite::Result<(usize, usize)> {
    let domains = conn
        .query_row("SELECT COUNT(*) FROM assistant_domain_daily", [], |row| {
            row.get::<_, i64>(0)
        })?
        .max(0) as usize;
    let threats = conn
        .query_row("SELECT COUNT(*) FROM assistant_threat_daily", [], |row| {
            row.get::<_, i64>(0)
        })?
        .max(0) as usize;
    Ok((domains, threats))
}

pub fn daily_counter_logical_size_bytes_conn(conn: &SqliteConnection) -> rusqlite::Result<i64> {
    conn.query_row(
        "SELECT
           COALESCE((SELECT SUM(32+LENGTH(CAST(domain AS BLOB))) FROM assistant_domain_daily),0)+
           COALESCE((SELECT SUM(56+LENGTH(CAST(kind AS BLOB))+LENGTH(CAST(list_name AS BLOB))+LENGTH(CAST(subject AS BLOB))+LENGTH(CAST(target AS BLOB))) FROM assistant_threat_daily),0)",
        [],
        |row| row.get::<_, i64>(0),
    )
}

pub fn delete_daily_counter_size_excess(
    transaction: &Transaction<'_>,
    bytes_to_free: i64,
) -> rusqlite::Result<usize> {
    let mut deleted = transaction.execute(
        "WITH ordered AS (
           SELECT rowid,row_bytes,SUM(row_bytes) OVER (ORDER BY day ASC,domain ASC ROWS UNBOUNDED PRECEDING) cumulative
           FROM (SELECT rowid,day,domain,32+LENGTH(CAST(domain AS BLOB)) row_bytes FROM assistant_domain_daily)
         ) DELETE FROM assistant_domain_daily WHERE rowid IN (
           SELECT rowid FROM ordered WHERE cumulative-row_bytes<?1
         )",
        params![bytes_to_free],
    )?;
    deleted += transaction.execute(
        "WITH ordered AS (
           SELECT rowid,row_bytes,SUM(row_bytes) OVER (ORDER BY day ASC,direction ASC,kind ASC,list_name ASC,subject ASC,target ASC ROWS UNBOUNDED PRECEDING) cumulative
           FROM (SELECT rowid,day,direction,kind,list_name,subject,target,56+LENGTH(CAST(kind AS BLOB))+LENGTH(CAST(list_name AS BLOB))+LENGTH(CAST(subject AS BLOB))+LENGTH(CAST(target AS BLOB)) row_bytes FROM assistant_threat_daily)
         ) DELETE FROM assistant_threat_daily WHERE rowid IN (
           SELECT rowid FROM ordered WHERE cumulative-row_bytes<?1
         )",
        params![bytes_to_free],
    )?;
    Ok(deleted)
}

#[cfg(test)]
#[path = "../../../../tests/unit/snm-app/assistant/daily_counters.rs"]
mod tests;
