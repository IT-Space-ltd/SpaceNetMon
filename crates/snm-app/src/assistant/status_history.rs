use crate::db::Db;
use rusqlite::{Connection, Transaction, params};
use snm_core::{FirewallDaemonStatus, FirewallRule, RuleLifetime};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub const STATUS_HISTORY_RETENTION_MS: i64 = 90 * 24 * 60 * 60 * 1000;
pub const STATUS_HISTORY_MAX_ROWS: usize = 2_000;
pub const STATUS_HISTORY_FLUSH_INTERVAL_MS: i64 = 60_000;
pub const STATUS_HISTORY_MAX_EXPIRED_RULES: usize = 20;

static PROCESS_STARTED: std::sync::LazyLock<Instant> = std::sync::LazyLock::new(Instant::now);

pub fn process_uptime_ms() -> u64 {
    PROCESS_STARTED
        .elapsed()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

pub fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StatusHistorySource {
    FirewallEnabled,
    DaemonReachable,
    RuleExpiry,
    ListUpdate,
    IntegrityCheck,
}

impl StatusHistorySource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FirewallEnabled => "firewall_enabled",
            Self::DaemonReachable => "daemon_reachable",
            Self::RuleExpiry => "rule_expiry",
            Self::ListUpdate => "list_update",
            Self::IntegrityCheck => "integrity_check",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "firewall_enabled" => Some(Self::FirewallEnabled),
            "daemon_reachable" => Some(Self::DaemonReachable),
            "rule_expiry" => Some(Self::RuleExpiry),
            "list_update" => Some(Self::ListUpdate),
            "integrity_check" => Some(Self::IntegrityCheck),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StatusHistoryState {
    On,
    Off,
    Ok,
    Fail,
    Expired,
    Unavailable,
}

impl StatusHistoryState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::Off => "off",
            Self::Ok => "ok",
            Self::Fail => "fail",
            Self::Expired => "expired",
            Self::Unavailable => "unavailable",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "on" => Some(Self::On),
            "off" => Some(Self::Off),
            "ok" => Some(Self::Ok),
            "fail" => Some(Self::Fail),
            "expired" => Some(Self::Expired),
            "unavailable" => Some(Self::Unavailable),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StatusReasonCode {
    Startup,
    Observed,
    IpcError,
    LifetimeExpired,
    Network,
    HttpStatus,
    Parse,
    Timeout,
    Other,
    Ok,
    QuickCheck,
}

impl StatusReasonCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Startup => "startup",
            Self::Observed => "observed",
            Self::IpcError => "ipc_error",
            Self::LifetimeExpired => "lifetime_expired",
            Self::Network => "network",
            Self::HttpStatus => "http_status",
            Self::Parse => "parse",
            Self::Timeout => "timeout",
            Self::Other => "other",
            Self::Ok => "ok",
            Self::QuickCheck => "quick_check",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "startup" => Some(Self::Startup),
            "observed" => Some(Self::Observed),
            "ipc_error" => Some(Self::IpcError),
            "lifetime_expired" => Some(Self::LifetimeExpired),
            "network" => Some(Self::Network),
            "http_status" => Some(Self::HttpStatus),
            "parse" => Some(Self::Parse),
            "timeout" => Some(Self::Timeout),
            "other" => Some(Self::Other),
            "ok" => Some(Self::Ok),
            "quick_check" => Some(Self::QuickCheck),
            _ => None,
        }
    }

    pub fn counts_toward_list_update_streak(self) -> bool {
        matches!(self, Self::HttpStatus | Self::Parse | Self::Timeout)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatusHistoryRow {
    pub ts_ms: i64,
    pub source: StatusHistorySource,
    pub subject: String,
    pub state: StatusHistoryState,
    pub reason_code: StatusReasonCode,
    pub detail_int: Option<i64>,
}

impl StatusHistoryRow {
    fn signature(&self) -> (StatusHistoryState, Option<i64>) {
        // Reason explains the transition but is not itself a state transition.
        // In particular, the mandatory startup row must not cause a duplicate
        // unchanged observation on the next existing worker tick.
        (self.state, self.detail_int)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StatusHistorySnapshot {
    rows: Vec<StatusHistoryRow>,
}

impl StatusHistorySnapshot {
    pub fn rows(&self) -> &[StatusHistoryRow] {
        &self.rows
    }

    pub fn continuous_state_since(
        &self,
        source: StatusHistorySource,
        subject: &str,
        state: StatusHistoryState,
    ) -> Option<i64> {
        let mut rows = self
            .rows
            .iter()
            .filter(|row| row.source == source && row.subject == subject)
            .collect::<Vec<_>>();
        if rows.last()?.state != state {
            return None;
        }
        let latest = rows.pop()?;
        let mut since = latest.ts_ms;
        if latest.reason_code != StatusReasonCode::Startup {
            while let Some(row) = rows.pop() {
                if row.state != state {
                    break;
                }
                since = row.ts_ms;
                if row.reason_code == StatusReasonCode::Startup {
                    break;
                }
            }
        }
        Some(since)
    }

    pub fn expired_rules_since(&self, cutoff_ms: i64) -> Vec<(String, i64)> {
        let mut rows = self
            .rows
            .iter()
            .filter(|row| {
                row.source == StatusHistorySource::RuleExpiry
                    && row.state == StatusHistoryState::Expired
                    && row.ts_ms >= cutoff_ms
            })
            .map(|row| (row.subject.clone(), row.ts_ms))
            .collect::<Vec<_>>();
        rows.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
        let mut seen = BTreeSet::new();
        rows.retain(|(id, _)| seen.insert(id.clone()));
        rows.truncate(STATUS_HISTORY_MAX_EXPIRED_RULES);
        rows
    }

    pub fn latest_integrity_check(&self, subject: &str) -> Option<&StatusHistoryRow> {
        self.rows
            .iter()
            .rev()
            .find(|row| row.source == StatusHistorySource::IntegrityCheck && row.subject == subject)
    }

    pub fn list_update_state(&self, list_id: u32) -> Option<ListUpdateHistoryState> {
        let subject = list_id.to_string();
        let rows = self
            .rows
            .iter()
            .filter(|row| row.source == StatusHistorySource::ListUpdate && row.subject == subject)
            .collect::<Vec<_>>();
        let latest = rows.last()?;
        let mut countable_failures = 0_i64;
        let last_failure = rows
            .iter()
            .rev()
            .find(|row| row.state == StatusHistoryState::Fail)
            .copied();
        let mut trailing_failure_rows = 0_i64;
        for row in rows.iter().rev() {
            if row.state != StatusHistoryState::Fail {
                break;
            }
            trailing_failure_rows += 1;
        }
        let raw_failures = rows
            .last()
            .filter(|row| row.state == StatusHistoryState::Fail)
            .and_then(|row| row.detail_int)
            .unwrap_or(trailing_failure_rows)
            .max(trailing_failure_rows);
        if rows
            .last()
            .is_some_and(|row| row.state == StatusHistoryState::Fail)
        {
            for row in rows.iter().rev() {
                if row.state != StatusHistoryState::Fail
                    || !row.reason_code.counts_toward_list_update_streak()
                {
                    break;
                }
                countable_failures += 1;
            }
        }
        Some(ListUpdateHistoryState {
            latest_state: latest.state,
            raw_consecutive_failures: raw_failures,
            countable_consecutive_failures: countable_failures,
            last_failure_ms: last_failure.map(|row| row.ts_ms),
            last_failure_reason: last_failure.map(|row| row.reason_code),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListUpdateHistoryState {
    pub latest_state: StatusHistoryState,
    pub raw_consecutive_failures: i64,
    pub countable_consecutive_failures: i64,
    pub last_failure_ms: Option<i64>,
    pub last_failure_reason: Option<StatusReasonCode>,
}

#[derive(Clone, Debug)]
struct TemporaryRuleObservation {
    expires_unix_ms: i64,
}

#[derive(Default)]
struct StatusHistoryMemoryState {
    loaded: bool,
    rows: Vec<StatusHistoryRow>,
    pending: Vec<StatusHistoryRow>,
    startup_recorded: BTreeSet<(StatusHistorySource, String)>,
    last_flush_ms: Option<i64>,
    temporary_rules: BTreeMap<String, TemporaryRuleObservation>,
    temporary_rules_primed: bool,
}

/// Per-database in-memory Store A state. The persisted snapshot is bounded by
/// the same 2,000-row cap as the table; pending transition rows are small and
/// event-driven, and rule observations contain only rule ids plus expiry times.
pub(crate) struct StatusHistoryMemory {
    state: Mutex<StatusHistoryMemoryState>,
}

impl Default for StatusHistoryMemory {
    fn default() -> Self {
        Self {
            state: Mutex::new(StatusHistoryMemoryState::default()),
        }
    }
}

impl StatusHistoryMemory {
    fn lock(&self) -> MutexGuard<'_, StatusHistoryMemoryState> {
        self.state.lock().expect("status history mutex poisoned")
    }
}

fn memory(db: &Db) -> &StatusHistoryMemory {
    &db.assistant_status_history
}

fn valid_subject(subject: &str) -> bool {
    // Firewall rule ids are existing user/configuration identifiers rather than
    // a constrained machine enum. The daemon already bounds them to 96 bytes;
    // Store A keeps a small additional storage bound without dropping valid ids
    // merely because they contain spaces, punctuation, or non-ASCII text.
    subject.len() <= 128
}

fn load_rows(conn: &Connection) -> rusqlite::Result<Vec<StatusHistoryRow>> {
    let mut statement = conn.prepare(
        "SELECT ts_ms,source,subject,state,reason_code,detail_int
         FROM assistant_status_history ORDER BY ts_ms DESC, id DESC LIMIT ?1",
    )?;
    let rows = statement
        .query_map(params![STATUS_HISTORY_MAX_ROWS as i64], |row| {
            let source_text = row.get::<_, String>(1)?;
            let state_text = row.get::<_, String>(3)?;
            let reason_text = row.get::<_, String>(4)?;
            Ok(StatusHistoryRow {
                ts_ms: row.get(0)?,
                source: StatusHistorySource::parse(&source_text)
                    .ok_or_else(|| invalid_column(1, &source_text))?,
                subject: row.get(2)?,
                state: StatusHistoryState::parse(&state_text)
                    .ok_or_else(|| invalid_column(3, &state_text))?,
                reason_code: StatusReasonCode::parse(&reason_text)
                    .ok_or_else(|| invalid_column(4, &reason_text))?,
                detail_int: row.get(5)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows.into_iter().rev().collect())
}

fn invalid_column(column: usize, value: &str) -> rusqlite::Error {
    rusqlite::Error::InvalidColumnType(column, value.to_owned(), rusqlite::types::Type::Text)
}

fn ensure_loaded(db: &Db, state: &mut StatusHistoryMemoryState) -> rusqlite::Result<()> {
    if state.loaded {
        return Ok(());
    }
    let rows = db.with_connection(|conn| load_rows(conn))?;
    state.rows = rows;
    state.loaded = true;
    Ok(())
}

fn latest_row<'a>(
    state: &'a StatusHistoryMemoryState,
    source: StatusHistorySource,
    subject: &str,
) -> Option<&'a StatusHistoryRow> {
    state
        .pending
        .iter()
        .rev()
        .chain(state.rows.iter().rev())
        .find(|row| row.source == source && row.subject == subject)
}

fn push_observation(
    state: &mut StatusHistoryMemoryState,
    mut row: StatusHistoryRow,
    startup_eligible: bool,
) -> bool {
    if !valid_subject(&row.subject) {
        return false;
    }
    let key = (row.source, row.subject.clone());
    let startup_row = startup_eligible && !state.startup_recorded.contains(&key);
    if startup_row {
        row.reason_code = StatusReasonCode::Startup;
        state.startup_recorded.insert(key);
    } else if latest_row(state, row.source, &row.subject)
        .is_some_and(|latest| latest.signature() == row.signature())
    {
        return false;
    }
    state.pending.push(row);
    true
}

fn prune_status_history_transaction(
    transaction: &Transaction<'_>,
    now_ms: i64,
) -> rusqlite::Result<(usize, usize)> {
    let expired = transaction.execute(
        "DELETE FROM assistant_status_history WHERE ts_ms < ?1",
        params![now_ms.saturating_sub(STATUS_HISTORY_RETENTION_MS)],
    )?;
    let excess = transaction.query_row(
        "SELECT MAX(0, COUNT(*) - ?1) FROM assistant_status_history",
        params![STATUS_HISTORY_MAX_ROWS as i64],
        |row| row.get::<_, i64>(0),
    )?;
    let capped = if excess > 0 {
        transaction.execute(
            "DELETE FROM assistant_status_history WHERE id IN (
                SELECT id FROM assistant_status_history ORDER BY ts_ms ASC, id ASC LIMIT ?1
            )",
            params![excess],
        )?
    } else {
        0
    };
    Ok((expired, capped))
}

fn prune_memory_snapshot(state: &mut StatusHistoryMemoryState, now_ms: i64) {
    let cutoff = now_ms.saturating_sub(STATUS_HISTORY_RETENTION_MS);
    state.rows.retain(|row| row.ts_ms >= cutoff);
    if state.rows.len() > STATUS_HISTORY_MAX_ROWS {
        let remove = state.rows.len() - STATUS_HISTORY_MAX_ROWS;
        state.rows.sort_by_key(|row| row.ts_ms);
        state.rows.drain(..remove);
    }
}

fn flush_locked(
    db: &Db,
    state: &mut StatusHistoryMemoryState,
    now_ms: i64,
    force: bool,
) -> rusqlite::Result<usize> {
    ensure_loaded(db, state)?;
    if state.pending.is_empty() {
        return Ok(0);
    }
    if !force
        && state
            .last_flush_ms
            .is_some_and(|last| now_ms.saturating_sub(last) < STATUS_HISTORY_FLUSH_INTERVAL_MS)
    {
        return Ok(0);
    }
    let written = state.pending.len();
    db.with_connection(|conn| {
        let transaction = conn.transaction()?;
        for row in &state.pending {
            transaction.execute(
                "INSERT INTO assistant_status_history
                 (ts_ms,source,subject,state,reason_code,detail_int)
                 VALUES (?1,?2,?3,?4,?5,?6)",
                params![
                    row.ts_ms,
                    row.source.as_str(),
                    row.subject,
                    row.state.as_str(),
                    row.reason_code.as_str(),
                    row.detail_int,
                ],
            )?;
        }
        prune_status_history_transaction(&transaction, now_ms)?;
        transaction.commit()
    })?;
    state.rows.append(&mut state.pending);
    prune_memory_snapshot(state, now_ms);
    state.last_flush_ms = Some(now_ms);
    Ok(written)
}

pub fn flush_status_history(db: &Db, now_ms: i64) -> rusqlite::Result<usize> {
    let mut state = memory(db).lock();
    flush_locked(db, &mut state, now_ms, false)
}

pub fn flush_status_history_now(db: &Db, now_ms: i64) -> rusqlite::Result<usize> {
    let mut state = memory(db).lock();
    flush_locked(db, &mut state, now_ms, true)
}

/// Records one completed integrity-check run. Unlike continuous protection
/// states, a weekly observation must advance its timestamp even when the same
/// pass/fail state repeats; otherwise the cadence would immediately look due
/// again. The caller controls the cadence and flushes this bounded row in the
/// same review-worker transaction path.
pub fn record_integrity_check_result(
    db: &Db,
    now_ms: i64,
    result: super::app_health_detectors::IntegrityCheckResult,
) -> rusqlite::Result<bool> {
    let mut state = memory(db).lock();
    ensure_loaded(db, &mut state)?;
    let row = StatusHistoryRow {
        ts_ms: now_ms,
        source: StatusHistorySource::IntegrityCheck,
        subject: "app".to_string(),
        state: match result {
            super::app_health_detectors::IntegrityCheckResult::Pass => StatusHistoryState::Ok,
            super::app_health_detectors::IntegrityCheckResult::Fail => StatusHistoryState::Fail,
        },
        reason_code: StatusReasonCode::QuickCheck,
        detail_int: None,
    };
    if !valid_subject(&row.subject) {
        return Ok(false);
    }
    state.pending.push(row);
    Ok(true)
}

pub fn status_history_snapshot(db: &Db) -> rusqlite::Result<StatusHistorySnapshot> {
    let mut state = memory(db).lock();
    ensure_loaded(db, &mut state)?;
    let mut rows = state.rows.clone();
    rows.extend(state.pending.iter().cloned());
    Ok(StatusHistorySnapshot { rows })
}

pub(crate) fn clear_status_history_transaction(
    transaction: &Transaction<'_>,
) -> rusqlite::Result<usize> {
    transaction.execute("DELETE FROM assistant_status_history", [])
}

#[cfg(test)]
pub(crate) fn reset_status_history_memory(db: &Db) {
    *memory(db).lock() = StatusHistoryMemoryState::default();
}

/// Clears history rows after a user clear/reset without forgetting this
/// process's startup markers, flush schedule, or previous timed-rule
/// observation. Preserving those operational fields prevents a mid-run clear
/// from being mislabeled as an app restart or losing an expiry that happens
/// before the next existing firewall-status poll.
pub(crate) fn clear_status_history_memory(db: &Db) {
    let mut state = memory(db).lock();
    state.loaded = true;
    state.rows.clear();
    state.pending.clear();
}

#[cfg(test)]
pub(crate) fn status_history_snapshot_for_test(
    rows: Vec<StatusHistoryRow>,
) -> StatusHistorySnapshot {
    StatusHistorySnapshot { rows }
}

/// Refreshes the small persisted-row snapshot after maintenance performed in
/// the shared Assistant retention transaction, while preserving this process's
/// startup markers, pending batch, and previous-tick rule observations.
pub(crate) fn reload_status_history_memory(db: &Db) {
    let mut state = memory(db).lock();
    if !state.loaded {
        return;
    }
    if let Ok(rows) = db.with_connection(|conn| load_rows(conn)) {
        state.rows = rows;
    }
}

fn timed_rule_expiry_unix_ms(rule: &FirewallRule) -> Option<i64> {
    match rule.lifetime {
        RuleLifetime::Timed { seconds } if rule.created_unix_ms > 0 => Some(
            rule.created_unix_ms
                .saturating_add(seconds.saturating_mul(1000))
                .min(i64::MAX as u64) as i64,
        ),
        _ => None,
    }
}

fn current_timed_rules(
    status: &FirewallDaemonStatus,
) -> BTreeMap<String, TemporaryRuleObservation> {
    status
        .rules
        .iter()
        .filter_map(|rule| {
            timed_rule_expiry_unix_ms(rule).map(|expires_unix_ms| {
                (
                    rule.id.clone(),
                    TemporaryRuleObservation { expires_unix_ms },
                )
            })
        })
        .collect()
}

/// Records the existing firewall-status poll outcome and timed-rule expiry
/// transitions. It performs no IPC or polling itself and is called only by the
/// existing firewall status worker.
pub fn record_firewall_status_observation(
    db: &Db,
    status: Option<&FirewallDaemonStatus>,
    now_ms: i64,
) -> rusqlite::Result<()> {
    let mut state = memory(db).lock();
    ensure_loaded(db, &mut state)?;
    match status {
        Some(status) => {
            push_observation(
                &mut state,
                StatusHistoryRow {
                    ts_ms: now_ms,
                    source: StatusHistorySource::DaemonReachable,
                    subject: String::new(),
                    state: StatusHistoryState::Ok,
                    reason_code: StatusReasonCode::Observed,
                    detail_int: None,
                },
                true,
            );
            push_observation(
                &mut state,
                StatusHistoryRow {
                    ts_ms: now_ms,
                    source: StatusHistorySource::FirewallEnabled,
                    subject: String::new(),
                    state: if status.enabled {
                        StatusHistoryState::On
                    } else {
                        StatusHistoryState::Off
                    },
                    reason_code: StatusReasonCode::Observed,
                    detail_int: None,
                },
                true,
            );
            let current = current_timed_rules(status);
            if state.temporary_rules_primed {
                let expired = state
                    .temporary_rules
                    .iter()
                    .filter(|(id, previous)| {
                        !current.contains_key(*id) && previous.expires_unix_ms <= now_ms
                    })
                    .map(|(id, previous)| StatusHistoryRow {
                        ts_ms: previous.expires_unix_ms,
                        source: StatusHistorySource::RuleExpiry,
                        subject: id.clone(),
                        state: StatusHistoryState::Expired,
                        reason_code: StatusReasonCode::LifetimeExpired,
                        detail_int: None,
                    })
                    .collect::<Vec<_>>();
                for row in expired {
                    // Expiry is an event transition detected from the previous
                    // and current timed-rule sets. Reusing the same rule id for a
                    // later temporary rule must be able to produce another event;
                    // unlike continuous firewall/daemon states, an already expired
                    // history row must not suppress that later independent expiry.
                    if valid_subject(&row.subject) {
                        state.pending.push(row);
                    }
                }
            }
            state.temporary_rules = current;
            state.temporary_rules_primed = true;
        }
        None => {
            push_observation(
                &mut state,
                StatusHistoryRow {
                    ts_ms: now_ms,
                    source: StatusHistorySource::DaemonReachable,
                    subject: String::new(),
                    state: StatusHistoryState::Fail,
                    reason_code: StatusReasonCode::IpcError,
                    detail_int: None,
                },
                true,
            );
            push_observation(
                &mut state,
                StatusHistoryRow {
                    ts_ms: now_ms,
                    source: StatusHistorySource::FirewallEnabled,
                    subject: String::new(),
                    state: StatusHistoryState::Unavailable,
                    reason_code: StatusReasonCode::IpcError,
                    detail_int: None,
                },
                true,
            );
        }
    }
    flush_locked(db, &mut state, now_ms, false)?;
    Ok(())
}

pub fn classify_list_update_error(error: &str) -> StatusReasonCode {
    let lower = error.to_ascii_lowercase();
    if lower.starts_with("http status:") || lower.contains("http status:") {
        StatusReasonCode::HttpStatus
    } else if lower.contains("timeout") || lower.contains("timed out") {
        StatusReasonCode::Timeout
    } else if lower.contains("produced no supported entries")
        || lower.contains("shrank from")
        || lower.contains("parse")
        || lower.contains("invalid utf")
    {
        StatusReasonCode::Parse
    } else if lower.starts_with("io:")
        || lower.contains("host not found")
        || lower.contains("connection failed")
        || lower.contains("network")
        || lower.contains("no route")
        || lower.contains("dns")
        || lower.starts_with("protocol:")
        || lower.contains("too many redirects")
        || lower.contains("tls")
    {
        StatusReasonCode::Network
    } else {
        StatusReasonCode::Other
    }
}

/// Records one completed remote list refresh. The consecutive count is the raw
/// per-list failure streak; evaluator logic separately honours the owner-approved
/// network-outage exclusion by counting only HTTP-status, parse, and timeout rows.
pub fn record_list_update_outcome(
    db: &Db,
    list_id: u32,
    success: bool,
    failure_reason: StatusReasonCode,
    now_ms: i64,
) -> rusqlite::Result<bool> {
    let subject = list_id.to_string();
    let mut state = memory(db).lock();
    ensure_loaded(db, &mut state)?;
    let previous_failures = latest_row(&state, StatusHistorySource::ListUpdate, &subject)
        .filter(|row| row.state == StatusHistoryState::Fail)
        .and_then(|row| row.detail_int)
        .unwrap_or(0)
        .max(0);
    let row = if success {
        StatusHistoryRow {
            ts_ms: now_ms,
            source: StatusHistorySource::ListUpdate,
            subject,
            state: StatusHistoryState::Ok,
            reason_code: StatusReasonCode::Ok,
            detail_int: Some(0),
        }
    } else {
        StatusHistoryRow {
            ts_ms: now_ms,
            source: StatusHistorySource::ListUpdate,
            subject,
            state: StatusHistoryState::Fail,
            reason_code: failure_reason,
            detail_int: Some(previous_failures.saturating_add(1)),
        }
    };
    let accepted = push_observation(&mut state, row, false);
    flush_locked(db, &mut state, now_ms, false)?;
    Ok(accepted)
}

#[cfg(test)]
pub(crate) fn pending_status_history_rows(db: &Db) -> usize {
    memory(db).lock().pending.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(
        ts_ms: i64,
        source: StatusHistorySource,
        subject: &str,
        state: StatusHistoryState,
        reason_code: StatusReasonCode,
        detail_int: Option<i64>,
    ) -> StatusHistoryRow {
        StatusHistoryRow {
            ts_ms,
            source,
            subject: subject.into(),
            state,
            reason_code,
            detail_int,
        }
    }

    fn count_rows(db: &Db) -> usize {
        db.with_connection(|conn| {
            conn.query_row("SELECT COUNT(*) FROM assistant_status_history", [], |row| {
                row.get::<_, i64>(0)
            })
        })
        .expect("status rows count") as usize
    }

    #[test]
    fn writer_records_startup_once_and_state_transitions_only() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let firewall_on = FirewallDaemonStatus {
            enabled: true,
            ..FirewallDaemonStatus::default()
        };
        record_firewall_status_observation(&db, Some(&firewall_on), 1_000)
            .expect("first observation records");
        assert_eq!(flush_status_history_now(&db, 1_001).expect("flush"), 0);
        record_firewall_status_observation(&db, Some(&firewall_on), 2_000)
            .expect("duplicate observation accepted");
        assert_eq!(pending_status_history_rows(&db), 0);

        let firewall_off = FirewallDaemonStatus {
            enabled: false,
            ..FirewallDaemonStatus::default()
        };
        record_firewall_status_observation(&db, Some(&firewall_off), 62_000)
            .expect("off transition records");
        assert_eq!(count_rows(&db), 3);
        let snapshot = status_history_snapshot(&db).expect("snapshot loads");
        assert_eq!(
            snapshot.continuous_state_since(
                StatusHistorySource::FirewallEnabled,
                "",
                StatusHistoryState::Off,
            ),
            Some(62_000)
        );
    }

    #[test]
    fn daemon_errors_record_unavailable_and_recovery_transitions() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        record_firewall_status_observation(&db, None, 1_000).expect("error observation records");
        assert_eq!(count_rows(&db), 2);
        record_firewall_status_observation(&db, None, 2_000)
            .expect("duplicate error observation is accepted");
        assert_eq!(pending_status_history_rows(&db), 0);

        let firewall_on = FirewallDaemonStatus {
            enabled: true,
            ..FirewallDaemonStatus::default()
        };
        record_firewall_status_observation(&db, Some(&firewall_on), 62_000)
            .expect("recovery records");
        assert_eq!(count_rows(&db), 4);
        let snapshot = status_history_snapshot(&db).expect("snapshot loads");
        assert_eq!(
            snapshot.continuous_state_since(
                StatusHistorySource::DaemonReachable,
                "",
                StatusHistoryState::Fail,
            ),
            None
        );
        assert!(snapshot.rows().iter().any(|row| {
            row.source == StatusHistorySource::FirewallEnabled
                && row.state == StatusHistoryState::Unavailable
        }));
    }

    #[test]
    fn duplicate_startup_state_starts_a_new_conservative_observation_epoch() {
        let snapshot = StatusHistorySnapshot {
            rows: vec![
                row(
                    1_000,
                    StatusHistorySource::FirewallEnabled,
                    "",
                    StatusHistoryState::Off,
                    StatusReasonCode::Observed,
                    None,
                ),
                row(
                    2_000,
                    StatusHistorySource::FirewallEnabled,
                    "",
                    StatusHistoryState::Off,
                    StatusReasonCode::Startup,
                    None,
                ),
            ],
        };
        assert_eq!(
            snapshot.continuous_state_since(
                StatusHistorySource::FirewallEnabled,
                "",
                StatusHistoryState::Off,
            ),
            Some(2_000),
            "an app-start row must not bridge the unobserved interval while the app was not running"
        );
    }

    #[test]
    fn existing_rule_id_text_is_not_dropped_by_subject_validation() {
        assert!(valid_subject("temporary rule é,+"));
        assert!(!valid_subject(&"x".repeat(129)));
    }

    #[test]
    fn list_update_error_classification_uses_the_fixed_reason_enum() {
        assert_eq!(
            classify_list_update_error("http status: 500"),
            StatusReasonCode::HttpStatus
        );
        assert_eq!(
            classify_list_update_error("timeout: global timeout"),
            StatusReasonCode::Timeout
        );
        assert_eq!(
            classify_list_update_error(
                "adblock update produced no supported entries; keeping the previous version"
            ),
            StatusReasonCode::Parse
        );
        assert_eq!(
            classify_list_update_error("adblock update shrank from 100 to 10 entries (>80%)"),
            StatusReasonCode::Parse
        );
        assert_eq!(
            classify_list_update_error("io: connection refused"),
            StatusReasonCode::Network
        );
        assert_eq!(
            classify_list_update_error("daemon rejected the replacement"),
            StatusReasonCode::Other
        );
    }

    #[test]
    fn list_failures_accumulate_and_success_resets() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        for ts in [1_000, 61_100, 121_100] {
            record_list_update_outcome(&db, 7, false, StatusReasonCode::HttpStatus, ts)
                .expect("failure records");
        }
        let snapshot = status_history_snapshot(&db).expect("snapshot loads");
        let state = snapshot.list_update_state(7).expect("list state exists");
        assert_eq!(state.raw_consecutive_failures, 3);
        assert_eq!(state.countable_consecutive_failures, 3);
        record_list_update_outcome(&db, 7, true, StatusReasonCode::Ok, 181_100)
            .expect("success records");
        let state = status_history_snapshot(&db)
            .expect("snapshot loads")
            .list_update_state(7)
            .expect("list state exists");
        assert_eq!(state.raw_consecutive_failures, 0);
        assert_eq!(state.countable_consecutive_failures, 0);
        assert_eq!(state.last_failure_ms, Some(121_100));
        assert_eq!(
            state.last_failure_reason,
            Some(StatusReasonCode::HttpStatus)
        );
    }

    #[test]
    fn network_failure_breaks_countable_but_not_raw_streak() {
        let snapshot = StatusHistorySnapshot {
            rows: vec![
                row(
                    1_000,
                    StatusHistorySource::ListUpdate,
                    "7",
                    StatusHistoryState::Fail,
                    StatusReasonCode::HttpStatus,
                    Some(1),
                ),
                row(
                    2_000,
                    StatusHistorySource::ListUpdate,
                    "7",
                    StatusHistoryState::Fail,
                    StatusReasonCode::Network,
                    Some(2),
                ),
                row(
                    3_000,
                    StatusHistorySource::ListUpdate,
                    "7",
                    StatusHistoryState::Fail,
                    StatusReasonCode::Timeout,
                    Some(3),
                ),
            ],
        };
        let state = snapshot.list_update_state(7).expect("list state exists");
        assert_eq!(state.raw_consecutive_failures, 3);
        assert_eq!(state.countable_consecutive_failures, 1);
    }

    #[test]
    fn cap_evicts_oldest_event_time_rather_than_insertion_order() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let now = STATUS_HISTORY_RETENTION_MS + 100_000;
        db.with_connection(|conn| {
            conn.execute(
                "INSERT INTO assistant_status_history
                 (ts_ms,source,subject,state,reason_code,detail_int)
                 VALUES (?1,'rule_expiry','keep','expired','lifetime_expired',NULL)",
                params![now - 1_000],
            )?;
            for index in 0..2_000_i64 {
                conn.execute(
                    "INSERT INTO assistant_status_history
                     (ts_ms,source,subject,state,reason_code,detail_int)
                     VALUES (?1,'rule_expiry',?2,'expired','lifetime_expired',NULL)",
                    params![now - 3_000 + index, format!("old-{index}")],
                )?;
            }
            Ok::<(), rusqlite::Error>(())
        })
        .expect("fixture rows insert");
        record_list_update_outcome(&db, 7, true, StatusReasonCode::Ok, now)
            .expect("outcome records");
        assert_eq!(count_rows(&db), STATUS_HISTORY_MAX_ROWS);
        let kept = db
            .with_connection(|conn| {
                conn.query_row(
                    "SELECT COUNT(*) FROM assistant_status_history WHERE subject='keep'",
                    [],
                    |row| row.get::<_, i64>(0),
                )
            })
            .expect("kept row count");
        assert_eq!(kept, 1);
        assert!(
            status_history_snapshot(&db)
                .expect("snapshot loads")
                .rows()
                .iter()
                .any(|row| row.subject == "keep")
        );
    }

    #[test]
    fn retention_and_cap_are_enforced_on_flush_and_survive_reload() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let now = STATUS_HISTORY_RETENTION_MS + 100_000;
        db.with_connection(|conn| {
            conn.execute(
                "INSERT INTO assistant_status_history
                 (ts_ms,source,subject,state,reason_code,detail_int)
                 VALUES (1,'firewall_enabled','','off','observed',NULL)",
                [],
            )?;
            for index in 0..2_030_i64 {
                conn.execute(
                    "INSERT INTO assistant_status_history
                     (ts_ms,source,subject,state,reason_code,detail_int)
                     VALUES (?1,'firewall_enabled','','off','observed',NULL)",
                    params![now - 50_000 + index],
                )?;
            }
            Ok::<(), rusqlite::Error>(())
        })
        .expect("fixture rows insert");
        record_list_update_outcome(&db, 7, true, StatusReasonCode::Ok, now)
            .expect("outcome records");
        assert_eq!(
            flush_status_history_now(&db, now).expect("flush succeeds"),
            0
        );
        assert_eq!(count_rows(&db), STATUS_HISTORY_MAX_ROWS);
        let snapshot = status_history_snapshot(&db).expect("snapshot reloads");
        assert!(snapshot.rows().len() <= STATUS_HISTORY_MAX_ROWS);
        assert!(
            snapshot
                .rows()
                .iter()
                .all(|row| row.ts_ms >= now - STATUS_HISTORY_RETENTION_MS)
        );
        assert!(
            snapshot
                .rows()
                .iter()
                .any(|row| row.source == StatusHistorySource::ListUpdate)
        );
    }

    #[test]
    fn repeated_expiry_of_the_same_rule_id_keeps_only_the_latest_identity() {
        let snapshot = StatusHistorySnapshot {
            rows: vec![
                row(
                    1_000,
                    StatusHistorySource::RuleExpiry,
                    "temporary-browser",
                    StatusHistoryState::Expired,
                    StatusReasonCode::LifetimeExpired,
                    None,
                ),
                row(
                    2_000,
                    StatusHistorySource::RuleExpiry,
                    "temporary-browser",
                    StatusHistoryState::Expired,
                    StatusReasonCode::LifetimeExpired,
                    None,
                ),
            ],
        };
        assert_eq!(
            snapshot.expired_rules_since(0),
            vec![("temporary-browser".to_string(), 2_000)]
        );
    }

    #[test]
    fn clear_transaction_and_memory_reset_empty_store_a() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        record_list_update_outcome(&db, 7, false, StatusReasonCode::Timeout, 1_000)
            .expect("failure records");
        assert!(count_rows(&db) > 0);
        db.with_connection(|conn| {
            let transaction = conn.transaction()?;
            clear_status_history_transaction(&transaction)?;
            transaction.commit()
        })
        .expect("clear transaction commits");
        reset_status_history_memory(&db);
        assert_eq!(count_rows(&db), 0);
        assert!(
            status_history_snapshot(&db)
                .expect("snapshot loads")
                .rows()
                .is_empty()
        );
    }
    #[test]
    fn clear_memory_preserves_rule_observation_and_does_not_fake_a_restart() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let expiring = FirewallRule {
            id: "temporary-browser".into(),
            lifetime: RuleLifetime::Timed { seconds: 10 },
            created_unix_ms: 1_000,
            ..FirewallRule::default()
        };
        let with_rule = FirewallDaemonStatus {
            enabled: true,
            rules: vec![expiring],
            ..FirewallDaemonStatus::default()
        };
        record_firewall_status_observation(&db, Some(&with_rule), 2_000)
            .expect("initial timed-rule observation primes");
        db.with_connection(|conn| {
            let transaction = conn.transaction()?;
            clear_status_history_transaction(&transaction)?;
            transaction.commit()
        })
        .expect("clear transaction commits");
        clear_status_history_memory(&db);

        let without_rule = FirewallDaemonStatus {
            enabled: true,
            ..FirewallDaemonStatus::default()
        };
        record_firewall_status_observation(&db, Some(&without_rule), 11_001)
            .expect("post-clear expiry is evaluated");
        let snapshot = status_history_snapshot(&db).expect("snapshot loads");
        assert_eq!(
            snapshot.expired_rules_since(0),
            vec![("temporary-browser".to_string(), 11_000)]
        );
        assert!(
            snapshot.rows().iter().all(|row| {
                row.source != StatusHistorySource::FirewallEnabled
                    || row.reason_code != StatusReasonCode::Startup
            }),
            "a mid-run clear must not invent a second app-start row"
        );
    }

    #[test]
    fn batching_keeps_transition_in_memory_until_the_one_transaction_flush() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let firewall_on = FirewallDaemonStatus {
            enabled: true,
            ..FirewallDaemonStatus::default()
        };
        record_firewall_status_observation(&db, Some(&firewall_on), 1_000)
            .expect("startup observation records");
        assert_eq!(count_rows(&db), 2);

        let firewall_off = FirewallDaemonStatus {
            enabled: false,
            ..FirewallDaemonStatus::default()
        };
        record_firewall_status_observation(&db, Some(&firewall_off), 2_000)
            .expect("off transition is accepted");
        assert_eq!(
            count_rows(&db),
            2,
            "the next transition remains pending inside the 60 second batch"
        );
        let snapshot = status_history_snapshot(&db).expect("snapshot loads");
        assert_eq!(
            snapshot.continuous_state_since(
                StatusHistorySource::FirewallEnabled,
                "",
                StatusHistoryState::Off,
            ),
            Some(2_000),
            "the in-memory snapshot includes the pending transition without scanning SQLite"
        );

        record_firewall_status_observation(&db, Some(&firewall_off), 61_000)
            .expect("later observation records");
        assert_eq!(count_rows(&db), 3);
    }

    #[test]
    fn timed_rule_expiry_is_recorded_but_early_deletion_is_not() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let mut expiring = FirewallRule {
            id: "temporary-browser".into(),
            lifetime: RuleLifetime::Timed { seconds: 10 },
            created_unix_ms: 1_000,
            ..FirewallRule::default()
        };
        let with_rule = FirewallDaemonStatus {
            enabled: true,
            rules: vec![expiring.clone()],
            ..FirewallDaemonStatus::default()
        };
        record_firewall_status_observation(&db, Some(&with_rule), 2_000)
            .expect("initial timed-rule observation primes");
        let without_rule = FirewallDaemonStatus {
            enabled: true,
            ..FirewallDaemonStatus::default()
        };
        record_firewall_status_observation(&db, Some(&without_rule), 11_001)
            .expect("missing expired rule is evaluated");
        let snapshot = status_history_snapshot(&db).expect("snapshot loads");
        assert_eq!(
            snapshot.expired_rules_since(0),
            vec![("temporary-browser".to_string(), 11_000)]
        );

        expiring.created_unix_ms = 20_000;
        let with_unexpired = FirewallDaemonStatus {
            enabled: true,
            rules: vec![expiring],
            ..FirewallDaemonStatus::default()
        };
        record_firewall_status_observation(&db, Some(&with_unexpired), 21_000)
            .expect("new timed-rule observation primes");
        record_firewall_status_observation(&db, Some(&without_rule), 25_000)
            .expect("early disappearance is evaluated");
        assert_eq!(
            status_history_snapshot(&db)
                .expect("snapshot loads")
                .expired_rules_since(0)
                .len(),
            1,
            "a rule deleted before its computed expiry is not recorded as expired"
        );

        let reused = FirewallRule {
            id: "temporary-browser".into(),
            lifetime: RuleLifetime::Timed { seconds: 10 },
            created_unix_ms: 30_000,
            ..FirewallRule::default()
        };
        let with_reused = FirewallDaemonStatus {
            enabled: true,
            rules: vec![reused],
            ..FirewallDaemonStatus::default()
        };
        record_firewall_status_observation(&db, Some(&with_reused), 31_000)
            .expect("reused rule id observation primes");
        record_firewall_status_observation(&db, Some(&without_rule), 40_001)
            .expect("reused rule id expiry is evaluated");
        let expiry_rows = status_history_snapshot(&db)
            .expect("snapshot loads")
            .rows()
            .iter()
            .filter(|row| {
                row.source == StatusHistorySource::RuleExpiry
                    && row.subject == "temporary-browser"
                    && row.state == StatusHistoryState::Expired
            })
            .count();
        assert_eq!(
            expiry_rows, 2,
            "a later independent expiry is recorded even when an older expiry row exists"
        );
    }

    #[test]
    fn persisted_rows_survive_status_history_memory_restart() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        record_list_update_outcome(&db, 7, false, StatusReasonCode::Timeout, 1_000)
            .expect("failure records");
        assert!(count_rows(&db) > 0);
        reset_status_history_memory(&db);
        let state = status_history_snapshot(&db)
            .expect("snapshot reloads persisted rows")
            .list_update_state(7)
            .expect("list state persists");
        assert_eq!(state.raw_consecutive_failures, 1);
        assert_eq!(state.last_failure_reason, Some(StatusReasonCode::Timeout));
    }

    #[test]
    fn learn_normal_off_does_not_stop_store_a() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        crate::assistant::settings::set_learn_normal_enabled(&db, false);
        let firewall_on = FirewallDaemonStatus {
            enabled: true,
            ..FirewallDaemonStatus::default()
        };
        record_firewall_status_observation(&db, Some(&firewall_on), 1_000)
            .expect("status observation records");
        assert_eq!(count_rows(&db), 2);
    }
}
