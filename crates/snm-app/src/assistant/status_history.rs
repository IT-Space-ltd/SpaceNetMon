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
#[path = "../../../../tests/unit/snm-app/assistant/status_history/test_support.rs"]
pub(crate) mod test_support;

#[cfg(test)]
#[path = "../../../../tests/unit/snm-app/assistant/status_history.rs"]
mod tests;
