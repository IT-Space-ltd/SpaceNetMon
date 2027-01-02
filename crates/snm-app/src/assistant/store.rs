use super::findings::{FindingKind, StableKey};
use crate::db::{Db, analyze_tables_after_clear};
use rusqlite::{Connection, OptionalExtension, Transaction, params, types::Type};
use serde::{Deserialize, Serialize};

const ASSISTANT_CACHE_RETENTION_SECS: i64 = 90 * 24 * 60 * 60;
pub const ASSISTANT_FEEDBACK_RETENTION_SECS: i64 = 365 * 24 * 60 * 60;
pub const ASSISTANT_DATA_SIZE_LIMIT_BYTES: u64 = 10 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DismissalScope {
    Once,
    ThirtyDays,
    AlwaysForItem,
}

impl DismissalScope {
    fn as_str(self) -> &'static str {
        match self {
            Self::Once => "once",
            Self::ThirtyDays => "thirty_days",
            Self::AlwaysForItem => "always_for_item",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "once" => Some(Self::Once),
            "thirty_days" => Some(Self::ThirtyDays),
            "always_for_item" => Some(Self::AlwaysForItem),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssistantDismissal {
    pub finding_key: StableKey,
    pub scope: DismissalScope,
    pub until: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssistantAppMute {
    /// Canonical normalized application key. This is the Scorecard-style
    /// basename identity, not a cryptographic application identity.
    pub app_key: String,
    /// Bounded display text retained for the future Settings muted-list row.
    pub display: String,
    pub created: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedbackVote {
    Up,
    Down,
}

impl FeedbackVote {
    fn as_str(self) -> &'static str {
        match self {
            Self::Up => "up",
            Self::Down => "down",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "up" => Some(Self::Up),
            "down" => Some(Self::Down),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssistantFeedback {
    pub finding_key: StableKey,
    pub vote: FeedbackVote,
    pub created: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssistantCoverage {
    pub finding_kind: FindingKind,
    pub count: u64,
    pub last_seen: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssistantFindingState {
    pub finding_key: StableKey,
    pub first_seen: super::facts::UnixMillis,
    pub last_seen: super::facts::UnixMillis,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AssistantPruneStats {
    pub expired_dismissals: usize,
    pub expired_cache_entries: usize,
    pub expired_feedback_entries: usize,
    pub expired_baseline_destination_rows: usize,
    pub expired_baseline_hourly_rows: usize,
    pub expired_status_history_rows: usize,
    pub expired_network_history_rows: usize,
    pub expired_daily_counter_rows: usize,
    pub size_evicted_cache_entries: usize,
    pub size_evicted_baseline_rows: usize,
    pub size_evicted_network_history_rows: usize,
    pub size_evicted_daily_counter_rows: usize,
    pub size_evicted_status_history_rows: usize,
    pub size_evicted_feedback_entries: usize,
    pub size_evicted_coverage_entries: usize,
    pub size_evicted_finding_states: usize,
    pub size_evicted_dismissals: usize,
    pub size_evicted_app_mutes: usize,
    pub logical_size_bytes: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AssistantResetStats {
    pub dismissals: usize,
    pub cache_entries: usize,
    pub feedback_entries: usize,
    pub coverage_entries: usize,
    pub finding_states: usize,
    pub app_mutes: usize,
    pub baseline_apps: usize,
    pub baseline_destinations: usize,
    pub baseline_hourly_rows: usize,
    pub status_history_rows: usize,
    pub network_apps: usize,
    pub network_ports: usize,
    pub network_countries: usize,
    pub network_devices: usize,
    pub daily_domain_rows: usize,
    pub daily_threat_rows: usize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AssistantLocalDataSummary {
    pub logical_size_bytes: u64,
    pub size_limit_bytes: u64,
    pub dismissals: usize,
    pub cache_entries: usize,
    pub feedback_entries: usize,
    pub coverage_entries: usize,
    pub finding_states: usize,
    pub app_mutes: usize,
    pub baseline_apps: usize,
    pub baseline_destinations: usize,
    pub baseline_hourly_rows: usize,
    pub status_history_rows: usize,
    pub network_apps: usize,
    pub network_ports: usize,
    pub network_countries: usize,
    pub network_devices: usize,
    pub daily_domain_rows: usize,
    pub daily_threat_rows: usize,
}

pub fn save_dismissal(db: &Db, dismissal: &AssistantDismissal) -> rusqlite::Result<()> {
    save_dismissals(db, std::slice::from_ref(dismissal))
}

pub fn save_dismissals(db: &Db, dismissals: &[AssistantDismissal]) -> rusqlite::Result<()> {
    db.with_connection(|conn| {
        let transaction = conn.transaction()?;
        for dismissal in dismissals {
            transaction.execute(
                "INSERT OR REPLACE INTO assistant_dismissals (finding_key,scope,until) VALUES (?1,?2,?3)",
                params![
                    dismissal.finding_key.as_str(),
                    dismissal.scope.as_str(),
                    dismissal.until
                ],
            )?;
        }
        transaction.commit()
    })
}

pub fn delete_dismissal(db: &Db, finding_key: &StableKey) -> rusqlite::Result<bool> {
    db.with_connection(|conn| {
        conn.execute(
            "DELETE FROM assistant_dismissals WHERE finding_key=?1",
            params![finding_key.as_str()],
        )
        .map(|count| count > 0)
    })
}

pub fn dismissals(db: &Db) -> rusqlite::Result<Vec<AssistantDismissal>> {
    db.with_connection(|conn| {
        let mut statement = conn.prepare(
            "SELECT finding_key,scope,until FROM assistant_dismissals ORDER BY finding_key",
        )?;
        statement
            .query_map([], |row| {
                let key = row.get::<_, String>(0)?;
                let scope = row.get::<_, String>(1)?;
                Ok(AssistantDismissal {
                    finding_key: StableKey::from_canonical(key.clone())
                        .map_err(|_| invalid_text_column(0, &key))?,
                    scope: DismissalScope::parse(&scope)
                        .ok_or_else(|| invalid_text_column(1, &scope))?,
                    until: row.get(2)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
    })
}

pub fn save_app_mute(db: &Db, mute: &AssistantAppMute) -> rusqlite::Result<()> {
    let app_key = super::mute::canonical_app_mute_key(&mute.app_key);
    if app_key.is_empty() {
        return Err(rusqlite::Error::InvalidQuery);
    }
    let display = super::facts::sanitize_fact_text(&mute.display)
        .chars()
        .take(160)
        .collect::<String>();
    let display = if display.is_empty() {
        app_key.clone()
    } else {
        display
    };
    db.with_connection(|conn| {
        conn.execute(
            "INSERT OR REPLACE INTO assistant_app_mutes (app_key,display,created) VALUES (?1,?2,?3)",
            params![app_key, display, mute.created],
        )
        .map(|_| ())
    })
}

pub fn app_mutes(db: &Db) -> rusqlite::Result<Vec<AssistantAppMute>> {
    db.with_connection(|conn| {
        let mut statement = conn
            .prepare("SELECT app_key,display,created FROM assistant_app_mutes ORDER BY app_key")?;
        statement
            .query_map([], |row| {
                Ok(AssistantAppMute {
                    app_key: row.get(0)?,
                    display: row.get(1)?,
                    created: row.get(2)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
    })
}

pub fn delete_app_mute(db: &Db, app_key: &str) -> rusqlite::Result<bool> {
    let app_key = super::mute::canonical_app_mute_key(app_key);
    db.with_connection(|conn| {
        conn.execute(
            "DELETE FROM assistant_app_mutes WHERE app_key=?1",
            params![app_key],
        )
        .map(|count| count > 0)
    })
}

pub fn record_feedback(db: &Db, feedback: &AssistantFeedback) -> rusqlite::Result<()> {
    record_feedback_entries(db, std::slice::from_ref(feedback))
}

pub fn record_feedback_entries(
    db: &Db,
    feedback_entries: &[AssistantFeedback],
) -> rusqlite::Result<()> {
    db.with_connection(|conn| {
        let transaction = conn.transaction()?;
        for feedback in feedback_entries {
            transaction.execute(
                "INSERT OR REPLACE INTO assistant_feedback (finding_key,vote,created) VALUES (?1,?2,?3)",
                params![
                    feedback.finding_key.as_str(),
                    feedback.vote.as_str(),
                    feedback.created
                ],
            )?;
        }
        transaction.commit()
    })
}

pub fn feedback_entries(db: &Db) -> rusqlite::Result<Vec<AssistantFeedback>> {
    db.with_connection(|conn| {
        let mut statement = conn.prepare(
            "SELECT finding_key,vote,created FROM assistant_feedback ORDER BY finding_key",
        )?;
        statement
            .query_map([], |row| {
                let key = row.get::<_, String>(0)?;
                let vote = row.get::<_, String>(1)?;
                Ok(AssistantFeedback {
                    finding_key: StableKey::from_canonical(key.clone())
                        .map_err(|_| invalid_text_column(0, &key))?,
                    vote: FeedbackVote::parse(&vote)
                        .ok_or_else(|| invalid_text_column(1, &vote))?,
                    created: row.get(2)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
    })
}

pub fn replace_finding_states(db: &Db, states: &[AssistantFindingState]) -> rusqlite::Result<()> {
    let mut states = states.to_vec();
    states.sort_by(|left, right| left.finding_key.cmp(&right.finding_key));
    states.dedup_by(|left, right| left.finding_key == right.finding_key);
    states.truncate(super::review::MAX_RETAINED_FINDINGS);
    db.with_connection(|conn| {
        let transaction = conn.transaction()?;
        transaction.execute("DELETE FROM assistant_finding_state", [])?;
        for state in &states {
            transaction.execute(
                "INSERT INTO assistant_finding_state (finding_key,first_seen_ms,last_seen_ms) VALUES (?1,?2,?3)",
                params![
                    state.finding_key.as_str(),
                    state.first_seen.0,
                    state.last_seen.0
                ],
            )?;
        }
        transaction.commit()
    })
}

pub fn finding_first_seen_map(
    db: &Db,
) -> rusqlite::Result<std::collections::BTreeMap<StableKey, super::facts::UnixMillis>> {
    db.with_connection(|conn| {
        let mut statement = conn.prepare(
            "SELECT finding_key,first_seen_ms FROM assistant_finding_state ORDER BY finding_key",
        )?;
        statement
            .query_map([], |row| {
                let key = row.get::<_, String>(0)?;
                Ok((
                    StableKey::from_canonical(key.clone())
                        .map_err(|_| invalid_text_column(0, &key))?,
                    super::facts::UnixMillis(row.get(1)?),
                ))
            })?
            .collect::<rusqlite::Result<std::collections::BTreeMap<_, _>>>()
    })
}

pub fn save_coverage(db: &Db, coverage: &AssistantCoverage) -> rusqlite::Result<()> {
    db.with_connection(|conn| {
        conn.execute(
            "INSERT OR REPLACE INTO assistant_coverage (finding_kind,count,last_seen) VALUES (?1,?2,?3)",
            params![
                coverage.finding_kind.as_str(),
                coverage.count.min(i64::MAX as u64) as i64,
                coverage.last_seen
            ],
        )
        .map(|_| ())
    })
}

pub fn record_coverage_observations(
    db: &Db,
    observations: &std::collections::BTreeMap<FindingKind, u64>,
    now: i64,
) -> rusqlite::Result<()> {
    db.with_connection(|conn| {
        let transaction = conn.transaction()?;
        for (kind, observed_count) in observations {
            if *observed_count == 0 {
                continue;
            }
            let existing = transaction
                .query_row(
                    "SELECT count FROM assistant_coverage WHERE finding_kind=?1",
                    params![kind.as_str()],
                    |row| row.get::<_, i64>(0),
                )
                .optional()?
                .unwrap_or(0)
                .max(0) as u64;
            transaction.execute(
                "INSERT OR REPLACE INTO assistant_coverage (finding_kind,count,last_seen) VALUES (?1,?2,?3)",
                params![
                    kind.as_str(),
                    existing.saturating_add(*observed_count).min(i64::MAX as u64) as i64,
                    now
                ],
            )?;
        }
        transaction.commit()
    })
}

pub fn coverage_entries(db: &Db) -> rusqlite::Result<Vec<AssistantCoverage>> {
    db.with_connection(|conn| {
        let mut statement = conn.prepare(
            "SELECT finding_kind,count,last_seen FROM assistant_coverage ORDER BY finding_kind",
        )?;
        statement
            .query_map([], |row| {
                let kind = row.get::<_, String>(0)?;
                Ok(AssistantCoverage {
                    finding_kind: FindingKind::new(kind.clone())
                        .map_err(|_| invalid_text_column(0, &kind))?,
                    count: row.get::<_, i64>(1)?.max(0) as u64,
                    last_seen: row.get(2)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
    })
}

pub fn restore_dismissed_findings(db: &Db) -> rusqlite::Result<usize> {
    db.with_connection(|conn| {
        let transaction = conn.transaction()?;
        let restored = transaction.execute("DELETE FROM assistant_dismissals", [])?
            + transaction.execute("DELETE FROM assistant_app_mutes", [])?;
        analyze_tables_after_clear(
            &transaction,
            &["assistant_dismissals", "assistant_app_mutes"],
        )?;
        transaction.commit()?;
        Ok(restored)
    })
}

pub fn reset_assistant_data(db: &Db) -> rusqlite::Result<AssistantResetStats> {
    let stats = db.with_connection(|conn| -> rusqlite::Result<AssistantResetStats> {
        let transaction = conn.transaction()?;
        let status_history_rows = transaction
            .query_row("SELECT COUNT(*) FROM assistant_status_history", [], |row| {
                row.get::<_, i64>(0)
            })?
            .max(0) as usize;
        let baseline = super::baseline::clear_learned_data_transaction(&transaction)?;
        let stats = AssistantResetStats {
            status_history_rows,
            dismissals: transaction.execute("DELETE FROM assistant_dismissals", [])?,
            cache_entries: transaction.execute("DELETE FROM assistant_cache", [])?,
            feedback_entries: transaction.execute("DELETE FROM assistant_feedback", [])?,
            coverage_entries: transaction.execute("DELETE FROM assistant_coverage", [])?,
            finding_states: transaction.execute("DELETE FROM assistant_finding_state", [])?,
            app_mutes: transaction.execute("DELETE FROM assistant_app_mutes", [])?,
            baseline_apps: baseline.apps,
            baseline_destinations: baseline.destinations,
            baseline_hourly_rows: baseline.hourly_rows,
            network_apps: baseline.network_apps,
            network_ports: baseline.network_ports,
            network_countries: baseline.network_countries,
            network_devices: baseline.network_devices,
            daily_domain_rows: baseline.daily_domain_rows,
            daily_threat_rows: baseline.daily_threat_rows,
        };
        analyze_tables_after_clear(
            &transaction,
            &[
                "assistant_dismissals",
                "assistant_cache",
                "assistant_feedback",
                "assistant_coverage",
                "assistant_finding_state",
                "assistant_app_mutes",
                "assistant_status_history",
                "assistant_app_seen",
                "assistant_app_port",
                "assistant_country_seen",
                "assistant_device_history",
                "assistant_domain_daily",
                "assistant_threat_daily",
            ],
        )?;
        transaction.commit()?;
        Ok(stats)
    })?;
    super::status_history::clear_status_history_memory(db);
    Ok(stats)
}

fn table_count(conn: &Connection, table: &str) -> rusqlite::Result<usize> {
    let sql = match table {
        "assistant_dismissals" => "SELECT COUNT(*) FROM assistant_dismissals",
        "assistant_app_mutes" => "SELECT COUNT(*) FROM assistant_app_mutes",
        "assistant_baseline_apps" => "SELECT COUNT(*) FROM assistant_baseline_apps",
        "assistant_baseline_destinations" => "SELECT COUNT(*) FROM assistant_baseline_destinations",
        "assistant_baseline_hourly" => "SELECT COUNT(*) FROM assistant_baseline_hourly",
        "assistant_cache" => "SELECT COUNT(*) FROM assistant_cache",
        "assistant_feedback" => "SELECT COUNT(*) FROM assistant_feedback",
        "assistant_coverage" => "SELECT COUNT(*) FROM assistant_coverage",
        "assistant_finding_state" => "SELECT COUNT(*) FROM assistant_finding_state",
        "assistant_status_history" => "SELECT COUNT(*) FROM assistant_status_history",
        _ => unreachable!("unrecognized assistant table"),
    };
    conn.query_row(sql, [], |row| row.get::<_, i64>(0))
        .map(|count| count.max(0) as usize)
}

pub fn assistant_local_data_summary(db: &Db) -> rusqlite::Result<AssistantLocalDataSummary> {
    db.with_connection(|conn| {
        let (baseline_apps, baseline_destinations, baseline_hourly_rows) =
            super::baseline::baseline_table_counts(conn)?;
        let (network_apps, network_ports, network_countries, network_devices) =
            super::network_history::network_history_table_counts(conn)?;
        let (daily_domain_rows, daily_threat_rows) =
            super::daily_counters::daily_counter_table_counts(conn)?;
        Ok(AssistantLocalDataSummary {
            logical_size_bytes: assistant_logical_size_bytes_conn(conn)?,
            size_limit_bytes: ASSISTANT_DATA_SIZE_LIMIT_BYTES,
            dismissals: table_count(conn, "assistant_dismissals")?,
            cache_entries: table_count(conn, "assistant_cache")?,
            feedback_entries: table_count(conn, "assistant_feedback")?,
            coverage_entries: table_count(conn, "assistant_coverage")?,
            finding_states: table_count(conn, "assistant_finding_state")?,
            app_mutes: table_count(conn, "assistant_app_mutes")?,
            baseline_apps,
            baseline_destinations,
            baseline_hourly_rows,
            status_history_rows: table_count(conn, "assistant_status_history")?,
            network_apps,
            network_ports,
            network_countries,
            network_devices,
            daily_domain_rows,
            daily_threat_rows,
        })
    })
}

pub fn prune_expired(db: &Db, now: i64) -> rusqlite::Result<AssistantPruneStats> {
    maintain_local_data(db, now)
}

pub fn maintain_local_data(db: &Db, now: i64) -> rusqlite::Result<AssistantPruneStats> {
    let stats = db.with_connection(|conn| -> rusqlite::Result<AssistantPruneStats> {
        let transaction = conn.transaction()?;
        let mut stats = AssistantPruneStats {
            expired_dismissals: transaction.execute(
                "DELETE FROM assistant_dismissals WHERE until IS NOT NULL AND until <= ?1",
                params![now],
            )?,
            expired_cache_entries: transaction.execute(
                "DELETE FROM assistant_cache WHERE created < ?1",
                params![now.saturating_sub(ASSISTANT_CACHE_RETENTION_SECS)],
            )?,
            expired_feedback_entries: transaction.execute(
                "DELETE FROM assistant_feedback WHERE created < ?1",
                params![now.saturating_sub(ASSISTANT_FEEDBACK_RETENTION_SECS)],
            )?,
            ..AssistantPruneStats::default()
        };
        let (expired_destinations, expired_hourly) =
            super::baseline::prune_baseline_retention(&transaction, now)?;
        stats.expired_baseline_destination_rows = expired_destinations;
        stats.expired_baseline_hourly_rows = expired_hourly;
        stats.expired_status_history_rows = transaction.execute(
            "DELETE FROM assistant_status_history WHERE ts_ms < ?1",
            params![
                now.saturating_mul(1000)
                    .saturating_sub(super::status_history::STATUS_HISTORY_RETENTION_MS)
            ],
        )?;
        stats.expired_network_history_rows =
            super::network_history::prune_network_history_retention(
                &transaction,
                now.saturating_mul(1000),
            )?
            .saturating_add(super::network_history::prune_network_history_caps(
                &transaction,
            )?);
        stats.expired_daily_counter_rows = super::daily_counters::prune_daily_counters_transaction(
            &transaction,
            now.saturating_mul(1000),
        )?;
        enforce_size_limit(&transaction, &mut stats)?;
        stats.logical_size_bytes = assistant_logical_size_bytes_conn(&transaction)?;
        transaction.commit()?;
        Ok(stats)
    })?;
    super::status_history::reload_status_history_memory(db);
    Ok(stats)
}

fn delete_cache_size_excess(
    transaction: &Transaction<'_>,
    bytes_to_free: i64,
) -> rusqlite::Result<usize> {
    transaction.execute(
        "WITH ordered AS (
            SELECT cache_key, row_bytes,
                SUM(row_bytes) OVER (
                    ORDER BY created ASC, cache_key ASC ROWS UNBOUNDED PRECEDING
                ) AS cumulative_bytes
            FROM (
                SELECT cache_key, created,
                    LENGTH(CAST(cache_key AS BLOB))+LENGTH(CAST(text AS BLOB))+8 AS row_bytes
                FROM assistant_cache
            )
        )
        DELETE FROM assistant_cache WHERE cache_key IN (
            SELECT cache_key FROM ordered WHERE cumulative_bytes - row_bytes < ?1
        )",
        params![bytes_to_free],
    )
}

fn delete_baseline_rows_size_excess(
    transaction: &Transaction<'_>,
    bytes_to_free: i64,
) -> rusqlite::Result<usize> {
    super::baseline::delete_baseline_size_excess(transaction, bytes_to_free)
}

fn delete_network_history_size_excess(
    transaction: &Transaction<'_>,
    bytes_to_free: i64,
) -> rusqlite::Result<usize> {
    super::network_history::delete_network_history_size_excess(transaction, bytes_to_free)
}

fn delete_daily_counter_size_excess(
    transaction: &Transaction<'_>,
    bytes_to_free: i64,
) -> rusqlite::Result<usize> {
    super::daily_counters::delete_daily_counter_size_excess(transaction, bytes_to_free)
}

fn delete_status_history_size_excess(
    transaction: &Transaction<'_>,
    bytes_to_free: i64,
) -> rusqlite::Result<usize> {
    transaction.execute(
        "WITH ordered AS (
            SELECT id, row_bytes,
                SUM(row_bytes) OVER (
                    ORDER BY ts_ms ASC, id ASC ROWS UNBOUNDED PRECEDING
                ) AS cumulative_bytes
            FROM (
                SELECT id, ts_ms,
                    16+LENGTH(CAST(source AS BLOB))+LENGTH(CAST(subject AS BLOB))
                        +LENGTH(CAST(state AS BLOB))+LENGTH(CAST(reason_code AS BLOB))
                        +(CASE WHEN detail_int IS NULL THEN 0 ELSE 8 END) AS row_bytes
                FROM assistant_status_history
            )
        )
        DELETE FROM assistant_status_history WHERE id IN (
            SELECT id FROM ordered WHERE cumulative_bytes - row_bytes < ?1
        )",
        params![bytes_to_free],
    )
}

fn delete_feedback_size_excess(
    transaction: &Transaction<'_>,
    bytes_to_free: i64,
) -> rusqlite::Result<usize> {
    transaction.execute(
        "WITH ordered AS (
            SELECT finding_key, row_bytes,
                SUM(row_bytes) OVER (
                    ORDER BY created ASC, finding_key ASC ROWS UNBOUNDED PRECEDING
                ) AS cumulative_bytes
            FROM (
                SELECT finding_key, created,
                    LENGTH(CAST(finding_key AS BLOB))+LENGTH(CAST(vote AS BLOB))+8 AS row_bytes
                FROM assistant_feedback
            )
        )
        DELETE FROM assistant_feedback WHERE finding_key IN (
            SELECT finding_key FROM ordered WHERE cumulative_bytes - row_bytes < ?1
        )",
        params![bytes_to_free],
    )
}

fn delete_coverage_size_excess(
    transaction: &Transaction<'_>,
    bytes_to_free: i64,
) -> rusqlite::Result<usize> {
    transaction.execute(
        "WITH ordered AS (
            SELECT finding_kind, row_bytes,
                SUM(row_bytes) OVER (
                    ORDER BY last_seen ASC, finding_kind ASC ROWS UNBOUNDED PRECEDING
                ) AS cumulative_bytes
            FROM (
                SELECT finding_kind, last_seen,
                    LENGTH(CAST(finding_kind AS BLOB))+16 AS row_bytes
                FROM assistant_coverage
            )
        )
        DELETE FROM assistant_coverage WHERE finding_kind IN (
            SELECT finding_kind FROM ordered WHERE cumulative_bytes - row_bytes < ?1
        )",
        params![bytes_to_free],
    )
}

fn delete_finding_state_size_excess(
    transaction: &Transaction<'_>,
    bytes_to_free: i64,
) -> rusqlite::Result<usize> {
    transaction.execute(
        "WITH ordered AS (
            SELECT finding_key, row_bytes,
                SUM(row_bytes) OVER (
                    ORDER BY last_seen_ms ASC, finding_key ASC ROWS UNBOUNDED PRECEDING
                ) AS cumulative_bytes
            FROM (
                SELECT finding_key, last_seen_ms,
                    LENGTH(CAST(finding_key AS BLOB))+16 AS row_bytes
                FROM assistant_finding_state
            )
        )
        DELETE FROM assistant_finding_state WHERE finding_key IN (
            SELECT finding_key FROM ordered WHERE cumulative_bytes - row_bytes < ?1
        )",
        params![bytes_to_free],
    )
}

fn delete_dismissal_size_excess(
    transaction: &Transaction<'_>,
    bytes_to_free: i64,
) -> rusqlite::Result<usize> {
    transaction.execute(
        "WITH ordered AS (
            SELECT finding_key, row_bytes,
                SUM(row_bytes) OVER (
                    ORDER BY persistence_rank ASC, COALESCE(until, 0) ASC, finding_key ASC
                    ROWS UNBOUNDED PRECEDING
                ) AS cumulative_bytes
            FROM (
                SELECT finding_key, until,
                    CASE scope WHEN 'once' THEN 0 WHEN 'thirty_days' THEN 1 ELSE 2 END AS persistence_rank,
                    LENGTH(CAST(finding_key AS BLOB))+LENGTH(CAST(scope AS BLOB))
                        +(CASE WHEN until IS NULL THEN 0 ELSE 8 END) AS row_bytes
                FROM assistant_dismissals
            )
        )
        DELETE FROM assistant_dismissals WHERE finding_key IN (
            SELECT finding_key FROM ordered WHERE cumulative_bytes - row_bytes < ?1
        )",
        params![bytes_to_free],
    )
}

fn delete_app_mute_size_excess(
    transaction: &Transaction<'_>,
    bytes_to_free: i64,
) -> rusqlite::Result<usize> {
    transaction.execute(
        "WITH ordered AS (
            SELECT app_key, row_bytes,
                SUM(row_bytes) OVER (
                    ORDER BY created ASC, app_key ASC ROWS UNBOUNDED PRECEDING
                ) AS cumulative_bytes
            FROM (
                SELECT app_key, created,
                    LENGTH(CAST(app_key AS BLOB))+LENGTH(CAST(display AS BLOB))+8 AS row_bytes
                FROM assistant_app_mutes
            )
        )
        DELETE FROM assistant_app_mutes WHERE app_key IN (
            SELECT app_key FROM ordered WHERE cumulative_bytes - row_bytes < ?1
        )",
        params![bytes_to_free],
    )
}

fn enforce_table_size_limit(
    transaction: &Transaction<'_>,
    logical_size_bytes: &mut u64,
    delete_size_excess: impl Fn(&Transaction<'_>, i64) -> rusqlite::Result<usize>,
    evicted_entries: &mut usize,
) -> rusqlite::Result<()> {
    while *logical_size_bytes > ASSISTANT_DATA_SIZE_LIMIT_BYTES {
        let bytes_to_free =
            (*logical_size_bytes - ASSISTANT_DATA_SIZE_LIMIT_BYTES).min(i64::MAX as u64) as i64;
        let deleted = delete_size_excess(transaction, bytes_to_free)?;
        if deleted == 0 {
            break;
        }
        *evicted_entries += deleted;
        *logical_size_bytes = assistant_logical_size_bytes_conn(transaction)?;
    }
    Ok(())
}

fn enforce_size_limit(
    transaction: &Transaction<'_>,
    stats: &mut AssistantPruneStats,
) -> rusqlite::Result<()> {
    let mut logical_size_bytes = assistant_logical_size_bytes_conn(transaction)?;
    enforce_table_size_limit(
        transaction,
        &mut logical_size_bytes,
        delete_cache_size_excess,
        &mut stats.size_evicted_cache_entries,
    )?;
    enforce_table_size_limit(
        transaction,
        &mut logical_size_bytes,
        delete_baseline_rows_size_excess,
        &mut stats.size_evicted_baseline_rows,
    )?;
    enforce_table_size_limit(
        transaction,
        &mut logical_size_bytes,
        delete_network_history_size_excess,
        &mut stats.size_evicted_network_history_rows,
    )?;
    enforce_table_size_limit(
        transaction,
        &mut logical_size_bytes,
        delete_daily_counter_size_excess,
        &mut stats.size_evicted_daily_counter_rows,
    )?;
    enforce_table_size_limit(
        transaction,
        &mut logical_size_bytes,
        delete_status_history_size_excess,
        &mut stats.size_evicted_status_history_rows,
    )?;
    enforce_table_size_limit(
        transaction,
        &mut logical_size_bytes,
        delete_feedback_size_excess,
        &mut stats.size_evicted_feedback_entries,
    )?;
    enforce_table_size_limit(
        transaction,
        &mut logical_size_bytes,
        delete_coverage_size_excess,
        &mut stats.size_evicted_coverage_entries,
    )?;
    enforce_table_size_limit(
        transaction,
        &mut logical_size_bytes,
        delete_finding_state_size_excess,
        &mut stats.size_evicted_finding_states,
    )?;
    enforce_table_size_limit(
        transaction,
        &mut logical_size_bytes,
        delete_dismissal_size_excess,
        &mut stats.size_evicted_dismissals,
    )?;
    enforce_table_size_limit(
        transaction,
        &mut logical_size_bytes,
        delete_app_mute_size_excess,
        &mut stats.size_evicted_app_mutes,
    )
}

fn assistant_logical_size_bytes_conn(conn: &Connection) -> rusqlite::Result<u64> {
    let assistant_bytes = conn.query_row(
        "SELECT
            COALESCE((SELECT SUM(LENGTH(CAST(finding_key AS BLOB))+LENGTH(CAST(scope AS BLOB))+(CASE WHEN until IS NULL THEN 0 ELSE 8 END)) FROM assistant_dismissals),0) +
            COALESCE((SELECT SUM(LENGTH(CAST(app_key AS BLOB))+LENGTH(CAST(display AS BLOB))+8) FROM assistant_app_mutes),0) +
            COALESCE((SELECT SUM(LENGTH(CAST(cache_key AS BLOB))+LENGTH(CAST(text AS BLOB))+8) FROM assistant_cache),0) +
            COALESCE((SELECT SUM(LENGTH(CAST(finding_key AS BLOB))+LENGTH(CAST(vote AS BLOB))+8) FROM assistant_feedback),0) +
            COALESCE((SELECT SUM(LENGTH(CAST(finding_kind AS BLOB))+16) FROM assistant_coverage),0) +
            COALESCE((SELECT SUM(LENGTH(CAST(finding_key AS BLOB))+16) FROM assistant_finding_state),0) +
            COALESCE((SELECT SUM(16+LENGTH(CAST(source AS BLOB))+LENGTH(CAST(subject AS BLOB))+LENGTH(CAST(state AS BLOB))+LENGTH(CAST(reason_code AS BLOB))+(CASE WHEN detail_int IS NULL THEN 0 ELSE 8 END)) FROM assistant_status_history),0)",
        [],
        |row| row.get::<_, i64>(0),
    )?;
    Ok((assistant_bytes
        + super::baseline::baseline_logical_size_bytes_conn(conn)?
        + super::network_history::network_history_logical_size_bytes_conn(conn)?
        + super::daily_counters::daily_counter_logical_size_bytes_conn(conn)?)
    .max(0) as u64)
}

pub fn assistant_logical_size_bytes(db: &Db) -> rusqlite::Result<u64> {
    db.with_connection(|conn| assistant_logical_size_bytes_conn(conn))
}

fn invalid_text_column(column: usize, value: &str) -> rusqlite::Error {
    rusqlite::Error::InvalidColumnType(column, value.to_owned(), Type::Text)
}

#[cfg(test)]
#[path = "../../../../tests/unit/snm-app/assistant/store.rs"]
mod tests;
