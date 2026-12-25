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
mod tests {
    use super::*;
    use crate::assistant::baseline;
    use crate::assistant::facts::FactMap;
    use crate::assistant::facts::UnixMillis;
    use crate::assistant::findings::{Finding, Severity};
    use crate::assistant::findings::{FindingKind, Subject, SubjectKind};
    use crate::assistant::playbooks::PlaybookReference;

    fn stable_key(text: &str) -> StableKey {
        let finding = Finding::new(
            FindingKind::new("PB-R01").expect("valid kind"),
            Severity::Low,
            Subject::new(SubjectKind::Rule, text).expect("valid subject"),
            FactMap::new(),
            UnixMillis(0),
            PlaybookReference::new("PB-R01").expect("valid playbook"),
        );
        finding.stable_key()
    }

    fn insert_legacy_cache_row(db: &Db, key: &str, text: &str, created: i64) {
        db.with_connection(|conn| {
            conn.execute(
                "INSERT OR REPLACE INTO assistant_cache (cache_key,text,created) VALUES (?1,?2,?3)",
                params![key, text, created],
            )
        })
        .expect("legacy cache row inserts");
    }

    fn legacy_cache_row_exists(db: &Db, key: &str) -> bool {
        db.with_connection(|conn| {
            conn.query_row(
                "SELECT COUNT(*) FROM assistant_cache WHERE cache_key=?1",
                params![key],
                |row| row.get::<_, i64>(0),
            )
        })
        .expect("legacy cache row count loads")
            > 0
    }

    fn legacy_cache_row_text(db: &Db, key: &str) -> Option<String> {
        db.with_connection(|conn| {
            conn.query_row(
                "SELECT text FROM assistant_cache WHERE cache_key=?1",
                params![key],
                |row| row.get::<_, String>(0),
            )
            .optional()
        })
        .expect("legacy cache row loads")
    }

    #[test]
    fn assistant_schema_tables_and_columns_are_created_additively() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let tables = db.with_connection(|conn| {
            let mut statement = conn
                .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'assistant_%' ORDER BY name")
                .expect("schema query prepares");
            statement
                .query_map([], |row| row.get::<_, String>(0))
                .expect("schema query runs")
                .collect::<rusqlite::Result<Vec<_>>>()
        })
        .expect("schema rows collect");
        assert_eq!(
            tables,
            [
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

        let cache_sql = db
            .with_connection(|conn| {
                conn.query_row(
                    "SELECT sql FROM sqlite_master WHERE type='table' AND name='assistant_cache'",
                    [],
                    |row| row.get::<_, String>(0),
                )
            })
            .expect("assistant_cache schema exists");
        assert!(cache_sql.contains("cache_key TEXT PRIMARY KEY"));
        assert!(cache_sql.contains("text TEXT NOT NULL"));
        assert!(cache_sql.contains("created INTEGER NOT NULL"));

        for (table, columns) in [
            (
                "assistant_app_mutes",
                &[
                    "app_key TEXT PRIMARY KEY",
                    "display TEXT NOT NULL",
                    "created INTEGER NOT NULL",
                ][..],
            ),
            (
                "assistant_dismissals",
                &[
                    "finding_key TEXT PRIMARY KEY",
                    "scope TEXT NOT NULL",
                    "until INTEGER",
                ][..],
            ),
            (
                "assistant_feedback",
                &[
                    "finding_key TEXT PRIMARY KEY",
                    "vote TEXT NOT NULL",
                    "created INTEGER NOT NULL",
                ][..],
            ),
            (
                "assistant_coverage",
                &[
                    "finding_kind TEXT PRIMARY KEY",
                    "count INTEGER NOT NULL",
                    "last_seen INTEGER NOT NULL",
                ][..],
            ),
            (
                "assistant_finding_state",
                &[
                    "finding_key TEXT PRIMARY KEY",
                    "first_seen_ms INTEGER NOT NULL",
                    "last_seen_ms INTEGER NOT NULL",
                ][..],
            ),
            (
                "assistant_status_history",
                &[
                    "id INTEGER PRIMARY KEY AUTOINCREMENT",
                    "ts_ms INTEGER NOT NULL",
                    "source TEXT NOT NULL",
                    "subject TEXT NOT NULL DEFAULT ''",
                    "state TEXT NOT NULL",
                    "reason_code TEXT NOT NULL",
                    "detail_int INTEGER",
                ][..],
            ),
            (
                "assistant_app_seen",
                &[
                    "app_key TEXT PRIMARY KEY",
                    "first_seen_ms INTEGER NOT NULL",
                    "last_seen_ms INTEGER NOT NULL",
                    "days_seen INTEGER NOT NULL",
                    "exe_mtime_ms INTEGER",
                ][..],
            ),
            (
                "assistant_app_port",
                &[
                    "app_key TEXT NOT NULL",
                    "proto TEXT NOT NULL",
                    "port INTEGER NOT NULL",
                    "first_seen_ms INTEGER NOT NULL",
                    "last_seen_ms INTEGER NOT NULL",
                    "count INTEGER NOT NULL",
                ][..],
            ),
            (
                "assistant_country_seen",
                &[
                    "country TEXT PRIMARY KEY",
                    "first_seen_ms INTEGER NOT NULL",
                    "last_seen_ms INTEGER NOT NULL",
                ][..],
            ),
            (
                "assistant_device_history",
                &[
                    "mac TEXT PRIMARY KEY",
                    "first_ip TEXT NOT NULL",
                    "last_ip TEXT NOT NULL",
                    "last_ports TEXT NOT NULL",
                    "first_seen_ms INTEGER NOT NULL",
                    "last_seen_ms INTEGER NOT NULL",
                ][..],
            ),
            (
                "assistant_domain_daily",
                &[
                    "day INTEGER NOT NULL",
                    "domain TEXT NOT NULL",
                    "total INTEGER NOT NULL DEFAULT 0",
                    "blocked INTEGER NOT NULL DEFAULT 0",
                    "listed INTEGER NOT NULL DEFAULT 0",
                    "PRIMARY KEY(day,domain)",
                ][..],
            ),
            (
                "assistant_threat_daily",
                &[
                    "day INTEGER NOT NULL",
                    "direction TEXT NOT NULL CHECK(direction IN ('out','in'))",
                    "kind TEXT NOT NULL CHECK(kind IN ('ip','domain'))",
                    "list_name TEXT NOT NULL",
                    "subject TEXT NOT NULL",
                    "target TEXT NOT NULL",
                    "count INTEGER NOT NULL DEFAULT 0",
                    "PRIMARY KEY(day,direction,kind,list_name,subject,target)",
                ][..],
            ),
        ] {
            let sql = db
                .with_connection(|conn| {
                    conn.query_row(
                        "SELECT sql FROM sqlite_master WHERE type='table' AND name=?1",
                        params![table],
                        |row| row.get::<_, String>(0),
                    )
                })
                .expect("assistant table schema exists");
            for column in columns {
                assert!(sql.contains(column), "{table} missing {column}: {sql}");
            }
        }

        for (table, columns) in [
            (
                "assistant_baseline_apps",
                &[
                    "app_key TEXT PRIMARY KEY",
                    "first_seen INTEGER NOT NULL",
                    "last_seen INTEGER NOT NULL",
                    "total_connections INTEGER NOT NULL",
                    "exe_path TEXT NOT NULL",
                    "file_size INTEGER",
                    "file_modified_ns INTEGER",
                    "file_observed INTEGER",
                    "file_change_conn_key TEXT NOT NULL",
                    "file_change_item_key TEXT NOT NULL",
                    "file_change_previous_size INTEGER",
                    "file_change_previous_modified_ns INTEGER",
                    "file_change_detected INTEGER",
                ][..],
            ),
            (
                "assistant_baseline_destinations",
                &[
                    "app_key TEXT NOT NULL",
                    "destination TEXT NOT NULL",
                    "count INTEGER NOT NULL",
                    "last_seen INTEGER NOT NULL",
                ][..],
            ),
            (
                "assistant_baseline_hourly",
                &[
                    "app_key TEXT NOT NULL",
                    "hour INTEGER NOT NULL",
                    "rx_bytes INTEGER NOT NULL",
                    "tx_bytes INTEGER NOT NULL",
                    "conn_count INTEGER NOT NULL",
                ][..],
            ),
        ] {
            let sql = db
                .with_connection(|conn| {
                    conn.query_row(
                        "SELECT sql FROM sqlite_master WHERE type='table' AND name=?1",
                        params![table],
                        |row| row.get::<_, String>(0),
                    )
                })
                .expect("assistant baseline table schema exists");
            for column in columns {
                assert!(sql.contains(column), "{table} missing {column}: {sql}");
            }
        }
    }

    #[test]
    fn dismissal_feedback_legacy_cache_and_coverage_round_trip() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let key = stable_key("rule-1");
        let dismissal = AssistantDismissal {
            finding_key: key.clone(),
            scope: DismissalScope::ThirtyDays,
            until: Some(2_000),
        };
        save_dismissal(&db, &dismissal).expect("dismissal saves");
        assert_eq!(dismissals(&db).expect("dismissals load"), vec![dismissal]);

        let mute = AssistantAppMute {
            app_key: "/opt/Risky.App".to_string(),
            display: "Risky App".to_string(),
            created: 1_050,
        };
        save_app_mute(&db, &mute).expect("app mute saves");
        assert_eq!(
            app_mutes(&db).expect("app mutes load"),
            vec![AssistantAppMute {
                app_key: "risky.app".to_string(),
                display: "Risky App".to_string(),
                created: 1_050,
            }]
        );

        insert_legacy_cache_row(&db, "PB-R01:summary", "Plain words", 1_000);
        assert_eq!(
            legacy_cache_row_text(&db, "PB-R01:summary").as_deref(),
            Some("Plain words")
        );

        let feedback = AssistantFeedback {
            finding_key: key,
            vote: FeedbackVote::Down,
            created: 1_100,
        };
        record_feedback(&db, &feedback).expect("feedback saves");
        assert_eq!(
            feedback_entries(&db).expect("feedback loads"),
            vec![feedback]
        );

        let coverage = AssistantCoverage {
            finding_kind: FindingKind::new("PB-R01").expect("valid kind"),
            count: 3,
            last_seen: 1_200,
        };
        save_coverage(&db, &coverage).expect("coverage saves");
        assert_eq!(
            coverage_entries(&db).expect("coverage loads"),
            vec![coverage]
        );

        let state_key = stable_key("rule-state");
        let state = AssistantFindingState {
            finding_key: state_key.clone(),
            first_seen: UnixMillis(1_000),
            last_seen: UnixMillis(2_000),
        };
        replace_finding_states(&db, &[state]).expect("finding state replaces");
        assert_eq!(
            finding_first_seen_map(&db).expect("finding state loads"),
            std::collections::BTreeMap::from([(state_key, UnixMillis(1_000))])
        );
        replace_finding_states(&db, &[]).expect("empty finding state replacement succeeds");
        assert!(
            finding_first_seen_map(&db)
                .expect("finding state loads")
                .is_empty()
        );
        assert!(
            assistant_logical_size_bytes(&db).expect("assistant logical size is queryable") > 0
        );
    }

    #[test]
    fn batched_dismissals_feedback_and_cumulative_coverage_are_persisted_locally() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let first_key = stable_key("batched-one");
        let second_key = stable_key("batched-two");
        save_dismissals(
            &db,
            &[
                AssistantDismissal {
                    finding_key: first_key.clone(),
                    scope: DismissalScope::Once,
                    until: None,
                },
                AssistantDismissal {
                    finding_key: second_key.clone(),
                    scope: DismissalScope::AlwaysForItem,
                    until: None,
                },
            ],
        )
        .expect("batched dismissals save");
        assert_eq!(dismissals(&db).expect("dismissals load").len(), 2);

        record_feedback_entries(
            &db,
            &[
                AssistantFeedback {
                    finding_key: first_key,
                    vote: FeedbackVote::Up,
                    created: 100,
                },
                AssistantFeedback {
                    finding_key: second_key,
                    vote: FeedbackVote::Down,
                    created: 101,
                },
            ],
        )
        .expect("batched feedback saves");
        let feedback = feedback_entries(&db).expect("feedback loads");
        assert_eq!(feedback.len(), 2);
        assert!(feedback.iter().any(|entry| entry.vote == FeedbackVote::Up));
        assert!(
            feedback
                .iter()
                .any(|entry| entry.vote == FeedbackVote::Down)
        );

        let kind = FindingKind::new("PB-R01").expect("valid kind");
        let observations = std::collections::BTreeMap::from([(kind.clone(), 2_u64)]);
        record_coverage_observations(&db, &observations, 200).expect("first coverage saves");
        record_coverage_observations(&db, &observations, 300).expect("coverage accumulates");
        assert_eq!(
            coverage_entries(&db).expect("coverage loads"),
            vec![AssistantCoverage {
                finding_kind: kind,
                count: 4,
                last_seen: 300,
            }]
        );
    }

    #[test]
    fn retention_constants_and_expired_pruning_are_bounded() {
        assert_eq!(ASSISTANT_CACHE_RETENTION_SECS, 90 * 24 * 60 * 60);
        assert_eq!(ASSISTANT_FEEDBACK_RETENTION_SECS, 365 * 24 * 60 * 60);
        assert_eq!(ASSISTANT_DATA_SIZE_LIMIT_BYTES, 10 * 1024 * 1024);
        assert_eq!(
            baseline::BASELINE_DESTINATION_RETENTION_SECS,
            30 * 24 * 60 * 60
        );
        assert_eq!(baseline::BASELINE_HOURLY_RETENTION_SECS, 14 * 24 * 60 * 60);
        assert_eq!(baseline::BASELINE_MAX_DESTINATIONS_PER_APP, 200);

        let db = Db::open_in_memory().expect("in-memory database opens");
        let key = stable_key("rule-1");
        save_dismissal(
            &db,
            &AssistantDismissal {
                finding_key: key.clone(),
                scope: DismissalScope::ThirtyDays,
                until: Some(100),
            },
        )
        .expect("dismissal saves");
        insert_legacy_cache_row(&db, "old", "old", 0);
        insert_legacy_cache_row(&db, "new", "new", ASSISTANT_FEEDBACK_RETENTION_SECS + 1);
        record_feedback(
            &db,
            &AssistantFeedback {
                finding_key: key,
                vote: FeedbackVote::Up,
                created: 0,
            },
        )
        .expect("feedback saves");

        let stats =
            prune_expired(&db, ASSISTANT_FEEDBACK_RETENTION_SECS + 1).expect("pruning succeeds");
        assert_eq!(stats.expired_dismissals, 1);
        assert_eq!(stats.expired_cache_entries, 1);
        assert_eq!(stats.expired_feedback_entries, 1);
        assert_eq!(legacy_cache_row_text(&db, "new").as_deref(), Some("new"));
    }
    #[test]
    fn restore_dismissed_findings_removes_dismissals_and_app_mutes_only() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let key = stable_key("restore-me");
        save_dismissal(
            &db,
            &AssistantDismissal {
                finding_key: key,
                scope: DismissalScope::AlwaysForItem,
                until: None,
            },
        )
        .expect("dismissal saves");
        save_app_mute(
            &db,
            &AssistantAppMute {
                app_key: "risky.app".to_string(),
                display: "Risky App".to_string(),
                created: 10,
            },
        )
        .expect("app mute saves");
        insert_legacy_cache_row(&db, "restore-cache", "kept", 10);

        assert_eq!(
            restore_dismissed_findings(&db).expect("dismissals restore"),
            2
        );
        assert!(dismissals(&db).expect("dismissals load").is_empty());
        assert!(app_mutes(&db).expect("app mutes load").is_empty());
        assert_eq!(
            legacy_cache_row_text(&db, "restore-cache").as_deref(),
            Some("kept")
        );
        assert_eq!(
            restore_dismissed_findings(&db).expect("empty restore succeeds"),
            0
        );
    }

    #[test]
    fn reset_assistant_data_clears_only_assistant_tables() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let key = stable_key("reset-me");
        save_dismissal(
            &db,
            &AssistantDismissal {
                finding_key: key.clone(),
                scope: DismissalScope::ThirtyDays,
                until: Some(100),
            },
        )
        .expect("dismissal saves");
        insert_legacy_cache_row(&db, "reset-cache", "reset", 10);
        record_feedback(
            &db,
            &AssistantFeedback {
                finding_key: key.clone(),
                vote: FeedbackVote::Up,
                created: 10,
            },
        )
        .expect("feedback saves");
        save_coverage(
            &db,
            &AssistantCoverage {
                finding_kind: FindingKind::new("PB-R01").expect("valid kind"),
                count: 1,
                last_seen: 10,
            },
        )
        .expect("coverage saves");
        replace_finding_states(
            &db,
            &[AssistantFindingState {
                finding_key: key,
                first_seen: UnixMillis(1),
                last_seen: UnixMillis(2),
            }],
        )
        .expect("finding state saves");
        save_app_mute(
            &db,
            &AssistantAppMute {
                app_key: "risky.app".to_string(),
                display: "Risky App".to_string(),
                created: 10,
            },
        )
        .expect("app mute saves");
        db.with_connection(|conn| {
            conn.execute(
                "INSERT INTO assistant_status_history
                 (ts_ms,source,subject,state,reason_code,detail_int)
                 VALUES (1,'firewall_enabled','','off','observed',NULL)",
                [],
            )
        })
        .expect("status history fixture saves");
        db.set_setting("unrelated_user_setting", "keep");

        let stats = reset_assistant_data(&db).expect("assistant reset succeeds");
        assert_eq!(
            stats,
            AssistantResetStats {
                dismissals: 1,
                cache_entries: 1,
                feedback_entries: 1,
                coverage_entries: 1,
                finding_states: 1,
                app_mutes: 1,
                baseline_apps: 0,
                baseline_destinations: 0,
                baseline_hourly_rows: 0,
                status_history_rows: 1,
                network_apps: 0,
                network_ports: 0,
                network_countries: 0,
                network_devices: 0,
                daily_domain_rows: 0,
                daily_threat_rows: 0,
            }
        );
        let summary = assistant_local_data_summary(&db).expect("summary loads");
        assert_eq!(summary.dismissals, 0);
        assert_eq!(summary.cache_entries, 0);
        assert_eq!(summary.feedback_entries, 0);
        assert_eq!(summary.coverage_entries, 0);
        assert_eq!(summary.finding_states, 0);
        assert_eq!(summary.app_mutes, 0);
        assert_eq!(summary.network_apps, 0);
        assert_eq!(summary.network_ports, 0);
        assert_eq!(summary.network_countries, 0);
        assert_eq!(summary.network_devices, 0);
        assert_eq!(summary.daily_domain_rows, 0);
        assert_eq!(summary.daily_threat_rows, 0);
        assert_eq!(summary.status_history_rows, 0);
        assert_eq!(summary.logical_size_bytes, 0);
        assert_eq!(db.get_setting("unrelated_user_setting", ""), "keep");
    }

    #[test]
    fn size_maintenance_evicts_oldest_cache_entries_until_bounded() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let one_mib = "x".repeat(1024 * 1024);
        for index in 0..10 {
            insert_legacy_cache_row(&db, &format!("cache-{index}"), &one_mib, index);
        }
        let key = stable_key("size-order");
        save_dismissal(
            &db,
            &AssistantDismissal {
                finding_key: key.clone(),
                scope: DismissalScope::AlwaysForItem,
                until: None,
            },
        )
        .expect("dismissal saves");
        record_feedback(
            &db,
            &AssistantFeedback {
                finding_key: key.clone(),
                vote: FeedbackVote::Up,
                created: 0,
            },
        )
        .expect("feedback saves");
        save_coverage(
            &db,
            &AssistantCoverage {
                finding_kind: FindingKind::new("PB-R01").expect("valid kind"),
                count: 1,
                last_seen: 0,
            },
        )
        .expect("coverage saves");
        replace_finding_states(
            &db,
            &[AssistantFindingState {
                finding_key: key,
                first_seen: UnixMillis(1),
                last_seen: UnixMillis(2),
            }],
        )
        .expect("finding state saves");
        assert!(
            assistant_logical_size_bytes(&db).expect("size loads")
                > ASSISTANT_DATA_SIZE_LIMIT_BYTES
        );

        let stats = maintain_local_data(&db, 100).expect("size maintenance succeeds");
        assert_eq!(stats.size_evicted_cache_entries, 1);
        assert_eq!(stats.size_evicted_feedback_entries, 0);
        assert_eq!(stats.size_evicted_coverage_entries, 0);
        assert_eq!(stats.size_evicted_finding_states, 0);
        assert_eq!(stats.size_evicted_dismissals, 0);
        assert!(stats.logical_size_bytes <= ASSISTANT_DATA_SIZE_LIMIT_BYTES);
        assert!(!legacy_cache_row_exists(&db, "cache-0"));
        assert!(legacy_cache_row_exists(&db, "cache-9"));
        assert_eq!(dismissals(&db).expect("dismissals load").len(), 1);
        assert_eq!(feedback_entries(&db).expect("feedback loads").len(), 1);
        assert_eq!(coverage_entries(&db).expect("coverage loads").len(), 1);
        assert_eq!(
            finding_first_seen_map(&db)
                .expect("finding state loads")
                .len(),
            1
        );
    }

    fn insert_baseline_destination(db: &Db, app: &str, destination: &str, last_seen: i64) {
        db.with_connection(|conn| {
            conn.execute(
                "INSERT OR REPLACE INTO assistant_baseline_apps
                 (app_key,first_seen,last_seen,total_connections,exe_path)
                 VALUES (?1,?2,?2,1,'/usr/bin/example')",
                params![app, last_seen],
            )
            .expect("baseline app inserts");
            conn.execute(
                "INSERT OR REPLACE INTO assistant_baseline_destinations
                 (app_key,destination,count,last_seen) VALUES (?1,?2,1,?3)",
                params![app, destination, last_seen],
            )
            .expect("baseline destination inserts");
        });
    }

    #[test]
    fn baseline_retention_keeps_exact_thirty_day_and_fourteen_day_boundaries() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let now = 1_800_000_000_i64;
        let destination_cutoff = now - baseline::BASELINE_DESTINATION_RETENTION_SECS;
        insert_baseline_destination(&db, "example-app", "old.example", destination_cutoff - 1);
        insert_baseline_destination(&db, "example-app", "boundary.example", destination_cutoff);
        let current_hour = now.div_euclid(3600);
        let oldest_hour = current_hour - (baseline::BASELINE_HOURLY_RETENTION_SECS / 3600 - 1);
        db.with_connection(|conn| {
            conn.execute(
                "INSERT INTO assistant_baseline_hourly (app_key,hour,rx_bytes,tx_bytes,conn_count)
                 VALUES ('example-app',?1,1,1,1),('example-app',?2,1,1,1)",
                params![oldest_hour - 1, oldest_hour],
            )
        })
        .expect("baseline hours insert");

        let stats = maintain_local_data(&db, now).expect("baseline maintenance succeeds");
        assert_eq!(stats.expired_baseline_destination_rows, 1);
        assert_eq!(stats.expired_baseline_hourly_rows, 1);
        let destinations = baseline::baseline_destinations(&db, "example-app")
            .expect("baseline destinations load");
        assert_eq!(destinations.len(), 1);
        assert_eq!(destinations[0].destination, "boundary.example");
        let hours = baseline::baseline_hours(&db, "example-app").expect("baseline hours load");
        assert_eq!(hours.len(), 1);
        assert_eq!(hours[0].hour, oldest_hour);
    }

    #[test]
    fn status_history_maintenance_retention_compares_milliseconds_with_seconds_now() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let now = crate::assistant::status_history::STATUS_HISTORY_RETENTION_MS / 1000 + 100;
        for (subject, ts_ms) in [("expired", 99_999), ("boundary", 100_000)] {
            db.with_connection(|conn| {
                conn.execute(
                    "INSERT INTO assistant_status_history
                     (ts_ms,source,subject,state,reason_code,detail_int)
                     VALUES (?1,'rule_expiry',?2,'expired','lifetime_expired',NULL)",
                    params![ts_ms, subject],
                )
            })
            .expect("status history fixture saves");
        }
        let stats = maintain_local_data(&db, now).expect("maintenance succeeds");
        assert_eq!(stats.expired_status_history_rows, 1);
        let remaining = db
            .with_connection(|conn| {
                conn.prepare("SELECT subject FROM assistant_status_history ORDER BY subject")
                    .and_then(|mut statement| {
                        let rows = statement
                            .query_map([], |row| row.get::<_, String>(0))?
                            .collect::<rusqlite::Result<Vec<_>>>()?;
                        Ok(rows)
                    })
            })
            .expect("remaining status rows load");
        assert_eq!(remaining, vec!["boundary".to_string()]);
    }

    #[test]
    fn size_eviction_order_is_cache_then_oldest_baseline_then_feedback() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let one_mib = "x".repeat(1024 * 1024);
        insert_legacy_cache_row(&db, "cache-first", &one_mib, 0);
        insert_baseline_destination(&db, "example-app", "small.example", 10_000);
        db.with_connection(|conn| {
            conn.execute(
                "INSERT INTO assistant_baseline_hourly (app_key,hour,rx_bytes,tx_bytes,conn_count)
                 VALUES ('example-app',1,1,1,1)",
                [],
            )
            .expect("baseline hour inserts");
            for index in 0..10 {
                conn.execute(
                    "INSERT INTO assistant_baseline_destinations
                     (app_key,destination,count,last_seen) VALUES ('example-app',?1,1,?2)",
                    params![format!("large-{index}-{}", one_mib), 10_000 + index],
                )
                .expect("large baseline destination inserts");
            }
        });
        let key = stable_key("feedback-survives-baseline-eviction");
        record_feedback(
            &db,
            &AssistantFeedback {
                finding_key: key,
                vote: FeedbackVote::Up,
                created: 10_000,
            },
        )
        .expect("feedback saves");
        assert!(
            assistant_logical_size_bytes(&db).expect("size loads")
                > ASSISTANT_DATA_SIZE_LIMIT_BYTES
        );

        let stats = maintain_local_data(&db, 20_000).expect("size maintenance succeeds");
        assert_eq!(stats.size_evicted_cache_entries, 1);
        assert!(stats.size_evicted_baseline_rows > 0);
        assert_eq!(stats.size_evicted_feedback_entries, 0);
        assert!(stats.logical_size_bytes <= ASSISTANT_DATA_SIZE_LIMIT_BYTES);
        assert_eq!(feedback_entries(&db).expect("feedback loads").len(), 1);
        assert!(!legacy_cache_row_exists(&db, "cache-first"));
        let summary = assistant_local_data_summary(&db).expect("summary loads");
        assert!(summary.baseline_destinations < 11);
    }

    #[test]
    fn size_eviction_reaches_app_mutes_only_after_every_earlier_category() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let one_mib = "x".repeat(1024 * 1024);
        insert_legacy_cache_row(&db, "cache-evicted-before-user-state", "small", 19_000);
        insert_baseline_destination(&db, "example-app", "baseline.example", 19_000);

        let key = stable_key("full-eviction-order");
        record_feedback(
            &db,
            &AssistantFeedback {
                finding_key: key.clone(),
                vote: FeedbackVote::Up,
                created: 19_000,
            },
        )
        .expect("feedback saves");
        save_coverage(
            &db,
            &AssistantCoverage {
                finding_kind: FindingKind::new("PB-R01").expect("valid kind"),
                count: 1,
                last_seen: 19_000,
            },
        )
        .expect("coverage saves");
        replace_finding_states(
            &db,
            &[AssistantFindingState {
                finding_key: key.clone(),
                first_seen: UnixMillis(19_000),
                last_seen: UnixMillis(19_000),
            }],
        )
        .expect("finding state saves");
        save_dismissal(
            &db,
            &AssistantDismissal {
                finding_key: key,
                scope: DismissalScope::Once,
                until: None,
            },
        )
        .expect("dismissal saves");
        db.with_connection(|conn| {
            conn.execute(
                "INSERT INTO assistant_status_history
                 (ts_ms,source,subject,state,reason_code,detail_int)
                 VALUES (19000000,'firewall_enabled','','off','observed',NULL)",
                [],
            )
        })
        .expect("status history fixture saves");
        db.with_connection(|conn| -> rusqlite::Result<()> {
            conn.execute(
                "INSERT INTO assistant_app_seen (app_key,first_seen_ms,last_seen_ms,days_seen,exe_mtime_ms)
                 VALUES ('network.app',1,19000000,1,NULL)",
                [],
            )?;
            conn.execute(
                "INSERT INTO assistant_app_port (app_key,proto,port,first_seen_ms,last_seen_ms,count)
                 VALUES ('network.app','tcp',443,1,19000000,1)",
                [],
            )?;
            conn.execute(
                "INSERT INTO assistant_country_seen (country,first_seen_ms,last_seen_ms)
                 VALUES ('US',1,19000000)",
                [],
            )?;
            conn.execute(
                "INSERT INTO assistant_device_history (mac,first_ip,last_ip,last_ports,first_seen_ms,last_seen_ms)
                 VALUES ('aa:bb:cc:00:11:22','192.168.1.2','192.168.1.2','80',1,19000000)",
                [],
            )?;
            Ok(())
        })
        .expect("network-history fixture saves");
        db.with_connection(|conn| -> rusqlite::Result<()> {
            conn.execute(
                "INSERT INTO assistant_domain_daily (day,domain,total,blocked,listed)
                 VALUES (19700102,'daily.example',1,1,1)",
                [],
            )?;
            conn.execute(
                "INSERT INTO assistant_threat_daily (day,direction,kind,list_name,subject,target,count)
                 VALUES (19700102,'out','ip','Threat List','browser','192.0.2.8',1)",
                [],
            )?;
            Ok(())
        })
        .expect("daily-counter fixture saves");
        db.with_connection(|conn| -> rusqlite::Result<()> {
            for index in 0..12_i64 {
                conn.execute(
                    "INSERT INTO assistant_app_mutes (app_key,display,created) VALUES (?1,?2,?3)",
                    params![
                        format!("evict-me-{index}"),
                        one_mib.as_str(),
                        19_000 + index
                    ],
                )?;
            }
            Ok(())
        })
        .expect("large app mutes insert");
        assert!(
            assistant_logical_size_bytes(&db).expect("size loads")
                > ASSISTANT_DATA_SIZE_LIMIT_BYTES
        );

        let stats = maintain_local_data(&db, 20_000).expect("size maintenance succeeds");
        assert_eq!(stats.size_evicted_cache_entries, 1);
        assert!(stats.size_evicted_baseline_rows > 0);
        assert_eq!(stats.size_evicted_network_history_rows, 4);
        assert_eq!(stats.size_evicted_daily_counter_rows, 2);
        assert_eq!(stats.size_evicted_status_history_rows, 1);
        assert_eq!(stats.size_evicted_feedback_entries, 1);
        assert_eq!(stats.size_evicted_coverage_entries, 1);
        assert_eq!(stats.size_evicted_finding_states, 1);
        assert_eq!(stats.size_evicted_dismissals, 1);
        assert!(stats.size_evicted_app_mutes > 0);
        assert!(stats.logical_size_bytes <= ASSISTANT_DATA_SIZE_LIMIT_BYTES);

        let summary = assistant_local_data_summary(&db).expect("summary loads");
        assert_eq!(summary.cache_entries, 0);
        assert_eq!(summary.baseline_destinations, 0);
        assert_eq!(summary.network_apps, 0);
        assert_eq!(summary.network_ports, 0);
        assert_eq!(summary.network_countries, 0);
        assert_eq!(summary.network_devices, 0);
        assert_eq!(summary.status_history_rows, 0);
        assert_eq!(summary.feedback_entries, 0);
        assert_eq!(summary.coverage_entries, 0);
        assert_eq!(summary.finding_states, 0);
        assert_eq!(summary.dismissals, 0);
        assert!(summary.app_mutes < 12);
        assert!(summary.app_mutes > 0);
    }
}
