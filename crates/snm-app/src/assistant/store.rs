use super::findings::{FindingKind, StableKey};
use crate::db::Db;
use rusqlite::{Connection, OptionalExtension, Transaction, params, types::Type};
use serde::{Deserialize, Serialize};

pub const ASSISTANT_CACHE_RETENTION_SECS: i64 = 90 * 24 * 60 * 60;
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

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CacheKey(String);

impl CacheKey {
    pub fn new(value: impl Into<String>) -> Option<Self> {
        let value = value.into();
        if value.is_empty()
            || value.len() > 1024
            || value.bytes().any(|byte| !(0x21..=0x7e).contains(&byte))
        {
            return None;
        }
        Some(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssistantCacheEntry {
    pub key: CacheKey,
    pub text: String,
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
    pub size_evicted_cache_entries: usize,
    pub size_evicted_feedback_entries: usize,
    pub size_evicted_coverage_entries: usize,
    pub size_evicted_finding_states: usize,
    pub size_evicted_dismissals: usize,
    pub logical_size_bytes: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AssistantResetStats {
    pub dismissals: usize,
    pub cache_entries: usize,
    pub feedback_entries: usize,
    pub coverage_entries: usize,
    pub finding_states: usize,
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

pub fn put_cache_entry(db: &Db, entry: &AssistantCacheEntry) -> rusqlite::Result<()> {
    db.with_connection(|conn| {
        conn.execute(
            "INSERT OR REPLACE INTO assistant_cache (cache_key,text,created) VALUES (?1,?2,?3)",
            params![entry.key.as_str(), entry.text.as_str(), entry.created],
        )
        .map(|_| ())
    })
}

pub fn cache_entry(db: &Db, key: &CacheKey) -> rusqlite::Result<Option<AssistantCacheEntry>> {
    db.with_connection(|conn| {
        conn.query_row(
            "SELECT cache_key,text,created FROM assistant_cache WHERE cache_key=?1",
            params![key.as_str()],
            |row| {
                let stored_key = row.get::<_, String>(0)?;
                Ok(AssistantCacheEntry {
                    key: CacheKey::new(stored_key.clone())
                        .ok_or_else(|| invalid_text_column(0, &stored_key))?,
                    text: row.get(1)?,
                    created: row.get(2)?,
                })
            },
        )
        .optional()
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
    db.with_connection(|conn| conn.execute("DELETE FROM assistant_dismissals", []))
}

pub fn reset_assistant_data(db: &Db) -> rusqlite::Result<AssistantResetStats> {
    db.with_connection(|conn| {
        let transaction = conn.transaction()?;
        let stats = AssistantResetStats {
            dismissals: transaction.execute("DELETE FROM assistant_dismissals", [])?,
            cache_entries: transaction.execute("DELETE FROM assistant_cache", [])?,
            feedback_entries: transaction.execute("DELETE FROM assistant_feedback", [])?,
            coverage_entries: transaction.execute("DELETE FROM assistant_coverage", [])?,
            finding_states: transaction.execute("DELETE FROM assistant_finding_state", [])?,
        };
        transaction.commit()?;
        Ok(stats)
    })
}

fn table_count(conn: &Connection, table: &str) -> rusqlite::Result<usize> {
    let sql = match table {
        "assistant_dismissals" => "SELECT COUNT(*) FROM assistant_dismissals",
        "assistant_cache" => "SELECT COUNT(*) FROM assistant_cache",
        "assistant_feedback" => "SELECT COUNT(*) FROM assistant_feedback",
        "assistant_coverage" => "SELECT COUNT(*) FROM assistant_coverage",
        "assistant_finding_state" => "SELECT COUNT(*) FROM assistant_finding_state",
        _ => unreachable!("unrecognized assistant table"),
    };
    conn.query_row(sql, [], |row| row.get::<_, i64>(0))
        .map(|count| count.max(0) as usize)
}

pub fn assistant_local_data_summary(db: &Db) -> rusqlite::Result<AssistantLocalDataSummary> {
    db.with_connection(|conn| {
        Ok(AssistantLocalDataSummary {
            logical_size_bytes: assistant_logical_size_bytes_conn(conn)?,
            size_limit_bytes: ASSISTANT_DATA_SIZE_LIMIT_BYTES,
            dismissals: table_count(conn, "assistant_dismissals")?,
            cache_entries: table_count(conn, "assistant_cache")?,
            feedback_entries: table_count(conn, "assistant_feedback")?,
            coverage_entries: table_count(conn, "assistant_coverage")?,
            finding_states: table_count(conn, "assistant_finding_state")?,
        })
    })
}

pub fn prune_expired(db: &Db, now: i64) -> rusqlite::Result<AssistantPruneStats> {
    maintain_local_data(db, now)
}

pub fn maintain_local_data(db: &Db, now: i64) -> rusqlite::Result<AssistantPruneStats> {
    db.with_connection(|conn| {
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
        enforce_size_limit(&transaction, &mut stats)?;
        stats.logical_size_bytes = assistant_logical_size_bytes_conn(&transaction)?;
        transaction.commit()?;
        Ok(stats)
    })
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
    )
}

fn assistant_logical_size_bytes_conn(conn: &Connection) -> rusqlite::Result<u64> {
    conn.query_row(
        "SELECT             COALESCE((SELECT SUM(LENGTH(CAST(finding_key AS BLOB))+LENGTH(CAST(scope AS BLOB))+(CASE WHEN until IS NULL THEN 0 ELSE 8 END)) FROM assistant_dismissals),0) +             COALESCE((SELECT SUM(LENGTH(CAST(cache_key AS BLOB))+LENGTH(CAST(text AS BLOB))+8) FROM assistant_cache),0) +             COALESCE((SELECT SUM(LENGTH(CAST(finding_key AS BLOB))+LENGTH(CAST(vote AS BLOB))+8) FROM assistant_feedback),0) +             COALESCE((SELECT SUM(LENGTH(CAST(finding_kind AS BLOB))+16) FROM assistant_coverage),0) +             COALESCE((SELECT SUM(LENGTH(CAST(finding_key AS BLOB))+16) FROM assistant_finding_state),0)",
        [],
        |row| row.get::<_, i64>(0),
    )
    .map(|size| size.max(0) as u64)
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
                "assistant_cache",
                "assistant_coverage",
                "assistant_dismissals",
                "assistant_feedback",
                "assistant_finding_state"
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
                "assistant_dismissals",
                [
                    "finding_key TEXT PRIMARY KEY",
                    "scope TEXT NOT NULL",
                    "until INTEGER",
                ],
            ),
            (
                "assistant_feedback",
                [
                    "finding_key TEXT PRIMARY KEY",
                    "vote TEXT NOT NULL",
                    "created INTEGER NOT NULL",
                ],
            ),
            (
                "assistant_coverage",
                [
                    "finding_kind TEXT PRIMARY KEY",
                    "count INTEGER NOT NULL",
                    "last_seen INTEGER NOT NULL",
                ],
            ),
            (
                "assistant_finding_state",
                [
                    "finding_key TEXT PRIMARY KEY",
                    "first_seen_ms INTEGER NOT NULL",
                    "last_seen_ms INTEGER NOT NULL",
                ],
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
    }

    #[test]
    fn dismissal_feedback_cache_and_coverage_round_trip() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let key = stable_key("rule-1");
        let dismissal = AssistantDismissal {
            finding_key: key.clone(),
            scope: DismissalScope::ThirtyDays,
            until: Some(2_000),
        };
        save_dismissal(&db, &dismissal).expect("dismissal saves");
        assert_eq!(dismissals(&db).expect("dismissals load"), vec![dismissal]);

        let cache_key = CacheKey::new("PB-R01:summary").expect("valid cache key");
        let cache = AssistantCacheEntry {
            key: cache_key.clone(),
            text: "Plain words".to_owned(),
            created: 1_000,
        };
        put_cache_entry(&db, &cache).expect("cache saves");
        assert_eq!(
            cache_entry(&db, &cache_key).expect("cache loads"),
            Some(cache)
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
        let old_cache_key = CacheKey::new("old").expect("valid cache key");
        put_cache_entry(
            &db,
            &AssistantCacheEntry {
                key: old_cache_key,
                text: "old".to_owned(),
                created: 0,
            },
        )
        .expect("old cache saves");
        let new_cache_key = CacheKey::new("new").expect("valid cache key");
        put_cache_entry(
            &db,
            &AssistantCacheEntry {
                key: new_cache_key.clone(),
                text: "new".to_owned(),
                created: ASSISTANT_FEEDBACK_RETENTION_SECS + 1,
            },
        )
        .expect("new cache saves");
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
        assert!(
            cache_entry(&db, &new_cache_key)
                .expect("cache loads")
                .is_some()
        );
    }
    #[test]
    fn restore_dismissed_findings_removes_only_dismissal_rows() {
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
        let cache_key = CacheKey::new("restore-cache").expect("valid cache key");
        let cache = AssistantCacheEntry {
            key: cache_key.clone(),
            text: "kept".to_owned(),
            created: 10,
        };
        put_cache_entry(&db, &cache).expect("cache saves");

        assert_eq!(
            restore_dismissed_findings(&db).expect("dismissals restore"),
            1
        );
        assert!(dismissals(&db).expect("dismissals load").is_empty());
        assert_eq!(
            cache_entry(&db, &cache_key).expect("cache loads"),
            Some(cache)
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
        put_cache_entry(
            &db,
            &AssistantCacheEntry {
                key: CacheKey::new("reset-cache").expect("valid cache key"),
                text: "reset".to_owned(),
                created: 10,
            },
        )
        .expect("cache saves");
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
            }
        );
        let summary = assistant_local_data_summary(&db).expect("summary loads");
        assert_eq!(summary.dismissals, 0);
        assert_eq!(summary.cache_entries, 0);
        assert_eq!(summary.feedback_entries, 0);
        assert_eq!(summary.coverage_entries, 0);
        assert_eq!(summary.finding_states, 0);
        assert_eq!(summary.logical_size_bytes, 0);
        assert_eq!(db.get_setting("unrelated_user_setting", ""), "keep");
    }

    #[test]
    fn size_maintenance_evicts_oldest_cache_entries_until_bounded() {
        let db = Db::open_in_memory().expect("in-memory database opens");
        let one_mib = "x".repeat(1024 * 1024);
        for index in 0..10 {
            put_cache_entry(
                &db,
                &AssistantCacheEntry {
                    key: CacheKey::new(format!("cache-{index}")).expect("valid cache key"),
                    text: one_mib.clone(),
                    created: index,
                },
            )
            .expect("cache entry saves");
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
        assert!(
            cache_entry(&db, &CacheKey::new("cache-0").expect("valid cache key"))
                .expect("oldest cache loads")
                .is_none()
        );
        assert!(
            cache_entry(&db, &CacheKey::new("cache-9").expect("valid cache key"))
                .expect("newest cache loads")
                .is_some()
        );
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
}
