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
    assert!(assistant_logical_size_bytes(&db).expect("assistant logical size is queryable") > 0);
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
        assistant_logical_size_bytes(&db).expect("size loads") > ASSISTANT_DATA_SIZE_LIMIT_BYTES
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
    let destinations =
        baseline::baseline_destinations(&db, "example-app").expect("baseline destinations load");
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
        assistant_logical_size_bytes(&db).expect("size loads") > ASSISTANT_DATA_SIZE_LIMIT_BYTES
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
        assistant_logical_size_bytes(&db).expect("size loads") > ASSISTANT_DATA_SIZE_LIMIT_BYTES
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
