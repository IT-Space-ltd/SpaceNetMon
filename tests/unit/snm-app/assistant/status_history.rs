use super::test_support::{pending_status_history_rows, reset_status_history_memory};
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
    record_firewall_status_observation(&db, Some(&firewall_on), 62_000).expect("recovery records");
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
    assert!(now_unix_ms() > 0);
    match invalid_column(3, "bad-state") {
        rusqlite::Error::InvalidColumnType(column, value, _) => {
            assert_eq!(column, 3);
            assert_eq!(value, "bad-state");
        }
        other => panic!("unexpected status-history column error: {other}"),
    }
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
    record_list_update_outcome(&db, 7, true, StatusReasonCode::Ok, now).expect("outcome records");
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
    record_list_update_outcome(&db, 7, true, StatusReasonCode::Ok, now).expect("outcome records");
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
