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
    let PreferenceModelState::Ready(retrained) = load_or_train_preference_model(&db, 200) else {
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

#[test]
fn mark_scope_labels_and_default_ingestor_are_explicit() {
    assert_eq!(ScorecardMarkScope::App.label(), "app");
    assert_eq!(ScorecardMarkScope::Destination.label(), "destination");
    let ingestor = ScorecardIngestor::default();
    assert!(ingestor.pending_empty());
}

#[test]
fn active_connections_continue_after_flush_without_counting_a_new_start() {
    let db = Db::open_in_memory().unwrap();
    enable_learning(&db);
    let mut ingestor = ScorecardIngestor::new();
    let conn = connection("continue-after-flush", "example.com", "203.0.113.10", 443);
    ingest_one(&db, &mut ingestor, std::slice::from_ref(&conn), TS, None);
    flush(&mut ingestor, &db);
    assert!(ingestor.pending_empty());
    assert!(ingestor.connections.contains_key("continue-after-flush"));

    ingest_one(
        &db,
        &mut ingestor,
        std::slice::from_ref(&conn),
        TS + 60,
        None,
    );
    let pending = ingestor
        .pending
        .daily
        .values()
        .next()
        .expect("continuing connection recreates its daily pending row");
    assert_eq!(pending.conn_count, 0);
    assert!(pending.country.is_empty());
    assert_eq!(pending.first_ts, TS);
    flush(&mut ingestor, &db);

    let starts = load_start_series_for_items(
        &db,
        &std::collections::HashSet::from([("firefox".to_string(), "example.com".to_string())]),
    );
    assert_eq!(starts["firefox|example.com"].len(), 1);
}
