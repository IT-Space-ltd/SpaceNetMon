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
impl Db {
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
}

#[test]
fn deferred_blacklist_import_inserts_rows_without_bumping_revision() {
    let db = Db::open_in_memory().expect("in-memory database opens");
    let before = db.blacklist_revision();
    let inserted = db.add_blacklist_entries_deferred_revision(
        &[("domain", "deferred.example"), ("ip", "192.0.2.10")],
        "test-feed",
    );
    assert_eq!(inserted, 2);
    assert_eq!(db.blacklist_revision(), before);
    let entries = db.blacklists_after_id(0, 10);
    assert_eq!(entries.len(), 2);
    assert!(
        entries
            .iter()
            .any(|entry| entry.value == "deferred.example")
    );

    let immediate = db.add_blacklist_entries(&[("domain", "immediate.example")], "test-feed");
    assert_eq!(immediate, 1);
    assert!(db.blacklist_revision() > before);
}

#[test]
fn history_export_import_round_trips_traffic_and_connection_rows() {
    let source = Db::open_in_memory().expect("source database opens");
    let now_ts = now();
    source.record_traffic_sample(now_ts, 100.0, 40.0, 30 * 24 * 60 * 60);
    let conn = crate::models::Connection {
        key: "export-conn".into(),
        app: "browser".into(),
        exe: "/usr/bin/browser".into(),
        pid: 123,
        proto: "tcp".into(),
        local_ip: "192.0.2.2".into(),
        local_port: 44000,
        remote_ip: "198.51.100.20".into(),
        remote_port: 443,
        remote_host: "export.example".into(),
        state: "ESTABLISHED".into(),
        is_local: false,
        service: "https".into(),
        service_category: "web".into(),
    };
    source.record_connection_activity(&[conn], now_ts, 30 * 24 * 60 * 60);
    let exported = source.export_history(30 * 24 * 60 * 60);
    assert!(exported.contains("export-conn"));

    let target = Db::open_in_memory().expect("target database opens");
    let message = target
        .import_history(&exported)
        .expect("history import succeeds");
    assert_eq!(
        message,
        "Imported 1 traffic samples and 1 connection records"
    );
    assert_eq!(target.traffic_samples_since(0).len(), 1);
    let activity = target.connection_activity_since(0);
    assert_eq!(activity.len(), 1);
    assert_eq!(activity[0].conn.key, "export-conn");
    assert_eq!(activity[0].conn.remote_host, "export.example");
    assert!(target.import_history("not json").is_err());
    assert!(target.import_history("{\"version\":2}").is_err());
}
