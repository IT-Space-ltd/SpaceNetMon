use super::*;
use std::cell::Cell;
use std::collections::BTreeSet;
use std::collections::HashMap;
use std::io::Write;
use std::time::Duration;

const TS: i64 = 1_800_000_000;

fn connection(key: &str, host: &str, ip: &str, port: u16) -> Connection {
    Connection {
        key: key.to_string(),
        app: "Example App".to_string(),
        exe: "/usr/bin/example-app".to_string(),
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

fn no_stamp(_: &str) -> Option<BaselineFileStamp> {
    None
}

fn ingest_one(
    db: &Db,
    ingestor: &mut AssistantBaselineIngestor,
    connections: &[Connection],
    ts: i64,
    bytes: Option<&HashMap<String, ByteCounts>>,
) {
    ingest(ingestor, db, connections, |_| Some(ts), bytes, no_stamp, ts);
}

fn flush_now(ingestor: &mut AssistantBaselineIngestor, db: &Db) {
    flush(ingestor, db);
}

#[test]
fn learning_setting_defaults_on_and_off_discard_pending_without_scanning() {
    let db = Db::open_in_memory().expect("in-memory database opens");
    assert!(super::super::settings::learn_normal_enabled(&db));
    let scans = Cell::new(0);
    let mut ingestor = AssistantBaselineIngestor::new();
    let conn = connection("c1", "example.com", "203.0.113.10", 443);
    ingest(
        &mut ingestor,
        &db,
        std::slice::from_ref(&conn),
        |_| Some(TS),
        None,
        |_| {
            scans.set(scans.get() + 1);
            None
        },
        TS,
    );
    assert_eq!(scans.get(), 1);
    assert!(!ingestor.pending.empty());

    super::super::settings::set_learn_normal_enabled(&db, false);
    assert!(!super::super::settings::learn_normal_enabled(&db));
    ingest(
        &mut ingestor,
        &db,
        std::slice::from_ref(&conn),
        |_| Some(TS),
        None,
        |_| {
            scans.set(scans.get() + 1);
            None
        },
        TS + 5,
    );
    assert_eq!(scans.get(), 1);
    assert!(ingestor.pending.empty());
    assert!(ingestor.active.is_empty());
}

#[test]
fn aggregation_counts_distinct_connections_destinations_hours_and_bytes_once() {
    let db = Db::open_in_memory().expect("in-memory database opens");
    let mut ingestor = AssistantBaselineIngestor::new();
    let conn = connection("c1", "Example.COM", "203.0.113.10", 443);
    let mut bytes = HashMap::new();
    bytes.insert("c1".to_string(), ByteCounts { rx: 100, tx: 40 });
    ingest_one(
        &db,
        &mut ingestor,
        std::slice::from_ref(&conn),
        TS,
        Some(&bytes),
    );
    bytes.insert("c1".to_string(), ByteCounts { rx: 160, tx: 55 });
    ingest_one(
        &db,
        &mut ingestor,
        std::slice::from_ref(&conn),
        TS + 3605,
        Some(&bytes),
    );
    flush_now(&mut ingestor, &db);

    let app = baseline_app(&db, "example-app")
        .expect("baseline app loads")
        .expect("baseline app exists");
    assert_eq!(app.first_seen, TS);
    assert_eq!(app.last_seen, TS + 3605);
    assert_eq!(app.total_connections, 1);
    assert_eq!(app.exe_path, "/usr/bin/example-app");
    assert_eq!(
        baseline_destinations(&db, "example-app").expect("destinations load"),
        vec![AssistantBaselineDestination {
            app_key: "example-app".to_string(),
            destination: "example.com".to_string(),
            count: 1,
            last_seen: TS + 3605,
        }]
    );
    assert_eq!(
        baseline_hours(&db, "example-app").expect("hours load"),
        vec![
            AssistantBaselineHour {
                app_key: "example-app".to_string(),
                hour: unix_hour(TS),
                rx_bytes: 100,
                tx_bytes: 40,
                conn_count: 1,
            },
            AssistantBaselineHour {
                app_key: "example-app".to_string(),
                hour: unix_hour(TS + 3605),
                rx_bytes: 60,
                tx_bytes: 15,
                conn_count: 0,
            },
        ]
    );
}

#[test]
fn executable_metadata_is_sampled_on_new_connection_events_not_continuously() {
    let db = Db::open_in_memory().expect("in-memory database opens");
    let mut ingestor = AssistantBaselineIngestor::new();
    let scans = Cell::new(0);
    let conn = connection("c1", "example.com", "203.0.113.10", 443);
    for step in 0..2 {
        ingest(
            &mut ingestor,
            &db,
            std::slice::from_ref(&conn),
            |_| Some(TS),
            None,
            |_| {
                scans.set(scans.get() + 1);
                Some(BaselineFileStamp {
                    size: 123,
                    modified_unix_ns: 456,
                })
            },
            TS + step,
        );
    }
    assert_eq!(scans.get(), 1);

    let mut next_connection = conn.clone();
    next_connection.key = "c2".to_string();
    ingest(
        &mut ingestor,
        &db,
        std::slice::from_ref(&next_connection),
        |_| Some(TS + 10),
        None,
        |_| {
            scans.set(scans.get() + 1);
            Some(BaselineFileStamp {
                size: 123,
                modified_unix_ns: 456,
            })
        },
        TS + 10,
    );
    assert_eq!(scans.get(), 1);

    let entry = ingestor
        .file_scans
        .get_mut("/usr/bin/example-app")
        .expect("file scan cache entry exists");
    entry.scanned_at = Instant::now()
        .checked_sub(FILE_SCAN_REFRESH_INTERVAL + Duration::from_millis(1))
        .expect("test instant can move backwards");
    next_connection.key = "c3".to_string();
    ingest(
        &mut ingestor,
        &db,
        std::slice::from_ref(&next_connection),
        |_| Some(TS + 20),
        None,
        |_| {
            scans.set(scans.get() + 1);
            Some(BaselineFileStamp {
                size: 123,
                modified_unix_ns: 456,
            })
        },
        TS + 20,
    );
    assert_eq!(scans.get(), 2);
    flush_now(&mut ingestor, &db);
    let app = baseline_app(&db, "example-app")
        .expect("baseline app loads")
        .expect("baseline app exists");
    assert_eq!(app.file_size, Some(123));
    assert_eq!(app.file_modified_unix_ns, Some(456));
}

#[test]
fn executable_change_event_preserves_new_values_and_exact_proving_keys() {
    let db = Db::open_in_memory().expect("in-memory database opens");
    let mut ingestor = AssistantBaselineIngestor::new();
    let stamp = Cell::new(BaselineFileStamp {
        size: 100,
        modified_unix_ns: 1_000,
    });
    let scan = |_: &str| Some(stamp.get());
    let first = connection("c1", "example.com", "203.0.113.10", 443);
    ingest(
        &mut ingestor,
        &db,
        std::slice::from_ref(&first),
        |_| Some(TS),
        None,
        &scan,
        TS,
    );
    flush_now(&mut ingestor, &db);
    let initial = baseline_app(&db, "example-app")
        .expect("baseline app loads")
        .expect("baseline app exists");
    assert_eq!(initial.file_size, Some(100));
    assert!(initial.file_change_conn_key.is_empty());
    assert!(initial.file_change_item_key.is_empty());
    assert_eq!(initial.file_change_previous_size, None);

    let expire_scan_cache = |ingestor: &mut AssistantBaselineIngestor| {
        let entry = ingestor
            .file_scans
            .get_mut("/usr/bin/example-app")
            .expect("file scan cache entry exists");
        entry.scanned_at = Instant::now()
            .checked_sub(FILE_SCAN_REFRESH_INTERVAL + Duration::from_millis(1))
            .expect("test instant can move backwards");
    };
    stamp.set(BaselineFileStamp {
        size: 101,
        modified_unix_ns: 2_000,
    });
    expire_scan_cache(&mut ingestor);
    let second = connection("c2", "example.com", "203.0.113.10", 443);
    ingest(
        &mut ingestor,
        &db,
        std::slice::from_ref(&second),
        |_| Some(TS + 20),
        None,
        &scan,
        TS + 20,
    );
    flush_now(&mut ingestor, &db);
    let changed = baseline_app(&db, "example-app")
        .expect("baseline app loads")
        .expect("baseline app exists");
    assert_eq!(changed.file_size, Some(101));
    assert_eq!(changed.file_modified_unix_ns, Some(2_000));
    assert_eq!(changed.file_change_conn_key, "c2");
    assert_eq!(changed.file_change_item_key, "example-app|example.com");
    assert_eq!(changed.file_change_previous_size, Some(100));
    assert_eq!(changed.file_change_previous_modified_unix_ns, Some(1_000));
    assert_eq!(changed.file_change_detected, Some(TS + 20));

    expire_scan_cache(&mut ingestor);
    let third = connection("c3", "example.com", "203.0.113.10", 443);
    ingest(
        &mut ingestor,
        &db,
        std::slice::from_ref(&third),
        |_| Some(TS + 40),
        None,
        &scan,
        TS + 40,
    );
    flush_now(&mut ingestor, &db);
    let unchanged = baseline_app(&db, "example-app")
        .expect("baseline app loads")
        .expect("baseline app exists");
    assert_eq!(unchanged.file_change_conn_key, "c2");
    assert_eq!(unchanged.file_change_item_key, "example-app|example.com");
    assert_eq!(unchanged.file_change_previous_size, Some(100));
    assert_eq!(unchanged.file_change_detected, Some(TS + 20));

    let keys = BTreeSet::from(["example-app".to_string()]);
    let batch = baseline_apps_for_keys(&db, &keys).expect("batched apps load");
    assert_eq!(
        batch.get("example-app"),
        Some(&unchanged),
        "batched app rows preserve file-change provenance"
    );
    let hours = baseline_hours_for_apps(&db, &keys, TS + 40).expect("batched hours load");
    assert!(
        hours
            .get("example-app")
            .is_some_and(|rows| !rows.is_empty()),
        "batched hour rows are grouped by application"
    );
    let expired = baseline_hours_for_apps(&db, &keys, TS + 15 * 24 * 3600)
        .expect("expired batched hours load");
    assert!(
        expired.get("example-app").is_none_or(Vec::is_empty),
        "the batched reader applies the 14-day retention cutoff in SQL"
    );
}

#[test]
fn overlong_file_change_provenance_keys_fail_closed_instead_of_truncating() {
    let db = Db::open_in_memory().expect("in-memory database opens");
    let mut ingestor = AssistantBaselineIngestor::new();
    let stamp = Cell::new(BaselineFileStamp {
        size: 100,
        modified_unix_ns: 1_000,
    });
    let scan = |_: &str| Some(stamp.get());
    let mut first = connection("c1", "example.com", "203.0.113.10", 443);
    first.key = "c".repeat(MAX_FILE_CHANGE_CONNECTION_KEY_BYTES + 1);
    ingest(
        &mut ingestor,
        &db,
        std::slice::from_ref(&first),
        |_| Some(TS),
        None,
        &scan,
        TS,
    );
    flush_now(&mut ingestor, &db);
    stamp.set(BaselineFileStamp {
        size: 101,
        modified_unix_ns: 2_000,
    });
    let entry = ingestor
        .file_scans
        .get_mut("/usr/bin/example-app")
        .expect("file scan cache entry exists");
    entry.scanned_at = Instant::now()
        .checked_sub(FILE_SCAN_REFRESH_INTERVAL + Duration::from_millis(1))
        .expect("test instant can move backwards");
    let mut second = connection("c2", "example.com", "203.0.113.10", 443);
    second.key = "d".repeat(MAX_FILE_CHANGE_CONNECTION_KEY_BYTES + 1);
    ingest(
        &mut ingestor,
        &db,
        std::slice::from_ref(&second),
        |_| Some(TS + 20),
        None,
        &scan,
        TS + 20,
    );
    flush_now(&mut ingestor, &db);
    let changed = baseline_app(&db, "example-app")
        .expect("baseline app loads")
        .expect("baseline app exists");
    assert_eq!(changed.file_size, Some(101));
    assert!(changed.file_change_conn_key.is_empty());
    assert!(changed.file_change_item_key.is_empty());
    assert_eq!(changed.file_change_previous_size, None);
    assert_eq!(changed.file_change_detected, None);
}

#[test]
fn executable_file_stamp_reads_size_and_modified_time_without_hashing() {
    let path = std::env::temp_dir().join(format!(
        "snm-baseline-test-{}-{}.bin",
        std::process::id(),
        TS
    ));
    {
        let mut file = std::fs::File::create(&path).expect("test file creates");
        file.write_all(b"abcdef").expect("test file writes");
    }
    let stamp = executable_file_stamp(path.to_str().expect("utf8 test path"))
        .expect("file stamp is readable");
    assert_eq!(stamp.size, 6);
    assert!(stamp.modified_unix_ns > 0);
    let _ = std::fs::remove_file(path);
}

#[test]
fn destination_cap_keeps_two_hundred_recent_deterministic_rows() {
    let db = Db::open_in_memory().expect("in-memory database opens");
    let mut ingestor = AssistantBaselineIngestor::new();
    let connections = (0..BASELINE_MAX_DESTINATIONS_PER_APP + 3)
        .map(|index| {
            connection(
                &format!("c{index}"),
                &format!("host-{index}.example"),
                "203.0.113.10",
                443,
            )
        })
        .collect::<Vec<_>>();
    for (index, conn) in connections.iter().enumerate() {
        ingest(
            &mut ingestor,
            &db,
            std::slice::from_ref(conn),
            |_| Some(TS + index as i64),
            None,
            no_stamp,
            TS + index as i64,
        );
    }
    flush_now(&mut ingestor, &db);
    let rows = baseline_destinations(&db, "example-app").expect("destinations load");
    assert_eq!(rows.len(), BASELINE_MAX_DESTINATIONS_PER_APP);
    assert!(!rows.iter().any(|row| row.destination == "host-0.example"));
    assert!(rows.iter().any(|row| row.destination == "host-202.example"));
    let app = baseline_app(&db, "example-app")
        .expect("baseline app loads")
        .expect("baseline app exists");
    assert_eq!(
        app.total_connections,
        (BASELINE_MAX_DESTINATIONS_PER_APP + 3) as u64
    );
}

#[test]
fn baseline_maturity_requires_seven_days_and_two_hundred_connections() {
    let first = TS - BASELINE_MIN_AGE_SECS;
    assert!(!baseline_ready(first, BASELINE_MIN_CONNECTIONS - 1, TS));
    assert!(!baseline_ready(
        TS - BASELINE_MIN_AGE_SECS + 1,
        BASELINE_MIN_CONNECTIONS,
        TS
    ));
    assert!(baseline_ready(first, BASELINE_MIN_CONNECTIONS, TS));
}

#[test]
fn clear_learned_data_removes_baseline_tables_and_store_a() {
    let db = Db::open_in_memory().expect("in-memory database opens");
    let mut ingestor = AssistantBaselineIngestor::new();
    let conn = connection("c1", "example.com", "203.0.113.10", 443);
    ingest_one(&db, &mut ingestor, std::slice::from_ref(&conn), TS, None);
    flush_now(&mut ingestor, &db);
    crate::assistant::store::save_coverage(
        &db,
        &crate::assistant::store::AssistantCoverage {
            finding_kind: crate::assistant::findings::FindingKind::new("PB-R01")
                .expect("valid kind"),
            count: 1,
            last_seen: TS,
        },
    )
    .expect("coverage saves");

    db.with_connection(|conn| {
        conn.execute(
            "INSERT INTO assistant_status_history
                 (ts_ms,source,subject,state,reason_code,detail_int)
                 VALUES (1,'firewall_enabled','','off','observed',NULL)",
            [],
        )
    })
    .expect("status history fixture inserts");
    let stats = clear_learned_data(&db).expect("clear succeeds");
    assert_eq!(
        stats,
        AssistantBaselineClearStats {
            apps: 1,
            destinations: 1,
            hourly_rows: 1,
            network_apps: 0,
            network_ports: 0,
            network_countries: 0,
            network_devices: 0,
            daily_domain_rows: 0,
            daily_threat_rows: 0,
        }
    );
    assert!(
        baseline_app(&db, "example-app")
            .expect("app loads")
            .is_none()
    );
    assert!(
        baseline_destinations(&db, "example-app")
            .expect("destinations load")
            .is_empty()
    );
    assert!(
        crate::assistant::store::coverage_entries(&db)
            .expect("coverage loads")
            .len()
            == 1
    );
    let status_rows = db
        .with_connection(|conn| {
            conn.query_row("SELECT COUNT(*) FROM assistant_status_history", [], |row| {
                row.get::<_, i64>(0)
            })
        })
        .expect("status rows count");
    assert_eq!(status_rows, 0);
}

#[test]
fn pending_state_has_explicit_bounds() {
    let db = Db::open_in_memory().expect("in-memory database opens");
    let mut ingestor = AssistantBaselineIngestor::new();
    let connections = (0..MAX_ACTIVE_INGEST_CONNECTIONS + 8)
        .map(|index| {
            let mut conn = connection(
                &format!("key-{index}"),
                &format!("host-{index}.example"),
                "203.0.113.10",
                443,
            );
            conn.app = format!("App {index}");
            conn.exe = format!("/usr/bin/app-{index}");
            conn
        })
        .collect::<Vec<_>>();
    ingest(
        &mut ingestor,
        &db,
        &connections,
        |_| Some(TS),
        None,
        no_stamp,
        TS,
    );
    assert!(ingestor.active.len() <= MAX_ACTIVE_INGEST_CONNECTIONS);
    assert!(ingestor.pending.apps.len() <= MAX_PENDING_APPS);
    assert!(ingestor.pending.destinations.len() <= MAX_PENDING_DESTINATIONS);
    assert!(ingestor.pending.hours.len() <= MAX_PENDING_HOURS);
    assert!(ingestor.file_scans.len() <= MAX_FILE_SCAN_CACHE_ENTRIES);
}

#[test]
fn ingestor_default_and_exit_flush_paths_use_the_same_empty_state_contract() {
    let db = Db::open_in_memory().expect("in-memory database opens");
    let mut ingestor = AssistantBaselineIngestor::default();
    assert!(ingestor.pending.empty());
    flush_on_exit(&mut ingestor, &db);
    assert!(ingestor.pending.empty());
}

#[test]
fn flush_if_due_flushes_after_the_configured_interval() {
    let db = Db::open_in_memory().expect("in-memory database opens");
    let mut ingestor = AssistantBaselineIngestor::new();
    let conn = connection("flush-due", "example.com", "203.0.113.10", 443);
    ingest_one(&db, &mut ingestor, std::slice::from_ref(&conn), TS, None);
    ingestor.last_flush = std::time::Instant::now()
        .checked_sub(FLUSH_INTERVAL + Duration::from_millis(1))
        .expect("test instant can move before the flush interval");
    flush_if_due(&mut ingestor, &db);
    assert!(ingestor.pending.empty());
    assert!(
        baseline_app(&db, "example-app")
            .expect("baseline app query succeeds")
            .is_some()
    );
}

#[test]
fn file_scan_cache_eviction_breaks_equal_time_ties_by_stable_key() {
    let db = Db::open_in_memory().expect("in-memory database opens");
    let mut ingestor = AssistantBaselineIngestor::new();
    let scanned_at = std::time::Instant::now();
    for index in 0..MAX_FILE_SCAN_CACHE_ENTRIES {
        ingestor.file_scans.insert(
            format!("/usr/bin/old-{index:04}"),
            FileScanCacheEntry {
                scanned_at,
                scan: PendingFileScan::default(),
            },
        );
    }
    let conn = connection("new-scan", "example.com", "203.0.113.10", 443);
    ingest_one(&db, &mut ingestor, std::slice::from_ref(&conn), TS, None);
    assert_eq!(ingestor.file_scans.len(), MAX_FILE_SCAN_CACHE_ENTRIES);
    assert!(!ingestor.file_scans.contains_key("/usr/bin/old-0000"));
    assert!(ingestor.file_scans.contains_key("/usr/bin/example-app"));
}
