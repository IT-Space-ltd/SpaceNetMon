use super::*;
use crate::network::{NetworkDevice, NetworkInventory};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

thread_local! {
    static TEST_ALLOCATION_COUNT: Cell<usize> = const { Cell::new(0) };
}

struct CountingTestAllocator;

unsafe impl GlobalAlloc for CountingTestAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        TEST_ALLOCATION_COUNT.with(|count| count.set(count.get().saturating_add(1)));
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static TEST_ALLOCATOR: CountingTestAllocator = CountingTestAllocator;

pub(crate) fn reset_test_allocation_count() {
    TEST_ALLOCATION_COUNT.with(|count| count.set(0));
}

pub(crate) fn test_allocation_count() -> usize {
    TEST_ALLOCATION_COUNT.with(Cell::get)
}

const BASE_MS: i64 = 1_700_000_000_000;

fn connection(key: &str, exe: &str, remote_ip: &str, port: u16) -> Connection {
    Connection {
        key: key.into(),
        app: "Example".into(),
        exe: exe.into(),
        pid: 42,
        proto: "tcp".into(),
        local_ip: "192.168.1.10".into(),
        local_port: 50000,
        remote_ip: remote_ip.into(),
        remote_port: port,
        remote_host: "example.com".into(),
        state: "ESTABLISHED".into(),
        is_local: false,
        service: "https".into(),
        service_category: "web".into(),
    }
}

fn count_rows(db: &Db, sql: &str) -> i64 {
    db.with_connection(|conn| conn.query_row(sql, [], |row| row.get::<_, i64>(0)))
        .expect("row count query succeeds")
}

#[test]
fn connection_ingest_batches_exact_app_port_country_and_history_rows() {
    let db = Db::open_in_memory().expect("in-memory database opens");
    let mut ingestor = AssistantNetworkHistoryIngestor::new();
    let conn = connection("c1", "/opt/Example.App", "203.0.113.10", 443);
    observe_connections(
        &mut ingestor,
        std::slice::from_ref(&conn),
        true,
        |_| Some((BASE_MS - 10_000) / 1000),
        |_, country| *country = country_key("de"),
        BASE_MS,
    );
    assert!(!ingestor.pending_empty());
    assert_eq!(
        flush_now(&mut ingestor, &db, BASE_MS).expect("first flush succeeds"),
        3
    );
    let keys = BTreeSet::from(["example.app".to_string()]);
    let snapshot = network_history_snapshot_for_apps(&db, &keys).expect("snapshot loads");
    assert_eq!(snapshot.history_since_ms, Some(BASE_MS));
    let app = snapshot.app("example.app").expect("app row exists");
    assert_eq!(app.first_seen_ms, BASE_MS - 10_000);
    assert_eq!(app.last_seen_ms, BASE_MS);
    assert_eq!(app.days_seen, 1);
    assert_eq!(app.exe_mtime_ms, None);
    let port = snapshot
        .port("example.app", "tcp", 443)
        .expect("port row exists");
    assert_eq!(port.count, 1);
    assert_eq!(port.first_seen_ms, BASE_MS - 10_000);
    assert!(snapshot.countries.contains_key("DE"));

    observe_connections(
        &mut ingestor,
        std::slice::from_ref(&conn),
        true,
        |_| Some((BASE_MS - 10_000) / 1000),
        |_, country| *country = country_key("DE"),
        BASE_MS + 86_400_000,
    );
    flush_now(&mut ingestor, &db, BASE_MS + 86_400_000).expect("second flush succeeds");
    let snapshot = network_history_snapshot_for_apps(&db, &keys).expect("snapshot reloads");
    let app = snapshot.app("example.app").expect("app row persists");
    assert_eq!(app.days_seen, 2);
    assert_eq!(app.last_seen_ms, BASE_MS + 86_400_000);
    let port = snapshot
        .port("example.app", "tcp", 443)
        .expect("port row persists");
    assert_eq!(port.count, 1, "an enduring socket is one connection");
}

#[test]
fn learning_off_stops_new_writes_and_clear_empties_every_store_b_table() {
    let db = Db::open_in_memory().expect("in-memory database opens");
    let mut ingestor = AssistantNetworkHistoryIngestor::new();
    let conn = connection("c1", "/opt/example", "203.0.113.10", 443);
    observe_connections(
        &mut ingestor,
        std::slice::from_ref(&conn),
        true,
        |_| None,
        |_, country| *country = country_key("US"),
        BASE_MS,
    );
    flush_now(&mut ingestor, &db, BASE_MS).expect("initial flush succeeds");
    assert_eq!(
        count_rows(&db, "SELECT COUNT(*) FROM assistant_app_seen"),
        1
    );

    super::super::settings::set_learn_normal_enabled(&db, false);
    let new_conn = connection("c2", "/opt/other", "203.0.113.11", 8443);
    observe_connections(
        &mut ingestor,
        std::slice::from_ref(&new_conn),
        false,
        |_| None,
        |_, country| *country = country_key("US"),
        BASE_MS + 1000,
    );
    assert!(ingestor.pending_empty());
    flush_now(&mut ingestor, &db, BASE_MS + 1000).expect("disabled flush succeeds");
    assert_eq!(
        count_rows(&db, "SELECT COUNT(*) FROM assistant_app_seen"),
        1
    );

    let stats = super::super::baseline::clear_learned_data(&db).expect("clear succeeds");
    assert_eq!(stats.network_apps, 1);
    assert_eq!(stats.network_ports, 1);
    assert_eq!(stats.network_countries, 1);
    assert_eq!(
        count_rows(&db, "SELECT COUNT(*) FROM assistant_app_seen"),
        0
    );
    assert_eq!(
        count_rows(&db, "SELECT COUNT(*) FROM assistant_app_port"),
        0
    );
    assert_eq!(
        count_rows(&db, "SELECT COUNT(*) FROM assistant_country_seen"),
        0
    );
    assert_eq!(
        count_rows(&db, "SELECT COUNT(*) FROM assistant_device_history"),
        0
    );
    let snapshot =
        network_history_snapshot_for_apps(&db, &BTreeSet::new()).expect("empty snapshot loads");
    assert_eq!(snapshot.history_since_ms, None);
    super::super::settings::set_learn_normal_enabled(&db, true);
}

#[test]
fn inventory_ingest_persists_device_identity_ip_and_compact_ports() {
    let db = Db::open_in_memory().expect("in-memory database opens");
    let mut ingestor = AssistantNetworkHistoryIngestor::new();
    let device = NetworkDevice {
        id: "device-1".into(),
        ipv4_addresses: vec!["192.168.1.20".into()],
        mac: "AA-BB-CC-00-11-22".into(),
        open_ports: vec![443, 80, 443],
        first_seen: BASE_MS / 1000 - 20,
        last_seen: BASE_MS / 1000,
        online: true,
        ..NetworkDevice::default()
    };
    let inventory = NetworkInventory {
        devices: vec![device],
        gateways: Vec::new(),
        observed_ids: vec!["device-1".into()],
    };
    observe_network_inventory(&mut ingestor, &db, &inventory, BASE_MS);
    flush_now(&mut ingestor, &db, BASE_MS).expect("device flush succeeds");
    let snapshot =
        network_history_snapshot_for_apps(&db, &BTreeSet::new()).expect("snapshot loads");
    let row = snapshot
        .devices
        .get("aa:bb:cc:00:11:22")
        .expect("device row exists");
    assert_eq!(row.first_ip, "192.168.1.20");
    assert_eq!(row.last_ip, "192.168.1.20");
    assert_eq!(row.last_ports, "80,443");
    assert_eq!(row.first_seen_ms, BASE_MS - 20_000);
}

#[test]
fn inventory_transition_capture_uses_stored_baseline_before_current_state_overwrite() {
    let db = Db::open_in_memory().expect("in-memory database opens");
    let mut ingestor = AssistantNetworkHistoryIngestor::new();
    let device = || NetworkDevice {
        id: "device-1".into(),
        ipv4_addresses: vec!["192.168.1.20".into()],
        mac: "aa:bb:cc:00:11:22".into(),
        open_ports: vec![80],
        first_seen: BASE_MS / 1000 - 20,
        last_seen: BASE_MS / 1000,
        online: true,
        ..NetworkDevice::default()
    };
    let first_inventory = NetworkInventory {
        devices: vec![device()],
        gateways: Vec::new(),
        observed_ids: vec!["device-1".into()],
    };
    observe_network_inventory(&mut ingestor, &db, &first_inventory, BASE_MS);
    assert!(
        ingestor.device_transitions().is_empty(),
        "the first inventory observation has no earlier port or address record"
    );
    flush_now(&mut ingestor, &db, BASE_MS).expect("first device flush succeeds");

    let mut changed = device();
    changed.ipv4_addresses = vec!["192.168.1.30".into()];
    changed.open_ports = vec![80, 443];
    let second_inventory = NetworkInventory {
        devices: vec![changed],
        gateways: Vec::new(),
        observed_ids: vec!["device-1".into()],
    };
    observe_network_inventory(&mut ingestor, &db, &second_inventory, BASE_MS + 1_000);
    let transition = ingestor
        .device_transitions()
        .get("aa:bb:cc:00:11:22")
        .expect("IP and port transition is captured before overwrite");
    assert_eq!(transition.previous_ip, "192.168.1.20");
    assert_eq!(transition.current_ip, "192.168.1.30");
    assert_eq!(transition.previous_ports, vec![80]);
    assert_eq!(transition.current_ports, vec![80, 443]);
}

#[test]
fn active_connection_accessor_exposes_monitor_observation_not_socket_creation() {
    let mut ingestor = AssistantNetworkHistoryIngestor::new();
    let conn = connection("c-live", "/opt/live.app", "203.0.113.10", 443);
    observe_connections(
        &mut ingestor,
        std::slice::from_ref(&conn),
        true,
        |_| Some((BASE_MS - 5_000) / 1000),
        |_, country| *country = country_key("nl"),
        BASE_MS,
    );
    let rows = ingestor.active_connections();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].connection_key, "c-live");
    assert_eq!(rows[0].first_observed_ms, BASE_MS - 5_000);
    assert_eq!(rows[0].app_key, "live.app");
    assert_eq!(rows[0].remote_ip, "203.0.113.10");
    assert_eq!(rows[0].remote_port, 443);
    assert_eq!(rows[0].country, "NL");
}

#[test]
fn file_backed_network_history_survives_database_reopen() {
    let directory =
        std::env::temp_dir().join(format!("spacenetmon-dt20-restart-{}", std::process::id()));
    let path = directory.join("spacenetmon.db");
    let old_ms = BASE_MS - 31 * 86_400_000;
    {
        let db = Db::open_at_path_for_test(&path).expect("file-backed database opens");
        let mut ingestor = AssistantNetworkHistoryIngestor::new();
        let conn = connection("c1", "/opt/restart.app", "203.0.113.10", 443);
        observe_connections(
            &mut ingestor,
            std::slice::from_ref(&conn),
            true,
            |_| Some((old_ms - 5_000) / 1000),
            |_, country| *country = country_key("us"),
            old_ms,
        );
        flush_now(&mut ingestor, &db, old_ms).expect("initial flush succeeds");
        let reused = connection("c2", "/opt/restart.app", "203.0.113.10", 443);
        observe_connections(
            &mut ingestor,
            std::slice::from_ref(&reused),
            true,
            |_| Some(BASE_MS / 1000),
            |_, country| *country = country_key("us"),
            BASE_MS,
        );
        flush_now(&mut ingestor, &db, BASE_MS).expect("reuse flush succeeds");
    }
    {
        let db = Db::open_at_path_for_test(&path).expect("file-backed database reopens");
        let keys = BTreeSet::from(["restart.app".to_string()]);
        let snapshot = network_history_snapshot_for_apps(&db, &keys).expect("snapshot loads");
        let app = snapshot.app("restart.app").expect("app row persists");
        assert_eq!(app.first_seen_ms, old_ms - 5_000);
        let port = snapshot
            .port("restart.app", "tcp", 443)
            .expect("port row persists");
        assert_eq!(port.count, 2);
        assert_eq!(snapshot.history_since_ms, Some(old_ms));
        assert!(snapshot.countries.contains_key("US"));
        assert!(
            snapshot.port_reuse_observations.is_empty(),
            "runtime reuse evidence is not reconstructed after restart"
        );
    }
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn table_caps_evict_oldest_apps_countries_and_devices() {
    let db = Db::open_in_memory().expect("in-memory database opens");
    db.with_connection(|conn| {
            for index in 0..(NETWORK_HISTORY_MAX_APPS + 5) {
                conn.execute(
                    "INSERT INTO assistant_app_seen (app_key,first_seen_ms,last_seen_ms,days_seen,exe_mtime_ms)
                     VALUES (?1,1,?2,1,NULL)",
                    params![format!("app{index:05}"), BASE_MS + index as i64],
                )?;
            }
            for index in 0..(NETWORK_HISTORY_MAX_COUNTRIES + 5) {
                conn.execute(
                    "INSERT INTO assistant_country_seen (country,first_seen_ms,last_seen_ms)
                     VALUES (?1,1,?2)",
                    params![format!("C{index:03}"), BASE_MS + index as i64],
                )?;
            }
            for index in 0..(NETWORK_HISTORY_MAX_DEVICES + 5) {
                conn.execute(
                    "INSERT INTO assistant_device_history (mac,first_ip,last_ip,last_ports,first_seen_ms,last_seen_ms)
                     VALUES (?1,'192.168.1.2','192.168.1.2','',1,?2)",
                    params![format!("aa:bb:cc:00:{:02x}:{:02x}", index / 256, index % 256), BASE_MS + index as i64],
                )?;
            }
            Ok::<(), rusqlite::Error>(())
        })
        .expect("cap fixture rows insert");
    super::super::store::maintain_local_data(&db, BASE_MS / 1000 + 10_000)
        .expect("maintenance succeeds");
    assert_eq!(
        count_rows(&db, "SELECT COUNT(*) FROM assistant_app_seen"),
        NETWORK_HISTORY_MAX_APPS as i64
    );
    assert_eq!(
        count_rows(&db, "SELECT COUNT(*) FROM assistant_country_seen"),
        NETWORK_HISTORY_MAX_COUNTRIES as i64
    );
    assert_eq!(
        count_rows(&db, "SELECT COUNT(*) FROM assistant_device_history"),
        NETWORK_HISTORY_MAX_DEVICES as i64
    );
    assert_eq!(
        count_rows(
            &db,
            "SELECT COUNT(*) FROM assistant_app_seen WHERE app_key='app00000'"
        ),
        0,
        "oldest app is evicted"
    );
    assert_eq!(
        count_rows(
            &db,
            "SELECT COUNT(*) FROM assistant_country_seen WHERE country='C000'"
        ),
        0,
        "oldest country is evicted"
    );
}

#[test]
fn retention_and_port_cap_evict_oldest_rows() {
    let db = Db::open_in_memory().expect("in-memory database opens");
    db.with_connection(|conn| {
            conn.execute(
                "INSERT INTO assistant_app_seen (app_key,first_seen_ms,last_seen_ms,days_seen,exe_mtime_ms)
                 VALUES ('old.app',1,1,1,NULL)",
                [],
            )?;
            conn.execute(
                "INSERT INTO assistant_app_seen (app_key,first_seen_ms,last_seen_ms,days_seen,exe_mtime_ms)
                 VALUES ('new.app',?1,?1,1,NULL)",
                params![BASE_MS],
            )?;
            conn.execute(
                "INSERT INTO assistant_app_port (app_key,proto,port,first_seen_ms,last_seen_ms,count)
                 VALUES ('old.app','tcp',443,1,1,1)",
                [],
            )?;
            for port in 1_u16..=55 {
                conn.execute(
                    "INSERT INTO assistant_app_port (app_key,proto,port,first_seen_ms,last_seen_ms,count)
                     VALUES ('new.app','tcp',?1,?2,?2,1)",
                    params![port, BASE_MS - i64::from(port)],
                )?;
            }
            conn.execute(
                "INSERT INTO assistant_device_history (mac,first_ip,last_ip,last_ports,first_seen_ms,last_seen_ms)
                 VALUES ('aa:bb:cc:00:11:22','192.168.1.2','192.168.1.2','',1,1)",
                [],
            )?;
            Ok::<(), rusqlite::Error>(())
        })
        .expect("fixture rows insert");
    let stats = super::super::store::maintain_local_data(&db, BASE_MS / 1000)
        .expect("maintenance succeeds");
    assert!(stats.expired_network_history_rows >= 3);
    assert_eq!(
        count_rows(
            &db,
            "SELECT COUNT(*) FROM assistant_app_seen WHERE app_key='old.app'"
        ),
        0
    );
    assert_eq!(
        count_rows(&db, "SELECT COUNT(*) FROM assistant_device_history"),
        0
    );
    assert_eq!(
        count_rows(
            &db,
            "SELECT COUNT(*) FROM assistant_app_port WHERE app_key='new.app'"
        ),
        NETWORK_HISTORY_MAX_PORTS_PER_APP as i64
    );
    assert_eq!(
        count_rows(
            &db,
            "SELECT COUNT(*) FROM assistant_app_port WHERE app_key='new.app' AND port=55"
        ),
        0,
        "oldest last_seen port is evicted"
    );
}

#[cfg(unix)]
#[test]
fn executable_mtime_uses_metadata_even_when_file_contents_are_unreadable() {
    use std::os::unix::fs::PermissionsExt;
    let path = std::env::temp_dir().join(format!(
        "spacenetmon-dt20-metadata-{}-{}",
        std::process::id(),
        BASE_MS
    ));
    std::fs::write(&path, b"contents are never read").expect("fixture file writes");
    let mut permissions = std::fs::metadata(&path)
        .expect("fixture metadata loads")
        .permissions();
    permissions.set_mode(0o0);
    std::fs::set_permissions(&path, permissions).expect("fixture permissions change");
    assert!(executable_mtime_ms(path.to_str().expect("utf-8 test path")).is_some());
    let mut permissions = std::fs::metadata(&path)
        .expect("fixture metadata reloads")
        .permissions();
    permissions.set_mode(0o600);
    let _ = std::fs::set_permissions(&path, permissions);
    let _ = std::fs::remove_file(path);
}
#[test]
fn insert_app_key_matches_scorecard_normalization_exactly() {
    for (exe, app) in [
        ("/opt/Example.EXE", "Ignored"),
        ("/opt/Example.exe.exe", "Ignored"),
        ("C:\\Tools\\UPPER.exe", "Ignored"),
        ("", "Fallback App"),
        ("/opt/İstanbul.App", "Ignored"),
        (&format!("/opt/{}", "é".repeat(200)), "Ignored"),
        ("/opt/   ", "  spaced.app  "),
    ] {
        let mut conn = connection("key", exe, "203.0.113.10", 443);
        conn.app = app.into();
        assert_eq!(
            normalized_app_key_for_insert(&conn),
            crate::scorecard::app_key(&conn),
            "exe={exe:?} app={app:?}"
        );
    }
}

#[test]
fn destination_presence_matches_scorecard_destination_key_exactly() {
    for host in [
        "",
        " ",
        ".",
        "...",
        "-",
        "-\0",
        "-\0x",
        ". \x08",
        "\x08 .",
        "\u{00ad}",
        "\u{00ad}.\u{00ad}",
        "\u{00ad} .",
        ".\u{00ad}",
        "example.com",
        "example.com.",
        "exa mple.test",
        "\0host.example",
    ] {
        for ip in ["203.0.113.10", "0.0.0.0", "::", "not-an-ip"] {
            let mut conn = connection("key", "/opt/example", ip, 443);
            conn.remote_host = host.into();
            assert_eq!(
                has_scorecard_destination(&conn),
                crate::scorecard::destination_key(&conn).is_some(),
                "host={host:?} ip={ip:?}"
            );
        }
    }
}

#[test]
fn port_reuse_after_gap_survives_immediate_reuse_until_recency_expires() {
    let db = Db::open_in_memory().expect("in-memory database opens");
    let mut ingestor = AssistantNetworkHistoryIngestor::new();
    let old_ms = BASE_MS - 31 * 86_400_000;
    let first = connection("reuse-old", "/opt/reuse.app", "203.0.113.10", 8443);
    observe_connections(
        &mut ingestor,
        std::slice::from_ref(&first),
        true,
        |_| Some(old_ms / 1000),
        |_, country| *country = country_key("US"),
        old_ms,
    );
    flush_now(&mut ingestor, &db, old_ms).expect("old flush succeeds");

    let reused = connection("reuse-new", "/opt/reuse.app", "203.0.113.10", 8443);
    observe_connections(
        &mut ingestor,
        std::slice::from_ref(&reused),
        true,
        |_| Some(BASE_MS / 1000),
        |_, country| *country = country_key("US"),
        BASE_MS,
    );
    flush_now(&mut ingestor, &db, BASE_MS).expect("reuse flush succeeds");
    let keys = BTreeSet::from(["reuse.app".to_string()]);
    let snapshot = network_history_snapshot_for_apps(&db, &keys).expect("snapshot loads");
    let port = snapshot
        .port("reuse.app", "tcp", 8443)
        .expect("port row exists");
    assert_eq!(port.count, 2);
    let reuse = ingestor
        .port_reuse_observations()
        .get(&("reuse.app".to_string(), "tcp".to_string(), 8443))
        .expect("runtime reuse observation exists");
    assert_eq!(reuse.prior_last_seen_ms, old_ms);
    assert_eq!(reuse.reused_first_seen_ms, BASE_MS);

    let soon = connection("reuse-soon", "/opt/reuse.app", "203.0.113.10", 8443);
    let soon_ms = BASE_MS + 86_400_000;
    observe_connections(
        &mut ingestor,
        std::slice::from_ref(&soon),
        true,
        |_| Some(soon_ms / 1000),
        |_, country| *country = country_key("US"),
        soon_ms,
    );
    flush_now(&mut ingestor, &db, soon_ms).expect("immediate reuse flush succeeds");
    let snapshot = network_history_snapshot_for_apps(&db, &keys).expect("snapshot reloads");
    let port = snapshot
        .port("reuse.app", "tcp", 8443)
        .expect("port row persists");
    assert_eq!(port.count, 3);
    let reuse = ingestor
        .port_reuse_observations()
        .get(&("reuse.app".to_string(), "tcp".to_string(), 8443))
        .expect("the original reuse event remains available for later review");
    assert_eq!(reuse.reused_first_seen_ms, BASE_MS);
    assert_eq!(
        reuse.prior_last_seen_ms, old_ms,
        "a subsequent inside-window connection does not erase the qualifying event"
    );

    let stale_ms = BASE_MS
        + scale_inverse(APP_PORT_FIRST_USE_WINDOW_MS, AssistantSensitivity::High)
        + 86_400_000;
    let stale = connection("reuse-stale", "/opt/reuse.app", "203.0.113.10", 9999);
    observe_connections(
        &mut ingestor,
        std::slice::from_ref(&stale),
        true,
        |_| Some(stale_ms / 1000),
        |_, country| *country = country_key("US"),
        stale_ms,
    );
    flush_now(&mut ingestor, &db, stale_ms).expect("stale flush succeeds");
    assert!(
        !ingestor.port_reuse_observations().contains_key(&(
            "reuse.app".to_string(),
            "tcp".to_string(),
            8443
        )),
        "the runtime marker expires after the widest sensitivity recency window"
    );
}

#[test]
fn port_reuse_detection_records_high_minimum_gap_so_evaluator_scaling_stays_exact() {
    let db = Db::open_in_memory().expect("in-memory database opens");
    let mut ingestor = AssistantNetworkHistoryIngestor::new();
    let minimum_gap_ms = scale_direct(APP_PORT_INACTIVITY_WINDOW_MS, AssistantSensitivity::High);
    let old_ms = BASE_MS - minimum_gap_ms - 10_000;
    let initial = vec![
        connection("gap-old-short", "/opt/gap.app", "203.0.113.10", 8001),
        connection("gap-old-exact", "/opt/gap.app", "203.0.113.10", 8002),
    ];
    observe_connections(
        &mut ingestor,
        &initial,
        true,
        |_| Some(old_ms / 1000),
        |_, country| *country = country_key("US"),
        old_ms,
    );
    flush_now(&mut ingestor, &db, old_ms).expect("initial flush succeeds");

    let short_ms = old_ms + minimum_gap_ms - 1;
    let exact_ms = old_ms + minimum_gap_ms;
    let reused = vec![
        connection("gap-new-short", "/opt/gap.app", "203.0.113.10", 8001),
        connection("gap-new-exact", "/opt/gap.app", "203.0.113.10", 8002),
    ];
    observe_connections(
        &mut ingestor,
        &reused,
        true,
        |key| {
            if key == "gap-new-short" {
                Some(short_ms / 1000)
            } else {
                Some(exact_ms / 1000)
            }
        },
        |_, country| *country = country_key("US"),
        exact_ms,
    );
    flush_now(&mut ingestor, &db, exact_ms).expect("reuse flush succeeds");
    assert!(
        !ingestor.port_reuse_observations().contains_key(&(
            "gap.app".to_string(),
            "tcp".to_string(),
            8001
        )),
        "one millisecond inside the minimum gap is not recorded"
    );
    let reuse = ingestor
        .port_reuse_observations()
        .get(&("gap.app".to_string(), "tcp".to_string(), 8002))
        .expect("exact minimum gap is recorded");
    assert_eq!(reuse.prior_last_seen_ms, old_ms);
    assert_eq!(reuse.reused_first_seen_ms, exact_ms);
}

#[test]
fn port_reuse_uses_the_latest_new_connection_start_in_one_batch() {
    let db = Db::open_in_memory().expect("in-memory database opens");
    let mut ingestor = AssistantNetworkHistoryIngestor::new();
    let minimum_gap_ms = scale_direct(
        APP_PORT_INACTIVITY_WINDOW_MS,
        crate::assistant::settings::AssistantSensitivity::High,
    );
    let old_ms = BASE_MS - minimum_gap_ms - 1_000;
    let initial = connection("batch-gap-old", "/opt/batch-gap.app", "203.0.113.10", 8003);
    observe_connections(
        &mut ingestor,
        std::slice::from_ref(&initial),
        true,
        |_| Some((old_ms - 5_000) / 1000),
        |_, country| *country = country_key("US"),
        old_ms,
    );
    flush_now(&mut ingestor, &db, old_ms).expect("initial flush succeeds");
    let early_start_ms = old_ms + minimum_gap_ms - 1_000;
    let qualifying_start_ms = old_ms + minimum_gap_ms;
    let reused = vec![
        connection(
            "batch-gap-early",
            "/opt/batch-gap.app",
            "203.0.113.10",
            8003,
        ),
        connection(
            "batch-gap-qualifying",
            "/opt/batch-gap.app",
            "203.0.113.10",
            8003,
        ),
    ];
    observe_connections(
        &mut ingestor,
        &reused,
        true,
        |key| {
            if key == "batch-gap-early" {
                Some(early_start_ms / 1000)
            } else {
                Some(qualifying_start_ms / 1000)
            }
        },
        |_, country| *country = country_key("US"),
        qualifying_start_ms,
    );
    flush_now(&mut ingestor, &db, qualifying_start_ms).expect("reuse flush succeeds");
    let reuse = ingestor
        .port_reuse_observations()
        .get(&("batch-gap.app".to_string(), "tcp".to_string(), 8003))
        .expect("one qualifying start in the batch is enough exact evidence");
    assert_eq!(reuse.prior_last_seen_ms, old_ms);
    assert_eq!(reuse.reused_first_seen_ms, qualifying_start_ms);
}

#[test]
fn repeated_connection_observation_is_allocation_free_after_bounded_insert() {
    let mut ingestor = AssistantNetworkHistoryIngestor::new();
    let conn = connection("alloc-hot", "/opt/hot.app", "203.0.113.10", 443);
    observe_connections(
        &mut ingestor,
        std::slice::from_ref(&conn),
        true,
        |_| Some(BASE_MS / 1000),
        |_, country| *country = country_key("US"),
        BASE_MS,
    );
    reset_test_allocation_count();
    observe_connections(
        &mut ingestor,
        std::slice::from_ref(&conn),
        true,
        |_| Some(BASE_MS / 1000),
        |_, country| *country = country_key("US"),
        BASE_MS + 1_000,
    );
    assert_eq!(
        test_allocation_count(),
        0,
        "re-observing an already-ingested socket must not allocate"
    );
}

#[test]
fn new_connection_churn_allocation_shape_stays_bounded() {
    let mut ingestor = AssistantNetworkHistoryIngestor::new();
    let churn_connections = (0..64)
        .map(|index| {
            connection(
                &format!("debug-churn-{index}"),
                "/opt/hot.app",
                "203.0.113.10",
                443,
            )
        })
        .collect::<Vec<_>>();
    observe_connections(
        &mut ingestor,
        &churn_connections,
        true,
        |_| Some(BASE_MS / 1000),
        |_, country| *country = country_key("US"),
        BASE_MS,
    );
    let rounds = 20_usize;
    reset_test_allocation_count();
    for round in 0..rounds {
        ingestor.active_connections.clear();
        observe_connections(
            &mut ingestor,
            &churn_connections,
            true,
            |_| Some(BASE_MS / 1000),
            |_, country| *country = country_key("US"),
            BASE_MS + round as i64,
        );
    }
    let events = rounds * churn_connections.len();
    let allocations = test_allocation_count();
    assert!(
        allocations <= events.saturating_mul(4),
        "new-connection churn allocated {allocations} times for {events} events"
    );
}

#[test]
#[ignore = "release-only DT20 timing evidence; run through verify-task after the release build"]
fn dt20_release_hot_path_budget_repeated_connections() {
    let mut ingestor = AssistantNetworkHistoryIngestor::new();
    let conn = connection("budget-hot", "/opt/hot.app", "203.0.113.10", 443);
    observe_connections(
        &mut ingestor,
        std::slice::from_ref(&conn),
        true,
        |_| Some(BASE_MS / 1000),
        |_, country| *country = country_key("US"),
        BASE_MS,
    );
    let iterations = 20_000_usize;
    reset_test_allocation_count();
    let start = std::time::Instant::now();
    for index in 0..iterations {
        observe_connections(
            &mut ingestor,
            std::slice::from_ref(&conn),
            true,
            |_| Some(BASE_MS / 1000),
            |_, country| *country = country_key("US"),
            BASE_MS + index as i64,
        );
    }
    std::hint::black_box(&mut ingestor);
    let existing_elapsed = start.elapsed();
    let existing_allocations = test_allocation_count();
    let existing_average_ns = existing_elapsed.as_nanos() as usize / iterations;
    assert_eq!(existing_allocations, 0);
    assert!(
        existing_average_ns < 5_000,
        "existing-connection hot path average {existing_average_ns} ns exceeds 5 us"
    );

    let post_flush_rounds = 2_000_usize;
    reset_test_allocation_count();
    let start = std::time::Instant::now();
    for index in 0..post_flush_rounds {
        ingestor.pending = PendingNetworkHistory::default();
        observe_connections(
            &mut ingestor,
            std::slice::from_ref(&conn),
            true,
            |_| Some(BASE_MS / 1000),
            |_, country| *country = country_key("US"),
            BASE_MS + index as i64,
        );
    }
    std::hint::black_box(&mut ingestor);
    let post_flush_elapsed = start.elapsed();
    let post_flush_allocations = test_allocation_count();
    let post_flush_average_ns = post_flush_elapsed.as_nanos() as usize / post_flush_rounds;
    assert!(
        post_flush_average_ns < 5_000,
        "post-flush enduring-socket hot path average {post_flush_average_ns} ns exceeds 5 us"
    );

    let churn_connections = (0..64)
        .map(|index| {
            connection(
                &format!("budget-churn-{index}"),
                "/opt/hot.app",
                "203.0.113.10",
                443,
            )
        })
        .collect::<Vec<_>>();
    observe_connections(
        &mut ingestor,
        &churn_connections,
        true,
        |_| Some(BASE_MS / 1000),
        |_, country| *country = country_key("US"),
        BASE_MS,
    );
    let rounds = 200_usize;
    reset_test_allocation_count();
    let start = std::time::Instant::now();
    for round in 0..rounds {
        ingestor.active_connections.clear();
        observe_connections(
            &mut ingestor,
            &churn_connections,
            true,
            |_| Some(BASE_MS / 1000),
            |_, country| *country = country_key("US"),
            BASE_MS + round as i64,
        );
    }
    std::hint::black_box(&mut ingestor);
    let churn_elapsed = start.elapsed();
    let churn_events = rounds * churn_connections.len();
    let churn_allocations = test_allocation_count();
    let churn_average_ns = churn_elapsed.as_nanos() as usize / churn_events;
    assert!(
        churn_average_ns < 5_000,
        "new-connection churn hot path average {churn_average_ns} ns exceeds 5 us"
    );
    assert!(
        churn_allocations <= churn_events.saturating_mul(4),
        "new-connection churn allocated {churn_allocations} times for {churn_events} events, beyond the bounded active-map insert shape"
    );
    println!(
        "DT20_HOT_PATH existing_avg_ns={existing_average_ns} existing_allocations={existing_allocations} post_flush_avg_ns={post_flush_average_ns} post_flush_allocations={post_flush_allocations} post_flush_rounds={post_flush_rounds} churn_avg_ns={churn_average_ns} churn_allocations={churn_allocations} churn_events={churn_events}"
    );
}

#[test]
fn dt21_repeated_rolling_observation_is_allocation_free_after_bounded_insert() {
    let mut windows = crate::assistant::rolling_windows::AssistantRollingWindows::new();
    let conn = connection("dt21-alloc-hot", "/opt/hot.app", "203.0.113.10", 443);
    crate::assistant::rolling_windows::observe_connections(
        &mut windows,
        std::slice::from_ref(&conn),
        true,
        |_| Some(BASE_MS / 1000),
        BASE_MS,
    );
    reset_test_allocation_count();
    crate::assistant::rolling_windows::observe_connections(
        &mut windows,
        std::slice::from_ref(&conn),
        true,
        |_| Some(BASE_MS / 1000),
        BASE_MS + 1_000,
    );
    assert_eq!(
        test_allocation_count(),
        0,
        "re-observing an already-ingested rolling-window socket must not allocate"
    );

    let mut blocked = crate::assistant::rolling_windows::BlockedAttemptWindows::new();
    assert!(blocked.record_blocked_attempt("hot.app", "example.com", BASE_MS));
    reset_test_allocation_count();
    assert!(blocked.record_blocked_attempt("hot.app", "example.com", BASE_MS + 1_000));
    assert_eq!(
        test_allocation_count(),
        0,
        "incrementing an existing blocked-attempt minute bucket must not allocate"
    );
}

#[test]
#[ignore = "release-only DT21 timing evidence; run through verify-task after the release build"]
fn dt21_release_hot_path_budget_rolling_windows() {
    let mut windows = crate::assistant::rolling_windows::AssistantRollingWindows::new();
    let conn = connection("dt21-budget-hot", "/opt/hot.app", "203.0.113.10", 443);
    crate::assistant::rolling_windows::observe_connections(
        &mut windows,
        std::slice::from_ref(&conn),
        true,
        |_| Some(BASE_MS / 1000),
        BASE_MS,
    );
    let iterations = 20_000_usize;
    reset_test_allocation_count();
    let start = std::time::Instant::now();
    for index in 0..iterations {
        crate::assistant::rolling_windows::observe_connections(
            &mut windows,
            std::slice::from_ref(&conn),
            true,
            |_| Some(BASE_MS / 1000),
            BASE_MS + index as i64,
        );
    }
    std::hint::black_box(&mut windows);
    let existing_elapsed = start.elapsed();
    let existing_allocations = test_allocation_count();
    let existing_average_ns = existing_elapsed.as_nanos() as usize / iterations;
    assert_eq!(existing_allocations, 0);
    assert!(
        existing_average_ns < 5_000,
        "existing rolling-window hot path average {existing_average_ns} ns exceeds 5 us"
    );

    let churn_connections = (0..64)
        .map(|index| {
            connection(
                &format!("dt21-budget-churn-{index}"),
                "/opt/hot.app",
                "203.0.113.10",
                443,
            )
        })
        .collect::<Vec<_>>();
    let prefill_connections = (0
        ..crate::assistant::rolling_windows::ROLLING_DESTINATION_RING_ENTRIES_PER_APP)
        .map(|index| {
            connection(
                &format!("dt21-budget-prefill-{index}"),
                "/opt/hot.app",
                "203.0.113.10",
                443,
            )
        })
        .collect::<Vec<_>>();
    crate::assistant::rolling_windows::observe_connections(
        &mut windows,
        &prefill_connections,
        true,
        |_| Some(BASE_MS / 1000),
        BASE_MS,
    );
    crate::assistant::rolling_windows::observe_connections(
        &mut windows,
        &churn_connections,
        true,
        |_| Some(BASE_MS / 1000),
        BASE_MS,
    );
    let rounds = 200_usize;
    reset_test_allocation_count();
    let start = std::time::Instant::now();
    for round in 0..rounds {
        windows.clear_active_connections_for_hot_path_test();
        crate::assistant::rolling_windows::observe_connections(
            &mut windows,
            &churn_connections,
            true,
            |_| Some(BASE_MS / 1000),
            BASE_MS + round as i64,
        );
    }
    std::hint::black_box(&mut windows);
    let churn_elapsed = start.elapsed();
    let churn_events = rounds * churn_connections.len();
    let churn_allocations = test_allocation_count();
    let churn_average_ns = churn_elapsed.as_nanos() as usize / churn_events;
    assert!(
        churn_average_ns < 5_000,
        "new rolling-window connection churn average {churn_average_ns} ns exceeds 5 us"
    );
    assert!(
        churn_allocations <= churn_events.saturating_mul(4),
        "rolling-window churn allocated {churn_allocations} times for {churn_events} events"
    );

    let mut blocked = crate::assistant::rolling_windows::BlockedAttemptWindows::new();
    assert!(blocked.record_blocked_attempt("hot.app", "example.com", BASE_MS));
    reset_test_allocation_count();
    let start = std::time::Instant::now();
    for index in 0..iterations {
        assert!(blocked.record_blocked_attempt("hot.app", "example.com", BASE_MS + index as i64));
    }
    std::hint::black_box(&mut blocked);
    let blocked_elapsed = start.elapsed();
    let blocked_allocations = test_allocation_count();
    let blocked_average_ns = blocked_elapsed.as_nanos() as usize / iterations;
    assert_eq!(blocked_allocations, 0);
    assert!(
        blocked_average_ns < 5_000,
        "existing blocked-attempt counter average {blocked_average_ns} ns exceeds 5 us"
    );
    println!(
        "DT21_HOT_PATH existing_avg_ns={existing_average_ns} existing_allocations={existing_allocations} churn_avg_ns={churn_average_ns} churn_allocations={churn_allocations} churn_events={churn_events} blocked_avg_ns={blocked_average_ns} blocked_allocations={blocked_allocations}"
    );
}
fn country_key(value: &str) -> NetworkHistoryCountryKey {
    let mut key = NetworkHistoryCountryKey::default();
    key.assign_uppercase_limited(value);
    key
}
