//! COV04 behavior-focused storage and persistence tests. These use the public
//! Slint-independent library API and isolated temporary state only.

use snm_app::assistant::network_history::{self, AssistantNetworkHistoryIngestor};
use snm_app::assistant::settings::set_learn_normal_enabled;
use snm_app::capture::ByteCounts;
use snm_app::db::{self, Db};
use snm_app::flow::FlowRecord;
use snm_app::geo::{self, GeoResolver};
use snm_app::models::Connection;
use snm_app::network::{DeviceKind, NetworkDevice, NetworkInventory};
use snm_app::scorecard::{
    self, PreferenceModelState, ScorecardIngestor, ScorecardMarkExpiry, ScorecardMarkScope,
};
use snm_app::userdb::{UserDb, UserEntry, UserIdentifier, user_db_path};
use std::collections::{BTreeSet, HashMap};
use std::ffi::OsString;
use std::sync::{Mutex, MutexGuard};

static ENV_LOCK: Mutex<()> = Mutex::new(());

struct EnvRestore {
    key: &'static str,
    previous: Option<OsString>,
}

impl EnvRestore {
    fn set_path(key: &'static str, value: &std::path::Path) -> Self {
        let previous = std::env::var_os(key);
        unsafe {
            std::env::set_var(key, value);
        }
        Self { key, previous }
    }
}

impl Drop for EnvRestore {
    fn drop(&mut self) {
        unsafe {
            match &self.previous {
                Some(value) => std::env::set_var(self.key, value),
                None => std::env::remove_var(self.key),
            }
        }
    }
}

fn env_lock() -> MutexGuard<'static, ()> {
    ENV_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn connection(key: &str) -> Connection {
    Connection {
        key: key.into(),
        app: "Coverage Tool".into(),
        exe: "/usr/bin/cov04tool".into(),
        pid: 4242,
        proto: "TCP".into(),
        local_ip: "192.168.1.20".into(),
        local_port: 51000,
        remote_ip: "192.0.2.44".into(),
        remote_port: 443,
        remote_host: "example.com".into(),
        state: "ESTABLISHED".into(),
        is_local: false,
        service: "https".into(),
        service_category: "web".into(),
    }
}

fn network_device(id: &str) -> NetworkDevice {
    NetworkDevice {
        id: id.into(),
        ipv4_addresses: vec!["192.168.1.44".into()],
        mac: "8c:1f:64:af:a0:00".into(),
        vendor: "Coverage Vendor".into(),
        hostname: "printer.lan".into(),
        mdns_name: "Coverage Printer".into(),
        mdns_model: "Printer 3000".into(),
        mdns_services: vec!["ipp".into(), "printer".into()],
        open_ports: vec![80, 631, 9100],
        interface: "eth0".into(),
        kind: DeviceKind::Printer,
        confidence: 92,
        kind_reason: "IPP printer service".into(),
        first_seen: 1_700_000_000,
        last_seen: 1_700_000_100,
        online: true,
        presence_since: 1_700_000_000,
        cluster: "eth0".into(),
        ..NetworkDevice::default()
    }
}

#[test]
fn db_public_storage_round_trips_and_maintenance_paths() {
    let db = Db::open_in_memory().expect("in-memory database");
    db.optimize_startup().expect("startup optimize");
    db.optimize_periodic().expect("periodic optimize");

    assert_eq!(db.get_setting("missing", "fallback"), "fallback");
    db.set_setting("cov04_setting", "value");
    assert_eq!(db.get_setting("cov04_setting", "fallback"), "value");

    assert_eq!(db.dns_get_record("192.0.2.1"), None);
    db.dns_put("192.0.2.1", "resolver.example");
    assert_eq!(
        db.dns_get_record("192.0.2.1").map(|(host, _)| host),
        Some("resolver.example".to_string())
    );

    db.seed_services().expect("service seed");
    assert!(db.services_count() > 1000);
    assert!(db.service(443, "tcp").is_some());

    db.add_favorite("domain", "example.com", "favorite note");
    db.add_favorite("app", "Coverage Tool", "second note");
    let favorites = db.favorites();
    assert_eq!(favorites.len(), 2);
    assert!(favorites.iter().any(|item| item.note == "favorite note"));
    db.delete_favorite(favorites[0].id);
    assert_eq!(db.favorites().len(), 1);

    let initial_revision = db.blacklist_revision();
    let entries = (0..501_usize)
        .map(|index| {
            (
                if index.is_multiple_of(3) {
                    "ip"
                } else {
                    "domain"
                },
                if index.is_multiple_of(3) {
                    format!("192.0.2.{}", index % 250 + 1)
                } else {
                    format!("bad{index}.example")
                },
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        db.add_blacklist_entries(&entries, "https://feed.example/list"),
        501
    );
    assert!(db.blacklist_revision() > initial_revision);
    let all = db.blacklists();
    assert_eq!(all.len(), 501);
    assert_eq!(db.blacklists_after_id(0, 10).len(), 10);
    assert!(
        db.blacklist_url_sources()
            .iter()
            .any(|source| source == "https://feed.example/list")
    );
    let first_id = all[0].id;
    db.set_blacklist_enabled(first_id, false);
    assert!(
        db.blacklists()
            .iter()
            .any(|entry| entry.id == first_id && !entry.enabled)
    );
    db.set_blacklist_enabled(first_id, true);
    db.record_blacklist_use(first_id);
    db.record_blacklist_indicator_uses(&[(first_id, 3, 1_700_000_001)]);
    let used = db
        .blacklists()
        .into_iter()
        .find(|entry| entry.id == first_id)
        .expect("blacklist row");
    assert_eq!(used.usage_count, 4);
    assert!(used.last_used >= 1_700_000_001);

    let (revision, domain_count, numeric, domains) = db.enabled_threat_firewall_snapshot();
    assert_eq!(revision, db.blacklist_revision());
    assert!(domain_count > 0);
    assert!(!numeric.is_empty());
    assert!(!domains.is_empty());

    let replacement = vec![
        ("domain", "replacement.example"),
        ("cidr", "198.51.100.0/24"),
        ("ipport", "192.0.2.8:443"),
    ];
    assert_eq!(
        db.replace_blacklist_source(replacement, "https://feed.example/list"),
        3
    );
    assert_eq!(db.blacklists().len(), 3);
    db.touch_blacklist_revision();
    let delete_id = db.blacklists()[0].id;
    db.delete_blacklist(delete_id);
    assert!(!db.blacklists().iter().any(|entry| entry.id == delete_id));

    let now_ts = 1_700_000_000;
    for index in 0..6 {
        db.record_traffic_sample(
            now_ts + index * 60,
            1000.0 + index as f64,
            2000.0 + index as f64,
            86_400,
        );
    }
    let samples = db.traffic_samples_since(now_ts - 1);
    assert_eq!(samples.len(), 6);
    let hourly = db.traffic_hourly_since(now_ts - 3600);
    assert!(!hourly.is_empty());
    let hourly_summary = db.traffic_hourly_summary();
    assert_eq!(hourly_summary.0, hourly.len());
    assert!(hourly_summary.1 > 0.0 && hourly_summary.2 > 0.0);

    let conn = connection("4242|TCP|51000|192.0.2.44|443");
    db.record_connection_activity(std::slice::from_ref(&conn), now_ts, 86_400);
    assert_eq!(db.connection_activity_since(now_ts - 1).len(), 1);
    let app_groups = db.connection_activity_app_groups();
    assert_eq!(app_groups.len(), 1);
    assert_eq!(app_groups[0].connection_count, 1);
    let device_groups =
        db.connection_activity_groups_for_remote_ips_since(&["192.0.2.44".to_string()], now_ts - 1);
    assert_eq!(device_groups.applications.len(), 1);
    assert_eq!(device_groups.destinations.len(), 1);
    assert_eq!(db.history_counts(), (6, 1));

    let exported = db.export_history(i64::MAX);
    db.clear_history();
    assert_eq!(db.history_counts(), (0, 0));
    let message = db.import_history(&exported).expect("import history");
    assert!(message.contains("Imported 6 traffic samples"));
    assert_eq!(db.history_counts(), (6, 1));
    db.prune_history(1);
    assert_eq!(db.history_counts(), (0, 0));

    let flow_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system time after epoch")
        .as_secs() as i64;
    let flow = FlowRecord {
        ts: flow_ts,
        exporter: "192.168.1.1".into(),
        src_ip: "192.168.1.20".into(),
        src_port: 51000,
        dst_ip: "192.0.2.44".into(),
        dst_port: 443,
        proto: "TCP".into(),
        bytes: 4096,
        packets: 12,
    };
    db.record_flow_records(std::slice::from_ref(&flow));
    assert_eq!(db.flow_records_since(flow_ts - 1, 10).len(), 1);
    assert_eq!(db.flow_summary(), (1, 4096, 12));

    db.log_event("cov04", "first event");
    db.log_event("cov04", "second event");
    let events = db.events(10);
    assert_eq!(events.len(), 2);
    assert!(events.iter().any(|event| event.text == "second event"));

    assert!(db::db_path().ends_with("spacenetmon.db"));
}

#[test]
fn scorecard_learning_store_and_feedback_paths_round_trip() {
    let db = Db::open_in_memory().expect("in-memory database");
    assert!(!scorecard::learning_enabled(&db));
    scorecard::set_learning_enabled(&db, true);
    assert!(scorecard::learning_enabled(&db));
    assert!(scorecard::set_retention_days(&db, 90));
    assert!(!scorecard::set_retention_days(&db, 31));
    assert_eq!(scorecard::retention_days(&db), 90);

    let conn = connection("4242|TCP|51000|192.0.2.44|443");
    let mut bytes = HashMap::new();
    bytes.insert(conn.key.clone(), ByteCounts { rx: 1200, tx: 3400 });
    let mut ingestor = ScorecardIngestor::new();
    scorecard::ingest(
        &mut ingestor,
        &db,
        std::slice::from_ref(&conn),
        |_| Some(1_700_000_000),
        Some(&bytes),
        |_| ("DE".to_string(), "AS64500 Example".to_string()),
        1_700_000_100,
    );
    scorecard::ingest(
        &mut ingestor,
        &db,
        std::slice::from_ref(&conn),
        |_| Some(1_700_000_000),
        Some(&bytes),
        |_| (String::new(), String::new()),
        1_700_000_200,
    );
    scorecard::flush_on_exit(&mut ingestor, &db);
    scorecard::maintain(&db, 1_700_000_200);

    let baselines = scorecard::load_baselines(&db);
    let app_key = scorecard::app_key(&conn);
    assert!(!app_key.is_empty());
    assert!(baselines.contains_key(&app_key));
    assert!(!scorecard::load_baselines_before_day(&db, 2_000_000).is_empty());

    let features = [0.5; scorecard::PREFERENCE_FEATURE_COUNT];
    let item_key = format!("{app_key}|example.com");
    assert!(scorecard::save_decision(
        &db,
        &item_key,
        &app_key,
        "example.com",
        1,
        &features,
        1_700_000_200,
    ));
    assert!(scorecard::load_feedback(&db).contains_key(&item_key));
    assert_eq!(scorecard::load_feedback_samples(&db).len(), 1);
    assert!(scorecard::load_feedback_decisions(&db).contains_key(&item_key));
    let state = scorecard::load_or_train_preference_model(&db, 1_700_000_200);
    assert_eq!(state.decisions(), 1);
    assert!(matches!(
        state,
        PreferenceModelState::Insufficient { .. } | PreferenceModelState::Ready(_)
    ));

    assert!(scorecard::save_mark(
        &db,
        ScorecardMarkScope::App,
        &app_key,
        1,
        ScorecardMarkExpiry::ThirtyDays,
        1_700_000_200,
    ));
    assert!(scorecard::save_mark(
        &db,
        ScorecardMarkScope::Destination,
        "example.com",
        0,
        ScorecardMarkExpiry::Never,
        1_700_000_200,
    ));
    let marks = scorecard::load_marks(&db);
    assert_eq!(marks.len(), 2);
    let app_mark = marks
        .iter()
        .find(|mark| mark.scope == ScorecardMarkScope::App)
        .expect("app mark");
    assert!(app_mark.is_active(1_700_000_200));
    let detailed = scorecard::resolve_feedback_detailed(
        None,
        Some(app_mark),
        marks
            .iter()
            .find(|mark| mark.scope == ScorecardMarkScope::Destination),
        1_700_000_200,
        Some("T01"),
    );
    assert_eq!(detailed.label, Some(1));
    assert!(scorecard::remove_mark(
        &db,
        ScorecardMarkScope::App,
        &app_key
    ));
    assert!(scorecard::try_load_marks(&db).is_ok());
    assert!(scorecard::delete_decision(&db, &item_key));

    scorecard::reset_suggestions(&db);
    scorecard::clear_learned(&db, scorecard::ClearLearnedMode::PreserveFeedback);
    assert!(scorecard::load_baselines(&db).is_empty());
}

#[test]
fn persistent_databases_network_history_user_data_and_geo_are_isolated() {
    let _serialize = env_lock();
    let tempdir = tempfile::tempdir().expect("temporary data dir");
    let _data_dir = EnvRestore::set_path("SPACENETMON_DATA_DIR", tempdir.path());

    let db = Db::open().expect("persistent isolated database");
    set_learn_normal_enabled(&db, true);
    let conn = connection("4242|TCP|51000|192.0.2.44|443");
    let mut history = AssistantNetworkHistoryIngestor::new();
    network_history::observe_connections(
        &mut history,
        std::slice::from_ref(&conn),
        true,
        |_| Some(1_700_000_000),
        |ip, country| {
            assert_eq!(ip, "192.0.2.44");
            country.assign_uppercase_limited("de");
        },
        1_700_000_100_000,
    );
    network_history::observe_connections(
        &mut history,
        std::slice::from_ref(&conn),
        true,
        |_| Some(1_700_000_000),
        |_ip, _country| {},
        1_700_000_200_000,
    );
    assert!(!history.pending_empty());
    assert_eq!(history.active_connections().len(), 1);

    let device = network_device("mac:8c1f64afa000");
    let inventory = NetworkInventory {
        devices: vec![device.clone()],
        gateways: Vec::new(),
        observed_ids: vec![device.id.clone()],
    };
    network_history::observe_network_inventory(&mut history, &db, &inventory, 1_700_000_200_000);
    let written = network_history::flush_now(&mut history, &db, 1_700_000_200_000)
        .expect("network history flush");
    assert!(written > 0);
    assert!(history.pending_empty());

    let app_key = scorecard::app_key(&conn);
    let mut keys = BTreeSet::new();
    keys.insert(app_key.clone());
    let snapshot = network_history::network_history_snapshot_for_apps(&db, &keys)
        .expect("network history snapshot");
    let app = snapshot.app(&app_key).expect("app history row");
    assert_eq!(app.first_seen_ms, 1_700_000_000_000);
    assert!(
        snapshot
            .port(&app_key, "tcp", 443)
            .is_some_and(|port| port.count >= 1)
    );
    assert!(snapshot.countries.contains_key("DE"));
    assert!(snapshot.devices.contains_key("8c:1f:64:af:a0:00"));
    assert!(network_history::executable_mtime_ms("/bin/sh").is_some());
    assert_eq!(network_history::executable_mtime_ms("relative/path"), None);

    let user = UserDb::open().expect("isolated user database");
    assert!(user_db_path().starts_with(tempdir.path()));
    let revision = user.catalog_revision();
    user.set_note("item", "local note");
    assert_eq!(user.note("item"), "local note");
    user.set_override("item", "display_name", "Display override");
    assert_eq!(
        user.overrides("item").get("display_name"),
        Some(&"Display override".to_string())
    );
    let entry = UserEntry {
        item_key: "user-entry".into(),
        kind: "application".into(),
        platform: "linux".into(),
        name: "Coverage Entry".into(),
        display_name: "Coverage Entry".into(),
        summary: "local summary".into(),
        description: "local description".into(),
        publisher: "local publisher".into(),
        category: "network".into(),
        homepage_url: "https://example.invalid".into(),
        os_versions: "linux".into(),
        default_startup: "manual".into(),
        recommendation: "allow".into(),
    };
    let identifier = UserIdentifier {
        item_key: entry.item_key.clone(),
        id_type: "exe_name".into(),
        value: "cov04tool".into(),
        protocol: String::new(),
        platform: "linux".into(),
    };
    user.upsert_entry(&entry, std::slice::from_ref(&identifier));
    assert!(user.catalog_revision() > revision);
    assert_eq!(
        user.lookup_identifier("exe_name", "COV04TOOL")
            .map(|found| found.item_key),
        Some("user-entry".to_string())
    );
    user.cache_local("item", "systemd text", "manual text");
    assert_eq!(
        user.local_cache("item"),
        Some(("systemd text".to_string(), "manual text".to_string()))
    );

    user.upsert_network_devices(std::slice::from_ref(&device));
    assert_eq!(user.network_devices().len(), 1);
    user.set_network_device_user_label(&device.id, "Office printer");
    user.set_network_device_user_kind(&device.id, "printer");
    let stored = &user.network_devices()[0];
    assert_eq!(stored.user_label, "Office printer");
    assert_eq!(stored.user_kind, Some(DeviceKind::Printer));
    let exported_devices = user.export_network_devices_json();
    assert!(exported_devices.contains("Office printer"));
    assert_eq!(
        user.prune_offline_network_devices(1, device.last_seen + 10),
        0
    );

    let exported = user.export_json();
    user.reset_override("item", "display_name");
    assert!(user.overrides("item").is_empty());
    let imported = user.import_json(&exported).expect("import user json");
    assert!(imported >= 3);
    assert_eq!(
        user.overrides("item").get("display_name"),
        Some(&"Display override".to_string())
    );
    assert!(user.import_json("not json").is_err());
    user.forget_network_device(&device.id);
    assert!(user.network_devices().is_empty());
    user.upsert_network_devices(std::slice::from_ref(&device));
    assert_eq!(user.clear_network_devices(), 1);

    assert!(geo::import_mmdb(std::path::Path::new("country-database.bin")).is_err());
    let bogus = tempdir.path().join("dbip-country-lite-source.mmdb");
    std::fs::write(&bogus, b"not a real mmdb").expect("write bogus mmdb");
    let imported = geo::import_mmdb(&bogus).expect("import bogus country database");
    assert!(imported.contains("dbip-country-lite.mmdb"));
    assert_eq!(
        geo::default_country_database_path(),
        Some(
            db::db_path()
                .parent()
                .unwrap()
                .join("dbip-country-lite.mmdb")
        )
    );
    let mut resolver = GeoResolver::load_default();
    assert!(!resolver.country_available());
    assert!(resolver.country_database_path().is_none());
    assert_eq!(resolver.country_code("192.0.2.1"), None);
    assert!(resolver.lookup("not an ip").country_code.is_empty());
    resolver.reload();
    assert!(!resolver.asn_available());

    // The real DB-IP Lite fixtures used by the external PF10 harness are not
    // committed because of their size/redistribution shape. When this local
    // verification workspace has them, import both through the production path
    // and assert resolver behavior without hard-coding a vendor-specific
    // country/ASN answer. Their absence is an explicit evidence skip, not a
    // substitute negative-path pass.
    let fixture_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(".devin/verification/pf10-geo-input");
    let country_fixture = fixture_dir.join("dbip-country-lite.mmdb");
    let asn_fixture = fixture_dir.join("dbip-asn-lite.mmdb");
    if country_fixture.is_file() && asn_fixture.is_file() {
        geo::import_mmdb(&country_fixture).expect("import real country fixture");
        geo::import_mmdb(&asn_fixture).expect("import real ASN fixture");
        resolver.reload();
        assert!(resolver.country_available());
        assert!(resolver.asn_available());
        assert!(
            resolver
                .country_database_path()
                .is_some_and(|path| path.ends_with("dbip-country-lite.mmdb"))
        );
        let code = resolver
            .country_code("8.8.8.8")
            .expect("real country fixture lookup");
        assert_eq!(code.len(), 2);
        assert!(code.chars().all(|ch| ch.is_ascii_uppercase()));
        let info = resolver.lookup("8.8.8.8");
        assert_eq!(info.country_code, code);
        assert!(!info.asn_org.is_empty());
    } else {
        eprintln!("COV04 geo positive-path evidence skipped: PF10 MMDB fixtures unavailable");
    }

    let empty = GeoResolver::empty();
    assert!(!empty.country_available() && !empty.asn_available());
}
