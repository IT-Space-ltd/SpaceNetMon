//! COV04 behavior tests for Assistant Store B network-history ingestion,
//! persistence, snapshots, and device transition evidence.

use snm_app::assistant::network_history::{
    self, AssistantNetworkHistoryIngestor, NetworkHistoryCountryKey,
};
use snm_app::db::Db;
use snm_app::models::Connection;
use snm_app::network::{NetworkDevice, NetworkInventory};
use std::collections::BTreeSet;

fn history_connection(key: &str, remote_port: u16) -> Connection {
    Connection {
        key: key.into(),
        app: "Coverage Tool".into(),
        exe: "/usr/bin/cov04tool".into(),
        pid: 4242,
        proto: "TCP".into(),
        local_ip: "192.168.1.20".into(),
        local_port: 51000,
        remote_ip: "192.0.2.44".into(),
        remote_port,
        remote_host: "example.com".into(),
        state: "ESTABLISHED".into(),
        is_local: false,
        service: "https".into(),
        service_category: "web".into(),
    }
}

fn inventory(ip: &str, ports: &[u16]) -> NetworkInventory {
    NetworkInventory {
        devices: vec![NetworkDevice {
            id: "device-1".into(),
            ipv4_addresses: vec![ip.into()],
            mac: "8c:1f:64:af:a0:00".into(),
            open_ports: ports.to_vec(),
            first_seen: 100,
            last_seen: 200,
            online: true,
            ..NetworkDevice::default()
        }],
        observed_ids: vec!["device-1".into()],
        ..NetworkInventory::default()
    }
}

#[test]
fn connection_history_observation_flush_and_snapshot_round_trip() {
    let mut ingestor = AssistantNetworkHistoryIngestor::new();
    let conn = history_connection("conn-key", 443);
    let country_lookup = |_ip: &str, key: &mut NetworkHistoryCountryKey| {
        key.assign_uppercase_limited("de");
    };
    network_history::observe_connections(
        &mut ingestor,
        std::slice::from_ref(&conn),
        true,
        |_key| Some(100),
        country_lookup,
        200_000,
    );
    assert!(!ingestor.pending_empty());
    let active = ingestor.active_connections();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].connection_key, "conn-key");
    assert_eq!(active[0].first_observed_ms, 100_000);
    assert_eq!(active[0].app_key, "cov04tool");
    assert_eq!(active[0].proto, "tcp");
    assert_eq!(active[0].remote_ip, "192.0.2.44");
    assert_eq!(active[0].remote_port, 443);
    assert_eq!(active[0].country, "DE");

    network_history::observe_connections(
        &mut ingestor,
        std::slice::from_ref(&conn),
        true,
        |_key| Some(100),
        |_ip, key| key.assign_uppercase_limited("de"),
        300_000,
    );
    assert_eq!(ingestor.active_connections()[0].first_observed_ms, 100_000);

    let db = Db::open_in_memory().expect("in-memory database");
    let written = network_history::flush_now(&mut ingestor, &db, 300_000).expect("history flush");
    assert!(
        written >= 3,
        "flush writes app, port, and country rows: {written}"
    );
    assert!(ingestor.pending_empty());
    let keys = BTreeSet::from(["cov04tool".to_string()]);
    let snapshot =
        network_history::network_history_snapshot_for_apps(&db, &keys).expect("history snapshot");
    assert!(snapshot.history_since_ms.is_some());
    let app = snapshot.app("cov04tool").expect("app history row");
    assert_eq!(app.first_seen_ms, 100_000);
    assert_eq!(app.last_seen_ms, 300_000);
    assert!(app.days_seen >= 1);
    let port = snapshot
        .port("cov04tool", "tcp", 443)
        .expect("port history row");
    assert_eq!(port.first_seen_ms, 100_000);
    assert_eq!(port.last_seen_ms, 300_000);
    assert!(port.count >= 1);
    assert_eq!(snapshot.ports_for_app("cov04tool").count(), 1);
    assert!(snapshot.countries.contains_key("DE"));

    network_history::flush_if_due(&mut ingestor, &db, 300_001);
    network_history::flush_on_exit(&mut ingestor, &db, 300_002);

    let mut disabled = AssistantNetworkHistoryIngestor::new();
    network_history::observe_connections(
        &mut disabled,
        &[conn],
        false,
        |_key| Some(100),
        |_ip, key| key.assign_uppercase_limited("de"),
        300_000,
    );
    assert!(disabled.pending_empty());
    assert!(disabled.active_connections().is_empty());

    let temp = tempfile::NamedTempFile::new().expect("mtime temp file");
    assert!(network_history::executable_mtime_ms(&temp.path().to_string_lossy()).is_some());
    assert_eq!(network_history::executable_mtime_ms("relative/path"), None);
    assert!(network_history::now_unix_ms() > 0);
}

#[test]
fn device_history_persists_and_reports_address_or_port_transitions() {
    let db = Db::open_in_memory().expect("in-memory database");
    let mut ingestor = AssistantNetworkHistoryIngestor::new();
    network_history::observe_network_inventory(
        &mut ingestor,
        &db,
        &inventory("192.168.1.50", &[80]),
        200_000,
    );
    assert!(ingestor.device_transitions().is_empty());
    network_history::flush_now(&mut ingestor, &db, 200_000).expect("initial device flush");

    network_history::observe_network_inventory(
        &mut ingestor,
        &db,
        &inventory("192.168.1.51", &[80, 443]),
        300_000,
    );
    let transition = ingestor
        .device_transitions()
        .get("8c:1f:64:af:a0:00")
        .expect("device transition evidence");
    assert_eq!(transition.previous_ip, "192.168.1.50");
    assert_eq!(transition.current_ip, "192.168.1.51");
    assert_eq!(transition.previous_ports, vec![80]);
    assert_eq!(transition.current_ports, vec![80, 443]);
    assert_eq!(transition.observed_ms, 300_000);
    network_history::flush_now(&mut ingestor, &db, 300_000).expect("updated device flush");

    let keys = BTreeSet::new();
    let snapshot =
        network_history::network_history_snapshot_for_apps(&db, &keys).expect("device snapshot");
    let device = snapshot
        .devices
        .get("8c:1f:64:af:a0:00")
        .expect("persisted device");
    assert_eq!(device.first_ip, "192.168.1.50");
    assert_eq!(device.last_ip, "192.168.1.51");
    assert_eq!(device.last_ports, "80,443");
    assert_eq!(device.first_seen_ms, 100_000);
    assert_eq!(device.last_seen_ms, 300_000);
}
