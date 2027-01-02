use super::*;

#[test]
fn overrides_and_entries_round_trip() {
    let db = UserDb::open_in_memory().expect("open user db");
    let initial_revision = db.catalog_revision();
    db.set_note("exe:test", "hello");
    assert_eq!(db.catalog_revision(), initial_revision);
    db.set_override("exe:test", "summary", "custom");
    let override_revision = db.catalog_revision();
    assert!(override_revision > initial_revision);
    assert_eq!(db.note("exe:test"), "hello");
    assert_eq!(
        db.overrides("exe:test").get("summary").map(String::as_str),
        Some("custom")
    );
    let entry = UserEntry {
        item_key: "exe:test".into(),
        kind: "process".into(),
        platform: "any".into(),
        name: "test".into(),
        summary: "mine".into(),
        ..Default::default()
    };
    db.upsert_entry(
        &entry,
        &[UserIdentifier {
            item_key: "exe:test".into(),
            id_type: "exe_name".into(),
            value: "test".into(),
            ..Default::default()
        }],
    );
    assert!(db.catalog_revision() > override_revision);
    assert_eq!(
        db.lookup_identifier("exe_name", "test")
            .map(|entry| entry.summary),
        Some("mine".into())
    );
    let entry_revision = db.catalog_revision();
    db.reset_override("exe:test", "summary");
    assert!(db.catalog_revision() > entry_revision);
}

fn network_device(id: &str, ip: &str, mac: &str, first_seen: i64) -> NetworkDevice {
    NetworkDevice {
        id: id.into(),
        ipv4_addresses: vec![ip.into()],
        mac: mac.into(),
        first_seen,
        last_seen: first_seen,
        online: true,
        presence_since: first_seen,
        ..Default::default()
    }
}

#[test]
fn network_devices_round_trip_preserves_user_metadata() {
    let db = UserDb::open_in_memory().expect("open user db");
    let mac = "aa:bb:cc:00:00:20";
    let id = format!("mac:{mac}");
    db.upsert_network_devices(&[network_device(&id, "192.168.1.20", mac, 100)]);
    db.set_network_device_user_label(&id, "Laptop");
    db.set_network_device_user_kind(&id, "laptop");

    let mut updated = network_device(&id, "192.168.1.20", mac, 200);
    updated.hostname = "laptop.local".into();
    updated.mdns_model = "MacBookPro18,3".into();
    updated.kind_reason = "mDNS workstation evidence".into();
    updated.last_seen = 300;
    updated.presence_since = 200;
    db.upsert_network_devices(&[updated]);

    let devices = db.network_devices();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].hostname, "laptop.local");
    assert_eq!(devices[0].mdns_model, "MacBookPro18,3");
    assert_eq!(devices[0].kind_reason, "mDNS workstation evidence");
    assert_eq!(devices[0].first_seen, 100);
    assert_eq!(devices[0].last_seen, 300);
    assert_eq!(devices[0].presence_since, 100);
    assert_eq!(devices[0].user_label, "Laptop");
    assert_eq!(devices[0].user_kind, Some(DeviceKind::Laptop));
    assert!(devices[0].online);
}

#[test]
fn ip_identity_rekeys_to_mac_identity() {
    let db = UserDb::open_in_memory().expect("open user db");
    db.upsert_network_devices(&[network_device("ip:192.168.1.30", "192.168.1.30", "", 100)]);
    let mac = "aa:bb:cc:00:00:30";
    let mut rekeyed = network_device("mac:aa:bb:cc:00:00:30", "192.168.1.30", mac, 100);
    rekeyed.last_seen = 200;
    db.upsert_network_devices(&[rekeyed]);
    let devices = db.network_devices();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].id, "mac:aa:bb:cc:00:00:30");
    assert_eq!(devices[0].mac, mac);
}

#[test]
fn network_device_rows_are_bounded() {
    let db = UserDb::open_in_memory().expect("open user db");
    let devices = (0..(MAX_NETWORK_DEVICES + 8))
        .map(|index| {
            network_device(
                &format!("ip:192.168.2.{index}"),
                &format!("192.168.2.{index}"),
                "",
                100 + index as i64,
            )
        })
        .collect::<Vec<_>>();
    for chunk in devices.chunks(300) {
        db.upsert_network_devices(chunk);
    }
    assert_eq!(db.network_devices().len(), MAX_NETWORK_DEVICES);
}

#[test]
fn local_identity_cache_has_time_and_count_bounds() {
    let db = UserDb::open_in_memory().expect("memory userdb");
    db.cache_local("old-item", "old description", "old summary");
    let old_ts = now() - LOCAL_CACHE_RETENTION_SECS - 1;
    db.lock()
        .execute(
            "UPDATE local_cache SET collected_at=?1 WHERE item_key='old-item'",
            params![old_ts],
        )
        .expect("age cache row");
    db.cache_local("new-item", "new description", "new summary");
    assert!(db.local_cache("old-item").is_none());
    assert!(db.local_cache("new-item").is_some());

    for index in 0..LOCAL_CACHE_ENTRIES + 2 {
        db.cache_local(&format!("item-{index}"), "description", "summary");
    }
    let count = db
        .lock()
        .query_row("SELECT COUNT(*) FROM local_cache", [], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap_or(0);
    assert!(count <= LOCAL_CACHE_ENTRIES as i64);
    assert!(db.local_cache("item-0").is_none());
}

#[test]
fn network_device_schema_is_migrated_additively() {
    let conn = Connection::open_in_memory().expect("memory connection");
    conn.execute("CREATE TABLE network_device (id TEXT PRIMARY KEY)", [])
        .expect("legacy table");
    let db = UserDb::initialize(conn).expect("migrate user db");
    let columns = db
        .lock()
        .prepare("SELECT name FROM pragma_table_info('network_device')")
        .and_then(|mut stmt| {
            stmt.query_map([], |row| row.get::<_, String>(0))
                .map(|rows| rows.flatten().collect::<Vec<_>>())
        })
        .unwrap_or_default();
    for column in [
        "ipv4_addresses",
        "ipv6_addresses",
        "mac",
        "vendor",
        "hostname",
        "mdns_name",
        "mdns_model",
        "mdns_services",
        "open_ports",
        "ssdp_server",
        "ssdp_type",
        "interface_name",
        "kind",
        "confidence",
        "kind_reason",
        "first_seen",
        "last_seen",
        "online",
        "presence_since",
        "user_label",
        "user_kind",
        "gateway",
        "cluster_key",
        "updated_at",
    ] {
        assert!(
            columns.iter().any(|name| name == column),
            "missing {column}"
        );
    }
}

#[test]
fn network_device_retention_export_and_clear_stay_local() {
    let db = UserDb::open_in_memory().expect("memory userdb");
    let mut old = network_device(
        "mac:aa:bb:cc:00:00:40",
        "192.168.1.40",
        "aa:bb:cc:00:00:40",
        100,
    );
    old.online = false;
    old.last_seen = 1_000;
    old.open_ports = vec![9100];
    old.ssdp_server = "printer".into();
    let mut recent = network_device(
        "mac:aa:bb:cc:00:00:41",
        "192.168.1.41",
        "aa:bb:cc:00:00:41",
        100,
    );
    recent.online = false;
    recent.last_seen = 90_000;
    db.upsert_network_devices(&[old, recent]);
    assert_eq!(db.prune_offline_network_devices(1, 100_000), 1);
    let devices = db.network_devices();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].ipv4_addresses, ["192.168.1.41"]);
    assert!(db.export_network_devices_json().contains("192.168.1.41"));
    assert_eq!(db.clear_network_devices(), 1);
    assert!(db.network_devices().is_empty());
    assert_eq!(db.prune_offline_network_devices(0, 100_000), 0);
}
impl UserDb {
    /// In-memory user database for tests; never touches `user_db_path`.
    pub fn open_in_memory() -> rusqlite::Result<Self> {
        Self::initialize(Connection::open_in_memory()?)
    }
}

#[test]
fn reset_overrides_removes_every_field_and_bumps_revision() {
    let db = UserDb::open_in_memory().expect("open user db");
    db.set_override("exe:test", "summary", "custom summary");
    db.set_override("exe:test", "category", "custom category");
    assert_eq!(db.overrides("exe:test").len(), 2);
    let before = db.catalog_revision();
    db.reset_overrides("exe:test");
    assert!(db.catalog_revision() > before);
    assert!(db.overrides("exe:test").is_empty());
}

#[test]
fn user_data_export_import_round_trips_notes_entries_identifiers_and_overrides() {
    let source = UserDb::open_in_memory().expect("open source user db");
    source.set_note("exe:test", "note text");
    source.set_override("exe:test", "summary", "override summary");
    let entry = UserEntry {
        item_key: "exe:test".into(),
        kind: "process".into(),
        platform: "linux".into(),
        name: "test".into(),
        display_name: "Test".into(),
        summary: "entry summary".into(),
        ..Default::default()
    };
    source.upsert_entry(
        &entry,
        &[UserIdentifier {
            item_key: "exe:test".into(),
            id_type: "exe_name".into(),
            value: "test".into(),
            platform: "linux".into(),
            ..Default::default()
        }],
    );
    let exported = source.export_json();
    assert!(exported.contains("override summary"));

    let target = UserDb::open_in_memory().expect("open target user db");
    assert_eq!(target.import_json(&exported).expect("import user data"), 3);
    assert_eq!(target.note("exe:test"), "note text");
    assert_eq!(
        target
            .overrides("exe:test")
            .get("summary")
            .map(String::as_str),
        Some("override summary")
    );
    assert_eq!(
        target
            .lookup_identifier("exe_name", "test")
            .map(|entry| entry.summary),
        Some("entry summary".into())
    );
    assert!(target.import_json("not json").is_err());
}

#[test]
fn bounded_string_lists_and_shared_device_addresses_are_exact() {
    let values = (0..40)
        .map(|index| format!("  value-{index}-{}", "x".repeat(300)))
        .collect::<Vec<_>>();
    let encoded = encode_string_list(&values, 32);
    let decoded = decode_string_list(&encoded);
    assert_eq!(decoded.len(), 32);
    assert!(
        decoded
            .iter()
            .all(|value| value.chars().count() <= MAX_NETWORK_DEVICE_STRING_CHARS)
    );
    assert!(decoded.iter().all(|value| !value.starts_with(' ')));
    assert!(decode_string_list("not json").is_empty());

    let mut left = network_device("left", "192.168.1.10", "", 1);
    let mut right = network_device("right", "192.168.1.11", "", 1);
    assert!(!network_devices_share_address(&left, &right));
    right.ipv4_addresses.push("192.168.1.10".into());
    assert!(network_devices_share_address(&left, &right));
    left.ipv4_addresses.clear();
    right.ipv4_addresses.clear();
    left.ipv6_addresses.push("fd00::10".into());
    right.ipv6_addresses.push("fd00::10".into());
    assert!(network_devices_share_address(&left, &right));
}
