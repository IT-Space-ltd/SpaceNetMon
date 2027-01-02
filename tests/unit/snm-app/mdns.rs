use super::*;

#[test]
fn model_txt_property_is_recorded() {
    let properties = HashMap::from([("md".to_string(), "AppleTV3,2".to_string())]);
    let info = mdns_sd::ServiceInfo::new(
        "_device-info._tcp.local.",
        "Living Room",
        "appletv.local.",
        "192.168.1.60",
        7000,
        properties,
    )
    .expect("service info")
    .as_resolved_service();
    assert_eq!(model_name(&info), "AppleTV3,2");
    assert_eq!(friendly_service_name(&info), "Living Room");
    let inventory: SharedMdnsInventory = Arc::new(Mutex::new(HashMap::new()));
    record_service(&inventory, &info);
    let guard = inventory.lock().unwrap();
    assert_eq!(guard["192.168.1.60"].model, "AppleTV3,2");
}

#[test]
fn full_inventory_evicts_oldest_device_incrementally() {
    let mut inventory = HashMap::new();
    inventory.insert(
        "192.168.1.10".into(),
        MdnsDevice {
            last_seen: 1,
            ..MdnsDevice::default()
        },
    );
    let now = now_unix();
    for index in 1..MAX_MDNS_DEVICES {
        inventory.insert(
            format!(
                "10.{}.{}.{}",
                (index / 65536) % 256,
                (index / 256) % 256,
                index % 256
            ),
            MdnsDevice {
                last_seen: now,
                ..MdnsDevice::default()
            },
        );
    }
    assert_eq!(inventory.len(), MAX_MDNS_DEVICES);
    evict_oldest_inventory_entry(&mut inventory);
    assert_eq!(inventory.len(), MAX_MDNS_DEVICES - 1);
    assert!(!inventory.contains_key("192.168.1.10"));
}

#[test]
fn merge_adds_mdns_only_device() {
    let inventory: SharedMdnsInventory = Arc::new(Mutex::new(HashMap::new()));
    inventory.lock().unwrap().insert(
        "192.168.1.20".into(),
        MdnsDevice {
            name: "Living Room Speaker".into(),
            model: String::new(),
            services: ["airplay".to_string()].into_iter().collect(),
            last_seen: now_unix(),
        },
    );
    let mut devices = Vec::new();
    merge_lan_devices(&mut devices, &inventory);
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].interface, "mDNS");
    assert!(devices[0].hostname.contains("Living Room Speaker"));
}
