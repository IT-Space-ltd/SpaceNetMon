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

fn resolved_service(
    instance: &str,
    host: &str,
    ip: &str,
    properties: HashMap<String, String>,
) -> mdns_sd::ResolvedService {
    mdns_sd::ServiceInfo::new(
        "_device-info._tcp.local.",
        instance,
        host,
        ip,
        7000,
        properties,
    )
    .expect("service info")
    .as_resolved_service()
}

#[test]
fn mdns_text_and_address_classifiers_are_bounded_and_explicit() {
    assert_eq!(short_service_type("_ipp._tcp.local."), "ipp");
    assert_eq!(short_service_type("ssh"), "ssh");
    assert!(is_lan_address(IpAddr::V4(std::net::Ipv4Addr::new(
        192, 168, 1, 4
    ))));
    assert!(is_lan_address(IpAddr::V4(std::net::Ipv4Addr::new(
        169, 254, 1, 4
    ))));
    assert!(!is_lan_address(IpAddr::V4(std::net::Ipv4Addr::new(
        8, 8, 8, 8
    ))));
    assert!(is_lan_address("fd00::1".parse().expect("ULA")));
    assert!(is_lan_address("fe80::1".parse().expect("link local")));
    assert!(!is_lan_address(
        "2001:db8::1".parse().expect("documentation address")
    ));

    let named = MdnsDevice {
        name: "Printer".into(),
        services: ["ipp".into(), "scanner".into()].into_iter().collect(),
        ..MdnsDevice::default()
    };
    assert_eq!(mdns_label(&named), "Printer · ipp, scanner");
    let unnamed = MdnsDevice {
        services: ["ssh".into()].into_iter().collect(),
        ..MdnsDevice::default()
    };
    assert_eq!(mdns_label(&unnamed), "ssh");
    assert_eq!(mdns_label(&MdnsDevice::default()), "");
}

#[test]
fn friendly_names_prefer_txt_then_unescape_instance_then_hostname_then_model() {
    let with_txt = resolved_service(
        "Instance",
        "host.local.",
        "192.168.1.61",
        HashMap::from([("fn".to_string(), "  Friendly Name  ".to_string())]),
    );
    assert_eq!(friendly_service_name(&with_txt), "Friendly Name");

    let escaped = resolved_service(
        "Living.Room@Speaker",
        "speaker.local.",
        "192.168.1.62",
        HashMap::new(),
    );
    assert_eq!(friendly_service_name(&escaped), "Living.Room@Speaker");

    let hostname = resolved_service("", "desktop.local.", "192.168.1.63", HashMap::new());
    assert_eq!(friendly_service_name(&hostname), "desktop");

    let model = resolved_service(
        "",
        ".",
        "192.168.1.64",
        HashMap::from([("model".to_string(), " Model X ".to_string())]),
    );
    assert_eq!(model_name(&model), "Model X");
    assert_eq!(friendly_service_name(&model), "Model X");
}

#[test]
fn inventory_pruning_connection_names_and_existing_device_merge_are_behavioral() {
    let now = now_unix();
    let inventory: SharedMdnsInventory = Arc::new(Mutex::new(HashMap::new()));
    {
        let mut guard = inventory.lock().unwrap();
        guard.insert(
            "192.168.1.20".into(),
            MdnsDevice {
                name: "Living Room".into(),
                services: ["airplay".into()].into_iter().collect(),
                last_seen: now,
                ..MdnsDevice::default()
            },
        );
        guard.insert(
            "192.168.1.21".into(),
            MdnsDevice {
                name: "Stale".into(),
                last_seen: now.saturating_sub(MDNS_RETENTION_SECS + 1),
                ..MdnsDevice::default()
            },
        );
    }
    let mut rows = HashMap::from([(
        "connection".to_string(),
        Connection {
            key: "connection".into(),
            app: "app".into(),
            exe: "/app".into(),
            pid: 1,
            proto: "tcp".into(),
            local_ip: "192.168.1.2".into(),
            local_port: 1000,
            remote_ip: "192.168.1.20".into(),
            remote_port: 443,
            remote_host: "192.168.1.20".into(),
            state: "ESTABLISHED".into(),
            is_local: true,
            service: "https".into(),
            service_category: "web".into(),
        },
    )]);
    apply_mdns_connection_names(&mut rows, &inventory);
    assert_eq!(rows["connection"].remote_host, "Living Room");
    let mut devices = vec![LanDeviceInfo {
        ip: "192.168.1.20".into(),
        mac: "aa".into(),
        interface: "eth0".into(),
        state: "reachable".into(),
        hostname: String::new(),
    }];
    merge_lan_devices(&mut devices, &inventory);
    assert_eq!(devices.len(), 1);
    assert!(devices[0].hostname.contains("Living Room"));
    assert!(!inventory.lock().unwrap().contains_key("192.168.1.21"));
}
