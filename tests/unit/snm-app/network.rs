use super::*;

#[test]
fn dedupe_gateways_orders_by_metric_address_and_interface_then_removes_duplicates() {
    let mut gateways = vec![
        GatewayInfo {
            address: "192.0.2.1".parse().expect("gateway ip"),
            interface: "eth1".into(),
            metric: 20,
        },
        GatewayInfo {
            address: "192.0.2.1".parse().expect("gateway ip"),
            interface: "eth0".into(),
            metric: 20,
        },
        GatewayInfo {
            address: "192.0.2.1".parse().expect("gateway ip"),
            interface: "eth0".into(),
            metric: 20,
        },
        GatewayInfo {
            address: "2001:db8::1".parse().expect("gateway ip"),
            interface: "eth0".into(),
            metric: 10,
        },
    ];
    dedupe_gateways(&mut gateways);
    assert_eq!(
        gateways
            .iter()
            .map(|gateway| (
                gateway.metric,
                gateway.address.to_string(),
                gateway.interface.as_str()
            ))
            .collect::<Vec<_>>(),
        vec![
            (10, "2001:db8::1".to_string(), "eth0"),
            (20, "192.0.2.1".to_string(), "eth0"),
            (20, "192.0.2.1".to_string(), "eth1"),
        ]
    );
}

#[test]
fn mdns_evidence_skips_invalid_addresses_and_sorts_valid_ip_evidence() {
    let inventory: crate::mdns::SharedMdnsInventory = Default::default();
    {
        let mut guard = inventory.lock().expect("mdns inventory");
        guard.insert(
            "not-an-ip".into(),
            crate::mdns::MdnsDevice {
                name: "bad".into(),
                model: String::new(),
                services: Default::default(),
                last_seen: 1,
            },
        );
        guard.insert(
            "192.0.2.20".into(),
            crate::mdns::MdnsDevice {
                name: "later".into(),
                model: "model b".into(),
                services: ["ssh".into()].into_iter().collect(),
                last_seen: 20,
            },
        );
        guard.insert(
            "192.0.2.10".into(),
            crate::mdns::MdnsDevice {
                name: "earlier".into(),
                model: "model a".into(),
                services: ["airplay".into(), "raop".into()].into_iter().collect(),
                last_seen: 10,
            },
        );
    }
    let evidence = mdns_evidence(&inventory);
    assert_eq!(evidence.len(), 2);
    assert_eq!(evidence[0].ip.to_string(), "192.0.2.10");
    assert_eq!(evidence[0].name, "earlier");
    assert_eq!(evidence[0].services, vec!["airplay", "raop"]);
    assert_eq!(evidence[1].ip.to_string(), "192.0.2.20");
}

#[test]
fn legacy_lan_devices_hide_incomplete_failed_entries_and_preserve_physical_fields() {
    let entries = vec![
        NeighborEntry {
            ip: "192.0.2.10".parse().expect("neighbor ip"),
            mac: "aa:bb:cc:dd:ee:ff".into(),
            interface: "eth0".into(),
            state: "REACHABLE".into(),
        },
        NeighborEntry {
            ip: "192.0.2.11".parse().expect("neighbor ip"),
            mac: String::new(),
            interface: "eth0".into(),
            state: "FAILED".into(),
        },
        NeighborEntry {
            ip: "192.0.2.12".parse().expect("neighbor ip"),
            mac: String::new(),
            interface: "eth0".into(),
            state: "REACHABLE".into(),
        },
    ];
    let rows = legacy_lan_devices(&entries);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].ip, "192.0.2.10");
    assert_eq!(rows[0].mac, "aa:bb:cc:dd:ee:ff");
    assert_eq!(rows[1].ip, "192.0.2.12");
    assert!(rows.iter().all(|row| row.hostname.is_empty()));
}

#[test]
fn operating_system_neighbor_and_gateway_readers_return_parseable_shapes() {
    for entry in read_neighbor_entries() {
        assert!(!entry.interface.trim().is_empty() || !entry.mac.trim().is_empty());
        assert!(!entry.state.trim().is_empty());
    }
    for gateway in read_gateways() {
        assert!(!gateway.interface.trim().is_empty());
    }
}
