use super::*;
use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr};

#[test]
fn mac_normalization_and_stable_id() {
    let default_mdns = MdnsEvidence::default();
    assert_eq!(default_mdns.ip, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    assert!(default_mdns.name.is_empty());
    assert!(default_mdns.services.is_empty());
    assert_eq!(default_mdns.last_seen, 0);

    let mac = "AA-BB-CC-00-11-22";
    assert_eq!(normalize_mac(mac), "aa:bb:cc:00:11:22");
    assert!(mac_is_usable(mac));
    assert!(!mac_is_usable("01:bb:cc:00:11:22"));
    assert!(!mac_is_usable("00:00:00:00:00:00"));
    assert_eq!(
        stable_device_id(mac, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20))),
        "mac:aa:bb:cc:00:11:22"
    );
    assert_eq!(
        stable_device_id("", IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20))),
        "ip:192.168.1.20"
    );
}

#[test]
fn interface_cluster_classification() {
    assert_eq!(interface_cluster_kind("enp3s0"), "physical");
    assert_eq!(interface_cluster_kind("docker0"), "virtual");
    assert_eq!(interface_cluster_kind("br-1234abcd"), "virtual");
    assert_eq!(interface_cluster_kind("wg0"), "vpn");
    assert_eq!(interface_cluster_kind("vEthernet (WSL)"), "virtual");
    assert_eq!(interface_cluster_kind("utun4"), "vpn");
    assert_eq!(interface_cluster_kind("lo"), "loopback");
    assert_eq!(interface_cluster_key("Docker0"), "virtual:docker0");
}

#[test]
fn inventory_merges_neighbour_mdns_gateway_and_stored_identity() {
    let now = 1_700_000_000;
    let neighbor = vec![
        NeighborEntry {
            ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            mac: "aa:bb:cc:00:00:01".into(),
            interface: "enp3s0".into(),
            state: "reachable".into(),
        },
        NeighborEntry {
            ip: IpAddr::V6(Ipv6Addr::LOCALHOST),
            mac: "aa:bb:cc:00:00:01".into(),
            interface: "enp3s0".into(),
            state: "stale".into(),
        },
    ];
    let gateway = vec![GatewayInfo {
        address: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        interface: "enp3s0".into(),
        metric: 100,
    }];
    let interfaces = vec![NetworkInterfaceInfo {
        name: "enp3s0".into(),
        addresses: "192.168.1.20/24, fe80::20/64".into(),
        mac: "aa:bb:cc:00:00:20".into(),
        ..Default::default()
    }];
    let mdns = vec![MdnsEvidence {
        ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        name: "Router".into(),
        model: String::new(),
        services: vec!["http".into()],
        last_seen: now,
    }];
    let stored = vec![NetworkDevice {
        id: "mac:aa:bb:cc:00:00:01".into(),
        first_seen: 1234,
        user_label: "Home router".into(),
        user_kind: Some(DeviceKind::Router),
        ..Default::default()
    }];
    let inventory = build_inventory(&neighbor, &gateway, &interfaces, &mdns, &stored, now);
    assert_eq!(inventory.devices[0].id, THIS_COMPUTER_ID);
    assert_eq!(inventory.devices[0].kind, DeviceKind::ThisComputer);
    let router = inventory
        .devices
        .iter()
        .find(|device| device.id == "mac:aa:bb:cc:00:00:01")
        .expect("router device");
    assert!(router.gateway);
    assert_eq!(router.kind, DeviceKind::Router);
    assert_eq!(router.effective_kind(), DeviceKind::Router);
    assert_eq!(router.user_label, "Home router");
    assert_eq!(router.first_seen, 1234);
    assert_eq!(router.mdns_services, ["http"]);
    assert_eq!(router.ipv4_addresses, ["192.168.1.1"]);
    assert_eq!(router.ipv6_addresses, ["::1"]);
    assert!(router.online);
}

#[test]
fn inventory_is_bounded_for_the_session_cache() {
    let now = 100;
    let neighbors = (0..600usize)
        .map(|index| NeighborEntry {
            ip: IpAddr::V4(Ipv4Addr::new(
                10,
                0,
                (index / 256) as u8,
                (index % 256) as u8,
            )),
            mac: format!(
                "20:00:00:{:02x}:{:02x}:{:02x}",
                (index >> 16) & 0xff,
                (index >> 8) & 0xff,
                index & 0xff
            ),
            interface: "enp3s0".into(),
            state: "reachable".into(),
        })
        .collect::<Vec<_>>();
    let inventory = build_inventory(&neighbors, &[], &[], &[], &[], now);
    assert_eq!(inventory.devices.len(), MAX_INVENTORY_DEVICES);
    assert_eq!(inventory.devices[0].id, THIS_COMPUTER_ID);
    let retained_ids = inventory
        .devices
        .iter()
        .map(|device| device.id.as_str())
        .collect::<BTreeSet<_>>();
    assert!(
        inventory
            .observed_ids
            .iter()
            .all(|id| retained_ids.contains(id.as_str()))
    );
}

#[test]
fn oui_vendor_and_private_randomized_macs_are_integrated() {
    let now = 100;
    let neighbor = vec![
        NeighborEntry {
            ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 60)),
            mac: "e8:0a:b9:00:00:01".into(),
            interface: "enp3s0".into(),
            state: "reachable".into(),
        },
        NeighborEntry {
            ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 61)),
            mac: "02:11:22:33:44:55".into(),
            interface: "enp3s0".into(),
            state: "reachable".into(),
        },
    ];
    let inventory = build_inventory(&neighbor, &[], &[], &[], &[], now);
    let cisco = inventory
        .devices
        .iter()
        .find(|device| device.id == "mac:e8:0a:b9:00:00:01")
        .expect("Cisco OUI device");
    assert_eq!(cisco.vendor, "Cisco Systems, Inc");
    assert_eq!(cisco.kind, DeviceKind::Router);
    assert!(cisco.confidence >= 52);
    assert!(cisco.kind_reason.contains("vendor"));
    let private = inventory
        .devices
        .iter()
        .find(|device| device.id == "mac:02:11:22:33:44:55")
        .expect("private randomised device");
    assert_eq!(private.vendor, "Private address");
    assert_eq!(private.kind, DeviceKind::Unknown);
    assert_eq!(private.confidence, 0);
}

#[test]
fn user_kind_override_wins_over_automatic_guess() {
    let now = 100;
    let mdns = vec![MdnsEvidence {
        ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
        name: "Office printer".into(),
        model: String::new(),
        services: vec!["ipp".into()],
        last_seen: now,
    }];
    let stored = vec![NetworkDevice {
        id: "ip:192.168.1.50".into(),
        user_kind: Some(DeviceKind::SmartHome),
        ..Default::default()
    }];
    let inventory = build_inventory(&[], &[], &[], &mdns, &stored, now);
    let device = inventory
        .devices
        .iter()
        .find(|device| device.id == "ip:192.168.1.50")
        .expect("overridden device");
    assert_eq!(device.kind, DeviceKind::Printer);
    assert_eq!(device.effective_kind(), DeviceKind::SmartHome);
}

#[test]
fn mdns_services_infer_bounded_device_kind() {
    let now = 100;
    let mdns = vec![MdnsEvidence {
        ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
        name: "Office printer".into(),
        model: String::new(),
        services: vec!["ipp".into()],
        last_seen: now,
    }];
    let inventory = build_inventory(&[], &[], &[], &mdns, &[], now);
    let printer = inventory
        .devices
        .iter()
        .find(|device| device.id == "ip:192.168.1.50")
        .expect("printer device");
    assert_eq!(printer.kind, DeviceKind::Printer);
    assert_eq!(printer.confidence, 90);
    assert!(printer.kind_reason.contains("printer"));
    assert_eq!(printer.mdns_services, ["ipp"]);
}

#[test]
fn distinct_mdns_model_informs_kind_even_with_airplay_service() {
    let now = 100;
    let mdns = vec![MdnsEvidence {
        ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 60)),
        name: "Living Room".into(),
        model: "AppleTV3,2".into(),
        services: vec!["airplay".into()],
        last_seen: now,
    }];
    let inventory = build_inventory(&[], &[], &[], &mdns, &[], now);
    let device = inventory
        .devices
        .iter()
        .find(|device| device.id == "ip:192.168.1.60")
        .expect("Apple TV device");
    assert_eq!(device.mdns_model, "AppleTV3,2");
    assert_eq!(device.kind, DeviceKind::Tv);
    assert!(device.confidence >= 90);
    assert!(device.kind_reason.contains("Apple TV"));
}

#[test]
fn stored_missing_devices_are_retained_offline() {
    let now = 100;
    let stored = vec![NetworkDevice {
        id: "ip:192.168.1.99".into(),
        ipv4_addresses: vec!["192.168.1.99".into()],
        first_seen: 1,
        last_seen: 50,
        online: true,
        ..Default::default()
    }];
    let inventory = build_inventory(&[], &[], &[], &[], &stored, now);
    let offline = inventory
        .devices
        .iter()
        .find(|device| device.id == "ip:192.168.1.99")
        .expect("offline device");
    assert!(!offline.online);
    assert_eq!(offline.last_seen, 50);
    assert!(
        !inventory
            .observed_ids
            .iter()
            .any(|id| id == "ip:192.168.1.99")
    );
    assert!(
        inventory
            .observed_ids
            .iter()
            .any(|id| id == THIS_COMPUTER_ID)
    );
}

#[test]
fn presence_since_tracks_observed_state_transitions() {
    let stored_online = NetworkDevice {
        id: "ip:192.168.1.77".into(),
        ipv4_addresses: vec!["192.168.1.77".into()],
        first_seen: 1,
        last_seen: 10,
        online: true,
        presence_since: 10,
        ..Default::default()
    };
    let offline_inventory = build_inventory(&[], &[], &[], &[], &[stored_online], 20);
    let offline = offline_inventory
        .devices
        .iter()
        .find(|device| device.id == "ip:192.168.1.77")
        .expect("offline carried device");
    assert!(!offline.online);
    assert_eq!(offline.presence_since, 20);

    let mdns = vec![MdnsEvidence {
        ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 77)),
        name: "device".into(),
        model: String::new(),
        services: Vec::new(),
        last_seen: 25,
    }];
    let offline_state = offline.clone();
    let online_inventory = build_inventory(
        &[],
        &[],
        &[],
        &mdns,
        std::slice::from_ref(&offline_state),
        30,
    );
    let online = online_inventory
        .devices
        .iter()
        .find(|device| device.id == "ip:192.168.1.77")
        .expect("online rediscovered device");
    assert!(online.online);
    assert_eq!(online.presence_since, 30);

    let online_state = online.clone();
    let still_online = build_inventory(
        &[],
        &[],
        &[],
        &mdns,
        std::slice::from_ref(&online_state),
        40,
    );
    let still_online = still_online
        .devices
        .iter()
        .find(|device| device.id == "ip:192.168.1.77")
        .expect("still-online device");
    assert!(still_online.online);
    assert_eq!(still_online.presence_since, 30);

    let mut legacy = online.clone();
    legacy.presence_since = 0;
    let legacy_inventory = build_inventory(&[], &[], &[], &mdns, &[legacy], 50);
    let legacy = legacy_inventory
        .devices
        .iter()
        .find(|device| device.id == "ip:192.168.1.77")
        .expect("legacy device");
    assert_eq!(legacy.presence_since, 0);
}

#[test]
fn active_scan_evidence_updates_online_ports_and_kind() {
    let now = 1_800_000_000;
    let active = vec![ActiveEvidence {
        ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 44)),
        interface: "eth0".into(),
        open_ports: vec![9100],
        tcp_reachable: true,
        icmp_reachable: false,
        ssdp_server: "Example printer UPnP".into(),
        ssdp_type: "urn:example:printer".into(),
        last_seen: now,
    }];
    let inventory = build_inventory_with_active(&[], &[], &[], &[], &active, &[], now);
    let device = inventory
        .devices
        .iter()
        .find(|device| device.ipv4_addresses.contains(&"192.168.1.44".to_string()))
        .expect("active evidence device");
    assert!(device.online);
    assert_eq!(device.open_ports, [9100]);
    assert_eq!(device.kind, DeviceKind::Printer);
    assert!(device.confidence >= 82);
    assert!(device.kind_reason.contains("active scan"));
    assert_eq!(device.ssdp_server, "Example printer UPnP");
}

#[test]
fn current_active_evidence_replaces_stale_stored_scan_metadata() {
    let now = 1_800_000_000;
    let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 45));
    let stored = vec![NetworkDevice {
        id: "ip:192.168.1.45".into(),
        ipv4_addresses: vec!["192.168.1.45".into()],
        open_ports: vec![9100],
        ssdp_server: "old printer".into(),
        ssdp_type: "urn:old".into(),
        ..Default::default()
    }];
    let active = vec![ActiveEvidence {
        ip,
        interface: "eth0".into(),
        tcp_reachable: true,
        last_seen: now,
        ..Default::default()
    }];
    let inventory = build_inventory_with_active(&[], &[], &[], &[], &active, &stored, now);
    let device = inventory
        .devices
        .iter()
        .find(|device| device.id == "ip:192.168.1.45")
        .expect("active device");
    assert!(device.online);
    assert!(device.open_ports.is_empty());
    assert!(device.ssdp_server.is_empty());
    assert!(device.ssdp_type.is_empty());
}

#[test]
fn stored_scan_metadata_is_retained_when_no_current_scan_covers_device() {
    let now = 1_800_000_000;
    let neighbors = vec![NeighborEntry {
        ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 46)),
        mac: String::new(),
        interface: "eth0".into(),
        state: "stale".into(),
    }];
    let stored = vec![NetworkDevice {
        id: "ip:192.168.1.46".into(),
        ipv4_addresses: vec!["192.168.1.46".into()],
        open_ports: vec![9100],
        ssdp_server: "printer server".into(),
        ..Default::default()
    }];
    let inventory = build_inventory_with_active(&neighbors, &[], &[], &[], &[], &stored, now);
    let device = inventory
        .devices
        .iter()
        .find(|device| device.id == "ip:192.168.1.46")
        .expect("passive device");
    assert_eq!(device.open_ports, [9100]);
    assert_eq!(device.ssdp_server, "printer server");
    assert_eq!(device.kind, DeviceKind::Printer);
}

#[test]
fn display_name_falls_back_to_ipv6_before_the_stable_id() {
    let device = NetworkDevice {
        id: "ip:2001:db8::10".into(),
        ipv6_addresses: vec!["2001:db8::10".into()],
        ..NetworkDevice::default()
    };
    assert_eq!(device.display_name(), "2001:db8::10");
}

#[test]
fn this_computer_uses_the_first_interface_when_no_gateway_or_physical_interface_matches() {
    let interfaces = vec![NetworkInterfaceInfo {
        name: "docker0".into(),
        addresses: "172.17.0.1/16".into(),
        mac: "02:42:00:00:00:01".into(),
        ..NetworkInterfaceInfo::default()
    }];
    let device = this_computer(&interfaces, &[], 100);
    assert_eq!(device.interface, "docker0");
}

#[test]
fn gateway_ordering_uses_metric_address_interface_and_removes_exact_duplicates() {
    let address = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
    let gateway = |interface: &str| GatewayInfo {
        address,
        interface: interface.into(),
        metric: 100,
    };
    let inventory = build_inventory(
        &[],
        &[gateway("eth1"), gateway("eth0"), gateway("eth0")],
        &[],
        &[],
        &[],
        100,
    );
    assert_eq!(inventory.gateways.len(), 2);
    assert_eq!(inventory.gateways[0].interface, "eth0");
    assert_eq!(inventory.gateways[1].interface, "eth1");
}
