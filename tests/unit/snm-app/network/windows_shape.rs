use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};

fn physical_bytes() -> [u8; 32] {
    let mut bytes = [0_u8; 32];
    bytes[..6].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0, 0, 0x40]);
    bytes
}

#[test]
fn windows_neighbor_row_shape_extracts_ipv4_mac_interface_and_state() {
    let row = WindowsNeighborRowShape {
        ip: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 40))),
        physical_address: physical_bytes(),
        physical_address_len: 6,
        interface_index: 12,
        state: 5,
    };
    let entry = neighbor_entry_from_shape(&row, |_| "Ethernet0".to_string()).expect("valid row");
    assert_eq!(entry.ip.to_string(), "192.168.1.40");
    assert_eq!(entry.mac, "aa:bb:cc:00:00:40");
    assert_eq!(entry.interface, "Ethernet0");
    assert_eq!(entry.state, "reachable");
}

#[test]
fn windows_neighbor_row_shape_covers_ipv6_states_and_rejects_invalid_addresses() {
    for (state, expected) in [
        (0, "unreachable"),
        (1, "incomplete"),
        (2, "probe"),
        (3, "delay"),
        (4, "stale"),
        (5, "reachable"),
        (6, "permanent"),
        (99, "unknown"),
    ] {
        assert_eq!(neighbor_state_name(state), expected);
    }
    let row = WindowsNeighborRowShape {
        ip: Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
        physical_address: physical_bytes(),
        physical_address_len: 6,
        interface_index: 3,
        state: 4,
    };
    let entry = neighbor_entry_from_shape(&row, |_| "Wi-Fi".to_string()).expect("valid IPv6 row");
    assert_eq!(entry.ip, IpAddr::V6(Ipv6Addr::LOCALHOST));
    assert_eq!(entry.state, "stale");
    let multicast = WindowsNeighborRowShape {
        ip: Some(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1))),
        physical_address: physical_bytes(),
        physical_address_len: 6,
        interface_index: 3,
        state: 5,
    };
    assert!(neighbor_entry_from_shape(&multicast, |_| "Wi-Fi".to_string()).is_none());
    let short_mac = WindowsNeighborRowShape {
        physical_address_len: 4,
        ..row
    };
    let entry = neighbor_entry_from_shape(&short_mac, |_| "Wi-Fi".to_string()).expect("valid row");
    assert!(entry.mac.is_empty());
}

#[test]
fn windows_gateway_row_shape_accepts_only_default_unicast_next_hops() {
    let row = WindowsGatewayRowShape {
        prefix_len: 0,
        next_hop: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
        interface_index: 12,
        metric: 25,
    };
    let gateway = gateway_from_shape(&row, |_| "Ethernet0".to_string()).expect("default gateway");
    assert_eq!(gateway.address.to_string(), "192.168.1.1");
    assert_eq!(gateway.interface, "Ethernet0");
    assert_eq!(gateway.metric, 25);
    for next_hop in [
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
    ] {
        let invalid = WindowsGatewayRowShape {
            next_hop: Some(next_hop),
            ..row
        };
        assert!(gateway_from_shape(&invalid, |_| "Ethernet0".to_string()).is_none());
    }
    let non_default = WindowsGatewayRowShape {
        prefix_len: 24,
        ..row
    };
    assert!(gateway_from_shape(&non_default, |_| "Ethernet0".to_string()).is_none());
}
