use super::model::{GatewayInfo, NeighborEntry};
use std::net::IpAddr;

#[derive(Clone, Copy)]
pub(crate) struct WindowsNeighborRowShape {
    pub(crate) ip: Option<IpAddr>,
    pub(crate) physical_address: [u8; 32],
    pub(crate) physical_address_len: u32,
    pub(crate) interface_index: u32,
    pub(crate) state: i32,
}

#[derive(Clone, Copy)]
pub(crate) struct WindowsGatewayRowShape {
    pub(crate) prefix_len: u8,
    pub(crate) next_hop: Option<IpAddr>,
    pub(crate) interface_index: u32,
    pub(crate) metric: u32,
}

pub(crate) fn physical_address(bytes: &[u8; 32], len: u32) -> String {
    let len = len.min(32) as usize;
    if len < 6 {
        return String::new();
    }
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    )
}

pub(crate) fn neighbor_state_name(state: i32) -> &'static str {
    match state {
        5 => "reachable",
        4 => "stale",
        3 => "delay",
        2 => "probe",
        6 => "permanent",
        1 => "incomplete",
        0 => "unreachable",
        _ => "unknown",
    }
}

pub(crate) fn neighbor_entry_from_shape(
    row: &WindowsNeighborRowShape,
    interface_name: impl FnOnce(u32) -> String,
) -> Option<NeighborEntry> {
    let ip = row.ip?;
    if ip.is_unspecified() || ip.is_multicast() {
        return None;
    }
    Some(NeighborEntry {
        ip,
        mac: physical_address(&row.physical_address, row.physical_address_len),
        interface: interface_name(row.interface_index),
        state: neighbor_state_name(row.state).into(),
    })
}

pub(crate) fn gateway_from_shape(
    row: &WindowsGatewayRowShape,
    interface_name: impl FnOnce(u32) -> String,
) -> Option<GatewayInfo> {
    if row.prefix_len != 0 {
        return None;
    }
    let next_hop = row.next_hop?;
    if next_hop.is_unspecified() || next_hop.is_multicast() || next_hop.is_loopback() {
        return None;
    }
    Some(GatewayInfo {
        address: next_hop,
        interface: interface_name(row.interface_index),
        metric: row.metric,
    })
}

#[cfg(test)]
mod tests {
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
        let entry =
            neighbor_entry_from_shape(&row, |_| "Ethernet0".to_string()).expect("valid row");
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
        let entry =
            neighbor_entry_from_shape(&row, |_| "Wi-Fi".to_string()).expect("valid IPv6 row");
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
        let entry =
            neighbor_entry_from_shape(&short_mac, |_| "Wi-Fi".to_string()).expect("valid row");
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
        let gateway =
            gateway_from_shape(&row, |_| "Ethernet0".to_string()).expect("default gateway");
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
}
