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
#[path = "../../../../tests/unit/snm-app/network/windows_shape.rs"]
mod tests;
