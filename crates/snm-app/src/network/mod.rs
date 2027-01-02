mod classify;
pub mod device_sections;
pub mod discovery;
pub mod graph;
pub mod graph_expand;
pub mod graph_filter;
pub mod graph_info;
#[cfg(any(target_os = "linux", test))]
mod linux;
#[cfg(any(target_os = "macos", test))]
mod macos;
mod model;
pub mod notifications;
#[cfg(target_os = "windows")]
mod windows;
#[cfg(any(target_os = "windows", test))]
mod windows_shape;

pub use classify::{DeviceKindGuess, classify_device, classify_device_with_ports};
pub use model::{
    DeviceKind, GatewayInfo, MdnsEvidence, NeighborEntry, NetworkDevice, NetworkInventory,
    THIS_COMPUTER_ID, build_inventory, build_inventory_with_active, interface_cluster_key,
    interface_cluster_kind, mac_is_usable, neighbor_state_is_online, normalize_mac,
    stable_device_id,
};

pub(crate) fn dedupe_gateways(gateways: &mut Vec<GatewayInfo>) {
    gateways.sort_by(|left, right| {
        left.metric
            .cmp(&right.metric)
            .then_with(|| left.address.cmp(&right.address))
            .then_with(|| left.interface.cmp(&right.interface))
    });
    gateways
        .dedup_by(|left, right| left.address == right.address && left.interface == right.interface);
}

/// Reads the operating-system neighbour/ARP cache without actively probing
/// anything. Linux uses `/proc/net/arp` augmented by `ip neigh` (including
/// IPv6), Windows uses `GetIpNetTable2`, and macOS uses the routing sysctl.
pub fn read_neighbor_entries() -> Vec<NeighborEntry> {
    #[cfg(target_os = "linux")]
    {
        linux::read_neighbor_entries()
    }
    #[cfg(target_os = "windows")]
    {
        windows::read_neighbor_entries()
    }
    #[cfg(target_os = "macos")]
    {
        macos::read_neighbor_entries()
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        Vec::new()
    }
}

/// Reads default gateways from the operating-system routing table. The Linux
/// reader covers the main IPv4/IPv6 routing tables; policy-routing/fwmark
/// tables are a documented limitation of this simple reader.
pub fn read_gateways() -> Vec<GatewayInfo> {
    #[cfg(target_os = "linux")]
    {
        linux::read_gateways()
    }
    #[cfg(target_os = "windows")]
    {
        windows::read_gateways()
    }
    #[cfg(target_os = "macos")]
    {
        macos::read_gateways()
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        Vec::new()
    }
}

pub fn mdns_evidence(inventory: &crate::mdns::SharedMdnsInventory) -> Vec<MdnsEvidence> {
    let mut evidence = inventory
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .iter()
        .filter_map(|(ip, device)| {
            let ip = ip.parse().ok()?;
            Some(MdnsEvidence {
                ip,
                name: device.name.clone(),
                model: device.model.clone(),
                services: device.services.iter().cloned().collect(),
                last_seen: device.last_seen as i64,
            })
        })
        .collect::<Vec<_>>();
    evidence.sort_by_key(|item| item.ip);
    evidence
}

/// Compatibility projection for the pre-graph LAN table. Incomplete/failed
/// neighbour probes without a link address stay hidden there, while the richer
/// device model retains enough state to represent them as offline evidence.
pub fn legacy_lan_devices(entries: &[NeighborEntry]) -> Vec<crate::models::LanDeviceInfo> {
    entries
        .iter()
        .filter(|entry| !entry.mac.is_empty() || neighbor_state_is_online(&entry.state))
        .map(|entry| crate::models::LanDeviceInfo {
            ip: entry.ip.to_string(),
            mac: entry.mac.clone(),
            interface: entry.interface.clone(),
            state: entry.state.clone(),
            hostname: String::new(),
        })
        .collect()
}

#[cfg(test)]
#[path = "../../../../tests/unit/snm-app/network.rs"]
mod tests;
