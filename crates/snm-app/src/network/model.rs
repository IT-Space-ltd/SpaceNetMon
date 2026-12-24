use super::classify_device_with_ports;
use super::discovery::ActiveEvidence;
use crate::models::NetworkInterfaceInfo;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

pub const THIS_COMPUTER_ID: &str = "this-computer";
pub const MAX_DEVICE_ADDRESSES: usize = 64;
pub const MAX_MDNS_SERVICES: usize = 32;
pub const MAX_INVENTORY_DEVICES: usize = snm_core::MAX_NETWORK_INVENTORY_DEVICES;

#[derive(
    Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKind {
    Laptop,
    Desktop,
    Phone,
    Tablet,
    Tv,
    Speaker,
    Printer,
    Router,
    SwitchAccessPoint,
    Nas,
    Camera,
    GameConsole,
    SmartHome,
    ThisComputer,
    #[default]
    Unknown,
}

impl DeviceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Laptop => "laptop",
            Self::Desktop => "desktop",
            Self::Phone => "phone",
            Self::Tablet => "tablet",
            Self::Tv => "tv",
            Self::Speaker => "speaker",
            Self::Printer => "printer",
            Self::Router => "router",
            Self::SwitchAccessPoint => "switch_access_point",
            Self::Nas => "nas",
            Self::Camera => "camera",
            Self::GameConsole => "game_console",
            Self::SmartHome => "smart_home",
            Self::ThisComputer => "this_computer",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value
            .trim()
            .to_ascii_lowercase()
            .replace(['-', ' '], "_")
            .as_str()
        {
            "laptop" => Some(Self::Laptop),
            "desktop" => Some(Self::Desktop),
            "phone" => Some(Self::Phone),
            "tablet" => Some(Self::Tablet),
            "tv" => Some(Self::Tv),
            "speaker" => Some(Self::Speaker),
            "printer" => Some(Self::Printer),
            "router" => Some(Self::Router),
            "switch_access_point" | "access_point" | "switch" => Some(Self::SwitchAccessPoint),
            "nas" => Some(Self::Nas),
            "camera" => Some(Self::Camera),
            "game_console" | "console" => Some(Self::GameConsole),
            "smart_home" | "iot" => Some(Self::SmartHome),
            "this_computer" | "this-computer" | "computer" => Some(Self::ThisComputer),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct NetworkDevice {
    pub id: String,
    pub ipv4_addresses: Vec<String>,
    pub ipv6_addresses: Vec<String>,
    pub mac: String,
    /// Offline IEEE registry vendor label, `Private address` for locally
    /// administered/randomised MACs, or empty when no local evidence exists.
    pub vendor: String,
    pub hostname: String,
    pub mdns_name: String,
    pub mdns_model: String,
    pub mdns_services: Vec<String>,
    /// Open TCP ports observed only by explicit opt-in active discovery.
    pub open_ports: Vec<u16>,
    pub ssdp_server: String,
    pub ssdp_type: String,
    pub interface: String,
    pub kind: DeviceKind,
    /// Confidence in the automatic kind guess, as a percentage. User-selected
    /// kinds are authoritative and do not use this value.
    pub confidence: u8,
    /// Short local-evidence explanation for the automatic kind guess.
    pub kind_reason: String,
    pub first_seen: i64,
    pub last_seen: i64,
    pub online: bool,
    /// Unix time when the current online/offline state was first observed by
    /// local inventory. Zero means the state predates this additive tracking.
    pub presence_since: i64,
    pub user_label: String,
    pub user_kind: Option<DeviceKind>,
    pub gateway: bool,
    pub cluster: String,
}

impl NetworkDevice {
    pub fn effective_kind(&self) -> DeviceKind {
        self.user_kind.unwrap_or(self.kind)
    }

    pub fn display_name(&self) -> String {
        if !self.user_label.trim().is_empty() {
            self.user_label.trim().to_string()
        } else if !self.hostname.trim().is_empty() {
            self.hostname.trim().to_string()
        } else if !self.mdns_name.trim().is_empty() {
            self.mdns_name.trim().to_string()
        } else if let Some(address) = self
            .ipv4_addresses
            .first()
            .or_else(|| self.ipv6_addresses.first())
        {
            address.clone()
        } else {
            self.id.clone()
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct NeighborEntry {
    pub ip: IpAddr,
    pub mac: String,
    pub interface: String,
    pub state: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct GatewayInfo {
    pub address: IpAddr,
    pub interface: String,
    pub metric: u32,
}

#[derive(Clone, Debug, Default)]
pub struct NetworkInventory {
    pub devices: Vec<NetworkDevice>,
    pub gateways: Vec<GatewayInfo>,
    /// Stable ids backed by current-pass evidence. Offline rows retained from
    /// the user database are present in `devices` but deliberately absent
    /// here so persistence does not rewrite every historical row each tick.
    pub observed_ids: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct MdnsEvidence {
    pub ip: IpAddr,
    pub name: String,
    pub model: String,
    pub services: Vec<String>,
    pub last_seen: i64,
}

impl Default for MdnsEvidence {
    fn default() -> Self {
        Self {
            ip: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            name: String::new(),
            model: String::new(),
            services: Vec::new(),
            last_seen: 0,
        }
    }
}

pub fn normalize_mac(input: &str) -> String {
    let hex = input
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|character| *character != ':' && *character != '-')
        .collect::<String>();
    if hex.len() != 12 || !hex.chars().all(|character| character.is_ascii_hexdigit()) {
        return String::new();
    }
    hex.as_bytes()
        .chunks(2)
        .map(|pair| std::str::from_utf8(pair).unwrap_or_default())
        .collect::<Vec<_>>()
        .join(":")
}

pub fn mac_is_usable(input: &str) -> bool {
    let mac = normalize_mac(input);
    if mac.is_empty() || mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff" {
        return false;
    }
    let Ok(first) = u8::from_str_radix(&mac[..2], 16) else {
        return false;
    };
    first & 1 == 0
}

/// Returns the durable identity used for user/device state. A usable unicast
/// MAC is preferred because it survives IPv4/IPv6 and DHCP address changes;
/// otherwise the current IP is the only honest local identifier. Randomised
/// but currently visible MACs are still link-local identifiers, not proof of a
/// physical device.
pub fn stable_device_id(mac: &str, fallback_ip: IpAddr) -> String {
    let mac = normalize_mac(mac);
    if mac_is_usable(&mac) {
        format!("mac:{mac}")
    } else {
        format!("ip:{fallback_ip}")
    }
}

pub fn neighbor_state_is_online(state: &str) -> bool {
    !matches!(
        state.trim().to_ascii_lowercase().as_str(),
        "failed" | "incomplete" | "unreachable" | "dead"
    )
}

/// Classifies interfaces only for graph clustering. This is a naming
/// heuristic, not enforcement identity: common container bridges and virtual
/// interfaces get separate virtual clusters, while VPN/tunnel interfaces get
/// separate tunnel clusters.
pub fn interface_cluster_kind(name: &str) -> &'static str {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() || lower == "mdns" {
        return "unknown";
    }
    if lower == "lo" || lower.starts_with("loopback") {
        return "loopback";
    }
    if lower.starts_with("tun")
        || lower.starts_with("tap")
        || lower.starts_with("wg")
        || lower.starts_with("ppp")
        || lower.starts_with("utun")
        || lower.starts_with("ipsec")
        || lower.starts_with("vpn")
        || lower.starts_with("tailscale")
        || lower.starts_with("openvpn")
        || lower.starts_with("ts-")
        || lower.starts_with("zt")
    {
        return "vpn";
    }
    if lower.starts_with("docker")
        || lower.starts_with("br-")
        || lower == "br0"
        || lower.starts_with("bridge")
        || lower.starts_with("vethernet")
        || lower.starts_with("hyper-v")
        || lower.starts_with("wsl")
        || lower.starts_with("virbr")
        || lower.starts_with("veth")
        || lower.starts_with("vboxnet")
        || lower.starts_with("vmnet")
        || lower.starts_with("lxdbr")
        || lower.starts_with("podman")
        || lower.starts_with("cni")
        || lower.starts_with("flannel")
        || lower.starts_with("kube")
    {
        return "virtual";
    }
    "physical"
}

pub fn interface_cluster_key(name: &str) -> String {
    let normalized = name.trim().to_ascii_lowercase();
    if normalized.is_empty() {
        "unknown".into()
    } else {
        format!("{}:{normalized}", interface_cluster_kind(&normalized))
    }
}

fn observed_device(id: String, now: i64) -> NetworkDevice {
    NetworkDevice {
        id,
        kind: DeviceKind::Unknown,
        confidence: 0,
        first_seen: now,
        last_seen: now,
        online: false,
        presence_since: now,
        ..Default::default()
    }
}

fn mark_device_online(device: &mut NetworkDevice, at: i64) {
    if !device.online {
        device.online = true;
        device.presence_since = at;
    }
}

fn push_bounded(values: &mut Vec<String>, value: String, limit: usize) {
    if !value.is_empty()
        && !values.iter().any(|existing| existing == &value)
        && values.len() < limit
    {
        values.push(value);
    }
}

fn push_ip(device: &mut NetworkDevice, ip: IpAddr) {
    match ip {
        IpAddr::V4(_) => push_bounded(
            &mut device.ipv4_addresses,
            ip.to_string(),
            MAX_DEVICE_ADDRESSES,
        ),
        IpAddr::V6(_) => push_bounded(
            &mut device.ipv6_addresses,
            ip.to_string(),
            MAX_DEVICE_ADDRESSES,
        ),
    }
}

fn device_has_ip(device: &NetworkDevice, ip: IpAddr) -> bool {
    let ip = ip.to_string();
    device
        .ipv4_addresses
        .iter()
        .any(|candidate| candidate == &ip)
        || device
            .ipv6_addresses
            .iter()
            .any(|candidate| candidate == &ip)
}

fn find_device_id_for_ip(devices: &BTreeMap<String, NetworkDevice>, ip: IpAddr) -> Option<String> {
    devices
        .iter()
        .find(|(_, device)| device_has_ip(device, ip))
        .map(|(id, _)| id.clone())
}

fn overlapping_addresses(left: &NetworkDevice, right: &NetworkDevice) -> bool {
    left.ipv4_addresses
        .iter()
        .any(|address| right.ipv4_addresses.contains(address))
        || left
            .ipv6_addresses
            .iter()
            .any(|address| right.ipv6_addresses.contains(address))
}

fn same_device_evidence(current: &NetworkDevice, stored: &NetworkDevice) -> bool {
    if current.id == stored.id {
        return true;
    }
    let current_mac = normalize_mac(&current.mac);
    let stored_mac = normalize_mac(&stored.mac);
    if mac_is_usable(&current_mac) && current_mac == stored_mac {
        return true;
    }
    stored_mac.is_empty() && overlapping_addresses(current, stored)
}

fn apply_oui_vendor(device: &mut NetworkDevice) {
    if device.mac.is_empty() {
        return;
    }
    if let Some(vendor) = crate::oui::vendor_label(&device.mac) {
        device.vendor = vendor;
    }
}

fn apply_inferred_kind(device: &mut NetworkDevice) {
    let hostname = if device.hostname.trim() == device.mdns_name.trim() {
        ""
    } else {
        device.hostname.as_str()
    };
    let mdns_name = device.mdns_name.trim();
    let mdns_model = device.mdns_model.trim();
    let mut mdns_text = mdns_name.to_string();
    if !mdns_model.is_empty() && mdns_model != mdns_name {
        if !mdns_text.is_empty() {
            mdns_text.push(' ');
        }
        mdns_text.push_str(mdns_model);
    }
    let guess = classify_device_with_ports(
        &device.vendor,
        hostname,
        &mdns_text,
        &device.mdns_services,
        &device.open_ports,
        device.gateway,
        device.id == THIS_COMPUTER_ID,
    );
    device.kind = guess.kind;
    device.confidence = guess.confidence;
    device.kind_reason = guess.reason;
}

fn apply_stored_identity(
    device: &mut NetworkDevice,
    stored: &[NetworkDevice],
    has_current_active_evidence: bool,
) {
    let Some(previous) = stored
        .iter()
        .find(|candidate| same_device_evidence(device, candidate))
    else {
        return;
    };
    if previous.first_seen > 0 {
        device.first_seen = if device.first_seen > 0 {
            device.first_seen.min(previous.first_seen)
        } else {
            previous.first_seen
        };
    }
    if device.vendor.is_empty() {
        device.vendor = previous.vendor.clone();
    }
    if !has_current_active_evidence {
        if device.open_ports.is_empty() {
            device.open_ports = previous.open_ports.clone();
        }
        if device.ssdp_server.is_empty() {
            device.ssdp_server = previous.ssdp_server.clone();
        }
        if device.ssdp_type.is_empty() {
            device.ssdp_type = previous.ssdp_type.clone();
        }
    }
    if previous.online == device.online {
        device.presence_since = previous.presence_since;
    }
    device.user_label = previous.user_label.clone();
    device.user_kind = previous.user_kind;
}

fn parse_interface_addresses(text: &str) -> Vec<IpAddr> {
    text.split(',')
        .filter_map(|part| {
            part.trim()
                .split('/')
                .next()
                .unwrap_or_default()
                .trim()
                .parse::<IpAddr>()
                .ok()
        })
        .collect()
}

fn this_computer(
    interfaces: &[NetworkInterfaceInfo],
    gateways: &[GatewayInfo],
    now: i64,
) -> NetworkDevice {
    let mut device = observed_device(THIS_COMPUTER_ID.into(), now);
    device.kind = DeviceKind::ThisComputer;
    device.confidence = 100;
    mark_device_online(&mut device, now);
    device.cluster = "host:this-computer".into();
    device.hostname = sysinfo::System::host_name().unwrap_or_default();
    for interface in interfaces {
        for address in parse_interface_addresses(&interface.addresses) {
            push_ip(&mut device, address);
        }
        if device.mac.is_empty() {
            device.mac = normalize_mac(&interface.mac);
        }
    }
    device.interface = gateways
        .first()
        .map(|gateway| gateway.interface.clone())
        .filter(|name| !name.is_empty())
        .or_else(|| {
            interfaces
                .iter()
                .find(|interface| interface_cluster_kind(&interface.name) == "physical")
                .or_else(|| interfaces.first())
                .map(|interface| interface.name.clone())
        })
        .unwrap_or_default();
    device
}

/// Builds the local network-device evidence model from one pass over the
/// already collected neighbour table and mDNS inventory. It performs no active
/// probing and no network lookups itself.
pub fn build_inventory(
    neighbor_entries: &[NeighborEntry],
    gateways: &[GatewayInfo],
    interfaces: &[NetworkInterfaceInfo],
    mdns_evidence: &[MdnsEvidence],
    stored: &[NetworkDevice],
    now: i64,
) -> NetworkInventory {
    build_inventory_with_active(
        neighbor_entries,
        gateways,
        interfaces,
        mdns_evidence,
        &[],
        stored,
        now,
    )
}

/// Active evidence is optional and must originate from the explicit opt-in
/// local scanner. It is merged before classification so open-port evidence can
/// inform the deterministic guess without changing passive-mode behavior.
pub fn build_inventory_with_active(
    neighbor_entries: &[NeighborEntry],
    gateways: &[GatewayInfo],
    interfaces: &[NetworkInterfaceInfo],
    mdns_evidence: &[MdnsEvidence],
    active_evidence: &[ActiveEvidence],
    stored: &[NetworkDevice],
    now: i64,
) -> NetworkInventory {
    let mut devices = BTreeMap::<String, NetworkDevice>::new();
    let local = this_computer(interfaces, gateways, now);
    devices.insert(local.id.clone(), local);

    for entry in neighbor_entries {
        if entry.ip.is_unspecified() || entry.ip.is_multicast() {
            continue;
        }
        let mac = normalize_mac(&entry.mac);
        let id = stable_device_id(&mac, entry.ip);
        let device = devices
            .entry(id.clone())
            .or_insert_with(|| observed_device(id.clone(), now));
        push_ip(device, entry.ip);
        if device.mac.is_empty() {
            device.mac = mac;
        }
        if device.interface.is_empty() {
            device.interface = entry.interface.clone();
        }
        if device.cluster.is_empty() || device.cluster == "unknown" {
            device.cluster = interface_cluster_key(&entry.interface);
        }
        if neighbor_state_is_online(&entry.state) {
            mark_device_online(device, now);
        }
        device.last_seen = now;
    }

    for evidence in mdns_evidence {
        if evidence.ip.is_unspecified() || evidence.ip.is_multicast() {
            continue;
        }
        let id = find_device_id_for_ip(&devices, evidence.ip)
            .unwrap_or_else(|| stable_device_id("", evidence.ip));
        let device = devices
            .entry(id.clone())
            .or_insert_with(|| observed_device(id.clone(), now));
        push_ip(device, evidence.ip);
        if !evidence.name.trim().is_empty() {
            device.mdns_name = evidence.name.trim().to_string();
            if device.hostname.is_empty() {
                device.hostname = evidence.name.trim().to_string();
            }
        }
        if !evidence.model.trim().is_empty() {
            device.mdns_model = evidence.model.trim().to_string();
        }
        for service in &evidence.services {
            push_bounded(
                &mut device.mdns_services,
                service.trim().to_string(),
                MAX_MDNS_SERVICES,
            );
        }
        device.mdns_services.sort();
        device.mdns_services.dedup();
        let seen_at = if evidence.last_seen > 0 {
            device.last_seen.max(evidence.last_seen)
        } else {
            now
        };
        mark_device_online(device, seen_at);
        device.last_seen = seen_at;
        if device.cluster.is_empty() {
            device.cluster = "unknown".into();
        }
    }

    for gateway in gateways {
        if gateway.address.is_unspecified() || gateway.address.is_multicast() {
            continue;
        }
        let id = find_device_id_for_ip(&devices, gateway.address)
            .unwrap_or_else(|| stable_device_id("", gateway.address));
        let device = devices
            .entry(id.clone())
            .or_insert_with(|| observed_device(id.clone(), now));
        push_ip(device, gateway.address);
        device.gateway = true;
        if device.interface.is_empty() {
            device.interface = gateway.interface.clone();
        }
        if device.cluster.is_empty() || device.cluster == "unknown" {
            device.cluster = interface_cluster_key(&gateway.interface);
        }
        mark_device_online(device, now);
        device.last_seen = now;
    }

    for evidence in active_evidence {
        if evidence.ip.is_unspecified() || evidence.ip.is_multicast() || !evidence.responsive() {
            continue;
        }
        let id = find_device_id_for_ip(&devices, evidence.ip)
            .unwrap_or_else(|| stable_device_id("", evidence.ip));
        let device = devices
            .entry(id.clone())
            .or_insert_with(|| observed_device(id.clone(), now));
        push_ip(device, evidence.ip);
        if device.interface.is_empty() {
            device.interface = evidence.interface.clone();
        }
        if device.cluster.is_empty() || device.cluster == "unknown" {
            device.cluster = interface_cluster_key(&evidence.interface);
        }
        for port in &evidence.open_ports {
            if !device.open_ports.contains(port) && device.open_ports.len() < 32 {
                device.open_ports.push(*port);
            }
        }
        device.open_ports.sort_unstable();
        if !evidence.ssdp_server.trim().is_empty() {
            device.ssdp_server = evidence.ssdp_server.trim().chars().take(160).collect();
        }
        if !evidence.ssdp_type.trim().is_empty() {
            device.ssdp_type = evidence.ssdp_type.trim().chars().take(160).collect();
        }
        let seen_at = if evidence.last_seen > 0 {
            device.last_seen.max(evidence.last_seen)
        } else {
            now
        };
        mark_device_online(device, seen_at);
        device.last_seen = seen_at;
    }

    for device in devices.values_mut() {
        apply_oui_vendor(device);
        let has_current_active_evidence = active_evidence
            .iter()
            .any(|evidence| evidence.responsive() && device_has_ip(device, evidence.ip));
        apply_stored_identity(device, stored, has_current_active_evidence);
        apply_inferred_kind(device);
    }

    let mut observed_ids = devices.keys().cloned().collect::<Vec<_>>();
    observed_ids.sort();

    for previous in stored {
        if devices
            .values()
            .any(|device| same_device_evidence(device, previous))
        {
            continue;
        }
        let mut offline = previous.clone();
        if offline.online {
            offline.online = false;
            offline.presence_since = now;
        }
        devices.insert(offline.id.clone(), offline);
    }

    let mut devices = devices.into_values().collect::<Vec<_>>();
    devices.sort_by(|left, right| {
        let rank = |device: &NetworkDevice| {
            if device.id == THIS_COMPUTER_ID {
                0
            } else if device.gateway {
                1
            } else if device.online {
                2
            } else {
                3
            }
        };
        rank(left)
            .cmp(&rank(right))
            .then_with(|| left.id.cmp(&right.id))
    });
    devices.truncate(MAX_INVENTORY_DEVICES);
    let retained_ids = devices
        .iter()
        .map(|device| device.id.as_str())
        .collect::<BTreeSet<_>>();
    observed_ids.retain(|id| retained_ids.contains(id.as_str()));

    let mut gateways = gateways.to_vec();
    gateways.sort_by(|left, right| {
        left.metric
            .cmp(&right.metric)
            .then_with(|| left.address.cmp(&right.address))
            .then_with(|| left.interface.cmp(&right.interface))
    });
    gateways
        .dedup_by(|left, right| left.address == right.address && left.interface == right.interface);

    NetworkInventory {
        devices,
        gateways,
        observed_ids,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn mac_normalization_and_stable_id() {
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
}
