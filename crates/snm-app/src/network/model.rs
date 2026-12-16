use crate::models::NetworkInterfaceInfo;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;

pub const THIS_COMPUTER_ID: &str = "this-computer";
pub const MAX_DEVICE_ADDRESSES: usize = 64;
pub const MAX_MDNS_SERVICES: usize = 32;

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
    /// Placeholder for the offline OUI vendor lookup added by NG02. NG01
    /// deliberately leaves this empty rather than using a cloud lookup.
    pub vendor: String,
    pub hostname: String,
    pub mdns_name: String,
    pub mdns_services: Vec<String>,
    pub interface: String,
    pub kind: DeviceKind,
    /// Confidence in the automatic kind guess, as a percentage. User-selected
    /// kinds are authoritative and do not use this value.
    pub confidence: u8,
    pub first_seen: i64,
    pub last_seen: i64,
    pub online: bool,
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
    pub services: Vec<String>,
    pub last_seen: i64,
}

impl Default for MdnsEvidence {
    fn default() -> Self {
        Self {
            ip: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            name: String::new(),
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
        ..Default::default()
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

fn inferred_mdns_kind(device: &NetworkDevice) -> Option<(DeviceKind, u8)> {
    let mut text = device.mdns_name.to_ascii_lowercase();
    for service in &device.mdns_services {
        text.push(' ');
        text.push_str(&service.to_ascii_lowercase());
    }
    let has = |needle: &str| text.contains(needle);
    if has("printer") || has("ipp") || has("ipps") || has("pdl") {
        return Some((DeviceKind::Printer, 85));
    }
    if has("scanner") {
        return Some((DeviceKind::Printer, 70));
    }
    if has("googlecast") || has("androidtv") || has("tv") {
        return Some((DeviceKind::Tv, 75));
    }
    if has("airplay") || has("raop") || has("spotify") || has("speaker") {
        return Some((DeviceKind::Speaker, 75));
    }
    if has("homekit") || has("matter") {
        return Some((DeviceKind::SmartHome, 75));
    }
    if has("smb") || has("nas") {
        return Some((DeviceKind::Nas, 70));
    }
    if has("workstation") {
        return Some((DeviceKind::Desktop, 60));
    }
    None
}

fn apply_inferred_kind(device: &mut NetworkDevice) {
    if !matches!(device.kind, DeviceKind::Unknown) {
        return;
    }
    if let Some((kind, confidence)) = inferred_mdns_kind(device) {
        device.kind = kind;
        device.confidence = confidence;
    }
}

fn apply_stored_identity(device: &mut NetworkDevice, stored: &[NetworkDevice]) {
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
    device.online = true;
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
        let entry_online = neighbor_state_is_online(&entry.state);
        device.online |= entry_online;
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
        for service in &evidence.services {
            push_bounded(
                &mut device.mdns_services,
                service.trim().to_string(),
                MAX_MDNS_SERVICES,
            );
        }
        device.mdns_services.sort();
        device.mdns_services.dedup();
        device.online = true;
        device.last_seen = if evidence.last_seen > 0 {
            device.last_seen.max(evidence.last_seen)
        } else {
            now
        };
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
        if matches!(device.kind, DeviceKind::Unknown) {
            device.kind = DeviceKind::Router;
            device.confidence = device.confidence.max(90);
        }
        if device.interface.is_empty() {
            device.interface = gateway.interface.clone();
        }
        if device.cluster.is_empty() || device.cluster == "unknown" {
            device.cluster = interface_cluster_key(&gateway.interface);
        }
        device.online = true;
        device.last_seen = now;
    }

    for device in devices.values_mut() {
        apply_inferred_kind(device);
        apply_stored_identity(device, stored);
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
        offline.online = false;
        devices.insert(offline.id.clone(), offline);
    }

    let mut devices = devices.into_values().collect::<Vec<_>>();
    devices.sort_by(|left, right| {
        let rank = |device: &NetworkDevice| {
            if device.id == THIS_COMPUTER_ID {
                0
            } else if device.gateway {
                1
            } else {
                2
            }
        };
        rank(left)
            .cmp(&rank(right))
            .then_with(|| left.id.cmp(&right.id))
    });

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
    fn mdns_services_infer_bounded_device_kind() {
        let now = 100;
        let mdns = vec![MdnsEvidence {
            ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
            name: "Office printer".into(),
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
        assert_eq!(printer.confidence, 85);
        assert_eq!(printer.mdns_services, ["ipp"]);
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
}
