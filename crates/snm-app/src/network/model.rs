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
#[path = "../../../../tests/unit/snm-app/network/model.rs"]
mod tests;
