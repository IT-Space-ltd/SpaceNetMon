use super::{NetworkDevice, NetworkInventory, THIS_COMPUTER_ID, mac_is_usable, normalize_mac};
use std::collections::BTreeSet;
use std::net::IpAddr;

/// Upper bound for first-observation identity state kept by one GUI run. The
/// normal inventory is capped at 512 devices; the larger bound also covers
/// independent IPv4/IPv6 forwarded-path observations without making memory
/// growth unbounded. Oldest entries are evicted deterministically at the cap.
pub const MAX_TRACKED_NETWORK_DEVICE_IDENTITIES: usize = 2048;
const MAX_EVIDENCE_IDS_PER_IDENTITY: usize = 8;
const MAX_EVIDENCE_MACS_PER_IDENTITY: usize = 2;
const MAX_EVIDENCE_IPS_PER_IDENTITY: usize = 8;

pub const NETWORK_DEVICE_JOIN_HIDDEN_MESSAGE: &str =
    "A new network device joined the local network";
pub const FORWARDED_DEVICE_JOIN_HIDDEN_MESSAGE: &str =
    "A new device was observed using this computer as a forwarded-network path";

#[derive(Clone, Debug, Default)]
struct DeviceEvidence {
    ids: BTreeSet<String>,
    macs: BTreeSet<String>,
    ips: BTreeSet<IpAddr>,
}

fn bound_evidence_set<T: Ord + Clone>(set: &mut BTreeSet<T>, max_len: usize) {
    while set.len() > max_len {
        let Some(value) = set.iter().next_back().cloned() else {
            break;
        };
        set.remove(&value);
    }
}

impl DeviceEvidence {
    fn absorb(&mut self, other: Self) {
        self.ids.extend(other.ids);
        self.macs.extend(other.macs);
        self.ips.extend(other.ips);
        bound_evidence_set(&mut self.ids, MAX_EVIDENCE_IDS_PER_IDENTITY);
        bound_evidence_set(&mut self.macs, MAX_EVIDENCE_MACS_PER_IDENTITY);
        bound_evidence_set(&mut self.ips, MAX_EVIDENCE_IPS_PER_IDENTITY);
    }

    fn mac_conflicts_with(&self, other: &Self) -> bool {
        !self.macs.is_empty() && !other.macs.is_empty() && self.macs.is_disjoint(&other.macs)
    }

    fn matches(&self, other: &Self) -> bool {
        if self.mac_conflicts_with(other) {
            return false;
        }
        !self.ids.is_disjoint(&other.ids)
            || !self.macs.is_disjoint(&other.macs)
            || !self.ips.is_disjoint(&other.ips)
    }
}

#[derive(Clone, Debug)]
struct TrackedNetworkIdentity {
    key: String,
    evidence: DeviceEvidence,
    inventory_seen: bool,
    forwarded_seen: bool,
    notification_sent: bool,
}

impl TrackedNetworkIdentity {
    fn absorb_evidence(&mut self, evidence: DeviceEvidence) {
        self.evidence.absorb(evidence);
    }

    fn absorb_identity(&mut self, other: Self) {
        self.evidence.absorb(other.evidence);
        self.inventory_seen |= other.inventory_seen;
        self.forwarded_seen |= other.forwarded_seen;
        self.notification_sent |= other.notification_sent;
    }
}

fn evidence_from_device(device: &NetworkDevice) -> DeviceEvidence {
    let mut evidence = DeviceEvidence::default();
    if !device.id.trim().is_empty() {
        evidence
            .ids
            .insert(device.id.trim().chars().take(160).collect());
    }
    let mac = normalize_mac(&device.mac);
    if mac_is_usable(&mac) {
        evidence.macs.insert(mac);
    }
    for address in device
        .ipv4_addresses
        .iter()
        .chain(device.ipv6_addresses.iter())
        .take(MAX_EVIDENCE_IPS_PER_IDENTITY)
    {
        if let Ok(ip) = address.parse::<IpAddr>() {
            evidence.ips.insert(ip);
        }
    }
    evidence
}

fn device_has_ip(device: &NetworkDevice, ip: IpAddr) -> bool {
    let text = ip.to_string();
    device
        .ipv4_addresses
        .iter()
        .chain(device.ipv6_addresses.iter())
        .any(|candidate| candidate == &text)
}

fn canonical_key(evidence: &DeviceEvidence) -> String {
    if let Some(id) = evidence.ids.iter().find(|id| id.starts_with("mac:")) {
        return format!("network-device:{id}");
    }
    if let Some(id) = evidence.ids.iter().find(|id| id.starts_with("ip:")) {
        return format!("network-device:{id}");
    }
    if let Some(id) = evidence.ids.iter().next() {
        return format!("network-device:{id}");
    }
    if let Some(ip) = evidence.ips.iter().next() {
        return format!("network-device-ip:{ip}");
    }
    "network-device:unidentified".to_string()
}

/// One runtime first-observation tracker shared by passive/active inventory
/// and daemon forwarded-device observations. It deliberately follows the same
/// baseline semantics as FWD-12: the first inventory pass is a baseline, a
/// later first appearance can produce one row, and merely going offline then
/// returning does not re-notify during the same run. The tracker is evidence
/// correlation, not proof of physical identity.
#[derive(Clone, Debug, Default)]
pub struct NetworkDeviceJoinTracker {
    baseline_ready: bool,
    identities: Vec<TrackedNetworkIdentity>,
}

impl NetworkDeviceJoinTracker {
    fn upsert(&mut self, evidence: DeviceEvidence) -> usize {
        let matches = self
            .identities
            .iter()
            .enumerate()
            .filter_map(|(index, identity)| identity.evidence.matches(&evidence).then_some(index))
            .collect::<Vec<_>>();
        if matches.is_empty() {
            if self.identities.len() >= MAX_TRACKED_NETWORK_DEVICE_IDENTITIES {
                self.identities.remove(0);
            }
            let key = canonical_key(&evidence);
            self.identities.push(TrackedNetworkIdentity {
                key,
                evidence,
                inventory_seen: false,
                forwarded_seen: false,
                notification_sent: false,
            });
            return self.identities.len() - 1;
        }

        let primary = matches[0];
        for index in matches.iter().skip(1).rev() {
            let other = self.identities.remove(*index);
            self.identities[primary].absorb_identity(other);
        }
        self.identities[primary].absorb_evidence(evidence);
        primary
    }

    /// Observes one rebuilt inventory. The first successful inventory is only
    /// a baseline. Later passes emit at most one join event per correlated
    /// identity for the lifetime of this tracker, regardless of how often the
    /// device goes offline and returns.
    pub fn observe_inventory(
        &mut self,
        inventory: &NetworkInventory,
    ) -> Vec<NetworkDeviceJoinEvent> {
        let observed_ids = inventory
            .observed_ids
            .iter()
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        let current = inventory
            .devices
            .iter()
            .filter(|device| device.id != THIS_COMPUTER_ID)
            .filter(|device| observed_ids.contains(device.id.as_str()))
            .collect::<Vec<_>>();

        if !self.baseline_ready {
            for device in current {
                let index = self.upsert(evidence_from_device(device));
                self.identities[index].inventory_seen = true;
            }
            self.baseline_ready = true;
            return Vec::new();
        }

        let mut events = Vec::new();
        for device in current {
            let index = self.upsert(evidence_from_device(device));
            if self.identities[index].inventory_seen {
                continue;
            }
            self.identities[index].inventory_seen = true;
            events.push(NetworkDeviceJoinEvent {
                key: self.identities[index].key.clone(),
                notification_candidate: !self.identities[index].notification_sent,
                device: device.clone(),
            });
        }
        events
    }

    /// Correlates one daemon forwarded-device observation with the current
    /// inventory when possible. `first_forwarded` distinguishes the first
    /// forwarded-path observation in this app run from a repeated status item;
    /// `notification_candidate` remains true only until a joined-device
    /// notification was actually claimed through the shared notifier path.
    pub fn observe_forwarded(
        &mut self,
        address: &str,
        family: &str,
        network_devices: &[NetworkDevice],
    ) -> Option<ForwardedDeviceJoinAssessment> {
        let ip = address.trim().parse::<IpAddr>().ok()?;
        let canonical_address = ip.to_string();
        let matching = network_devices
            .iter()
            .find(|device| device_has_ip(device, ip));
        let mut evidence = matching.map(evidence_from_device).unwrap_or_default();
        evidence.ids.insert(format!("ip:{canonical_address}"));
        evidence.ips.insert(ip);
        let label = forwarded_label(&canonical_address, matching);
        let index = self.upsert(evidence);
        let first_forwarded = !self.identities[index].forwarded_seen;
        self.identities[index].forwarded_seen = true;
        Some(ForwardedDeviceJoinAssessment {
            key: self.identities[index].key.clone(),
            address: canonical_address,
            family: family.trim().chars().take(16).collect(),
            label,
            first_forwarded,
            notification_candidate: first_forwarded && !self.identities[index].notification_sent,
        })
    }

    /// Marks the correlated identity as notified after the notifier accepts
    /// the desktop notification. Preference-disabled observations are not
    /// marked, so a later independent forwarded-path observation can still use
    /// the category if the user enables it afterward.
    pub fn mark_notification_sent(&mut self, key: &str) {
        if let Some(identity) = self
            .identities
            .iter_mut()
            .find(|identity| identity.key == key)
        {
            identity.notification_sent = true;
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct NetworkDeviceJoinEvent {
    pub key: String,
    pub device: NetworkDevice,
    pub notification_candidate: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForwardedDeviceJoinAssessment {
    pub key: String,
    pub address: String,
    pub family: String,
    pub label: String,
    pub first_forwarded: bool,
    pub notification_candidate: bool,
}

fn clipped(text: &str, max_chars: usize) -> String {
    text.trim().chars().take(max_chars).collect()
}

fn primary_address(device: &NetworkDevice) -> String {
    device
        .ipv4_addresses
        .first()
        .or_else(|| device.ipv6_addresses.first())
        .cloned()
        .unwrap_or_else(|| device.id.clone())
}

fn forwarded_label(address: &str, matching: Option<&NetworkDevice>) -> String {
    let Some(device) = matching else {
        return address.to_string();
    };
    let name = clipped(&device.display_name(), 120);
    if !name.is_empty() && name != address {
        return format!("{name} ({address})");
    }
    let mac = normalize_mac(&device.mac);
    if !mac.is_empty() {
        return format!("{address} (link MAC {mac})");
    }
    address.to_string()
}

pub fn inventory_join_event_text(device: &NetworkDevice) -> String {
    let name = clipped(&device.display_name(), 120);
    let address = clipped(&primary_address(device), 80);
    let identity = if name.is_empty() || name == address {
        address
    } else {
        format!("{name} ({address})")
    };
    let interface = clipped(&device.interface, 80);
    let location = if interface.is_empty() {
        String::new()
    } else {
        format!(" on {interface}")
    };
    let kind = device.effective_kind().as_str().replace('_', " ");
    let type_text = if device.user_kind.is_some() {
        format!("user-selected type {kind}")
    } else {
        format!("type guess {kind} ({}% confidence)", device.confidence)
    };
    format!(
        "New network device joined: {identity}{location}; {type_text}. IP/MAC addresses are local network identifiers that can change or be spoofed, not proof of physical device identity"
    )
}

pub fn forwarded_join_event_text(assessment: &ForwardedDeviceJoinAssessment) -> String {
    let family = if assessment.family.is_empty() {
        String::new()
    } else {
        format!(" [{}]", assessment.family)
    };
    format!(
        "New forwarded-path device observed on a zone: {}{family}. This is the first forwarded observation for this device in the current daemon/app observation window; IP/MAC addresses are spoofable network-layer identifiers, not proof of physical device identity",
        assessment.label
    )
}

#[cfg(test)]
#[path = "../../../../tests/unit/snm-app/network/notifications.rs"]
mod tests;
