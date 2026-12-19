use crate::models::{Connection, LanDeviceInfo};
use mdns_sd::{ResolvedService, ServiceDaemon, ServiceEvent};
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

const SERVICE_TYPES: &[&str] = &[
    "_airplay._tcp.local.",
    "_companion-link._tcp.local.",
    "_device-info._tcp.local.",
    "_googlecast._tcp.local.",
    "_homekit._tcp.local.",
    "_http._tcp.local.",
    "_https._tcp.local.",
    "_ipp._tcp.local.",
    "_ipps._tcp.local.",
    "_pdl-datastream._tcp.local.",
    "_printer._tcp.local.",
    "_raop._tcp.local.",
    "_scanner._tcp.local.",
    "_smb._tcp.local.",
    "_spotlight._tcp.local.",
    "_ssh._tcp.local.",
    "_workstation._tcp.local.",
];

const MDNS_RETENTION_SECS: u64 = 15 * 60;
const MAX_MDNS_DEVICES: usize = 1024;

#[derive(Clone, Debug, Default)]
pub struct MdnsDevice {
    pub name: String,
    pub model: String,
    pub services: BTreeSet<String>,
    pub last_seen: u64,
}

pub type SharedMdnsInventory = Arc<Mutex<HashMap<String, MdnsDevice>>>;

pub fn start_mdns_discovery() -> SharedMdnsInventory {
    let inventory: SharedMdnsInventory = Arc::new(Mutex::new(HashMap::new()));
    let worker_inventory = Arc::clone(&inventory);
    std::thread::Builder::new()
        .name("spacenetmon-mdns".into())
        .spawn(move || mdns_worker(worker_inventory))
        .ok();
    inventory
}

fn mdns_worker(inventory: SharedMdnsInventory) {
    let Ok(daemon) = ServiceDaemon::new() else {
        return;
    };
    let mut receivers = Vec::new();
    for service_type in SERVICE_TYPES {
        if let Ok(receiver) = daemon.browse(service_type) {
            receivers.push(receiver);
        }
    }
    if receivers.is_empty() {
        return;
    }

    let mut alive = vec![true; receivers.len()];
    while alive.iter().any(|enabled| *enabled) {
        let mut selector = flume::Selector::new();
        for (index, receiver) in receivers.iter().enumerate() {
            if alive[index] {
                selector = selector.recv(receiver, move |event| (index, event));
            }
        }
        let (index, event) = selector.wait();
        if let Ok(event) = event {
            if let ServiceEvent::ServiceResolved(info) = event {
                record_service(&inventory, &info);
            }
            // Drain already batched events without sleeping; the next Selector
            // wait then blocks until the multicast daemon actually has work.
            while let Ok(event) = receivers[index].try_recv() {
                if let ServiceEvent::ServiceResolved(info) = event {
                    record_service(&inventory, &info);
                }
            }
            prune_inventory(&inventory);
        } else {
            // mdns-sd intentionally drops a subscription whose bounded event
            // channel falls behind. Do not convert that terminal state into a
            // polling loop; keep the remaining independent subscriptions.
            alive[index] = false;
        }
    }
}

fn record_service(inventory: &SharedMdnsInventory, info: &ResolvedService) {
    let name = friendly_service_name(info);
    let model = model_name(info);
    let service = short_service_type(info.get_primary_type());
    let now = now_unix();
    let mut guard = inventory
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    for address in info
        .get_addresses()
        .iter()
        .map(|address| address.to_ip_addr())
        .filter(|address| is_lan_address(*address))
    {
        let key = address.to_string();
        if !guard.contains_key(&key) && guard.len() >= MAX_MDNS_DEVICES {
            evict_oldest_inventory_entry(&mut guard);
        }
        if guard.len() >= MAX_MDNS_DEVICES && !guard.contains_key(&key) {
            continue;
        }
        let entry = guard.entry(key).or_default();
        if !name.is_empty() {
            entry.name = name.clone();
        }
        if entry.model.is_empty() && !model.is_empty() {
            entry.model = model.clone();
        }
        if !service.is_empty() {
            entry.services.insert(service.clone());
        }
        entry.last_seen = now;
    }
}

fn model_name(info: &ResolvedService) -> String {
    for key in ["md", "model", "modelname", "model-name"] {
        if let Some(value) = info.get_property_val_str(key) {
            let value = value.trim();
            if !value.is_empty() {
                return value.chars().take(256).collect();
            }
        }
    }
    String::new()
}

fn friendly_service_name(info: &ResolvedService) -> String {
    for key in ["fn", "name"] {
        if let Some(value) = info.get_property_val_str(key) {
            let value = value.trim();
            if !value.is_empty() {
                return value.to_string();
            }
        }
    }

    let service_type = info.get_primary_type();
    let instance = info
        .get_fullname()
        .strip_suffix(service_type)
        .unwrap_or(info.get_fullname())
        .trim_end_matches('.')
        .replace("\\.", ".")
        .replace("\\@", "@")
        .replace("\\\\", "\\");
    if !instance.is_empty() && instance != info.get_fullname() {
        return instance;
    }

    let hostname = info
        .get_hostname()
        .trim_end_matches(".local.")
        .trim_end_matches(".local")
        .trim_end_matches('.');
    if !hostname.is_empty() {
        return hostname.to_string();
    }
    model_name(info)
}

fn short_service_type(service_type: &str) -> String {
    service_type
        .trim_start_matches('_')
        .split("._")
        .next()
        .unwrap_or(service_type)
        .trim_end_matches('.')
        .to_string()
}

fn is_lan_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => ip.is_private() || ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unique_local() || ip.is_unicast_link_local(),
    }
}

fn evict_oldest_inventory_entry(guard: &mut HashMap<String, MdnsDevice>) {
    let Some(oldest) = guard
        .iter()
        .min_by_key(|(_, device)| device.last_seen)
        .map(|(key, _)| key.clone())
    else {
        return;
    };
    guard.remove(&oldest);
}

fn prune_inventory(inventory: &SharedMdnsInventory) {
    let cutoff = now_unix().saturating_sub(MDNS_RETENTION_SECS);
    inventory
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .retain(|_, device| device.last_seen >= cutoff);
}

pub fn merge_lan_devices(devices: &mut Vec<LanDeviceInfo>, inventory: &SharedMdnsInventory) {
    prune_inventory(inventory);
    let guard = inventory
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut seen = devices
        .iter()
        .map(|device| device.ip.clone())
        .collect::<BTreeSet<_>>();
    for device in devices.iter_mut() {
        if let Some(mdns) = guard.get(&device.ip) {
            device.hostname = mdns_label(mdns);
        }
    }
    for (ip, mdns) in guard.iter() {
        if seen.insert(ip.clone()) {
            devices.push(LanDeviceInfo {
                ip: ip.clone(),
                mac: String::new(),
                interface: "mDNS".into(),
                state: "discovered".into(),
                hostname: mdns_label(mdns),
            });
        }
    }
    devices.sort_by(|left, right| left.ip.cmp(&right.ip));
}

pub fn apply_mdns_connection_names(
    rows: &mut HashMap<String, Connection>,
    inventory: &SharedMdnsInventory,
) {
    let guard = inventory
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if guard.is_empty() {
        return;
    }
    for conn in rows.values_mut() {
        if !conn.is_local {
            continue;
        }
        if conn.remote_host != "-"
            && !conn.remote_host.is_empty()
            && conn.remote_host != conn.remote_ip
        {
            continue;
        }
        if let Some(device) = guard.get(&conn.remote_ip)
            && !device.name.is_empty()
        {
            conn.remote_host = device.name.clone();
        }
    }
}

fn mdns_label(device: &MdnsDevice) -> String {
    let services = device
        .services
        .iter()
        .take(4)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if device.name.is_empty() {
        services
    } else if services.is_empty() {
        device.name.clone()
    } else {
        format!("{} · {}", device.name, services)
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_txt_property_is_recorded() {
        let properties = HashMap::from([("md".to_string(), "AppleTV3,2".to_string())]);
        let info = mdns_sd::ServiceInfo::new(
            "_device-info._tcp.local.",
            "Living Room",
            "appletv.local.",
            "192.168.1.60",
            7000,
            properties,
        )
        .expect("service info")
        .as_resolved_service();
        assert_eq!(model_name(&info), "AppleTV3,2");
        assert_eq!(friendly_service_name(&info), "Living Room");
        let inventory: SharedMdnsInventory = Arc::new(Mutex::new(HashMap::new()));
        record_service(&inventory, &info);
        let guard = inventory.lock().unwrap();
        assert_eq!(guard["192.168.1.60"].model, "AppleTV3,2");
    }

    #[test]
    fn full_inventory_evicts_oldest_device_incrementally() {
        let mut inventory = HashMap::new();
        inventory.insert(
            "192.168.1.10".into(),
            MdnsDevice {
                last_seen: 1,
                ..MdnsDevice::default()
            },
        );
        let now = now_unix();
        for index in 1..MAX_MDNS_DEVICES {
            inventory.insert(
                format!(
                    "10.{}.{}.{}",
                    (index / 65536) % 256,
                    (index / 256) % 256,
                    index % 256
                ),
                MdnsDevice {
                    last_seen: now,
                    ..MdnsDevice::default()
                },
            );
        }
        assert_eq!(inventory.len(), MAX_MDNS_DEVICES);
        evict_oldest_inventory_entry(&mut inventory);
        assert_eq!(inventory.len(), MAX_MDNS_DEVICES - 1);
        assert!(!inventory.contains_key("192.168.1.10"));
    }

    #[test]
    fn merge_adds_mdns_only_device() {
        let inventory: SharedMdnsInventory = Arc::new(Mutex::new(HashMap::new()));
        inventory.lock().unwrap().insert(
            "192.168.1.20".into(),
            MdnsDevice {
                name: "Living Room Speaker".into(),
                model: String::new(),
                services: ["airplay".to_string()].into_iter().collect(),
                last_seen: now_unix(),
            },
        );
        let mut devices = Vec::new();
        merge_lan_devices(&mut devices, &inventory);
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].interface, "mDNS");
        assert!(devices[0].hostname.contains("Living Room Speaker"));
    }
}
