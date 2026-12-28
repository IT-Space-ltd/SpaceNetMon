use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Connection {
    pub key: String,
    pub app: String,
    pub exe: String,
    pub pid: u32,
    pub proto: String,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub remote_host: String,
    pub state: String,
    pub is_local: bool,
    pub service: String,
    pub service_category: String,
}

impl Connection {
    pub fn endpoint_label(&self) -> String {
        if !self.remote_host.is_empty() && self.remote_host != "-" {
            self.remote_host.clone()
        } else if !self.state.is_empty() {
            self.state.clone()
        } else {
            "-".into()
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct NetworkInterfaceInfo {
    pub name: String,
    pub addresses: String,
    pub mac: String,
    pub mtu: u64,
    pub speed: String,
    pub rx_rate: f64,
    pub tx_rate: f64,
}

#[derive(Clone, Debug, Default)]
pub struct LanDeviceInfo {
    pub ip: String,
    pub mac: String,
    pub interface: String,
    pub state: String,
    pub hostname: String,
}

#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub rows: HashMap<String, Connection>,
    pub rx_rate: f64,
    pub tx_rate: f64,
    pub interfaces: Vec<NetworkInterfaceInfo>,
    pub lan_devices: Vec<LanDeviceInfo>,
    pub neighbor_entries: Vec<crate::network::NeighborEntry>,
    pub gateways: Vec<crate::network::GatewayInfo>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredTrafficSample {
    pub ts: i64,
    pub rx: f64,
    pub tx: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredHourlyTraffic {
    pub hour: i64,
    pub rx_bytes: f64,
    pub tx_bytes: f64,
    pub samples: i64,
    pub peak_rx: f64,
    pub peak_tx: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredConnectionActivity {
    pub first_seen: i64,
    pub last_seen: i64,
    pub conn: Connection,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredConnectionActivityGroup {
    pub app: String,
    pub remote_host: String,
    pub remote_ip: String,
    pub remote_port: u16,
    pub proto: String,
    pub service: String,
    pub connections: u64,
    pub last_seen: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StoredDeviceConnectionActivity {
    pub applications: Vec<StoredConnectionActivityGroup>,
    pub destinations: Vec<StoredConnectionActivityGroup>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HistoryExport {
    pub version: u32,
    pub exported_at: i64,
    pub traffic: Vec<StoredTrafficSample>,
    pub connections: Vec<StoredConnectionActivity>,
}

#[derive(Clone, Debug)]
pub struct Favorite {
    pub id: i64,
    pub kind: String,
    pub value: String,
    pub note: String,
}

#[derive(Clone, Debug)]
pub struct Event {
    pub ts: i64,
    pub kind: String,
    pub text: String,
}

#[derive(Clone, Debug)]
pub struct BlacklistEntry {
    pub id: i64,
    pub kind: String,
    pub value: String,
    pub source: String,
    pub enabled: bool,
    pub usage_count: i64,
    pub last_used: i64,
}
