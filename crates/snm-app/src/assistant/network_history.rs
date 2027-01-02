use super::network_device_detectors::newly_open_ports;
use super::settings::{AssistantSensitivity, learn_normal_enabled};
use super::thresholds::{
    APP_PORT_FIRST_USE_WINDOW_MS, APP_PORT_INACTIVITY_WINDOW_MS, scale_direct, scale_inverse,
};
use crate::db::{Db, analyze_tables_after_clear};
use crate::models::Connection;
use rusqlite::{
    Connection as SqliteConnection, OptionalExtension, Transaction, params, params_from_iter,
    types::Type,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub const NETWORK_HISTORY_FLUSH_INTERVAL_MS: i64 = 60_000;
pub const NETWORK_HISTORY_APP_RETENTION_MS: i64 = 90 * 24 * 60 * 60 * 1000;
pub const NETWORK_HISTORY_PORT_RETENTION_MS: i64 = 90 * 24 * 60 * 60 * 1000;
pub const NETWORK_HISTORY_DEVICE_RETENTION_MS: i64 = 180 * 24 * 60 * 60 * 1000;
pub const NETWORK_HISTORY_MAX_APPS: usize = 5_000;
pub const NETWORK_HISTORY_MAX_PORTS_PER_APP: usize = 50;
pub const NETWORK_HISTORY_MAX_COUNTRIES: usize = 300;
pub const NETWORK_HISTORY_MAX_DEVICES: usize = 500;
pub const NETWORK_HISTORY_SETTING_SINCE_MS: &str = "assistant_network_history_since_ms";
const MAX_ACTIVE_INGEST_CONNECTIONS: usize = 8192;
const MAX_PENDING_APPS: usize = 5_000;
const MAX_PENDING_PORTS: usize = 8_192;
const MAX_PENDING_COUNTRIES: usize = 300;
const MAX_PENDING_DEVICES: usize = 500;
const SQL_BATCH_KEYS: usize = 200;
const MAX_PORT_REUSE_OBSERVATIONS: usize = 8_192;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkHistoryApp {
    pub app_key: String,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
    pub days_seen: i64,
    pub exe_mtime_ms: Option<i64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkHistoryPort {
    pub app_key: String,
    pub proto: String,
    pub port: u16,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
    pub count: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkHistoryCountry {
    pub country: String,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkHistoryPortReuse {
    pub prior_last_seen_ms: i64,
    pub reused_first_seen_ms: i64,
}

pub type NetworkHistoryPortReuseMap = BTreeMap<(String, String, u16), NetworkHistoryPortReuse>;

type NetworkHistoryPortReuseUpdates =
    BTreeMap<(String, NetworkHistoryProtoKey, u16), Option<NetworkHistoryPortReuse>>;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkHistoryDevice {
    pub mac: String,
    pub first_ip: String,
    pub last_ip: String,
    pub last_ports: String,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
}

/// Bounded process-local observation of one currently active attributed
/// connection. `first_observed_ms` is monitor evidence only; it is not the
/// kernel socket creation time and must never be relabelled as one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkHistoryActiveConnection {
    pub connection_key: String,
    pub first_observed_ms: i64,
    pub app_key: String,
    pub exe_path: String,
    pub proto: String,
    pub remote_ip: String,
    pub remote_port: u16,
    pub country: String,
}

/// Runtime device-address/port transition observed between the previously
/// recorded Store B state and the current existing inventory refresh. The map
/// is process-local so a restart never reconstructs a transition from the
/// already-updated persisted state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkHistoryDeviceTransition {
    pub mac: String,
    pub previous_ip: String,
    pub current_ip: String,
    pub previous_ports: Vec<u16>,
    pub current_ports: Vec<u16>,
    pub observed_ms: i64,
}

pub type NetworkHistoryDeviceTransitionMap = BTreeMap<String, NetworkHistoryDeviceTransition>;

#[derive(Clone, Copy, Debug)]
pub struct FixedText<const N: usize> {
    bytes: [u8; N],
    len: u8,
}

impl<const N: usize> PartialEq for FixedText<N> {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl<const N: usize> Eq for FixedText<N> {}

impl<const N: usize> PartialOrd for FixedText<N> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(std::cmp::Ord::cmp(self, other))
    }
}

impl<const N: usize> Ord for FixedText<N> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.as_slice().cmp(other.as_slice())
    }
}

impl<const N: usize> std::hash::Hash for FixedText<N> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        std::hash::Hash::hash(self.as_slice(), state);
    }
}

impl<const N: usize> Default for FixedText<N> {
    fn default() -> Self {
        Self {
            bytes: [0; N],
            len: 0,
        }
    }
}

impl<const N: usize> FixedText<N> {
    fn push_char(&mut self, ch: char) -> bool {
        let mut encoded = [0_u8; 4];
        let encoded = ch.encode_utf8(&mut encoded).as_bytes();
        let end = self.len as usize + encoded.len();
        if end > N {
            return false;
        }
        self.bytes[self.len as usize..end].copy_from_slice(encoded);
        self.len = end as u8;
        true
    }

    fn assign_sanitized(&mut self, value: &str, ascii_uppercase: bool) {
        self.len = 0;
        for ch in value.trim().chars() {
            if ch.is_control() {
                continue;
            }
            let ch = if ch.is_ascii() {
                if ascii_uppercase {
                    ch.to_ascii_uppercase()
                } else {
                    ch.to_ascii_lowercase()
                }
            } else {
                ch
            };
            if !self.push_char(ch) {
                break;
            }
        }
    }

    pub fn assign_uppercase_limited(&mut self, value: &str) {
        self.assign_sanitized(value, true);
    }

    fn assign_lowercase_limited(&mut self, value: &str) {
        self.assign_sanitized(value, false);
    }

    fn assign_str(&mut self, value: &str) {
        self.len = 0;
        for ch in value.chars() {
            if !self.push_char(ch) {
                break;
            }
        }
    }

    fn assign_preserve_case_limited(&mut self, value: &str) {
        self.len = 0;
        for ch in value.trim().chars() {
            if ch.is_control() {
                continue;
            }
            if !self.push_char(ch) {
                break;
            }
        }
    }

    fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }

    fn as_str(&self) -> &str {
        std::str::from_utf8(self.as_slice()).unwrap_or("")
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }
}

pub(crate) type NetworkHistoryProtoKey = FixedText<16>;
pub(crate) type NetworkHistoryIpKey = FixedText<64>;
pub type NetworkHistoryCountryKey = FixedText<8>;

fn ip_key(value: &str) -> NetworkHistoryIpKey {
    let mut key = NetworkHistoryIpKey::default();
    key.assign_preserve_case_limited(value);
    key
}

fn proto_key(value: &str) -> NetworkHistoryProtoKey {
    let mut key = NetworkHistoryProtoKey::default();
    key.assign_lowercase_limited(value);
    if key.is_empty() {
        key.assign_str("unknown");
    }
    key
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkHistorySnapshot {
    pub history_since_ms: Option<i64>,
    pub apps: BTreeMap<String, NetworkHistoryApp>,
    pub ports: BTreeMap<(String, String, u16), NetworkHistoryPort>,
    pub countries: BTreeMap<String, NetworkHistoryCountry>,
    pub devices: BTreeMap<String, NetworkHistoryDevice>,
    pub port_reuse_observations: NetworkHistoryPortReuseMap,
    /// Runtime active-connection observations copied by the caller. They are
    /// not persisted rows and their timestamps are first-monitor-observation
    /// evidence, never the kernel socket creation time.
    pub active_connections: Vec<NetworkHistoryActiveConnection>,
    /// Runtime device transitions detected against Store B before its current
    /// state was updated. They are intentionally process-local and bounded by
    /// the device-history cap.
    pub device_transitions: NetworkHistoryDeviceTransitionMap,
}

impl NetworkHistorySnapshot {
    pub fn app(&self, app_key: &str) -> Option<&NetworkHistoryApp> {
        self.apps.get(app_key)
    }

    pub fn port(&self, app_key: &str, proto: &str, port: u16) -> Option<&NetworkHistoryPort> {
        self.ports
            .get(&(app_key.to_string(), proto.to_string(), port))
    }

    pub fn ports_for_app(&self, app_key: &str) -> impl Iterator<Item = &NetworkHistoryPort> {
        self.ports
            .values()
            .filter(move |row| row.app_key == app_key)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetworkHistoryClearStats {
    pub apps: usize,
    pub ports: usize,
    pub countries: usize,
    pub devices: usize,
}

#[derive(Clone, Debug, Default)]
struct PendingApp {
    first_seen_ms: i64,
    last_seen_ms: i64,
    days: BTreeSet<i64>,
    exe_path: String,
    ports: HashMap<(NetworkHistoryProtoKey, u16), PendingPort>,
}

#[derive(Clone, Copy, Debug, Default)]
struct PendingPort {
    first_seen_ms: i64,
    last_seen_ms: i64,
    latest_connection_start_ms: i64,
    count: u64,
}

#[derive(Clone, Copy, Debug, Default)]
struct PendingSeen {
    first_seen_ms: i64,
    last_seen_ms: i64,
}

#[derive(Clone, Debug, Default)]
struct PendingDevice {
    first_ip: String,
    last_ip: String,
    last_ports: String,
    first_seen_ms: i64,
    last_seen_ms: i64,
}

#[derive(Default)]
struct PendingNetworkHistory {
    apps: HashMap<String, PendingApp>,
    countries: HashMap<NetworkHistoryCountryKey, PendingSeen>,
    devices: BTreeMap<String, PendingDevice>,
    port_count: usize,
}

impl PendingNetworkHistory {
    fn empty(&self) -> bool {
        self.apps.is_empty()
            && self.port_count == 0
            && self.countries.is_empty()
            && self.devices.is_empty()
    }
}

#[derive(Clone, Debug)]
struct ActiveConnectionIngest {
    generation: u64,
    first_seen_ms: i64,
    app_key: String,
    exe_path: String,
    proto: NetworkHistoryProtoKey,
    remote_ip: NetworkHistoryIpKey,
    remote_port: u16,
    country: NetworkHistoryCountryKey,
}

pub struct AssistantNetworkHistoryIngestor {
    active_connections: HashMap<String, ActiveConnectionIngest>,
    generation: u64,
    pending: PendingNetworkHistory,
    port_reuse_observations: NetworkHistoryPortReuseMap,
    device_transitions: NetworkHistoryDeviceTransitionMap,
    last_flush_ms: Option<i64>,
}

impl Default for AssistantNetworkHistoryIngestor {
    fn default() -> Self {
        Self::new()
    }
}

impl AssistantNetworkHistoryIngestor {
    pub fn new() -> Self {
        Self {
            active_connections: HashMap::new(),
            generation: 0,
            pending: PendingNetworkHistory::default(),
            port_reuse_observations: NetworkHistoryPortReuseMap::new(),
            device_transitions: NetworkHistoryDeviceTransitionMap::new(),
            last_flush_ms: None,
        }
    }

    pub fn discard_pending(&mut self) {
        self.pending = PendingNetworkHistory::default();
        self.active_connections.clear();
        self.port_reuse_observations.clear();
        self.device_transitions.clear();
    }

    pub fn pending_empty(&self) -> bool {
        self.pending.empty()
    }

    pub fn port_reuse_observations(&self) -> &NetworkHistoryPortReuseMap {
        &self.port_reuse_observations
    }

    pub fn device_transitions(&self) -> &NetworkHistoryDeviceTransitionMap {
        &self.device_transitions
    }

    pub fn active_connections(&self) -> Vec<NetworkHistoryActiveConnection> {
        let mut rows = self
            .active_connections
            .iter()
            .map(|(connection_key, row)| NetworkHistoryActiveConnection {
                connection_key: connection_key.clone(),
                first_observed_ms: row.first_seen_ms,
                app_key: row.app_key.clone(),
                exe_path: row.exe_path.clone(),
                proto: row.proto.as_str().to_string(),
                remote_ip: row.remote_ip.as_str().to_string(),
                remote_port: row.remote_port,
                country: row.country.as_str().to_string(),
            })
            .collect::<Vec<_>>();
        rows.sort_by(|left, right| left.connection_key.cmp(&right.connection_key));
        rows
    }
}

fn sanitize_limited(value: &str, max_bytes: usize) -> String {
    let mut output = String::with_capacity(value.len().min(max_bytes));
    for ch in value.trim().chars() {
        if ch.is_control() {
            continue;
        }
        if output.len() + ch.len_utf8() > max_bytes {
            break;
        }
        output.push(ch);
    }
    output
}

fn sanitize_ip(value: &str) -> String {
    sanitize_limited(value, 64)
}

fn unix_day_ms(ts_ms: i64) -> i64 {
    ts_ms.div_euclid(86_400_000)
}

fn sql_u64(value: u64) -> i64 {
    value.min(i64::MAX as u64) as i64
}

fn first_ip(device: &crate::network::NetworkDevice) -> String {
    device
        .ipv4_addresses
        .first()
        .or_else(|| device.ipv6_addresses.first())
        .map(|value| sanitize_ip(value))
        .unwrap_or_default()
}

fn compact_ports(ports: &[u16]) -> String {
    let mut ports = ports.to_vec();
    ports.sort_unstable();
    ports.dedup();
    ports.truncate(64);
    let mut output = String::new();
    for (index, port) in ports.iter().enumerate() {
        if index > 0 {
            output.push(',');
        }
        output.push_str(&port.to_string());
        if output.len() > 255 {
            output.truncate(255);
            while output.ends_with(',')
                || output.chars().last().is_some_and(|ch| ch.is_ascii_digit())
            {
                output.pop();
            }
            break;
        }
    }
    output
}

pub fn executable_mtime_ms(exe_path: &str) -> Option<i64> {
    let exe_path = sanitize_limited(exe_path, 1024);
    if exe_path.is_empty() || !Path::new(&exe_path).is_absolute() {
        return None;
    }
    let metadata = std::fs::metadata(exe_path).ok()?;
    if !metadata.is_file() {
        return None;
    }
    let modified = metadata.modified().ok()?;
    let millis = match modified.duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_millis() as i128,
        Err(error) => -(error.duration().as_millis() as i128),
    };
    Some(millis.clamp(i64::MIN as i128, i64::MAX as i128) as i64)
}

fn normalized_app_key_for_insert(conn: &Connection) -> String {
    crate::scorecard::app_key(conn)
}

fn has_scorecard_destination(conn: &Connection) -> bool {
    crate::scorecard::has_destination_key(conn)
}

fn observe_active_connection(
    pending: &mut PendingNetworkHistory,
    active: &ActiveConnectionIngest,
    remote_port: u16,
    observed_ms: i64,
    is_new_connection: bool,
) -> bool {
    let port_key = (active.proto, remote_port);
    let app_exists = pending.apps.contains_key(active.app_key.as_str());
    let port_exists = pending
        .apps
        .get(active.app_key.as_str())
        .is_some_and(|app| app.ports.contains_key(&port_key));
    if !app_exists && pending.apps.len() >= MAX_PENDING_APPS {
        return false;
    }
    if !port_exists && pending.port_count >= MAX_PENDING_PORTS {
        return false;
    }

    if !app_exists {
        let mut row = PendingApp {
            first_seen_ms: active.first_seen_ms,
            last_seen_ms: observed_ms,
            exe_path: active.exe_path.clone(),
            ..PendingApp::default()
        };
        row.days.insert(unix_day_ms(observed_ms));
        pending.apps.insert(active.app_key.clone(), row);
    }
    let app = pending
        .apps
        .get_mut(active.app_key.as_str())
        .expect("pending app exists after bounded insert");
    app.first_seen_ms = if app.first_seen_ms == 0 {
        active.first_seen_ms
    } else {
        app.first_seen_ms.min(active.first_seen_ms)
    };
    app.last_seen_ms = app.last_seen_ms.max(observed_ms);
    app.days.insert(unix_day_ms(observed_ms));
    if app.exe_path.is_empty() {
        app.exe_path = active.exe_path.clone();
    }

    let mut inserted_port = false;
    if let Some(port) = app.ports.get_mut(&port_key) {
        port.first_seen_ms = port.first_seen_ms.min(active.first_seen_ms);
        port.last_seen_ms = port.last_seen_ms.max(observed_ms);
        if is_new_connection {
            port.latest_connection_start_ms =
                port.latest_connection_start_ms.max(active.first_seen_ms);
            port.count = port.count.saturating_add(1);
        }
    } else {
        app.ports.insert(
            port_key,
            PendingPort {
                first_seen_ms: active.first_seen_ms,
                last_seen_ms: observed_ms,
                latest_connection_start_ms: if is_new_connection {
                    active.first_seen_ms
                } else {
                    0
                },
                count: u64::from(is_new_connection),
            },
        );
        inserted_port = true;
    }
    if inserted_port {
        pending.port_count = pending.port_count.saturating_add(1);
    }

    if !active.country.is_empty() {
        let country_exists = pending.countries.contains_key(&active.country);
        if country_exists || pending.countries.len() < MAX_PENDING_COUNTRIES {
            if let Some(row) = pending.countries.get_mut(&active.country) {
                row.first_seen_ms = row.first_seen_ms.min(active.first_seen_ms);
                row.last_seen_ms = row.last_seen_ms.max(observed_ms);
            } else {
                pending.countries.insert(
                    active.country,
                    PendingSeen {
                        first_seen_ms: active.first_seen_ms,
                        last_seen_ms: observed_ms,
                    },
                );
            }
        }
    }
    true
}

pub fn observe_connections<FirstSeen, CountryLookup>(
    ingestor: &mut AssistantNetworkHistoryIngestor,
    connections: &[Connection],
    learn_enabled: bool,
    first_seen_unix: FirstSeen,
    mut country_lookup: CountryLookup,
    now_ms: i64,
) where
    FirstSeen: Fn(&str) -> Option<i64>,
    CountryLookup: FnMut(&str, &mut NetworkHistoryCountryKey),
{
    if !learn_enabled {
        ingestor.discard_pending();
        return;
    }
    ingestor.generation = ingestor.generation.wrapping_add(1);
    if ingestor.generation == 0 {
        ingestor.generation = 1;
        ingestor.active_connections.clear();
    }
    let generation = ingestor.generation;
    let active_connections = &mut ingestor.active_connections;
    let pending = &mut ingestor.pending;
    for conn in connections {
        if conn.key.is_empty() || conn.remote_port == 0 || conn.state.eq_ignore_ascii_case("LISTEN")
        {
            continue;
        }
        if let Some(active) = active_connections.get_mut(conn.key.as_str()) {
            active.generation = generation;
            let observed_ms = now_ms.max(active.first_seen_ms);
            observe_active_connection(pending, active, conn.remote_port, observed_ms, false);
            continue;
        }
        if active_connections.len() >= MAX_ACTIVE_INGEST_CONNECTIONS
            || !has_scorecard_destination(conn)
        {
            continue;
        }
        let app_key = normalized_app_key_for_insert(conn);
        if app_key.is_empty() {
            continue;
        }
        let first_seen_ms = first_seen_unix(&conn.key)
            .unwrap_or_else(|| now_ms.div_euclid(1000))
            .max(0)
            .saturating_mul(1000);
        let observed_ms = now_ms.max(first_seen_ms);
        let mut country = NetworkHistoryCountryKey::default();
        country_lookup(&conn.remote_ip, &mut country);
        let active = ActiveConnectionIngest {
            generation,
            first_seen_ms,
            app_key,
            exe_path: sanitize_limited(&conn.exe, 1024),
            proto: proto_key(&conn.proto),
            remote_ip: ip_key(&conn.remote_ip),
            remote_port: conn.remote_port,
            country,
        };
        active_connections.insert(conn.key.clone(), active);
        let recorded = {
            let active = active_connections
                .get_mut(conn.key.as_str())
                .expect("active connection exists after insert");
            observe_active_connection(pending, active, conn.remote_port, observed_ms, true)
        };
        if !recorded {
            active_connections.remove(conn.key.as_str());
        }
    }
    active_connections.retain(|_, active| active.generation == generation);
}

fn parse_compact_ports(value: &str) -> Vec<u16> {
    let mut ports = value
        .split(',')
        .filter_map(|port| port.parse::<u16>().ok())
        .collect::<Vec<_>>();
    ports.sort_unstable();
    ports.dedup();
    ports
}

fn same_device_address_text(left: &str, right: &str) -> bool {
    match (
        left.trim().parse::<std::net::IpAddr>(),
        right.trim().parse::<std::net::IpAddr>(),
    ) {
        (Ok(left), Ok(right)) => left == right,
        _ => left.trim() == right.trim(),
    }
}

fn load_device_transition_baselines(db: &Db) -> BTreeMap<String, (String, Vec<u16>)> {
    let result: rusqlite::Result<BTreeMap<String, (String, Vec<u16>)>> =
        db.with_connection(|conn| {
            let mut statement = conn.prepare(
                "SELECT mac,last_ip,last_ports FROM assistant_device_history ORDER BY mac LIMIT ?1",
            )?;
            let rows = statement.query_map(params![NETWORK_HISTORY_MAX_DEVICES as i64], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?;
            let mut baselines = BTreeMap::new();
            for row in rows {
                let (mac, ip, ports) = row?;
                baselines.insert(mac, (ip, parse_compact_ports(&ports)));
            }
            Ok(baselines)
        });
    result.unwrap_or_default()
}

fn observe_device_transition(
    ingestor: &mut AssistantNetworkHistoryIngestor,
    prior_state: Option<(String, Vec<u16>)>,
    mac: &str,
    ip: &str,
    current_ports: &[u16],
    now_ms: i64,
) {
    let mut clear_transition = false;
    if let Some(transition) = ingestor.device_transitions.get_mut(mac) {
        transition.current_ip = ip.to_string();
        transition.current_ports = current_ports.to_vec();
        transition.observed_ms = now_ms;
        clear_transition =
            same_device_address_text(&transition.previous_ip, &transition.current_ip)
                && newly_open_ports(&transition.previous_ports, &transition.current_ports)
                    .is_empty();
    } else if let Some((previous_ip, previous_ports)) = prior_state {
        let ip_changed = !same_device_address_text(&previous_ip, ip);
        let added_ports = newly_open_ports(&previous_ports, current_ports);
        if ip_changed || !added_ports.is_empty() {
            ingestor.device_transitions.insert(
                mac.to_string(),
                NetworkHistoryDeviceTransition {
                    mac: mac.to_string(),
                    previous_ip,
                    current_ip: ip.to_string(),
                    previous_ports,
                    current_ports: current_ports.to_vec(),
                    observed_ms: now_ms,
                },
            );
        }
    }
    if clear_transition {
        ingestor.device_transitions.remove(mac);
    }
}

pub fn observe_network_inventory(
    ingestor: &mut AssistantNetworkHistoryIngestor,
    db: &Db,
    inventory: &crate::network::NetworkInventory,
    now_ms: i64,
) {
    if !learn_normal_enabled(db) {
        ingestor.discard_pending();
        return;
    }
    let observed = inventory
        .observed_ids
        .iter()
        .map(String::as_str)
        .collect::<HashSet<_>>();
    let stored_baselines = load_device_transition_baselines(db);
    for device in &inventory.devices {
        if !observed.contains(device.id.as_str()) {
            continue;
        }
        let mac = crate::network::normalize_mac(&device.mac);
        if mac.is_empty() {
            continue;
        }
        if !ingestor.pending.devices.contains_key(&mac)
            && ingestor.pending.devices.len() >= MAX_PENDING_DEVICES
        {
            continue;
        }
        let ip = first_ip(device);
        let first_seen_ms = device.first_seen.max(0).saturating_mul(1000);
        let last_seen_ms = now_ms.max(device.last_seen.max(0).saturating_mul(1000));
        let mut current_ports = device.open_ports.clone();
        current_ports.sort_unstable();
        current_ports.dedup();
        current_ports.truncate(64);
        let ports = compact_ports(&current_ports);
        let prior_state = ingestor
            .pending
            .devices
            .get(&mac)
            .map(|row| (row.last_ip.clone(), parse_compact_ports(&row.last_ports)))
            .or_else(|| stored_baselines.get(&mac).cloned());
        observe_device_transition(ingestor, prior_state, &mac, &ip, &current_ports, now_ms);
        let row = ingestor
            .pending
            .devices
            .entry(mac)
            .or_insert_with(|| PendingDevice {
                first_ip: ip.clone(),
                last_ip: ip.clone(),
                last_ports: ports.clone(),
                first_seen_ms,
                last_seen_ms,
            });
        if row.first_ip.is_empty() {
            row.first_ip = ip.clone();
        }
        row.last_ip = ip;
        row.last_ports = ports;
        row.first_seen_ms = if row.first_seen_ms == 0 {
            first_seen_ms
        } else {
            row.first_seen_ms.min(first_seen_ms)
        };
        row.last_seen_ms = row.last_seen_ms.max(last_seen_ms);
    }
}

fn load_existing_apps(
    conn: &SqliteConnection,
    app_keys: &[&String],
) -> rusqlite::Result<HashMap<String, (i64, i64, i64)>> {
    let mut rows = HashMap::new();
    for chunk in app_keys.chunks(SQL_BATCH_KEYS) {
        if chunk.is_empty() {
            continue;
        }
        let placeholders = vec!["?"; chunk.len()].join(",");
        let sql = format!(
            "SELECT app_key,first_seen_ms,last_seen_ms,days_seen FROM assistant_app_seen WHERE app_key IN ({placeholders})"
        );
        let mut statement = conn.prepare(&sql)?;
        let iter = statement.query_map(
            params_from_iter(chunk.iter().map(|key| key.as_str())),
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    (row.get(1)?, row.get(2)?, row.get::<_, i64>(3)?.max(0)),
                ))
            },
        )?;
        for row in iter {
            let (key, values) = row?;
            rows.insert(key, values);
        }
    }
    Ok(rows)
}

fn load_existing_port_last_seen(
    conn: &SqliteConnection,
    pending: &PendingNetworkHistory,
) -> rusqlite::Result<HashMap<(String, NetworkHistoryProtoKey, u16), i64>> {
    let mut port_keys = Vec::new();
    for (app_key, app) in &pending.apps {
        for (proto, port) in app.ports.keys() {
            port_keys.push((app_key.clone(), *proto, *port));
        }
    }
    let mut rows = HashMap::new();
    for chunk in port_keys.chunks(SQL_BATCH_KEYS / 3) {
        if chunk.is_empty() {
            continue;
        }
        let conditions = chunk
            .iter()
            .map(|_| "(app_key=? AND proto=? AND port=?)")
            .collect::<Vec<_>>()
            .join(" OR ");
        let sql = format!(
            "SELECT app_key,proto,port,last_seen_ms FROM assistant_app_port WHERE {conditions}"
        );
        let mut params: Vec<rusqlite::types::Value> = Vec::new();
        for (app_key, proto, port) in chunk {
            params.push(rusqlite::types::Value::Text(app_key.clone()));
            params.push(rusqlite::types::Value::Text(proto.as_str().to_string()));
            params.push(rusqlite::types::Value::Integer(i64::from(*port)));
        }
        let mut statement = conn.prepare(&sql)?;
        let iter = statement.query_map(params_from_iter(params), |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)? as u16,
                row.get::<_, i64>(3)?,
            ))
        })?;
        for row in iter {
            let (app_key, proto, port, last_seen_ms) = row?;
            let mut proto_key = NetworkHistoryProtoKey::default();
            proto_key.assign_str(&proto);
            rows.insert((app_key, proto_key, port), last_seen_ms);
        }
    }
    Ok(rows)
}

pub fn flush_if_due(ingestor: &mut AssistantNetworkHistoryIngestor, db: &Db, now_ms: i64) {
    let due = ingestor
        .last_flush_ms
        .is_none_or(|last| now_ms.saturating_sub(last) >= NETWORK_HISTORY_FLUSH_INTERVAL_MS);
    if due {
        let _ = flush_now(ingestor, db, now_ms);
    }
}

pub fn flush_on_exit(ingestor: &mut AssistantNetworkHistoryIngestor, db: &Db, now_ms: i64) {
    let _ = flush_now(ingestor, db, now_ms);
}

fn apply_port_reuse_updates(
    observations: &mut NetworkHistoryPortReuseMap,
    updates: NetworkHistoryPortReuseUpdates,
    now_ms: i64,
) {
    let max_observation_age_ms =
        scale_inverse(APP_PORT_FIRST_USE_WINDOW_MS, AssistantSensitivity::High);
    observations.retain(|_, reuse| {
        now_ms.saturating_sub(reuse.reused_first_seen_ms) <= max_observation_age_ms
    });
    for ((app_key, proto, port), update) in updates {
        let key = (app_key, proto.as_str().to_string(), port);
        match update {
            Some(reuse) => {
                if !observations.contains_key(&key)
                    && observations.len() >= MAX_PORT_REUSE_OBSERVATIONS
                {
                    let oldest = observations
                        .iter()
                        .min_by(|(left_key, left), (right_key, right)| {
                            left.reused_first_seen_ms
                                .cmp(&right.reused_first_seen_ms)
                                .then_with(|| left_key.cmp(right_key))
                        })
                        .map(|(key, _)| key.clone());
                    if let Some(oldest) = oldest {
                        observations.remove(&oldest);
                    }
                }
                observations.insert(key, reuse);
            }
            None => {
                observations.remove(&key);
            }
        }
    }
}

pub fn flush_now(
    ingestor: &mut AssistantNetworkHistoryIngestor,
    db: &Db,
    now_ms: i64,
) -> rusqlite::Result<usize> {
    ingestor.last_flush_ms = Some(now_ms);
    if ingestor.pending.empty() {
        return Ok(0);
    }
    if !learn_normal_enabled(db) {
        ingestor.discard_pending();
        return Ok(0);
    }
    let pending = std::mem::take(&mut ingestor.pending);
    let app_keys = pending.apps.keys().collect::<Vec<_>>();
    let existing_apps = db.with_connection(|conn| load_existing_apps(conn, &app_keys))?;
    let existing_ports = db.with_connection(|conn| load_existing_port_last_seen(conn, &pending))?;
    let mut new_exe_mtimes = HashMap::new();
    for (app_key, row) in &pending.apps {
        if !existing_apps.contains_key(app_key) {
            new_exe_mtimes.insert(app_key.clone(), executable_mtime_ms(&row.exe_path));
        }
    }
    let reuse_window_ms = scale_direct(APP_PORT_INACTIVITY_WINDOW_MS, AssistantSensitivity::High);
    let result = db.with_connection(|conn| {
        flush_transaction(
            conn,
            &pending,
            &existing_apps,
            &existing_ports,
            &new_exe_mtimes,
            now_ms,
            reuse_window_ms,
        )
    });
    match result {
        Ok((written, reuse_updates)) => {
            apply_port_reuse_updates(&mut ingestor.port_reuse_observations, reuse_updates, now_ms);
            Ok(written)
        }
        Err(error) => {
            ingestor.pending = pending;
            Err(error)
        }
    }
}

fn flush_transaction(
    conn: &mut SqliteConnection,
    pending: &PendingNetworkHistory,
    existing_apps: &HashMap<String, (i64, i64, i64)>,
    existing_ports: &HashMap<(String, NetworkHistoryProtoKey, u16), i64>,
    new_exe_mtimes: &HashMap<String, Option<i64>>,
    now_ms: i64,
    reuse_window_ms: i64,
) -> rusqlite::Result<(usize, NetworkHistoryPortReuseUpdates)> {
    let tx = conn.transaction()?;
    let mut written = 0_usize;
    let mut reuse_updates = NetworkHistoryPortReuseUpdates::new();
    for (app_key, values) in &pending.apps {
        let pending_days = values.days.len().min(i64::MAX as usize) as i64;
        let (first_seen, last_seen, days_seen) = if let Some((
            existing_first,
            existing_last,
            existing_days,
        )) = existing_apps.get(app_key)
        {
            let existing_day = unix_day_ms(*existing_last);
            let new_days = values
                .days
                .iter()
                .filter(|day| **day != existing_day)
                .count()
                .min(i64::MAX as usize) as i64;
            (
                (*existing_first).min(values.first_seen_ms),
                (*existing_last).max(values.last_seen_ms),
                existing_days.saturating_add(new_days).max(1),
            )
        } else {
            (
                values.first_seen_ms,
                values.last_seen_ms,
                pending_days.max(1),
            )
        };
        tx.execute(
            "INSERT INTO assistant_app_seen (app_key,first_seen_ms,last_seen_ms,days_seen,exe_mtime_ms)
             VALUES (?1,?2,?3,?4,?5)
             ON CONFLICT(app_key) DO UPDATE SET
               first_seen_ms=excluded.first_seen_ms,
               last_seen_ms=excluded.last_seen_ms,
               days_seen=excluded.days_seen",
            params![
                app_key,
                first_seen,
                last_seen,
                days_seen,
                new_exe_mtimes.get(app_key).copied().flatten(),
            ],
        )?;
        written += 1;
    }
    for (app_key, app) in &pending.apps {
        for ((proto, port), values) in &app.ports {
            let key = (app_key.clone(), *proto, *port);
            if let Some(prior_last_seen_ms) = existing_ports.get(&key) {
                let gap = values
                    .latest_connection_start_ms
                    .saturating_sub(*prior_last_seen_ms);
                if gap >= reuse_window_ms.max(0) {
                    reuse_updates.insert(
                        key.clone(),
                        Some(NetworkHistoryPortReuse {
                            prior_last_seen_ms: *prior_last_seen_ms,
                            reused_first_seen_ms: values.latest_connection_start_ms,
                        }),
                    );
                }
            }
            tx.execute(
                "INSERT INTO assistant_app_port (app_key,proto,port,first_seen_ms,last_seen_ms,count)
                 VALUES (?1,?2,?3,?4,?5,?6)
                 ON CONFLICT(app_key,proto,port) DO UPDATE SET
                   first_seen_ms=min(assistant_app_port.first_seen_ms,excluded.first_seen_ms),
                   last_seen_ms=max(assistant_app_port.last_seen_ms,excluded.last_seen_ms),
                   count=assistant_app_port.count+excluded.count",
                params![
                    app_key,
                    proto.as_str(),
                    i64::from(*port),
                    values.first_seen_ms,
                    values.last_seen_ms,
                    sql_u64(values.count),
                ],
            )?;
            written += 1;
        }
    }
    for (country, values) in &pending.countries {
        tx.execute(
            "INSERT INTO assistant_country_seen (country,first_seen_ms,last_seen_ms)
             VALUES (?1,?2,?3)
             ON CONFLICT(country) DO UPDATE SET
               first_seen_ms=min(assistant_country_seen.first_seen_ms,excluded.first_seen_ms),
               last_seen_ms=max(assistant_country_seen.last_seen_ms,excluded.last_seen_ms)",
            params![country.as_str(), values.first_seen_ms, values.last_seen_ms],
        )?;
        written += 1;
    }
    for (mac, values) in &pending.devices {
        tx.execute(
            "INSERT INTO assistant_device_history (mac,first_ip,last_ip,last_ports,first_seen_ms,last_seen_ms)
             VALUES (?1,?2,?3,?4,?5,?6)
             ON CONFLICT(mac) DO UPDATE SET
               first_ip=CASE WHEN assistant_device_history.first_ip='' THEN excluded.first_ip ELSE assistant_device_history.first_ip END,
               last_ip=excluded.last_ip,
               last_ports=excluded.last_ports,
               first_seen_ms=min(assistant_device_history.first_seen_ms,excluded.first_seen_ms),
               last_seen_ms=max(assistant_device_history.last_seen_ms,excluded.last_seen_ms)",
            params![
                mac,
                values.first_ip,
                values.last_ip,
                values.last_ports,
                values.first_seen_ms,
                values.last_seen_ms,
            ],
        )?;
        written += 1;
    }
    tx.execute(
        "INSERT OR IGNORE INTO settings (key,value) VALUES (?1,?2)",
        params![NETWORK_HISTORY_SETTING_SINCE_MS, now_ms.to_string()],
    )?;
    prune_network_history_retention(&tx, now_ms)?;
    prune_network_history_caps(&tx)?;
    tx.commit()?;
    Ok((written, reuse_updates))
}

pub(crate) fn prune_network_history_retention(
    tx: &Transaction<'_>,
    now_ms: i64,
) -> rusqlite::Result<usize> {
    let mut deleted = tx.execute(
        "DELETE FROM assistant_app_seen WHERE last_seen_ms < ?1",
        params![now_ms.saturating_sub(NETWORK_HISTORY_APP_RETENTION_MS)],
    )?;
    deleted += tx.execute(
        "DELETE FROM assistant_app_port WHERE last_seen_ms < ?1",
        params![now_ms.saturating_sub(NETWORK_HISTORY_PORT_RETENTION_MS)],
    )?;
    deleted += tx.execute(
        "DELETE FROM assistant_app_port WHERE app_key NOT IN (SELECT app_key FROM assistant_app_seen)",
        [],
    )?;
    deleted += tx.execute(
        "DELETE FROM assistant_device_history WHERE last_seen_ms < ?1",
        params![now_ms.saturating_sub(NETWORK_HISTORY_DEVICE_RETENTION_MS)],
    )?;
    Ok(deleted)
}

pub(crate) fn prune_network_history_caps(tx: &Transaction<'_>) -> rusqlite::Result<usize> {
    let mut deleted = tx.execute(
        "DELETE FROM assistant_app_seen WHERE app_key IN (
           SELECT app_key FROM assistant_app_seen
           ORDER BY last_seen_ms DESC, app_key ASC LIMIT -1 OFFSET ?1
         )",
        params![NETWORK_HISTORY_MAX_APPS as i64],
    )?;
    deleted += tx.execute(
        "DELETE FROM assistant_app_port WHERE app_key NOT IN (SELECT app_key FROM assistant_app_seen)",
        [],
    )?;
    deleted += tx.execute(
        "DELETE FROM assistant_app_port WHERE rowid IN (
           SELECT rowid FROM (
             SELECT rowid,
               ROW_NUMBER() OVER (
                 PARTITION BY app_key ORDER BY last_seen_ms DESC, first_seen_ms DESC, proto ASC, port ASC
               ) AS port_rank
             FROM assistant_app_port
           ) WHERE port_rank > ?1
         )",
        params![NETWORK_HISTORY_MAX_PORTS_PER_APP as i64],
    )?;
    deleted += tx.execute(
        "DELETE FROM assistant_country_seen WHERE country IN (
           SELECT country FROM assistant_country_seen
           ORDER BY last_seen_ms DESC, country ASC LIMIT -1 OFFSET ?1
         )",
        params![NETWORK_HISTORY_MAX_COUNTRIES as i64],
    )?;
    deleted += tx.execute(
        "DELETE FROM assistant_device_history WHERE mac IN (
           SELECT mac FROM assistant_device_history
           ORDER BY last_seen_ms DESC, mac ASC LIMIT -1 OFFSET ?1
         )",
        params![NETWORK_HISTORY_MAX_DEVICES as i64],
    )?;
    Ok(deleted)
}

pub(crate) fn clear_network_history_transaction(
    tx: &Transaction<'_>,
) -> rusqlite::Result<NetworkHistoryClearStats> {
    let stats = NetworkHistoryClearStats {
        ports: tx.execute("DELETE FROM assistant_app_port", [])?,
        countries: tx.execute("DELETE FROM assistant_country_seen", [])?,
        devices: tx.execute("DELETE FROM assistant_device_history", [])?,
        apps: tx.execute("DELETE FROM assistant_app_seen", [])?,
    };
    tx.execute(
        "DELETE FROM settings WHERE key=?1",
        params![NETWORK_HISTORY_SETTING_SINCE_MS],
    )?;
    analyze_tables_after_clear(
        tx,
        &[
            "assistant_app_seen",
            "assistant_app_port",
            "assistant_country_seen",
            "assistant_device_history",
        ],
    )?;
    Ok(stats)
}

fn invalid_column(column: usize, value: &str) -> rusqlite::Error {
    rusqlite::Error::InvalidColumnType(column, value.to_owned(), Type::Text)
}

fn history_since_conn(conn: &SqliteConnection) -> rusqlite::Result<Option<i64>> {
    conn.query_row(
        "SELECT value FROM settings WHERE key=?1",
        params![NETWORK_HISTORY_SETTING_SINCE_MS],
        |row| row.get::<_, String>(0),
    )
    .optional()
    .map(|value| value.and_then(|value| value.parse::<i64>().ok()))
}

pub fn network_history_snapshot_for_apps(
    db: &Db,
    app_keys: &BTreeSet<String>,
) -> rusqlite::Result<NetworkHistorySnapshot> {
    db.with_connection(|conn| {
        let mut snapshot = NetworkHistorySnapshot {
            history_since_ms: history_since_conn(conn)?,
            ..NetworkHistorySnapshot::default()
        };
        let keys = app_keys.iter().collect::<Vec<_>>();
        for chunk in keys.chunks(SQL_BATCH_KEYS) {
            if chunk.is_empty() {
                continue;
            }
            let placeholders = vec!["?"; chunk.len()].join(",");
            let app_sql = format!(
                "SELECT app_key,first_seen_ms,last_seen_ms,days_seen,exe_mtime_ms FROM assistant_app_seen WHERE app_key IN ({placeholders})"
            );
            let mut statement = conn.prepare(&app_sql)?;
            let rows = statement.query_map(
                params_from_iter(chunk.iter().map(|key| key.as_str())),
                |row| {
                    Ok(NetworkHistoryApp {
                        app_key: row.get(0)?,
                        first_seen_ms: row.get(1)?,
                        last_seen_ms: row.get(2)?,
                        days_seen: row.get::<_, i64>(3)?.max(0),
                        exe_mtime_ms: row.get(4)?,
                    })
                },
            )?;
            for row in rows {
                let row = row?;
                snapshot.apps.insert(row.app_key.clone(), row);
            }

            let port_sql = format!(
                "SELECT app_key,proto,port,first_seen_ms,last_seen_ms,count FROM assistant_app_port WHERE app_key IN ({placeholders})"
            );
            let mut statement = conn.prepare(&port_sql)?;
            let rows = statement.query_map(
                params_from_iter(chunk.iter().map(|key| key.as_str())),
                |row| {
                    let app_key = row.get::<_, String>(0)?;
                    let proto = row.get::<_, String>(1)?;
                    let port_value = row.get::<_, i64>(2)?;
                    let port = u16::try_from(port_value)
                        .map_err(|_| invalid_column(2, &port_value.to_string()))?;
                    Ok(NetworkHistoryPort {
                        app_key,
                        proto,
                        port,
                        first_seen_ms: row.get(3)?,
                        last_seen_ms: row.get(4)?,
                        count: row.get::<_, i64>(5)?.max(0) as u64,
                    })
                },
            )?;
            for row in rows {
                let row = row?;
                snapshot.ports.insert(
                    (row.app_key.clone(), row.proto.clone(), row.port),
                    row,
                );
            }
        }
        let mut statement = conn.prepare(
            "SELECT country,first_seen_ms,last_seen_ms FROM assistant_country_seen ORDER BY country LIMIT ?1",
        )?;
        let rows = statement.query_map(params![NETWORK_HISTORY_MAX_COUNTRIES as i64], |row| {
            Ok(NetworkHistoryCountry {
                country: row.get(0)?,
                first_seen_ms: row.get(1)?,
                last_seen_ms: row.get(2)?,
            })
        })?;
        for row in rows {
            let row = row?;
            snapshot.countries.insert(row.country.clone(), row);
        }
        let mut statement = conn.prepare(
            "SELECT mac,first_ip,last_ip,last_ports,first_seen_ms,last_seen_ms FROM assistant_device_history ORDER BY mac LIMIT ?1",
        )?;
        let rows = statement.query_map(params![NETWORK_HISTORY_MAX_DEVICES as i64], |row| {
            Ok(NetworkHistoryDevice {
                mac: row.get(0)?,
                first_ip: row.get(1)?,
                last_ip: row.get(2)?,
                last_ports: row.get(3)?,
                first_seen_ms: row.get(4)?,
                last_seen_ms: row.get(5)?,
            })
        })?;
        for row in rows {
            let row = row?;
            snapshot.devices.insert(row.mac.clone(), row);
        }
        Ok(snapshot)
    })
}

pub fn network_history_table_counts(
    conn: &SqliteConnection,
) -> rusqlite::Result<(usize, usize, usize, usize)> {
    let count = |sql: &str| {
        conn.query_row(sql, [], |row| row.get::<_, i64>(0))
            .map(|count| count.max(0) as usize)
    };
    Ok((
        count("SELECT COUNT(*) FROM assistant_app_seen")?,
        count("SELECT COUNT(*) FROM assistant_app_port")?,
        count("SELECT COUNT(*) FROM assistant_country_seen")?,
        count("SELECT COUNT(*) FROM assistant_device_history")?,
    ))
}

pub fn network_history_logical_size_bytes_conn(conn: &SqliteConnection) -> rusqlite::Result<i64> {
    conn.query_row(
        "SELECT
          COALESCE((SELECT SUM(LENGTH(CAST(app_key AS BLOB))+24+(CASE WHEN exe_mtime_ms IS NULL THEN 0 ELSE 8 END)) FROM assistant_app_seen),0) +
          COALESCE((SELECT SUM(LENGTH(CAST(app_key AS BLOB))+LENGTH(CAST(proto AS BLOB))+40) FROM assistant_app_port),0) +
          COALESCE((SELECT SUM(LENGTH(CAST(country AS BLOB))+16) FROM assistant_country_seen),0) +
          COALESCE((SELECT SUM(LENGTH(CAST(mac AS BLOB))+LENGTH(CAST(first_ip AS BLOB))+LENGTH(CAST(last_ip AS BLOB))+LENGTH(CAST(last_ports AS BLOB))+16) FROM assistant_device_history),0)",
        [],
        |row| row.get(0),
    )
}

fn delete_app_size_excess(tx: &Transaction<'_>, bytes_to_free: i64) -> rusqlite::Result<usize> {
    let apps = tx.execute(
        "WITH ordered AS (
           SELECT app_key,row_bytes,
             SUM(row_bytes) OVER (ORDER BY last_seen_ms ASC, app_key ASC ROWS UNBOUNDED PRECEDING) AS cumulative_bytes
           FROM (
             SELECT app_key,last_seen_ms,
               LENGTH(CAST(app_key AS BLOB))+24+(CASE WHEN exe_mtime_ms IS NULL THEN 0 ELSE 8 END) AS row_bytes
             FROM assistant_app_seen
           )
         )
         DELETE FROM assistant_app_seen WHERE app_key IN (
           SELECT app_key FROM ordered WHERE cumulative_bytes-row_bytes < ?1
         )",
        params![bytes_to_free],
    )?;
    if apps == 0 {
        return Ok(0);
    }
    let orphan_ports = tx.execute(
        "DELETE FROM assistant_app_port WHERE app_key NOT IN (SELECT app_key FROM assistant_app_seen)",
        [],
    )?;
    Ok(apps + orphan_ports)
}

fn delete_port_size_excess(tx: &Transaction<'_>, bytes_to_free: i64) -> rusqlite::Result<usize> {
    tx.execute(
        "WITH ordered AS (
           SELECT rowid,row_bytes,
             SUM(row_bytes) OVER (ORDER BY last_seen_ms ASC, rowid ASC ROWS UNBOUNDED PRECEDING) AS cumulative_bytes
           FROM (
             SELECT rowid,last_seen_ms,
               LENGTH(CAST(app_key AS BLOB))+LENGTH(CAST(proto AS BLOB))+40 AS row_bytes
             FROM assistant_app_port
           )
         )
         DELETE FROM assistant_app_port WHERE rowid IN (
           SELECT rowid FROM ordered WHERE cumulative_bytes-row_bytes < ?1
         )",
        params![bytes_to_free],
    )
}

fn delete_device_size_excess(tx: &Transaction<'_>, bytes_to_free: i64) -> rusqlite::Result<usize> {
    tx.execute(
        "WITH ordered AS (
           SELECT mac,row_bytes,
             SUM(row_bytes) OVER (ORDER BY last_seen_ms ASC, mac ASC ROWS UNBOUNDED PRECEDING) AS cumulative_bytes
           FROM (
             SELECT mac,last_seen_ms,
               LENGTH(CAST(mac AS BLOB))+LENGTH(CAST(first_ip AS BLOB))+LENGTH(CAST(last_ip AS BLOB))+LENGTH(CAST(last_ports AS BLOB))+16 AS row_bytes
             FROM assistant_device_history
           )
         )
         DELETE FROM assistant_device_history WHERE mac IN (
           SELECT mac FROM ordered WHERE cumulative_bytes-row_bytes < ?1
         )",
        params![bytes_to_free],
    )
}

fn delete_country_size_excess(tx: &Transaction<'_>, bytes_to_free: i64) -> rusqlite::Result<usize> {
    tx.execute(
        "WITH ordered AS (
           SELECT country,row_bytes,
             SUM(row_bytes) OVER (ORDER BY last_seen_ms ASC, country ASC ROWS UNBOUNDED PRECEDING) AS cumulative_bytes
           FROM (
             SELECT country,last_seen_ms,
               LENGTH(CAST(country AS BLOB))+16 AS row_bytes
             FROM assistant_country_seen
           )
         )
         DELETE FROM assistant_country_seen WHERE country IN (
           SELECT country FROM ordered WHERE cumulative_bytes-row_bytes < ?1
         )",
        params![bytes_to_free],
    )
}

pub(crate) fn delete_network_history_size_excess(
    tx: &Transaction<'_>,
    bytes_to_free: i64,
) -> rusqlite::Result<usize> {
    let apps = delete_app_size_excess(tx, bytes_to_free)?;
    if apps > 0 {
        return Ok(apps);
    }
    let ports = delete_port_size_excess(tx, bytes_to_free)?;
    if ports > 0 {
        return Ok(ports);
    }
    let devices = delete_device_size_excess(tx, bytes_to_free)?;
    if devices > 0 {
        return Ok(devices);
    }
    delete_country_size_excess(tx, bytes_to_free)
}

pub fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64
}

#[cfg(test)]
#[path = "../../../../tests/unit/snm-app/assistant/network_history.rs"]
pub(crate) mod tests;
