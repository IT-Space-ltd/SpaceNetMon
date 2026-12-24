use crate::db::Db;
use crate::models::{Connection, LanDeviceInfo, NetworkInterfaceInfo, Snapshot};
use crossbeam_channel::{Sender, bounded};
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "windows"
))]
use netstat2::{AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, TcpState, get_sockets_info};
use snm_core::cache::LruCache;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use sysinfo::{Networks, Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

const DNS_MEMORY_ENTRIES: usize = 2000;
const DNS_PENDING_ENTRIES: usize = 512;
const DNS_PENDING_RETRY: Duration = Duration::from_secs(60);

#[derive(Clone)]
struct DnsMemoryEntry {
    host: String,
    positive: bool,
    at: Instant,
}

fn dns_entry_fresh(host: &str, ts: i64, now_ts: i64) -> bool {
    let positive = !host.is_empty();
    let ttl = if positive { 24 * 60 * 60 } else { 10 * 60 };
    now_ts.saturating_sub(ts) < ttl
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn reverse_lookup_validated(ip: &IpAddr) -> Option<String> {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return None;
    }
    let reverse = dns_lookup::lookup_addr(ip)
        .ok()?
        .trim_end_matches('.')
        .to_lowercase();
    if reverse.is_empty() || reverse == ip.to_string() {
        return None;
    }
    let confirmed = dns_lookup::lookup_host(&reverse)
        .map(|addresses| addresses.into_iter().any(|address| address == *ip))
        .unwrap_or(false);
    confirmed.then_some(reverse)
}

#[derive(Clone, Debug, Default)]
pub struct ProcessNormalizationConfig {
    pub aliases: Vec<(String, String)>,
    pub runtime_processes: HashSet<String>,
    pub helper_processes: HashSet<String>,
}

impl ProcessNormalizationConfig {
    pub fn load(db: &Db) -> Self {
        Self {
            aliases: parse_alias_rules(&db.get_setting("process_alias_rules", "")),
            runtime_processes: parse_process_list(&db.get_setting("runtime_processes", "")),
            helper_processes: parse_process_list(&db.get_setting("helper_processes", "")),
        }
    }
}

fn parse_process_list(text: &str) -> HashSet<String> {
    text.split([',', ';', '\n'])
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(|item| item.trim_end_matches(".exe").to_lowercase())
        .collect()
}

fn parse_alias_rules(text: &str) -> Vec<(String, String)> {
    text.split([',', ';', '\n'])
        .filter_map(|rule| {
            let (pattern, replacement) = rule.split_once('=')?;
            let pattern = pattern.trim().trim_end_matches(".exe").to_lowercase();
            let replacement = replacement.trim();
            (!pattern.is_empty() && !replacement.is_empty())
                .then(|| (pattern, replacement.to_string()))
        })
        .collect()
}

fn wildcard_match(pattern: &str, value: &str) -> bool {
    let value = value.to_lowercase();
    if pattern == "*" {
        return true;
    }
    if !pattern.contains('*') {
        return pattern == value;
    }
    let mut remainder = value.as_str();
    let parts = pattern.split('*').collect::<Vec<_>>();
    for (index, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if index == 0 && !pattern.starts_with('*') {
            if !remainder.starts_with(part) {
                return false;
            }
            remainder = &remainder[part.len()..];
            continue;
        }
        let Some(found) = remainder.find(part) else {
            return false;
        };
        remainder = &remainder[found + part.len()..];
    }
    if let Some(last) = parts.last()
        && !last.is_empty()
        && !pattern.ends_with('*')
        && !value.ends_with(last)
    {
        return false;
    }
    true
}

fn apply_alias_rules(name: &mut String, exe: &str, config: &ProcessNormalizationConfig) {
    let exe_stem = Path::new(exe)
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or_default()
        .trim_end_matches(".exe")
        .to_lowercase();
    let exe_path = exe.to_lowercase();
    let current = name.to_lowercase();
    for (pattern, replacement) in &config.aliases {
        if wildcard_match(pattern, &current)
            || wildcard_match(pattern, &exe_stem)
            || wildcard_match(pattern, &exe_path)
        {
            *name = replacement.clone();
            return;
        }
    }
}

struct SocketTableRow {
    pid: u32,
    associated_pids: Vec<u32>,
    proto: String,
    local_ip: String,
    local_port: u16,
    remote_ip: String,
    remote_port: u16,
    state: String,
    listen: bool,
}

#[derive(Default)]
struct CollectorPhaseProfile {
    process_config_us: u64,
    socket_enum_us: u64,
    process_enum_us: u64,
    row_loop_us: u64,
    process_resolution_us: u64,
    dns_host_us: u64,
    service_lookup_us: u64,
    network_interfaces_us: u64,
    lan_refresh_us: u64,
    snapshot_build_us: u64,
    total_us: u64,
    input_sockets: usize,
    emitted_rows: usize,
    full_process_refresh: bool,
    lan_refreshed: bool,
}

impl CollectorPhaseProfile {
    fn row_other_us(&self) -> u64 {
        self.row_loop_us
            .saturating_sub(self.process_resolution_us)
            .saturating_sub(self.dns_host_us)
            .saturating_sub(self.service_lookup_us)
    }

    fn log(&self, visibility: &str) {
        eprintln!(
            "profile ts_unix_ms={} subject=collector visibility={visibility} total_us={} process_config_us={} socket_enum_us={} process_enum_us={} process_refresh_mode={} row_loop_us={} process_resolution_us={} dns_host_us={} service_lookup_us={} row_other_us={} network_interfaces_us={} lan_refresh_us={} snapshot_build_us={} input_sockets={} emitted_rows={} lan_refreshed={}",
            crate::profile::unix_millis(),
            self.total_us,
            self.process_config_us,
            self.socket_enum_us,
            self.process_enum_us,
            if self.full_process_refresh {
                "full"
            } else {
                "socket-owners"
            },
            self.row_loop_us,
            self.process_resolution_us,
            self.dns_host_us,
            self.service_lookup_us,
            self.row_other_us(),
            self.network_interfaces_us,
            self.lan_refresh_us,
            self.snapshot_build_us,
            self.input_sockets,
            self.emitted_rows,
            self.lan_refreshed,
        );
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "windows"
))]
fn socket_table_rows() -> Vec<SocketTableRow> {
    get_sockets_info(
        AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6,
        ProtocolFlags::TCP | ProtocolFlags::UDP,
    )
    .unwrap_or_default()
    .into_iter()
    .map(|socket| {
        let pid = socket.associated_pids.first().copied().unwrap_or(0);
        let associated_pids = socket.associated_pids;
        let (proto, local_ip, local_port, remote_ip, remote_port, state, listen) =
            match socket.protocol_socket_info {
                ProtocolSocketInfo::Tcp(tcp) => {
                    let unspecified = tcp.remote_addr.is_unspecified();
                    let remote_ip = if unspecified {
                        String::new()
                    } else {
                        tcp.remote_addr.to_string()
                    };
                    (
                        "TCP".to_string(),
                        tcp.local_addr.to_string(),
                        tcp.local_port,
                        remote_ip,
                        if unspecified { 0 } else { tcp.remote_port },
                        tcp.state.to_string(),
                        tcp.state == TcpState::Listen,
                    )
                }
                ProtocolSocketInfo::Udp(udp) => (
                    "UDP".to_string(),
                    udp.local_addr.to_string(),
                    udp.local_port,
                    String::new(),
                    0,
                    "UDP".to_string(),
                    false,
                ),
            };
        SocketTableRow {
            pid,
            associated_pids,
            proto,
            local_ip,
            local_port,
            remote_ip,
            remote_port,
            state,
            listen,
        }
    })
    .collect()
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "windows"
)))]
fn socket_table_rows() -> Vec<SocketTableRow> {
    Vec::new()
}

pub struct Collector {
    db: Arc<Db>,
    dns_memory: LruCache<IpAddr, DnsMemoryEntry>,
    dns_pending: LruCache<IpAddr, Instant>,
    dns_tx: Sender<IpAddr>,
    system: System,
    networks: Networks,
    lan_devices: Vec<LanDeviceInfo>,
    neighbor_entries: Vec<crate::network::NeighborEntry>,
    gateways: Vec<crate::network::GatewayInfo>,
    last_network_refresh: Instant,
    last_process_refresh: Instant,
    last_lan_refresh: Instant,
    process_config: ProcessNormalizationConfig,
    last_process_config_refresh: Instant,
}

pub fn interface_is_selected(selection: &str, name: &str) -> bool {
    if selection == "<none>" {
        return false;
    }
    if selection == "*" || selection.is_empty() {
        return true;
    }
    selection.lines().any(|selected| selected == name)
}

impl Collector {
    pub fn new(db: Arc<Db>) -> Self {
        let (dns_tx, dns_rx) = bounded::<IpAddr>(DNS_PENDING_ENTRIES);
        for _ in 0..2 {
            let rx = dns_rx.clone();
            let db = Arc::clone(&db);
            std::thread::Builder::new()
                .name("snm-dns-reverse".into())
                .spawn(move || {
                    while let Ok(ip) = rx.recv() {
                        let name = reverse_lookup_validated(&ip).unwrap_or_default();
                        db.dns_put(&ip.to_string(), &name);
                    }
                })
                .expect("cannot start reverse DNS worker thread");
        }
        let mut networks =
            Networks::new().unwrap_or_else(|_| Networks::new_with_refreshed_list().unwrap());
        networks.refresh(true);
        let process_config = ProcessNormalizationConfig::load(&db);
        Self {
            db,
            dns_memory: LruCache::new(DNS_MEMORY_ENTRIES),
            dns_pending: LruCache::new(DNS_PENDING_ENTRIES),
            dns_tx,
            system: System::new().expect("sysinfo system initialization failed"),
            networks,
            lan_devices: Vec::new(),
            neighbor_entries: Vec::new(),
            gateways: Vec::new(),
            last_network_refresh: Instant::now(),
            last_process_refresh: Instant::now()
                .checked_sub(Duration::from_secs(3600))
                .unwrap_or_else(Instant::now),
            last_lan_refresh: Instant::now()
                .checked_sub(Duration::from_secs(3600))
                .unwrap_or_else(Instant::now),
            process_config,
            last_process_config_refresh: Instant::now(),
        }
    }

    fn host(&mut self, ip: IpAddr) -> String {
        if let Some(hit) = self.dns_memory.get_cloned(&ip) {
            let ttl = if hit.positive {
                Duration::from_secs(24 * 60 * 60)
            } else {
                Duration::from_secs(10 * 60)
            };
            if hit.at.elapsed() < ttl {
                return if hit.positive {
                    hit.host.clone()
                } else {
                    ip.to_string()
                };
            }
            self.dns_memory.remove(&ip);
        }
        let ip_string = ip.to_string();
        let now_ts = now_unix();
        if let Some((cached_host, ts)) = self.db.dns_get_record(&ip_string)
            && dns_entry_fresh(&cached_host, ts, now_ts)
        {
            let positive = !cached_host.is_empty();
            self.dns_memory.insert(
                ip,
                DnsMemoryEntry {
                    host: cached_host.clone(),
                    positive,
                    at: Instant::now(),
                },
            );
            self.dns_pending.remove(&ip);
            return if positive { cached_host } else { ip_string };
        }
        // Reverse lookups are slow and may fail permanently for randomized or
        // short-lived addresses. Pending state is therefore both bounded and
        // retryable; if the bounded worker queue is full we simply try again on
        // a later snapshot instead of queueing unbounded work.
        let retry_due = self
            .dns_pending
            .peek(&ip)
            .is_none_or(|queued_at| queued_at.elapsed() >= DNS_PENDING_RETRY);
        if retry_due && self.dns_tx.try_send(ip).is_ok() {
            self.dns_pending.insert(ip, Instant::now());
        }
        ip_string
    }

    fn process_attribution(&self, process: &sysinfo::Process) -> (String, String) {
        let raw_name = process.name().to_string_lossy().into_owned();
        let exe = process
            .exe()
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_default();
        let cmd = process
            .cmd()
            .iter()
            .map(|part| part.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        let (base_name, normalized_exe) =
            normalize_process_fields_configured(&raw_name, &exe, &cmd, &self.process_config);
        if !is_helper_process_configured(&base_name, &self.process_config) {
            return (base_name, normalized_exe);
        }
        if let Some(parent) = self.interesting_parent(process, &base_name) {
            (format!("{parent} via {base_name}"), normalized_exe)
        } else {
            (base_name, normalized_exe)
        }
    }

    fn interesting_parent(&self, process: &sysinfo::Process, child_name: &str) -> Option<String> {
        let mut parent_pid = process.parent();
        let mut visited = HashSet::new();
        for _ in 0..8 {
            let pid = parent_pid?;
            if !visited.insert(pid) {
                return None;
            }
            let parent = self.system.process(pid)?;
            let raw_name = parent.name().to_string_lossy().into_owned();
            let exe = parent
                .exe()
                .map(|path| path.to_string_lossy().into_owned())
                .unwrap_or_default();
            let cmd = parent
                .cmd()
                .iter()
                .map(|part| part.to_string_lossy().into_owned())
                .collect::<Vec<_>>();
            let (parent_name, _) =
                normalize_process_fields_configured(&raw_name, &exe, &cmd, &self.process_config);
            if is_app_manager(&parent_name) {
                return None;
            }
            if is_shell_process(&parent_name) || parent_name == child_name {
                parent_pid = parent.parent();
                continue;
            }
            return Some(parent_name);
        }
        None
    }

    pub fn snapshot(
        &mut self,
        show_listen: bool,
        selected_interface: &str,
        hidden: bool,
    ) -> Snapshot {
        let profiling = crate::profile::phase_enabled();
        let total_started = crate::profile::start(profiling);
        let mut profile = CollectorPhaseProfile::default();
        let process_config_started = crate::profile::start(profiling);
        if self.last_process_config_refresh.elapsed() >= Duration::from_secs(20) {
            self.process_config = ProcessNormalizationConfig::load(&self.db);
            self.last_process_config_refresh = Instant::now();
        }
        crate::profile::add_micros(&mut profile.process_config_us, process_config_started);
        let mut rows = HashMap::new();
        let socket_enum_started = crate::profile::start(profiling);
        let sockets = socket_table_rows();
        crate::profile::add_micros(&mut profile.socket_enum_us, socket_enum_started);
        profile.input_sockets = sockets.len();
        let mut pids: Vec<Pid> = sockets
            .iter()
            .flat_map(|socket| socket.associated_pids.iter().copied())
            .map(|pid| Pid::from(pid as usize))
            .collect();
        pids.sort();
        pids.dedup();
        let process_kind = ProcessRefreshKind::nothing()
            .with_exe(UpdateKind::OnlyIfNotSet)
            .with_cmd(UpdateKind::OnlyIfNotSet);
        let process_enum_started = crate::profile::start(profiling);
        if self.last_process_refresh.elapsed() >= Duration::from_secs(15) {
            self.system
                .refresh_processes_specifics(ProcessesToUpdate::All, true, process_kind);
            self.last_process_refresh = Instant::now();
            profile.full_process_refresh = true;
        } else {
            // Between full refreshes, update only processes that actually own
            // sockets instead of rescanning all of /proc every cycle.
            self.system.refresh_processes_specifics(
                ProcessesToUpdate::Some(&pids),
                true,
                process_kind,
            );
        }
        crate::profile::add_micros(&mut profile.process_enum_us, process_enum_started);

        let row_loop_started = crate::profile::start(profiling);
        for socket in sockets {
            let SocketTableRow {
                pid,
                proto,
                local_ip,
                local_port,
                remote_ip,
                remote_port,
                state,
                listen,
                ..
            } = socket;
            if remote_ip.is_empty() && !(listen && show_listen) {
                continue;
            }
            if listen && !show_listen {
                continue;
            }
            // TIME_WAIT sockets are kernel-held endings rather than live process connections.
            // They usually have no owning PID, so displaying them creates a large misleading
            // synthetic "system" application and makes active-connection lists unstable.
            if state == "TIME_WAIT" {
                continue;
            }

            let process_resolution_started = crate::profile::start(profiling);
            let process = if pid != 0 {
                self.system.process(Pid::from(pid as usize))
            } else {
                None
            };
            let (app, exe) = process
                .map(|process| self.process_attribution(process))
                .unwrap_or_else(|| {
                    (
                        if pid == 0 {
                            "system".into()
                        } else {
                            format!("pid {pid}")
                        },
                        String::new(),
                    )
                });
            crate::profile::add_micros(
                &mut profile.process_resolution_us,
                process_resolution_started,
            );
            let dns_host_started = crate::profile::start(profiling);
            let remote_host = if remote_ip.is_empty() {
                "-".into()
            } else if let Ok(ip) = remote_ip.parse::<IpAddr>() {
                self.host(ip)
            } else {
                remote_ip.clone()
            };
            crate::profile::add_micros(&mut profile.dns_host_us, dns_host_started);
            let service_lookup_started = crate::profile::start(profiling);
            let proto_key = proto.to_lowercase();
            let local_service = self.db.service(local_port, &proto_key);
            let remote_service = if remote_port != 0 {
                self.db.service(remote_port, &proto_key)
            } else {
                None
            };
            crate::profile::add_micros(&mut profile.service_lookup_us, service_lookup_started);
            let use_local_service = remote_port == 0
                || (local_service.is_some() && local_port <= 1024 && remote_port >= 1024);
            let (service, service_category) = if use_local_service {
                local_service
                    .clone()
                    .or(remote_service.clone())
                    .unwrap_or_default()
            } else {
                remote_service
                    .clone()
                    .or(local_service.clone())
                    .unwrap_or_default()
            };
            let app = inferred_system_service_name(&app, &service, use_local_service);
            let is_local = remote_ip
                .parse::<IpAddr>()
                .map(is_private_or_local)
                .unwrap_or(false);
            let key = format!("{pid}|{proto}|{local_port}|{remote_ip}|{remote_port}");
            rows.insert(
                key.clone(),
                Connection {
                    key,
                    app,
                    exe,
                    pid,
                    proto,
                    local_ip,
                    local_port,
                    remote_ip,
                    remote_port,
                    remote_host,
                    state,
                    is_local,
                    service,
                    service_category,
                },
            );
        }
        crate::profile::add_micros(&mut profile.row_loop_us, row_loop_started);
        profile.emitted_rows = rows.len();

        let network_interfaces_started = crate::profile::start(profiling);
        self.networks.refresh(true);
        let elapsed = self.last_network_refresh.elapsed().as_secs_f64().max(0.1);
        self.last_network_refresh = Instant::now();
        let mut rx = 0u64;
        let mut tx = 0u64;
        for (name, network) in &self.networks {
            if !interface_is_selected(selected_interface, &name.to_string_lossy()) {
                continue;
            }
            rx = rx.saturating_add(network.received());
            tx = tx.saturating_add(network.transmitted());
        }
        let interfaces = (&self.networks)
            .into_iter()
            .map(|(name, network)| {
                let addresses = network
                    .ip_networks()
                    .iter()
                    .map(|ip| ip.to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                let speed = network
                    .transmit_link_speed()
                    .map(format_link_speed)
                    .unwrap_or_else(|| "unknown".to_string());
                NetworkInterfaceInfo {
                    name: name.to_string_lossy().into_owned(),
                    addresses,
                    mac: network.mac_address().to_string(),
                    mtu: network.mtu(),
                    speed,
                    rx_rate: network.received() as f64 / elapsed,
                    tx_rate: network.transmitted() as f64 / elapsed,
                }
            })
            .collect::<Vec<_>>();
        crate::profile::add_micros(
            &mut profile.network_interfaces_us,
            network_interfaces_started,
        );
        let lan_refresh_started = crate::profile::start(profiling);
        if self.last_lan_refresh.elapsed() >= Duration::from_secs(30) {
            self.neighbor_entries = crate::network::read_neighbor_entries();
            self.lan_devices = crate::network::legacy_lan_devices(&self.neighbor_entries);
            self.gateways = crate::network::read_gateways();
            self.last_lan_refresh = Instant::now();
            profile.lan_refreshed = true;
        }
        crate::profile::add_micros(&mut profile.lan_refresh_us, lan_refresh_started);
        let snapshot_build_started = crate::profile::start(profiling);
        let snapshot = Snapshot {
            rows,
            rx_rate: rx as f64 / elapsed,
            tx_rate: tx as f64 / elapsed,
            interfaces,
            lan_devices: self.lan_devices.clone(),
            neighbor_entries: self.neighbor_entries.clone(),
            gateways: self.gateways.clone(),
        };
        crate::profile::add_micros(&mut profile.snapshot_build_us, snapshot_build_started);
        profile.total_us = crate::profile::micros_since(total_started);
        if profiling {
            profile.log(if hidden { "hidden" } else { "visible" });
        }
        snapshot
    }
}

fn inferred_system_service_name(app: &str, service: &str, use_local_service: bool) -> String {
    if app != "system" || service.is_empty() {
        return app.to_string();
    }
    if use_local_service {
        format!("{} (system service)", service)
    } else {
        format!("{} (system endpoint)", service)
    }
}

fn normalize_process_fields(raw_name: &str, exe: &str, cmd: &[String]) -> (String, String) {
    let exe_stem = Path::new(exe)
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or_default()
        .trim_end_matches(".exe")
        .to_string();
    let bundle_name = macos_bundle_name(exe);
    let script = runtime_script_name(cmd);
    let mut name = if let Some(script_name) = script.clone() {
        script_name
    } else if let Some(bundle) = bundle_name {
        bundle
    } else if !exe_stem.is_empty()
        && (raw_name.len() >= 15 || exe_stem.len() > raw_name.len())
        && exe_stem.starts_with(raw_name.trim_end_matches(".exe"))
    {
        exe_stem.clone()
    } else if !raw_name.is_empty() {
        raw_name.trim_end_matches(".exe").to_string()
    } else {
        exe_stem.clone()
    };
    if name.is_empty() {
        name = raw_name.to_string();
    }
    let normalized_exe = runtime_script_path(cmd).unwrap_or_else(|| exe.to_string());
    (name, normalized_exe)
}

fn normalize_process_fields_configured(
    raw_name: &str,
    exe: &str,
    cmd: &[String],
    config: &ProcessNormalizationConfig,
) -> (String, String) {
    let runtime_path = runtime_script_path_configured(cmd, config);
    let mut normalized_cmd;
    let effective_cmd = if runtime_path.is_some() {
        normalized_cmd = cmd.to_vec();
        if normalized_cmd.len() > 1 {
            normalized_cmd[1] = runtime_path
                .clone()
                .unwrap_or_else(|| normalized_cmd[1].clone());
        }
        normalized_cmd.as_slice()
    } else {
        cmd
    };
    let (mut name, mut normalized_exe) = normalize_process_fields(raw_name, exe, effective_cmd);
    if let Some(path) = runtime_script_path_configured(cmd, config) {
        if let Some(script_name) = Path::new(&path).file_stem().and_then(|stem| stem.to_str()) {
            name = script_name.trim_end_matches(".exe").to_string();
        }
        normalized_exe = path;
    }
    apply_alias_rules(&mut name, &normalized_exe, config);
    (name, normalized_exe)
}

fn runtime_script_path_configured(
    cmd: &[String],
    config: &ProcessNormalizationConfig,
) -> Option<String> {
    if cmd.len() < 2 {
        return None;
    }
    let runtime = Path::new(&cmd[0])
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or_default()
        .to_lowercase();
    if !is_runtime_process(&runtime) && !config.runtime_processes.contains(&runtime) {
        return None;
    }
    let args = &cmd[1..];
    for (index, arg) in args.iter().enumerate() {
        if arg == "-m" {
            return args
                .get(index + 1)
                .map(|module| module.rsplit('.').next().unwrap_or(module).to_string());
        }
        if matches!(arg.as_str(), "-c" | "-e" | "--eval") || arg.starts_with('-') {
            continue;
        }
        if arg.contains('/')
            || arg.contains('\\')
            || matches!(
                Path::new(arg).extension().and_then(|ext| ext.to_str()),
                Some("py" | "js" | "rb" | "pl" | "php")
            )
        {
            return Some(arg.clone());
        }
        if index == 0 {
            return Some(arg.clone());
        }
    }
    None
}

fn is_helper_process_configured(name: &str, config: &ProcessNormalizationConfig) -> bool {
    is_helper_process(name)
        || config
            .helper_processes
            .contains(&name.trim_end_matches(".exe").to_lowercase())
}

fn macos_bundle_name(exe: &str) -> Option<String> {
    let marker = ".app/Contents/MacOS/";
    let start = exe.find(marker)?;
    let bundle_end = start + ".app".len();
    let bundle = &exe[..bundle_end];
    Path::new(bundle)
        .file_stem()
        .and_then(|stem| stem.to_str())
        .map(|name| name.to_string())
}

fn runtime_script_name(cmd: &[String]) -> Option<String> {
    runtime_script_path(cmd).and_then(|path| {
        Path::new(&path)
            .file_stem()
            .and_then(|stem| stem.to_str())
            .map(|stem| stem.trim_end_matches(".exe").to_string())
    })
}

fn runtime_script_path(cmd: &[String]) -> Option<String> {
    if cmd.len() < 2 {
        return None;
    }
    let runtime = Path::new(&cmd[0])
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or_default()
        .to_lowercase();
    if !is_runtime_process(&runtime) {
        return None;
    }
    let args = &cmd[1..];
    for (index, arg) in args.iter().enumerate() {
        if arg == "-m" {
            return args
                .get(index + 1)
                .map(|module| module.rsplit('.').next().unwrap_or(module).to_string());
        }
        if matches!(arg.as_str(), "-c" | "-e" | "--eval") || arg.starts_with('-') {
            continue;
        }
        if arg.contains('/')
            || arg.contains('\\')
            || matches!(
                Path::new(arg).extension().and_then(|ext| ext.to_str()),
                Some("py" | "js" | "rb" | "pl" | "php")
            )
        {
            return Some(arg.clone());
        }
        if index == 0 {
            return Some(arg.clone());
        }
    }
    None
}

fn is_runtime_process(name: &str) -> bool {
    let lower = name.to_lowercase();
    lower == "python"
        || lower.starts_with("python3")
        || lower.starts_with("python2")
        || matches!(
            lower.as_str(),
            "node"
                | "nodejs"
                | "java"
                | "javaw"
                | "ruby"
                | "perl"
                | "php"
                | "pwsh"
                | "powershell"
                | "bash"
                | "sh"
                | "zsh"
                | "lua"
        )
}

fn is_helper_process(name: &str) -> bool {
    matches!(
        name.to_lowercase().as_str(),
        "chrome_crashpad" | "crashpad_handler" | "git-remote-https" | "git-remote-http"
    )
}

fn is_shell_process(name: &str) -> bool {
    matches!(
        name.to_lowercase().as_str(),
        "sh" | "bash" | "zsh" | "fish" | "dash" | "cmd" | "powershell" | "pwsh" | "login"
    )
}

fn is_app_manager(name: &str) -> bool {
    matches!(
        name.to_lowercase().as_str(),
        "systemd"
            | "init"
            | "launchd"
            | "services"
            | "services.exe"
            | "svchost"
            | "svchost.exe"
            | "smss"
            | "smss.exe"
            | "wininit"
            | "wininit.exe"
    )
}

pub fn collector_loop(db: Arc<Db>, tx: Sender<Snapshot>, control: Arc<crate::ControlState>) {
    let mut collector = Collector::new(db);
    loop {
        let started = Instant::now();
        let paused = control.paused.load(std::sync::atomic::Ordering::Relaxed);
        if !paused {
            let show_listen = control
                .show_listen
                .load(std::sync::atomic::Ordering::Relaxed);
            let selected_interface = control
                .interface
                .lock()
                .map(|interface| interface.clone())
                .unwrap_or_default();
            let hidden = control.hidden.load(std::sync::atomic::Ordering::Relaxed);
            let snapshot = collector.snapshot(show_listen, &selected_interface, hidden);
            // Snapshots are replaceable state, not a queue of events. If the UI
            // is suspended or overloaded, dropping the oldest sampling tick is
            // preferable to unbounded channel growth; the next tick carries a
            // complete fresh snapshot.
            let _ = tx.try_send(snapshot);
        }
        let configured_interval = control
            .interval_ms
            .load(std::sync::atomic::Ordering::Relaxed);
        let interval = Duration::from_millis(
            if control.hidden.load(std::sync::atomic::Ordering::Relaxed) {
                configured_interval.max(10_000)
            } else {
                configured_interval
            },
        );
        let spent = started.elapsed();
        if spent < interval {
            std::thread::sleep(interval - spent);
        }
    }
}

pub fn read_lan_devices() -> Vec<LanDeviceInfo> {
    crate::network::legacy_lan_devices(&crate::network::read_neighbor_entries())
}

pub fn is_private_or_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.is_unspecified() || (v6.segments()[0] & 0xfe00) == 0xfc00
        }
    }
}

fn format_link_speed(bits_per_sec: u64) -> String {
    if bits_per_sec >= 1_000_000_000 {
        format!("{:.1} Gb/s", bits_per_sec as f64 / 1_000_000_000.0)
    } else if bits_per_sec >= 1_000_000 {
        format!("{:.0} Mb/s", bits_per_sec as f64 / 1_000_000.0)
    } else {
        format!("{} kb/s", bits_per_sec / 1000)
    }
}

pub fn fmt_rate(bytes_per_sec: f64) -> String {
    const UNITS: [&str; 5] = ["B/s", "KB/s", "MB/s", "GB/s", "TB/s"];
    let mut value = bytes_per_sec;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if value >= 100.0 || unit == 0 {
        format!("{value:.0} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::{interface_is_selected, normalize_process_fields};

    #[test]
    fn interface_selection_supports_all_none_and_multiple() {
        assert!(interface_is_selected("*", "eth0"));
        assert!(interface_is_selected("", "eth0"));
        assert!(!interface_is_selected("<none>", "eth0"));
        assert!(interface_is_selected("eth0\nwlan0", "wlan0"));
        assert!(!interface_is_selected("eth0\nwlan0", "lo"));
    }

    #[test]
    fn system_service_inference_splits_named_services() {
        assert_eq!(
            super::inferred_system_service_name("system", "ssh", true),
            "ssh (system service)"
        );
        assert_eq!(
            super::inferred_system_service_name("firefox", "ssh", true),
            "firefox"
        );
        assert_eq!(
            super::inferred_system_service_name("system", "ssh", false),
            "ssh (system endpoint)"
        );
    }

    #[test]
    fn normalize_buildbot_python_process() {
        let cmd = vec![
            "/tmp/payload/3rdparty/python-runtime/python/bin/python3.12".to_string(),
            "/tmp/payload/buildbot-venv/bin/buildbot-worker".to_string(),
            "start".to_string(),
        ];
        let (name, exe) = normalize_process_fields(
            "python3.12",
            "/tmp/payload/3rdparty/python-runtime/python/bin/python3.12",
            &cmd,
        );
        assert_eq!(name, "buildbot-worker");
        assert_eq!(exe, "/tmp/payload/buildbot-venv/bin/buildbot-worker");
    }

    #[test]
    fn normalize_macos_bundle_process() {
        let (name, _) = normalize_process_fields(
            "firefox",
            "/Applications/Firefox.app/Contents/MacOS/firefox",
            &[],
        );
        assert_eq!(name, "Firefox");
    }

    #[test]
    fn custom_alias_rules_rename_processes() {
        let config = super::ProcessNormalizationConfig {
            aliases: vec![("devin*".into(), "Devin".into())],
            ..Default::default()
        };
        let (name, _) = super::normalize_process_fields_configured(
            "devin-desktop",
            "/opt/devin/devin-desktop",
            &[],
            &config,
        );
        assert_eq!(name, "Devin");
    }

    #[test]
    fn custom_interpreter_uses_script_name() {
        let config = super::ProcessNormalizationConfig {
            runtime_processes: ["worker-runtime".to_string()].into_iter().collect(),
            ..Default::default()
        };
        let cmd = vec![
            "/opt/worker-runtime".to_string(),
            "/opt/jobs/nightly.py".to_string(),
        ];
        let (name, exe) = super::normalize_process_fields_configured(
            "worker-runtime",
            "/opt/worker-runtime",
            &cmd,
            &config,
        );
        assert_eq!(name, "nightly");
        assert_eq!(exe, "/opt/jobs/nightly.py");
    }

    #[test]
    fn collector_profile_row_other_is_a_bounded_residual() {
        let profile = super::CollectorPhaseProfile {
            row_loop_us: 100,
            process_resolution_us: 30,
            dns_host_us: 20,
            service_lookup_us: 10,
            ..Default::default()
        };
        assert_eq!(profile.row_other_us(), 40);

        let overlapping = super::CollectorPhaseProfile {
            row_loop_us: 10,
            process_resolution_us: 8,
            dns_host_us: 8,
            service_lookup_us: 8,
            ..Default::default()
        };
        assert_eq!(overlapping.row_other_us(), 0);
    }
}
