use crate::db::Db;
use crate::models::{Connection, LanDeviceInfo, NetworkInterfaceInfo, Snapshot};
use crossbeam_channel::{Sender, bounded};
#[cfg(all(
    any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "windows"
    ),
    not(any(target_os = "linux", target_os = "android"))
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

#[derive(Clone, Debug, Default, PartialEq, Eq)]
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

/// Exact executable identity used by connection-resolution caching. PID reuse
/// is not enough: start time, executable, and command line are part of the key
/// so a recycled PID or a process that execs a different program cannot inherit
/// stale attribution. Normalization settings participate through a generation
/// counter because aliases/runtime lists alter the derived display identity.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ProcessIdentityKey {
    pid: u32,
    start_time: u64,
    raw_name: String,
    exe: String,
    cmd: Vec<String>,
    config_generation: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ConnectionResolutionKey {
    pid: u32,
    proto: String,
    local_ip: String,
    local_port: u16,
    remote_ip: String,
    remote_port: u16,
    process: Option<Arc<ProcessIdentityKey>>,
}

#[derive(Clone, Debug)]
struct ResolvedSocketIdentity {
    app: String,
    exe: String,
    service: String,
    service_category: String,
}

#[derive(Clone, Debug)]
struct CachedConnectionResolution {
    key: ConnectionResolutionKey,
    identity: ResolvedSocketIdentity,
}

fn same_process_identity(
    cached: &Option<Arc<ProcessIdentityKey>>,
    current: &Option<Arc<ProcessIdentityKey>>,
) -> bool {
    match (cached, current) {
        (Some(cached), Some(current)) => {
            Arc::ptr_eq(cached, current) || cached.as_ref() == current.as_ref()
        }
        (None, None) => true,
        _ => false,
    }
}

fn cached_connection_resolution_matches(
    cached: &CachedConnectionResolution,
    socket: &SocketTableRow,
    process: &Option<Arc<ProcessIdentityKey>>,
) -> bool {
    cached.key.pid == socket.pid
        && cached.key.proto == socket.proto
        && cached.key.local_ip == socket.local_ip
        && cached.key.local_port == socket.local_port
        && cached.key.remote_ip == socket.remote_ip
        && cached.key.remote_port == socket.remote_port
        && same_process_identity(&cached.key.process, process)
}

fn process_identity_key(process: &sysinfo::Process, config_generation: u64) -> ProcessIdentityKey {
    ProcessIdentityKey {
        pid: process.pid().as_u32(),
        start_time: process.start_time(),
        raw_name: process.name().to_string_lossy().into_owned(),
        exe: process
            .exe()
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_default(),
        cmd: process
            .cmd()
            .iter()
            .map(|part| part.to_string_lossy().into_owned())
            .collect(),
        config_generation,
    }
}

fn process_identity_matches(
    identity: &ProcessIdentityKey,
    process: &sysinfo::Process,
    config_generation: u64,
) -> bool {
    if identity.pid != process.pid().as_u32()
        || identity.start_time != process.start_time()
        || identity.config_generation != config_generation
    {
        return false;
    }
    if identity.raw_name.as_str() != process.name().to_string_lossy().as_ref() {
        return false;
    }
    let exe = process
        .exe()
        .map(|path| path.to_string_lossy())
        .unwrap_or_default();
    if identity.exe.as_str() != exe.as_ref() {
        return false;
    }
    let cmd = process.cmd();
    identity.cmd.len() == cmd.len()
        && identity
            .cmd
            .iter()
            .zip(cmd.iter())
            .all(|(expected, current)| expected.as_str() == current.to_string_lossy().as_ref())
}

fn current_process_identity(
    identities: &mut HashMap<u32, Arc<ProcessIdentityKey>>,
    process: &sysinfo::Process,
    config_generation: u64,
) -> Arc<ProcessIdentityKey> {
    let pid = process.pid().as_u32();
    if let Some(existing) = identities.get(&pid)
        && process_identity_matches(existing, process, config_generation)
    {
        return Arc::clone(existing);
    }
    let identity = Arc::new(process_identity_key(process, config_generation));
    identities.insert(pid, Arc::clone(&identity));
    identity
}

fn retain_active_keys<K, V>(entries: &mut HashMap<K, V>, active: &HashSet<K>)
where
    K: Eq + std::hash::Hash,
{
    entries.retain(|key, _| active.contains(key));
}

fn connection_row_key(
    pid: u32,
    proto: &str,
    local_port: u16,
    remote_ip: &str,
    remote_port: u16,
) -> String {
    format!("{pid}|{proto}|{local_port}|{remote_ip}|{remote_port}")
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
    parts
        .last()
        .is_none_or(|last| last.is_empty() || pattern.ends_with('*') || value.ends_with(last))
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

#[derive(Clone, Debug)]
struct SocketTableRow {
    pid: u32,
    associated_pids: Vec<u32>,
    inode: u32,
    proto: String,
    local_ip: String,
    local_port: u16,
    remote_ip: String,
    remote_port: u16,
    state: String,
    listen: bool,
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
const SOCKET_OWNER_REVALIDATE_INTERVAL: Duration = Duration::from_secs(10);

/// Stable ownership identity for one kernel socket. TCP state is deliberately
/// excluded because SYN_SENT/ESTABLISHED/CLOSE_WAIT transitions are the same
/// socket and must not force owner rediscovery. The inode plus protocol and
/// local/remote tuple identify the kernel object; Linux owner associations are
/// still revalidated periodically because file descriptors can be inherited or
/// passed between processes without changing that tuple.
#[cfg(any(target_os = "linux", target_os = "android", test))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct SocketOwnershipKey {
    inode: u32,
    proto: String,
    local_ip: String,
    local_port: u16,
    remote_ip: String,
    remote_port: u16,
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
#[derive(Default)]
struct SocketOwnershipCache {
    entries: HashMap<SocketOwnershipKey, Vec<u32>>,
    validated_at: Option<Instant>,
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
impl SocketOwnershipCache {
    fn scan_needed(&self, keys: &[SocketOwnershipKey], now: Instant) -> bool {
        // Inode zero is not a process file-descriptor socket (for example a
        // kernel-held TIME_WAIT endpoint), so scanning /proc can never resolve
        // it. Treat it as ownerless instead of letting ephemeral kernel rows
        // force a full ownership scan on every collector tick.
        let has_owned_socket_keys = keys.iter().any(|key| key.inode != 0);
        let validation_expired = has_owned_socket_keys
            && self.validated_at.is_none_or(|validated_at| {
                now.checked_duration_since(validated_at)
                    .is_none_or(|elapsed| elapsed >= SOCKET_OWNER_REVALIDATE_INTERVAL)
            });
        validation_expired
            || keys
                .iter()
                .any(|key| key.inode != 0 && !self.entries.contains_key(key))
    }
}

#[derive(Default)]
struct SocketOwnerStats {
    scan_us: u64,
    scanned: bool,
    cache_hits: usize,
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn socket_ownership_key(row: &SocketTableRow) -> SocketOwnershipKey {
    SocketOwnershipKey {
        inode: row.inode,
        proto: row.proto.clone(),
        local_ip: row.local_ip.clone(),
        local_port: row.local_port,
        remote_ip: row.remote_ip.clone(),
        remote_port: row.remote_port,
    }
}

fn socket_row_can_be_emitted(row: &SocketTableRow, show_listen: bool) -> bool {
    if row.remote_ip.is_empty() && !(row.listen && show_listen) {
        return false;
    }
    if row.listen && !show_listen {
        return false;
    }
    row.state != "TIME_WAIT"
}

#[cfg(all(
    any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "windows"
    ),
    not(any(target_os = "linux", target_os = "android"))
))]
fn socket_row_from_info(
    protocol_socket_info: &ProtocolSocketInfo,
    inode: u32,
    associated_pids: Vec<u32>,
) -> SocketTableRow {
    let pid = associated_pids.first().copied().unwrap_or(0);
    let (proto, local_ip, local_port, remote_ip, remote_port, state, listen) =
        match protocol_socket_info {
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
        inode,
        proto,
        local_ip,
        local_port,
        remote_ip,
        remote_port,
        state,
        listen,
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn proc_hex_u32(hex: &[u8]) -> Option<u32> {
    hex.iter().try_fold(0u32, |value, digit| {
        let digit = match *digit {
            b'0'..=b'9' => *digit - b'0',
            b'a'..=b'f' => *digit - b'a' + 10,
            b'A'..=b'F' => *digit - b'A' + 10,
            _ => return None,
        } as u32;
        Some((value << 4) | digit)
    })
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn proc_wire_word(hex: &[u8]) -> Option<u32> {
    let value = proc_hex_u32(hex)?;
    Some(if cfg!(target_endian = "little") {
        value.swap_bytes()
    } else {
        value
    })
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn parse_proc_socket_address(field: &[u8], ipv6: bool) -> Option<(IpAddr, u16)> {
    let colon = field.iter().position(|byte| *byte == b':')?;
    let address_hex = &field[..colon];
    let port_hex = &field[colon + 1..];
    if port_hex.len() != 4 {
        return None;
    }
    let port = u16::try_from(proc_hex_u32(port_hex)?).ok()?;
    let ip = if ipv6 {
        if address_hex.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for index in 0..4 {
            let word = proc_wire_word(&address_hex[index * 8..(index + 1) * 8])?;
            bytes[index * 4..(index + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        IpAddr::V6(std::net::Ipv6Addr::from(bytes))
    } else {
        if address_hex.len() != 8 {
            return None;
        }
        IpAddr::V4(std::net::Ipv4Addr::from(proc_wire_word(address_hex)?))
    };
    Some((ip, port))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn proc_tcp_state(field: &[u8]) -> &'static str {
    match proc_hex_u32(field).unwrap_or(u32::MAX) {
        1 => "ESTABLISHED",
        2 => "SYN_SENT",
        3 => "SYN_RCVD",
        4 => "FIN_WAIT_1",
        5 => "FIN_WAIT_2",
        6 => "TIME_WAIT",
        7 => "CLOSED",
        8 => "CLOSE_WAIT",
        9 => "LAST_ACK",
        10 => "LISTEN",
        11 => "CLOSING",
        _ => "__UNKNOWN",
    }
}

/// Parse one Linux procfs socket-table row using the same public shape that
/// the netlink backend exposes. UDP remote endpoints are intentionally not
/// interpreted because the cross-platform `netstat2` row type has never
/// surfaced them to the collector; retaining that boundary avoids introducing
/// newly visible UDP rows in a performance-only change.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn parse_proc_socket_line(line: &[u8], ipv6: bool, tcp: bool) -> Option<SocketTableRow> {
    let mut fields = line
        .split(|byte| byte.is_ascii_whitespace())
        .filter(|field| !field.is_empty());
    let _slot = fields.next()?;
    let local = fields.next()?;
    let remote = fields.next()?;
    let state = fields.next()?;
    for _ in 0..5 {
        fields.next()?;
    }
    let inode = std::str::from_utf8(fields.next()?)
        .ok()?
        .parse::<u32>()
        .ok()?;
    let (local_addr, local_port) = parse_proc_socket_address(local, ipv6)?;
    if tcp {
        let (remote_addr, parsed_remote_port) = parse_proc_socket_address(remote, ipv6)?;
        let unspecified = remote_addr.is_unspecified();
        let state = proc_tcp_state(state);
        Some(SocketTableRow {
            pid: 0,
            associated_pids: Vec::new(),
            inode,
            proto: "TCP".to_string(),
            local_ip: local_addr.to_string(),
            local_port,
            remote_ip: if unspecified {
                String::new()
            } else {
                remote_addr.to_string()
            },
            remote_port: if unspecified { 0 } else { parsed_remote_port },
            state: state.to_string(),
            listen: state == "LISTEN",
        })
    } else {
        Some(SocketTableRow {
            pid: 0,
            associated_pids: Vec::new(),
            inode,
            proto: "UDP".to_string(),
            local_ip: local_addr.to_string(),
            local_port,
            remote_ip: String::new(),
            remote_port: 0,
            state: "UDP".to_string(),
            listen: false,
        })
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn read_proc_socket_table(rows: &mut Vec<SocketTableRow>, path: &str, ipv6: bool, tcp: bool) {
    let Ok(data) = std::fs::read(path) else {
        return;
    };
    for line in data.split(|byte| *byte == b'\n').skip(1) {
        if let Some(row) = parse_proc_socket_line(line, ipv6, tcp) {
            rows.push(row);
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn scan_proc_socket_owner_inodes() -> Option<HashMap<u32, Vec<u32>>> {
    let entries = std::fs::read_dir("/proc").ok()?;
    let mut pids = entries
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<u32>().ok())
        .collect::<Vec<_>>();
    pids.sort_unstable();
    let mut by_inode: HashMap<u32, std::collections::BTreeSet<u32>> = HashMap::new();
    for pid in pids {
        let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            let Ok(target) = std::fs::read_link(fd.path()) else {
                continue;
            };
            let Some(target) = target.to_str() else {
                continue;
            };
            let Some(inode) = target
                .strip_prefix("socket:[")
                .and_then(|value| value.strip_suffix(']'))
                .and_then(|value| value.parse::<u32>().ok())
            else {
                continue;
            };
            by_inode.entry(inode).or_default().insert(pid);
        }
    }
    Some(
        by_inode
            .into_iter()
            .map(|(inode, pids)| (inode, pids.into_iter().collect()))
            .collect(),
    )
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn socket_table_rows(
    cache: &mut SocketOwnershipCache,
    show_listen: bool,
) -> (Vec<SocketTableRow>, SocketOwnerStats) {
    // Linux sock_diag performs a kernel table walk synchronously for every
    // address-family/protocol request. Four such requests each collector tick
    // were the dominant PF09 cost even after owner-PID scans were amortized.
    // Procfs exposes the same socket shape in two inexpensive TCP table reads
    // (plus the legacy UDP rows, which remain non-emittable as before), so the
    // collector reads it directly while keeping proc owner-inode scanning as
    // the separate, cached ownership step.
    let mut rows = Vec::new();
    read_proc_socket_table(&mut rows, "/proc/net/tcp", false, true);
    read_proc_socket_table(&mut rows, "/proc/net/udp", false, false);
    read_proc_socket_table(&mut rows, "/proc/net/tcp6", true, true);
    read_proc_socket_table(&mut rows, "/proc/net/udp6", true, false);
    rows.retain(|row| socket_row_can_be_emitted(row, show_listen));
    let keys = rows.iter().map(socket_ownership_key).collect::<Vec<_>>();
    let mut stats = SocketOwnerStats::default();
    if cache.scan_needed(&keys, Instant::now()) {
        let scan_started = Instant::now();
        let (owners, scan_complete) = scan_proc_socket_owner_inodes()
            .map(|owners| (owners, true))
            .unwrap_or_else(|| (HashMap::new(), false));
        stats.scan_us = scan_started.elapsed().as_micros() as u64;
        stats.scanned = true;
        cache.entries.clear();
        for row in &mut rows {
            let key = socket_ownership_key(row);
            let pids = owners.get(&row.inode).cloned().unwrap_or_default();
            row.pid = pids.first().copied().unwrap_or(0);
            row.associated_pids = pids.clone();
            cache.entries.insert(key, pids);
        }
        if scan_complete {
            cache.validated_at = Some(Instant::now());
        }
    } else {
        let current = keys.iter().cloned().collect::<HashSet<_>>();
        retain_active_keys(&mut cache.entries, &current);
        for row in &mut rows {
            let key = socket_ownership_key(row);
            if let Some(pids) = cache.entries.get(&key).cloned() {
                row.pid = pids.first().copied().unwrap_or(0);
                row.associated_pids = pids;
                stats.cache_hits += 1;
            }
        }
    }
    (rows, stats)
}

#[cfg(all(
    any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "windows"
    ),
    not(any(target_os = "linux", target_os = "android"))
))]
fn socket_table_rows(show_listen: bool) -> (Vec<SocketTableRow>, SocketOwnerStats) {
    let mut rows = get_sockets_info(
        AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6,
        ProtocolFlags::TCP | ProtocolFlags::UDP,
    )
    .unwrap_or_default()
    .into_iter()
    .map(|socket| socket_row_from_info(&socket.protocol_socket_info, 0, socket.associated_pids))
    .collect::<Vec<_>>();
    rows.retain(|row| socket_row_can_be_emitted(row, show_listen));
    let stats = SocketOwnerStats::default();
    (rows, stats)
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "windows"
)))]
fn socket_table_rows(show_listen: bool) -> (Vec<SocketTableRow>, SocketOwnerStats) {
    let _ = show_listen;
    (Vec::new(), SocketOwnerStats::default())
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
    owner_scan_us: u64,
    owner_scanned: bool,
    owner_cache_hits: usize,
    process_cache_hits: usize,
    resolution_cache_hits: usize,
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
            "profile ts_unix_ms={} subject=collector visibility={visibility} total_us={} process_config_us={} socket_enum_us={} process_enum_us={} process_refresh_mode={} row_loop_us={} process_resolution_us={} dns_host_us={} service_lookup_us={} row_other_us={} network_interfaces_us={} lan_refresh_us={} snapshot_build_us={} input_sockets={} emitted_rows={} lan_refreshed={} owner_scan_us={} owner_scanned={} owner_cache_hits={} process_cache_hits={} resolution_cache_hits={}",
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
            self.owner_scan_us,
            self.owner_scanned,
            self.owner_cache_hits,
            self.process_cache_hits,
            self.resolution_cache_hits,
        );
    }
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
    process_config_generation: u64,
    last_process_config_refresh: Instant,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    socket_owners: SocketOwnershipCache,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    socket_owner_start_times: HashMap<u32, u64>,
    process_identities: HashMap<u32, Arc<ProcessIdentityKey>>,
    process_attributions: HashMap<Arc<ProcessIdentityKey>, (String, String)>,
    resolution_cache: HashMap<u32, CachedConnectionResolution>,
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
                    crate::set_background_qos(crate::WorkerQosClass::Background);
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
            process_config_generation: 0,
            last_process_config_refresh: Instant::now(),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            socket_owners: SocketOwnershipCache::default(),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            socket_owner_start_times: HashMap::new(),
            process_identities: HashMap::new(),
            process_attributions: HashMap::new(),
            resolution_cache: HashMap::new(),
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

    /// Resolve process display identity, caching only exact immutable process
    /// identity keys. Helper processes are deliberately not cached at this
    /// layer because their useful identity depends on the current parent chain;
    /// caching that relationship could survive a parent exit/reuse and produce
    /// precisely the stale attribution PF09 must avoid.
    fn process_attribution(
        system: &System,
        process: &sysinfo::Process,
        identity: &Arc<ProcessIdentityKey>,
        config: &ProcessNormalizationConfig,
        process_attributions: &mut HashMap<Arc<ProcessIdentityKey>, (String, String)>,
    ) -> (String, String, bool, bool) {
        if let Some((app, exe)) = process_attributions.get(identity) {
            return (app.clone(), exe.clone(), true, true);
        }
        let (base_name, normalized_exe) = normalize_process_fields_configured(
            &identity.raw_name,
            &identity.exe,
            &identity.cmd,
            config,
        );
        let helper = is_helper_process_configured(&base_name, config);
        let (app, exe) = if helper {
            if let Some(parent) = Self::interesting_parent(system, config, process, &base_name) {
                (format!("{parent} via {base_name}"), normalized_exe)
            } else {
                (base_name, normalized_exe)
            }
        } else {
            (base_name, normalized_exe)
        };
        if !helper {
            process_attributions.insert(identity.clone(), (app.clone(), exe.clone()));
        }
        (app, exe, !helper, false)
    }

    fn service_identity(
        &self,
        proto: &str,
        local_port: u16,
        remote_port: u16,
    ) -> (String, String, bool) {
        let proto_key = proto.to_lowercase();
        let local_service = self.db.service(local_port, &proto_key);
        let remote_service = if remote_port != 0 {
            self.db.service(remote_port, &proto_key)
        } else {
            None
        };
        let use_local_service = remote_port == 0
            || (local_service.is_some() && local_port <= 1024 && remote_port >= 1024);
        let (service, service_category) = if use_local_service {
            local_service.or(remote_service).unwrap_or_default()
        } else {
            remote_service.or(local_service).unwrap_or_default()
        };
        (service, service_category, use_local_service)
    }

    fn interesting_parent(
        system: &System,
        config: &ProcessNormalizationConfig,
        process: &sysinfo::Process,
        child_name: &str,
    ) -> Option<String> {
        let mut parent_pid = process.parent();
        let mut visited = HashSet::new();
        for _ in 0..8 {
            let pid = parent_pid?;
            if !visited.insert(pid) {
                return None;
            }
            let parent = system.process(pid)?;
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
                normalize_process_fields_configured(&raw_name, &exe, &cmd, config);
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
            let loaded = ProcessNormalizationConfig::load(&self.db);
            if loaded != self.process_config {
                self.process_config_generation = self.process_config_generation.wrapping_add(1);
                self.process_identities.clear();
                self.process_attributions.clear();
                self.resolution_cache.clear();
            }
            self.process_config = loaded;
            self.last_process_config_refresh = Instant::now();
        }
        crate::profile::add_micros(&mut profile.process_config_us, process_config_started);
        let mut rows = HashMap::new();
        let socket_enum_started = crate::profile::start(profiling);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let (mut sockets, owner_stats) = socket_table_rows(&mut self.socket_owners, show_listen);
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let (sockets, owner_stats) = socket_table_rows(show_listen);
        crate::profile::add_micros(&mut profile.socket_enum_us, socket_enum_started);
        profile.input_sockets = sockets.len();
        profile.owner_scan_us = owner_stats.scan_us;
        profile.owner_scanned = owner_stats.scanned;
        profile.owner_cache_hits = owner_stats.cache_hits;
        let mut pids: Vec<Pid> = sockets
            .iter()
            .flat_map(|socket| socket.associated_pids.iter().copied())
            .map(|pid| Pid::from(pid as usize))
            .collect();
        pids.sort();
        pids.dedup();
        // Executable path and command line are explicit process-identity key
        // inputs. They must be refreshed every time a socket-owning process is
        // refreshed; OnlyIfNotSet could retain pre-exec identity after a
        // process replaces its image and would make the delta cache unsafe.
        let process_kind = ProcessRefreshKind::nothing()
            .with_exe(UpdateKind::Always)
            .with_cmd(UpdateKind::Always);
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

        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            // A cached owner PID that sysinfo has just proved dead cannot be
            // precise identity. Neither can a numeric PID whose start time
            // changed: that is a reused PID, not the process observed when the
            // ownership association was validated. Re-scan ownership
            // immediately in either case; the slower periodic scan remains
            // only for the rare case where a descriptor moves while the
            // original process remains alive.
            let stale_owner_identity = sockets.iter().any(|socket| {
                socket.associated_pids.iter().any(|pid| {
                    match self.system.process(Pid::from(*pid as usize)) {
                        None => true,
                        Some(process) => self
                            .socket_owner_start_times
                            .get(pid)
                            .is_some_and(|start_time| *start_time != process.start_time()),
                    }
                })
            });
            if stale_owner_identity {
                let scan_started = Instant::now();
                if let Some(owners) = scan_proc_socket_owner_inodes() {
                    profile.owner_scan_us = profile
                        .owner_scan_us
                        .saturating_add(scan_started.elapsed().as_micros() as u64);
                    profile.owner_scanned = true;
                    let mut refresh_pids = Vec::new();
                    for row in &mut sockets {
                        let key = socket_ownership_key(row);
                        let pids = owners.get(&row.inode).cloned().unwrap_or_default();
                        row.pid = pids.first().copied().unwrap_or(0);
                        row.associated_pids = pids.clone();
                        refresh_pids.extend(pids.iter().map(|pid| Pid::from(*pid as usize)));
                        self.socket_owners.entries.insert(key, pids);
                    }
                    self.socket_owners.validated_at = Some(Instant::now());
                    refresh_pids.sort();
                    refresh_pids.dedup();
                    if !refresh_pids.is_empty() {
                        self.system.refresh_processes_specifics(
                            ProcessesToUpdate::Some(&refresh_pids),
                            true,
                            process_kind,
                        );
                    }
                }
            }
            self.socket_owner_start_times = sockets
                .iter()
                .flat_map(|socket| socket.associated_pids.iter().copied())
                .filter_map(|pid| {
                    self.system
                        .process(Pid::from(pid as usize))
                        .map(|process| (pid, process.start_time()))
                })
                .collect();
        }

        let row_loop_started = crate::profile::start(profiling);
        let mut seen_resolution_inodes = HashSet::new();
        let mut seen_process_keys = HashSet::new();
        let mut seen_process_ids = HashSet::new();
        let mut tick_process_keys: HashMap<u32, Option<Arc<ProcessIdentityKey>>> = HashMap::new();
        for socket in sockets {
            if socket.remote_ip.is_empty() && !(socket.listen && show_listen) {
                continue;
            }
            if socket.listen && !show_listen {
                continue;
            }
            // TIME_WAIT sockets are kernel-held endings rather than live process connections.
            // They usually have no owning PID, so displaying them creates a large misleading
            // synthetic "system" application and makes active-connection lists unstable.
            if socket.state == "TIME_WAIT" {
                continue;
            }

            let process_resolution_started = crate::profile::start(profiling);
            let process = if socket.pid != 0 {
                self.system.process(Pid::from(socket.pid as usize))
            } else {
                None
            };
            let process_key = if socket.pid == 0 {
                None
            } else if let Some(process_key) = tick_process_keys.get(&socket.pid) {
                process_key.clone()
            } else {
                let process_key = process.map(|process| {
                    current_process_identity(
                        &mut self.process_identities,
                        process,
                        self.process_config_generation,
                    )
                });
                tick_process_keys.insert(socket.pid, process_key.clone());
                process_key
            };
            let cached_resolution = if socket.inode == 0 {
                None
            } else {
                self.resolution_cache
                    .get(&socket.inode)
                    .filter(|cached| {
                        cached_connection_resolution_matches(cached, &socket, &process_key)
                    })
                    .map(|cached| cached.identity.clone())
            };
            let (mut app, exe, cacheable_resolution, process_cache_hit, cached_service) =
                if let Some(identity) = cached_resolution {
                    crate::profile::add_micros(
                        &mut profile.process_resolution_us,
                        process_resolution_started,
                    );
                    profile.resolution_cache_hits += 1;
                    (
                        identity.app,
                        identity.exe,
                        true,
                        false,
                        Some((identity.service, identity.service_category)),
                    )
                } else {
                    let (app, exe, cacheable, process_hit) = match (process, process_key.as_ref()) {
                        (Some(process), Some(identity)) => Self::process_attribution(
                            &self.system,
                            process,
                            identity,
                            &self.process_config,
                            &mut self.process_attributions,
                        ),
                        _ => (
                            if socket.pid == 0 {
                                "system".into()
                            } else {
                                format!("pid {pid}", pid = socket.pid)
                            },
                            String::new(),
                            true,
                            false,
                        ),
                    };
                    crate::profile::add_micros(
                        &mut profile.process_resolution_us,
                        process_resolution_started,
                    );
                    (app, exe, cacheable, process_hit, None)
                };
            if process_cache_hit {
                profile.process_cache_hits += 1;
            }
            if let Some(process_key) = process_key.as_ref() {
                seen_process_ids.insert(process_key.pid);
                seen_process_keys.insert(Arc::clone(process_key));
            }
            if socket.inode != 0 {
                seen_resolution_inodes.insert(socket.inode);
            }

            let dns_host_started = crate::profile::start(profiling);
            let remote_host = if socket.remote_ip.is_empty() {
                "-".into()
            } else if let Ok(ip) = socket.remote_ip.parse::<IpAddr>() {
                self.host(ip)
            } else {
                socket.remote_ip.clone()
            };
            crate::profile::add_micros(&mut profile.dns_host_us, dns_host_started);

            let (service, service_category) = if let Some(cached) = cached_service {
                cached
            } else {
                let service_lookup_started = crate::profile::start(profiling);
                let (service, service_category, use_local_service) =
                    self.service_identity(&socket.proto, socket.local_port, socket.remote_port);
                crate::profile::add_micros(&mut profile.service_lookup_us, service_lookup_started);
                app = inferred_system_service_name(&app, &service, use_local_service);
                if cacheable_resolution && socket.inode != 0 {
                    self.resolution_cache.insert(
                        socket.inode,
                        CachedConnectionResolution {
                            key: ConnectionResolutionKey {
                                pid: socket.pid,
                                proto: socket.proto.clone(),
                                local_ip: socket.local_ip.clone(),
                                local_port: socket.local_port,
                                remote_ip: socket.remote_ip.clone(),
                                remote_port: socket.remote_port,
                                process: process_key.clone(),
                            },
                            identity: ResolvedSocketIdentity {
                                app: app.clone(),
                                exe: exe.clone(),
                                service: service.clone(),
                                service_category: service_category.clone(),
                            },
                        },
                    );
                }
                (service, service_category)
            };

            let is_local = socket
                .remote_ip
                .parse::<IpAddr>()
                .map(is_private_or_local)
                .unwrap_or(false);
            // Keep the established five-field public key format byte-for-byte.
            // Local IP belongs to the internal resolution key, but changing the
            // persisted/activity key shape would split connection lifecycle
            // history outside this performance row's scope.
            let key = connection_row_key(
                socket.pid,
                &socket.proto,
                socket.local_port,
                &socket.remote_ip,
                socket.remote_port,
            );
            rows.insert(
                key.clone(),
                Connection {
                    key,
                    app,
                    exe,
                    pid: socket.pid,
                    proto: socket.proto,
                    local_ip: socket.local_ip,
                    local_port: socket.local_port,
                    remote_ip: socket.remote_ip,
                    remote_port: socket.remote_port,
                    remote_host,
                    state: socket.state,
                    is_local,
                    service,
                    service_category,
                },
            );
        }
        // Resolution state is a delta cache for live rows, not historical truth.
        // Entries for sockets/processes absent from this snapshot are removed
        // immediately; a later identical tuple is resolved from current process
        // identity instead of resurrecting stale attribution.
        retain_active_keys(&mut self.resolution_cache, &seen_resolution_inodes);
        retain_active_keys(&mut self.process_attributions, &seen_process_keys);
        retain_active_keys(&mut self.process_identities, &seen_process_ids);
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

fn collector_interval_ms(configured_interval_ms: u64, hidden: bool) -> u64 {
    if hidden {
        configured_interval_ms.max(10_000)
    } else {
        configured_interval_ms
    }
}

pub fn collector_loop(db: Arc<Db>, tx: Sender<Snapshot>, control: Arc<crate::ControlState>) {
    crate::background_worker_priority();
    let mut collector = Collector::new(db);
    loop {
        let visibility_revision = control.visibility_revision();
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
        let hidden = control.hidden.load(std::sync::atomic::Ordering::Relaxed);
        let interval = Duration::from_millis(collector_interval_ms(configured_interval, hidden));
        let spent = started.elapsed();
        if spent < interval {
            // Visibility transitions are rare genuine signals. Waiting on the
            // revision instead of blindly sleeping prevents a just-shown window
            // from inheriting the remainder of a ten-second hidden backoff.
            let _ = control.wait_for_visibility_change(visibility_revision, Some(interval - spent));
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
    fn wildcard_match_preserves_anchor_and_order_semantics() {
        assert!(super::wildcard_match("*", "anything"));
        assert!(super::wildcard_match("browser", "Browser"));
        assert!(!super::wildcard_match("browser", "web-browser"));
        assert!(!super::wildcard_match("browser", "browser-helper"));
        assert!(super::wildcard_match("foo*bar", "fooxbar"));
        assert!(!super::wildcard_match("foo*bar", "xfooxbar"));
        assert!(!super::wildcard_match("foo*bar", "fooxbarz"));
        assert!(super::wildcard_match("*bar", "xbar"));
        assert!(super::wildcard_match("foo*", "foox"));
        assert!(super::wildcard_match("a*b*c", "axxbyyc"));
        assert!(!super::wildcard_match("a*b*c", "axxcyb"));
    }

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

    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        target_endian = "little"
    ))]
    #[test]
    fn pf09_linux_proc_socket_rows_match_the_netlink_shape() {
        let tcp = super::parse_proc_socket_line(
            b"0: 0100007F:9C46 02000080:01BB 01 00000000:00000000 00:00000000 00000000 1000 0 123456 1 0000000000000000 100 0 0 10 0",
            false,
            true,
        )
        .expect("valid TCP row");
        assert_eq!(tcp.proto, "TCP");
        assert_eq!(tcp.local_ip, "127.0.0.1");
        assert_eq!(tcp.local_port, 40006);
        assert_eq!(tcp.remote_ip, "128.0.0.2");
        assert_eq!(tcp.remote_port, 443);
        assert_eq!(tcp.state, "ESTABLISHED");
        assert_eq!(tcp.inode, 123456);
        assert!(!tcp.listen);

        let tcp6 = super::parse_proc_socket_line(
            b"2: 0000000000000000FFFF00000100007F:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 1923809 1 0000000000000000 100 0 0 10 0",
            true,
            true,
        )
        .expect("valid TCP6 row");
        assert_eq!(tcp6.local_ip, "::ffff:127.0.0.1");
        assert_eq!(tcp6.local_port, 80);
        assert_eq!(tcp6.remote_ip, "");
        assert_eq!(tcp6.remote_port, 0);
        assert_eq!(tcp6.state, "LISTEN");
        assert!(tcp6.listen);

        let udp = super::parse_proc_socket_line(
            b"0: 0100007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 4567 1 0000000000000000 100 0 0 10 0",
            false,
            false,
        )
        .expect("valid UDP row");
        assert_eq!(udp.proto, "UDP");
        assert_eq!(udp.remote_ip, "");
        assert_eq!(udp.remote_port, 0);
        assert_eq!(udp.state, "UDP");
        assert!(!udp.listen);

        assert!(
            super::parse_proc_socket_line(b"0: 0100007F:0035", false, true).is_none(),
            "truncated kernel-shaped rows fail closed instead of inventing identity"
        );
    }

    #[test]
    fn pf09_cached_resolution_lookup_still_validates_the_complete_identity() {
        let process = std::sync::Arc::new(super::ProcessIdentityKey {
            pid: 42,
            start_time: 100,
            raw_name: "app".into(),
            exe: "/usr/bin/app".into(),
            cmd: vec!["app".into()],
            config_generation: 3,
        });
        let key = super::ConnectionResolutionKey {
            pid: 42,
            proto: "TCP".into(),
            local_ip: "192.168.1.2".into(),
            local_port: 41000,
            remote_ip: "192.0.2.10".into(),
            remote_port: 443,
            process: Some(process),
        };
        let cached = super::CachedConnectionResolution {
            key: key.clone(),
            identity: super::ResolvedSocketIdentity {
                app: "app".into(),
                exe: "/usr/bin/app".into(),
                service: "https".into(),
                service_category: "web".into(),
            },
        };
        let socket = super::SocketTableRow {
            pid: 42,
            associated_pids: vec![42],
            inode: 100,
            proto: "TCP".into(),
            local_ip: "192.168.1.2".into(),
            local_port: 41000,
            remote_ip: "192.0.2.10".into(),
            remote_port: 443,
            state: "ESTABLISHED".into(),
            listen: false,
        };
        assert!(super::cached_connection_resolution_matches(
            &cached,
            &socket,
            &key.process
        ));
        for changed in [
            super::SocketTableRow {
                local_ip: "192.168.1.3".into(),
                ..socket.clone()
            },
            super::SocketTableRow {
                remote_ip: "192.0.2.11".into(),
                ..socket.clone()
            },
            super::SocketTableRow {
                remote_port: 444,
                ..socket.clone()
            },
            super::SocketTableRow {
                pid: 43,
                ..socket.clone()
            },
        ] {
            assert!(
                !super::cached_connection_resolution_matches(&cached, &changed, &key.process),
                "integer inode lookup is only an index, never a replacement for exact identity validation"
            );
        }
        assert!(
            !super::cached_connection_resolution_matches(&cached, &socket, &None),
            "process identity remains part of the validation"
        );
    }

    #[test]
    fn pf09_socket_ownership_key_is_precise_but_state_independent() {
        fn row(inode: u32, local_ip: &str, remote_port: u16, state: &str) -> super::SocketTableRow {
            super::SocketTableRow {
                pid: 42,
                associated_pids: vec![42],
                inode,
                proto: "TCP".into(),
                local_ip: local_ip.into(),
                local_port: 41000,
                remote_ip: "192.0.2.10".into(),
                remote_port,
                state: state.into(),
                listen: false,
            }
        }

        let established = row(100, "192.168.1.2", 443, "ESTABLISHED");
        let closing = row(100, "192.168.1.2", 443, "CLOSE_WAIT");
        assert_eq!(
            super::socket_ownership_key(&established),
            super::socket_ownership_key(&closing),
            "TCP state transitions remain the same kernel socket"
        );
        assert_ne!(
            super::socket_ownership_key(&established),
            super::socket_ownership_key(&row(101, "192.168.1.2", 443, "ESTABLISHED")),
            "socket inode changes invalidate owner reuse"
        );
        assert_ne!(
            super::socket_ownership_key(&established),
            super::socket_ownership_key(&row(100, "192.168.1.3", 443, "ESTABLISHED")),
            "local bind address is part of precise socket identity"
        );
        assert_ne!(
            super::socket_ownership_key(&established),
            super::socket_ownership_key(&row(100, "192.168.1.2", 444, "ESTABLISHED")),
            "remote tuple changes invalidate owner reuse"
        );
    }

    #[test]
    fn pf09_rows_that_cannot_be_emitted_do_not_request_owner_identity() {
        fn row(remote_ip: &str, state: &str, listen: bool) -> super::SocketTableRow {
            super::SocketTableRow {
                pid: 42,
                associated_pids: vec![42],
                inode: 100,
                proto: "TCP".into(),
                local_ip: "192.168.1.2".into(),
                local_port: 41000,
                remote_ip: remote_ip.into(),
                remote_port: if remote_ip.is_empty() { 0 } else { 443 },
                state: state.into(),
                listen,
            }
        }

        assert!(super::socket_row_can_be_emitted(
            &row("192.0.2.10", "ESTABLISHED", false),
            false
        ));
        assert!(super::socket_row_can_be_emitted(
            &row("", "LISTEN", true),
            true
        ));
        assert!(!super::socket_row_can_be_emitted(
            &row("", "LISTEN", true),
            false
        ));
        assert!(!super::socket_row_can_be_emitted(
            &row("", "UDP", false),
            true
        ));
        assert!(!super::socket_row_can_be_emitted(
            &row("192.0.2.10", "TIME_WAIT", false),
            false
        ));
    }

    #[test]
    fn pf09_owner_scan_needed_only_for_unknown_or_expired_socket_keys() {
        let key = super::SocketOwnershipKey {
            inode: 10,
            proto: "TCP".into(),
            local_ip: "192.168.1.2".into(),
            local_port: 40000,
            remote_ip: "192.0.2.10".into(),
            remote_port: 443,
        };
        let mut cache = super::SocketOwnershipCache::default();
        let now = std::time::Instant::now();
        assert!(cache.scan_needed(std::slice::from_ref(&key), now));
        cache.entries.insert(key.clone(), vec![42]);
        cache.validated_at = Some(now);
        assert!(!cache.scan_needed(std::slice::from_ref(&key), now));

        let unknown = super::SocketOwnershipKey {
            inode: 11,
            ..key.clone()
        };
        assert!(cache.scan_needed(&[key.clone(), unknown], now));

        let ownerless = super::SocketOwnershipKey {
            inode: 0,
            ..key.clone()
        };
        assert!(
            !cache.scan_needed(&[ownerless], now),
            "inode-zero rows are kernel-owned endpoints that /proc fd scans cannot resolve"
        );
        let unvalidated_ownerless = super::SocketOwnershipCache::default();
        assert!(
            !unvalidated_ownerless.scan_needed(
                &[super::SocketOwnershipKey {
                    inode: 0,
                    ..key.clone()
                }],
                now
            ),
            "a table containing only inode-zero rows never needs an ownership scan"
        );

        assert!(
            cache.scan_needed(&[key], now + super::SOCKET_OWNER_REVALIDATE_INTERVAL),
            "periodic revalidation detects ownership transfer without tuple change"
        );
    }

    #[test]
    fn pf09_process_identity_invalidation_inputs_are_exact() {
        let base = super::ProcessIdentityKey {
            pid: 42,
            start_time: 100,
            raw_name: "app".into(),
            exe: "/usr/bin/app".into(),
            cmd: vec!["app".into()],
            config_generation: 3,
        };
        for changed in [
            super::ProcessIdentityKey {
                pid: 43,
                ..base.clone()
            },
            super::ProcessIdentityKey {
                start_time: 101,
                ..base.clone()
            },
            super::ProcessIdentityKey {
                raw_name: "other".into(),
                ..base.clone()
            },
            super::ProcessIdentityKey {
                exe: "/usr/bin/other".into(),
                ..base.clone()
            },
            super::ProcessIdentityKey {
                cmd: vec!["app".into(), "--other".into()],
                ..base.clone()
            },
            super::ProcessIdentityKey {
                config_generation: 4,
                ..base.clone()
            },
        ] {
            assert_ne!(base, changed);
        }
    }

    #[test]
    fn pf09_connection_resolution_key_includes_exact_tuple_and_process_identity() {
        let process = std::sync::Arc::new(super::ProcessIdentityKey {
            pid: 42,
            start_time: 100,
            raw_name: "app".into(),
            exe: "/usr/bin/app".into(),
            cmd: vec!["app".into()],
            config_generation: 3,
        });
        let base = super::ConnectionResolutionKey {
            pid: 42,
            proto: "TCP".into(),
            local_ip: "192.168.1.2".into(),
            local_port: 41000,
            remote_ip: "192.0.2.10".into(),
            remote_port: 443,
            process: Some(std::sync::Arc::clone(&process)),
        };
        assert_eq!(
            base,
            super::ConnectionResolutionKey {
                process: Some(process),
                ..base.clone()
            },
            "the same exact process identity remains cacheable"
        );
        for changed in [
            super::ConnectionResolutionKey {
                local_ip: "192.168.1.3".into(),
                ..base.clone()
            },
            super::ConnectionResolutionKey {
                local_port: 41001,
                ..base.clone()
            },
            super::ConnectionResolutionKey {
                remote_ip: "192.0.2.11".into(),
                ..base.clone()
            },
            super::ConnectionResolutionKey {
                remote_port: 444,
                ..base.clone()
            },
            super::ConnectionResolutionKey {
                process: None,
                ..base.clone()
            },
        ] {
            assert_ne!(base, changed);
        }
    }

    #[test]
    fn pf09_active_key_retention_removes_only_missing_socket_or_process_entries() {
        let mut entries = std::collections::HashMap::from([(1, "live"), (2, "stale")]);
        let active = std::collections::HashSet::from([1]);
        super::retain_active_keys(&mut entries, &active);
        assert_eq!(entries.get(&1), Some(&"live"));
        assert!(!entries.contains_key(&2));
    }

    #[test]
    fn pf09_connection_row_key_preserves_the_established_five_field_shape() {
        let key = super::connection_row_key(42, "TCP", 41000, "192.0.2.10", 443);
        let fields = key.split('|').collect::<Vec<_>>();
        assert_eq!(fields.len(), 5);
        assert_eq!(fields[0], "42");
        assert_eq!(fields[1], "TCP");
        assert_eq!(fields[2], "41000");
        assert_eq!(fields[3], "192.0.2.10");
        assert_eq!(fields[4], "443");
    }

    #[test]
    fn pf09_collector_hidden_backoff_preserves_visible_and_longer_intervals() {
        assert_eq!(super::collector_interval_ms(2_000, false), 2_000);
        assert_eq!(super::collector_interval_ms(2_000, true), 10_000);
        assert_eq!(super::collector_interval_ms(30_000, true), 30_000);
    }
}
