use crate::db::Db;
use crossbeam_channel::bounded;
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const MAX_PROBES_IN_FLIGHT: usize = 64;
pub const MAX_PROBES_PER_SECOND: u32 = 200;
pub const SCAN_WORKER_THREADS: usize = 24;
pub const MAX_TARGETS_PER_INTERFACE: usize = 254;
pub const MAX_SCAN_INTERFACES: usize = 8;
pub const MAX_ACTIVE_EVIDENCE: usize = 1024;
pub const SCAN_MEMORY_BUDGET_BYTES: usize = 5 * 1024 * 1024;
pub const TCP_SCAN_PORTS: [u16; 8] = [22, 80, 443, 445, 548, 631, 9100, 554];
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_millis(180);
const ICMP_TIMEOUT: Duration = Duration::from_millis(140);
const SSDP_LISTEN_TIME: Duration = Duration::from_millis(1200);
const MAX_SSDP_RESPONSES: usize = 32;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ActiveEvidence {
    pub ip: IpAddr,
    pub interface: String,
    pub open_ports: Vec<u16>,
    pub tcp_reachable: bool,
    pub icmp_reachable: bool,
    pub ssdp_server: String,
    pub ssdp_type: String,
    pub last_seen: i64,
}

impl Default for ActiveEvidence {
    fn default() -> Self {
        Self {
            ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            interface: String::new(),
            open_ports: Vec::new(),
            tcp_reachable: false,
            icmp_reachable: false,
            ssdp_server: String::new(),
            ssdp_type: String::new(),
            last_seen: 0,
        }
    }
}

impl ActiveEvidence {
    pub fn responsive(&self) -> bool {
        self.tcp_reachable
            || self.icmp_reachable
            || !self.open_ports.is_empty()
            || !self.ssdp_server.is_empty()
            || !self.ssdp_type.is_empty()
    }
}

#[derive(Clone, Debug, Default)]
pub struct LanDiscoveryStatus {
    pub enabled: bool,
    pub consent: bool,
    pub running: bool,
    pub targets: usize,
    pub probes_total: usize,
    pub probes_done: usize,
    pub probes_in_flight: usize,
    pub responsive_hosts: usize,
    pub last_started_at: i64,
    pub last_finished_at: i64,
    pub text: String,
}

pub struct LanDiscoveryState {
    status: Mutex<LanDiscoveryStatus>,
    evidence: Mutex<BTreeMap<IpAddr, ActiveEvidence>>,
    evidence_snapshot: Mutex<Arc<Vec<ActiveEvidence>>>,
    manual_generation: AtomicU64,
    stop_generation: AtomicU64,
    settings_generation: AtomicU64,
    wake: Mutex<()>,
    wake_condvar: Condvar,
}

impl LanDiscoveryState {
    fn new() -> Self {
        Self {
            status: Mutex::new(LanDiscoveryStatus {
                text: "Active LAN discovery off; passive neighbour table and mDNS only".into(),
                ..Default::default()
            }),
            evidence: Mutex::new(BTreeMap::new()),
            evidence_snapshot: Mutex::new(Arc::new(Vec::new())),
            manual_generation: AtomicU64::new(0),
            stop_generation: AtomicU64::new(0),
            settings_generation: AtomicU64::new(0),
            wake: Mutex::new(()),
            wake_condvar: Condvar::new(),
        }
    }

    pub fn request_scan(&self) {
        self.manual_generation.fetch_add(1, Ordering::Relaxed);
        self.notify_settings_changed();
    }

    pub fn stop_scan(&self) {
        self.stop_generation.fetch_add(1, Ordering::Relaxed);
        self.notify_settings_changed();
    }

    pub fn notify_settings_changed(&self) {
        self.settings_generation.fetch_add(1, Ordering::Relaxed);
        let _guard = self
            .wake
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.wake_condvar.notify_all();
    }

    fn wait_for_settings_change(&self, generation: u64, timeout: Option<Duration>) -> bool {
        let mut guard = self
            .wake
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while self.settings_generation.load(Ordering::Relaxed) == generation {
            if let Some(timeout) = timeout {
                if timeout.is_zero() {
                    return false;
                }
                let (next_guard, result) = self
                    .wake_condvar
                    .wait_timeout(guard, timeout)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                guard = next_guard;
                if result.timed_out()
                    && self.settings_generation.load(Ordering::Relaxed) == generation
                {
                    return false;
                }
            } else {
                guard = self
                    .wake_condvar
                    .wait(guard)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
            }
        }
        true
    }

    pub fn status(&self) -> LanDiscoveryStatus {
        self.status
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub fn evidence(&self) -> Vec<ActiveEvidence> {
        self.evidence
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .values()
            .cloned()
            .collect()
    }

    pub fn evidence_snapshot(&self) -> Arc<Vec<ActiveEvidence>> {
        Arc::clone(
            &self
                .evidence_snapshot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        )
    }

    pub fn clear_evidence(&self) {
        let mut evidence = self
            .evidence
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        evidence.clear();
        *self
            .evidence_snapshot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Arc::new(Vec::new());
    }

    fn set_status(&self, update: impl FnOnce(&mut LanDiscoveryStatus)) {
        let mut status = self
            .status
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        update(&mut status);
    }
}

pub type SharedLanDiscoveryState = Arc<LanDiscoveryState>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterfaceScanInput {
    pub name: String,
    pub networks: Vec<(IpAddr, u8)>,
    pub scope_id: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ScanTarget {
    pub interface: String,
    pub ip: IpAddr,
    pub source_ip: IpAddr,
    pub scope_id: u32,
}

#[derive(Clone, Debug, Default)]
pub struct InterfaceScanPlan {
    pub interface: String,
    pub targets: Vec<ScanTarget>,
    pub notes: Vec<String>,
    pub ssdp_bind: Option<Ipv4Addr>,
}

#[derive(Clone, Debug, Default)]
pub struct ScanPlan {
    pub interfaces: Vec<InterfaceScanPlan>,
    pub truncated_interfaces: usize,
}

impl ScanPlan {
    pub fn target_count(&self) -> usize {
        self.interfaces
            .iter()
            .map(|interface| interface.targets.len())
            .sum()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanTargetRejection {
    LoopbackUnspecifiedOrMulticast,
    NotPrivateLocalRange,
    InvalidPrefix,
    NoHostCapacity,
}

impl ScanTargetRejection {
    pub fn explanation(self) -> &'static str {
        match self {
            Self::LoopbackUnspecifiedOrMulticast => {
                "loopback, unspecified, and multicast addresses are not scan targets"
            }
            Self::NotPrivateLocalRange => {
                "only directly attached RFC1918, ULA, or link-local ranges are eligible"
            }
            Self::InvalidPrefix => "interface prefix is invalid",
            Self::NoHostCapacity => {
                "interface network has no other host addresses in the bounded scan range"
            }
        }
    }
}

pub fn scan_interface_enabled(selection: &str, name: &str) -> bool {
    let selection = selection.trim();
    if selection == "<none>" {
        return false;
    }
    if selection.is_empty() || selection == "*" {
        return true;
    }
    selection.lines().any(|selected| selected == name)
}

pub fn encode_scan_interface_selection(
    selected: &BTreeSet<String>,
    total_interfaces: usize,
) -> String {
    if selected.is_empty() {
        "<none>".into()
    } else if selected.len() >= total_interfaces {
        "*".into()
    } else {
        selected.iter().cloned().collect::<Vec<_>>().join("\n")
    }
}

pub fn validate_scan_network(addr: IpAddr, prefix: u8) -> Result<(), ScanTargetRejection> {
    if addr.is_loopback() || addr.is_unspecified() || addr.is_multicast() {
        return Err(ScanTargetRejection::LoopbackUnspecifiedOrMulticast);
    }
    match addr {
        IpAddr::V4(v4) => {
            if prefix > 32 {
                return Err(ScanTargetRejection::InvalidPrefix);
            }
            if !(v4.is_private() || v4.is_link_local()) {
                return Err(ScanTargetRejection::NotPrivateLocalRange);
            }
        }
        IpAddr::V6(v6) => {
            if prefix > 128 {
                return Err(ScanTargetRejection::InvalidPrefix);
            }
            if !(is_ula(v6) || is_ipv6_link_local(v6)) {
                return Err(ScanTargetRejection::NotPrivateLocalRange);
            }
        }
    }
    Ok(())
}

pub fn is_ula(addr: Ipv6Addr) -> bool {
    addr.segments()[0] & 0xfe00 == 0xfc00
}

pub fn is_ipv6_link_local(addr: Ipv6Addr) -> bool {
    addr.segments()[0] & 0xffc0 == 0xfe80
}

pub fn targets_for_network(
    interface: &str,
    addr: IpAddr,
    prefix: u8,
    scope_id: u32,
) -> Result<Vec<ScanTarget>, ScanTargetRejection> {
    validate_scan_network(addr, prefix)?;
    let mut targets = Vec::new();
    match addr {
        IpAddr::V4(v4) => {
            let scan_prefix = prefix.max(24);
            let host_bits = 32 - scan_prefix;
            let count = 1u32 << host_bits;
            let network = u32::from(v4) & (!0u32 << host_bits);
            for offset in 0..count {
                if count > 2 && (offset == 0 || offset + 1 == count) {
                    continue;
                }
                let candidate = Ipv4Addr::from(network + offset);
                if candidate == v4 {
                    continue;
                }
                targets.push(ScanTarget {
                    interface: interface.to_string(),
                    ip: IpAddr::V4(candidate),
                    source_ip: addr,
                    scope_id: 0,
                });
                if targets.len() >= MAX_TARGETS_PER_INTERFACE {
                    break;
                }
            }
        }
        IpAddr::V6(v6) => {
            let scan_prefix = prefix.max(120);
            let host_bits = 128 - scan_prefix;
            let count = 1u128 << host_bits;
            let network = ipv6_network_start(v6, scan_prefix);
            for offset in 0..count.min(256) {
                let candidate_bits = network + offset;
                let candidate = Ipv6Addr::from(candidate_bits);
                if candidate == v6 {
                    continue;
                }
                targets.push(ScanTarget {
                    interface: interface.to_string(),
                    ip: IpAddr::V6(candidate),
                    source_ip: addr,
                    scope_id,
                });
                if targets.len() >= MAX_TARGETS_PER_INTERFACE {
                    break;
                }
            }
        }
    }
    if targets.is_empty() {
        Err(ScanTargetRejection::NoHostCapacity)
    } else {
        Ok(targets)
    }
}

fn ipv6_network_start(addr: Ipv6Addr, prefix: u8) -> u128 {
    if prefix == 0 {
        return 0;
    }
    let shift = 128 - prefix;
    u128::from(addr) & (!0u128 << shift)
}

pub fn plan_scan(inputs: &[InterfaceScanInput], selection: &str) -> ScanPlan {
    let mut inputs = inputs.to_vec();
    inputs.sort_by(|left, right| left.name.cmp(&right.name));
    let selected_inputs = inputs
        .into_iter()
        .filter(|input| scan_interface_enabled(selection, &input.name))
        .collect::<Vec<_>>();
    let truncated_interfaces = selected_inputs.len().saturating_sub(MAX_SCAN_INTERFACES);
    let mut plan = ScanPlan {
        interfaces: Vec::new(),
        truncated_interfaces,
    };
    for input in selected_inputs.into_iter().take(MAX_SCAN_INTERFACES) {
        let mut interface_plan = InterfaceScanPlan {
            interface: input.name.clone(),
            targets: Vec::new(),
            notes: Vec::new(),
            ssdp_bind: None,
        };
        let mut by_ip = BTreeMap::<IpAddr, ScanTarget>::new();
        for (addr, prefix) in input.networks {
            if let IpAddr::V4(v4) = addr
                && (v4.is_private() || v4.is_link_local())
                && interface_plan.ssdp_bind.is_none()
            {
                interface_plan.ssdp_bind = Some(v4);
            }
            match targets_for_network(&input.name, addr, prefix, input.scope_id) {
                Ok(targets) => {
                    for target in targets {
                        by_ip.entry(target.ip).or_insert(target);
                    }
                }
                Err(rejection) => {
                    interface_plan
                        .notes
                        .push(format!("{addr}/{prefix}: {}", rejection.explanation()));
                }
            }
        }
        interface_plan.targets = by_ip.into_values().collect();
        interface_plan.targets.truncate(MAX_TARGETS_PER_INTERFACE);
        plan.interfaces.push(interface_plan);
    }
    plan
}

#[derive(Debug)]
pub struct ProbeBudget {
    max_in_flight: usize,
    max_per_second: u32,
    in_flight: usize,
    last_acquired: Option<Instant>,
}

impl ProbeBudget {
    pub fn new(max_in_flight: usize, max_per_second: u32) -> Self {
        Self {
            max_in_flight,
            max_per_second,
            in_flight: 0,
            last_acquired: None,
        }
    }

    pub fn try_acquire(&mut self) -> bool {
        self.try_acquire_at(Instant::now())
    }

    pub fn try_acquire_at(&mut self, now: Instant) -> bool {
        if self.max_per_second == 0 || self.in_flight >= self.max_in_flight {
            return false;
        }
        let spacing = Duration::from_nanos(1_000_000_000 / u64::from(self.max_per_second));
        if self
            .last_acquired
            .is_some_and(|last| now.saturating_duration_since(last) < spacing)
        {
            return false;
        }
        self.in_flight += 1;
        self.last_acquired = Some(now);
        true
    }

    pub fn release(&mut self) {
        self.in_flight = self.in_flight.saturating_sub(1);
    }

    pub fn in_flight(&self) -> usize {
        self.in_flight
    }
}

fn scan_tasks(plan: &ScanPlan) -> impl Iterator<Item = ProbeTask> + '_ {
    let ssdp = plan.interfaces.iter().filter_map(|interface| {
        interface.ssdp_bind.map(|bind| ProbeTask::Ssdp {
            interface: interface.interface.clone(),
            bind,
        })
    });
    let icmp = plan.interfaces.iter().flat_map(|interface| {
        interface
            .targets
            .iter()
            .filter(|target| target.ip.is_ipv4())
            .map(|target| ProbeTask::Icmp {
                target: target.clone(),
            })
    });
    let tcp = TCP_SCAN_PORTS.into_iter().flat_map(move |port| {
        plan.interfaces.iter().flat_map(move |interface| {
            interface.targets.iter().map(move |target| ProbeTask::Tcp {
                target: target.clone(),
                port,
            })
        })
    });
    ssdp.chain(icmp).chain(tcp)
}

#[derive(Clone, Debug)]
enum ProbeTask {
    Ssdp { interface: String, bind: Ipv4Addr },
    Icmp { target: ScanTarget },
    Tcp { target: ScanTarget, port: u16 },
}

#[derive(Clone, Debug, Default)]
struct ProbeOutput {
    evidence: Vec<ActiveEvidence>,
}

pub fn load_settings(db: &Db) -> LanDiscoverySettings {
    LanDiscoverySettings {
        enabled: db.get_setting("lan_discovery_enabled", "0") == "1",
        consent: db.get_setting("lan_discovery_consent", "0") == "1",
        interface_selection: db.get_setting("lan_discovery_interfaces", ""),
        scan_interval_minutes: db
            .get_setting("lan_discovery_interval_minutes", "0")
            .parse::<u32>()
            .unwrap_or(0)
            .min(24 * 60),
        retention_days: retention_days(db),
    }
}

pub fn retention_days(db: &Db) -> u32 {
    db.get_setting("lan_device_retention_days", "30")
        .parse::<u32>()
        .unwrap_or(30)
        .min(3650)
}

#[derive(Clone, Debug, Default)]
pub struct LanDiscoverySettings {
    pub enabled: bool,
    pub consent: bool,
    pub interface_selection: String,
    pub scan_interval_minutes: u32,
    pub retention_days: u32,
}

pub fn start_lan_discovery_worker(db: Arc<Db>) -> SharedLanDiscoveryState {
    let shared = Arc::new(LanDiscoveryState::new());
    let worker_shared = Arc::clone(&shared);
    crate::control::spawn_named("snm-lan-scan", move || discovery_loop(db, worker_shared));
    shared
}

fn discovery_loop(db: Arc<Db>, shared: SharedLanDiscoveryState) {
    let mut seen_manual = 0;
    let mut seen_settings_generation = u64::MAX;
    let mut settings = LanDiscoverySettings::default();
    let mut last_scan_started = 0_i64;
    loop {
        let settings_generation = shared.settings_generation.load(Ordering::Relaxed);
        if settings_generation != seen_settings_generation {
            settings = load_settings(&db);
            seen_settings_generation = settings_generation;
        }
        if !settings.enabled || !settings.consent {
            shared.clear_evidence();
            shared.set_status(|status| {
                status.enabled = settings.enabled;
                status.consent = settings.consent;
                status.running = false;
                if settings.enabled && !settings.consent {
                    status.text =
                        "Active LAN discovery is stored enabled but still needs first-use consent"
                            .into();
                } else {
                    status.text =
                        "Active LAN discovery off; passive neighbour table and mDNS only".into();
                }
            });
            seen_manual = shared.manual_generation.load(Ordering::Relaxed);
            shared.wait_for_settings_change(settings_generation, None);
            continue;
        }

        let now = unix_now();
        let manual = shared.manual_generation.load(Ordering::Relaxed);
        let manual_requested = manual != seen_manual;
        let interval_due = settings.scan_interval_minutes != 0
            && now.saturating_sub(last_scan_started)
                >= i64::from(settings.scan_interval_minutes) * 60;
        if manual_requested || interval_due {
            seen_manual = manual;
            last_scan_started = now;
            run_one_scan(&shared, &settings, now);
        } else {
            shared.set_status(|status| {
                status.enabled = true;
                status.consent = true;
                if !status.running && status.text.is_empty() {
                    status.text =
                        "Active LAN discovery ready; use Scan now or configure an interval".into();
                }
            });
        }
        let wait = if settings.scan_interval_minutes == 0 {
            None
        } else {
            let interval = i64::from(settings.scan_interval_minutes) * 60;
            let remaining = interval.saturating_sub(unix_now().saturating_sub(last_scan_started));
            Some(Duration::from_secs(remaining.max(0) as u64))
        };
        shared.wait_for_settings_change(settings_generation, wait);
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn current_interface_inputs() -> Vec<InterfaceScanInput> {
    unix_interface_inputs()
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn current_interface_inputs() -> Vec<InterfaceScanInput> {
    let Ok(mut networks) = sysinfo::Networks::new_with_refreshed_list() else {
        return Vec::new();
    };
    networks.refresh(true);
    (&networks)
        .into_iter()
        .map(|(name, network)| InterfaceScanInput {
            name: name.to_string_lossy().into_owned(),
            networks: network
                .ip_networks()
                .iter()
                .map(|ip_network| (ip_network.addr, ip_network.prefix))
                .collect(),
            scope_id: interface_index(&name.to_string_lossy()),
        })
        .collect()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
struct IfaddrsGuard(*mut libc::ifaddrs);

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl Drop for IfaddrsGuard {
    fn drop(&mut self) {
        unsafe { libc::freeifaddrs(self.0) }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn unix_interface_inputs() -> Vec<InterfaceScanInput> {
    let mut first = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut first) } != 0 || first.is_null() {
        return Vec::new();
    }
    let _guard = IfaddrsGuard(first);
    let mut inputs = BTreeMap::<String, (BTreeSet<(IpAddr, u8)>, u32)>::new();
    let mut current = first;
    while !current.is_null() {
        let ifaddr = unsafe { &*current };
        current = ifaddr.ifa_next;
        if ifaddr.ifa_name.is_null() {
            continue;
        }
        let name_bytes = unsafe { std::ffi::CStr::from_ptr(ifaddr.ifa_name) }.to_bytes();
        let name_bytes = if let Some(colon) = name_bytes.iter().rposition(|byte| *byte == b':') {
            &name_bytes[..colon]
        } else {
            name_bytes
        };
        if name_bytes.is_empty() {
            continue;
        }
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        let Some(addr) = sockaddr_ip(ifaddr.ifa_addr) else {
            continue;
        };
        let Some(mask) = sockaddr_ip(ifaddr.ifa_netmask) else {
            continue;
        };
        let Some(prefix) = ip_mask_prefix(addr, mask) else {
            continue;
        };
        let scope_id = interface_index(&name);
        let entry = inputs
            .entry(name)
            .or_insert_with(|| (BTreeSet::new(), scope_id));
        entry.0.insert((addr, prefix));
    }
    inputs
        .into_iter()
        .map(|(name, (networks, scope_id))| InterfaceScanInput {
            name,
            networks: networks.into_iter().collect(),
            scope_id,
        })
        .collect()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn sockaddr_ip(sockaddr: *const libc::sockaddr) -> Option<IpAddr> {
    if sockaddr.is_null() {
        return None;
    }
    let family =
        unsafe { std::ptr::addr_of!((*sockaddr).sa_family).read_unaligned() } as libc::c_int;
    match family {
        libc::AF_INET => {
            let addr = unsafe { std::ptr::read_unaligned(sockaddr.cast::<libc::sockaddr_in>()) };
            Some(IpAddr::V4(Ipv4Addr::from(
                addr.sin_addr.s_addr.to_ne_bytes(),
            )))
        }
        libc::AF_INET6 => {
            let addr = unsafe { std::ptr::read_unaligned(sockaddr.cast::<libc::sockaddr_in6>()) };
            Some(IpAddr::V6(Ipv6Addr::from(addr.sin6_addr.s6_addr)))
        }
        _ => None,
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn ip_mask_prefix(addr: IpAddr, mask: IpAddr) -> Option<u8> {
    match (addr, mask) {
        (IpAddr::V4(_), IpAddr::V4(mask)) => ipv4_mask_prefix(mask),
        (IpAddr::V6(_), IpAddr::V6(mask)) => ipv6_mask_prefix(mask),
        _ => None,
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn ipv4_mask_prefix(mask: Ipv4Addr) -> Option<u8> {
    let mut bits = u32::from(mask);
    let mut prefix = 0u8;
    while bits & 0x8000_0000 != 0 {
        prefix += 1;
        bits <<= 1;
    }
    (bits == 0).then_some(prefix)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn ipv6_mask_prefix(mask: Ipv6Addr) -> Option<u8> {
    let octets = mask.octets();
    let mut prefix = 0u8;
    let mut saw_zero = false;
    for bit in 0..128 {
        let set = octets[bit / 8] & (0x80 >> (bit % 8)) != 0;
        if set {
            if saw_zero {
                return None;
            }
            prefix += 1;
        } else {
            saw_zero = true;
        }
    }
    Some(prefix)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn interface_index(name: &str) -> u32 {
    let Ok(name) = std::ffi::CString::new(name) else {
        return 0;
    };
    unsafe { libc::if_nametoindex(name.as_ptr()) }
}

#[cfg(target_os = "windows")]
fn interface_index(name: &str) -> u32 {
    let Ok(name) = std::ffi::CString::new(name) else {
        return 0;
    };
    unsafe { windows_sys::Win32::NetworkManagement::IpHelper::if_nametoindex(name.as_ptr().cast()) }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn interface_index(_name: &str) -> u32 {
    0
}

fn run_one_scan(shared: &SharedLanDiscoveryState, settings: &LanDiscoverySettings, started: i64) {
    let interfaces = current_interface_inputs();
    let plan = plan_scan(&interfaces, &settings.interface_selection);
    let target_count = plan.target_count();
    let generation = shared.stop_generation.load(Ordering::Relaxed);
    let scan_id = format!(
        "{} interface(s), {} target(s)",
        plan.interfaces.len(),
        target_count
    );
    if target_count == 0 && plan.interfaces.iter().all(|item| item.ssdp_bind.is_none()) {
        shared.set_status(|status| {
            status.enabled = true;
            status.consent = true;
            status.running = false;
            status.targets = 0;
            status.probes_done = 0;
            status.probes_total = 0;
            status.probes_in_flight = 0;
            status.responsive_hosts = 0;
            status.last_finished_at = unix_now();
            status.text = format!(
                "Active scan found no eligible directly attached private targets; public, loopback, unselected, or unavailable interfaces are never scanned{}",
                scan_rejection_suffix(&plan)
            );
        });
        return;
    }

    shared.set_status(|status| {
        status.enabled = true;
        status.consent = true;
        status.running = true;
        status.targets = target_count;
        status.probes_done = 0;
        status.probes_total = 0;
        status.probes_in_flight = 0;
        status.responsive_hosts = 0;
        status.last_started_at = started;
        status.text = format!("Active LAN scan starting: {scan_id}");
    });

    let probe_total = scan_tasks(&plan).count();
    shared.set_status(|status| {
        status.probes_total = probe_total;
        status.text = format!(
            "Active LAN scanning {scan_id}: {probe_total} bounded probes, at most {MAX_PROBES_IN_FLIGHT} in flight and {MAX_PROBES_PER_SECOND}/s"
        );
    });

    let (tx, rx) = bounded::<ProbeTask>(MAX_PROBES_IN_FLIGHT * 2);
    let budget = Arc::new(Mutex::new(ProbeBudget::new(
        MAX_PROBES_IN_FLIGHT,
        MAX_PROBES_PER_SECOND,
    )));
    let scan_evidence = Arc::new(Mutex::new(BTreeMap::<IpAddr, ActiveEvidence>::new()));
    let completed = Arc::new(AtomicU64::new(0));
    let responsive = Arc::new(AtomicU64::new(0));
    let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));

    let worker_threads = SCAN_WORKER_THREADS
        .min(MAX_PROBES_IN_FLIGHT)
        .min(probe_total.max(1));
    thread::scope(|scope| {
        for _ in 0..worker_threads {
            let rx = rx.clone();
            let budget = Arc::clone(&budget);
            let scan_evidence = Arc::clone(&scan_evidence);
            let completed = Arc::clone(&completed);
            let responsive = Arc::clone(&responsive);
            let cancelled = Arc::clone(&cancelled);
            let shared = Arc::clone(shared);
            let scan_id = scan_id.clone();
            let stop_generation = generation;
            scope.spawn(move || {
                while let Ok(task) = rx.recv() {
                    if cancelled.load(Ordering::Relaxed)
                        || shared.stop_generation.load(Ordering::Relaxed) != stop_generation
                    {
                        cancelled.store(true, Ordering::Relaxed);
                        budget
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .release();
                        continue;
                    }
                    let output = execute_probe(task);
                    if !output.evidence.is_empty() {
                        let mut evidence_map = scan_evidence
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        let mut newly_responsive = 0usize;
                        for evidence in output.evidence {
                            if evidence.responsive() && !evidence_map.contains_key(&evidence.ip) {
                                newly_responsive += 1;
                            }
                            merge_evidence_entry(&mut evidence_map, evidence);
                        }
                        if newly_responsive != 0 {
                            responsive.fetch_add(newly_responsive as u64, Ordering::Relaxed);
                        }
                        trim_evidence_map(&mut evidence_map);
                    }
                    budget
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .release();
                    let done = completed.fetch_add(1, Ordering::Relaxed) + 1;
                    if done.is_multiple_of(16) || done as usize == probe_total {
                        shared.set_status(|status| {
                            status.probes_done = done as usize;
                            status.probes_in_flight = budget
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner())
                                .in_flight();
                            status.responsive_hosts = responsive.load(Ordering::Relaxed) as usize;
                            status.text = format!(
                                "Active LAN scanning {scan_id}: {done}/{probe_total} probes complete, {} responsive observation(s)",
                                status.responsive_hosts
                            );
                        });
                    }
                }
            });
        }

        'produce: for task in scan_tasks(&plan) {
            loop {
                if shared.stop_generation.load(Ordering::Relaxed) != generation {
                    cancelled.store(true, Ordering::Relaxed);
                    break 'produce;
                }
                let acquired = budget
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .try_acquire();
                if acquired {
                    if tx.send(task).is_err() {
                        cancelled.store(true, Ordering::Relaxed);
                        break 'produce;
                    }
                    break;
                }
                thread::sleep(Duration::from_millis(2));
            }
        }
        drop(tx);
    });

    let was_cancelled = cancelled.load(Ordering::Relaxed)
        || shared.stop_generation.load(Ordering::Relaxed) != generation;
    let merged = {
        let mut evidence_map = scan_evidence
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        std::mem::take(&mut *evidence_map)
    };
    let scanned_targets = plan
        .interfaces
        .iter()
        .flat_map(|interface| interface.targets.iter().map(|target| target.ip))
        .collect::<BTreeSet<_>>();
    merge_shared_evidence(shared, merged, &scanned_targets, !was_cancelled);
    let finished = unix_now();
    let status_snapshot = shared.status();
    shared.set_status(|status| {
        status.enabled = true;
        status.consent = true;
        status.running = false;
        status.probes_done = completed.load(Ordering::Relaxed) as usize;
        status.responsive_hosts = responsive.load(Ordering::Relaxed) as usize;
        status.probes_in_flight = 0;
        status.last_finished_at = finished;
        status.text = if was_cancelled {
            format!(
                "Active LAN scan stopped by user after {}/{} probes; existing passive evidence remains local",
                status.probes_done, status.probes_total
            )
        } else {
            format!(
                "Active LAN scan finished in {}s: {} target(s), {} probes, {} responsive observation(s); passive monitoring continues{}",
                finished.saturating_sub(started),
                status.targets,
                status.probes_total,
                status_snapshot.responsive_hosts,
                scan_rejection_suffix(&plan)
            )
        };
    });
}

fn scan_rejection_suffix(plan: &ScanPlan) -> String {
    let notes = plan
        .interfaces
        .iter()
        .flat_map(|interface| interface.notes.iter().cloned())
        .take(3)
        .collect::<Vec<_>>();
    let mut suffix = String::new();
    if !notes.is_empty() {
        suffix.push_str("; skipped ");
        suffix.push_str(&notes.join("; "));
    }
    if plan.truncated_interfaces != 0 {
        suffix.push_str(&format!(
            "; {} additional interface(s) beyond the bounded scan interface limit were not scanned",
            plan.truncated_interfaces
        ));
    }
    suffix
}

fn trim_evidence_map(map: &mut BTreeMap<IpAddr, ActiveEvidence>) {
    while map.len() > MAX_ACTIVE_EVIDENCE {
        let Some(oldest) = map
            .iter()
            .min_by_key(|(_, evidence)| evidence.last_seen)
            .map(|(ip, _)| *ip)
        else {
            break;
        };
        map.remove(&oldest);
    }
}

fn merge_evidence_entry(map: &mut BTreeMap<IpAddr, ActiveEvidence>, evidence: ActiveEvidence) {
    if evidence.ip.is_unspecified() || evidence.ip.is_multicast() {
        return;
    }
    let entry = map.entry(evidence.ip).or_insert_with(|| ActiveEvidence {
        ip: evidence.ip,
        interface: evidence.interface.clone(),
        ..Default::default()
    });
    if entry.interface.is_empty() {
        entry.interface = evidence.interface.clone();
    }
    for port in evidence.open_ports {
        if !entry.open_ports.contains(&port) && entry.open_ports.len() < 32 {
            entry.open_ports.push(port);
        }
    }
    entry.open_ports.sort_unstable();
    entry.tcp_reachable |= evidence.tcp_reachable;
    entry.icmp_reachable |= evidence.icmp_reachable;
    if entry.ssdp_server.is_empty() {
        entry.ssdp_server = evidence.ssdp_server;
    }
    if entry.ssdp_type.is_empty() {
        entry.ssdp_type = evidence.ssdp_type;
    }
    entry.last_seen = entry.last_seen.max(evidence.last_seen);
}

fn merge_shared_evidence(
    shared: &SharedLanDiscoveryState,
    merged: BTreeMap<IpAddr, ActiveEvidence>,
    scanned_targets: &BTreeSet<IpAddr>,
    scan_completed: bool,
) {
    let mut evidence_map = shared
        .evidence
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if scan_completed {
        for ip in scanned_targets {
            evidence_map.remove(ip);
        }
    }
    for (_, evidence) in merged {
        merge_evidence_entry(&mut evidence_map, evidence);
    }
    trim_evidence_map(&mut evidence_map);
    let snapshot = evidence_map.values().cloned().collect::<Vec<_>>();
    drop(evidence_map);
    *shared
        .evidence_snapshot
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Arc::new(snapshot);
}

fn execute_probe(task: ProbeTask) -> ProbeOutput {
    match task {
        ProbeTask::Ssdp { interface, bind } => ProbeOutput {
            evidence: ssdp_probe(interface, bind),
        },
        ProbeTask::Icmp { target } => {
            let reachable = match target.ip {
                IpAddr::V4(v4) => icmp_echo_v4(v4),
                IpAddr::V6(_) => false,
            };
            if reachable {
                ProbeOutput {
                    evidence: vec![ActiveEvidence {
                        ip: target.ip,
                        interface: target.interface,
                        icmp_reachable: true,
                        last_seen: unix_now(),
                        ..Default::default()
                    }],
                }
            } else {
                ProbeOutput::default()
            }
        }
        ProbeTask::Tcp { target, port } => {
            let outcome = tcp_probe(&target, port);
            if outcome.open || outcome.reachable {
                ProbeOutput {
                    evidence: vec![ActiveEvidence {
                        ip: target.ip,
                        interface: target.interface,
                        open_ports: if outcome.open { vec![port] } else { Vec::new() },
                        tcp_reachable: outcome.reachable || outcome.open,
                        last_seen: unix_now(),
                        ..Default::default()
                    }],
                }
            } else {
                ProbeOutput::default()
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct TcpProbeOutcome {
    open: bool,
    reachable: bool,
}

fn tcp_probe(target: &ScanTarget, port: u16) -> TcpProbeOutcome {
    let domain = if target.ip.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let Ok(socket) = Socket::new(domain, Type::STREAM, Some(Protocol::TCP)) else {
        return TcpProbeOutcome::default();
    };
    if target.source_ip.is_ipv4() == target.ip.is_ipv4() {
        let source = socket_addr(target.source_ip, 0, target.scope_id);
        if socket.bind(&SockAddr::from(source)).is_err() {
            return TcpProbeOutcome::default();
        }
    }
    let destination = socket_addr(target.ip, port, target.scope_id);
    match socket.connect_timeout(&SockAddr::from(destination), TCP_CONNECT_TIMEOUT) {
        Ok(()) => TcpProbeOutcome {
            open: true,
            reachable: true,
        },
        Err(err) => TcpProbeOutcome {
            open: false,
            reachable: err.kind() == io::ErrorKind::ConnectionRefused,
        },
    }
}

fn socket_addr(ip: IpAddr, port: u16, scope_id: u32) -> SocketAddr {
    match ip {
        IpAddr::V4(v4) => SocketAddr::V4(SocketAddrV4::new(v4, port)),
        IpAddr::V6(v6) => SocketAddr::V6(SocketAddrV6::new(v6, port, 0, scope_id)),
    }
}

#[cfg(target_os = "windows")]
fn icmp_echo_v4(ip: Ipv4Addr) -> bool {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ICMP_ECHO_REPLY, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho,
    };

    unsafe {
        let handle = IcmpCreateFile();
        if handle.is_null() {
            return false;
        }
        let payload = *b"spacenetmon-lan-scan";
        let destination = u32::from_le_bytes(ip.octets());
        let mut reply_storage =
            vec![0u8; std::mem::size_of::<ICMP_ECHO_REPLY>() + payload.len() + 32];
        let replies = IcmpSendEcho(
            handle,
            destination,
            payload.as_ptr().cast(),
            payload.len() as u16,
            std::ptr::null(),
            reply_storage.as_mut_ptr().cast(),
            reply_storage.len() as u32,
            ICMP_TIMEOUT.as_millis().min(u32::MAX as u128) as u32,
        );
        let success =
            replies != 0 && (*(reply_storage.as_ptr() as *const ICMP_ECHO_REPLY)).Status == 0;
        let _ = IcmpCloseHandle(handle);
        success
    }
}

#[cfg(not(target_os = "windows"))]
fn icmp_echo_v4(ip: Ipv4Addr) -> bool {
    let Ok(socket) = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4)) else {
        return false;
    };
    if socket
        .set_read_timeout(Some(Duration::from_millis(60)))
        .is_err()
    {
        return false;
    }
    let socket: UdpSocket = socket.into();
    let mut packet = [0u8; 20];
    packet[0] = 8;
    packet[1] = 0;
    packet[4..6].copy_from_slice(&(std::process::id() as u16).to_be_bytes());
    packet[6..8].copy_from_slice(&1u16.to_be_bytes());
    packet[8..].copy_from_slice(b"snm-lan-scan");
    let checksum = icmp_checksum(&packet);
    packet[2..4].copy_from_slice(&checksum.to_be_bytes());
    if socket.send_to(&packet, SocketAddrV4::new(ip, 0)).is_err() {
        return false;
    }
    let deadline = Instant::now() + ICMP_TIMEOUT;
    let mut buffer = [0u8; 256];
    loop {
        match socket.recv_from(&mut buffer) {
            Ok((len, _)) => {
                if icmp_packet_is_echo_reply(&buffer[..len]) {
                    return true;
                }
            }
            Err(_) => {
                if Instant::now() >= deadline {
                    return false;
                }
            }
        }
        if Instant::now() >= deadline {
            return false;
        }
    }
}

#[cfg(not(target_os = "windows"))]
fn icmp_packet_is_echo_reply(packet: &[u8]) -> bool {
    if packet.len() >= 8 && packet[0] == 0 {
        return true;
    }
    // Raw-socket style responses include a twenty-byte IPv4 header. Linux
    // datagram ping sockets normally remove it, but accepting both shapes keeps
    // the parser harmless on platforms with different datagram-ICMP behavior.
    packet.len() >= 28 && packet[20] == 0
}

#[cfg(not(target_os = "windows"))]
fn icmp_checksum(packet: &[u8]) -> u16 {
    let mut sum = 0u32;
    for pair in packet.chunks(2) {
        let high = u32::from(pair[0]) << 8;
        let low = pair.get(1).copied().map(u32::from).unwrap_or(0);
        sum = sum.wrapping_add(high + low);
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn ssdp_probe(interface: String, bind: Ipv4Addr) -> Vec<ActiveEvidence> {
    let mut evidence = Vec::new();
    let Ok(socket) = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)) else {
        return evidence;
    };
    if socket
        .bind(&SockAddr::from(SocketAddrV4::new(bind, 0)))
        .is_err()
    {
        return evidence;
    }
    let _ = socket.set_multicast_if_v4(&bind);
    let _ = socket.set_multicast_ttl_v4(1);
    let _ = socket.set_read_timeout(Some(Duration::from_millis(120)));
    let socket: UdpSocket = socket.into();
    let request = b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n";
    if socket
        .send_to(
            request,
            SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900),
        )
        .is_err()
    {
        return evidence;
    }
    let started = Instant::now();
    let mut buffer = [0u8; 2048];
    while started.elapsed() < SSDP_LISTEN_TIME && evidence.len() < MAX_SSDP_RESPONSES {
        let Ok((len, source)) = socket.recv_from(&mut buffer) else {
            continue;
        };
        let IpAddr::V4(ip) = source.ip() else {
            continue;
        };
        if !(ip.is_private() || ip.is_link_local()) {
            continue;
        }
        let text = String::from_utf8_lossy(&buffer[..len]);
        let server = ssdp_header(&text, "server");
        let search_target = ssdp_header(&text, "st");
        if server.is_empty() && search_target.is_empty() {
            continue;
        }
        evidence.push(ActiveEvidence {
            ip: IpAddr::V4(ip),
            interface: interface.clone(),
            ssdp_server: bounded_text(&server, 160),
            ssdp_type: bounded_text(&search_target, 160),
            last_seen: unix_now(),
            ..Default::default()
        });
    }
    evidence
}

fn ssdp_header(text: &str, wanted: &str) -> String {
    for line in text.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case(wanted) {
            return value.trim().to_string();
        }
    }
    String::new()
}

fn bounded_text(value: &str, max_chars: usize) -> String {
    value.trim().chars().take(max_chars).collect()
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(name: &str, addr: IpAddr, prefix: u8) -> InterfaceScanInput {
        InterfaceScanInput {
            name: name.into(),
            networks: vec![(addr, prefix)],
            scope_id: 7,
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn unix_netmask_prefixes_require_contiguous_bits() {
        assert_eq!(ipv4_mask_prefix(Ipv4Addr::new(255, 255, 255, 0)), Some(24));
        assert_eq!(
            ipv4_mask_prefix(Ipv4Addr::new(255, 255, 255, 255)),
            Some(32)
        );
        assert_eq!(ipv4_mask_prefix(Ipv4Addr::new(255, 0, 255, 0)), None);
        assert_eq!(
            ipv6_mask_prefix(Ipv6Addr::new(0xffff, 0xffff, 0xffff, 0, 0, 0, 0, 0)),
            Some(48)
        );
        assert_eq!(
            ipv6_mask_prefix(Ipv6Addr::new(0xffff, 0xff00, 0xffff, 0, 0, 0, 0, 0)),
            None
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn unix_interface_inputs_expose_addressed_interfaces() {
        let inputs = unix_interface_inputs();
        assert!(
            inputs.iter().any(|input| !input.networks.is_empty()),
            "getifaddrs should expose at least the loopback interface addresses"
        );
    }

    #[test]
    fn ipv4_private_network_is_bounded_to_containing_slash24() {
        let targets =
            targets_for_network("eth0", IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)), 16, 0)
                .expect("RFC1918 target range");
        assert_eq!(targets.len(), 253);
        assert!(targets.iter().all(|target| {
            matches!(target.ip, IpAddr::V4(ip) if ip.octets()[..3] == [192, 168, 1])
        }));
        assert!(
            !targets
                .iter()
                .any(|target| target.ip == IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)))
        );
    }

    #[test]
    fn scan_target_validation_property_refuses_non_local_ranges() {
        let mut state = 0x9e3779b97f4a7c15u64;
        for _ in 0..2048 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            let octets = state.to_be_bytes();
            let ip = Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]);
            if ip.is_private()
                || ip.is_link_local()
                || ip.is_loopback()
                || ip.is_multicast()
                || ip.is_unspecified()
            {
                continue;
            }
            assert_eq!(
                validate_scan_network(IpAddr::V4(ip), 24),
                Err(ScanTargetRejection::NotPrivateLocalRange),
                "public/non-local {ip} must never be scanned"
            );
        }
        for ip in [
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(100, 64, 0, 1),
            Ipv4Addr::new(192, 0, 2, 10),
            Ipv4Addr::new(198, 51, 100, 10),
            Ipv4Addr::new(203, 0, 113, 10),
        ] {
            assert!(validate_scan_network(IpAddr::V4(ip), 24).is_err());
        }
    }

    #[test]
    fn ipv6_scanning_allows_only_ula_or_link_local_and_is_small() {
        for ip in [
            Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 5),
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 5),
        ] {
            let targets = targets_for_network("eth0", IpAddr::V6(ip), 64, 9)
                .expect("private IPv6 scan range");
            assert!(targets.len() <= MAX_TARGETS_PER_INTERFACE);
            assert!(targets.iter().all(|target| target.scope_id == 9));
        }
        assert_eq!(
            validate_scan_network(
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
                64,
            ),
            Err(ScanTargetRejection::NotPrivateLocalRange)
        );
    }

    #[test]
    fn interface_selection_supports_default_all_none_and_explicit_switches() {
        assert!(scan_interface_enabled("", "eth0"));
        assert!(scan_interface_enabled("*", "eth0"));
        assert!(!scan_interface_enabled("<none>", "eth0"));
        assert!(scan_interface_enabled("eth0\nwlan0", "wlan0"));
        assert!(!scan_interface_enabled("eth0\nwlan0", "docker0"));
        let selected = BTreeSet::from(["eth0".to_string(), "wlan0".to_string()]);
        assert_eq!(encode_scan_interface_selection(&selected, 2), "*");
        assert_eq!(
            encode_scan_interface_selection(&BTreeSet::new(), 2),
            "<none>"
        );
    }

    #[test]
    fn scan_plan_keeps_public_interface_notes_separate_from_private_targets() {
        let public = input("eth0", IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 24);
        let private = input("wlan0", IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 24);
        let plan = plan_scan(&[public, private], "");
        assert_eq!(plan.interfaces.len(), 2);
        assert!(plan.interfaces[0].targets.is_empty());
        assert!(
            plan.interfaces[0]
                .notes
                .iter()
                .any(|note| note.contains("RFC1918"))
        );
        assert_eq!(plan.interfaces[1].targets.len(), 253);
    }

    #[test]
    fn scan_plan_interface_cap_applies_after_interface_selection() {
        let inputs = (0..=8)
            .map(|index| {
                input(
                    &format!("if{index}"),
                    IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                    24,
                )
            })
            .collect::<Vec<_>>();
        let selected = plan_scan(&inputs, "if8");
        assert_eq!(selected.interfaces.len(), 1);
        assert_eq!(selected.interfaces[0].interface, "if8");
        assert_eq!(selected.truncated_interfaces, 0);

        let all = plan_scan(&inputs, "*");
        assert_eq!(all.interfaces.len(), MAX_SCAN_INTERFACES);
        assert_eq!(all.truncated_interfaces, 1);
    }

    #[test]
    fn settings_wait_times_out_and_wakes_on_notification() {
        let shared = Arc::new(LanDiscoveryState::new());
        let generation = shared.settings_generation.load(Ordering::Relaxed);
        assert!(!shared.wait_for_settings_change(generation, Some(Duration::from_millis(10))));

        let waiter = {
            let shared = Arc::clone(&shared);
            thread::spawn(move || shared.wait_for_settings_change(generation, None))
        };
        thread::sleep(Duration::from_millis(20));
        shared.notify_settings_changed();
        assert!(waiter.join().expect("settings waiter"));
    }

    #[test]
    fn probe_budget_enforces_concurrency_and_rate_caps() {
        let start = Instant::now();
        let mut budget = ProbeBudget::new(MAX_PROBES_IN_FLIGHT, 1_000_000);
        for index in 0..MAX_PROBES_IN_FLIGHT {
            assert!(budget.try_acquire_at(start + Duration::from_micros(index as u64)));
        }
        assert!(!budget.try_acquire_at(start + Duration::from_millis(1)));
        budget.release();
        assert!(budget.try_acquire_at(start + Duration::from_millis(1)));

        let mut rate = ProbeBudget::new(MAX_PROBES_IN_FLIGHT, MAX_PROBES_PER_SECOND);
        assert!(rate.try_acquire_at(start));
        rate.release();
        assert!(!rate.try_acquire_at(start + Duration::from_millis(4)));
        assert!(rate.try_acquire_at(start + Duration::from_millis(5)));
        rate.release();
        assert!(!rate.try_acquire_at(start + Duration::from_millis(9)));
        assert!(rate.try_acquire_at(start + Duration::from_millis(10)));
    }

    #[test]
    fn discovery_settings_default_to_off_consentless_and_thirty_day_retention() {
        let db = Db::open_in_memory().expect("in-memory db");
        let settings = load_settings(&db);
        assert!(!settings.enabled);
        assert!(!settings.consent);
        assert_eq!(settings.scan_interval_minutes, 0);
        assert_eq!(settings.retention_days, 30);
        db.set_setting("lan_discovery_enabled", "1");
        db.set_setting("lan_discovery_consent", "1");
        db.set_setting("lan_discovery_interval_minutes", "15");
        db.set_setting("lan_device_retention_days", "7");
        db.set_setting("lan_discovery_interfaces", "eth0\nwlan0");
        let settings = load_settings(&db);
        assert!(settings.enabled);
        assert!(settings.consent);
        assert_eq!(settings.scan_interval_minutes, 15);
        assert_eq!(settings.retention_days, 7);
        assert_eq!(settings.interface_selection, "eth0\nwlan0");
    }

    #[test]
    fn ssdp_headers_are_parsed_case_insensitively() {
        let text = "HTTP/1.1 200 OK\r\nSERVER: Linux/5 UPnP/1.0 Example/1\r\nST: urn:example:device:1\r\n\r\n";
        assert_eq!(ssdp_header(text, "server"), "Linux/5 UPnP/1.0 Example/1");
        assert_eq!(ssdp_header(text, "st"), "urn:example:device:1");
    }

    #[test]
    fn completed_scan_replaces_stale_target_evidence_without_touching_unscanned() {
        let shared = Arc::new(LanDiscoveryState::new());
        let scanned_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 44));
        let unscanned_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 2, 44));
        {
            let mut evidence = shared
                .evidence
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            evidence.insert(
                scanned_ip,
                ActiveEvidence {
                    ip: scanned_ip,
                    interface: "eth0".into(),
                    open_ports: vec![9100],
                    tcp_reachable: true,
                    last_seen: 100,
                    ..Default::default()
                },
            );
            evidence.insert(
                unscanned_ip,
                ActiveEvidence {
                    ip: unscanned_ip,
                    interface: "eth1".into(),
                    open_ports: vec![445],
                    tcp_reachable: true,
                    last_seen: 100,
                    ..Default::default()
                },
            );
        }
        let scanned_targets = BTreeSet::from([scanned_ip]);
        let mut merged = BTreeMap::new();
        merged.insert(
            scanned_ip,
            ActiveEvidence {
                ip: scanned_ip,
                interface: "eth0".into(),
                open_ports: vec![80],
                tcp_reachable: true,
                last_seen: 200,
                ..Default::default()
            },
        );
        merge_shared_evidence(&shared, merged, &scanned_targets, true);
        let evidence = shared.evidence();
        let scanned = evidence
            .iter()
            .find(|item| item.ip == scanned_ip)
            .expect("scanned evidence remains when responsive");
        assert_eq!(scanned.open_ports, [80]);
        assert_eq!(scanned.last_seen, 200);
        assert!(
            evidence
                .iter()
                .any(|item| item.ip == unscanned_ip && item.open_ports == vec![445])
        );

        merge_shared_evidence(&shared, BTreeMap::new(), &scanned_targets, true);
        assert!(
            !shared.evidence().iter().any(|item| item.ip == scanned_ip),
            "completed scans must not keep non-responsive targets online forever"
        );

        merge_shared_evidence(
            &shared,
            BTreeMap::from([(
                scanned_ip,
                ActiveEvidence {
                    ip: scanned_ip,
                    interface: "eth0".into(),
                    tcp_reachable: true,
                    last_seen: 300,
                    ..Default::default()
                },
            )]),
            &BTreeSet::new(),
            false,
        );
        merge_shared_evidence(&shared, BTreeMap::new(), &scanned_targets, false);
        assert!(
            shared.evidence().iter().any(|item| item.ip == scanned_ip),
            "cancelled scans must not be treated as negative evidence"
        );
    }

    #[test]
    fn slash24_probe_shape_meets_thirty_second_rate_budget() {
        let slash24_other_hosts = 253usize;
        let probes = slash24_other_hosts * (TCP_SCAN_PORTS.len() + 1) + 1;
        assert!(probes <= MAX_PROBES_PER_SECOND as usize * 28);
    }

    #[test]
    fn scan_memory_shape_stays_inside_budget() {
        let evidence_entry = std::mem::size_of::<ActiveEvidence>() + 32 * 2 + 160 + 160;
        let planned_targets = MAX_SCAN_INTERFACES
            * MAX_TARGETS_PER_INTERFACE
            * (std::mem::size_of::<ScanTarget>() + 32);
        let queued_tasks = MAX_PROBES_IN_FLIGHT * (std::mem::size_of::<ProbeTask>() + 32);
        let worst_case_estimate = planned_targets
            + queued_tasks
            + 2 * MAX_ACTIVE_EVIDENCE * evidence_entry
            + SCAN_WORKER_THREADS * 16 * 1024;
        assert!(worst_case_estimate < SCAN_MEMORY_BUDGET_BYTES);
    }
}
