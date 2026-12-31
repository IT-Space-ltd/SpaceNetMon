use crate::encrypted::{encrypted_exception_matches, forward_encrypted_upstream};
use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{RData, Record, RecordType};
use serde::{Deserialize, Serialize};
use snm_core::cache::LruCache;
use snm_core::filter::{
    CompiledDomainIndex, DomainDecision, DomainMatchMeta, DomainVerdict, FilterRuleOrigin,
};
use snm_core::{EncryptedDnsConfig, EncryptedDnsRuntimeStatus};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const DEFAULT_BLOCKED_TTL: u32 = 30;
pub const MAX_UDP_PACKET: usize = 4096;
pub const MAX_TCP_MESSAGE: usize = 16 * 1024;
pub const MAX_QUERY_LOG: usize = snm_core::MAX_DNS_QUERY_LOG_ENTRIES;
const MAX_IN_FLIGHT: usize = 64;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum BlockedAnswer {
    #[default]
    ZeroAddress,
    Nxdomain,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum QueryLogMode {
    Full,
    #[default]
    BlockedOnly,
    Off,
}

/// Whether a query with this result is written to the visible query log
/// under `mode`. Governs both the record itself and any work done only to
/// describe it (such as client-process attribution).
fn query_log_records(mode: QueryLogMode, result: &str) -> bool {
    match mode {
        QueryLogMode::Full => true,
        QueryLogMode::BlockedOnly => result == "blocked",
        QueryLogMode::Off => false,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DnsResolverConfig {
    pub listen_port: u16,
    pub upstreams: Vec<SocketAddr>,
    pub blocked_answer: BlockedAnswer,
    pub query_log_mode: QueryLogMode,
    pub upstream_timeout_ms: u32,
    /// Plaintext servers learned from the network before loopback DNS was
    /// applied. Used only for explicit exceptions, captive-portal mode and
    /// user-approved plaintext fallback.
    #[serde(default)]
    pub network_upstreams: Vec<SocketAddr>,
    #[serde(default)]
    pub encrypted_dns: EncryptedDnsConfig,
    /// Optional non-loopback LAN listener. It shares this resolver's filtering,
    /// threat-intelligence, exception, encrypted-upstream and captive-portal
    /// pipeline, but is bound independently only when explicitly enabled.
    #[serde(default)]
    pub lan_dns: snm_core::LanDnsConfig,
}

impl Default for DnsResolverConfig {
    fn default() -> Self {
        Self {
            listen_port: 53,
            upstreams: vec![
                SocketAddr::from((Ipv4Addr::new(9, 9, 9, 9), 53)),
                SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 53)),
            ],
            blocked_answer: BlockedAnswer::ZeroAddress,
            query_log_mode: QueryLogMode::BlockedOnly,
            upstream_timeout_ms: 2500,
            network_upstreams: Vec::new(),
            encrypted_dns: EncryptedDnsConfig::default(),
            lan_dns: snm_core::LanDnsConfig::default(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QueryLogEntry {
    pub time_unix_ms: u64,
    pub name: String,
    pub query_type: String,
    pub result: String,
    pub matched_pattern: Option<String>,
    pub list_id: Option<u32>,
    /// Loopback client socket address that sent the query, when captured.
    #[serde(default)]
    pub client_addr: Option<SocketAddr>,
    /// Loopback client process id captured from socket credentials on Linux
    /// (`SO_PASSCRED` on UDP, `SO_PEERCRED` on TCP); absent on other platforms.
    #[serde(default)]
    pub client_pid: Option<u32>,
    /// Executable-path basename of the client process read at query time
    /// (Linux `/proc`); raw fact only, never a catalog label.
    #[serde(default)]
    pub client_process_name: Option<String>,
    /// Executable path of the client process, when resolvable.
    #[serde(default)]
    pub client_exe: Option<String>,
}

/// Loopback DNS client identity captured at the socket layer. The GUI turns
/// these raw facts into catalog labels at display time; nothing here touches
/// the catalog or performs network access.
#[derive(Clone, Debug, Default)]
pub struct QueryClient {
    pub addr: Option<SocketAddr>,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
    pub exe: Option<String>,
}

impl QueryClient {
    fn for_peer(addr: SocketAddr, pid: Option<u32>) -> Self {
        let exe = pid.and_then(client_exe_path);
        let process_name = exe
            .as_deref()
            .and_then(|path| std::path::Path::new(path).file_name())
            .map(|name| name.to_string_lossy().into_owned());
        Self {
            addr: Some(addr),
            pid,
            process_name,
            exe,
        }
    }
}

/// Resolve the process holding the client's loopback socket (Linux only).
///
/// `SCM_CREDENTIALS`/`SO_PASSCRED` do not exist on IP sockets — credentials
/// are an AF_UNIX/AF_PACKET facility — so loopback attribution maps the
/// client socket's local address to its inode in `/proc/net/{udp,udp6,tcp,
/// tcp6}` and then finds the owning pid via `/proc/<pid>/fd` symlinks. This
/// is best-effort: the process may exit between query and lookup, in which
/// case the entry simply carries no client identity.
#[cfg(target_os = "linux")]
fn proc_socket_pid(addr: SocketAddr, udp: bool) -> Option<u32> {
    let inode = proc_socket_inode(addr, udp)?;
    if let Some(pid) = pid_for_socket_inode(inode) {
        return Some(pid);
    }
    // `/proc` directory scans are not atomic snapshots of a process whose fd
    // table is changing. A closed socket needs no retry; when the same socket
    // inode is still present, perform exactly one bounded second scan before
    // treating attribution as unavailable.
    if proc_socket_inode(addr, udp) != Some(inode) {
        return None;
    }
    thread::yield_now();
    pid_for_socket_inode(inode)
}

#[cfg(target_os = "linux")]
fn proc_socket_inode(addr: SocketAddr, udp: bool) -> Option<u64> {
    let path = match (udp, addr.is_ipv4()) {
        (true, true) => "/proc/net/udp",
        (true, false) => "/proc/net/udp6",
        (false, true) => "/proc/net/tcp",
        (false, false) => "/proc/net/tcp6",
    };
    let content = std::fs::read_to_string(path).ok()?;
    let wanted = proc_socket_address(addr);
    for line in content.lines().skip(1) {
        let mut fields = line.split_whitespace();
        let Some(_slot) = fields.next() else { continue };
        if fields.next() != Some(wanted.as_str()) {
            continue;
        }
        // Columns: sl, local_address, rem_address, st, tx:rx, tr:tm->when,
        // retrnsmt, uid, timeout, inode — the inode is field index 9.
        if let Some(inode) = fields.nth(7).and_then(|value| value.parse().ok()) {
            return Some(inode);
        }
    }
    None
}

/// `/proc/net/*` addresses print each address word as hex in host byte order
/// (so 127.0.0.1 becomes `0100007F`) followed by `:` and a hex port.
#[cfg(target_os = "linux")]
fn proc_socket_address(addr: SocketAddr) -> String {
    match addr.ip() {
        IpAddr::V4(v4) => {
            format!(
                "{:08X}:{:04X}",
                u32::from_le_bytes(v4.octets()),
                addr.port()
            )
        }
        IpAddr::V6(v6) => {
            let mut hex = String::with_capacity(32);
            for word in v6.octets().chunks(4) {
                hex.push_str(&format!(
                    "{:08X}",
                    u32::from_le_bytes([word[0], word[1], word[2], word[3]])
                ));
            }
            format!("{hex}:{:04X}", addr.port())
        }
    }
}

/// Find the pid whose `/proc/<pid>/fd` table links to `socket:[inode]`.
#[cfg(target_os = "linux")]
fn pid_for_socket_inode(inode: u64) -> Option<u32> {
    let needle = format!("socket:[{inode}]");
    for entry in std::fs::read_dir("/proc").ok()?.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            if std::fs::read_link(fd.path())
                .map(|target| target.to_string_lossy() == needle)
                .unwrap_or(false)
            {
                return Some(pid);
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn client_exe_path(pid: u32) -> Option<String> {
    let path = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    Some(path.to_string_lossy().into_owned())
}

#[cfg(not(target_os = "linux"))]
fn client_exe_path(_pid: u32) -> Option<String> {
    None
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DnsStatistics {
    pub statistics_day: u64,
    pub queries_total: u64,
    pub blocked_total: u64,
    pub forwarded_total: u64,
    pub upstream_errors_total: u64,
    pub dropped_overload_total: u64,
    pub recent_queries: VecDeque<QueryLogEntry>,
    pub active_domains: HashSet<u64>,
}

impl DnsStatistics {
    fn record_query(
        &mut self,
        mode: QueryLogMode,
        name: &str,
        query_type: RecordType,
        result: &str,
        matched: Option<DomainMatchMeta>,
        client: &QueryClient,
    ) {
        let day = now_unix_ms() / 86_400_000;
        if self.statistics_day != day {
            let recent_queries = std::mem::take(&mut self.recent_queries);
            *self = Self {
                statistics_day: day,
                recent_queries,
                ..Self::default()
            };
        }
        self.queries_total += 1;
        // Track unique name hashes independently of the displayable query log.
        // This avoids storing another copy of the browsed names while the
        // bound prevents unbounded memory growth on hostile/random traffic.
        if self.active_domains.len() < 4096 {
            self.active_domains.insert(fnv1a64(name.as_bytes()));
        }
        match result {
            "blocked" => self.blocked_total += 1,
            "forwarded" => self.forwarded_total += 1,
            _ => {}
        }
        if query_log_records(mode, result) {
            if self.recent_queries.len() >= MAX_QUERY_LOG {
                self.recent_queries.pop_front();
            }
            self.recent_queries.push_back(QueryLogEntry {
                time_unix_ms: now_unix_ms(),
                name: name.to_string(),
                query_type: query_type.to_string(),
                result: result.to_string(),
                matched_pattern: matched.as_ref().map(|m| m.pattern(name).to_string()),
                list_id: matched.as_ref().map(|m| m.list_id),
                client_addr: client.addr,
                client_pid: client.pid,
                client_process_name: client.process_name.clone(),
                client_exe: client.exe.clone(),
            });
        }
    }

    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

pub type DnsAnswerSnapshot = snm_core::DnsAnswerSnapshot;
const MAX_DNS_ANSWER_NAMES: usize = 4096;
const MAX_DNS_ADDRESSES_PER_NAME: usize = 64;

/// Address family selected for a partial negative-answer eviction. A NODATA
/// answer to an A query invalidates only IPv4 correlations; the name may
/// still hold valid IPv6 answers (and vice versa for AAAA queries).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnswerFamily {
    V4,
    V6,
}

struct DnsAnswerCache {
    entries: LruCache<String, BTreeMap<IpAddr, u64>>,
    revision: u64,
}

impl Default for DnsAnswerCache {
    fn default() -> Self {
        Self {
            entries: LruCache::new(MAX_DNS_ANSWER_NAMES),
            revision: 0,
        }
    }
}

impl DnsAnswerCache {
    fn prune_expired(&mut self, now: u64) -> bool {
        let before = self
            .entries
            .iter()
            .map(|(_, addresses)| addresses.len())
            .sum::<usize>();
        self.entries.retain(|_, addresses| {
            addresses.retain(|_, expires| *expires > now);
            !addresses.is_empty()
        });
        let after = self
            .entries
            .iter()
            .map(|(_, addresses)| addresses.len())
            .sum::<usize>();
        before != after
    }

    /// Remove correlations invalidated by an authoritative negative answer.
    /// `None` (NXDOMAIN) drops the whole entry; `Some(family)` (NODATA) drops
    /// only addresses of that family. Returns whether the snapshot changed.
    fn evict(&mut self, name: &str, family: Option<AnswerFamily>) -> bool {
        let changed = match family {
            None => self.entries.remove(&name.to_string()).is_some(),
            Some(family) => {
                let key = name.to_string();
                let Some(addresses) = self.entries.peek_mut(&key) else {
                    return false;
                };
                let before = addresses.len();
                addresses.retain(|address, _| match family {
                    AnswerFamily::V4 => address.is_ipv6(),
                    AnswerFamily::V6 => address.is_ipv4(),
                });
                let removed = addresses.len() != before;
                if addresses.is_empty() {
                    self.entries.remove(&key);
                }
                removed
            }
        };
        if changed {
            self.revision = self.revision.wrapping_add(1);
        }
        changed
    }

    fn record_batch(&mut self, observations: &[(String, IpAddr, u64)]) -> bool {
        let now = now_unix_ms();
        let mut changed = self.prune_expired(now);
        for (name, address, expires) in observations {
            if name.is_empty() || name.len() > 253 || *expires <= now {
                continue;
            }
            if !self.entries.contains_key(name) {
                // A full cache evicts exactly one least-recently-used name.
                // That is a snapshot change even before the new observation is
                // inserted, so firewall correlation cannot keep stale answers.
                changed |= self.entries.len() >= self.entries.capacity();
                self.entries.insert(name.clone(), BTreeMap::new());
            }
            let Some(addresses) = self.entries.get_mut(name) else {
                continue;
            };
            let replace = addresses
                .get(address)
                .is_none_or(|existing| *existing < *expires);
            if replace {
                if !addresses.contains_key(address)
                    && addresses.len() >= MAX_DNS_ADDRESSES_PER_NAME
                    && let Some((evict_address, _)) = addresses
                        .iter()
                        .min_by_key(|(_, address_expires)| **address_expires)
                        .map(|(candidate, address_expires)| (*candidate, *address_expires))
                {
                    addresses.remove(&evict_address);
                }
                addresses.insert(*address, *expires);
                changed = true;
            }
        }
        if changed {
            self.revision = self.revision.wrapping_add(1);
        }
        changed
    }

    /// Current snapshot revision with TTL pruning applied. This is the cheap
    /// revision-check half of `snapshot`: callers that only need to know
    /// whether the snapshot changed avoid cloning every name/address.
    fn revision(&mut self) -> u64 {
        if self.prune_expired(now_unix_ms()) {
            self.revision = self.revision.wrapping_add(1);
        }
        self.revision
    }

    fn snapshot(&mut self) -> (u64, DnsAnswerSnapshot) {
        if self.prune_expired(now_unix_ms()) {
            self.revision = self.revision.wrapping_add(1);
        }
        let snapshot = self
            .entries
            .iter()
            .map(|(name, addresses)| {
                (
                    name.clone(),
                    addresses.keys().copied().collect::<Vec<IpAddr>>(),
                )
            })
            .collect();
        (self.revision, snapshot)
    }
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf29ce484222325u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Synchronous callback invoked when recorded observations change the DNS
/// answer snapshot. See [`FilterRuntime::set_answer_observer`].
pub type AnswerObserver = Arc<dyn Fn() + Send + Sync>;

type SocketPidCache = Arc<Mutex<LruCache<(SocketAddr, bool), (Instant, Option<u32>)>>>;

#[derive(Clone)]
pub struct FilterRuntime {
    index: Arc<RwLock<Arc<CompiledDomainIndex>>>,
    threat_index: Arc<RwLock<Arc<CompiledDomainIndex>>>,
    doh_bypass_index: Arc<RwLock<Arc<CompiledDomainIndex>>>,
    stats: Arc<Mutex<DnsStatistics>>,
    encrypted_status: Arc<Mutex<EncryptedDnsRuntimeStatus>>,
    answer_cache: Arc<Mutex<DnsAnswerCache>>,
    answer_observer: Arc<Mutex<Option<AnswerObserver>>>,
    filtering_enabled: Arc<AtomicBool>,
    paused_until_unix_ms: Arc<AtomicU64>,
    /// Linux packet mark (SO_MARK) applied to upstream DNS sockets opened by
    /// the resolver while DNS-bypass enforcement is active. Zero disables
    /// marking. The daemon sets it together with the nftables bypass rules so
    /// the resolver's own upstream traffic is never refused by them.
    dns_bypass_upstream_mark: Arc<AtomicU32>,
    /// `(client address, is_udp)` → `(captured at, pid)` for loopback client
    /// attribution. The `/proc/net` + `/proc/*/fd` resolution is bounded but
    /// not free, so results (including misses) are cached briefly.
    socket_pid_cache: SocketPidCache,
}

impl Default for FilterRuntime {
    fn default() -> Self {
        Self::new(CompiledDomainIndex::default())
    }
}

impl FilterRuntime {
    pub fn new(index: CompiledDomainIndex) -> Self {
        Self {
            index: Arc::new(RwLock::new(Arc::new(index))),
            threat_index: Arc::new(RwLock::new(Arc::new(CompiledDomainIndex::default()))),
            doh_bypass_index: Arc::new(RwLock::new(Arc::new(CompiledDomainIndex::default()))),
            stats: Arc::new(Mutex::new(DnsStatistics::default())),
            encrypted_status: Arc::new(Mutex::new(EncryptedDnsRuntimeStatus::default())),
            answer_cache: Arc::new(Mutex::new(DnsAnswerCache::default())),
            answer_observer: Arc::new(Mutex::new(None)),
            filtering_enabled: Arc::new(AtomicBool::new(true)),
            paused_until_unix_ms: Arc::new(AtomicU64::new(0)),
            dns_bypass_upstream_mark: Arc::new(AtomicU32::new(0)),
            socket_pid_cache: Arc::new(Mutex::new(LruCache::new(512))),
        }
    }

    /// Build a `QueryClient` for a loopback peer. Callers must only invoke
    /// this when a query log entry will actually be recorded — the `/proc`
    /// scan only serves display attribution, so it is skipped entirely when
    /// nothing would consume it (`query_log_records` gate).
    fn client_for_peer(&self, peer: SocketAddr, udp: bool) -> QueryClient {
        QueryClient::for_peer(peer, self.lookup_socket_pid(peer, udp))
    }

    /// Short-lived `(address, protocol)` → pid cache around the `/proc`
    /// socket-inode scan. Negative results are cached too: a burst of queries
    /// from an already-exited process must not rescan all of `/proc` per
    /// datagram.
    fn lookup_socket_pid(&self, peer: SocketAddr, udp: bool) -> Option<u32> {
        const TTL: Duration = Duration::from_secs(3);
        if let Ok(mut cache) = self.socket_pid_cache.lock()
            && let Some((at, pid)) = cache.get(&(peer, udp))
            && at.elapsed() < TTL
        {
            return *pid;
        }
        #[cfg(target_os = "linux")]
        let pid = proc_socket_pid(peer, udp);
        #[cfg(not(target_os = "linux"))]
        let pid: Option<u32> = None;
        if let Ok(mut cache) = self.socket_pid_cache.lock() {
            cache.insert((peer, udp), (Instant::now(), pid));
        }
        pid
    }

    /// Atomically swaps the complete rule index. Readers never see a partially
    /// loaded list and the resolver keeps serving during an update.
    pub fn replace_index(&self, index: CompiledDomainIndex) {
        if let Ok(mut guard) = self.index.write() {
            *guard = Arc::new(index);
        }
    }

    pub fn index(&self) -> Arc<CompiledDomainIndex> {
        self.index
            .read()
            .map(|guard| Arc::clone(&guard))
            .unwrap_or_else(|_| Arc::new(CompiledDomainIndex::default()))
    }

    /// Atomically swaps the threat-intelligence domain index independently of
    /// adblock subscriptions. Threat protection must not disappear when a user
    /// pauses adblock filtering, and adblock list reloads must not erase threat
    /// indicators owned by the firewall policy.
    pub fn replace_threat_index(&self, index: CompiledDomainIndex) {
        if let Ok(mut guard) = self.threat_index.write() {
            *guard = Arc::new(index);
        }
    }

    pub fn threat_index(&self) -> Arc<CompiledDomainIndex> {
        self.threat_index
            .read()
            .map(|guard| Arc::clone(&guard))
            .unwrap_or_else(|_| Arc::new(CompiledDomainIndex::default()))
    }

    /// Atomically swaps the DNS-bypass DoH-endpoint domain index independently
    /// of adblock and threat rules, mirroring [`Self::replace_threat_index`].
    /// The daemon keeps it empty unless the opt-in DNS-bypass option is
    /// enabled.
    pub fn replace_doh_bypass_index(&self, index: CompiledDomainIndex) {
        if let Ok(mut guard) = self.doh_bypass_index.write() {
            *guard = Arc::new(index);
        }
    }

    pub fn doh_bypass_index(&self) -> Arc<CompiledDomainIndex> {
        self.doh_bypass_index
            .read()
            .map(|guard| Arc::clone(&guard))
            .unwrap_or_else(|_| Arc::new(CompiledDomainIndex::default()))
    }

    /// Set the Linux SO_MARK applied to upstream sockets opened by the
    /// resolver (see the `dns_bypass_upstream_mark` field). `0` disables
    /// marking; it is a no-op on platforms without packet-mark support.
    pub fn set_dns_bypass_upstream_mark(&self, mark: u32) {
        self.dns_bypass_upstream_mark.store(mark, Ordering::SeqCst);
    }

    pub fn dns_bypass_upstream_mark(&self) -> u32 {
        self.dns_bypass_upstream_mark.load(Ordering::SeqCst)
    }

    /// Combined allocation-free domain verdict for DNS and TLS-inspection
    /// enforcement. Built-in safety and explicit personal adblock allows are
    /// user/system exceptions. Subscription exceptions do not weaken
    /// high-confidence threat-intelligence blocks. Threat blocks remain active
    /// independently of the adblock filtering pause switch; ordinary adblock
    /// decisions still honor that switch.
    ///
    /// DNS-bypass DoH-endpoint blocks sit strictly between the two exception
    /// tiers: only an explicit personal allow exempts a well-known public DoH
    /// bootstrap hostname (the built-in safety allows for configured upstream
    /// hostnames do not), while subscription content can never weaken the
    /// opt-in boundary.
    pub fn protection_verdict_normalized(&self, normalized_name: &str) -> DomainVerdict {
        self.protection_verdict_normalized_with_adblock_active(
            normalized_name,
            self.filtering_active(),
        )
    }

    /// Variant used by the domain tester, which intentionally evaluates adblock
    /// list contents even when live filtering is disabled. Threat rules need no
    /// special override because their index is empty whenever firewall threat
    /// enforcement is inactive.
    pub fn protection_verdict_normalized_with_adblock_active(
        &self,
        normalized_name: &str,
        adblock_active: bool,
    ) -> DomainVerdict {
        let index = self.index();
        let adblock_verdict = index.verdict_normalized(normalized_name);
        if let DomainVerdict::Allow(matched) = &adblock_verdict
            && matches!(matched.origin, FilterRuleOrigin::Personal)
        {
            return adblock_verdict;
        }
        let doh_bypass_index = self.doh_bypass_index();
        if let DomainVerdict::Block(matched) = doh_bypass_index.verdict_normalized(normalized_name)
        {
            let mut matched = matched;
            matched.origin = FilterRuleOrigin::DnsBypass;
            return DomainVerdict::Block(matched);
        }
        if let DomainVerdict::Allow(matched) = &adblock_verdict
            && matches!(matched.origin, FilterRuleOrigin::Safety)
        {
            return adblock_verdict;
        }
        let threat_index = self.threat_index();
        if let DomainVerdict::Block(matched) = threat_index.verdict_normalized(normalized_name) {
            return DomainVerdict::Block(matched);
        }
        if adblock_active {
            adblock_verdict
        } else {
            DomainVerdict::Forward
        }
    }

    /// Owned explanatory form for diagnostics and low-rate callers. DNS query
    /// handling uses the verdict form so hit classification does not allocate
    /// merely to report the matching pattern.
    pub fn protection_decision_normalized(&self, normalized_name: &str) -> DomainDecision {
        self.protection_verdict_normalized(normalized_name)
            .into_decision(normalized_name)
    }

    pub fn protection_decision_normalized_with_adblock_active(
        &self,
        normalized_name: &str,
        adblock_active: bool,
    ) -> DomainDecision {
        self.protection_verdict_normalized_with_adblock_active(normalized_name, adblock_active)
            .into_decision(normalized_name)
    }

    pub fn pause_until(&self, unix_ms: u64) {
        self.paused_until_unix_ms.store(unix_ms, Ordering::SeqCst);
    }

    pub fn paused_until(&self) -> u64 {
        self.paused_until_unix_ms.load(Ordering::SeqCst)
    }

    pub fn set_filtering_enabled(&self, enabled: bool) {
        self.filtering_enabled.store(enabled, Ordering::SeqCst);
    }

    pub fn filtering_active(&self) -> bool {
        if !self.filtering_enabled.load(Ordering::SeqCst) {
            return false;
        }
        let paused_until = self.paused_until();
        paused_until == 0 || now_unix_ms() >= paused_until
    }

    pub fn stats(&self) -> DnsStatistics {
        self.stats
            .lock()
            .map(|stats| stats.clone())
            .unwrap_or_default()
    }

    pub fn reset_stats(&self) {
        if let Ok(mut stats) = self.stats.lock() {
            stats.reset();
        }
    }

    pub fn encrypted_status(&self) -> EncryptedDnsRuntimeStatus {
        self.encrypted_status
            .lock()
            .map(|status| status.clone())
            .unwrap_or_default()
    }

    pub fn dns_answer_snapshot(&self) -> (u64, DnsAnswerSnapshot) {
        self.answer_cache
            .lock()
            .map(|mut cache| cache.snapshot())
            .unwrap_or_default()
    }

    /// Current answer-snapshot revision with TTL pruning applied, without
    /// cloning the map. Maintenance can compare revisions first and only pay
    /// for a snapshot clone when this value differs from the revision it last
    /// consumed.
    pub fn dns_answer_revision(&self) -> u64 {
        self.answer_cache
            .lock()
            .map(|mut cache| cache.revision())
            .unwrap_or_default()
    }

    /// Record a non-DNS name/address observation that another daemon-controlled
    /// path has already authenticated. TLS inspection uses this only after the
    /// upstream certificate chain and hostname have been validated; callers must
    /// not feed unauthenticated SNI or HTTP Host strings into this cache. The
    /// observation uses a short caller-provided lifetime because no DNS TTL is
    /// available on that path.
    pub fn record_authenticated_answer(&self, host: &str, address: IpAddr, lifetime: Duration) {
        if host.parse::<IpAddr>().is_ok() || address.is_unspecified() {
            return;
        }
        let Some(name) = snm_core::filter::normalize_query_name(host) else {
            return;
        };
        let lifetime_ms = lifetime.as_millis().min(u128::from(u64::MAX)) as u64;
        if lifetime_ms == 0 {
            return;
        }
        let expires = now_unix_ms().saturating_add(lifetime_ms);
        self.record_dns_answers(&[(name, address, expires)]);
    }

    /// Register a synchronous observer invoked — without the answer-cache
    /// lock held — whenever recorded observations change the answer snapshot.
    /// The daemon uses it to push hostname correlations into the firewall
    /// before the triggering DNS response is returned or validated TLS
    /// plaintext is forwarded, so the kernel ruleset already covers the
    /// client's first connection after an answer. The observer must be
    /// reentrancy-safe and bounded: it runs on resolver and TLS proxy worker
    /// threads. Notifications skipped because the observer is absent are
    /// covered by the daemon's one-second maintenance fallback.
    ///
    /// The runtime owns the observer strongly. An observer that strongly
    /// captures the runtime (or any of its shared state) creates an Arc
    /// cycle that leaks the whole runtime; capture a `Weak` handle like the
    /// daemon's `Arc::downgrade` on its state instead.
    pub fn set_answer_observer(&self, observer: AnswerObserver) {
        if let Ok(mut slot) = self.answer_observer.lock() {
            *slot = Some(observer);
        }
    }

    fn notify_answers_changed(&self) {
        let observer = self
            .answer_observer
            .lock()
            .ok()
            .and_then(|slot| slot.as_ref().cloned());
        if let Some(observer) = observer {
            observer();
        }
    }

    /// Drop correlations for `name` after an authoritative negative answer.
    /// `family` restricts the eviction to one address family for NODATA
    /// answers; `None` (NXDOMAIN) removes the whole entry. Cache TTL expiry
    /// remains the fallback; negative answers stop stale addresses from
    /// matching hostname rules before their original TTL elapses.
    fn evict_dns_answer(&self, name: &str, family: Option<AnswerFamily>) {
        if name.is_empty() {
            return;
        }
        let changed = self
            .answer_cache
            .lock()
            .map(|mut cache| cache.evict(name, family))
            .unwrap_or(false);
        if changed {
            self.notify_answers_changed();
        }
    }

    fn record_dns_answers(&self, observations: &[(String, IpAddr, u64)]) {
        let changed = self
            .answer_cache
            .lock()
            .map(|mut cache| cache.record_batch(observations))
            .unwrap_or(false);
        if changed {
            self.notify_answers_changed();
        }
    }

    fn record_encrypted_success(
        &self,
        server_label: &str,
        server_name: &str,
        protocol: snm_core::EncryptedDnsProtocol,
        latency_ms: u64,
    ) {
        if let Ok(mut status) = self.encrypted_status.lock() {
            status.active = true;
            status.last_server = if server_label.is_empty() {
                server_name.into()
            } else {
                server_label.into()
            };
            status.last_protocol = protocol.as_str().into();
            status.last_latency_ms = latency_ms;
            status.encrypted_queries_total += 1;
            status.last_error.clear();
        }
    }

    fn record_encrypted_failure(&self, error: &str) {
        if let Ok(mut status) = self.encrypted_status.lock() {
            status.encrypted_failures_total += 1;
            status.last_error = error.to_string();
        }
    }

    fn record_plain_fallback(&self) {
        if let Ok(mut status) = self.encrypted_status.lock() {
            status.plain_fallback_total += 1;
        }
    }

    fn record_query(
        &self,
        mode: QueryLogMode,
        name: &str,
        query_type: RecordType,
        result: &str,
        matched: Option<DomainMatchMeta>,
        peer: Option<(SocketAddr, bool)>,
    ) {
        // Client identity is resolved only when this entry will actually be
        // logged, and outside the stats lock so the `/proc` scan cannot stall
        // other recorder threads.
        let client = if query_log_records(mode, result) {
            peer.map(|(addr, udp)| self.client_for_peer(addr, udp))
                .unwrap_or_default()
        } else {
            QueryClient::default()
        };
        if let Ok(mut stats) = self.stats.lock() {
            stats.record_query(mode, name, query_type, result, matched, &client);
        }
    }

    fn record_upstream_error(&self) {
        if let Ok(mut stats) = self.stats.lock() {
            stats.upstream_errors_total += 1;
        }
    }

    fn record_overload_drop(&self) {
        if let Ok(mut stats) = self.stats.lock() {
            stats.dropped_overload_total += 1;
        }
    }
}

pub struct ResolverHandle {
    shutdown: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
    /// Loopback UDP/TCP endpoints used when the resolver owns system DNS.
    pub bound_addresses: Vec<SocketAddr>,
    /// Exact non-loopback LAN endpoints actually bound for the optional LAN
    /// DNS service. Empty means the service is not active.
    pub lan_bound_addresses: Vec<SocketAddr>,
    /// Explicit LAN-listener validation/bind failure. The resolver never
    /// retries by binding a broader or wildcard address.
    pub lan_dns_error: Option<String>,
}

impl ResolverHandle {
    pub fn shutdown(self) {
        self.shutdown.store(true, Ordering::SeqCst);
        for thread in self.threads {
            let _ = thread.join();
        }
    }
}

pub fn start_resolver(
    config: DnsResolverConfig,
    runtime: FilterRuntime,
) -> Result<ResolverHandle, String> {
    validate_upstream_config(&config)?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let in_flight = Arc::new(AtomicUsize::new(0));
    let mut threads = Vec::new();
    let mut bound = Vec::new();
    let mut lan_bound = Vec::new();
    let mut lan_dns_error = None;

    let lan_filter =
        if config.lan_dns.enabled {
            match config.lan_dns.client_filter().and_then(|filter| {
                validate_lan_interface_assignment(&config.lan_dns).map(|_| filter)
            }) {
                Ok(filter) => Some(filter),
                Err(e) => {
                    lan_dns_error = Some(format!(
                        "{e}; LAN DNS is inactive and no broader listener was bound"
                    ));
                    None
                }
            }
        } else {
            None
        };

    let v4_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, config.listen_port));
    match UdpSocket::bind(v4_addr) {
        Ok(socket) => {
            bound.push(v4_addr);
            threads.push(spawn_udp_worker(
                socket,
                config.clone(),
                runtime.clone(),
                Arc::clone(&shutdown),
                Arc::clone(&in_flight),
                None,
            )?);
        }
        Err(e) => return Err(format!("cannot bind UDP {v4_addr}: {e}")),
    }

    let v6_addr = SocketAddr::from((Ipv6Addr::LOCALHOST, config.listen_port));
    match UdpSocket::bind(v6_addr) {
        Ok(socket) => {
            bound.push(v6_addr);
            threads.push(spawn_udp_worker(
                socket,
                config.clone(),
                runtime.clone(),
                Arc::clone(&shutdown),
                Arc::clone(&in_flight),
                None,
            )?);
        }
        Err(e) => {
            // IPv6 loopback is absent on some systems. IPv4 filtering remains
            // functional, but report the partial binding in the returned list.
            eprintln!("snm-dns: UDP IPv6 loopback unavailable: {e}");
        }
    }

    for addr in bound.clone() {
        match TcpListener::bind(addr) {
            Ok(listener) => {
                threads.push(spawn_tcp_worker(
                    listener,
                    config.clone(),
                    runtime.clone(),
                    Arc::clone(&shutdown),
                    Arc::clone(&in_flight),
                    None,
                )?);
            }
            Err(e) => {
                shutdown.store(true, Ordering::SeqCst);
                return Err(format!("cannot bind TCP {addr}: {e}"));
            }
        }
    }

    if let Some(filter) = lan_filter {
        let listen_ip = config
            .lan_dns
            .listen_address
            .parse::<IpAddr>()
            .map_err(|_| "LAN DNS listen address is invalid".to_string())?;
        let lan_addr = SocketAddr::new(listen_ip, config.listen_port);
        match UdpSocket::bind(lan_addr) {
            Ok(udp_socket) => match TcpListener::bind(lan_addr) {
                Ok(tcp_listener) => {
                    let udp_thread = spawn_udp_worker(
                        udp_socket,
                        config.clone(),
                        runtime.clone(),
                        Arc::clone(&shutdown),
                        Arc::clone(&in_flight),
                        Some(filter.clone()),
                    );
                    let tcp_thread = spawn_tcp_worker(
                        tcp_listener,
                        config.clone(),
                        runtime.clone(),
                        Arc::clone(&shutdown),
                        Arc::clone(&in_flight),
                        Some(filter),
                    );
                    match (udp_thread, tcp_thread) {
                        (Ok(udp_thread), Ok(tcp_thread)) => {
                            threads.push(udp_thread);
                            threads.push(tcp_thread);
                            lan_bound.push(lan_addr);
                        }
                        (udp_result, tcp_result) => {
                            shutdown.store(true, Ordering::SeqCst);
                            let udp_error = udp_result.err().unwrap_or_default();
                            let tcp_error = tcp_result.err().unwrap_or_default();
                            return Err(format!(
                                "cannot start LAN DNS workers for {lan_addr}: {udp_error} {tcp_error}"
                            ));
                        }
                    }
                }
                Err(e) => {
                    lan_dns_error = Some(format!(
                        "cannot bind exact LAN DNS TCP endpoint {lan_addr}: {e}; LAN DNS is inactive and no broader listener was bound"
                    ));
                }
            },
            Err(e) => {
                lan_dns_error = Some(format!(
                    "cannot bind exact LAN DNS UDP endpoint {lan_addr}: {e}; LAN DNS is inactive and no broader listener was bound"
                ));
            }
        }
    }

    Ok(ResolverHandle {
        shutdown,
        threads,
        bound_addresses: bound,
        lan_bound_addresses: lan_bound,
        lan_dns_error,
    })
}

pub fn validate_resolver_config(config: &DnsResolverConfig) -> Result<(), String> {
    validate_upstream_config(config)?;
    config.lan_dns.validate().map(|_| ())
}

fn validate_upstream_config(config: &DnsResolverConfig) -> Result<(), String> {
    if config.upstreams.is_empty() {
        return Err("at least one upstream DNS server is required".into());
    }
    for upstream in &config.upstreams {
        if upstream.ip().is_loopback() && upstream.port() == config.listen_port {
            return Err(format!(
                "upstream {upstream} would recursively point at this resolver"
            ));
        }
    }
    if config.encrypted_dns.enabled {
        if config.encrypted_dns.servers.is_empty() {
            return Err("encrypted DNS is enabled but no encrypted resolver is configured".into());
        }
        for server in &config.encrypted_dns.servers {
            if server.address.ip().is_loopback() && server.address.port() == config.listen_port {
                return Err(format!(
                    "encrypted upstream {} would recursively point at this resolver",
                    server.address
                ));
            }
            if server.server_name.trim().is_empty() {
                return Err(format!(
                    "encrypted resolver {} has an empty TLS name",
                    server.name
                ));
            }
        }
    }
    Ok(())
}

/// Check that the configured listen address is currently assigned to the
/// explicitly selected interface. This is deliberately separate from static
/// config validation because interfaces and addresses are runtime state.
#[cfg(unix)]
pub fn validate_lan_interface_assignment(config: &snm_core::LanDnsConfig) -> Result<(), String> {
    if !config.enabled {
        return Ok(());
    }
    let listen_ip = config
        .listen_address
        .parse::<IpAddr>()
        .map_err(|_| "LAN DNS listen address is invalid".to_string())?;
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(format!(
            "could not inspect interface addresses: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut interface_seen = false;
    let mut address_seen = false;
    let mut current = head;
    while !current.is_null() {
        let ifa = unsafe { &*current };
        if !ifa.ifa_name.is_null() {
            let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) };
            if name.to_bytes() == config.interface.as_bytes() {
                interface_seen = true;
                if !ifa.ifa_addr.is_null() {
                    let family = unsafe { (*ifa.ifa_addr).sa_family } as i32;
                    match listen_ip {
                        IpAddr::V4(want) if family == libc::AF_INET => {
                            let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                            let have = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                            address_seen |= have == want;
                        }
                        IpAddr::V6(want) if family == libc::AF_INET6 => {
                            let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                            let have = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                            address_seen |= have == want;
                        }
                        _ => {}
                    }
                }
            }
        }
        current = ifa.ifa_next;
    }
    unsafe { libc::freeifaddrs(head) };
    if !interface_seen {
        return Err(format!(
            "LAN DNS interface {:?} is not currently present",
            config.interface
        ));
    }
    if !address_seen {
        return Err(format!(
            "LAN DNS listen address {listen_ip} is not currently assigned to interface {:?}",
            config.interface
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn validate_lan_interface_assignment(_config: &snm_core::LanDnsConfig) -> Result<(), String> {
    // Interface/address pairing is validated before use on Unix. Windows
    // support is compile-only here; a missing address still fails the exact
    // bind explicitly rather than falling back to a wildcard listener.
    Ok(())
}

fn spawn_udp_worker(
    socket: UdpSocket,
    config: DnsResolverConfig,
    runtime: FilterRuntime,
    shutdown: Arc<AtomicBool>,
    in_flight: Arc<AtomicUsize>,
    client_filter: Option<snm_core::LanDnsClientFilter>,
) -> Result<JoinHandle<()>, String> {
    socket
        .set_read_timeout(Some(Duration::from_millis(250)))
        .map_err(|e| format!("cannot configure UDP socket timeout: {e}"))?;
    Ok(thread::spawn(move || {
        let mut packet = [0u8; MAX_UDP_PACKET];
        while !shutdown.load(Ordering::SeqCst) {
            match socket.recv_from(&mut packet) {
                Ok((len, peer)) => {
                    if client_filter
                        .as_ref()
                        .is_some_and(|filter| !filter.allows(peer.ip()))
                    {
                        continue;
                    }
                    let bytes = packet[..len].to_vec();
                    let task_socket = socket.try_clone().ok();
                    let task_config = config.clone();
                    if !spawn_query_task(&in_flight, &runtime, move |runtime| {
                        process_udp_query(bytes, peer, task_socket, runtime, task_config)
                    }) {
                        runtime.record_overload_drop();
                    }
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut => {}
                Err(e) => eprintln!("snm-dns: UDP receive failed: {e}"),
            }
        }
    }))
}

fn spawn_query_task<F>(in_flight: &Arc<AtomicUsize>, runtime: &FilterRuntime, work: F) -> bool
where
    F: FnOnce(FilterRuntime) + Send + 'static,
{
    let current = in_flight.fetch_add(1, Ordering::SeqCst);
    if current >= MAX_IN_FLIGHT {
        in_flight.fetch_sub(1, Ordering::SeqCst);
        return false;
    }
    let counter = Arc::clone(in_flight);
    let runtime = runtime.clone();
    thread::spawn(move || {
        work(runtime);
        counter.fetch_sub(1, Ordering::SeqCst);
    });
    true
}

fn process_udp_query(
    packet: Vec<u8>,
    peer: SocketAddr,
    socket: Option<UdpSocket>,
    runtime: FilterRuntime,
    config: DnsResolverConfig,
) {
    let Some(socket) = socket else { return };
    if let Some(response) =
        process_query_packet_client(&packet, &runtime, &config, Some((peer, true)))
    {
        let _ = socket.send_to(&response, peer);
    }
}

fn spawn_tcp_worker(
    listener: TcpListener,
    config: DnsResolverConfig,
    runtime: FilterRuntime,
    shutdown: Arc<AtomicBool>,
    in_flight: Arc<AtomicUsize>,
    client_filter: Option<snm_core::LanDnsClientFilter>,
) -> Result<JoinHandle<()>, String> {
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("cannot configure TCP listener: {e}"))?;
    Ok(thread::spawn(move || {
        while !shutdown.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, peer)) => {
                    if client_filter
                        .as_ref()
                        .is_some_and(|filter| !filter.allows(peer.ip()))
                    {
                        drop(stream);
                        continue;
                    }
                    let task_config = config.clone();
                    if !spawn_query_task(&in_flight, &runtime, move |runtime| {
                        handle_tcp_client(stream, peer, runtime, task_config);
                    }) {
                        runtime.record_overload_drop();
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(20));
                }
                Err(e) => eprintln!("snm-dns: TCP accept failed: {e}"),
            }
        }
    }))
}

fn handle_tcp_client(
    mut stream: TcpStream,
    peer: SocketAddr,
    runtime: FilterRuntime,
    config: DnsResolverConfig,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    loop {
        let mut len_buf = [0u8; 2];
        if stream.read_exact(&mut len_buf).is_err() {
            return;
        }
        let len = u16::from_be_bytes(len_buf) as usize;
        if len == 0 || len > MAX_TCP_MESSAGE {
            return;
        }
        let mut packet = vec![0u8; len];
        if stream.read_exact(&mut packet).is_err() {
            return;
        }
        let Some(response) =
            process_query_packet_client(&packet, &runtime, &config, Some((peer, false)))
        else {
            return;
        };
        if response.len() > u16::MAX as usize {
            return;
        }
        let len = (response.len() as u16).to_be_bytes();
        if stream.write_all(&len).is_err() || stream.write_all(&response).is_err() {
            return;
        }
    }
}

/// Copy a hickory Name into a fixed-size lower-case ASCII buffer. This is the
/// hot-path normalization step: it performs no heap allocation per DNS query.
fn normalized_name_into<'a>(
    name: &hickory_proto::rr::Name,
    buf: &'a mut [u8; 254],
) -> Option<&'a str> {
    let mut pos = 0usize;
    for label in name.iter() {
        if label.len() > 63 || pos + label.len() + 1 > buf.len() {
            return None;
        }
        if pos != 0 {
            buf[pos] = b'.';
            pos += 1;
        }
        for byte in label {
            if !byte.is_ascii() {
                return None;
            }
            buf[pos] = byte.to_ascii_lowercase();
            pos += 1;
        }
    }
    if pos == 0 {
        return Some("");
    }
    std::str::from_utf8(&buf[..pos]).ok()
}

/// Test-facing wrapper: production paths carry the client's socket address
/// so a `QueryClient` can be resolved lazily at record time.
#[cfg(test)]
fn process_query_packet(
    packet: &[u8],
    runtime: &FilterRuntime,
    config: &DnsResolverConfig,
) -> Option<Vec<u8>> {
    process_query_packet_client(packet, runtime, config, None)
}

fn process_query_packet_client(
    packet: &[u8],
    runtime: &FilterRuntime,
    config: &DnsResolverConfig,
    peer: Option<(SocketAddr, bool)>,
) -> Option<Vec<u8>> {
    let request = match Message::from_vec(packet) {
        Ok(message) => message,
        Err(_) => return None,
    };
    let Some(query) = request.queries.first() else {
        return error_response(&request, ResponseCode::FormErr);
    };

    let mut name_buf = [0u8; 254];
    let Some(name) = normalized_name_into(query.name(), &mut name_buf) else {
        return error_response(&request, ResponseCode::FormErr);
    };
    if name.is_empty() {
        return forward_packet(packet, &request, runtime, config, name).map(|r| r.packet);
    }

    let verdict = runtime.protection_verdict_normalized(name);
    let blocked = matches!(verdict, DomainVerdict::Block(_));
    let matched = match verdict {
        DomainVerdict::Allow(meta) | DomainVerdict::Block(meta) => Some(meta),
        DomainVerdict::Forward => None,
    };

    if blocked {
        runtime.record_query(
            config.query_log_mode,
            name,
            query.query_type(),
            "blocked",
            matched,
            peer,
        );
        blocked_response(&request, query.clone(), config).and_then(|message| message.to_vec().ok())
    } else {
        {
            let forwarded = forward_packet(packet, &request, runtime, config, name)?;
            if let Some((pattern, list_id)) = forwarded.cname_match {
                let client = if query_log_records(config.query_log_mode, "blocked") {
                    peer.map(|(addr, udp)| runtime.client_for_peer(addr, udp))
                        .unwrap_or_default()
                } else {
                    QueryClient::default()
                };
                if let Ok(mut stats) = runtime.stats.lock() {
                    stats.record_query(
                        config.query_log_mode,
                        name,
                        query.query_type(),
                        "blocked",
                        None,
                        &client,
                    );
                    // CNAME answers are discovered only after the upstream
                    // response. Preserve the exact target rule in the log even
                    // though the borrowed FST match cannot leave the filter
                    // function.
                    if let Some(entry) = stats.recent_queries.back_mut() {
                        entry.matched_pattern = Some(pattern);
                        entry.list_id = Some(list_id);
                    }
                }
            } else {
                runtime.record_query(
                    config.query_log_mode,
                    name,
                    query.query_type(),
                    "forwarded",
                    matched,
                    peer,
                );
            }
            Some(forwarded.packet)
        }
    }
}

fn response_base(request: &Message) -> Message {
    let mut response = Message::new(
        request.metadata.id,
        MessageType::Response,
        request.metadata.op_code,
    );
    response.metadata.recursion_desired = request.metadata.recursion_desired;
    response.metadata.recursion_available = true;
    response
}

fn error_response(request: &Message, code: ResponseCode) -> Option<Vec<u8>> {
    let mut response = response_base(request);
    response.metadata.response_code = code;
    response.add_queries(request.queries.iter().cloned());
    response.to_vec().ok()
}

fn blocked_response(
    request: &Message,
    query: hickory_proto::op::Query,
    config: &DnsResolverConfig,
) -> Option<Message> {
    let mut response = response_base(request);
    response.add_query(query.clone());
    match config.blocked_answer {
        BlockedAnswer::Nxdomain => {
            response.metadata.response_code = ResponseCode::NXDomain;
        }
        BlockedAnswer::ZeroAddress => {
            response.metadata.response_code = ResponseCode::NoError;
            let name = query.name().clone();
            match query.query_type() {
                RecordType::A => {
                    response.add_answer(Record::from_rdata(
                        name,
                        DEFAULT_BLOCKED_TTL,
                        RData::A(A::new(0, 0, 0, 0)),
                    ));
                }
                RecordType::AAAA => {
                    response.add_answer(Record::from_rdata(
                        name,
                        DEFAULT_BLOCKED_TTL,
                        RData::AAAA(AAAA::new(0, 0, 0, 0, 0, 0, 0, 0)),
                    ));
                }
                // Non-address records cannot sensibly point at a zero address;
                // an empty NOERROR response is the least surprising denial.
                _ => {}
            }
        }
    }
    Some(response)
}

struct ForwardedPacket {
    packet: Vec<u8>,
    cname_match: Option<(String, u32)>,
}

fn record_response_answers(
    response_packet: &[u8],
    normalized_query_name: &str,
    query_type: RecordType,
    runtime: &FilterRuntime,
) {
    let Ok(response) = Message::from_vec(response_packet) else {
        return;
    };
    // Authoritative negative answers invalidate correlations immediately
    // instead of letting stale addresses match hostname rules until their
    // original TTL elapses. NXDOMAIN removes the whole entry; an address
    // query answered with no records of that family (NODATA) removes only
    // that family's addresses. SERVFAIL and other transient responses never
    // evict: upstream hiccups must not silently drop enforcement coverage.
    if !normalized_query_name.is_empty() {
        match response.metadata.response_code {
            ResponseCode::NXDomain => {
                runtime.evict_dns_answer(normalized_query_name, None);
            }
            ResponseCode::NoError => {
                let family = match query_type {
                    RecordType::A => Some(AnswerFamily::V4),
                    RecordType::AAAA => Some(AnswerFamily::V6),
                    _ => None,
                };
                if let Some(family) = family {
                    let has_family_record =
                        response.answers.iter().any(|record| match record.data {
                            RData::A(_) => family == AnswerFamily::V4,
                            RData::AAAA(_) => family == AnswerFamily::V6,
                            _ => false,
                        });
                    if !has_family_record {
                        runtime.evict_dns_answer(normalized_query_name, Some(family));
                    }
                }
            }
            _ => {}
        }
    }
    let now = now_unix_ms();
    let mut observations = Vec::new();
    for record in &response.answers {
        let address = match record.data {
            RData::A(address) => IpAddr::V4(address.0),
            RData::AAAA(address) => IpAddr::V6(address.0),
            _ => continue,
        };
        // TTL zero means "do not cache" in DNS. Keep a one-second correlation
        // only so the packet flow immediately following the answer can still
        // be attributed; longer-lived zero-TTL names are intentionally not
        // pinned in the firewall.
        let ttl_seconds = record.ttl.max(1) as u64;
        let expires = now.saturating_add(ttl_seconds.saturating_mul(1000));
        if !normalized_query_name.is_empty() {
            observations.push((normalized_query_name.to_string(), address, expires));
        }
        let mut owner_buf = [0u8; 254];
        if let Some(owner) = normalized_name_into(&record.name, &mut owner_buf)
            && !owner.is_empty()
            && owner != normalized_query_name
        {
            observations.push((owner.to_string(), address, expires));
        }
    }
    runtime.record_dns_answers(&observations);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PlaintextDnsReason {
    EncryptedDisabled,
    CaptivePortal,
    Exception,
    EncryptedFallback,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ConfiguredDnsPath {
    Encrypted {
        server_label: String,
        server_name: String,
        protocol: snm_core::EncryptedDnsProtocol,
    },
    Plaintext {
        reason: PlaintextDnsReason,
        encrypted_error: Option<String>,
    },
}

struct ConfiguredUpstreamResponse {
    packet: Vec<u8>,
    path: ConfiguredDnsPath,
    latency_ms: u64,
}

/// Forward one DNS wire packet through the same upstream-selection policy used
/// by live loopback and LAN resolver queries. Keeping this as one helper is
/// important: the manual encrypted-DNS test must not invent a second policy
/// that ignores captive-portal mode, plaintext exceptions, explicit fallback,
/// or the daemon's DNS-bypass upstream packet mark.
fn forward_configured_upstream(
    packet: &[u8],
    normalized_name: &str,
    runtime: &FilterRuntime,
    config: &DnsResolverConfig,
) -> Result<ConfiguredUpstreamResponse, String> {
    let started = Instant::now();
    let encrypted = &config.encrypted_dns;
    let captive_portal_active = encrypted.captive_portal_until_unix_ms > now_unix_ms();
    let encrypted_active = encrypted.enabled && !captive_portal_active;
    let exception = encrypted_exception_matches(normalized_name, &encrypted.exceptions);
    let plaintext_upstreams = if config.network_upstreams.is_empty() {
        &config.upstreams
    } else {
        &config.network_upstreams
    };
    let plaintext_timeout = Duration::from_millis(config.upstream_timeout_ms as u64);
    let upstream_mark = runtime.dns_bypass_upstream_mark();
    let latency_ms = || started.elapsed().as_millis() as u64;

    if encrypted_active && !exception {
        match forward_encrypted_upstream(packet, encrypted, upstream_mark) {
            Ok(response) => {
                runtime.record_encrypted_success(
                    &response.server_label,
                    &response.server_name,
                    response.protocol,
                    response.latency_ms,
                );
                return Ok(ConfiguredUpstreamResponse {
                    packet: response.packet,
                    path: ConfiguredDnsPath::Encrypted {
                        server_label: response.server_label,
                        server_name: response.server_name,
                        protocol: response.protocol,
                    },
                    latency_ms: latency_ms(),
                });
            }
            Err(encrypted_error) => {
                runtime.record_encrypted_failure(&encrypted_error);
                if encrypted.allow_plain_fallback {
                    // This counter is an attempt counter, not a success counter:
                    // users need to know that the encrypted path was abandoned
                    // even when the plaintext upstream also fails afterwards.
                    runtime.record_plain_fallback();
                    return match forward_udp_upstream(
                        packet,
                        plaintext_upstreams,
                        plaintext_timeout,
                        upstream_mark,
                    ) {
                        Ok(packet) => Ok(ConfiguredUpstreamResponse {
                            packet,
                            path: ConfiguredDnsPath::Plaintext {
                                reason: PlaintextDnsReason::EncryptedFallback,
                                encrypted_error: Some(encrypted_error),
                            },
                            latency_ms: latency_ms(),
                        }),
                        Err(plain_error) => Err(format!(
                            "{encrypted_error}; plaintext fallback also failed: {plain_error}"
                        )),
                    };
                }
                return Err(encrypted_error);
            }
        }
    }

    let reason = if captive_portal_active {
        PlaintextDnsReason::CaptivePortal
    } else if exception {
        PlaintextDnsReason::Exception
    } else {
        PlaintextDnsReason::EncryptedDisabled
    };
    forward_udp_upstream(
        packet,
        plaintext_upstreams,
        plaintext_timeout,
        upstream_mark,
    )
    .map(|packet| ConfiguredUpstreamResponse {
        packet,
        path: ConfiguredDnsPath::Plaintext {
            reason,
            encrypted_error: None,
        },
        latency_ms: latency_ms(),
    })
}

fn forward_packet(
    packet: &[u8],
    request: &Message,
    runtime: &FilterRuntime,
    config: &DnsResolverConfig,
    normalized_name: &str,
) -> Option<ForwardedPacket> {
    let upstream_result = forward_configured_upstream(packet, normalized_name, runtime, config)
        .map(|response| response.packet);

    match upstream_result {
        Ok(response_packet) => {
            let query_type = request
                .queries
                .first()
                .map(|query| query.query_type())
                .unwrap_or(RecordType::A);
            record_response_answers(&response_packet, normalized_name, query_type, runtime);
            if let Some((blocked, pattern, list_id)) =
                cname_filtered_response(&response_packet, request, runtime, config)
            {
                return blocked.to_vec().ok().map(|packet| ForwardedPacket {
                    packet,
                    cname_match: Some((pattern, list_id)),
                });
            }
            Some(ForwardedPacket {
                packet: response_packet,
                cname_match: None,
            })
        }
        Err(e) => {
            runtime.record_upstream_error();
            eprintln!("snm-dns: upstream forwarding failed: {e}");
            error_response(request, ResponseCode::ServFail).map(|packet| ForwardedPacket {
                packet,
                cname_match: None,
            })
        }
    }
}

fn encrypted_dns_test_packet() -> Result<Vec<u8>, String> {
    let mut request = Message::new(0x5eed, MessageType::Query, hickory_proto::op::OpCode::Query);
    request.metadata.recursion_desired = true;
    request.add_query(hickory_proto::op::Query::query(
        hickory_proto::rr::Name::from_ascii("example.com.").map_err(|e| e.to_string())?,
        RecordType::A,
    ));
    request.to_vec().map_err(|e| e.to_string())
}

fn encrypted_dns_protocol_label(protocol: snm_core::EncryptedDnsProtocol) -> &'static str {
    match protocol {
        snm_core::EncryptedDnsProtocol::Tls => "DoT",
        snm_core::EncryptedDnsProtocol::Https => "DoH",
    }
}

/// Manually test the daemon's configured DNS upstream path without changing
/// system DNS, resolver configuration, or the selected upstream. The probe is
/// intentionally evaluated through the same captive-portal/exception/encrypted
/// failover/plaintext-fallback selection as live resolver traffic, and uses the
/// runtime's Linux DNS-bypass upstream mark for plaintext, DoT and DoH sockets.
/// It is a bounded network probe because encrypted failover uses the configured
/// per-resolver timeout for at most two entries and plaintext fallback uses the
/// resolver's fixed per-upstream timeout. DNS-over-QUIC is not implemented and
/// is never claimed here.
pub fn test_encrypted_dns_path(
    config: &DnsResolverConfig,
    runtime: &FilterRuntime,
) -> Result<String, String> {
    let encrypted = &config.encrypted_dns;
    if !encrypted.enabled {
        return Err("encrypted DNS is disabled".into());
    }
    let now = now_unix_ms();
    if encrypted.captive_portal_until_unix_ms > now {
        let remaining_seconds = (encrypted.captive_portal_until_unix_ms - now) / 1000;
        return Ok(format!(
            "Encrypted DNS test not run: captive-portal mode is using plaintext network DNS for another {}m{:02}s; no resolver was contacted or changed",
            remaining_seconds / 60,
            remaining_seconds % 60
        ));
    }
    if encrypted_exception_matches("example.com", &encrypted.exceptions) {
        return Ok(
            "Encrypted DNS test not run: example.com is a configured plaintext exception; no encrypted resolver was contacted or changed"
                .into(),
        );
    }

    let packet = encrypted_dns_test_packet()?;
    let response = forward_configured_upstream(&packet, "example.com", runtime, config)?;
    let message = Message::from_vec(&response.packet)
        .map_err(|e| format!("configured DNS path returned an invalid test response: {e}"))?;
    if message.metadata.id != 0x5eed || message.answers.is_empty() {
        return Err("configured DNS path returned a mismatched or empty test response".into());
    }

    match response.path {
        ConfiguredDnsPath::Encrypted {
            server_label,
            server_name,
            protocol,
        } => {
            let server = if server_label.is_empty() {
                server_name
            } else {
                server_label
            };
            Ok(format!(
                "Encrypted DNS test passed: {server} answered via {} in {} ms; resolver configuration unchanged",
                encrypted_dns_protocol_label(protocol),
                response.latency_ms
            ))
        }
        ConfiguredDnsPath::Plaintext {
            reason: PlaintextDnsReason::EncryptedFallback,
            encrypted_error: Some(encrypted_error),
        } => Ok(format!(
            "Encrypted DNS test used explicit plaintext fallback: encrypted resolution failed ({encrypted_error}); plaintext fallback answered in {} ms; resolver configuration unchanged",
            response.latency_ms
        )),
        _ => Err("manual encrypted-DNS test did not use the configured encrypted path".into()),
    }
}

/// Apply the DNS-bypass upstream packet mark (SO_MARK) to an already-created
/// socket before it sends traffic. The nftables output chain accepts marked
/// packets ahead of the port-53/853 rejects; a mark failure must fail the
/// query rather than let an unmarked socket race past enforcement.
#[cfg(target_os = "linux")]
pub(crate) fn apply_upstream_mark<Fd: std::os::fd::AsRawFd>(
    socket: &Fd,
    mark: u32,
) -> std::io::Result<()> {
    if mark == 0 {
        return Ok(());
    }
    let value = mark as libc::c_int;
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &value as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn apply_upstream_mark<Fd>(_socket: &Fd, _mark: u32) -> std::io::Result<()> {
    Ok(())
}

/// Connect a TCP socket with the DNS-bypass upstream mark applied *before*
/// the SYN leaves; `TcpStream::connect_timeout` offers no socket hook, so the
/// marked path builds the socket explicitly. Unmarked callers keep the plain
/// std connect path and never need CAP_NET_ADMIN.
#[cfg(target_os = "linux")]
pub(crate) fn connect_tcp_upstream(
    address: SocketAddr,
    timeout: Duration,
    upstream_mark: u32,
) -> std::io::Result<TcpStream> {
    if upstream_mark == 0 {
        return TcpStream::connect_timeout(&address, timeout);
    }
    let domain = if address.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, None)?;
    socket.set_mark(upstream_mark)?;
    socket.connect_timeout(&address.into(), timeout)?;
    Ok(socket.into())
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn connect_tcp_upstream(
    address: SocketAddr,
    timeout: Duration,
    _upstream_mark: u32,
) -> std::io::Result<TcpStream> {
    TcpStream::connect_timeout(&address, timeout)
}

fn forward_tcp_upstream(
    packet: &[u8],
    upstream: &SocketAddr,
    timeout: Duration,
    upstream_mark: u32,
) -> Result<Vec<u8>, String> {
    if packet.len() > u16::MAX as usize {
        return Err("DNS TCP query exceeds the protocol length limit".into());
    }
    let mut stream =
        connect_tcp_upstream(*upstream, timeout, upstream_mark).map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(timeout))
        .and_then(|_| stream.set_write_timeout(Some(timeout)))
        .map_err(|e| e.to_string())?;
    let len = (packet.len() as u16).to_be_bytes();
    stream
        .write_all(&len)
        .and_then(|_| stream.write_all(packet))
        .map_err(|e| e.to_string())?;
    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).map_err(|e| e.to_string())?;
    let len = u16::from_be_bytes(len_buf) as usize;
    if len == 0 {
        return Err("upstream returned an empty TCP DNS response".into());
    }
    let mut response = vec![0u8; len];
    stream
        .read_exact(&mut response)
        .map_err(|e| e.to_string())?;
    Ok(response)
}

fn forward_udp_upstream(
    packet: &[u8],
    upstreams: &[SocketAddr],
    timeout: Duration,
    upstream_mark: u32,
) -> Result<Vec<u8>, String> {
    let mut errors = Vec::new();
    for upstream in upstreams {
        let bind_ip = if upstream.is_ipv4() {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        };
        let result = (|| -> std::io::Result<Vec<u8>> {
            let socket = UdpSocket::bind(SocketAddr::from((bind_ip, 0)))?;
            apply_upstream_mark(&socket, upstream_mark)?;
            socket.set_read_timeout(Some(timeout))?;
            socket.set_write_timeout(Some(timeout))?;
            socket.send_to(packet, upstream)?;
            let mut buf = vec![0u8; MAX_UDP_PACKET.max(65535)];
            let (len, _) = socket.recv_from(&mut buf)?;
            buf.truncate(len);
            if Message::from_vec(&buf)
                .map(|message| message.metadata.truncation)
                .unwrap_or(false)
            {
                return forward_tcp_upstream(packet, upstream, timeout, upstream_mark)
                    .map_err(std::io::Error::other);
            }
            Ok(buf)
        })();
        match result {
            Ok(response) => return Ok(response),
            Err(e) => errors.push(format!("{upstream}: {e}")),
        }
    }
    Err(errors.join("; "))
}

fn cname_filtered_response(
    response_packet: &[u8],
    request: &Message,
    runtime: &FilterRuntime,
    config: &DnsResolverConfig,
) -> Option<(Message, String, u32)> {
    let response = Message::from_vec(response_packet).ok()?;
    let query = request.queries.first()?.clone();
    let mut cname_match = None;
    for record in &response.answers {
        let target = match &record.data {
            RData::CNAME(cname) => Some(&cname.0),
            RData::ANAME(aname) => Some(&aname.0),
            _ => None,
        };
        if let Some(target) = target {
            let mut buf = [0u8; 254];
            if let Some(name) = normalized_name_into(target, &mut buf)
                && let DomainVerdict::Block(matched) = runtime.protection_verdict_normalized(name)
            {
                cname_match = Some((matched.pattern(name).to_string(), matched.list_id));
                break;
            }
        }
    }
    if let Some((pattern, list_id)) = cname_match {
        blocked_response(request, query, config).map(|message| (message, pattern, list_id))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use snm_core::filter::{
        DomainFilterRule, DomainPatternKind, FilterRuleAction, FilterRuleOrigin,
    };

    fn test_message() -> Message {
        Message::new(0, MessageType::Query, hickory_proto::op::OpCode::Query)
    }

    trait MessageCompat {
        fn set_id(&mut self, id: u16) -> &mut Self;
        fn set_message_type(&mut self, message_type: MessageType) -> &mut Self;
        fn set_recursion_desired(&mut self, value: bool) -> &mut Self;
        fn set_recursion_available(&mut self, value: bool) -> &mut Self;
        fn set_response_code(&mut self, code: ResponseCode) -> &mut Self;
        fn id(&self) -> u16;
        fn response_code(&self) -> ResponseCode;
        fn answers(&self) -> &[Record];
        fn queries(&self) -> &[hickory_proto::op::Query];
    }

    impl MessageCompat for Message {
        fn set_id(&mut self, id: u16) -> &mut Self {
            self.metadata.id = id;
            self
        }
        fn set_message_type(&mut self, message_type: MessageType) -> &mut Self {
            self.metadata.message_type = message_type;
            self
        }
        fn set_recursion_desired(&mut self, value: bool) -> &mut Self {
            self.metadata.recursion_desired = value;
            self
        }
        fn set_recursion_available(&mut self, value: bool) -> &mut Self {
            self.metadata.recursion_available = value;
            self
        }
        fn set_response_code(&mut self, code: ResponseCode) -> &mut Self {
            self.metadata.response_code = code;
            self
        }
        fn id(&self) -> u16 {
            self.metadata.id
        }
        fn response_code(&self) -> ResponseCode {
            self.metadata.response_code
        }
        fn answers(&self) -> &[Record] {
            &self.answers
        }
        fn queries(&self) -> &[hickory_proto::op::Query] {
            &self.queries
        }
    }

    trait RecordCompat {
        fn data(&self) -> &RData;
    }

    impl RecordCompat for Record {
        fn data(&self) -> &RData {
            &self.data
        }
    }

    fn runtime_with_bad_test() -> FilterRuntime {
        let rules = vec![DomainFilterRule {
            name: "bad.test".into(),
            kind: DomainPatternKind::DomainSuffix,
            action: FilterRuleAction::Block,
            origin: FilterRuleOrigin::Subscription,
            list_id: 1,
            line: 1,
        }];
        FilterRuntime::new(CompiledDomainIndex::compile(&rules))
    }

    #[test]
    fn blocked_a_query_gets_zero_address_response() {
        let mut request = test_message();
        request.set_id(42).set_recursion_desired(true);
        let name = hickory_proto::rr::Name::from_ascii("bad.test.").unwrap();
        request.add_query(hickory_proto::op::Query::query(name, RecordType::A));
        let packet = request.to_vec().unwrap();
        let response = process_query_packet(
            &packet,
            &runtime_with_bad_test(),
            &DnsResolverConfig::default(),
        )
        .unwrap();
        let response = Message::from_vec(&response).unwrap();
        assert_eq!(response.id(), 42);
        assert_eq!(response.response_code(), ResponseCode::NoError);
        assert_eq!(response.queries().len(), 1);
        assert_eq!(response.answers().len(), 1);
        assert!(
            matches!(response.answers()[0].data(), RData::A(ip) if ip.0 == Ipv4Addr::UNSPECIFIED)
        );
    }

    #[test]
    fn nxdomain_mode_is_selectable() {
        let mut request = test_message();
        request.set_id(7);
        let name = hickory_proto::rr::Name::from_ascii("bad.test.").unwrap();
        request.add_query(hickory_proto::op::Query::query(name, RecordType::A));
        let config = DnsResolverConfig {
            blocked_answer: BlockedAnswer::Nxdomain,
            ..Default::default()
        };
        let response = process_query_packet(
            &request.to_vec().unwrap(),
            &runtime_with_bad_test(),
            &config,
        )
        .unwrap();
        let response = Message::from_vec(&response).unwrap();
        assert_eq!(response.response_code(), ResponseCode::NXDomain);
    }

    fn runtime_with_threat_test() -> FilterRuntime {
        let rules = vec![DomainFilterRule {
            name: "evil.test".into(),
            kind: DomainPatternKind::DomainSuffix,
            action: FilterRuleAction::Block,
            origin: FilterRuleOrigin::ThreatIntel,
            list_id: u32::MAX,
            line: 1,
        }];
        let runtime = FilterRuntime::default();
        runtime.replace_threat_index(CompiledDomainIndex::compile(&rules));
        runtime
    }

    #[test]
    fn threat_domains_block_even_when_adblock_filtering_is_disabled() {
        let runtime = runtime_with_threat_test();
        runtime.set_filtering_enabled(false);
        let response = process_query_packet(
            &query_packet(17, "sub.evil.test.", RecordType::A),
            &runtime,
            &DnsResolverConfig::default(),
        )
        .unwrap();
        let response = Message::from_vec(&response).unwrap();
        assert_eq!(response.response_code(), ResponseCode::NoError);
        assert!(
            matches!(response.answers()[0].data(), RData::A(ip) if ip.0 == Ipv4Addr::UNSPECIFIED)
        );
        assert_eq!(runtime.stats().blocked_total, 1);
        assert_eq!(
            runtime.stats().recent_queries[0].matched_pattern.as_deref(),
            Some("evil.test")
        );
    }

    #[test]
    fn personal_allow_is_an_explicit_exception_to_threat_domains() {
        let runtime = runtime_with_threat_test();
        let personal = vec![DomainFilterRule {
            name: "evil.test".into(),
            kind: DomainPatternKind::DomainSuffix,
            action: FilterRuleAction::Allow,
            origin: FilterRuleOrigin::Personal,
            list_id: 0,
            line: 1,
        }];
        runtime.replace_index(CompiledDomainIndex::compile(&personal));
        assert!(matches!(
            runtime.protection_decision_normalized("sub.evil.test"),
            DomainDecision::Allow(_)
        ));
    }

    #[test]
    fn subscription_allow_does_not_override_threat_domains() {
        let runtime = runtime_with_threat_test();
        let subscription = vec![DomainFilterRule {
            name: "evil.test".into(),
            kind: DomainPatternKind::DomainSuffix,
            action: FilterRuleAction::Allow,
            origin: FilterRuleOrigin::Subscription,
            list_id: 2,
            line: 1,
        }];
        runtime.replace_index(CompiledDomainIndex::compile(&subscription));
        let decision = runtime.protection_decision_normalized("sub.evil.test");
        assert!(
            matches!(decision, DomainDecision::Block(matched) if matched.origin == FilterRuleOrigin::ThreatIntel)
        );
    }

    fn runtime_with_doh_bypass_test() -> FilterRuntime {
        let rules = vec![DomainFilterRule {
            name: "doh-public.test".into(),
            kind: DomainPatternKind::DomainSuffix,
            action: FilterRuleAction::Block,
            origin: FilterRuleOrigin::DnsBypass,
            list_id: u32::MAX - 1,
            line: 1,
        }];
        let runtime = FilterRuntime::default();
        runtime.replace_doh_bypass_index(CompiledDomainIndex::compile(&rules));
        runtime
    }

    #[test]
    fn doh_bypass_domains_block_and_report_dns_bypass_origin() {
        let runtime = runtime_with_doh_bypass_test();
        let decision = runtime.protection_decision_normalized("sub.doh-public.test");
        assert!(
            matches!(decision, DomainDecision::Block(matched) if matched.origin == FilterRuleOrigin::DnsBypass)
        );
        // The resolver-side block works even while adblock filtering is
        // paused; it follows the opt-in daemon index, not the adblock switch.
        runtime.set_filtering_enabled(false);
        assert!(matches!(
            runtime.protection_decision_normalized("sub.doh-public.test"),
            DomainDecision::Block(_)
        ));
    }

    #[test]
    fn personal_allow_is_an_explicit_exception_to_doh_bypass_domains() {
        let runtime = runtime_with_doh_bypass_test();
        let personal = vec![DomainFilterRule {
            name: "doh-public.test".into(),
            kind: DomainPatternKind::DomainSuffix,
            action: FilterRuleAction::Allow,
            origin: FilterRuleOrigin::Personal,
            list_id: 0,
            line: 1,
        }];
        runtime.replace_index(CompiledDomainIndex::compile(&personal));
        assert!(matches!(
            runtime.protection_decision_normalized("sub.doh-public.test"),
            DomainDecision::Allow(_)
        ));
    }

    #[test]
    fn safety_and_subscription_allows_do_not_override_doh_bypass_domains() {
        let runtime = runtime_with_doh_bypass_test();
        for origin in [FilterRuleOrigin::Safety, FilterRuleOrigin::Subscription] {
            let rules = vec![DomainFilterRule {
                name: "doh-public.test".into(),
                kind: DomainPatternKind::DomainSuffix,
                action: FilterRuleAction::Allow,
                origin,
                list_id: 2,
                line: 1,
            }];
            runtime.replace_index(CompiledDomainIndex::compile(&rules));
            let decision = runtime.protection_decision_normalized("sub.doh-public.test");
            let still_blocked = matches!(
                &decision,
                DomainDecision::Block(matched)
                    if matched.origin == FilterRuleOrigin::DnsBypass
            );
            assert!(
                still_blocked,
                "{origin:?} allow must not weaken DNS-bypass DoH blocks: {decision:?}"
            );
        }
    }

    #[test]
    fn clearing_doh_bypass_index_restores_normal_decisions() {
        let runtime = runtime_with_doh_bypass_test();
        runtime.replace_doh_bypass_index(CompiledDomainIndex::default());
        assert!(matches!(
            runtime.protection_decision_normalized("sub.doh-public.test"),
            DomainDecision::Forward
        ));
    }

    #[test]
    fn authenticated_answer_observations_are_canonicalized_and_bounded() {
        let runtime = FilterRuntime::default();
        runtime.record_authenticated_answer(
            "WWW.Example.COM.",
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20)),
            Duration::from_secs(60),
        );
        runtime.record_authenticated_answer(
            "192.0.2.21",
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 21)),
            Duration::from_secs(60),
        );
        runtime.record_authenticated_answer(
            "zero-ttl.example",
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 22)),
            Duration::ZERO,
        );
        let (_, snapshot) = runtime.dns_answer_snapshot();
        assert_eq!(
            snapshot.get("www.example.com"),
            Some(&vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20))])
        );
        assert!(!snapshot.contains_key("192.0.2.21"));
        assert!(!snapshot.contains_key("zero-ttl.example"));
    }

    #[test]
    fn threat_cname_target_is_checked_in_upstream_response() {
        let runtime = runtime_with_threat_test();
        let mut request = test_message();
        request.set_id(23);
        let query_name = hickory_proto::rr::Name::from_ascii("allowed.test.").unwrap();
        request.add_query(hickory_proto::op::Query::query(
            query_name.clone(),
            RecordType::A,
        ));
        let mut upstream = test_message();
        upstream
            .set_id(23)
            .set_message_type(MessageType::Response)
            .set_response_code(ResponseCode::NoError)
            .add_query(hickory_proto::op::Query::query(
                query_name.clone(),
                RecordType::A,
            ));
        upstream.add_answer(Record::from_rdata(
            query_name,
            30,
            RData::CNAME(hickory_proto::rr::rdata::CNAME(
                hickory_proto::rr::Name::from_ascii("cdn.evil.test.").unwrap(),
            )),
        ));
        let filtered = cname_filtered_response(
            &upstream.to_vec().unwrap(),
            &request,
            &runtime,
            &DnsResolverConfig::default(),
        )
        .expect("threat CNAME should be blocked");
        assert_eq!(filtered.1, "evil.test");
        assert_eq!(filtered.2, u32::MAX);
    }

    #[test]
    fn answer_cache_evicts_least_recently_used_name_at_hard_cap() {
        let mut cache = DnsAnswerCache::default();
        let expires = now_unix_ms() + 60_000;
        let observations = (0..MAX_DNS_ANSWER_NAMES)
            .map(|index| {
                (
                    format!("name-{index}.example.test"),
                    IpAddr::V4(Ipv4Addr::new(192, 0, 2, (index % 250) as u8)),
                    expires,
                )
            })
            .collect::<Vec<_>>();
        cache.record_batch(&observations);
        assert_eq!(cache.entries.len(), MAX_DNS_ANSWER_NAMES);

        // Refresh the first name, then insert one new name. Exactly the oldest
        // untouched entry (name-1) must leave the cache; the rest must remain.
        cache.record_batch(&[observations[0].clone()]);
        cache.record_batch(&[(
            "new.example.test".to_string(),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 251)),
            expires,
        )]);
        assert_eq!(cache.entries.len(), MAX_DNS_ANSWER_NAMES);
        assert!(
            cache
                .entries
                .peek(&"name-0.example.test".to_string())
                .is_some()
        );
        assert!(
            cache
                .entries
                .peek(&"name-1.example.test".to_string())
                .is_none()
        );
        assert!(
            cache
                .entries
                .peek(&"new.example.test".to_string())
                .is_some()
        );
    }

    #[test]
    fn answer_cache_ttl_pruning_removes_expired_entries_without_clearing_live_ones() {
        let mut cache = DnsAnswerCache::default();
        let now = now_unix_ms();
        cache.entries.insert(
            "expired.example.test".to_string(),
            BTreeMap::from([(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), now)]),
        );
        cache.entries.insert(
            "live.example.test".to_string(),
            BTreeMap::from([(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), now + 60_000)]),
        );
        assert!(cache.prune_expired(now));
        assert!(
            cache
                .entries
                .peek(&"expired.example.test".to_string())
                .is_none()
        );
        assert!(
            cache
                .entries
                .peek(&"live.example.test".to_string())
                .is_some()
        );
    }

    #[test]
    fn dns_answer_addresses_have_per_name_incremental_cap() {
        let mut cache = DnsAnswerCache::default();
        let expires = now_unix_ms() + 60_000;
        for index in 0..MAX_DNS_ADDRESSES_PER_NAME + 2 {
            assert!(cache.record_batch(&[(
                "many.example.test".into(),
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, index as u8)),
                expires,
            )]));
        }
        let (_, snapshot) = cache.snapshot();
        let addresses = snapshot
            .get("many.example.test")
            .expect("capped answer entry");
        assert_eq!(addresses.len(), MAX_DNS_ADDRESSES_PER_NAME);
        assert!(!addresses.contains(&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0))));
        assert!(!addresses.contains(&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));
        assert!(addresses.contains(&IpAddr::V4(Ipv4Addr::new(
            192,
            0,
            2,
            (MAX_DNS_ADDRESSES_PER_NAME + 1) as u8
        ))));
    }

    #[test]
    fn successful_answers_feed_the_firewall_correlation_snapshot() {
        let query_name = hickory_proto::rr::Name::from_ascii("www.example.test.").unwrap();
        let mut response = test_message();
        response
            .set_id(1)
            .set_message_type(MessageType::Response)
            .set_response_code(ResponseCode::NoError);
        response.add_answer(Record::from_rdata(
            query_name,
            30,
            RData::A(A::new(192, 0, 2, 10)),
        ));
        let runtime = FilterRuntime::default();
        record_response_answers(
            &response.to_vec().unwrap(),
            "www.example.test",
            RecordType::A,
            &runtime,
        );
        let (revision, snapshot) = runtime.dns_answer_snapshot();
        assert!(revision > 0);
        assert_eq!(
            snapshot.get("www.example.test"),
            Some(&vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))])
        );
    }

    #[test]
    fn answer_observer_fires_only_when_the_snapshot_changes() {
        let runtime = FilterRuntime::default();
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = Arc::new(AtomicBool::new(false));
        runtime.set_answer_observer({
            let calls = Arc::clone(&calls);
            let observed = Arc::clone(&observed);
            // Observers must not strongly capture the runtime: the runtime
            // owns the observer, so a strong capture is an Arc cycle that
            // leaks the whole FilterRuntime. Mirror the daemon and reach the
            // answer cache through a Weak.
            let cache = Arc::downgrade(&runtime.answer_cache);
            Arc::new(move || {
                calls.fetch_add(1, Ordering::SeqCst);
                // The cache is already updated (and not locked by the
                // notifier) when the observer runs on the recording thread.
                let Some(cache) = cache.upgrade() else {
                    return;
                };
                let Ok(mut cache) = cache.lock() else {
                    return;
                };
                let (_, snapshot) = cache.snapshot();
                if snapshot.contains_key("sync.example.test") {
                    observed.store(true, Ordering::SeqCst);
                }
            })
        });
        runtime.record_authenticated_answer(
            "sync.example.test",
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 30)),
            Duration::from_secs(60),
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(observed.load(Ordering::SeqCst));
        // Rejected observations (IP literals, zero lifetimes) never change
        // the snapshot and must not trigger a firewall reapply.
        runtime.record_authenticated_answer(
            "192.0.2.31",
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 31)),
            Duration::from_secs(60),
        );
        runtime.record_authenticated_answer(
            "sync.example.test",
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 32)),
            Duration::ZERO,
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn negative_answers_evict_correlations_immediately() {
        let runtime = FilterRuntime::default();
        let calls = Arc::new(AtomicUsize::new(0));
        runtime.set_answer_observer({
            let calls = Arc::clone(&calls);
            Arc::new(move || {
                calls.fetch_add(1, Ordering::SeqCst);
            })
        });
        let query_name = hickory_proto::rr::Name::from_ascii("moved.example.test.").unwrap();
        let mut positive = test_message();
        positive
            .set_id(1)
            .set_message_type(MessageType::Response)
            .set_response_code(ResponseCode::NoError);
        positive.add_answer(Record::from_rdata(
            query_name.clone(),
            300,
            RData::A(A::new(192, 0, 2, 40)),
        ));
        positive.add_answer(Record::from_rdata(
            query_name.clone(),
            300,
            RData::AAAA(AAAA::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x40)),
        ));
        record_response_answers(
            &positive.to_vec().unwrap(),
            "moved.example.test",
            RecordType::A,
            &runtime,
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let (_, snapshot) = runtime.dns_answer_snapshot();
        assert_eq!(snapshot["moved.example.test"].len(), 2);

        // A NODATA answer to an AAAA query drops only the IPv6 correlation.
        let mut nodata = test_message();
        nodata
            .set_id(2)
            .set_message_type(MessageType::Response)
            .set_response_code(ResponseCode::NoError);
        record_response_answers(
            &nodata.to_vec().unwrap(),
            "moved.example.test",
            RecordType::AAAA,
            &runtime,
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        let (_, snapshot) = runtime.dns_answer_snapshot();
        assert_eq!(
            snapshot["moved.example.test"],
            vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 40))]
        );

        // A NODATA answer to a TXT query says nothing about addresses and
        // must not evict; neither may a transient SERVFAIL.
        let mut txt = test_message();
        txt.set_id(3)
            .set_message_type(MessageType::Response)
            .set_response_code(ResponseCode::NoError);
        record_response_answers(
            &txt.to_vec().unwrap(),
            "moved.example.test",
            RecordType::TXT,
            &runtime,
        );
        let mut servfail = test_message();
        servfail
            .set_id(4)
            .set_message_type(MessageType::Response)
            .set_response_code(ResponseCode::ServFail);
        record_response_answers(
            &servfail.to_vec().unwrap(),
            "moved.example.test",
            RecordType::A,
            &runtime,
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        let (_, snapshot) = runtime.dns_answer_snapshot();
        assert_eq!(snapshot["moved.example.test"].len(), 1);

        // NXDOMAIN removes the whole entry so a deleted name stops matching
        // hostname rules before its original TTL elapses.
        let mut nxdomain = test_message();
        nxdomain
            .set_id(5)
            .set_message_type(MessageType::Response)
            .set_response_code(ResponseCode::NXDomain);
        record_response_answers(
            &nxdomain.to_vec().unwrap(),
            "moved.example.test",
            RecordType::A,
            &runtime,
        );
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        let (_, snapshot) = runtime.dns_answer_snapshot();
        assert!(!snapshot.contains_key("moved.example.test"));
    }

    #[test]
    fn fixed_buffer_normalization_lowercases_without_allocation() {
        let name = hickory_proto::rr::Name::from_ascii("WWW.Example.TEST.").unwrap();
        let mut buf = [0u8; 254];
        assert_eq!(
            normalized_name_into(&name, &mut buf),
            Some("www.example.test")
        );
    }

    #[test]
    fn query_log_respects_blocked_only_mode() {
        let runtime = runtime_with_bad_test();
        let mut request = test_message();
        let name = hickory_proto::rr::Name::from_ascii("bad.test.").unwrap();
        request.add_query(hickory_proto::op::Query::query(name, RecordType::A));
        let packet = request.to_vec().unwrap();
        let _ = process_query_packet(&packet, &runtime, &DnsResolverConfig::default());
        let stats = runtime.stats();
        assert_eq!(stats.blocked_total, 1);
        assert_eq!(stats.recent_queries.len(), 1);
    }
    fn unused_tcp_udp_port() -> u16 {
        for _ in 0..32 {
            let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port = udp.local_addr().unwrap().port();
            if TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok() {
                return port;
            }
        }
        panic!("no loopback port available for both TCP and UDP")
    }

    fn query_packet(id: u16, name: &str, ty: RecordType) -> Vec<u8> {
        let mut request = test_message();
        request.set_id(id).set_recursion_desired(true);
        let name = hickory_proto::rr::Name::from_ascii(name).unwrap();
        request.add_query(hickory_proto::op::Query::query(name, ty));
        request.to_vec().unwrap()
    }

    #[test]
    fn udp_resolver_serves_blocked_query_on_loopback() {
        let port = unused_tcp_udp_port();
        let runtime = runtime_with_bad_test();
        let config = DnsResolverConfig {
            listen_port: port,
            ..Default::default()
        };
        let handle = start_resolver(config, runtime).unwrap();
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        client
            .send_to(
                &query_packet(99, "bad.test.", RecordType::A),
                (Ipv4Addr::LOCALHOST, port),
            )
            .unwrap();
        let mut buf = [0u8; 2048];
        let (len, _) = client.recv_from(&mut buf).unwrap();
        let response = Message::from_vec(&buf[..len]).unwrap();
        assert_eq!(response.id(), 99);
        assert_eq!(response.answers().len(), 1);
        handle.shutdown();
    }

    #[test]
    fn cname_target_is_checked_in_upstream_response() {
        let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        thread::spawn(move || {
            let mut buf = [0u8; 2048];
            let (len, peer) = upstream.recv_from(&mut buf).unwrap();
            let request = Message::from_vec(&buf[..len]).unwrap();
            let query = request.queries()[0].clone();
            let mut response = test_message();
            response
                .set_id(request.id())
                .set_message_type(MessageType::Response)
                .set_response_code(ResponseCode::NoError)
                .add_query(query.clone());
            response.add_answer(Record::from_rdata(
                query.name().clone(),
                30,
                RData::CNAME(hickory_proto::rr::rdata::CNAME(
                    hickory_proto::rr::Name::from_ascii("bad.test.").unwrap(),
                )),
            ));
            upstream.send_to(&response.to_vec().unwrap(), peer).unwrap();
        });

        let port = unused_tcp_udp_port();
        let runtime = runtime_with_bad_test();
        let config = DnsResolverConfig {
            listen_port: port,
            upstreams: vec![upstream_addr],
            upstream_timeout_ms: 5_000,
            ..Default::default()
        };
        let handle = start_resolver(config, runtime).unwrap();
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        client
            .send_to(
                &query_packet(100, "allowed.test.", RecordType::A),
                (Ipv4Addr::LOCALHOST, port),
            )
            .unwrap();
        let mut buf = [0u8; 2048];
        let (len, _) = client.recv_from(&mut buf).unwrap();
        let response = Message::from_vec(&buf[..len]).unwrap();
        assert_eq!(response.id(), 100);
        assert_eq!(response.answers().len(), 1);
        assert!(matches!(response.answers()[0].data(), RData::A(_)));
        handle.shutdown();
    }
    fn spawn_plain_upstream() -> (SocketAddr, JoinHandle<bool>) {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = socket.local_addr().unwrap();
        let handle = thread::spawn(move || {
            socket
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            let mut buf = [0u8; 2048];
            let Ok((len, peer)) = socket.recv_from(&mut buf) else {
                return false;
            };
            let request = Message::from_vec(&buf[..len]).unwrap();
            let mut response = test_message();
            response
                .set_id(request.id())
                .set_message_type(MessageType::Response)
                .set_response_code(ResponseCode::NoError)
                .set_recursion_available(true);
            for query in request.queries() {
                response.add_query(query.clone());
            }
            if let Some(query) = request.queries().first() {
                response.add_answer(Record::from_rdata(
                    query.name().clone(),
                    30,
                    RData::A(A::new(93, 184, 216, 34)),
                ));
            }
            socket.send_to(&response.to_vec().unwrap(), peer).unwrap();
            true
        });
        (address, handle)
    }

    fn encrypted_test_config(
        plain_upstream: SocketAddr,
        allow_plain_fallback: bool,
    ) -> DnsResolverConfig {
        let mut config = DnsResolverConfig {
            upstreams: vec![plain_upstream],
            upstream_timeout_ms: 5_000,
            ..Default::default()
        };
        config.encrypted_dns.enabled = true;
        config.encrypted_dns.allow_plain_fallback = allow_plain_fallback;
        config.encrypted_dns.failover_timeout_ms = 250;
        config.encrypted_dns.servers = vec![snm_core::EncryptedDnsServer {
            name: "unreachable test resolver".into(),
            server_name: "dns.test".into(),
            address: SocketAddr::from((Ipv4Addr::LOCALHOST, 9)),
            path: "/dns-query".into(),
        }];
        config
    }

    #[test]
    fn filtering_can_be_disabled_while_resolver_stays_active_for_encrypted_dns() {
        let (plain_addr, plain_handle) = spawn_plain_upstream();
        let runtime = runtime_with_bad_test();
        runtime.set_filtering_enabled(false);
        let config = DnsResolverConfig {
            upstreams: vec![plain_addr],
            upstream_timeout_ms: 5_000,
            ..Default::default()
        };
        let packet = query_packet(204, "bad.test.", RecordType::A);
        let response = process_query_packet(&packet, &runtime, &config).unwrap();
        let response = Message::from_vec(&response).unwrap();
        assert_eq!(response.response_code(), ResponseCode::NoError);
        assert!(plain_handle.join().unwrap());
        assert_eq!(runtime.stats().blocked_total, 0);
    }

    #[test]
    fn encrypted_failure_does_not_fall_back_to_plaintext_by_default() {
        let (plain_addr, plain_handle) = spawn_plain_upstream();
        let config = encrypted_test_config(plain_addr, false);
        let packet = query_packet(201, "allowed.test.", RecordType::A);
        let response = process_query_packet(&packet, &runtime_with_bad_test(), &config).unwrap();
        let response = Message::from_vec(&response).unwrap();
        assert_eq!(response.response_code(), ResponseCode::ServFail);
        assert!(!plain_handle.join().unwrap());
    }

    #[test]
    fn explicit_plaintext_fallback_is_used_after_encrypted_failure() {
        let (plain_addr, plain_handle) = spawn_plain_upstream();
        let config = encrypted_test_config(plain_addr, true);
        let packet = query_packet(202, "allowed.test.", RecordType::A);
        let response = process_query_packet(&packet, &runtime_with_bad_test(), &config).unwrap();
        let response = Message::from_vec(&response).unwrap();
        assert_eq!(response.response_code(), ResponseCode::NoError);
        assert!(plain_handle.join().unwrap());
    }

    #[test]
    fn encrypted_dns_exceptions_use_plaintext_without_counting_as_fallback() {
        let (plain_addr, plain_handle) = spawn_plain_upstream();
        let mut config = encrypted_test_config(plain_addr, false);
        config.encrypted_dns.exceptions = vec!["allowed.test".into()];
        let runtime = runtime_with_bad_test();
        let packet = query_packet(203, "www.allowed.test.", RecordType::A);
        let response = process_query_packet(&packet, &runtime, &config).unwrap();
        let response = Message::from_vec(&response).unwrap();
        assert_eq!(response.response_code(), ResponseCode::NoError);
        assert!(plain_handle.join().unwrap());
        assert_eq!(runtime.encrypted_status().plain_fallback_total, 0);
    }

    #[test]
    fn local_exceptions_prefer_discovered_network_dns_over_static_fallback() {
        let (static_addr, static_handle) = spawn_plain_upstream();
        let (network_addr, network_handle) = spawn_plain_upstream();
        let mut config = encrypted_test_config(static_addr, false);
        config.network_upstreams = vec![network_addr];
        config.encrypted_dns.exceptions = vec!["allowed.test".into()];
        let packet = query_packet(206, "printer.allowed.test.", RecordType::A);
        let response = process_query_packet(&packet, &runtime_with_bad_test(), &config).unwrap();
        let response = Message::from_vec(&response).unwrap();
        assert_eq!(response.response_code(), ResponseCode::NoError);
        assert!(network_handle.join().unwrap());
        assert!(!static_handle.join().unwrap());
    }

    #[test]
    fn captive_portal_mode_temporarily_uses_plaintext_network_dns() {
        let (plain_addr, plain_handle) = spawn_plain_upstream();
        let mut config = encrypted_test_config(plain_addr, false);
        config.encrypted_dns.captive_portal_until_unix_ms = now_unix_ms() + 60_000;
        let runtime = runtime_with_bad_test();
        let packet = query_packet(205, "portal-captive.test.", RecordType::A);
        let response = process_query_packet(&packet, &runtime, &config).unwrap();
        let response = Message::from_vec(&response).unwrap();
        assert_eq!(response.response_code(), ResponseCode::NoError);
        assert!(plain_handle.join().unwrap());
        assert_eq!(runtime.encrypted_status().plain_fallback_total, 0);
    }

    #[test]
    fn manual_encrypted_test_uses_explicit_plaintext_fallback_and_reports_it() {
        let (plain_addr, plain_handle) = spawn_plain_upstream();
        let config = encrypted_test_config(plain_addr, true);
        let runtime = FilterRuntime::default();
        let message = test_encrypted_dns_path(&config, &runtime).unwrap();
        assert!(
            message.contains("explicit plaintext fallback"),
            "unexpected test message: {message}"
        );
        assert!(message.contains("resolver configuration unchanged"));
        assert!(plain_handle.join().unwrap());
        let status = runtime.encrypted_status();
        assert_eq!(status.encrypted_failures_total, 1);
        assert_eq!(status.plain_fallback_total, 1);
        assert!(!status.last_error.is_empty());
    }

    #[test]
    fn manual_encrypted_test_does_not_fall_back_unless_explicitly_enabled() {
        let (plain_addr, plain_handle) = spawn_plain_upstream();
        let config = encrypted_test_config(plain_addr, false);
        let runtime = FilterRuntime::default();
        let error = test_encrypted_dns_path(&config, &runtime).unwrap_err();
        assert!(
            error.contains("unreachable test resolver"),
            "unexpected error: {error}"
        );
        assert!(!plain_handle.join().unwrap());
        let status = runtime.encrypted_status();
        assert_eq!(status.encrypted_failures_total, 1);
        assert_eq!(status.plain_fallback_total, 0);
    }

    #[test]
    fn manual_encrypted_test_captive_portal_skips_the_network_probe() {
        let probe = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let probe_addr = probe.local_addr().unwrap();
        let mut config = encrypted_test_config(probe_addr, true);
        config.encrypted_dns.captive_portal_until_unix_ms = now_unix_ms() + 60_000;
        let runtime = FilterRuntime::default();
        let message = test_encrypted_dns_path(&config, &runtime).unwrap();
        assert!(
            message.contains("test not run") && message.contains("captive-portal mode"),
            "unexpected captive-portal message: {message}"
        );
        probe
            .set_read_timeout(Some(Duration::from_millis(150)))
            .unwrap();
        let mut buf = [0u8; 512];
        let error = probe.recv_from(&mut buf).unwrap_err();
        assert!(matches!(
            error.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ));
        assert_eq!(runtime.encrypted_status().encrypted_failures_total, 0);
    }

    #[test]
    fn manual_encrypted_test_exception_skips_the_network_probe() {
        let probe = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let probe_addr = probe.local_addr().unwrap();
        let mut config = encrypted_test_config(probe_addr, true);
        config.encrypted_dns.exceptions = vec!["example.com".into()];
        let runtime = FilterRuntime::default();
        let message = test_encrypted_dns_path(&config, &runtime).unwrap();
        assert!(
            message.contains("test not run") && message.contains("plaintext exception"),
            "unexpected exception message: {message}"
        );
        probe
            .set_read_timeout(Some(Duration::from_millis(150)))
            .unwrap();
        let mut buf = [0u8; 512];
        let error = probe.recv_from(&mut buf).unwrap_err();
        assert!(matches!(
            error.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ));
    }

    #[cfg(target_os = "linux")]
    const PROC_SOCKET_FIXTURE_ENV: &str = "SNM_DNS_PROC_SOCKET_FIXTURE";

    #[cfg(target_os = "linux")]
    struct ProcSocketFixture {
        child: std::process::Child,
        udp_addr: SocketAddr,
        tcp_addr: SocketAddr,
    }

    #[cfg(target_os = "linux")]
    impl ProcSocketFixture {
        fn spawn() -> Self {
            use std::io::{BufRead, BufReader};

            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "resolver::tests::udp_client_socket_resolves_fixture_pid",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(PROC_SOCKET_FIXTURE_ENV, "1")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap();
            let stdout = child.stdout.take().expect("fixture stdout piped");
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            let (udp_port, tcp_port) = loop {
                line.clear();
                if reader.read_line(&mut line).unwrap() == 0 {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("socket fixture exited before reporting readiness");
                }
                let tokens = line.split_whitespace().collect::<Vec<_>>();
                if let Some(index) = tokens
                    .iter()
                    .position(|token| *token == "SNM_DNS_SOCKET_FIXTURE")
                {
                    let udp = tokens[index + 1].parse::<u16>().unwrap();
                    let tcp = tokens[index + 2].parse::<u16>().unwrap();
                    break (udp, tcp);
                }
            };
            Self {
                child,
                udp_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, udp_port)),
                tcp_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, tcp_port)),
            }
        }
    }

    #[cfg(target_os = "linux")]
    impl Drop for ProcSocketFixture {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    #[cfg(target_os = "linux")]
    fn proc_socket_fixture_child_main() -> ! {
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_accepted, _peer) = listener.accept().unwrap();
        println!(
            "SNM_DNS_SOCKET_FIXTURE {} {}",
            udp.local_addr().unwrap().port(),
            client.local_addr().unwrap().port()
        );
        use std::io::{Read as _, Write as _};
        std::io::stdout().flush().unwrap();
        let mut stdin = std::io::stdin();
        let mut byte = [0u8; 1];
        loop {
            match stdin.read(&mut byte) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
        std::process::exit(0);
    }

    /// Linux loopback query attribution: a bound client socket's inode maps
    /// back to its owning pid through `/proc/net` + `/proc/*/fd`. The fixture
    /// is a quiet child process: scanning this test process itself is not a
    /// deterministic assertion because the parallel harness constantly opens
    /// and closes fds while `/proc` is being read.
    #[cfg(target_os = "linux")]
    #[test]
    fn udp_client_socket_resolves_fixture_pid() {
        if std::env::var_os(PROC_SOCKET_FIXTURE_ENV).is_some() {
            proc_socket_fixture_child_main();
        }
        let fixture = ProcSocketFixture::spawn();
        assert_eq!(
            proc_socket_address(fixture.udp_addr),
            format!("0100007F:{:04X}", fixture.udp_addr.port())
        );
        assert_eq!(
            proc_socket_pid(fixture.udp_addr, true),
            Some(fixture.child.id())
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tcp_client_socket_resolves_fixture_pid() {
        let fixture = ProcSocketFixture::spawn();
        assert_eq!(
            proc_socket_pid(fixture.tcp_addr, false),
            Some(fixture.child.id())
        );
    }

    /// Client identity resolves only when a query log entry is recorded:
    /// `BlockedOnly` resolves for blocked results but skips the `/proc` scan
    /// entirely for forwarded ones, and `Off` never records.
    #[test]
    fn client_identity_resolves_only_for_logged_queries() {
        let runtime = FilterRuntime::default();
        #[cfg(target_os = "linux")]
        let fixture = ProcSocketFixture::spawn();
        #[cfg(target_os = "linux")]
        let peer = fixture.udp_addr;
        #[cfg(not(target_os = "linux"))]
        let peer = {
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.local_addr().unwrap()
        };
        runtime.record_query(
            QueryLogMode::BlockedOnly,
            "example.com",
            RecordType::A,
            "forwarded",
            None,
            Some((peer, true)),
        );
        assert!(runtime.stats.lock().unwrap().recent_queries.is_empty());
        runtime.record_query(
            QueryLogMode::BlockedOnly,
            "example.com",
            RecordType::A,
            "blocked",
            None,
            Some((peer, true)),
        );
        let entry = runtime
            .stats
            .lock()
            .unwrap()
            .recent_queries
            .back()
            .cloned()
            .expect("blocked query recorded");
        assert_eq!(entry.client_addr, Some(peer));
        #[cfg(target_os = "linux")]
        assert_eq!(entry.client_pid, Some(fixture.child.id()));
        #[cfg(not(target_os = "linux"))]
        assert!(entry.client_pid.is_none());
    }

    /// `/proc/<pid>/exe` resolves this test process to a real executable path.
    #[cfg(target_os = "linux")]
    #[test]
    fn client_exe_path_reads_proc_exe() {
        let exe = client_exe_path(std::process::id()).expect("own exe path");
        assert!(!exe.is_empty());
        assert_eq!(client_exe_path(u32::MAX), None);
    }

    #[test]
    #[ignore = "release-build PF11 performance measurement"]
    fn pf11_release_performance_dns_runtime_workload() {
        let mut input = String::new();
        for i in 0..20_000u32 {
            input.push_str(&format!("d{i}.example{i}.com\n"));
        }
        let parsed = snm_core::filter::parse_filter_list(
            &input,
            1,
            snm_core::filter::FilterRuleOrigin::Subscription,
        );
        let runtime = FilterRuntime::new(CompiledDomainIndex::compile(&parsed.domain_rules));
        let queries = (0..50_000u32)
            .map(|i| {
                if i.is_multiple_of(2) {
                    format!("www.d{}.example{}.com", i % 20_000, i % 20_000)
                } else {
                    format!("www.unknown{}.example", i)
                }
            })
            .collect::<Vec<_>>();

        let verdict_started = Instant::now();
        let mut blocked = 0usize;
        for name in &queries {
            if runtime.protection_verdict_normalized(name).is_blocked() {
                blocked += 1;
            }
        }
        let verdict_elapsed = verdict_started.elapsed();

        let query_objects = (0..1_024u32)
            .map(|i| {
                hickory_proto::rr::Name::from_ascii(format!("www.d{}.example{}.com.", i, i))
                    .expect("synthetic DNS name")
            })
            .collect::<Vec<_>>();
        let normalize_iterations = 50_000usize;
        let normalize_started = Instant::now();
        let mut normalized_checksum = 0u64;
        for index in 0..normalize_iterations {
            let mut name_buf = [0u8; 254];
            let name = &query_objects[index % query_objects.len()];
            if let Some(normalized) =
                normalized_name_into(std::hint::black_box(name), &mut name_buf)
            {
                let bytes = std::hint::black_box(normalized.as_bytes());
                normalized_checksum = normalized_checksum
                    .rotate_left(1)
                    .wrapping_add(bytes.len() as u64)
                    .wrapping_add(u64::from(*bytes.first().unwrap_or(&0)))
                    .wrapping_add(u64::from(*bytes.last().unwrap_or(&0)));
            }
        }
        let normalize_elapsed = normalize_started.elapsed();
        assert_ne!(normalized_checksum, 0);

        let expiry = now_unix_ms() + 300_000;
        let batches = (0..128u32)
            .map(|batch| {
                (0..32u32)
                    .map(|index| {
                        let unique = batch * 32 + index;
                        (
                            format!("cache{unique}.example.com"),
                            IpAddr::V4(Ipv4Addr::new(
                                192,
                                0,
                                (unique / 250) as u8,
                                (unique % 250 + 1) as u8,
                            )),
                            expiry,
                        )
                    })
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        let cache_rounds = 2_048usize;
        let cache_started = Instant::now();
        let mut changed_batches = 0usize;
        let mut revision_checksum = 0u64;
        for round in 0..cache_rounds {
            let batch = &batches[round % batches.len()];
            let mut cache = runtime.answer_cache.lock().expect("answer cache lock");
            if cache.record_batch(batch) {
                changed_batches += 1;
            }
            if round.is_multiple_of(32) {
                revision_checksum = revision_checksum.wrapping_add(cache.revision());
            }
        }
        let snapshot_size = {
            let mut cache = runtime.answer_cache.lock().expect("answer cache lock");
            cache.snapshot().1.len()
        };
        let cache_elapsed = cache_started.elapsed();

        assert!(blocked > 0);
        assert!(changed_batches > 0);
        assert!(snapshot_size > 0);
        eprintln!(
            "pf11-benchmark workload=dns-runtime verdict_iterations={} verdict_total_ms={:.3} verdict_mean_ns={:.3} normalize_iterations={} normalize_total_ms={:.3} normalize_mean_ns={:.3} normalize_checksum={} cache_rounds={} cache_total_ms={:.3} cache_mean_us={:.3} blocked={} snapshot_names={} revision_checksum={}",
            queries.len(),
            verdict_elapsed.as_secs_f64() * 1000.0,
            verdict_elapsed.as_secs_f64() * 1_000_000_000.0 / queries.len() as f64,
            normalize_iterations,
            normalize_elapsed.as_secs_f64() * 1000.0,
            normalize_elapsed.as_secs_f64() * 1_000_000_000.0 / normalize_iterations as f64,
            normalized_checksum,
            cache_rounds,
            cache_elapsed.as_secs_f64() * 1000.0,
            cache_elapsed.as_secs_f64() * 1_000_000.0 / cache_rounds as f64,
            blocked,
            snapshot_size,
            revision_checksum
        );
    }

    #[test]
    fn runtime_control_and_statistics_methods_update_real_state() {
        let runtime = FilterRuntime::default();
        runtime.set_dns_bypass_upstream_mark(0x5344_4e53);
        assert_eq!(runtime.dns_bypass_upstream_mark(), 0x5344_4e53);
        let paused_until = now_unix_ms() + 10_000;
        runtime.pause_until(paused_until);
        assert_eq!(runtime.paused_until(), paused_until);
        assert!(!runtime.filtering_active());
        assert!(matches!(
            runtime.protection_decision_normalized_with_adblock_active("www.example.test", false),
            DomainDecision::Forward
        ));

        runtime.record_encrypted_success(
            "test resolver",
            "dns.test",
            snm_core::EncryptedDnsProtocol::Tls,
            12,
        );
        let status = runtime.encrypted_status();
        assert!(status.active);
        assert_eq!(status.last_server, "test resolver");
        assert_eq!(status.last_protocol, "tls");
        assert_eq!(status.last_latency_ms, 12);
        assert_eq!(status.encrypted_queries_total, 1);

        runtime.record_overload_drop();
        assert_eq!(runtime.stats().dropped_overload_total, 1);
        runtime.reset_stats();
        assert_eq!(runtime.stats().dropped_overload_total, 0);
        let revision = runtime.dns_answer_revision();
        assert_eq!(revision, runtime.dns_answer_revision());
    }

    fn poison_rwlock_for_test<T>(lock: &RwLock<T>) {
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = lock.write().unwrap();
            panic!("intentional test poisoning");
        }));
        assert!(panicked.is_err());
    }

    #[test]
    fn poisoned_rule_index_locks_fail_closed_to_empty_indexes() {
        let runtime = runtime_with_bad_test();
        poison_rwlock_for_test(&runtime.index);
        assert!(matches!(
            runtime.index().verdict_normalized("bad.test"),
            DomainVerdict::Forward
        ));
        poison_rwlock_for_test(&runtime.threat_index);
        assert!(matches!(
            runtime.threat_index().verdict_normalized("evil.test"),
            DomainVerdict::Forward
        ));
        poison_rwlock_for_test(&runtime.doh_bypass_index);
        assert!(matches!(
            runtime.doh_bypass_index().verdict_normalized("doh.test"),
            DomainVerdict::Forward
        ));
    }

    #[test]
    fn resolver_config_validation_rejects_recursive_and_incomplete_upstreams() {
        let config = DnsResolverConfig {
            listen_port: 5353,
            ..Default::default()
        };
        validate_resolver_config(&config).unwrap();

        let empty = DnsResolverConfig {
            listen_port: 5353,
            upstreams: Vec::new(),
            ..Default::default()
        };
        assert!(
            validate_resolver_config(&empty)
                .unwrap_err()
                .contains("at least one upstream")
        );

        let recursive = DnsResolverConfig {
            listen_port: 5353,
            upstreams: vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 5353))],
            ..Default::default()
        };
        assert!(
            validate_resolver_config(&recursive)
                .unwrap_err()
                .contains("recursively point")
        );

        let mut encrypted_empty = config.clone();
        encrypted_empty.encrypted_dns.enabled = true;
        encrypted_empty.encrypted_dns.servers.clear();
        assert!(
            validate_resolver_config(&encrypted_empty)
                .unwrap_err()
                .contains("no encrypted resolver")
        );

        let mut encrypted_name = config;
        encrypted_name.encrypted_dns.enabled = true;
        encrypted_name.encrypted_dns.servers[0].server_name.clear();
        assert!(
            validate_resolver_config(&encrypted_name)
                .unwrap_err()
                .contains("empty TLS name")
        );
    }

    #[cfg(unix)]
    #[test]
    fn lan_interface_assignment_validation_rejects_invalid_ip_before_scanning() {
        let config = snm_core::LanDnsConfig {
            enabled: true,
            interface: "snm0".into(),
            listen_address: "not-an-ip".into(),
            allowed_subnets: vec!["192.0.2.0/24".into()],
        };
        let error = validate_lan_interface_assignment(&config).unwrap_err();
        assert!(error.contains("listen address is invalid"), "{error}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn loopback_interface_assignment_is_detected_from_real_interface_state() {
        let config = snm_core::LanDnsConfig {
            enabled: true,
            interface: "lo".into(),
            listen_address: "127.0.0.1".into(),
            allowed_subnets: vec!["192.0.2.0/24".into()],
        };
        validate_lan_interface_assignment(&config).unwrap();
    }

    #[test]
    fn lan_validation_failure_is_reported_without_binding_a_broader_listener() {
        let port = unused_tcp_udp_port();
        let mut config = DnsResolverConfig {
            listen_port: port,
            upstreams: vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 9))],
            ..Default::default()
        };
        config.lan_dns = snm_core::LanDnsConfig {
            enabled: true,
            interface: "snmcov02missing0".into(),
            listen_address: "192.0.2.1".into(),
            allowed_subnets: vec!["192.0.2.0/24".into()],
        };
        let handle = start_resolver(config, FilterRuntime::default()).unwrap();
        assert!(handle.lan_bound_addresses.is_empty());
        let error = handle.lan_dns_error.as_deref().unwrap_or_default();
        assert!(error.contains("LAN DNS is inactive"), "{error}");
        handle.shutdown();
    }

    fn test_lan_client_filter(subnet: &str) -> snm_core::LanDnsClientFilter {
        snm_core::LanDnsConfig {
            enabled: true,
            interface: "snm0".into(),
            listen_address: "192.0.2.1".into(),
            allowed_subnets: vec![subnet.into()],
        }
        .client_filter()
        .unwrap()
    }

    #[test]
    fn udp_worker_drops_clients_outside_the_lan_acl() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = socket.local_addr().unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let in_flight = Arc::new(AtomicUsize::new(0));
        let worker = spawn_udp_worker(
            socket,
            DnsResolverConfig::default(),
            FilterRuntime::default(),
            Arc::clone(&shutdown),
            Arc::clone(&in_flight),
            Some(test_lan_client_filter("192.0.2.0/24")),
        )
        .unwrap();
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        client
            .send_to(&query_packet(77, "bad.test.", RecordType::A), address)
            .unwrap();
        let mut buf = [0u8; 512];
        let error = client.recv_from(&mut buf).unwrap_err();
        assert!(matches!(
            error.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ));
        shutdown.store(true, Ordering::SeqCst);
        worker.join().unwrap();
    }

    #[test]
    fn tcp_worker_drops_clients_outside_the_lan_acl() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let in_flight = Arc::new(AtomicUsize::new(0));
        let worker = spawn_tcp_worker(
            listener,
            DnsResolverConfig::default(),
            FilterRuntime::default(),
            Arc::clone(&shutdown),
            Arc::clone(&in_flight),
            Some(test_lan_client_filter("192.0.2.0/24")),
        )
        .unwrap();
        let mut stream = TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut byte = [0u8; 1];
        loop {
            match stream.read(&mut byte) {
                Ok(0) => break,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(10));
                }
                result => panic!("ACL-dropped TCP client did not close cleanly: {result:?}"),
            }
        }
        shutdown.store(true, Ordering::SeqCst);
        worker.join().unwrap();
    }

    fn spawn_tcp_dns_upstream() -> (SocketAddr, JoinHandle<bool>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                return false;
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut len_buf = [0u8; 2];
            if stream.read_exact(&mut len_buf).is_err() {
                return false;
            }
            let len = u16::from_be_bytes(len_buf) as usize;
            let mut packet = vec![0u8; len];
            if stream.read_exact(&mut packet).is_err() {
                return false;
            }
            let request = Message::from_vec(&packet).unwrap();
            let mut response = test_message();
            response
                .set_id(request.id())
                .set_message_type(MessageType::Response)
                .set_response_code(ResponseCode::NoError);
            for query in request.queries() {
                response.add_query(query.clone());
            }
            if let Some(query) = request.queries().first() {
                response.add_answer(Record::from_rdata(
                    query.name().clone(),
                    30,
                    RData::A(A::new(93, 184, 216, 34)),
                ));
            }
            let packet = response.to_vec().unwrap();
            let len = (packet.len() as u16).to_be_bytes();
            stream.write_all(&len).is_ok() && stream.write_all(&packet).is_ok()
        });
        (address, handle)
    }

    #[test]
    fn forward_tcp_upstream_roundtrips_a_length_prefixed_dns_message() {
        let (address, server) = spawn_tcp_dns_upstream();
        let response = forward_tcp_upstream(
            &query_packet(88, "example.test.", RecordType::A),
            &address,
            Duration::from_secs(2),
            0,
        )
        .unwrap();
        let response = Message::from_vec(&response).unwrap();
        assert_eq!(response.id(), 88);
        assert_eq!(response.answers().len(), 1);
        assert!(server.join().unwrap());
    }

    #[test]
    fn forward_tcp_upstream_reports_connection_refused() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let error = forward_tcp_upstream(
            &query_packet(89, "example.test.", RecordType::A),
            &address,
            Duration::from_millis(250),
            0,
        )
        .unwrap_err();
        assert!(!error.is_empty());
    }

    #[test]
    fn forward_tcp_upstream_reports_a_server_closing_before_the_response() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                drop(stream);
            }
        });
        let error = forward_tcp_upstream(
            &query_packet(90, "example.test.", RecordType::A),
            &address,
            Duration::from_millis(500),
            0,
        )
        .unwrap_err();
        assert!(!error.is_empty());
    }

    #[test]
    fn forward_tcp_upstream_reports_a_truncated_response_body() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut len_buf = [0u8; 2];
                if stream.read_exact(&mut len_buf).is_ok() {
                    let len = u16::from_be_bytes(len_buf) as usize;
                    let mut packet = vec![0u8; len];
                    let _ = stream.read_exact(&mut packet);
                }
                let _ = stream.write_all(&4u16.to_be_bytes());
                let _ = stream.write_all(&[1u8]);
            }
        });
        let error = forward_tcp_upstream(
            &query_packet(91, "example.test.", RecordType::A),
            &address,
            Duration::from_millis(500),
            0,
        )
        .unwrap_err();
        assert!(!error.is_empty());
    }

    #[test]
    fn tcp_resolver_serves_a_forwarded_query_on_loopback() {
        let (plain_addr, plain_handle) = spawn_plain_upstream();
        let port = unused_tcp_udp_port();
        let config = DnsResolverConfig {
            listen_port: port,
            upstreams: vec![plain_addr],
            upstream_timeout_ms: 5_000,
            ..Default::default()
        };
        let handle = start_resolver(config, FilterRuntime::default()).unwrap();
        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        client
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let packet = query_packet(120, "allowed.test.", RecordType::A);
        client
            .write_all(&(packet.len() as u16).to_be_bytes())
            .unwrap();
        client.write_all(&packet).unwrap();
        let mut len_buf = [0u8; 2];
        client.read_exact(&mut len_buf).unwrap();
        let len = u16::from_be_bytes(len_buf) as usize;
        let mut response = vec![0u8; len];
        client.read_exact(&mut response).unwrap();
        let response = Message::from_vec(&response).unwrap();
        assert_eq!(response.id(), 120);
        assert_eq!(response.response_code(), ResponseCode::NoError);
        assert!(plain_handle.join().unwrap());
        handle.shutdown();
    }

    #[test]
    fn manual_encrypted_test_rejects_a_malformed_plaintext_fallback_response() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let plain_addr = socket.local_addr().unwrap();
        thread::spawn(move || {
            let mut buf = [0u8; 2048];
            if let Ok((_, peer)) = socket.recv_from(&mut buf) {
                let _ = socket.send_to(b"bad", peer);
            }
        });
        let config = encrypted_test_config(plain_addr, true);
        let runtime = FilterRuntime::default();
        let error = test_encrypted_dns_path(&config, &runtime).unwrap_err();
        assert!(error.contains("invalid test response"), "{error}");
    }

    #[test]
    fn encrypted_protocol_labels_match_user_facing_protocol_names() {
        assert_eq!(
            encrypted_dns_protocol_label(snm_core::EncryptedDnsProtocol::Tls),
            "DoT"
        );
        assert_eq!(
            encrypted_dns_protocol_label(snm_core::EncryptedDnsProtocol::Https),
            "DoH"
        );
    }
}
