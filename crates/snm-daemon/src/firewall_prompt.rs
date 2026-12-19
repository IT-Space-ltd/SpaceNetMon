//! Linux NFQUEUE-backed outbound connection prompting.
//!
//! The queue is deliberately bounded. A packet is never kept longer than the
//! user-visible configured prompt timeout; duplicate or overflow packets are
//! dropped rather than unboundedly queued. Kernel fail-open/fail-closed policy
//! for daemon absence is configurable in the firewall ruleset.

#![cfg(target_os = "linux")]

use crate::nfq_wait::{DescriptorWait, ShutdownPipe, wait_for_queue};
use nfq::{Queue, Verdict};
use sha2::{Digest, Sha256};
use snm_core::{
    FirewallBlockedConnection, FirewallPrompt, FirewallPromptDecision, FirewallRule,
    PromptDuration, RuleAction, cache::LruCache,
};
use std::collections::{HashMap, HashSet};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub const PROMPT_QUEUE_NUM: u16 = 100;
pub const PROGRAM_RULE_QUEUE_NUM: u16 = snm_fw::linux::PROGRAM_RULE_QUEUE_NUM;
pub const MAX_PENDING_PROMPTS: usize = 100;
const ONCE_DECISION_TTL: Duration = Duration::from_secs(60);
const MAX_CACHED_DECISIONS: usize = 1024;
const MAX_BLOCKED_LOG_KEYS: usize = 4096;

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub(crate) struct FlowKey {
    pub(crate) version: u8,
    pub(crate) protocol: u8,
    pub(crate) source: IpAddr,
    pub(crate) destination: IpAddr,
    pub(crate) source_port: u16,
    pub(crate) destination_port: u16,
}

impl FlowKey {
    fn text(&self) -> String {
        format!(
            "ip{}:{}:{}:{}->{}:{}",
            self.version,
            self.protocol,
            self.source,
            self.source_port,
            self.destination,
            self.destination_port
        )
    }

    fn protocol_name(&self) -> String {
        match self.protocol {
            6 => "tcp".into(),
            17 => "udp".into(),
            other => format!("ip-protocol-{other}"),
        }
    }
}

fn parse_flow(payload: &[u8]) -> Option<FlowKey> {
    match payload.first().copied()? >> 4 {
        4 => {
            if payload.len() < 20 {
                return None;
            }
            let ihl = usize::from(payload[0] & 0x0f) * 4;
            if ihl < 20 || payload.len() < ihl + 4 {
                return None;
            }
            let protocol = payload[9];
            if !matches!(protocol, 6 | 17) {
                return None;
            }
            Some(FlowKey {
                version: 4,
                protocol,
                source: IpAddr::V4(Ipv4Addr::new(
                    payload[12],
                    payload[13],
                    payload[14],
                    payload[15],
                )),
                destination: IpAddr::V4(Ipv4Addr::new(
                    payload[16],
                    payload[17],
                    payload[18],
                    payload[19],
                )),
                source_port: u16::from_be_bytes([payload[ihl], payload[ihl + 1]]),
                destination_port: u16::from_be_bytes([payload[ihl + 2], payload[ihl + 3]]),
            })
        }
        6 => {
            if payload.len() < 44 {
                return None;
            }
            let protocol = payload[6];
            if !matches!(protocol, 6 | 17) {
                return None;
            }
            let mut source = [0_u8; 16];
            source.copy_from_slice(&payload[8..24]);
            let mut destination = [0_u8; 16];
            destination.copy_from_slice(&payload[24..40]);
            Some(FlowKey {
                version: 6,
                protocol,
                source: IpAddr::V6(Ipv6Addr::from(source)),
                destination: IpAddr::V6(Ipv6Addr::from(destination)),
                source_port: u16::from_be_bytes([payload[40], payload[41]]),
                destination_port: u16::from_be_bytes([payload[42], payload[43]]),
            })
        }
        _ => None,
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ProcessIdentity {
    pub(crate) name: String,
    pub(crate) pid: Option<u32>,
    pub(crate) parent_name: Option<String>,
    pub(crate) path: Option<String>,
    pub(crate) sha256: Option<String>,
    pub(crate) script_path: Option<String>,
    pub(crate) script_sha256: Option<String>,
    pub(crate) user: Option<String>,
}

pub(crate) fn sha256_file(path: &str) -> Option<String> {
    use std::io::Read;
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer).ok()?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Some(snm_core::hex_lower(hasher.finalize()))
}

pub(crate) fn command_interpreter_script(pid: u32, executable: &str) -> Option<String> {
    let bytes = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let args = bytes
        .split(|byte| *byte == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect::<Vec<_>>();
    if args.len() < 2 {
        return None;
    }
    let runtime = std::path::Path::new(executable)
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or_default()
        .trim_end_matches(".exe")
        .trim_end_matches(".com")
        .to_ascii_lowercase();
    // Keep this list deliberately narrow and built-in. A configurable display
    // alias or process-name match must never become a security identity.
    if !matches!(
        runtime.as_str(),
        "python"
            | "python3"
            | "pypy"
            | "pypy3"
            | "node"
            | "nodejs"
            | "ruby"
            | "perl"
            | "php"
            | "lua"
            | "deno"
            | "bun"
            | "pwsh"
            | "powershell"
    ) {
        return None;
    }
    let mut candidate = None;
    for arg in args.iter().skip(1) {
        // Module and inline-command forms do not name a script file that can
        // be pinned. Treating module text as a path would be a false and
        // potentially bypassable identity, so leave the process unscoped.
        if matches!(arg.as_str(), "-m" | "-c" | "-e" | "--eval") {
            return None;
        }
        if arg.starts_with('-') {
            continue;
        }
        candidate = Some(arg.clone());
        break;
    }
    let candidate = candidate?;
    let path = std::path::PathBuf::from(&candidate);
    let absolute = if path.is_absolute() {
        path
    } else {
        std::fs::read_link(format!("/proc/{pid}/cwd"))
            .unwrap_or_else(|_| std::path::PathBuf::from("/"))
            .join(path)
    };
    Some(
        std::fs::canonicalize(&absolute)
            .unwrap_or(absolute)
            .to_string_lossy()
            .into_owned(),
    )
}

fn process_identity_for_pid(
    pid: u32,
    user: Option<String>,
    include_executable_hash: bool,
    include_script_hash: bool,
) -> ProcessIdentity {
    let name = std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .map(|name| name.trim().to_string())
        .ok()
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| format!("pid {pid}"));
    let path = std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|path| path.to_string_lossy().into_owned())
        .map(|path| path.strip_suffix(" (deleted)").unwrap_or(&path).to_string());
    // Hash through the procfs executable link rather than the canonical path.
    // If a package manager replaced the file after the process started, this
    // still hashes the inode that is actually executing instead of the new
    // file that merely occupies the same pathname.
    let sha256 = (pid != 0 && include_executable_hash)
        .then(|| sha256_file(&format!("/proc/{pid}/exe")))
        .flatten();
    let script_path = path
        .as_deref()
        .and_then(|executable| command_interpreter_script(pid, executable));
    let script_sha256 = if include_script_hash {
        script_path.as_deref().and_then(sha256_file)
    } else {
        None
    };
    let parent_pid = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find_map(|line| line.strip_prefix("PPid:")?.trim().parse::<u32>().ok())
        })
        .unwrap_or(0);
    let parent_name = (parent_pid != 0)
        .then(|| {
            std::fs::read_to_string(format!("/proc/{parent_pid}/comm"))
                .map(|name| name.trim().to_string())
                .ok()
        })
        .flatten()
        .filter(|name| !name.is_empty());
    ProcessIdentity {
        name,
        pid: (pid != 0).then_some(pid),
        parent_name,
        path,
        sha256,
        script_path,
        script_sha256,
        user,
    }
}

fn process_identity_with_hash_pins(flow: &FlowKey, include_hash_pins: bool) -> ProcessIdentity {
    use netstat2::{AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo};
    let flags = if flow.version == 4 {
        AddressFamilyFlags::IPV4
    } else {
        AddressFamilyFlags::IPV6
    };
    let protocols = match flow.protocol {
        6 => ProtocolFlags::TCP,
        17 => ProtocolFlags::UDP,
        _ => ProtocolFlags::empty(),
    };
    let sockets = netstat2::get_sockets_info(flags, protocols).unwrap_or_default();
    let socket = sockets.iter().find(|socket| {
        match &socket.protocol_socket_info {
            ProtocolSocketInfo::Tcp(tcp) => {
                flow.protocol == 6
                    && tcp.local_addr == flow.source
                    && tcp.local_port == flow.source_port
                    && tcp.remote_addr == flow.destination
                    && tcp.remote_port == flow.destination_port
            }
            ProtocolSocketInfo::Udp(udp) => {
                // Linux does not expose a remote endpoint for every UDP socket
                // through the uniform netstat model. The ephemeral local port is
                // still a strong short-lived correlation for the queued first packet.
                flow.protocol == 17 && udp.local_port == flow.source_port
            }
        }
    });
    let Some(socket) = socket else {
        return ProcessIdentity {
            name: "unknown process".into(),
            pid: None,
            parent_name: None,
            path: None,
            sha256: None,
            script_path: None,
            script_sha256: None,
            user: None,
        };
    };
    process_identity_for_pid(
        socket.associated_pids.first().copied().unwrap_or(0),
        Some(format!("uid {}", socket.uid)),
        include_hash_pins,
        include_hash_pins,
    )
}

pub(crate) fn process_identity(flow: &FlowKey) -> ProcessIdentity {
    process_identity_with_hash_pins(flow, true)
}

fn process_identity_for_block_log(flow: &FlowKey) -> ProcessIdentity {
    process_identity_with_hash_pins(flow, false)
}

pub(crate) fn scan_processes_matching_rules(rules: &[FirewallRule]) -> Option<HashSet<String>> {
    let mut matching = HashSet::new();
    let entries = std::fs::read_dir("/proc").ok()?;
    for entry in entries.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if pid == 0 {
            continue;
        }
        let Ok(exe) = std::fs::read_link(format!("/proc/{pid}/exe")) else {
            continue;
        };
        let path = exe.to_string_lossy().into_owned();
        let path = path.strip_suffix(" (deleted)").unwrap_or(&path).to_string();
        let candidates = rules
            .iter()
            .filter(|rule| rule.program.as_deref() == Some(path.as_str()))
            .collect::<Vec<_>>();
        if candidates.is_empty() {
            continue;
        }
        let include_executable_hash = candidates.iter().any(|rule| rule.program_sha256.is_some());
        let include_script_hash = candidates
            .iter()
            .any(|rule| rule.program_script_sha256.is_some());
        let identity =
            process_identity_for_pid(pid, None, include_executable_hash, include_script_hash);
        for rule in candidates {
            if program_rule_relation(rule, &identity) == ProgramRuleRelation::Matches {
                matching.insert(rule.id.clone());
            }
        }
    }
    Some(matching)
}

#[derive(Clone, Debug)]
pub struct FirewallRuleHit {
    pub rule_id: String,
    pub count: u64,
    pub time_unix_ms: u64,
}

struct PendingPrompt {
    prompt: FirewallPrompt,
    flow: FlowKey,
    decision: Option<FirewallPromptDecision>,
}

struct PromptShared {
    pending: Mutex<HashMap<String, PendingPrompt>>,
    decisions: Mutex<Vec<CachedDecision>>,
    blocked_events: Mutex<Vec<FirewallBlockedConnection>>,
    blocked_logged: Mutex<LruCache<String, Instant>>,
    rule_hits: Mutex<HashMap<String, FirewallRuleHit>>,
    program_rules: Mutex<HashMap<u32, FirewallRule>>,
    prompt_rules: Mutex<HashMap<u32, FirewallRule>>,
    condvar: Condvar,
    overflow_count: AtomicUsize,
    next_id: AtomicU64,
    next_blocked_id: AtomicU64,
    timeout_seconds: AtomicU64,
}

#[derive(Clone, Debug)]
struct CachedDecision {
    allow: bool,
    exact_flow: Option<String>,
    process_path: Option<String>,
    process_sha256: Option<String>,
    any_destination: bool,
    destination_ip: Option<IpAddr>,
    protocol: u8,
    destination_port: Option<u16>,
    expires_at: Option<Instant>,
    until_pid: Option<u32>,
}

impl CachedDecision {
    fn matches_exact_flow(&self, flow: &FlowKey) -> bool {
        self.exact_flow.as_deref() == Some(&flow.text())
    }

    fn flow_shape_matches(&self, flow: &FlowKey) -> bool {
        if self.protocol != flow.protocol {
            return false;
        }
        if let Some(port) = self.destination_port
            && port != flow.destination_port
        {
            return false;
        }
        self.any_destination || self.destination_ip == Some(flow.destination)
    }

    fn matches_scoped_flow(&self, flow: &FlowKey, identity: &ProcessIdentity) -> bool {
        if self.exact_flow.is_some() {
            return false;
        }
        // A remembered scoped decision is process-scoped even though the
        // kernel backend cannot yet encode per-program nftables rules. Pid
        // reuse, executable replacement and same-name binaries therefore must
        // not inherit a decision. Unknown identities never match broad scope.
        if self.process_path.as_deref() != identity.path.as_deref()
            || self.process_sha256.as_deref() != identity.sha256.as_deref()
            || identity.path.is_none()
        {
            return false;
        }
        if let Some(pid) = self.until_pid
            && identity.pid != Some(pid)
        {
            return false;
        }
        self.flow_shape_matches(flow)
    }

    fn expired(&self, now: Instant) -> bool {
        self.expires_at.is_some_and(|expiry| expiry <= now)
            || self
                .until_pid
                .is_some_and(|pid| !std::path::Path::new(&format!("/proc/{pid}")).exists())
    }
}

struct BlockedDecisionEvidence<'a> {
    rule: Option<&'a FirewallRule>,
    source: &'a str,
    kind: &'a str,
    subject: &'a str,
}

fn blocked_log_insert(logged: &mut LruCache<String, Instant>, key: String, now: Instant) -> bool {
    logged.retain(|_, at| at.elapsed() < Duration::from_secs(10 * 60));
    if logged
        .get(&key)
        .is_some_and(|at| at.elapsed() < Duration::from_secs(60))
    {
        return false;
    }
    logged.insert(key, now);
    true
}

impl PromptShared {
    fn record_rule_hit(&self, rule_id: &str) {
        let now = crate::state::now_unix_ms();
        if let Ok(mut hits) = self.rule_hits.lock() {
            let entry = hits
                .entry(rule_id.to_string())
                .or_insert_with(|| FirewallRuleHit {
                    rule_id: rule_id.to_string(),
                    count: 0,
                    time_unix_ms: now,
                });
            entry.count = entry.count.saturating_add(1);
            entry.time_unix_ms = now;
        }
    }

    fn record_blocked(
        &self,
        prompt: Option<&FirewallPrompt>,
        flow: &FlowKey,
        reason: &str,
        decision: BlockedDecisionEvidence<'_>,
    ) {
        let throttle_key = format!("{}|{reason}", flow.text());
        let now = Instant::now();
        let should_log = self
            .blocked_logged
            .lock()
            .map(|mut logged| blocked_log_insert(&mut logged, throttle_key, now))
            .unwrap_or(true);
        if !should_log {
            return;
        }
        let decision_rule_action = decision
            .rule
            .map(|rule| match rule.action {
                RuleAction::Allow => "allow",
                RuleAction::Block => "block",
                RuleAction::Reject => "reject",
                RuleAction::Prompt => "ask",
            })
            .unwrap_or_default();
        let event = FirewallBlockedConnection {
            id: format!(
                "blocked-{}-{}",
                crate::state::now_unix_ms(),
                self.next_blocked_id.fetch_add(1, Ordering::SeqCst)
            ),
            time_unix_ms: crate::state::now_unix_ms(),
            process_name: prompt
                .map(|prompt| prompt.process_name.clone())
                .unwrap_or_else(|| "unknown process".into()),
            pid: prompt.and_then(|prompt| prompt.pid),
            process_path: prompt.and_then(|prompt| prompt.process_path.clone()),
            source: flow.source.to_string(),
            source_port: (flow.source_port != 0).then_some(flow.source_port),
            destination: flow.destination.to_string(),
            destination_port: (flow.destination_port != 0).then_some(flow.destination_port),
            protocol: flow.protocol_name(),
            direction: "outbound".into(),
            rule_id: decision.rule.map(|rule| rule.id.clone()),
            reason: reason.into(),
            decision_source: decision.source.into(),
            decision_kind: decision.kind.into(),
            decision_subject: decision.subject.into(),
            decision_rule_action: decision_rule_action.into(),
            decision_rule_group: decision
                .rule
                .map(|rule| rule.group.clone())
                .unwrap_or_default(),
            count: 1,
        };
        if let Ok(mut events) = self.blocked_events.lock() {
            while events.len() >= 200 {
                events.remove(0);
            }
            events.push(event);
        }
    }

    fn cached_decision(&self, flow: &FlowKey) -> Option<bool> {
        let now = Instant::now();
        let mut decisions = self.decisions.lock().ok()?;
        decisions.retain(|decision| !decision.expired(now));
        if let Some(decision) = decisions
            .iter()
            .find(|decision| decision.matches_exact_flow(flow))
        {
            return Some(decision.allow);
        }
        // Exact-flow decisions need no further process lookup. Scoped decisions
        // do, because allowing a destination for one executable must never
        // silently become an allowance for another executable.
        let identity = process_identity(flow);
        decisions
            .iter()
            .find(|decision| decision.matches_scoped_flow(flow, &identity))
            .map(|decision| decision.allow)
    }

    fn program_changed_for_scoped_decision(
        &self,
        flow: &FlowKey,
        identity: &ProcessIdentity,
    ) -> bool {
        let Some(path) = identity.path.as_deref() else {
            return false;
        };
        let Ok(decisions) = self.decisions.lock() else {
            return false;
        };
        decisions.iter().any(|decision| {
            decision.process_path.as_deref() == Some(path)
                && decision.process_sha256.is_some()
                && decision.process_sha256.as_deref() != identity.sha256.as_deref()
                && decision.flow_shape_matches(flow)
        })
    }

    fn remember_decision(
        &self,
        flow: &FlowKey,
        prompt: &FirewallPrompt,
        decision: &FirewallPromptDecision,
    ) {
        let pid = prompt.pid;
        let until_app_exit_without_pid =
            matches!(decision.duration, PromptDuration::UntilAppExits) && pid.is_none();
        let expires_at = match decision.duration {
            PromptDuration::Once | PromptDuration::Forever => {
                Some(Instant::now() + ONCE_DECISION_TTL)
            }
            PromptDuration::UntilAppExits if until_app_exit_without_pid => {
                // Never turn an unidentifiable process into a broad indefinite
                // destination decision. Fall back to the held connection only.
                Some(Instant::now() + ONCE_DECISION_TTL)
            }
            PromptDuration::FiveMinutes | PromptDuration::OneHour => decision
                .duration
                .seconds()
                .map(|seconds| Instant::now() + Duration::from_secs(seconds)),
            PromptDuration::UntilAppExits | PromptDuration::UntilReboot => None,
        };
        let exact_flow = (matches!(
            decision.duration,
            PromptDuration::Once | PromptDuration::Forever
        ) || until_app_exit_without_pid)
            .then(|| flow.text());
        let any_destination = matches!(
            decision.destination_scope,
            snm_core::PromptDestinationScope::AnyDestination
        );
        let destination_port = match decision.port_scope {
            snm_core::PromptPortScope::ThisPort => Some(flow.destination_port),
            snm_core::PromptPortScope::AnyPort => None,
        };
        let until_pid = matches!(decision.duration, PromptDuration::UntilAppExits)
            .then_some(pid)
            .flatten();
        if let Ok(mut decisions) = self.decisions.lock() {
            decisions.retain(|cached| cached.exact_flow.as_deref() != Some(&flow.text()));
            while decisions.len() >= MAX_CACHED_DECISIONS {
                decisions.remove(0);
            }
            decisions.push(CachedDecision {
                allow: decision.allow,
                exact_flow,
                any_destination,
                destination_ip: Some(flow.destination),
                protocol: flow.protocol,
                destination_port,
                process_path: prompt.process_path.clone(),
                process_sha256: prompt.process_sha256.clone(),
                expires_at,
                until_pid,
            });
        }
    }
}

pub struct FirewallPromptEngine {
    shared: Arc<PromptShared>,
    queue: Arc<Mutex<Queue>>,
    program_queue_bound: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    shutdown_pipe: ShutdownPipe,
    worker: Option<JoinHandle<()>>,
}

impl FirewallPromptEngine {
    pub fn start(fail_open: bool, timeout_seconds: u32) -> Result<Self, String> {
        let mut queue = Queue::open().map_err(|e| format!("cannot open NFQUEUE: {e}"))?;
        queue
            .bind(PROMPT_QUEUE_NUM)
            .map_err(|e| format!("cannot bind NFQUEUE {PROMPT_QUEUE_NUM}: {e}"))?;
        let _ = queue.set_fail_open(PROMPT_QUEUE_NUM, fail_open);
        let _ = queue.set_queue_max_len(PROMPT_QUEUE_NUM, MAX_PENDING_PROMPTS as u32);
        let _ = queue.set_recv_uid_gid(PROMPT_QUEUE_NUM, true);
        queue.set_nonblocking(true);
        let queue = Arc::new(Mutex::new(queue));
        let shared = Arc::new(PromptShared {
            pending: Mutex::new(HashMap::new()),
            decisions: Mutex::new(Vec::new()),
            blocked_events: Mutex::new(Vec::new()),
            blocked_logged: Mutex::new(LruCache::new(MAX_BLOCKED_LOG_KEYS)),
            rule_hits: Mutex::new(HashMap::new()),
            program_rules: Mutex::new(HashMap::new()),
            prompt_rules: Mutex::new(HashMap::new()),
            condvar: Condvar::new(),
            overflow_count: AtomicUsize::new(0),
            next_id: AtomicU64::new(1),
            next_blocked_id: AtomicU64::new(1),
            timeout_seconds: AtomicU64::new(u64::from(timeout_seconds.max(1))),
        });
        let stop = Arc::new(AtomicBool::new(false));
        let shutdown_pipe = ShutdownPipe::new()
            .map_err(|e| format!("cannot create firewall prompt shutdown pipe: {e}"))?;
        let shutdown_fd = shutdown_pipe.wait_fd();
        let worker = {
            let queue = Arc::clone(&queue);
            let shared = Arc::clone(&shared);
            let stop = Arc::clone(&stop);
            std::thread::Builder::new()
                .name("snm-firewall-prompts".into())
                .spawn(move || {
                    loop {
                        if stop.load(Ordering::SeqCst) {
                            break;
                        }
                        let received = match queue.lock() {
                            Ok(mut queue) => queue.recv(),
                            Err(_) => break,
                        };
                        match received {
                            Ok(message) => {
                                if message.get_queue_num() == PROGRAM_RULE_QUEUE_NUM {
                                    handle_program_packet(
                                        message,
                                        Arc::clone(&queue),
                                        Arc::clone(&shared),
                                    );
                                } else {
                                    handle_packet(
                                        message,
                                        Arc::clone(&queue),
                                        Arc::clone(&shared),
                                        None,
                                    );
                                }
                            }
                            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                                match wait_for_queue(&queue, shutdown_fd, None) {
                                    Ok(DescriptorWait::Ready) | Ok(DescriptorWait::Timeout) => {}
                                    Ok(DescriptorWait::Shutdown) => break,
                                    Err(error) => {
                                        eprintln!("spacenetmond: NFQUEUE wait failed: {error}");
                                        break;
                                    }
                                }
                            }
                            Err(e) => {
                                eprintln!("spacenetmond: NFQUEUE receive failed: {e}");
                                match wait_for_queue(
                                    &queue,
                                    shutdown_fd,
                                    Some(Duration::from_millis(100)),
                                ) {
                                    Ok(DescriptorWait::Shutdown) => break,
                                    Ok(DescriptorWait::Ready | DescriptorWait::Timeout) => {}
                                    Err(error) => {
                                        eprintln!("spacenetmond: NFQUEUE wait failed: {error}");
                                        break;
                                    }
                                }
                            }
                        }
                    }
                })
                .map_err(|e| format!("cannot start firewall prompt worker: {e}"))?
        };
        Ok(Self {
            shared,
            queue,
            program_queue_bound: Arc::new(AtomicBool::new(false)),
            stop,
            shutdown_pipe,
            worker: Some(worker),
        })
    }

    pub fn update_program_rules(
        &self,
        rules: HashMap<u32, FirewallRule>,
        fail_open: bool,
    ) -> Result<(), String> {
        let needed = !rules.is_empty();
        if let Ok(mut current) = self.shared.program_rules.lock() {
            *current = rules;
        }
        let mut queue = self
            .queue
            .lock()
            .map_err(|_| "firewall NFQUEUE lock is poisoned".to_string())?;
        if needed {
            if !self.program_queue_bound.load(Ordering::SeqCst) {
                queue
                    .bind(PROGRAM_RULE_QUEUE_NUM)
                    .map_err(|e| format!("cannot bind NFQUEUE {PROGRAM_RULE_QUEUE_NUM}: {e}"))?;
                self.program_queue_bound.store(true, Ordering::SeqCst);
            }
            let _ = queue.set_fail_open(PROGRAM_RULE_QUEUE_NUM, fail_open);
            let _ = queue.set_queue_max_len(PROGRAM_RULE_QUEUE_NUM, MAX_PENDING_PROMPTS as u32);
            let _ = queue.set_recv_uid_gid(PROGRAM_RULE_QUEUE_NUM, true);
        } else if self.program_queue_bound.swap(false, Ordering::SeqCst) {
            let _ = queue.unbind(PROGRAM_RULE_QUEUE_NUM);
        }
        Ok(())
    }

    pub fn update_prompt_rules(&self, rules: HashMap<u32, FirewallRule>) {
        if let Ok(mut current) = self.shared.prompt_rules.lock() {
            *current = rules;
        }
    }

    pub fn set_fail_open(&self, fail_open: bool) {
        if let Ok(mut queue) = self.queue.lock() {
            let _ = queue.set_fail_open(PROMPT_QUEUE_NUM, fail_open);
            if self.program_queue_bound.load(Ordering::SeqCst) {
                let _ = queue.set_fail_open(PROGRAM_RULE_QUEUE_NUM, fail_open);
            }
        }
    }

    pub fn list(&self) -> Vec<FirewallPrompt> {
        self.shared
            .pending
            .lock()
            .map(|pending| {
                let mut prompts = pending
                    .values()
                    .map(|pending| pending.prompt.clone())
                    .collect::<Vec<_>>();
                prompts.sort_by_key(|prompt| prompt.created_unix_ms);
                prompts
            })
            .unwrap_or_default()
    }

    pub fn get_prompt(&self, id: &str) -> Option<FirewallPrompt> {
        self.shared.pending.lock().ok().and_then(|pending| {
            pending
                .values()
                .find(|pending| pending.prompt.id == id)
                .map(|pending| pending.prompt.clone())
        })
    }

    pub fn overflow_count(&self) -> usize {
        self.shared.overflow_count.load(Ordering::SeqCst)
    }

    pub fn drain_blocked_events(&self) -> Vec<FirewallBlockedConnection> {
        self.shared
            .blocked_events
            .lock()
            .map(|mut events| std::mem::take(&mut *events))
            .unwrap_or_default()
    }

    pub fn drain_rule_hits(&self) -> Vec<FirewallRuleHit> {
        self.shared
            .rule_hits
            .lock()
            .map(|mut hits| std::mem::take(&mut *hits).into_values().collect())
            .unwrap_or_default()
    }

    pub fn set_timeout_seconds(&self, seconds: u32) {
        self.shared
            .timeout_seconds
            .store(u64::from(seconds.max(1)), Ordering::SeqCst);
    }

    pub fn decide(
        &self,
        id: &str,
        decision: FirewallPromptDecision,
    ) -> Result<FirewallPrompt, String> {
        let (prompt, flow) = {
            let mut pending = self
                .shared
                .pending
                .lock()
                .map_err(|_| "prompt state lock is poisoned".to_string())?;
            let Some((_key, pending)) = pending.iter_mut().find_map(|(key, pending)| {
                (pending.prompt.id == id).then_some((key.clone(), pending))
            }) else {
                return Err("firewall prompt no longer exists or has timed out".into());
            };
            pending.decision = Some(decision.clone());
            (pending.prompt.clone(), pending.flow.clone())
        };
        self.shared.remember_decision(&flow, &prompt, &decision);
        self.shared.condvar.notify_all();
        Ok(prompt)
    }

    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.shutdown_pipe.signal();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        if let Ok(mut queue) = self.queue.lock() {
            if self.program_queue_bound.swap(false, Ordering::SeqCst) {
                let _ = queue.unbind(PROGRAM_RULE_QUEUE_NUM);
            }
            let _ = queue.unbind(PROMPT_QUEUE_NUM);
        }
    }
}

impl Drop for FirewallPromptEngine {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub(crate) fn verdict_message(
    queue: &Arc<Mutex<Queue>>,
    mut message: nfq::Message,
    verdict: Verdict,
) {
    message.set_verdict(verdict);
    if let Ok(mut queue) = queue.lock()
        && let Err(e) = queue.verdict(message)
    {
        eprintln!("spacenetmond: NFQUEUE verdict failed: {e}");
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ProgramRuleRelation {
    Matches,
    ExecutableChanged,
    DoesNotMatch,
}

fn program_rule_relation(rule: &FirewallRule, identity: &ProcessIdentity) -> ProgramRuleRelation {
    let Some(expected_path) = rule.program.as_deref() else {
        return ProgramRuleRelation::DoesNotMatch;
    };
    let Some(actual_path) = identity.path.as_deref() else {
        return ProgramRuleRelation::DoesNotMatch;
    };
    if expected_path != actual_path {
        return ProgramRuleRelation::DoesNotMatch;
    }
    if let Some(expected_hash) = rule.program_sha256.as_deref()
        && !identity
            .sha256
            .as_deref()
            .is_some_and(|actual| actual.eq_ignore_ascii_case(expected_hash))
    {
        return ProgramRuleRelation::ExecutableChanged;
    }
    match (
        rule.program_script.as_deref(),
        identity.script_path.as_deref(),
    ) {
        (None, None) => ProgramRuleRelation::Matches,
        // An interpreter path alone is not a sufficient security identity:
        // python.exe or node.exe can run unrelated scripts. Interpreted
        // programs must match both the interpreter and the script.
        (None, Some(_)) | (Some(_), None) => ProgramRuleRelation::DoesNotMatch,
        (Some(expected_script), Some(actual_script)) if expected_script != actual_script => {
            ProgramRuleRelation::DoesNotMatch
        }
        (Some(_), Some(_)) => {
            if let Some(expected_hash) = rule.program_script_sha256.as_deref()
                && !identity
                    .script_sha256
                    .as_deref()
                    .is_some_and(|actual| actual.eq_ignore_ascii_case(expected_hash))
            {
                ProgramRuleRelation::ExecutableChanged
            } else {
                ProgramRuleRelation::Matches
            }
        }
    }
}

fn program_facts_prompt(
    flow: &FlowKey,
    identity: &ProcessIdentity,
    rule: &FirewallRule,
    id: String,
) -> FirewallPrompt {
    let now = crate::state::now_unix_ms();
    FirewallPrompt {
        id,
        flow_key: flow.text(),
        process_name: identity.name.clone(),
        pid: identity.pid,
        parent_name: identity.parent_name.clone(),
        process_path: identity.path.clone(),
        process_sha256: identity.sha256.clone(),
        process_script_path: identity.script_path.clone(),
        process_script_sha256: identity.script_sha256.clone(),
        user: identity.user.clone(),
        destination: flow.destination.to_string(),
        destination_port: (flow.destination_port != 0).then_some(flow.destination_port),
        protocol: flow.protocol_name(),
        interface: None,
        created_unix_ms: now,
        expires_unix_ms: now,
        detail: format!(
            "Connection matched per-application firewall rule {}",
            rule.id
        ),
    }
}

fn handle_program_packet(
    message: nfq::Message,
    queue: Arc<Mutex<Queue>>,
    shared: Arc<PromptShared>,
) {
    let Some(flow) = parse_flow(message.get_payload()) else {
        // Program rules are only rendered for TCP/UDP. If a malformed packet
        // still reaches the queue, repeat it rather than accidentally allowing
        // it past the remaining user rules.
        verdict_message(&queue, message, Verdict::Repeat);
        return;
    };
    let mark = message.get_nfmark();
    let rule = shared
        .program_rules
        .lock()
        .ok()
        .and_then(|rules| rules.get(&mark).cloned());
    let Some(rule) = rule else {
        verdict_message(&queue, message, Verdict::Repeat);
        return;
    };
    let identity = process_identity(&flow);
    match program_rule_relation(&rule, &identity) {
        ProgramRuleRelation::DoesNotMatch => {
            verdict_message(&queue, message, Verdict::Repeat);
        }
        ProgramRuleRelation::ExecutableChanged => {
            handle_packet(
                message,
                queue,
                shared,
                Some(format!(
                    "Program changed since firewall rule {:?} in group {:?} was pinned. Review it again instead of silently inheriting the old executable identity.",
                    rule.id, rule.group
                )),
            );
        }
        ProgramRuleRelation::Matches => {
            shared.record_rule_hit(&rule.id);
            match rule.action {
                RuleAction::Allow => verdict_message(&queue, message, Verdict::Accept),
                RuleAction::Prompt => handle_packet(
                    message,
                    queue,
                    shared,
                    Some(format!(
                        "Outbound connection is held by the exact per-application Ask rule {:?} in group {:?}; executable path/hash identity matched through the bounded NFQUEUE program-rule queue",
                        rule.id, rule.group
                    )),
                ),
                RuleAction::Block | RuleAction::Reject => {
                    let prompt = program_facts_prompt(
                        &flow,
                        &identity,
                        &rule,
                        format!(
                            "program-block-{}",
                            shared.next_blocked_id.load(Ordering::SeqCst)
                        ),
                    );
                    let (action, teardown_note) = if matches!(rule.action, RuleAction::Reject) {
                        // NFQUEUE cannot emit a TCP reset or ICMP unreachable,
                        // so Reject instead destroys the exact attributed
                        // socket through inet_diag SOCK_DESTROY (the `ss -K`
                        // mechanism): a killed SYN_SENT socket fails the
                        // application's connect() immediately instead of
                        // letting it retransmit into a timeout. Unconnected
                        // UDP sockets are deliberately not destroyed because
                        // they are broader than the refused flow; they keep
                        // silent-drop semantics.
                        match crate::inet_destroy::destroy_flow_socket(&flow) {
                            crate::inet_destroy::FlowTeardown::Destroyed => (
                                "rejected",
                                "; the exact local socket was torn down via inet_diag SOCK_DESTROY",
                            ),
                            crate::inet_destroy::FlowTeardown::NoExactSocket => (
                                "rejected",
                                "; no exact connected socket could be torn down, so the refusal is a silent packet drop",
                            ),
                            crate::inet_destroy::FlowTeardown::Failed(_) => (
                                "rejected",
                                "; socket teardown failed, so the refusal is a silent packet drop",
                            ),
                        }
                    } else {
                        ("blocked", "")
                    };
                    shared.record_blocked(
                        Some(&prompt),
                        &flow,
                        &format!(
                            "Outbound connection {action} by per-application firewall rule {}{teardown_note}",
                            rule.id
                        ),
                        BlockedDecisionEvidence {
                            rule: Some(&rule),
                            source: "userspace executable path/hash match through the bounded NFQUEUE program-rule queue",
                            kind: "rule",
                            subject: &rule.id,
                        },
                    );
                    verdict_message(&queue, message, Verdict::Drop);
                }
            }
        }
    }
}

fn prompt_trigger_detail(
    forced_detail: Option<String>,
    exact_prompt_rule: Option<&FirewallRule>,
    packet_mark: u32,
) -> String {
    forced_detail.unwrap_or_else(|| {
        if let Some(rule) = exact_prompt_rule {
            format!(
                "Outbound connection is held by the exact Ask rule {:?} in group {:?}; non-application packet conditions matched in the kernel and the packet mark was observed through the bounded NFQUEUE prompt queue",
                rule.id, rule.group
            )
        } else if packet_mark != 0 {
            "Outbound connection is held by a kernel-matched Ask rule, but exact rule attribution is unavailable for the observed packet mark. No allow has been created.".into()
        } else {
            "Outbound connection is held because no enabled rule decided it first; the unmatched-connection Ask-mode default applies. No allow has been created.".into()
        }
    })
}

fn handle_packet(
    message: nfq::Message,
    queue: Arc<Mutex<Queue>>,
    shared: Arc<PromptShared>,
    forced_detail: Option<String>,
) {
    let Some(flow) = parse_flow(message.get_payload()) else {
        verdict_message(&queue, message, Verdict::Accept);
        return;
    };
    let key = flow.text();
    let exact_prompt_rule = shared
        .prompt_rules
        .lock()
        .ok()
        .and_then(|rules| rules.get(&message.get_nfmark()).cloned());
    if let Some(allow) = shared.cached_decision(&flow) {
        verdict_message(
            &queue,
            message,
            if allow {
                Verdict::Accept
            } else {
                Verdict::Drop
            },
        );
        return;
    }
    {
        let Ok(pending) = shared.pending.lock() else {
            verdict_message(&queue, message, Verdict::Drop);
            return;
        };
        if pending.contains_key(&key) {
            // The original packet is already held. Dropping retransmitted
            // duplicates prevents queue amplification and does not affect the
            // pending first-packet decision.
            drop(pending);
            verdict_message(&queue, message, Verdict::Drop);
            return;
        }
        if pending.len() >= MAX_PENDING_PROMPTS {
            shared.overflow_count.fetch_add(1, Ordering::SeqCst);
            shared.record_blocked(
                None,
                &flow,
                "Blocked because the bounded firewall prompt queue was full",
                BlockedDecisionEvidence {
                    rule: None,
                    source: "Ask-mode queue-overflow fallback: deny once; no permanent rule was created",
                    kind: "ask_overflow_fallback",
                    subject: "deny once",
                },
            );
            drop(pending);
            verdict_message(&queue, message, Verdict::Drop);
            return;
        }
    }

    let now = crate::state::now_unix_ms();
    let prompt_timeout = Duration::from_secs(shared.timeout_seconds.load(Ordering::SeqCst));
    let id = format!("prompt-{}", shared.next_id.fetch_add(1, Ordering::SeqCst));
    let prompt = FirewallPrompt {
        id: id.clone(),
        flow_key: key.clone(),
        process_name: "identifying process…".into(),
        pid: None,
        parent_name: None,
        process_path: None,
        process_sha256: None,
        process_script_path: None,
        process_script_sha256: None,
        user: None,
        destination: flow.destination.to_string(),
        destination_port: (flow.destination_port != 0).then_some(flow.destination_port),
        protocol: flow.protocol_name(),
        interface: None,
        created_unix_ms: now,
        expires_unix_ms: now + prompt_timeout.as_millis() as u64,
        detail: prompt_trigger_detail(
            forced_detail,
            exact_prompt_rule.as_ref(),
            message.get_nfmark(),
        ),
    };
    {
        let Ok(mut pending) = shared.pending.lock() else {
            verdict_message(&queue, message, Verdict::Drop);
            return;
        };
        pending.insert(
            key.clone(),
            PendingPrompt {
                prompt,
                flow: flow.clone(),
                decision: None,
            },
        );
    }

    std::thread::spawn(move || {
        let identity = process_identity(&flow);
        let program_changed = shared.program_changed_for_scoped_decision(&flow, &identity);
        if let Ok(mut pending) = shared.pending.lock()
            && let Some(entry) = pending.get_mut(&key)
        {
            entry.prompt.process_name = identity.name;
            entry.prompt.pid = identity.pid;
            entry.prompt.parent_name = identity.parent_name;
            entry.prompt.process_path = identity.path;
            entry.prompt.process_sha256 = identity.sha256;
            entry.prompt.process_script_path = identity.script_path;
            entry.prompt.process_script_sha256 = identity.script_sha256;
            entry.prompt.user = identity.user;
            if program_changed {
                entry.prompt.detail = "Program changed since a previous scoped decision. Review it again instead of silently inheriting the old decision.".into();
            }
        }
        let started = Instant::now();
        let decision = loop {
            let remaining = prompt_timeout.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                break None;
            }
            let wait = {
                let Ok(pending) = shared.pending.lock() else {
                    break None;
                };
                match shared.condvar.wait_timeout(pending, remaining) {
                    Ok(wait) => wait,
                    Err(_) => break None,
                }
            };
            let (pending, timeout) = wait;
            if timeout.timed_out() {
                break None;
            }
            if let Some(decision) = pending
                .get(&key)
                .and_then(|pending| pending.decision.clone())
            {
                break Some(decision);
            }
        };
        let final_prompt = if let Ok(mut pending) = shared.pending.lock() {
            pending.remove(&key).map(|entry| entry.prompt)
        } else {
            None
        };
        let accept = decision.as_ref().is_some_and(|decision| decision.allow);
        if !accept {
            let (reason, source) = if let Some(decision) = decision.as_ref() {
                (
                    "Blocked after the user denied the connection".to_string(),
                    format!(
                        "interactive deny decision; duration {:?}, destination scope {:?}, port scope {:?}",
                        decision.duration, decision.destination_scope, decision.port_scope
                    ),
                )
            } else {
                (
                    "Blocked because no firewall prompt answer arrived before the timeout"
                        .to_string(),
                    format!(
                        "Ask mode fallback: deny once after {} seconds; no permanent rule was created",
                        prompt_timeout.as_secs()
                    ),
                )
            };
            let (kind, subject) = if decision.is_some() {
                ("interactive_deny", source.clone())
            } else {
                ("ask_timeout_fallback", prompt_timeout.as_secs().to_string())
            };
            shared.record_blocked(
                final_prompt.as_ref(),
                &flow,
                &reason,
                BlockedDecisionEvidence {
                    rule: None,
                    source: &source,
                    kind,
                    subject: &subject,
                },
            );
        }
        verdict_message(
            &queue,
            message,
            if accept {
                Verdict::Accept
            } else {
                Verdict::Drop
            },
        );
    });
}

pub const OUTBOUND_BLOCK_LOG_QUEUE_NUM: u16 = 101;
pub const INBOUND_BLOCK_LOG_QUEUE_NUM: u16 = 102;

pub struct FirewallBlockLogEngine {
    events: Arc<Mutex<Vec<FirewallBlockedConnection>>>,
    rule_marks: Arc<Mutex<HashMap<u32, FirewallRule>>>,
    stop: Arc<AtomicBool>,
    shutdown_pipe: ShutdownPipe,
    worker: Option<JoinHandle<()>>,
}

impl FirewallBlockLogEngine {
    pub fn start(
        queue_num: u16,
        inbound: bool,
        rule_marks: HashMap<u32, FirewallRule>,
    ) -> Result<Self, String> {
        let mut queue = Queue::open().map_err(|e| format!("cannot open NFQUEUE: {e}"))?;
        queue
            .bind(queue_num)
            .map_err(|e| format!("cannot bind NFQUEUE {queue_num}: {e}"))?;
        let _ = queue.set_queue_max_len(queue_num, 256);
        queue.set_nonblocking(true);
        let queue = Arc::new(Mutex::new(queue));
        let events = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let shutdown_pipe = ShutdownPipe::new()
            .map_err(|e| format!("cannot create firewall block-log shutdown pipe: {e}"))?;
        let shutdown_fd = shutdown_pipe.wait_fd();
        let rule_marks = Arc::new(Mutex::new(rule_marks));
        let worker = {
            let queue = Arc::clone(&queue);
            let events = Arc::clone(&events);
            let stop = Arc::clone(&stop);
            let rule_marks = Arc::clone(&rule_marks);
            std::thread::Builder::new()
                .name("snm-firewall-block-log".into())
                .spawn(move || {
                    let mut logged = HashMap::<String, Instant>::new();
                    let mut next_id = 1_u64;
                    while !stop.load(Ordering::SeqCst) {
                        let received = match queue.lock() {
                            Ok(mut queue) => queue.recv(),
                            Err(_) => break,
                        };
                        match received {
                            Ok(message) => {
                                if let Some(flow) = parse_flow(message.get_payload()) {
                                                            let key = flow.text();
                                    logged.retain(|_, at| at.elapsed() < Duration::from_secs(600));
                                    if logged.get(&key).is_none_or(|at| at.elapsed() >= Duration::from_secs(60)) {
                                        logged.insert(key, Instant::now());
                                        let identity = (!inbound).then(|| process_identity_for_block_log(&flow));
                                        let exact_rule = rule_marks
                                            .lock()
                                            .ok()
                                            .and_then(|marks| marks.get(&message.get_nfmark()).cloned());
                                        let unattributed_rule_mark = exact_rule.is_none() && message.get_nfmark() != 0;
                                        let event = FirewallBlockedConnection {
                                            id: format!("kernel-blocked-{}-{next_id}", crate::state::now_unix_ms()),
                                            time_unix_ms: crate::state::now_unix_ms(),
                                            process_name: identity
                                                .as_ref()
                                                .map(|identity| identity.name.clone())
                                                .unwrap_or_else(|| "inbound network peer".into()),
                                            pid: identity.as_ref().and_then(|identity| identity.pid),
                                            process_path: identity.as_ref().and_then(|identity| identity.path.clone()),
                                            source: flow.source.to_string(),
                                            source_port: (flow.source_port != 0).then_some(flow.source_port),
                                            destination: flow.destination.to_string(),
                                            destination_port: (flow.destination_port != 0).then_some(flow.destination_port),
                                            protocol: flow.protocol_name(),
                                            direction: if inbound { "inbound" } else { "outbound" }.into(),
                                            rule_id: exact_rule.as_ref().map(|rule| rule.id.clone()),
                                            reason: if let Some(rule_id) = exact_rule.as_ref().map(|rule| rule.id.as_str()) {
                                                if inbound {
                                                    format!("Inbound connection blocked by firewall rule {rule_id}")
                                                } else {
                                                    format!("Outbound connection blocked by firewall rule {rule_id}")
                                                }
                                            } else if unattributed_rule_mark {
                                                if inbound {
                                                    "Inbound connection blocked by a firewall rule; exact rule attribution is unavailable".into()
                                                } else {
                                                    "Outbound connection blocked by a firewall rule; exact rule attribution is unavailable".into()
                                                }
                                            } else if inbound {
                                                "Inbound connection blocked by the input policy Drop".into()
                                            } else {
                                                "Blocked by silent-deny outbound mode".into()
                                            },
                                            decision_source: if exact_rule.is_some() {
                                                "exact kernel nftables rule attribution from the rule-specific packet mark observed through the bounded logging queue".into()
                                            } else if unattributed_rule_mark {
                                                "kernel nftables block observed through the bounded logging queue with a nonzero rule packet mark, but the mark is unavailable in the current attribution map".into()
                                            } else {
                                                "kernel nftables fallback block observed through the bounded logging queue; no user rule was attributed".into()
                                            },
                                            decision_kind: if exact_rule.is_some() {
                                                "rule".into()
                                            } else if unattributed_rule_mark {
                                                String::new()
                                            } else if inbound {
                                                "input_policy".into()
                                            } else {
                                                "mode_default".into()
                                            },
                                            decision_subject: if let Some(rule) = exact_rule.as_ref() {
                                                rule.id.clone()
                                            } else if unattributed_rule_mark {
                                                String::new()
                                            } else if inbound {
                                                "drop".into()
                                            } else {
                                                "silent_deny".into()
                                            },
                                            decision_rule_action: exact_rule
                                                .as_ref()
                                                .map(|rule| match rule.action {
                                                    RuleAction::Allow => "allow",
                                                    RuleAction::Block => "block",
                                                    RuleAction::Reject => "reject",
                                                    RuleAction::Prompt => "ask",
                                                })
                                                .unwrap_or_default()
                                                .into(),
                                            decision_rule_group: exact_rule
                                                .as_ref()
                                                .map(|rule| rule.group.clone())
                                                .unwrap_or_default(),
                                            count: 1,
                                        };
                                        next_id += 1;
                                        if let Ok(mut events) = events.lock() {
                                            while events.len() >= 200 { events.remove(0); }
                                            events.push(event);
                                        }
                                    }
                                }
                                verdict_message(&queue, message, Verdict::Drop);
                            }
                            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                                match wait_for_queue(&queue, shutdown_fd, None) {
                                    Ok(DescriptorWait::Ready) | Ok(DescriptorWait::Timeout) => {}
                                    Ok(DescriptorWait::Shutdown) => break,
                                    Err(error) => {
                                        eprintln!("spacenetmond: firewall block-log NFQUEUE wait failed: {error}");
                                        break;
                                    }
                                }
                            }
                            Err(e) => {
                                eprintln!("spacenetmond: firewall block-log NFQUEUE receive failed: {e}");
                                match wait_for_queue(
                                    &queue,
                                    shutdown_fd,
                                    Some(Duration::from_millis(100)),
                                ) {
                                    Ok(DescriptorWait::Shutdown) => break,
                                    Ok(DescriptorWait::Ready | DescriptorWait::Timeout) => {}
                                    Err(error) => {
                                        eprintln!("spacenetmond: firewall block-log NFQUEUE wait failed: {error}");
                                        break;
                                    }
                                }
                            }
                        }
                    }
                })
                .map_err(|e| format!("cannot start firewall block log worker: {e}"))?
        };
        Ok(Self {
            events,
            rule_marks,
            stop,
            shutdown_pipe,
            worker: Some(worker),
        })
    }

    pub fn update_rule_marks(&self, marks: HashMap<u32, FirewallRule>) {
        if let Ok(mut current) = self.rule_marks.lock() {
            *current = marks;
        }
    }

    pub fn drain_blocked_events(&self) -> Vec<FirewallBlockedConnection> {
        self.events
            .lock()
            .map(|mut events| std::mem::take(&mut *events))
            .unwrap_or_default()
    }

    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.shutdown_pipe.signal();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl Drop for FirewallBlockLogEngine {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocked_log_throttle_cache_has_incremental_cap() {
        let now = Instant::now();
        let mut logged = LruCache::new(MAX_BLOCKED_LOG_KEYS);
        for index in 0..MAX_BLOCKED_LOG_KEYS + 2 {
            assert!(blocked_log_insert(
                &mut logged,
                format!("flow-{index}"),
                now
            ));
        }
        assert_eq!(logged.len(), MAX_BLOCKED_LOG_KEYS);
        assert!(logged.peek("flow-0").is_none());
        assert!(logged.peek("flow-1").is_none());
        assert!(
            logged
                .peek(&format!("flow-{}", MAX_BLOCKED_LOG_KEYS + 1))
                .is_some()
        );
    }

    #[test]
    fn program_rule_identity_and_hash_pin_are_distinguished() {
        let identity = ProcessIdentity {
            name: "test".into(),
            pid: Some(42),
            parent_name: None,
            path: Some("/usr/bin/test".into()),
            sha256: Some("a".repeat(64)),
            script_path: None,
            script_sha256: None,
            user: None,
        };
        let mut rule = FirewallRule {
            id: "program".into(),
            enabled: true,
            action: RuleAction::Block,
            direction: snm_core::RuleDirection::Outbound,
            program: Some("/usr/bin/test".into()),
            protocol: Some("tcp".into()),
            ..Default::default()
        };
        assert_eq!(
            program_rule_relation(&rule, &identity),
            ProgramRuleRelation::Matches
        );
        rule.program_sha256 = Some("a".repeat(64));
        assert_eq!(
            program_rule_relation(&rule, &identity),
            ProgramRuleRelation::Matches
        );
        rule.program_sha256 = Some("b".repeat(64));
        assert_eq!(
            program_rule_relation(&rule, &identity),
            ProgramRuleRelation::ExecutableChanged
        );
        rule.program = Some("/usr/bin/other".into());
        assert_eq!(
            program_rule_relation(&rule, &identity),
            ProgramRuleRelation::DoesNotMatch
        );
    }

    #[test]
    fn interpreted_programs_require_interpreter_and_script_identity() {
        let identity = ProcessIdentity {
            name: "python3".into(),
            pid: Some(42),
            parent_name: None,
            path: Some("/usr/bin/python3.12".into()),
            sha256: Some("a".repeat(64)),
            script_path: Some("/opt/app/main.py".into()),
            script_sha256: Some("c".repeat(64)),
            user: None,
        };
        let mut rule = FirewallRule {
            id: "script".into(),
            enabled: true,
            action: RuleAction::Block,
            direction: snm_core::RuleDirection::Outbound,
            program: Some("/usr/bin/python3.12".into()),
            program_sha256: Some("a".repeat(64)),
            protocol: Some("tcp".into()),
            ..Default::default()
        };
        assert_eq!(
            program_rule_relation(&rule, &identity),
            ProgramRuleRelation::DoesNotMatch,
            "an interpreter-only rule must not cover unrelated scripts"
        );
        rule.program_script = Some("/opt/app/main.py".into());
        assert_eq!(
            program_rule_relation(&rule, &identity),
            ProgramRuleRelation::Matches
        );
        rule.program_script_sha256 = Some("c".repeat(64));
        assert_eq!(
            program_rule_relation(&rule, &identity),
            ProgramRuleRelation::Matches
        );
        rule.program_script_sha256 = Some("d".repeat(64));
        assert_eq!(
            program_rule_relation(&rule, &identity),
            ProgramRuleRelation::ExecutableChanged
        );
        rule.program_script = Some("/opt/app/other.py".into());
        assert_eq!(
            program_rule_relation(&rule, &identity),
            ProgramRuleRelation::DoesNotMatch
        );
    }

    #[test]
    fn process_scanner_finds_the_current_exact_executable() {
        let exe = std::env::current_exe()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let rule = FirewallRule {
            id: "self-program".into(),
            enabled: true,
            action: RuleAction::Block,
            direction: snm_core::RuleDirection::Outbound,
            program: Some(exe),
            protocol: Some("tcp".into()),
            lifetime: snm_core::RuleLifetime::UntilAppExits,
            ..Default::default()
        };
        let matches = scan_processes_matching_rules(&[rule]).unwrap();
        assert!(matches.contains("self-program"));
        let absent = FirewallRule {
            id: "absent-program".into(),
            program: Some("/definitely/not/a/spacenetmon-test-binary".into()),
            ..Default::default()
        };
        let matches = scan_processes_matching_rules(&[absent]).unwrap();
        assert!(matches.is_empty());
    }

    #[test]
    fn fw02_prompt_detail_names_exact_ask_rule_or_mode_default() {
        let rule = FirewallRule {
            id: "ask-review".into(),
            enabled: true,
            action: RuleAction::Prompt,
            direction: snm_core::RuleDirection::Outbound,
            group: "User rules".into(),
            protocol: Some("tcp".into()),
            ..Default::default()
        };
        let exact = prompt_trigger_detail(None, Some(&rule), 0x534e0001);
        assert!(exact.contains("\"ask-review\""));
        assert!(exact.contains("\"User rules\""));
        assert!(exact.contains("packet mark"));
        let fallback = prompt_trigger_detail(None, None, 0);
        assert!(fallback.contains("unmatched-connection Ask-mode default"));
        assert!(fallback.contains("No allow has been created"));
        let unattributed = prompt_trigger_detail(None, None, 0x534e0001);
        assert!(unattributed.contains("exact rule attribution is unavailable"));
        assert!(!unattributed.contains("unmatched-connection"));
        let forced = prompt_trigger_detail(Some("forced exact evidence".into()), Some(&rule), 0);
        assert_eq!(forced, "forced exact evidence");
    }

    #[test]
    fn ipv4_tcp_flows_are_parsed() {
        let mut packet = vec![0_u8; 24];
        packet[0] = 0x45;
        packet[9] = 6;
        packet[12..16].copy_from_slice(&[192, 0, 2, 1]);
        packet[16..20].copy_from_slice(&[198, 51, 100, 2]);
        packet[20..24].copy_from_slice(&[0x30, 0x39, 0x01, 0xbb]);
        let flow = parse_flow(&packet).unwrap();
        assert_eq!(flow.source_port, 12345);
        assert_eq!(flow.destination_port, 443);
        assert_eq!(flow.protocol_name(), "tcp");
    }
    #[test]
    fn ipv6_udp_flows_are_parsed() {
        let mut packet = vec![0_u8; 44];
        packet[0] = 0x60;
        packet[6] = 17;
        packet[8..24].copy_from_slice(&[0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        packet[24..40].copy_from_slice(&[0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        packet[40..44].copy_from_slice(&[0x04, 0xd2, 0x00, 0x35]);
        let flow = parse_flow(&packet).unwrap();
        assert_eq!(flow.version, 6);
        assert_eq!(flow.source_port, 1234);
        assert_eq!(flow.destination_port, 53);
        assert_eq!(flow.protocol_name(), "udp");
    }
}
