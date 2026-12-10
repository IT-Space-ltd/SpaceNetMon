//! Linux NFQUEUE-backed outbound connection prompting.
//!
//! The queue is deliberately bounded. A packet is never kept longer than the
//! user-visible configured prompt timeout; duplicate or overflow packets are
//! dropped rather than unboundedly queued. Kernel fail-open/fail-closed policy
//! for daemon absence is configurable in the firewall ruleset.

#![cfg(target_os = "linux")]

use nfq::{Queue, Verdict};
use sha2::{Digest, Sha256};
use snm_core::{FirewallBlockedConnection, FirewallPrompt, FirewallPromptDecision, PromptDuration};
use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub const PROMPT_QUEUE_NUM: u16 = 100;
pub const MAX_PENDING_PROMPTS: usize = 100;
const ONCE_DECISION_TTL: Duration = Duration::from_secs(60);
const MAX_CACHED_DECISIONS: usize = 1024;

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct FlowKey {
    version: u8,
    protocol: u8,
    source: IpAddr,
    destination: IpAddr,
    source_port: u16,
    destination_port: u16,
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
struct ProcessIdentity {
    name: String,
    pid: Option<u32>,
    parent_name: Option<String>,
    path: Option<String>,
    sha256: Option<String>,
    user: Option<String>,
}

fn sha256_file(path: &str) -> Option<String> {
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
    Some(format!("{:x}", hasher.finalize()))
}

fn process_identity(flow: &FlowKey) -> ProcessIdentity {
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
            user: None,
        };
    };
    let pid = socket.associated_pids.first().copied().unwrap_or(0);
    let name = std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .map(|name| name.trim().to_string())
        .ok()
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| format!("pid {pid}"));
    let path = std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|path| path.to_string_lossy().into_owned())
        .map(|path| path.strip_suffix(" (deleted)").unwrap_or(&path).to_string());
    let sha256 = path.as_deref().and_then(sha256_file);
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
        user: Some(format!("uid {}", socket.uid)),
    }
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
    blocked_logged: Mutex<HashMap<String, Instant>>,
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

impl PromptShared {
    fn record_blocked(
        &self,
        prompt: Option<&FirewallPrompt>,
        flow: &FlowKey,
        reason: &str,
        decision_source: &str,
    ) {
        let throttle_key = format!("{}|{reason}", flow.text());
        let now = Instant::now();
        if let Ok(mut logged) = self.blocked_logged.lock() {
            logged.retain(|_, at| at.elapsed() < Duration::from_secs(10 * 60));
            if logged
                .get(&throttle_key)
                .is_some_and(|at| at.elapsed() < Duration::from_secs(60))
            {
                return;
            }
            logged.insert(throttle_key, now);
        }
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
            destination: flow.destination.to_string(),
            destination_port: (flow.destination_port != 0).then_some(flow.destination_port),
            protocol: flow.protocol_name(),
            direction: "outbound".into(),
            rule_id: None,
            reason: reason.into(),
            decision_source: decision_source.into(),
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
    stop: Arc<AtomicBool>,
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
            blocked_logged: Mutex::new(HashMap::new()),
            condvar: Condvar::new(),
            overflow_count: AtomicUsize::new(0),
            next_id: AtomicU64::new(1),
            next_blocked_id: AtomicU64::new(1),
            timeout_seconds: AtomicU64::new(u64::from(timeout_seconds.max(1))),
        });
        let stop = Arc::new(AtomicBool::new(false));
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
                                handle_packet(message, Arc::clone(&queue), Arc::clone(&shared))
                            }
                            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                                std::thread::sleep(Duration::from_millis(5));
                            }
                            Err(e) => {
                                eprintln!("spacenetmond: NFQUEUE receive failed: {e}");
                                std::thread::sleep(Duration::from_millis(100));
                            }
                        }
                    }
                })
                .map_err(|e| format!("cannot start firewall prompt worker: {e}"))?
        };
        Ok(Self {
            shared,
            queue,
            stop,
            worker: Some(worker),
        })
    }

    pub fn set_fail_open(&self, fail_open: bool) {
        if let Ok(mut queue) = self.queue.lock() {
            let _ = queue.set_fail_open(PROMPT_QUEUE_NUM, fail_open);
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
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        if let Ok(mut queue) = self.queue.lock() {
            let _ = queue.unbind(PROMPT_QUEUE_NUM);
        }
    }
}

impl Drop for FirewallPromptEngine {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn verdict_message(queue: &Arc<Mutex<Queue>>, mut message: nfq::Message, verdict: Verdict) {
    message.set_verdict(verdict);
    if let Ok(mut queue) = queue.lock()
        && let Err(e) = queue.verdict(message)
    {
        eprintln!("spacenetmond: NFQUEUE verdict failed: {e}");
    }
}

fn handle_packet(message: nfq::Message, queue: Arc<Mutex<Queue>>, shared: Arc<PromptShared>) {
    let Some(flow) = parse_flow(message.get_payload()) else {
        verdict_message(&queue, message, Verdict::Accept);
        return;
    };
    let key = flow.text();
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
                "NFQUEUE overflow fallback (deny once)",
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
        user: None,
        destination: flow.destination.to_string(),
        destination_port: (flow.destination_port != 0).then_some(flow.destination_port),
        protocol: flow.protocol_name(),
        interface: None,
        created_unix_ms: now,
        expires_unix_ms: now + prompt_timeout.as_millis() as u64,
        detail: "Outbound connection is held in the bounded NFQUEUE prompt queue".into(),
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
            shared.record_blocked(final_prompt.as_ref(), &flow, &reason, &source);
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
    rule_marks: Arc<Mutex<HashMap<u32, String>>>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl FirewallBlockLogEngine {
    pub fn start(
        queue_num: u16,
        inbound: bool,
        rule_marks: HashMap<u32, String>,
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
                                        let identity = (!inbound).then(|| process_identity(&flow));
                                        let exact_rule_id = rule_marks
                                            .lock()
                                            .ok()
                                            .and_then(|marks| marks.get(&message.get_nfmark()).cloned());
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
                                            destination: flow.destination.to_string(),
                                            destination_port: (flow.destination_port != 0).then_some(flow.destination_port),
                                            protocol: flow.protocol_name(),
                                            direction: if inbound { "inbound" } else { "outbound" }.into(),
                                            rule_id: exact_rule_id.clone(),
                                            reason: if let Some(rule_id) = exact_rule_id.as_deref() {
                                                if inbound {
                                                    format!("Inbound connection blocked by firewall rule {rule_id}")
                                                } else {
                                                    format!("Outbound connection blocked by firewall rule {rule_id}")
                                                }
                                            } else if inbound {
                                                "Inbound connection blocked by input policy or a firewall rule".into()
                                            } else {
                                                "Blocked by silent-deny outbound mode".into()
                                            },
                                            decision_source: if exact_rule_id.is_some() {
                                                "exact kernel nftables rule attribution from the rule-specific packet mark observed through the bounded logging queue".into()
                                            } else {
                                                "kernel nftables fallback block observed through the bounded logging queue; no user rule was attributed".into()
                                            },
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
                            Err(e) if e.kind() == ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(5)),
                            Err(_) => std::thread::sleep(Duration::from_millis(100)),
                        }
                    }
                })
                .map_err(|e| format!("cannot start firewall block log worker: {e}"))?
        };
        Ok(Self {
            events,
            rule_marks,
            stop,
            worker: Some(worker),
        })
    }

    pub fn update_rule_marks(&self, marks: HashMap<u32, String>) {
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
