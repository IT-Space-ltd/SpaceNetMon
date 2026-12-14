//! Linux NFQUEUE-backed per-indicator threat-hit attribution.
//!
//! nftables 1.0.x cannot count hits per set element, so numeric threat-drop
//! rules queue matched packets to dedicated per-direction queue numbers
//! instead of dropping them in the kernel. This worker attributes each queued
//! packet to every covering synchronized indicator, accumulates per-indicator
//! hit deltas, emits throttled blocked-history rows, and always issues a Drop
//! verdict. Enforcement never depends on this listener: the kernel drops
//! queued packets whenever no consumer is bound, so an engine startup failure
//! degrades only attribution, never the drop itself. Correlation is bounded:
//! the index holds at most the synchronized indicator count and hit state is
//! keyed by canonical indicator value.

#![cfg(target_os = "linux")]

use nfq::{Queue, Verdict};
use snm_core::{FirewallBlockedConnection, ThreatFirewallConfig, ThreatIndicatorHit};
use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub const THREAT_OUTPUT_QUEUE_NUM: u16 = snm_fw::linux::THREAT_OUTPUT_QUEUE_NUM;
pub const THREAT_INPUT_QUEUE_NUM: u16 = snm_fw::linux::THREAT_INPUT_QUEUE_NUM;
pub const THREAT_FORWARD_QUEUE_NUM: u16 = snm_fw::linux::THREAT_FORWARD_QUEUE_NUM;

const QUEUE_MAX_LEN: u32 = 256;
const EVENT_THROTTLE_SECS: u64 = 60;
const EVENT_THROTTLE_KEEP_SECS: u64 = 600;
const MAX_BLOCKED_EVENTS: usize = 200;

#[derive(Clone, Debug)]
struct ThreatFlow {
    version: u8,
    protocol: u8,
    source: IpAddr,
    destination: IpAddr,
    source_port: u16,
    destination_port: u16,
}

impl ThreatFlow {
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

/// Unlike the prompt-queue flow parser this keeps protocol-agnostic packets:
/// numeric address indicators match every transport protocol, so a blocked
/// ICMP or raw-IP packet still attributes to covering IP/CIDR indicators.
/// Source/destination ports only exist for TCP/UDP.
fn parse_threat_flow(payload: &[u8]) -> Option<ThreatFlow> {
    match payload.first().copied()? >> 4 {
        4 => {
            if payload.len() < 20 {
                return None;
            }
            let ihl = usize::from(payload[0] & 0x0f) * 4;
            if ihl < 20 || payload.len() < ihl {
                return None;
            }
            let protocol = payload[9];
            let (source_port, destination_port) =
                if matches!(protocol, 6 | 17) && payload.len() >= ihl + 4 {
                    (
                        u16::from_be_bytes([payload[ihl], payload[ihl + 1]]),
                        u16::from_be_bytes([payload[ihl + 2], payload[ihl + 3]]),
                    )
                } else {
                    (0, 0)
                };
            Some(ThreatFlow {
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
                source_port,
                destination_port,
            })
        }
        6 => {
            if payload.len() < 40 {
                return None;
            }
            let protocol = payload[6];
            let (source_port, destination_port) =
                if matches!(protocol, 6 | 17) && payload.len() >= 44 {
                    (
                        u16::from_be_bytes([payload[40], payload[41]]),
                        u16::from_be_bytes([payload[42], payload[43]]),
                    )
                } else {
                    (0, 0)
                };
            let mut source = [0_u8; 16];
            source.copy_from_slice(&payload[8..24]);
            let mut destination = [0_u8; 16];
            destination.copy_from_slice(&payload[24..40]);
            Some(ThreatFlow {
                version: 6,
                protocol,
                source: IpAddr::V6(Ipv6Addr::from(source)),
                destination: IpAddr::V6(Ipv6Addr::from(destination)),
                source_port,
                destination_port,
            })
        }
        _ => None,
    }
}

/// Userspace covering-index over the synchronized numeric indicators. Exact
/// addresses and IP:port tuples are hash lookups; CIDR coverage is resolved
/// by probing every masked prefix length, which needs no interval tree and
/// stays bounded at 33/129 probes per queued packet. Queued packets are
/// already kernel-filtered drops, so this cost only applies to blocked
/// traffic, never to the forwarding fast path.
#[derive(Default)]
pub struct ThreatIndicatorIndex {
    ips: HashMap<IpAddr, String>,
    ipports: HashMap<(IpAddr, u16), String>,
    cidrs4: HashMap<(u32, u8), String>,
    cidrs6: HashMap<(u128, u8), String>,
}

impl ThreatIndicatorIndex {
    pub fn build(threat: &ThreatFirewallConfig) -> Self {
        let mut index = Self::default();
        for value in &threat.ips {
            if let Ok(ip) = value.trim().parse::<IpAddr>() {
                index.ips.insert(ip, ip.to_string());
            }
        }
        for value in &threat.cidrs {
            let Ok(canonical) = snm_core::normalize_threat_cidr(value) else {
                continue;
            };
            let Ok(network) = snm_core::parse_threat_cidr(value) else {
                continue;
            };
            let prefix_len = network.prefix_len();
            match network.network() {
                IpAddr::V4(addr) => {
                    index
                        .cidrs4
                        .insert((u32::from(addr), prefix_len), canonical);
                }
                IpAddr::V6(addr) => {
                    index
                        .cidrs6
                        .insert((u128::from(addr), prefix_len), canonical);
                }
            }
        }
        for value in &threat.ipports {
            if let Ok((ip, port)) = snm_core::parse_threat_ipport(value) {
                let canonical = if ip.is_ipv6() {
                    format!("[{ip}]:{port}")
                } else {
                    format!("{ip}:{port}")
                };
                index.ipports.insert((ip, port), canonical);
            }
        }
        index
    }

    /// All indicators covering the given peer address/port, most specific
    /// first: an IP:port tuple, then an exact address, then covering CIDRs in
    /// descending prefix length. `port` is ignored for non-TCP/UDP packets.
    fn covering(&self, ip: IpAddr, port: u16) -> Vec<(&'static str, String)> {
        let mut found = Vec::new();
        if port != 0
            && let Some(value) = self.ipports.get(&(ip, port))
        {
            found.push(("ipport", value.clone()));
        }
        if let Some(value) = self.ips.get(&ip) {
            found.push(("ip", value.clone()));
        }
        match ip {
            IpAddr::V4(addr) => {
                let bits = u32::from(addr);
                for len in (0..=32_u8).rev() {
                    let masked = if len == 0 {
                        0
                    } else {
                        bits & (u32::MAX << (32 - len))
                    };
                    if let Some(value) = self.cidrs4.get(&(masked, len)) {
                        found.push(("cidr", value.clone()));
                    }
                }
            }
            IpAddr::V6(addr) => {
                let bits = u128::from(addr);
                for len in (0..=128_u8).rev() {
                    let masked = if len == 0 {
                        0
                    } else {
                        bits & (u128::MAX << (128 - len))
                    };
                    if let Some(value) = self.cidrs6.get(&(masked, len)) {
                        found.push(("cidr", value.clone()));
                    }
                }
            }
        }
        found
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ThreatDirection {
    Outbound,
    Inbound,
    Forwarded,
}

impl ThreatDirection {
    fn label(&self) -> &'static str {
        match self {
            ThreatDirection::Outbound => "outbound",
            ThreatDirection::Inbound => "inbound",
            ThreatDirection::Forwarded => "forwarded",
        }
    }

    fn title(&self) -> &'static str {
        match self {
            ThreatDirection::Outbound => "Outbound",
            ThreatDirection::Inbound => "Inbound",
            ThreatDirection::Forwarded => "Forwarded",
        }
    }
}

/// Accumulated per-indicator hit deltas since the last drained status poll:
/// `(kind, canonical value)` -> `(packets, bytes)`.
type IndicatorHitDeltas = HashMap<(&'static str, String), (u64, u64)>;

struct ThreatHitShared {
    index: Mutex<ThreatIndicatorIndex>,
    hits: Mutex<IndicatorHitDeltas>,
    events: Mutex<Vec<FirewallBlockedConnection>>,
    logged: Mutex<HashMap<String, Instant>>,
    next_event_id: AtomicU64,
}

fn queue_direction(queue_num: u16) -> ThreatDirection {
    match queue_num {
        THREAT_INPUT_QUEUE_NUM => ThreatDirection::Inbound,
        THREAT_FORWARD_QUEUE_NUM => ThreatDirection::Forwarded,
        _ => ThreatDirection::Outbound,
    }
}

fn record_threat_event(
    shared: &ThreatHitShared,
    direction: ThreatDirection,
    flow: &ThreatFlow,
    covering: &[(&'static str, String)],
) {
    let throttle_key = format!("{}|{}", flow.text(), direction.label());
    let now = Instant::now();
    {
        let Ok(mut logged) = shared.logged.lock() else {
            return;
        };
        logged.retain(|_, at| at.elapsed() < Duration::from_secs(EVENT_THROTTLE_KEEP_SECS));
        if logged
            .get(&throttle_key)
            .is_some_and(|at| at.elapsed() < Duration::from_secs(EVENT_THROTTLE_SECS))
        {
            return;
        }
        logged.insert(throttle_key, now);
    }
    let indicators = covering
        .iter()
        .take(4)
        .map(|(kind, value)| format!("{kind}:{value}"))
        .collect::<Vec<_>>()
        .join(", ");
    let extra = if covering.len() > 4 {
        format!(" (+{} more covering indicators)", covering.len() - 4)
    } else {
        String::new()
    };
    let (process_name, pid, process_path) = if matches!(direction, ThreatDirection::Outbound) {
        let identity = crate::firewall_prompt::process_identity(&crate::firewall_prompt::FlowKey {
            version: flow.version,
            protocol: flow.protocol,
            source: flow.source,
            destination: flow.destination,
            source_port: flow.source_port,
            destination_port: flow.destination_port,
        });
        (identity.name, identity.pid, identity.path)
    } else if matches!(direction, ThreatDirection::Inbound) {
        ("inbound network peer".into(), None, None)
    } else {
        ("forwarded packet".into(), None, None)
    };
    let event = FirewallBlockedConnection {
        id: format!(
            "threat-{}-{}",
            crate::state::now_unix_ms(),
            shared.next_event_id.fetch_add(1, Ordering::SeqCst)
        ),
        time_unix_ms: crate::state::now_unix_ms(),
        process_name,
        pid,
        process_path,
        source: flow.source.to_string(),
        source_port: (flow.source_port != 0).then_some(flow.source_port),
        destination: flow.destination.to_string(),
        destination_port: (flow.destination_port != 0).then_some(flow.destination_port),
        protocol: flow.protocol_name(),
        direction: direction.label().into(),
        rule_id: None,
        reason: format!(
            "{} connection blocked by threat indicator {}{}",
            direction.title(),
            indicators,
            extra
        ),
        decision_source:
            "kernel threat-set match attributed to the covering synchronized indicator(s) through the bounded NFQUEUE correlation queue; the kernel still drops queued packets when no listener is bound"
                .into(),
        decision_kind: "threat_indicator".into(),
        decision_subject: covering
            .iter()
            .map(|(kind, value)| format!("{kind}:{value}"))
            .collect::<Vec<_>>()
            .join(","),
        decision_rule_action: String::new(),
        decision_rule_group: String::new(),
        count: 1,
    };
    if let Ok(mut events) = shared.events.lock() {
        while events.len() >= MAX_BLOCKED_EVENTS {
            events.remove(0);
        }
        events.push(event);
    }
}

fn handle_threat_packet(
    message: nfq::Message,
    queue: &Arc<Mutex<Queue>>,
    shared: &Arc<ThreatHitShared>,
) {
    let direction = queue_direction(message.get_queue_num());
    let Some(flow) = parse_threat_flow(message.get_payload()) else {
        crate::firewall_prompt::verdict_message(queue, message, Verdict::Drop);
        return;
    };
    let (peer_ip, peer_port) = match direction {
        ThreatDirection::Outbound | ThreatDirection::Forwarded => {
            (flow.destination, flow.destination_port)
        }
        ThreatDirection::Inbound => (flow.source, flow.source_port),
    };
    let covering = shared
        .index
        .lock()
        .map(|index| index.covering(peer_ip, peer_port))
        .unwrap_or_default();
    if !covering.is_empty() {
        let now = crate::state::now_unix_ms();
        if let Ok(mut hits) = shared.hits.lock() {
            for (kind, value) in &covering {
                let entry = hits.entry((*kind, value.clone())).or_insert((0, 0));
                entry.0 = entry.0.saturating_add(1);
                entry.1 = now;
            }
        }
        record_threat_event(shared, direction, &flow, &covering);
    }
    crate::firewall_prompt::verdict_message(queue, message, Verdict::Drop);
}

pub struct ThreatHitEngine {
    shared: Arc<ThreatHitShared>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl ThreatHitEngine {
    pub fn start() -> Result<Self, String> {
        let mut queue = Queue::open().map_err(|e| format!("cannot open NFQUEUE: {e}"))?;
        for num in [
            THREAT_OUTPUT_QUEUE_NUM,
            THREAT_INPUT_QUEUE_NUM,
            THREAT_FORWARD_QUEUE_NUM,
        ] {
            queue
                .bind(num)
                .map_err(|e| format!("cannot bind NFQUEUE {num}: {e}"))?;
            let _ = queue.set_queue_max_len(num, QUEUE_MAX_LEN);
        }
        queue.set_nonblocking(true);
        let queue = Arc::new(Mutex::new(queue));
        let shared = Arc::new(ThreatHitShared {
            index: Mutex::new(ThreatIndicatorIndex::default()),
            hits: Mutex::new(HashMap::new()),
            events: Mutex::new(Vec::new()),
            logged: Mutex::new(HashMap::new()),
            next_event_id: AtomicU64::new(1),
        });
        let stop = Arc::new(AtomicBool::new(false));
        let worker = {
            let queue = Arc::clone(&queue);
            let shared = Arc::clone(&shared);
            let stop = Arc::clone(&stop);
            std::thread::Builder::new()
                .name("snm-threat-hits".into())
                .spawn(move || {
                    while !stop.load(Ordering::SeqCst) {
                        let received = match queue.lock() {
                            Ok(mut queue) => queue.recv(),
                            Err(_) => break,
                        };
                        match received {
                            Ok(message) => {
                                handle_threat_packet(message, &queue, &shared);
                            }
                            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                                std::thread::sleep(Duration::from_millis(5));
                            }
                            Err(e) => {
                                eprintln!("spacenetmond: threat NFQUEUE receive failed: {e}");
                                std::thread::sleep(Duration::from_millis(100));
                            }
                        }
                    }
                })
                .map_err(|e| format!("cannot start threat hit worker: {e}"))?
        };
        Ok(Self {
            shared,
            stop,
            worker: Some(worker),
        })
    }

    /// Swap the covering index for a freshly synchronized snapshot. Old
    /// accumulated hits are retained; the application maps only currently
    /// enabled rows and ignores stale indicator values.
    pub fn update_indicators(&self, threat: &ThreatFirewallConfig) {
        if let Ok(mut index) = self.shared.index.lock() {
            *index = ThreatIndicatorIndex::build(threat);
        }
    }

    /// Deltas since the previous drain, keyed by canonical indicator value.
    /// This is the only attribution path; it never serializes kernel tables
    /// or sets, regardless of the synchronized indicator count.
    pub fn drain_indicator_hits(&self) -> Vec<ThreatIndicatorHit> {
        self.shared
            .hits
            .lock()
            .map(|mut hits| {
                std::mem::take(&mut *hits)
                    .into_iter()
                    .map(
                        |((kind, value), (count, last_unix_ms))| ThreatIndicatorHit {
                            kind: kind.into(),
                            value,
                            count,
                            last_unix_ms,
                        },
                    )
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn drain_blocked_events(&self) -> Vec<FirewallBlockedConnection> {
        self.shared
            .events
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

impl Drop for ThreatHitEngine {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_attributes_exact_ip_ipport_and_all_covering_cidrs() {
        let threat = ThreatFirewallConfig {
            enabled: true,
            ips: vec!["192.0.2.10".into()],
            cidrs: vec![
                "192.0.2.0/24".into(),
                "192.0.0.0/16".into(),
                "10.0.0.0/8".into(),
            ],
            ipports: vec!["192.0.2.10:443".into()],
            ..Default::default()
        };
        let index = ThreatIndicatorIndex::build(&threat);
        let found = index.covering("192.0.2.10".parse().unwrap(), 443);
        assert_eq!(
            found,
            vec![
                ("ipport", "192.0.2.10:443".to_string()),
                ("ip", "192.0.2.10".to_string()),
                ("cidr", "192.0.2.0/24".to_string()),
                ("cidr", "192.0.0.0/16".to_string()),
            ]
        );
        // A different destination port only loses the ipport attribution.
        let found = index.covering("192.0.2.10".parse().unwrap(), 80);
        assert_eq!(found.len(), 3);
        assert!(found.iter().all(|(kind, _)| *kind != "ipport"));
        // Non-TCP/UDP packets have no port but still attribute addresses.
        let found = index.covering("192.0.2.10".parse().unwrap(), 0);
        assert_eq!(found.len(), 3);
        // Uncovered addresses report nothing.
        assert!(
            index
                .covering("203.0.113.1".parse().unwrap(), 443)
                .is_empty()
        );
    }

    #[test]
    fn index_reports_host_network_cidrs_in_synced_canonical_form() {
        let threat = ThreatFirewallConfig {
            enabled: true,
            cidrs: vec!["10.9.9.9/32".into(), "2001:db8::5/128".into()],
            ..Default::default()
        };
        let index = ThreatIndicatorIndex::build(&threat);
        let found = index.covering("10.9.9.9".parse().unwrap(), 0);
        assert_eq!(found, vec![("cidr", "10.9.9.9".to_string())]);
        let found = index.covering("2001:db8::5".parse().unwrap(), 0);
        assert_eq!(found, vec![("cidr", "2001:db8::5".to_string())]);
    }

    #[test]
    fn non_tcp_udp_packets_parse_with_zero_ports() {
        let mut packet = vec![0_u8; 20];
        packet[0] = 0x45;
        packet[9] = 1; // icmp
        packet[12..16].copy_from_slice(&[192, 0, 2, 1]);
        packet[16..20].copy_from_slice(&[198, 51, 100, 2]);
        let flow = parse_threat_flow(&packet).unwrap();
        assert_eq!(flow.protocol_name(), "ip-protocol-1");
        assert_eq!(flow.destination_port, 0);
        assert_eq!(flow.source_port, 0);
    }
}
