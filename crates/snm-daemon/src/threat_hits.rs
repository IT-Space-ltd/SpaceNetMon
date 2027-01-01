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

use crate::nfq_wait::{DescriptorWait, ShutdownPipe, wait_for_queue};
use crate::state::ErrorContextExt;
use nfq::{Queue, Verdict};
use snm_core::{
    FirewallBlockedConnection, ThreatFirewallConfig, ThreatIndicatorHit, ThreatIndicatorIndex,
    cache::LruCache,
};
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
const MAX_THREAT_LOG_KEYS: usize = 4096;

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
    logged: Mutex<LruCache<String, Instant>>,
    next_event_id: AtomicU64,
}

fn queue_direction(queue_num: u16) -> ThreatDirection {
    match queue_num {
        THREAT_INPUT_QUEUE_NUM => ThreatDirection::Inbound,
        THREAT_FORWARD_QUEUE_NUM => ThreatDirection::Forwarded,
        _ => ThreatDirection::Outbound,
    }
}

fn threat_log_insert(logged: &mut LruCache<String, Instant>, key: String, now: Instant) -> bool {
    logged.retain(|_, at| at.elapsed() < Duration::from_secs(EVENT_THROTTLE_KEEP_SECS));
    if logged
        .get(&key)
        .is_some_and(|at| at.elapsed() < Duration::from_secs(EVENT_THROTTLE_SECS))
    {
        return false;
    }
    logged.insert(key, now);
    true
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
        if !threat_log_insert(&mut logged, throttle_key, now) {
            return;
        }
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
    shutdown_pipe: ShutdownPipe,
    worker: Option<JoinHandle<()>>,
}

impl ThreatHitEngine {
    pub fn start() -> Result<Self, String> {
        let mut queue = Queue::open().err_context("cannot open NFQUEUE")?;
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
            logged: Mutex::new(LruCache::new(MAX_THREAT_LOG_KEYS)),
            next_event_id: AtomicU64::new(1),
        });
        let stop = Arc::new(AtomicBool::new(false));
        let shutdown_pipe =
            ShutdownPipe::new().err_context("cannot create threat-hit shutdown pipe")?;
        let shutdown_fd = shutdown_pipe.wait_fd();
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
                                match wait_for_queue(&queue, shutdown_fd, None) {
                                    Ok(DescriptorWait::Ready) | Ok(DescriptorWait::Timeout) => {}
                                    Ok(DescriptorWait::Shutdown) => break,
                                    Err(error) => {
                                        eprintln!(
                                            "spacenetmond: threat NFQUEUE wait failed: {error}"
                                        );
                                        break;
                                    }
                                }
                            }
                            Err(e) => {
                                eprintln!("spacenetmond: threat NFQUEUE receive failed: {e}");
                                match wait_for_queue(
                                    &queue,
                                    shutdown_fd,
                                    Some(Duration::from_millis(100)),
                                ) {
                                    Ok(DescriptorWait::Shutdown) => break,
                                    Ok(DescriptorWait::Ready | DescriptorWait::Timeout) => {}
                                    Err(error) => {
                                        eprintln!(
                                            "spacenetmond: threat NFQUEUE wait failed: {error}"
                                        );
                                        break;
                                    }
                                }
                            }
                        }
                    }
                })
                .err_context("cannot start threat hit worker")?
        };
        Ok(Self {
            shared,
            stop,
            shutdown_pipe,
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
        self.shutdown_pipe.signal();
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
    fn threat_event_log_cache_has_incremental_cap() {
        let now = Instant::now();
        let mut logged = LruCache::new(MAX_THREAT_LOG_KEYS);
        for index in 0..MAX_THREAT_LOG_KEYS + 2 {
            assert!(threat_log_insert(&mut logged, format!("flow-{index}"), now));
        }
        assert_eq!(logged.len(), MAX_THREAT_LOG_KEYS);
        assert!(logged.peek("flow-0").is_none());
        assert!(logged.peek("flow-1").is_none());
        assert!(
            logged
                .peek(&format!("flow-{}", MAX_THREAT_LOG_KEYS + 1))
                .is_some()
        );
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

    fn test_flow(destination_port: u16) -> ThreatFlow {
        ThreatFlow {
            version: 4,
            protocol: 6,
            source: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            destination: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
            source_port: 41000,
            destination_port,
        }
    }

    fn test_shared() -> ThreatHitShared {
        ThreatHitShared {
            index: Mutex::new(ThreatIndicatorIndex::build(&ThreatFirewallConfig::default())),
            hits: Mutex::new(HashMap::new()),
            events: Mutex::new(Vec::new()),
            logged: Mutex::new(LruCache::new(MAX_THREAT_LOG_KEYS)),
            next_event_id: AtomicU64::new(1),
        }
    }

    #[test]
    fn threat_directions_queue_mapping_and_text_are_explicit() {
        let flow = test_flow(443);
        assert_eq!(flow.text(), "ip4:6:192.0.2.1:41000->198.51.100.2:443");
        assert_eq!(flow.protocol_name(), "tcp");
        assert_eq!(ThreatDirection::Outbound.label(), "outbound");
        assert_eq!(ThreatDirection::Inbound.label(), "inbound");
        assert_eq!(ThreatDirection::Forwarded.label(), "forwarded");
        assert_eq!(ThreatDirection::Outbound.title(), "Outbound");
        assert_eq!(ThreatDirection::Inbound.title(), "Inbound");
        assert_eq!(ThreatDirection::Forwarded.title(), "Forwarded");
        assert_eq!(
            queue_direction(THREAT_INPUT_QUEUE_NUM),
            ThreatDirection::Inbound
        );
        assert_eq!(
            queue_direction(THREAT_FORWARD_QUEUE_NUM),
            ThreatDirection::Forwarded
        );
        assert_eq!(
            queue_direction(THREAT_OUTPUT_QUEUE_NUM),
            ThreatDirection::Outbound
        );
        assert_eq!(queue_direction(999), ThreatDirection::Outbound);
    }

    #[test]
    fn threat_events_are_attributed_throttled_bounded_and_direction_aware() {
        let shared = test_shared();
        let flow = test_flow(443);
        let covering = vec![
            ("ipport", "198.51.100.2:443".to_string()),
            ("ip", "198.51.100.2".to_string()),
            ("cidr", "198.51.100.0/24".to_string()),
            ("cidr", "198.51.0.0/16".to_string()),
            ("cidr", "198.0.0.0/8".to_string()),
        ];
        record_threat_event(&shared, ThreatDirection::Outbound, &flow, &covering);
        record_threat_event(&shared, ThreatDirection::Outbound, &flow, &covering);
        let events = shared.events.lock().unwrap();
        assert_eq!(events.len(), 1, "same flow/direction must be throttled");
        assert_eq!(events[0].direction, "outbound");
        assert_eq!(events[0].process_name, "unknown process");
        assert!(events[0].reason.contains("(+1 more covering indicators)"));
        assert!(events[0].decision_source.contains("bounded NFQUEUE"));
        assert_eq!(events[0].decision_kind, "threat_indicator");
        drop(events);

        record_threat_event(&shared, ThreatDirection::Inbound, &flow, &covering[..1]);
        record_threat_event(&shared, ThreatDirection::Forwarded, &flow, &covering[..1]);
        let events = shared.events.lock().unwrap();
        assert_eq!(events.len(), 3);
        assert_eq!(events[1].process_name, "inbound network peer");
        assert_eq!(events[2].process_name, "forwarded packet");
        assert_eq!(events[2].direction, "forwarded");
        drop(events);

        for port in 20_000..20_205 {
            let flow = test_flow(port);
            record_threat_event(&shared, ThreatDirection::Forwarded, &flow, &covering[..1]);
        }
        assert_eq!(shared.events.lock().unwrap().len(), MAX_BLOCKED_EVENTS);
    }

    #[test]
    fn threat_hit_engine_state_methods_swap_index_and_drain_once() {
        let shared = Arc::new(test_shared());
        let mut engine = ThreatHitEngine {
            shared: Arc::clone(&shared),
            stop: Arc::new(AtomicBool::new(false)),
            shutdown_pipe: ShutdownPipe::new().unwrap(),
            worker: None,
        };
        let threat = ThreatFirewallConfig {
            enabled: true,
            ips: vec!["198.51.100.2".into()],
            ..Default::default()
        };
        engine.update_indicators(&threat);
        assert_eq!(
            shared
                .index
                .lock()
                .unwrap()
                .covering("198.51.100.2".parse().unwrap(), 0),
            vec![("ip", "198.51.100.2".to_string())]
        );
        shared
            .hits
            .lock()
            .unwrap()
            .insert(("ip", "198.51.100.2".into()), (3, 1234));
        let hits = engine.drain_indicator_hits();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].kind, "ip");
        assert_eq!(hits[0].value, "198.51.100.2");
        assert_eq!(hits[0].count, 3);
        assert_eq!(hits[0].last_unix_ms, 1234);
        assert!(engine.drain_indicator_hits().is_empty());

        record_threat_event(
            &shared,
            ThreatDirection::Inbound,
            &test_flow(443),
            &[("ip", "198.51.100.2".into())],
        );
        let events = engine.drain_blocked_events();
        assert_eq!(events.len(), 1);
        assert!(engine.drain_blocked_events().is_empty());
        engine.shutdown();
        assert!(engine.stop.load(Ordering::SeqCst));
    }

    #[test]
    fn threat_log_insert_throttles_recent_and_discards_stale_keys() {
        let now = Instant::now();
        let mut logged = LruCache::new(8);
        assert!(threat_log_insert(&mut logged, "fresh".into(), now));
        assert!(!threat_log_insert(&mut logged, "fresh".into(), now));
        logged.insert(
            "old-minute".into(),
            now - Duration::from_secs(EVENT_THROTTLE_SECS + 1),
        );
        assert!(threat_log_insert(&mut logged, "old-minute".into(), now));
        logged.insert(
            "stale".into(),
            now - Duration::from_secs(EVENT_THROTTLE_KEEP_SECS + 1),
        );
        assert!(threat_log_insert(&mut logged, "another".into(), now));
        assert!(logged.peek("stale").is_none());
    }
}
