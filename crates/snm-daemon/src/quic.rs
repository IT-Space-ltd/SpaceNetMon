//! Linux scoped QUIC/HTTP3 first-flight classification.
//!
//! nftables diverts only the *long-header* packets of UDP/443 flows (the
//! client's Initial flight) into a bounded NFQUEUE. This worker decrypts the
//! QUIC Initial with the public-by-design RFC 9001 initial keys derived from
//! the packet's own destination connection ID, reassembles the ClientHello
//! CRYPTO stream (modern hybrid post-quantum hellos routinely span several
//! Initial packets), extracts the SNI, and then decides per flow:
//!
//! - SNI covered by an Inspect/Block TLS scope entry or blocked by adblock /
//!   threat rules -> the flow is dropped so the client falls back to the
//!   intercepted TCP path.
//! - SNI never-intercepted, pass-through scoped, or outside every scope entry
//!   -> the flow is accepted and HTTP/3 keeps working.
//! - Undecryptable, unsupported-version, malformed, or incomplete-hello
//!   Initials -> dropped fail-safe, matching the previous broad blocking for
//!   exactly those packets; non-long-header UDP/443 packets are never queued
//!   at all, so established flows and non-QUIC UDP/443 traffic pass.
//!
//! Queued packets whose flow is undecided are held for a short bounded time
//! so a split ClientHello can finish arriving before the verdict. QUIC
//! application data is never decrypted and no HTTP/3 proxying is attempted;
//! the classification is a domain-scoped gate only.

#![cfg(target_os = "linux")]

use crate::nfq_wait::{DescriptorWait, ShutdownPipe, wait_for_queue};
use crate::state::ErrorContextExt;
use crate::tls_proxy::TlsProxyStats;
use nfq::{Queue, Verdict};
use snm_core::cache::LruCache;
use snm_core::{TlsApplicationIdentity, TlsInspectionConfig};
use snm_dns::resolver::FilterRuntime;
use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub const QUIC_QUEUE_NUM: u16 = 104;
/// Maximum packets held while one flow's ClientHello is incomplete.
const MAX_HELD_PACKETS: usize = 16;
/// Maximum flows waiting for ClientHello completion at once.
const MAX_PENDING_FLOWS: usize = 512;
/// Time a flow may stay undecided before its held packets are dropped.
const PENDING_TIMEOUT: Duration = Duration::from_millis(300);
/// Maximum buffered CRYPTO bytes used to reassemble one ClientHello.
const MAX_CRYPTO_BYTES: usize = 64 * 1024;
/// Time a flow verdict is remembered for retransmissions/new packets.
const DECISION_TTL: Duration = Duration::from_secs(300);
const MAX_DECIDED_FLOWS: usize = 8192;
const QUEUE_MAX_LEN: u32 = 1024;
const LOCAL_OUT_HOOK: u8 = 3;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
struct QuicFlowKey {
    source: IpAddr,
    destination: IpAddr,
    source_port: u16,
    destination_port: u16,
}

/// A UDP datagram carved out of an IPv4/IPv6 packet.
struct UdpDatagram<'a> {
    flow: QuicFlowKey,
    payload: &'a [u8],
}

fn parse_udp_datagram(packet: &[u8]) -> Option<UdpDatagram<'_>> {
    match packet.first().copied()? >> 4 {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let ihl = usize::from(packet[0] & 0x0f) * 4;
            if ihl < 20 || packet.len() < ihl + 8 {
                return None;
            }
            if packet[9] != 17 {
                return None;
            }
            // Non-first fragments carry no UDP header and are never queued by
            // the kernel filter; a first-fragment datagram cannot complete a
            // ClientHello anyway, so fragment packets are unclassifiable.
            let fragment = u16::from_be_bytes([packet[6], packet[7]]);
            if fragment & 0x3fff != 0 {
                return None;
            }
            let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            let end = total.min(packet.len());
            if end < ihl + 8 {
                return None;
            }
            let sport = u16::from_be_bytes([packet[ihl], packet[ihl + 1]]);
            let dport = u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]);
            let udp_len = usize::from(u16::from_be_bytes([packet[ihl + 4], packet[ihl + 5]]));
            let payload_end = end.min(ihl + udp_len.max(8));
            Some(UdpDatagram {
                flow: QuicFlowKey {
                    source: Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]).into(),
                    destination: Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19])
                        .into(),
                    source_port: sport,
                    destination_port: dport,
                },
                payload: &packet[ihl + 8..payload_end],
            })
        }
        6 => {
            if packet.len() < 48 {
                return None;
            }
            let mut next = packet[6];
            let mut offset = 40usize;
            // Walk IPv6 extension headers until the UDP header or an
            // unsupported header stops classification fail-safely.
            for _ in 0..8 {
                match next {
                    0 | 43 | 60 => {
                        // Hop-by-hop, routing, destination options: (len+1)*8.
                        if packet.len() < offset + 2 {
                            return None;
                        }
                        let len = (usize::from(packet[offset + 1]) + 1) * 8;
                        next = packet[offset];
                        offset += len;
                    }
                    51 => {
                        // AH: (len+2)*4.
                        if packet.len() < offset + 2 {
                            return None;
                        }
                        let len = (usize::from(packet[offset + 1]) + 2) * 4;
                        next = packet[offset];
                        offset += len;
                    }
                    44 => {
                        // Fragment header: only first fragments carry UDP.
                        if packet.len() < offset + 8 {
                            return None;
                        }
                        let frag = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
                        if frag & 0xfff8 != 0 {
                            return None;
                        }
                        next = packet[offset];
                        offset += 8;
                    }
                    17 => break,
                    _ => return None,
                }
            }
            if next != 17 || packet.len() < offset + 8 {
                return None;
            }
            let sport = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
            let dport = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
            let udp_len = usize::from(u16::from_be_bytes([packet[offset + 4], packet[offset + 5]]));
            let payload_end = packet.len().min(offset + udp_len.max(8));
            let mut source = [0u8; 16];
            source.copy_from_slice(&packet[8..24]);
            let mut destination = [0u8; 16];
            destination.copy_from_slice(&packet[24..40]);
            Some(UdpDatagram {
                flow: QuicFlowKey {
                    source: Ipv6Addr::from(source).into(),
                    destination: Ipv6Addr::from(destination).into(),
                    source_port: sport,
                    destination_port: dport,
                },
                payload: &packet[offset + 8..payload_end],
            })
        }
        _ => None,
    }
}

fn quic_version(raw: u32) -> Option<rustls::quic::Version> {
    match raw {
        0x0000_0001 => Some(rustls::quic::Version::V1),
        0x6b33_43cf => Some(rustls::quic::Version::V2),
        _ => None,
    }
}

fn quic_suite() -> Option<rustls::quic::Suite> {
    rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()?
        .quic_suite()
}

fn quic_varint(buf: &[u8], pos: usize) -> Option<(u64, usize)> {
    let first = *buf.get(pos)?;
    let len = 1usize << (first >> 6);
    if buf.len() < pos + len {
        return None;
    }
    let mut value = u64::from(first & 0x3f);
    for byte in &buf[pos + 1..pos + len] {
        value = (value << 8) | u64::from(*byte);
    }
    Some((value, len))
}

/// The destination connection ID and packet boundaries of one long-header
/// packet inside a UDP datagram.
struct LongPacket<'a> {
    dcid: Vec<u8>,
    /// The packet's own bytes (header + protected payload) within `payload`.
    bytes: &'a [u8],
    is_initial: bool,
    /// Offset of the packet number field (start of the length-covered part).
    pn_offset: usize,
}

/// Split a UDP datagram into its coalesced long-header packets. Parsing stops
/// at a short-header packet (which belongs to an established flow) or a
/// malformed tail. `None` means the very first bytes are not a usable QUIC
/// long-header packet.
fn split_long_packets(payload: &[u8]) -> Option<Vec<LongPacket<'_>>> {
    let mut packets = Vec::new();
    let mut pos = 0usize;
    while pos < payload.len() {
        let packet = &payload[pos..];
        let first = *packet.first()?;
        if first & 0xc0 != 0xc0 {
            // Short-header or fixed-bit-clear tail: belongs to an established
            // flow and cannot carry a ClientHello.
            break;
        }
        if packet.len() < 6 {
            break;
        }
        let version_raw = u32::from_be_bytes([packet[1], packet[2], packet[3], packet[4]]);
        let Some(version) = quic_version(version_raw) else {
            break;
        };
        let is_initial = match version {
            rustls::quic::Version::V1 => first & 0x30 == 0x00,
            rustls::quic::Version::V2 => first & 0x30 == 0x10,
            _ => false,
        };
        // Retry packets have no length field and consume the rest of the
        // datagram; they also never come from clients.
        let is_retry = match version {
            rustls::quic::Version::V1 => first & 0x30 == 0x30,
            rustls::quic::Version::V2 => first & 0x30 == 0x00,
            _ => false,
        };
        if is_retry {
            break;
        }
        let mut cursor = 5usize;
        let dcid_len = usize::from(*packet.get(cursor)?);
        cursor += 1;
        if dcid_len > 20 || packet.len() < cursor + dcid_len + 1 {
            break;
        }
        let dcid = packet[cursor..cursor + dcid_len].to_vec();
        cursor += dcid_len;
        let scid_len = usize::from(*packet.get(cursor)?);
        cursor += 1;
        if scid_len > 20 || packet.len() < cursor + scid_len + 1 {
            break;
        }
        cursor += scid_len;
        if is_initial {
            let (token_len, used) = quic_varint(packet, cursor)?;
            cursor += used;
            let token_len = usize::try_from(token_len).ok()?;
            if packet.len() < cursor + token_len {
                break;
            }
            cursor += token_len;
        }
        let (length, used) = quic_varint(packet, cursor)?;
        cursor += used;
        let length = usize::try_from(length).ok()?;
        if length < 5 || packet.len() < cursor + length {
            break;
        }
        packets.push(LongPacket {
            dcid,
            bytes: &packet[..cursor + length],
            is_initial,
            pn_offset: cursor,
        });
        pos += cursor + length;
    }
    if packets.is_empty() {
        None
    } else {
        Some(packets)
    }
}

/// Decrypt one QUIC Initial packet and return its connection ID plus the
/// CRYPTO stream chunks it carries.
fn decrypt_initial(
    packet: &LongPacket<'_>,
    version: rustls::quic::Version,
    suite: &rustls::quic::Suite,
) -> Result<Vec<(u64, Vec<u8>)>, ()> {
    let pn_offset = packet.pn_offset;
    let mut bytes = packet.bytes.to_vec();
    // The header protection sample starts pn_offset + 4 bytes into the packet.
    if bytes.len() < pn_offset + 4 + 16 {
        return Err(());
    }
    let mut first_byte = bytes[0];
    let mut pn_bytes = [0u8; 4];
    pn_bytes.copy_from_slice(&bytes[pn_offset..pn_offset + 4]);
    let sample = bytes[pn_offset + 4..pn_offset + 4 + 16].to_vec();
    let keys = suite.keys(&packet.dcid, rustls::Side::Client, version);
    keys.local
        .header
        .decrypt_in_place(&sample, &mut first_byte, &mut pn_bytes)
        .map_err(|_| ())?;
    let pn_len = usize::from(first_byte & 0x03) + 1;
    let mut packet_number = 0u64;
    for byte in &pn_bytes[..pn_len] {
        packet_number = (packet_number << 8) | u64::from(*byte);
    }
    bytes[0] = first_byte;
    bytes[pn_offset..pn_offset + pn_len].copy_from_slice(&pn_bytes[..pn_len]);
    let (header_aad, ciphertext) = bytes.split_at_mut(pn_offset + pn_len);
    let plaintext = keys
        .local
        .packet
        .decrypt_in_place(packet_number, header_aad, ciphertext)
        .map_err(|_| ())?;
    extract_crypto_frames(plaintext)
}

/// Walk a decrypted Initial payload and collect CRYPTO frame chunks. Any
/// unparseable frame layout makes the packet unclassifiable.
fn extract_crypto_frames(mut payload: &[u8]) -> Result<Vec<(u64, Vec<u8>)>, ()> {
    let mut chunks = Vec::new();
    while let Some((&frame_type, rest)) = payload.split_first() {
        payload = rest;
        match frame_type {
            0x00 | 0x01 => {} // PADDING, PING
            0x02 | 0x03 => {
                // ACK: largest acked, delay, range count, first range, then
                // (gap, range length) pairs; frame type 0x03 adds ECN counts.
                let (_largest, used) = quic_varint(payload, 0).ok_or(())?;
                payload = &payload[used..];
                let (_delay, used) = quic_varint(payload, 0).ok_or(())?;
                payload = &payload[used..];
                let (range_count, used) = quic_varint(payload, 0).ok_or(())?;
                payload = &payload[used..];
                if range_count > 1024 {
                    return Err(());
                }
                let (_first_range, used) = quic_varint(payload, 0).ok_or(())?;
                payload = &payload[used..];
                for _ in 0..range_count {
                    let (_gap, used) = quic_varint(payload, 0).ok_or(())?;
                    payload = &payload[used..];
                    let (_range, used) = quic_varint(payload, 0).ok_or(())?;
                    payload = &payload[used..];
                }
                if frame_type == 0x03 {
                    for _ in 0..3 {
                        let (_ecn, used) = quic_varint(payload, 0).ok_or(())?;
                        payload = &payload[used..];
                    }
                }
            }
            0x06 => {
                // CRYPTO: offset, length, data.
                let (offset, used) = quic_varint(payload, 0).ok_or(())?;
                payload = &payload[used..];
                let (length, used) = quic_varint(payload, 0).ok_or(())?;
                payload = &payload[used..];
                let length = usize::try_from(length).map_err(|_| ())?;
                if payload.len() < length {
                    return Err(());
                }
                chunks.push((offset, payload[..length].to_vec()));
                payload = &payload[length..];
            }
            0x1c | 0x1d => break, // CONNECTION_CLOSE: rest belongs to it
            _ => return Err(()),
        }
    }
    Ok(chunks)
}

/// Reassembly of the ClientHello CRYPTO stream across several Initials.
#[derive(Default)]
struct CryptoReassembly {
    fragments: Vec<(u64, Vec<u8>)>,
    total_bytes: usize,
}

impl CryptoReassembly {
    fn insert(&mut self, offset: u64, data: Vec<u8>) -> bool {
        self.total_bytes = self.total_bytes.saturating_add(data.len());
        self.fragments.push((offset, data));
        self.total_bytes <= MAX_CRYPTO_BYTES && self.fragments.len() <= 512
    }

    /// The gapless prefix of received CRYPTO stream bytes.
    fn contiguous_prefix(&self) -> Vec<u8> {
        let mut fragments = self.fragments.iter().collect::<Vec<_>>();
        fragments.sort_by_key(|(offset, _)| *offset);
        let mut out = Vec::new();
        let mut end = 0u64;
        for (offset, data) in fragments {
            if *offset > end {
                break;
            }
            let skip = (end - offset) as usize;
            if skip < data.len() {
                out.extend_from_slice(&data[skip..]);
                end += (data.len() - skip) as u64;
            }
        }
        out
    }
}

#[derive(Debug)]
enum HelloParse {
    Incomplete,
    /// ClientHello finished; carries the SNI host when present.
    Complete(Option<String>),
    Invalid,
}

fn parse_quic_client_hello(stream: &[u8]) -> HelloParse {
    if stream.len() < 4 {
        return HelloParse::Incomplete;
    }
    // The first handshake message in the Initial flight must be ClientHello.
    if stream[0] != 0x01 {
        return HelloParse::Invalid;
    }
    let body_len =
        (usize::from(stream[1]) << 16) | (usize::from(stream[2]) << 8) | usize::from(stream[3]);
    let total = 4 + body_len;
    if total > MAX_CRYPTO_BYTES {
        return HelloParse::Invalid;
    }
    if stream.len() < total {
        return HelloParse::Incomplete;
    }
    HelloParse::Complete(crate::tls_proxy::tls_client_hello_body_sni(
        &stream[4..total],
    ))
}

struct PendingFlow {
    dcid: Vec<u8>,
    crypto: CryptoReassembly,
    held: Vec<nfq::Message>,
    deadline: Instant,
}

struct DecidedFlow {
    allow: bool,
    decided_at: Instant,
}

struct ClassifierState {
    pending: HashMap<QuicFlowKey, PendingFlow>,
    decided: LruCache<QuicFlowKey, DecidedFlow>,
}

/// The outcome of classifying one datagram against flow state.
enum DatagramClass {
    /// At least one Initial packet was decrypted and its CRYPTO data was fed
    /// into the flow reassembly buffer.
    Initial,
    /// Long-header traffic that cannot carry a ClientHello (0-RTT, Handshake)
    /// — it belongs to the same flight and must share the flow verdict.
    LongHeaderOther,
    /// Not QUIC long-header traffic.
    Foreign,
    /// QUIC Initial traffic that cannot be classified: unsupported version,
    /// undecryptable, malformed, or oversized.
    Undecidable,
}

/// Parse and decrypt all Initial packets inside a datagram, pushing CRYPTO
/// chunks into the flow's pending reassembly buffer. A changed DCID starts a
/// fresh connection attempt on the same tuple; the stale attempt's held
/// packets are dropped because they belong to a dead connection.
fn classify_datagram(
    payload: &[u8],
    state: &mut ClassifierState,
    queue: &Mutex<Queue>,
    stats: &TlsProxyStats,
    flow: QuicFlowKey,
    suite: &rustls::quic::Suite,
) -> DatagramClass {
    let Some(&first) = payload.first() else {
        return DatagramClass::Foreign;
    };
    if first & 0x80 == 0 {
        return DatagramClass::Foreign;
    }
    let Some(packets) = split_long_packets(payload) else {
        return DatagramClass::Undecidable;
    };
    let mut saw_initial = false;
    for packet in &packets {
        if !packet.is_initial {
            if !saw_initial {
                return DatagramClass::LongHeaderOther;
            }
            continue;
        }
        saw_initial = true;
        let version_raw = u32::from_be_bytes([
            packet.bytes[1],
            packet.bytes[2],
            packet.bytes[3],
            packet.bytes[4],
        ]);
        let Some(version) = quic_version(version_raw) else {
            return DatagramClass::Undecidable;
        };
        let Ok(crypto_chunks) = decrypt_initial(packet, version, suite) else {
            return DatagramClass::Undecidable;
        };
        if state
            .pending
            .get(&flow)
            .is_some_and(|pending| pending.dcid != packet.dcid)
            && let Some(stale) = state.pending.remove(&flow)
        {
            drop_held(queue, stats, stale.held);
        }
        let pending = match state.pending.get_mut(&flow) {
            Some(pending) => pending,
            None => {
                if state.pending.len() >= MAX_PENDING_FLOWS {
                    return DatagramClass::Undecidable;
                }
                state.pending.entry(flow).or_insert_with(|| PendingFlow {
                    dcid: packet.dcid.clone(),
                    crypto: CryptoReassembly::default(),
                    held: Vec::new(),
                    deadline: Instant::now() + PENDING_TIMEOUT,
                })
            }
        };
        for (offset, data) in crypto_chunks {
            if !pending.crypto.insert(offset, data) {
                return DatagramClass::Undecidable;
            }
        }
        // Stop walking once the ClientHello completed: anything coalesced
        // after it cannot change the decision and stays in the datagram.
        if matches!(
            parse_quic_client_hello(&pending.crypto.contiguous_prefix()),
            HelloParse::Complete(_) | HelloParse::Invalid
        ) {
            break;
        }
    }
    if saw_initial {
        DatagramClass::Initial
    } else {
        DatagramClass::Foreign
    }
}

fn verdict(queue: &Mutex<Queue>, mut message: nfq::Message, verdict: Verdict) {
    message.set_verdict(verdict);
    if let Ok(mut queue) = queue.lock()
        && let Err(e) = queue.verdict(message)
    {
        eprintln!("spacenetmond: QUIC NFQUEUE verdict failed: {e}");
    }
}

fn drop_held(queue: &Mutex<Queue>, stats: &TlsProxyStats, held: Vec<nfq::Message>) {
    stats
        .quic_packets_dropped
        .fetch_add(held.len() as u64, Ordering::Relaxed);
    for message in held {
        verdict(queue, message, Verdict::Drop);
    }
}

impl ClassifierState {
    fn remember(&mut self, flow: QuicFlowKey, allow: bool) {
        if self.decided.len() >= MAX_DECIDED_FLOWS {
            self.sweep_stale();
        }
        self.decided.insert(
            flow,
            DecidedFlow {
                allow,
                decided_at: Instant::now(),
            },
        );
    }

    fn sweep_stale(&mut self) {
        self.decided
            .retain(|_, decided| decided.decided_at.elapsed() < DECISION_TTL);
    }

    fn next_pending_wait(&self) -> Option<Duration> {
        let now = Instant::now();
        self.pending
            .values()
            .map(|pending| pending.deadline.saturating_duration_since(now))
            .min()
    }

    fn sweep(&mut self, queue: &Mutex<Queue>, stats: &TlsProxyStats) {
        let now = Instant::now();
        let expired = self
            .pending
            .iter()
            .filter(|(_, pending)| pending.deadline <= now)
            .map(|(flow, _)| *flow)
            .collect::<Vec<_>>();
        for flow in expired {
            if let Some(pending) = self.pending.remove(&flow) {
                drop_held(queue, stats, pending.held);
                // Remember the fail-safe drop so retransmitted Initials are
                // rejected immediately instead of starting another hold cycle.
                self.remember(flow, false);
            }
        }
        if self.decided.len() > MAX_DECIDED_FLOWS {
            self.sweep_stale();
        }
    }
}

/// The per-flow decision after a datagram was classified.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FlowVerdict {
    /// ClientHello SNI is out-of-scope or pass-through: accept the flow.
    Allow,
    /// ClientHello SNI is Inspect/Block scoped or adblock/threat blocked.
    Block,
    /// No verified SNI could be extracted: fail-safe drop.
    FailSafe,
}

/// Apply the flow verdict to all held packets plus the current message and
/// remember it for later packets of the same connection attempt.
fn resolve_pending(
    state: &mut ClassifierState,
    queue: &Mutex<Queue>,
    stats: &TlsProxyStats,
    flow: QuicFlowKey,
    message: nfq::Message,
    decision: FlowVerdict,
) {
    match decision {
        FlowVerdict::Allow => {
            stats.quic_flows_allowed.fetch_add(1, Ordering::Relaxed);
        }
        FlowVerdict::Block => {
            stats.quic_flows_blocked.fetch_add(1, Ordering::Relaxed);
        }
        FlowVerdict::FailSafe => {}
    }
    let verdict_kind = if decision == FlowVerdict::Allow {
        Verdict::Accept
    } else {
        Verdict::Drop
    };
    if let Some(pending) = state.pending.remove(&flow) {
        if decision == FlowVerdict::Allow {
            for held in pending.held {
                verdict(queue, held, verdict_kind);
            }
        } else {
            drop_held(queue, stats, pending.held);
        }
    }
    if decision != FlowVerdict::Allow {
        stats.quic_packets_dropped.fetch_add(1, Ordering::Relaxed);
    }
    verdict(queue, message, verdict_kind);
    state.remember(flow, decision == FlowVerdict::Allow);
}

/// Decide the flow verdict from the ClientHello SNI. SNI is attacker-
/// controlled metadata: it is only used to pick the same policy the TCP proxy
/// would apply, never as positive firewall evidence.
fn sni_verdict(
    config: &TlsInspectionConfig,
    filter_runtime: &FilterRuntime,
    sni: &str,
    application: Option<&TlsApplicationIdentity>,
    dport: u16,
) -> bool {
    let host = snm_core::normalize_tls_domain(sni);
    if config
        .effective_never_intercept()
        .iter()
        .any(|domain| snm_core::tls_domain_matches(domain, &host))
    {
        return true;
    }
    if crate::tls_proxy::adblock_block_reason(filter_runtime, &host).is_some() {
        return false;
    }
    !matches!(
        snm_core::tls_scope_action(config, &host, dport, application),
        snm_core::TlsInspectionAction::Inspect | snm_core::TlsInspectionAction::Block
    )
}

/// Identify the local process that owns the outbound UDP socket, for
/// application-scope matching. Forwarded flows cannot be attributed and keep
/// `None`, exactly like forwarded TCP inspection.
fn local_udp_application_identity(
    flow: &QuicFlowKey,
    config: &TlsInspectionConfig,
) -> Option<TlsApplicationIdentity> {
    let (collect_script, collect_hashes) =
        crate::tls_proxy::application_identity_requirements(config);
    use netstat2::{AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo};
    let families = match flow.source {
        IpAddr::V4(_) => AddressFamilyFlags::IPV4,
        IpAddr::V6(_) => AddressFamilyFlags::IPV6,
    };
    let sockets = netstat2::get_sockets_info(families, ProtocolFlags::UDP).ok()?;
    // The ephemeral local port is the strong short-lived correlation; prefer
    // entries whose local address matches as well.
    let socket = sockets
        .iter()
        .find(|socket| {
            let ProtocolSocketInfo::Udp(udp) = &socket.protocol_socket_info else {
                return false;
            };
            udp.local_port == flow.source_port
                && (udp.local_addr == flow.source || udp.local_addr.is_unspecified())
        })
        .or_else(|| {
            sockets.iter().find(|socket| {
                let ProtocolSocketInfo::Udp(udp) = &socket.protocol_socket_info else {
                    return false;
                };
                udp.local_port == flow.source_port
            })
        })?;
    let pid = socket.associated_pids.first().copied()?;
    let executable_path = std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|path| path.to_string_lossy().into_owned())
        .map(|path| path.strip_suffix(" (deleted)").unwrap_or(&path).to_string())?;
    let script_path = collect_script
        .then(|| crate::firewall_prompt::command_interpreter_script(pid, &executable_path))
        .flatten();
    let executable_sha256 = collect_hashes
        .then(|| crate::firewall_prompt::sha256_file(&format!("/proc/{pid}/exe")))
        .flatten();
    let script_sha256 = collect_hashes
        .then(|| {
            script_path
                .as_deref()
                .and_then(crate::firewall_prompt::sha256_file)
        })
        .flatten();
    Some(TlsApplicationIdentity {
        executable_path,
        script_path,
        executable_sha256,
        script_sha256,
    })
}

fn needs_application_identity(config: &TlsInspectionConfig) -> bool {
    config
        .scope
        .iter()
        .any(|entry| entry.enabled && entry.kind == snm_core::TlsInspectionScopeKind::Application)
}

fn handle_message(
    message: nfq::Message,
    queue: &Mutex<Queue>,
    state: &mut ClassifierState,
    config: &TlsInspectionConfig,
    filter_runtime: &FilterRuntime,
    stats: &TlsProxyStats,
    suite: Option<&rustls::quic::Suite>,
) {
    stats.quic_packets_queued.fetch_add(1, Ordering::Relaxed);
    let local_output = message.get_hook() == LOCAL_OUT_HOOK;
    let Some(datagram) = parse_udp_datagram(message.get_payload()) else {
        // The kernel filter already matched a UDP/443 long-header packet, so
        // a parse failure here is unclassifiable traffic: fail safe.
        stats.quic_packets_dropped.fetch_add(1, Ordering::Relaxed);
        verdict(queue, message, Verdict::Drop);
        return;
    };
    let flow = datagram.flow;
    let Some(suite) = suite else {
        stats.quic_packets_dropped.fetch_add(1, Ordering::Relaxed);
        verdict(queue, message, Verdict::Drop);
        return;
    };
    match classify_datagram(datagram.payload, state, queue, stats, flow, suite) {
        DatagramClass::Foreign => {
            // Cannot carry a ClientHello: apply the remembered flow verdict
            // when known, otherwise accept pre-existing or non-QUIC traffic.
            match state.decided.get(&flow) {
                Some(decided) if decided.decided_at.elapsed() < DECISION_TTL => {
                    if decided.allow {
                        verdict(queue, message, Verdict::Accept);
                    } else {
                        stats.quic_packets_dropped.fetch_add(1, Ordering::Relaxed);
                        verdict(queue, message, Verdict::Drop);
                    }
                }
                _ => verdict(queue, message, Verdict::Accept),
            }
        }
        DatagramClass::LongHeaderOther => {
            // 0-RTT/Handshake packets of an undecided flow are held with it so
            // a blocked verdict also covers the rest of the first flight;
            // without pending state there is no basis to accept them.
            match state.decided.get(&flow) {
                Some(decided) if decided.decided_at.elapsed() < DECISION_TTL => {
                    if decided.allow {
                        verdict(queue, message, Verdict::Accept);
                    } else {
                        stats.quic_packets_dropped.fetch_add(1, Ordering::Relaxed);
                        verdict(queue, message, Verdict::Drop);
                    }
                }
                _ => {
                    let pending_exists = state.pending.contains_key(&flow);
                    if pending_exists && state.pending[&flow].held.len() < MAX_HELD_PACKETS {
                        state
                            .pending
                            .get_mut(&flow)
                            .expect("pending")
                            .held
                            .push(message);
                    } else {
                        stats.quic_packets_dropped.fetch_add(1, Ordering::Relaxed);
                        verdict(queue, message, Verdict::Drop);
                        if pending_exists {
                            drop_flow(state, queue, stats, flow);
                        }
                    }
                }
            }
        }
        DatagramClass::Initial => {
            let complete = {
                let pending = state.pending.get(&flow).expect("initial pending");
                parse_quic_client_hello(&pending.crypto.contiguous_prefix())
            };
            match complete {
                HelloParse::Incomplete => {
                    let pending = state.pending.get_mut(&flow).expect("initial pending");
                    if pending.held.len() < MAX_HELD_PACKETS {
                        pending.held.push(message);
                    } else {
                        stats.quic_packets_dropped.fetch_add(1, Ordering::Relaxed);
                        verdict(queue, message, Verdict::Drop);
                        drop_flow(state, queue, stats, flow);
                    }
                }
                HelloParse::Invalid | HelloParse::Complete(None) => {
                    // No verified SNI -> unclassifiable -> fail-safe drop.
                    resolve_pending(state, queue, stats, flow, message, FlowVerdict::FailSafe);
                }
                HelloParse::Complete(Some(sni)) => {
                    let application = (local_output && needs_application_identity(config))
                        .then(|| local_udp_application_identity(&flow, config))
                        .flatten();
                    let allow = sni_verdict(
                        config,
                        filter_runtime,
                        &sni,
                        application.as_ref(),
                        flow.destination_port,
                    );
                    resolve_pending(
                        state,
                        queue,
                        stats,
                        flow,
                        message,
                        if allow {
                            FlowVerdict::Allow
                        } else {
                            FlowVerdict::Block
                        },
                    );
                }
            }
        }
        DatagramClass::Undecidable => {
            // QUIC Initial traffic that cannot be classified drops fail-safe;
            // the flow attempt is remembered so retransmits drop immediately.
            stats.quic_packets_dropped.fetch_add(1, Ordering::Relaxed);
            verdict(queue, message, Verdict::Drop);
            drop_flow(state, queue, stats, flow);
        }
    }
}

/// Drop a pending flow's held packets and remember the fail-safe verdict.
fn drop_flow(
    state: &mut ClassifierState,
    queue: &Mutex<Queue>,
    stats: &TlsProxyStats,
    flow: QuicFlowKey,
) {
    if let Some(pending) = state.pending.remove(&flow) {
        drop_held(queue, stats, pending.held);
        state.remember(flow, false);
    }
}

pub struct QuicClassifier {
    stop: Arc<AtomicBool>,
    shutdown_pipe: ShutdownPipe,
    worker: Option<JoinHandle<()>>,
    queue: Arc<Mutex<Queue>>,
}

impl QuicClassifier {
    /// Bind the NFQUEUE and start the classification worker. `fail_open`
    /// covers kernel queue overflow and is mirrored by the `bypass` flag the
    /// nftables renderer puts on the queue rules when set.
    pub fn start(
        config: TlsInspectionConfig,
        filter_runtime: FilterRuntime,
        stats: Arc<TlsProxyStats>,
        fail_open: bool,
    ) -> Result<Self, String> {
        let suite = quic_suite();
        if suite.is_none() {
            return Err("the configured TLS provider offers no QUIC initial-key suite".into());
        }
        let mut queue = Queue::open().err_context("cannot open NFQUEUE")?;
        queue
            .bind(QUIC_QUEUE_NUM)
            .map_err(|e| format!("cannot bind NFQUEUE {QUIC_QUEUE_NUM}: {e}"))?;
        let _ = queue.set_fail_open(QUIC_QUEUE_NUM, fail_open);
        let _ = queue.set_queue_max_len(QUIC_QUEUE_NUM, QUEUE_MAX_LEN);
        queue.set_nonblocking(true);
        let queue = Arc::new(Mutex::new(queue));
        let stop = Arc::new(AtomicBool::new(false));
        let shutdown_pipe =
            ShutdownPipe::new().err_context("cannot create the QUIC classifier shutdown pipe")?;
        let shutdown_fd = shutdown_pipe.wait_fd();
        let worker = {
            let queue = Arc::clone(&queue);
            let stop = Arc::clone(&stop);
            std::thread::Builder::new()
                .name("snm-quic-classifier".into())
                .spawn(move || {
                    let mut state = ClassifierState {
                        pending: HashMap::new(),
                        decided: LruCache::new(MAX_DECIDED_FLOWS),
                    };
                    loop {
                        if stop.load(Ordering::SeqCst) {
                            break;
                        }
                        let received = match queue.lock() {
                            Ok(mut queue) => queue.recv(),
                            Err(_) => break,
                        };
                        match received {
                            Ok(message) => handle_message(
                                message,
                                &queue,
                                &mut state,
                                &config,
                                &filter_runtime,
                                &stats,
                                suite.as_ref(),
                            ),
                            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                                state.sweep(&queue, &stats);
                                match wait_for_queue(&queue, shutdown_fd, state.next_pending_wait())
                                {
                                    Ok(DescriptorWait::Ready) => {}
                                    Ok(DescriptorWait::Timeout) => state.sweep(&queue, &stats),
                                    Ok(DescriptorWait::Shutdown) => break,
                                    Err(error) => {
                                        eprintln!(
                                            "spacenetmond: QUIC NFQUEUE wait failed: {error}"
                                        );
                                        break;
                                    }
                                }
                            }
                            Err(e) => {
                                eprintln!("spacenetmond: QUIC NFQUEUE receive failed: {e}");
                                let retry = state
                                    .next_pending_wait()
                                    .unwrap_or(Duration::from_millis(100))
                                    .min(Duration::from_millis(100));
                                match wait_for_queue(&queue, shutdown_fd, Some(retry)) {
                                    Ok(DescriptorWait::Shutdown) => break,
                                    Ok(DescriptorWait::Ready) => {}
                                    Ok(DescriptorWait::Timeout) => state.sweep(&queue, &stats),
                                    Err(error) => {
                                        eprintln!(
                                            "spacenetmond: QUIC NFQUEUE wait failed: {error}"
                                        );
                                        break;
                                    }
                                }
                            }
                        }
                    }
                })
                .err_context("cannot start the QUIC classifier worker")?
        };
        Ok(Self {
            stop,
            shutdown_pipe,
            worker: Some(worker),
            queue,
        })
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.shutdown_pipe.signal();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        if let Ok(mut queue) = self.queue.lock() {
            let _ = queue.unbind(QUIC_QUEUE_NUM);
        }
    }
}

impl Drop for QuicClassifier {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/snm-daemon/quic.rs"]
mod tests;
