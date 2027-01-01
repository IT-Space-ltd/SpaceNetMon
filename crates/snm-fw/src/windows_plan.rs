//! Platform-neutral planning for the Windows Filtering Platform backend.
//!
//! WFP exposes no set/map object on the `FwpmFilterAdd0` surface, so numeric
//! threat indicators must be materialized as individual filters. This module
//! produces a fully described filter plan that `windows.rs` installs verbatim;
//! keeping the planning pure lets the threat semantics (aggregation, ordering,
//! weight bands, bounds, exception handling, diagnostics) be unit-tested on
//! any host even though the WFP calls themselves are Windows-only and the
//! backend remains compile-checked rather than runtime-validated.

use ipnet::IpNet;
use snm_core::{
    FirewallForwardingConfig, FirewallRule, ForwardingPolicy, RuleAction, RuleDirection,
    RuleLifetime, ThreatFirewallConfig,
};
use std::collections::BTreeSet;
use std::net::IpAddr;

// WFP filter weight bands inside the SpaceNetMon sublayer. WFP arbitrates the
// matching filters of one layer/sublayer by descending effective weight, so
// these bands reproduce the nftables render order:
//   outbound: DNS upstream essentials > high-priority user rules > threat
//             drops > normal user rules > silent-deny fallback
//   inbound:  all user rules > threat drops > inbound services > input policy
//   forward:  routed threat exceptions > threat drops > forwarding policy
// Per-band offsets preserve `ordered_firewall_rules` ordering.
pub const WFP_WEIGHT_ESSENTIALS: u64 = u64::MAX / 2;
pub const WFP_WEIGHT_RULE_HIGH: u64 = 3_000_000;
pub const WFP_WEIGHT_THREAT_EXCEPTION: u64 = 2_500_000;
pub const WFP_WEIGHT_THREAT_DROP: u64 = 2_000_000;
pub const WFP_WEIGHT_RULE_NORMAL: u64 = 1_000_000;
pub const WFP_WEIGHT_THREAT_INBOUND: u64 = 900_000;
/// Ordered forwarded-device rules sit below threat drops/exceptions and far
/// above the weight-zero forwarding default policy. WFP has no protocol or
/// port conditions at IPFORWARD, so only the explicitly supported IP/scope/
/// interface subset reaches this band.
pub const WFP_WEIGHT_FORWARDED_DEVICE_RULE: u64 = 800_000;
pub const WFP_WEIGHT_SERVICE: u64 = 500;
pub const WFP_WEIGHT_DEFAULT: u64 = 0;

/// Maximum aggregated numeric indicator entries rendered as WFP filters.
/// Each enforced network or IP:port pair costs one filter per enforced
/// direction (outbound, inbound, forward), so the real filter count is up to
/// three times this bound plus exceptions. WFP classification scales with
/// hash/trie lookups rather than one nftables set lookup, so the bound keeps
/// both a single `FwpmFilterAdd0` transaction and per-packet classification
/// cost finite. Truncation is reported through diagnostics, never silent.
pub const MAX_WINDOWS_THREAT_INDICATORS: usize = 8_192;

/// WFP filtering layer a planned filter is installed at. `windows.rs` maps
/// these to the FWPM_LAYER_* GUIDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowsFilterLayer {
    AleAuthConnectV4,
    AleAuthConnectV6,
    AleAuthRecvAcceptV4,
    AleAuthRecvAcceptV6,
    IpForwardV4,
    IpForwardV6,
}

/// A filter condition in WFP field semantics. `windows.rs` renders each
/// variant to the matching FWPM_CONDITION_* field; keeping the semantics here
/// (rather than raw GUIDs) is what makes the plan host-independent.
#[derive(Clone, Debug, PartialEq)]
pub enum WindowsPlannedCondition {
    /// FWPM_CONDITION_IP_REMOTE_ADDRESS — the peer address at ALE layers
    /// (destination for connect filters, source for recv/accept filters).
    RemoteAddress(IpNet),
    /// FWPM_CONDITION_IP_REMOTE_PORT — the peer port at ALE layers
    /// (destination port outbound, source port inbound). Without a protocol
    /// condition the match covers both TCP and UDP, mirroring the Linux
    /// l4proto tcp+udp threat rows.
    RemotePort(u16),
    /// FWPM_CONDITION_IP_SOURCE_ADDRESS — packet source at IPFORWARD layers.
    SourceAddress(IpNet),
    /// FWPM_CONDITION_IP_DESTINATION_ADDRESS — packet destination at
    /// IPFORWARD layers.
    DestinationAddress(IpNet),
    /// FWPM_CONDITION_IP_DESTINATION_PORT at IPFORWARD layers.
    DestinationPort(u16),
    /// FWPM_CONDITION_SOURCE_INTERFACE_INDEX — ingress interface match at
    /// IPFORWARD layers. The name is resolved when the filter is installed.
    SourceInterface(String),
    /// FWPM_CONDITION_DESTINATION_INTERFACE_INDEX — egress/next-hop interface
    /// match at IPFORWARD layers. The name is resolved when the filter is
    /// installed.
    DestinationInterface(String),
    /// Legacy ingress-interface semantic used by routed threat exceptions.
    /// At IPFORWARD this is rendered as `SOURCE_INTERFACE_INDEX`.
    IngressInterface(String),
}

/// Correlation metadata attached to a threat filter so classification-drop
/// net events (matchedFilterId) can later be attributed back to the
/// synchronized indicator that produced the filter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedFilterAttribution {
    /// "network" for aggregated IP/CIDR entries, "ipport" for IP:port pairs,
    /// "exception" for routed source exception permits.
    pub kind: &'static str,
    /// Canonical enforced value: aggregated `addr[/prefix]` or `addr:port`.
    pub value: String,
    /// "outbound" | "inbound" | "forward".
    pub direction: &'static str,
}

/// Result of correlating one WFP classification-drop net event to the
/// synchronized threat indicators it covers. This logic is deliberately
/// host-independent: the Windows-only module only extracts the matched filter
/// owner and event addresses, while all canonical indicator semantics are
/// testable here on any development host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WindowsThreatCorrelation {
    /// The matched filter is owned by an ordinary rule, service, or policy.
    NotThreat,
    /// The filter is threat-related but is a routed-exception permit, not a
    /// drop whose hit should be counted.
    NotDrop,
    /// `(kind, canonical synchronized indicator)` hits in most-specific-first
    /// order, matching the Linux NFQUEUE attribution semantics.
    Hits(Vec<(String, String)>),
    /// The event was a threat drop but could not be mapped honestly (for
    /// example the peer address was absent or the filter snapshot raced a
    /// ruleset replacement). These events are counted as unresolved, never
    /// guessed onto an indicator.
    Unresolved(&'static str),
}

/// Parse the compact filter-owner string installed by `windows.rs`:
/// `threat:<direction>:<kind>:<value>`. `splitn` keeps IPv6/IP:port values
/// intact despite their interior colons.
pub fn windows_threat_filter_owner_parts(owner: &str) -> Option<(&str, &str, &str)> {
    let mut parts = owner.splitn(4, ':');
    let threat = parts.next()?;
    let direction = parts.next()?;
    let kind = parts.next()?;
    let value = parts.next()?;
    (threat == "threat" && !direction.is_empty() && !kind.is_empty() && !value.is_empty())
        .then_some((direction, kind, value))
}

fn hits_from_index(
    index: &snm_core::ThreatIndicatorIndex,
    ip: IpAddr,
    port: u16,
) -> Vec<(String, String)> {
    index
        .covering(ip, port)
        .into_iter()
        .map(|(kind, value)| (kind.to_string(), value))
        .collect()
}

/// Correlate a classification-drop event owner plus optional event tuple.
///
/// WFP filters materialize aggregated networks, while feed rows contain the
/// original exact IP/CIDR indicators. For network filters the event address is
/// therefore necessary to split aggregated space back to the original covering
/// rows. At ALE layers the remote address/port is the peer tuple (the source
/// tuple inbound, matching the Linux renderer). IPFORWARD net-event
/// documentation does not define a local endpoint in the same way, so forward
/// events conservatively try remote first and then local with the paired port,
/// but only when the candidate is inside the matched network; no address means
/// unresolved rather than a guess. Once the peer tuple is established, the
/// shared covering index attributes all synchronized IP/CIDR/IP:port rows —
/// not merely the one filter WFP arbitration happened to report — mirroring
/// the Linux covering-indicator semantics as closely as event availability
/// allows. IP:port filters are exact tuples, so their canonical filter value
/// itself supplies the peer/port even when the event omits port fields.
pub fn correlate_windows_classification_drop(
    owner: &str,
    index: &snm_core::ThreatIndicatorIndex,
    local_addr: Option<IpAddr>,
    remote_addr: Option<IpAddr>,
    local_port: Option<u16>,
    remote_port: Option<u16>,
) -> WindowsThreatCorrelation {
    let Some((direction, kind, value)) = windows_threat_filter_owner_parts(owner) else {
        return WindowsThreatCorrelation::NotThreat;
    };
    if kind == "exception" {
        return WindowsThreatCorrelation::NotDrop;
    }
    match kind {
        "ipport" => {
            let Ok((ip, port)) = snm_core::parse_threat_ipport(value) else {
                return WindowsThreatCorrelation::Unresolved(
                    "the matched threat filter carried a malformed IP:port owner value",
                );
            };
            let hits = hits_from_index(index, ip, port);
            if hits.is_empty() {
                WindowsThreatCorrelation::Unresolved(
                    "the matched IP:port threat filter no longer corresponds to synchronized indicators",
                )
            } else {
                WindowsThreatCorrelation::Hits(hits)
            }
        }
        "network" => {
            let Ok(network) = snm_core::parse_threat_cidr(value) else {
                return WindowsThreatCorrelation::Unresolved(
                    "the matched threat filter carried a malformed network owner value",
                );
            };
            let mut candidates = Vec::new();
            if let Some(remote) = remote_addr {
                candidates.push((remote, remote_port.unwrap_or(0)));
            }
            if direction == "forward"
                && let Some(local) = local_addr
            {
                candidates.push((local, local_port.unwrap_or(0)));
            }
            for (candidate, port) in candidates {
                if network.contains(&candidate) {
                    let hits = hits_from_index(index, candidate, port);
                    if !hits.is_empty() {
                        return WindowsThreatCorrelation::Hits(hits);
                    }
                }
            }
            WindowsThreatCorrelation::Unresolved(
                "the classification event did not expose a peer address covered by synchronized indicators",
            )
        }
        _ => WindowsThreatCorrelation::NotThreat,
    }
}

#[derive(Clone, Debug)]
pub struct PlannedWfpFilter {
    /// Deterministic identity hashed into `FWPM_FILTER0::filterKey` via
    /// [`windows_filter_key`]. Stable across daemon restarts so a net-event
    /// correlator can resolve filter keys/ids to the owning indicator without
    /// holding runtime state.
    pub key_seed: String,
    /// FWPM display name; also the attribution string prefix.
    pub name: String,
    pub layer: WindowsFilterLayer,
    pub conditions: Vec<WindowsPlannedCondition>,
    /// `FWP_ACTION_PERMIT` when true, `FWP_ACTION_BLOCK` otherwise.
    pub permit: bool,
    pub weight: u64,
    pub attribution: Option<PlannedFilterAttribution>,
}

/// Validate the subset of a forwarded-device rule that user-mode WFP can
/// enforce at the documented IPFORWARD layers. Microsoft lists only IP
/// source/destination and interface-index conditions there: no MAC, protocol,
/// or port conditions are available, and userspace filters cannot emit TCP
/// resets/ICMP unreachable responses. Unsupported choices therefore fail at
/// edit time rather than silently widening enforcement.
pub fn windows_forwarded_device_rule_support(
    rule: &snm_core::ForwardedDeviceRule,
) -> Result<(), String> {
    if rule.is_mac_matched() {
        return Err(
            "Windows WFP IPFORWARD layers do not expose MAC-address conditions; use IP matching for this forwarded-device rule"
                .into(),
        );
    }
    if matches!(rule.action, snm_core::ForwardedDeviceRuleAction::Reject) {
        return Err(
            "Windows WFP cannot emit forwarding TCP resets/ICMP unreachable responses; use Drop instead of Reject"
                .into(),
        );
    }
    if rule.protocol.is_some() || !rule.remote_ports.is_empty() {
        return Err(
            "Windows WFP IPFORWARD layers do not expose protocol or port conditions; clear the protocol/port scope or use another platform backend"
                .into(),
        );
    }
    Ok(())
}

fn windows_forwarded_device_interfaces(
    rule: &snm_core::ForwardedDeviceRule,
    zones: &[snm_core::ForwardingZone],
) -> Result<Vec<Option<String>>, String> {
    if let Some(interface) = rule.interface.as_deref() {
        return Ok(vec![Some(interface.to_string())]);
    }
    if let Some(zone_id) = rule.zone_id.as_deref() {
        let zone = zones
            .iter()
            .find(|zone| zone.id == zone_id)
            .ok_or_else(|| {
                format!(
                    "forwarded-device rule {:?} references missing zone {zone_id:?}",
                    rule.id
                )
            })?;
        return Ok(zone
            .interfaces
            .iter()
            .map(|interface| Some(interface.clone()))
            .collect());
    }
    Ok(vec![None])
}

/// Plan one ordered device rule as individual WFP filters. WFP has no set
/// object, so each snapshot address/interface/direction pair is materialized.
/// Conditions deliberately stay inside the documented IPFORWARD condition
/// set; protocol/port-scoped rules are rejected by
/// [`windows_forwarded_device_rule_support`].
pub fn plan_windows_forwarded_device_rule_filters(
    rule: &snm_core::ForwardedDeviceRule,
    zones: &[snm_core::ForwardingZone],
    order_index: usize,
) -> Result<Vec<PlannedWfpFilter>, String> {
    let mut normalized = rule.clone();
    normalized.normalize();
    normalized.validate()?;
    if !normalized.enabled {
        return Ok(Vec::new());
    }
    windows_forwarded_device_rule_support(&normalized)?;
    let interfaces = windows_forwarded_device_interfaces(&normalized, zones)?;
    let scope = normalized
        .destination
        .as_deref()
        .map(snm_core::parse_threat_cidr)
        .transpose()?;
    let permit = matches!(
        normalized.action,
        snm_core::ForwardedDeviceRuleAction::Allow
    );
    // Preserve administrator order inside the device-rule band: earlier rows
    // receive higher effective weights, implementing first-match-wins within
    // WFP weight arbitration.
    let weight = WFP_WEIGHT_FORWARDED_DEVICE_RULE
        + (snm_core::MAX_FORWARDED_DEVICE_RULES as u64).saturating_sub(order_index as u64);
    let mut filters = Vec::new();
    for ip_value in &normalized.device_ips {
        let ip = ip_value
            .parse::<IpAddr>()
            .map_err(|_| format!("invalid forwarded-device IP snapshot {ip_value:?}"))?;
        let network = IpNet::from(ip);
        if let Some(scope) = scope
            && scope.network().is_ipv4() != ip.is_ipv4()
        {
            continue;
        }
        let layer = if ip.is_ipv4() {
            WindowsFilterLayer::IpForwardV4
        } else {
            WindowsFilterLayer::IpForwardV6
        };
        let directions: &[bool] = match normalized.direction {
            snm_core::ForwardedDeviceRuleDirection::From => &[false],
            snm_core::ForwardedDeviceRuleDirection::To => &[true],
            snm_core::ForwardedDeviceRuleDirection::Both => &[false, true],
        };
        for interface in &interfaces {
            for &toward_device in directions {
                let mut conditions = Vec::new();
                if toward_device {
                    conditions.push(WindowsPlannedCondition::DestinationAddress(network));
                    if let Some(scope) = scope {
                        conditions.push(WindowsPlannedCondition::SourceAddress(scope));
                    }
                    if let Some(interface) = interface {
                        conditions.push(WindowsPlannedCondition::DestinationInterface(
                            interface.clone(),
                        ));
                    }
                } else {
                    conditions.push(WindowsPlannedCondition::SourceAddress(network));
                    if let Some(scope) = scope {
                        conditions.push(WindowsPlannedCondition::DestinationAddress(scope));
                    }
                    if let Some(interface) = interface {
                        conditions
                            .push(WindowsPlannedCondition::SourceInterface(interface.clone()));
                    }
                }
                let direction = if toward_device { "to" } else { "from" };
                filters.push(PlannedWfpFilter {
                    key_seed: format!(
                        "forwarded-device|{}|{direction}|{ip}|{}",
                        normalized.id,
                        interface.clone().unwrap_or_else(|| "any".into())
                    ),
                    name: format!("SpaceNetMon device {} {} {direction}", normalized.label, ip),
                    layer,
                    conditions,
                    permit,
                    weight,
                    attribution: None,
                });
            }
        }
    }
    Ok(filters)
}

#[derive(Clone, Debug, Default)]
pub struct WindowsThreatPlan {
    pub filters: Vec<PlannedWfpFilter>,
    /// Aggregated network/IP:port entries that produced filters.
    pub enforced_entries: usize,
    /// Entries that were not enforced because
    /// `MAX_WINDOWS_THREAT_INDICATORS` was reached.
    pub truncated_entries: usize,
    /// Human-readable lines for routed exceptions that were configured but
    /// deliberately not rendered (fail-closed): `entry (reason)`.
    pub skipped_exceptions: Vec<String>,
}

/// Stable 128-bit filter-key derivation: FNV-1a over a namespaced seed,
/// shaped like an RFC 4122 variant/version-5 GUID so generated keys are
/// recognizable next to real UUIDs.
pub fn windows_filter_key(seed: &str) -> u128 {
    let mut hash: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    for byte in format!("spacenetmon\0{seed}").as_bytes() {
        hash = (hash ^ u128::from(*byte)).wrapping_mul(0x0000_0000_0100_0000_0000_0000_0000_013B);
    }
    let mut keyed = hash;
    // Version-5 nibble: high nibble of data3 (bits 79..76 of the u128).
    keyed = (keyed & !(0xFu128 << 76)) | (5u128 << 76);
    // RFC 4122 variant bits: 10 in the top bits of data4[0] (u128 bits 63..62).
    keyed = (keyed & !(0b11u128 << 62)) | (0b10u128 << 62);
    keyed
}

/// The WFP filter action an enforceable user rule resolves to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowsRuleAction {
    /// `FWP_ACTION_PERMIT`.
    Permit,
    /// `FWP_ACTION_BLOCK`. Outbound `Reject` resolves here too: ALE
    /// classification runs synchronously inside the caller's
    /// connect/sendto socket call, so a block verdict fails the call
    /// immediately — the strongest refusal userspace WFP can express, and
    /// it happens before any packet reaches the wire.
    Block,
}

/// Decide whether one user rule can be enforced by the WFP backend and the
/// action its filters must carry.
///
/// Userspace WFP filters cannot pend classification the way Linux NFQUEUE
/// verdicts hold packets, cannot inject TCP resets or ICMP unreachable
/// messages toward remote peers, and match application identity only as a
/// process-image path (`ALE_APP_ID` via `FwpmGetAppIdFromFileName0`). Rule
/// forms that would need any of those therefore fail here with a precise
/// reason instead of silently degrading. The check is host-independent so
/// the same contract applies at daemon edit-time validation and inside the
/// apply transaction; only the WFP object creation in `windows.rs` is
/// Windows-only.
pub fn windows_rule_support(rule: &FirewallRule) -> Result<WindowsRuleAction, String> {
    if matches!(rule.action, RuleAction::Prompt) {
        return Err(
            "interactive prompt rules need held classification; userspace WFP cannot pend packets like Linux NFQUEUE and SpaceNetMon does not install a kernel callout driver"
                .into(),
        );
    }
    if matches!(
        rule.lifetime,
        RuleLifetime::Once | RuleLifetime::UntilAppExits
    ) {
        return Err(
            "once and until-app-exits lifetimes need runtime hit/process tracking that only the Linux backend implements"
                .into(),
        );
    }
    if rule.program_script.is_some() || rule.program_script_sha256.is_some() {
        return Err(
            "WFP application identity (ALE_APP_ID) covers only the process image executable; interpreted-script identity cannot be scoped or pinned"
                .into(),
        );
    }
    match rule.action {
        RuleAction::Allow => Ok(WindowsRuleAction::Permit),
        RuleAction::Block => Ok(WindowsRuleAction::Block),
        RuleAction::Reject => {
            if matches!(rule.direction, RuleDirection::Outbound) {
                Ok(WindowsRuleAction::Block)
            } else {
                Err(
                    "userspace WFP cannot emit TCP resets/ICMP unreachable messages to remote peers; inbound Reject is unsupported — use Block instead"
                        .into(),
                )
            }
        }
        RuleAction::Prompt => unreachable!(),
    }
}

/// WFP application identity is a process-image path match; there is no
/// content-hash filter condition. A `program_sha256` pin can therefore only
/// be honored by verifying the executable content each time the filters are
/// installed. Returns `Some(reason)` when the pin does not verify and the
/// rule must stay unenforced, `None` when the pin verifies or the rule
/// carries no pin. Verification is apply-time only: a binary replaced
/// between applies keeps its stale path match until the next apply.
pub fn windows_program_pin_error(rule: &FirewallRule) -> Option<String> {
    let (Some(program), Some(expected)) = (rule.program.as_deref(), rule.program_sha256.as_deref())
    else {
        return None;
    };
    match sha256_file_hex(program) {
        Some(actual) if actual.eq_ignore_ascii_case(expected) => None,
        Some(_) => Some(format!(
            "the executable at {program:?} no longer matches the pinned SHA-256 identity"
        )),
        None => Some(format!(
            "the pinned executable {program:?} cannot be read for SHA-256 verification"
        )),
    }
}

fn sha256_file_hex(path: &str) -> Option<String> {
    use sha2::Digest;
    use std::io::Read;
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = sha2::Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer).ok()?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Some(snm_core::hex_lower(hasher.finalize()))
}

fn canonical_network(network: IpNet) -> String {
    if network.prefix_len() == network.max_prefix_len() {
        network.network().to_string()
    } else {
        format!("{}/{}", network.network(), network.prefix_len())
    }
}

/// Build the numeric threat-enforcement filter plan for the WFP backend.
///
/// Semantics mirror the Linux nftables renderer:
/// - exact IPs and CIDRs are canonicalized and aggregated into covering
///   networks before rendering (same `ipnet::IpNet::aggregate` pass);
/// - outbound drops match the indicator as remote destination at
///   ALE_AUTH_CONNECT, inbound drops match the indicator as remote source at
///   ALE_AUTH_RECV_ACCEPT, routed drops match the packet destination at
///   IPFORWARD — threat drops apply to routed traffic regardless of the
///   configurable forwarding policy, like the jumped Linux forward chain;
/// - IP:port indicators match the peer port at ALE layers and the
///   destination port at IPFORWARD, covering TCP and UDP in one filter;
/// - routed source exceptions render only when the forwarding tail accepts
///   traffic. A WFP PERMIT is terminal inside the sublayer arbitration, so
///   rendering exceptions under the Drop forwarding policy would wrongly
///   bypass the policy drop; under Drop they are skipped (they are dead code
///   on Linux too — the policy tail still terminates them). MAC pins cannot
///   be matched at IPFORWARD layers and `if=` pins map to the ingress
///   interface index; unenforceable entries are skipped fail-closed rather
///   than broadened to a plain source match.
pub fn plan_windows_threat_enforcement(
    threat: &ThreatFirewallConfig,
    forwarding: &FirewallForwardingConfig,
) -> Result<WindowsThreatPlan, String> {
    threat.validate()?;
    let mut plan = WindowsThreatPlan::default();
    if !threat.enabled || threat.indicator_count() == 0 {
        return Ok(plan);
    }

    let mut networks = BTreeSet::new();
    for value in &threat.ips {
        let ip = value
            .trim()
            .parse::<IpAddr>()
            .map_err(|_| format!("invalid threat IP indicator {value:?}"))?;
        networks.insert(IpNet::from(ip));
    }
    for value in &threat.cidrs {
        networks.insert(snm_core::parse_threat_cidr(value)?);
    }
    let mut aggregated: std::collections::BTreeMap<String, IpNet> =
        ipnet::IpNet::aggregate(&networks.into_iter().collect::<Vec<_>>())
            .into_iter()
            .map(|network| (canonical_network(network), network))
            .collect();
    let mut ipports = BTreeSet::new();
    for value in &threat.ipports {
        ipports.insert(snm_core::parse_threat_ipport(value)?);
    }

    let total_entries = aggregated.len() + ipports.len();
    let mut remaining = MAX_WINDOWS_THREAT_INDICATORS;
    let mut seq = 0u64;
    let mut push_drop = |plan: &mut WindowsThreatPlan,
                         layer: WindowsFilterLayer,
                         direction: &'static str,
                         kind: &'static str,
                         canonical: &str,
                         conditions: Vec<WindowsPlannedCondition>,
                         weight_base: u64| {
        seq += 1;
        plan.filters.push(PlannedWfpFilter {
            key_seed: format!("threat|{direction}|{canonical}"),
            name: format!("SpaceNetMon threat {direction} {canonical}"),
            layer,
            conditions,
            permit: false,
            weight: weight_base + seq,
            attribution: Some(PlannedFilterAttribution {
                kind,
                value: canonical.to_string(),
                direction,
            }),
        });
    };

    let mut enforced = 0usize;
    while let Some((canonical, network)) = aggregated.pop_first() {
        if remaining == 0 {
            break;
        }
        remaining -= 1;
        enforced += 1;
        let (connect, recv, forward) = if matches!(network, IpNet::V4(_)) {
            (
                WindowsFilterLayer::AleAuthConnectV4,
                WindowsFilterLayer::AleAuthRecvAcceptV4,
                WindowsFilterLayer::IpForwardV4,
            )
        } else {
            (
                WindowsFilterLayer::AleAuthConnectV6,
                WindowsFilterLayer::AleAuthRecvAcceptV6,
                WindowsFilterLayer::IpForwardV6,
            )
        };
        push_drop(
            &mut plan,
            connect,
            "outbound",
            "network",
            &canonical,
            vec![WindowsPlannedCondition::RemoteAddress(network)],
            WFP_WEIGHT_THREAT_DROP,
        );
        push_drop(
            &mut plan,
            recv,
            "inbound",
            "network",
            &canonical,
            vec![WindowsPlannedCondition::RemoteAddress(network)],
            WFP_WEIGHT_THREAT_INBOUND,
        );
        push_drop(
            &mut plan,
            forward,
            "forward",
            "network",
            &canonical,
            vec![WindowsPlannedCondition::DestinationAddress(network)],
            WFP_WEIGHT_THREAT_DROP,
        );
    }
    for &(ip, port) in &ipports {
        if remaining == 0 {
            break;
        }
        remaining -= 1;
        enforced += 1;
        let canonical = match ip {
            IpAddr::V4(_) => format!("{ip}:{port}"),
            IpAddr::V6(_) => format!("[{ip}]:{port}"),
        };
        let host = IpNet::from(ip);
        let (connect, recv, forward) = if ip.is_ipv4() {
            (
                WindowsFilterLayer::AleAuthConnectV4,
                WindowsFilterLayer::AleAuthRecvAcceptV4,
                WindowsFilterLayer::IpForwardV4,
            )
        } else {
            (
                WindowsFilterLayer::AleAuthConnectV6,
                WindowsFilterLayer::AleAuthRecvAcceptV6,
                WindowsFilterLayer::IpForwardV6,
            )
        };
        push_drop(
            &mut plan,
            connect,
            "outbound",
            "ipport",
            &canonical,
            vec![
                WindowsPlannedCondition::RemoteAddress(host),
                WindowsPlannedCondition::RemotePort(port),
            ],
            WFP_WEIGHT_THREAT_DROP,
        );
        push_drop(
            &mut plan,
            recv,
            "inbound",
            "ipport",
            &canonical,
            vec![
                WindowsPlannedCondition::RemoteAddress(host),
                WindowsPlannedCondition::RemotePort(port),
            ],
            WFP_WEIGHT_THREAT_INBOUND,
        );
        push_drop(
            &mut plan,
            forward,
            "forward",
            "ipport",
            &canonical,
            vec![
                WindowsPlannedCondition::DestinationAddress(host),
                WindowsPlannedCondition::DestinationPort(port),
            ],
            WFP_WEIGHT_THREAT_DROP,
        );
    }
    plan.enforced_entries = enforced;
    plan.truncated_entries = total_entries - enforced;

    // Routed exceptions are permits only while the forward tail can accept
    // traffic; under the Drop policy they must not outweight the policy drop.
    let tail_accepts = !(forwarding.enabled && matches!(forwarding.policy, ForwardingPolicy::Drop));
    for value in &threat.forward_exceptions {
        let entry = snm_core::parse_threat_forward_exception(value)?;
        if !tail_accepts {
            plan.skipped_exceptions.push(format!(
                "{value} (Drop forwarding policy terminates all routed traffic; the exception is dead weight on Linux and cannot be permitted on Windows without also bypassing the policy drop)"
            ));
            continue;
        }
        if entry.mac.is_some() {
            plan.skipped_exceptions.push(format!(
                "{value} (MAC pins are not matchable at Windows forward layers; the entry is not enforced rather than broadened to a plain source match)"
            ));
            continue;
        }
        seq += 1;
        let canonical = entry.canonical();
        let mut conditions = vec![WindowsPlannedCondition::SourceAddress(entry.network)];
        if let Some(interface) = &entry.interface {
            conditions.push(WindowsPlannedCondition::IngressInterface(interface.clone()));
        }
        plan.filters.push(PlannedWfpFilter {
            key_seed: format!("threat|exception|{canonical}"),
            name: format!("SpaceNetMon threat forward exception {canonical}"),
            layer: if matches!(entry.network, IpNet::V4(_)) {
                WindowsFilterLayer::IpForwardV4
            } else {
                WindowsFilterLayer::IpForwardV6
            },
            conditions,
            permit: true,
            weight: WFP_WEIGHT_THREAT_EXCEPTION + seq,
            attribution: Some(PlannedFilterAttribution {
                kind: "exception",
                value: canonical,
                direction: "forward",
            }),
        });
    }
    Ok(plan)
}

#[cfg(test)]
#[path = "../../../tests/unit/snm-fw/windows_plan.rs"]
mod tests;
