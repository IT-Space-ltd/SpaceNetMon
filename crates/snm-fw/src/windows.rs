#![cfg(target_os = "windows")]

use crate::windows_plan::{PlannedWfpFilter, WindowsFilterLayer, WindowsPlannedCondition};
use snm_core::{
    FirewallForwardingConfig, FirewallInputPolicy, FirewallMode, FirewallRule, ForwardingPolicy,
    InboundService, RuleAction, RuleDirection, ThreatFirewallConfig, ThreatIndicatorHit,
};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::IpAddr;
use std::ptr;
use std::sync::{Arc, Mutex};
use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_SUCCESS, HANDLE, LocalFree};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToIndex, ConvertInterfaceNameToLuidW,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::Security::Authorization::{
    BuildExplicitAccessWithNameW, BuildSecurityDescriptorW, EXPLICIT_ACCESS_W, GRANT_ACCESS,
};
use windows_sys::Win32::System::Rpc::{
    RPC_S_OK, RPC_S_UUID_LOCAL_ONLY, RPC_S_UUID_NO_ADDRESS, UuidCreate,
};
use windows_sys::core::GUID;

pub const PROVIDER_KEY: GUID = GUID::from_u128(0x8f9b3a51_8f7f_4d52_9d25_1ab6f7f36201);
pub const SUBLAYER_KEY: GUID = GUID::from_u128(0x5f753f60_b2fb_4d67_8d7e_2ce37fd0a102);

/// Maximum classification-drop events retained between daemon status polls.
/// The callback never allocates an unbounded queue under a drop flood; excess
/// events increment a saturating overflow counter surfaced as a warning.
pub const MAX_WINDOWS_NET_EVENTS_QUEUED: usize = 4_096;

#[derive(Clone, Copy, Debug)]
struct WindowsQueuedNetEvent {
    filter_id: u64,
    local_addr: Option<IpAddr>,
    remote_addr: Option<IpAddr>,
    local_port: Option<u16>,
    remote_port: Option<u16>,
    unix_ms: u64,
}

#[derive(Debug, Default)]
struct WindowsNetEventState {
    queued: VecDeque<WindowsQueuedNetEvent>,
    overflowed_events: u64,
    unresolved_events: u64,
}

fn lock_event_state(
    state: &Mutex<WindowsNetEventState>,
) -> std::sync::MutexGuard<'_, WindowsNetEventState> {
    state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn filetime_unix_ms(time: windows_sys::Win32::Foundation::FILETIME) -> u64 {
    let ticks = (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime);
    ticks.saturating_sub(11_644_473_600_000_000) / 10_000
}

fn event_ipv4(value: u32) -> IpAddr {
    // WFP exposes IPv4 fields as host-order UINT32 values. Rust's numeric
    // conversion is endian-independent: 192.0.2.1 is the integer 0xc0000201,
    // and to_be_bytes recovers the dotted octet order.
    IpAddr::V4(std::net::Ipv4Addr::from(value.to_be_bytes()))
}

unsafe fn extract_classification_drop(
    event: *const FWPM_NET_EVENT1,
) -> Option<WindowsQueuedNetEvent> {
    if event.is_null() {
        return None;
    }
    let event = unsafe { &*event };
    if event.r#type != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP {
        return None;
    }
    let drop = unsafe { event.Anonymous.classifyDrop };
    if drop.is_null() {
        return None;
    }
    let header = &event.header;
    let (local_addr, remote_addr) = match header.ipVersion {
        FWP_IP_VERSION_V4 => {
            let local = (header.flags & FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET != 0)
                .then(|| event_ipv4(unsafe { header.Anonymous1.localAddrV4 }));
            let remote = (header.flags & FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET != 0)
                .then(|| event_ipv4(unsafe { header.Anonymous2.remoteAddrV4 }));
            (local, remote)
        }
        FWP_IP_VERSION_V6 => {
            let local = (header.flags & FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET != 0).then(|| {
                IpAddr::V6(std::net::Ipv6Addr::from(unsafe {
                    header.Anonymous1.localAddrV6.byteArray16
                }))
            });
            let remote = (header.flags & FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET != 0).then(|| {
                IpAddr::V6(std::net::Ipv6Addr::from(unsafe {
                    header.Anonymous2.remoteAddrV6.byteArray16
                }))
            });
            (local, remote)
        }
        _ => (None, None),
    };
    let local_port = (header.flags & FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET != 0)
        .then_some(header.localPort)
        .filter(|port| *port != 0);
    let remote_port = (header.flags & FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET != 0)
        .then_some(header.remotePort)
        .filter(|port| *port != 0);
    Some(WindowsQueuedNetEvent {
        filter_id: unsafe { (*drop).filterId },
        local_addr,
        remote_addr,
        local_port,
        remote_port,
        unix_ms: filetime_unix_ms(header.timeStamp),
    })
}

unsafe extern "system" fn classification_drop_callback(
    context: *mut core::ffi::c_void,
    event: *const FWPM_NET_EVENT1,
) {
    if context.is_null() {
        return;
    }
    let state = unsafe { &*(context as *const Mutex<WindowsNetEventState>) };
    let Some(event) = (unsafe { extract_classification_drop(event) }) else {
        return;
    };
    let mut state = lock_event_state(state);
    if state.queued.len() >= MAX_WINDOWS_NET_EVENTS_QUEUED {
        state.overflowed_events = state.overflowed_events.saturating_add(1);
    } else {
        state.queued.push_back(event);
    }
}

fn lock_pending_threat_hits(
    pending: &Mutex<BTreeMap<(String, String), (u64, u64)>>,
) -> std::sync::MutexGuard<'_, BTreeMap<(String, String), (u64, u64)>> {
    pending
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn check(result: u32, operation: &str) -> Result<(), String> {
    if result == ERROR_SUCCESS || result == ERROR_ALREADY_EXISTS {
        Ok(())
    } else {
        Err(format!("{operation} failed with Windows error {result}"))
    }
}

fn guid_text(guid: &GUID) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        guid.data1,
        guid.data2,
        guid.data3,
        guid.data4[0],
        guid.data4[1],
        guid.data4[2],
        guid.data4[3],
        guid.data4[4],
        guid.data4[5],
        guid.data4[6],
        guid.data4[7]
    )
}

fn validate_hostname(host: &str) -> Result<(String, bool), String> {
    let trimmed = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let (suffix, name) = if let Some(rest) = trimmed.strip_prefix("*.") {
        (true, rest.to_string())
    } else {
        (false, trimmed)
    };
    if !name.is_empty()
        && name.len() <= 253
        && !name.contains(char::is_whitespace)
        && !name.contains('/')
        && !name.contains('*')
    {
        Ok((name, suffix))
    } else {
        Err(format!(
            "unsupported Windows firewall destination hostname {host:?}"
        ))
    }
}

fn host_addresses(
    rule: &FirewallRule,
    dns: &snm_core::DnsAnswerSnapshot,
) -> Result<Vec<(IpAddr, u8)>, String> {
    let Some(host) = rule.remote_host.as_deref().map(str::trim) else {
        return Ok(Vec::new());
    };
    if host.is_empty() || host.eq_ignore_ascii_case("any") {
        return Ok(Vec::new());
    }
    let parse_cidr = |value: &str| -> Result<Vec<(IpAddr, u8)>, String> {
        if let Ok(ip) = value.parse::<IpAddr>() {
            return Ok(vec![(ip, if ip.is_ipv4() { 32 } else { 128 })]);
        }
        let Some((prefix, bits)) = value.split_once('/') else {
            return Err(format!(
                "unsupported Windows firewall destination {value:?}"
            ));
        };
        let ip = prefix
            .parse::<IpAddr>()
            .map_err(|_| format!("unsupported destination {value:?}"))?;
        let bits = bits
            .parse::<u8>()
            .map_err(|_| format!("invalid CIDR {value:?}"))?;
        if (ip.is_ipv4() && bits > 32) || (ip.is_ipv6() && bits > 128) {
            return Err(format!("invalid CIDR length in {value:?}"));
        }
        Ok(vec![(ip, bits)])
    };
    if host.contains('/') || host.parse::<IpAddr>().is_ok() {
        return parse_cidr(host);
    }
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if lower == "lan" {
        return [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "fc00::/7",
            "fe80::/10",
        ]
        .into_iter()
        .map(parse_cidr)
        .collect::<Result<Vec<_>, _>>()
        .map(|v| v.into_iter().flatten().collect());
    }
    if lower == "localhost" {
        return Ok(vec![
            ("127.0.0.1".parse().unwrap(), 32),
            ("::1".parse().unwrap(), 128),
        ]);
    }
    let (name, suffix) = validate_hostname(&lower)?;
    let mut out = Vec::new();
    for (answer, addresses) in dns {
        let matches = if suffix {
            answer == &name || answer.strip_suffix(&name).is_some_and(|p| p.ends_with('.'))
        } else {
            answer == &name
        };
        if matches {
            out.extend(
                addresses
                    .iter()
                    .map(|ip| (*ip, if ip.is_ipv4() { 32 } else { 128 })),
            );
        }
    }
    if out.len() > 256 {
        return Err(format!(
            "hostname rule {host:?} expands to too many addresses"
        ));
    }
    Ok(out)
}

#[derive(Default)]
struct ConditionStorage {
    conditions: Vec<FWPM_FILTER_CONDITION0>,
    // Box every pointed-to condition payload. The vectors themselves grow and
    // reallocate while filters are built; boxed allocations remain stable for
    // the lifetime of this storage and therefore keep WFP condition pointers
    // valid until FwpmFilterAdd0 copies them.
    v4: Vec<Box<FWP_V4_ADDR_AND_MASK>>,
    v6: Vec<Box<FWP_V6_ADDR_AND_MASK>>,
    ranges: Vec<Box<FWP_RANGE0>>,
    blobs: Vec<*mut FWP_BYTE_BLOB>,
    security_descriptors: Vec<*mut core::ffi::c_void>,
    security_descriptor_blobs: Vec<Box<FWP_BYTE_BLOB>>,
}

impl ConditionStorage {
    fn push_v4(&mut self, ip: std::net::Ipv4Addr, bits: u8) {
        self.push_v4_field(FWPM_CONDITION_IP_REMOTE_ADDRESS, ip, bits);
    }

    fn push_v4_field(&mut self, field: GUID, ip: std::net::Ipv4Addr, bits: u8) {
        let mask = if bits == 0 {
            0
        } else {
            u32::MAX << (32 - bits)
        };
        self.v4.push(Box::new(FWP_V4_ADDR_AND_MASK {
            addr: u32::from_be_bytes(ip.octets()),
            mask,
        }));
        let ptr = self.v4.last_mut().unwrap().as_mut() as *mut _;
        let mut value = FWP_CONDITION_VALUE0::default();
        value.r#type = FWP_V4_ADDR_MASK;
        value.Anonymous.v4AddrMask = ptr;
        self.conditions.push(FWPM_FILTER_CONDITION0 {
            fieldKey: field,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: value,
        });
    }

    fn push_v6(&mut self, ip: std::net::Ipv6Addr, bits: u8) {
        self.push_v6_field(FWPM_CONDITION_IP_REMOTE_ADDRESS, ip, bits);
    }

    fn push_v6_field(&mut self, field: GUID, ip: std::net::Ipv6Addr, bits: u8) {
        self.v6.push(Box::new(FWP_V6_ADDR_AND_MASK {
            addr: ip.octets(),
            prefixLength: bits,
        }));
        let ptr = self.v6.last_mut().unwrap().as_mut() as *mut _;
        let mut value = FWP_CONDITION_VALUE0::default();
        value.r#type = FWP_V6_ADDR_MASK;
        value.Anonymous.v6AddrMask = ptr;
        self.conditions.push(FWPM_FILTER_CONDITION0 {
            fieldKey: field,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: value,
        });
    }

    fn push_protocol(&mut self, protocol: &str) -> Result<(), String> {
        let number = match protocol {
            "tcp" => 6u8,
            "udp" => 17u8,
            "icmp" => 1u8,
            "icmpv6" | "icmp6" => 58u8,
            other => return Err(format!("unsupported Windows firewall protocol {other:?}")),
        };
        let mut value = FWP_CONDITION_VALUE0::default();
        value.r#type = FWP_UINT8;
        value.Anonymous.uint8 = number;
        self.conditions.push(FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_PROTOCOL,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: value,
        });
        Ok(())
    }

    fn push_port_range(&mut self, port_field: GUID, range: snm_core::PortRange) {
        let mut low = FWP_VALUE0::default();
        low.r#type = FWP_UINT16;
        low.Anonymous.uint16 = range.start;
        let mut high = FWP_VALUE0::default();
        high.r#type = FWP_UINT16;
        high.Anonymous.uint16 = range.end;
        self.ranges.push(Box::new(FWP_RANGE0 {
            valueLow: low,
            valueHigh: high,
        }));
        let ptr = self.ranges.last_mut().unwrap().as_mut() as *mut _;
        let mut value = FWP_CONDITION_VALUE0::default();
        value.r#type = FWP_RANGE_TYPE;
        value.Anonymous.rangeValue = ptr;
        self.conditions.push(FWPM_FILTER_CONDITION0 {
            fieldKey: port_field,
            matchType: FWP_MATCH_RANGE,
            conditionValue: value,
        });
    }

    fn push_interface_index_field(&mut self, field: GUID, index: u32) {
        let mut value = FWP_CONDITION_VALUE0::default();
        value.r#type = FWP_UINT32;
        value.Anonymous.uint32 = index;
        self.conditions.push(FWPM_FILTER_CONDITION0 {
            fieldKey: field,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: value,
        });
    }

    fn push_interface_index(&mut self, index: u32) {
        self.push_interface_index_field(FWPM_CONDITION_INTERFACE_INDEX, index);
    }

    fn push_user_id(&mut self, user: &str) -> Result<(), String> {
        if user.is_empty() || user.chars().count() > 256 || user.chars().any(char::is_control) {
            return Err(format!("unsafe or unsupported Windows user name {user:?}"));
        }
        let username = wide(user);
        let mut access = EXPLICIT_ACCESS_W::default();
        unsafe {
            BuildExplicitAccessWithNameW(
                &mut access,
                username.as_ptr(),
                FWP_ACTRL_MATCH_FILTER,
                GRANT_ACCESS,
                0,
            );
        }
        let mut sd_len = 0u32;
        let mut sd = ptr::null_mut();
        let result = unsafe {
            BuildSecurityDescriptorW(
                ptr::null(),
                ptr::null(),
                1,
                &access,
                0,
                ptr::null(),
                ptr::null_mut(),
                &mut sd_len,
                &mut sd,
            )
        };
        if result != ERROR_SUCCESS || sd.is_null() || sd_len == 0 {
            return Err(format!(
                "cannot resolve Windows firewall user {user:?}: error {result}"
            ));
        }
        let mut blob = Box::new(FWP_BYTE_BLOB {
            size: sd_len,
            data: sd.cast::<u8>(),
        });
        let blob_ptr = blob.as_mut() as *mut FWP_BYTE_BLOB;
        self.security_descriptor_blobs.push(blob);
        self.security_descriptors.push(sd);
        let mut value = FWP_CONDITION_VALUE0::default();
        value.r#type = FWP_SECURITY_DESCRIPTOR_TYPE;
        value.Anonymous.sd = blob_ptr;
        self.conditions.push(FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_USER_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: value,
        });
        Ok(())
    }

    fn push_app_id(&mut self, program: &str) -> Result<(), String> {
        let filename = wide(program);
        let mut app_id = ptr::null_mut();
        let result = unsafe { FwpmGetAppIdFromFileName0(filename.as_ptr(), &mut app_id) };
        if result != ERROR_SUCCESS || app_id.is_null() {
            return Err(format!(
                "cannot derive Windows application identity for {program:?}: error {result}"
            ));
        }
        self.blobs.push(app_id);
        let mut value = FWP_CONDITION_VALUE0::default();
        value.r#type = FWP_BYTE_BLOB_TYPE;
        value.Anonymous.byteBlob = app_id;
        self.conditions.push(FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_APP_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: value,
        });
        Ok(())
    }
}

impl Drop for ConditionStorage {
    fn drop(&mut self) {
        for blob in self.blobs.drain(..) {
            let mut memory = blob.cast::<core::ffi::c_void>();
            unsafe {
                FwpmFreeMemory0(&mut memory);
            }
        }
        for sd in self.security_descriptors.drain(..) {
            unsafe {
                LocalFree(sd);
            }
        }
    }
}

fn interface_index(interface: &str) -> Result<u32, String> {
    if interface.is_empty() || interface.chars().count() > 255 || interface.contains('\0') {
        return Err(format!(
            "unsafe or unsupported Windows interface name {interface:?}"
        ));
    }
    let name = wide(interface);
    let mut luid = NET_LUID_LH::default();
    let mut result = unsafe { ConvertInterfaceAliasToLuid(name.as_ptr(), &mut luid) };
    if result != ERROR_SUCCESS {
        result = unsafe { ConvertInterfaceNameToLuidW(name.as_ptr(), &mut luid) };
    }
    if result != ERROR_SUCCESS {
        return Err(format!(
            "Windows interface {interface:?} was not found: error {result}"
        ));
    }
    let mut index = 0u32;
    let result = unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) };
    if result == ERROR_SUCCESS && index != 0 {
        Ok(index)
    } else {
        Err(format!(
            "cannot resolve Windows interface {interface:?} index: error {result}"
        ))
    }
}

fn layer_for(outbound: bool, family_v6: bool) -> GUID {
    // ALE layers cover TCP connect/accept, UDP and other non-TCP protocols,
    // including outbound/inbound non-error ICMP flows. They are also the only
    // layers where application and user identity conditions are valid.
    match (outbound, family_v6) {
        (true, false) => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        (true, true) => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        (false, false) => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        (false, true) => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    }
}

fn planned_layer_guid(layer: WindowsFilterLayer) -> GUID {
    match layer {
        WindowsFilterLayer::AleAuthConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        WindowsFilterLayer::AleAuthConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        WindowsFilterLayer::AleAuthRecvAcceptV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        WindowsFilterLayer::AleAuthRecvAcceptV6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        WindowsFilterLayer::IpForwardV4 => FWPM_LAYER_IPFORWARD_V4,
        WindowsFilterLayer::IpForwardV6 => FWPM_LAYER_IPFORWARD_V6,
    }
}

/// Render one platform-neutral planned condition into WFP filter conditions.
/// An `IngressInterface` pin resolves the interface name to its index; the
/// caller decides whether a resolution failure skips or aborts the filter.
fn push_planned_condition(
    storage: &mut ConditionStorage,
    condition: &WindowsPlannedCondition,
) -> Result<(), String> {
    match condition {
        WindowsPlannedCondition::RemoteAddress(network)
        | WindowsPlannedCondition::SourceAddress(network)
        | WindowsPlannedCondition::DestinationAddress(network) => {
            let field = match condition {
                WindowsPlannedCondition::RemoteAddress(_) => FWPM_CONDITION_IP_REMOTE_ADDRESS,
                WindowsPlannedCondition::SourceAddress(_) => FWPM_CONDITION_IP_SOURCE_ADDRESS,
                WindowsPlannedCondition::DestinationAddress(_) => {
                    FWPM_CONDITION_IP_DESTINATION_ADDRESS
                }
                _ => unreachable!(),
            };
            match network {
                ipnet::IpNet::V4(net) => storage.push_v4_field(field, net.addr(), net.prefix_len()),
                ipnet::IpNet::V6(net) => storage.push_v6_field(field, net.addr(), net.prefix_len()),
            }
        }
        WindowsPlannedCondition::RemotePort(port) => storage.push_port_range(
            FWPM_CONDITION_IP_REMOTE_PORT,
            snm_core::PortRange::single(*port),
        ),
        WindowsPlannedCondition::DestinationPort(port) => storage.push_port_range(
            FWPM_CONDITION_IP_DESTINATION_PORT,
            snm_core::PortRange::single(*port),
        ),
        WindowsPlannedCondition::IngressInterface(name) => storage.push_interface_index_field(
            FWPM_CONDITION_SOURCE_INTERFACE_INDEX,
            interface_index(name)?,
        ),
        WindowsPlannedCondition::SourceInterface(name) => storage.push_interface_index_field(
            FWPM_CONDITION_SOURCE_INTERFACE_INDEX,
            interface_index(name)?,
        ),
        WindowsPlannedCondition::DestinationInterface(name) => storage.push_interface_index_field(
            FWPM_CONDITION_DESTINATION_INTERFACE_INDEX,
            interface_index(name)?,
        ),
    }
    Ok(())
}

/// What was installed for the last numeric threat plan: counting metadata the
/// daemon reports in firewall status so partial coverage is never silent.
#[derive(Clone, Debug, Default)]
pub struct WindowsThreatDiagnostics {
    /// Aggregated network/IP:port entries with rendered filters.
    pub enforced_entries: usize,
    /// Entries beyond `MAX_WINDOWS_THREAT_INDICATORS` that are not enforced.
    pub truncated_entries: usize,
    /// Enforced entries plus exceptions that produced no installed filter
    /// (for example an `if=` pin whose interface name did not resolve).
    pub dropped_filters: Vec<String>,
    /// Routed exceptions deliberately not rendered (MAC pins, Drop tail).
    pub skipped_exceptions: Vec<String>,
    /// Number of installed threat filters (drops plus exception permits).
    pub installed_filters: usize,
}

pub struct WindowsWfpFirewall {
    engine: HANDLE,
    session_key: GUID,
    filters: Vec<u64>,
    /// filterId → owning object (`rule:<id>`, `service:<id>`,
    /// `policy:<name>`, `threat:<direction>:<kind>:<value>`). WFP
    /// classification-drop net events report `matchedFilterId`; this map is
    /// the correlation substrate for rule/threat hit attribution once a net
    /// event subscriber is wired into the daemon.
    filter_owners: Vec<(u64, String)>,
    /// Rules the last apply deliberately left unenforced (for example a
    /// `program_sha256` pin that did not verify against the on-disk
    /// executable). Enforcement never silently broadens a pinned rule to a
    /// plain path match; the daemon surfaces these as status warnings.
    rule_warnings: Vec<String>,
    threat: Option<WindowsThreatDiagnostics>,
    threat_config: Option<ThreatFirewallConfig>,
    active: bool,
    event_state: Arc<Mutex<WindowsNetEventState>>,
    event_subscription: HANDLE,
    event_context: *const core::ffi::c_void,
    /// Aggregated hits already correlated from queued raw events. Raw events
    /// are converted before filter-owner state is replaced so a firewall
    /// reapply does not silently drop attribution for packets classified by
    /// the preceding ruleset generation.
    pending_threat_hits: Mutex<BTreeMap<(String, String), (u64, u64)>>,
    restore_net_event_collection: bool,
    net_event_warning: Option<String>,
}

impl Default for WindowsWfpFirewall {
    fn default() -> Self {
        Self {
            engine: ptr::null_mut(),
            session_key: GUID::from_u128(0),
            filters: Vec::new(),
            filter_owners: Vec::new(),
            rule_warnings: Vec::new(),
            threat: None,
            threat_config: None,
            active: false,
            event_state: Arc::new(Mutex::new(WindowsNetEventState::default())),
            event_subscription: ptr::null_mut(),
            event_context: ptr::null(),
            pending_threat_hits: Mutex::new(BTreeMap::new()),
            restore_net_event_collection: false,
            net_event_warning: None,
        }
    }
}

fn essential_dns_upstream_rules(
    upstream: &snm_core::EssentialDnsUpstream,
) -> Result<Vec<FirewallRule>, String> {
    if upstream.address.port() == 0 {
        return Err("essential DNS upstream port cannot be zero".into());
    }
    let base = FirewallRule {
        id: format!("essential-dns-{}", upstream.address),
        enabled: true,
        action: RuleAction::Allow,
        direction: RuleDirection::Outbound,
        remote_host: Some(upstream.address.ip().to_string()),
        remote_port: Some(upstream.address.port()),
        ..Default::default()
    };
    match upstream.protocol.as_str() {
        "tcp" => Ok(vec![FirewallRule {
            protocol: Some("tcp".into()),
            ..base
        }]),
        "udp" => Ok(vec![FirewallRule {
            protocol: Some("udp".into()),
            ..base
        }]),
        "tcp_udp" => Ok(vec![
            FirewallRule {
                id: format!("{}-tcp", base.id),
                protocol: Some("tcp".into()),
                ..base.clone()
            },
            FirewallRule {
                id: format!("{}-udp", base.id),
                protocol: Some("udp".into()),
                ..base
            },
        ]),
        protocol => Err(format!(
            "unsupported essential DNS upstream protocol {protocol:?}"
        )),
    }
}

impl WindowsWfpFirewall {
    fn open_engine() -> Result<(HANDLE, GUID), String> {
        // A fixed session key would make every concurrent SpaceNetMon engine
        // open collide (FWP_E_ALREADY_EXISTS). Generate a per-open UUID while
        // retaining it for the net-event subscription, which must identify
        // the exact owning session.
        let mut session_key = GUID::from_u128(0);
        let uuid_status = unsafe { UuidCreate(&mut session_key) };
        if !matches!(
            uuid_status,
            RPC_S_OK | RPC_S_UUID_LOCAL_ONLY | RPC_S_UUID_NO_ADDRESS
        ) {
            return Err(format!(
                "cannot generate a Windows Filtering Platform session key: RPC status {uuid_status}"
            ));
        }
        let mut name = wide("SpaceNetMon WFP session");
        let mut session = FWPM_SESSION0::default();
        session.sessionKey = session_key;
        session.displayData.name = name.as_mut_ptr();
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        let mut engine = ptr::null_mut();
        let result = unsafe { FwpmEngineOpen0(ptr::null(), 0, ptr::null(), &session, &mut engine) };
        if result == ERROR_SUCCESS && !engine.is_null() {
            Ok((engine, session_key))
        } else {
            Err(format!(
                "cannot open Windows Filtering Platform engine: error {result}"
            ))
        }
    }

    /// Engine options cannot be changed from a dynamic session
    /// (`FWP_E_DYNAMIC_SESSION_IN_PROGRESS`). Open a short-lived non-dynamic
    /// session solely for collection-state query/restore while keeping the
    /// filter-owning session dynamic.
    fn with_options_engine<T>(
        operation: impl FnOnce(HANDLE) -> Result<T, String>,
    ) -> Result<T, String> {
        let mut name = wide("SpaceNetMon WFP engine options");
        let mut session = FWPM_SESSION0::default();
        session.displayData.name = name.as_mut_ptr();
        let mut engine = ptr::null_mut();
        let result = unsafe { FwpmEngineOpen0(ptr::null(), 0, ptr::null(), &session, &mut engine) };
        if result != ERROR_SUCCESS || engine.is_null() {
            return Err(format!(
                "cannot open Windows Filtering Platform options session: error {result}"
            ));
        }
        let outcome = operation(engine);
        unsafe {
            FwpmEngineClose0(engine);
        }
        outcome
    }

    fn install_provider(&self) -> Result<(), String> {
        let mut name = wide("Space Net Monitor");
        let mut description = wide("Space Net Monitor firewall provider");
        let provider_key = PROVIDER_KEY;
        let mut provider = FWPM_PROVIDER0::default();
        provider.providerKey = provider_key;
        provider.displayData.name = name.as_mut_ptr();
        provider.displayData.description = description.as_mut_ptr();
        check(
            unsafe { FwpmProviderAdd0(self.engine, &provider, ptr::null_mut()) },
            "add WFP provider",
        )?;

        let mut subname = wide("Space Net Monitor rules");
        let mut subdescription = wide("Rules owned by Space Net Monitor");
        let sublayer_key = SUBLAYER_KEY;
        let mut sublayer = FWPM_SUBLAYER0::default();
        sublayer.subLayerKey = sublayer_key;
        sublayer.displayData.name = subname.as_mut_ptr();
        sublayer.displayData.description = subdescription.as_mut_ptr();
        let mut provider_key_for_sublayer = PROVIDER_KEY;
        sublayer.providerKey = &mut provider_key_for_sublayer;
        sublayer.weight = u16::MAX;
        check(
            unsafe { FwpmSubLayerAdd0(self.engine, &sublayer, ptr::null_mut()) },
            "add WFP sublayer",
        )
    }

    fn add_filter(&mut self, filter: &FWPM_FILTER0) -> Result<u64, String> {
        let mut id = 0u64;
        let result = unsafe { FwpmFilterAdd0(self.engine, filter, ptr::null_mut(), &mut id) };
        if result == ERROR_SUCCESS {
            self.filters.push(id);
            Ok(id)
        } else {
            Err(format!("add WFP filter failed with Windows error {result}"))
        }
    }

    fn net_event_collection_enabled(engine: HANDLE) -> Result<bool, String> {
        let mut value = ptr::null_mut();
        let result =
            unsafe { FwpmEngineGetOption0(engine, FWPM_ENGINE_COLLECT_NET_EVENTS, &mut value) };
        if result != ERROR_SUCCESS || value.is_null() {
            return Err(format!(
                "query WFP net-event collection failed with Windows error {result}"
            ));
        }
        let enabled = unsafe { (*value).r#type == FWP_UINT32 && (*value).Anonymous.uint32 != 0 };
        let mut memory = value.cast::<core::ffi::c_void>();
        unsafe {
            FwpmFreeMemory0(&mut memory);
        }
        Ok(enabled)
    }

    fn set_net_event_collection(engine: HANDLE, enabled: bool) -> Result<(), String> {
        let mut value = FWP_VALUE0::default();
        value.r#type = FWP_UINT32;
        value.Anonymous.uint32 = u32::from(enabled);
        check(
            unsafe { FwpmEngineSetOption0(engine, FWPM_ENGINE_COLLECT_NET_EVENTS, &value) },
            if enabled {
                "enable WFP net-event collection"
            } else {
                "restore WFP net-event collection"
            },
        )
    }

    /// Returns true when this process changed the persistent collection
    /// setting and therefore owes a restore on cleanup. Collection defaults
    /// to enabled on Windows, so this is normally only a query.
    fn ensure_net_event_collection() -> Result<bool, String> {
        Self::with_options_engine(|engine| {
            let was_enabled = Self::net_event_collection_enabled(engine)?;
            if !was_enabled {
                Self::set_net_event_collection(engine, true)?;
            }
            Ok(!was_enabled)
        })
    }

    fn restore_net_event_collection_disabled() -> Result<(), String> {
        Self::with_options_engine(|engine| Self::set_net_event_collection(engine, false))
    }

    /// Enable engine net-event collection when needed and subscribe before
    /// the filter transaction starts. `FwpmNetEventSubscribe0` is invalid
    /// inside a transaction, and subscribing before commit means drops of the
    /// newly installed filters cannot fall into an unobserved startup gap.
    /// Events that occurred before this daemon subscription are never
    /// replayed after a service restart.
    fn start_net_event_subscription(&mut self) -> Result<(), String> {
        if self.engine.is_null() || !self.event_subscription.is_null() {
            return Ok(());
        }
        self.restore_net_event_collection = false;
        self.restore_net_event_collection = Self::ensure_net_event_collection()?;

        let mut event_type = FWP_CONDITION_VALUE0::default();
        event_type.r#type = FWP_UINT32;
        event_type.Anonymous.uint32 = FWPM_NET_EVENT_TYPE_CLASSIFY_DROP as u32;
        let mut condition = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_NET_EVENT_TYPE,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: event_type,
        };
        let mut template = FWPM_NET_EVENT_ENUM_TEMPLATE0::default();
        // Subscriptions concern future events. Make the end of the template's
        // time range explicit instead of relying on zero as an undocumented
        // "unbounded" sentinel if the engine applies enumeration semantics.
        template.endTime.dwLowDateTime = u32::MAX;
        template.endTime.dwHighDateTime = u32::MAX;
        template.numFilterConditions = 1;
        template.filterCondition = &mut condition;
        let mut subscription = FWPM_NET_EVENT_SUBSCRIPTION0::default();
        subscription.enumTemplate = &mut template;
        subscription.sessionKey = self.session_key;

        let context = Arc::into_raw(Arc::clone(&self.event_state));
        let mut handle = ptr::null_mut();
        let result = unsafe {
            FwpmNetEventSubscribe0(
                self.engine,
                &subscription,
                Some(classification_drop_callback),
                context.cast::<core::ffi::c_void>(),
                &mut handle,
            )
        };
        if result == ERROR_SUCCESS && !handle.is_null() {
            self.event_subscription = handle;
            self.event_context = context.cast::<core::ffi::c_void>();
            return Ok(());
        }
        // No subscription owns the context reference. It is safe to reclaim
        // immediately because no callback can have been attached by the failed call.
        drop(unsafe { Arc::from_raw(context) });
        if self.restore_net_event_collection {
            let _ = Self::restore_net_event_collection_disabled();
            self.restore_net_event_collection = false;
        }
        Err(format!(
            "subscribe to WFP classification-drop net events failed with Windows error {result}"
        ))
    }

    /// Stop event delivery before replacing/deleting filters. The WFP
    /// unsubscribe call waits for an in-flight callback; this method never
    /// holds the event-state mutex while calling it, avoiding that documented
    /// deadlock shape. If unsubscribe itself fails, the context Arc reference
    /// is deliberately left unreclaimed rather than risking use-after-free;
    /// that bounded one-reference leak is preferable to unsafe lifetime
    /// guessing and is reported as an error.
    fn stop_net_event_subscription(&mut self) -> Vec<String> {
        let mut errors = Vec::new();
        if !self.event_subscription.is_null() {
            let result = unsafe { FwpmNetEventUnsubscribe0(self.engine, self.event_subscription) };
            if result == ERROR_SUCCESS {
                self.event_subscription = ptr::null_mut();
                if !self.event_context.is_null() {
                    let context = self.event_context.cast::<Mutex<WindowsNetEventState>>();
                    self.event_context = ptr::null();
                    drop(unsafe { Arc::from_raw(context) });
                }
            } else {
                errors.push(format!(
                    "unsubscribe WFP classification-drop net events: error {result}"
                ));
            }
        }
        if self.restore_net_event_collection {
            if let Err(error) = Self::restore_net_event_collection_disabled() {
                errors.push(error);
            }
            self.restore_net_event_collection = false;
        }
        errors
    }

    /// Correlate currently queued raw classification drops into the pending
    /// aggregate. This is separate from the status drain so `clear_all` can
    /// convert the previous ruleset generation's events while its filterId
    /// owners and synchronized indicator snapshot are still available.
    /// Foreign filter IDs are expected because subscriptions are engine-wide;
    /// they are discarded here rather than counted as unresolved SpaceNetMon
    /// threat drops.
    fn record_queued_net_events(&self) {
        let events = {
            let mut state = lock_event_state(&self.event_state);
            state.queued.drain(..).collect::<Vec<_>>()
        };
        if events.is_empty() {
            return;
        }
        let Some(threat) = self.threat_config.as_ref() else {
            return;
        };
        let index = snm_core::ThreatIndicatorIndex::build(threat);
        let owners = self
            .filter_owners
            .iter()
            .map(|(id, owner)| (*id, owner.as_str()))
            .collect::<HashMap<_, _>>();
        let mut unresolved = 0_u64;
        let mut pending = lock_pending_threat_hits(&self.pending_threat_hits);
        for event in events {
            let Some(owner) = owners.get(&event.filter_id).copied() else {
                continue;
            };
            match crate::windows_plan::correlate_windows_classification_drop(
                owner,
                &index,
                event.local_addr,
                event.remote_addr,
                event.local_port,
                event.remote_port,
            ) {
                crate::windows_plan::WindowsThreatCorrelation::Hits(hits) => {
                    for (kind, value) in hits {
                        let entry = pending.entry((kind, value)).or_insert((0, 0));
                        entry.0 = entry.0.saturating_add(1);
                        entry.1 = entry.1.max(event.unix_ms);
                    }
                }
                crate::windows_plan::WindowsThreatCorrelation::Unresolved(_) => {
                    unresolved = unresolved.saturating_add(1);
                }
                crate::windows_plan::WindowsThreatCorrelation::NotThreat
                | crate::windows_plan::WindowsThreatCorrelation::NotDrop => {}
            }
        }
        drop(pending);
        if unresolved > 0 {
            let mut state = lock_event_state(&self.event_state);
            state.unresolved_events = state.unresolved_events.saturating_add(unresolved);
        }
    }

    /// Drain newly correlated hits since the previous status poll. Raw events
    /// are bounded by `MAX_WINDOWS_NET_EVENTS_QUEUED`; the aggregate output is
    /// additionally bounded by the synchronized indicator count.
    pub fn threat_indicator_hits(&self) -> Vec<ThreatIndicatorHit> {
        self.record_queued_net_events();
        let mut pending = lock_pending_threat_hits(&self.pending_threat_hits);
        std::mem::take(&mut *pending)
            .into_iter()
            .map(
                |((kind, value), (count, last_unix_ms))| ThreatIndicatorHit {
                    kind,
                    value,
                    count,
                    last_unix_ms,
                },
            )
            .collect()
    }

    /// Explicit attribution degradation warnings: subscription failure,
    /// bounded-queue overflow, and drops that matched a threat filter but
    /// lacked enough event tuple information for honest correlation.
    pub fn net_event_attribution_warnings(&self) -> Vec<String> {
        let mut warnings = Vec::new();
        if let Some(error) = &self.net_event_warning {
            warnings.push(format!(
                "Windows threat-hit attribution is unavailable: {error}; enforcement is unaffected"
            ));
        }
        let state = lock_event_state(&self.event_state);
        if state.overflowed_events > 0 {
            warnings.push(format!(
                "Windows threat-hit attribution dropped {} classification event(s) because the bounded {}-event queue overflowed; enforcement is unaffected",
                state.overflowed_events, MAX_WINDOWS_NET_EVENTS_QUEUED
            ));
        }
        if state.unresolved_events > 0 {
            warnings.push(format!(
                "Windows threat-hit attribution could not resolve {} threat-drop event(s) to a synchronized indicator; those hits are omitted rather than guessed",
                state.unresolved_events
            ));
        }
        warnings
    }

    #[allow(clippy::too_many_arguments)]
    pub fn apply_config(
        &mut self,
        rules: &[FirewallRule],
        inbound_services: &[InboundService],
        input_policy: FirewallInputPolicy,
        mode: FirewallMode,
        essential_dns_upstreams: &[snm_core::EssentialDnsUpstream],
        dns: &snm_core::DnsAnswerSnapshot,
        forwarding: &FirewallForwardingConfig,
        threat: &ThreatFirewallConfig,
    ) -> Result<(), String> {
        if matches!(mode, FirewallMode::Ask) {
            return Err(
                "Windows Ask mode is unsupported: userspace WFP filters cannot hold pending packets like Linux NFQUEUE — prompting needs a kernel callout driver that SpaceNetMon does not install; use SilentDeny to refuse unmatched outbound traffic"
                    .into(),
            );
        }
        if matches!(input_policy, FirewallInputPolicy::Reject) {
            return Err(
                "Windows WFP cannot emit TCP resets/ICMP unreachable responses at ALE layers; input Reject policy is unsupported"
                    .into(),
            );
        }
        self.clear_all().ok();
        let (engine, session_key) = Self::open_engine()?;
        self.engine = engine;
        self.session_key = session_key;
        self.net_event_warning = None;
        if threat.enabled
            && threat.indicator_count() > 0
            && let Err(error) = self.start_net_event_subscription()
        {
            self.net_event_warning = Some(error);
        }
        if let Err(error) = check(
            unsafe { FwpmTransactionBegin0(self.engine, 0) },
            "begin WFP transaction",
        ) {
            // Same cleanup contract as the abort paths below: an early
            // failure must not leave the engine-wide subscription or the
            // collection-setting change behind while the daemon object waits
            // for a later retry.
            let cleanup_errors = self.stop_net_event_subscription();
            self.record_queued_net_events();
            if cleanup_errors.is_empty() {
                return Err(error);
            }
            return Err(format!("{error}; cleanup: {}", cleanup_errors.join("; ")));
        }
        let mut outcome = self.apply_config_inside_transaction(
            rules,
            inbound_services,
            input_policy,
            mode,
            essential_dns_upstreams,
            dns,
            forwarding,
            threat,
        );
        if outcome.is_ok() {
            if let Err(error) = check(
                unsafe { FwpmTransactionCommit0(self.engine) },
                "commit WFP transaction",
            ) {
                let _ = unsafe { FwpmTransactionAbort0(self.engine) };
                // A failed apply must not leave an engine-wide subscription or
                // a persistent collection-setting change behind merely because
                // the daemon object remains alive for a later retry.
                let cleanup_errors = self.stop_net_event_subscription();
                self.filters.clear();
                self.filter_owners.clear();
                self.rule_warnings.clear();
                self.threat = None;
                self.threat_config = None;
                self.record_queued_net_events();
                if cleanup_errors.is_empty() {
                    return Err(error);
                }
                return Err(format!("{error}; cleanup: {}", cleanup_errors.join("; ")));
            }
            self.active = true;
        } else {
            let _ = unsafe { FwpmTransactionAbort0(self.engine) };
            let cleanup_errors = self.stop_net_event_subscription();
            self.filters.clear();
            self.filter_owners.clear();
            self.rule_warnings.clear();
            self.threat = None;
            self.threat_config = None;
            self.record_queued_net_events();
            if !cleanup_errors.is_empty()
                && let Err(error) = &mut outcome
            {
                error.push_str(&format!("; cleanup: {}", cleanup_errors.join("; ")));
            }
        }
        outcome
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_config_inside_transaction(
        &mut self,
        rules: &[FirewallRule],
        inbound_services: &[InboundService],
        input_policy: FirewallInputPolicy,
        mode: FirewallMode,
        essential_dns_upstreams: &[snm_core::EssentialDnsUpstream],
        dns: &snm_core::DnsAnswerSnapshot,
        forwarding: &FirewallForwardingConfig,
        threat: &ThreatFirewallConfig,
    ) -> Result<(), String> {
        self.install_provider()?;
        // DNS upstreams are connectivity essentials. They deliberately sit
        // above user rules, matching the Linux/macOS backends, so SilentDeny
        // cannot sever the resolver path needed for hostname-rule expansion.
        for upstream in essential_dns_upstreams {
            for rule in essential_dns_upstream_rules(upstream)? {
                self.add_rule_filters(&rule, dns, crate::windows_plan::WFP_WEIGHT_ESSENTIALS)?;
            }
        }
        let ordered_rules = snm_core::ordered_firewall_rules(rules)
            .into_iter()
            .filter(|rule| rule.enabled)
            .collect::<Vec<_>>();
        let rule_count = ordered_rules.len() as u64;
        for (index, rule) in ordered_rules.into_iter().enumerate() {
            // WFP evaluates higher weights first. Encode the shared firewall
            // precedence order explicitly in priority bands so numeric threat
            // drops sit between high-priority user exceptions (above) and
            // normal user rules (below), mirroring the Linux output chain.
            // Service allows stay below user rules and default-deny filters
            // stay at weight zero.
            let band = if matches!(rule.priority, snm_core::RulePriority::High) {
                crate::windows_plan::WFP_WEIGHT_RULE_HIGH
            } else {
                crate::windows_plan::WFP_WEIGHT_RULE_NORMAL
            };
            let weight = band + rule_count.saturating_sub(index as u64);
            self.add_rule_filters(rule, dns, weight)?;
        }
        for service in inbound_services.iter().filter(|service| service.enabled) {
            self.add_service_filters(service)?;
        }
        if !matches!(input_policy, FirewallInputPolicy::AllowAll) {
            self.add_default_block(false)?;
        }
        if matches!(mode, FirewallMode::SilentDeny) {
            self.add_default_block(true)?;
        }
        if forwarding.enabled {
            forwarding.validate()?;
            self.add_forwarded_device_filters(forwarding)?;
            match forwarding.policy {
                ForwardingPolicy::Accept => {}
                ForwardingPolicy::Drop => self.add_forwarding_block()?,
                ForwardingPolicy::Reject => {
                    return Err(
                        "Windows WFP cannot emit forwarding rejects; use the Drop forwarding policy"
                            .into(),
                    );
                }
            }
        }
        self.add_threat_filters(threat, forwarding)?;
        Ok(())
    }

    /// Install forwarded-device filters. Unlike routed threat exceptions,
    /// interface-resolution failure is fatal here: silently skipping a Drop
    /// rule would fail open, while silently skipping an Allow under an
    /// accept policy would misstate enforcement.
    fn add_forwarded_device_filters(
        &mut self,
        forwarding: &FirewallForwardingConfig,
    ) -> Result<(), String> {
        for (index, rule) in forwarding.device_rules.iter().enumerate() {
            let planned = crate::windows_plan::plan_windows_forwarded_device_rule_filters(
                rule,
                &forwarding.zones,
                index,
            )
            .map_err(|error| format!("forwarded-device rule {:?}: {error}", rule.id))?;
            for filter_plan in &planned {
                let mut storage = ConditionStorage::default();
                for condition in &filter_plan.conditions {
                    push_planned_condition(&mut storage, condition)?;
                }
                let mut name = wide(&filter_plan.name);
                let mut description = wide("SpaceNetMon forwarded-device rule");
                let mut filter = FWPM_FILTER0::default();
                filter.filterKey = GUID::from_u128(crate::windows_plan::windows_filter_key(
                    &filter_plan.key_seed,
                ));
                filter.displayData.name = name.as_mut_ptr();
                filter.displayData.description = description.as_mut_ptr();
                let mut provider_key_for_filter = PROVIDER_KEY;
                filter.providerKey = &mut provider_key_for_filter;
                filter.layerKey = planned_layer_guid(filter_plan.layer);
                filter.subLayerKey = SUBLAYER_KEY;
                filter.numFilterConditions = storage.conditions.len() as u32;
                filter.filterCondition = if storage.conditions.is_empty() {
                    ptr::null_mut()
                } else {
                    storage.conditions.as_mut_ptr()
                };
                filter.action.r#type = if filter_plan.permit {
                    FWP_ACTION_PERMIT
                } else {
                    FWP_ACTION_BLOCK
                };
                let mut weight_value = filter_plan.weight;
                filter.weight.r#type = FWP_UINT64;
                filter.weight.Anonymous.uint64 = &mut weight_value;
                let id = self.add_filter(&filter)?;
                self.filter_owners
                    .push((id, format!("forwarded-device:{}", rule.id)));
            }
        }
        Ok(())
    }

    /// Install the planned numeric threat enforcement filters. WFP has no
    /// set object, so each aggregated indicator is one block filter per
    /// direction at ALE and IPFORWARD layers with deterministic filter keys
    /// and attribution metadata for net-event correlation.
    fn add_threat_filters(
        &mut self,
        threat: &ThreatFirewallConfig,
        forwarding: &FirewallForwardingConfig,
    ) -> Result<(), String> {
        let plan = crate::windows_plan::plan_windows_threat_enforcement(threat, forwarding)?;
        let mut diagnostics = WindowsThreatDiagnostics {
            enforced_entries: plan.enforced_entries,
            truncated_entries: plan.truncated_entries,
            dropped_filters: Vec::new(),
            skipped_exceptions: plan.skipped_exceptions.clone(),
            installed_filters: 0,
        };
        for planned in &plan.filters {
            self.add_planned_threat_filter(planned, &mut diagnostics)?;
        }
        diagnostics.installed_filters = plan
            .filters
            .len()
            .saturating_sub(diagnostics.dropped_filters.len());
        self.threat = Some(diagnostics);
        self.threat_config =
            (threat.enabled && threat.indicator_count() > 0).then(|| threat.clone());
        Ok(())
    }

    fn add_planned_threat_filter(
        &mut self,
        planned: &PlannedWfpFilter,
        diagnostics: &mut WindowsThreatDiagnostics,
    ) -> Result<(), String> {
        let mut storage = ConditionStorage::default();
        for condition in &planned.conditions {
            match push_planned_condition(&mut storage, condition) {
                Ok(()) => {}
                // An `if=` pin that cannot resolve must not silently broaden
                // the exception to a plain source match: skip the permit
                // entirely (fail-closed, more blocking) and report it.
                Err(error) if planned.permit => {
                    diagnostics.dropped_filters.push(format!(
                        "{} ({error})",
                        planned
                            .attribution
                            .as_ref()
                            .map_or_else(|| planned.name.clone(), |owner| owner.value.clone())
                    ));
                    return Ok(());
                }
                Err(error) => return Err(error),
            }
        }
        let mut name = wide(&planned.name);
        let mut description = wide(if planned.permit {
            "SpaceNetMon routed threat-firewall source exception"
        } else {
            "SpaceNetMon synchronized threat-intelligence drop"
        });
        let mut filter = FWPM_FILTER0::default();
        filter.filterKey =
            GUID::from_u128(crate::windows_plan::windows_filter_key(&planned.key_seed));
        filter.displayData.name = name.as_mut_ptr();
        filter.displayData.description = description.as_mut_ptr();
        let mut provider_key_for_filter = PROVIDER_KEY;
        filter.providerKey = &mut provider_key_for_filter;
        filter.layerKey = planned_layer_guid(planned.layer);
        filter.subLayerKey = SUBLAYER_KEY;
        filter.numFilterConditions = storage.conditions.len() as u32;
        filter.filterCondition = if storage.conditions.is_empty() {
            ptr::null_mut()
        } else {
            storage.conditions.as_mut_ptr()
        };
        filter.action.r#type = if planned.permit {
            FWP_ACTION_PERMIT
        } else {
            FWP_ACTION_BLOCK
        };
        let mut weight_value = planned.weight;
        filter.weight.r#type = FWP_UINT64;
        filter.weight.Anonymous.uint64 = &mut weight_value;
        let id = self.add_filter(&filter)?;
        if let Some(owner) = &planned.attribution {
            self.filter_owners.push((
                id,
                format!("threat:{}:{}:{}", owner.direction, owner.kind, owner.value),
            ));
        }
        Ok(())
    }

    fn add_rule_filters(
        &mut self,
        rule: &FirewallRule,
        dns: &snm_core::DnsAnswerSnapshot,
        weight: u64,
    ) -> Result<(), String> {
        let action = match crate::windows_plan::windows_rule_support(rule)
            .map_err(|error| format!("firewall rule {:?}: {error}", rule.id))?
        {
            crate::windows_plan::WindowsRuleAction::Permit => FWP_ACTION_PERMIT,
            crate::windows_plan::WindowsRuleAction::Block => FWP_ACTION_BLOCK,
        };
        // A SHA-256 executable pin cannot be a WFP condition: ALE_APP_ID is
        // a process-image path match. The pin is therefore verified against
        // the on-disk executable at apply time; a rule whose pin does not
        // verify stays unenforced and is reported rather than broadened to a
        // plain path match.
        if let Some(reason) = crate::windows_plan::windows_program_pin_error(rule) {
            self.rule_warnings.push(format!(
                "firewall rule {:?} stays unenforced: {reason}",
                rule.id
            ));
            return Ok(());
        }
        let symbolic_destination = rule
            .remote_host
            .as_deref()
            .map(str::trim)
            .is_some_and(|host| {
                !host.is_empty()
                    && !host.eq_ignore_ascii_case("any")
                    && !host.eq_ignore_ascii_case("lan")
                    && !host.eq_ignore_ascii_case("localhost")
                    && host.parse::<IpAddr>().is_err()
                    && !host.contains('/')
            });
        let mut addresses = host_addresses(rule, dns)?;
        if addresses.is_empty() {
            if symbolic_destination {
                return Ok(());
            }
            addresses.push(("0.0.0.0".parse().unwrap(), 0));
            addresses.push(("::".parse().unwrap(), 0));
        }
        let mut ports = rule.remote_ports.clone();
        if let Some(port) = rule.remote_port
            && !ports.iter().any(|r| r.start == port && r.end == port)
        {
            ports.push(snm_core::PortRange::single(port));
        }
        if ports
            .iter()
            .any(|range| range.start == 0 || range.start > range.end)
        {
            return Err(format!(
                "invalid destination port range in Windows firewall rule {:?}",
                rule.id
            ));
        }
        if ports.is_empty() {
            ports.push(snm_core::PortRange {
                start: 1,
                end: 65535,
            });
        }
        for outbound in match rule.direction {
            RuleDirection::Outbound => vec![true],
            RuleDirection::Inbound => vec![false],
            RuleDirection::Both => vec![true, false],
        } {
            for (ip, bits) in &addresses {
                let protocol_lower = rule
                    .protocol
                    .as_deref()
                    .unwrap_or("any")
                    .to_ascii_lowercase();
                if protocol_lower == "icmp" && ip.is_ipv6() {
                    continue;
                }
                if matches!(protocol_lower.as_str(), "icmpv6" | "icmp6") && ip.is_ipv4() {
                    continue;
                }
                for port in &ports {
                    let mut storage = ConditionStorage {
                        conditions: Vec::new(),
                        v4: Vec::with_capacity(1),
                        v6: Vec::with_capacity(1),
                        ranges: Vec::with_capacity(1),
                        blobs: Vec::with_capacity(1),
                        security_descriptors: Vec::new(),
                        security_descriptor_blobs: Vec::new(),
                    };
                    if !matches!((ip, *bits), (IpAddr::V4(_), 0) | (IpAddr::V6(_), 0)) {
                        match ip {
                            IpAddr::V4(v4) => storage.push_v4(*v4, *bits),
                            IpAddr::V6(v6) => storage.push_v6(*v6, *bits),
                        }
                    }
                    let protocol = protocol_lower.clone();
                    if !matches!(protocol.as_str(), "any" | "") {
                        storage.push_protocol(&protocol)?;
                    }
                    if !(port.start == 1 && port.end == 65535) {
                        storage.push_port_range(
                            if outbound {
                                FWPM_CONDITION_IP_REMOTE_PORT
                            } else {
                                FWPM_CONDITION_IP_LOCAL_PORT
                            },
                            *port,
                        );
                    }
                    if let Some(interface) = rule.interface.as_deref().map(str::trim)
                        && !interface.is_empty()
                        && !interface.eq_ignore_ascii_case("any")
                    {
                        storage.push_interface_index(interface_index(interface)?);
                    }
                    if let Some(user) = rule.user.as_deref().map(str::trim)
                        && !user.is_empty()
                        && !user.eq_ignore_ascii_case("any")
                    {
                        storage.push_user_id(user)?;
                    }
                    if let Some(program) = rule.program.as_deref() {
                        storage.push_app_id(program)?;
                    }
                    let mut name = wide(&format!("SpaceNetMon {}", rule.id));
                    let mut description = wide(&rule.note);
                    let mut filter = FWPM_FILTER0::default();
                    filter.displayData.name = name.as_mut_ptr();
                    filter.displayData.description = description.as_mut_ptr();
                    let mut provider_key_for_filter = PROVIDER_KEY;
                    filter.providerKey = &mut provider_key_for_filter;
                    filter.layerKey = layer_for(outbound, ip.is_ipv6());
                    filter.subLayerKey = SUBLAYER_KEY;
                    filter.numFilterConditions = storage.conditions.len() as u32;
                    filter.filterCondition = if storage.conditions.is_empty() {
                        ptr::null_mut()
                    } else {
                        storage.conditions.as_mut_ptr()
                    };
                    filter.action.r#type = action;
                    let mut weight_value = weight;
                    filter.weight.r#type = FWP_UINT64;
                    filter.weight.Anonymous.uint64 = &mut weight_value;
                    let id = self.add_filter(&filter)?;
                    self.filter_owners.push((id, format!("rule:{}", rule.id)));
                }
            }
        }
        Ok(())
    }

    fn add_service_filters(&mut self, service: &InboundService) -> Result<(), String> {
        let mut rule = FirewallRule {
            id: format!("inbound-service-{}", service.id),
            enabled: true,
            action: RuleAction::Allow,
            direction: RuleDirection::Inbound,
            remote_host: match &service.source {
                snm_core::InboundSource::Anyone => None,
                snm_core::InboundSource::Lan => Some("lan".into()),
                snm_core::InboundSource::Cidr { cidr } => Some(cidr.clone()),
            },
            remote_ports: service.ports.clone(),
            interface: service.interface.clone(),
            protocol: Some(match service.protocol.as_str() {
                "tcp_udp" => "tcp".into(),
                other => other.into(),
            }),
            ..Default::default()
        };
        if service.protocol == "tcp_udp" {
            rule.protocol = Some("tcp".into());
            self.add_rule_filters(&rule, &snm_core::DnsAnswerSnapshot::new(), 500)?;
            rule.protocol = Some("udp".into());
            self.add_rule_filters(&rule, &snm_core::DnsAnswerSnapshot::new(), 500)
        } else if service.protocol == "icmp" {
            rule.protocol = Some("icmp".into());
            self.add_rule_filters(&rule, &snm_core::DnsAnswerSnapshot::new(), 500)?;
            rule.protocol = Some("icmpv6".into());
            self.add_rule_filters(&rule, &snm_core::DnsAnswerSnapshot::new(), 500)
        } else {
            self.add_rule_filters(&rule, &snm_core::DnsAnswerSnapshot::new(), 500)
        }
    }

    fn add_default_block(&mut self, outbound: bool) -> Result<(), String> {
        for v6 in [false, true] {
            let mut name = wide(if outbound {
                "SpaceNetMon default outbound block"
            } else {
                "SpaceNetMon default inbound block"
            });
            let mut filter = FWPM_FILTER0::default();
            filter.displayData.name = name.as_mut_ptr();
            let mut provider_key_for_filter = PROVIDER_KEY;
            filter.providerKey = &mut provider_key_for_filter;
            filter.layerKey = layer_for(outbound, v6);
            filter.subLayerKey = SUBLAYER_KEY;
            let mut weight_value = 0u64;
            filter.weight.r#type = FWP_UINT64;
            filter.weight.Anonymous.uint64 = &mut weight_value;
            filter.action.r#type = FWP_ACTION_BLOCK;
            let id = self.add_filter(&filter)?;
            self.filter_owners.push((
                id,
                if outbound {
                    "policy:default-outbound".into()
                } else {
                    "policy:default-inbound".into()
                },
            ));
        }
        Ok(())
    }

    fn add_forwarding_block(&mut self) -> Result<(), String> {
        for layer in [FWPM_LAYER_IPFORWARD_V4, FWPM_LAYER_IPFORWARD_V6] {
            let mut name = wide("SpaceNetMon forwarding drop");
            let mut filter = FWPM_FILTER0::default();
            filter.displayData.name = name.as_mut_ptr();
            let mut provider_key_for_filter = PROVIDER_KEY;
            filter.providerKey = &mut provider_key_for_filter;
            filter.layerKey = layer;
            filter.subLayerKey = SUBLAYER_KEY;
            let mut weight_value = 0u64;
            filter.weight.r#type = FWP_UINT64;
            filter.weight.Anonymous.uint64 = &mut weight_value;
            filter.action.r#type = FWP_ACTION_BLOCK;
            let id = self.add_filter(&filter)?;
            self.filter_owners
                .push((id, "policy:forwarding-drop".into()));
        }
        Ok(())
    }

    pub fn clear_all(&mut self) -> Result<(), String> {
        let mut errors = Vec::new();
        if !self.engine.is_null() {
            // Remove the drop filters before unsubscribing so no new events
            // are generated for this ruleset generation. Unsubscribe then
            // waits for in-flight callbacks; only after that point is it
            // meaningful to correlate the raw queue, because the owner map
            // below is about to be replaced.
            for id in self.filters.drain(..) {
                let result = unsafe { FwpmFilterDeleteById0(self.engine, id) };
                if result != ERROR_SUCCESS {
                    errors.push(format!("delete WFP filter {id}: error {result}"));
                }
            }
            errors.extend(self.stop_net_event_subscription());
            self.record_queued_net_events();
            for (kind, key) in [("sublayer", SUBLAYER_KEY), ("provider", PROVIDER_KEY)] {
                let result = if kind == "sublayer" {
                    unsafe { FwpmSubLayerDeleteByKey0(self.engine, &key) }
                } else {
                    unsafe { FwpmProviderDeleteByKey0(self.engine, &key) }
                };
                if result != ERROR_SUCCESS {
                    errors.push(format!(
                        "delete WFP {kind} {}: error {result}",
                        guid_text(&key)
                    ));
                }
            }
            unsafe { FwpmEngineClose0(self.engine) };
            self.engine = ptr::null_mut();
            self.session_key = GUID::from_u128(0);
            // Subscriptions are automatically canceled when their session
            // terminates even if the explicit unsubscribe call failed. After
            // the close it is therefore safe to reclaim any unreclaimed
            // callback context reference; keeping it would turn every repeat
            // of that rare RPC failure into a growing leak.
            if !self.event_context.is_null() {
                let context = self.event_context.cast::<Mutex<WindowsNetEventState>>();
                self.event_context = ptr::null();
                self.event_subscription = ptr::null_mut();
                drop(unsafe { Arc::from_raw(context) });
            }
        } else {
            errors.extend(self.stop_net_event_subscription());
            self.record_queued_net_events();
        }
        self.filter_owners.clear();
        self.rule_warnings.clear();
        self.threat = None;
        self.threat_config = None;
        self.active = false;
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Diagnostics for the numeric threat plan of the most recent successful
    /// apply (bounded enforcement, truncation, skipped exceptions).
    /// `None` when no apply has installed threat filters.
    pub fn threat_diagnostics(&self) -> Option<&WindowsThreatDiagnostics> {
        self.threat.as_ref()
    }

    /// filterId → owning rule/policy/threat indicator, the correlation map
    /// needed to turn WFP classification net events into hit counts.
    pub fn filter_hit_owners(&self) -> &[(u64, String)] {
        &self.filter_owners
    }

    /// Rules the last apply deliberately left unenforced, with reasons.
    /// Currently limited to `program_sha256` pins that did not verify
    /// against the on-disk executable at apply time.
    pub fn rule_warnings(&self) -> &[String] {
        &self.rule_warnings
    }
}

// The WFP engine handle is owned exclusively by this value. Moving that
// ownership to another thread is safe; concurrent access is not exposed because
// the type does not implement Sync and all mutating operations require &mut.
unsafe impl Send for WindowsWfpFirewall {}

impl Drop for WindowsWfpFirewall {
    fn drop(&mut self) {
        let _ = self.clear_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn condition_payload_pointers_survive_storage_growth() {
        let mut storage = ConditionStorage::default();
        storage.push_v4("192.0.2.1".parse().unwrap(), 32);
        for octet in 2..80 {
            storage.push_v4(std::net::Ipv4Addr::new(192, 0, 2, octet), 32);
        }
        storage.push_port_range(
            FWPM_CONDITION_IP_REMOTE_PORT,
            snm_core::PortRange { start: 80, end: 90 },
        );
        for port in 100..180u16 {
            storage.push_port_range(
                FWPM_CONDITION_IP_REMOTE_PORT,
                snm_core::PortRange {
                    start: port,
                    end: port,
                },
            );
        }
        // Dereferencing the first condition pointers after repeated vector
        // growth must still yield the originally stored payload bytes. This
        // regression test is host-independent because it does not call WFP.
        unsafe {
            let first = storage.conditions[0].conditionValue.Anonymous.v4AddrMask;
            assert_eq!((*first).addr, u32::from_be_bytes([192, 0, 2, 1]));
            let first_range = storage
                .conditions
                .iter()
                .find_map(|condition| {
                    (condition.matchType == FWP_MATCH_RANGE)
                        .then_some(condition.conditionValue.Anonymous.rangeValue)
                })
                .unwrap();
            assert_eq!((*first_range).valueLow.Anonymous.uint16, 80);
        }
    }
    #[test]
    fn invalid_hostname_rules_are_rejected_instead_of_dormant() {
        let rule = FirewallRule {
            id: "bad-host".into(),
            enabled: true,
            remote_host: Some("bad host".into()),
            ..Default::default()
        };
        assert!(
            host_addresses(&rule, &snm_core::DnsAnswerSnapshot::new())
                .unwrap_err()
                .contains("destination hostname")
        );
    }

    #[test]
    fn essential_dns_upstreams_expand_to_exact_scoped_rules() {
        let upstream = snm_core::EssentialDnsUpstream {
            address: "192.0.2.53:853".parse().unwrap(),
            protocol: "tcp_udp".into(),
        };
        let rules = essential_dns_upstream_rules(&upstream).unwrap();
        assert_eq!(rules.len(), 2);
        assert!(rules.iter().all(|rule| {
            rule.enabled
                && matches!(rule.action, RuleAction::Allow)
                && matches!(rule.direction, RuleDirection::Outbound)
                && rule.remote_host.as_deref() == Some("192.0.2.53")
                && rule.remote_port == Some(853)
        }));
        assert_eq!(rules[0].protocol.as_deref(), Some("tcp"));
        assert_eq!(rules[1].protocol.as_deref(), Some("udp"));
    }
}
