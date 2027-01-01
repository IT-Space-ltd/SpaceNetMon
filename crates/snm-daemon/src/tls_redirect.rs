#[cfg(target_os = "linux")]
use crate::state::{ErrorContextExt, state_dir};
#[cfg(all(target_os = "linux", feature = "tls-inspection"))]
use snm_core::PortRange;
#[cfg(feature = "tls-inspection")]
use snm_core::TlsInspectionConfig;
#[cfg(all(target_os = "linux", feature = "tls-inspection"))]
use std::fmt::Write as _;
#[cfg(target_os = "linux")]
use std::process::Command;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(target_os = "linux")]
pub const TLS_REDIRECT_TABLE: &str = "spacenetmon_tls";
#[cfg(all(target_os = "linux", feature = "tls-inspection"))]
pub const TLS_UPSTREAM_MARK: u32 = 0x534e_544c;
#[cfg(target_os = "linux")]
static REDIRECT_ACTIVE: AtomicBool = AtomicBool::new(false);
#[cfg(target_os = "linux")]
static LAN_UDP443_FALLBACK_ACTIVE: AtomicBool = AtomicBool::new(false);

/// How the QUIC/HTTP3 part of the TLS table should be enforced.
#[cfg(all(target_os = "linux", feature = "tls-inspection"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuicRule {
    /// No QUIC rules at all.
    Disabled,
    /// Legacy broad UDP/443 reject. This is only a degraded fallback used
    /// when the userspace scoped classifier cannot run and the configuration
    /// is not fail-closed; it does not distinguish domains.
    BroadBlock,
    /// Queue long-header UDP/443 packets to the userspace classifier, which
    /// then applies the TLS domain scope per flow. `fail_open` adds the
    /// kernel `bypass` flag so packets pass when no listener is bound;
    /// fail-closed configuration omits it so those packets drop instead.
    Classify { queue_num: u16, fail_open: bool },
}

#[cfg(all(target_os = "linux", feature = "tls-inspection"))]
impl QuicRule {
    fn wants_rules(self) -> bool {
        !matches!(self, QuicRule::Disabled)
    }
}

#[cfg(all(target_os = "linux", feature = "tls-inspection"))]
pub fn redirect_active() -> bool {
    REDIRECT_ACTIVE.load(Ordering::SeqCst)
}

#[cfg(all(target_os = "linux", feature = "tls-inspection"))]
pub fn lan_udp443_fallback_active() -> bool {
    LAN_UDP443_FALLBACK_ACTIVE.load(Ordering::SeqCst)
}

#[cfg(all(not(target_os = "linux"), feature = "tls-inspection"))]
pub fn lan_udp443_fallback_active() -> bool {
    false
}

#[cfg(all(target_os = "linux", feature = "tls-inspection"))]
fn port_ranges_for_redirect(config: &TlsInspectionConfig) -> Result<Vec<PortRange>, String> {
    let mut ranges = Vec::<PortRange>::new();
    for entry in &config.scope {
        if !entry.enabled {
            continue;
        }
        if entry.ports.is_empty() {
            return Err(format!(
                "TLS scope {:?} applies to all ports; transparent redirection requires explicit TCP port ranges",
                entry.id
            ));
        }
        for range in &entry.ports {
            if range.start == 0 || range.start > range.end {
                return Err(format!(
                    "TLS scope {:?} has an invalid transparent redirection port range",
                    entry.id
                ));
            }
            if !ranges.contains(range) {
                ranges.push(*range);
            }
        }
    }
    ranges.sort_by_key(|range| (range.start, range.end));
    ranges.dedup();
    if ranges.is_empty() {
        return Err("transparent TLS redirection needs at least one enabled scope".into());
    }
    if ranges.len() > 64 {
        return Err("transparent TLS redirection supports at most 64 distinct port ranges".into());
    }
    Ok(ranges)
}

/// Forwarded-device sources grouped by their optional identity pins. Entries
/// sharing the same `if=`/`mac=` qualifiers collapse into one nftables source
/// set; unqualified entries keep the previous source-address-only matching.
#[cfg(all(target_os = "linux", feature = "tls-inspection"))]
#[derive(Clone, Debug, Default)]
pub struct ForwardedSourceGroup {
    pub interface: Option<String>,
    pub mac: Option<String>,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
}

#[cfg(all(target_os = "linux", feature = "tls-inspection"))]
impl ForwardedSourceGroup {
    /// nftables match prefix for the group's identity pins (`meta iifname`
    /// and/or `ether saddr`), including a trailing space, or empty when the
    /// group is source-address scoped only.
    fn qualifier(&self) -> String {
        let mut qualifier = String::new();
        if let Some(interface) = &self.interface {
            let _ = write!(qualifier, "meta iifname \"{interface}\" ");
        }
        if let Some(mac) = &self.mac {
            let _ = write!(qualifier, "ether saddr {mac} ");
        }
        qualifier
    }
}

/// Forwarded sources grouped by their `(interface, MAC)` pin pair so each
/// group renders one nftables source set; values are the `(IPv4, IPv6)`
/// network expressions sharing that pin.
#[cfg(all(target_os = "linux", feature = "tls-inspection"))]
type ForwardedSourceGroups = std::collections::BTreeMap<
    (Option<String>, Option<String>),
    (
        std::collections::BTreeSet<String>,
        std::collections::BTreeSet<String>,
    ),
>;

#[cfg(all(target_os = "linux", feature = "tls-inspection"))]
fn forwarded_source_groups(
    config: &TlsInspectionConfig,
) -> Result<Vec<ForwardedSourceGroup>, String> {
    let mut groups: ForwardedSourceGroups = std::collections::BTreeMap::new();
    for device in &config.forwarded_devices {
        let entry = snm_core::parse_tls_forwarded_device_entry(device)?;
        let address = entry.network.network();
        let expression = if entry.network.prefix_len() == entry.network.max_prefix_len() {
            address.to_string()
        } else {
            format!("{address}/{}", entry.network.prefix_len())
        };
        let group = groups
            .entry((entry.interface.clone(), entry.mac_string()))
            .or_default();
        if address.is_ipv4() {
            group.0.insert(expression);
        } else {
            group.1.insert(expression);
        }
    }
    Ok(groups
        .into_iter()
        .map(|((interface, mac), (ipv4, ipv6))| ForwardedSourceGroup {
            interface,
            mac,
            ipv4: ipv4.into_iter().collect(),
            ipv6: ipv6.into_iter().collect(),
        })
        .collect())
}

/// Exact destination/source expressions used for Linux defense-in-depth input
/// restrictions in front of the opt-in LAN explicit proxy. These rules only
/// drop unauthorized sources for the exact configured destination addresses
/// and port; authorized sources fall through to the normal firewall policy and
/// are still independently ACL-checked by the daemon before CONNECT is read.
#[cfg(all(target_os = "linux", feature = "tls-inspection"))]
#[derive(Clone, Debug, Default)]
struct LanProxyInputRules {
    port: u16,
    bindings_ipv4: Vec<String>,
    bindings_ipv6: Vec<String>,
    sources_ipv4: Vec<String>,
    sources_ipv6: Vec<String>,
}

#[cfg(all(target_os = "linux", feature = "tls-inspection"))]
impl LanProxyInputRules {
    fn has_rules(&self) -> bool {
        self.port != 0 && (!self.bindings_ipv4.is_empty() || !self.bindings_ipv6.is_empty())
    }
}

#[cfg(all(target_os = "linux", feature = "tls-inspection"))]
fn lan_proxy_input_rules(config: &TlsInspectionConfig) -> Result<LanProxyInputRules, String> {
    let mut rules = LanProxyInputRules::default();
    if !config.lan_proxy.enabled {
        return Ok(rules);
    }
    rules.port = config.lan_proxy.port;
    let mut bindings_ipv4 = std::collections::BTreeSet::new();
    let mut bindings_ipv6 = std::collections::BTreeSet::new();
    for binding in &config.lan_proxy.bindings {
        let address = binding
            .address
            .parse::<std::net::IpAddr>()
            .map_err(|_| "invalid LAN explicit proxy binding address".to_string())?;
        if address.is_ipv4() {
            bindings_ipv4.insert(address.to_string());
        } else {
            bindings_ipv6.insert(address.to_string());
        }
    }
    let mut sources_ipv4 = std::collections::BTreeSet::new();
    let mut sources_ipv6 = std::collections::BTreeSet::new();
    for source in &config.lan_proxy.allowed_sources {
        let network = snm_core::parse_tls_lan_proxy_source(source)?;
        let expression = if network.prefix_len() == network.max_prefix_len() {
            network.network().to_string()
        } else {
            format!("{}/{}", network.network(), network.prefix_len())
        };
        if network.network().is_ipv4() {
            sources_ipv4.insert(expression);
        } else {
            sources_ipv6.insert(expression);
        }
    }
    rules.bindings_ipv4 = bindings_ipv4.into_iter().collect();
    rules.bindings_ipv6 = bindings_ipv6.into_iter().collect();
    rules.sources_ipv4 = sources_ipv4.into_iter().collect();
    rules.sources_ipv6 = sources_ipv6.into_iter().collect();
    Ok(rules)
}

/// Exact LAN explicit-proxy source expressions for the independent forwarded
/// UDP/443 fallback chain, split into IPv4 and IPv6 families.
#[cfg(all(target_os = "linux", feature = "tls-inspection"))]
fn lan_udp443_source_expressions(
    config: &TlsInspectionConfig,
) -> Result<(Vec<String>, Vec<String>), String> {
    let mut ipv4 = std::collections::BTreeSet::new();
    let mut ipv6 = std::collections::BTreeSet::new();
    if !config.lan_proxy.enabled || !config.lan_proxy.block_udp443_fallback {
        return Ok((Vec::new(), Vec::new()));
    }
    for source in &config.lan_proxy.allowed_sources {
        let network = snm_core::parse_tls_lan_proxy_source(source)?;
        let expression = if network.prefix_len() == network.max_prefix_len() {
            network.network().to_string()
        } else {
            format!("{}/{}", network.network(), network.prefix_len())
        };
        if network.network().is_ipv4() {
            ipv4.insert(expression);
        } else {
            ipv6.insert(expression);
        }
    }
    Ok((ipv4.into_iter().collect(), ipv6.into_iter().collect()))
}

#[cfg(all(target_os = "linux", feature = "tls-inspection"))]
struct LinuxRedirectRenderRequest<'a> {
    table: &'a str,
    proxy_port: u16,
    forwarded_proxy_port: u16,
    ranges: &'a [PortRange],
    redirect_tcp: bool,
    quic: QuicRule,
    forwarded_groups: &'a [ForwardedSourceGroup],
    lan_input: &'a LanProxyInputRules,
    lan_udp443_sources: &'a (Vec<String>, Vec<String>),
}

#[cfg(all(target_os = "linux", feature = "tls-inspection"))]
pub fn render_linux_redirect_script(
    table: &str,
    proxy_port: u16,
    forwarded_proxy_port: u16,
    ranges: &[PortRange],
    redirect_tcp: bool,
    quic: QuicRule,
    forwarded_groups: &[ForwardedSourceGroup],
) -> Result<String, String> {
    render_linux_redirect_script_with_lan_udp443(LinuxRedirectRenderRequest {
        table,
        proxy_port,
        forwarded_proxy_port,
        ranges,
        redirect_tcp,
        quic,
        forwarded_groups,
        lan_input: &LanProxyInputRules::default(),
        lan_udp443_sources: &(Vec::new(), Vec::new()),
    })
}

#[cfg(all(target_os = "linux", feature = "tls-inspection"))]
fn render_linux_redirect_script_with_lan_udp443(
    request: LinuxRedirectRenderRequest<'_>,
) -> Result<String, String> {
    let LinuxRedirectRenderRequest {
        table,
        proxy_port,
        forwarded_proxy_port,
        ranges,
        redirect_tcp,
        quic,
        forwarded_groups,
        lan_input,
        lan_udp443_sources,
    } = request;
    if table.is_empty()
        || table.len() > 64
        || !table
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
    {
        return Err("unsafe nftables table name for TLS redirection".into());
    }
    let has_lan_udp443_sources =
        !lan_udp443_sources.0.is_empty() || !lan_udp443_sources.1.is_empty();
    if !redirect_tcp && !quic.wants_rules() && !lan_input.has_rules() && !has_lan_udp443_sources {
        return Err("TLS redirection table would contain no rules".into());
    }
    if redirect_tcp && (proxy_port == 0 || ranges.is_empty() || ranges.len() > 64) {
        return Err("invalid TLS redirection proxy port or port ranges".into());
    }
    let has_forwarded_v4 = forwarded_groups.iter().any(|group| !group.ipv4.is_empty());
    let has_forwarded_v6 = forwarded_groups.iter().any(|group| !group.ipv6.is_empty());
    let has_forwarded_sources = has_forwarded_v4 || has_forwarded_v6;
    if redirect_tcp && has_forwarded_sources && forwarded_proxy_port == 0 {
        return Err("invalid forwarded TLS redirection proxy port".into());
    }
    let ports = ranges
        .iter()
        .map(|range| {
            if range.start == range.end {
                range.start.to_string()
            } else {
                format!("{}-{}", range.start, range.end)
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    let mut out = String::new();
    let _ = writeln!(out, "destroy table inet {table}");
    let _ = writeln!(out, "table inet {table} {{");
    if redirect_tcp {
        let _ = writeln!(out, "  chain output {{");
        let _ = writeln!(
            out,
            "    type nat hook output priority -100; policy accept;"
        );
        // Marked upstream sockets opened by the privileged daemon must not be
        // redirected back into the proxy. Client connections do not carry this
        // mark, regardless of whether they run as root.
        let _ = writeln!(
            out,
            "    meta nfproto ipv4 meta mark 0x{TLS_UPSTREAM_MARK:08x} accept"
        );
        let _ = writeln!(
            out,
            "    meta nfproto ipv6 meta mark 0x{TLS_UPSTREAM_MARK:08x} accept"
        );
        let _ = writeln!(
            out,
            "    meta nfproto ipv4 tcp dport {{ {ports} }} redirect to :{proxy_port}"
        );
        let _ = writeln!(
            out,
            "    meta nfproto ipv6 tcp dport {{ {ports} }} redirect to :{proxy_port}"
        );
        let _ = writeln!(out, "  }}");
        if has_forwarded_sources {
            if forwarded_proxy_port == 0 {
                return Err("forwarded TLS redirection requires a forwarding proxy port".into());
            }
            // Forwarded prerouting REDIRECT targets the inbound interface
            // address, not loopback. The transparent-only wildcard listener is
            // guarded so only configured source addresses can even reach its
            // ephemeral port; the application layer additionally rejects any
            // connection without NAT original-destination state. Entries may
            // additionally pin the inbound interface and/or the on-link
            // source MAC, so identical source addresses arriving through the
            // wrong link-layer path stay outside inspection.
            let _ = writeln!(out, "  chain proxy_input {{");
            let _ = writeln!(out, "    type filter hook input priority 0; policy accept;");
            for group in forwarded_groups {
                let qualifier = group.qualifier();
                if !group.ipv4.is_empty() {
                    let sources = group.ipv4.join(", ");
                    let _ = writeln!(
                        out,
                        "    meta nfproto ipv4 {qualifier}ip saddr {{ {sources} }} tcp dport {forwarded_proxy_port} accept"
                    );
                }
                if !group.ipv6.is_empty() {
                    let sources = group.ipv6.join(", ");
                    let _ = writeln!(
                        out,
                        "    meta nfproto ipv6 {qualifier}ip6 saddr {{ {sources} }} tcp dport {forwarded_proxy_port} accept"
                    );
                }
            }
            if has_forwarded_v4 {
                let _ = writeln!(
                    out,
                    "    meta nfproto ipv4 tcp dport {forwarded_proxy_port} drop"
                );
            }
            if has_forwarded_v6 {
                let _ = writeln!(
                    out,
                    "    meta nfproto ipv6 tcp dport {forwarded_proxy_port} drop"
                );
            }
            let _ = writeln!(out, "  }}");
            let _ = writeln!(out, "  chain prerouting {{");
            let _ = writeln!(
                out,
                "    type nat hook prerouting priority -100; policy accept;"
            );
            for group in forwarded_groups {
                let qualifier = group.qualifier();
                if !group.ipv4.is_empty() {
                    let sources = group.ipv4.join(", ");
                    let _ = writeln!(
                        out,
                        "    meta nfproto ipv4 {qualifier}ip saddr {{ {sources} }} tcp dport {{ {ports} }} redirect to :{forwarded_proxy_port}"
                    );
                }
                if !group.ipv6.is_empty() {
                    let sources = group.ipv6.join(", ");
                    let _ = writeln!(
                        out,
                        "    meta nfproto ipv6 {qualifier}ip6 saddr {{ {sources} }} tcp dport {{ {ports} }} redirect to :{forwarded_proxy_port}"
                    );
                }
            }
            let _ = writeln!(out, "  }}");
        }
    }
    if lan_input.has_rules() {
        // Defense in depth in front of the exact-address listeners. The negative
        // source-set matches drop unauthorized traffic before it reaches the
        // proxy; authorized sources deliberately fall through without an accept
        // so the ordinary firewall policy and the daemon-side ACL still apply.
        let _ = writeln!(out, "  chain lan_proxy_input {{");
        let _ = writeln!(out, "    type filter hook input priority 0; policy accept;");
        if !lan_input.bindings_ipv4.is_empty() {
            let destinations = lan_input.bindings_ipv4.join(", ");
            if lan_input.sources_ipv4.is_empty() {
                let _ = writeln!(
                    out,
                    "    meta nfproto ipv4 ip daddr {{ {destinations} }} tcp dport {} counter drop",
                    lan_input.port
                );
            } else {
                let sources = lan_input.sources_ipv4.join(", ");
                let _ = writeln!(
                    out,
                    "    meta nfproto ipv4 ip daddr {{ {destinations} }} ip saddr != {{ {sources} }} tcp dport {} counter drop",
                    lan_input.port
                );
            }
        }
        if !lan_input.bindings_ipv6.is_empty() {
            let destinations = lan_input.bindings_ipv6.join(", ");
            if lan_input.sources_ipv6.is_empty() {
                let _ = writeln!(
                    out,
                    "    meta nfproto ipv6 ip6 daddr {{ {destinations} }} tcp dport {} counter drop",
                    lan_input.port
                );
            } else {
                let sources = lan_input.sources_ipv6.join(", ");
                let _ = writeln!(
                    out,
                    "    meta nfproto ipv6 ip6 daddr {{ {destinations} }} ip6 saddr != {{ {sources} }} tcp dport {} counter drop",
                    lan_input.port
                );
            }
        }
        let _ = writeln!(out, "  }}");
    }
    if has_lan_udp443_sources {
        // Independent explicit-proxy fallback control: only configured LAN
        // proxy source ranges have forwarded UDP/443 rejected, forcing QUIC
        // clients back to TCP where the explicit CONNECT proxy can see them.
        // This is deliberately not the broad local-output QUIC block.
        let _ = writeln!(out, "  chain lan_udp443_forward {{");
        let _ = writeln!(
            out,
            "    type filter hook forward priority 0; policy accept;"
        );
        if !lan_udp443_sources.0.is_empty() {
            let sources = lan_udp443_sources.0.join(", ");
            let _ = writeln!(
                out,
                "    meta nfproto ipv4 ip saddr {{ {sources} }} udp dport 443 counter reject"
            );
        }
        if !lan_udp443_sources.1.is_empty() {
            let sources = lan_udp443_sources.1.join(", ");
            let _ = writeln!(
                out,
                "    meta nfproto ipv6 ip6 saddr {{ {sources} }} udp dport 443 counter reject"
            );
        }
        let _ = writeln!(out, "  }}");
    }
    match quic {
        QuicRule::Disabled => {}
        QuicRule::BroadBlock => {
            let _ = writeln!(out, "  chain quic_output {{");
            let _ = writeln!(
                out,
                "    type filter hook output priority 0; policy accept;"
            );
            // Degraded broad fallback used only when the scoped classifier is
            // unavailable: all UDP/443 is rejected so clients fall back to TCP
            // TLS. Custom QUIC ports remain outside this boundary.
            let _ = writeln!(out, "    meta nfproto ipv4 udp dport 443 counter reject");
            let _ = writeln!(out, "    meta nfproto ipv6 udp dport 443 counter reject");
            let _ = writeln!(out, "  }}");
            if has_forwarded_sources {
                let _ = writeln!(out, "  chain quic_forward {{");
                let _ = writeln!(
                    out,
                    "    type filter hook forward priority 0; policy accept;"
                );
                for group in forwarded_groups {
                    let qualifier = group.qualifier();
                    if !group.ipv4.is_empty() {
                        let sources = group.ipv4.join(", ");
                        let _ = writeln!(
                            out,
                            "    meta nfproto ipv4 {qualifier}ip saddr {{ {sources} }} udp dport 443 counter reject"
                        );
                    }
                    if !group.ipv6.is_empty() {
                        let sources = group.ipv6.join(", ");
                        let _ = writeln!(
                            out,
                            "    meta nfproto ipv6 {qualifier}ip6 saddr {{ {sources} }} udp dport 443 counter reject"
                        );
                    }
                }
                let _ = writeln!(out, "  }}");
            }
        }
        QuicRule::Classify {
            queue_num,
            fail_open,
        } => {
            // Only the long-header packets of a UDP/443 flow (the client's
            // Initial flight: first byte 0xC0..=0xDF for v1 Initial/0-RTT and
            // v2 Initial, or Handshake/Retry types on either version) are
            // queued to the scoped classifier. Short-header packets of
            // established flows and non-QUIC UDP/443 traffic pass in-kernel.
            let bypass = if fail_open { " bypass" } else { "" };
            let _ = writeln!(out, "  chain quic_output {{");
            let _ = writeln!(
                out,
                "    type filter hook output priority 0; policy accept;"
            );
            let _ = writeln!(
                out,
                "    meta nfproto ipv4 udp dport 443 @th,64,8 & 0xc0 == 0xc0 counter queue num {queue_num}{bypass}"
            );
            let _ = writeln!(
                out,
                "    meta nfproto ipv6 udp dport 443 @th,64,8 & 0xc0 == 0xc0 counter queue num {queue_num}{bypass}"
            );
            let _ = writeln!(out, "  }}");
            if has_forwarded_sources {
                let _ = writeln!(out, "  chain quic_forward {{");
                let _ = writeln!(
                    out,
                    "    type filter hook forward priority 0; policy accept;"
                );
                for group in forwarded_groups {
                    let qualifier = group.qualifier();
                    if !group.ipv4.is_empty() {
                        let sources = group.ipv4.join(", ");
                        let _ = writeln!(
                            out,
                            "    meta nfproto ipv4 {qualifier}ip saddr {{ {sources} }} udp dport 443 @th,64,8 & 0xc0 == 0xc0 counter queue num {queue_num}{bypass}"
                        );
                    }
                    if !group.ipv6.is_empty() {
                        let sources = group.ipv6.join(", ");
                        let _ = writeln!(
                            out,
                            "    meta nfproto ipv6 {qualifier}ip6 saddr {{ {sources} }} udp dport 443 @th,64,8 & 0xc0 == 0xc0 counter queue num {queue_num}{bypass}"
                        );
                    }
                }
                let _ = writeln!(out, "  }}");
            }
        }
    }
    let _ = writeln!(out, "}}");
    Ok(out)
}

#[cfg(target_os = "linux")]
fn run_nft(args: &[&str]) -> Result<String, String> {
    let output = Command::new("nft")
        .args(args)
        .output()
        .err_context("cannot run nft")?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    } else {
        Err(format!(
            "nft {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

#[cfg(target_os = "linux")]
fn redirect_script_path() -> std::path::PathBuf {
    state_dir().join("tls-redirect.nft")
}

#[cfg(target_os = "linux")]
pub fn redirect_script_present() -> bool {
    redirect_script_path().exists()
}

#[cfg(not(target_os = "linux"))]
pub fn redirect_script_present() -> bool {
    false
}

#[cfg(all(target_os = "linux", feature = "tls-inspection"))]
pub fn install_redirect(
    config: &TlsInspectionConfig,
    proxy_port: u16,
    forwarded_proxy_port: u16,
    quic: QuicRule,
) -> Result<(), String> {
    let redirect_tcp = config.transparent_enabled;
    let ranges = if redirect_tcp {
        port_ranges_for_redirect(config)?
    } else {
        Vec::new()
    };
    let forwarded_groups = forwarded_source_groups(config)?;
    let lan_input_rules = lan_proxy_input_rules(config)?;
    let lan_udp443_sources = lan_udp443_source_expressions(config)?;
    let lan_udp443_requested = !lan_udp443_sources.0.is_empty() || !lan_udp443_sources.1.is_empty();
    let script = if lan_input_rules.has_rules() || lan_udp443_requested {
        render_linux_redirect_script_with_lan_udp443(LinuxRedirectRenderRequest {
            table: TLS_REDIRECT_TABLE,
            proxy_port,
            forwarded_proxy_port,
            ranges: &ranges,
            redirect_tcp,
            quic,
            forwarded_groups: &forwarded_groups,
            lan_input: &lan_input_rules,
            lan_udp443_sources: &lan_udp443_sources,
        })?
    } else {
        render_linux_redirect_script(
            TLS_REDIRECT_TABLE,
            proxy_port,
            forwarded_proxy_port,
            &ranges,
            redirect_tcp,
            quic,
            &forwarded_groups,
        )?
    };
    let path = redirect_script_path();
    std::fs::write(&path, script).err_context("cannot write TLS redirection nftables script")?;
    let path = path.to_string_lossy().to_string();
    run_nft(&["-c", "-f", &path]).err_context("invalid TLS redirection rules")?;
    run_nft(&["-f", &path])
        .map(|_| ())
        .err_context("cannot install TLS redirection rules")?;
    REDIRECT_ACTIVE.store(redirect_tcp, Ordering::SeqCst);
    LAN_UDP443_FALLBACK_ACTIVE.store(lan_udp443_requested, Ordering::SeqCst);
    Ok(())
}

#[cfg(all(not(target_os = "linux"), feature = "tls-inspection"))]
pub fn install_redirect(
    _config: &TlsInspectionConfig,
    _proxy_port: u16,
    _forwarded_proxy_port: u16,
) -> Result<(), String> {
    Err("transparent TLS redirection is currently implemented only on Linux nftables".into())
}

#[cfg(target_os = "linux")]
pub fn clear_redirect() -> Result<(), String> {
    let result = match run_nft(&["delete", "table", "inet", TLS_REDIRECT_TABLE]) {
        Ok(_) => Ok(()),
        Err(e) if e.contains("No such file") || e.contains("does not exist") => Ok(()),
        Err(e) => Err(e),
    };
    if result.is_ok() {
        REDIRECT_ACTIVE.store(false, Ordering::SeqCst);
        LAN_UDP443_FALLBACK_ACTIVE.store(false, Ordering::SeqCst);
        let _ = std::fs::remove_file(redirect_script_path());
    }
    result
}

#[cfg(not(target_os = "linux"))]
pub fn clear_redirect() -> Result<(), String> {
    Ok(())
}

#[cfg(all(test, target_os = "linux", feature = "tls-inspection"))]
mod tests {
    use super::*;

    fn unqualified(ipv4: &[&str], ipv6: &[&str]) -> Vec<ForwardedSourceGroup> {
        if ipv4.is_empty() && ipv6.is_empty() {
            return Vec::new();
        }
        vec![ForwardedSourceGroup {
            interface: None,
            mac: None,
            ipv4: ipv4.iter().map(|source| source.to_string()).collect(),
            ipv6: ipv6.iter().map(|source| source.to_string()).collect(),
        }]
    }

    #[test]
    fn redirect_script_is_dual_stack_and_excludes_marked_upstream() {
        let script = render_linux_redirect_script(
            TLS_REDIRECT_TABLE,
            18080,
            0,
            &[
                PortRange::single(443),
                PortRange {
                    start: 8443,
                    end: 8444,
                },
            ],
            true,
            QuicRule::Disabled,
            &[],
        )
        .unwrap();
        assert!(script.contains("table inet spacenetmon_tls"));
        assert!(script.contains("meta nfproto ipv4 meta mark 0x534e544c accept"));
        assert!(script.contains("meta nfproto ipv6 meta mark 0x534e544c accept"));
        assert!(!script.contains("skuid"));
        assert!(
            script.contains("meta nfproto ipv4 tcp dport { 443, 8443-8444 } redirect to :18080")
        );
        assert!(
            script.contains("meta nfproto ipv6 tcp dport { 443, 8443-8444 } redirect to :18080")
        );
    }

    #[test]
    fn quic_block_can_render_without_tcp_redirect() {
        let script = render_linux_redirect_script(
            TLS_REDIRECT_TABLE,
            0,
            0,
            &[],
            false,
            QuicRule::BroadBlock,
            &[],
        )
        .unwrap();
        assert!(script.contains("chain quic_output"));
        assert!(script.contains("meta nfproto ipv4 udp dport 443 counter reject"));
        assert!(script.contains("meta nfproto ipv6 udp dport 443 counter reject"));
        assert!(!script.contains("redirect to"));
    }

    #[test]
    fn scoped_quic_classification_queues_only_long_headers() {
        let script = render_linux_redirect_script(
            TLS_REDIRECT_TABLE,
            0,
            0,
            &[],
            false,
            QuicRule::Classify {
                queue_num: 104,
                fail_open: false,
            },
            &unqualified(&["192.0.2.10"], &["2001:db8:2::/48"]),
        )
        .unwrap();
        assert!(script.contains(
            "meta nfproto ipv4 udp dport 443 @th,64,8 & 0xc0 == 0xc0 counter queue num 104"
        ));
        assert!(!script.contains("bypass"));
        assert!(script.contains(
            "meta nfproto ipv4 ip saddr { 192.0.2.10 } udp dport 443 @th,64,8 & 0xc0 == 0xc0 counter queue num 104"
        ));
        assert!(script.contains(
            "meta nfproto ipv6 ip6 saddr { 2001:db8:2::/48 } udp dport 443 @th,64,8 & 0xc0 == 0xc0 counter queue num 104"
        ));
        // Short-header packets of established flows must not be queued.
        assert!(!script.contains("udp dport 443 counter reject"));
        // Fail-open mode adds the kernel bypass flag.
        let script = render_linux_redirect_script(
            TLS_REDIRECT_TABLE,
            0,
            0,
            &[],
            false,
            QuicRule::Classify {
                queue_num: 104,
                fail_open: true,
            },
            &[],
        )
        .unwrap();
        assert!(script.contains("queue num 104 bypass"));
    }

    #[test]
    fn lan_udp443_fallback_renders_only_exact_private_proxy_sources() {
        let mut config = TlsInspectionConfig::default();
        config.lan_proxy.enabled = true;
        config.lan_proxy.block_udp443_fallback = true;
        config.lan_proxy.exposure_acknowledged = true;
        config.lan_proxy.bindings = vec![
            snm_core::TlsLanProxyBinding {
                interface: "lan0".into(),
                address: "192.168.10.1".into(),
            },
            snm_core::TlsLanProxyBinding {
                interface: "lan0".into(),
                address: "fd00:ab::1".into(),
            },
        ];
        config.lan_proxy.allowed_sources = vec![
            "192.168.10.0/24".into(),
            "10.20.30.40".into(),
            "fd00:ab::/64".into(),
        ];
        config.validate().unwrap();
        let sources = lan_udp443_source_expressions(&config).unwrap();
        assert_eq!(
            sources,
            (
                vec!["10.20.30.40".to_string(), "192.168.10.0/24".to_string()],
                vec!["fd00:ab::/64".to_string()]
            )
        );
        let input_rules = lan_proxy_input_rules(&config).unwrap();
        let script = render_linux_redirect_script_with_lan_udp443(LinuxRedirectRenderRequest {
            table: TLS_REDIRECT_TABLE,
            proxy_port: 0,
            forwarded_proxy_port: 0,
            ranges: &[],
            redirect_tcp: false,
            quic: QuicRule::Disabled,
            forwarded_groups: &[],
            lan_input: &input_rules,
            lan_udp443_sources: &sources,
        })
        .unwrap();
        assert!(script.contains("chain lan_proxy_input"));
        assert!(script.contains(
            "meta nfproto ipv4 ip daddr { 192.168.10.1 } ip saddr != { 10.20.30.40, 192.168.10.0/24 } tcp dport 18081 counter drop"
        ));
        assert!(script.contains(
            "meta nfproto ipv6 ip6 daddr { fd00:ab::1 } ip6 saddr != { fd00:ab::/64 } tcp dport 18081 counter drop"
        ));
        assert!(script.contains("chain lan_udp443_forward"));
        assert!(script.contains("type filter hook forward priority 0"));
        assert!(script.contains(
            "meta nfproto ipv4 ip saddr { 10.20.30.40, 192.168.10.0/24 } udp dport 443 counter reject"
        ));
        assert!(
            script.contains(
                "meta nfproto ipv6 ip6 saddr { fd00:ab::/64 } udp dport 443 counter reject"
            )
        );
        assert!(!script.contains("meta nfproto ipv4 udp dport 443 counter reject"));
        assert!(!script.contains("0.0.0.0/0"));

        config.lan_proxy.block_udp443_fallback = false;
        assert_eq!(
            lan_udp443_source_expressions(&config).unwrap(),
            (Vec::new(), Vec::new())
        );
    }

    #[test]
    fn forwarded_device_script_redirects_only_configured_sources() {
        let script = render_linux_redirect_script(
            TLS_REDIRECT_TABLE,
            18080,
            18081,
            &[PortRange::single(443)],
            true,
            QuicRule::BroadBlock,
            &unqualified(&["192.0.2.10", "198.51.100.0/24"], &["2001:db8:2::/48"]),
        )
        .unwrap();
        assert!(script.contains("type nat hook prerouting priority -100"));
        assert!(script.contains(
            "meta nfproto ipv4 ip saddr { 192.0.2.10, 198.51.100.0/24 } tcp dport { 443 } redirect to :18081"
        ));
        assert!(script.contains(
            "meta nfproto ipv6 ip6 saddr { 2001:db8:2::/48 } tcp dport { 443 } redirect to :18081"
        ));
        assert!(script.contains("type filter hook input priority 0"));
        assert!(script.contains(
            "meta nfproto ipv4 ip saddr { 192.0.2.10, 198.51.100.0/24 } tcp dport 18081 accept"
        ));
        assert!(script.contains("meta nfproto ipv4 tcp dport 18081 drop"));
        assert!(
            script
                .contains("meta nfproto ipv6 ip6 saddr { 2001:db8:2::/48 } tcp dport 18081 accept")
        );
        assert!(script.contains("meta nfproto ipv6 tcp dport 18081 drop"));
        assert!(script.contains("type filter hook forward priority 0"));
        assert!(script.contains(
            "meta nfproto ipv4 ip saddr { 192.0.2.10, 198.51.100.0/24 } udp dport 443 counter reject"
        ));
        assert!(script.contains(
            "meta nfproto ipv6 ip6 saddr { 2001:db8:2::/48 } udp dport 443 counter reject"
        ));
    }

    #[test]
    fn transparent_redirect_rejects_unbounded_ports() {
        let mut config = TlsInspectionConfig::default();
        config.scope.push(snm_core::TlsInspectionScopeEntry {
            id: "all".into(),
            enabled: true,
            kind: snm_core::TlsInspectionScopeKind::Domain,
            value: "example.com".into(),
            ..Default::default()
        });
        assert!(port_ranges_for_redirect(&config).is_err());
    }
    #[test]
    fn transparent_redirect_includes_explicitly_ported_application_scopes() {
        let mut config = TlsInspectionConfig::default();
        config.scope.push(snm_core::TlsInspectionScopeEntry {
            id: "app".into(),
            enabled: true,
            kind: snm_core::TlsInspectionScopeKind::Application,
            value: "/usr/bin/example".into(),
            ports: vec![PortRange::single(443)],
            ..Default::default()
        });
        assert_eq!(
            port_ranges_for_redirect(&config).unwrap(),
            vec![PortRange::single(443)]
        );
    }

    #[test]
    fn forwarded_device_entries_group_by_identity_pins() {
        let config = TlsInspectionConfig {
            forwarded_devices: vec![
                "192.0.2.10 | if=lan0 | mac=02:00:00:00:00:10".into(),
                "192.0.2.11 | if=lan0 | mac=02:00:00:00:00:10".into(),
                "192.0.2.12 | mac=02:00:00:00:00:10".into(),
                "2001:db8:2::/48 | if=lan0".into(),
                "198.51.100.7".into(),
            ],
            ..Default::default()
        };
        let groups = forwarded_source_groups(&config).unwrap();
        assert_eq!(groups.len(), 4);
        let find = |interface: Option<&str>, mac: Option<&str>| {
            groups
                .iter()
                .find(|group| {
                    group.interface.as_deref() == interface && group.mac.as_deref() == mac
                })
                .expect("forwarded source group")
        };
        // Entries with identical qualifier pairs collapse into one set.
        let pinned = find(Some("lan0"), Some("02:00:00:00:00:10"));
        assert_eq!(pinned.ipv4, vec!["192.0.2.10", "192.0.2.11"]);
        assert!(pinned.ipv6.is_empty());
        assert_eq!(
            find(None, Some("02:00:00:00:00:10")).ipv4,
            vec!["192.0.2.12"]
        );
        assert_eq!(find(Some("lan0"), None).ipv6, vec!["2001:db8:2::/48"]);
        // Unqualified entries keep source-address-only matching.
        assert_eq!(find(None, None).ipv4, vec!["198.51.100.7"]);
    }

    #[test]
    fn forwarded_device_script_enforces_interface_and_mac_pins() {
        let groups = [
            ForwardedSourceGroup {
                interface: Some("lan0".into()),
                mac: Some("02:00:00:00:00:10".into()),
                ipv4: vec!["192.0.2.10".into()],
                ipv6: vec![],
            },
            ForwardedSourceGroup {
                interface: Some("uplink".into()),
                mac: None,
                ipv4: vec![],
                ipv6: vec!["2001:db8:2::/48".into()],
            },
            ForwardedSourceGroup {
                interface: None,
                mac: None,
                ipv4: vec!["198.51.100.7".into()],
                ipv6: vec![],
            },
        ];
        let script = render_linux_redirect_script(
            TLS_REDIRECT_TABLE,
            18080,
            18081,
            &[PortRange::single(443)],
            true,
            QuicRule::Classify {
                queue_num: 104,
                fail_open: true,
            },
            &groups,
        )
        .unwrap();
        // NAT prerouting pins the interface and the on-link source MAC.
        assert!(script.contains(
            "meta nfproto ipv4 meta iifname \"lan0\" ether saddr 02:00:00:00:00:10 ip saddr { 192.0.2.10 } tcp dport { 443 } redirect to :18081"
        ));
        assert!(script.contains(
            "meta nfproto ipv6 meta iifname \"uplink\" ip6 saddr { 2001:db8:2::/48 } tcp dport { 443 } redirect to :18081"
        ));
        assert!(script.contains(
            "meta nfproto ipv4 ip saddr { 198.51.100.7 } tcp dport { 443 } redirect to :18081"
        ));
        // The wildcard-listener input guard uses the same pins before the
        // per-family drop, so a wrong-path source cannot reach the port.
        assert!(script.contains(
            "meta nfproto ipv4 meta iifname \"lan0\" ether saddr 02:00:00:00:00:10 ip saddr { 192.0.2.10 } tcp dport 18081 accept"
        ));
        assert!(script.contains("meta nfproto ipv4 tcp dport 18081 drop"));
        assert!(script.contains("meta nfproto ipv6 tcp dport 18081 drop"));
        // QUIC/HTTP3 forwarded gating honors the same pins.
        assert!(script.contains(
            "meta nfproto ipv4 meta iifname \"lan0\" ether saddr 02:00:00:00:00:10 ip saddr { 192.0.2.10 } udp dport 443 @th,64,8 & 0xc0 == 0xc0 counter queue num 104 bypass"
        ));
        assert!(script.contains(
            "meta nfproto ipv6 meta iifname \"uplink\" ip6 saddr { 2001:db8:2::/48 } udp dport 443 @th,64,8 & 0xc0 == 0xc0 counter queue num 104 bypass"
        ));
    }

    #[test]
    fn redirect_port_ranges_deduplicate_sort_and_fail_closed_on_invalid_scope_shapes() {
        let mut config = TlsInspectionConfig::default();
        for (id, enabled, start, end) in [
            ("disabled", false, 1u16, 1u16),
            ("wide", true, 8443u16, 8444u16),
            ("https-a", true, 443u16, 443u16),
            ("https-b", true, 443u16, 443u16),
        ] {
            config.scope.push(snm_core::TlsInspectionScopeEntry {
                id: id.into(),
                enabled,
                kind: snm_core::TlsInspectionScopeKind::Domain,
                action: snm_core::TlsInspectionAction::Inspect,
                value: format!("{id}.example"),
                ports: vec![snm_core::PortRange { start, end }],
                ..Default::default()
            });
        }
        assert_eq!(
            port_ranges_for_redirect(&config).unwrap(),
            vec![
                snm_core::PortRange::single(443),
                snm_core::PortRange {
                    start: 8443,
                    end: 8444
                },
            ]
        );
        config.scope[1].ports.clear();
        assert!(
            port_ranges_for_redirect(&config)
                .unwrap_err()
                .contains("requires explicit TCP port ranges")
        );
    }

    #[test]
    fn lan_input_rule_rendering_rejects_non_ip_bindings_explicitly() {
        let mut config = TlsInspectionConfig::default();
        config.lan_proxy.enabled = true;
        config.lan_proxy.bindings = vec![snm_core::TlsLanProxyBinding {
            interface: "lan0".into(),
            address: "not-an-ip".into(),
        }];
        assert!(
            lan_proxy_input_rules(&config)
                .unwrap_err()
                .contains("invalid LAN explicit proxy binding address")
        );
    }
}
