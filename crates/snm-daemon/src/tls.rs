use crate::state::{
    Actor, ErrorContextExt, append_audit, now_unix_ms, read_setting, state_dir, write_setting,
};
use crate::tls_proxy::{TlsProxyControl, TlsProxyStats, start_listener};
use crate::tls_redirect;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
    GeneralSubtree, IsCa, Issuer, KeyPair, KeyUsagePurpose, NameConstraints,
};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::CertifiedKey;
use serde::{Deserialize, Serialize};
use snm_core::cache::LruCache;
use snm_core::{
    TlsInspectionConfig, TlsInspectionStatus, tls_domain_matches, tls_scope_entry_matches,
};
use snm_dns::resolver::FilterRuntime;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use time::{Duration, OffsetDateTime};

const CONFIG_KEY: &str = "tls_inspection_config_v1";
const CA_SUBJECT: &str = "SpaceNetMon Local TLS Inspection CA";
const CA_LIFETIME_DAYS: i64 = 397;

#[derive(Clone, Serialize, Deserialize)]
struct StoredTlsCa {
    version: u32,
    cert_pem: String,
    key_pem: String,
    created_unix_ms: u64,
    expires_unix_ms: u64,
    #[serde(default)]
    name_constraints_excluded: Vec<String>,
}

struct CachedLeaf {
    certified: Arc<CertifiedKey>,
    expires: Instant,
}

#[derive(Clone)]
pub struct TlsLeafIssuer {
    ca_key_pem: String,
    config: TlsInspectionConfig,
    stats: Arc<TlsProxyStats>,
    cache: Arc<Mutex<LruCache<String, CachedLeaf>>>,
}

impl std::fmt::Debug for TlsLeafIssuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsLeafIssuer").finish_non_exhaustive()
    }
}

impl TlsLeafIssuer {
    pub fn issue_certified_key(
        &self,
        host: &str,
        port: u16,
        application: Option<&snm_core::TlsApplicationIdentity>,
    ) -> Result<Arc<CertifiedKey>, String> {
        let application = application.filter(|identity| {
            self.config.scope.iter().any(|entry| {
                entry.action == snm_core::TlsInspectionAction::Inspect
                    && entry.kind == snm_core::TlsInspectionScopeKind::Application
                    && tls_scope_entry_matches(entry, host, port, Some(identity))
            })
        });
        let cache_key = format!(
            "{}\u{1f}{port}\u{1f}{}",
            snm_core::normalize_tls_domain(host),
            application
                .map(tls_application_identity_key)
                .unwrap_or_default()
        );
        if let Ok(mut cache) = self.cache.lock()
            && let Some(cached) = cache.get(&cache_key)
            && cached.expires > Instant::now()
        {
            return Ok(Arc::clone(&cached.certified));
        }
        let (cert, leaf_key) = issue_leaf_material(
            &self.ca_key_pem,
            &self.config,
            &self.stats,
            host,
            port,
            application,
        )?;
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let certified = Arc::new(
            CertifiedKey::from_der(vec![cert.der().clone()], key_der, &provider)
                .map_err(|e| format!("cannot load generated TLS leaf: {e}"))?,
        );
        if let Ok(mut cache) = self.cache.lock() {
            cache.insert(
                cache_key,
                CachedLeaf {
                    certified: Arc::clone(&certified),
                    expires: Instant::now() + std::time::Duration::from_secs(3600),
                },
            );
        }
        Ok(certified)
    }
}

#[cfg(test)]
pub(crate) fn test_leaf_issuer() -> (TlsLeafIssuer, String, String, String) {
    let ca = generate_ca(&[]).expect("generate test TLS CA");
    let mut config = TlsInspectionConfig {
        enabled: true,
        ..Default::default()
    };
    config.scope.push(snm_core::TlsInspectionScopeEntry {
        id: "example".into(),
        enabled: true,
        kind: snm_core::TlsInspectionScopeKind::Domain,
        action: snm_core::TlsInspectionAction::Inspect,
        value: "example.com".into(),
        ports: vec![snm_core::PortRange::single(443)],
        note: String::new(),
        ..Default::default()
    });
    let stats = Arc::new(TlsProxyStats::default());
    let (leaf_cert, leaf_key) =
        issue_leaf_material(&ca.key_pem, &config, &stats, "www.example.com", 443, None)
            .expect("issue test leaf");
    (
        TlsLeafIssuer {
            ca_key_pem: ca.key_pem,
            config,
            stats,
            cache: Arc::new(Mutex::new(LruCache::new(256))),
        },
        ca.cert_pem,
        leaf_cert.pem(),
        leaf_key.serialize_pem(),
    )
}

pub struct TlsInspectionManager {
    config: TlsInspectionConfig,
    ca: Option<StoredTlsCa>,
    stats: Arc<TlsProxyStats>,
    filter_runtime: FilterRuntime,
    proxy: Option<TlsProxyControl>,
    #[cfg(target_os = "linux")]
    quic_classifier: Option<crate::quic::QuicClassifier>,
    /// The scoped QUIC classifier could not start and nftables fell back to
    /// broad UDP/443 rejection (only possible when fail-open).
    quic_broad_fallback: bool,
    redirect_active: bool,
    forwarded_active: bool,
    last_error: String,
}

impl TlsInspectionManager {
    pub fn load(filter_runtime: FilterRuntime) -> Self {
        let config = read_setting(CONFIG_KEY)
            .ok()
            .flatten()
            .and_then(|value| serde_json::from_str::<TlsInspectionConfig>(&value).ok())
            .map(|mut config| {
                normalize_application_scope_paths(&mut config);
                if config.lan_proxy.canonicalize().is_err() || config.lan_proxy.validate().is_err()
                {
                    // A corrupt or hostile stored LAN-proxy section must fail
                    // closed without discarding unrelated TLS settings and must
                    // never be interpreted as a wildcard listener.
                    config.lan_proxy = Default::default();
                }
                config
            })
            .filter(|config| config.validate().is_ok())
            .unwrap_or_default();
        let ca = read_ca_file();
        let mut manager = Self {
            config,
            ca,
            stats: Arc::new(TlsProxyStats::default()),
            filter_runtime,
            proxy: None,
            #[cfg(target_os = "linux")]
            quic_classifier: None,
            quic_broad_fallback: false,
            redirect_active: false,
            forwarded_active: false,
            last_error: String::new(),
        };
        if manager.config.enabled {
            if let Err(e) = manager.start_proxy() {
                manager.last_error = e;
            }
        } else if tls_redirect::redirect_script_present()
            && let Err(e) = tls_redirect::clear_redirect()
        {
            manager.last_error =
                format!("could not remove stale TLS redirection/QUIC controls: {e}");
        }
        manager
    }

    pub fn config(&self) -> TlsInspectionConfig {
        self.config.clone()
    }

    pub fn status(&self) -> TlsInspectionStatus {
        let now = now_unix_ms() as i64;
        let (ca_present, ca_subject, created, expires, remaining) = self
            .ca
            .as_ref()
            .map(|ca| {
                (
                    true,
                    CA_SUBJECT.to_string(),
                    ca.created_unix_ms,
                    ca.expires_unix_ms,
                    ((ca.expires_unix_ms as i64) - now).div_euclid(86_400_000),
                )
            })
            .unwrap_or((false, String::new(), 0, 0, 0));
        let lan_runtime = self
            .proxy
            .as_ref()
            .and_then(|proxy| proxy.lan_proxy.as_ref())
            .map(|lan_proxy| lan_proxy.status())
            .unwrap_or_default();
        TlsInspectionStatus {
            config: self.config.clone(),
            implementation_available: true,
            enabled: self.config.enabled,
            proxy_running: self.proxy.is_some(),
            proxy_endpoint: self
                .proxy
                .as_ref()
                .map(|proxy| proxy.endpoint.clone())
                .unwrap_or_default(),
            transparent_active: self.redirect_active,
            forwarded_active: self.forwarded_active,
            lan_proxy_endpoints: lan_runtime.endpoints,
            lan_proxy_status: lan_runtime.detail,
            lan_proxy_rejected_total: self.stats.lan_proxy_rejected_total.load(Ordering::Relaxed),
            lan_proxy_udp443_fallback_active: tls_redirect::lan_udp443_fallback_active(),
            ca_present,
            ca_subject,
            ca_created_unix_ms: created,
            ca_expires_unix_ms: expires,
            ca_days_remaining: remaining,
            active_inspected_connections: self
                .stats
                .active_inspected_connections
                .load(Ordering::Relaxed)
                .min(u32::MAX as u64) as u32,
            inspected_total: self.stats.inspected_total.load(Ordering::Relaxed),
            passed_through_total: self.stats.passed_through_total.load(Ordering::Relaxed),
            blocked_total: self.stats.blocked_total.load(Ordering::Relaxed),
            never_intercept_total: self.stats.never_intercept_total.load(Ordering::Relaxed),
            http_requests_total: self.stats.http_requests_total.load(Ordering::Relaxed),
            http_blocked_total: self.stats.http_blocked_total.load(Ordering::Relaxed),
            recent_http: self.stats.recent_http_entries(),
            quic_packets_queued: self.stats.quic_packets_queued.load(Ordering::Relaxed),
            quic_flows_allowed: self.stats.quic_flows_allowed.load(Ordering::Relaxed),
            quic_flows_blocked: self.stats.quic_flows_blocked.load(Ordering::Relaxed),
            quic_packets_dropped: self.stats.quic_packets_dropped.load(Ordering::Relaxed),
            recent_flows: self.stats.recent_flow_entries(),
            last_error: {
                let mut diagnostic = if self.last_error.is_empty() && self.proxy.is_some() {
                    let quic_note = self.quic_status_note();
                    if self.config.transparent_enabled && self.redirect_active {
                        format!("Transparent IPv4+IPv6 redirection is active; {quic_note}")
                    } else if self.config.transparent_enabled {
                        "Transparent redirection is configured but inactive; explicit CONNECT proxying remains available"
                            .into()
                    } else {
                        format!(
                            "TLS interception is active through the explicit CONNECT proxy; transparent redirection is disabled. {quic_note}"
                        )
                    }
                } else {
                    self.last_error.clone()
                };
                let application_scopes = self
                    .config
                    .scope
                    .iter()
                    .filter(|entry| {
                        entry.enabled && entry.kind == snm_core::TlsInspectionScopeKind::Application
                    })
                    .count();
                let mut unenforced = Vec::new();
                if application_scopes != 0 {
                    if cfg!(target_os = "linux") {
                        unenforced.push(format!(
                            "{application_scopes} application-scoped TLS entries use Linux local-process executable/script attribution; unidentified or forwarded-device processes do not match them"
                        ));
                    } else if cfg!(any(target_os = "windows", target_os = "macos")) {
                        unenforced.push(format!(
                            "{application_scopes} application-scoped TLS entries use permission-dependent local socket-table executable attribution only for explicit CONNECT proxy flows on this platform; interpreted-script narrowing is best-effort and fails closed when argv/cwd is unavailable; transparent, forwarded-device, and unidentified processes do not match"
                        ));
                        if self.config.scope.iter().any(|entry| {
                            entry.enabled
                                && entry.kind == snm_core::TlsInspectionScopeKind::Application
                                && (entry.application_sha256.is_some()
                                    || entry.application_script_sha256.is_some())
                        }) {
                            unenforced.push(
                                "on this platform TLS executable/script hash pins read the current on-disk file at connection time and cannot bind the running inode like Linux /proc/<pid>/exe attribution"
                                    .to_string(),
                            );
                        }
                    } else {
                        unenforced.push(format!(
                            "{application_scopes} application-scoped TLS entries are stored but not enforced on this platform"
                        ));
                    }
                }
                if ca_present && self.config.enabled {
                    if remaining < 0 {
                        unenforced.push(
                            "the local TLS CA has expired; leaf certificates cannot be issued until it is rotated"
                                .to_string(),
                        );
                    } else if remaining <= 30 {
                        unenforced.push(format!(
                            "the local TLS CA expires in {remaining} day(s); rotate it soon"
                        ));
                    }
                }
                if !self.config.forwarded_devices.is_empty() {
                    #[cfg(target_os = "linux")]
                    {
                        if !self.config.transparent_enabled {
                            unenforced.push(
                                "forwarded-device TLS inspection entries require transparent redirection and are inactive"
                                    .to_string(),
                            );
                        } else if !self.forwarded_active {
                            unenforced.push(
                                "forwarded-device TLS inspection entries are configured but not currently enforced"
                                    .to_string(),
                            );
                        } else {
                            unenforced.extend(self.forwarded_device_notes());
                        }
                    }
                    #[cfg(not(target_os = "linux"))]
                    {
                        let platform = if cfg!(target_os = "windows") {
                            snm_core::TlsForwardedDevicePlatform::Windows
                        } else if cfg!(target_os = "macos") {
                            snm_core::TlsForwardedDevicePlatform::Macos
                        } else {
                            snm_core::TlsForwardedDevicePlatform::Other
                        };
                        if let Some(reason) =
                            snm_core::tls_forwarded_device_unenforced_reason(platform)
                        {
                            unenforced.push(reason.to_string());
                        }
                    }
                }
                if self.config.lan_proxy.enabled {
                    unenforced.push(
                        "LAN explicit proxy client identity is source-network scoping only and is not spoof-proof; remote LAN clients never match local application-scoped TLS entries"
                            .to_string(),
                    );
                    if !cfg!(target_os = "linux") {
                        unenforced.push(
                            "LAN explicit proxy platform firewall input restrictions are not implemented on this platform; exact interface-address binding and the daemon source ACL are the enforcement boundary"
                                .to_string(),
                        );
                    }
                    if self.config.lan_proxy.block_udp443_fallback {
                        if cfg!(target_os = "linux") {
                            if tls_redirect::lan_udp443_fallback_active() {
                                unenforced.push(
                                    "LAN UDP/443 fallback blocking is active only for the configured private proxy source ranges in forwarded traffic; it is not HTTP/3 inspection"
                                        .to_string(),
                                );
                            } else {
                                unenforced.push(
                                    "LAN UDP/443 fallback blocking is configured but no nftables fallback rules are currently active; QUIC can still bypass the explicit proxy"
                                        .to_string(),
                                );
                            }
                        } else {
                            let platform = if cfg!(target_os = "windows") {
                                "Windows"
                            } else if cfg!(target_os = "macos") {
                                "macOS"
                            } else {
                                "this platform"
                            };
                            unenforced.push(format!(
                                "LAN UDP/443 fallback blocking is stored but unenforced on {platform}: SpaceNetMon has no runtime-validated forwarded-packet firewall implementation for exact explicit-proxy source ranges on this platform"
                            ));
                        }
                    }
                }
                if !unenforced.is_empty() {
                    let notice = unenforced.join("; ");
                    if diagnostic.is_empty() {
                        diagnostic = notice;
                    } else {
                        diagnostic.push_str("; ");
                        diagnostic.push_str(&notice);
                    }
                }
                diagnostic
            },
        }
    }

    /// Honest one-line description of the QUIC/HTTP3 enforcement state.
    fn quic_status_note(&self) -> String {
        if self.config.quic_mode != snm_core::TlsQuicMode::Block {
            return "per-domain/custom-port QUIC selection remains outside the current enforcement boundary"
                .into();
        }
        if !cfg!(target_os = "linux") {
            return "QUIC/HTTP3 blocking is stored but not enforced on this platform".into();
        }
        #[cfg(target_os = "linux")]
        if self.quic_classifier.is_some() {
            return "scoped QUIC/HTTP3 classification is active on UDP/443: Inspect/Block-scoped and adblock/threat-blocked domains drop, other HTTP/3 flows pass, and unclassifiable QUIC Initials drop fail-safe"
                .into();
        }
        if self.quic_broad_fallback {
            "QUIC/HTTP3 enforcement degraded to broad UDP/443 blocking because the scoped classifier is unavailable"
                .into()
        } else {
            "QUIC/HTTP3 classification is configured but no enforcement rules are active".into()
        }
    }

    /// Linux advisory notes about forwarded-device identity pins. These
    /// surface misconfiguration risk (unpinned entries, missing interfaces,
    /// MAC pins that disagree with the live neighbor table) without changing
    /// enforcement itself; pins remain kernel-enforced by the nftables rules.
    #[cfg(target_os = "linux")]
    fn forwarded_device_notes(&self) -> Vec<String> {
        let mut notes = Vec::new();
        let mut unpinned = 0usize;
        let mut v6_checks: Vec<(std::net::Ipv6Addr, String)> = Vec::new();
        let mut arp: Option<std::collections::HashMap<std::net::Ipv4Addr, String>> = None;
        for device in &self.config.forwarded_devices {
            let Ok(entry) = snm_core::parse_tls_forwarded_device_entry(device) else {
                continue;
            };
            if entry.interface.is_none() && entry.mac.is_none() {
                unpinned += 1;
            }
            if let Some(interface) = &entry.interface
                && !std::path::Path::new("/sys/class/net")
                    .join(interface)
                    .exists()
            {
                notes.push(format!(
                    "forwarded TLS device {device:?} pins interface {interface:?}, which does not currently exist; the entry matches nothing until the interface appears"
                ));
            }
            let Some(mac) = entry.mac_string() else {
                continue;
            };
            if entry.network.prefix_len() != entry.network.max_prefix_len() {
                notes.push(format!(
                    "forwarded TLS network {} pins on-link MAC {mac}; this matches the immediate link-layer sender (the last-hop router for routed traffic), not each device behind it",
                    entry.network
                ));
                continue;
            }
            match entry.network.network() {
                std::net::IpAddr::V4(addr) => {
                    let table = arp.get_or_insert_with(read_arp_table);
                    match table.get(&addr) {
                        Some(observed) if *observed != mac => notes.push(format!(
                            "forwarded TLS device {addr} pins MAC {mac} but the ARP neighbor table currently maps it to {observed}; traffic from the observed MAC is not inspected — check for a stale pin or an unexpected link-layer change"
                        )),
                        Some(_) => {}
                        None => notes.push(format!(
                            "forwarded TLS device {addr} pins MAC {mac} but no complete ARP neighbor entry is currently visible (the device may be offline or unresolved)"
                        )),
                    }
                }
                std::net::IpAddr::V6(addr) => v6_checks.push((addr, mac)),
            }
        }
        if !v6_checks.is_empty() {
            match linux_ipv6_neighbors() {
                Ok(table) => {
                    for (addr, mac) in v6_checks {
                        match table.get(&addr) {
                            Some(observed) if *observed != mac => notes.push(format!(
                                "forwarded TLS device {addr} pins MAC {mac} but the IPv6 neighbor table currently maps it to {observed}; traffic from the observed MAC is not inspected — check for a stale pin or an unexpected link-layer change"
                            )),
                            Some(_) => {}
                            None => notes.push(format!(
                                "forwarded TLS device {addr} pins MAC {mac} but no IPv6 neighbor entry is currently visible (the device may be offline or unresolved)"
                            )),
                        }
                    }
                }
                Err(error) => notes.push(format!(
                    "IPv6 MAC pins cannot be cross-checked against the kernel neighbor table ({error}); the pins remain enforced"
                )),
            }
        }
        if unpinned != 0 {
            let noun = if unpinned == 1 {
                "entry matches"
            } else {
                "entries match"
            };
            notes.push(format!(
                "{unpinned} forwarded TLS device {noun} source address only, which is spoofable network-layer scope; add `| if=<interface>` and/or `| mac=<on-link MAC>` pins for devices on known Ethernet links"
            ));
        }
        notes
    }

    pub fn export_ca_pem(&self) -> Result<String, String> {
        self.ca
            .as_ref()
            .map(|ca| ca.cert_pem.clone())
            .ok_or_else(|| "TLS inspection CA does not exist".into())
    }

    pub fn set_config(
        &mut self,
        mut config: TlsInspectionConfig,
        actor: Actor,
    ) -> Result<(), String> {
        normalize_application_scope_paths(&mut config);
        config.lan_proxy.canonicalize()?;
        config.validate()?;
        let was_enabled = self.config.enabled;
        self.config = config;
        self.persist_config()?;
        let wanted_exclusions = self.config.effective_never_intercept();
        let ca_constraints_stale = self
            .ca
            .as_ref()
            .is_none_or(|ca| ca.name_constraints_excluded != wanted_exclusions);
        let mut proxy_already_restarted = false;
        if self.config.enabled && ca_constraints_stale {
            self.rotate_ca(actor.clone())?;
            proxy_already_restarted = true;
        } else if was_enabled && !self.config.enabled {
            self.delete_ca(actor.clone())?;
        }
        if self.config.enabled {
            if !proxy_already_restarted {
                self.start_proxy()?;
            }
        } else {
            self.stop_proxy();
        }
        append_audit(
            actor,
            "tls_inspection_config",
            &format!(
                "enabled={} fail_closed={} scope_entries={}",
                self.config.enabled,
                self.config.fail_closed,
                self.config.scope.len()
            ),
        )
        .err_context("cannot write TLS inspection audit entry")?;
        Ok(())
    }

    pub fn rotate_ca(&mut self, actor: Actor) -> Result<(), String> {
        let ca = generate_ca(&self.config.effective_never_intercept())
            .err_context("cannot generate TLS inspection CA")?;
        write_ca_file(&ca)?;
        self.ca = Some(ca);
        self.last_error.clear();
        append_audit(
            actor,
            "tls_inspection_ca_rotate",
            "generated a new local CA",
        )
        .err_context("cannot write TLS CA rotation audit entry")?;
        if self.config.enabled {
            self.start_proxy()?;
        }
        Ok(())
    }

    pub fn delete_ca(&mut self, actor: Actor) -> Result<(), String> {
        delete_ca_file()?;
        self.ca = None;
        append_audit(
            actor,
            "tls_inspection_ca_delete",
            "removed the local CA private key",
        )
        .err_context("cannot write TLS CA deletion audit entry")?;
        Ok(())
    }

    pub fn leaf_issuer(&self) -> Option<TlsLeafIssuer> {
        self.ca
            .as_ref()
            .filter(|ca| ca.expires_unix_ms > now_unix_ms())
            .map(|ca| TlsLeafIssuer {
                ca_key_pem: ca.key_pem.clone(),
                config: self.config.clone(),
                stats: Arc::clone(&self.stats),
                cache: Arc::new(Mutex::new(LruCache::new(256))),
            })
    }

    /// Issue a short-lived leaf certificate in memory. The caller must not
    /// persist the returned private key. This function deliberately enforces
    /// both the configured inspection scope and never-intercept list at the
    /// signing boundary; CA name constraints are a second, defense-in-depth
    /// control rather than the only control.
    #[cfg(test)]
    pub fn issue_leaf_for_host(
        &mut self,
        host: &str,
        port: u16,
    ) -> Result<(String, String), String> {
        let ca = self
            .ca
            .as_ref()
            .ok_or_else(|| "TLS inspection CA does not exist".to_string())?;
        let (cert, leaf_key) =
            issue_leaf_material(&ca.key_pem, &self.config, &self.stats, host, port, None)?;
        Ok((cert.pem(), leaf_key.serialize_pem()))
    }

    fn start_proxy(&mut self) -> Result<(), String> {
        self.stop_proxy();
        match start_listener(
            self.config.clone(),
            Arc::clone(&self.stats),
            self.leaf_issuer(),
            self.filter_runtime.clone(),
        ) {
            Ok(control) => {
                let ipv6_transparent_error = (cfg!(target_os = "linux")
                    && self.config.transparent_enabled
                    && control.ipv6_endpoint.is_none())
                .then(|| {
                    let detail = control
                        .ipv6_bind_error
                        .as_deref()
                        .unwrap_or("unknown IPv6 loopback bind failure");
                    format!(
                        "transparent TLS redirection is unavailable because the IPv6 loopback proxy listener could not be bound ({detail}); no partial IPv4-only redirection was installed; explicit CONNECT proxying remains active"
                    )
                });
                if let Some(message) = &ipv6_transparent_error
                    && self.config.fail_closed
                {
                    control.stop();
                    self.last_error = message.clone();
                    return Err(message.clone());
                }
                let transparent_effective =
                    self.config.transparent_enabled && ipv6_transparent_error.is_none();
                let forwarding_requested = cfg!(target_os = "linux")
                    && transparent_effective
                    && !self.config.forwarded_devices.is_empty();
                let forwarding_error = (forwarding_requested
                    && control.forwarded_proxy_port.is_none())
                .then(|| {
                    let detail = control
                        .forwarded_bind_error
                        .as_deref()
                        .unwrap_or("unknown forwarded proxy bind failure");
                    format!(
                        "forwarded-device TLS inspection is unavailable because the transparent forwarding proxy listener could not be bound ({detail}); forwarded-device redirection was not installed; local and explicit proxying remain active"
                    )
                });
                if let Some(message) = &forwarding_error
                    && self.config.fail_closed
                {
                    control.stop();
                    self.last_error = message.clone();
                    return Err(message.clone());
                }
                let forwarding_effective = forwarding_requested && forwarding_error.is_none();
                let quic_block = self.config.quic_mode == snm_core::TlsQuicMode::Block;
                // Start the scoped classifier before nftables installs queue
                // rules so the NFQUEUE listener is already bound. fail-closed
                // configuration aborts when classification is unavailable;
                // fail-open degrades to legacy broad UDP/443 rejection.
                #[cfg(target_os = "linux")]
                let mut quic_error = None;
                #[cfg(target_os = "linux")]
                let quic_rule = if quic_block {
                    match crate::quic::QuicClassifier::start(
                        self.config.clone(),
                        self.filter_runtime.clone(),
                        Arc::clone(&self.stats),
                        !self.config.fail_closed,
                    ) {
                        Ok(classifier) => {
                            self.quic_classifier = Some(classifier);
                            self.quic_broad_fallback = false;
                            tls_redirect::QuicRule::Classify {
                                queue_num: crate::quic::QUIC_QUEUE_NUM,
                                fail_open: !self.config.fail_closed,
                            }
                        }
                        Err(e) => {
                            if self.config.fail_closed {
                                control.stop();
                                let message = format!(
                                    "scoped QUIC/HTTP3 classification is required by the fail-closed configuration but could not start: {e}"
                                );
                                self.last_error = message.clone();
                                return Err(message);
                            }
                            self.quic_broad_fallback = true;
                            quic_error = Some(format!(
                                "scoped QUIC/HTTP3 classification could not start ({e}); degraded to broad UDP/443 blocking"
                            ));
                            tls_redirect::QuicRule::BroadBlock
                        }
                    }
                } else {
                    tls_redirect::QuicRule::Disabled
                };
                let lan_udp443_requested = self.config.lan_proxy.enabled
                    && self.config.lan_proxy.block_udp443_fallback
                    && !self.config.lan_proxy.allowed_sources.is_empty();
                let lan_input_requested = self.config.lan_proxy.enabled;
                if transparent_effective
                    || quic_block
                    || (cfg!(target_os = "linux") && lan_input_requested)
                {
                    let proxy_port = control
                        .endpoint
                        .rsplit_once(':')
                        .and_then(|(_, port)| port.parse::<u16>().ok())
                        .unwrap_or(0);
                    if transparent_effective
                        && snm_core::tls_scope_covers_port(&self.config, proxy_port)
                    {
                        control.stop();
                        let message = format!(
                            "TLS proxy port {proxy_port} overlaps transparently redirected scope ports"
                        );
                        self.last_error = message.clone();
                        return Err(message);
                    }
                    let mut redirect_config = self.config.clone();
                    redirect_config.transparent_enabled = transparent_effective;
                    if !forwarding_effective {
                        redirect_config.forwarded_devices.clear();
                    }
                    let forwarded_proxy_port = if forwarding_effective {
                        control.forwarded_proxy_port.unwrap_or(0)
                    } else {
                        0
                    };
                    match tls_redirect::install_redirect(
                        &redirect_config,
                        proxy_port,
                        forwarded_proxy_port,
                        #[cfg(target_os = "linux")]
                        quic_rule,
                    ) {
                        Ok(()) => {
                            self.redirect_active = transparent_effective;
                            self.forwarded_active = forwarding_effective;
                            #[cfg(target_os = "linux")]
                            let install_diagnostic = ipv6_transparent_error
                                .or(forwarding_error)
                                .or(quic_error.clone());
                            #[cfg(not(target_os = "linux"))]
                            let install_diagnostic = ipv6_transparent_error.or(forwarding_error);
                            if let Some(message) = install_diagnostic {
                                self.last_error = message;
                            } else {
                                self.last_error.clear();
                            }
                        }
                        Err(e) => {
                            let message = if transparent_effective {
                                format!(
                                    "transparent TLS redirection/QUIC controls are unavailable: {e}; explicit CONNECT proxying is still active"
                                )
                            } else if quic_block {
                                format!(
                                    "QUIC/HTTP3 blocking is unavailable: {e}; explicit CONNECT proxying is still active"
                                )
                            } else if lan_udp443_requested {
                                format!(
                                    "LAN UDP/443 fallback blocking/input restrictions are unavailable: {e}; explicit CONNECT proxying is still active but QUIC can bypass it"
                                )
                            } else {
                                format!(
                                    "LAN explicit proxy firewall input restrictions are unavailable: {e}; explicit CONNECT proxying is still active and the daemon ACL remains enforced"
                                )
                            };
                            if self.config.fail_closed
                                && (transparent_effective || quic_block || lan_udp443_requested)
                            {
                                control.stop();
                                self.last_error = message.clone();
                                return Err(message);
                            }
                            self.forwarded_active = false;
                            self.last_error = message;
                        }
                    }
                } else if let Some(message) = ipv6_transparent_error {
                    self.last_error = message;
                } else {
                    self.last_error.clear();
                }
                self.proxy = Some(control);
                Ok(())
            }
            Err(e) => {
                self.last_error = e.clone();
                Err(e)
            }
        }
    }

    fn stop_proxy(&mut self) {
        #[cfg(target_os = "linux")]
        {
            // Unbind the classifier before deleting the queue rules so held
            // packets receive their verdict from the worker, not kernel GC.
            self.quic_classifier = None;
        }
        self.quic_broad_fallback = false;
        let clear_result = tls_redirect::clear_redirect();
        self.redirect_active = false;
        self.forwarded_active = false;
        if let Some(proxy) = self.proxy.take() {
            proxy.stop();
        }
        if let Err(e) = clear_result
            && (self.config.transparent_enabled
                || self.config.quic_mode == snm_core::TlsQuicMode::Block
                || self.config.lan_proxy.enabled)
        {
            self.last_error =
                format!("could not remove TLS redirection/QUIC/LAN fallback controls: {e}");
        }
    }

    pub fn shutdown(&mut self) {
        self.stop_proxy();
    }

    fn persist_config(&self) -> Result<(), String> {
        let json = serde_json::to_string(&self.config).err_to_string()?;
        write_setting(CONFIG_KEY, &json).err_context("cannot store TLS inspection configuration")
    }
}

/// Kernel ARP table (`/proc/net/arp`): IPv4 neighbor IP to lower-case MAC for
/// complete entries only.
#[cfg(target_os = "linux")]
fn read_arp_table() -> std::collections::HashMap<std::net::Ipv4Addr, String> {
    let mut table = std::collections::HashMap::new();
    let Ok(text) = std::fs::read_to_string("/proc/net/arp") else {
        return table;
    };
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        let Ok(address) = fields[0].parse::<std::net::Ipv4Addr>() else {
            continue;
        };
        // ATF_COM (0x2): only complete entries carry a real link-layer answer.
        let Ok(flags) = u32::from_str_radix(fields[2].trim_start_matches("0x"), 16) else {
            continue;
        };
        if flags & 0x2 == 0 {
            continue;
        }
        table.insert(address, fields[3].to_ascii_lowercase());
    }
    table
}

/// Kernel IPv6 neighbor table via `ip -6 neigh`: neighbor address to
/// lower-case link-layer address for entries that carry an `lladdr`.
#[cfg(target_os = "linux")]
fn read_ipv6_neighbors() -> Result<std::collections::HashMap<std::net::Ipv6Addr, String>, String> {
    let output = std::process::Command::new("ip")
        .args(["-6", "neigh", "show"])
        .output()
        .err_context("cannot run `ip -6 neigh`")?;
    if !output.status.success() {
        return Err(format!(
            "`ip -6 neigh` failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let mut table = std::collections::HashMap::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let Some(address) = fields
            .first()
            .and_then(|value| value.parse::<std::net::Ipv6Addr>().ok())
        else {
            continue;
        };
        if let Some(position) = fields.iter().position(|field| *field == "lladdr")
            && let Some(mac) = fields.get(position + 1)
        {
            table.insert(address, mac.to_ascii_lowercase());
        }
    }
    Ok(table)
}

/// Shared IPv6 neighbor table keyed by address; wrapped in `Arc` so cached
/// snapshots are cheap to hand out.
#[cfg(target_os = "linux")]
type Ipv6NeighborTable = Arc<std::collections::HashMap<std::net::Ipv6Addr, String>>;

#[cfg(target_os = "linux")]
type Ipv6NeighborCache = Mutex<Option<(Instant, Result<Ipv6NeighborTable, String>)>>;

/// IPv6 neighbors are only readable through the `ip` tool; cache the table
/// briefly so periodic status polling does not spawn a process every time.
#[cfg(target_os = "linux")]
fn linux_ipv6_neighbors() -> Result<Ipv6NeighborTable, String> {
    static CACHE: Ipv6NeighborCache = Mutex::new(None);
    let mut cache = CACHE
        .lock()
        .err_message("IPv6 neighbor cache is poisoned")?;
    if let Some((at, result)) = cache.as_ref()
        && at.elapsed() < std::time::Duration::from_secs(10)
    {
        return result.clone();
    }
    let result = read_ipv6_neighbors().map(Arc::new);
    *cache = Some((Instant::now(), result.clone()));
    result
}

fn tls_application_identity_key(identity: &snm_core::TlsApplicationIdentity) -> String {
    format!(
        "{}\u{1e}{}\u{1e}{}\u{1e}{}",
        identity.executable_path,
        identity.script_path.as_deref().unwrap_or(""),
        identity.executable_sha256.as_deref().unwrap_or(""),
        identity.script_sha256.as_deref().unwrap_or("")
    )
}

fn issue_leaf_material(
    ca_key_pem: &str,
    config: &TlsInspectionConfig,
    stats: &TlsProxyStats,
    host: &str,
    port: u16,
    application: Option<&snm_core::TlsApplicationIdentity>,
) -> Result<(rcgen::Certificate, KeyPair), String> {
    let host = snm_core::normalize_tls_domain(host);
    if host.is_empty() || host.contains('*') {
        return Err("invalid TLS leaf host name".into());
    }
    if config
        .effective_never_intercept()
        .iter()
        .any(|domain| tls_domain_matches(domain, &host))
    {
        stats.never_intercept_total.fetch_add(1, Ordering::Relaxed);
        return Err("host is protected by the TLS never-intercept list".into());
    }
    let in_scope = config.scope.iter().any(|entry| {
        entry.action == snm_core::TlsInspectionAction::Inspect
            && tls_scope_entry_matches(entry, &host, port, application)
    });
    if !in_scope {
        return Err("flow is outside the configured TLS inspection scope".into());
    }
    let ca_key = KeyPair::from_pem(ca_key_pem).err_to_string()?;
    let issuer = Issuer::new(ca_params(&[]), ca_key);
    let leaf_key = KeyPair::generate().err_to_string()?;
    let mut params = CertificateParams::new(vec![host.clone()]).err_to_string()?;
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::minutes(5);
    params.not_after = now + Duration::hours(24);
    params.distinguished_name.push(DnType::CommonName, host);
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.use_authority_key_identifier_extension = true;
    let cert = params.signed_by(&leaf_key, &issuer).err_to_string()?;
    stats.inspected_total.fetch_add(1, Ordering::Relaxed);
    Ok((cert, leaf_key))
}

fn normalize_application_scope_paths(config: &mut TlsInspectionConfig) {
    for entry in &mut config.scope {
        if entry.kind != snm_core::TlsInspectionScopeKind::Application {
            continue;
        }
        if let Some(path) =
            snm_fw::tls_process::canonical_identity_path(std::path::Path::new(&entry.value))
        {
            entry.value = path;
        }
        if let Some(script) = entry.application_script.as_deref()
            && let Some(path) =
                snm_fw::tls_process::canonical_identity_path(std::path::Path::new(script))
        {
            entry.application_script = Some(path);
        }
        entry.application_sha256 = entry
            .application_sha256
            .as_deref()
            .map(str::to_ascii_lowercase);
        entry.application_script_sha256 = entry
            .application_script_sha256
            .as_deref()
            .map(str::to_ascii_lowercase);
    }
}

fn ca_path() -> PathBuf {
    state_dir().join("tls-inspection-ca.json")
}

fn read_ca_file() -> Option<StoredTlsCa> {
    let path = ca_path();
    let bytes = fs::read(path).ok()?;
    serde_json::from_slice::<StoredTlsCa>(&bytes)
        .ok()
        .filter(|ca| ca.version == 1 && !ca.cert_pem.is_empty() && !ca.key_pem.is_empty())
}

fn write_ca_file(ca: &StoredTlsCa) -> Result<(), String> {
    let path = ca_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).err_context("cannot create TLS inspection CA directory")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    write_ca_file_at(&path, ca)
}

fn write_ca_file_at(path: &std::path::Path, ca: &StoredTlsCa) -> Result<(), String> {
    let tmp = path.with_extension("json.tmp");
    let json = serde_json::to_vec(ca).err_to_string()?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&tmp)
        .err_context("cannot open TLS inspection CA temporary file")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
            .err_context("cannot restrict TLS inspection CA permissions")?;
    }
    use std::io::Write as _;
    file.write_all(&json)
        .err_context("cannot write TLS inspection CA")?;
    file.sync_all()
        .err_context("cannot sync TLS inspection CA")?;
    drop(file);
    fs::rename(&tmp, path).err_context("cannot install TLS inspection CA")
}

fn delete_ca_file() -> Result<(), String> {
    let path = ca_path();
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("cannot remove TLS inspection CA: {e}")),
    }
}

fn generate_ca(excluded_names: &[String]) -> Result<StoredTlsCa, rcgen::Error> {
    let key = KeyPair::generate()?;
    let params = ca_params(excluded_names);
    let cert = params.self_signed(&key)?;
    let now = OffsetDateTime::now_utc();
    let expires = now + Duration::days(CA_LIFETIME_DAYS);
    Ok(StoredTlsCa {
        version: 1,
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
        created_unix_ms: now.unix_timestamp().max(0) as u64 * 1000,
        expires_unix_ms: expires.unix_timestamp().max(0) as u64 * 1000,
        name_constraints_excluded: excluded_names.to_vec(),
    })
}

fn ca_params(excluded_names: &[String]) -> CertificateParams {
    let now = OffsetDateTime::now_utc();
    let mut distinguished_name = DistinguishedName::new();
    distinguished_name.push(DnType::CommonName, CA_SUBJECT);
    distinguished_name.push(DnType::OrganizationName, "SpaceNetMon local device");
    let mut params = CertificateParams::default();
    params.not_before = now - Duration::days(1);
    params.not_after = now + Duration::days(CA_LIFETIME_DAYS);
    params.distinguished_name = distinguished_name;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    // No permitted DNS subtree means the DNS name form is unconstrained in
    // RFC 5280. Do not encode that state as a zero-length DNS entry: it is
    // not a portable wildcard, and Apple's Security framework rejects the
    // resulting chain as an invalid/non-standard certificate. The sensitive
    // destinations remain explicitly excluded when present. The proxy
    // additionally checks this list before signing, so a malformed or
    // bypassed name-constraint implementation is not the sole control.
    params.name_constraints = (!excluded_names.is_empty()).then(|| NameConstraints {
        permitted_subtrees: Vec::new(),
        excluded_subtrees: excluded_names
            .iter()
            .map(|domain| GeneralSubtree::DnsName(domain.clone()))
            .collect(),
    });
    params.use_authority_key_identifier_extension = true;
    params
}

#[cfg(test)]
fn issuer_from_stored(ca: &StoredTlsCa) -> Result<Issuer<'static, KeyPair>, rcgen::Error> {
    let key = KeyPair::from_pem(&ca.key_pem)?;
    Ok(Issuer::new(ca_params(&[]), key))
}

/// Fresh test CA plus a signer for upstream-validation tests in sibling
/// modules. This helper is test-only; production leaf issuance keeps its own
/// stricter scope checks.
#[cfg(test)]
pub(crate) fn test_ca_issuer() -> (Issuer<'static, KeyPair>, String) {
    let ca = generate_ca(&[]).expect("generate upstream-validation test CA");
    let issuer = issuer_from_stored(&ca).expect("load upstream-validation test CA");
    (issuer, ca.cert_pem)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn ca_file_is_written_with_private_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let unique = format!("snm-ca-write-test-{}-{}", std::process::id(), now_unix_ms());
        let dir = std::env::temp_dir().join(unique);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("tls-inspection-ca.json");
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, "stale").unwrap();
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644)).unwrap();
        let ca = generate_ca(&[]).unwrap();
        write_ca_file_at(&path, &ca).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn generated_ca_has_expected_identity_and_constraints() {
        let ca = generate_ca(
            &snm_core::builtin_tls_never_intercept_domains()
                .iter()
                .map(|v| v.to_string())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        assert!(ca.cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(ca.key_pem.contains("BEGIN PRIVATE KEY"));
        assert!(ca.expires_unix_ms > ca.created_unix_ms);
        assert!(issuer_from_stored(&ca).is_ok());
    }

    fn first_certificate_der(pem: &str) -> Vec<u8> {
        use rustls::pki_types::pem::PemObject;
        rustls::pki_types::CertificateDer::pem_slice_iter(pem.as_bytes())
            .next()
            .expect("PEM must contain a certificate")
            .expect("certificate PEM must parse")
            .as_ref()
            .to_vec()
    }

    #[test]
    fn generated_ca_without_exclusions_omits_name_constraints() {
        let ca = generate_ca(&[]).unwrap();
        let der = first_certificate_der(&ca.cert_pem);
        let (_, certificate) = x509_parser::parse_x509_certificate(&der).unwrap();
        assert!(certificate.name_constraints().unwrap().is_none());
    }

    #[test]
    fn generated_ca_exclusions_do_not_encode_empty_permitted_dns_subtree() {
        let ca = generate_ca(&["sensitive.example".to_string()]).unwrap();
        let der = first_certificate_der(&ca.cert_pem);
        let (_, certificate) = x509_parser::parse_x509_certificate(&der).unwrap();
        let constraints = certificate
            .name_constraints()
            .unwrap()
            .expect("excluded never-intercept names must remain encoded");
        assert!(constraints.critical);
        assert!(
            constraints
                .value
                .permitted_subtrees
                .as_ref()
                .is_none_or(Vec::is_empty),
            "an empty DNS permitted subtree is not a portable wildcard"
        );
        let excluded = constraints
            .value
            .excluded_subtrees
            .as_deref()
            .unwrap_or(&[]);
        assert!(excluded.iter().any(|subtree| {
            matches!(
                &subtree.base,
                x509_parser::extensions::GeneralName::DNSName(name)
                    if *name == "sensitive.example"
            )
        }));
        assert!(!excluded.iter().any(|subtree| {
            matches!(
                &subtree.base,
                x509_parser::extensions::GeneralName::DNSName(name) if name.is_empty()
            )
        }));
    }

    #[test]
    fn expired_ca_does_not_issue_leaf_certificates() {
        let mut ca = generate_ca(&[]).unwrap();
        ca.expires_unix_ms = 0;
        let manager = TlsInspectionManager {
            config: TlsInspectionConfig::default(),
            ca: Some(ca),
            stats: Arc::new(TlsProxyStats::default()),
            filter_runtime: FilterRuntime::default(),
            proxy: None,
            #[cfg(target_os = "linux")]
            quic_classifier: None,
            quic_broad_fallback: false,
            redirect_active: false,
            forwarded_active: false,
            last_error: String::new(),
        };
        assert!(manager.leaf_issuer().is_none());
    }

    #[test]
    fn stored_empty_ca_is_not_loaded() {
        let ca: Result<StoredTlsCa, _> = serde_json::from_str("");
        assert!(ca.is_err());
    }
    #[test]
    fn status_surfaces_stored_but_unenforced_scope_kinds() {
        let mut config = TlsInspectionConfig {
            enabled: true,
            ..Default::default()
        };
        config.scope.push(snm_core::TlsInspectionScopeEntry {
            id: "app".into(),
            enabled: true,
            kind: snm_core::TlsInspectionScopeKind::Application,
            action: snm_core::TlsInspectionAction::Inspect,
            value: "/usr/bin/example".into(),
            ports: Vec::new(),
            note: String::new(),
            ..Default::default()
        });
        config.forwarded_devices.push("192.0.2.10".into());
        let manager = TlsInspectionManager {
            config,
            ca: None,
            stats: Arc::new(TlsProxyStats::default()),
            filter_runtime: FilterRuntime::default(),
            proxy: None,
            #[cfg(target_os = "linux")]
            quic_classifier: None,
            quic_broad_fallback: false,
            redirect_active: false,
            forwarded_active: false,
            last_error: String::new(),
        };
        let diagnostic = manager.status().last_error;
        if cfg!(target_os = "linux") {
            assert!(diagnostic.contains("Linux local-process executable/script attribution"));
        } else if cfg!(any(target_os = "windows", target_os = "macos")) {
            assert!(diagnostic.contains(
                "local socket-table executable attribution only for explicit CONNECT proxy flows"
            ));
        } else {
            assert!(diagnostic.contains(
                "application-scoped TLS entries are stored but not enforced on this platform"
            ));
        }
        if cfg!(target_os = "linux") {
            assert!(diagnostic.contains(
                "forwarded-device TLS inspection entries require transparent redirection and are inactive"
            ));
        } else if cfg!(target_os = "windows") {
            assert!(diagnostic.contains("kernel-mode WFP callout driver"));
        } else if cfg!(target_os = "macos") {
            assert!(diagnostic.contains("private kernel interface"));
        } else {
            assert!(diagnostic.contains(
                "forwarded-device TLS inspection entries are stored but not enforced on this platform"
            ));
        }
    }

    #[test]
    fn leaf_signing_enforces_scope_and_never_intercept_list() {
        let excluded = snm_core::builtin_tls_never_intercept_domains()
            .iter()
            .map(|v| v.to_string())
            .collect::<Vec<_>>();
        let ca = generate_ca(&excluded).unwrap();
        let mut config = TlsInspectionConfig {
            enabled: true,
            ..Default::default()
        };
        config.scope.push(snm_core::TlsInspectionScopeEntry {
            id: "example".into(),
            enabled: true,
            kind: snm_core::TlsInspectionScopeKind::Domain,
            action: snm_core::TlsInspectionAction::Inspect,
            value: "example.com".into(),
            ports: vec![snm_core::PortRange {
                start: 443,
                end: 443,
            }],
            note: String::new(),
            ..Default::default()
        });
        let mut manager = TlsInspectionManager {
            config,
            ca: Some(ca),
            stats: Arc::new(TlsProxyStats::default()),
            filter_runtime: FilterRuntime::default(),
            proxy: None,
            #[cfg(target_os = "linux")]
            quic_classifier: None,
            quic_broad_fallback: false,
            redirect_active: false,
            forwarded_active: false,
            last_error: String::new(),
        };
        let (cert, key) = manager.issue_leaf_for_host("www.example.com", 443).unwrap();
        assert!(cert.contains("BEGIN CERTIFICATE"));
        assert!(key.contains("BEGIN PRIVATE KEY"));
        let issuer = manager.leaf_issuer().unwrap();
        let first = issuer
            .issue_certified_key("www.example.com", 443, None)
            .unwrap();
        let second = issuer
            .issue_certified_key("www.example.com", 443, None)
            .unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        assert!(manager.issue_leaf_for_host("other.example", 443).is_err());
        assert!(
            manager
                .issue_leaf_for_host("login.paypal.com", 443)
                .is_err()
        );
    }
    #[test]
    fn leaf_signing_enforces_application_scope_process_identity() {
        let ca = generate_ca(&[]).unwrap();
        let mut config = TlsInspectionConfig {
            enabled: true,
            ..Default::default()
        };
        config.scope.push(snm_core::TlsInspectionScopeEntry {
            id: "app".into(),
            enabled: true,
            kind: snm_core::TlsInspectionScopeKind::Application,
            action: snm_core::TlsInspectionAction::Inspect,
            value: "/usr/bin/example".into(),
            ports: vec![snm_core::PortRange::single(443)],
            note: String::new(),
            ..Default::default()
        });
        let mut manager = TlsInspectionManager {
            config,
            ca: Some(ca),
            stats: Arc::new(TlsProxyStats::default()),
            filter_runtime: FilterRuntime::default(),
            proxy: None,
            #[cfg(target_os = "linux")]
            quic_classifier: None,
            quic_broad_fallback: false,
            redirect_active: false,
            forwarded_active: false,
            last_error: String::new(),
        };
        let example = snm_core::TlsApplicationIdentity {
            executable_path: "/usr/bin/example".into(),
            ..Default::default()
        };
        let other_exe = snm_core::TlsApplicationIdentity {
            executable_path: "/usr/bin/other".into(),
            ..Default::default()
        };
        let issuer = manager.leaf_issuer().unwrap();
        let first = issuer
            .issue_certified_key("anything.example", 443, Some(&example))
            .unwrap();
        let second = issuer
            .issue_certified_key("anything.example", 443, Some(&example))
            .unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        assert!(
            issuer
                .issue_certified_key("anything.example", 443, Some(&other_exe))
                .is_err()
        );

        manager
            .config
            .scope
            .push(snm_core::TlsInspectionScopeEntry {
                id: "other-app".into(),
                enabled: true,
                kind: snm_core::TlsInspectionScopeKind::Application,
                action: snm_core::TlsInspectionAction::Inspect,
                value: "/usr/bin/other".into(),
                ports: vec![snm_core::PortRange::single(443)],
                note: String::new(),
                ..Default::default()
            });
        let issuer = manager.leaf_issuer().unwrap();
        let first = issuer
            .issue_certified_key("anything.example", 443, Some(&example))
            .unwrap();
        let other = issuer
            .issue_certified_key("anything.example", 443, Some(&other_exe))
            .unwrap();
        assert!(!Arc::ptr_eq(&first, &other));
        assert!(
            issuer
                .issue_certified_key("anything.example", 443, None)
                .is_err()
        );
        assert!(
            issuer
                .issue_certified_key("anything.example", 444, Some(&example))
                .is_err()
        );
    }

    #[test]
    fn leaf_signing_enforces_application_scope_script_identity() {
        let ca = generate_ca(&[]).unwrap();
        let mut config = TlsInspectionConfig {
            enabled: true,
            ..Default::default()
        };
        config.scope.push(snm_core::TlsInspectionScopeEntry {
            id: "script-app".into(),
            enabled: true,
            kind: snm_core::TlsInspectionScopeKind::Application,
            action: snm_core::TlsInspectionAction::Inspect,
            value: "/usr/bin/python3".into(),
            application_script: Some("/opt/app/main.py".into()),
            ports: vec![snm_core::PortRange::single(443)],
            note: String::new(),
            ..Default::default()
        });
        let mut manager = TlsInspectionManager {
            config,
            ca: Some(ca),
            stats: Arc::new(TlsProxyStats::default()),
            filter_runtime: FilterRuntime::default(),
            proxy: None,
            #[cfg(target_os = "linux")]
            quic_classifier: None,
            quic_broad_fallback: false,
            redirect_active: false,
            forwarded_active: false,
            last_error: String::new(),
        };
        let pinned = snm_core::TlsApplicationIdentity {
            executable_path: "/usr/bin/python3".into(),
            script_path: Some("/opt/app/main.py".into()),
            ..Default::default()
        };
        let other_script = snm_core::TlsApplicationIdentity {
            executable_path: "/usr/bin/python3".into(),
            script_path: Some("/opt/app/other.py".into()),
            ..Default::default()
        };
        let interpreter_only = snm_core::TlsApplicationIdentity {
            executable_path: "/usr/bin/python3".into(),
            ..Default::default()
        };
        let issuer = manager.leaf_issuer().unwrap();
        assert!(
            issuer
                .issue_certified_key("anything.example", 443, Some(&pinned))
                .is_ok()
        );
        // A different script on the same interpreter, and a bare interpreter
        // invocation, are outside the script-pinned scope entry.
        assert!(
            issuer
                .issue_certified_key("anything.example", 443, Some(&other_script))
                .is_err()
        );
        assert!(
            issuer
                .issue_certified_key("anything.example", 443, Some(&interpreter_only))
                .is_err()
        );
        // Distinct script identities get distinct leaf cache keys.
        manager.config.scope[0].application_script = Some("/opt/app/other.py".into());
        let issuer = manager.leaf_issuer().unwrap();
        let first = issuer
            .issue_certified_key("anything.example", 443, Some(&other_script))
            .unwrap();
        let second = issuer
            .issue_certified_key("anything.example", 443, Some(&other_script))
            .unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        assert!(
            issuer
                .issue_certified_key("anything.example", 443, Some(&pinned))
                .is_err()
        );
    }

    fn empty_manager(config: TlsInspectionConfig) -> TlsInspectionManager {
        TlsInspectionManager {
            config,
            ca: None,
            stats: Arc::new(TlsProxyStats::default()),
            filter_runtime: FilterRuntime::default(),
            proxy: None,
            #[cfg(target_os = "linux")]
            quic_classifier: None,
            quic_broad_fallback: false,
            redirect_active: false,
            forwarded_active: false,
            last_error: String::new(),
        }
    }

    #[test]
    fn manager_ca_lifecycle_status_and_persistence_are_explicit_without_proxy() {
        let (_guard, dir) = crate::state::isolated_state_dir("tls-manager-lifecycle");
        let actor = crate::state::local_cli_actor();
        let mut manager = TlsInspectionManager::load(FilterRuntime::default());
        assert!(!manager.config().enabled);
        assert!(!manager.status().ca_present);
        assert!(
            manager
                .export_ca_pem()
                .unwrap_err()
                .contains("does not exist")
        );
        assert_eq!(
            manager.quic_status_note(),
            "per-domain/custom-port QUIC selection remains outside the current enforcement boundary"
        );

        manager.rotate_ca(actor.clone()).unwrap();
        assert!(ca_path().exists());
        let exported = manager.export_ca_pem().unwrap();
        assert!(exported.contains("BEGIN CERTIFICATE"));
        let status = manager.status();
        assert!(status.ca_present);
        assert_eq!(status.ca_subject, CA_SUBJECT);
        assert!(status.ca_days_remaining > 0);
        let issuer = manager.leaf_issuer().expect("valid CA must issue leaves");
        assert!(format!("{issuer:?}").contains("TlsLeafIssuer"));
        assert!(
            issuer
                .issue_certified_key("outside.example", 443, None)
                .is_err()
        );

        manager.persist_config().unwrap();
        let reloaded = TlsInspectionManager::load(FilterRuntime::default());
        assert!(reloaded.status().ca_present);
        assert_eq!(reloaded.export_ca_pem().unwrap(), exported);

        manager.delete_ca(actor).unwrap();
        assert!(!ca_path().exists());
        assert!(manager.leaf_issuer().is_none());
        assert!(
            manager
                .export_ca_pem()
                .unwrap_err()
                .contains("does not exist")
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn stored_ca_file_roundtrip_rejects_empty_or_wrong_version_material() {
        let (_guard, dir) = crate::state::isolated_state_dir("tls-ca-storage");
        let ca = generate_ca(&[]).unwrap();
        write_ca_file(&ca).unwrap();
        let decoded = read_ca_file().expect("stored CA");
        assert_eq!(decoded.cert_pem, ca.cert_pem);
        assert_eq!(decoded.key_pem, ca.key_pem);
        delete_ca_file().unwrap();
        assert!(read_ca_file().is_none());
        delete_ca_file().unwrap();

        let mut invalid = ca.clone();
        invalid.key_pem.clear();
        write_ca_file(&invalid).unwrap();
        assert!(read_ca_file().is_none());
        invalid.key_pem = ca.key_pem.clone();
        invalid.version = 99;
        write_ca_file(&invalid).unwrap();
        assert!(read_ca_file().is_none());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn application_scope_paths_and_hashes_are_canonicalized_in_place() {
        let exe = std::env::current_exe()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let canonical = snm_fw::tls_process::canonical_identity_path(std::path::Path::new(&exe))
            .expect("current executable canonicalizes");
        let mut config = TlsInspectionConfig::default();
        config.scope.push(snm_core::TlsInspectionScopeEntry {
            id: "app".into(),
            enabled: true,
            kind: snm_core::TlsInspectionScopeKind::Application,
            action: snm_core::TlsInspectionAction::Inspect,
            value: exe,
            application_script: Some("/definitely/missing/script.py".into()),
            application_sha256: Some("ABCDEF".into()),
            application_script_sha256: Some("FEDCBA".into()),
            ports: vec![snm_core::PortRange::single(443)],
            ..Default::default()
        });
        normalize_application_scope_paths(&mut config);
        assert_eq!(config.scope[0].value, canonical);
        assert_eq!(
            config.scope[0].application_script.as_deref(),
            Some("/definitely/missing/script.py")
        );
        assert_eq!(
            config.scope[0].application_sha256.as_deref(),
            Some("abcdef")
        );
        assert_eq!(
            config.scope[0].application_script_sha256.as_deref(),
            Some("fedcba")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn forwarded_device_notes_read_only_neighbor_tables_and_explain_pin_limits() {
        let mut config = TlsInspectionConfig::default();
        config.forwarded_devices = vec![
            "192.0.2.10".into(),
            "192.0.2.11 | if=snm-missing0".into(),
            "192.0.2.12 | mac=02:11:22:33:44:55".into(),
            "2001:db8::12 | mac=02:11:22:33:44:55".into(),
        ];
        let manager = empty_manager(config);
        let notes = manager.forwarded_device_notes();
        assert!(
            notes
                .iter()
                .any(|note| note.contains("does not currently exist")),
            "{notes:?}"
        );
        assert!(
            notes
                .iter()
                .any(|note| note.contains("source address only")),
            "{notes:?}"
        );
        assert!(
            notes
                .iter()
                .any(|note| note.contains("no complete ARP neighbor entry")),
            "{notes:?}"
        );
        assert!(
            notes
                .iter()
                .any(|note| note.contains("no IPv6 neighbor entry")),
            "{notes:?}"
        );
        let _arp = read_arp_table();
        let _v6 = linux_ipv6_neighbors();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn quic_status_note_distinguishes_disabled_unavailable_and_broad_fallback() {
        let mut manager = empty_manager(TlsInspectionConfig::default());
        manager.config.quic_mode = snm_core::TlsQuicMode::Block;
        assert!(
            manager
                .quic_status_note()
                .contains("no enforcement rules are active")
        );
        manager.quic_broad_fallback = true;
        assert!(
            manager
                .quic_status_note()
                .contains("degraded to broad UDP/443")
        );
    }
    #[test]
    fn ca_temporary_file_open_failure_is_explicit_and_nondestructive() {
        let unique = format!(
            "snm-ca-write-error-{}-{}",
            std::process::id(),
            now_unix_ms()
        );
        let blocker = std::env::temp_dir().join(unique);
        fs::create_dir_all(&blocker).unwrap();
        let target = blocker.join("not-a-directory");
        fs::write(&target, b"file").unwrap();
        let ca = generate_ca(&[]).unwrap();
        let error = write_ca_file_at(&target.join("tls-inspection-ca.json"), &ca).unwrap_err();
        assert!(
            error.contains("cannot open TLS inspection CA temporary file"),
            "{error}"
        );
        let _ = fs::remove_dir_all(&blocker);
    }
}
