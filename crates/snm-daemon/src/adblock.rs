use crate::state::{self, Actor, ErrorContextExt};
use snm_core::filter::{
    CompiledDomainIndex, DomainDecision, DomainFilterRule, DomainPatternKind, FilterRuleAction,
    FilterRuleOrigin, normalize_query_name, parse_filter_list,
};
use snm_core::{
    AdblockListInfo, AdblockQueryLogEntry, AdblockStats, AdblockStatus, DomainTestResult,
};
use snm_dns::resolver::{
    BlockedAnswer, DnsResolverConfig, FilterRuntime, QueryLogMode, ResolverHandle, start_resolver,
    validate_resolver_config,
};
use std::io;
use std::path::PathBuf;

const PERSONAL_ALLOW_KEY: &str = "adblock_personal_allow";
const PERSONAL_BLOCK_KEY: &str = "adblock_personal_block";
const ENABLED_KEY: &str = "adblock_enabled";
const RESOLVER_CONFIG_KEY: &str = "adblock_resolver_config";

pub struct AdblockManager {
    runtime: FilterRuntime,
    enabled: bool,
    resolver_config: DnsResolverConfig,
    resolver: Option<ResolverHandle>,
    last_error: Option<String>,
    lists: Vec<AdblockListInfo>,
    network_rule_count: usize,
    unsupported_lines: u32,
    lan_interface_valid: Option<bool>,
    mapped_current_path: Option<PathBuf>,
    mapped_previous_path: Option<PathBuf>,
}

/// DNS endpoints which must remain reachable even in silent-deny/Ask mode.
/// They are derived from the resolver configuration rather than stored as a
/// separate policy so custom resolvers, encrypted DNS, exceptions and explicit
/// plaintext fallback cannot be cut off accidentally by the firewall backend.
pub struct AdblockListReplacement {
    pub list_id: u32,
    pub name: String,
    pub license: String,
    pub category: String,
    pub url: Option<String>,
    pub content: String,
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) fn configured_essential_dns_upstreams() -> Vec<snm_core::EssentialDnsUpstream> {
    let config: DnsResolverConfig = state::read_setting(RESOLVER_CONFIG_KEY)
        .ok()
        .flatten()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default();
    let mut upstreams = Vec::new();
    let mut push = |address: std::net::SocketAddr, protocol: &str| {
        let upstream = snm_core::EssentialDnsUpstream {
            address,
            protocol: protocol.into(),
        };
        if !upstreams.contains(&upstream) {
            upstreams.push(upstream);
        }
    };
    if config.encrypted_dns.enabled {
        for server in &config.encrypted_dns.servers {
            push(server.address, "tcp");
        }
    }
    // Plaintext upstreams are required when encrypted DNS is disabled, for
    // explicit per-domain exceptions, captive-portal mode, and user-approved
    // plaintext fallback. They are harmless additional essentials otherwise.
    for address in config
        .upstreams
        .iter()
        .chain(config.network_upstreams.iter())
    {
        push(*address, "tcp_udp");
    }
    upstreams
}

struct CompiledPersistedRules {
    index: CompiledDomainIndex,
    lists: Vec<AdblockListInfo>,
    network_rule_count: usize,
    unsupported_lines: u32,
    artifact_path: PathBuf,
}

fn compiled_index_dir() -> PathBuf {
    state::state_dir().join("compiled-indexes")
}

fn hash_byte(hash: &mut u64, byte: u8) {
    *hash ^= u64::from(byte);
    *hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
}

fn hash_bytes(hash: &mut u64, bytes: &[u8]) {
    hash_bytes_len(hash, bytes.len() as u64);
    for byte in bytes {
        hash_byte(hash, *byte);
    }
}

fn hash_bytes_len(hash: &mut u64, len: u64) {
    for byte in len.to_le_bytes() {
        hash_byte(hash, byte);
    }
}

/// Stable input fingerprint for cache invalidation. FNV-1a is deliberately
/// used instead of `DefaultHasher`, whose output is not a cross-version storage
/// format. This is not a security primitive: artifacts live in the daemon-owned
/// state directory and are validated structurally before use.
fn adblock_rules_fingerprint(rules: &[DomainFilterRule]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    hash_bytes(&mut hash, b"snm-adblock-input-v1");
    for rule in rules {
        hash_bytes(&mut hash, rule.name.as_bytes());
        hash_byte(
            &mut hash,
            match rule.kind {
                DomainPatternKind::ExactHost => 1,
                DomainPatternKind::DomainSuffix => 2,
            },
        );
        hash_byte(
            &mut hash,
            match rule.action {
                FilterRuleAction::Allow => 1,
                FilterRuleAction::Block => 2,
            },
        );
        hash_byte(
            &mut hash,
            match rule.origin {
                FilterRuleOrigin::Safety => 1,
                FilterRuleOrigin::Personal => 2,
                FilterRuleOrigin::Subscription => 3,
                FilterRuleOrigin::ThreatIntel => 4,
                FilterRuleOrigin::DnsBypass => 5,
            },
        );
        for byte in rule.list_id.to_le_bytes() {
            hash_byte(&mut hash, byte);
        }
        for byte in rule.line.to_le_bytes() {
            hash_byte(&mut hash, byte);
        }
    }
    hash
}

fn find_cached_mapped_index(
    directory: &std::path::Path,
    fingerprint: u64,
) -> Option<(CompiledDomainIndex, PathBuf)> {
    for entry in std::fs::read_dir(directory).ok()?.flatten() {
        let path = entry.path();
        if path.extension().and_then(|value| value.to_str()) != Some("snmfst") {
            continue;
        }
        if CompiledDomainIndex::mapped_index_fingerprint(&path).ok() != Some(fingerprint) {
            continue;
        }
        if let Ok(Some(index)) =
            CompiledDomainIndex::open_mapped_with_fingerprint(&path, fingerprint)
        {
            return Some((index, path));
        }
    }
    None
}

impl AdblockManager {
    fn resolver_needed(&self) -> bool {
        self.enabled
            || self.resolver_config.encrypted_dns.enabled
            || self.resolver_config.lan_dns.enabled
    }

    fn owns_system_dns(&self) -> bool {
        self.enabled || self.resolver_config.encrypted_dns.enabled
    }

    pub fn load() -> Self {
        let enabled = state::read_setting(ENABLED_KEY)
            .ok()
            .flatten()
            .is_some_and(|v| v == "true");
        let mut resolver_config: DnsResolverConfig = state::read_setting(RESOLVER_CONFIG_KEY)
            .ok()
            .flatten()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default();
        if resolver_config.network_upstreams.is_empty() {
            resolver_config.network_upstreams = snm_dns::system::discover_network_dns_servers();
        }
        let mut manager = Self {
            runtime: FilterRuntime::default(),
            enabled,
            resolver_config,
            resolver: None,
            last_error: None,
            lists: Vec::new(),
            network_rule_count: 0,
            unsupported_lines: 0,
            lan_interface_valid: None,
            mapped_current_path: None,
            mapped_previous_path: None,
        };
        manager.runtime.set_filtering_enabled(enabled);
        if let Err(e) = manager.reload_rules() {
            manager.last_error = Some(format!("could not load adblock rules: {e}"));
        }
        if manager.resolver_needed() {
            manager.start_resolver();
        }
        manager
    }

    pub fn shutdown(&mut self) {
        if let Some(handle) = self.resolver.take() {
            handle.shutdown();
        }
        // DNS restoration is intentionally separate from resolver shutdown.
        // Even if binding or stopping the resolver failed, the ownership backup
        // is the source of truth and cleanup must remain idempotent.
        if let Err(e) = snm_dns::system::restore_owned_dns_configuration() {
            self.last_error = Some(format!("could not restore system DNS: {e}"));
        }
    }

    fn start_resolver(&mut self) {
        if self.resolver_config.network_upstreams.is_empty() {
            self.resolver_config.network_upstreams =
                snm_dns::system::discover_network_dns_servers();
            if let Ok(serialized) = serde_json::to_string(&self.resolver_config) {
                let _ = state::write_setting(RESOLVER_CONFIG_KEY, &serialized);
            }
        }
        // Stop any old listener first, but do not restore system DNS here: the
        // ownership file may belong to a crashed previous daemon and is needed
        // if the new listener cannot be established. Restoration happens only
        // on explicit disable/shutdown/recovery.
        if let Some(handle) = self.resolver.take() {
            handle.shutdown();
        }
        match start_resolver(self.resolver_config.clone(), self.runtime.clone()) {
            Ok(handle) => {
                let lan_error = handle.lan_dns_error.clone();
                self.resolver = Some(handle);
                if self.owns_system_dns() {
                    match snm_dns::system::apply_loopback_dns() {
                        Ok(_) => {
                            self.last_error = lan_error;
                        }
                        Err(e) => {
                            self.last_error = Some(match lan_error {
                                Some(lan_error) => format!(
                                    "resolver is running but system DNS was not changed: {e}; LAN DNS: {lan_error}"
                                ),
                                None => format!(
                                    "resolver is running but system DNS was not changed: {e}"
                                ),
                            });
                        }
                    }
                } else {
                    // LAN-only mode must not claim or rewrite host system DNS.
                    self.last_error = lan_error;
                }
            }
            Err(e) => {
                // A crashed previous daemon may have left the machine pointing
                // at loopback even though this instance could not take over
                // the resolver socket. Never leave the host without a working
                // DNS path: rollback is idempotent and uses the original backup.
                self.last_error = Some(match snm_dns::system::restore_owned_dns_configuration() {
                    Ok(_) => format!("{e}; system DNS was rolled back to the saved configuration"),
                    Err(restore_error) => {
                        format!("{e}; additionally, DNS rollback failed: {restore_error}")
                    }
                });
            }
        }
    }

    fn compile_persisted_rules(&self) -> io::Result<CompiledPersistedRules> {
        let mut all_rules = safety_rules();
        let mut list_infos = Vec::new();
        let mut network_rule_count = 0usize;
        let mut unsupported_lines = 0u32;

        for (list_id, metadata, content) in state::adblock_lists()? {
            let parsed = parse_filter_list(&content, list_id, FilterRuleOrigin::Subscription);
            network_rule_count += parsed.network_rules.len();
            unsupported_lines += parsed.unsupported_lines;
            let mut info =
                serde_json::from_str::<AdblockListInfo>(&metadata).unwrap_or_else(|_| {
                    AdblockListInfo {
                        list_id,
                        name: format!("List {list_id}"),
                        license: "unknown".into(),
                        category: "Custom".into(),
                        enabled: true,
                        url: None,
                        domain_rules: 0,
                        network_rules: 0,
                        unsupported_lines: 0,
                        updated_unix_ms: state::now_unix_ms(),
                    }
                });
            info.domain_rules = parsed.domain_rules.len() as u32;
            info.network_rules = parsed.network_rules.len() as u32;
            info.unsupported_lines = parsed.unsupported_lines;
            let enabled = info.enabled;
            list_infos.push(info);
            if enabled {
                all_rules.extend(parsed.domain_rules);
            }
        }

        for (key, allow) in [(PERSONAL_ALLOW_KEY, true), (PERSONAL_BLOCK_KEY, false)] {
            if let Some(content) = state::read_setting(key)? {
                let mut parsed = parse_filter_list(&content, 0, FilterRuleOrigin::Personal);
                for rule in &mut parsed.domain_rules {
                    rule.action = if allow {
                        FilterRuleAction::Allow
                    } else {
                        FilterRuleAction::Block
                    };
                }
                network_rule_count += parsed.network_rules.len();
                unsupported_lines += parsed.unsupported_lines;
                all_rules.extend(parsed.domain_rules);
            }
        }

        let fingerprint = adblock_rules_fingerprint(&all_rules);
        let directory = compiled_index_dir();
        std::fs::create_dir_all(&directory)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700));
        }
        let (index, artifact_path) = match find_cached_mapped_index(&directory, fingerprint) {
            Some(cached) => cached,
            None => CompiledDomainIndex::compile_mapped_with_fingerprint(
                &all_rules,
                &directory,
                fingerprint,
            )?,
        };

        Ok(CompiledPersistedRules {
            index,
            lists: list_infos,
            network_rule_count,
            unsupported_lines,
            artifact_path,
        })
    }

    fn retain_mapped_artifacts(&mut self, current_path: PathBuf) {
        let previous_current = self.mapped_current_path.replace(current_path.clone());
        if let Some(old_current) = previous_current
            && old_current != current_path
        {
            if let Some(old_previous) = self.mapped_previous_path.take() {
                // A lookup holds an Arc only for microseconds, so the generation
                // before last is dead in practice. If Windows still has it mapped,
                // deletion simply fails and a later cleanup retries.
                let _ = std::fs::remove_file(old_previous);
            }
            self.mapped_previous_path = Some(old_current);
        }

        if let Ok(entries) = std::fs::read_dir(compiled_index_dir()) {
            for entry in entries.flatten() {
                let path = entry.path();
                let is_temp = path
                    .file_name()
                    .and_then(|value| value.to_str())
                    .is_some_and(|name| name.ends_with(".snmfst.tmp"));
                if is_temp {
                    // A temp file can only be a crash remnant here: successful
                    // generations are renamed before publication and this cleanup
                    // runs after the current generation already exists.
                    let _ = std::fs::remove_file(path);
                    continue;
                }
                if path.extension().and_then(|value| value.to_str()) != Some("snmfst") {
                    continue;
                }
                if Some(&path) != self.mapped_current_path.as_ref()
                    && Some(&path) != self.mapped_previous_path.as_ref()
                {
                    let _ = std::fs::remove_file(path);
                }
            }
        }
    }

    fn reload_rules(&mut self) -> io::Result<()> {
        let compiled = self.compile_persisted_rules()?;
        self.runtime.replace_index(compiled.index);
        self.retain_mapped_artifacts(compiled.artifact_path);
        self.lists = compiled.lists;
        self.network_rule_count = compiled.network_rule_count;
        self.unsupported_lines = compiled.unsupported_lines;
        #[cfg(target_os = "linux")]
        unsafe {
            libc::malloc_trim(0);
        }
        Ok(())
    }

    pub fn ensure_system_dns(&mut self) {
        if !self.owns_system_dns() || self.resolver.is_none() {
            return;
        }
        match snm_dns::system::ensure_loopback_dns() {
            Ok(_) => {}
            Err(e) => {
                self.last_error = Some(format!("could not re-apply loopback DNS: {e}"));
            }
        }
    }

    pub fn recovery_disable(&mut self) -> Result<(), String> {
        state::write_setting(ENABLED_KEY, "false").err_to_string()?;
        self.enabled = false;
        self.runtime.set_filtering_enabled(false);
        self.resolver_config.encrypted_dns.enabled = false;
        self.resolver_config.lan_dns.enabled = false;
        if let Ok(serialized) = serde_json::to_string(&self.resolver_config) {
            let _ = state::write_setting(RESOLVER_CONFIG_KEY, &serialized);
        }
        self.shutdown();
        Ok(())
    }

    pub fn set_enabled(&mut self, enabled: bool, actor: Actor) -> Result<(), String> {
        state::write_setting(ENABLED_KEY, if enabled { "true" } else { "false" })
            .err_context("could not persist adblock state")?;
        self.enabled = enabled;
        self.runtime.set_filtering_enabled(enabled);
        if enabled {
            self.runtime.pause_until(0);
        }
        if self.resolver_needed() {
            self.start_resolver();
        } else {
            self.shutdown();
            self.last_error = None;
        }
        state::write_config_with_audit(
            &state::read_config().unwrap_or_default(),
            actor,
            "set_adblock",
            if enabled { "enabled" } else { "disabled" },
        )
        .err_context("could not audit adblock state")?;
        Ok(())
    }

    pub fn replace_list(
        &mut self,
        replacement: AdblockListReplacement,
        actor: Actor,
    ) -> Result<(), String> {
        let AdblockListReplacement {
            list_id,
            name,
            license,
            category,
            url,
            content,
        } = replacement;
        if content.len() > 50 * 1024 * 1024 {
            return Err("adblock list exceeds the 50 MiB safety limit".into());
        }
        if let Some(url) = &url
            && !url.starts_with("https://")
        {
            return Err("remote adblock lists must use HTTPS URLs".into());
        }
        let parsed = parse_filter_list(&content, list_id, FilterRuleOrigin::Subscription);
        let new_total = parsed.domain_rules.len() + parsed.network_rules.len();
        if new_total == 0 {
            return Err(
                "adblock update produced no supported entries; keeping the previous version".into(),
            );
        }
        let previous = self.lists.iter().find(|list| list.list_id == list_id);
        if let Some(previous) = previous {
            let old_total = (previous.domain_rules + previous.network_rules) as usize;
            if old_total > 0 && new_total * 5 < old_total {
                return Err(format!(
                    "adblock update shrank from {old_total} to {new_total} entries (>80%); keeping the previous version"
                ));
            }
        }
        let info = AdblockListInfo {
            list_id,
            name,
            license,
            category: if category.is_empty() {
                previous
                    .map(|list| list.category.clone())
                    .unwrap_or_else(|| match list_id {
                        1 => "Ads & trackers".into(),
                        2 => "Malware & phishing".into(),
                        _ => "Custom".into(),
                    })
            } else {
                category
            },
            enabled: previous.map(|list| list.enabled).unwrap_or(true),
            url,
            domain_rules: parsed.domain_rules.len() as u32,
            network_rules: parsed.network_rules.len() as u32,
            unsupported_lines: parsed.unsupported_lines,
            updated_unix_ms: state::now_unix_ms(),
        };
        let metadata = serde_json::to_string(&info).err_to_string()?;
        state::replace_adblock_list(list_id, &metadata, &content)
            .err_context("could not persist adblock list")?;
        self.reload_rules()
            .err_context("could not reload adblock rules")?;
        state::write_config_with_audit(
            &state::read_config().unwrap_or_default(),
            actor,
            "replace_adblock_list",
            &format!("list_id:{list_id}"),
        )
        .err_context("could not audit list replacement")?;
        Ok(())
    }

    pub fn set_paused_until(
        &mut self,
        paused_until_unix_ms: u64,
        actor: Actor,
    ) -> Result<(), String> {
        self.runtime.pause_until(paused_until_unix_ms);
        state::write_config_with_audit(
            &state::read_config().unwrap_or_default(),
            actor,
            "set_adblock_pause",
            if paused_until_unix_ms == 0 {
                "resumed".into()
            } else if paused_until_unix_ms == u64::MAX {
                "paused_until_restart".into()
            } else {
                format!("paused_until:{paused_until_unix_ms}")
            }
            .as_str(),
        )
        .err_context("could not audit adblock pause")?;
        Ok(())
    }

    pub fn set_encrypted_dns_config(
        &mut self,
        config: snm_core::EncryptedDnsConfig,
        actor: Actor,
    ) -> Result<(), String> {
        let mut candidate = self.resolver_config.clone();
        candidate.encrypted_dns = config;
        validate_resolver_config(&candidate)?;
        self.resolver_config = candidate;
        let serialized = serde_json::to_string(&self.resolver_config).err_to_string()?;
        state::write_setting(RESOLVER_CONFIG_KEY, &serialized)
            .err_context("could not persist encrypted DNS configuration")?;
        if self.resolver_needed() {
            self.start_resolver();
        } else {
            self.shutdown();
            self.last_error = None;
        }
        state::write_config_with_audit(
            &state::read_config().unwrap_or_default(),
            actor,
            "set_encrypted_dns",
            if self.resolver_config.encrypted_dns.enabled {
                "enabled"
            } else {
                "disabled"
            },
        )
        .err_context("could not audit encrypted DNS configuration")?;
        Ok(())
    }

    pub fn set_lan_dns_config(
        &mut self,
        config: snm_core::LanDnsConfig,
        actor: Actor,
    ) -> Result<(), String> {
        let mut candidate = self.resolver_config.clone();
        candidate.lan_dns = config;
        validate_resolver_config(&candidate)?;
        let detail = if candidate.lan_dns.enabled {
            format!(
                "enabled interface:{} address:{} subnets:{}",
                candidate.lan_dns.interface,
                candidate.lan_dns.listen_address,
                candidate.lan_dns.allowed_subnets.join(",")
            )
        } else {
            "disabled".into()
        };
        self.resolver_config = candidate;
        let serialized = serde_json::to_string(&self.resolver_config).err_to_string()?;
        state::write_setting(RESOLVER_CONFIG_KEY, &serialized)
            .err_context("could not persist LAN DNS configuration")?;
        if self.resolver_needed() {
            self.start_resolver();
        } else {
            self.shutdown();
            self.last_error = None;
        }
        state::write_config_with_audit(
            &state::read_config().unwrap_or_default(),
            actor,
            "set_lan_dns",
            &detail,
        )
        .err_context("could not audit LAN DNS configuration")?;
        Ok(())
    }

    pub fn set_encrypted_captive_portal(
        &mut self,
        active: bool,
        actor: Actor,
    ) -> Result<(), String> {
        if active && !self.resolver_config.encrypted_dns.enabled {
            return Err("encrypted DNS must be enabled before captive-portal mode".into());
        }
        self.resolver_config
            .encrypted_dns
            .captive_portal_until_unix_ms = if active {
            state::now_unix_ms() + 5 * 60 * 1000
        } else {
            0
        };
        let serialized = serde_json::to_string(&self.resolver_config).err_to_string()?;
        state::write_setting(RESOLVER_CONFIG_KEY, &serialized)
            .err_context("could not persist captive-portal state")?;
        if self.resolver_needed() {
            self.start_resolver();
        }
        state::write_config_with_audit(
            &state::read_config().unwrap_or_default(),
            actor,
            "set_encrypted_dns_captive_portal",
            if active {
                "active_5_minutes"
            } else {
                "cleared"
            },
        )
        .err_context("could not audit captive-portal state")?;
        Ok(())
    }

    pub fn test_encrypted_dns(&self) -> Result<String, String> {
        if !self.resolver_config.encrypted_dns.enabled {
            return Err("encrypted DNS is disabled".into());
        }
        snm_dns::resolver::test_encrypted_dns_path(&self.resolver_config, &self.runtime)
    }

    pub fn set_resolver_options(
        &mut self,
        blocked_answer: Option<String>,
        query_log_mode: Option<String>,
        actor: Actor,
    ) -> Result<(), String> {
        if let Some(value) = blocked_answer {
            self.resolver_config.blocked_answer = match value.as_str() {
                "zero_address" | "ZeroAddress" => BlockedAnswer::ZeroAddress,
                "nxdomain" | "Nxdomain" => BlockedAnswer::Nxdomain,
                _ => return Err(format!("unsupported blocked answer type {value}")),
            };
        }
        if let Some(value) = query_log_mode {
            self.resolver_config.query_log_mode = match value.as_str() {
                "full" | "Full" => QueryLogMode::Full,
                "blocked_only" | "BlockedOnly" => QueryLogMode::BlockedOnly,
                "off" | "Off" => QueryLogMode::Off,
                _ => return Err(format!("unsupported query log mode {value}")),
            };
        }
        let serialized = serde_json::to_string(&self.resolver_config).err_to_string()?;
        state::write_setting(RESOLVER_CONFIG_KEY, &serialized)
            .err_context("could not persist resolver options")?;
        if self.resolver_needed() {
            self.start_resolver();
        }
        state::write_config_with_audit(
            &state::read_config().unwrap_or_default(),
            actor,
            "set_adblock_resolver_options",
            "resolver_options",
        )
        .err_context("could not audit resolver options")?;
        Ok(())
    }

    pub fn set_list_enabled(
        &mut self,
        list_id: u32,
        enabled: bool,
        actor: Actor,
    ) -> Result<(), String> {
        let mut info = self
            .lists
            .iter()
            .find(|list| list.list_id == list_id)
            .cloned()
            .ok_or_else(|| format!("adblock list {list_id} does not exist"))?;
        info.enabled = enabled;
        let metadata = serde_json::to_string(&info).err_to_string()?;
        state::update_adblock_list_metadata(list_id, &metadata)
            .err_context("could not persist adblock list state")?;
        self.reload_rules()
            .err_context("could not reload adblock rules")?;
        state::write_config_with_audit(
            &state::read_config().unwrap_or_default(),
            actor,
            "set_adblock_list_enabled",
            &format!("list_id:{list_id} enabled:{enabled}"),
        )
        .err_context("could not audit list state")?;
        Ok(())
    }

    pub fn remove_list(&mut self, list_id: u32, actor: Actor) -> Result<(), String> {
        state::remove_adblock_list(list_id).err_context("could not remove adblock list")?;
        self.reload_rules()
            .err_context("could not reload adblock rules")?;
        state::write_config_with_audit(
            &state::read_config().unwrap_or_default(),
            actor,
            "remove_adblock_list",
            &format!("list_id:{list_id}"),
        )
        .err_context("could not audit list removal")?;
        Ok(())
    }

    pub fn set_personal_list(
        &mut self,
        allow: bool,
        content: String,
        actor: Actor,
    ) -> Result<(), String> {
        let key = if allow {
            PERSONAL_ALLOW_KEY
        } else {
            PERSONAL_BLOCK_KEY
        };
        state::write_setting(key, &content).err_context("could not persist personal list")?;
        self.reload_rules()
            .err_context("could not reload adblock rules")?;
        state::write_config_with_audit(
            &state::read_config().unwrap_or_default(),
            actor,
            "set_personal_adblock_list",
            if allow { "allow" } else { "block" },
        )
        .err_context("could not audit personal list update")?;
        Ok(())
    }

    /// Replace the independently owned threat-intelligence domain index. The
    /// rules use suffix semantics, matching the application-side detector:
    /// an indicator matches the exact name and its subdomains. `u32::MAX` is
    /// reserved so query-log list ids cannot collide with adblock subscriptions.
    pub fn replace_threat_domains(&mut self, domains: &[String]) {
        let rules = domains
            .iter()
            .enumerate()
            .map(|(index, domain)| DomainFilterRule {
                name: domain.clone(),
                kind: DomainPatternKind::DomainSuffix,
                action: FilterRuleAction::Block,
                origin: FilterRuleOrigin::ThreatIntel,
                list_id: u32::MAX,
                line: index as u32 + 1,
            })
            .collect::<Vec<_>>();
        self.runtime
            .replace_threat_index(CompiledDomainIndex::compile(&rules));
    }

    /// Replace the independently owned DNS-bypass DoH domain index. These are
    /// the bundled well-known public DoH endpoint hostnames; blocking them at
    /// the resolver stops clients from bootstrap-resolving a provider name
    /// through our own DNS before speaking DoH to it on port 443. The
    /// personal allow list is checked before this index, so a deliberate user
    /// exception still wins — but built-in safety allows deliberately do not
    /// exempt these names. `u32::MAX - 1` is the reserved pseudo-list id
    /// (`u32::MAX` already belongs to threat indicators).
    pub fn replace_doh_bypass_domains(&mut self, domains: &[String]) {
        let rules = domains
            .iter()
            .enumerate()
            .map(|(index, domain)| DomainFilterRule {
                name: domain.clone(),
                kind: DomainPatternKind::DomainSuffix,
                action: FilterRuleAction::Block,
                origin: FilterRuleOrigin::DnsBypass,
                list_id: u32::MAX - 1,
                line: index as u32 + 1,
            })
            .collect::<Vec<_>>();
        self.runtime
            .replace_doh_bypass_index(CompiledDomainIndex::compile(&rules));
    }

    /// Whether the loopback resolver listener is currently bound. This is one
    /// half of the DNS-bypass readiness gate; the other half is the verified
    /// system-DNS probe driven from `DaemonState`.
    pub fn resolver_running(&self) -> bool {
        self.resolver.is_some()
    }

    /// Linux packet mark applied to the resolver's own upstream sockets so the
    /// DNS-bypass nftables rejects can exempt them. A mark of 0 disables it.
    pub fn set_dns_bypass_upstream_mark(&self, mark: u32) {
        self.runtime.set_dns_bypass_upstream_mark(mark);
    }

    pub fn filter_runtime(&self) -> FilterRuntime {
        self.runtime.clone()
    }

    pub fn dns_answer_snapshot(&self) -> (u64, snm_dns::resolver::DnsAnswerSnapshot) {
        self.runtime.dns_answer_snapshot()
    }

    /// Revision-only variant of [`Self::dns_answer_snapshot`] for maintenance
    /// scheduling; the loop uses it to avoid cloning the whole answer map on
    /// every idle fallback or post-change tick.
    pub fn dns_answer_revision(&self) -> u64 {
        self.runtime.dns_answer_revision()
    }

    /// Register the daemon-side observer invoked synchronously whenever
    /// resolver or certificate-validated TLS observations change the answer
    /// snapshot. See `FilterRuntime::set_answer_observer`.
    pub fn set_answer_observer(&self, observer: snm_dns::resolver::AnswerObserver) {
        self.runtime.set_answer_observer(observer);
    }

    /// Revalidate the LAN interface/address pairing on the slow maintenance
    /// cadence. If a previously bound interface or address disappears, restart
    /// the resolver so the stale exact-address listener is closed; if it later
    /// returns, restart once and bind the exact endpoint again. There is never
    /// a wildcard fallback.
    pub fn maintain_lan_dns(&mut self) {
        if !self.resolver_config.lan_dns.enabled {
            self.lan_interface_valid = None;
            return;
        }
        let valid =
            snm_dns::resolver::validate_lan_interface_assignment(&self.resolver_config.lan_dns)
                .is_ok();
        let was_valid = self.lan_interface_valid.replace(valid);
        let lan_bound = self
            .resolver
            .as_ref()
            .is_some_and(|resolver| !resolver.lan_bound_addresses.is_empty());
        if (!valid && lan_bound) || (valid && was_valid == Some(false) && !lan_bound) {
            self.start_resolver();
        }
    }

    pub fn lan_dns_status(&self) -> snm_core::LanDnsRuntimeStatus {
        let config = self.resolver_config.lan_dns.clone();
        if !config.enabled {
            return snm_core::LanDnsRuntimeStatus {
                config,
                active: false,
                bound_addresses: Vec::new(),
                detail: "LAN DNS is off; baseline DNS, forwarding and firewall operation do not require it".into(),
            };
        }
        let validation_error = config
            .validate()
            .map(|_| ())
            .and_then(|_| snm_dns::resolver::validate_lan_interface_assignment(&config))
            .err();
        let bound_addresses = self
            .resolver
            .as_ref()
            .map(|resolver| {
                resolver
                    .lan_bound_addresses
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let desired = config
            .listen_address
            .parse::<std::net::IpAddr>()
            .map(|ip| std::net::SocketAddr::new(ip, self.resolver_config.listen_port).to_string())
            .unwrap_or_else(|_| {
                format!(
                    "{}:{}",
                    config.listen_address, self.resolver_config.listen_port
                )
            });
        let active =
            validation_error.is_none() && bound_addresses.iter().any(|addr| addr == &desired);
        let detail = if active {
            format!(
                "bound only to exact UDP/TCP endpoint {desired} on interface {}; answering only configured client subnets ({}) through the shared adblock/threat/encrypted-DNS resolver pipeline; source IP/subnet matching is not spoof-proof device identity",
                config.interface,
                config.allowed_subnets.join(", ")
            )
        } else if let Some(error) = validation_error {
            format!("{error}; LAN DNS is inactive and no broader listener was bound")
        } else if let Some(error) = self
            .resolver
            .as_ref()
            .and_then(|resolver| resolver.lan_dns_error.clone())
        {
            error
        } else if self.resolver.is_none() {
            "LAN DNS is configured but the daemon resolver is not running; no LAN listener is bound"
                .into()
        } else {
            format!(
                "LAN DNS is configured for {desired} but that exact endpoint is not bound; no broader listener was bound"
            )
        };
        snm_core::LanDnsRuntimeStatus {
            config,
            active,
            bound_addresses,
            detail,
        }
    }

    pub fn test_domain(&self, input: String) -> DomainTestResult {
        let normalized = normalize_query_name(&input);
        let Some(name) = normalized.clone() else {
            return DomainTestResult {
                input,
                normalized_domain: None,
                decision: "invalid".into(),
                matched_pattern: None,
                list_id: None,
                line: None,
                origin: None,
            };
        };
        let decision = self
            .runtime
            .protection_decision_normalized_with_adblock_active(&name, true);
        let (decision_text, pattern, list_id, line, origin) = match decision {
            DomainDecision::Allow(m) => (
                "allowed",
                Some(m.pattern.to_string()),
                Some(m.list_id),
                Some(m.line),
                Some(format!("{:?}", m.origin)),
            ),
            DomainDecision::Block(m) => (
                "blocked",
                Some(m.pattern.to_string()),
                Some(m.list_id),
                Some(m.line),
                Some(format!("{:?}", m.origin)),
            ),
            DomainDecision::Forward => ("forwarded", None, None, None, None),
        };
        DomainTestResult {
            input,
            normalized_domain: normalized,
            decision: decision_text.into(),
            matched_pattern: pattern,
            list_id,
            line,
            origin,
        }
    }

    pub fn status(&self) -> AdblockStatus {
        let stats = self.runtime.stats();
        let paused_until = self.runtime.paused_until();
        let paused_until = if paused_until != 0 && !self.runtime.filtering_active() {
            paused_until
        } else {
            0
        };
        let active_unique_domains = stats.active_domains.len();
        let mut encrypted_dns_status = self.runtime.encrypted_status();
        encrypted_dns_status.active = self.resolver.is_some()
            && self.resolver_config.encrypted_dns.enabled
            && self
                .resolver_config
                .encrypted_dns
                .captive_portal_until_unix_ms
                <= state::now_unix_ms();
        AdblockStatus {
            enabled: self.enabled,
            resolver_running: self.resolver.is_some(),
            paused_until_unix_ms: paused_until,
            listen_port: self.resolver_config.listen_port,
            bound_addresses: self
                .resolver
                .as_ref()
                .map(|r| r.bound_addresses.iter().map(ToString::to_string).collect())
                .unwrap_or_default(),
            upstreams: self
                .resolver_config
                .upstreams
                .iter()
                .map(ToString::to_string)
                .collect(),
            blocked_answer: format!("{:?}", self.resolver_config.blocked_answer),
            query_log_mode: format!("{:?}", self.resolver_config.query_log_mode),
            encrypted_dns: self.resolver_config.encrypted_dns.clone(),
            encrypted_dns_status,
            lan_dns: self.lan_dns_status(),
            domain_rule_count: self.runtime.index().domain_rule_count,
            network_rule_count: self.network_rule_count,
            unsupported_lines: self.unsupported_lines,
            lists: self.lists.clone(),
            stats: AdblockStats {
                queries_total: stats.queries_total,
                blocked_total: stats.blocked_total,
                forwarded_total: stats.forwarded_total,
                upstream_errors_total: stats.upstream_errors_total,
                dropped_overload_total: stats.dropped_overload_total,
                active_unique_domains,
            },
            personal_allow_content: state::read_setting(PERSONAL_ALLOW_KEY)
                .ok()
                .flatten()
                .unwrap_or_default(),
            personal_block_content: state::read_setting(PERSONAL_BLOCK_KEY)
                .ok()
                .flatten()
                .unwrap_or_default(),
            recent_queries: stats
                .recent_queries
                .iter()
                .map(|entry| AdblockQueryLogEntry {
                    time_unix_ms: entry.time_unix_ms,
                    name: entry.name.clone(),
                    query_type: entry.query_type.clone(),
                    result: entry.result.clone(),
                    matched_pattern: entry.matched_pattern.clone(),
                    list_id: entry.list_id,
                    client_addr: entry.client_addr.map(|addr| addr.to_string()),
                    client_pid: entry.client_pid,
                    client_process_name: entry.client_process_name.clone(),
                    client_exe: entry.client_exe.clone(),
                })
                .collect(),
            last_error: self.last_error.clone(),
        }
    }
}

fn safety_rules() -> Vec<DomainFilterRule> {
    let mut rules = Vec::new();
    for (line, name) in [
        "localhost",
        "localhost.localdomain",
        "local",
        "home.arpa",
        "cloudflare-dns.com",
        "dns.quad9.net",
        "invalid",
        // List sources must remain reachable; otherwise a subscription could
        // block its own update host and make recovery unnecessarily hard.
        "raw.githubusercontent.com",
        "github.com",
        "objects.githubusercontent.com",
    ]
    .iter()
    .enumerate()
    {
        rules.push(DomainFilterRule {
            name: (*name).into(),
            kind: DomainPatternKind::DomainSuffix,
            action: FilterRuleAction::Allow,
            origin: FilterRuleOrigin::Safety,
            list_id: 0,
            line: line as u32 + 1,
        });
    }
    rules
}

#[cfg(test)]
mod tests {
    use super::*;

    fn disabled_test_manager() -> AdblockManager {
        let runtime = FilterRuntime::default();
        runtime.set_filtering_enabled(false);
        AdblockManager {
            runtime,
            enabled: false,
            resolver_config: DnsResolverConfig::default(),
            resolver: None,
            last_error: None,
            lists: Vec::new(),
            network_rule_count: 0,
            unsupported_lines: 0,
            lan_interface_valid: None,
            mapped_current_path: None,
            mapped_previous_path: None,
        }
    }

    fn replacement(list_id: u32, content: &str) -> AdblockListReplacement {
        AdblockListReplacement {
            list_id,
            name: format!("Test list {list_id}"),
            license: "test license".into(),
            category: String::new(),
            url: None,
            content: content.into(),
        }
    }

    #[test]
    fn list_lifecycle_persists_metadata_and_drives_domain_decisions() {
        let (_guard, dir) = state::isolated_state_dir("adblock-list-lifecycle");
        let mut manager = disabled_test_manager();
        manager
            .replace_list(
                replacement(9, "blocked.example\n@@||allowed.example^\n"),
                state::local_cli_actor(),
            )
            .unwrap();
        let status = manager.status();
        assert_eq!(status.lists.len(), 1);
        assert_eq!(status.lists[0].list_id, 9);
        assert_eq!(status.lists[0].category, "Custom");
        assert_eq!(status.lists[0].domain_rules, 2);
        assert_eq!(
            manager.test_domain("www.blocked.example".into()).decision,
            "blocked"
        );
        assert_eq!(
            manager.test_domain("allowed.example".into()).decision,
            "allowed"
        );

        manager
            .set_list_enabled(9, false, state::local_cli_actor())
            .unwrap();
        assert_eq!(
            manager.test_domain("www.blocked.example".into()).decision,
            "forwarded"
        );
        assert!(!manager.status().lists[0].enabled);
        manager
            .set_list_enabled(9, true, state::local_cli_actor())
            .unwrap();
        assert_eq!(
            manager.test_domain("blocked.example".into()).decision,
            "blocked"
        );
        manager.remove_list(9, state::local_cli_actor()).unwrap();
        assert!(manager.status().lists.is_empty());
        assert!(state::adblock_lists().unwrap().is_empty());
        let error = manager
            .set_list_enabled(9, true, state::local_cli_actor())
            .unwrap_err();
        assert!(error.contains("does not exist"), "{error}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn list_replacement_rejects_insecure_empty_and_collapsing_updates() {
        let (_guard, dir) = state::isolated_state_dir("adblock-list-validation");
        let mut manager = disabled_test_manager();
        let mut insecure = replacement(1, "blocked.example\n");
        insecure.url = Some("http://example.test/list.txt".into());
        assert!(
            manager
                .replace_list(insecure, state::local_cli_actor())
                .unwrap_err()
                .contains("HTTPS")
        );
        assert!(
            manager
                .replace_list(
                    replacement(1, "! only a comment\n"),
                    state::local_cli_actor()
                )
                .unwrap_err()
                .contains("no supported entries")
        );

        manager
            .replace_list(
                replacement(
                    1,
                    "one.example\ntwo.example\nthree.example\nfour.example\nfive.example\nsix.example\n",
                ),
                state::local_cli_actor(),
            )
            .unwrap();
        let error = manager
            .replace_list(replacement(1, "one.example\n"), state::local_cli_actor())
            .unwrap_err();
        assert!(error.contains("shrank"), "{error}");
        assert_eq!(manager.status().lists[0].domain_rules, 6);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn personal_lists_pause_and_resolver_options_are_reported() {
        let (_guard, dir) = state::isolated_state_dir("adblock-options");
        let mut manager = disabled_test_manager();
        manager
            .set_personal_list(true, "allowed.example\n".into(), state::local_cli_actor())
            .unwrap();
        manager
            .set_personal_list(false, "blocked.example\n".into(), state::local_cli_actor())
            .unwrap();
        manager
            .set_paused_until(u64::MAX, state::local_cli_actor())
            .unwrap();
        assert_eq!(manager.status().paused_until_unix_ms, u64::MAX);
        manager
            .set_paused_until(0, state::local_cli_actor())
            .unwrap();
        manager
            .set_resolver_options(
                Some("nxdomain".into()),
                Some("blocked_only".into()),
                state::local_cli_actor(),
            )
            .unwrap();
        let status = manager.status();
        assert_eq!(status.blocked_answer, "Nxdomain");
        assert_eq!(status.query_log_mode, "BlockedOnly");
        assert_eq!(status.personal_allow_content, "allowed.example\n");
        assert_eq!(status.personal_block_content, "blocked.example\n");
        assert_eq!(
            manager.test_domain("blocked.example".into()).decision,
            "blocked"
        );
        assert_eq!(
            manager.test_domain("allowed.example".into()).decision,
            "allowed"
        );
        assert!(
            manager
                .set_resolver_options(Some("invalid".into()), None, state::local_cli_actor())
                .unwrap_err()
                .contains("unsupported blocked answer")
        );
        assert!(
            manager
                .set_resolver_options(None, Some("invalid".into()), state::local_cli_actor())
                .unwrap_err()
                .contains("unsupported query log mode")
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn disabled_dns_modes_persist_without_binding_resolver_or_claiming_system_dns() {
        let (_guard, dir) = state::isolated_state_dir("adblock-dns-disabled");
        let mut manager = disabled_test_manager();
        assert!(!manager.owns_system_dns());
        manager
            .set_enabled(false, state::local_cli_actor())
            .unwrap();
        manager
            .set_encrypted_dns_config(
                snm_core::EncryptedDnsConfig::default(),
                state::local_cli_actor(),
            )
            .unwrap();
        manager
            .set_lan_dns_config(snm_core::LanDnsConfig::default(), state::local_cli_actor())
            .unwrap();
        manager.recovery_disable().unwrap();
        assert!(!manager.resolver_running());
        assert!(manager.status().bound_addresses.is_empty());
        assert!(!manager.status().lan_dns.active);
        assert!(manager.status().lan_dns.detail.contains("LAN DNS is off"));
        assert!(
            manager
                .set_encrypted_captive_portal(true, state::local_cli_actor())
                .unwrap_err()
                .contains("encrypted DNS must be enabled")
        );
        assert_eq!(
            manager.test_encrypted_dns().unwrap_err(),
            "encrypted DNS is disabled"
        );
        manager.maintain_lan_dns();
        assert_eq!(manager.lan_interface_valid, None);
        let (revision, snapshot) = manager.dns_answer_snapshot();
        assert_eq!(revision, manager.dns_answer_revision());
        assert!(snapshot.is_empty());
        manager.set_dns_bypass_upstream_mark(0);
        let _ = manager.filter_runtime();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn threat_and_doh_indexes_have_explicit_blocking_origins() {
        let (_guard, dir) = state::isolated_state_dir("adblock-indexes");
        let mut manager = disabled_test_manager();
        manager.replace_threat_domains(&["threat.example".into()]);
        manager.replace_doh_bypass_domains(&["doh.example".into()]);
        let threat = manager.test_domain("sub.threat.example".into());
        assert_eq!(threat.decision, "blocked");
        assert_eq!(threat.list_id, Some(u32::MAX));
        assert_eq!(threat.origin.as_deref(), Some("ThreatIntel"));
        let doh = manager.test_domain("doh.example".into());
        assert_eq!(doh.decision, "blocked");
        assert_eq!(doh.list_id, Some(u32::MAX - 1));
        assert_eq!(doh.origin.as_deref(), Some("DnsBypass"));
        let invalid = manager.test_domain("not a domain".into());
        assert_eq!(invalid.decision, "invalid");
        assert_eq!(invalid.normalized_domain, None);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn mapped_cache_key_is_stable_and_input_sensitive() {
        let rule = |name: &str, line| DomainFilterRule {
            name: name.into(),
            kind: DomainPatternKind::DomainSuffix,
            action: FilterRuleAction::Block,
            origin: FilterRuleOrigin::Subscription,
            list_id: 1,
            line,
        };
        let rules = vec![rule("example.com", 1), rule("under_score.example", 2)];
        assert_eq!(
            adblock_rules_fingerprint(&rules),
            adblock_rules_fingerprint(&rules)
        );
        let mut changed = rules.clone();
        changed[1].name = "other.example".into();
        assert_ne!(
            adblock_rules_fingerprint(&rules),
            adblock_rules_fingerprint(&changed)
        );
    }

    #[test]
    fn mapped_cache_reuses_only_matching_fingerprinted_artifacts() {
        let rules = vec![DomainFilterRule {
            name: "example.com".into(),
            kind: DomainPatternKind::DomainSuffix,
            action: FilterRuleAction::Block,
            origin: FilterRuleOrigin::Subscription,
            list_id: 1,
            line: 1,
        }];
        let fingerprint = adblock_rules_fingerprint(&rules);
        let directory =
            std::env::temp_dir().join(format!("snm-adblock-cache-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let (_index, artifact) =
            CompiledDomainIndex::compile_mapped_with_fingerprint(&rules, &directory, fingerprint)
                .expect("compile cache artifact");
        assert_eq!(
            find_cached_mapped_index(&directory, fingerprint).map(|(_, path)| path),
            Some(artifact)
        );
        assert!(find_cached_mapped_index(&directory, fingerprint ^ 1).is_none());
        let _ = std::fs::remove_dir_all(&directory);
    }
    #[test]
    fn load_uses_persisted_state_and_invalid_metadata_fallbacks() {
        let (_guard, dir) = state::isolated_state_dir("adblock-load-fallbacks");
        state::write_setting(ENABLED_KEY, "true").unwrap();
        state::write_setting(RESOLVER_CONFIG_KEY, "not-json").unwrap();
        state::replace_adblock_list(
            4,
            "not-json",
            "blocked.example
",
        )
        .unwrap();
        let manager = AdblockManager::load();
        assert!(manager.enabled);
        assert!(manager.resolver_config.upstreams.len() >= 2);
        assert_eq!(manager.lists.len(), 1);
        assert_eq!(manager.lists[0].name, "List 4");
        assert!(manager.lists[0].enabled);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn disabled_recovery_and_lan_status_are_explicit_noops() {
        let (_guard, dir) = state::isolated_state_dir("adblock-recovery-noop");
        let mut manager = disabled_test_manager();
        manager.ensure_system_dns();
        assert_eq!(manager.last_error, None);
        manager.resolver_config.lan_dns.enabled = true;
        let status = manager.lan_dns_status();
        assert!(!status.active);
        assert!(status.detail.contains("LAN DNS requires"), "{status:?}");
        manager.recovery_disable().unwrap();
        assert!(!manager.enabled);
        assert!(!manager.resolver_config.lan_dns.enabled);
        let _ = std::fs::remove_dir_all(dir);
    }
}
